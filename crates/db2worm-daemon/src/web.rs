use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use askama::Template;
use axum::extract::{Form, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use db2worm_catalog::{CatalogStore, FORECAST_WINDOW_DAYS, compute_storage_forecast_from_samples};
use db2worm_core::{
    AuditEvent, BackupKind, DatabaseEngine, GIB, Locale, NetworkProfile, OperationId,
    PgGlobalsStatus, SecretString, WormProtectionLevel, sanitize_identifier,
};
use db2worm_db_mssql::{MsSqlAuth, MsSqlClient, MsSqlConfig, evaluate_database_readiness};
use db2worm_db_postgres::{
    DEFAULT_POSTGRES_PORT, PgConfig, check_pg_tool_version, discover_postgres_databases,
};
use db2worm_notify::{
    NotificationMessage, Notifier, NotifyConfig, SmtpConfig, SmtpTlsMode, redact_url_for_log,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script,
    reconstruct_all_timelines, reconstruct_all_timelines_with_diagnostics,
    select_latest_postgres_manifest,
};
use db2worm_storage::{NasVendorProfile, join_rel, normalize_rel_path, run_worm_probe};
use serde::{Deserialize, Serialize};

use crate::JobCoordinator;
use crate::config::{DaemonConfig, DatabaseTargetConfig, OperatingMode, Theme, UpdateChannel};
use crate::executor::{
    ActionRunSummary, JobExecutionOptions, execute_named_backup_job_with_options,
    execute_scheduled_action_with_job_options, promote_standby_mirror_task,
    save_observed_worm_level,
};
use crate::jobs::{
    ArchiveFormat, BackupJobConfig, BrokenChainBehavior, CompressionOptions, CompressionPriority,
    CustomScriptsConfig, DatabaseSelectionMode, DbmsConnectionConfig, JobNotificationConfig,
    JobOptionsConfig, JobScheduleConfig, RestoreMirrorMode, RestoreMirrorTaskConfig,
    SqlServerCompressionMode, next_job_action_after, parse_and_validate_7z_switches, slugify_id,
    validate_db_password_env_name,
};
use crate::pipeline::{check_network_gate, open_configured_storage, upload_worm_test_file};
use crate::scheduler::{
    CutoverPreconditions, CutoverStateMachine, ScheduledAction, next_due_action_after,
};
use crate::secrets::{
    SecretVault, delete_secret, resolve_secret, save_secret, validate_secret_key, vault_file_path,
};
use crate::service::{render_systemd_unit, render_windows_service_commands};
use crate::standby::{
    HostHealthSnapshot, SCRIPTS_DIR_ENV, StandbyRestorePlan, StandbyStateStore,
    build_standby_restore_plan, collect_host_health_snapshot, configured_scripts_dir,
    validate_script_path_in_root,
};
use crate::updater::{apply_verified_update, check_for_updates, detect_platform_install_mode};

const SESSION_COOKIE_NAME: &str = "db2worm_session";
const THEME_COOKIE_NAME: &str = "db2worm_theme";
const LANG_COOKIE_NAME: &str = "db2worm_lang";
const MAX_ACTIVE_SESSIONS: usize = 64;
const SESSION_TOKEN_TTL: Duration = Duration::from_secs(24 * 3600);
const LOGIN_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(300);
const LOGIN_RATE_LIMIT_MAX_FAILURES: usize = 10;
const HOST_HEALTH_CACHE_TTL: Duration = Duration::from_secs(20);
const APP_CSS: &str = include_str!("../templates/app.css");

fn app_css_version() -> &'static str {
    static VER: OnceLock<String> = OnceLock::new();
    VER.get_or_init(|| {
        let digest = db2worm_storage::sha256_hex(APP_CSS.as_bytes());
        digest[..16].to_string()
    })
}

fn app_css_etag() -> &'static str {
    static ETAG: OnceLock<String> = OnceLock::new();
    ETAG.get_or_init(|| format!("\"{}\"", app_css_version()))
}

#[derive(Debug, Default, Deserialize)]
struct AssetQuery {
    v: Option<String>,
}

async fn app_css_handler(headers: HeaderMap, Query(query): Query<AssetQuery>) -> Response {
    let etag = app_css_etag();
    let cache_control = if query.v.as_deref() == Some(app_css_version()) {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let matches = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| raw.split(',').any(|t| t.trim() == etag));
    if matches {
        return (
            StatusCode::NOT_MODIFIED,
            [(header::ETAG, etag), (header::CACHE_CONTROL, cache_control)],
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, cache_control),
        ],
        APP_CSS,
    )
        .into_response()
}

/// Offloads blocking `DaemonConfig::save` (`sync_all()`) off Tokio async worker threads (#104).
async fn save_config_async(
    cfg: DaemonConfig,
    path: PathBuf,
) -> Result<(), crate::config::ConfigError> {
    tokio::task::spawn_blocking(move || cfg.save(&path))
        .await
        .map_err(|e| crate::config::ConfigError::Io(std::io::Error::other(e.to_string())))?
}

fn host_health_cache_key(cfg: &DaemonConfig) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        cfg.server.server_name,
        cfg.server.timezone,
        cfg.server.health_check_enabled,
        cfg.server.min_free_disk_gb,
        cfg.data_dir.display(),
        cfg.databases.len(),
        cfg.connections.len(),
        cfg.jobs.len(),
        cfg.restore_tasks.len()
    )
}

fn generate_random_hex_token() -> String {
    let mut bytes = [0u8; 32];
    if getrandom::fill(&mut bytes).is_ok() {
        return hex::encode(bytes);
    }
    format!(
        "{}{}{}{}",
        OperationId::new(),
        OperationId::new(),
        OperationId::new(),
        OperationId::new()
    )
}

pub struct AppState {
    pub config: Mutex<DaemonConfig>,
    /// Serializes concurrent config read-modify-save handlers to prevent lost updates (#99).
    pub config_write_lock: tokio::sync::Mutex<()>,
    /// Serializes manual software updates against concurrent update requests (#117, #126).
    pub update_lock: tokio::sync::Mutex<()>,
    pub catalog: Mutex<CatalogStore>,
    pub config_path: PathBuf,
    pub coordinator: Arc<JobCoordinator>,
    pub csrf_token: String,
    pub admin_token: Option<String>,
    pub session_tokens: Mutex<VecDeque<(String, Instant)>>,
    /// Sliding-window timestamps of failed `/login` attempts to throttle brute force (#119).
    login_failures: Mutex<VecDeque<Instant>>,
    /// Active delayed WORM probe target keys to prevent duplicate grace-period tasks (#126).
    active_worm_probes: Arc<Mutex<HashSet<String>>>,
    /// Short-lived (20s) cache for `collect_host_health_snapshot` (`sysinfo::Disks` + IP probe, #104).
    host_health_cache: Mutex<Option<(Instant, String, HostHealthSnapshot)>>,
}

impl AppState {
    #[must_use]
    pub fn new(config: DaemonConfig, catalog: CatalogStore, config_path: PathBuf) -> Self {
        Self::new_with_token(config, catalog, config_path, None)
    }

    #[must_use]
    pub fn new_with_token(
        config: DaemonConfig,
        catalog: CatalogStore,
        config_path: PathBuf,
        admin_token: Option<String>,
    ) -> Self {
        let csrf_token = generate_random_hex_token();
        Self {
            config: Mutex::new(config),
            config_write_lock: tokio::sync::Mutex::new(()),
            update_lock: tokio::sync::Mutex::new(()),
            catalog: Mutex::new(catalog),
            config_path,
            coordinator: Arc::new(JobCoordinator::new()),
            csrf_token,
            admin_token,
            session_tokens: Mutex::new(VecDeque::new()),
            login_failures: Mutex::new(VecDeque::new()),
            active_worm_probes: Arc::new(Mutex::new(HashSet::new())),
            host_health_cache: Mutex::new(None),
        }
    }

    fn cached_host_health_snapshot(&self, cfg: &DaemonConfig) -> HostHealthSnapshot {
        let key = host_health_cache_key(cfg);
        if let Ok(guard) = self.host_health_cache.lock()
            && let Some((captured_at, cached_key, snap)) = guard.as_ref()
            && *cached_key == key
            && captured_at.elapsed() < HOST_HEALTH_CACHE_TTL
        {
            return snap.clone();
        }
        let fresh = collect_host_health_snapshot(cfg);
        if let Ok(mut guard) = self.host_health_cache.lock() {
            *guard = Some((Instant::now(), key, fresh.clone()));
        }
        fresh
    }

    fn issue_session_token(&self) -> String {
        let tok = generate_random_hex_token();
        let now = Instant::now();
        let mut sessions = self
            .session_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        sessions.retain(|(_, issued)| now.saturating_duration_since(*issued) < SESSION_TOKEN_TTL);
        while sessions.len() >= MAX_ACTIVE_SESSIONS {
            sessions.pop_front();
        }
        sessions.push_back((tok.clone(), now));
        tok
    }

    fn is_valid_session_token(&self, candidate: &str) -> bool {
        let now = Instant::now();
        let mut sessions = self
            .session_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        sessions.retain(|(_, issued)| now.saturating_duration_since(*issued) < SESSION_TOKEN_TTL);
        sessions
            .iter()
            .any(|(s, _)| constant_time_eq(s.as_bytes(), candidate.as_bytes()))
    }

    fn revoke_session_token(&self, candidate: &str) {
        let mut sessions = self
            .session_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        sessions.retain(|(s, _)| !constant_time_eq(s.as_bytes(), candidate.as_bytes()));
    }

    fn is_login_rate_limited(&self) -> bool {
        let now = Instant::now();
        let mut failures = self
            .login_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        failures.retain(|ts| now.saturating_duration_since(*ts) < LOGIN_RATE_LIMIT_WINDOW);
        failures.len() >= LOGIN_RATE_LIMIT_MAX_FAILURES
    }

    fn record_login_failure(&self) {
        let now = Instant::now();
        let mut failures = self
            .login_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        failures.retain(|ts| now.saturating_duration_since(*ts) < LOGIN_RATE_LIMIT_WINDOW);
        failures.push_back(now);
    }

    fn clear_login_failures(&self) {
        self.login_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    /// Returns a cloned snapshot of the active configuration, recovering from poisoned locks
    /// instead of silently falling back to an empty default config (#63).
    #[must_use]
    pub fn config_snapshot(&self) -> DaemonConfig {
        self.config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// Escapes a CSV field according to RFC 4180 and neutralizes spreadsheet formula injection (#33).
#[must_use]
pub fn csv_escape_field(val: &str) -> String {
    let formula_safe = if val.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{val}")
    } else {
        val.to_string()
    };
    if formula_safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", formula_safe.replace('"', "\"\""))
    } else {
        formula_safe
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    let prefix = format!("{cookie_name}=");
    for raw in headers.get_all(header::COOKIE) {
        let Ok(cookie_str) = raw.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            let trimmed = pair.trim();
            if let Some(val) = trimmed.strip_prefix(&prefix)
                && !val.trim().is_empty()
            {
                return Some(val.trim().to_string());
            }
        }
    }
    None
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    extract_cookie_value(headers, SESSION_COOKIE_NAME)
}

fn append_ui_pref_cookies(resp: &mut Response, locale: Option<Locale>, theme: Option<Theme>) {
    if let Some(t) = theme {
        let val = format!(
            "{THEME_COOKIE_NAME}={}; Path=/; SameSite=Lax; Max-Age=31536000",
            t.as_str()
        );
        if let Ok(hv) = HeaderValue::from_str(&val) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    if let Some(l) = locale {
        let val = format!(
            "{LANG_COOKIE_NAME}={}; Path=/; SameSite=Lax; Max-Age=31536000",
            l.code()
        );
        if let Ok(hv) = HeaderValue::from_str(&val) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
}

fn verify_admin_token(state: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let Some(expected) = state.admin_token.as_deref() else {
        return Ok(());
    };
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer ").map(str::trim))
        .or_else(|| {
            headers
                .get("x-db2worm-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
        });
    if supplied.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes())) {
        return Ok(());
    }
    if extract_session_cookie(headers).is_some_and(|tok| state.is_valid_session_token(&tok)) {
        return Ok(());
    }
    Err((
        StatusCode::UNAUTHORIZED,
        "Unauthorized: valid DB2WORM_ADMIN_TOKEN required (#47, #91)".to_string(),
    ))
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_login_html(error_msg: Option<&str>, locale: Locale, theme: Theme) -> String {
    let is_dark = theme == Theme::Dark;
    let is_de = locale == Locale::De;
    let (bg, card_bg, border, text, muted, input_bg, input_border, err_bg, err_fg, err_border) =
        if is_dark {
            (
                "#0f172a", "#1e293b", "#334155", "#f1f5f9", "#94a3b8", "#0f172a", "#475569",
                "#450a0a", "#fecaca", "#7f1d1d",
            )
        } else {
            (
                "#f8fafc", "#ffffff", "#e2e8f0", "#0f172a", "#475569", "#ffffff", "#cbd5e1",
                "#fef2f2", "#b91c1c", "#fecaca",
            )
        };
    let err_block = error_msg.map_or_else(String::new, |msg| {
        let escaped = html_escape(msg);
        format!(
            r#"<div style="background:{err_bg};color:{err_fg};border:1px solid {err_border};padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:13px;">{escaped}</div>"#
        )
    });
    let (title, subtitle, label, btn) = if is_de {
        (
            "DB2WORM Admin-Anmeldung",
            "Gib das konfigurierte <code>DB2WORM_ADMIN_TOKEN</code> ein, um die Oberfläche freizuschalten.",
            "Admin-Token",
            "Anmelden",
        )
    } else {
        (
            "DB2WORM Admin Login",
            "Enter the configured <code>DB2WORM_ADMIN_TOKEN</code> to unlock the Web UI.",
            "Admin Token",
            "Sign In",
        )
    };
    let lang = locale.code();
    let theme_str = theme.as_str();
    format!(
        r#"<!DOCTYPE html>
<html lang="{lang}" data-theme="{theme_str}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="{theme_str}" />
  <title>DB2WORM — {title}</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:{bg};color:{text};display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px;">
  <main style="background:{card_bg};border:1px solid {border};border-radius:12px;padding:28px;max-width:420px;width:100%;box-shadow:0 4px 20px rgba(15,23,42,.12);">
    <h1 style="margin:0 0 6px;font-size:20px;">{title}</h1>
    <p style="margin:0 0 18px;font-size:13px;color:{muted};">{subtitle}</p>
    {err_block}
    <form method="post" action="/login">
      <label for="token" style="display:block;font-size:13px;font-weight:600;margin-bottom:6px;">{label}</label>
      <input id="token" name="token" type="password" autocomplete="current-password" required style="width:100%;box-sizing:border-box;padding:10px 12px;background:{input_bg};color:{text};border:1px solid {input_border};border-radius:8px;font-size:14px;margin-bottom:14px;" />
      <button type="submit" style="width:100%;padding:10px 14px;background:#0f766e;color:#ffffff;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;">{btn}</button>
    </form>
  </main>
</body>
</html>"#
    )
}

async fn login_page_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> Response {
    if state.admin_token.is_none() {
        return Redirect::to("/").into_response();
    }
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    Html(render_login_html(None, locale, theme)).into_response()
}

async fn login_submit_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let Some(expected) = state.admin_token.as_deref() else {
        return Redirect::to("/").into_response();
    };
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, None);
    if state.is_login_rate_limited() {
        let msg = if locale == Locale::De {
            "Zu viele fehlgeschlagene Anmeldeversuche. Bitte 5 Minuten warten."
        } else {
            "Too many failed login attempts. Please wait 5 minutes and try again."
        };
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(render_login_html(Some(msg), locale, theme)),
        )
            .into_response();
    }
    let supplied = extract_urlencoded_field(&body, "token").unwrap_or_default();
    if !constant_time_eq(supplied.trim().as_bytes(), expected.as_bytes()) {
        state.record_login_failure();
        let msg = if locale == Locale::De {
            "Ungültiges Admin-Token."
        } else {
            "Invalid admin token."
        };
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_login_html(Some(msg), locale, theme)),
        )
            .into_response();
    }
    state.clear_login_failures();
    let session = state.issue_session_token();
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={session}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_TOKEN_TTL.as_secs()
    );
    let mut resp = Redirect::to("/").into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn logout_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_same_origin_headers(&headers) {
        return err.into_response();
    }
    let supplied_csrf = headers
        .get("x-db2worm-csrf")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            form_csrf
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if !supplied_csrf
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.csrf_token.as_bytes()))
    {
        return (
            StatusCode::FORBIDDEN,
            "CSRF validation failed on logout: missing or invalid csrf_token (#119)".to_string(),
        )
            .into_response();
    }
    if let Some(tok) = extract_session_cookie(&headers) {
        state.revoke_session_token(&tok);
    }
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("db2worm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    resp
}

async fn security_and_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let query_lang = if req.method() == axum::http::Method::GET {
        req.uri()
            .query()
            .and_then(|q| extract_urlencoded_field(q, "lang"))
            .filter(|v| v.eq_ignore_ascii_case("en") || v.eq_ignore_ascii_case("de"))
            .map(|v| Locale::parse_or_default(&v))
    } else {
        None
    };
    let query_theme = if req.method() == axum::http::Method::GET {
        req.uri()
            .query()
            .and_then(|q| extract_urlencoded_field(q, "theme"))
            .filter(|v| v.eq_ignore_ascii_case("dark") || v.eq_ignore_ascii_case("light"))
            .map(|v| Theme::parse_or_default(&v))
    } else {
        None
    };
    let is_static_asset = path == "/assets/app.css";
    let is_public = path == "/health" || path == "/login" || path == "/logout" || is_static_asset;
    let mut resp = if !is_public && state.admin_token.is_some() {
        if let Err((status, msg)) = verify_admin_token(&state, req.headers()) {
            let wants_html = req
                .headers()
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.contains("text/html"))
                && !path.starts_with("/api/")
                && !path.starts_with("/export/")
                && !path.starts_with("/jobs/");
            if wants_html && req.method() == axum::http::Method::GET {
                let cfg_snap = state.config_snapshot();
                let (locale, theme) = resolve_ui_prefs(&cfg_snap, req.headers(), None);
                (status, Html(render_login_html(None, locale, theme))).into_response()
            } else {
                (status, msg).into_response()
            }
        } else {
            next.run(req).await
        }
    } else {
        next.run(req).await
    };

    if query_lang.is_some() || query_theme.is_some() {
        append_ui_pref_cookies(&mut resp, query_lang, query_theme);
    }

    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    if !is_static_asset {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    resp
}

fn verify_same_origin_headers(headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let sec_fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if let Some(site) = sec_fetch_site
        && !site.eq_ignore_ascii_case("same-origin")
        && !site.eq_ignore_ascii_case("none")
    {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Cross-site mutating request blocked (Sec-Fetch-Site: {site}, #47)"),
        ));
    }

    if let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && !origin.is_empty()
        && let Some(host) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    {
        // Privacy modes (e.g. Microsoft Edge Tracking Prevention) or `no-referrer` contexts can
        // send `Origin: null` on same-origin mutating requests while still attaching the browser-
        // protected forbidden header `Sec-Fetch-Site: same-origin` (sandboxed iframes and cross-
        // site pages send `Sec-Fetch-Site: cross-site`). Allow `null` ONLY with explicit
        // `Sec-Fetch-Site: same-origin`; the 256-bit CSRF token check still applies unconditionally.
        if origin.eq_ignore_ascii_case("null")
            && sec_fetch_site.is_some_and(|s| s.eq_ignore_ascii_case("same-origin"))
        {
            return Ok(());
        }
        let origin_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .unwrap_or(origin)
            .trim_end_matches('/');
        if !origin_host.eq_ignore_ascii_case(host) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("Cross-origin mutating request blocked (Origin: {origin}, #47)"),
            ));
        }
    }
    Ok(())
}

fn verify_mutating_request(
    state: &AppState,
    headers: &HeaderMap,
    form_csrf: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    verify_admin_token(state, headers)?;
    verify_same_origin_headers(headers)?;

    let supplied_csrf = headers
        .get("x-db2worm-csrf")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| form_csrf.map(str::trim).filter(|s| !s.is_empty()));

    if supplied_csrf
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.csrf_token.as_bytes()))
    {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "CSRF validation failed: missing or invalid csrf_token (#47)".to_string(),
        ))
    }
}

/// Percent-encodes a URL query parameter value per RFC 3986 unreserved characters (#97).
fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn parse_required_u64(raw: &str, field: &str) -> Result<u64, String> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| format!("Invalid number for '{field}': '{}'", raw.trim()))
}

fn parse_required_u32(raw: &str, field: &str) -> Result<u32, String> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| format!("Invalid number for '{field}': '{}'", raw.trim()))
}

fn parse_optional_u32(raw: Option<&str>, field: &str) -> Result<Option<u32>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s
            .parse::<u32>()
            .map(Some)
            .map_err(|_| format!("Invalid number for '{field}': '{s}'")),
        None => Ok(None),
    }
}

fn percent_decode_form(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_urlencoded_field(body: &str, key: &str) -> Option<String> {
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_form(v));
        }
    }
    None
}

fn extract_all_urlencoded_fields(body: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            let decoded = percent_decode_form(v);
            if !decoded.trim().is_empty() {
                out.push(decoded);
            }
        }
    }
    out
}

#[derive(Debug, Default, Deserialize)]
pub struct UiParams {
    pub lang: Option<String>,
    pub theme: Option<String>,
    pub q: Option<String>,
    pub db: Option<String>,
    pub stop_at: Option<String>,
    pub edit: Option<String>,
    pub new: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SettingsForm {
    pub csrf_token: Option<String>,
    pub locale: String,
    pub theme: String,
    pub mode: String,
    pub quota_gb: String,
    pub retention_days: String,
    pub worm_lock_days: String,
    pub full_hour_utc: String,
    pub full_minute_utc: String,
    pub diff_start_hour_utc: Option<String>,
    pub diff_end_hour_utc: Option<String>,
    pub diff_interval_hours: Option<String>,
    pub diff_minute_utc: Option<String>,
    pub log_interval_minutes: String,
    pub log_offset_minute: Option<String>,
    pub restore_test_weekday: Option<String>,
    pub restore_test_hour_utc: Option<String>,
    pub restore_test_minute_utc: Option<String>,
    pub recovery_key_confirmed: Option<String>,
    pub network_profile: Option<String>,
    pub tailscale_target_ip: Option<String>,
    pub vendor_profile: Option<String>,
    pub storage_type: Option<String>,
    pub smb_unc: Option<String>,
    pub smb_username: Option<String>,
    pub local_path: Option<String>,
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub subdir: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_urls: Option<String>,
    pub dead_man_switch_url: Option<String>,
    pub update_channel: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AddDatabaseForm {
    pub csrf_token: Option<String>,
    pub name: String,
    pub engine: String,
    pub host: String,
    pub port: Option<String>,
    pub instance_name: Option<String>,
    pub username: Option<String>,
    pub password_env: Option<String>,
    pub vault_password: Option<String>,
    pub windows_auth: Option<String>,
    pub trust_server_certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RemoveDatabaseForm {
    pub csrf_token: Option<String>,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct StorageTestRequest {
    pub csrf_token: Option<String>,
    pub network_profile: Option<String>,
    pub tailscale_target_ip: Option<String>,
    pub vendor_profile: Option<String>,
    pub storage_type: Option<String>,
    pub smb_unc: Option<String>,
    pub smb_username: Option<String>,
    pub smb_password_once: Option<String>,
    pub local_path: Option<String>,
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub subdir: Option<String>,
}

#[derive(Debug, Serialize)]
struct StorageTestResponse {
    ok: bool,
    summary: String,
    warnings: Vec<String>,
    elapsed_ms: u64,
    operation_id: String,
}

#[derive(Debug, Deserialize)]
pub struct DbConnectionRequest {
    pub csrf_token: Option<String>,
    /// If set, test the already-configured database by name (optionally using `password_once`).
    pub configured_name: Option<String>,
    /// If set, test or discover databases using a saved `DbmsConnectionConfig` by ID.
    pub connection_id: Option<String>,
    pub engine: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub instance_name: Option<String>,
    pub username: Option<String>,
    pub password_env: Option<String>,
    pub password_once: Option<String>,
    pub windows_auth: Option<bool>,
    pub encrypt_connection: Option<bool>,
    pub trust_server_certificate: Option<bool>,
    pub database_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SmtpTestRequest {
    pub csrf_token: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub username: Option<String>,
    pub password_once: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub tls_mode: Option<String>,
}

#[derive(Debug, Serialize)]
struct SmtpTestResponse {
    ok: bool,
    summary: String,
    operation_id: String,
}

#[derive(Debug, Serialize)]
struct DbTestResponse {
    ok: bool,
    summary: String,
    details: Vec<String>,
    operation_id: String,
}

#[derive(Debug, Serialize)]
struct DiscoveredDbItem {
    name: String,
    engine: String,
    recovery_model: String,
    state: String,
    size_mib: u64,
    is_system: bool,
    already_configured: bool,
}

#[derive(Debug, Serialize)]
struct DbDiscoverResponse {
    ok: bool,
    server_banner: String,
    databases: Vec<DiscoveredDbItem>,
    error: Option<String>,
    operation_id: String,
}

struct ConfiguredDbView {
    name: String,
    engine: String,
    endpoint: String,
    auth: String,
    secret_ready: bool,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct CutoverForm {
    pub csrf_token: Option<String>,
    pub nas_restore_verified: Option<String>,
    pub foreign_tool_disabled: Option<String>,
    pub minutes_since_foreign: Option<String>,
    pub direct_fresh_server: Option<String>,
    pub fresh_server_confirmed: Option<String>,
    pub switch_to_test: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SecretSaveRequest {
    pub csrf_token: Option<String>,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretDeleteRequest {
    pub csrf_token: Option<String>,
    pub key: String,
}

#[derive(Debug, Serialize)]
struct SecretActionResponse {
    ok: bool,
    key: String,
    source: String,
    vault_keys: Vec<String>,
    summary: String,
    operation_id: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateCheckRequest {
    pub csrf_token: Option<String>,
    pub channel: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateApplyRequest {
    pub csrf_token: Option<String>,
    pub channel: Option<String>,
    pub expected_tag: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TestUploadForm {
    pub csrf_token: Option<String>,
    pub note: Option<String>,
    pub smb_password_once: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PreviewRestoreTaskRequest {
    pub csrf_token: Option<String>,
    pub task_id: String,
}

#[derive(Debug, Serialize)]
struct PreviewRestoreTaskResponse {
    ok: bool,
    plan: Option<StandbyRestorePlan>,
    error: Option<String>,
    operation_id: String,
}

struct DbmsConnectionView {
    id: String,
    name: String,
    engine: String,
    engine_slug: String,
    host: String,
    port_input: String,
    instance_name: String,
    username: String,
    password_env: String,
    windows_auth: bool,
    endpoint: String,
    encrypt_connection: bool,
    trust_server_certificate: bool,
    auth: String,
    secret_ready: bool,
}

struct BackupJobSummaryView {
    id: String,
    id_url: String,
    name: String,
    enabled: bool,
    connection_name: String,
    databases_label: String,
    destination_label: String,
    schedule_label: String,
    next_run_label: String,
    compression_label: String,
    options_label: String,
}

struct JobEditorView {
    id: String,
    name: String,
    enabled: bool,
    connection_id: String,
    selection_mode: String,
    selected_databases_csv: String,
    show_system_databases: bool,
    destination_label: String,
    local_backup_copy_dir: String,
    full_interval_hours: u32,
    full_hour_utc: u32,
    full_minute_utc: u32,
    diff_enabled: bool,
    diff_interval_hours: u32,
    diff_start_hour_utc: u32,
    diff_end_hour_utc: u32,
    diff_minute_utc: u32,
    log_enabled: bool,
    log_interval_minutes: u32,
    log_offset_minute: u32,
    wd_1: bool,
    wd_2: bool,
    wd_3: bool,
    wd_4: bool,
    wd_5: bool,
    wd_6: bool,
    wd_7: bool,
    days_of_month_csv: String,
    first_full_start_iso: String,
    run_missed_backups: bool,
    restore_test_enabled: bool,
    restore_test_weekday: u32,
    restore_test_hour_utc: u32,
    restore_test_minute_utc: u32,
    notify_on_failure: bool,
    notify_on_success: bool,
    send_email_confirmation: bool,
    dead_man_switch_url: String,
    archive_format: String,
    compression_level: u8,
    compression_priority: String,
    filename_template: String,
    custom_7z_switches: String,
    encrypt: bool,
    password_env: String,
    scripts_enabled: bool,
    before_backup_sql: String,
    after_backup_sql: String,
    before_backup_script: String,
    after_backup_script: String,
    script_timeout_secs: u64,
    temp_staging_dir: String,
    subfolder_per_database: bool,
    one_db_at_a_time: bool,
    checksum: bool,
    verify_after_backup: bool,
    copy_only: bool,
    ignore_offline_databases: bool,
    sql_compression: String,
    broken_chain_behavior: String,
}

struct RestoreTaskView {
    id: String,
    name: String,
    enabled: bool,
    source_job_id: String,
    source_database: String,
    source_worm_subdir: String,
    target_connection_id: String,
    target_connection_name: String,
    target_database_name: String,
    restore_mode: String,
    relocate_data_dir: String,
    overwrite_existing: bool,
    run_after_backup: bool,
    poll_interval_minutes: u32,
    verify_checkdb: bool,
    checkdb_hour_input: String,
    checkdb_hour_label: String,
    last_sync_label: String,
    covered_until_label: String,
    last_checkdb_badge_class: String,
    last_checkdb_label: String,
    last_error: String,
    can_promote: bool,
}

struct UiChrome {
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
}

impl UiChrome {
    fn build(locale: Locale, theme: Theme, mode: OperatingMode) -> Self {
        let alt_theme = match theme {
            Theme::Light => "dark",
            Theme::Dark => "light",
        };
        let (theme_toggle, nav_overview, nav_jobs, nav_restore, nav_history, nav_settings) =
            match locale {
                Locale::En => (
                    if theme == Theme::Light {
                        "Dark Mode"
                    } else {
                        "Light Mode"
                    },
                    "Servers & Overview",
                    "Backup Jobs",
                    "Restore & Mirror",
                    "History",
                    "Settings",
                ),
                Locale::De => (
                    if theme == Theme::Light {
                        "Dunkel"
                    } else {
                        "Hell"
                    },
                    "Server & Übersicht",
                    "Backup-Jobs",
                    "Restore & Mirror",
                    "Verlauf",
                    "Einstellungen",
                ),
            };
        let mode_label = match mode {
            OperatingMode::Test => "TEST",
            OperatingMode::Production => "PRODUCTION",
        };
        Self {
            lang: locale.code().to_string(),
            theme: theme.as_str().to_string(),
            alt_theme: alt_theme.to_string(),
            theme_toggle_label: theme_toggle.to_string(),
            mode_label: mode_label.to_string(),
            nav_overview: nav_overview.to_string(),
            nav_jobs: nav_jobs.to_string(),
            nav_restore: nav_restore.to_string(),
            nav_history: nav_history.to_string(),
            nav_settings: nav_settings.to_string(),
            css_version: app_css_version(),
        }
    }
}

struct DbRowView {
    name: String,
    name_url: String,
    latest_full: String,
    latest_diff: String,
    latest_log: String,
    recoverable_until: String,
    worm_label: String,
    worm_badge_class: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    kpi_recoverable: String,
    kpi_databases: String,
    kpi_storage: String,
    kpi_restore_test: String,
    latest_recoverable: String,
    storage_usage_pct: u8,
    days_remaining: String,
    last_restore_test: String,
    heading_databases: String,
    empty_databases: String,
    heading_nas_guidance: String,
    nas_guidance: String,
    zero_db_warning: String,
    next_runs_summary: String,
    databases: Vec<DbRowView>,
    host: HostHealthSnapshot,
    connections: Vec<DbmsConnectionView>,
    jobs: Vec<BackupJobSummaryView>,
    csrf_token: String,
}

#[derive(Template)]
#[template(path = "jobs.html")]
struct BackupJobsTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    csrf_token: String,
    status_message: String,
    status_is_error: bool,
    jobs: Vec<BackupJobSummaryView>,
    connections: Vec<DbmsConnectionView>,
    editing: JobEditorView,
    show_editor: bool,
    smtp_configured: bool,
    archive_pw_set: bool,
}

struct PlanStepView {
    kind: String,
    finished_utc: String,
    archive: String,
}

struct RestoreDbOption {
    name: String,
    engine: String,
    backup_count: usize,
    recoverable_until: String,
    selected: bool,
}

struct RecoveryPointOption {
    timestamp_rfc3339: String,
    timestamp_url_encoded: String,
    display_label: String,
    short_time: String,
    kind: String,
    kind_class: String,
    selected: bool,
}

struct JobOptionView {
    id: String,
    name: String,
}

#[derive(Template)]
#[template(path = "restore.html")]
struct RestoreTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    heading_restore: String,
    btn_calculate: String,
    heading_chain: String,
    selected_db_url: String,
    stop_at: String,
    has_custom_stop_at: bool,
    default_worm_subdir: String,
    covered_until: String,
    plan_error: String,
    plan_steps: Vec<PlanStepView>,
    sql_preview: String,
    available_databases: Vec<RestoreDbOption>,
    recovery_points: Vec<RecoveryPointOption>,
    timeline_points: Vec<RecoveryPointOption>,
    earliest_utc: String,
    latest_utc: String,
    is_postgres: bool,
    has_backups: bool,
    restore_tasks: Vec<RestoreTaskView>,
    connections: Vec<DbmsConnectionView>,
    jobs: Vec<JobOptionView>,
    csrf_token: String,
    status_message: String,
    status_is_error: bool,
}

struct EventRowView {
    time_utc: String,
    operation_id: String,
    action: String,
    outcome: String,
    outcome_badge_class: String,
    detail: String,
}

#[derive(Template)]
#[template(path = "history.html")]
struct HistoryTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    heading_history: String,
    btn_search: String,
    search_query: String,
    empty_events: String,
    events: Vec<EventRowView>,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    heading_settings: String,
    heading_databases: String,
    heading_actions: String,
    heading_test_upload: String,
    hint_test_upload: String,
    heading_cutover: String,
    btn_save: String,
    btn_add_db: String,
    btn_remove: String,
    btn_backup_now: String,
    btn_restore_test: String,
    btn_reconstruct: String,
    btn_worm_probe: String,
    btn_test_upload: String,
    btn_cutover: String,
    configured_databases: Vec<ConfiguredDbView>,
    connections: Vec<DbmsConnectionView>,
    status_message: String,
    status_is_error: bool,
    active_storage_type: String,
    smb_password_env_set: bool,
    smb_secret_source: String,
    s3_keys_env_set: bool,
    s3_ak_env: String,
    s3_sk_env: String,
    s3_ak_source: String,
    s3_sk_source: String,
    seven_zip_password_env_set: bool,
    seven_zip_secret_source: String,
    smtp_password_env_set: bool,
    smtp_secret_source: String,
    vault_keys: Vec<String>,
    vault_file_display: String,
    current_version: String,
    cfg_update_channel: String,
    cfg_update_repo: String,
    install_mode_label: String,
    cfg_encrypt_archives: bool,
    has_enabled_targets: bool,
    storage_secret_ready: bool,
    next_runs_summary: String,
    cfg_server_name: String,
    cfg_timezone: String,
    cfg_health_check_enabled: bool,
    cfg_min_free_disk_gb: u64,
    cfg_alert_on_server_down: bool,
    cfg_alert_on_db_health_error: bool,
    cfg_smtp_host: String,
    cfg_smtp_port: u16,
    cfg_smtp_username: String,
    cfg_smtp_from: String,
    cfg_smtp_to: String,
    cfg_smtp_tls_mode: String,
    cfg_mode: String,
    cfg_quota_gb: u64,
    cfg_retention_days: u32,
    cfg_worm_lock_days: u32,
    cfg_full_hour_utc: u32,
    cfg_full_minute_utc: u32,
    cfg_diff_start_hour_utc: u32,
    cfg_diff_end_hour_utc: u32,
    cfg_diff_interval_hours: u32,
    cfg_diff_minute_utc: u32,
    cfg_log_interval_minutes: u32,
    cfg_log_offset_minute: u32,
    cfg_restore_test_weekday: u32,
    cfg_restore_test_hour_utc: u32,
    cfg_restore_test_minute_utc: u32,
    cfg_recovery_key_confirmed: bool,
    cfg_network_profile: String,
    cfg_tailscale_target_ip: String,
    cfg_vendor_profile: String,
    cfg_smb_unc: String,
    cfg_smb_username: String,
    cfg_local_path: String,
    cfg_s3_endpoint: String,
    cfg_s3_region: String,
    cfg_s3_bucket: String,
    cfg_subdir: String,
    cfg_webhook_urls: String,
    cfg_dead_man_switch_url: String,
    csrf_token: String,
    config_toml: String,
    systemd_unit: String,
    windows_cmds: String,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/assets/app.css", get(app_css_handler))
        .route("/login", get(login_page_handler).post(login_submit_handler))
        .route("/logout", post(logout_handler))
        .route("/", get(dashboard_handler))
        .route("/backup-jobs", get(backup_jobs_handler))
        .route("/backup-jobs/save", post(save_backup_job_handler))
        .route("/backup-jobs/delete", post(delete_backup_job_handler))
        .route("/backup-jobs/run", post(run_backup_job_handler))
        .route("/restore", get(restore_handler))
        .route("/restore/tasks/save", post(save_restore_task_handler))
        .route("/restore/tasks/toggle", post(toggle_restore_task_handler))
        .route("/restore/tasks/delete", post(delete_restore_task_handler))
        .route("/restore/tasks/run", post(run_restore_task_handler))
        .route("/restore/tasks/verify", post(verify_restore_task_handler))
        .route("/restore/tasks/promote", post(promote_restore_task_handler))
        .route(
            "/api/restore/tasks/preview",
            post(preview_restore_task_handler),
        )
        .route("/history", get(history_handler))
        .route("/settings", get(settings_handler))
        .route("/settings/save", post(save_settings_handler))
        .route("/settings/updates/save", post(save_update_settings_handler))
        .route("/settings/server/save", post(save_server_and_smtp_handler))
        .route("/settings/connections/save", post(save_connection_handler))
        .route(
            "/settings/connections/remove",
            post(remove_connection_handler),
        )
        .route("/settings/databases/add", post(add_database_handler))
        .route(
            "/settings/databases/bulk-add",
            post(bulk_add_databases_handler),
        )
        .route("/settings/databases/remove", post(remove_database_handler))
        .route("/api/secrets/save", post(save_secret_handler))
        .route("/api/secrets/delete", post(delete_secret_handler))
        .route("/api/updates/check", post(check_updates_handler))
        .route("/api/updates/apply", post(apply_update_handler))
        .route("/api/storage/test", post(test_storage_connection_handler))
        .route("/api/smtp/test", post(test_smtp_handler))
        .route(
            "/api/databases/test",
            post(test_database_connection_handler),
        )
        .route("/api/databases/discover", post(discover_databases_handler))
        .route("/actions/backup-now", post(backup_now_action_handler))
        .route("/actions/restore-test", post(restore_test_action_handler))
        .route("/actions/reconstruct", post(reconstruct_action_handler))
        .route("/actions/worm-probe", post(worm_probe_action_handler))
        .route("/actions/test-upload", post(test_upload_action_handler))
        .route("/actions/cutover", post(cutover_action_handler))
        .route("/jobs/{id}", get(job_status_handler))
        .route("/export/backups.csv", get(export_backups_csv))
        .route("/export/config.toml", get(export_config_toml))
        .route("/export/restore-tests.json", get(export_restore_tests_json))
        .route("/health", get(health_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_and_auth_middleware,
        ))
        .with_state(state)
}

fn resolve_ui_prefs(
    cfg: &DaemonConfig,
    headers: &HeaderMap,
    params: Option<&UiParams>,
) -> (Locale, Theme) {
    let locale = params
        .and_then(|p| p.lang.as_deref())
        .map(Locale::parse_or_default)
        .or_else(|| {
            extract_cookie_value(headers, LANG_COOKIE_NAME).map(|v| Locale::parse_or_default(&v))
        })
        .unwrap_or(cfg.locale);
    let theme = params
        .and_then(|p| p.theme.as_deref())
        .map(Theme::parse_or_default)
        .or_else(|| {
            extract_cookie_value(headers, THEME_COOKIE_NAME).map(|v| Theme::parse_or_default(&v))
        })
        .unwrap_or(cfg.theme);
    (locale, theme)
}

async fn health_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let now = Utc::now();
    let last_tick = state.coordinator.last_tick_utc();
    let last_tick_age_secs = last_tick.map(|t| now.signed_duration_since(t).num_seconds().max(0));
    let body = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "running_jobs": state.coordinator.running_jobs_count(),
        "last_scheduler_tick_utc": last_tick.map(|t| t.to_rfc3339()),
        "last_scheduler_tick_age_secs": last_tick_age_secs,
    })
    .to_string();
    ([(header::CONTENT_TYPE, "application/json")], body)
}

async fn job_status_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    match state.coordinator.job_status_by_str(&id) {
        Some(status) => {
            let body = serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string());
            ([(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        None => (StatusCode::NOT_FOUND, format!("Unknown job id '{id}'")).into_response(),
    }
}

async fn dashboard_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let chrome = UiChrome::build(locale, theme, cfg.mode);

    let now_utc = Utc::now();
    let since_epoch = (now_utc - chrono::Duration::days(FORECAST_WINDOW_DAYS)).timestamp();
    let st_bg = Arc::clone(&state);
    let cfg_bg = cfg.clone();
    // Offload blocking SQLite reads & cached sysinfo disk/IP check off Tokio worker threads (#104).
    let (summaries, forecast_samples, (_, used_bytes), last_test, host) =
        tokio::task::spawn_blocking(move || {
            let (summaries, samples, totals, last_test) = if let Ok(cat) = st_bg.catalog.lock() {
                (
                    cat.database_summaries().unwrap_or_default(),
                    cat.list_forecast_samples_since(since_epoch)
                        .unwrap_or_default(),
                    cat.active_storage_totals().unwrap_or((0, 0)),
                    cat.list_restore_tests(1)
                        .unwrap_or_default()
                        .into_iter()
                        .next(),
                )
            } else {
                (Vec::new(), Vec::new(), (0, 0), None)
            };
            let host = st_bg.cached_host_health_snapshot(&cfg_bg);
            (summaries, samples, totals, last_test, host)
        })
        .await
        .unwrap_or_else(|_| {
            (
                Vec::new(),
                Vec::new(),
                (0, 0),
                None,
                state.cached_host_health_snapshot(&cfg),
            )
        });

    let quota_bytes = cfg.storage.quota_gb.saturating_mul(GIB);
    let forecast = compute_storage_forecast_from_samples(
        &forecast_samples,
        used_bytes,
        quota_bytes,
        cfg.storage.retention_days,
        now_utc,
    );

    // Include enabled configured databases that have zero backups yet so dashboard never hides uncovered sources (#9, #103).
    let mut name_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for s in &summaries {
        *name_counts
            .entry(s.database_name.to_ascii_lowercase())
            .or_insert(0) += 1;
    }
    let mut summary_by_key: std::collections::BTreeMap<
        (String, String),
        db2worm_catalog::DatabaseSummary,
    > = summaries
        .into_iter()
        .map(|s| {
            let key = (
                s.database_name.to_ascii_lowercase(),
                s.source_id
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
            );
            (key, s)
        })
        .collect();
    for configured in cfg.databases.iter().filter(|d| d.enabled) {
        let db_lower = configured.name.to_ascii_lowercase();
        if !summary_by_key.keys().any(|(n, _)| n == &db_lower) {
            summary_by_key.insert(
                (db_lower, String::new()),
                db2worm_catalog::DatabaseSummary {
                    database_name: configured.name.clone(),
                    engine: configured.engine,
                    source_id: None,
                    latest_full_utc: None,
                    latest_diff_utc: None,
                    latest_log_utc: None,
                    latest_uploaded_utc: None,
                    recoverable_until_utc: None,
                    backup_count: 0,
                    total_archive_bytes: 0,
                    worm_level: WormProtectionLevel::Standard,
                },
            );
        }
    }
    let all_summaries: Vec<_> = summary_by_key.into_values().collect();

    // Report conservative minimum recoverable timestamp across all tracked DBs (never hide an uncovered DB behind max, #9)!
    let latest_recoverable = if all_summaries.is_empty()
        || all_summaries
            .iter()
            .any(|s| s.recoverable_until_utc.is_none())
    {
        "—".to_string()
    } else {
        all_summaries
            .iter()
            .filter_map(|s| s.recoverable_until_utc)
            .min()
            .map_or_else(
                || "—".to_string(),
                |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
            )
    };

    let days_remaining = match (forecast.estimated_days_remaining, locale) {
        (Some(d), Locale::En) => format!("~{d} days left"),
        (Some(d), Locale::De) => format!("~{d} Tage frei"),
        (None, Locale::En) => "calculating".to_string(),
        (None, Locale::De) => "wird berechnet".to_string(),
    };

    let last_restore_test = match last_test {
        Some(t) if t.passed && t.checkdb_passed => format!("OK ({}s)", t.duration_secs),
        Some(t) if !t.checkdb_passed && t.summary.contains("Archive verified") => {
            "ARCHIVE ONLY".to_string()
        }
        Some(_) => "FAILED".to_string(),
        None => "—".to_string(),
    };

    let databases: Vec<DbRowView> = all_summaries
        .into_iter()
        .map(|s| {
            let worm_badge_class = match s.worm_level {
                WormProtectionLevel::Verified | WormProtectionLevel::Configured => "badge-ok",
                WormProtectionLevel::SnapshotProtected => "badge-warn",
                WormProtectionLevel::Standard => "badge-err",
            }
            .to_string();
            let display_name = if name_counts
                .get(&s.database_name.to_ascii_lowercase())
                .copied()
                .unwrap_or(0)
                > 1
                && let Some(ref sid) = s.source_id
            {
                format!("{} ({sid})", s.database_name)
            } else {
                s.database_name.clone()
            };
            DbRowView {
                name_url: percent_encode_query_value(&s.database_name),
                name: display_name,
                latest_full: fmt_opt_time(s.latest_full_utc),
                latest_diff: fmt_opt_time(s.latest_diff_utc),
                latest_log: fmt_opt_time(s.latest_log_utc),
                recoverable_until: fmt_opt_time(s.recoverable_until_utc),
                worm_label: s.worm_level.label(locale).to_string(),
                worm_badge_class,
            }
        })
        .collect();

    let nas_assessment = cfg.storage.vendor_profile.assess(locale);
    let zero_db_warning = if !cfg.databases.iter().any(|d| d.enabled)
        && !cfg.jobs.iter().any(|j| j.enabled)
    {
        match locale {
            Locale::En => "WARNING: Zero enabled databases configured (and no enabled backup jobs) — no scheduled backups are running. Add a target under Settings or Backup Jobs.".to_string(),
            Locale::De => "WARNUNG: Keine aktivierten Datenbanken konfiguriert (und keine aktiven Backup-Jobs) — es laufen keine geplanten Backups. Ziel unter Einstellungen oder Backup-Jobs hinzufügen.".to_string(),
        }
    } else {
        String::new()
    };
    let now_utc = Utc::now();
    let full_action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let fmt_next = |act: ScheduledAction| {
        next_due_action_after(&cfg.schedule, cfg.mode, act, now_utc).map_or_else(
            || "none".to_string(),
            |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
        )
    };
    let next_runs_summary = match cfg.mode {
        OperatingMode::Test => format!(
            "Next runs — FULL(COPY_ONLY): {} | Restore test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::RestoreTest)
        ),
        OperatingMode::Production => format!(
            "Next runs — FULL: {} | DIFF: {} | LOG: {} | Restore test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::Diff),
            fmt_next(ScheduledAction::Log),
            fmt_next(ScheduledAction::RestoreTest)
        ),
    };

    let (
        kpi_recoverable,
        kpi_databases,
        kpi_storage,
        kpi_restore_test,
        heading_databases,
        empty_databases,
        heading_nas_guidance,
    ) = match locale {
        Locale::En => (
            "Recoverable Until",
            "Protected Databases",
            "NAS Quota Usage",
            "Last Restore Test",
            "Protected Databases",
            "No backups recorded yet. Run your first backup or reconstruct from NAS.",
            "Storage & WORM Guidance",
        ),
        Locale::De => (
            "Wiederherstellbar bis",
            "Geschützte Datenbanken",
            "NAS-Belegung",
            "Letzter Restore-Test",
            "Geschützte Datenbanken",
            "Noch keine Sicherungen erfasst. Erste Sicherung starten oder vom NAS rekonstruieren.",
            "Speicher- & WORM-Hinweis",
        ),
    };

    let tmpl = DashboardTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/".to_string(),
        page_title: "Overview".to_string(),
        kpi_recoverable: kpi_recoverable.to_string(),
        kpi_databases: kpi_databases.to_string(),
        kpi_storage: kpi_storage.to_string(),
        kpi_restore_test: kpi_restore_test.to_string(),
        latest_recoverable,
        storage_usage_pct: forecast.usage_percent,
        days_remaining,
        last_restore_test,
        heading_databases: heading_databases.to_string(),
        empty_databases: empty_databases.to_string(),
        heading_nas_guidance: heading_nas_guidance.to_string(),
        nas_guidance: nas_assessment.guidance,
        zero_db_warning,
        next_runs_summary,
        databases,
        host,
        connections: build_connection_views(&cfg),
        jobs: build_job_summary_views(&cfg, locale),
        csrf_token: state.csrf_token.clone(),
    };

    render_template(tmpl)
}

async fn restore_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let st = Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        render_restore_page(&st, &cfg, &params, locale, theme, String::new(), false)
    })
    .await
    .unwrap_or_else(|e| Html(format!("Restore render error: {e}")))
}

fn render_restore_page(
    state: &AppState,
    cfg: &DaemonConfig,
    params: &UiParams,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    let chrome = UiChrome::build(locale, theme, cfg.mode);

    // Gather all real databases from catalog + configured targets so users pick from a real dropdown.
    let summaries = state
        .catalog
        .lock()
        .map(|c| c.database_summaries().unwrap_or_default())
        .unwrap_or_default();

    let mut db_map: std::collections::BTreeMap<String, RestoreDbOption> =
        std::collections::BTreeMap::new();
    for s in summaries {
        db_map.insert(
            s.database_name.to_ascii_lowercase(),
            RestoreDbOption {
                name: s.database_name,
                engine: format!("{:?}", s.engine),
                backup_count: s.backup_count,
                recoverable_until: fmt_opt_time(s.recoverable_until_utc),
                selected: false,
            },
        );
    }
    for d in &cfg.databases {
        db_map
            .entry(d.name.to_ascii_lowercase())
            .or_insert_with(|| RestoreDbOption {
                name: d.name.clone(),
                engine: format!("{:?}", d.engine),
                backup_count: 0,
                recoverable_until: "—".to_string(),
                selected: false,
            });
    }

    let mut selected_db = params.db.clone().unwrap_or_default().trim().to_string();
    // Auto-select the first database with real backups when visiting /restore without ?db=...
    if selected_db.is_empty() {
        if let Some(first_with_backups) = db_map.values().find(|d| d.backup_count > 0) {
            selected_db = first_with_backups.name.clone();
        } else if let Some(first_any) = db_map.values().next() {
            selected_db = first_any.name.clone();
        }
    }
    let available_databases: Vec<RestoreDbOption> = db_map
        .into_values()
        .map(|mut opt| {
            opt.selected = opt.name.eq_ignore_ascii_case(&selected_db);
            opt
        })
        .collect();

    let stop_at = params.stop_at.clone().unwrap_or_default();

    let mut plan_error = String::new();
    let mut plan_steps = Vec::new();
    let mut covered_until = String::new();
    let mut sql_preview = String::new();
    let mut recovery_points = Vec::new();
    let mut timeline_points = Vec::new();
    let mut earliest_utc = String::new();
    let mut latest_utc = String::new();
    let mut is_postgres = false;
    let mut has_backups = false;

    if !selected_db.is_empty() {
        let rows = state
            .catalog
            .lock()
            .map(|c| {
                c.list_all_active_for_database(&selected_db)
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        has_backups = !rows.is_empty();
        is_postgres = rows
            .first()
            .is_some_and(|r| r.manifest.engine == DatabaseEngine::PostgreSql);

        // Build real available recovery points (chronological for timeline, reverse-chronological for dropdown).
        let mut sorted_rows = rows.clone();
        sorted_rows.sort_by_key(|r| r.manifest.created_at_utc);
        if let (Some(first), Some(last)) = (sorted_rows.first(), sorted_rows.last()) {
            let first_ts = first.manifest.created_at_utc;
            let last_ts = last.manifest.created_at_utc;
            earliest_utc = first_ts.format("%Y-%m-%d %H:%M:%S UTC").to_string();
            latest_utc = last_ts.format("%Y-%m-%d %H:%M:%S UTC").to_string();
        }
        let parsed_stop_for_match = if stop_at.trim().is_empty() {
            None
        } else {
            DateTime::parse_from_rfc3339(stop_at.trim())
                .ok()
                .map(|d| d.with_timezone(&Utc))
        };
        let make_point = |r: &db2worm_catalog::CatalogBackupRow| -> RecoveryPointOption {
            let ts = r.manifest.created_at_utc;
            // Use `Z` UTC suffix (never `+00:00`) so URL query strings stay unambiguous (#97).
            let rfc = ts.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
            let kind = r.manifest.backup_kind.as_str().to_string();
            let kind_class = match r.manifest.backup_kind {
                BackupKind::Full => "pt-full",
                BackupKind::Diff => "pt-diff",
                BackupKind::Log => "pt-log",
            }
            .to_string();
            let copy_tag = if r.manifest.is_copy_only {
                " (COPY_ONLY)"
            } else {
                ""
            };
            let is_selected = (!stop_at.trim().is_empty() && stop_at.trim() == rfc)
                || parsed_stop_for_match.is_some_and(|p| p == ts);
            RecoveryPointOption {
                display_label: format!("[{kind}{copy_tag}] {} UTC", ts.format("%Y-%m-%d %H:%M:%S")),
                short_time: ts.format("%m-%d %H:%M").to_string(),
                selected: is_selected,
                timestamp_url_encoded: percent_encode_query_value(&rfc),
                timestamp_rfc3339: rfc,
                kind,
                kind_class,
            }
        };
        let total_pts = sorted_rows.len();
        let timeline_start = total_pts.saturating_sub(36);
        timeline_points = sorted_rows[timeline_start..]
            .iter()
            .map(make_point)
            .collect();
        recovery_points = sorted_rows.iter().rev().take(200).map(make_point).collect();

        let parsed_stop: Result<Option<DateTime<Utc>>, String> = if stop_at.trim().is_empty() {
            Ok(None)
        } else {
            DateTime::parse_from_rfc3339(stop_at.trim())
                .map(|d| Some(d.with_timezone(&Utc)))
                .map_err(|e| format!("Invalid RFC3339 UTC timestamp: {e}"))
        };

        match parsed_stop {
            Err(err) => plan_error = err,
            Ok(target_utc) => {
                if is_postgres {
                    let manifests: Vec<_> = rows.iter().map(|r| r.manifest.clone()).collect();
                    match select_latest_postgres_manifest(&manifests, target_utc) {
                        Ok(manifest) => {
                            covered_until = manifest.created_at_utc.to_rfc3339();
                            plan_steps.push(PlanStepView {
                                kind: manifest.backup_kind.as_str().to_string(),
                                finished_utc: manifest
                                    .created_at_utc
                                    .format("%Y-%m-%d %H:%M:%S")
                                    .to_string(),
                                archive: manifest.archive_file_name.clone(),
                            });
                            let test_db = format!("{}_RestoreTest", manifest.database_name);
                            let safe_db = sanitize_identifier(&manifest.database_name);
                            let globals = format!("{safe_db}_globals.sql");
                            let has_globals = matches!(
                                manifest.pg_globals_status,
                                Some(
                                    PgGlobalsStatus::Included
                                        | PgGlobalsStatus::IncludedNoRolePasswords
                                )
                            );
                            sql_preview = generate_postgres_restore_script(
                                &test_db,
                                false,
                                &manifest.original_file_name,
                                has_globals.then_some(globals.as_str()),
                            )
                            .unwrap_or_else(|e| format!("# error: {e}"));
                        }
                        Err(err) => plan_error = err.to_string(),
                    }
                } else {
                    // Use the single shared MS SQL chain planner & script renderer (native extracted paths,
                    // local-TZ STOPAT, WITH MOVE, and db2worm-restore prepare instructions — never `.7z` paths, #21)!
                    let manifests: Vec<_> = rows.iter().map(|r| r.manifest.clone()).collect();
                    match build_mssql_plan_from_manifests(&manifests, target_utc) {
                        Ok(plan) => {
                            covered_until = plan.covered_until_utc.to_rfc3339();
                            let test_db = format!("{}_RestoreTest", plan.database_name);
                            let mut native_steps = Vec::with_capacity(plan.steps.len());
                            for (idx, step) in plan.steps.iter().enumerate() {
                                plan_steps.push(PlanStepView {
                                    kind: step.backup_kind.as_str().to_string(),
                                    finished_utc: step
                                        .backup_finish_utc
                                        .format("%Y-%m-%d %H:%M:%S")
                                        .to_string(),
                                    archive: step.file_path.clone(),
                                });
                                let matched = manifests
                                    .iter()
                                    .find(|m| m.archive_file_name == step.file_path);
                                let native_path = if let Some(m) = matched {
                                    format!(
                                        r"C:\DB2WORM-Restore\step_{idx:03}_{}\{}",
                                        m.backup_id, m.original_file_name
                                    )
                                } else {
                                    format!(r"C:\DB2WORM-Restore\step_{idx:03}\{}", step.file_path)
                                };
                                native_steps.push((step.backup_kind, native_path));
                            }
                            let first_full = plan.steps.first();
                            let rendered = generate_mssql_restore_script_with_options(
                                &test_db,
                                &native_steps,
                                &MsSqlRestoreScriptOptions {
                                    allow_overwrite: false,
                                    stop_at_utc: target_utc,
                                    server_utc_offset_minutes: first_full
                                        .and_then(|s| s.server_utc_offset_minutes),
                                    logical_files: first_full
                                        .map(|s| s.logical_files.as_slice())
                                        .unwrap_or(&[]),
                                    relocate_data_dir: None,
                                    ..Default::default()
                                },
                            )
                            .unwrap_or_else(|e| format!("-- error: {e}"));
                            sql_preview = format!(
                                "-- Step 1: Extract & verify native files using:\n--   db2worm-restore prepare --database \"{}\" --output-dir C:\\DB2WORM-Restore{}\n\n{rendered}",
                                plan.database_name,
                                target_utc
                                    .map(|t| format!(" --stop-at {}", t.to_rfc3339()))
                                    .unwrap_or_default()
                            );
                        }
                        Err(err) => plan_error = err.to_string(),
                    }
                }
            }
        }
    }

    let (heading_restore, btn_calculate, heading_chain) = match locale {
        Locale::En => (
            "Point-in-Time Restore Assistant",
            "Calculate Chain",
            "Verified Chain",
        ),
        Locale::De => (
            "Zeitpunkt-Wiederherstellung",
            "Kette berechnen",
            "Geprüfte Kette",
        ),
    };

    let has_custom_stop_at =
        !stop_at.trim().is_empty() && !recovery_points.iter().any(|pt| pt.selected);
    let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();

    render_template(RestoreTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/restore".to_string(),
        page_title: if locale == Locale::De {
            "Wiederherstellung"
        } else {
            "Restore"
        }
        .to_string(),
        heading_restore: heading_restore.to_string(),
        btn_calculate: btn_calculate.to_string(),
        heading_chain: heading_chain.to_string(),
        selected_db_url: percent_encode_query_value(&selected_db),
        stop_at,
        has_custom_stop_at,
        default_worm_subdir: cfg.storage.subdir.clone(),
        covered_until,
        plan_error,
        plan_steps,
        sql_preview,
        available_databases,
        recovery_points,
        timeline_points,
        earliest_utc,
        latest_utc,
        is_postgres,
        has_backups,
        restore_tasks: build_restore_task_views(cfg, locale),
        connections: build_connection_views_with_vault(cfg, &vault_snap),
        jobs: cfg
            .jobs
            .iter()
            .map(|j| JobOptionView {
                id: j.id.clone(),
                name: j.name.clone(),
            })
            .collect(),
        csrf_token: state.csrf_token.clone(),
        status_message,
        status_is_error,
    })
}

async fn render_restore_page_async(
    state: Arc<AppState>,
    cfg: DaemonConfig,
    params: UiParams,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    tokio::task::spawn_blocking(move || {
        render_restore_page(
            &state,
            &cfg,
            &params,
            locale,
            theme,
            status_message,
            status_is_error,
        )
    })
    .await
    .unwrap_or_else(|e| Html(format!("Restore render error: {e}")))
}

async fn render_settings_page_async(
    cfg: DaemonConfig,
    config_path: PathBuf,
    csrf_token: String,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    tokio::task::spawn_blocking(move || {
        render_settings_page(
            &cfg,
            &config_path,
            &csrf_token,
            locale,
            theme,
            status_message,
            status_is_error,
        )
    })
    .await
    .unwrap_or_else(|e| Html(format!("Settings render error: {e}")))
}

async fn history_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let chrome = UiChrome::build(locale, theme, cfg.mode);
    let search_query = params.q.clone().unwrap_or_default();

    let st_bg = Arc::clone(&state);
    let q_bg = params.q.clone();
    let raw_events = tokio::task::spawn_blocking(move || {
        st_bg
            .catalog
            .lock()
            .map(|c| {
                c.list_audit_events(q_bg.as_deref(), 200)
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();

    let events: Vec<EventRowView> = raw_events
        .into_iter()
        .map(|ev| {
            let outcome = format!("{:?}", ev.outcome);
            let outcome_badge_class = match outcome.to_ascii_lowercase().as_str() {
                "success" => "badge-ok",
                "failure" | "failed" | "error" => "badge-err",
                _ => "badge-warn",
            }
            .to_string();
            EventRowView {
                time_utc: ev.timestamp_utc.format("%Y-%m-%d %H:%M:%S").to_string(),
                operation_id: ev.operation_id.to_string(),
                action: ev.action,
                outcome,
                outcome_badge_class,
                detail: ev.detail,
            }
        })
        .collect();

    let (heading_history, btn_search, empty_events) = match locale {
        Locale::En => (
            "Audit & Backup History",
            "Filter",
            "No audit events recorded yet.",
        ),
        Locale::De => (
            "Verlauf & Ereignisse",
            "Filtern",
            "Noch keine Ereignisse protokolliert.",
        ),
    };

    render_template(HistoryTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/history".to_string(),
        page_title: if locale == Locale::De {
            "Verlauf"
        } else {
            "History"
        }
        .to_string(),
        heading_history: heading_history.to_string(),
        btn_search: btn_search.to_string(),
        search_query,
        empty_events: empty_events.to_string(),
        events,
    })
}

async fn settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    render_settings_page_async(
        cfg,
        state.config_path.clone(),
        state.csrf_token.clone(),
        locale,
        theme,
        String::new(),
        false,
    )
    .await
}

async fn save_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<SettingsForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate.locale = Locale::parse_or_default(&form.locale);
    candidate.theme = Theme::parse_or_default(&form.theme);
    if let Some(ch) = form.update_channel.as_deref() {
        candidate.updates.channel = UpdateChannel::parse_or_default(ch);
    }
    candidate.mode = if form.mode.eq_ignore_ascii_case("production") {
        OperatingMode::Production
    } else {
        OperatingMode::Test
    };

    // Never allow bypassing the guided 3-step cutover from Test directly to Production (#7)!
    if current.mode == OperatingMode::Test && candidate.mode == OperatingMode::Production {
        let msg = format!(
            "Rejected: Direct switch from Test to Production is blocked. Use the Guided Cutover workflow below so a verified regular FULL and first LOG succeed first (op={op_id})."
        );
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "settings.save",
            "E_CUTOVER_REQUIRED",
            msg.clone(),
        ));
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            msg,
            true,
        )
        .into_response();
    }

    let parsed_numbers: Result<(), String> = (|| {
        candidate.storage.quota_gb = parse_required_u64(&form.quota_gb, "quota_gb")?;
        candidate.storage.retention_days =
            parse_required_u32(&form.retention_days, "retention_days")?;
        candidate.storage.worm_lock_days =
            parse_required_u32(&form.worm_lock_days, "worm_lock_days")?;
        candidate.schedule.full_hour_utc =
            parse_required_u32(&form.full_hour_utc, "full_hour_utc")?;
        candidate.schedule.full_minute_utc =
            parse_required_u32(&form.full_minute_utc, "full_minute_utc")?;
        if let Some(v) =
            parse_optional_u32(form.diff_start_hour_utc.as_deref(), "diff_start_hour_utc")?
        {
            candidate.schedule.diff_start_hour_utc = v;
        }
        if let Some(v) = parse_optional_u32(form.diff_end_hour_utc.as_deref(), "diff_end_hour_utc")?
        {
            candidate.schedule.diff_end_hour_utc = v;
        }
        if let Some(v) =
            parse_optional_u32(form.diff_interval_hours.as_deref(), "diff_interval_hours")?
        {
            candidate.schedule.diff_interval_hours = v;
        }
        if let Some(v) = parse_optional_u32(form.diff_minute_utc.as_deref(), "diff_minute_utc")? {
            candidate.schedule.diff_minute_utc = v;
        }
        candidate.schedule.log_interval_minutes =
            parse_required_u32(&form.log_interval_minutes, "log_interval_minutes")?;
        if let Some(v) = parse_optional_u32(form.log_offset_minute.as_deref(), "log_offset_minute")?
        {
            candidate.schedule.log_offset_minute = v;
        }
        if let Some(v) =
            parse_optional_u32(form.restore_test_weekday.as_deref(), "restore_test_weekday")?
        {
            candidate.schedule.restore_test_weekday = v;
        }
        if let Some(v) = parse_optional_u32(
            form.restore_test_hour_utc.as_deref(),
            "restore_test_hour_utc",
        )? {
            candidate.schedule.restore_test_hour_utc = v;
        }
        if let Some(v) = parse_optional_u32(
            form.restore_test_minute_utc.as_deref(),
            "restore_test_minute_utc",
        )? {
            candidate.schedule.restore_test_minute_utc = v;
        }
        Ok(())
    })();
    if let Err(err) = parsed_numbers {
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!("Rejected: {err} (op={op_id})"),
            true,
        )
        .into_response();
    }
    candidate.recovery_key_confirmed = form
        .recovery_key_confirmed
        .as_deref()
        .is_some_and(|v| v == "true" || v == "on" || v == "1");

    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(net) = form.network_profile.as_deref() {
        candidate.network_profile = if net.eq_ignore_ascii_case("offline_lan") {
            NetworkProfile::OfflineLan
        } else {
            NetworkProfile::TailscaleStrict
        };
    }
    if form.tailscale_target_ip.is_some() {
        candidate.tailscale_target_ip = clean_opt(form.tailscale_target_ip);
    }
    if let Some(vp) = form.vendor_profile.as_deref() {
        candidate.storage.vendor_profile = parse_vendor_profile(vp);
    }
    if form.smb_unc.is_some() {
        candidate.storage.smb_unc = clean_opt(form.smb_unc);
    }
    if form.smb_username.is_some() {
        candidate.storage.smb_username = clean_opt(form.smb_username);
    }
    if form.local_path.is_some() {
        candidate.storage.local_path = clean_opt(form.local_path).map(PathBuf::from);
    }
    if form.s3_endpoint.is_some() {
        candidate.storage.s3_endpoint = clean_opt(form.s3_endpoint);
    }
    if form.s3_region.is_some() {
        candidate.storage.s3_region = clean_opt(form.s3_region);
    }
    if form.s3_bucket.is_some() {
        candidate.storage.s3_bucket = clean_opt(form.s3_bucket);
    }
    if let Some(st) = form.storage_type.as_deref().map(str::trim) {
        match st.to_ascii_lowercase().as_str() {
            "smb" => {
                candidate.storage.local_path = None;
                candidate.storage.s3_endpoint = None;
                candidate.storage.s3_region = None;
                candidate.storage.s3_bucket = None;
            }
            "s3" => {
                candidate.storage.local_path = None;
                candidate.storage.smb_unc = None;
                candidate.storage.smb_username = None;
            }
            "local" => {
                candidate.storage.smb_unc = None;
                candidate.storage.smb_username = None;
                candidate.storage.s3_endpoint = None;
                candidate.storage.s3_region = None;
                candidate.storage.s3_bucket = None;
            }
            _ => {}
        }
    }
    if let Some(sub) = clean_opt(form.subdir) {
        candidate.storage.subdir = sub;
    }
    // Preserve multi-webhook configurations (#32): full multiline list overrides explicitly,
    // while legacy single `webhook_url` updates only index 0 without truncating entries 2..N.
    if let Some(raw_list) = form.webhook_urls {
        candidate.notify.webhook_urls = raw_list
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    } else if form.webhook_url.is_some() {
        let mut updated = Vec::new();
        if let Some(first) = clean_opt(form.webhook_url) {
            updated.push(first);
        }
        if candidate.notify.webhook_urls.len() > 1 {
            updated.extend(candidate.notify.webhook_urls.iter().skip(1).cloned());
        }
        candidate.notify.webhook_urls = updated;
    }
    if form.dead_man_switch_url.is_some() {
        candidate.notify.dead_man_switch_url = clean_opt(form.dead_man_switch_url);
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "settings.save",
                    format!(
                        "Updated settings (mode={:?}, lang={}, theme={})",
                        candidate.mode,
                        candidate.locale.code(),
                        candidate.theme.as_str()
                    ),
                ));
            }
            let msg = match candidate.locale {
                Locale::En => format!("Settings saved successfully (op={op_id})."),
                Locale::De => format!("Einstellungen gespeichert (op={op_id})."),
            };
            let mut resp = render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                candidate.locale,
                candidate.theme,
                msg,
                false,
            )
            .into_response();
            append_ui_pref_cookies(&mut resp, Some(candidate.locale), Some(candidate.theme));
            resp
        }
        Err(err) => {
            let current = state.config_snapshot();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "settings.save",
                    "E_SETTINGS_VALIDATION",
                    err.to_string(),
                ));
            }
            let msg = format!("Rejected: {err} (op={op_id})");
            render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                msg,
                true,
            )
            .into_response()
        }
    }
}

async fn save_update_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    if let Some(ch) = extract_urlencoded_field(&body, "update_channel") {
        candidate.updates.channel = UpdateChannel::parse_or_default(&ch);
    }
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.channel_saved",
                    format!(
                        "Updated release channel to '{}'",
                        candidate.updates.channel.as_str()
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!(
                    "Update-Kanal gespeichert: {} (op={op_id}).",
                    if candidate.updates.channel == UpdateChannel::Prerelease {
                        "Release Candidate"
                    } else {
                        "Stable"
                    }
                ),
                Locale::En => format!(
                    "Update channel saved: {} (op={op_id}).",
                    if candidate.updates.channel == UpdateChannel::Prerelease {
                        "Release Candidate"
                    } else {
                        "Stable"
                    }
                ),
            };
            render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                msg,
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!("Failed to save update channel: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn save_secret_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SecretSaveRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let data_dir = cfg.data_dir.clone();
    let req_key = req.key.clone();
    let req_val = req.value;
    let res = tokio::task::spawn_blocking(move || {
        let save_res = save_secret(&data_dir, &req_key, &req_val);
        let vault = SecretVault::load(&data_dir).unwrap_or_default();
        let keys = vault.keys();
        match save_res {
            Ok(clean_key) => {
                let src = vault.source_for(&clean_key);
                Ok((clean_key, src, keys))
            }
            Err(err) => Err((err.to_string(), keys)),
        }
    })
    .await;

    match res {
        Ok(Ok((clean_key, src, keys))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "secrets.save",
                    format!("Encrypted secret '{clean_key}' saved in local vault"),
                ));
            }
            let summary = match ui_locale {
                Locale::De => format!(
                    "Passwort '{clean_key}' sicher AES-256-GCM verschlüsselt im Tresor gespeichert."
                ),
                Locale::En => format!(
                    "Secret '{clean_key}' encrypted (AES-256-GCM) and saved in local vault."
                ),
            };
            Json(SecretActionResponse {
                ok: true,
                key: clean_key,
                source: src.as_str().to_string(),
                vault_keys: keys,
                summary,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Ok(Err((err_msg, keys))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "secrets.save",
                    "E_VAULT_SAVE",
                    err_msg.clone(),
                ));
            }
            Json(SecretActionResponse {
                ok: false,
                key: req.key,
                source: "missing".to_string(),
                vault_keys: keys,
                summary: err_msg,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(join_err) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: Vec::new(),
            summary: format!("Vault task failed: {join_err}"),
            operation_id: op_id.to_string(),
        })
        .into_response(),
    }
}

async fn delete_secret_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SecretDeleteRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let data_dir = cfg.data_dir.clone();
    let req_key = req.key.clone();
    let res = tokio::task::spawn_blocking(move || {
        let canonical = validate_secret_key(&req_key);
        let del_res = delete_secret(&data_dir, &req_key);
        let vault = SecretVault::load(&data_dir).unwrap_or_default();
        let keys = vault.keys();
        match (canonical, del_res) {
            (Ok(clean_key), Ok(removed)) => {
                let src = vault.source_for(&clean_key);
                Ok((clean_key, removed, src, keys))
            }
            (_, Err(err)) | (Err(err), _) => Err((err.to_string(), keys)),
        }
    })
    .await;

    match res {
        Ok(Ok((clean_key, removed, src, keys))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "secrets.delete",
                    format!("Removed secret '{clean_key}' from local vault (existed={removed})"),
                ));
            }
            let summary = match (ui_locale, removed) {
                (Locale::De, true) => {
                    format!("Geheimnis '{clean_key}' aus dem lokalen Tresor entfernt.")
                }
                (Locale::De, false) => {
                    format!("Geheimnis '{clean_key}' war im Tresor nicht vorhanden.")
                }
                (Locale::En, true) => format!("Removed secret '{clean_key}' from local vault."),
                (Locale::En, false) => format!("Secret '{clean_key}' was not present in vault."),
            };
            Json(SecretActionResponse {
                ok: true,
                key: clean_key,
                source: src.as_str().to_string(),
                vault_keys: keys,
                summary,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Ok(Err((err_msg, keys))) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: keys,
            summary: err_msg,
            operation_id: op_id.to_string(),
        })
        .into_response(),
        Err(join_err) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: Vec::new(),
            summary: format!("Vault task failed: {join_err}"),
            operation_id: op_id.to_string(),
        })
        .into_response(),
    }
}

async fn check_updates_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateCheckRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let ch_override = req.channel.as_deref().map(UpdateChannel::parse_or_default);
    let platform = detect_platform_install_mode(&state.config_path);
    match check_for_updates(
        &cfg.updates,
        env!("CARGO_PKG_VERSION"),
        ch_override,
        platform,
    )
    .await
    {
        Ok(res) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.check",
                    format!("Checked {} channel: {}", res.channel.as_str(), res.summary),
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "result": res,
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "updates.check",
                    "E_UPDATE_CHECK",
                    err.to_string(),
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
    }
}

async fn apply_update_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateApplyRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    // Serialize manual updates against both concurrent apply requests and active backup jobs
    // (eliminates TOCTOU race where a scheduled backup starts mid-update, #117, #126).
    let Ok(_update_guard) = state.update_lock.try_lock() else {
        return Json(serde_json::json!({
            "ok": false,
            "error": "Another software update apply operation is already in progress.",
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    };
    let exec_lock = state.coordinator.execution_lock();
    let Ok(_exec_guard) = exec_lock.try_lock_owned() else {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!(
                "Cannot apply update while {} backup/restore job(s) are running",
                state.coordinator.running_jobs_count().max(1)
            ),
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    };
    let running = state.coordinator.running_jobs_count();
    if running > 0 {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!("Cannot apply update while {running} backup/restore job(s) are running"),
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    }
    let cfg = state.config_snapshot();
    let ch_override = req.channel.as_deref().map(UpdateChannel::parse_or_default);
    match apply_verified_update(
        &cfg,
        &state.config_path,
        ch_override,
        req.expected_tag.as_deref(),
        running,
    )
    .await
    {
        Ok(res) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.apply",
                    format!(
                        "Verified update {} ({}, sha256={}..., launched={})",
                        res.tag,
                        res.asset_name,
                        &res.sha256[..12.min(res.sha256.len())],
                        res.installer_launched
                    ),
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "result": res,
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "updates.apply",
                    "E_UPDATE_APPLY",
                    err.to_string(),
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
    }
}

async fn add_database_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<AddDatabaseForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let engine = if form.engine.eq_ignore_ascii_case("postgresql")
        || form.engine.eq_ignore_ascii_case("postgres")
    {
        DatabaseEngine::PostgreSql
    } else {
        DatabaseEngine::MsSql
    };
    let port = match form
        .port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return render_settings_page_async(
                    current,
                    state.config_path.clone(),
                    state.csrf_token.clone(),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected database target: invalid port '{raw}' (1..=65535, op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let name_trimmed = form.name.trim().to_string();
    let host_trimmed = form.host.trim().to_string();
    let inst_clean = clean_opt(form.instance_name);
    // Align lookup/replacement by unique database name matching DaemonConfig::validate() (#126).
    let prev = current
        .databases
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(&name_trimmed));
    let mut password_env = clean_opt(form.password_env);
    let vault_pw_raw = form.vault_password.filter(|s| !s.trim().is_empty());
    let windows_auth = engine == DatabaseEngine::MsSql
        && form
            .windows_auth
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    if !windows_auth && vault_pw_raw.is_some() && password_env.is_none() {
        password_env = Some(derive_db_secret_key(&name_trimmed));
    }
    let target = DatabaseTargetConfig {
        name: name_trimmed,
        engine,
        host: host_trimmed,
        port,
        instance_name: inst_clean,
        username: clean_opt(form.username),
        password_env: password_env.clone(),
        windows_auth,
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && form
                .trust_server_certificate
                .as_deref()
                .is_some_and(|v| v == "true" || v == "on" || v == "1"),
        ca_cert_path: prev.and_then(|p| p.ca_cert_path.clone()),
        sql_server_staging_dir: prev.and_then(|p| p.sql_server_staging_dir.clone()),
        msdb_cleanup_retention_days: prev.and_then(|p| p.msdb_cleanup_retention_days),
        require_pg_globals: prev.is_some_and(|p| p.require_pg_globals),
        sql_compress: prev.is_some_and(|p| p.sql_compress),
        enabled: prev.is_none_or(|p| p.enabled),
    };

    let mut candidate = current.clone();
    candidate
        .databases
        .retain(|d| !d.name.eq_ignore_ascii_case(&target.name));
    candidate.databases.push(target.clone());

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            let mut vault_err: Option<String> = None;
            if !windows_auth
                && let (Some(key), Some(raw_pw)) = (password_env.clone(), vault_pw_raw.clone())
            {
                let dd = candidate.data_dir.clone();
                match tokio::task::spawn_blocking(move || save_secret(&dd, &key, &raw_pw)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => vault_err = Some(e.to_string()),
                    Err(e) => vault_err = Some(e.to_string()),
                }
            }
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.add",
                    format!("Configured {:?} database '{}'", target.engine, target.name),
                ));
            }
            let (msg, is_err) = if let Some(ve) = vault_err {
                (
                    format!(
                        "Saved database target '{}', but storing password in Secret Vault failed: {ve} (op={op_id})",
                        target.name
                    ),
                    true,
                )
            } else {
                (
                    format!("Saved database target '{}' (op={op_id}).", target.name),
                    false,
                )
            };
            render_settings_page_async(
                candidate,
                state.config_path.clone(),
                state.csrf_token.clone(),
                ui_locale,
                ui_theme,
                msg,
                is_err,
            )
            .await
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.add",
                    "E_DB_CONFIG",
                    err.to_string(),
                ));
            }
            render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("Rejected database target: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

async fn bulk_add_databases_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let raw_names = extract_all_urlencoded_fields(&body, "names");
    let mut seen = BTreeSet::new();
    let names: Vec<String> = raw_names
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.to_ascii_lowercase()))
        .collect();

    if names.is_empty() {
        let msg = match ui_locale {
            Locale::En => format!("No databases selected (op={op_id})."),
            Locale::De => format!("Keine Datenbanken ausgewählt (op={op_id})."),
        };
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            msg,
            true,
        )
        .into_response();
    }

    let engine_raw = extract_urlencoded_field(&body, "engine").unwrap_or_default();
    let engine = if engine_raw.eq_ignore_ascii_case("postgresql")
        || engine_raw.eq_ignore_ascii_case("postgres")
    {
        DatabaseEngine::PostgreSql
    } else {
        DatabaseEngine::MsSql
    };
    let host = extract_urlencoded_field(&body, "host")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = extract_urlencoded_field(&body, "port")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u16>().ok());
    let clean = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let instance_name = clean("instance_name");
    let username = clean("username");
    let password_env = clean("password_env");
    let flag = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let windows_auth = engine == DatabaseEngine::MsSql && flag("windows_auth");
    let trust_server_certificate =
        engine == DatabaseEngine::MsSql && flag("trust_server_certificate");

    let mut candidate = current.clone();
    for db_name in &names {
        let prev = current
            .databases
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(db_name));
        let target = DatabaseTargetConfig {
            name: db_name.clone(),
            engine,
            host: host.clone(),
            port,
            instance_name: instance_name.clone(),
            username: username.clone(),
            password_env: password_env.clone(),
            windows_auth,
            trust_server_certificate,
            ca_cert_path: prev.and_then(|p| p.ca_cert_path.clone()),
            sql_server_staging_dir: prev.and_then(|p| p.sql_server_staging_dir.clone()),
            msdb_cleanup_retention_days: prev.and_then(|p| p.msdb_cleanup_retention_days),
            require_pg_globals: prev.is_some_and(|p| p.require_pg_globals),
            sql_compress: prev.is_some_and(|p| p.sql_compress),
            enabled: prev.is_none_or(|p| p.enabled),
        };
        candidate
            .databases
            .retain(|d| !d.name.eq_ignore_ascii_case(&target.name));
        candidate.databases.push(target);
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.bulk_add",
                    format!(
                        "Configured {} {:?} database(s): {}",
                        names.len(),
                        engine,
                        names.join(", ")
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::En => format!(
                    "Saved {} database target(s): {} (op={op_id}).",
                    names.len(),
                    names.join(", ")
                ),
                Locale::De => format!(
                    "{} Datenbankziel(e) gespeichert: {} (op={op_id}).",
                    names.len(),
                    names.join(", ")
                ),
            };
            render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                msg,
                false,
            )
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.bulk_add",
                    "E_DB_CONFIG",
                    err.to_string(),
                ));
            }
            render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("Rejected database selection: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

fn derive_db_secret_key(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_end_matches('_');
    if trimmed.is_empty() {
        "DB2WORM_DB_PASSWORD".to_string()
    } else {
        format!("DB2WORM_DB_{trimmed}_PASSWORD")
    }
}

fn redact_secret(text: &str, secret: Option<&SecretString>) -> String {
    match secret {
        Some(s) if !s.is_empty() => text.replace(s.expose(), "[REDACTED]"),
        _ => text.to_string(),
    }
}

async fn test_storage_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<StorageTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let started = Instant::now();
    let saved_cfg = state.config_snapshot();
    let mut test_cfg = saved_cfg.clone();
    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    if let Some(net) = req.network_profile.as_deref() {
        test_cfg.network_profile = if net.eq_ignore_ascii_case("offline_lan") {
            NetworkProfile::OfflineLan
        } else {
            NetworkProfile::TailscaleStrict
        };
    }
    if req.tailscale_target_ip.is_some() {
        test_cfg.tailscale_target_ip = clean_opt(req.tailscale_target_ip);
    }
    if let Some(vp) = req.vendor_profile.as_deref() {
        test_cfg.storage.vendor_profile = parse_vendor_profile(vp);
    }
    if req.smb_unc.is_some() {
        test_cfg.storage.smb_unc = clean_opt(req.smb_unc);
    }
    if req.smb_username.is_some() {
        test_cfg.storage.smb_username = clean_opt(req.smb_username);
    }
    if req.local_path.is_some() {
        test_cfg.storage.local_path = clean_opt(req.local_path).map(PathBuf::from);
    }
    if req.s3_endpoint.is_some() {
        test_cfg.storage.s3_endpoint = clean_opt(req.s3_endpoint);
    }
    if req.s3_region.is_some() {
        test_cfg.storage.s3_region = clean_opt(req.s3_region);
    }
    if req.s3_bucket.is_some() {
        test_cfg.storage.s3_bucket = clean_opt(req.s3_bucket);
    }
    if let Some(sub) = clean_opt(req.subdir) {
        test_cfg.storage.subdir = sub;
    }
    if let Some(st) = req.storage_type.as_deref().map(str::trim) {
        match st.to_ascii_lowercase().as_str() {
            "smb" => {
                test_cfg.storage.local_path = None;
                test_cfg.storage.s3_endpoint = None;
            }
            "s3" => {
                test_cfg.storage.local_path = None;
                test_cfg.storage.smb_unc = None;
            }
            "local" => {
                test_cfg.storage.smb_unc = None;
                test_cfg.storage.s3_endpoint = None;
            }
            _ => {}
        }
    }

    let same_smb_target = test_cfg
        .storage
        .smb_unc
        .as_deref()
        .map(str::trim)
        .zip(saved_cfg.storage.smb_unc.as_deref().map(str::trim))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let same_s3_target = test_cfg
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .zip(saved_cfg.storage.s3_endpoint.as_deref().map(str::trim))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && test_cfg
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.s3_bucket.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a == b);

    let smb_pw_once = req
        .smb_password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    let smb_pw = smb_pw_once.clone().or_else(|| {
        if same_smb_target {
            resolve_secret(&saved_cfg.data_dir, "DB2WORM_SMB_PASSWORD")
        } else {
            None
        }
    });

    let outcome: Result<(String, Vec<String>), String> = async {
        // Prevent sending stored daemon env credentials to arbitrary unsaved hosts (#92).
        if test_cfg.storage.local_path.is_none()
            && test_cfg.storage.s3_endpoint.is_some()
            && !same_s3_target
        {
            return Err(
                "S3 endpoint/bucket differs from saved configuration; save settings first before testing with daemon S3 env credentials (#92)."
                    .to_string(),
            );
        }
        if test_cfg.storage.local_path.is_none()
            && test_cfg.storage.s3_endpoint.is_none()
            && test_cfg.storage.smb_unc.is_some()
            && !same_smb_target
            && smb_pw_once.is_none()
        {
            return Err(
                "SMB target differs from saved configuration; enter a one-time SMB password or save settings first so DB2WORM_SMB_PASSWORD is never sent to an unsaved host (#92)."
                    .to_string(),
            );
        }

        let preflight = check_network_gate(&test_cfg)
            .await
            .map_err(|e| e.to_string())?;
        let clean_base =
            normalize_rel_path(&test_cfg.storage.subdir).map_err(|e| e.to_string())?;

        // Read-only local path check (never create arbitrary directories on unsaved paths, #92).
        let entry_count = if let Some(local_root) = &test_cfg.storage.local_path {
            let root_meta = tokio::fs::metadata(local_root).await.map_err(|e| {
                format!(
                    "Local storage path '{}' is not accessible: {e}",
                    local_root.display()
                )
            })?;
            if !root_meta.is_dir() {
                return Err(format!(
                    "Local storage path '{}' is not a directory.",
                    local_root.display()
                ));
            }
            let sub_path = if clean_base.is_empty() {
                local_root.clone()
            } else {
                local_root.join(&clean_base)
            };
            let mut count = 0usize;
            if let Ok(mut rd) = tokio::fs::read_dir(&sub_path).await {
                while let Ok(Some(_)) = rd.next_entry().await {
                    count += 1;
                }
            }
            count
        } else {
            let backend = open_configured_storage(&test_cfg, smb_pw.as_ref())
                .await
                .map_err(|e| e.to_string())?;
            let list_res = match backend.list_dir(&clean_base).await {
                Ok(entries) => Ok(entries.len()),
                Err(_) => backend
                    .ensure_dir(&clean_base)
                    .await
                    .map(|()| 0)
                    .map_err(|e| e.to_string()),
            };
            let _ = backend.close().await;
            list_res?
        };
        let target_label = if let Some(p) = &test_cfg.storage.local_path {
            p.display().to_string()
        } else if let Some(ep) = &test_cfg.storage.s3_endpoint {
            format!(
                "{ep}/{}",
                test_cfg.storage.s3_bucket.as_deref().unwrap_or("")
            )
        } else {
            test_cfg
                .storage
                .smb_unc
                .clone()
                .unwrap_or_else(|| "storage".to_string())
        };
        let (ui_locale, _) = resolve_ui_prefs(&test_cfg, &headers, None);
        let summary = match ui_locale {
            Locale::En => format!(
                "Connection verified: {target_label} / {} ({entry_count} item(s) visible, network gate OK).",
                clean_base
            ),
            Locale::De => format!(
                "Verbindung erfolgreich: {target_label} / {} ({entry_count} Einträge sichtbar, Netzwerk-Gate OK).",
                clean_base
            ),
        };
        Ok((summary, preflight.warnings))
    }
    .await;

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match outcome {
        Ok((summary, warnings)) => {
            let safe_summary = redact_secret(&summary, smb_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "storage.connection_test",
                    safe_summary.clone(),
                ));
            }
            Json(StorageTestResponse {
                ok: true,
                summary: safe_summary,
                warnings,
                elapsed_ms,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_secret(&raw_err, smb_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.connection_test",
                    "E_STORAGE_CONN",
                    safe_err.clone(),
                ));
            }
            Json(StorageTestResponse {
                ok: false,
                summary: safe_err,
                warnings: Vec::new(),
                elapsed_ms,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

async fn test_smtp_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SmtpTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let clean = |opt: &Option<String>| {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let host = match clean(&req.host) {
        Some(h) => h,
        None => {
            return Json(SmtpTestResponse {
                ok: false,
                summary: "SMTP host is required.".to_string(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let port = match clean(&req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => {
                return Json(SmtpTestResponse {
                    ok: false,
                    summary: format!("Invalid SMTP port '{raw}'."),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        },
        None => 587,
    };
    let from = clean(&req.from).unwrap_or_default();
    let to: Vec<String> = clean(&req.to)
        .map(|raw| {
            raw.split([',', ';', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if from.is_empty() || to.is_empty() {
        return Json(SmtpTestResponse {
            ok: false,
            summary: "SMTP 'From' and at least one recipient ('To') are required.".to_string(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let username = clean(&req.username).unwrap_or_default();
    let tls_mode = match clean(&req.tls_mode).as_deref() {
        Some("start_tls") => SmtpTlsMode::StartTls,
        Some("implicit_tls") => SmtpTlsMode::ImplicitTls,
        Some("none") => SmtpTlsMode::None,
        _ => SmtpTlsMode::Auto,
    };
    let same_saved_host = cfg
        .notify
        .smtp
        .as_ref()
        .is_some_and(|s| s.host.eq_ignore_ascii_case(&host) && s.port == port);
    let pw_once = req
        .password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    if !username.is_empty() && pw_once.is_none() && !same_saved_host {
        return Json(SmtpTestResponse {
            ok: false,
            summary: "SMTP host/port differs from saved configuration; save Server & SMTP settings first so DB2WORM_SMTP_PASSWORD is never sent to an unsaved host (#92).".to_string(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let smtp_pw = pw_once.or_else(|| {
        if same_saved_host {
            resolve_secret(&cfg.data_dir, "DB2WORM_SMTP_PASSWORD")
        } else {
            None
        }
    });
    let notify_cfg = NotifyConfig {
        smtp: Some(SmtpConfig {
            host: host.clone(),
            port,
            username,
            password: smtp_pw.clone(),
            from,
            to: to.clone(),
            tls_mode,
        }),
        webhook_urls: Vec::new(),
        dead_man_switch_url: None,
        reminder_hours: cfg.notify.reminder_hours,
        allow_insecure_local_urls: cfg.notify.allow_insecure_local_urls,
    };
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let send_res: Result<String, String> = async {
        let notifier = Notifier::new(notify_cfg).map_err(|e| e.to_string())?;
        let report = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "INFO".to_string(),
                title: format!("DB2WORM SMTP Test ({})", cfg.server.server_name),
                body: format!(
                    "This is a test email from DB2WORM on '{}' confirming SMTP delivery to {} (op={op_id}).",
                    cfg.server.server_name,
                    to.join(", ")
                ),
            })
            .await;
        if report.all_succeeded() {
            Ok(match ui_locale {
                Locale::De => format!(
                    "SMTP-Test-E-Mail erfolgreich über {host}:{port} an {} gesendet.",
                    to.join(", ")
                ),
                Locale::En => format!(
                    "SMTP test email delivered via {host}:{port} to {}.",
                    to.join(", ")
                ),
            })
        } else {
            Err(report
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "))
        }
    }
    .await;

    match send_res {
        Ok(summary) => {
            let safe = redact_secret(&summary, smtp_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "notify.smtp_test",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: true,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe = redact_secret(&raw_err, smtp_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "notify.smtp_test",
                    "E_SMTP_TEST",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: false,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

struct ResolvedDbConn {
    engine: DatabaseEngine,
    host: String,
    port: Option<u16>,
    instance_name: Option<String>,
    username: Option<String>,
    password_env: Option<String>,
    password: Option<SecretString>,
    windows_auth: bool,
    encrypt_connection: bool,
    trust_server_certificate: bool,
    ca_cert_path: Option<PathBuf>,
    database_name: Option<String>,
}

fn resolve_db_env_password(
    data_dir: &std::path::Path,
    password_env: Option<&str>,
) -> Option<SecretString> {
    let env_key = password_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("DB2WORM_DB_PASSWORD");
    resolve_secret(data_dir, env_key)
}

fn resolve_db_connection_request(
    cfg: &DaemonConfig,
    req: &DbConnectionRequest,
) -> Result<ResolvedDbConn, String> {
    let clean_opt = |opt: &Option<String>| {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let once_pw = req
        .password_once
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(SecretString::new);

    if let Some(conn_id) = clean_opt(&req.connection_id) {
        let conn = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
            .ok_or_else(|| format!("DBMS connection '{conn_id}' not found."))?;
        let pw = once_pw
            .or_else(|| resolve_db_env_password(&cfg.data_dir, conn.password_env.as_deref()));
        return Ok(ResolvedDbConn {
            engine: conn.engine,
            host: conn.host.clone(),
            port: conn.port,
            instance_name: conn.instance_name.clone(),
            username: conn.username.clone(),
            password_env: conn.password_env.clone(),
            password: pw,
            windows_auth: conn.windows_auth,
            encrypt_connection: conn.encrypt_connection,
            trust_server_certificate: conn.trust_server_certificate,
            ca_cert_path: conn.ca_cert_path.clone(),
            database_name: clean_opt(&req.database_name),
        });
    }

    if let Some(conf_name) = clean_opt(&req.configured_name) {
        let target = cfg
            .databases
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(&conf_name))
            .ok_or_else(|| format!("Configured database '{conf_name}' not found."))?;
        let pw = once_pw
            .or_else(|| resolve_db_env_password(&cfg.data_dir, target.password_env.as_deref()));
        return Ok(ResolvedDbConn {
            engine: target.engine,
            host: target.host.clone(),
            port: target.port,
            instance_name: target.instance_name.clone(),
            username: target.username.clone(),
            password_env: target.password_env.clone(),
            password: pw,
            windows_auth: target.windows_auth,
            encrypt_connection: true,
            trust_server_certificate: target.trust_server_certificate,
            ca_cert_path: target.ca_cert_path.clone(),
            database_name: Some(target.name.clone()),
        });
    }

    let engine = match req
        .engine
        .as_deref()
        .unwrap_or("mssql")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "postgresql" | "postgres" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = clean_opt(&req.host).ok_or_else(|| "Database host is required.".to_string())?;
    let port = clean_opt(&req.port).and_then(|s| s.parse::<u16>().ok());
    let instance_name = clean_opt(&req.instance_name);
    let username = clean_opt(&req.username);
    let password_env = clean_opt(&req.password_env);
    if let Some(ref env_name) = password_env {
        validate_db_password_env_name(env_name)?;
    }
    let windows_auth = engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false);
    let encrypt_connection = req.encrypt_connection.unwrap_or(true);
    let trust_server_certificate =
        engine == DatabaseEngine::MsSql && req.trust_server_certificate.unwrap_or(false);
    // Only allow reading a process env var when the target host/port/instance already matches a
    // saved connection/database — preventing arbitrary env-var exfiltration to rogue hosts (#92).
    let saved_conn = cfg.connections.iter().find(|c| {
        c.engine == engine
            && c.host.eq_ignore_ascii_case(&host)
            && c.port == port
            && c.instance_name.as_deref().map(str::to_ascii_lowercase)
                == instance_name.as_deref().map(str::to_ascii_lowercase)
    });
    let saved_db = cfg.databases.iter().find(|d| {
        d.engine == engine
            && d.host.eq_ignore_ascii_case(&host)
            && d.port == port
            && d.instance_name.as_deref().map(str::to_ascii_lowercase)
                == instance_name.as_deref().map(str::to_ascii_lowercase)
    });
    let matches_saved_endpoint = saved_conn.is_some() || saved_db.is_some();
    if !windows_auth && once_pw.is_none() && password_env.is_some() && !matches_saved_endpoint {
        return Err(
            "Testing an unsaved database host requires a one-time password (or save the connection first) so daemon env secrets are never sent to arbitrary hosts (#92)."
                .to_string(),
        );
    }
    let pw = once_pw.or_else(|| {
        if matches_saved_endpoint {
            resolve_db_env_password(&cfg.data_dir, password_env.as_deref())
        } else {
            None
        }
    });
    let ca_cert_path = saved_conn
        .and_then(|c| c.ca_cert_path.clone())
        .or_else(|| saved_db.and_then(|d| d.ca_cert_path.clone()));
    Ok(ResolvedDbConn {
        engine,
        host,
        port,
        instance_name,
        username,
        password_env,
        password: pw,
        windows_auth,
        encrypt_connection,
        trust_server_certificate,
        ca_cert_path,
        database_name: clean_opt(&req.database_name),
    })
}

fn build_mssql_ui_config(conn: &ResolvedDbConn) -> Result<MsSqlConfig, String> {
    let auth = if conn.windows_auth {
        MsSqlAuth::WindowsIntegrated
    } else {
        let user = conn.username.clone().ok_or_else(|| {
            "SQL username is required when Windows Integrated Auth is unchecked.".to_string()
        })?;
        let pass = conn.password.clone().ok_or_else(|| {
            let env_hint = conn
                .password_env
                .as_deref()
                .unwrap_or("DB2WORM_DB_PASSWORD");
            format!(
                "Database password missing: set env var '{env_hint}' or enter a one-time test password."
            )
        })?;
        MsSqlAuth::SqlLogin {
            username: user,
            password: pass,
        }
    };
    Ok(MsSqlConfig {
        host: conn.host.clone(),
        port: conn.port,
        instance_name: conn.instance_name.clone(),
        auth,
        encrypt_connection: conn.encrypt_connection,
        trust_server_certificate: conn.trust_server_certificate,
        ca_cert_path: conn.ca_cert_path.clone(),
        hostname_in_certificate: None,
        connect_timeout_secs: 5,
        metadata_timeout_secs: 10,
        backup_timeout_secs: 30,
    })
}

async fn test_database_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbConnectionRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let conn = match resolve_db_connection_request(&cfg, &req) {
        Ok(c) => c,
        Err(err) => {
            return Json(DbTestResponse {
                ok: false,
                summary: err,
                details: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };

    let result: Result<(String, Vec<String>), String> = match conn.engine {
        DatabaseEngine::MsSql => async {
            let ms_cfg = build_mssql_ui_config(&conn)?;
            let mut client = MsSqlClient::connect(&ms_cfg)
                .await
                .map_err(|e| e.to_string())?;
            let (ver, login, is_sysadmin) = client
                .server_banner()
                .await
                .map_err(|e| e.to_string())?;
            let first_line = ver.lines().next().unwrap_or(&ver).trim().to_string();
            let dbs = client
                .discover_databases()
                .await
                .map_err(|e| e.to_string())?;
            let mut details = vec![
                format!("Server: {first_line}"),
                format!(
                    "Login: {login} (sysadmin={})",
                    if is_sysadmin { "yes" } else { "no" }
                ),
                format!("Visible databases: {}", dbs.len()),
            ];
            if let Some(db_name) = &conn.database_name {
                let info = dbs
                    .iter()
                    .find(|d| d.name.eq_ignore_ascii_case(db_name))
                    .ok_or_else(|| {
                        format!("Database '{db_name}' not found on SQL Server '{}'.", conn.host)
                    })?;
                let planned = if cfg.mode == OperatingMode::Production {
                    BackupKind::Log
                } else {
                    BackupKind::Full
                };
                evaluate_database_readiness(info, planned).map_err(|e| e.to_string())?;
                let can_backup = client
                    .check_backup_privileges(db_name)
                    .await
                    .map_err(|e| e.to_string())?;
                if !can_backup {
                    return Err(format!(
                        "Login '{login}' lacks BACKUP DATABASE permission on '{db_name}'."
                    ));
                }
                details.push(format!(
                    "Database '{db_name}': {} | recovery={} | {} MiB | BACKUP privilege OK",
                    info.state,
                    info.recovery_model,
                    info.data_size_bytes / (1024 * 1024)
                ));
            }
            let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
            let summary = match ui_locale {
                Locale::En => format!(
                    "MS SQL connection verified ({}, {} database(s) visible).",
                    conn.host,
                    dbs.len()
                ),
                Locale::De => format!(
                    "MS SQL-Verbindung erfolgreich ({}, {} Datenbank(en) sichtbar).",
                    conn.host,
                    dbs.len()
                ),
            };
            Ok((summary, details))
        }
        .await,
        DatabaseEngine::PostgreSql => async {
            let port = conn.port.unwrap_or(DEFAULT_POSTGRES_PORT);
            let mut pg_cfg = PgConfig::new(
                conn.host.clone(),
                port,
                conn.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                conn.password.clone(),
            )
            .with_command_timeout_secs(10);
            if !conn.encrypt_connection {
                pg_cfg.ssl_mode = "disable".to_string();
            }
            pg_cfg.ca_cert_path = conn.ca_cert_path.clone();
            let mut details = Vec::new();
            match check_pg_tool_version(&pg_cfg, "pg_dump").await {
                Ok(v) => details.push(format!("Client: {v}")),
                Err(e) => {
                    return Err(format!(
                        "PostgreSQL client `pg_dump` not found or failed: {e}"
                    ));
                }
            }
            match discover_postgres_databases(&pg_cfg).await {
                Ok(dbs) => {
                    details.push(format!("Authenticated via psql ({} database(s) visible)", dbs.len()));
                    if let Some(db_name) = &conn.database_name {
                        let found = dbs
                            .iter()
                            .find(|d| d.name.eq_ignore_ascii_case(db_name))
                            .ok_or_else(|| {
                                format!(
                                    "Database '{db_name}' not found on PostgreSQL server '{}:{port}'.",
                                    conn.host
                                )
                            })?;
                        details.push(format!(
                            "Database '{}': {} MiB",
                            found.name,
                            found.size_bytes / (1024 * 1024)
                        ));
                    }
                    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
                    let summary = match ui_locale {
                        Locale::En => format!(
                            "PostgreSQL connection verified ({}:{port}, {} database(s) visible).",
                            conn.host,
                            dbs.len()
                        ),
                        Locale::De => format!(
                            "PostgreSQL-Verbindung erfolgreich ({}:{port}, {} Datenbank(en) sichtbar).",
                            conn.host,
                            dbs.len()
                        ),
                    };
                    Ok((summary, details))
                }
                Err(db2worm_db_postgres::PgError::ToolNotFound(_)) => {
                    let addr = format!("{}:{port}", conn.host);
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    .map_err(|_| format!("TCP timeout connecting to {addr}"))?
                    .map_err(|e| format!("TCP connect failed to {addr}: {e}"))?;
                    details.push(
                        "TCP reachable (`psql` not installed for full auth & DB listing)."
                            .to_string(),
                    );
                    Ok((
                        format!("PostgreSQL TCP reachable at {addr} (install `psql` for full auth test)."),
                        details,
                    ))
                }
                Err(err) => Err(err.to_string()),
            }
        }
        .await,
    };

    match result {
        Ok((summary, details)) => {
            let safe_summary = redact_secret(&summary, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.test",
                    safe_summary.clone(),
                ));
            }
            Json(DbTestResponse {
                ok: true,
                summary: safe_summary,
                details,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_secret(&raw_err, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.test",
                    "E_DB_CONN",
                    safe_err.clone(),
                ));
            }
            Json(DbTestResponse {
                ok: false,
                summary: safe_err,
                details: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

async fn discover_databases_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbConnectionRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let conn = match resolve_db_connection_request(&cfg, &req) {
        Ok(c) => c,
        Err(err) => {
            return Json(DbDiscoverResponse {
                ok: false,
                server_banner: String::new(),
                databases: Vec::new(),
                error: Some(err),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let configured_names: BTreeSet<String> = cfg
        .databases
        .iter()
        .filter(|d| d.engine == conn.engine && d.host.eq_ignore_ascii_case(&conn.host))
        .map(|d| d.name.to_ascii_lowercase())
        .collect();

    let result: Result<(String, Vec<DiscoveredDbItem>), String> = match conn.engine {
        DatabaseEngine::MsSql => {
            async {
                let ms_cfg = build_mssql_ui_config(&conn)?;
                let mut client = MsSqlClient::connect(&ms_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let (ver, _, _) = client.server_banner().await.map_err(|e| e.to_string())?;
                let banner = ver.lines().next().unwrap_or(&ver).trim().to_string();
                let dbs = client
                    .discover_databases()
                    .await
                    .map_err(|e| e.to_string())?;
                let items = dbs
                    .into_iter()
                    .map(|d| {
                        let lower = d.name.to_ascii_lowercase();
                        let is_system =
                            matches!(lower.as_str(), "master" | "model" | "msdb" | "tempdb");
                        DiscoveredDbItem {
                            already_configured: configured_names.contains(&lower),
                            name: d.name,
                            engine: "mssql".to_string(),
                            recovery_model: d.recovery_model,
                            state: d.state,
                            size_mib: d.data_size_bytes / (1024 * 1024),
                            is_system,
                        }
                    })
                    .collect();
                Ok((banner, items))
            }
            .await
        }
        DatabaseEngine::PostgreSql => {
            async {
                let port = conn.port.unwrap_or(DEFAULT_POSTGRES_PORT);
                let mut pg_cfg = PgConfig::new(
                    conn.host.clone(),
                    port,
                    conn.username
                        .clone()
                        .unwrap_or_else(|| "postgres".to_string()),
                    conn.password.clone(),
                )
                .with_command_timeout_secs(10);
                if !conn.encrypt_connection {
                    pg_cfg.ssl_mode = "disable".to_string();
                }
                pg_cfg.ca_cert_path = conn.ca_cert_path.clone();
                let ver = check_pg_tool_version(&pg_cfg, "psql")
                    .await
                    .unwrap_or_else(|_| format!("PostgreSQL {}:{port}", conn.host));
                let dbs = discover_postgres_databases(&pg_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let items = dbs
                    .into_iter()
                    .map(|d| {
                        let lower = d.name.to_ascii_lowercase();
                        DiscoveredDbItem {
                            already_configured: configured_names.contains(&lower),
                            is_system: lower == "postgres",
                            name: d.name,
                            engine: "postgresql".to_string(),
                            recovery_model: "DUMP/WAL".to_string(),
                            state: "ONLINE".to_string(),
                            size_mib: d.size_bytes / (1024 * 1024),
                        }
                    })
                    .collect();
                Ok((ver, items))
            }
            .await
        }
    };

    match result {
        Ok((banner, databases)) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.discover",
                    format!(
                        "Discovered {} {:?} database(s) on {}",
                        databases.len(),
                        conn.engine,
                        conn.host
                    ),
                ));
            }
            Json(DbDiscoverResponse {
                ok: true,
                server_banner: banner,
                databases,
                error: None,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_secret(&raw_err, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.discover",
                    "E_DB_DISCOVER",
                    safe_err.clone(),
                ));
            }
            Json(DbDiscoverResponse {
                ok: false,
                server_banner: String::new(),
                databases: Vec::new(),
                error: Some(safe_err),
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

async fn remove_database_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<RemoveDatabaseForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    let name = form.name.trim().to_string();
    let before = candidate.databases.len();
    candidate
        .databases
        .retain(|d| !d.name.eq_ignore_ascii_case(&name));
    let removed = before.saturating_sub(candidate.databases.len());

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.remove",
                    format!("Removed {removed} database target(s) matching '{name}'"),
                ));
            }
            render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("Removed database target '{name}' (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!("Failed to update config: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn backup_now_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let enabled_dbs = cfg.databases.iter().any(|d| d.enabled);
    let enabled_jobs: Vec<String> = cfg
        .jobs
        .iter()
        .filter(|j| j.enabled)
        .map(|j| j.id.clone())
        .collect();
    // Dispatch enabled [[jobs]] AND/OR legacy [[databases]] via JobCoordinator so Section 6 works
    // for modern multi-server jobs and closing the browser tab never aborts an active run (#61, #126).
    let mut op_ids = Vec::new();
    for job_id in &enabled_jobs {
        op_ids.push(
            state
                .coordinator
                .spawn_named_job(Arc::clone(&state), job_id.clone(), action)
                .to_string(),
        );
    }
    if enabled_dbs || enabled_jobs.is_empty() {
        op_ids.push(
            state
                .coordinator
                .spawn_action(Arc::clone(&state), action)
                .to_string(),
        );
    }
    let has_targets = enabled_dbs || !enabled_jobs.is_empty();
    let first_op = op_ids.first().cloned().unwrap_or_default();
    let msg = if has_targets {
        if op_ids.len() == 1 {
            format!(
                "Backup started in background (op={first_op}). Track live progress at /jobs/{first_op}."
            )
        } else {
            format!(
                "{} backup job(s) started in background (ops={}). Track live progress at /jobs/{first_op}.",
                op_ids.len(),
                op_ids.join(", ")
            )
        }
    } else {
        format!(
            "Backup dispatched in background (op={first_op}, status: /jobs/{first_op}) — Warning: No enabled databases or backup jobs configured."
        )
    };
    render_settings_page_async(
        cfg,
        state.config_path.clone(),
        state.csrf_token.clone(),
        ui_locale,
        ui_theme,
        msg,
        !has_targets,
    )
    .await
    .into_response()
}

async fn restore_test_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let enabled_dbs = cfg.databases.iter().any(|d| d.enabled);
    let enabled_jobs: Vec<String> = cfg
        .jobs
        .iter()
        .filter(|j| j.enabled)
        .map(|j| j.id.clone())
        .collect();
    let mut op_ids = Vec::new();
    for job_id in &enabled_jobs {
        op_ids.push(
            state
                .coordinator
                .spawn_named_job(
                    Arc::clone(&state),
                    job_id.clone(),
                    ScheduledAction::RestoreTest,
                )
                .to_string(),
        );
    }
    if enabled_dbs || enabled_jobs.is_empty() {
        op_ids.push(
            state
                .coordinator
                .spawn_action(Arc::clone(&state), ScheduledAction::RestoreTest)
                .to_string(),
        );
    }
    let has_targets = enabled_dbs || !enabled_jobs.is_empty();
    let first_op = op_ids.first().cloned().unwrap_or_default();
    let msg = if has_targets {
        if op_ids.len() == 1 {
            format!(
                "Restore test started in background (op={first_op}). Track live progress at /jobs/{first_op}."
            )
        } else {
            format!(
                "{} restore test(s) started in background (ops={}). Track live progress at /jobs/{first_op}.",
                op_ids.len(),
                op_ids.join(", ")
            )
        }
    } else {
        format!(
            "Restore test dispatched in background (op={first_op}, status: /jobs/{first_op}) — Warning: No enabled databases or backup jobs configured."
        )
    };
    render_settings_page_async(
        cfg,
        state.config_path.clone(),
        state.csrf_token.clone(),
        ui_locale,
        ui_theme,
        msg,
        !has_targets,
    )
    .await
    .into_response()
}

async fn cutover_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<CutoverForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let is_flag = |opt: &Option<String>| {
        opt.as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };

    // Optional safe return to TEST mode (for maintenance or re-testing).
    if is_flag(&form.switch_to_test) {
        let _cfg_guard = state.config_write_lock.lock().await;
        let mut fresh = state.config_snapshot();
        fresh.mode = OperatingMode::Test;
        return match save_config_async(fresh.clone(), state.config_path.clone()).await {
            Ok(()) => {
                *state.config.lock().unwrap_or_else(|p| p.into_inner()) = fresh.clone();
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "cutover.returned_to_test",
                        "Switched operating mode back to TEST (COPY_ONLY FULL only)",
                    ));
                }
                let msg = match ui_locale {
                    Locale::De => format!(
                        "Betriebsmodus auf TEST zurückgestellt (nur noch COPY_ONLY FULL, op={op_id})."
                    ),
                    Locale::En => format!(
                        "Operating mode switched back to TEST (COPY_ONLY FULL only, op={op_id})."
                    ),
                };
                render_settings_page(
                    &fresh,
                    &state.config_path,
                    &state.csrf_token,
                    ui_locale,
                    ui_theme,
                    msg,
                    false,
                )
                .into_response()
            }
            Err(err) => render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("Failed to switch mode: {err} (op={op_id})"),
                true,
            )
            .into_response(),
        };
    }

    let enabled_dbs: Vec<_> = current.databases.iter().filter(|d| d.enabled).collect();
    let enabled_jobs: Vec<_> = current.jobs.iter().filter(|j| j.enabled).collect();

    // Option B: Direct activation on a new server without any competing backup tool (still enforces
    // recovery_key_confirmed when encrypt_archives = true, valid config, and >=1 enabled DB or Job).
    if is_flag(&form.direct_fresh_server) {
        if !is_flag(&form.fresh_server_confirmed) {
            let msg = match ui_locale {
                Locale::De => format!(
                    "Umstellung blockiert: Bitte bestätige, dass kein konkurrierendes Backup-Tool (z. B. SqlBak) aktiv ist (op={op_id})."
                ),
                Locale::En => format!(
                    "Activation blocked: please confirm that no competing backup tool (e.g., SqlBak) is running on this server (op={op_id})."
                ),
            };
            return render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                msg,
                true,
            )
            .into_response();
        }
        if enabled_dbs.is_empty() && enabled_jobs.is_empty() {
            let msg = match ui_locale {
                Locale::De => format!(
                    "Umstellung blockiert: Mindestens eine aktivierte Datenbank oder ein Backup-Job ist erforderlich (op={op_id})."
                ),
                Locale::En => format!(
                    "Activation blocked: at least one enabled database target or backup job is required (op={op_id})."
                ),
            };
            return render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                msg,
                true,
            )
            .into_response();
        }
        let _cfg_guard = state.config_write_lock.lock().await;
        let mut fresh = state.config_snapshot();
        fresh.mode = OperatingMode::Production;
        if let Err(err) = fresh.validate() {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "cutover.blocked",
                    "E_CUTOVER_CONFIG",
                    err.to_string(),
                ));
            }
            return render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("Activation blocked: {err} (op={op_id})"),
                true,
            )
            .into_response();
        }
        return match save_config_async(fresh.clone(), state.config_path.clone()).await {
            Ok(()) => {
                *state.config.lock().unwrap_or_else(|p| p.into_inner()) = fresh.clone();
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "cutover.direct_activated",
                        "Production mode activated directly for fresh server (no competing backup tool confirmed)",
                    ));
                }
                let msg = match ui_locale {
                    Locale::De => format!(
                        "Produktionsbetrieb aktiviert! Geplante FULL-, DIFF- und LOG-Sicherungen laufen nun automatisch (op={op_id})."
                    ),
                    Locale::En => format!(
                        "Production mode activated! Scheduled FULL, DIFF, and LOG backups are now active (op={op_id})."
                    ),
                };
                render_settings_page(
                    &fresh,
                    &state.config_path,
                    &state.csrf_token,
                    ui_locale,
                    ui_theme,
                    msg,
                    false,
                )
                .into_response()
            }
            Err(err) => render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("Cutover blocked: {err} (op={op_id})"),
                true,
            )
            .into_response(),
        };
    }

    let minutes_since_foreign = match form
        .minutes_since_foreign
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<i64>() {
            Ok(v) => Some(v),
            Err(_) => {
                return render_settings_page(
                    &current,
                    &state.config_path,
                    &state.csrf_token,
                    ui_locale,
                    ui_theme,
                    format!("Cutover blocked: invalid minutes_since_foreign '{raw}' (op={op_id})"),
                    true,
                )
                .into_response();
            }
        },
        None => None,
    };
    let pre = CutoverPreconditions {
        nas_restore_verified: is_flag(&form.nas_restore_verified),
        foreign_tool_disabled_confirmed: is_flag(&form.foreign_tool_disabled),
        minutes_since_last_foreign_backup: minutes_since_foreign,
    };

    let mut sm = CutoverStateMachine::default();
    if let Err(err) = sm.begin(pre) {
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER",
                err.to_string(),
            ));
        }
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!("{err} (op={op_id})"),
            true,
        )
        .into_response();
    }

    if enabled_dbs.is_empty() && enabled_jobs.is_empty() {
        let msg = format!(
            "Cutover blocked: at least one enabled database target is required before activating Production mode (op={op_id})."
        );
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER_NO_DBS",
                msg.clone(),
            ));
        }
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            msg,
            true,
        )
        .into_response();
    }

    let mut candidate = current.clone();
    candidate.mode = OperatingMode::Production;
    if let Err(err) = candidate.validate() {
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER_CONFIG",
                err.to_string(),
            ));
        }
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!("Cutover blocked: {err} (op={op_id})"),
            true,
        )
        .into_response();
    }

    // Dispatch Guided 3-Step Cutover (Option B) onto the daemon-owned JobCoordinator so:
    // - Closing the browser tab never aborts a multi-GB FULL/LOG cutover,
    // - `running_count` and `execution_lock` protect against shutdown & concurrent updates,
    // - Named `[[jobs]]` run with `allow_cutover_override = true` in Test mode (#126).
    let cutover_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::FullRegular,
        "cutover:option_b".to_string(),
        move |bg_state, bg_op_id| async move {
            let snap = bg_state.config_snapshot();
            let bg_enabled_dbs: Vec<_> = snap.databases.iter().filter(|d| d.enabled).collect();
            let bg_enabled_jobs: Vec<_> = snap.jobs.iter().filter(|j| j.enabled).collect();
            let mut full_succeeded = Vec::new();
            let mut full_failed = Vec::new();
            let opts = JobExecutionOptions {
                operation_id: Some(bg_op_id),
                ..JobExecutionOptions::default()
            };

            if !bg_enabled_dbs.is_empty() {
                let s = execute_scheduled_action_with_job_options(
                    &snap,
                    &bg_state.catalog,
                    ScheduledAction::FullRegular,
                    true,
                    &opts,
                )
                .await;
                full_succeeded.extend(s.succeeded_dbs);
                full_failed.extend(s.failed_dbs);
            }
            for job in &bg_enabled_jobs {
                let s = execute_named_backup_job_with_options(
                    &snap,
                    &bg_state.catalog,
                    &job.id,
                    ScheduledAction::FullRegular,
                    bg_op_id,
                    true,
                )
                .await;
                full_succeeded.extend(s.succeeded_dbs);
                full_failed.extend(s.failed_dbs);
            }
            let full_ok = full_failed.is_empty() && !full_succeeded.is_empty();
            if let Err(err) = sm.on_regular_full_result(full_ok) {
                let detail = full_failed
                    .iter()
                    .map(|(db, e)| format!("{db}: {e}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                let msg = format!("{err} ({detail}, op={bg_op_id})");
                if let Ok(cat) = bg_state.catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        bg_op_id,
                        "cutover.rollback",
                        "E_CUTOVER_FULL_FAILED",
                        msg,
                    ));
                }
                return ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::FullRegular,
                    succeeded_dbs: full_succeeded,
                    failed_dbs: if full_failed.is_empty() {
                        vec![("cutover".to_string(), err.to_string())]
                    } else {
                        full_failed
                    },
                    preflight_warnings: Vec::new(),
                    alert_decision: "cutover_full_rollback".to_string(),
                    dead_man_pinged: false,
                };
            }

            let has_legacy_mssql = bg_enabled_dbs
                .iter()
                .any(|d| d.engine == DatabaseEngine::MsSql);
            let mssql_jobs: Vec<_> = bg_enabled_jobs
                .iter()
                .filter(|j| {
                    j.schedule.log_enabled
                        && snap
                            .connections
                            .iter()
                            .find(|c| c.id.eq_ignore_ascii_case(&j.connection_id))
                            .is_some_and(|c| c.engine == DatabaseEngine::MsSql)
                })
                .collect();
            let mut log_failed = Vec::new();
            let log_ok = if has_legacy_mssql || !mssql_jobs.is_empty() {
                let mut log_succeeded = Vec::new();
                if has_legacy_mssql {
                    let s = execute_scheduled_action_with_job_options(
                        &snap,
                        &bg_state.catalog,
                        ScheduledAction::Log,
                        true,
                        &opts,
                    )
                    .await;
                    log_succeeded.extend(s.succeeded_dbs);
                    log_failed.extend(s.failed_dbs);
                }
                for job in &mssql_jobs {
                    let s = execute_named_backup_job_with_options(
                        &snap,
                        &bg_state.catalog,
                        &job.id,
                        ScheduledAction::Log,
                        bg_op_id,
                        true,
                    )
                    .await;
                    log_succeeded.extend(s.succeeded_dbs);
                    log_failed.extend(s.failed_dbs);
                }
                log_failed.is_empty() && !log_succeeded.is_empty()
            } else {
                true
            };
            if let Err(err) = sm.on_first_log_result(log_ok) {
                let detail = log_failed
                    .iter()
                    .map(|(db, e)| format!("{db}: {e}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                let msg = format!("{err} ({detail}, op={bg_op_id})");
                if let Ok(cat) = bg_state.catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        bg_op_id,
                        "cutover.rollback",
                        "E_CUTOVER_LOG_FAILED",
                        msg,
                    ));
                }
                return ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::Log,
                    succeeded_dbs: full_succeeded,
                    failed_dbs: if log_failed.is_empty() {
                        vec![("cutover".to_string(), err.to_string())]
                    } else {
                        log_failed
                    },
                    preflight_warnings: Vec::new(),
                    alert_decision: "cutover_log_rollback".to_string(),
                    dead_man_pinged: false,
                };
            }

            let _cfg_guard = bg_state.config_write_lock.lock().await;
            let mut fresh_candidate = bg_state.config_snapshot();
            fresh_candidate.mode = sm.operating_mode();
            match save_config_async(fresh_candidate.clone(), bg_state.config_path.clone()).await {
                Ok(()) => {
                    *bg_state.config.lock().unwrap_or_else(|p| p.into_inner()) = fresh_candidate;
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::success(
                            bg_op_id,
                            "cutover.activated",
                            "Production mode activated after verified regular FULL and first LOG cutover",
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::FullRegular,
                        succeeded_dbs: full_succeeded,
                        failed_dbs: Vec::new(),
                        preflight_warnings: Vec::new(),
                        alert_decision: "cutover_activated".to_string(),
                        dead_man_pinged: false,
                    }
                }
                Err(err) => {
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            bg_op_id,
                            "cutover.blocked",
                            "E_CUTOVER_CONFIG",
                            err.to_string(),
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::FullRegular,
                        succeeded_dbs: full_succeeded,
                        failed_dbs: vec![("config".to_string(), err.to_string())],
                        preflight_warnings: Vec::new(),
                        alert_decision: "cutover_config_failed".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    );

    let msg = match ui_locale {
        Locale::De => format!(
            "Geführte 3-Schritt-Umstellung (reguläres FULL + erstes LOG) im Hintergrund gestartet (op={cutover_op_id}). Status unter /jobs/{cutover_op_id} oder Verlauf."
        ),
        Locale::En => format!(
            "Guided 3-step cutover (regular FULL + first LOG) started in background (op={cutover_op_id}). Track live progress at /jobs/{cutover_op_id} or History."
        ),
    };
    render_settings_page_async(
        current,
        state.config_path.clone(),
        state.csrf_token.clone(),
        ui_locale,
        ui_theme,
        msg,
        false,
    )
    .await
    .into_response()
}

async fn reconstruct_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));

    // Run catalog reconstruction on the daemon-owned JobCoordinator so browser disconnects never
    // abort NAS scans and errors are redacted before logging (#119, #126).
    let recon_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        "catalog:reconstruct".to_string(),
        move |bg_state, bg_op_id| async move {
            let bg_cfg = bg_state.config_snapshot();
            let smb_pw = resolve_secret(&bg_cfg.data_dir, "DB2WORM_SMB_PASSWORD");
            let result: Result<usize, String> = async {
                check_network_gate(&bg_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let backend = open_configured_storage(&bg_cfg, smb_pw.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                let diag_res = reconstruct_all_timelines_with_diagnostics(
                    backend.as_ref(),
                    &bg_cfg.storage.subdir,
                )
                .await
                .map_err(|e| e.to_string());
                let _ = backend.close().await;
                let diag = diag_res?;
                let root = normalize_rel_path(&bg_cfg.storage.subdir).map_err(|e| e.to_string())?;
                let target_id = bg_cfg.storage.target_id.clone();
                let st_bg = Arc::clone(&bg_state);
                let imported = tokio::task::spawn_blocking(move || -> Result<usize, String> {
                    let mut items = Vec::new();
                    for tl in &diag.timelines {
                        let fallback_db_dir =
                            join_rel(&root, &sanitize_identifier(&tl.database_name));
                        for m in &tl.manifests {
                            let rel = if let Some(dir) = tl.manifest_dirs.get(&m.backup_id) {
                                join_rel(dir, &m.archive_file_name)
                            } else {
                                let tier_dir = join_rel(&fallback_db_dir, m.backup_kind.as_str());
                                join_rel(&tier_dir, &m.archive_file_name)
                            };
                            items.push((rel, m));
                        }
                    }
                    let batch: Vec<(&str, &str, &db2worm_core::BackupManifest)> = items
                        .iter()
                        .map(|(rel, m)| (target_id.as_str(), rel.as_str(), *m))
                        .collect();
                    let cat = st_bg.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let count = cat
                        .record_backups_batch(&batch)
                        .map_err(|e| e.to_string())?;
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        bg_op_id,
                        "catalog.reconstruct",
                        format!("Reconstructed {count} backup manifest(s) from NAS"),
                    ));
                    Ok(count)
                })
                .await
                .map_err(|e| e.to_string())??;
                Ok(imported)
            }
            .await;

            match result {
                Ok(count) => ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::RestoreTest,
                    succeeded_dbs: vec![format!("reconstructed:{count}")],
                    failed_dbs: Vec::new(),
                    preflight_warnings: Vec::new(),
                    alert_decision: "catalog_reconstructed".to_string(),
                    dead_man_pinged: false,
                },
                Err(raw_err) => {
                    let safe_err = redact_secret(&raw_err, smb_pw.as_ref());
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            bg_op_id,
                            "catalog.reconstruct",
                            "E_CATALOG_RECONSTRUCT",
                            safe_err.clone(),
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::RestoreTest,
                        succeeded_dbs: Vec::new(),
                        failed_dbs: vec![("catalog".to_string(), safe_err)],
                        preflight_warnings: Vec::new(),
                        alert_decision: "catalog_reconstruct_failed".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    );

    let msg = match ui_locale {
        Locale::De => format!(
            "Katalog-Rekonstruktion vom NAS im Hintergrund gestartet (op={recon_op_id}). Status unter /jobs/{recon_op_id} oder Verlauf."
        ),
        Locale::En => format!(
            "Catalog reconstruction from NAS started in background (op={recon_op_id}). Track progress at /jobs/{recon_op_id} or History."
        ),
    };
    render_settings_page_async(
        cfg,
        state.config_path.clone(),
        state.csrf_token.clone(),
        ui_locale,
        ui_theme,
        msg,
        false,
    )
    .await
    .into_response()
}

async fn worm_probe_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    // Accept optional one-time in-memory SMB password from Quick-Test form; fallback to env or encrypted Secret Vault.
    let smb_pw = extract_urlencoded_field(&body, "smb_password_once")
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .or_else(|| resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD"));

    let result: Result<(WormProtectionLevel, Option<u64>, Vec<String>), String> = async {
        let preflight = check_network_gate(&cfg).await.map_err(|e| e.to_string())?;
        let backend = open_configured_storage(&cfg, smb_pw.as_ref())
            .await
            .map_err(|e| e.to_string())?;
        let probe_res = run_worm_probe(
            backend.as_ref(),
            &cfg.storage.subdir,
            Duration::from_secs(0),
        )
        .await
        .map_err(|e| e.to_string());
        let _ = backend.close().await;
        let probe = probe_res?;
        let clamped = cfg.storage.vendor_profile.clamp_level(probe.detected_level);
        // Persist observed WORM level for this target so subsequent backups reflect real probe state (#29).
        save_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id, clamped);

        // If the vendor profile has a delayed auto-lock grace period (e.g. Synology 600s) and immediate
        // probe has not locked yet, schedule an asynchronous follow-up probe honoring the grace period (#29).
        let grace_secs = cfg
            .storage
            .vendor_profile
            .assess(cfg.locale)
            .recommended_autolock_secs
            .unwrap_or(0);
        let probe_key = format!(
            "{}::{}",
            cfg.storage.target_id.trim().to_ascii_lowercase(),
            cfg.storage.subdir.trim().to_ascii_lowercase()
        );
        let pending_grace = if grace_secs > 0
            && cfg.storage.local_path.is_none()
            && clamped == WormProtectionLevel::Standard
        {
            let inserted = state
                .active_worm_probes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(probe_key.clone());
            if inserted {
                let bg_cfg = cfg.clone();
                let bg_state = Arc::clone(&state);
                let bg_pw = smb_pw.clone();
                let probes_arc = Arc::clone(&state.active_worm_probes);
                tokio::spawn(async move {
                    struct ProbeKeyGuard(Arc<Mutex<HashSet<String>>>, String);
                    impl Drop for ProbeKeyGuard {
                        fn drop(&mut self) {
                            self.0
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(&self.1);
                        }
                    }
                    let _probe_guard = ProbeKeyGuard(probes_arc, probe_key);
                    if let Ok(bg_backend) = open_configured_storage(&bg_cfg, bg_pw.as_ref()).await {
                        let delayed_res = run_worm_probe(
                            bg_backend.as_ref(),
                            &bg_cfg.storage.subdir,
                            Duration::from_secs(grace_secs),
                        )
                        .await;
                        let _ = bg_backend.close().await;
                        if let Ok(delayed) = delayed_res {
                            let delayed_level = bg_cfg
                                .storage
                                .vendor_profile
                                .clamp_level(delayed.detected_level);
                            save_observed_worm_level(
                                &bg_cfg.data_dir,
                                &bg_cfg.storage.target_id,
                                delayed_level,
                            );
                            let cat = bg_state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                            let _ = cat.record_audit_event(&AuditEvent::success(
                                OperationId::new(),
                                "storage.worm_probe_delayed",
                                format!(
                                    "Delayed WORM probe ({grace_secs}s grace) observed: {delayed_level:?}"
                                ),
                            ));
                        }
                    }
                });
            }
            Some(grace_secs)
        } else {
            None
        };
        Ok((clamped, pending_grace, preflight.warnings))
    }
    .await;

    match result {
        Ok((level, pending_grace, warnings)) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "storage.worm_probe",
                    format!("Active WORM probe completed: {level:?}"),
                ));
            }
            let suffix = pending_grace
                .map(|s| format!(" (delayed confirmation scheduled after {s}s auto-lock grace)"))
                .unwrap_or_default();
            let warn_suffix = if warnings.is_empty() {
                String::new()
            } else {
                format!(" | Warnings: {}", warnings.join("; "))
            };
            render_settings_page(
                &cfg,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!(
                    "WORM Probe Result: {}{suffix}{warn_suffix} (op={op_id}).",
                    level.label(ui_locale)
                ),
                false,
            )
            .into_response()
        }
        Err(err) => {
            let safe_err = redact_secret(&err, smb_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.worm_probe",
                    "E_WORM_PROBE",
                    safe_err.clone(),
                ));
            }
            render_settings_page(
                &cfg,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("WORM probe failed: {safe_err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

async fn test_upload_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<TestUploadForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    // Prefer one-time RAM password from form if provided; otherwise fall back to env or encrypted Secret Vault.
    let smb_pw = form
        .smb_password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .or_else(|| resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD"));

    match upload_worm_test_file(&cfg, smb_pw.as_ref(), None, form.note.as_deref()).await {
        Ok(report) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    report.operation_id,
                    "storage.test_upload",
                    format!(
                        "Uploaded & SHA-256 verified WORM test file '{}' ({} B)",
                        report.remote_rel_path, report.size_bytes
                    ),
                ));
            }
            let warn_suffix = if report.preflight_warnings.is_empty() {
                String::new()
            } else {
                format!(" | Warnings: {}", report.preflight_warnings.join("; "))
            };
            let msg = match ui_locale {
                Locale::En => format!(
                    "WORM test file uploaded & SHA-256 verified: {} ({} B, sha256={}..., op={}){warn_suffix}. Verify on your NAS that deletion is blocked once auto-lock expires.",
                    report.remote_rel_path,
                    report.size_bytes,
                    &report.sha256[..12],
                    report.operation_id
                ),
                Locale::De => format!(
                    "WORM-Testdatei hochgeladen & SHA-256 verifiziert: {} ({} B, sha256={}..., op={}){warn_suffix}. Prüfe auf dem NAS, dass Löschen nach Ablauf der Auto-Lock-Frist blockiert ist.",
                    report.remote_rel_path,
                    report.size_bytes,
                    &report.sha256[..12],
                    report.operation_id
                ),
            };
            render_settings_page(
                &cfg,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                msg,
                false,
            )
            .into_response()
        }
        Err(err) => {
            let op_id = OperationId::new();
            let safe_err = redact_secret(&err.to_string(), smb_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.test_upload",
                    "E_TEST_UPLOAD",
                    safe_err.clone(),
                ));
            }
            render_settings_page(
                &cfg,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("WORM test file upload failed: {safe_err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

fn redact_config_for_preview(cfg: &DaemonConfig) -> String {
    let mut redacted = cfg.clone();
    redacted.storage.s3_endpoint = redacted
        .storage
        .s3_endpoint
        .as_deref()
        .map(redact_url_for_log);
    redacted.notify.webhook_urls = redacted
        .notify
        .webhook_urls
        .iter()
        .map(|u| redact_url_for_log(u))
        .collect();
    redacted.notify.dead_man_switch_url = redacted
        .notify
        .dead_man_switch_url
        .as_deref()
        .map(redact_url_for_log);
    if let Some(ref mut smtp) = redacted.notify.smtp {
        smtp.password = None;
    }
    for job in &mut redacted.jobs {
        job.notifications.dead_man_switch_url = job
            .notifications
            .dead_man_switch_url
            .as_deref()
            .map(redact_url_for_log);
    }
    redacted
        .to_pretty_toml()
        .unwrap_or_else(|e| format!("# error rendering config: {e}"))
}

fn render_settings_page(
    cfg: &DaemonConfig,
    config_path: &std::path::Path,
    csrf_token: &str,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    let chrome = UiChrome::build(locale, theme, cfg.mode);
    let config_toml = redact_config_for_preview(cfg);
    let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/db2wormd"));
    let systemd_unit = render_systemd_unit(&bin, config_path, &cfg.data_dir);
    let windows_cmds = render_windows_service_commands(&bin, config_path);

    let (
        heading_settings,
        heading_databases,
        heading_actions,
        heading_test_upload,
        hint_test_upload,
        heading_cutover,
        btn_save,
        btn_add_db,
        btn_remove,
        btn_backup_now,
        btn_restore_test,
        btn_reconstruct,
        btn_worm_probe,
        btn_test_upload,
        btn_cutover,
    ) = match locale {
        Locale::En => (
            "Settings & Service Setup",
            "Configured Database Targets",
            "Maintenance & Manual Actions",
            "Quick Storage & WORM Test (No Database Required)",
            "Select 'Air-Gapped Offline LAN' above if not using Tailscale, or set the matching Tailscale Target IP. For S3 Object Lock, set DB2WORM_S3_ACCESS_KEY and DB2WORM_S3_SECRET_KEY in your environment. Both buttons below share the optional one-time SMB password (kept in RAM only, never saved).",
            "Guided Test -> Production Cutover",
            "Save Settings",
            "Add / Update Database",
            "Remove",
            "Run Backup Now",
            "Run Restore Test",
            "Reconstruct Catalog from NAS",
            "Run WORM Probe",
            "Send WORM Test File",
            "Activate Production Mode",
        ),
        Locale::De => (
            "Einstellungen & Dienst-Einrichtung",
            "Konfigurierte Datenbankziele",
            "Wartung & Manuelle Aktionen",
            "Schnelltest: WORM-Testdatei & Probe (ohne Datenbank)",
            "Ohne Tailscale oben 'Air-Gapped Offline LAN' wählen, sonst passende Tailscale Target IP eintragen. Für S3 Object Lock bitte DB2WORM_S3_ACCESS_KEY und DB2WORM_S3_SECRET_KEY als Umgebungsvariablen setzen. Beide Buttons unten nutzen das optionale Einmal-SMB-Passwort (nur im RAM, nie gespeichert).",
            "Geführte Test -> Produktion-Umstellung",
            "Einstellungen speichern",
            "Datenbank hinzufügen / aktualisieren",
            "Entfernen",
            "Backup jetzt starten",
            "Restore-Test starten",
            "Katalog vom NAS rekonstruieren",
            "WORM-Probe ausführen",
            "WORM-Testdatei senden",
            "Produktionsbetrieb aktivieren",
        ),
    };

    // Single-load SecretVault snapshot per settings render (eliminates ~21x redundant AES-GCM disk decrypts, #126).
    let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();

    let configured_databases: Vec<ConfiguredDbView> = cfg
        .databases
        .iter()
        .map(|d| {
            let endpoint = match (&d.instance_name, d.port) {
                (Some(inst), _) => format!("{}\\{inst}", d.host),
                (None, Some(p)) => format!("{}:{p}", d.host),
                (None, None) => d.host.clone(),
            };
            let secret_ready = if d.windows_auth {
                true
            } else {
                let env_name = d
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                vault_snap.source_for(env_name).is_configured()
            };
            let auth = if d.windows_auth {
                "Windows Integrated (SSPI)".to_string()
            } else {
                format!(
                    "{} (env: {})",
                    d.username.as_deref().unwrap_or("—"),
                    d.password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD")
                )
            };
            ConfiguredDbView {
                name: d.name.clone(),
                engine: format!("{:?}", d.engine),
                endpoint,
                auth,
                secret_ready,
                enabled: d.enabled,
            }
        })
        .collect();

    let active_storage_type = if cfg.storage.local_path.is_some() {
        "local"
    } else if cfg
        .storage
        .s3_endpoint
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        "s3"
    } else {
        "smb"
    }
    .to_string();

    let smb_src = vault_snap.source_for("DB2WORM_SMB_PASSWORD");
    let smb_password_env_set = smb_src.is_configured();
    let s3_ak_env = cfg
        .storage
        .s3_access_key_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("DB2WORM_S3_ACCESS_KEY");
    let s3_sk_env = cfg
        .storage
        .s3_secret_key_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("DB2WORM_S3_SECRET_KEY");
    let s3_ak_src = vault_snap.source_for(s3_ak_env);
    let s3_sk_src = vault_snap.source_for(s3_sk_env);
    let s3_keys_env_set = s3_ak_src.is_configured() && s3_sk_src.is_configured();
    let seven_zip_src = vault_snap.source_for("DB2WORM_7Z_PASSWORD");
    let seven_zip_password_env_set = seven_zip_src.is_configured();
    let vault_keys = vault_snap.keys();
    let vault_file_display = vault_file_path(&cfg.data_dir).display().to_string();
    let has_enabled_targets =
        cfg.databases.iter().any(|d| d.enabled) || cfg.jobs.iter().any(|j| j.enabled);
    let storage_secret_ready = match active_storage_type.as_str() {
        "local" => true,
        "s3" => s3_keys_env_set,
        _ => smb_password_env_set,
    };
    let install_mode_label = match detect_platform_install_mode(config_path) {
        crate::updater::TargetPlatform::WindowsMsi => "Windows MSI Service",
        crate::updater::TargetPlatform::WindowsPortable => "Windows Portable ZIP",
        crate::updater::TargetPlatform::LinuxTarGz => "Linux Service / Binary",
    }
    .to_string();

    let now_utc = Utc::now();
    let full_action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let fmt_next = |act: ScheduledAction| {
        next_due_action_after(&cfg.schedule, cfg.mode, act, now_utc).map_or_else(
            || if locale == Locale::De { "aus" } else { "off" }.to_string(),
            |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
        )
    };
    let next_runs_summary = match (cfg.mode, locale) {
        (OperatingMode::Test, Locale::De) => format!(
            "Nächste Läufe — FULL (COPY_ONLY): {} | Restore-Test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::RestoreTest)
        ),
        (OperatingMode::Test, Locale::En) => format!(
            "Next runs — FULL (COPY_ONLY): {} | Restore test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::RestoreTest)
        ),
        (OperatingMode::Production, Locale::De) => format!(
            "Nächste Läufe — FULL: {} | DIFF: {} | LOG: {} | Restore-Test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::Diff),
            fmt_next(ScheduledAction::Log),
            fmt_next(ScheduledAction::RestoreTest)
        ),
        (OperatingMode::Production, Locale::En) => format!(
            "Next runs — FULL: {} | DIFF: {} | LOG: {} | Restore test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::Diff),
            fmt_next(ScheduledAction::Log),
            fmt_next(ScheduledAction::RestoreTest)
        ),
    };

    let cfg_mode = match cfg.mode {
        OperatingMode::Test => "test",
        OperatingMode::Production => "production",
    };

    let smtp_src = vault_snap.source_for("DB2WORM_SMTP_PASSWORD");
    let smtp_password_env_set = smtp_src.is_configured();
    let smtp = cfg.notify.smtp.as_ref();
    let cfg_smtp_tls_mode = match smtp.map(|s| s.tls_mode).unwrap_or_default() {
        SmtpTlsMode::Auto => "auto",
        SmtpTlsMode::StartTls => "start_tls",
        SmtpTlsMode::ImplicitTls => "implicit_tls",
        SmtpTlsMode::None => "none",
    }
    .to_string();

    render_template(SettingsTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/settings".to_string(),
        page_title: if locale == Locale::De {
            "Einstellungen"
        } else {
            "Settings"
        }
        .to_string(),
        heading_settings: heading_settings.to_string(),
        heading_databases: heading_databases.to_string(),
        heading_actions: heading_actions.to_string(),
        heading_test_upload: heading_test_upload.to_string(),
        hint_test_upload: hint_test_upload.to_string(),
        heading_cutover: heading_cutover.to_string(),
        btn_save: btn_save.to_string(),
        btn_add_db: btn_add_db.to_string(),
        btn_remove: btn_remove.to_string(),
        btn_backup_now: btn_backup_now.to_string(),
        btn_restore_test: btn_restore_test.to_string(),
        btn_reconstruct: btn_reconstruct.to_string(),
        btn_worm_probe: btn_worm_probe.to_string(),
        btn_test_upload: btn_test_upload.to_string(),
        btn_cutover: btn_cutover.to_string(),
        configured_databases,
        connections: build_connection_views_with_vault(cfg, &vault_snap),
        status_message,
        status_is_error,
        active_storage_type,
        smb_password_env_set,
        smb_secret_source: smb_src.as_str().to_string(),
        s3_keys_env_set,
        s3_ak_env: s3_ak_env.to_string(),
        s3_sk_env: s3_sk_env.to_string(),
        s3_ak_source: s3_ak_src.as_str().to_string(),
        s3_sk_source: s3_sk_src.as_str().to_string(),
        seven_zip_password_env_set,
        seven_zip_secret_source: seven_zip_src.as_str().to_string(),
        smtp_password_env_set,
        smtp_secret_source: smtp_src.as_str().to_string(),
        vault_keys,
        vault_file_display,
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        cfg_update_channel: cfg.updates.channel.as_str().to_string(),
        cfg_update_repo: cfg.updates.repo.clone(),
        install_mode_label,
        cfg_encrypt_archives: cfg.encrypt_archives,
        has_enabled_targets,
        storage_secret_ready,
        next_runs_summary,
        cfg_server_name: cfg.server.server_name.clone(),
        cfg_timezone: cfg.server.timezone.clone(),
        cfg_health_check_enabled: cfg.server.health_check_enabled,
        cfg_min_free_disk_gb: cfg.server.min_free_disk_gb,
        cfg_alert_on_server_down: cfg.server.alert_on_server_down,
        cfg_alert_on_db_health_error: cfg.server.alert_on_db_health_error,
        cfg_smtp_host: smtp.map(|s| s.host.clone()).unwrap_or_default(),
        cfg_smtp_port: smtp.map(|s| s.port).unwrap_or(587),
        cfg_smtp_username: smtp.map(|s| s.username.clone()).unwrap_or_default(),
        cfg_smtp_from: smtp.map(|s| s.from.clone()).unwrap_or_default(),
        cfg_smtp_to: smtp.map(|s| s.to.join(", ")).unwrap_or_default(),
        cfg_smtp_tls_mode,
        cfg_mode: cfg_mode.to_string(),
        cfg_quota_gb: cfg.storage.quota_gb,
        cfg_retention_days: cfg.storage.retention_days,
        cfg_worm_lock_days: cfg.storage.worm_lock_days,
        cfg_full_hour_utc: cfg.schedule.full_hour_utc,
        cfg_full_minute_utc: cfg.schedule.full_minute_utc,
        cfg_diff_start_hour_utc: cfg.schedule.diff_start_hour_utc,
        cfg_diff_end_hour_utc: cfg.schedule.diff_end_hour_utc,
        cfg_diff_interval_hours: cfg.schedule.diff_interval_hours,
        cfg_diff_minute_utc: cfg.schedule.diff_minute_utc,
        cfg_log_interval_minutes: cfg.schedule.log_interval_minutes,
        cfg_log_offset_minute: cfg.schedule.log_offset_minute,
        cfg_restore_test_weekday: cfg.schedule.restore_test_weekday,
        cfg_restore_test_hour_utc: cfg.schedule.restore_test_hour_utc,
        cfg_restore_test_minute_utc: cfg.schedule.restore_test_minute_utc,
        cfg_recovery_key_confirmed: cfg.recovery_key_confirmed,
        cfg_network_profile: match cfg.network_profile {
            NetworkProfile::TailscaleStrict => "tailscale_strict",
            NetworkProfile::OfflineLan => "offline_lan",
        }
        .to_string(),
        cfg_tailscale_target_ip: cfg.tailscale_target_ip.clone().unwrap_or_default(),
        cfg_vendor_profile: vendor_profile_slug(cfg.storage.vendor_profile).to_string(),
        cfg_smb_unc: cfg.storage.smb_unc.clone().unwrap_or_default(),
        cfg_smb_username: cfg.storage.smb_username.clone().unwrap_or_default(),
        cfg_local_path: cfg
            .storage
            .local_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        cfg_s3_endpoint: cfg.storage.s3_endpoint.clone().unwrap_or_default(),
        cfg_s3_region: cfg.storage.s3_region.clone().unwrap_or_default(),
        cfg_s3_bucket: cfg.storage.s3_bucket.clone().unwrap_or_default(),
        cfg_subdir: cfg.storage.subdir.clone(),
        cfg_webhook_urls: cfg.notify.webhook_urls.join("\n"),
        cfg_dead_man_switch_url: cfg.notify.dead_man_switch_url.clone().unwrap_or_default(),
        csrf_token: csrf_token.to_string(),
        config_toml,
        systemd_unit,
        windows_cmds,
    })
}

async fn export_backups_csv(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    // Offload full-catalog CSV serialization to Tokio's blocking pool (#33, #104).
    let st = Arc::clone(&state);
    let csv_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let rows = cat
            .list_backups(None, usize::MAX)
            .map_err(|err| format!("Failed to export backup inventory: {err}"))?;
        let mut csv = String::with_capacity(80 + rows.len().saturating_mul(160));
        csv.push_str("backup_id,database,kind,created_utc,size_bytes,sha256,worm_level,rel_path\n");
        for row in rows {
            let m = &row.manifest;
            let worm = format!("{:?}", row.verified_worm_level);
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{}\n",
                csv_escape_field(&m.backup_id.to_string()),
                csv_escape_field(&m.database_name),
                csv_escape_field(m.backup_kind.as_str()),
                csv_escape_field(&m.created_at_utc.to_rfc3339()),
                m.archive_size_bytes,
                csv_escape_field(&m.archive_sha256),
                csv_escape_field(&worm),
                csv_escape_field(&row.rel_path),
            ));
        }
        Ok(csv)
    })
    .await
    .map_err(|e| format!("Failed to export backup inventory: {e}"))
    .and_then(|r| r);

    let csv = match csv_res {
        Ok(c) => c,
        Err(msg) => return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response(),
    };

    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm-backups.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

async fn export_config_toml(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    // Always redact webhook URLs, Dead-Man's-Switch tokens, and URL userinfo on export (#119).
    let body = redact_config_for_preview(&cfg);
    (
        [
            (header::CONTENT_TYPE, "application/toml; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm.toml\"",
            ),
        ],
        body,
    )
        .into_response()
}

async fn export_restore_tests_json(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let st = Arc::clone(&state);
    let body = tokio::task::spawn_blocking(move || {
        let tests = {
            let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
            cat.list_restore_tests(1_000).unwrap_or_default()
        };
        serde_json::to_string_pretty(&tests).unwrap_or_else(|_| "[]".to_string())
    })
    .await
    .unwrap_or_else(|_| "[]".to_string());
    (
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm-restore-tests.json\"",
            ),
        ],
        body,
    )
        .into_response()
}

fn render_template<T: Template>(tmpl: T) -> Html<String> {
    match tmpl.render() {
        Ok(html) => Html(html),
        Err(err) => Html(format!("<h1>Template render error</h1><pre>{err}</pre>")),
    }
}

fn fmt_opt_time(t: Option<DateTime<Utc>>) -> String {
    t.map_or_else(
        || "—".to_string(),
        |dt| dt.format("%Y-%m-%d %H:%M").to_string(),
    )
}

fn vendor_profile_slug(profile: NasVendorProfile) -> &'static str {
    match profile {
        NasVendorProfile::SynologyWriteOnce => "synology_write_once",
        NasVendorProfile::UbiquitiUniFiEnas => "ubiquiti_unifi_enas",
        NasVendorProfile::UbiquitiUniFiUnas => "ubiquiti_unifi_unas",
        NasVendorProfile::TrueNas => "truenas",
        NasVendorProfile::S3ObjectLock => "s3_object_lock",
        NasVendorProfile::GenericSmb => "generic_smb",
        NasVendorProfile::LocalUsbOffline => "local_usb_offline",
    }
}

fn parse_vendor_profile(raw: &str) -> NasVendorProfile {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ubiquiti_unifi_enas" => NasVendorProfile::UbiquitiUniFiEnas,
        "ubiquiti_unifi_unas" => NasVendorProfile::UbiquitiUniFiUnas,
        "truenas" => NasVendorProfile::TrueNas,
        "s3_object_lock" => NasVendorProfile::S3ObjectLock,
        "generic_smb" => NasVendorProfile::GenericSmb,
        "local_usb_offline" => NasVendorProfile::LocalUsbOffline,
        _ => NasVendorProfile::SynologyWriteOnce,
    }
}

fn build_connection_views(cfg: &DaemonConfig) -> Vec<DbmsConnectionView> {
    let vault = SecretVault::load(&cfg.data_dir).unwrap_or_default();
    build_connection_views_with_vault(cfg, &vault)
}

fn build_connection_views_with_vault(
    cfg: &DaemonConfig,
    vault: &SecretVault,
) -> Vec<DbmsConnectionView> {
    cfg.connections
        .iter()
        .map(|c| {
            let endpoint = match (&c.instance_name, c.port) {
                (Some(inst), _) => format!("{}\\{inst}", c.host),
                (None, Some(p)) => format!("{}:{p}", c.host),
                (None, None) => c.host.clone(),
            };
            let secret_ready = if c.windows_auth {
                true
            } else {
                let env_name = c
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                vault.source_for(env_name).is_configured()
            };
            let auth = if c.windows_auth {
                "Windows SSPI".to_string()
            } else {
                format!(
                    "{} (env: {})",
                    c.username.as_deref().unwrap_or("—"),
                    c.password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD")
                )
            };
            let engine_slug = match c.engine {
                DatabaseEngine::MsSql => "mssql",
                DatabaseEngine::PostgreSql => "postgresql",
            }
            .to_string();
            DbmsConnectionView {
                id: c.id.clone(),
                name: c.name.clone(),
                engine: format!("{:?}", c.engine),
                engine_slug,
                host: c.host.clone(),
                port_input: c.port.map(|p| p.to_string()).unwrap_or_default(),
                instance_name: c.instance_name.clone().unwrap_or_default(),
                username: c.username.clone().unwrap_or_default(),
                password_env: c.password_env.clone().unwrap_or_default(),
                windows_auth: c.windows_auth,
                endpoint,
                encrypt_connection: c.encrypt_connection,
                trust_server_certificate: c.trust_server_certificate,
                auth,
                secret_ready,
            }
        })
        .collect()
}

fn build_job_summary_views(cfg: &DaemonConfig, locale: Locale) -> Vec<BackupJobSummaryView> {
    let now = Utc::now();
    let full_act = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    cfg.jobs
        .iter()
        .map(|j| {
            let conn_name = cfg
                .connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(&j.connection_id))
                .map(|c| c.name.clone())
                .unwrap_or_else(|| {
                    if j.connection_id.is_empty() {
                        "—".to_string()
                    } else {
                        j.connection_id.clone()
                    }
                });
            let databases_label = match j.selection_mode {
                DatabaseSelectionMode::AllNonSystem => match locale {
                    Locale::De => "Alle Nicht-System-DBs".to_string(),
                    Locale::En => "All Non-System DBs".to_string(),
                },
                DatabaseSelectionMode::Selected => {
                    if j.selected_databases.is_empty() {
                        "—".to_string()
                    } else if j.selected_databases.len() <= 3 {
                        j.selected_databases.join(", ")
                    } else {
                        format!(
                            "{} (+{})",
                            j.selected_databases[..2].join(", "),
                            j.selected_databases.len() - 2
                        )
                    }
                }
            };
            let mut dest = j.destination_label.clone();
            if let Some(ref local_cp) = j.options.local_backup_copy_dir {
                dest.push_str(&format!(" + {}", local_cp.display()));
            }
            let schedule_label = format!(
                "FULL /{}h ({:02}:{:02} UTC) · DIFF {} · LOG {}",
                j.schedule.full_interval_hours,
                j.schedule.full_hour_utc,
                j.schedule.full_minute_utc,
                if j.schedule.diff_enabled {
                    format!("/{}h", j.schedule.diff_interval_hours)
                } else {
                    "off".to_string()
                },
                if j.schedule.log_enabled {
                    format!("/{}m", j.schedule.log_interval_minutes)
                } else {
                    "off".to_string()
                }
            );
            let next_run_label = next_job_action_after(&j.schedule, cfg.mode, full_act, now)
                .map_or_else(
                    || "—".to_string(),
                    |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
                );
            let fmt_str = match j.compression.format {
                ArchiveFormat::SevenZip => format!("7-Zip L{}", j.compression.level),
                ArchiveFormat::Zip => format!("ZIP L{}", j.compression.level),
                ArchiveFormat::None => "None".to_string(),
            };
            let compression_label =
                if j.compression.encrypt && j.compression.format != ArchiveFormat::None {
                    format!("{fmt_str} + AES-256")
                } else {
                    fmt_str
                };
            let mut flags = Vec::new();
            if j.options.one_db_at_a_time {
                flags.push("1-by-1");
            }
            if j.options.checksum {
                flags.push("CHECKSUM");
            }
            if j.options.verify_after_backup {
                flags.push("VERIFY");
            }
            if j.options.copy_only {
                flags.push("COPY_ONLY");
            }
            BackupJobSummaryView {
                id_url: percent_encode_query_value(&j.id),
                id: j.id.clone(),
                name: j.name.clone(),
                enabled: j.enabled,
                connection_name: conn_name,
                databases_label,
                destination_label: dest,
                schedule_label,
                next_run_label,
                compression_label,
                options_label: flags.join(" · "),
            }
        })
        .collect()
}

fn build_job_editor_view(job: &BackupJobConfig) -> JobEditorView {
    let has_wd =
        |d: u32| job.schedule.run_weekdays.is_empty() || job.schedule.run_weekdays.contains(&d);
    JobEditorView {
        id: job.id.clone(),
        name: job.name.clone(),
        enabled: job.enabled,
        connection_id: job.connection_id.clone(),
        selection_mode: match job.selection_mode {
            DatabaseSelectionMode::AllNonSystem => "all_non_system",
            DatabaseSelectionMode::Selected => "selected",
        }
        .to_string(),
        selected_databases_csv: job.selected_databases.join(", "),
        show_system_databases: job.show_system_databases,
        destination_label: job.destination_label.clone(),
        local_backup_copy_dir: job
            .options
            .local_backup_copy_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        full_interval_hours: job.schedule.full_interval_hours,
        full_hour_utc: job.schedule.full_hour_utc,
        full_minute_utc: job.schedule.full_minute_utc,
        diff_enabled: job.schedule.diff_enabled,
        diff_interval_hours: job.schedule.diff_interval_hours,
        diff_start_hour_utc: job.schedule.diff_start_hour_utc,
        diff_end_hour_utc: job.schedule.diff_end_hour_utc,
        diff_minute_utc: job.schedule.diff_minute_utc,
        log_enabled: job.schedule.log_enabled,
        log_interval_minutes: job.schedule.log_interval_minutes,
        log_offset_minute: job.schedule.log_offset_minute,
        wd_1: has_wd(1),
        wd_2: has_wd(2),
        wd_3: has_wd(3),
        wd_4: has_wd(4),
        wd_5: has_wd(5),
        wd_6: has_wd(6),
        wd_7: has_wd(7),
        days_of_month_csv: job
            .schedule
            .days_of_month
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        first_full_start_iso: job
            .schedule
            .first_full_start_utc
            .map(|t| t.to_rfc3339())
            .unwrap_or_default(),
        run_missed_backups: job.schedule.run_missed_backups,
        restore_test_enabled: job.schedule.restore_test_enabled,
        restore_test_weekday: job.schedule.restore_test_weekday,
        restore_test_hour_utc: job.schedule.restore_test_hour_utc,
        restore_test_minute_utc: job.schedule.restore_test_minute_utc,
        notify_on_failure: job.notifications.notify_on_failure,
        notify_on_success: job.notifications.notify_on_success,
        send_email_confirmation: job.notifications.send_email_confirmation,
        dead_man_switch_url: job
            .notifications
            .dead_man_switch_url
            .clone()
            .unwrap_or_default(),
        archive_format: match job.compression.format {
            ArchiveFormat::SevenZip => "seven_zip",
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::None => "none",
        }
        .to_string(),
        compression_level: job.compression.level,
        compression_priority: match job.compression.priority {
            CompressionPriority::Low => "low",
            CompressionPriority::BelowNormal => "below_normal",
            CompressionPriority::Normal => "normal",
            CompressionPriority::High => "high",
        }
        .to_string(),
        filename_template: job.compression.filename_template.clone(),
        custom_7z_switches: job.compression.custom_7z_switches.join(" "),
        encrypt: job.compression.encrypt,
        password_env: job.compression.password_env.clone(),
        scripts_enabled: job.scripts.enabled,
        before_backup_sql: job.scripts.before_backup_sql.clone().unwrap_or_default(),
        after_backup_sql: job.scripts.after_backup_sql.clone().unwrap_or_default(),
        before_backup_script: job.scripts.before_backup_script.clone().unwrap_or_default(),
        after_backup_script: job.scripts.after_backup_script.clone().unwrap_or_default(),
        script_timeout_secs: job.scripts.timeout_secs,
        temp_staging_dir: job
            .options
            .temp_staging_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        subfolder_per_database: job.options.subfolder_per_database,
        one_db_at_a_time: job.options.one_db_at_a_time,
        checksum: job.options.checksum,
        verify_after_backup: job.options.verify_after_backup,
        copy_only: job.options.copy_only,
        ignore_offline_databases: job.options.ignore_offline_databases,
        sql_compression: match job.options.sql_compression {
            SqlServerCompressionMode::DoNotCompress => "do_not_compress",
            SqlServerCompressionMode::Compress => "compress",
            SqlServerCompressionMode::ServerDefault => "server_default",
        }
        .to_string(),
        broken_chain_behavior: match job.options.broken_chain_behavior {
            BrokenChainBehavior::GenerateWarning => "generate_warning",
            BrokenChainBehavior::GenerateError => "generate_error",
            BrokenChainBehavior::MakeFullBackup => "make_full_backup",
        }
        .to_string(),
    }
}

fn build_restore_task_views(cfg: &DaemonConfig, locale: Locale) -> Vec<RestoreTaskView> {
    let sb_state = StandbyStateStore::load(&cfg.data_dir);
    cfg.restore_tasks
        .iter()
        .map(|t| {
            let conn = cfg
                .connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(&t.target_connection_id));
            let conn_name = conn
                .map(|c| c.name.clone())
                .unwrap_or_else(|| t.target_connection_id.clone());
            let is_mssql = conn.is_some_and(|c| c.engine == DatabaseEngine::MsSql);
            let mode = match t.restore_mode {
                RestoreMirrorMode::Recovery => "recovery",
                RestoreMirrorMode::NoRecovery => "no_recovery",
                RestoreMirrorMode::Standby => "standby",
            }
            .to_string();
            let can_promote = is_mssql
                && matches!(
                    t.restore_mode,
                    RestoreMirrorMode::NoRecovery | RestoreMirrorMode::Standby
                );
            let checkdb_hour_label = if !t.verify_checkdb {
                match locale {
                    Locale::De => "Aus".to_string(),
                    Locale::En => "Off".to_string(),
                }
            } else if let Some(h) = t.checkdb_hour_utc {
                format!("{h:02}:00 UTC")
            } else {
                match locale {
                    Locale::De => "Nach jedem FULL".to_string(),
                    Locale::En => "After every FULL".to_string(),
                }
            };
            let entries = sb_state.entries_for_task(&t.id);
            let last_sync_label =
                fmt_opt_time(entries.iter().filter_map(|e| e.last_sync_utc).max());
            let covered_until_label =
                fmt_opt_time(entries.iter().filter_map(|e| e.covered_until_utc).min());
            let total_entries = entries.len();
            let passed_count = entries
                .iter()
                .filter(|e| e.last_checkdb_passed == Some(true))
                .count();
            let any_checkdb_failed = entries.iter().any(|e| e.last_checkdb_passed == Some(false));
            let all_checkdb_passed = total_entries > 0 && passed_count == total_entries;
            let last_checkdb_time = entries.iter().filter_map(|e| e.last_checkdb_utc).min();
            let (last_checkdb_badge_class, last_checkdb_label) = if any_checkdb_failed {
                (
                    "badge-err".to_string(),
                    match locale {
                        Locale::De => {
                            format!("CHECKDB FEHLER ({})", fmt_opt_time(last_checkdb_time))
                        }
                        Locale::En => {
                            format!("CHECKDB FAILED ({})", fmt_opt_time(last_checkdb_time))
                        }
                    },
                )
            } else if all_checkdb_passed {
                (
                    "badge-ok".to_string(),
                    format!("CHECKDB OK ({})", fmt_opt_time(last_checkdb_time)),
                )
            } else if passed_count > 0 {
                (
                    "badge-warn".to_string(),
                    match locale {
                        Locale::De => format!("CHECKDB TEILWEISE ({passed_count}/{total_entries})"),
                        Locale::En => format!("CHECKDB PARTIAL ({passed_count}/{total_entries})"),
                    },
                )
            } else {
                (
                    "badge-info".to_string(),
                    match locale {
                        Locale::De => "Noch nicht geprüft".to_string(),
                        Locale::En => "Not verified yet".to_string(),
                    },
                )
            };
            let last_error = entries
                .iter()
                .filter_map(|e| {
                    e.last_error
                        .as_deref()
                        .map(|err| format!("[{}] {err}", e.target_database))
                })
                .take(3)
                .collect::<Vec<_>>()
                .join(" | ");

            RestoreTaskView {
                id: t.id.clone(),
                name: t.name.clone(),
                enabled: t.enabled,
                source_job_id: t.source_job_id.clone().unwrap_or_default(),
                source_database: t.source_database.clone(),
                source_worm_subdir: t.source_worm_subdir.clone(),
                target_connection_id: t.target_connection_id.clone(),
                target_connection_name: conn_name,
                target_database_name: t.target_database_name.clone().unwrap_or_default(),
                restore_mode: mode,
                relocate_data_dir: t
                    .relocate_data_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                overwrite_existing: t.overwrite_existing,
                run_after_backup: t.run_after_backup,
                poll_interval_minutes: t.poll_interval_minutes,
                verify_checkdb: t.verify_checkdb,
                checkdb_hour_input: t
                    .checkdb_hour_utc
                    .map(|h| h.to_string())
                    .unwrap_or_default(),
                checkdb_hour_label,
                last_sync_label,
                covered_until_label,
                last_checkdb_badge_class,
                last_checkdb_label,
                last_error,
                can_promote,
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn render_backup_jobs_page(
    cfg: &DaemonConfig,
    csrf_token: &str,
    locale: Locale,
    theme: Theme,
    edit_id: Option<&str>,
    force_new: bool,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    render_backup_jobs_page_with_draft(
        cfg,
        csrf_token,
        locale,
        theme,
        edit_id,
        force_new,
        None,
        status_message,
        status_is_error,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_backup_jobs_page_with_draft(
    cfg: &DaemonConfig,
    csrf_token: &str,
    locale: Locale,
    theme: Theme,
    edit_id: Option<&str>,
    force_new: bool,
    draft_job: Option<BackupJobConfig>,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    let chrome = UiChrome::build(locale, theme, cfg.mode);
    let mut default_job = BackupJobConfig::default();
    if let Some(first_conn) = cfg.connections.first() {
        default_job.connection_id = first_conn.id.clone();
    }
    let (editing_job, show_editor) = if let Some(draft) = draft_job {
        (draft, true)
    } else if let Some(id) = edit_id {
        if let Some(found) = cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(id)) {
            (found.clone(), true)
        } else {
            (default_job, true)
        }
    } else if force_new || cfg.jobs.is_empty() {
        default_job.id = String::new();
        (default_job, true)
    } else {
        (default_job, false)
    };
    let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();
    let archive_pw_set = vault_snap
        .source_for(&editing_job.compression.password_env)
        .is_configured();

    render_template(BackupJobsTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/backup-jobs".to_string(),
        page_title: if locale == Locale::De {
            "Backup-Jobs"
        } else {
            "Backup Jobs"
        }
        .to_string(),
        csrf_token: csrf_token.to_string(),
        status_message,
        status_is_error,
        jobs: build_job_summary_views(cfg, locale),
        connections: build_connection_views_with_vault(cfg, &vault_snap),
        editing: build_job_editor_view(&editing_job),
        show_editor,
        smtp_configured: cfg.notify.smtp.is_some(),
        archive_pw_set,
    })
}

async fn backup_jobs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    render_backup_jobs_page(
        &cfg,
        &state.csrf_token,
        locale,
        theme,
        params.edit.as_deref(),
        params.new.is_some(),
        String::new(),
        false,
    )
}

async fn save_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let mut numeric_err: Option<String> = None;
    let parse_u32_field = |k: &str, default: u32, err_slot: &mut Option<String>| -> u32 {
        match get_s(k) {
            None => default,
            Some(raw) => match raw.parse::<u32>() {
                Ok(v) => v,
                Err(_) => {
                    if err_slot.is_none() {
                        *err_slot =
                            Some(format!("Invalid integer for '{k}': '{raw}' (op={op_id})"));
                    }
                    default
                }
            },
        }
    };
    let parse_u64_field = |k: &str, default: u64, err_slot: &mut Option<String>| -> u64 {
        match get_s(k) {
            None => default,
            Some(raw) => match raw.parse::<u64>() {
                Ok(v) => v,
                Err(_) => {
                    if err_slot.is_none() {
                        *err_slot =
                            Some(format!("Invalid integer for '{k}': '{raw}' (op={op_id})"));
                    }
                    default
                }
            },
        }
    };

    let name = get_s("name").unwrap_or_else(|| "Backup Job".to_string());
    let editing_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = editing_id.is_none();
    let id = editing_id.unwrap_or_else(|| slugify_id(&name));
    let connection_id = get_s("connection_id").unwrap_or_default();

    // Collect selected databases from BOTH checkboxes (`selected_db`) and comma/newline text box (`selected_databases_csv`)
    let mut selected_set = BTreeSet::new();
    let mut selected_databases = Vec::new();
    for db in extract_all_urlencoded_fields(&body, "selected_db") {
        let trimmed = db.trim().to_string();
        if !trimmed.is_empty() && selected_set.insert(trimmed.to_ascii_lowercase()) {
            selected_databases.push(trimmed);
        }
    }
    if let Some(csv) = get_s("selected_databases_csv") {
        for part in csv.split([',', '\n', ';']) {
            let trimmed = part.trim().to_string();
            if !trimmed.is_empty() && selected_set.insert(trimmed.to_ascii_lowercase()) {
                selected_databases.push(trimmed);
            }
        }
    }

    let mut run_weekdays = Vec::new();
    for raw in extract_all_urlencoded_fields(&body, "run_weekdays") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.parse::<u32>() {
            Ok(w) => run_weekdays.push(w),
            Err(_) => {
                if numeric_err.is_none() {
                    numeric_err = Some(format!(
                        "Invalid weekday value '{trimmed}' (expected 1..=7, op={op_id})"
                    ));
                }
            }
        }
    }
    let mut days_of_month = Vec::new();
    if let Some(raw) = get_s("days_of_month_csv") {
        for part in raw.split([',', ' ', ';']) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.parse::<u32>() {
                Ok(d) => days_of_month.push(d),
                Err(_) => {
                    if numeric_err.is_none() {
                        numeric_err = Some(format!(
                            "Invalid day-of-month value '{trimmed}' (expected 1..=31, op={op_id})"
                        ));
                    }
                }
            }
        }
    }

    let (first_full_start_utc, first_full_err) = match get_s("first_full_start_iso") {
        Some(raw) => match DateTime::parse_from_rfc3339(&raw) {
            Ok(dt) => (Some(dt.with_timezone(&Utc)), None),
            Err(e) => (
                None,
                Some(format!(
                    "Invalid First Full Start timestamp (use RFC3339 UTC, e.g. 2026-12-20T01:05:00Z): {e}"
                )),
            ),
        },
        None => (None, None),
    };

    let (custom_7z_switches, switches_err) = match get_s("custom_7z_switches") {
        Some(raw) => match parse_and_validate_7z_switches(&raw) {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(format!("Rejected 7-Zip switches: {e}"))),
        },
        None => (Vec::new(), None),
    };

    let split_volume_mb = match get_s("split_volume_mb") {
        None => None,
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                if numeric_err.is_none() {
                    numeric_err = Some(format!(
                        "Invalid integer for 'split_volume_mb': '{raw}' (op={op_id})"
                    ));
                }
                None
            }
        },
    };

    let job = BackupJobConfig {
        id: id.clone(),
        name: name.clone(),
        enabled: get_b("enabled"),
        connection_id,
        selection_mode: match get_s("selection_mode").as_deref() {
            Some("all_non_system") => DatabaseSelectionMode::AllNonSystem,
            _ => DatabaseSelectionMode::Selected,
        },
        selected_databases,
        show_system_databases: get_b("show_system_databases"),
        destination_label: get_s("destination_label").unwrap_or_else(|| "primary-nas".to_string()),
        schedule: JobScheduleConfig {
            full_interval_hours: parse_u32_field("full_interval_hours", 24, &mut numeric_err),
            full_hour_utc: parse_u32_field("full_hour_utc", 1, &mut numeric_err),
            full_minute_utc: parse_u32_field("full_minute_utc", 5, &mut numeric_err),
            diff_enabled: get_b("diff_enabled"),
            diff_interval_hours: parse_u32_field("diff_interval_hours", 4, &mut numeric_err),
            diff_start_hour_utc: parse_u32_field("diff_start_hour_utc", 5, &mut numeric_err),
            diff_end_hour_utc: parse_u32_field("diff_end_hour_utc", 21, &mut numeric_err),
            diff_minute_utc: parse_u32_field("diff_minute_utc", 5, &mut numeric_err),
            log_enabled: get_b("log_enabled"),
            log_interval_minutes: parse_u32_field("log_interval_minutes", 10, &mut numeric_err),
            log_offset_minute: parse_u32_field("log_offset_minute", 5, &mut numeric_err),
            run_weekdays,
            days_of_month,
            first_full_start_utc,
            run_missed_backups: get_b("run_missed_backups"),
            restore_test_enabled: get_b("restore_test_enabled"),
            restore_test_weekday: parse_u32_field("restore_test_weekday", 7, &mut numeric_err),
            restore_test_hour_utc: parse_u32_field("restore_test_hour_utc", 6, &mut numeric_err),
            restore_test_minute_utc: parse_u32_field(
                "restore_test_minute_utc",
                5,
                &mut numeric_err,
            ),
        },
        compression: CompressionOptions {
            format: match get_s("archive_format").as_deref() {
                Some("zip") => ArchiveFormat::Zip,
                Some("none") => ArchiveFormat::None,
                _ => ArchiveFormat::SevenZip,
            },
            level: parse_u32_field("compression_level", 3, &mut numeric_err).min(255) as u8,
            priority: match get_s("compression_priority").as_deref() {
                Some("low") => CompressionPriority::Low,
                Some("normal") => CompressionPriority::Normal,
                Some("high") => CompressionPriority::High,
                _ => CompressionPriority::BelowNormal,
            },
            split_volume_mb,
            filename_template: get_s("filename_template")
                .unwrap_or_else(|| "{db}_{kind}_{timestamp}".to_string()),
            custom_7z_switches,
            encrypt: get_b("encrypt"),
            password_env: get_s("password_env")
                .unwrap_or_else(|| "DB2WORM_7Z_PASSWORD".to_string()),
        },
        scripts: CustomScriptsConfig {
            enabled: get_b("scripts_enabled"),
            before_backup_sql: get_s("before_backup_sql"),
            after_backup_sql: get_s("after_backup_sql"),
            before_backup_script: get_s("before_backup_script"),
            after_backup_script: get_s("after_backup_script"),
            timeout_secs: parse_u64_field("script_timeout_secs", 300, &mut numeric_err),
        },
        options: JobOptionsConfig {
            temp_staging_dir: get_s("temp_staging_dir").map(PathBuf::from),
            subfolder_per_database: get_b("subfolder_per_database"),
            one_db_at_a_time: get_b("one_db_at_a_time"),
            checksum: get_b("checksum"),
            verify_after_backup: get_b("verify_after_backup"),
            copy_only: get_b("copy_only"),
            ignore_offline_databases: get_b("ignore_offline_databases"),
            sql_compression: match get_s("sql_compression").as_deref() {
                Some("compress") => SqlServerCompressionMode::Compress,
                Some("server_default") => SqlServerCompressionMode::ServerDefault,
                _ => SqlServerCompressionMode::DoNotCompress,
            },
            broken_chain_behavior: match get_s("broken_chain_behavior").as_deref() {
                Some("generate_warning") => BrokenChainBehavior::GenerateWarning,
                Some("make_full_backup") => BrokenChainBehavior::MakeFullBackup,
                _ => BrokenChainBehavior::GenerateError,
            },
            local_backup_copy_dir: get_s("local_backup_copy_dir").map(PathBuf::from),
        },
        notifications: JobNotificationConfig {
            notify_on_failure: get_b("notify_on_failure"),
            notify_on_success: get_b("notify_on_success"),
            send_email_confirmation: get_b("send_email_confirmation"),
            dead_man_switch_url: get_s("dead_man_switch_url"),
        },
    };

    let draft_for_retry = |mut j: BackupJobConfig| {
        if is_creating {
            j.id = String::new();
        }
        j
    };

    if is_creating
        && current
            .jobs
            .iter()
            .any(|existing| existing.id.eq_ignore_ascii_case(&id))
    {
        return render_backup_jobs_page_with_draft(
            &current,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            None,
            true,
            Some(draft_for_retry(job)),
            format!(
                "Rejected backup job: a job with id '{id}' already exists. Edit the existing job or choose a distinct name (op={op_id})."
            ),
            true,
        )
        .into_response();
    }

    if let Some(err) = numeric_err.or(first_full_err).or(switches_err) {
        return render_backup_jobs_page_with_draft(
            &current,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            Some(&id),
            false,
            Some(draft_for_retry(job)),
            err,
            true,
        )
        .into_response();
    }

    // Enforce daemon-level DB2WORM_SCRIPTS_DIR confinement before enabling OS scripts via Web UI (#93).
    if job.scripts.enabled {
        let os_scripts = [
            job.scripts.before_backup_script.as_deref(),
            job.scripts.after_backup_script.as_deref(),
        ];
        if os_scripts
            .iter()
            .any(|s| s.is_some_and(|p| !p.trim().is_empty()))
        {
            let script_err = match configured_scripts_dir() {
                None => Some(format!(
                    "OS custom scripts cannot be enabled via Web UI unless {SCRIPTS_DIR_ENV} is configured in the daemon service environment (#93)."
                )),
                Some(root) => os_scripts
                    .iter()
                    .flatten()
                    .filter(|p| !p.trim().is_empty())
                    .find_map(|p| validate_script_path_in_root(p, &root).err()),
            };
            if let Some(reason) = script_err {
                return render_backup_jobs_page_with_draft(
                    &current,
                    &state.csrf_token,
                    ui_locale,
                    ui_theme,
                    Some(&id),
                    false,
                    Some(draft_for_retry(job)),
                    format!("Rejected custom OS script: {reason} (op={op_id})"),
                    true,
                )
                .into_response();
            }
        }
    }

    let mut candidate = current.clone();
    candidate.jobs.retain(|j| !j.id.eq_ignore_ascii_case(&id));
    candidate.jobs.push(job.clone());

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "jobs.save",
                    format!("Saved backup job '{name}' (id={id})"),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!("Backup-Job '{name}' gespeichert (op={op_id})."),
                Locale::En => format!("Saved backup job '{name}' (op={op_id})."),
            };
            render_backup_jobs_page(
                &candidate,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                None,
                false,
                msg,
                false,
            )
            .into_response()
        }
        Err(err) => render_backup_jobs_page_with_draft(
            &current,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            Some(&id),
            false,
            Some(draft_for_retry(job)),
            format!("Rejected backup job: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn delete_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let mut candidate = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&candidate, &headers, Some(&params));
    candidate
        .jobs
        .retain(|j| !j.id.eq_ignore_ascii_case(id.trim()));
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "jobs.delete",
                    format!("Deleted backup job '{id}'"),
                ));
            }
            render_backup_jobs_page(
                &candidate,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                None,
                false,
                format!("Deleted backup job '{id}' (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => render_backup_jobs_page(
            &state.config_snapshot(),
            &state.csrf_token,
            ui_locale,
            ui_theme,
            None,
            false,
            format!("Failed to delete backup job: {err}"),
            true,
        )
        .into_response(),
    }
}

async fn run_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    if !cfg
        .jobs
        .iter()
        .any(|j| j.id.eq_ignore_ascii_case(id.trim()))
    {
        let msg = match ui_locale {
            Locale::De => format!("Backup-Job '{id}' existiert nicht in der Konfiguration."),
            Locale::En => format!("Backup job '{id}' does not exist in configuration."),
        };
        return render_backup_jobs_page(
            &cfg,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            None,
            false,
            msg,
            true,
        )
        .into_response();
    }
    let action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    // Route through JobCoordinator so execution_lock, /jobs/{id}, /health running_jobs,
    // graceful shutdown drain, and OperationId stay unified (#88).
    let op_id = state
        .coordinator
        .spawn_named_job(Arc::clone(&state), id.clone(), action);
    let msg = match ui_locale {
        Locale::De => format!(
            "Backup-Job '{id}' wurde im Hintergrund gestartet ({action:?}, op={op_id}). Status unter /jobs/{op_id} oder Verlauf."
        ),
        Locale::En => format!(
            "Backup job '{id}' started in the background ({action:?}, op={op_id}). Inspect /jobs/{op_id} or History for progress."
        ),
    };
    render_backup_jobs_page(
        &cfg,
        &state.csrf_token,
        ui_locale,
        ui_theme,
        None,
        false,
        msg,
        false,
    )
    .into_response()
}

async fn save_server_and_smtp_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };

    if let Some(name) = get_s("server_name") {
        candidate.server.server_name = name;
    }
    if let Some(tz) = get_s("timezone") {
        candidate.server.timezone = tz;
    }
    candidate.server.health_check_enabled = get_b("health_check_enabled");
    if let Some(raw_min) = get_s("min_free_disk_gb") {
        match raw_min.parse::<u64>() {
            Ok(min_gb) => candidate.server.min_free_disk_gb = min_gb,
            Err(_) => {
                return render_settings_page_async(
                    current,
                    state.config_path.clone(),
                    state.csrf_token.clone(),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected server/SMTP settings: invalid min_free_disk_gb '{raw_min}' (op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        }
    }
    candidate.server.alert_on_server_down = get_b("alert_on_server_down");
    candidate.server.alert_on_db_health_error = get_b("alert_on_db_health_error");

    if let Some(smtp_host) = get_s("smtp_host") {
        let port = match get_s("smtp_port") {
            None => 587,
            Some(raw) => match raw.parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    return render_settings_page_async(
                        current,
                        state.config_path.clone(),
                        state.csrf_token.clone(),
                        ui_locale,
                        ui_theme,
                        format!(
                            "Rejected server/SMTP settings: invalid smtp_port '{raw}' (1..=65535, op={op_id})"
                        ),
                        true,
                    )
                    .await
                    .into_response();
                }
            },
        };
        let to: Vec<String> = get_s("smtp_to")
            .map(|raw| {
                raw.split([',', ';', '\n'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let tls_mode = match get_s("smtp_tls_mode").as_deref() {
            Some("start_tls") => SmtpTlsMode::StartTls,
            Some("implicit_tls") => SmtpTlsMode::ImplicitTls,
            Some("none") => SmtpTlsMode::None,
            _ => SmtpTlsMode::Auto,
        };
        candidate.notify.smtp = Some(SmtpConfig {
            host: smtp_host,
            port,
            username: get_s("smtp_username").unwrap_or_default(),
            password: None,
            from: get_s("smtp_from").unwrap_or_default(),
            to,
            tls_mode,
        });
    } else if extract_urlencoded_field(&body, "smtp_host").is_some() {
        candidate.notify.smtp = None;
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "settings.server_smtp",
                    format!(
                        "Updated server '{}' health checks & SMTP settings",
                        candidate.server.server_name
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!("Server- & E-Mail-Einstellungen gespeichert (op={op_id})."),
                Locale::En => format!("Server & SMTP settings saved (op={op_id})."),
            };
            render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                msg,
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!("Rejected server/SMTP settings: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn save_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let engine = match get_s("engine").as_deref() {
        Some("postgresql") | Some("postgres") => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let name = get_s("name").unwrap_or_else(|| "DBMS Server".to_string());
    let explicit_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = explicit_id.is_none();
    let id = explicit_id.unwrap_or_else(|| slugify_id(&name));
    if is_creating
        && current
            .connections
            .iter()
            .any(|c| c.id.eq_ignore_ascii_case(&id))
    {
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!(
                "Rejected DBMS connection: a connection with id '{id}' already exists. Choose a distinct name or remove the existing connection first (op={op_id})."
            ),
            true,
        )
        .into_response();
    }
    let prev = current
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&id));
    let windows_auth = engine == DatabaseEngine::MsSql && get_b("windows_auth");
    let vault_pw_raw =
        extract_urlencoded_field(&body, "vault_password").filter(|s| !s.trim().is_empty());
    let mut password_env = get_s("password_env");
    if !windows_auth && vault_pw_raw.is_some() && password_env.is_none() {
        password_env = Some(derive_db_secret_key(&id));
    }
    let port = match get_s("port") {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return render_settings_page_async(
                    current,
                    state.config_path.clone(),
                    state.csrf_token.clone(),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected DBMS connection: invalid port '{raw}' (1..=65535, op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let conn = DbmsConnectionConfig {
        id: id.clone(),
        name: name.clone(),
        engine,
        host: get_s("host").unwrap_or_else(|| "127.0.0.1".to_string()),
        port,
        instance_name: get_s("instance_name"),
        windows_auth,
        username: get_s("username"),
        password_env: password_env.clone(),
        encrypt_connection: get_b("encrypt_connection"),
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && get_b("trust_server_certificate"),
        ca_cert_path: get_s("ca_cert_path")
            .map(PathBuf::from)
            .or_else(|| prev.and_then(|p| p.ca_cert_path.clone())),
        sql_server_staging_dir: get_s("sql_server_staging_dir")
            .map(PathBuf::from)
            .or_else(|| prev.and_then(|p| p.sql_server_staging_dir.clone())),
        enabled: prev.is_none_or(|p| p.enabled),
    };
    let mut candidate = current.clone();
    candidate
        .connections
        .retain(|c| !c.id.eq_ignore_ascii_case(&id));
    candidate.connections.push(conn);

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            let mut vault_err: Option<String> = None;
            if !windows_auth
                && let (Some(key), Some(raw_pw)) = (password_env.clone(), vault_pw_raw.clone())
            {
                let dd = candidate.data_dir.clone();
                match tokio::task::spawn_blocking(move || save_secret(&dd, &key, &raw_pw)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => vault_err = Some(e.to_string()),
                    Err(e) => vault_err = Some(e.to_string()),
                }
            }
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "connections.save",
                    format!("Saved DBMS connection '{name}' (id={id})"),
                ));
            }
            let (msg, is_err) = if let Some(ve) = vault_err {
                (
                    match ui_locale {
                        Locale::De => format!(
                            "DBMS-Verbindung '{name}' gespeichert, aber Tresor-Speicherung des Passworts fehlgeschlagen: {ve} (op={op_id})"
                        ),
                        Locale::En => format!(
                            "Saved DBMS connection '{name}', but storing password in Secret Vault failed: {ve} (op={op_id})"
                        ),
                    },
                    true,
                )
            } else {
                (
                    match ui_locale {
                        Locale::De => format!("DBMS-Verbindung '{name}' gespeichert (op={op_id})."),
                        Locale::En => format!("Saved DBMS connection '{name}' (op={op_id})."),
                    },
                    false,
                )
            };
            render_settings_page_async(
                candidate,
                state.config_path.clone(),
                state.csrf_token.clone(),
                ui_locale,
                ui_theme,
                msg,
                is_err,
            )
            .await
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!("Rejected DBMS connection: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn remove_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate
        .connections
        .retain(|c| !c.id.eq_ignore_ascii_case(id.trim()));
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "connections.remove",
                    format!("Removed DBMS connection '{id}'"),
                ));
            }
            render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                ui_locale,
                ui_theme,
                format!("Removed DBMS connection '{id}' (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            ui_locale,
            ui_theme,
            format!("Cannot remove DBMS connection '{id}': {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn save_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let name = get_s("name").unwrap_or_else(|| "Standby Mirror Task".to_string());
    let explicit_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = explicit_id.is_none();
    let id = explicit_id.unwrap_or_else(|| slugify_id(&name));
    if is_creating
        && current
            .restore_tasks
            .iter()
            .any(|t| t.id.eq_ignore_ascii_case(&id))
    {
        return render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!(
                "Rejected restore task: a task with id '{id}' already exists. Edit it or choose a distinct name (op={op_id})."
            ),
            true,
        )
        .await
        .into_response();
    }
    let checkdb_hour_utc = match get_s("checkdb_hour_utc") {
        None => None,
        Some(raw) => match raw.parse::<u32>() {
            Ok(h) => Some(h),
            Err(_) => {
                return render_restore_page_async(
                    Arc::clone(&state),
                    current,
                    UiParams::default(),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected restore task: checkdb_hour_utc must be an integer 0..23 or blank (op={op_id})."
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let poll_interval_minutes = match get_s("poll_interval_minutes") {
        None => 0,
        Some(raw) => match raw.parse::<u32>() {
            Ok(m) => m,
            Err(_) => {
                return render_restore_page_async(
                    Arc::clone(&state),
                    current,
                    UiParams::default(),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected restore task: poll_interval_minutes must be a non-negative integer (op={op_id})."
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let task = RestoreMirrorTaskConfig {
        id: id.clone(),
        name: name.clone(),
        enabled: get_b("enabled"),
        source_job_id: get_s("source_job_id"),
        source_database: get_s("source_database").unwrap_or_else(|| "*".to_string()),
        source_worm_subdir: get_s("source_worm_subdir")
            .unwrap_or_else(|| current.storage.subdir.clone()),
        target_connection_id: get_s("target_connection_id").unwrap_or_default(),
        target_database_name: get_s("target_database_name"),
        restore_mode: match get_s("restore_mode").as_deref() {
            Some("no_recovery") => RestoreMirrorMode::NoRecovery,
            Some("standby") => RestoreMirrorMode::Standby,
            _ => RestoreMirrorMode::Recovery,
        },
        relocate_data_dir: get_s("relocate_data_dir").map(PathBuf::from),
        overwrite_existing: get_b("overwrite_existing"),
        run_after_backup: get_b("run_after_backup"),
        poll_interval_minutes,
        verify_checkdb: get_b("verify_checkdb"),
        checkdb_hour_utc,
    };
    let mut candidate = current.clone();
    candidate
        .restore_tasks
        .retain(|t| !t.id.eq_ignore_ascii_case(&id));
    candidate.restore_tasks.push(task);

    let redirect_loc = format!(
        "/restore?lang={}&theme={}#section-standby",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.save",
                    format!("Saved standby restore task '{name}' (id={id})"),
                ));
            }
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Rejected restore task: {err} (op={op_id})"),
            true,
        )
        .await
        .into_response(),
    }
}

async fn toggle_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    let Some(task) = candidate
        .restore_tasks
        .iter_mut()
        .find(|t| t.id.eq_ignore_ascii_case(id.trim()))
    else {
        return render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Standby restore task '{id}' not found (op={op_id})."),
            true,
        )
        .await
        .into_response();
    };
    task.enabled = !task.enabled;
    let new_enabled = task.enabled;
    let redirect_loc = format!(
        "/restore?lang={}&theme={}#section-standby",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate;
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.toggle",
                    format!("Toggled standby restore task '{id}' enabled={new_enabled}"),
                ));
            }
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Failed to update restore task '{id}': {err} (op={op_id})"),
            true,
        )
        .await
        .into_response(),
    }
}

async fn delete_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate
        .restore_tasks
        .retain(|t| !t.id.eq_ignore_ascii_case(id.trim()));
    let redirect_loc = format!(
        "/restore?lang={}&theme={}#section-standby",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate;
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "restore_tasks.delete",
                format!("Deleted standby restore task '{id}'"),
            ));
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Failed to delete restore task '{id}': {err} (op={op_id})"),
            true,
        )
        .await
        .into_response(),
    }
}

async fn run_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    dispatch_restore_task_action(state, headers, params, body, false).await
}

async fn verify_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    dispatch_restore_task_action(state, headers, params, body, true).await
}

async fn dispatch_restore_task_action(
    state: Arc<AppState>,
    headers: HeaderMap,
    params: UiParams,
    body: String,
    force_verify: bool,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(id.trim()))
        .cloned()
    else {
        return render_restore_page_async(
            Arc::clone(&state),
            cfg,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Standby restore task '{id}' not found."),
            true,
        )
        .await
        .into_response();
    };
    let op_id =
        state
            .coordinator
            .spawn_standby_task(Arc::clone(&state), task.id.clone(), force_verify);
    let msg = match (ui_locale, force_verify) {
        (Locale::De, false) => format!(
            "Warm-Standby-Sync für '{}' im Hintergrund gestartet (op={op_id}). Status unter /jobs/{op_id} oder Verlauf.",
            task.name
        ),
        (Locale::En, false) => format!(
            "Warm-Standby sync for '{}' started in background (op={op_id}). Track progress under /jobs/{op_id} or History.",
            task.name
        ),
        (Locale::De, true) => format!(
            "Isolierter Restore- & DBCC-CHECKDB-Lauf für '{}' im Hintergrund gestartet (op={op_id}). Prüfe das Ergebnis im Verlauf oder auf dem Dashboard.",
            task.name
        ),
        (Locale::En, true) => format!(
            "Isolated Restore + DBCC CHECKDB run for '{}' started in background (op={op_id}). Check results in History or Dashboard.",
            task.name
        ),
    };
    render_restore_page_async(
        Arc::clone(&state),
        cfg,
        UiParams::default(),
        ui_locale,
        ui_theme,
        msg,
        false,
    )
    .await
    .into_response()
}

async fn promote_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let confirm = extract_urlencoded_field(&body, "confirm_promote")
        .as_deref()
        .is_some_and(|v| v == "true" || v == "on" || v == "1");
    let target_db = extract_urlencoded_field(&body, "target_db")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));

    if !confirm {
        let msg = match ui_locale {
            Locale::De => format!(
                "Notfall-Failover abgebrochen: Bitte bestätige die Sicherheits-Checkbox, bevor die Warm-Standby-Datenbank ONLINE geschaltet wird (op={op_id})."
            ),
            Locale::En => format!(
                "Emergency Failover cancelled: check the confirmation box before promoting the warm-standby database ONLINE (op={op_id})."
            ),
        };
        return render_restore_page_async(
            Arc::clone(&state),
            cfg,
            UiParams::default(),
            ui_locale,
            ui_theme,
            msg,
            true,
        )
        .await
        .into_response();
    }

    if !cfg
        .restore_tasks
        .iter()
        .any(|t| t.id.eq_ignore_ascii_case(id.trim()))
    {
        return render_restore_page_async(
            Arc::clone(&state),
            cfg,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Standby restore task '{id}' not found (op={op_id})."),
            true,
        )
        .await
        .into_response();
    }

    // Dispatch Emergency Failover promote onto JobCoordinator so tab close never interrupts
    // WITH RECOVERY, execution_lock prevents races with sync polls, and task.enabled is
    // automatically disabled upon successful promotion (#113, #126).
    let task_id_bg = id.clone();
    let target_db_bg = target_db.clone();
    let promo_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        format!("promote:{}", id.trim().to_ascii_lowercase()),
        move |bg_state, bg_op_id| async move {
            let snap = bg_state.config_snapshot();
            let summary = promote_standby_mirror_task(
                &snap,
                &bg_state.catalog,
                &task_id_bg,
                target_db_bg.as_deref(),
                bg_op_id,
            )
            .await;

            // Auto-disable task.enabled = false under config_write_lock when all databases in the
            // task have been promoted so scheduled standby syncs cannot resume against production (#113).
            if summary.failed_dbs.is_empty() && !summary.promoted_dbs.is_empty() {
                let sb_state = StandbyStateStore::load(&snap.data_dir);
                let task_entries = sb_state.entries_for_task(&task_id_bg);
                let should_disable = target_db_bg.is_none()
                    || (!task_entries.is_empty()
                        && task_entries.iter().all(|e| e.promoted_at_utc.is_some()));
                if should_disable {
                    let _cfg_guard = bg_state.config_write_lock.lock().await;
                    let mut fresh = bg_state.config_snapshot();
                    if let Some(t) = fresh
                        .restore_tasks
                        .iter_mut()
                        .find(|t| t.id.eq_ignore_ascii_case(task_id_bg.trim()))
                        && t.enabled
                    {
                        t.enabled = false;
                        if save_config_async(fresh.clone(), bg_state.config_path.clone())
                            .await
                            .is_ok()
                        {
                            *bg_state.config.lock().unwrap_or_else(|p| p.into_inner()) = fresh;
                            if let Ok(cat) = bg_state.catalog.lock() {
                                let _ = cat.record_audit_event(&AuditEvent::success(
                                    bg_op_id,
                                    "restore_tasks.promoted_disabled",
                                    format!(
                                        "Automatically disabled standby task '{}' after failover promotion",
                                        task_id_bg
                                    ),
                                ));
                            }
                        }
                    }
                }
            }

            let failed_empty = summary.failed_dbs.is_empty();
            ActionRunSummary {
                operation_id: bg_op_id,
                action: ScheduledAction::RestoreTest,
                succeeded_dbs: summary.promoted_dbs,
                failed_dbs: summary.failed_dbs,
                preflight_warnings: Vec::new(),
                alert_decision: if failed_empty {
                    "standby_promoted".to_string()
                } else {
                    "standby_promote_failed".to_string()
                },
                dead_man_pinged: false,
            }
        },
    );

    let msg = match ui_locale {
        Locale::De => format!(
            "Notfall-Failover (WITH RECOVERY) für '{}' im Hintergrund gestartet (op={promo_op_id}). Status unter /jobs/{promo_op_id} oder Verlauf.",
            id
        ),
        Locale::En => format!(
            "Emergency Failover (WITH RECOVERY) for '{}' started in background (op={promo_op_id}). Track progress at /jobs/{promo_op_id} or History.",
            id
        ),
    };
    render_restore_page_async(
        Arc::clone(&state),
        cfg,
        UiParams::default(),
        ui_locale,
        ui_theme,
        msg,
        false,
    )
    .await
    .into_response()
}

async fn preview_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PreviewRestoreTaskRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(req.task_id.trim()))
        .cloned()
    else {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(format!("Restore task '{}' not found.", req.task_id)),
            operation_id: op_id.to_string(),
        })
        .into_response();
    };
    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        .cloned()
    else {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(format!(
                "Target DBMS connection '{}' not found.",
                task.target_connection_id
            )),
            operation_id: op_id.to_string(),
        })
        .into_response();
    };

    // Prefer live WORM manifest scan so dedicated Warm-Standby Server B (empty SQLite) works
    // identically to Server A; fall back to local catalog (offloaded via spawn_blocking) if needed (#126).
    let subdir = if task.source_worm_subdir.trim().is_empty() {
        cfg.storage.subdir.clone()
    } else {
        task.source_worm_subdir.clone()
    };
    let smb_pw = resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD");
    let mut manifests: Vec<db2worm_core::BackupManifest> = Vec::new();
    let mut worm_err: Option<String> = None;
    match check_network_gate(&cfg).await {
        Ok(_) => match open_configured_storage(&cfg, smb_pw.as_ref()).await {
            Ok(backend) => {
                match reconstruct_all_timelines(backend.as_ref(), &subdir).await {
                    Ok(timelines) => {
                        for tl in timelines {
                            manifests.extend(tl.manifests);
                        }
                    }
                    Err(err) => {
                        worm_err = Some(redact_secret(&err.to_string(), smb_pw.as_ref()));
                    }
                }
                let _ = backend.close().await;
            }
            Err(err) => {
                worm_err = Some(redact_secret(&err.to_string(), smb_pw.as_ref()));
            }
        },
        Err(err) => {
            worm_err = Some(err.to_string());
        }
    }
    if manifests.is_empty() {
        let st_bg = Arc::clone(&state);
        manifests = tokio::task::spawn_blocking(move || {
            st_bg
                .catalog
                .lock()
                .map(|c| {
                    c.list_backups(None, usize::MAX)
                        .unwrap_or_default()
                        .into_iter()
                        .map(|r| r.manifest)
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();
    }
    if manifests.is_empty()
        && let Some(err_msg) = worm_err
    {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(format!("WORM scan failed: {err_msg}")),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    match build_standby_restore_plan(&task, &target_conn, &manifests) {
        Ok(plan) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.preview",
                    format!(
                        "Computed standby mirror plan for '{}' -> {} ({:?})",
                        plan.source_database, plan.target_database, plan.restore_mode
                    ),
                ));
            }
            Json(PreviewRestoreTaskResponse {
                ok: true,
                plan: Some(plan),
                error: None,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(err) => Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(err),
            operation_id: op_id.to_string(),
        })
        .into_response(),
    }
}
