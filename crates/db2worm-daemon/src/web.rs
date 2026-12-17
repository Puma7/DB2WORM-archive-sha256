use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use db2worm_catalog::{CatalogStore, compute_storage_forecast};
use db2worm_core::{
    AuditEvent, DatabaseEngine, GIB, Locale, NetworkProfile, OperationId, SecretString,
    WormProtectionLevel, sanitize_identifier,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script,
    reconstruct_all_timelines, select_latest_postgres_manifest,
};
use db2worm_storage::{NasVendorProfile, join_rel, normalize_rel_path, run_worm_probe};
use serde::Deserialize;

use crate::JobCoordinator;
use crate::config::{DaemonConfig, DatabaseTargetConfig, OperatingMode, Theme};
use crate::executor::{execute_scheduled_action_with_options, save_observed_worm_level};
use crate::pipeline::{check_network_gate, open_configured_storage, upload_worm_test_file};
use crate::scheduler::{
    CutoverPreconditions, CutoverStateMachine, ScheduledAction, next_due_action_after,
};
use crate::service::{render_systemd_unit, render_windows_service_commands};

pub struct AppState {
    pub config: Mutex<DaemonConfig>,
    pub catalog: Mutex<CatalogStore>,
    pub config_path: PathBuf,
    pub coordinator: Arc<JobCoordinator>,
    pub csrf_token: String,
    pub admin_token: Option<String>,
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
        let csrf_token = format!("{}{}", OperationId::new(), OperationId::new());
        Self {
            config: Mutex::new(config),
            catalog: Mutex::new(catalog),
            config_path,
            coordinator: Arc::new(JobCoordinator::new()),
            csrf_token,
            admin_token,
        }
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
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            "Unauthorized: valid DB2WORM_ADMIN_TOKEN required (#47)".to_string(),
        ))
    }
}

fn verify_mutating_request(
    state: &AppState,
    headers: &HeaderMap,
    form_csrf: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    verify_admin_token(state, headers)?;

    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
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

#[derive(Debug, Default, Deserialize)]
pub struct UiParams {
    pub lang: Option<String>,
    pub theme: Option<String>,
    pub q: Option<String>,
    pub db: Option<String>,
    pub stop_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SettingsForm {
    pub csrf_token: Option<String>,
    pub locale: String,
    pub theme: String,
    pub mode: String,
    pub quota_gb: u64,
    pub retention_days: u32,
    pub worm_lock_days: u32,
    pub full_hour_utc: u32,
    pub full_minute_utc: u32,
    pub log_interval_minutes: u32,
    pub recovery_key_confirmed: Option<String>,
    pub network_profile: Option<String>,
    pub tailscale_target_ip: Option<String>,
    pub vendor_profile: Option<String>,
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
    pub windows_auth: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RemoveDatabaseForm {
    pub csrf_token: Option<String>,
    pub name: String,
}

struct ConfiguredDbView {
    name: String,
    engine: String,
    endpoint: String,
    auth: String,
}

#[derive(Debug, Deserialize)]
pub struct CutoverForm {
    pub csrf_token: Option<String>,
    pub nas_restore_verified: Option<String>,
    pub foreign_tool_disabled: Option<String>,
    pub minutes_since_foreign: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct TestUploadForm {
    pub csrf_token: Option<String>,
    pub note: Option<String>,
    pub smb_password_once: Option<String>,
}

struct UiChrome {
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
}

impl UiChrome {
    fn build(locale: Locale, theme: Theme, mode: OperatingMode) -> Self {
        let alt_theme = match theme {
            Theme::Light => "dark",
            Theme::Dark => "light",
        };
        let (theme_toggle, nav_overview, nav_restore, nav_history, nav_settings) = match locale {
            Locale::En => (
                if theme == Theme::Light {
                    "Dark Mode"
                } else {
                    "Light Mode"
                },
                "Overview",
                "Restore",
                "History",
                "Settings",
            ),
            Locale::De => (
                if theme == Theme::Light {
                    "Dunkel"
                } else {
                    "Hell"
                },
                "Übersicht",
                "Wiederherstellung",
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
            nav_restore: nav_restore.to_string(),
            nav_history: nav_history.to_string(),
            nav_settings: nav_settings.to_string(),
        }
    }
}

struct DbRowView {
    name: String,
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
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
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
}

struct PlanStepView {
    kind: String,
    finished_utc: String,
    archive: String,
}

#[derive(Template)]
#[template(path = "restore.html")]
struct RestoreTemplate {
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    current_path: String,
    page_title: String,
    heading_restore: String,
    btn_calculate: String,
    heading_chain: String,
    selected_db: String,
    stop_at: String,
    covered_until: String,
    plan_error: String,
    plan_steps: Vec<PlanStepView>,
    sql_preview: String,
}

struct EventRowView {
    time_utc: String,
    operation_id: String,
    action: String,
    outcome: String,
    detail: String,
}

#[derive(Template)]
#[template(path = "history.html")]
struct HistoryTemplate {
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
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
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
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
    status_message: String,
    status_is_error: bool,
    cfg_locale: String,
    cfg_theme: String,
    cfg_mode: String,
    cfg_quota_gb: u64,
    cfg_retention_days: u32,
    cfg_worm_lock_days: u32,
    cfg_full_hour_utc: u32,
    cfg_full_minute_utc: u32,
    cfg_log_interval_minutes: u32,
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
        .route("/", get(dashboard_handler))
        .route("/restore", get(restore_handler))
        .route("/history", get(history_handler))
        .route("/settings", get(settings_handler))
        .route("/settings/save", post(save_settings_handler))
        .route("/settings/databases/add", post(add_database_handler))
        .route("/settings/databases/remove", post(remove_database_handler))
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
        .with_state(state)
}

fn resolve_ui_prefs(cfg: &DaemonConfig, params: &UiParams) -> (Locale, Theme) {
    let locale = params
        .lang
        .as_deref()
        .map_or(cfg.locale, Locale::parse_or_default);
    let theme = params
        .theme
        .as_deref()
        .map_or(cfg.theme, Theme::parse_or_default);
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
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &params);
    let chrome = UiChrome::build(locale, theme, cfg.mode);

    let (summaries, all_rows, (_, used_bytes), last_test) = if let Ok(cat) = state.catalog.lock() {
        (
            cat.database_summaries().unwrap_or_default(),
            cat.list_backups(None, 5_000).unwrap_or_default(),
            cat.active_storage_totals().unwrap_or((0, 0)),
            cat.list_restore_tests(1)
                .unwrap_or_default()
                .into_iter()
                .next(),
        )
    } else {
        (Vec::new(), Vec::new(), (0, 0), None)
    };

    let manifests: Vec<_> = all_rows.iter().map(|r| r.manifest.clone()).collect();
    let quota_bytes = cfg.storage.quota_gb.saturating_mul(GIB);
    let forecast = compute_storage_forecast(
        &manifests,
        used_bytes,
        quota_bytes,
        cfg.storage.retention_days,
        Utc::now(),
    );

    // Include enabled configured databases that have zero backups yet so dashboard never hides uncovered sources (#9).
    let mut summary_by_db: std::collections::BTreeMap<String, db2worm_catalog::DatabaseSummary> =
        summaries
            .into_iter()
            .map(|s| (s.database_name.to_ascii_lowercase(), s))
            .collect();
    for configured in cfg.databases.iter().filter(|d| d.enabled) {
        summary_by_db
            .entry(configured.name.to_ascii_lowercase())
            .or_insert_with(|| db2worm_catalog::DatabaseSummary {
                database_name: configured.name.clone(),
                engine: configured.engine,
                latest_full_utc: None,
                latest_diff_utc: None,
                latest_log_utc: None,
                latest_uploaded_utc: None,
                recoverable_until_utc: None,
                backup_count: 0,
                total_archive_bytes: 0,
                worm_level: WormProtectionLevel::Standard,
            });
    }
    let all_summaries: Vec<_> = summary_by_db.into_values().collect();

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
            DbRowView {
                name: s.database_name,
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
    let zero_db_warning = if !cfg.databases.iter().any(|d| d.enabled) {
        match locale {
            Locale::En => "WARNING: Zero enabled databases configured — no scheduled backups are running. Add a target under Settings.".to_string(),
            Locale::De => "WARNUNG: Keine aktivierten Datenbanken konfiguriert — es laufen keine geplanten Backups. Ziel unter Einstellungen hinzufügen.".to_string(),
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
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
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
    };

    render_template(tmpl)
}

async fn restore_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &params);
    let chrome = UiChrome::build(locale, theme, cfg.mode);
    let selected_db = params.db.clone().unwrap_or_default();
    let stop_at = params.stop_at.clone().unwrap_or_default();

    let mut plan_error = String::new();
    let mut plan_steps = Vec::new();
    let mut covered_until = String::new();
    let mut sql_preview = String::new();

    if !selected_db.trim().is_empty() {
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
                let rows = state
                    .catalog
                    .lock()
                    .map(|c| {
                        c.list_all_active_for_database(selected_db.trim())
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                let is_pg = rows
                    .first()
                    .is_some_and(|r| r.manifest.engine == DatabaseEngine::PostgreSql);

                if is_pg {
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
                            sql_preview = generate_postgres_restore_script(
                                &test_db,
                                false,
                                &manifest.original_file_name,
                                Some(&globals),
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

    render_template(RestoreTemplate {
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        current_path: "/restore".to_string(),
        page_title: "Restore".to_string(),
        heading_restore: heading_restore.to_string(),
        btn_calculate: btn_calculate.to_string(),
        heading_chain: heading_chain.to_string(),
        selected_db,
        stop_at,
        covered_until,
        plan_error,
        plan_steps,
        sql_preview,
    })
}

async fn history_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &params);
    let chrome = UiChrome::build(locale, theme, cfg.mode);
    let search_query = params.q.clone().unwrap_or_default();

    let raw_events = state
        .catalog
        .lock()
        .map(|c| {
            c.list_audit_events(params.q.as_deref(), 200)
                .unwrap_or_default()
        })
        .unwrap_or_default();

    let events: Vec<EventRowView> = raw_events
        .into_iter()
        .map(|ev| EventRowView {
            time_utc: ev.timestamp_utc.format("%Y-%m-%d %H:%M:%S").to_string(),
            operation_id: ev.operation_id.to_string(),
            action: ev.action,
            outcome: format!("{:?}", ev.outcome),
            detail: ev.detail,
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
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        current_path: "/history".to_string(),
        page_title: "History".to_string(),
        heading_history: heading_history.to_string(),
        btn_search: btn_search.to_string(),
        search_query,
        empty_events: empty_events.to_string(),
        events,
    })
}

async fn settings_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &params);
    render_settings_page(
        &cfg,
        &state.config_path,
        &state.csrf_token,
        locale,
        theme,
        String::new(),
        false,
    )
}

async fn save_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let mut candidate = current.clone();
    candidate.locale = Locale::parse_or_default(&form.locale);
    candidate.theme = Theme::parse_or_default(&form.theme);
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
            current.locale,
            current.theme,
            msg,
            true,
        )
        .into_response();
    }

    candidate.storage.quota_gb = form.quota_gb;
    candidate.storage.retention_days = form.retention_days;
    candidate.storage.worm_lock_days = form.worm_lock_days;
    candidate.schedule.full_hour_utc = form.full_hour_utc;
    candidate.schedule.full_minute_utc = form.full_minute_utc;
    candidate.schedule.log_interval_minutes = form.log_interval_minutes;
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

    match candidate.save(&state.config_path) {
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
            render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                candidate.locale,
                candidate.theme,
                msg,
                false,
            )
            .into_response()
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
                current.locale,
                current.theme,
                msg,
                true,
            )
            .into_response()
        }
    }
}

async fn add_database_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<AddDatabaseForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let engine = if form.engine.eq_ignore_ascii_case("postgresql")
        || form.engine.eq_ignore_ascii_case("postgres")
    {
        DatabaseEngine::PostgreSql
    } else {
        DatabaseEngine::MsSql
    };
    let port = form
        .port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u16>().ok());
    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let target = DatabaseTargetConfig {
        name: form.name.trim().to_string(),
        engine,
        host: form.host.trim().to_string(),
        port,
        instance_name: clean_opt(form.instance_name),
        username: clean_opt(form.username),
        password_env: clean_opt(form.password_env),
        windows_auth: engine == DatabaseEngine::MsSql
            && form
                .windows_auth
                .as_deref()
                .is_some_and(|v| v == "true" || v == "on" || v == "1"),
        trust_server_certificate: false,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        msdb_cleanup_retention_days: None,
        require_pg_globals: false,
        sql_compress: false,
        enabled: true,
    };

    let mut candidate = current.clone();
    // Preserve same-name databases on distinct hosts/instances instead of clobbering by name alone (#14).
    candidate.databases.retain(|d| {
        !(d.name.eq_ignore_ascii_case(&target.name)
            && d.engine == target.engine
            && d.host.eq_ignore_ascii_case(&target.host)
            && d.port == target.port
            && d.instance_name == target.instance_name)
    });
    candidate.databases.push(target.clone());

    match candidate.save(&state.config_path) {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.add",
                    format!("Configured {:?} database '{}'", target.engine, target.name),
                ));
            }
            render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                candidate.locale,
                candidate.theme,
                format!("Saved database target '{}' (op={op_id}).", target.name),
                false,
            )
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
                current.locale,
                current.theme,
                format!("Rejected database target: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

async fn remove_database_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<RemoveDatabaseForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let mut candidate = state.config_snapshot();
    let name = form.name.trim().to_string();
    let before = candidate.databases.len();
    candidate
        .databases
        .retain(|d| !d.name.eq_ignore_ascii_case(&name));
    let removed = before.saturating_sub(candidate.databases.len());

    match candidate.save(&state.config_path) {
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
                candidate.locale,
                candidate.theme,
                format!("Removed database target '{name}' (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &candidate,
            &state.config_path,
            &state.csrf_token,
            candidate.locale,
            candidate.theme,
            format!("Failed to update config: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn backup_now_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    // Spawn on the daemon-owned JobCoordinator so closing the browser tab NEVER aborts the job (#61)!
    let op_id = state.coordinator.spawn_action(Arc::clone(&state), action);
    let has_dbs = cfg.databases.iter().any(|d| d.enabled);
    let msg = if has_dbs {
        format!("Backup started in background (op={op_id}). Track live progress at /jobs/{op_id}.")
    } else {
        format!(
            "Backup dispatched in background (op={op_id}, status: /jobs/{op_id}) — Warning: No enabled databases configured."
        )
    };
    render_settings_page(
        &cfg,
        &state.config_path,
        &state.csrf_token,
        cfg.locale,
        cfg.theme,
        msg,
        !has_dbs,
    )
    .into_response()
}

async fn restore_test_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let op_id = state
        .coordinator
        .spawn_action(Arc::clone(&state), ScheduledAction::RestoreTest);
    let has_dbs = cfg.databases.iter().any(|d| d.enabled);
    let msg = if has_dbs {
        format!(
            "Restore test started in background (op={op_id}). Track live progress at /jobs/{op_id}."
        )
    } else {
        format!(
            "Restore test dispatched in background (op={op_id}, status: /jobs/{op_id}) — Warning: No enabled databases configured."
        )
    };
    render_settings_page(
        &cfg,
        &state.config_path,
        &state.csrf_token,
        cfg.locale,
        cfg.theme,
        msg,
        !has_dbs,
    )
    .into_response()
}

async fn cutover_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<CutoverForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let pre = CutoverPreconditions {
        nas_restore_verified: form
            .nas_restore_verified
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1"),
        foreign_tool_disabled_confirmed: form
            .foreign_tool_disabled
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1"),
        minutes_since_last_foreign_backup: form.minutes_since_foreign,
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
            current.locale,
            current.theme,
            format!("{err} (op={op_id})"),
            true,
        )
        .into_response();
    }

    let enabled_dbs: Vec<_> = current.databases.iter().filter(|d| d.enabled).collect();
    if enabled_dbs.is_empty() {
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
            current.locale,
            current.theme,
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
            current.locale,
            current.theme,
            format!("Cutover blocked: {err} (op={op_id})"),
            true,
        )
        .into_response();
    }

    // Step 2 (#7): Execute a real regular (non-COPY_ONLY) FULL backup for every enabled source BEFORE activating Production!
    let full_summary = execute_scheduled_action_with_options(
        &current,
        &state.catalog,
        ScheduledAction::FullRegular,
        true,
    )
    .await;
    let full_ok = full_summary.failed_dbs.is_empty() && !full_summary.succeeded_dbs.is_empty();
    if let Err(err) = sm.on_regular_full_result(full_ok) {
        let detail = full_summary
            .failed_dbs
            .iter()
            .map(|(db, e)| format!("{db}: {e}"))
            .collect::<Vec<_>>()
            .join("; ");
        let msg = format!("{err} ({detail}, op={op_id})");
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.rollback",
                "E_CUTOVER_FULL_FAILED",
                msg.clone(),
            ));
        }
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            current.locale,
            current.theme,
            msg,
            true,
        )
        .into_response();
    }

    // Step 3 (#7): For MS SQL sources, verify the first connected LOG backup succeeds before activating Production.
    // PostgreSQL-only deployments skip MS SQL LOG verification and advance cleanly.
    let has_mssql = enabled_dbs
        .iter()
        .any(|d| d.engine == DatabaseEngine::MsSql);
    let log_ok = if has_mssql {
        let log_summary = execute_scheduled_action_with_options(
            &current,
            &state.catalog,
            ScheduledAction::Log,
            true,
        )
        .await;
        if !log_summary.failed_dbs.is_empty() || log_summary.succeeded_dbs.is_empty() {
            let detail = log_summary
                .failed_dbs
                .iter()
                .map(|(db, e)| format!("{db}: {e}"))
                .collect::<Vec<_>>()
                .join("; ");
            let _ = sm.on_first_log_result(false);
            let msg = format!(
                "Cutover failed during first LOG backup — automatically rolled back to Test mode ({detail}, op={op_id})"
            );
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "cutover.rollback",
                    "E_CUTOVER_LOG_FAILED",
                    msg.clone(),
                ));
            }
            return render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                current.locale,
                current.theme,
                msg,
                true,
            )
            .into_response();
        }
        true
    } else {
        true
    };
    if let Err(err) = sm.on_first_log_result(log_ok) {
        return render_settings_page(
            &current,
            &state.config_path,
            &state.csrf_token,
            current.locale,
            current.theme,
            format!("{err} (op={op_id})"),
            true,
        )
        .into_response();
    }

    candidate.mode = sm.operating_mode();
    match candidate.save(&state.config_path) {
        Ok(()) => {
            *state.config.lock().unwrap_or_else(|p| p.into_inner()) = candidate.clone();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "cutover.activated",
                    "Production mode activated after verified regular FULL and first LOG cutover",
                ));
            }
            render_settings_page(
                &candidate,
                &state.config_path,
                &state.csrf_token,
                candidate.locale,
                candidate.theme,
                format!("Production mode activated cleanly (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "cutover.blocked",
                    "E_CUTOVER_CONFIG",
                    err.to_string(),
                ));
            }
            render_settings_page(
                &current,
                &state.config_path,
                &state.csrf_token,
                current.locale,
                current.theme,
                format!("Cutover blocked: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

async fn reconstruct_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let smb_pw = std::env::var("DB2WORM_SMB_PASSWORD")
        .ok()
        .map(SecretString::new);

    let result: Result<usize, String> = async {
        check_network_gate(&cfg).await.map_err(|e| e.to_string())?;
        let backend = open_configured_storage(&cfg, smb_pw.as_ref())
            .await
            .map_err(|e| e.to_string())?;
        let timelines = reconstruct_all_timelines(backend.as_ref(), &cfg.storage.subdir)
            .await
            .map_err(|e| e.to_string())?;
        let root = normalize_rel_path(&cfg.storage.subdir).map_err(|e| e.to_string())?;
        let mut imported = 0usize;
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            for tl in timelines {
                let db_dir = join_rel(&root, &sanitize_identifier(&tl.database_name));
                for m in &tl.manifests {
                    let tier_dir = join_rel(&db_dir, m.backup_kind.as_str());
                    let rel = join_rel(&tier_dir, &m.archive_file_name);
                    cat.record_backup(&cfg.storage.target_id, &rel, m)
                        .map_err(|e| e.to_string())?;
                    imported += 1;
                }
            }
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "catalog.reconstruct",
                format!("Reconstructed {imported} backup manifest(s) from NAS"),
            ));
        }
        Ok(imported)
    }
    .await;

    match result {
        Ok(count) => render_settings_page(
            &cfg,
            &state.config_path,
            &state.csrf_token,
            cfg.locale,
            cfg.theme,
            format!("Catalog reconstructed from NAS: {count} backup(s) imported (op={op_id})."),
            false,
        )
        .into_response(),
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "catalog.reconstruct",
                    "E_CATALOG_RECONSTRUCT",
                    err.clone(),
                ));
            }
            render_settings_page(
                &cfg,
                &state.config_path,
                &state.csrf_token,
                cfg.locale,
                cfg.theme,
                format!("Catalog reconstruction failed: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

async fn worm_probe_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    // Accept optional one-time in-memory SMB password from Quick-Test form (passed to both
    // immediate and delayed follow-up probe, never saved to config, catalog, or logs).
    let smb_pw = extract_urlencoded_field(&body, "smb_password_once")
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .or_else(|| {
            std::env::var("DB2WORM_SMB_PASSWORD")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::new)
        });

    let result: Result<(WormProtectionLevel, Option<u64>, Vec<String>), String> = async {
        let preflight = check_network_gate(&cfg).await.map_err(|e| e.to_string())?;
        let backend = open_configured_storage(&cfg, smb_pw.as_ref())
            .await
            .map_err(|e| e.to_string())?;
        let probe = run_worm_probe(
            backend.as_ref(),
            &cfg.storage.subdir,
            Duration::from_secs(0),
        )
        .await
        .map_err(|e| e.to_string())?;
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
        let pending_grace = if grace_secs > 0
            && cfg.storage.local_path.is_none()
            && clamped == WormProtectionLevel::Standard
        {
            let bg_cfg = cfg.clone();
            let bg_state = Arc::clone(&state);
            let bg_pw = smb_pw.clone();
            tokio::spawn(async move {
                if let Ok(bg_backend) = open_configured_storage(&bg_cfg, bg_pw.as_ref()).await
                    && let Ok(delayed) = run_worm_probe(
                        bg_backend.as_ref(),
                        &bg_cfg.storage.subdir,
                        Duration::from_secs(grace_secs),
                    )
                    .await
                {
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
            });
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
                cfg.locale,
                cfg.theme,
                format!(
                    "WORM Probe Result: {}{suffix}{warn_suffix} (op={op_id}).",
                    level.label(cfg.locale)
                ),
                false,
            )
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.worm_probe",
                    "E_WORM_PROBE",
                    err.clone(),
                ));
            }
            render_settings_page(
                &cfg,
                &state.config_path,
                &state.csrf_token,
                cfg.locale,
                cfg.theme,
                format!("WORM probe failed: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

async fn test_upload_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<TestUploadForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    // Prefer one-time RAM password from form if provided; otherwise fall back to DB2WORM_SMB_PASSWORD env var.
    // Never persisted to config, catalog, or logs.
    let smb_pw = form
        .smb_password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .or_else(|| {
            std::env::var("DB2WORM_SMB_PASSWORD")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::new)
        });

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
            let msg = match cfg.locale {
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
                cfg.locale,
                cfg.theme,
                msg,
                false,
            )
            .into_response()
        }
        Err(err) => {
            let op_id = OperationId::new();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.test_upload",
                    "E_TEST_UPLOAD",
                    err.to_string(),
                ));
            }
            render_settings_page(
                &cfg,
                &state.config_path,
                &state.csrf_token,
                cfg.locale,
                cfg.theme,
                format!("WORM test file upload failed: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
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
    let config_toml = cfg
        .to_pretty_toml()
        .unwrap_or_else(|e| format!("# error rendering config: {e}"));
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

    let configured_databases: Vec<ConfiguredDbView> = cfg
        .databases
        .iter()
        .map(|d| {
            let endpoint = match (&d.instance_name, d.port) {
                (Some(inst), _) => format!("{}\\{inst}", d.host),
                (None, Some(p)) => format!("{}:{p}", d.host),
                (None, None) => d.host.clone(),
            };
            let auth = if d.windows_auth {
                "Windows Integrated (SSPI)".to_string()
            } else {
                format!(
                    "User: {} (env: {})",
                    d.username.as_deref().unwrap_or("—"),
                    d.password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD")
                )
            };
            ConfiguredDbView {
                name: d.name.clone(),
                engine: format!("{:?}", d.engine),
                endpoint,
                auth,
            }
        })
        .collect();

    let cfg_mode = match cfg.mode {
        OperatingMode::Test => "test",
        OperatingMode::Production => "production",
    };

    render_template(SettingsTemplate {
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        current_path: "/settings".to_string(),
        page_title: "Settings".to_string(),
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
        status_message,
        status_is_error,
        cfg_locale: cfg.locale.code().to_string(),
        cfg_theme: cfg.theme.as_str().to_string(),
        cfg_mode: cfg_mode.to_string(),
        cfg_quota_gb: cfg.storage.quota_gb,
        cfg_retention_days: cfg.storage.retention_days,
        cfg_worm_lock_days: cfg.storage.worm_lock_days,
        cfg_full_hour_utc: cfg.schedule.full_hour_utc,
        cfg_full_minute_utc: cfg.schedule.full_minute_utc,
        cfg_log_interval_minutes: cfg.schedule.log_interval_minutes,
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
    // Export ALL active rows without 10,000-row truncation and return HTTP 500 on catalog errors (#33).
    let rows = {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        match cat.list_backups(None, usize::MAX) {
            Ok(r) => r,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to export backup inventory: {err}"),
                )
                    .into_response();
            }
        }
    };

    let mut csv =
        String::from("backup_id,database,kind,created_utc,size_bytes,sha256,worm_level,rel_path\n");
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
    let body = cfg
        .to_pretty_toml()
        .unwrap_or_else(|e| format!("# error: {e}"));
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
    let tests = {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        cat.list_restore_tests(1_000).unwrap_or_default()
    };
    let body = serde_json::to_string_pretty(&tests).unwrap_or_else(|_| "[]".to_string());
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
