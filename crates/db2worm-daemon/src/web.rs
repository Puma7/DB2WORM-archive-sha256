use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use chrono::{DateTime, Utc};
use db2worm_catalog::{CatalogStore, compute_storage_forecast};
use db2worm_core::{BackupKind, GIB, Locale, WormProtectionLevel};
use db2worm_db_mssql::{BackupHeaderInfo, quote_ident, quote_literal, resolve_restore_chain};
use serde::Deserialize;

use crate::config::{DaemonConfig, OperatingMode, Theme};
use crate::service::{render_systemd_unit, render_windows_service_commands};

pub struct AppState {
    pub config: DaemonConfig,
    pub catalog: Mutex<CatalogStore>,
    pub config_path: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
pub struct UiParams {
    pub lang: Option<String>,
    pub theme: Option<String>,
    pub q: Option<String>,
    pub db: Option<String>,
    pub stop_at: Option<String>,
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
        .route("/export/backups.csv", get(export_backups_csv))
        .route("/export/config.toml", get(export_config_toml))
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

async fn health_handler() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        format!(
            r#"{{"status":"ok","version":"{}"}}"#,
            env!("CARGO_PKG_VERSION")
        ),
    )
}

async fn dashboard_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let (locale, theme) = resolve_ui_prefs(&state.config, &params);
    let chrome = UiChrome::build(locale, theme, state.config.mode);

    let (summaries, all_rows, last_test) = if let Ok(cat) = state.catalog.lock() {
        (
            cat.database_summaries().unwrap_or_default(),
            cat.list_backups(None, 5_000).unwrap_or_default(),
            cat.list_restore_tests(1)
                .unwrap_or_default()
                .into_iter()
                .next(),
        )
    } else {
        (Vec::new(), Vec::new(), None)
    };

    let manifests: Vec<_> = all_rows.iter().map(|r| r.manifest.clone()).collect();
    let used_bytes: u64 = manifests
        .iter()
        .fold(0u64, |acc, m| acc.saturating_add(m.archive_size_bytes));
    let quota_bytes = state.config.storage.quota_gb.saturating_mul(GIB);
    let forecast = compute_storage_forecast(
        &manifests,
        used_bytes,
        quota_bytes,
        state.config.storage.retention_days,
        Utc::now(),
    );

    let latest_recoverable = summaries
        .iter()
        .filter_map(|s| s.recoverable_until_utc)
        .max()
        .map_or_else(
            || "—".to_string(),
            |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
        );

    let days_remaining = match (forecast.estimated_days_remaining, locale) {
        (Some(d), Locale::En) => format!("~{d} days left"),
        (Some(d), Locale::De) => format!("~{d} Tage frei"),
        (None, Locale::En) => "calculating".to_string(),
        (None, Locale::De) => "wird berechnet".to_string(),
    };

    let last_restore_test = match last_test {
        Some(t) if t.passed => format!("OK ({}s)", t.duration_secs),
        Some(_) => "FAILED".to_string(),
        None => "—".to_string(),
    };

    let databases: Vec<DbRowView> = summaries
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

    let nas_assessment = state.config.storage.vendor_profile.assess(locale);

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
        databases,
    };

    render_template(tmpl)
}

async fn restore_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let (locale, theme) = resolve_ui_prefs(&state.config, &params);
    let chrome = UiChrome::build(locale, theme, state.config.mode);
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
                        c.list_backups(Some(selected_db.trim()), 5_000)
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                let headers: Vec<BackupHeaderInfo> = rows
                    .iter()
                    .filter_map(|r| {
                        let lsn = r.manifest.mssql_lsn.as_ref()?;
                        Some(BackupHeaderInfo {
                            file_path: r.manifest.archive_file_name.clone(),
                            database_name: r.manifest.database_name.clone(),
                            backup_kind: r.manifest.backup_kind,
                            is_copy_only: r.manifest.is_copy_only,
                            is_damaged: lsn.is_damaged,
                            first_lsn: lsn.first_lsn.parse::<u128>().unwrap_or(0),
                            last_lsn: lsn.last_lsn.parse::<u128>().unwrap_or(0),
                            checkpoint_lsn: lsn.checkpoint_lsn.parse::<u128>().unwrap_or(0),
                            database_backup_lsn: lsn
                                .database_backup_lsn
                                .parse::<u128>()
                                .unwrap_or(0),
                            backup_set_guid: lsn.backup_set_guid.clone(),
                            differential_base_guid: lsn.differential_base_guid.clone(),
                            recovery_fork_id: lsn.recovery_fork_id.clone(),
                            backup_start_utc: r.manifest.created_at_utc,
                            backup_finish_utc: r.manifest.created_at_utc,
                        })
                    })
                    .collect();

                match resolve_restore_chain(&headers, target_utc) {
                    Ok(plan) => {
                        covered_until = plan.covered_until_utc.to_rfc3339();
                        let test_db = format!("{}_RestoreTest", plan.database_name);
                        let q_db = quote_ident(&test_db).unwrap_or(test_db.clone());
                        for step in &plan.steps {
                            plan_steps.push(PlanStepView {
                                kind: step.backup_kind.as_str().to_string(),
                                finished_utc: step
                                    .backup_finish_utc
                                    .format("%Y-%m-%d %H:%M:%S")
                                    .to_string(),
                                archive: step.file_path.clone(),
                            });
                            let q_file = quote_literal(&step.file_path).unwrap_or_default();
                            match step.backup_kind {
                                BackupKind::Full | BackupKind::Diff => {
                                    sql_preview.push_str(&format!(
                                        "RESTORE DATABASE {q_db} FROM DISK = {q_file} WITH NORECOVERY, CHECKSUM;\n"
                                    ));
                                }
                                BackupKind::Log => {
                                    sql_preview.push_str(&format!(
                                        "RESTORE LOG {q_db} FROM DISK = {q_file} WITH NORECOVERY, CHECKSUM;\n"
                                    ));
                                }
                            }
                        }
                        sql_preview.push_str(&format!("RESTORE DATABASE {q_db} WITH RECOVERY;\n"));
                    }
                    Err(err) => plan_error = err.to_string(),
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
    let (locale, theme) = resolve_ui_prefs(&state.config, &params);
    let chrome = UiChrome::build(locale, theme, state.config.mode);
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
    let (locale, theme) = resolve_ui_prefs(&state.config, &params);
    let chrome = UiChrome::build(locale, theme, state.config.mode);

    let config_toml = state
        .config
        .to_pretty_toml()
        .unwrap_or_else(|e| format!("# error rendering config: {e}"));
    let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/db2wormd"));
    let systemd_unit = render_systemd_unit(&bin, &state.config_path, &state.config.data_dir);
    let windows_cmds = render_windows_service_commands(&bin, &state.config_path);

    let heading_settings = match locale {
        Locale::En => "Settings & Service Setup",
        Locale::De => "Einstellungen & Dienst-Einrichtung",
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
        config_toml,
        systemd_unit,
        windows_cmds,
    })
}

async fn export_backups_csv(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let rows = state
        .catalog
        .lock()
        .map(|c| c.list_backups(None, 10_000).unwrap_or_default())
        .unwrap_or_default();

    let mut csv =
        String::from("backup_id,database,kind,created_utc,size_bytes,sha256,worm_level,rel_path\n");
    for row in rows {
        let m = &row.manifest;
        csv.push_str(&format!(
            "{},{},{},{},{},{},{:?},{}\n",
            m.backup_id,
            m.database_name,
            m.backup_kind.as_str(),
            m.created_at_utc.to_rfc3339(),
            m.archive_size_bytes,
            m.archive_sha256,
            row.verified_worm_level,
            row.rel_path,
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
}

async fn export_config_toml(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let body = state
        .config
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
