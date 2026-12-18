use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::Utc;
use clap::Parser;
use db2worm_core::{ActionableError, Locale, MessageKey, OperationId, SecretString, translate};
use db2worm_notify::{
    AlertDecision, AlertState, NotificationMessage, Notifier, NotifyConfig, SmtpConfig,
    SmtpTlsMode, plan_alert_transition,
};
use db2worm_watch::{
    WatchAuditReport, WatchConfig, WatchError, run_nas_audit_planned_with_cancel, write_file_atomic,
};
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "db2worm-watch",
    version,
    about = "DB2WORM independent NAS watcher: verifies SHA-256, LSN chains, WORM status, and alerts independently"
)]
struct Cli {
    #[arg(long, env = "DB2WORM_BACKUP_ROOT", default_value = "/backups/DB2WORM")]
    backup_root: PathBuf,
    #[arg(long, env = "DB2WORM_STATE_DIR", default_value = "/state")]
    state_dir: PathBuf,
    /// Required databases: `"db"` or `"db:mssql:full+diff+log"` / `"db:postgres:full"`.
    #[arg(long, env = "DB2WORM_REQUIRED_DBS", value_delimiter = ',')]
    required_dbs: Vec<String>,
    #[arg(long, env = "DB2WORM_MAX_FULL_AGE_HOURS", default_value_t = 26)]
    max_full_age_hours: i64,
    #[arg(long, env = "DB2WORM_MAX_DIFF_AGE_MINUTES", default_value_t = 360)]
    max_diff_age_minutes_day: i64,
    #[arg(
        long,
        env = "DB2WORM_MAX_DIFF_AGE_MINUTES_NIGHT",
        default_value_t = 660
    )]
    max_diff_age_minutes_night: i64,
    #[arg(long, env = "DB2WORM_CHECK_DIFFS", default_value_t = false)]
    check_diffs: bool,
    #[arg(long, env = "DB2WORM_MAX_LOG_AGE_MINUTES", default_value_t = 45)]
    max_log_age_minutes: i64,
    #[arg(long, env = "DB2WORM_CHECK_LOGS", default_value_t = false)]
    check_logs: bool,
    #[arg(long, env = "DB2WORM_QUOTA_GB", default_value_t = 0)]
    quota_gb: u64,
    #[arg(long, env = "DB2WORM_MAX_USAGE_PERCENT", default_value_t = 85)]
    max_usage_percent: u8,
    #[arg(long, env = "DB2WORM_ORPHAN_GRACE_MINUTES", default_value_t = 30)]
    orphan_grace_minutes: i64,
    #[arg(long, env = "DB2WORM_REQUIRE_WORM_LOCKED", default_value_t = false)]
    require_worm_locked: bool,
    #[arg(long, env = "DB2WORM_ALLOW_EMPTY", default_value_t = false)]
    allow_empty: bool,
    #[arg(
        long,
        env = "DB2WORM_REMINDER_HOURS",
        default_value_t = db2worm_notify::DEFAULT_REMINDER_HOURS
    )]
    reminder_hours: i64,
    #[arg(long, env = "DB2WORM_WEBHOOK_URL")]
    webhook_url: Option<String>,
    #[arg(long, env = "DB2WORM_PING_URL")]
    ping_url: Option<String>,
    #[arg(
        long,
        env = "DB2WORM_ALLOW_INSECURE_LOCAL_URLS",
        default_value_t = false
    )]
    allow_insecure_local_urls: bool,
    #[arg(long, env = "DB2WORM_SMTP_HOST")]
    smtp_host: Option<String>,
    #[arg(long, env = "DB2WORM_SMTP_PORT", default_value_t = 587)]
    smtp_port: u16,
    #[arg(long, env = "DB2WORM_SMTP_TLS_MODE", default_value = "auto")]
    smtp_tls_mode: String,
    #[arg(long, env = "DB2WORM_SMTP_USER")]
    smtp_user: Option<String>,
    #[arg(
        long,
        env = "DB2WORM_SMTP_PASSWORD_ENV",
        default_value = "DB2WORM_SMTP_PASSWORD"
    )]
    smtp_password_env: String,
    #[arg(long, env = "DB2WORM_SMTP_FROM")]
    smtp_from: Option<String>,
    #[arg(long, env = "DB2WORM_SMTP_TO", value_delimiter = ',')]
    smtp_to: Vec<String>,
    /// Run continuously every N seconds (e.g., 300 in Synology Container Manager). 0 = single run.
    #[arg(long, env = "DB2WORM_WATCH_INTERVAL_SECS", default_value_t = 0)]
    interval_secs: u64,
    #[arg(long, env = "DB2WORM_LANG", default_value = "en")]
    lang: String,
}

fn parse_smtp_tls_mode(raw: &str) -> SmtpTlsMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "implicit" | "implicit_tls" | "smtps" => SmtpTlsMode::ImplicitTls,
        "starttls" => SmtpTlsMode::StartTls,
        "none" | "plain" => SmtpTlsMode::None,
        _ => SmtpTlsMode::Auto,
    }
}

fn build_smtp_config(cli: &Cli) -> Option<SmtpConfig> {
    let host = cli.smtp_host.as_deref()?.trim();
    let from = cli.smtp_from.as_deref()?.trim();
    if host.is_empty() || from.is_empty() || cli.smtp_to.is_empty() {
        return None;
    }
    let password = std::env::var(&cli.smtp_password_env)
        .ok()
        .filter(|p| !p.is_empty())
        .map(SecretString::new);
    Some(SmtpConfig {
        host: host.to_string(),
        port: cli.smtp_port,
        username: cli.smtp_user.clone().unwrap_or_default(),
        password,
        from: from.to_string(),
        to: cli.smtp_to.clone(),
        tls_mode: parse_smtp_tls_mode(&cli.smtp_tls_mode),
    })
}

fn write_status_snapshot(state_dir: &std::path::Path, report: &WatchAuditReport) {
    let Ok(json) = serde_json::to_string_pretty(report) else {
        return;
    };
    if let Err(err) = write_file_atomic(&state_dir.join("watcher_status.json"), &json) {
        warn!(error = %err, "Failed to persist watcher_status.json");
    }
}

#[cfg(test)]
async fn execute_audit_cycle(
    cfg: &WatchConfig,
    notify_cfg: &NotifyConfig,
    locale: Locale,
) -> ExitCode {
    execute_audit_cycle_with_cancel(cfg, notify_cfg, locale, None).await
}

async fn execute_audit_cycle_with_cancel(
    cfg: &WatchConfig,
    notify_cfg: &NotifyConfig,
    locale: Locale,
    cancel: Option<Arc<AtomicBool>>,
) -> ExitCode {
    let cfg_owned = cfg.clone();
    // Run blocking multi-GB SHA-256 verification on Tokio's blocking pool with cooperative
    // cancellation so SIGTERM/SIGINT exits promptly even during multi-TB scrubs (#51, #123).
    let audit_res = tokio::task::spawn_blocking(move || {
        run_nas_audit_planned_with_cancel(&cfg_owned, Utc::now(), cancel.as_deref())
    })
    .await;

    match audit_res {
        Ok(Err(WatchError::Cancelled)) => {
            info!("Watcher audit interrupted cleanly by shutdown signal");
            ExitCode::SUCCESS
        }
        Ok(Ok(planned)) => {
            let report = &planned.report;
            write_status_snapshot(&cfg.state_dir, report);
            if let Ok(json) = serde_json::to_string_pretty(report) {
                println!("{json}");
            }

            let mut state_committed = true;
            if let Ok(notifier) = Notifier::new(notify_cfg.clone()) {
                if report.healthy {
                    if let Err(err) = notifier.ping_dead_man_switch(report.operation_id).await {
                        warn!(operation_id = %report.operation_id, error = %err, "Dead-Man's-Switch ping failed");
                    }
                    if planned.decision == AlertDecision::SendRecovery {
                        let disp = notifier
                            .dispatch_report(&NotificationMessage {
                                operation_id: report.operation_id,
                                severity: "RECOVERY".to_string(),
                                title: "ALL CLEAR: DB2WORM backups healthy".to_string(),
                                body: format!(
                                    "All {} manifests verified cleanly on NAS.",
                                    report.manifests_total
                                ),
                            })
                            .await;
                        if notifier.has_alert_channels() && !disp.all_succeeded() {
                            warn!(errors = ?disp.errors, "Recovery delivery failed; deferring AlertState commit for retry");
                            state_committed = false;
                        }
                    }
                } else if matches!(
                    planned.decision,
                    AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
                ) {
                    let disp = notifier
                        .dispatch_report(&NotificationMessage {
                            operation_id: report.operation_id,
                            severity: "CRITICAL".to_string(),
                            title: "DB2WORM NAS audit detected backup problems".to_string(),
                            body: report.problems.join("\n"),
                        })
                        .await;
                    if notifier.has_alert_channels() && !disp.all_succeeded() {
                        warn!(errors = ?disp.errors, "Alert delivery failed; deferring AlertState commit so next cycle retries (#34)");
                        state_committed = false;
                    }
                }
            }
            if state_committed
                && let Err(err) = planned.next_alert_state.save(&planned.alert_state_path)
            {
                warn!(error = %err, "Failed to persist alert_state.json");
            }
            if report.healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Ok(Err(err)) => {
            handle_fatal_audit_error(cfg, notify_cfg, locale, err.to_string()).await;
            ExitCode::FAILURE
        }
        Err(join_err) => {
            handle_fatal_audit_error(
                cfg,
                notify_cfg,
                locale,
                format!("Watcher audit worker panicked/cancelled: {join_err}"),
            )
            .await;
            ExitCode::FAILURE
        }
    }
}

/// Persists an unhealthy status snapshot and dispatches a deduplicated alert on fatal audit errors
/// such as an unmounted NAS share (`RootNotFound`, #34, #51).
async fn handle_fatal_audit_error(
    cfg: &WatchConfig,
    notify_cfg: &NotifyConfig,
    locale: Locale,
    detail: String,
) {
    let op_id = OperationId::new();
    let now = Utc::now();
    let actionable = ActionableError::new(
        op_id,
        "E_WATCH_AUDIT",
        detail.clone(),
        translate(locale, MessageKey::NextStepCheckWormConfig),
    );
    error!("{actionable}");
    eprintln!("{actionable}");

    let problems = vec![format!("Fatal watcher audit error: {detail}")];
    let state_path = cfg.state_dir.join("alert_state.json");
    let cur_state = AlertState::load(&state_path).unwrap_or_default();
    let (decision, next_state) =
        plan_alert_transition(&cur_state, &problems, cfg.reminder_hours, now);
    let decision_label = match &decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    let report = WatchAuditReport {
        operation_id: op_id,
        checked_at_utc: now,
        manifests_total: 0,
        manifests_verified_now: 0,
        worm_readonly_archives: 0,
        worm_immutable_archives: 0,
        orphaned_archives: 0,
        total_used_bytes: 0,
        active_checks: vec!["fatal_error".to_string()],
        problems: problems.clone(),
        healthy: false,
        alert_decision: decision_label,
    };
    write_status_snapshot(&cfg.state_dir, &report);

    if matches!(
        decision,
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
    ) && let Ok(notifier) = Notifier::new(notify_cfg.clone())
    {
        let disp = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "CRITICAL".to_string(),
                title: "DB2WORM NAS watcher failed to run audit".to_string(),
                body: problems.join("\n"),
            })
            .await;
        if !notifier.has_alert_channels() || disp.all_succeeded() {
            let _ = next_state.save(&state_path);
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let locale = Locale::parse_or_default(&cli.lang);
    let interval_secs = cli.interval_secs;
    let smtp = build_smtp_config(&cli);

    let cfg = WatchConfig {
        backup_root: cli.backup_root,
        state_dir: cli.state_dir,
        required_databases: cli.required_dbs,
        max_full_age_hours: cli.max_full_age_hours,
        max_diff_age_minutes_day: cli.max_diff_age_minutes_day,
        max_diff_age_minutes_night: cli.max_diff_age_minutes_night,
        check_diffs: cli.check_diffs,
        max_log_age_minutes: cli.max_log_age_minutes,
        check_logs: cli.check_logs,
        quota_bytes: cli.quota_gb.saturating_mul(db2worm_core::GIB),
        max_usage_percent: cli.max_usage_percent,
        orphan_archive_grace_minutes: cli.orphan_grace_minutes,
        require_worm_locked: cli.require_worm_locked,
        allow_empty_inventory: cli.allow_empty,
        reminder_hours: cli.reminder_hours,
        ..Default::default()
    };

    let notify_cfg = NotifyConfig {
        smtp,
        webhook_urls: cli.webhook_url.into_iter().collect(),
        dead_man_switch_url: cli.ping_url,
        reminder_hours: cfg.reminder_hours,
        allow_insecure_local_urls: cli.allow_insecure_local_urls,
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    if interval_secs == 0 {
        let sig_flag = Arc::clone(&cancel_flag);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            sig_flag.store(true, Ordering::SeqCst);
        });
        return execute_audit_cycle_with_cancel(&cfg, &notify_cfg, locale, Some(cancel_flag)).await;
    }

    info!(interval_secs, "Starting DB2WORM independent watcher loop");
    let sig_flag = Arc::clone(&cancel_flag);
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        sig_flag.store(true, Ordering::SeqCst);
        let _ = stop_tx.send(true);
    });
    loop {
        if cancel_flag.load(Ordering::SeqCst) {
            info!("Shutdown signal received, stopping db2worm-watch cleanly");
            return ExitCode::SUCCESS;
        }
        let _ = execute_audit_cycle_with_cancel(
            &cfg,
            &notify_cfg,
            locale,
            Some(Arc::clone(&cancel_flag)),
        )
        .await;
        if cancel_flag.load(Ordering::SeqCst) {
            info!("Shutdown signal received, stopping db2worm-watch cleanly");
            return ExitCode::SUCCESS;
        }
        tokio::select! {
            _ = stop_rx.changed() => {
                info!("Shutdown signal received, stopping db2worm-watch cleanly");
                return ExitCode::SUCCESS;
            }
            () = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MsSqlLsnMetadata, WormProtectionLevel, sha256_file,
    };
    use db2worm_watch::run_nas_audit;
    use tempfile::tempdir;

    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn write_backup_engine(
        root: &std::path::Path,
        db: &str,
        engine: DatabaseEngine,
        kind: BackupKind,
        name: &str,
        bytes: &[u8],
        created: chrono::DateTime<Utc>,
        lsn: Option<MsSqlLsnMetadata>,
    ) -> std::path::PathBuf {
        let dir = root.join(db).join(kind.as_str());
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join(name);
        std::fs::write(&archive, bytes).unwrap();
        let (sha, len) = sha256_file(&archive).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: name.to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: "orig.bak".to_string(),
            original_size_bytes: len,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: lsn,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        std::fs::write(
            dir.join(manifest.manifest_file_name()),
            manifest.to_pretty_json().unwrap(),
        )
        .unwrap();
        archive
    }

    fn write_backup(
        root: &std::path::Path,
        db: &str,
        kind: BackupKind,
        name: &str,
        bytes: &[u8],
        lsn: Option<MsSqlLsnMetadata>,
    ) -> std::path::PathBuf {
        write_backup_engine(
            root,
            db,
            DatabaseEngine::MsSql,
            kind,
            name,
            bytes,
            Utc::now(),
            lsn,
        )
    }

    #[test]
    fn watcher_detects_empty_root_digest_drift_orphans_overdue_diff_and_mixed_engines() {
        let tmp = tempdir().unwrap();

        // Regression test for #10: empty backup root MUST NOT report healthy!
        let empty_nas = tmp.path().join("empty_nas");
        std::fs::create_dir_all(&empty_nas).unwrap();
        let empty_cfg = WatchConfig {
            backup_root: empty_nas,
            state_dir: tmp.path().join("empty_state"),
            ..Default::default()
        };
        let r_empty = run_nas_audit(&empty_cfg, Utc::now()).unwrap();
        assert!(!r_empty.healthy);
        assert!(
            r_empty
                .problems
                .iter()
                .any(|p| p.contains("No backup manifests found"))
        );

        let nas = tmp.path().join("nas");
        let state = tmp.path().join("state");

        // Regression test for #18: modifying expected SHA-256 in manifest MUST invalidate cached verification
        // AND restoring expected SHA-256 MUST clear the failure!
        let arch = write_backup(&nas, "cache_db", BackupKind::Full, "c.7z", b"payload", None);
        let manifest_path = arch.parent().unwrap().join("c.7z.manifest.json");
        let orig_manifest_json = std::fs::read_to_string(&manifest_path).unwrap();

        let cache_cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: state.clone(),
            ..Default::default()
        };
        let r1 = run_nas_audit(&cache_cfg, Utc::now()).unwrap();
        assert!(r1.healthy, "unexpected: {:?}", r1.problems);
        assert_eq!(r1.manifests_verified_now, 1);

        // Tamper ONLY manifest expected SHA-256 (archive size & mtime unchanged!) -> MUST catch mismatch!
        let mut altered: BackupManifest = serde_json::from_str(&orig_manifest_json).unwrap();
        altered.archive_sha256 = "0".repeat(64);
        std::fs::write(&manifest_path, altered.to_pretty_json().unwrap()).unwrap();
        let r2 = run_nas_audit(&cache_cfg, Utc::now()).unwrap();
        assert!(!r2.healthy);
        assert_eq!(r2.manifests_verified_now, 0); // Detected straight from cached computed digest!
        assert!(
            r2.problems
                .iter()
                .any(|p| p.contains("SHA-256 checksum MISMATCH"))
        );

        // Restore valid manifest -> MUST clear previously cached mismatch!
        std::fs::write(&manifest_path, &orig_manifest_json).unwrap();
        let r3 = run_nas_audit(&cache_cfg, Utc::now()).unwrap();
        assert!(
            r3.healthy,
            "corrected manifest must clear failure: {:?}",
            r3.problems
        );

        // Regression test for #10 & #71: mixed MS SQL + PostgreSQL dump-only + overdue DIFF + orphaned `.7z` + skipped `#snapshot`!
        let now = Utc::now();
        write_backup_engine(
            &nas,
            "shop_pg",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            "pg_full.7z",
            b"pg-dump",
            now,
            None,
        );
        // `#snapshot` & `@eaDir` must be skipped completely (#51)!
        std::fs::create_dir_all(nas.join("#snapshot").join("snap1")).unwrap();
        std::fs::write(
            nas.join("#snapshot").join("snap1").join("huge.7z"),
            b"ignored",
        )
        .unwrap();
        std::fs::create_dir_all(nas.join("@eaDir")).unwrap();
        std::fs::write(nas.join("@eaDir").join("meta.7z"), b"ignored").unwrap();

        // Orphaned `.7z` archive without `.manifest.json` (#71)
        let orphan_dir = nas.join("cache_db").join("FULL");
        std::fs::write(orphan_dir.join("orphan_no_manifest.7z"), b"orphan-bytes").unwrap();

        let mixed_cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("mixed_state"),
            required_databases: vec![
                "cache_db:mssql:full+diff".to_string(),
                "shop_pg:postgres:full".to_string(),
            ],
            check_diffs: true,
            check_logs: true,
            orphan_archive_grace_minutes: -1,
            require_worm_locked: true,
            worm_lock_grace_minutes: -1,
            ..Default::default()
        };
        let r_mix = run_nas_audit(&mixed_cfg, now).unwrap();
        assert!(!r_mix.healthy);
        assert_eq!(r_mix.orphaned_archives, 1);
        assert!(
            r_mix
                .problems
                .iter()
                .any(|p| p.contains("Orphaned archive without manifest"))
        );
        assert!(
            r_mix
                .problems
                .iter()
                .any(|p| p.contains("cache_db") && p.contains("no DIFF backup"))
        );
        assert!(r_mix.problems.iter().any(|p| p.contains("NOT WORM-locked")));
        // PostgreSQL dump-only DB MUST NOT be flagged for missing LOG or DIFF (#10)!
        assert!(
            !r_mix
                .problems
                .iter()
                .any(|p| p.contains("shop_pg") && (p.contains("LOG") || p.contains("DIFF")))
        );
        assert!(
            r_mix
                .active_checks
                .iter()
                .any(|c| c.contains("diff_max_age"))
        );
        assert!(
            r_mix
                .active_checks
                .iter()
                .any(|c| c.contains("log_max_age"))
        );
    }

    #[tokio::test]
    async fn watcher_retries_alert_after_webhook_503_and_alerts_on_missing_root() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let srv_hits = std::sync::Arc::clone(&hits);
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = srv_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = if n == 1 {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
                };
                let _ = sock.write_all(resp).await;
                if n >= 3 {
                    break;
                }
            }
        });

        let tmp = tempdir().unwrap();
        let empty_nas = tmp.path().join("empty_nas");
        std::fs::create_dir_all(&empty_nas).unwrap();
        let state_dir = tmp.path().join("state");

        let cfg = WatchConfig {
            backup_root: empty_nas,
            state_dir: state_dir.clone(),
            ..Default::default()
        };
        let notify_cfg = NotifyConfig {
            webhook_urls: vec![format!("http://{addr}/hook")],
            allow_insecure_local_urls: true,
            ..Default::default()
        };

        // Run 1: webhook returns 503 -> AlertState MUST NOT be committed, so Run 2 retries (#34)!
        assert_eq!(
            execute_audit_cycle(&cfg, &notify_cfg, Locale::En).await,
            ExitCode::FAILURE
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Run 2: retries immediately because Run 1 failed delivery -> gets 200 OK and commits AlertState!
        assert_eq!(
            execute_audit_cycle(&cfg, &notify_cfg, Locale::En).await,
            ExitCode::FAILURE
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Run 3: same issue within reminder window -> suppressed (hit count stays 2)!
        assert_eq!(
            execute_audit_cycle(&cfg, &notify_cfg, Locale::En).await,
            ExitCode::FAILURE
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Missing root -> fatal audit error MUST write unhealthy watcher_status.json AND dispatch alert (#34, #51)!
        let missing_cfg = WatchConfig {
            backup_root: tmp.path().join("does-not-exist"),
            state_dir: tmp.path().join("fatal_state"),
            ..Default::default()
        };
        assert_eq!(
            execute_audit_cycle(&missing_cfg, &notify_cfg, Locale::En).await,
            ExitCode::FAILURE
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
        let snap =
            std::fs::read_to_string(missing_cfg.state_dir.join("watcher_status.json")).unwrap();
        assert!(snap.contains("Fatal watcher audit error"));

        server.abort();
    }

    #[test]
    fn watcher_detects_healthy_backups_tampered_checksum_and_lsn_gaps() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let state = tmp.path().join("state");

        let full_lsn = MsSqlLsnMetadata {
            first_lsn: "100".to_string(),
            last_lsn: "120".to_string(),
            checkpoint_lsn: "100".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "g-full".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            is_damaged: false,
            ..Default::default()
        };
        let log1_lsn = MsSqlLsnMetadata {
            first_lsn: "120".to_string(),
            last_lsn: "150".to_string(),
            checkpoint_lsn: "120".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "g-l1".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            is_damaged: false,
            ..Default::default()
        };

        let full_path = write_backup(
            &nas,
            "eazybusiness",
            BackupKind::Full,
            "full_1.7z",
            b"valid-full",
            Some(full_lsn),
        );
        write_backup(
            &nas,
            "eazybusiness",
            BackupKind::Log,
            "log_1.7z",
            b"valid-log",
            Some(log1_lsn),
        );

        let cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: state.clone(),
            required_databases: vec!["eazybusiness".to_string()],
            check_logs: true,
            ..Default::default()
        };

        let r1 = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(r1.healthy, "unexpected problems: {:?}", r1.problems);
        assert_eq!(r1.manifests_total, 2);
        assert_eq!(r1.manifests_verified_now, 2);

        // Second run uses verification cache (0 re-hashed).
        let r2 = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(r2.healthy);
        assert_eq!(r2.manifests_verified_now, 0);

        // Add a detached log creating an LSN gap (200..250 missing 150..200)!
        let gap_lsn = MsSqlLsnMetadata {
            first_lsn: "200".to_string(),
            last_lsn: "250".to_string(),
            checkpoint_lsn: "200".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "g-l3".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            is_damaged: false,
            ..Default::default()
        };
        write_backup(
            &nas,
            "eazybusiness",
            BackupKind::Log,
            "log_3.7z",
            b"detached-log",
            Some(gap_lsn),
        );
        let r3 = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(!r3.healthy);
        assert!(r3.problems.iter().any(|p| p.contains("LSN gap")));
        assert_eq!(r3.alert_decision, "send_new_alert");

        // Corrupt a fresh manifest archive -> SHA-256 mismatch detected!
        let bad_path = write_backup(
            &nas,
            "otherdb",
            BackupKind::Full,
            "corrupt.7z",
            b"orig",
            None,
        );
        std::fs::write(&bad_path, b"TAMPERED").unwrap();
        let r4 = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(
            r4.problems
                .iter()
                .any(|p| p.contains("SHA-256 checksum MISMATCH"))
        );

        assert!(full_path.exists());

        // Edge-case audit coverage: invalid manifest, missing archive, stuck `.part`, quota, low server free space, missing required DB
        let bad_dir = nas.join("edge").join("FULL");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join("broken.7z.manifest.json"), b"{not-json").unwrap();
        std::fs::write(bad_dir.join("stuck.7z.part"), b"partial").unwrap();

        let missing_arch_manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "edge".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: Utc::now() - chrono::Duration::hours(48),
            created_at_epoch: (Utc::now() - chrono::Duration::hours(48)).timestamp(),
            archive_file_name: "gone.7z".to_string(),
            archive_size_bytes: 100,
            archive_sha256: "b".repeat(64),
            original_file_name: "edge.bak".to_string(),
            original_size_bytes: 200,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        std::fs::write(
            bad_dir.join(missing_arch_manifest.manifest_file_name()),
            missing_arch_manifest.to_pretty_json().unwrap(),
        )
        .unwrap();

        let strict_cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("state2"),
            required_databases: vec!["edge".to_string(), "never_backed_up".to_string()],
            check_logs: false,
            max_full_age_hours: 24,
            max_stuck_part_age_hours: -1,
            quota_bytes: 10,
            max_usage_percent: 50,
            min_server_free_bytes: 500 * GIB,
            ..Default::default()
        };
        let r5 = run_nas_audit(&strict_cfg, Utc::now()).unwrap();
        assert!(!r5.healthy);
        assert!(r5.problems.iter().any(|p| p.contains("Invalid manifest")));
        assert!(
            r5.problems
                .iter()
                .any(|p| p.contains("Missing backup archive"))
        );
        assert!(
            r5.problems
                .iter()
                .any(|p| p.contains("Stuck partial upload"))
        );
        assert!(r5.problems.iter().any(|p| p.contains("never_backed_up")));
        assert!(r5.problems.iter().any(|p| p.contains("NAS backup quota")));
        assert!(
            r5.problems
                .iter()
                .any(|p| p.contains("Backup server free space"))
        );

        // Status snapshot persistence & SMTP CLI builder
        write_status_snapshot(&strict_cfg.state_dir, &r5);
        let snap =
            std::fs::read_to_string(strict_cfg.state_dir.join("watcher_status.json")).unwrap();
        assert!(snap.contains("Backup server free space"));

        let cli_no_smtp = Cli::try_parse_from(["db2worm-watch"]).unwrap();
        assert!(build_smtp_config(&cli_no_smtp).is_none());
        let cli_smtp = Cli::try_parse_from([
            "db2worm-watch",
            "--smtp-host",
            "mail.example.com",
            "--smtp-port",
            "465",
            "--smtp-tls-mode",
            "auto",
            "--smtp-user",
            "alerts@example.com",
            "--smtp-from",
            "alerts@example.com",
            "--smtp-to",
            "admin@example.com,ops@example.com",
            "--interval-secs",
            "300",
            "--check-diffs",
            "--check-logs",
        ])
        .unwrap();
        assert_eq!(cli_smtp.interval_secs, 300);
        assert!(cli_smtp.check_diffs && cli_smtp.check_logs);
        let smtp_cfg = build_smtp_config(&cli_smtp).unwrap();
        assert_eq!(smtp_cfg.host, "mail.example.com");
        assert_eq!(smtp_cfg.port, 465);
        assert_eq!(smtp_cfg.to.len(), 2);

        // Multi-server source_id isolation & case-insensitive required_databases matching (#103)
        let multi_nas = tmp.path().join("multi_nas");
        for (srv, guid_suffix) in [("srv-a", "a"), ("srv-b", "b")] {
            let dir = multi_nas.join(format!("eazy_{srv}")).join("FULL");
            std::fs::create_dir_all(&dir).unwrap();
            let arch = dir.join(format!("full_{srv}.7z"));
            std::fs::write(&arch, b"archive-bytes").unwrap();
            let (sha, len) = sha256_file(&arch).unwrap();
            let now = Utc::now();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: BackupId::new(),
                engine: DatabaseEngine::MsSql,
                database_name: "eazybusiness".to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: false,
                created_at_utc: now,
                created_at_epoch: now.timestamp(),
                archive_file_name: format!("full_{srv}.7z"),
                archive_size_bytes: len,
                archive_sha256: sha,
                original_file_name: "eazy.bak".to_string(),
                original_size_bytes: len,
                encrypted: true,
                header_encrypted: true,
                compression_level: 3,
                server_free_bytes: 200 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "150".to_string(),
                    checkpoint_lsn: "120".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: format!("guid-{guid_suffix}"),
                    differential_base_guid: None,
                    recovery_fork_id: format!("fork-{guid_suffix}"),
                    is_damaged: false,
                    ..Default::default()
                }),
                tool_version: "1.0.0-rc.4".to_string(),
                source_id: Some(format!("mssql:{srv}:1433:-:eazybusiness")),
                pg_globals_status: None,
            };
            std::fs::write(
                dir.join(m.manifest_file_name()),
                m.to_pretty_json().unwrap(),
            )
            .unwrap();
        }
        let multi_cfg = WatchConfig {
            backup_root: multi_nas.clone(),
            state_dir: tmp.path().join("state_multi"),
            // Verify colon-delimited source_id specs work cleanly in `required_databases` (#123)!
            required_databases: vec![
                "mssql:srv-a:1433:-:eazybusiness".to_string(),
                "mssql:srv-b:1433:-:eazybusiness:mssql:full".to_string(),
            ],
            ..Default::default()
        };
        let multi_report = run_nas_audit(&multi_cfg, Utc::now()).unwrap();
        assert!(
            multi_report.healthy,
            "multi-server source_id required_databases must stay healthy: {:?}",
            multi_report.problems
        );

        // Regression test for #123 & #115:
        // 1) `verify_scrub_ttl_hours = 0` MUST scrub every run (never disable scrubbing forever).
        let scrub_zero_cfg = WatchConfig {
            backup_root: multi_nas.clone(),
            state_dir: multi_cfg.state_dir.clone(),
            verify_scrub_ttl_hours: 0,
            ..Default::default()
        };
        let r_scrub = run_nas_audit(&scrub_zero_cfg, Utc::now()).unwrap();
        assert_eq!(r_scrub.manifests_verified_now, 2);

        // 2) Cooperative SIGTERM cancellation aborts active audit cleanly.
        let cancel_flag = AtomicBool::new(true);
        assert!(matches!(
            run_nas_audit_planned_with_cancel(&multi_cfg, Utc::now(), Some(&cancel_flag)),
            Err(WatchError::Cancelled)
        ));

        // 3) Raw `.BAK` / `.trn` / `.dump` orphans (case-insensitive) are detected (#115)
        // AND per-server low free space is NOT masked by a newer healthy server (#123)!
        let srv_low_dir = multi_nas.join("low_srv").join("FULL");
        std::fs::create_dir_all(&srv_low_dir).unwrap();
        std::fs::write(srv_low_dir.join("ORPHAN_RAW.BAK"), b"raw-orphan").unwrap();
        let low_arch = srv_low_dir.join("low.7z");
        std::fs::write(&low_arch, b"low-bytes").unwrap();
        let (low_sha, low_len) = sha256_file(&low_arch).unwrap();
        let older_ts = Utc::now() - chrono::Duration::minutes(10);
        let low_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "eazybusiness".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: older_ts,
            created_at_epoch: older_ts.timestamp(),
            archive_file_name: "low.7z".to_string(),
            archive_size_bytes: low_len,
            archive_sha256: low_sha,
            original_file_name: "low.dump".to_string(),
            original_size_bytes: low_len,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 5 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: Some("postgres:srv-low:5432:-:eazybusiness".to_string()),
            pg_globals_status: None,
        };
        std::fs::write(
            srv_low_dir.join(low_m.manifest_file_name()),
            low_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        let per_srv_cfg = WatchConfig {
            backup_root: multi_nas,
            state_dir: tmp.path().join("state_per_srv"),
            orphan_archive_grace_minutes: -1,
            min_server_free_bytes: 50 * GIB,
            ..Default::default()
        };
        let r_per_srv = run_nas_audit(&per_srv_cfg, Utc::now()).unwrap();
        assert_eq!(r_per_srv.orphaned_archives, 1);
        assert!(
            r_per_srv
                .problems
                .iter()
                .any(|p| p.contains("postgres:srv-low:5432:-") && p.contains("free space"))
        );
    }
}
