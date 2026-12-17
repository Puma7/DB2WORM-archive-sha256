use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use chrono::Utc;
use clap::Parser;
use db2worm_core::{ActionableError, Locale, MessageKey, OperationId, SecretString, translate};
use db2worm_notify::{NotificationMessage, Notifier, NotifyConfig, SmtpConfig};
use db2worm_watch::{WatchAuditReport, WatchConfig, run_nas_audit};
use tracing::{error, info};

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
    #[arg(long, env = "DB2WORM_REQUIRED_DBS", value_delimiter = ',')]
    required_dbs: Vec<String>,
    #[arg(long, default_value_t = 26)]
    max_full_age_hours: i64,
    #[arg(long, default_value_t = 45)]
    max_log_age_minutes: i64,
    #[arg(long, default_value_t = false)]
    check_logs: bool,
    #[arg(long, default_value_t = 0)]
    quota_gb: u64,
    #[arg(long, default_value_t = 85)]
    max_usage_percent: u8,
    #[arg(long, env = "DB2WORM_WEBHOOK_URL")]
    webhook_url: Option<String>,
    #[arg(long, env = "DB2WORM_PING_URL")]
    ping_url: Option<String>,
    #[arg(long, env = "DB2WORM_SMTP_HOST")]
    smtp_host: Option<String>,
    #[arg(long, env = "DB2WORM_SMTP_PORT", default_value_t = 587)]
    smtp_port: u16,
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
    #[arg(long, default_value = "en")]
    lang: String,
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
    })
}

fn write_status_snapshot(state_dir: &std::path::Path, report: &WatchAuditReport) {
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let Ok(json) = serde_json::to_string_pretty(report) else {
        return;
    };
    let tmp = state_dir.join("watcher_status.json.tmp");
    let final_path = state_dir.join("watcher_status.json");
    if std::fs::write(&tmp, json).is_ok() {
        let _ = std::fs::rename(&tmp, &final_path);
    }
}

async fn execute_audit_cycle(
    cfg: &WatchConfig,
    notify_cfg: &NotifyConfig,
    locale: Locale,
) -> ExitCode {
    match run_nas_audit(cfg, Utc::now()) {
        Ok(report) => {
            write_status_snapshot(&cfg.state_dir, &report);
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
            if let Ok(notifier) = Notifier::new(notify_cfg.clone()) {
                if report.healthy {
                    let _ = notifier.ping_dead_man_switch(report.operation_id).await;
                    if report.alert_decision == "send_recovery" {
                        let _ = notifier
                            .dispatch(&NotificationMessage {
                                operation_id: report.operation_id,
                                severity: "RECOVERY".to_string(),
                                title: "ALL CLEAR: DB2WORM backups healthy".to_string(),
                                body: format!(
                                    "All {} manifests verified cleanly on NAS.",
                                    report.manifests_total
                                ),
                            })
                            .await;
                    }
                } else if matches!(
                    report.alert_decision.as_str(),
                    "send_new_alert" | "send_reminder"
                ) {
                    let _ = notifier
                        .dispatch(&NotificationMessage {
                            operation_id: report.operation_id,
                            severity: "CRITICAL".to_string(),
                            title: "DB2WORM NAS audit detected backup problems".to_string(),
                            body: report.problems.join("\n"),
                        })
                        .await;
                }
            }
            if report.healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            let op_id = OperationId::new();
            let actionable = ActionableError::new(
                op_id,
                "E_WATCH_AUDIT",
                err.to_string(),
                translate(locale, MessageKey::NextStepCheckWormConfig),
            );
            error!("{actionable}");
            eprintln!("{actionable}");
            ExitCode::FAILURE
        }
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
        max_log_age_minutes: cli.max_log_age_minutes,
        check_logs: cli.check_logs,
        quota_bytes: cli.quota_gb.saturating_mul(db2worm_core::GIB),
        max_usage_percent: cli.max_usage_percent,
        ..Default::default()
    };

    let notify_cfg = NotifyConfig {
        smtp,
        webhook_urls: cli.webhook_url.into_iter().collect(),
        dead_man_switch_url: cli.ping_url,
        reminder_hours: cfg.reminder_hours,
    };

    if interval_secs == 0 {
        return execute_audit_cycle(&cfg, &notify_cfg, locale).await;
    }

    info!(interval_secs, "Starting DB2WORM independent watcher loop");
    loop {
        let _ = execute_audit_cycle(&cfg, &notify_cfg, locale).await;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Shutdown signal received, stopping db2worm-watch");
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
    use tempfile::tempdir;

    use super::*;

    fn write_backup(
        root: &std::path::Path,
        db: &str,
        kind: BackupKind,
        name: &str,
        bytes: &[u8],
        lsn: Option<MsSqlLsnMetadata>,
    ) -> std::path::PathBuf {
        let dir = root.join(db).join(kind.as_str());
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join(name);
        std::fs::write(&archive, bytes).unwrap();
        let (sha, len) = sha256_file(&archive).unwrap();
        let now = Utc::now();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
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

        // Suppress unused warning on full_path.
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
            "587",
            "--smtp-user",
            "alerts@example.com",
            "--smtp-from",
            "alerts@example.com",
            "--smtp-to",
            "admin@example.com,ops@example.com",
            "--interval-secs",
            "300",
        ])
        .unwrap();
        assert_eq!(cli_smtp.interval_secs, 300);
        let smtp_cfg = build_smtp_config(&cli_smtp).unwrap();
        assert_eq!(smtp_cfg.host, "mail.example.com");
        assert_eq!(smtp_cfg.to.len(), 2);
    }
}
