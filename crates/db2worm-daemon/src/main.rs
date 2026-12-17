use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use db2worm_core::{ActionableError, Locale, MessageKey, OperationId, translate};
use db2worm_daemon::{
    CheckStatus, DaemonConfig, OperatingMode, ScheduledAction, execute_scheduled_action,
    render_systemd_unit, render_windows_service_commands, run_daemon_server, run_doctor,
    service::start_windows_service,
};
use tokio::sync::watch;
use tracing::{error, info};

#[derive(Debug, Parser)]
#[command(
    name = "db2wormd",
    version,
    about = "DB2WORM background backup daemon with embedded local Web UI (en/de, light/dark)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Writes a default starter `db2worm.toml` configuration file.
    InitConfig {
        #[arg(long, default_value = "db2worm.toml")]
        output: PathBuf,
    },
    /// Runs the background scheduler + embedded local Web UI (`127.0.0.1:8742`).
    Serve {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
    },
    /// Entrypoint invoked by the Windows Service Control Manager (SCM).
    RunService {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
    },
    /// Executes a single backup or restore-test cycle immediately and prints a JSON report.
    RunOnce {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Action to execute: `full`, `diff`, `log`, or `restore-test`.
        #[arg(long, default_value = "full")]
        action: String,
    },
    /// Runs a non-destructive pre-flight audit of all 6 DB2WORM security & reliability barriers.
    Doctor {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        #[arg(long, default_value = "en")]
        lang: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Prints a hardened Linux systemd unit file for `db2wormd`.
    PrintSystemd {
        #[arg(long, default_value = "/usr/local/bin/db2wormd")]
        binary: PathBuf,
        #[arg(long, default_value = "/etc/db2worm/db2worm.toml")]
        config: PathBuf,
        #[arg(long, default_value = "/var/lib/db2worm")]
        data_dir: PathBuf,
    },
    /// Prints copy/paste Windows Service (`sc.exe`) installation commands.
    PrintWindowsService {
        #[arg(long, default_value = r"C:\Program Files\DB2WORM\db2wormd.exe")]
        binary: PathBuf,
        #[arg(long, default_value = r"C:\ProgramData\DB2WORM\db2worm.toml")]
        config: PathBuf,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let op_id = OperationId::new();

    let result = match cli.command {
        Commands::RunService { config } => start_windows_service(config),
        other => match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt.block_on(dispatch(other, op_id)),
            Err(err) => Err(Box::new(err) as Box<dyn std::error::Error>),
        },
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let actionable = ActionableError::new(
                op_id,
                "E_DAEMON",
                err.to_string(),
                translate(Locale::En, MessageKey::NextStepCheckLogs),
            );
            error!("{actionable}");
            eprintln!("{actionable}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(command: Commands, op_id: OperationId) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Commands::InitConfig { output } => {
            let cfg = DaemonConfig::default();
            cfg.save(&output)?;
            info!(operation_id = %op_id, path = %output.display(), "Starter db2worm.toml written");
            println!("Wrote default configuration to {}", output.display());
            Ok(())
        }
        Commands::Serve { config: cfg_path } => {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = shutdown_tx.send(true);
            });
            run_daemon_server(cfg_path, op_id, shutdown_rx).await
        }
        Commands::RunService { .. } => Ok(()),
        Commands::RunOnce {
            config: cfg_path,
            action,
        } => {
            let cfg = DaemonConfig::load(&cfg_path)?;
            let sched_action = match action.trim().to_ascii_lowercase().as_str() {
                "full" => match cfg.mode {
                    OperatingMode::Test => ScheduledAction::FullCopyOnly,
                    OperatingMode::Production => ScheduledAction::FullRegular,
                },
                "diff" => ScheduledAction::Diff,
                "log" => ScheduledAction::Log,
                "restore-test" => ScheduledAction::RestoreTest,
                other => {
                    return Err(format!(
                        "Unsupported --action '{other}' (expected: full, diff, log, restore-test)"
                    )
                    .into());
                }
            };
            let cat = std::sync::Mutex::new(db2worm_catalog::CatalogStore::open(
                &cfg.data_dir.join("catalog.db"),
            )?);
            let summary = execute_scheduled_action(&cfg, &cat, sched_action).await;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if !summary.failed_dbs.is_empty() {
                return Err(format!(
                    "{} database action(s) failed (operation_id={})",
                    summary.failed_dbs.len(),
                    summary.operation_id
                )
                .into());
            }
            Ok(())
        }
        Commands::Doctor {
            config: cfg_path,
            lang,
            json,
        } => {
            let cfg = DaemonConfig::load(&cfg_path)?;
            let locale = Locale::parse_or_default(&lang);
            let report = run_doctor(&cfg, locale).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("DB2WORM Doctor (operation_id={})", report.operation_id);
                for check in &report.checks {
                    let badge = match check.status {
                        CheckStatus::Ok => "[OK]  ",
                        CheckStatus::Warn => "[WARN]",
                        CheckStatus::Fail => "[FAIL]",
                    };
                    println!("  {badge} {:<14} {}", check.name, check.detail);
                }
            }
            if !report.passed {
                return Err(format!(
                    "One or more doctor checks failed (operation_id={})",
                    report.operation_id
                )
                .into());
            }
            Ok(())
        }
        Commands::PrintSystemd {
            binary,
            config,
            data_dir,
        } => {
            print!("{}", render_systemd_unit(&binary, &config, &data_dir));
            Ok(())
        }
        Commands::PrintWindowsService { binary, config } => {
            print!("{}", render_windows_service_commands(&binary, &config));
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use chrono::{TimeZone, Utc};
    use db2worm_catalog::CatalogStore;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MsSqlLsnMetadata, WormProtectionLevel,
    };
    use db2worm_daemon::{
        AppState, ConfigError, CutoverError, CutoverPhase, CutoverPreconditions,
        CutoverStateMachine, DatabaseTargetConfig, ScheduleConfig, Theme, build_router,
        due_actions_at,
    };
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn config_validates_recovery_key_gate_and_roundtrips_toml() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig::default();
        cfg.save(&path).unwrap();
        let loaded = DaemonConfig::load(&path).unwrap();
        assert_eq!(loaded.locale, Locale::En);
        assert_eq!(loaded.theme, Theme::Light);
        assert_eq!(loaded.mode, OperatingMode::Test);

        // Production + encryption MUST fail until recovery_key_confirmed = true!
        cfg.mode = OperatingMode::Production;
        cfg.encrypt_archives = true;
        cfg.recovery_key_confirmed = false;
        assert!(matches!(cfg.validate(), Err(ConfigError::Validation(_))));

        cfg.recovery_key_confirmed = true;
        cfg.validate().unwrap();

        // Boundary validation guards (kill config.rs mutants)
        assert_eq!(Theme::parse_or_default("DARK"), Theme::Dark);
        assert_eq!(Theme::parse_or_default("light"), Theme::Light);
        assert_eq!(Theme::parse_or_default("other"), Theme::Light);

        let mut bad = cfg.clone();
        bad.bind_addr = "   ".to_string();
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.full_hour_utc = 23;
        bad.schedule.full_minute_utc = 59;
        bad.validate().unwrap();
        bad.schedule.full_hour_utc = 24;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.full_minute_utc = 60;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.diff_interval_hours = 0;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.log_interval_minutes = 0;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.restore_test_weekday = 1;
        bad.validate().unwrap();
        bad.schedule.restore_test_weekday = 0;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));
        bad.schedule.restore_test_weekday = 8;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        // DatabaseTargetConfig validation guards (kill all new config.rs mutants)
        let valid_mssql = DatabaseTargetConfig {
            name: "eazybusiness".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: Some("WAWI".to_string()),
            username: None,
            password_env: None,
            windows_auth: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            sql_compress: false,
            enabled: true,
        };
        let valid_pg = DatabaseTargetConfig {
            name: "shopdb".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("postgres".to_string()),
            password_env: Some("DB2WORM_PG_PASSWORD".to_string()),
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            sql_compress: false,
            enabled: true,
        };
        let mut with_dbs = cfg.clone();
        with_dbs.databases = vec![valid_mssql.clone(), valid_pg.clone()];
        with_dbs.validate().unwrap();
        let toml_roundtrip: DaemonConfig =
            toml::from_str(&with_dbs.to_pretty_toml().unwrap()).unwrap();
        assert_eq!(toml_roundtrip.databases.len(), 2);
        assert!(toml_roundtrip.databases[0].enabled);

        // Missing `enabled` field in TOML defaults cleanly to `true` (kills `default_true` mutant!)
        let minimal_db_toml = r#"
            name = "legacy"
            engine = "mssql"
            host = "127.0.0.1"
        "#;
        let parsed_db: DatabaseTargetConfig = toml::from_str(minimal_db_toml).unwrap();
        assert!(parsed_db.enabled);

        let mut bad_db = cfg.clone();
        bad_db.databases = vec![DatabaseTargetConfig {
            name: "   ".to_string(),
            ..valid_mssql.clone()
        }];
        assert!(matches!(bad_db.validate(), Err(ConfigError::Validation(_))));

        let mut bad_host = cfg.clone();
        bad_host.databases = vec![DatabaseTargetConfig {
            host: " ".to_string(),
            ..valid_mssql
        }];
        assert!(matches!(
            bad_host.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_pg_none = cfg.clone();
        bad_pg_none.databases = vec![DatabaseTargetConfig {
            username: None,
            ..valid_pg.clone()
        }];
        assert!(matches!(
            bad_pg_none.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_pg_blank = cfg.clone();
        bad_pg_blank.databases = vec![DatabaseTargetConfig {
            username: Some("   ".to_string()),
            ..valid_pg
        }];
        assert!(matches!(
            bad_pg_blank.validate(),
            Err(ConfigError::Validation(_))
        ));

        // S3 Object Lock config validation guards (kill all new config.rs mutants)
        let mut s3_no_bucket = cfg.clone();
        s3_no_bucket.storage.s3_endpoint =
            Some("https://s3.eu-central-1.amazonaws.com".to_string());
        s3_no_bucket.storage.s3_bucket = None;
        assert!(matches!(
            s3_no_bucket.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut s3_blank_bucket = s3_no_bucket.clone();
        s3_blank_bucket.storage.s3_bucket = Some("   ".to_string());
        assert!(matches!(
            s3_blank_bucket.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut s3_blank_ep = cfg.clone();
        s3_blank_ep.storage.s3_endpoint = Some("   ".to_string());
        s3_blank_ep.storage.s3_bucket = None;
        s3_blank_ep.validate().unwrap();

        let mut s3_valid = s3_no_bucket;
        s3_valid.storage.s3_bucket = Some("db2worm-immutable".to_string());
        s3_valid.validate().unwrap();

        // Bare relative filename guard (#57)
        assert_eq!(
            db2worm_daemon::config::non_empty_parent(std::path::Path::new("db2worm.toml")),
            None
        );
        assert_eq!(
            db2worm_daemon::config::non_empty_parent(std::path::Path::new("etc/db2worm.toml")),
            Some(std::path::Path::new("etc"))
        );
    }

    #[test]
    fn scheduler_isolates_test_mode_and_fires_full_diff_log_in_production() {
        let sched = ScheduleConfig::default();
        let sun_full = Utc.with_ymd_and_hms(2026, 12, 20, 1, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Test, sun_full),
            vec![ScheduledAction::FullCopyOnly]
        );
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, sun_full),
            vec![ScheduledAction::FullRegular, ScheduledAction::Log]
        );

        let sun_diff = Utc.with_ymd_and_hms(2026, 12, 20, 9, 5, 0).unwrap();
        assert!(due_actions_at(&sched, OperatingMode::Test, sun_diff).is_empty());
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, sun_diff),
            vec![ScheduledAction::Diff, ScheduledAction::Log]
        );

        let sun_test = Utc.with_ymd_and_hms(2026, 12, 20, 6, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Test, sun_test),
            vec![ScheduledAction::RestoreTest]
        );
        // Boundary checks for diff_start_hour, diff_end_hour, log_offset_minute, weekday (kill scheduler mutants)
        let diff_before_start = Utc.with_ymd_and_hms(2026, 12, 19, 4, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, diff_before_start),
            vec![ScheduledAction::Log]
        );
        let diff_at_start = Utc.with_ymd_and_hms(2026, 12, 19, 5, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, diff_at_start),
            vec![ScheduledAction::Diff, ScheduledAction::Log]
        );
        let diff_at_end = Utc.with_ymd_and_hms(2026, 12, 19, 21, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, diff_at_end),
            vec![ScheduledAction::Diff, ScheduledAction::Log]
        );
        let diff_after_end = Utc.with_ymd_and_hms(2026, 12, 19, 22, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, diff_after_end),
            vec![ScheduledAction::Log]
        );
        let before_log_offset = Utc.with_ymd_and_hms(2026, 12, 19, 9, 4, 0).unwrap();
        assert!(due_actions_at(&sched, OperatingMode::Production, before_log_offset).is_empty());
        let sat_no_restore_test = Utc.with_ymd_and_hms(2026, 12, 19, 6, 5, 0).unwrap();
        assert!(due_actions_at(&sched, OperatingMode::Test, sat_no_restore_test).is_empty());

        // Asymmetric log offset (3 with interval 10) kills `(minute - offset)` vs `(minute + offset)` mutant!
        let asym = ScheduleConfig {
            log_offset_minute: 3,
            log_interval_minutes: 10,
            ..Default::default()
        };
        assert_eq!(
            due_actions_at(
                &asym,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 9, 13, 0).unwrap(),
            ),
            vec![ScheduledAction::Log]
        );
        assert!(
            due_actions_at(
                &asym,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 9, 17, 0).unwrap(),
            )
            .is_empty()
        );
    }

    #[test]
    fn cutover_state_machine_enforces_preconditions_and_rolls_back_on_failure() {
        let mut sm = CutoverStateMachine::default();
        assert_eq!(sm.operating_mode(), OperatingMode::Test);

        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: false,
                foreign_tool_disabled_confirmed: true,
                minutes_since_last_foreign_backup: Some(20),
            }),
            Err(CutoverError::RestoreNotVerified)
        );

        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: true,
                foreign_tool_disabled_confirmed: false,
                minutes_since_last_foreign_backup: Some(20),
            }),
            Err(CutoverError::ForeignToolNotDisabled)
        );
        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: true,
                foreign_tool_disabled_confirmed: true,
                minutes_since_last_foreign_backup: Some(11),
            }),
            Err(CutoverError::RecentForeignBackup { minutes_ago: 11 })
        );
        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: true,
                foreign_tool_disabled_confirmed: true,
                minutes_since_last_foreign_backup: Some(12),
            }),
            Ok(CutoverPhase::AwaitingRegularFull)
        );
        assert_eq!(
            sm.on_regular_full_result(true),
            Ok(CutoverPhase::AwaitingFirstLog)
        );
        assert_eq!(
            sm.on_first_log_result(false),
            Err(CutoverError::FirstLogFailed)
        );
        assert_eq!(sm.phase(), CutoverPhase::TestParallel);

        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: true,
                foreign_tool_disabled_confirmed: true,
                minutes_since_last_foreign_backup: Some(20),
            }),
            Ok(CutoverPhase::AwaitingRegularFull)
        );
        assert_eq!(
            sm.on_regular_full_result(false),
            Err(CutoverError::FullBackupFailed)
        );
        assert_eq!(sm.phase(), CutoverPhase::TestParallel);

        sm.begin(CutoverPreconditions {
            nas_restore_verified: true,
            foreign_tool_disabled_confirmed: true,
            minutes_since_last_foreign_backup: None,
        })
        .unwrap();
        assert_eq!(
            sm.on_regular_full_result(true),
            Ok(CutoverPhase::AwaitingFirstLog)
        );
        assert_eq!(
            sm.on_first_log_result(true),
            Ok(CutoverPhase::ProductionActive)
        );
        assert_eq!(sm.operating_mode(), OperatingMode::Production);
    }

    #[tokio::test]
    async fn embedded_web_ui_renders_en_de_light_dark_restore_and_exports() {
        let dir = tempdir().unwrap();
        let store = CatalogStore::open_in_memory().unwrap();
        let now = Utc::now();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "eazybusiness".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "eazy_full.7z".to_string(),
            archive_size_bytes: 1024,
            archive_sha256: "a".repeat(64),
            original_file_name: "eazy.bak".to_string(),
            original_size_bytes: 4096,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "120".to_string(),
                checkpoint_lsn: "100".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "g1".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "f1".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        store
            .record_backup(
                "primary-nas",
                "DB2WORM/eazybusiness/FULL/eazy_full.7z",
                &manifest,
            )
            .unwrap();
        let pg_manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "shopdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "shopdb_full.7z".to_string(),
            archive_size_bytes: 2048,
            archive_sha256: "b".repeat(64),
            original_file_name: "shopdb_FULL.dump".to_string(),
            original_size_bytes: 8192,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        store
            .record_backup(
                "primary-nas",
                "DB2WORM/shopdb/FULL/shopdb_full.7z",
                &pg_manifest,
            )
            .unwrap();
        store
            .record_audit_event(&db2worm_core::AuditEvent::success(
                OperationId::new(),
                "backup.full",
                "Verified",
            ))
            .unwrap();

        let mut cfg = DaemonConfig {
            network_profile: db2worm_core::NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = None;
        let state = Arc::new(AppState {
            config: Mutex::new(cfg),
            catalog: Mutex::new(store),
            config_path: dir.path().join("db2worm.toml"),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let en_html = client
            .get(format!("{base}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(en_html.contains(r#"lang="en" data-theme="light""#));
        assert!(en_html.contains("Recoverable Until"));
        assert!(en_html.contains("eazybusiness"));

        let de_html = client
            .get(format!("{base}/?lang=de&theme=dark"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(de_html.contains(r#"lang="de" data-theme="dark""#));
        assert!(de_html.contains("Wiederherstellbar bis"));

        let restore_html = client
            .get(format!("{base}/restore?db=eazybusiness"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_html.contains("RESTORE DATABASE [eazybusiness_RestoreTest]"));
        assert!(restore_html.contains("eazy.bak"));
        assert!(!restore_html.contains("FROM DISK = N'eazy_full.7z'"));

        // PostgreSQL restore wizard preview
        let pg_restore_html = client
            .get(format!("{base}/restore?db=shopdb"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(pg_restore_html.contains("pg_restore --exit-on-error --no-owner"));
        assert!(pg_restore_html.contains("shopdb_RestoreTest"));
        assert!(pg_restore_html.contains("shopdb_globals.sql"));

        // Invalid STOPAT timestamp & German restore/history views
        let bad_stop = client
            .get(format!(
                "{base}/restore?db=eazybusiness&stop_at=not-a-date&lang=de"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_stop.contains("Invalid RFC3339"));
        assert!(bad_stop.contains("Zeitpunkt-Wiederherstellung"));

        let missing_db_restore = client
            .get(format!("{base}/restore?db=nonexistent"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(missing_db_restore.contains("No valid FULL backup"));

        let hist_de = client
            .get(format!("{base}/history?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(hist_de.contains("Verlauf"));

        let hist_html = client
            .get(format!("{base}/history?q=backup.full"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(hist_html.contains("backup.full"));

        let settings_html = client
            .get(format!("{base}/settings?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(settings_html.contains("Einstellungen"));
        assert!(settings_html.contains("sc.exe create DB2WORM"));

        let csv = client
            .get(format!("{base}/export/backups.csv"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(csv.contains("eazybusiness,FULL"));

        let toml_exp = client
            .get(format!("{base}/export/config.toml"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(toml_exp.contains("bind_addr"));

        let restore_json = client
            .get(format!("{base}/export/restore-tests.json"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_json.trim().starts_with('['));

        let health = client
            .get(format!("{base}/health"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(health.contains(r#""status":"ok""#));

        // POST /settings/save MUST reject Production mode without recovery_key_confirmed!
        let rejected = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("locale", "en"),
                ("theme", "light"),
                ("mode", "production"),
                ("quota_gb", "2048"),
                ("retention_days", "35"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("log_interval_minutes", "10"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(rejected.contains("Rejected:"));
        assert!(rejected.contains("recovery_key_confirmed"));

        // POST /settings/save succeeds with recovery_key_confirmed=true and persists to TOML!
        let saved = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("locale", "de"),
                ("theme", "dark"),
                ("mode", "production"),
                ("quota_gb", "2048"),
                ("retention_days", "40"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "2"),
                ("full_minute_utc", "15"),
                ("log_interval_minutes", "10"),
                ("recovery_key_confirmed", "true"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(saved.contains("Einstellungen gespeichert"));
        assert!(saved.contains(r#"lang="de" data-theme="dark""#));
        let reloaded = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert_eq!(reloaded.mode, OperatingMode::Production);
        assert_eq!(reloaded.storage.retention_days, 40);

        // POST /actions/reconstruct & /actions/worm-probe run against configured storage
        let recon = client
            .post(format!("{base}/actions/reconstruct"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(recon.contains("Catalog reconstructed from NAS"));

        let probe = client
            .post(format!("{base}/actions/worm-probe"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(probe.contains("WORM Probe Result:"));

        // POST /actions/backup-now & /actions/restore-test report clean error when no databases configured
        let backup_now = client
            .post(format!("{base}/actions/backup-now"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(backup_now.contains("No enabled databases configured"));

        let restore_test = client
            .post(format!("{base}/actions/restore-test"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_test.contains("No enabled databases configured"));

        // POST /actions/cutover blocks when preconditions fail, and succeeds when all preconditions pass!
        let cutover_blocked = client
            .post(format!("{base}/actions/cutover"))
            .form(&[
                ("nas_restore_verified", "true"),
                ("foreign_tool_disabled", "true"),
                ("minutes_since_foreign", "5"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(cutover_blocked.contains("Cutover blocked"));

        let cutover_ok = client
            .post(format!("{base}/actions/cutover"))
            .form(&[
                ("nas_restore_verified", "true"),
                ("foreign_tool_disabled", "true"),
                ("minutes_since_foreign", "15"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(cutover_ok.contains("Production mode activated cleanly"));

        // POST /settings/databases/add & /remove persist database targets cleanly!
        let add_bad_pg = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("name", "shop_pg"),
                ("engine", "postgresql"),
                ("host", "127.0.0.1"),
                ("username", ""),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(add_bad_pg.contains("Rejected database target"));

        let add_ok = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("name", "eazybusiness"),
                ("engine", "mssql"),
                ("host", "127.0.0.1"),
                ("instance_name", "WAWI"),
                ("windows_auth", "true"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(add_ok.contains("Saved database target"));
        assert!(add_ok.contains("eazybusiness"));
        assert!(add_ok.contains(r"127.0.0.1\WAWI"));

        let removed = client
            .post(format!("{base}/settings/databases/remove"))
            .form(&[("name", "eazybusiness")])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(removed.contains("Removed database target"));

        // POST /settings/save updates network profile, S3 Object Lock storage & alerting URLs!
        let saved_ext = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("locale", "en"),
                ("theme", "light"),
                ("mode", "test"),
                ("quota_gb", "2048"),
                ("retention_days", "35"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("log_interval_minutes", "10"),
                ("network_profile", "offline_lan"),
                ("vendor_profile", "s3_object_lock"),
                ("s3_endpoint", "https://s3.eu-central-1.amazonaws.com"),
                ("s3_region", "eu-central-1"),
                ("s3_bucket", "db2worm-immutable"),
                ("subdir", "DB2WORM"),
                ("webhook_url", "https://hooks.example.com/db2worm"),
                ("dead_man_switch_url", "https://hc-ping.example.com/uuid"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(saved_ext.contains("Settings saved successfully"));
        let reloaded_ext = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert_eq!(
            reloaded_ext.storage.s3_bucket.as_deref(),
            Some("db2worm-immutable")
        );
        assert_eq!(
            reloaded_ext.notify.dead_man_switch_url.as_deref(),
            Some("https://hc-ping.example.com/uuid")
        );

        let unit = render_systemd_unit(
            std::path::Path::new("/usr/local/bin/db2wormd"),
            std::path::Path::new("/etc/db2worm/db2worm.toml"),
            std::path::Path::new("/var/lib/db2worm"),
        );
        assert!(unit.contains("NoNewPrivileges=true"));

        let win_cmds = render_windows_service_commands(
            std::path::Path::new(r"C:\Program Files\DB2WORM\db2wormd.exe"),
            std::path::Path::new(r"C:\ProgramData\DB2WORM\db2worm.toml"),
        );
        assert!(win_cmds.contains("run-service"));

        server.abort();
    }
}
