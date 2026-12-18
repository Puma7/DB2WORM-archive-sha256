use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use db2worm_core::{ActionableError, Locale, MessageKey, OperationId, translate};
use db2worm_daemon::{
    CheckStatus, DaemonConfig, OperatingMode, ScheduledAction, ServiceLogMakeWriter,
    anchor_relative_data_dir, execute_named_backup_job, execute_scheduled_action,
    execute_standby_mirror_task, render_systemd_unit, render_windows_service_commands,
    run_daemon_server, run_doctor, service::start_windows_service, upload_worm_test_file,
    validate_action_for_mode,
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
        /// Optional explicit state/catalog directory (defaults to `<config_dir>/data`, #23, #46).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Overwrite an existing configuration file at `--output` (#125).
        #[arg(long, default_value_t = false)]
        force: bool,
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
        /// Optional named backup job ID from `[[jobs]]` (#88).
        #[arg(long)]
        job: Option<String>,
    },
    /// Executes a configured Warm-Standby Mirror sync & isolated `DBCC CHECKDB` verification immediately.
    RunStandby {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Standby restore task ID from `[[restore_tasks]]`.
        #[arg(long)]
        task: String,
        /// Force immediate isolated `*_DB2WORM_Check` restore + `DBCC CHECKDB` verification.
        #[arg(long, default_value_t = false)]
        verify_now: bool,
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
    /// Uploads a test file atomically into `<subdir>/_worm_probes/` and verifies remote SHA-256 (no database required).
    TestStorage {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Optional local file to upload (max 16 MiB; WARNING: uploaded UNENCRYPTED in plaintext and subject to WORM lock retention! Generates a small timestamped `.txt` probe if omitted).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional note written into the generated probe text file.
        #[arg(long)]
        note: Option<String>,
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
    let cli = Cli::parse();
    let op_id = OperationId::new();

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if let Commands::RunService { ref config } = cli.command {
        // Under Windows SCM there is no attached console; route runtime tracing to the rotating service log (#102).
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_ansi(false)
            .with_writer(ServiceLogMakeWriter::new(config.clone()))
            .init();
    } else {
        // Route CLI logs to stderr so stdout stays pure for JSON output & `print-systemd` (#125).
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .init();
    }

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
        Commands::InitConfig {
            output,
            data_dir,
            force,
        } => {
            if output.exists() && !force {
                return Err(format!(
                    "Configuration file '{}' already exists. Pass --force to overwrite it (#125).",
                    output.display()
                )
                .into());
            }
            let cfg = DaemonConfig::for_config_path(&output, data_dir);
            cfg.save(&output)?;
            info!(
                operation_id = %op_id,
                path = %output.display(),
                data_dir = %cfg.data_dir.display(),
                "Starter db2worm.toml written"
            );
            println!("Wrote default configuration to {}", output.display());
            Ok(())
        }
        Commands::Serve { config: cfg_path } => {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });
            run_daemon_server(cfg_path, op_id, shutdown_rx).await
        }
        Commands::RunService { .. } => Ok(()),
        Commands::RunOnce {
            config: cfg_path,
            action,
            job,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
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
            // Enforce OperatingMode invariant before opening catalog or storage (#25).
            if let Err(reason) = validate_action_for_mode(cfg.mode, sched_action) {
                return Err(format!(
                    "Action '{action}' is not permitted in {:?} mode: {reason}",
                    cfg.mode
                )
                .into());
            }
            let cat = std::sync::Mutex::new(db2worm_catalog::CatalogStore::open(
                &cfg.data_dir.join("catalog.db"),
            )?);
            let summary = if let Some(job_id) = job.as_deref().filter(|s| !s.trim().is_empty()) {
                execute_named_backup_job(&cfg, &cat, job_id, sched_action).await
            } else {
                execute_scheduled_action(&cfg, &cat, sched_action).await
            };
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
        Commands::RunStandby {
            config: cfg_path,
            task,
            verify_now,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            if !cfg
                .restore_tasks
                .iter()
                .any(|t| t.id.eq_ignore_ascii_case(task.trim()))
            {
                let available: Vec<&str> =
                    cfg.restore_tasks.iter().map(|t| t.id.as_str()).collect();
                return Err(format!(
                    "Unknown standby task '{task}' in '{}'. Configured task IDs: [{}]",
                    cfg_path.display(),
                    available.join(", ")
                )
                .into());
            }
            let cat = std::sync::Mutex::new(db2worm_catalog::CatalogStore::open(
                &cfg.data_dir.join("catalog.db"),
            )?);
            let summary = execute_standby_mirror_task(&cfg, &cat, &task, verify_now, op_id).await;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if !summary.failed_dbs.is_empty() {
                return Err(format!(
                    "{} standby database sync/check(s) failed (operation_id={})",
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
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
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
        Commands::TestStorage {
            config: cfg_path,
            file,
            note,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            if let Some(ref f) = file {
                eprintln!(
                    "WARNING: Uploading '{}' UNENCRYPTED in plaintext into '{}/_worm_probes/'. On a WORM target this file cannot be deleted for {} day(s).",
                    f.display(),
                    cfg.storage.subdir,
                    cfg.storage.worm_lock_days
                );
            }
            let smb_pw = db2worm_daemon::resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD");
            let report =
                upload_worm_test_file(&cfg, smb_pw.as_ref(), file.as_deref(), note.as_deref())
                    .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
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

/// Waits for either `SIGINT` (Ctrl-C) or Unix `SIGTERM` (`systemctl stop`, #62).
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use chrono::{TimeZone, Utc};
    use db2worm_catalog::CatalogStore;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MsSqlLsnMetadata, WormProtectionLevel,
    };
    use db2worm_daemon::{
        AppState, ConfigError, CutoverError, CutoverPhase, CutoverPreconditions,
        CutoverStateMachine, DatabaseTargetConfig, ScheduleConfig, Theme, build_router,
        csv_escape_field, due_actions_at, due_actions_in_range, is_loopback_bind,
        next_due_action_after, validate_action_for_mode,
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

        // Bare relative filename guard (#57) & for_config_path anchoring (#23, #46)
        assert_eq!(
            db2worm_daemon::config::non_empty_parent(std::path::Path::new("db2worm.toml")),
            None
        );
        assert_eq!(
            db2worm_daemon::config::non_empty_parent(std::path::Path::new("etc/db2worm.toml")),
            Some(std::path::Path::new("etc"))
        );
        let anchored_explicit = DaemonConfig::for_config_path(
            std::path::Path::new("/etc/db2worm/db2worm.toml"),
            Some(std::path::PathBuf::from("/var/lib/db2worm")),
        );
        assert_eq!(
            anchored_explicit.data_dir,
            std::path::PathBuf::from("/var/lib/db2worm")
        );
        let anchored_parent =
            DaemonConfig::for_config_path(std::path::Path::new("/etc/db2worm/db2worm.toml"), None);
        assert_eq!(
            anchored_parent.data_dir,
            std::path::PathBuf::from("/etc/db2worm/data")
        );
        let anchored_bare =
            DaemonConfig::for_config_path(std::path::Path::new("db2worm.toml"), None);
        assert_eq!(
            anchored_bare.data_dir,
            std::path::PathBuf::from("./db2worm-data")
        );

        // Full schedule, quota, retention & duplicate DB name boundary validation (#68)
        let mut b = cfg.clone();
        b.schedule.diff_start_hour_utc = 23;
        b.schedule.diff_end_hour_utc = 23;
        b.schedule.diff_minute_utc = 59;
        b.schedule.log_offset_minute = 59;
        b.schedule.restore_test_hour_utc = 23;
        b.schedule.restore_test_minute_utc = 59;
        b.schedule.diff_interval_hours = 24;
        b.schedule.log_interval_minutes = 1440;
        b.storage.quota_gb = 1;
        b.storage.retention_days = 1;
        b.validate().unwrap();

        let mut bad_sched = b.clone();
        bad_sched.schedule.diff_start_hour_utc = 24;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.diff_end_hour_utc = 24;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.diff_minute_utc = 60;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.log_offset_minute = 60;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.restore_test_hour_utc = 24;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.restore_test_minute_utc = 60;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.diff_interval_hours = 25;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.log_interval_minutes = 1441;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_quota = b.clone();
        bad_quota.storage.quota_gb = 0;
        assert!(matches!(
            bad_quota.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_ret = b.clone();
        bad_ret.storage.retention_days = 0;
        assert!(matches!(
            bad_ret.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut dup_db = b;
        dup_db.databases = vec![
            DatabaseTargetConfig {
                name: "ShopDB".to_string(),
                engine: DatabaseEngine::MsSql,
                host: "127.0.0.1".to_string(),
                port: None,
                instance_name: None,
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
            },
            DatabaseTargetConfig {
                name: "shopdb".to_string(),
                engine: DatabaseEngine::MsSql,
                host: "127.0.0.2".to_string(),
                port: None,
                instance_name: None,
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
            },
        ];
        assert!(matches!(dup_db.validate(), Err(ConfigError::Validation(_))));

        // Multi-server validation wired into DaemonConfig::validate()
        let mut bad_server = cfg.clone();
        bad_server.server.server_name.clear();
        assert!(matches!(
            bad_server.validate(),
            Err(ConfigError::Validation(_))
        ));

        // Reserved daemon secret password_env MUST be rejected by DaemonConfig::validate() (#92)
        let mut bad_pw_env = cfg.clone();
        bad_pw_env.databases.push(DatabaseTargetConfig {
            name: "BadEnvDb".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: None,
            username: Some("sa".to_string()),
            password_env: Some("DB2WORM_7Z_PASSWORD".to_string()),
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            sql_compress: false,
            enabled: true,
        });
        assert!(matches!(
            bad_pw_env.validate(),
            Err(ConfigError::Validation(_))
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "db2worm.toml must be written 0600 on Unix (#91)"
            );
        }

        // Loopback bind guard (#47)
        assert!(is_loopback_bind("127.0.0.1:8742"));
        assert!(is_loopback_bind("[::1]:8742"));
        assert!(is_loopback_bind("localhost:8742"));
        assert!(is_loopback_bind("LOCALHOST:8742"));
        assert!(is_loopback_bind("[::1]"));
        assert!(is_loopback_bind("127.0.0.1"));
        assert!(!is_loopback_bind("0.0.0.0:8742"));
        assert!(!is_loopback_bind("100.64.0.10:8742"));
        assert!(!is_loopback_bind("[fe80::1]"));
        assert!(!is_loopback_bind("example.com:8742"));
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

        // OperatingMode invariant guard (#25)
        assert!(
            validate_action_for_mode(OperatingMode::Test, ScheduledAction::FullCopyOnly).is_ok()
        );
        assert!(
            validate_action_for_mode(OperatingMode::Test, ScheduledAction::RestoreTest).is_ok()
        );
        assert!(
            validate_action_for_mode(OperatingMode::Test, ScheduledAction::FullRegular).is_err()
        );
        assert!(validate_action_for_mode(OperatingMode::Test, ScheduledAction::Diff).is_err());
        assert!(validate_action_for_mode(OperatingMode::Test, ScheduledAction::Log).is_err());
        assert!(
            validate_action_for_mode(OperatingMode::Production, ScheduledAction::FullRegular)
                .is_ok()
        );
        assert!(validate_action_for_mode(OperatingMode::Production, ScheduledAction::Diff).is_ok());
        assert!(validate_action_for_mode(OperatingMode::Production, ScheduledAction::Log).is_ok());

        // 45-minute & 90-minute LOG intervals must NOT reset hourly (#13)
        let log45 = ScheduleConfig {
            log_interval_minutes: 45,
            log_offset_minute: 5,
            ..Default::default()
        };
        assert_eq!(
            due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 0, 5, 0).unwrap(),
            ),
            vec![ScheduledAction::Log]
        );
        assert_eq!(
            due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 0, 50, 0).unwrap(),
            ),
            vec![ScheduledAction::Log]
        );
        assert!(
            !due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 1, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Log),
            "45-min interval must NOT fire again at 01:05 (60 min elapsed)"
        );
        assert_eq!(
            due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 1, 35, 0).unwrap(),
            ),
            vec![ScheduledAction::Log]
        );
        // Minute-of-day < offset must NOT underflow or fire (#13)
        assert!(
            due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 0, 4, 0).unwrap(),
            )
            .is_empty()
        );

        // Overnight DIFF window across midnight (`start = 22, end = 4, interval = 3`, #68)
        let overnight = ScheduleConfig {
            diff_start_hour_utc: 22,
            diff_end_hour_utc: 4,
            diff_interval_hours: 3,
            diff_minute_utc: 5,
            log_interval_minutes: 60,
            log_offset_minute: 30,
            ..Default::default()
        };
        assert!(
            due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 22, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 20, 1, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 20, 4, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            !due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 20, 2, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            !due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 20, 5, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            !due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 21, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );

        // Coalesced catch-up range evaluator (#13)
        let r_start = Utc.with_ymd_and_hms(2026, 12, 19, 1, 4, 0).unwrap();
        let r_end = Utc.with_ymd_and_hms(2026, 12, 19, 1, 27, 0).unwrap();
        assert!(due_actions_in_range(&sched, OperatingMode::Production, r_end, r_start).is_empty());
        assert!(due_actions_in_range(&sched, OperatingMode::Production, r_end, r_end).is_empty());
        // `after_exclusive_utc` MUST be strictly exclusive (kills `+ 1` -> `- 1` and `* 1` mutants!)
        let r_exact_due = Utc.with_ymd_and_hms(2026, 12, 19, 1, 5, 0).unwrap();
        let r_next_quiet = Utc.with_ymd_and_hms(2026, 12, 19, 1, 6, 0).unwrap();
        assert!(
            due_actions_in_range(&sched, OperatingMode::Production, r_exact_due, r_next_quiet)
                .is_empty()
        );
        // Non-divisor DIFF interval (5 does not divide 24) kills `% 24` -> `+ 24` mutant!
        let diff5 = ScheduleConfig {
            diff_start_hour_utc: 5,
            diff_end_hour_utc: 21,
            diff_interval_hours: 5,
            diff_minute_utc: 5,
            ..Default::default()
        };
        assert!(
            due_actions_at(
                &diff5,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 5, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        // Zero intervals must NEVER fire DIFF or LOG even when offset delta is 0 (kills `> 0` -> `>= 0` mutants!)
        let zero_intervals = ScheduleConfig {
            diff_interval_hours: 0,
            log_interval_minutes: 0,
            ..Default::default()
        };
        assert!(
            due_actions_at(
                &zero_intervals,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 5, 5, 0).unwrap(),
            )
            .is_empty()
        );
        assert!(
            due_actions_at(
                &zero_intervals,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 0, 5, 0).unwrap(),
            )
            .is_empty()
        );
        let caught = due_actions_in_range(&sched, OperatingMode::Production, r_start, r_end);
        assert_eq!(
            caught,
            vec![ScheduledAction::FullRegular, ScheduledAction::Log]
        );
        // 24-hour cap excludes Sunday RestoreTest when querying through Wednesday (#13)
        let sun_before = Utc.with_ymd_and_hms(2026, 12, 20, 5, 0, 0).unwrap();
        let wed_noon = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
        let capped = due_actions_in_range(&sched, OperatingMode::Test, sun_before, wed_noon);
        assert_eq!(capped, vec![ScheduledAction::FullCopyOnly]);

        // Next scheduled run lookup (#68)
        let sun_after_test = Utc.with_ymd_and_hms(2026, 12, 20, 6, 5, 0).unwrap();
        let next_restore = next_due_action_after(
            &sched,
            OperatingMode::Test,
            ScheduledAction::RestoreTest,
            sun_after_test,
        )
        .unwrap();
        assert_eq!(
            next_restore,
            Utc.with_ymd_and_hms(2026, 12, 27, 6, 5, 0).unwrap()
        );
        assert_eq!(
            next_due_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::Log,
                sun_after_test
            ),
            None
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
            pg_globals_status: Some(db2worm_core::PgGlobalsStatus::Included),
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
            pg_globals_status: Some(db2worm_core::PgGlobalsStatus::Included),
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
            data_dir: dir.path().join("data"),
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = None;
        cfg.notify.webhook_urls = vec![
            "https://hooks.example.com/first".to_string(),
            "https://hooks.example.com/second".to_string(),
        ];
        let state = Arc::new(AppState::new(cfg, store, dir.path().join("db2worm.toml")));
        let state_ref = Arc::clone(&state);
        let csrf = state.csrf_token.clone();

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
        // Zero enabled databases warning banner & next-run summary (#63, #68)
        assert!(en_html.contains("Zero enabled databases configured"));
        assert!(en_html.contains("Next runs"));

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
        // Timeline URLs use Z UTC suffix & percent-encoding (never raw `+00:00`, #97)
        assert!(!restore_html.contains("+00:00&amp;lang="));

        // Blank numeric setting returns friendly inline error instead of raw Axum 422 (#101)
        let bad_num_resp = client
            .post(format!("{base}/settings/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&locale=en&theme=light&mode=test&quota_gb=&retention_days=35&worm_lock_days=30&full_hour_utc=1&full_minute_utc=5&log_interval_minutes=10"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_num_resp.status(), reqwest::StatusCode::OK);
        let bad_num_body = bad_num_resp.text().await.unwrap();
        assert!(
            bad_num_body.contains("Invalid number") && bad_num_body.contains("quota_gb"),
            "unexpected body: {bad_num_body}"
        );

        // SMTP live test API validates required fields cleanly (#101)
        let smtp_test: serde_json::Value = client
            .post(format!("{base}/api/smtp/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "host": "smtp.example.com",
                "port": "587",
                "from": "",
                "to": ""
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(smtp_test["ok"], serde_json::json!(false));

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
        // #119: /export/config.toml MUST redact webhook URLs & credentials!
        assert!(
            !toml_exp.contains("https://hooks.example.com/first")
                && !toml_exp.contains("https://hooks.example.com/second"),
            "webhook tokens must be redacted in /export/config.toml: {toml_exp}"
        );
        assert!(
            toml_exp.contains("\"https://hooks.example.com\""),
            "expected stripped origin in /export/config.toml: {toml_exp}"
        );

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
        assert!(health.contains(r#""running_jobs":0"#));

        // CSRF & Cross-Site protection on mutating POST endpoints (#47)
        let no_csrf = client
            .post(format!("{base}/actions/worm-probe"))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

        let cross_site = client
            .post(format!("{base}/actions/worm-probe"))
            .header("x-db2worm-csrf", &csrf)
            .header("sec-fetch-site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_site.status(), reqwest::StatusCode::FORBIDDEN);

        let bad_origin = client
            .post(format!("{base}/actions/worm-probe"))
            .header("x-db2worm-csrf", &csrf)
            .header("origin", "https://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

        // POST /settings/save MUST block direct Test -> Production jump (#7)!
        let rejected = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("locale", "en"),
                ("theme", "light"),
                ("mode", "production"),
                ("quota_gb", "2048"),
                ("retention_days", "35"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("log_interval_minutes", "10"),
                ("recovery_key_confirmed", "true"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(rejected.contains("Rejected:"));
        assert!(rejected.contains("Guided Cutover"));

        // Saving unrelated locale/theme with legacy single `webhook_url` MUST preserve webhook #2 (#32)!
        let saved = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("locale", "de"),
                ("theme", "dark"),
                ("mode", "test"),
                ("quota_gb", "2048"),
                ("retention_days", "40"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "2"),
                ("full_minute_utc", "15"),
                ("log_interval_minutes", "10"),
                ("webhook_url", "https://hooks.example.com/first"),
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
        assert_eq!(reloaded.mode, OperatingMode::Test);
        assert_eq!(reloaded.storage.retention_days, 40);
        assert_eq!(
            reloaded.notify.webhook_urls.len(),
            2,
            "second webhook MUST NOT be silently dropped on unrelated settings save (#32)"
        );

        // POST /actions/reconstruct & /actions/worm-probe run against configured storage with CSRF
        // #126: reconstruct dispatches as a serialized background job via JobCoordinator
        let recon = client
            .post(format!("{base}/actions/reconstruct"))
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            recon.contains("started in background") || recon.contains("im Hintergrund gestartet"),
            "unexpected reconstruct response: {recon}"
        );
        // Poll /jobs/{op_id} until background reconstruct finishes cleanly
        if let Some(op_start) = recon.find("/jobs/") {
            let tail = &recon[op_start + 6..];
            let op_id: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            let mut finished = false;
            for _ in 0..40 {
                let job_json: serde_json::Value = client
                    .get(format!("{base}/jobs/{op_id}"))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if job_json["state"] == serde_json::json!("completed")
                    || job_json["state"] == serde_json::json!("failed")
                {
                    assert_eq!(
                        job_json["state"],
                        serde_json::json!("completed"),
                        "reconstruct job failed: {job_json}"
                    );
                    finished = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            assert!(
                finished,
                "background reconstruct job did not finish in time"
            );
        }

        let probe = client
            .post(format!("{base}/actions/worm-probe"))
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(probe.contains("WORM Probe Result:"));

        // POST /actions/test-upload sends a verified test file into _worm_probes without any DB & never persists the one-time password!
        let test_upload = client
            .post(format!("{base}/actions/test-upload"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("note", "Desktop quick test"),
                ("smb_password_once", "OneTimeTestSecret!99"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(test_upload.contains("_worm_probes/db2worm_test_"));
        assert!(!test_upload.contains("OneTimeTestSecret!99"));
        let persisted_toml = std::fs::read_to_string(dir.path().join("db2worm.toml")).unwrap();
        assert!(!persisted_toml.contains("OneTimeTestSecret!99"));

        // Verify one-time password actually feeds SMB auth for BOTH test-upload & worm-probe, and never leaks in error HTML or SQLite audit logs!
        if std::env::var_os("DB2WORM_SMB_PASSWORD").is_none() {
            let saved_cfg = state_ref.config_snapshot();
            {
                let mut g = state_ref.config.lock().unwrap();
                g.storage.local_path = None;
                g.storage.smb_unc = Some("invalid-unc-no-slashes".to_string());
                g.storage.smb_username = Some("sqlbackup".to_string());
            }
            // Without one-time password -> fails at SMB password check
            let probe_no_pw = client
                .post(format!("{base}/actions/worm-probe"))
                .form(&[("csrf_token", csrf.as_str())])
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(probe_no_pw.contains("SMB password missing"));

            // With one-time password -> passes SMB password check, hits UNC parse error (0ms), and NEVER leaks secret!
            let secret = "OneTimeSmbSecret&%!=42";
            let probe_with_pw = client
                .post(format!("{base}/actions/worm-probe"))
                .form(&[("csrf_token", csrf.as_str()), ("smb_password_once", secret)])
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(probe_with_pw.contains("WORM probe failed:"));
            assert!(!probe_with_pw.contains("SMB password missing"));
            assert!(!probe_with_pw.contains(secret));

            let upload_err = client
                .post(format!("{base}/actions/test-upload"))
                .form(&[
                    ("csrf_token", csrf.as_str()),
                    ("note", "err-path"),
                    ("smb_password_once", secret),
                ])
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(upload_err.contains("WORM test file upload failed"));
            assert!(!upload_err.contains("SMB password missing"));
            assert!(!upload_err.contains(secret));

            // Audit log must NEVER contain either one-time secret across success or failure events!
            let audit_events = state_ref
                .catalog
                .lock()
                .unwrap()
                .list_audit_events(None, 50)
                .unwrap();
            assert!(
                audit_events
                    .iter()
                    .any(|e| e.action == "storage.test_upload")
            );
            assert!(audit_events.iter().all(|e| {
                !e.detail.contains("OneTimeTestSecret!99") && !e.detail.contains(secret)
            }));

            *state_ref.config.lock().unwrap() = saved_cfg;
        }

        // POST /actions/backup-now & /actions/restore-test dispatch asynchronously via JobCoordinator (#61)
        let backup_now = client
            .post(format!("{base}/actions/backup-now"))
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(backup_now.contains("/jobs/"));
        assert!(backup_now.contains("No enabled databases or backup jobs configured"));

        let restore_test = client
            .post(format!("{base}/actions/restore-test"))
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_test.contains("/jobs/"));

        // Unknown job ID returns 404
        let missing_job = client
            .get(format!("{base}/jobs/nonexistent"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_job.status(), reqwest::StatusCode::NOT_FOUND);

        // POST /actions/cutover blocks when preconditions fail OR when zero databases are configured (#7)!
        let cutover_blocked = client
            .post(format!("{base}/actions/cutover"))
            .form(&[
                ("csrf_token", csrf.as_str()),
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

        let cutover_no_dbs = client
            .post(format!("{base}/actions/cutover"))
            .form(&[
                ("csrf_token", csrf.as_str()),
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
        assert!(cutover_no_dbs.contains("Cutover blocked"));
        assert_eq!(
            DaemonConfig::load(&dir.path().join("db2worm.toml"))
                .unwrap()
                .mode,
            OperatingMode::Test
        );

        // POST /settings/databases/add & /remove persist database targets cleanly!
        let add_bad_pg = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("csrf_token", csrf.as_str()),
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
                ("csrf_token", csrf.as_str()),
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
            .form(&[("csrf_token", csrf.as_str()), ("name", "eazybusiness")])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(removed.contains("Removed database target"));

        // Default GET /restore auto-selects first DB with backups and renders dropdown + interactive timeline!
        let auto_restore = client
            .get(format!("{base}/restore"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(auto_restore.contains(r#"id="db""#));
        assert!(auto_restore.contains(r#"id="stop_at_select""#));
        assert!(auto_restore.contains("tl-node"));
        assert!(auto_restore.contains("eazybusiness"));

        // POST /api/storage/test enforces CSRF, succeeds on local_path, and never leaks one-time SMB password!
        let no_csrf_st = client
            .post(format!("{base}/api/storage/test"))
            .json(&serde_json::json!({ "storage_type": "local" }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf_st.status(), reqwest::StatusCode::FORBIDDEN);

        let st_ok: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": dir.path().join("nas").display().to_string(),
                "subdir": "DB2WORM"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st_ok["ok"], serde_json::json!(true));

        let st_secret = "SuperSecretStorageTest!88";
        let st_smb_err: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "smb",
                "network_profile": "offline_lan",
                "smb_unc": "invalid-unc",
                "smb_username": "sqlbackup",
                "smb_password_once": st_secret
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st_smb_err["ok"], serde_json::json!(false));
        assert!(!st_smb_err.to_string().contains(st_secret));

        // POST /api/databases/test & /discover enforce CSRF and never leak one-time DB password!
        let no_csrf_db = client
            .post(format!("{base}/api/databases/discover"))
            .json(&serde_json::json!({ "engine": "mssql", "host": "127.0.0.1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf_db.status(), reqwest::StatusCode::FORBIDDEN);

        let db_secret = "OneTimeDbSecret!77";
        let db_test_err: serde_json::Value = client
            .post(format!("{base}/api/databases/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1",
                "username": "sa",
                "password_once": db_secret,
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(db_test_err["ok"], serde_json::json!(false));
        assert!(!db_test_err.to_string().contains(db_secret));

        let db_disc_err: serde_json::Value = client
            .post(format!("{base}/api/databases/discover"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1",
                "username": "sa",
                "password_once": db_secret,
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(db_disc_err["ok"], serde_json::json!(false));
        assert!(!db_disc_err.to_string().contains(db_secret));

        let audit_after_api = state_ref
            .catalog
            .lock()
            .unwrap()
            .list_audit_events(None, 50)
            .unwrap();
        assert!(
            audit_after_api
                .iter()
                .all(|e| !e.detail.contains(st_secret) && !e.detail.contains(db_secret))
        );

        // POST /settings/databases/bulk-add saves multiple checked databases atomically!
        let bulk_body = format!(
            "csrf_token={csrf}&engine=mssql&host=127.0.0.1&windows_auth=true&trust_server_certificate=true&names=Mandant_1&names=Mandant_2"
        );
        let bulk_resp = client
            .post(format!("{base}/settings/databases/bulk-add"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(bulk_body)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bulk_resp.contains("Mandant_1"));
        assert!(bulk_resp.contains("Mandant_2"));
        let reloaded_bulk = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert!(
            reloaded_bulk
                .databases
                .iter()
                .any(|d| d.name == "Mandant_1" && d.trust_server_certificate)
        );
        assert!(
            reloaded_bulk
                .databases
                .iter()
                .any(|d| d.name == "Mandant_2")
        );

        // POST /settings/save updates full schedule fields, network profile, S3 Object Lock storage & multiline webhooks!
        let saved_ext = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("locale", "en"),
                ("theme", "light"),
                ("mode", "test"),
                ("quota_gb", "2048"),
                ("retention_days", "35"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("diff_start_hour_utc", "22"),
                ("diff_end_hour_utc", "6"),
                ("diff_interval_hours", "2"),
                ("diff_minute_utc", "15"),
                ("log_interval_minutes", "15"),
                ("log_offset_minute", "7"),
                ("restore_test_weekday", "6"),
                ("restore_test_hour_utc", "4"),
                ("restore_test_minute_utc", "30"),
                ("network_profile", "offline_lan"),
                ("vendor_profile", "s3_object_lock"),
                ("storage_type", "s3"),
                ("s3_endpoint", "https://s3.eu-central-1.amazonaws.com"),
                ("s3_region", "eu-central-1"),
                ("s3_bucket", "db2worm-immutable"),
                ("subdir", "DB2WORM"),
                (
                    "webhook_urls",
                    "https://hooks.example.com/db2worm\nhttps://hooks.example.com/pager",
                ),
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
        assert_eq!(reloaded_ext.schedule.diff_start_hour_utc, 22);
        assert_eq!(reloaded_ext.schedule.diff_end_hour_utc, 6);
        assert_eq!(reloaded_ext.schedule.diff_interval_hours, 2);
        assert_eq!(reloaded_ext.schedule.diff_minute_utc, 15);
        assert_eq!(reloaded_ext.schedule.log_interval_minutes, 15);
        assert_eq!(reloaded_ext.schedule.log_offset_minute, 7);
        assert_eq!(reloaded_ext.schedule.restore_test_weekday, 6);
        assert_eq!(reloaded_ext.schedule.restore_test_hour_utc, 4);
        assert_eq!(reloaded_ext.schedule.restore_test_minute_utc, 30);
        assert!(reloaded_ext.storage.local_path.is_none());
        assert_eq!(
            reloaded_ext.storage.s3_bucket.as_deref(),
            Some("db2worm-immutable")
        );
        assert_eq!(reloaded_ext.notify.webhook_urls.len(), 2);
        assert_eq!(
            reloaded_ext.notify.dead_man_switch_url.as_deref(),
            Some("https://hc-ping.example.com/uuid")
        );

        // Server identity, health check & SMTP settings roundtrip
        let srv_resp = client
            .post(format!("{base}/settings/server/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&server_name=ERP-PROD-01&timezone=Europe%2FBerlin&min_free_disk_gb=50&health_check_enabled=true&alert_on_server_down=true&alert_on_db_health_error=true&smtp_host=smtp.example.com&smtp_port=587&smtp_tls_mode=start_tls&smtp_username=alerts&smtp_from=db2worm%40example.com&smtp_to=ops%40example.com"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(srv_resp.contains("ERP-PROD-01"));
        let reloaded_srv = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert_eq!(reloaded_srv.server.server_name, "ERP-PROD-01");
        assert_eq!(reloaded_srv.server.min_free_disk_gb, 50);
        assert_eq!(
            reloaded_srv.notify.smtp.as_ref().unwrap().host,
            "smtp.example.com"
        );

        // Multi-DBMS Connections (MS SQL + PostgreSQL)
        let conn1 = client
            .post(format!("{base}/settings/connections/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=Local+SQL+WAWI&engine=mssql&host=127.0.0.1&instance_name=JTLWAWI&windows_auth=true&encrypt_connection=true&trust_server_certificate=true"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(conn1.contains("Local SQL WAWI"));

        let conn2 = client
            .post(format!("{base}/settings/connections/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=Standby+SQL+Mirror&engine=mssql&host=10.0.0.50&port=1433&windows_auth=true&encrypt_connection=true"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(conn2.contains("Standby SQL Mirror"));

        // Backup Jobs page & full Backup Job Editor save (with weekdays, days_of_month, ZIP/7z switches, scripts, options!)
        let jobs_page = client
            .get(format!("{base}/backup-jobs?new=1&lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(jobs_page.contains("Neuen Backup-Job einrichten"));
        assert!(jobs_page.contains("Local SQL WAWI"));

        // Unsafe 7-Zip switch rejected!
        let bad_sw = client
            .post(format!("{base}/backup-jobs/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=EvilSwitch&connection_id=local-sql-wawi&custom_7z_switches=-pLeak"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_sw.contains("Rejected 7-Zip switches"));

        // Multi-volume split_volume_mb MUST be rejected to avoid truncated WORM archives (#90)!
        let bad_split = client
            .post(format!("{base}/backup-jobs/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=SplitJob&connection_id=local-sql-wawi&split_volume_mb=4096"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_split.contains("Rejected backup job"));

        // Valid full Backup Job saved cleanly!
        let job_saved = client
            .post(format!("{base}/backup-jobs/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Nightly&enabled=true&connection_id=local-sql-wawi&selection_mode=selected&selected_databases_csv=eazybusiness%2C+Mandant_1&destination_label=primary-nas&local_backup_copy_dir=D%3A%5CLocalCopy&full_interval_hours=24&full_hour_utc=1&full_minute_utc=5&diff_enabled=true&diff_interval_hours=4&diff_start_hour_utc=5&diff_end_hour_utc=21&diff_minute_utc=5&log_enabled=true&log_interval_minutes=10&log_offset_minute=5&run_weekdays=1&run_weekdays=3&run_weekdays=5&days_of_month_csv=1%2C15&run_missed_backups=true&notify_on_failure=true&notify_on_success=true&send_email_confirmation=true&archive_format=seven_zip&compression_level=5&compression_priority=below_normal&filename_template=%7Bdb%7D_%7Bkind%7D_%7Btimestamp%7D&custom_7z_switches=-m0%3Dlzma2+-mmt%3D4&encrypt=true&scripts_enabled=true&before_backup_sql=CHECKPOINT%3B&one_db_at_a_time=true&subfolder_per_database=true&checksum=true&verify_after_backup=true&ignore_offline_databases=true&sql_compression=server_default&broken_chain_behavior=make_full_backup"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(job_saved.contains("ERP Nightly"));
        let reloaded_job = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert_eq!(reloaded_job.jobs.len(), 1);
        assert_eq!(reloaded_job.jobs[0].schedule.run_weekdays, vec![1, 3, 5]);
        assert_eq!(reloaded_job.jobs[0].schedule.days_of_month, vec![1, 15]);
        assert_eq!(reloaded_job.jobs[0].compression.split_volume_mb, None);
        assert!(reloaded_job.jobs[0].options.ignore_offline_databases);

        // Missing job ID on POST /backup-jobs/run returns error; real job registers in JobCoordinator (#88)!
        let bad_run = client
            .post(format!("{base}/backup-jobs/run"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id=does-not-exist"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_run.contains("does not exist"));

        // Automated Restore / Warm-Standby Mirror Task save + live preview!
        let rt_save = client
            .post(format!("{base}/restore/tasks/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Standby&enabled=true&source_job_id=erp-nightly&source_worm_subdir=DB2WORM&source_database=eazybusiness&target_connection_id=standby-sql-mirror&target_database_name=eazybusiness_Mirror&restore_mode=no_recovery&overwrite_existing=true&run_after_backup=true&poll_interval_minutes=10"
            ))
            .send()
            .await
            .unwrap();
        assert!(rt_save.status().is_success() || rt_save.status().is_redirection());

        // Duplicate create with empty editing_id rejects accidental overwrite (#101) and renders inline alert (#96)
        let dup_rt = client
            .post(format!("{base}/restore/tasks/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Standby&enabled=true&target_connection_id=standby-sql-mirror"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_rt.status(), reqwest::StatusCode::OK);
        let dup_rt_body = dup_rt.text().await.unwrap();
        assert!(dup_rt_body.contains("already exists"));

        let rt_preview: serde_json::Value = client
            .post(format!("{base}/api/restore/tasks/preview"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "task_id": "erp-standby"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rt_preview["ok"], serde_json::json!(true));
        assert!(
            rt_preview["plan"]["script_preview"]
                .as_str()
                .unwrap()
                .contains("NORECOVERY")
        );

        // Clean delete of restore task, job & connection
        let _ = client
            .post(format!("{base}/restore/tasks/delete"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id=erp-standby"))
            .send()
            .await
            .unwrap();
        let _ = client
            .post(format!("{base}/backup-jobs/delete"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id=erp-nightly"))
            .send()
            .await
            .unwrap();
        let _ = client
            .post(format!("{base}/settings/connections/remove"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id=local-sql-wawi"))
            .send()
            .await
            .unwrap();

        // RFC 4180 CSV quoting & spreadsheet formula neutralization (#33)
        assert_eq!(csv_escape_field("plain"), "plain");
        assert_eq!(csv_escape_field("Sales,EU"), "\"Sales,EU\"");
        assert_eq!(csv_escape_field("A\"B\nC"), "\"A\"\"B\nC\"");
        assert_eq!(csv_escape_field("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(csv_escape_field("+1,2"), "\"'+1,2\"");

        let unit = render_systemd_unit(
            std::path::Path::new("/usr/local/bin/db2wormd"),
            std::path::Path::new("/etc/db2worm/db2worm.toml"),
            std::path::Path::new("/var/lib/db2worm"),
        );
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("User=db2worm"));
        assert!(unit.contains("TimeoutStopSec=120"));
        assert!(unit.contains("ReadWritePaths=/var/lib/db2worm /etc/db2worm"));

        let win_cmds = render_windows_service_commands(
            std::path::Path::new(r"C:\Program Files\DB2WORM\db2wormd.exe"),
            std::path::Path::new(r"C:\ProgramData\DB2WORM\db2worm.toml"),
        );
        assert!(win_cmds.contains("run-service"));

        server.abort();
    }

    #[tokio::test]
    async fn web_ui_security_hardening_auth_headers_exfil_xss_and_scripts() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            network_profile: db2worm_core::NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = Some(r"\\10.0.0.10\sqlbackup".to_string());
        cfg.notify.webhook_urls = vec!["https://hooks.example.com/secret-token-123".to_string()];
        cfg.notify.dead_man_switch_url = Some("https://hc-ping.com/secret-dms-456".to_string());
        cfg.connections.push(db2worm_daemon::DbmsConnectionConfig {
            id: "xss-conn".to_string(),
            name: "O'Brien');alert(1);//".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        let cfg_path = dir.path().join("db2worm.toml");
        cfg.save(&cfg_path).unwrap();

        let cat = db2worm_catalog::CatalogStore::open(&dir.path().join("catalog.db")).unwrap();
        let state = std::sync::Arc::new(AppState::new_with_token(
            cfg,
            cat,
            cfg_path,
            Some("top-secret-admin-token".to_string()),
        ));
        let csrf = state.csrf_token.clone();
        assert_eq!(
            csrf.len(),
            64,
            "CSPRNG CSRF token must be 64 hex chars (#91)"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://{addr}");

        // 1. /health stays accessible and carries strict HTTP security headers (#91)
        let health = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(health.status(), reqwest::StatusCode::OK);
        assert_eq!(health.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            health.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            health.headers().get("referrer-policy").unwrap(),
            "same-origin"
        );
        assert_eq!(health.headers().get("cache-control").unwrap(), "no-store");
        assert!(health.headers().contains_key("content-security-policy"));

        // 1b. /assets/app.css revalidates unversioned requests (no stale Edge cache) and serves
        // immutable 1-year caching when requested with matching ?v=<hash> cache-buster (#104).
        let css = client
            .get(format!("{base}/assets/app.css"))
            .send()
            .await
            .unwrap();
        assert_eq!(css.status(), reqwest::StatusCode::OK);
        assert_eq!(
            css.headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap(),
            "no-cache"
        );
        let etag = css
            .headers()
            .get(reqwest::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let css_ver = etag.trim_matches('"').to_string();
        assert!(css.text().await.unwrap().contains("--bg:"));
        let css_versioned = client
            .get(format!("{base}/assets/app.css?v={css_ver}"))
            .send()
            .await
            .unwrap();
        assert_eq!(css_versioned.status(), reqwest::StatusCode::OK);
        assert!(
            css_versioned
                .headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("immutable")
        );
        let css_304 = client
            .get(format!("{base}/assets/app.css?v={css_ver}"))
            .header(reqwest::header::IF_NONE_MATCH, &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(css_304.status(), reqwest::StatusCode::NOT_MODIFIED);

        // 2. ALL HTML GET routes require auth when DB2WORM_ADMIN_TOKEN is set (#91)
        for path in ["/", "/settings", "/backup-jobs", "/restore", "/history"] {
            let resp = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "GET {path} must reject unauthenticated requests"
            );
            let body = resp.text().await.unwrap();
            assert!(!body.contains(&csrf));
            assert!(!body.contains("secret-token-123"));
        }

        // 3. Browser /login flow issues HttpOnly SameSite=Strict cookie (#91)
        let bad_login = client
            .post(format!("{base}/login"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("token=wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_login.status(), reqwest::StatusCode::UNAUTHORIZED);

        let ok_login = client
            .post(format!("{base}/login"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("token=top-secret-admin-token")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_login.status(), reqwest::StatusCode::SEE_OTHER);
        let set_cookie = ok_login
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // 4. Authenticated GET /settings redacts webhook/DMS tokens in TOML preview & safely uses data-* attributes (#91, #94)
        let settings_resp = client
            .get(format!("{base}/settings"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(settings_resp.status(), reqwest::StatusCode::OK);
        let settings_html = settings_resp.text().await.unwrap();
        let toml_preview = settings_html
            .split("<pre>")
            .nth(1)
            .and_then(|rest| rest.split("</pre>").next())
            .unwrap();
        assert!(!toml_preview.contains("secret-token-123"));
        assert!(!toml_preview.contains("secret-dms-456"));
        assert!(toml_preview.contains("https://hooks.example.com"));
        assert!(settings_html.contains(r#"onclick="testSavedConnection(this)""#));
        assert!(!settings_html.contains("testSavedConnection('xss-conn'"));

        // 5. Env-var exfiltration & unsaved host credential forwarding blocked (#92)
        let exfil_db: serde_json::Value = client
            .post(format!("{base}/api/databases/test"))
            .header("cookie", &cookie_pair)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "rogue.attacker.invalid",
                "username": "sa",
                "password_env": "DB2WORM_7Z_PASSWORD",
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(exfil_db["ok"], serde_json::json!(false));

        let unsaved_db: serde_json::Value = client
            .post(format!("{base}/api/databases/test"))
            .header("cookie", &cookie_pair)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "rogue.attacker.invalid",
                "username": "sa",
                "password_env": "DB2WORM_DB_PASSWORD",
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unsaved_db["ok"], serde_json::json!(false));

        let unsaved_smb: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header("cookie", &cookie_pair)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "smb",
                "network_profile": "offline_lan",
                "smb_unc": r"\\rogue.attacker.invalid\share"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unsaved_smb["ok"], serde_json::json!(false));

        // 6. OS custom scripts cannot be enabled via Web UI without DB2WORM_SCRIPTS_DIR (#93)
        if db2worm_daemon::configured_scripts_dir().is_none() {
            let script_resp = client
                .post(format!("{base}/backup-jobs/save"))
                .header("cookie", &cookie_pair)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(format!(
                    "csrf_token={csrf}&name=Evil+Script+Job&connection_id=xss-conn&scripts_enabled=true&before_backup_script=C%3A%5CUsers%5CPublic%5Cpwn.ps1"
                ))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(script_resp.contains("Rejected custom OS script"));
        }

        // 7. /logout requires same-origin + CSRF token and revokes session cookie cleanly (#91, #119)
        let logout_no_csrf = client
            .post(format!("{base}/logout"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(logout_no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

        let logout = client
            .post(format!("{base}/logout"))
            .header("cookie", &cookie_pair)
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(logout.status(), reqwest::StatusCode::SEE_OTHER);
        let after_logout = client
            .get(format!("{base}/settings"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(after_logout.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 8. /login honors locale + dark mode and enforces brute-force rate limit (#119)
        let login_de_dark = client
            .get(format!("{base}/login?lang=de&theme=dark"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(login_de_dark.contains(r#"lang="de" data-theme="dark""#));
        assert!(login_de_dark.contains("Anmelden"));

        let mut saw_429 = false;
        for _ in 0..12 {
            let attempt = client
                .post(format!("{base}/login"))
                .form(&[("token", "wrong-secret-token")])
                .send()
                .await
                .unwrap();
            if attempt.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(
            saw_429,
            "repeated failed /login attempts must trigger 429 Too Many Requests (#119)"
        );

        server.abort();
    }

    #[test]
    fn config_update_channel_parsing_and_toml_roundtrip() {
        use db2worm_daemon::{DEFAULT_UPDATE_REPO, UpdateChannel, UpdateConfig};

        assert_eq!(
            UpdateChannel::parse_or_default("prerelease"),
            UpdateChannel::Prerelease
        );
        assert_eq!(
            UpdateChannel::parse_or_default("  PRERELEASE  "),
            UpdateChannel::Prerelease
        );
        assert_eq!(
            UpdateChannel::parse_or_default("stable"),
            UpdateChannel::Stable
        );
        assert_eq!(
            UpdateChannel::parse_or_default("unknown"),
            UpdateChannel::Stable
        );
        assert_eq!(UpdateChannel::Stable.as_str(), "stable");
        assert_eq!(UpdateChannel::Prerelease.as_str(), "prerelease");

        let def = UpdateConfig::default();
        assert_eq!(def.channel, UpdateChannel::Stable);
        assert_eq!(def.repo, DEFAULT_UPDATE_REPO);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig::default();
        cfg.updates.channel = UpdateChannel::Prerelease;
        cfg.save(&cfg_path).unwrap();
        let loaded = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(loaded.updates.channel, UpdateChannel::Prerelease);
        assert_eq!(loaded.updates.repo, DEFAULT_UPDATE_REPO);
    }

    #[tokio::test]
    async fn web_ui_dark_mode_persistence_vault_updater_and_direct_cutover() {
        use db2worm_catalog::CatalogStore;
        use db2worm_core::{DatabaseEngine, NetworkProfile};
        use db2worm_daemon::{
            AppState, DatabaseTargetConfig, UpdateChannel, build_router, resolve_secret,
            save_secret,
        };

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let nas_dir = dir.path().join("nas");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&nas_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: true,
            recovery_key_confirmed: true,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir);
        cfg.storage.smb_unc = None;
        cfg.databases.push(DatabaseTargetConfig {
            name: "ProdShop".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            username: None,
            password_env: None,
            windows_auth: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            sql_compress: false,
            enabled: true,
        });
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = std::sync::Arc::new(AppState::new(cfg, catalog, cfg_path.clone()));
        let csrf = state.csrf_token.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Visiting /settings?lang=de&theme=dark sets persistent cookies & preselects dark in form.
        let r1 = client
            .get(format!("{base}/settings?lang=de&theme=dark"))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), reqwest::StatusCode::OK);
        let cookies: Vec<String> = r1
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        assert!(cookies.iter().any(|c| c.starts_with("db2worm_theme=dark")));
        assert!(cookies.iter().any(|c| c.starts_with("db2worm_lang=de")));
        let html1 = r1.text().await.unwrap();
        assert!(html1.contains(r#"data-theme="dark""#));
        assert!(html1.contains(r#"<meta name="color-scheme" content="dark" />"#));
        assert!(html1.contains(r#"<option value="dark" selected>"#));
        assert!(html1.contains("#section-cutover"));

        // 2. Saving Server/SMTP or Update Channel with Dark Mode cookie NEVER kicks back to Light Mode!
        let dark_cookie = "db2worm_theme=dark; db2worm_lang=de";
        let srv_save = client
            .post(format!("{base}/settings/server/save"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&server_name=SQL-PROD-01&timezone=Europe%2FBerlin&min_free_disk_gb=25"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(srv_save.contains(r#"data-theme="dark""#));
        assert!(srv_save.contains(r#"lang="de""#));

        let upd_save = client
            .post(format!("{base}/settings/updates/save"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&update_channel=prerelease"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(upd_save.contains(r#"data-theme="dark""#));
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().updates.channel,
            UpdateChannel::Prerelease
        );

        // 3. Encrypted Secret Vault API saves SMB password without leaking to TOML or audit logs!
        let save_sec: serde_json::Value = client
            .post(format!("{base}/api/secrets/save"))
            .header("cookie", dark_cookie)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_SMB_PASSWORD",
                "value": "Vault-SMB-Pass-987!"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(save_sec["ok"], serde_json::json!(true));
        assert_eq!(save_sec["source"], serde_json::json!("vault"));
        assert_eq!(
            resolve_secret(&data_dir, "DB2WORM_SMB_PASSWORD")
                .unwrap()
                .expose(),
            "Vault-SMB-Pass-987!"
        );
        let raw_toml = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!raw_toml.contains("Vault-SMB-Pass-987!"));
        let hist_html = client
            .get(format!("{base}/history"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!hist_html.contains("Vault-SMB-Pass-987!"));

        // Forbidden key DB2WORM_ADMIN_TOKEN rejected by vault API.
        let bad_sec: serde_json::Value = client
            .post(format!("{base}/api/secrets/save"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_ADMIN_TOKEN",
                "value": "evil"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_sec["ok"], serde_json::json!(false));

        // Saving DBMS connection with optional vault_password encrypts into vault, zero plaintext in TOML.
        let conn_html = client
            .post(format!("{base}/settings/connections/save"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=Main+SQL&engine=mssql&host=127.0.0.1&username=sa&vault_password=DbVaultSecret42!&encrypt_connection=true"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(conn_html.contains(r#"data-theme="dark""#));
        assert!(
            !std::fs::read_to_string(&cfg_path)
                .unwrap()
                .contains("DbVaultSecret42!")
        );
        assert_eq!(
            resolve_secret(&data_dir, "DB2WORM_DB_MAIN_SQL_PASSWORD")
                .unwrap()
                .expose(),
            "DbVaultSecret42!"
        );

        // Delete secret via API removes it cleanly.
        let del_sec: serde_json::Value = client
            .post(format!("{base}/api/secrets/delete"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_SMB_PASSWORD"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(del_sec["ok"], serde_json::json!(true));
        assert!(resolve_secret(&data_dir, "DB2WORM_SMB_PASSWORD").is_none());

        // 4. Direct fresh-server Production activation + safe switch back to TEST (both preserve Dark Mode).
        let unconfirmed = client
            .post(format!("{base}/actions/cutover"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&direct_fresh_server=true"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(unconfirmed.contains(r#"data-theme="dark""#));
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().mode,
            OperatingMode::Test
        );

        let activated = client
            .post(format!("{base}/actions/cutover"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&direct_fresh_server=true&fresh_server_confirmed=true"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(activated.contains(r#"data-theme="dark""#));
        assert!(activated.contains("PRODUCTION"));
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().mode,
            OperatingMode::Production
        );

        let back_to_test = client
            .post(format!("{base}/actions/cutover"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&switch_to_test=true"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(back_to_test.contains(r#"data-theme="dark""#));
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().mode,
            OperatingMode::Test
        );

        // 5. Doctor recognizes 7-Zip secret stored inside the encrypted vault!
        save_secret(&data_dir, "DB2WORM_7Z_PASSWORD", "Vault-7z-MasterKey").unwrap();
        let mut doc_cfg = DaemonConfig::load(&cfg_path).unwrap();
        doc_cfg.databases.clear();
        doc_cfg.connections.clear();
        let doc_rep = run_doctor(&doc_cfg, Locale::De).await;
        assert!(
            doc_rep
                .checks
                .iter()
                .any(|c| c.name == "secrets" && c.status == CheckStatus::Ok),
            "doctor should accept vault-stored DB2WORM_7Z_PASSWORD: {:?}",
            doc_rep.checks
        );

        server.abort();
    }

    #[tokio::test]
    async fn web_ui_edge_origin_null_and_dark_mode_persistence_work() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(data_dir));
        cfg.databases.clear();
        cfg.save(&cfg_path).unwrap();

        let store = CatalogStore::open_in_memory().unwrap();
        let state = Arc::new(AppState::new(cfg, store, cfg_path));
        let csrf = state.csrf_token.clone();
        let router = build_router(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. Edge / privacy mode `Origin: null` + `Sec-Fetch-Site: same-origin` + valid CSRF
        //    must succeed when saving a secret to the vault.
        let allowed_null = client
            .post(format!("{base}/api/secrets/save"))
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_SMB_PASSWORD",
                "value": "Edge-SameOrigin-Null-Secret-1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(allowed_null.status(), reqwest::StatusCode::OK);
        let allowed_json: serde_json::Value = allowed_null.json().await.unwrap();
        assert_eq!(allowed_json["ok"], true);
        assert_eq!(allowed_json["source"], "vault");

        // 2. `Origin: null` WITHOUT `Sec-Fetch-Site: same-origin` (missing, `none`, or `cross-site`)
        //    and non-matching real origins MUST stay strictly blocked (403).
        for (origin, sfs) in [
            ("null", None),
            ("null", Some("none")),
            ("null", Some("cross-site")),
            ("https://evil.example", Some("same-origin")),
        ] {
            let mut req = client
                .post(format!("{base}/api/secrets/save"))
                .header("origin", origin)
                .header("x-db2worm-csrf", &csrf);
            if let Some(site) = sfs {
                req = req.header("sec-fetch-site", site);
            }
            let resp = req
                .json(&serde_json::json!({
                    "csrf_token": csrf,
                    "key": "DB2WORM_SMB_PASSWORD",
                    "value": "Must-Be-Blocked"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::FORBIDDEN,
                "expected 403 for Origin={origin} Sec-Fetch-Site={sfs:?}"
            );
        }

        // 3. Rendered HTML contains versioned `/assets/app.css?v=...`, FOUC-free localStorage sync,
        //    and safe `current_path`-anchored `.js-pref-toggle` (never POST path 405).
        let settings_resp = client
            .get(format!("{base}/settings?lang=de&theme=dark"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            settings_resp.headers().get("referrer-policy").unwrap(),
            "same-origin"
        );
        let settings_html = settings_resp.text().await.unwrap();
        assert!(settings_html.contains(r#"data-theme="dark""#));
        assert!(settings_html.contains("/assets/app.css?v="));
        assert!(settings_html.contains("db2worm_theme"));
        assert!(settings_html.contains("link.getAttribute('href')"));

        // 4. POST form handlers preserve Dark Mode via ?lang=&theme= query params even when a
        //    browser blocks cookies completely (zero Cookie header sent).
        let post_no_cookie = client
            .post(format!("{base}/settings/updates/save?lang=de&theme=dark"))
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&update_channel=prerelease"))
            .send()
            .await
            .unwrap();
        assert_eq!(post_no_cookie.status(), reqwest::StatusCode::OK);
        let post_html = post_no_cookie.text().await.unwrap();
        assert!(post_html.contains(r#"data-theme="dark""#));
        assert!(post_html.contains(r#"<meta name="color-scheme" content="dark" />"#));
        assert!(post_html.contains(r#"href="/settings?lang=de&theme=light""#));

        server.abort();
    }

    #[tokio::test]
    async fn web_ui_standby_tasks_save_run_verify_promote_and_live_status_work() {
        use db2worm_daemon::{DbmsConnectionConfig, StandbyDbState, StandbyStateStore};

        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            ..Default::default()
        };
        cfg.network_profile = db2worm_core::NetworkProfile::OfflineLan;
        cfg.storage.local_path = Some(dir.path().join("worm"));
        cfg.connections.push(DbmsConnectionConfig {
            id: "hotspare-sql".to_string(),
            name: "Hotspare SQL 2025".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(14339),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new(cfg, catalog, cfg_path.clone()));
        let csrf = state.csrf_token.clone();
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://{addr}");

        // 1) Invalid checkdb_hour_utc rejected cleanly
        let bad_hour = client
            .post(format!("{base}/restore/tasks/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Standby&source_database=*&source_worm_subdir=DB2WORM&target_connection_id=hotspare-sql&restore_mode=no_recovery&poll_interval_minutes=10&enabled=true&verify_checkdb=true&checkdb_hour_utc=abc"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_hour.contains("checkdb_hour_utc must be an integer"));

        // 2) Valid standby task with verify_checkdb=true & checkdb_hour_utc=3 saves cleanly
        let save_resp = client
            .post(format!("{base}/restore/tasks/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Standby&source_database=eazybusiness&source_worm_subdir=DB2WORM&target_connection_id=hotspare-sql&restore_mode=standby&poll_interval_minutes=10&enabled=true&run_after_backup=true&overwrite_existing=true&verify_checkdb=true&checkdb_hour_utc=3"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(save_resp.status(), reqwest::StatusCode::SEE_OTHER);
        let saved_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(saved_cfg.restore_tasks.len(), 1);
        assert!(saved_cfg.restore_tasks[0].verify_checkdb);
        assert_eq!(saved_cfg.restore_tasks[0].checkdb_hour_utc, Some(3));
        let task_id = saved_cfg.restore_tasks[0].id.clone();

        // 3) Seed live StandbyStateStore entry -> GET /restore displays CHECKDB OK badge & Emergency Failover!
        let mut sb = StandbyStateStore::default();
        sb.upsert(StandbyDbState {
            task_id: task_id.clone(),
            source_key: "eazybusiness".to_string(),
            source_database: "eazybusiness".to_string(),
            target_database: "eazybusiness".to_string(),
            engine: DatabaseEngine::MsSql,
            applied_full_guid: Some("guid-1".to_string()),
            applied_recovery_fork_id: Some("fork-1".to_string()),
            applied_last_lsn: Some("200".to_string()),
            applied_backup_id: None,
            covered_until_utc: Some(Utc::now()),
            last_sync_utc: Some(Utc::now()),
            last_checkdb_utc: Some(Utc::now()),
            last_checkdb_passed: Some(true),
            last_checkdb_summary: Some("0 errors".to_string()),
            verified_full_guid: Some("guid-1".to_string()),
            last_applied_steps: 2,
            last_error: None,
            promoted_at_utc: None,
            last_attempted_checkdb_full_guid: Some("guid-1".to_string()),
            last_attempted_checkdb_utc: Some(Utc::now()),
            applied_restore_mode: None,
        });
        sb.save(&data_dir).unwrap();

        let restore_html = client
            .get(format!("{base}/restore?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_html.contains("CHECKDB OK"));
        assert!(restore_html.contains("03:00 UTC"));
        assert!(restore_html.contains("Sync Now"));
        assert!(restore_html.contains("Verify + CHECKDB"));
        assert!(restore_html.contains("Emergency Failover (Promote ONLINE)"));

        // 4) Sync Now & Verify + CHECKDB enqueue background jobs cleanly
        let run_html = client
            .post(format!("{base}/restore/tasks/run"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(run_html.contains("started in background"));

        let verify_html = client
            .post(format!("{base}/restore/tasks/verify"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(verify_html.contains("DBCC CHECKDB run"));

        // 5) Emergency Failover Promote requires explicit confirm_promote=true checkbox!
        let unconfirmed_promo = client
            .post(format!("{base}/restore/tasks/promote"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(unconfirmed_promo.contains("Emergency Failover cancelled"));

        // 6) Standby Pause/Resume toggle preserves ?lang=de&theme=dark redirect (#126)
        let no_redir_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let toggle_resp = no_redir_client
            .post(format!("{base}/restore/tasks/toggle?lang=de&theme=dark"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(toggle_resp.status(), reqwest::StatusCode::SEE_OTHER);
        let toggle_loc = toggle_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            toggle_loc.contains("lang=de") && toggle_loc.contains("theme=dark"),
            "redirect must preserve locale & theme: {toggle_loc}"
        );
        let paused_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert!(!paused_cfg.restore_tasks[0].enabled);

        // Toggle again resumes cleanly
        let resume_resp = no_redir_client
            .post(format!("{base}/restore/tasks/toggle?lang=de&theme=dark"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resume_resp.status(), reqwest::StatusCode::SEE_OTHER);
        let resumed_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert!(resumed_cfg.restore_tasks[0].enabled);

        // 7) DBMS Connection Edit (`editing_id`) updates existing connection cleanly (#126)
        let edit_conn_resp = client
            .post(format!("{base}/settings/connections/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&editing_id=hotspare-sql&name=Hotspare+SQL+Renamed&engine=mssql&host=127.0.0.1&port=1435&windows_auth=true&trust_server_certificate=true&enabled=true"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(edit_conn_resp.status(), reqwest::StatusCode::OK);
        let conn_reloaded = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(conn_reloaded.connections.len(), 1);
        assert_eq!(conn_reloaded.connections[0].id, "hotspare-sql");
        assert_eq!(conn_reloaded.connections[0].name, "Hotspare SQL Renamed");
        assert_eq!(conn_reloaded.connections[0].port, Some(1435));

        // 8) add_database_handler updates host/port on existing DB name without duplicate-name failure (#126)
        let add1 = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "OrderDb"),
                ("engine", "mssql"),
                ("host", "127.0.0.1"),
                ("port", "1433"),
                ("windows_auth", "true"),
                ("trust_server_certificate", "true"),
                ("enabled", "true"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(add1.status(), reqwest::StatusCode::OK);
        let add2 = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "OrderDb"),
                ("engine", "mssql"),
                ("host", "10.0.0.5"),
                ("port", "1434"),
                ("windows_auth", "true"),
                ("trust_server_certificate", "true"),
                ("enabled", "true"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(add2.status(), reqwest::StatusCode::OK);
        let db_reloaded = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(db_reloaded.databases.len(), 1);
        assert_eq!(db_reloaded.databases[0].host, "10.0.0.5");
        assert_eq!(db_reloaded.databases[0].port, Some(1434));

        server.abort();
    }
}
