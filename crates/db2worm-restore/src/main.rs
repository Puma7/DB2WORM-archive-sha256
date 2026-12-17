use std::path::PathBuf;
use std::process::ExitCode;

use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use db2worm_archiver::{SevenZipArchiver, SevenZipConfig};
use db2worm_core::{
    ActionableError, DatabaseEngine, Locale, MessageKey, OperationId, SecretString, translate,
};
use db2worm_restore::{
    MsSqlRecoveryClause, MsSqlRestoreScriptOptions, RestoreError,
    build_mssql_best_reachable_from_manifests, build_mssql_plan_from_manifests,
    estimate_required_extract_bytes, generate_mssql_restore_script_with_options,
    generate_postgres_restore_powershell_script, generate_postgres_restore_script,
    is_raw_unarchived_manifest, reconstruct_all_timelines_with_diagnostics,
    select_latest_postgres_manifest, stage_and_decrypt_chain_with_options,
    stage_and_decrypt_postgres_dump_with_options,
};
use db2worm_storage::{
    DEFAULT_S3_MULTIPART_PART_BYTES, LocalStorageBackend, S3Config, S3ObjectLockBackend,
    Smb3Config, Smb3StorageBackend, StorageBackend,
};
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "db2worm-restore",
    version,
    about = "DB2WORM portable disaster-recovery tool (works without original server or SQLite catalog)"
)]
struct Cli {
    #[arg(long, global = true, default_value = "en")]
    lang: String,
    #[arg(long, global = true)]
    local_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    smb_unc: Option<String>,
    #[arg(long, global = true)]
    smb_user: Option<String>,
    /// File containing SMB password (or set env `DB2WORM_SMB_PASSWORD`; plaintext CLI flag removed for security, #48).
    #[arg(long, global = true)]
    smb_password_file: Option<PathBuf>,
    #[arg(long, global = true)]
    s3_endpoint: Option<String>,
    #[arg(long, global = true, default_value = "us-east-1")]
    s3_region: String,
    #[arg(long, global = true)]
    s3_bucket: Option<String>,
    #[arg(long, global = true, env = "DB2WORM_S3_ACCESS_KEY")]
    s3_access_key: Option<String>,
    /// File containing S3 secret key (or set env `DB2WORM_S3_SECRET_KEY`; plaintext CLI flag removed, #48).
    #[arg(long, global = true)]
    s3_secret_key_file: Option<PathBuf>,
    #[arg(long, global = true, default_value = "DB2WORM")]
    subdir: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scans the NAS and prints all reconstructed databases, recoverable timestamps, and diagnostics.
    Scan,
    /// Verifies SHA-256, decrypts required `.7z` files, and generates a safe restore script.
    Prepare {
        #[arg(long)]
        database: String,
        /// Optional source server/connection identifier to disambiguate duplicate database names across servers (#103).
        #[arg(long)]
        source_id: Option<String>,
        #[arg(long)]
        target_db: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_overwrite: bool,
        #[arg(long)]
        stop_at: Option<String>,
        /// Explicitly prepare up to the latest consistent reachable recovery point when a later LSN gap exists (#66).
        #[arg(long, default_value_t = false)]
        latest_reachable: bool,
        /// Optional override for SQL Server local timezone offset in minutes from UTC for `STOPAT` (#41).
        #[arg(long)]
        server_tz_offset: Option<i32>,
        /// Optional target directory on the SQL Server host for `WITH MOVE` relocated files (#41).
        #[arg(long)]
        relocate_data_dir: Option<String>,
        #[arg(long)]
        output_dir: PathBuf,
        /// File containing the 7-Zip passphrase (or set env `DB2WORM_7Z_PASSWORD`; plaintext CLI flag removed, #48).
        #[arg(long)]
        archive_password_file: Option<PathBuf>,
    },
}

fn load_secret(
    file_path: Option<&PathBuf>,
    env_name: &str,
) -> Result<Option<SecretString>, Box<dyn std::error::Error>> {
    if let Some(path) = file_path {
        let raw = std::fs::read_to_string(path)?;
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            return Err(format!("Secret file '{}' is empty", path.display()).into());
        }
        return Ok(Some(SecretString::new(trimmed.to_string())));
    }
    if let Ok(raw) = std::env::var(env_name)
        && !raw.trim().is_empty()
    {
        return Ok(Some(SecretString::new(raw)));
    }
    Ok(None)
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
    let op_id = OperationId::new();

    match run(cli, op_id).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let actionable = ActionableError::new(
                op_id,
                "E_RESTORE",
                err.to_string(),
                translate(locale, MessageKey::NextStepCheckLogs),
            );
            error!("{actionable}");
            eprintln!("{actionable}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, op_id: OperationId) -> Result<(), Box<dyn std::error::Error>> {
    let backend: Box<dyn StorageBackend> = if let Some(dir) = cli.local_dir {
        Box::new(LocalStorageBackend::new(dir)?)
    } else if let Some(endpoint) = cli.s3_endpoint {
        let bucket = cli
            .s3_bucket
            .ok_or("--s3-bucket is required with --s3-endpoint")?;
        let access_key = cli
            .s3_access_key
            .ok_or("--s3-access-key or DB2WORM_S3_ACCESS_KEY is required")?;
        let secret_key = load_secret(cli.s3_secret_key_file.as_ref(), "DB2WORM_S3_SECRET_KEY")?
            .ok_or("DB2WORM_S3_SECRET_KEY env var or --s3-secret-key-file is required")?;
        Box::new(S3ObjectLockBackend::new(S3Config {
            endpoint,
            region: cli.s3_region,
            bucket,
            prefix: String::new(),
            access_key_id: access_key,
            secret_access_key: secret_key,
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: false,
            multipart_part_size_bytes: DEFAULT_S3_MULTIPART_PART_BYTES,
        })?)
    } else if let Some(unc) = cli.smb_unc {
        let user = cli
            .smb_user
            .ok_or("--smb-user is required with --smb-unc")?;
        let pass = load_secret(cli.smb_password_file.as_ref(), "DB2WORM_SMB_PASSWORD")?
            .ok_or("DB2WORM_SMB_PASSWORD env var or --smb-password-file is required")?;
        Box::new(Smb3StorageBackend::connect(&Smb3Config::new(unc, user, pass)).await?)
    } else {
        return Err("Specify --local-dir, --s3-endpoint, or --smb-unc".into());
    };

    let report = reconstruct_all_timelines_with_diagnostics(backend.as_ref(), &cli.subdir).await?;
    for diag in &report.diagnostics {
        warn!(path = %diag.rel_path, reason = %diag.reason, "Manifest diagnostic");
    }

    match cli.command {
        Commands::Scan => {
            info!(
                operation_id = %op_id,
                databases = report.timelines.len(),
                diagnostics = report.diagnostics.len(),
                "Reconstructed timelines"
            );
            for tl in &report.timelines {
                let source_suffix = tl
                    .source_id
                    .as_deref()
                    .map(|sid| format!(" [source={sid}]"))
                    .unwrap_or_default();
                let extra = match (&tl.chain_limitation, &tl.latest_pg_globals_status) {
                    (Some(lim), _) => format!(" | WARNING: {lim}"),
                    (_, Some(g)) => format!(" | pg_globals={g:?}"),
                    _ => String::new(),
                };
                println!(
                    "- {}{} ({:?}) | backups={} | latest_uploaded={} | recoverable_until={}{}",
                    tl.database_name,
                    source_suffix,
                    tl.engine,
                    tl.manifests.len(),
                    tl.latest_uploaded_utc
                        .map_or_else(|| "none".to_string(), |t| t.to_rfc3339()),
                    tl.recoverable_until_utc
                        .map_or_else(|| "NONE (no intact base)".to_string(), |t| t.to_rfc3339()),
                    extra
                );
            }
            if !report.diagnostics.is_empty() {
                println!("\nDiagnostics ({}):", report.diagnostics.len());
                for d in &report.diagnostics {
                    println!("  ! {}: {}", d.rel_path, d.reason);
                }
            }
            Ok(())
        }
        Commands::Prepare {
            database,
            source_id,
            target_db,
            allow_overwrite,
            stop_at,
            latest_reachable,
            server_tz_offset,
            relocate_data_dir,
            output_dir,
            archive_password_file,
        } => {
            let matching: Vec<_> = report
                .timelines
                .iter()
                .filter(|t| {
                    t.database_name.eq_ignore_ascii_case(&database)
                        && source_id.as_deref().is_none_or(|sid| {
                            t.source_id
                                .as_deref()
                                .is_some_and(|ts| ts.eq_ignore_ascii_case(sid))
                        })
                })
                .collect();
            let tl = match matching.as_slice() {
                [] => return Err(RestoreError::NoManifestsFound(database.clone()).into()),
                [only] => *only,
                many => {
                    let choices = many
                        .iter()
                        .map(|t| t.source_id.as_deref().unwrap_or("<none>"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(format!(
                        "Multiple timelines matched database '{database}' (sources: {choices}). Pass --source-id <id> to disambiguate."
                    )
                    .into());
                }
            };

            let stop_utc: Option<DateTime<Utc>> = match stop_at {
                Some(raw) => Some(DateTime::parse_from_rfc3339(&raw)?.with_timezone(&Utc)),
                None => None,
            };

            let pw = load_secret(archive_password_file.as_ref(), "DB2WORM_7Z_PASSWORD")?;
            let dest_db = target_db.unwrap_or_else(|| format!("{}_RestoreTest", tl.database_name));

            if tl.engine == DatabaseEngine::PostgreSql {
                let manifest = select_latest_postgres_manifest(&tl.manifests, stop_utc)?;
                let archiver = if is_raw_unarchived_manifest(manifest) {
                    None
                } else {
                    let cap = estimate_required_extract_bytes(&[manifest]).max(64 * 1024 * 1024);
                    Some(SevenZipArchiver::new(
                        SevenZipConfig::discover()?.with_max_extract_bytes(cap),
                    )?)
                };
                let (dump_path, globals_path) = stage_and_decrypt_postgres_dump_with_options(
                    backend.as_ref(),
                    &cli.subdir,
                    manifest,
                    Some(&tl.manifest_dirs),
                    archiver.as_ref(),
                    pw.as_ref(),
                    &output_dir,
                )
                .await?;
                let sh_script = generate_postgres_restore_script(
                    &dest_db,
                    allow_overwrite,
                    &dump_path,
                    globals_path.as_deref(),
                )?;
                let ps_script = generate_postgres_restore_powershell_script(
                    &dest_db,
                    allow_overwrite,
                    &dump_path,
                    globals_path.as_deref(),
                )?;
                let sh_path = output_dir.join("restore.sh");
                let ps_path = output_dir.join("restore.ps1");
                std::fs::write(&sh_path, &sh_script)?;
                std::fs::write(&ps_path, &ps_script)?;
                info!(operation_id = %op_id, sh = %sh_path.display(), ps1 = %ps_path.display(), "PostgreSQL restore kit prepared");
                println!(
                    "Restore scripts written to: {} and {}",
                    sh_path.display(),
                    ps_path.display()
                );
            } else {
                let (plan, effective_stop) = if latest_reachable {
                    let best = build_mssql_best_reachable_from_manifests(&tl.manifests, stop_utc)?;
                    if let Some(ref lim) = best.limitation {
                        warn!(operation_id = %op_id, "{lim}");
                        eprintln!("WARNING: {lim}");
                    }
                    let stop = best.plan.stop_at_utc;
                    (best.plan, stop)
                } else {
                    let plan = build_mssql_plan_from_manifests(&tl.manifests, stop_utc)?;
                    (plan, stop_utc)
                };

                let selected_manifests: Vec<&_> = plan
                    .steps
                    .iter()
                    .filter_map(|s| {
                        tl.manifests
                            .iter()
                            .find(|m| m.archive_file_name == s.file_path)
                    })
                    .collect();
                let needs_7z = selected_manifests
                    .iter()
                    .any(|m| !is_raw_unarchived_manifest(m));
                let archiver = if needs_7z {
                    let cap =
                        estimate_required_extract_bytes(&selected_manifests).max(64 * 1024 * 1024);
                    Some(SevenZipArchiver::new(
                        SevenZipConfig::discover()?.with_max_extract_bytes(cap),
                    )?)
                } else {
                    None
                };

                let extracted = stage_and_decrypt_chain_with_options(
                    backend.as_ref(),
                    &cli.subdir,
                    &tl.manifests,
                    Some(&tl.manifest_dirs),
                    &plan,
                    archiver.as_ref(),
                    pw.as_ref(),
                    &output_dir,
                )
                .await?;

                let first_full = plan.steps.first();
                let last_step = plan.steps.last();
                // Merge unique logical files across steps so newly added DIFF/LOG files are relocated too (#122).
                let mut logical_files = Vec::new();
                let mut seen_logical = std::collections::HashSet::new();
                for step in &plan.steps {
                    for lf in &step.logical_files {
                        if seen_logical.insert(lf.logical_name.to_ascii_lowercase()) {
                            logical_files.push(lf.clone());
                        }
                    }
                }
                // Use last step's TZ offset so `STOPAT` is accurate across DST transitions (#122).
                let tz_offset = server_tz_offset
                    .or_else(|| last_step.and_then(|s| s.server_utc_offset_minutes))
                    .or_else(|| first_full.and_then(|s| s.server_utc_offset_minutes));
                let use_checksum = plan
                    .steps
                    .iter()
                    .all(|s| s.has_backup_checksums.unwrap_or(true));

                let script = generate_mssql_restore_script_with_options(
                    &dest_db,
                    &extracted,
                    &MsSqlRestoreScriptOptions {
                        allow_overwrite,
                        stop_at_utc: effective_stop,
                        server_utc_offset_minutes: tz_offset,
                        logical_files: &logical_files,
                        relocate_data_dir: relocate_data_dir.as_deref(),
                        recovery_clause: MsSqlRecoveryClause::Recovery,
                        use_checksum,
                        ..Default::default()
                    },
                )?;
                let script_path = output_dir.join("restore.sql");
                std::fs::write(&script_path, &script)?;
                info!(operation_id = %op_id, script = %script_path.display(), "Restore kit prepared");
                println!("Restore script written to: {}", script_path.display());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MsSqlLogicalFile, MsSqlLsnMetadata, PgGlobalsStatus, WormProtectionLevel,
    };
    use db2worm_restore::{
        generate_mssql_restore_script, reconstruct_all_timelines, stage_and_decrypt_chain,
        stage_and_decrypt_postgres_dump,
    };
    use db2worm_storage::{LocalStorageBackend, upload_backup_atomic};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn restore_scripts_enforce_move_replace_local_tz_stopat_and_block_injections() {
        let steps = vec![
            (
                BackupKind::Full,
                r"C:\Restore\step_000\full.bak".to_string(),
            ),
            (BackupKind::Log, r"C:\Restore\step_001\log1.trn".to_string()),
        ];
        // Empty steps & unsafe target name rejected (#41)
        assert!(matches!(
            generate_mssql_restore_script("eazybusiness_RestoreTest", false, &[], None),
            Err(RestoreError::NoManifestsFound(_))
        ));
        assert!(matches!(
            generate_mssql_restore_script("eazybusiness", false, &steps, None),
            Err(RestoreError::UnsafeTargetName(_))
        ));
        // sqlcmd `!!` newline OS command injection rejected (#48)
        assert!(
            generate_mssql_restore_script("db\n!!whoami_RestoreTest", false, &steps, None).is_err()
        );

        let stop = Utc.with_ymd_and_hms(2026, 7, 16, 11, 42, 0).unwrap();
        let logical_files = vec![
            MsSqlLogicalFile {
                logical_name: "eazybusiness".to_string(),
                physical_name: r"D:\SQL\eazybusiness.mdf".to_string(),
                file_type: "D".to_string(),
            },
            MsSqlLogicalFile {
                logical_name: "eazybusiness_log".to_string(),
                physical_name: r"E:\Logs\eazybusiness_log.ldf".to_string(),
                file_type: "L".to_string(),
            },
        ];
        let sql = generate_mssql_restore_script_with_options(
            "eazybusiness_RestoreTest",
            &steps,
            &MsSqlRestoreScriptOptions {
                allow_overwrite: false,
                stop_at_utc: Some(stop),
                // CEST = UTC+2 (+120 min) -> 11:42 UTC must emit local STOPAT '13:42:00' (#41)!
                server_utc_offset_minutes: Some(120),
                logical_files: &logical_files,
                relocate_data_dir: Some(r"F:\RestoreTemp"),
                recovery_clause: MsSqlRecoveryClause::Recovery,
                use_checksum: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(sql.contains("RESTORE DATABASE [eazybusiness_RestoreTest]"));
        assert!(
            sql.contains(
                r"MOVE N'eazybusiness' TO N'F:\RestoreTemp\eazybusiness_RestoreTest_0.mdf'"
            )
        );
        assert!(sql.contains(
            r"MOVE N'eazybusiness_log' TO N'F:\RestoreTemp\eazybusiness_RestoreTest_1.ldf'"
        ));
        assert!(!sql.contains("REPLACE"));
        assert!(sql.contains("STOPAT = '2026-07-16T13:42:00'"));
        assert!(sql.contains("2026-07-16T11:42:00+00:00 UTC"));
        assert!(sql.contains("WITH RECOVERY;"));
        assert!(sql.contains("DBCC CHECKDB (N'eazybusiness_RestoreTest')"));

        // Linux WITH MOVE separator + NoRecovery omits DBCC CHECKDB + Standby quotes path safely (#96, #103)
        let linux_norec = generate_mssql_restore_script_with_options(
            "eazybusiness_RestoreTest",
            &steps,
            &MsSqlRestoreScriptOptions {
                allow_overwrite: true,
                stop_at_utc: None,
                server_utc_offset_minutes: None,
                logical_files: &logical_files,
                relocate_data_dir: Some("/var/opt/mssql/restore/"),
                recovery_clause: MsSqlRecoveryClause::NoRecovery,
                use_checksum: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(linux_norec.contains(
            "MOVE N'eazybusiness' TO N'/var/opt/mssql/restore/eazybusiness_RestoreTest_0.mdf'"
        ));
        assert!(linux_norec.contains(
            "MOVE N'eazybusiness_log' TO N'/var/opt/mssql/restore/eazybusiness_RestoreTest_1.ldf'"
        ));
        assert!(!linux_norec.contains("WITH RECOVERY;"));
        assert!(!linux_norec.contains("DBCC CHECKDB"));

        let standby_sql = generate_mssql_restore_script_with_options(
            "eazybusiness_RestoreTest",
            &steps,
            &MsSqlRestoreScriptOptions {
                allow_overwrite: true,
                stop_at_utc: None,
                server_utc_offset_minutes: None,
                logical_files: &[],
                relocate_data_dir: None,
                recovery_clause: MsSqlRecoveryClause::Standby {
                    undo_file_path: r"D:\Standby\o'brien.tuf".to_string(),
                },
                use_checksum: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(standby_sql.contains(r"WITH STANDBY = N'D:\Standby\o''brien.tuf';"));
        assert!(!standby_sql.contains("CHECKSUM"));
        assert!(standby_sql.contains("DBCC CHECKDB"));

        // Overwrite allowed emits REPLACE (#41)
        let steps_no_stop = vec![
            (BackupKind::Full, r"C:\Restore\full.bak".to_string()),
            (BackupKind::Diff, r"C:\Restore\diff.bak".to_string()),
            (BackupKind::Log, r"C:\Restore\log1.trn".to_string()),
        ];
        let sql_full =
            generate_mssql_restore_script("eazybusiness", true, &steps_no_stop, None).unwrap();
        assert!(sql_full.contains("REPLACE"));
        assert!(sql_full.contains("RESTORE LOG [eazybusiness]"));
        assert!(!sql_full.contains("STOPAT"));

        // PostgreSQL script injection, fail-fast createdb, and PowerShell `.ps1` checks (#38, #48, #54)
        for bad_target in ["shop;rm -rf /", "-evil_RestoreTest", ""] {
            assert!(matches!(
                generate_postgres_restore_script(bad_target, true, "/tmp/a.dump", None),
                Err(RestoreError::InvalidTargetName(_))
            ));
        }
        // Newline comment breakout in globals path MUST be rejected (#48)!
        assert!(matches!(
            generate_postgres_restore_script(
                "shopdb_RestoreTest",
                false,
                "/tmp/a.dump",
                Some("/tmp/g.sql\nrm -rf /")
            ),
            Err(RestoreError::InvalidTargetName(_))
        ));
        assert!(matches!(
            generate_postgres_restore_script("shopdb", false, "/tmp/a.dump", None),
            Err(RestoreError::UnsafeTargetName(_))
        ));

        let sh = generate_postgres_restore_script(
            "shopdb_RestoreTest",
            false,
            "/tmp/shop's.dump",
            Some("/tmp/shop_globals.sql"),
        )
        .unwrap();
        assert!(sh.contains("pg_restore --file /dev/null -- '/tmp/shop'\"'\"'s.dump'"));
        assert!(sh.contains("createdb -- 'shopdb_RestoreTest'\n"));
        assert!(!sh.contains("|| true"));
        assert!(!sh.contains("dropdb"));
        assert!(sh.contains(
            "pg_restore --exit-on-error --no-owner --no-privileges --dbname 'shopdb_RestoreTest' --"
        ));

        let sh_ow = generate_postgres_restore_script("shopdb", true, "/tmp/a.dump", None).unwrap();
        assert!(sh_ow.contains("dropdb --if-exists -- 'shopdb'"));

        let ps = generate_postgres_restore_powershell_script(
            "shopdb_RestoreTest",
            false,
            r"C:\Restore\shop.dump",
            Some(r"C:\Restore\shop_globals.sql"),
        )
        .unwrap();
        assert!(ps.contains("pg_restore.exe --file NUL --"));
        assert!(ps.contains("createdb.exe -- 'shopdb_RestoreTest'"));
        assert!(ps.contains("pg_restore.exe --exit-on-error"));
    }

    #[tokio::test]
    async fn portable_restore_handles_multi_log_same_filename_underscore_dbs_collisions_and_corrupt_manifests()
     {
        let Ok(arch_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(arch_cfg).unwrap();
        let tmp = tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let nas = tmp.path().join("nas");
        let out = tmp.path().join("restore_out");
        std::fs::create_dir_all(&staging).unwrap();
        let backend = LocalStorageBackend::new_simulated_worm(&nas).unwrap();
        let pw = SecretString::new("DisasterRecoveryKey!2026");
        let now = Utc::now();

        // 1) Multi-LOG with IDENTICAL producer inner filename (`_ERP_LOG.trn`) on underscore-prefixed DB `_ERP` (#6, #11)!
        let pack_step = |step_sub: &str, inner_name: &str, bytes: &[u8], out_7z: &str| {
            let sdir = staging.join(step_sub);
            std::fs::create_dir_all(&sdir).unwrap();
            let raw = sdir.join(inner_name);
            std::fs::write(&raw, bytes).unwrap();
            let arch = sdir.join(out_7z);
            (raw, arch)
        };

        let (raw_f, arch_f) = pack_step("f", "_ERP_FULL.bak", b"FULL_PAYLOAD_100", "erp_full.7z");
        let pf = archiver
            .compress_file(&raw_f, &arch_f, Some(&pw))
            .await
            .unwrap();
        let (raw_l1, arch_l1) = pack_step("l1", "_ERP_LOG.trn", b"LOG1_PAYLOAD_150", "erp_log1.7z");
        let pl1 = archiver
            .compress_file(&raw_l1, &arch_l1, Some(&pw))
            .await
            .unwrap();
        let (raw_l2, arch_l2) = pack_step(
            "l2",
            "_ERP_LOG.trn",
            b"LOG2_PAYLOAD_200_LONGER",
            "erp_log2.7z",
        );
        let pl2 = archiver
            .compress_file(&raw_l2, &arch_l2, Some(&pw))
            .await
            .unwrap();

        let mk_m = |db: &str,
                    kind: BackupKind,
                    arch: &str,
                    orig: &str,
                    p: &db2worm_archiver::ArchiveResult,
                    t: DateTime<Utc>,
                    first: &str,
                    last: &str,
                    guid: &str| BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: t,
            created_at_epoch: t.timestamp(),
            archive_file_name: arch.to_string(),
            archive_size_bytes: p.archive_size_bytes,
            archive_sha256: p.archive_sha256.clone(),
            original_file_name: orig.to_string(),
            original_size_bytes: p.original_size_bytes,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: first.to_string(),
                last_lsn: last.to_string(),
                checkpoint_lsn: first.to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: guid.to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
                backup_start_utc: Some(t),
                backup_finish_utc: Some(t),
                server_utc_offset_minutes: Some(60),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            }),
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
        };

        let mf = mk_m(
            "_ERP",
            BackupKind::Full,
            "erp_full.7z",
            "_ERP_FULL.bak",
            &pf,
            now - Duration::minutes(30),
            "100",
            "120",
            "g-f",
        );
        let ml1 = mk_m(
            "_ERP",
            BackupKind::Log,
            "erp_log1.7z",
            "_ERP_LOG.trn",
            &pl1,
            now - Duration::minutes(20),
            "120",
            "150",
            "g-l1",
        );
        let ml2 = mk_m(
            "_ERP",
            BackupKind::Log,
            "erp_log2.7z",
            "_ERP_LOG.trn",
            &pl2,
            now - Duration::minutes(10),
            "150",
            "200",
            "g-l2",
        );

        std::fs::create_dir_all(nas.join("DB2WORM").join("_probe")).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &arch_f, &mf)
            .await
            .unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &arch_l1, &ml1)
            .await
            .unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &arch_l2, &ml2)
            .await
            .unwrap();

        // 2) Normalized name collision (`Sales.EU` & `Sales EU` both land in `Sales_EU/FULL`, #14)!
        let m_s1 = mk_m(
            "Sales.EU",
            BackupKind::Full,
            "s_dot.7z",
            "_ERP_FULL.bak",
            &pf,
            now - Duration::minutes(15),
            "100",
            "120",
            "g-s1",
        );
        let m_s2 = mk_m(
            "Sales EU",
            BackupKind::Full,
            "s_spc.7z",
            "_ERP_FULL.bak",
            &pf,
            now - Duration::minutes(5),
            "100",
            "120",
            "g-s2",
        );
        upload_backup_atomic(&backend, "DB2WORM", &arch_f, &m_s1)
            .await
            .unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &arch_f, &m_s2)
            .await
            .unwrap();

        // 3) LOG-only database (`OrphanLog`) has NO FULL -> `recoverable_until_utc` MUST be `None` (#9)!
        let m_orphan = mk_m(
            "OrphanLog",
            BackupKind::Log,
            "orphan.7z",
            "_ERP_LOG.trn",
            &pl1,
            now,
            "150",
            "200",
            "g-o",
        );
        upload_backup_atomic(&backend, "DB2WORM", &arch_l1, &m_orphan)
            .await
            .unwrap();

        // 4) Corrupt/truncated manifest in `BrokenDB/FULL` MUST NOT block healthy timelines (#15)!
        let broken_dir = nas.join("DB2WORM").join("BrokenDB").join("FULL");
        std::fs::create_dir_all(&broken_dir).unwrap();
        std::fs::write(broken_dir.join("bad.7z.manifest.json"), b"{truncated").unwrap();

        let report = reconstruct_all_timelines_with_diagnostics(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(report.diagnostics.len(), 1);
        assert!(report.diagnostics[0].rel_path.contains("BrokenDB"));

        // Must find all 4 distinct timelines: `_ERP`, `OrphanLog`, `Sales EU`, `Sales.EU`!
        let names: Vec<&str> = report
            .timelines
            .iter()
            .map(|t| t.database_name.as_str())
            .collect();
        assert_eq!(names, vec!["OrphanLog", "Sales EU", "Sales.EU", "_ERP"]);

        // OrphanLog has latest_uploaded_utc = Some, recoverable_until_utc = None (#9)
        let orphan_tl = report
            .timelines
            .iter()
            .find(|t| t.database_name == "OrphanLog")
            .unwrap();
        assert!(orphan_tl.latest_uploaded_utc.is_some());
        assert!(orphan_tl.recoverable_until_utc.is_none());

        // `_ERP` multi-log extraction preserves BOTH distinct LOG payloads in separate directories (#6)!
        let erp_tl = report
            .timelines
            .iter()
            .find(|t| t.database_name == "_ERP")
            .unwrap();
        let plan = build_mssql_plan_from_manifests(&erp_tl.manifests, None).unwrap();
        assert_eq!(plan.steps.len(), 3);
        let extracted = stage_and_decrypt_chain(
            &backend,
            "DB2WORM",
            &erp_tl.manifests,
            &plan,
            &archiver,
            Some(&pw),
            &out,
        )
        .await
        .unwrap();
        assert_eq!(extracted.len(), 3);
        assert_ne!(extracted[1].1, extracted[2].1);
        assert_eq!(std::fs::read(&extracted[1].1).unwrap(), b"LOG1_PAYLOAD_150");
        assert_eq!(
            std::fs::read(&extracted[2].1).unwrap(),
            b"LOG2_PAYLOAD_200_LONGER"
        );
        // Temporary `_archives` folder must be cleaned up after extraction (#54, #65)!
        assert!(!out.join("_archives").exists());

        // DiskGuard pre-check fails BEFORE downloading when estimated size exceeds free space (#65)!
        let mut huge_manifests = erp_tl.manifests.clone();
        huge_manifests[0].original_size_bytes = u64::MAX / 2;
        assert!(estimate_required_extract_bytes(&[&huge_manifests[0]]) >= u64::MAX / 2);
        let disk_err = stage_and_decrypt_chain(
            &backend,
            "DB2WORM",
            &huge_manifests,
            &plan,
            &archiver,
            Some(&pw),
            &tmp.path().join("too_big"),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            disk_err,
            RestoreError::Core(db2worm_core::CoreError::InsufficientDiskSpace { .. })
        ));

        // Tampered hash MUST trigger ChecksumMismatch!
        let mut tampered_manifests = erp_tl.manifests.clone();
        tampered_manifests[0].archive_sha256 = "0".repeat(64);
        assert!(matches!(
            stage_and_decrypt_chain(
                &backend,
                "DB2WORM",
                &tampered_manifests,
                &plan,
                &archiver,
                Some(&pw),
                &tmp.path().join("restore_bad"),
            )
            .await,
            Err(RestoreError::ChecksumMismatch(_))
        ));
    }

    #[tokio::test]
    async fn portable_postgres_restore_verifies_decrypts_globals_and_avoids_stale_sidecars() {
        let Ok(arch_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(arch_cfg).unwrap();
        let tmp = tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let nas = tmp.path().join("nas");
        let out = tmp.path().join("pg_out");
        std::fs::create_dir_all(&staging).unwrap();

        let pw = SecretString::new("PgRestoreKey!2026");
        let raw_dump = staging.join("shopdb_FULL.dump");
        let raw_globals = staging.join("shopdb_globals.sql");
        std::fs::write(&raw_dump, b"PGDMP_CUSTOM_FORMAT_BYTES".repeat(64)).unwrap();
        std::fs::write(&raw_globals, b"CREATE ROLE shop_app;\n").unwrap();

        let packed_path = staging.join("shopdb_full.7z");
        let packed = archiver
            .compress_files(&raw_dump, &[raw_globals], &packed_path, Some(&pw))
            .await
            .unwrap();
        let dump_only_size = std::fs::metadata(&raw_dump).unwrap().len();

        let now = Utc::now();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "shopdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "shopdb_full.7z".to_string(),
            archive_size_bytes: packed.archive_size_bytes,
            archive_sha256: packed.archive_sha256,
            original_file_name: "shopdb_FULL.dump".to_string(),
            original_size_bytes: dump_only_size,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: Some(PgGlobalsStatus::Included),
        };

        let backend = LocalStorageBackend::new_simulated_worm(&nas).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &packed_path, &manifest)
            .await
            .unwrap();

        let timelines = reconstruct_all_timelines(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(timelines.len(), 1);
        assert_eq!(
            timelines[0].latest_pg_globals_status,
            Some(PgGlobalsStatus::Included)
        );
        let selected = select_latest_postgres_manifest(&timelines[0].manifests, None).unwrap();
        assert_eq!(selected.database_name, "shopdb");
        assert!(matches!(
            select_latest_postgres_manifest(
                &timelines[0].manifests,
                Some(now - chrono::Duration::hours(1))
            ),
            Err(RestoreError::NoManifestsFound(_))
        ));

        let (dump_path, globals_path) = stage_and_decrypt_postgres_dump(
            &backend,
            "DB2WORM",
            selected,
            &archiver,
            Some(&pw),
            &out,
        )
        .await
        .unwrap();
        assert!(std::path::Path::new(&dump_path).is_file());
        assert!(
            globals_path
                .as_deref()
                .is_some_and(|p| std::path::Path::new(p).is_file())
        );

        let mut bad_manifest = selected.clone();
        bad_manifest.archive_sha256 = "f".repeat(64);
        assert!(matches!(
            stage_and_decrypt_postgres_dump(
                &backend,
                "DB2WORM",
                &bad_manifest,
                &archiver,
                Some(&pw),
                &tmp.path().join("pg_bad"),
            )
            .await,
            Err(RestoreError::ChecksumMismatch(_))
        ));
    }

    #[tokio::test]
    async fn raw_unarchived_and_flat_layout_restore_works_without_seven_zip() {
        // Regression test for #115: ArchiveFormat::None raw `.bak`/`.dump` AND flat `<root>/FULL` layout
        // must reconstruct and stage completely WITHOUT 7-Zip!
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let backend = LocalStorageBackend::new(&nas).unwrap();
        let now = Utc::now();

        let flat_full = nas.join("DB2WORM").join("FULL");
        std::fs::create_dir_all(&flat_full).unwrap();
        let raw_bak = flat_full.join("flatdb_FULL_raw.bak");
        std::fs::write(&raw_bak, b"RAW_MSSQL_NATIVE_BACKUP_BYTES").unwrap();
        let (bak_sha, bak_len) = db2worm_core::sha256_file(&raw_bak).unwrap();
        let raw_mssql_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "flatdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "flatdb_FULL_raw.bak".to_string(),
            archive_size_bytes: bak_len,
            archive_sha256: bak_sha,
            original_file_name: "flatdb_FULL.bak".to_string(),
            original_size_bytes: bak_len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "120".to_string(),
                checkpoint_lsn: "100".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "g-raw-flat".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-raw".to_string(),
                is_damaged: false,
                backup_start_utc: Some(now),
                backup_finish_utc: Some(now),
                server_utc_offset_minutes: Some(60),
                logical_files: Vec::new(),
                has_backup_checksums: Some(false),
            }),
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        std::fs::write(
            flat_full.join(raw_mssql_m.manifest_file_name()),
            raw_mssql_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        assert!(is_raw_unarchived_manifest(&raw_mssql_m));

        let raw_dump = flat_full.join("flatpg_FULL_raw.dump");
        std::fs::write(&raw_dump, b"PGDMP_RAW_UNARCHIVED").unwrap();
        let (dump_sha, dump_len) = db2worm_core::sha256_file(&raw_dump).unwrap();
        let raw_pg_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "flatpg".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "flatpg_FULL_raw.dump".to_string(),
            archive_size_bytes: dump_len,
            archive_sha256: dump_sha,
            original_file_name: "flatpg_FULL.dump".to_string(),
            original_size_bytes: dump_len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: None,
            pg_globals_status: Some(PgGlobalsStatus::Skipped),
        };
        std::fs::write(
            flat_full.join(raw_pg_m.manifest_file_name()),
            raw_pg_m.to_pretty_json().unwrap(),
        )
        .unwrap();

        let report = reconstruct_all_timelines_with_diagnostics(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(report.timelines.len(), 2);

        let ms_tl = report
            .timelines
            .iter()
            .find(|t| t.database_name == "flatdb")
            .unwrap();
        let plan = build_mssql_plan_from_manifests(&ms_tl.manifests, None).unwrap();
        assert_eq!(plan.steps[0].has_backup_checksums, Some(false));
        let staged = stage_and_decrypt_chain_with_options(
            &backend,
            "DB2WORM",
            &ms_tl.manifests,
            Some(&ms_tl.manifest_dirs),
            &plan,
            None,
            None,
            &tmp.path().join("ms_raw_out"),
        )
        .await
        .unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(
            std::fs::read(&staged[0].1).unwrap(),
            b"RAW_MSSQL_NATIVE_BACKUP_BYTES"
        );

        let pg_tl = report
            .timelines
            .iter()
            .find(|t| t.database_name == "flatpg")
            .unwrap();
        let (pg_staged, pg_globals) = stage_and_decrypt_postgres_dump_with_options(
            &backend,
            "DB2WORM",
            &pg_tl.manifests[0],
            Some(&pg_tl.manifest_dirs),
            None,
            None,
            &tmp.path().join("pg_raw_out"),
        )
        .await
        .unwrap();
        assert!(pg_globals.is_none());
        assert_eq!(std::fs::read(&pg_staged).unwrap(), b"PGDMP_RAW_UNARCHIVED");
    }
}
