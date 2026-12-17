use std::path::PathBuf;
use std::process::ExitCode;

use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use db2worm_archiver::{SevenZipArchiver, SevenZipConfig};
use db2worm_core::{
    ActionableError, DatabaseEngine, Locale, MessageKey, OperationId, SecretString, translate,
};
use db2worm_restore::{
    RestoreError, build_mssql_plan_from_manifests, generate_mssql_restore_script,
    generate_postgres_restore_script, reconstruct_all_timelines, select_latest_postgres_manifest,
    stage_and_decrypt_chain, stage_and_decrypt_postgres_dump,
};
use db2worm_storage::{
    DEFAULT_S3_MULTIPART_PART_BYTES, LocalStorageBackend, S3Config, S3ObjectLockBackend,
    Smb3Config, Smb3StorageBackend, StorageBackend,
};
use tracing::{error, info};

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
    #[arg(long, global = true, env = "DB2WORM_SMB_PASSWORD")]
    smb_password: Option<String>,
    #[arg(long, global = true)]
    s3_endpoint: Option<String>,
    #[arg(long, global = true, default_value = "us-east-1")]
    s3_region: String,
    #[arg(long, global = true)]
    s3_bucket: Option<String>,
    #[arg(long, global = true, env = "DB2WORM_S3_ACCESS_KEY")]
    s3_access_key: Option<String>,
    #[arg(long, global = true, env = "DB2WORM_S3_SECRET_KEY")]
    s3_secret_key: Option<String>,
    #[arg(long, global = true, default_value = "DB2WORM")]
    subdir: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scans the NAS and prints all reconstructed databases and their latest recoverable timestamps.
    Scan,
    /// Verifies SHA-256, decrypts required `.7z` files, and generates a T-SQL PITR restore script.
    Prepare {
        #[arg(long)]
        database: String,
        #[arg(long)]
        target_db: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_overwrite: bool,
        #[arg(long)]
        stop_at: Option<String>,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long, env = "DB2WORM_7Z_PASSWORD")]
        archive_password: Option<String>,
    },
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
        let secret_key = cli
            .s3_secret_key
            .ok_or("--s3-secret-key or DB2WORM_S3_SECRET_KEY is required")?;
        Box::new(S3ObjectLockBackend::new(S3Config {
            endpoint,
            region: cli.s3_region,
            bucket,
            prefix: String::new(),
            access_key_id: access_key,
            secret_access_key: SecretString::new(secret_key),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: false,
            multipart_part_size_bytes: DEFAULT_S3_MULTIPART_PART_BYTES,
        })?)
    } else if let Some(unc) = cli.smb_unc {
        let user = cli
            .smb_user
            .ok_or("--smb-user is required with --smb-unc")?;
        let pass = cli
            .smb_password
            .ok_or("--smb-password or DB2WORM_SMB_PASSWORD is required")?;
        Box::new(
            Smb3StorageBackend::connect(&Smb3Config::new(unc, user, SecretString::new(pass)))
                .await?,
        )
    } else {
        return Err("Specify --local-dir, --s3-endpoint, or --smb-unc".into());
    };

    let timelines = reconstruct_all_timelines(backend.as_ref(), &cli.subdir).await?;
    match cli.command {
        Commands::Scan => {
            info!(operation_id = %op_id, databases = timelines.len(), "Reconstructed timelines");
            for tl in &timelines {
                println!(
                    "- {} | backups={} | recoverable_until={}",
                    tl.database_name,
                    tl.manifests.len(),
                    tl.recoverable_until_utc
                        .map_or_else(|| "none".to_string(), |t| t.to_rfc3339())
                );
            }
            Ok(())
        }
        Commands::Prepare {
            database,
            target_db,
            allow_overwrite,
            stop_at,
            output_dir,
            archive_password,
        } => {
            let tl = timelines
                .iter()
                .find(|t| t.database_name.eq_ignore_ascii_case(&database))
                .ok_or_else(|| RestoreError::NoManifestsFound(database.clone()))?;

            let stop_utc: Option<DateTime<Utc>> = match stop_at {
                Some(raw) => Some(DateTime::parse_from_rfc3339(&raw)?.with_timezone(&Utc)),
                None => None,
            };

            let archiver = SevenZipArchiver::new(SevenZipConfig::discover()?)?;
            let pw = archive_password.map(SecretString::new);
            let dest_db = target_db.unwrap_or_else(|| format!("{}_RestoreTest", tl.database_name));
            let is_pg = tl
                .manifests
                .first()
                .is_some_and(|m| m.engine == DatabaseEngine::PostgreSql);

            if is_pg {
                let manifest = select_latest_postgres_manifest(&tl.manifests, stop_utc)?;
                let (dump_path, globals_path) = stage_and_decrypt_postgres_dump(
                    backend.as_ref(),
                    &cli.subdir,
                    manifest,
                    &archiver,
                    pw.as_ref(),
                    &output_dir,
                )
                .await?;
                let script = generate_postgres_restore_script(
                    &dest_db,
                    allow_overwrite,
                    &dump_path,
                    globals_path.as_deref(),
                )?;
                let script_path = output_dir.join("restore.sh");
                std::fs::write(&script_path, &script)?;
                info!(operation_id = %op_id, script = %script_path.display(), "PostgreSQL restore kit prepared");
                println!("Restore script written to: {}", script_path.display());
            } else {
                let plan = build_mssql_plan_from_manifests(&tl.manifests, stop_utc)?;
                let extracted = stage_and_decrypt_chain(
                    backend.as_ref(),
                    &cli.subdir,
                    &tl.manifests,
                    &plan,
                    &archiver,
                    pw.as_ref(),
                    &output_dir,
                )
                .await?;
                let script =
                    generate_mssql_restore_script(&dest_db, allow_overwrite, &extracted, stop_utc)?;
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
    use chrono::{TimeZone, Utc};
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MsSqlLsnMetadata, WormProtectionLevel,
    };
    use db2worm_storage::{LocalStorageBackend, upload_backup_atomic};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn restore_script_enforces_safe_target_name_and_quotes_correctly() {
        let steps = vec![
            (BackupKind::Full, r"C:\Restore\full.bak".to_string()),
            (BackupKind::Log, r"C:\Restore\log1.trn".to_string()),
        ];
        // Unsafe target name rejected without allow_overwrite!
        assert!(matches!(
            generate_mssql_restore_script("eazybusiness", false, &steps, None),
            Err(RestoreError::UnsafeTargetName(_))
        ));

        let stop = Utc.with_ymd_and_hms(2026, 12, 16, 13, 42, 0).unwrap();
        let sql =
            generate_mssql_restore_script("eazybusiness_RestoreTest", false, &steps, Some(stop))
                .unwrap();
        assert!(sql.contains("RESTORE DATABASE [eazybusiness_RestoreTest]"));
        assert!(sql.contains("STOPAT = '2026-12-16T13:42:00'"));
        assert!(sql.contains("WITH RECOVERY;"));
        assert!(sql.contains("DBCC CHECKDB (N'eazybusiness_RestoreTest')"));

        // Overwrite allowed + DIFF + LOG without STOPAT
        let steps_no_stop = vec![
            (BackupKind::Full, r"C:\Restore\full.bak".to_string()),
            (BackupKind::Diff, r"C:\Restore\diff.bak".to_string()),
            (BackupKind::Log, r"C:\Restore\log1.trn".to_string()),
        ];
        let sql_full =
            generate_mssql_restore_script("eazybusiness", true, &steps_no_stop, None).unwrap();
        assert!(sql_full.contains("RESTORE LOG [eazybusiness]"));
        assert!(!sql_full.contains("STOPAT"));
    }

    #[tokio::test]
    async fn portable_restore_reconstructs_verifies_and_decrypts_without_sqlite() {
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

        let pw = SecretString::new("DisasterRecoveryKey!2026");
        let raw_bak = staging.join("eazybusiness.bak");
        std::fs::write(&raw_bak, b"NATIVE_SQL_SERVER_BACKUP_BYTES".repeat(200)).unwrap();
        let packed_path = staging.join("eazy_full.7z");
        let packed = archiver
            .compress_file(&raw_bak, &packed_path, Some(&pw))
            .await
            .unwrap();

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
            archive_size_bytes: packed.archive_size_bytes,
            archive_sha256: packed.archive_sha256,
            original_file_name: "eazybusiness.bak".to_string(),
            original_size_bytes: packed.original_size_bytes,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "120".to_string(),
                checkpoint_lsn: "100".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-1".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
            }),
            tool_version: "1.0.0-rc.1".to_string(),
        };

        let backend = LocalStorageBackend::new_simulated_worm(&nas).unwrap();
        std::fs::create_dir_all(nas.join("DB2WORM").join("_probe")).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &packed_path, &manifest)
            .await
            .unwrap();

        // Completely independent reconstruction & decryption (zero SQLite!).
        let timelines = reconstruct_all_timelines(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(timelines.len(), 1);
        let plan = build_mssql_plan_from_manifests(&timelines[0].manifests, None).unwrap();
        let extracted = stage_and_decrypt_chain(
            &backend,
            "DB2WORM",
            &timelines[0].manifests,
            &plan,
            &archiver,
            Some(&pw),
            &out,
        )
        .await
        .unwrap();
        assert_eq!(extracted.len(), 1);
        assert!(std::path::Path::new(&extracted[0].1).is_file());

        // Tampered manifest hash MUST trigger RestoreError::ChecksumMismatch!
        let mut tampered_manifests = timelines[0].manifests.clone();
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
    async fn portable_postgres_restore_verifies_decrypts_globals_and_guards_target_name() {
        // Script safety & quoting tests run even if 7z is absent.
        assert!(matches!(
            generate_postgres_restore_script("shop;rm -rf /", true, "/tmp/a.dump", None),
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
        assert!(sh.contains("pg_restore --list '/tmp/shop'\"'\"'s.dump'"));
        assert!(sh.contains("shop_globals.sql"));
        assert!(
            sh.contains("pg_restore --clean --if-exists --no-owner --dbname 'shopdb_RestoreTest'")
        );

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
            original_size_bytes: packed.original_size_bytes,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
        };

        let backend = LocalStorageBackend::new_simulated_worm(&nas).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &packed_path, &manifest)
            .await
            .unwrap();

        let timelines = reconstruct_all_timelines(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(timelines.len(), 1);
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
}
