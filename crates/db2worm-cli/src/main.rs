use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use db2worm_archiver::{DEFAULT_COMPRESSION_LEVEL, SevenZipArchiver, SevenZipConfig};
use db2worm_core::{
    ActionableError, BackupId, BackupKind, BackupManifest, DatabaseEngine, DiskGuardConfig, Locale,
    MANIFEST_SCHEMA_VERSION, MessageKey, NetworkProfile, OperationId, SecretString,
    WormProtectionLevel, available_space_bytes, check_available_space, required_staging_bytes,
    sha256_file, translate, verify_file_sha256,
};
use db2worm_db_mssql::{MsSqlClient, MsSqlConfig};
use db2worm_storage::{
    LocalStorageBackend, Smb3Config, Smb3StorageBackend, reconstruct_manifests_in_dir,
    run_worm_probe, upload_backup_atomic,
};
use db2worm_tailscale::{TailscaleConfig, run_preflight};
use tempfile::tempdir;
use tracing::{error, info};

#[derive(Debug, Parser)]
#[command(
    name = "db2worm-poc",
    version,
    about = "DB2WORM Phase-0 Proof of Concept CLI (Tailscale, 7-Zip, SMB3+WORM, MS SQL)"
)]
struct Cli {
    /// Output language (`en` primary default, `de` German fallback).
    #[arg(long, global = true, default_value = "en", env = "DB2WORM_LANG")]
    lang: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliProfile {
    TailscaleStrict,
    OfflineLan,
}

impl From<CliProfile> for NetworkProfile {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::TailscaleStrict => Self::TailscaleStrict,
            CliProfile::OfflineLan => Self::OfflineLan,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Checks Tailscale status, peer reachability, key expiry, and Windows Unattended Mode.
    CheckTailscale {
        #[arg(long)]
        target_ip: IpAddr,
        #[arg(long, value_enum, default_value_t = CliProfile::TailscaleStrict)]
        profile: CliProfile,
    },

    /// Verifies 7-Zip binary hash, compresses with AES-256 + `-mhe=on`, and roundtrips extraction.
    Test7z {
        #[arg(long)]
        input: PathBuf,
        /// Optional file containing passphrase (or set `DB2WORM_7Z_PASSWORD`; hardcoded/CLI password removed, #48).
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_COMPRESSION_LEVEL)]
        level: u8,
        #[arg(long)]
        expected_bin_sha256: Option<String>,
    },

    /// Tests Pure-Rust SMB3 connection, atomic `.part` -> rename -> `.manifest.json` upload, and optional WORM probe.
    TestSmb {
        #[arg(long)]
        unc: String,
        #[arg(long)]
        username: String,
        /// Optional file containing SMB password (or set `DB2WORM_SMB_PASSWORD`, #48).
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long, default_value = "db2worm-poc")]
        subdir: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        require_encryption: bool,
        /// Optional wait time in seconds before running the active WORM overwrite/delete probe (omit to skip probe).
        #[arg(long)]
        worm_probe_wait_secs: Option<u64>,
    },

    /// Tests MS SQL connectivity, service accounts, database discovery, foreign backup detection, and optional backup+verify.
    TestMssql {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        instance: Option<String>,
        #[arg(long, default_value_t = false)]
        windows_auth: bool,
        #[arg(long)]
        username: Option<String>,
        /// Optional file containing SQL password (or set `DB2WORM_MSSQL_PASSWORD`, #48).
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        trust_server_certificate: bool,
        #[arg(long, default_value = r"C:\SQLBackup\DB2WORM")]
        own_backup_prefix: String,
        /// Optional database name to run a live `BACKUP DATABASE` + `RESTORE VERIFYONLY` + `HEADERONLY`.
        #[arg(long)]
        backup_db: Option<String>,
        #[arg(long)]
        staging_dir: Option<PathBuf>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        copy_only: bool,
    },

    /// Runs an offline end-to-end self-test (Disk-Guard -> 7-Zip AES-256 -> Simulated WORM Atomic Upload -> Manifest Reconstruction).
    SelfTest,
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
    let next_step_key = next_step_for_command(&cli.command);

    info!(operation_id = %op_id, lang = locale.code(), "Starting db2worm-poc command");

    match dispatch(cli.command, locale, op_id).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let actionable = ActionableError::new(
                op_id,
                "E_POC_CMD",
                err.to_string(),
                translate(locale, next_step_key),
            );
            error!(operation_id = %op_id, "{actionable}");
            eprintln!("{actionable}");
            ExitCode::FAILURE
        }
    }
}

const fn next_step_for_command(cmd: &Commands) -> MessageKey {
    match cmd {
        Commands::CheckTailscale { .. } => MessageKey::NextStepCheckTailscale,
        Commands::TestSmb { .. } => MessageKey::NextStepCheckWormConfig,
        Commands::TestMssql { .. } => MessageKey::NextStepCheckMssqlAuth,
        Commands::Test7z { .. } | Commands::SelfTest => MessageKey::NextStepCheckLogs,
    }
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

async fn dispatch(
    command: Commands,
    locale: Locale,
    op_id: OperationId,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Commands::CheckTailscale { target_ip, profile } => {
            let cfg = TailscaleConfig {
                profile: profile.into(),
                ..Default::default()
            };
            let report = run_preflight(&cfg, target_ip).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                return Err("Tailscale pre-flight check failed".into());
            }
            Ok(())
        }
        Commands::Test7z {
            input,
            password_file,
            level,
            expected_bin_sha256,
        } => {
            let password = load_secret(password_file.as_ref(), "DB2WORM_7Z_PASSWORD")?
                .ok_or("set DB2WORM_7Z_PASSWORD env var or pass --password-file")?;
            run_test_7z(op_id, input, password, level, expected_bin_sha256).await
        }
        Commands::TestSmb {
            unc,
            username,
            password_file,
            subdir,
            require_encryption,
            worm_probe_wait_secs,
        } => {
            let password = load_secret(password_file.as_ref(), "DB2WORM_SMB_PASSWORD")?
                .ok_or("set DB2WORM_SMB_PASSWORD env var or pass --password-file")?;
            run_test_smb(
                op_id,
                locale,
                unc,
                username,
                password,
                subdir,
                require_encryption,
                worm_probe_wait_secs,
            )
            .await
        }
        Commands::TestMssql {
            host,
            port,
            instance,
            windows_auth,
            username,
            password_file,
            trust_server_certificate,
            own_backup_prefix,
            backup_db,
            staging_dir,
            copy_only,
        } => {
            let password = load_secret(password_file.as_ref(), "DB2WORM_MSSQL_PASSWORD")?;
            run_test_mssql(
                op_id,
                host,
                port,
                instance,
                windows_auth,
                username,
                password,
                trust_server_certificate,
                own_backup_prefix,
                backup_db,
                staging_dir,
                copy_only,
            )
            .await
        }
        Commands::SelfTest => run_self_test(op_id, locale).await,
    }
}

async fn run_test_7z(
    op_id: OperationId,
    input: PathBuf,
    password: SecretString,
    level: u8,
    expected_bin_sha256: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = SevenZipConfig::discover()?;
    cfg.compression_level = level;
    cfg.expected_sha256 = expected_bin_sha256;

    let archiver = SevenZipArchiver::new(cfg)?;
    let bin_hash = archiver.verify_binary()?;
    info!(
        operation_id = %op_id,
        binary = %archiver.config().binary_path.display(),
        sha256 = %bin_hash,
        "7-Zip binary verified"
    );

    let (orig_hash, orig_len) = sha256_file(&input)?;
    let tmp = tempdir()?;
    let out_7z = tmp.path().join("poc_test.7z");

    let res = archiver
        .compress_file(&input, &out_7z, Some(&password))
        .await?;
    info!(
        operation_id = %op_id,
        orig_len,
        archive_len = res.archive_size_bytes,
        sha256 = %res.archive_sha256,
        header_encrypted = res.header_encrypted,
        "Archive compressed and verified"
    );

    if archiver.list_archive(&out_7z, None).await.is_ok() {
        return Err("SECURITY FAILURE: archive listed without password despite -mhe=on!".into());
    }
    info!(operation_id = %op_id, "Header encryption confirmed: listing without password was rejected");

    let extract_dir = tmp.path().join("extracted");
    archiver
        .extract_archive(&out_7z, &extract_dir, Some(&password))
        .await?;
    let file_name = input.file_name().ok_or("input path has no filename")?;
    let restored = extract_dir.join(file_name);
    if !verify_file_sha256(&restored, &orig_hash)? {
        return Err("SHA-256 mismatch after 7z extraction!".into());
    }
    info!(operation_id = %op_id, "Roundtrip extraction SHA-256 matches byte-for-byte: OK");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_test_smb(
    op_id: OperationId,
    locale: Locale,
    unc: String,
    username: String,
    password: SecretString,
    subdir: String,
    require_encryption: bool,
    worm_probe_wait_secs: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = Smb3Config::new(unc, username, password);
    cfg.require_encryption = require_encryption;

    let backend = Smb3StorageBackend::connect(&cfg).await?;
    info!(operation_id = %op_id, "Pure-Rust SMB3 connection established (zero OS mount)");

    let tmp = tempdir()?;
    let now = Utc::now();
    let id = BackupId::new();
    let base = BackupManifest::build_base_name("poc_db", BackupKind::Full, now, id);
    let archive_name = format!("{base}.7z");
    let local_file = tmp.path().join(&archive_name);
    std::fs::write(
        &local_file,
        b"DB2WORM Phase-0 SMB3 atomic upload probe payload\n",
    )?;
    let (sha, len) = sha256_file(&local_file)?;

    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id: id,
        engine: DatabaseEngine::MsSql,
        database_name: "poc_db".to_string(),
        backup_kind: BackupKind::Full,
        is_copy_only: true,
        created_at_utc: now,
        created_at_epoch: now.timestamp(),
        archive_file_name: archive_name,
        archive_size_bytes: len,
        archive_sha256: sha,
        original_file_name: "poc_db.bak".to_string(),
        original_size_bytes: len,
        encrypted: false,
        header_encrypted: false,
        compression_level: 0,
        server_free_bytes: available_space_bytes(tmp.path())?,
        worm_level_at_upload: WormProtectionLevel::Standard,
        mssql_lsn: None,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: None,
        pg_globals_status: None,
    };

    // Stage PoC probe strictly under `<subdir>/_worm_probes` so it never pollutes production DB directories (#56).
    let probe_root = format!("{subdir}/_worm_probes");
    let outcome = upload_backup_atomic(&backend, &probe_root, &local_file, &manifest).await?;
    info!(operation_id = %op_id, ?outcome, "Atomic SMB3 upload succeeded");

    let manifests =
        reconstruct_manifests_in_dir(&backend, &format!("{probe_root}/poc_db/FULL")).await?;
    info!(
        operation_id = %op_id,
        count = manifests.len(),
        "Reconstructed manifests directly from SMB3 share"
    );

    if let Some(wait_secs) = worm_probe_wait_secs {
        let probe = run_worm_probe(&backend, &subdir, Duration::from_secs(wait_secs)).await?;
        info!(
            operation_id = %op_id,
            level = probe.detected_level.label(locale),
            note = %probe.note,
            "WORM probe completed"
        );
    }

    backend.close().await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_test_mssql(
    op_id: OperationId,
    host: String,
    port: Option<u16>,
    instance: Option<String>,
    windows_auth: bool,
    username: Option<String>,
    password: Option<SecretString>,
    trust_server_certificate: bool,
    own_backup_prefix: String,
    backup_db: Option<String>,
    staging_dir: Option<PathBuf>,
    copy_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = if windows_auth {
        MsSqlConfig::with_windows_integrated(host, port, instance)
    } else {
        let user =
            username.ok_or("specify --windows-auth or --username + DB2WORM_MSSQL_PASSWORD")?;
        let pass = password.ok_or("set DB2WORM_MSSQL_PASSWORD or --password-file")?;
        MsSqlConfig::with_sql_login(host, port, instance, user, pass)
    }
    .with_trust_server_certificate(trust_server_certificate);

    let mut client = MsSqlClient::connect(&cfg).await?;
    let (banner, _login, is_sysadmin) = client.server_banner().await?;
    info!(operation_id = %op_id, is_sysadmin, "Connected to SQL Server");
    println!(
        "SQL Server:\n{}\n",
        banner.lines().next().unwrap_or(&banner)
    );

    let services = client.inspect_server_services().await?;
    println!("SQL Services (account class):");
    for svc in &services {
        println!(
            "  - {} | account_class={} | status={} | startup={}",
            svc.service_name,
            svc.account_class(),
            svc.status,
            svc.startup_type
        );
    }

    let dbs = client.discover_databases().await?;
    println!("\nDatabases ({}):", dbs.len());
    for db in &dbs {
        let pseudo = if db.is_pseudo_simple {
            " [WARNING: PSEUDO-SIMPLE!]"
        } else {
            ""
        };
        println!(
            "  - {} | model={} | state={} | size={} MB{}",
            db.name,
            db.recovery_model,
            db.state,
            db.data_size_bytes / (1024 * 1024),
            pseudo
        );
    }

    let foreign = client
        .check_foreign_backups(backup_db.as_deref(), &own_backup_prefix, 48)
        .await?;
    println!(
        "\nForeign backups outside '{}' (last 48h): {}",
        own_backup_prefix,
        foreign.len()
    );
    for rec in foreign.iter().take(10) {
        println!(
            "  - {} | type={} | copy_only={} | {} | {}",
            rec.database_name, rec.backup_type, rec.is_copy_only, rec.finish_date, rec.device_path
        );
    }

    if let Some(db_name) = backup_db {
        let dir = staging_dir.ok_or("--staging-dir is required when --backup-db is set")?;
        std::fs::create_dir_all(&dir)?;
        let canonical_dir = std::fs::canonicalize(&dir)?;
        let file = canonical_dir.join(format!(
            "{}_FULL_{}.bak",
            db2worm_core::sanitize_identifier(&db_name),
            BackupId::new()
        ));
        let res = client
            .backup_and_verify(
                &db_name,
                BackupKind::Full,
                &file.to_string_lossy(),
                copy_only,
                true,
            )
            .await;
        // Always remove the temporary PoC staging `.bak` file after verification (#56).
        let _ = std::fs::remove_file(&file);
        let header = res?;
        println!("\nBackup + RESTORE VERIFYONLY + HEADERONLY OK:");
        println!("{}", serde_json::to_string_pretty(&header)?);
    }

    Ok(())
}

async fn run_self_test(
    op_id: OperationId,
    locale: Locale,
) -> Result<(), Box<dyn std::error::Error>> {
    let work = tempdir()?;
    let staging = work.path().join("staging");
    let nas = work.path().join("simulated_worm_nas");
    std::fs::create_dir_all(&staging)?;

    // 1. Dynamic Disk Guard
    let disk_cfg = DiskGuardConfig {
        full_reserve_bytes: 1024 * 1024,
        ..Default::default()
    };
    let needed = required_staging_bytes(1024 * 1024, BackupKind::Full, &disk_cfg);
    let disk = check_available_space(&staging, needed)?;
    info!(
        operation_id = %op_id,
        mount = %disk.mount_point.display(),
        available_gb = disk.available_bytes / db2worm_core::GIB,
        "1/4 Disk-Guard OK"
    );

    // 2. Hash-verified 7-Zip AES-256 + -mhe=on
    let sample_bak = staging.join("eazybusiness_FULL.bak");
    std::fs::write(
        &sample_bak,
        b"Simulated SQL Server backup payload block ".repeat(500),
    )?;
    let (orig_sha, orig_len) = sha256_file(&sample_bak)?;

    let archiver = SevenZipArchiver::new(SevenZipConfig::discover()?)?;
    let bin_sha = archiver.verify_binary()?;
    let now = Utc::now();
    let id = BackupId::new();
    let archive_name = format!(
        "{}.7z",
        BackupManifest::build_base_name("eazybusiness", BackupKind::Full, now, id)
    );
    let archive_path = staging.join(&archive_name);
    let pw = SecretString::new("SelfTest-Secret-Key!2026");
    let packed = archiver
        .compress_file(&sample_bak, &archive_path, Some(&pw))
        .await?;
    info!(
        operation_id = %op_id,
        sevenzip_sha256 = %bin_sha,
        orig_len,
        packed_len = packed.archive_size_bytes,
        "2/4 Hash-verified 7-Zip AES-256 (-mhe=on) OK"
    );

    // 3. Atomic WORM-safe upload + active WORM probe
    let backend = LocalStorageBackend::new_simulated_worm(&nas)?;
    let probe = run_worm_probe(&backend, "DB2WORM", Duration::ZERO).await?;
    if probe.detected_level != WormProtectionLevel::Configured {
        return Err(format!(
            "Simulated WORM probe failed: expected Configured, got {:?}",
            probe.detected_level
        )
        .into());
    }

    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id: id,
        engine: DatabaseEngine::MsSql,
        database_name: "eazybusiness".to_string(),
        backup_kind: BackupKind::Full,
        is_copy_only: false,
        created_at_utc: now,
        created_at_epoch: now.timestamp(),
        archive_file_name: archive_name,
        archive_size_bytes: packed.archive_size_bytes,
        archive_sha256: packed.archive_sha256,
        original_file_name: "eazybusiness_FULL.bak".to_string(),
        original_size_bytes: orig_len,
        encrypted: packed.encrypted,
        header_encrypted: packed.header_encrypted,
        compression_level: packed.compression_level,
        server_free_bytes: disk.available_bytes,
        worm_level_at_upload: probe.detected_level,
        mssql_lsn: None,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: None,
        pg_globals_status: None,
    };

    let outcome = upload_backup_atomic(&backend, "DB2WORM", &archive_path, &manifest).await?;
    info!(
        operation_id = %op_id,
        archive = %outcome.archive_rel_path,
        worm_level = probe.detected_level.label(locale),
        "3/4 Atomic WORM upload & probe OK"
    );

    // 4. Disaster-Recovery manifest reconstruction + decrypt + byte-exact SHA-256 check
    let manifests = reconstruct_manifests_in_dir(&backend, "DB2WORM/eazybusiness/FULL").await?;
    if manifests.len() != 1 || manifests[0] != manifest {
        return Err("Manifest reconstruction mismatch".into());
    }
    let nas_archive_local = nas
        .join("DB2WORM")
        .join("eazybusiness")
        .join("FULL")
        .join(&manifests[0].archive_file_name);
    let restore_dir = work.path().join("restore");
    archiver
        .extract_archive(&nas_archive_local, &restore_dir, Some(&pw))
        .await?;
    if !verify_file_sha256(&restore_dir.join("eazybusiness_FULL.bak"), &orig_sha)? {
        return Err("Restored payload hash mismatch".into());
    }
    info!(operation_id = %op_id, "4/4 SQLite-free manifest reconstruction & decrypt verification OK");
    println!("\n{}", translate(locale, MessageKey::SelfTestPassed));
    Ok(())
}
