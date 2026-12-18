use std::collections::{BTreeMap, HashMap};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Timelike, Utc};
use db2worm_archiver::SevenZipArchiver;
use db2worm_catalog::{CatalogStore, RestoreTestRecord};
use db2worm_core::{
    AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MsSqlLogicalFile,
    OperationId, PgGlobalsStatus, SecretString, available_space_bytes, sanitize_identifier,
};
use db2worm_db_mssql::{
    BackupHeaderInfo, CheckDbReport, MsSqlStepRecovery, RestorePlan, TargetDbState,
    build_mssql_restore_step_sql_with_checksum, build_relocate_dest_path, quote_ident,
    quote_literal,
};
use db2worm_restore::{
    MsSqlRecoveryClause, MsSqlRestoreScriptOptions, build_mssql_best_reachable_from_manifests,
    build_mssql_plan_from_manifests, generate_mssql_restore_script_with_options,
    generate_postgres_restore_script_with_options, reconstruct_all_timelines,
    select_latest_postgres_manifest, stage_and_decrypt_chain_with_options,
    stage_and_decrypt_postgres_dump_with_options,
};
use db2worm_storage::StorageBackend;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::{info, warn};

use crate::config::DaemonConfig;
use crate::jobs::{DbmsConnectionConfig, RestoreMirrorMode, RestoreMirrorTaskConfig};

/// Host-level admin opt-in environment variable specifying the confined directory for OS scripts (#93).
pub const SCRIPTS_DIR_ENV: &str = "DB2WORM_SCRIPTS_DIR";

/// Maximum captured stdout/stderr bytes per custom OS script invocation (#93).
const MAX_SCRIPT_OUTPUT_BYTES: u64 = 64 * 1024;

/// Cooldown in hours before retrying a failed isolated `DBCC CHECKDB` / PG check on the same FULL backup (#113).
const FAILED_CHECKDB_COOLDOWN_HOURS: i64 = 6;

/// Deterministic 32-bit FNV-1a hash for bounded disambiguation suffixes.
fn fnv1a_32(input: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in input.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Builds a bounded, collision-resistant isolated verification database name guaranteed to:
/// - Stay strictly within PostgreSQL `NAMEDATALEN - 1` (63 bytes) or MS SQL `sysname` (128 chars),
/// - Preserve the requested `suffix` (e.g., `_RestoreTest` or `_DB2WORM_Check`),
/// - Never equal `base_db` (preventing PG 63-byte identifier truncation from dropping the live DB, #114).
#[must_use]
pub fn build_safe_verification_db_name(
    base_db: &str,
    engine: DatabaseEngine,
    suffix: &str,
) -> String {
    let max_len = match engine {
        DatabaseEngine::PostgreSql => 63usize,
        DatabaseEngine::MsSql => 128usize,
    };
    let clean_suffix: String = suffix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let effective_suffix = if clean_suffix.is_empty() {
        "_RestoreTest".to_string()
    } else {
        clean_suffix
    };
    let clean_base: String = match engine {
        DatabaseEngine::PostgreSql => {
            let mut s: String = base_db
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            while s.starts_with('-') {
                s.remove(0);
            }
            if s.is_empty() { "db".to_string() } else { s }
        }
        DatabaseEngine::MsSql => {
            let s = sanitize_identifier(base_db);
            if s.is_empty() { "db".to_string() } else { s }
        }
    };
    let direct = format!("{clean_base}{effective_suffix}");
    if direct.len() <= max_len && !direct.eq_ignore_ascii_case(base_db.trim()) {
        return direct;
    }
    let hash_hex = format!("{:08x}", fnv1a_32(base_db));
    let overhead = 1 + hash_hex.len() + effective_suffix.len();
    let max_prefix = max_len.saturating_sub(overhead);
    let prefix: String = clean_base.chars().take(max_prefix).collect();
    let mut candidate = if prefix.is_empty() {
        format!("db_{hash_hex}{effective_suffix}")
    } else {
        format!("{prefix}_{hash_hex}{effective_suffix}")
    };
    if candidate.len() > max_len {
        candidate.truncate(max_len);
    }
    if candidate.eq_ignore_ascii_case(base_db.trim()) {
        let alt_hash = format!("{:08x}", fnv1a_32(&format!("{base_db}#verify")));
        let alt_prefix: String = clean_base
            .chars()
            .take(max_len.saturating_sub(1 + alt_hash.len() + effective_suffix.len()))
            .collect();
        candidate = format!("{alt_prefix}_{alt_hash}{effective_suffix}");
    }
    candidate
}

/// Computes deterministic, collision-free standby target DB names (#113):
/// - Wildcard `*` tasks ALWAYS treat `custom_target` as a prefix (`{prefix}_{source_db}`) so adding or
///   removing a second database never flips existing target names.
/// - Same-named databases from distinct servers (`source_key`) automatically get a deterministic hash
///   suffix so Server B never overwrites Server A's standby database.
fn disambiguate_standby_targets(
    wildcard: bool,
    custom_target: Option<&str>,
    items: &[(String, String)],
) -> Vec<String> {
    let raw_targets: Vec<String> = items
        .iter()
        .map(|(_, source_db)| match (wildcard, custom_target) {
            (false, Some(t)) => t.to_string(),
            (true, Some(prefix)) => format!("{prefix}_{source_db}"),
            (_, None) => source_db.clone(),
        })
        .collect();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for t in &raw_targets {
        *counts.entry(t.to_ascii_lowercase()).or_insert(0) += 1;
    }
    raw_targets
        .into_iter()
        .enumerate()
        .map(|(idx, t)| {
            if counts.get(&t.to_ascii_lowercase()).copied().unwrap_or(0) > 1 {
                let hash = fnv1a_32(&items[idx].0) & 0x00ff_ffff;
                format!("{t}_{hash:06x}")
            } else {
                t
            }
        })
        .collect()
}

/// Live host health summary powering the Server Overview & Health Check card.
#[derive(Debug, Clone, Serialize)]
pub struct HostHealthSnapshot {
    pub server_name: String,
    pub os_label: String,
    pub version: String,
    pub timezone: String,
    pub local_ip: String,
    pub data_dir_free_gb: u64,
    pub min_free_disk_gb: u64,
    pub disk_healthy: bool,
    pub connections_total: usize,
    pub connections_enabled: usize,
    pub jobs_total: usize,
    pub jobs_enabled: usize,
    pub restore_tasks_total: usize,
    pub healthy: bool,
    pub warnings: Vec<String>,
}

/// Detects the primary outbound IPv4 address via OS routing table lookup (sends zero packets).
/// Probes public and RFC 1918 / RFC 5737 routes so air-gapped `OfflineLan` hosts still detect their LAN IP (#104).
#[must_use]
pub fn detect_local_ip() -> String {
    for probe in [
        "8.8.8.8:80",
        "192.0.2.1:80",
        "10.255.255.1:80",
        "192.168.0.1:80",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(probe).is_ok()
            && let Ok(addr) = sock.local_addr()
            && !addr.ip().is_loopback()
            && !addr.ip().is_unspecified()
        {
            return addr.ip().to_string();
        }
    }
    "127.0.0.1".to_string()
}

/// Collects live host identity, disk headroom, DBMS connection counts, and health warnings.
#[must_use]
pub fn collect_host_health_snapshot(cfg: &DaemonConfig) -> HostHealthSnapshot {
    let free_bytes = available_space_bytes(&cfg.data_dir).unwrap_or(0);
    let data_dir_free_gb = free_bytes / GIB;
    let min_free = cfg.server.min_free_disk_gb;
    let disk_healthy = !cfg.server.health_check_enabled || data_dir_free_gb >= min_free;
    let mut warnings = Vec::new();
    if !disk_healthy {
        warnings.push(format!(
            "Local drive free space ({data_dir_free_gb} GB) is below threshold ({min_free} GB)."
        ));
    }
    let connections_total = cfg.connections.len();
    let connections_enabled = cfg.connections.iter().filter(|c| c.enabled).count();
    let jobs_total = cfg.jobs.len();
    let jobs_enabled = cfg.jobs.iter().filter(|j| j.enabled).count();
    if connections_total == 0 && cfg.databases.is_empty() {
        warnings.push("No DBMS connection or database target configured yet.".to_string());
    }
    HostHealthSnapshot {
        server_name: cfg.server.server_name.clone(),
        os_label: format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH),
        version: env!("CARGO_PKG_VERSION").to_string(),
        timezone: cfg.server.timezone.clone(),
        local_ip: detect_local_ip(),
        data_dir_free_gb,
        min_free_disk_gb: min_free,
        disk_healthy,
        connections_total,
        connections_enabled,
        jobs_total,
        jobs_enabled,
        restore_tasks_total: cfg.restore_tasks.len(),
        healthy: disk_healthy,
        warnings,
    }
}

/// Returns the daemon-level configured OS scripts root directory from `DB2WORM_SCRIPTS_DIR`, if set (#93).
#[must_use]
pub fn configured_scripts_dir() -> Option<PathBuf> {
    std::env::var(SCRIPTS_DIR_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Validates that `script_path` contains no shell metacharacters, is a non-symlink regular file,
/// and canonicalizes strictly inside `allowed_root` (#93).
pub fn validate_script_path_in_root(
    script_path: &str,
    allowed_root: &Path,
) -> Result<PathBuf, String> {
    let trimmed = script_path.trim();
    if trimmed.is_empty() {
        return Err("Custom script path is empty".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '&' | '|' | '<' | '>' | '^' | '%' | '!' | ';' | '"' | '\'' | '`' | '$'
            )
    }) {
        return Err(format!(
            "Custom script path '{trimmed}' contains forbidden shell metacharacters or control characters (#93)"
        ));
    }
    let canonical_root = std::fs::canonicalize(allowed_root).map_err(|e| {
        format!(
            "Configured scripts directory '{}' is not accessible: {e}",
            allowed_root.display()
        )
    })?;
    if !canonical_root.is_dir() {
        return Err(format!(
            "Configured scripts directory '{}' is not a directory",
            allowed_root.display()
        ));
    }
    let raw_path = Path::new(trimmed);
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        canonical_root.join(raw_path)
    };
    let sym_meta = std::fs::symlink_metadata(&candidate)
        .map_err(|_| format!("Custom script not found: '{trimmed}'"))?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!(
            "Custom script '{}' must not be a symbolic link (#93)",
            candidate.display()
        ));
    }
    if !sym_meta.is_file() {
        return Err(format!(
            "Custom script '{}' must be a regular file (not a directory)",
            candidate.display()
        ));
    }
    let canonical_script = std::fs::canonicalize(&candidate).map_err(|e| {
        format!(
            "Failed to resolve custom script '{}': {e}",
            candidate.display()
        )
    })?;
    if !canonical_script.starts_with(&canonical_root) {
        return Err(format!(
            "Custom script '{}' escapes allowed scripts directory '{}' (#93)",
            canonical_script.display(),
            canonical_root.display()
        ));
    }
    Ok(canonical_script)
}

/// Returns `true` if an environment variable name holds secrets that MUST NOT be leaked to child scripts (#93, #118).
#[must_use]
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DB2WORM_")
        || upper.starts_with("AWS_")
        || upper.starts_with("AZURE_")
        || upper.starts_with("GCP_")
        || upper.starts_with("S3_")
        || upper.starts_with("SMB_")
        || upper.starts_with("SMTP_")
        || upper == "PGPASSWORD"
        || upper == "PGPASSFILE"
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("PASSPHRASE")
        || upper.ends_with("_PASS")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("CREDENTIAL")
        || upper.contains("AUTH")
        || upper.contains("API_KEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("CERT_KEY")
        || upper.ends_with("_KEY")
}

/// Resolves an OS script path (`.ps1`, `.cmd`/`.bat`, `.sh`, or executable) into `(program, args)`
/// using pinned OS shell paths where available (#93).
#[must_use]
pub fn resolve_script_invocation(script_path: &str) -> (String, Vec<String>) {
    let trimmed = script_path.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".ps1") {
        let shell = if cfg!(windows) {
            std::env::var("SystemRoot")
                .map(|r| format!(r"{r}\System32\WindowsPowerShell\v1.0\powershell.exe"))
                .unwrap_or_else(|_| "powershell.exe".to_string())
        } else {
            "pwsh".to_string()
        };
        return (
            shell,
            vec![
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                trimmed.to_string(),
            ],
        );
    }
    if lower.ends_with(".cmd") || lower.ends_with(".bat") {
        let cmd_exe = if cfg!(windows) {
            std::env::var("SystemRoot")
                .map(|r| format!(r"{r}\System32\cmd.exe"))
                .unwrap_or_else(|_| "cmd.exe".to_string())
        } else {
            "cmd".to_string()
        };
        return (
            cmd_exe,
            vec![
                "/D".to_string(),
                "/Q".to_string(),
                "/C".to_string(),
                "call".to_string(),
                trimmed.to_string(),
            ],
        );
    }
    if lower.ends_with(".sh") {
        let sh = if cfg!(unix) && Path::new("/bin/sh").is_file() {
            "/bin/sh".to_string()
        } else {
            "sh".to_string()
        };
        return (sh, vec![trimmed.to_string()]);
    }
    (trimmed.to_string(), Vec::new())
}

/// Executes an operator-configured OS script strictly inside `allowed_root` with secret-scrubbed
/// environment, bounded 64 KiB output capture, strict timeout, and `kill_on_drop` (#93).
pub async fn run_custom_os_script_in_dir(
    script_path: &str,
    allowed_root: &Path,
    timeout_secs: u64,
) -> Result<String, String> {
    let canonical = validate_script_path_in_root(script_path, allowed_root)?;
    let raw_canonical = canonical.to_string_lossy().to_string();
    // `cmd.exe` rejects Windows `\\?\` verbatim prefixes returned by `std::fs::canonicalize`.
    let canonical_str = if let Some(unc) = raw_canonical.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw_canonical.strip_prefix(r"\\?\") {
        local.to_string()
    } else {
        raw_canonical
    };
    let (program, args) = resolve_script_invocation(&canonical_str);
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    for (k, _) in std::env::vars() {
        if is_sensitive_env_key(&k) {
            cmd.env_remove(&k);
        }
    }

    let limit = timeout_secs.clamp(1, 3600);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch custom script '{canonical_str}': {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let run_fut = async {
        let read_out = async {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let _ = (&mut out)
                    .take(MAX_SCRIPT_OUTPUT_BYTES)
                    .read_to_end(&mut buf)
                    .await;
                // Drain remaining bytes into sink so verbose scripts never die from SIGPIPE / BrokenPipe (#118).
                let _ = tokio::io::copy(&mut out, &mut tokio::io::sink()).await;
            }
            buf
        };
        let read_err = async {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let _ = (&mut err)
                    .take(MAX_SCRIPT_OUTPUT_BYTES)
                    .read_to_end(&mut buf)
                    .await;
                let _ = tokio::io::copy(&mut err, &mut tokio::io::sink()).await;
            }
            buf
        };
        let (out_bytes, err_bytes, status_res) = tokio::join!(read_out, read_err, child.wait());
        (out_bytes, err_bytes, status_res)
    };

    let (out_bytes, err_bytes, status_res) =
        tokio::time::timeout(Duration::from_secs(limit), run_fut)
            .await
            .map_err(|_| format!("Custom script '{canonical_str}' timed out after {limit}s"))?;

    let status =
        status_res.map_err(|e| format!("Failed awaiting custom script '{canonical_str}': {e}"))?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&err_bytes).trim().to_string();
        return Err(format!(
            "Custom script '{canonical_str}' exited with {:?}: {stderr}",
            status.code()
        ));
    }
    Ok(String::from_utf8_lossy(&out_bytes).trim().to_string())
}

/// Executes an operator-configured OS pre/post-backup script, requiring daemon-level opt-in via
/// `DB2WORM_SCRIPTS_DIR` (#93).
pub async fn run_custom_os_script(script_path: &str, timeout_secs: u64) -> Result<String, String> {
    let Some(root) = configured_scripts_dir() else {
        return Err(format!(
            "Custom OS scripts are disabled unless {SCRIPTS_DIR_ENV} is configured in the daemon service environment (#93)"
        ));
    };
    run_custom_os_script_in_dir(script_path, &root, timeout_secs).await
}

/// Rendered execution plan for an automated Restore / Warm-Standby Mirror task.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyRestorePlan {
    pub task_id: String,
    pub task_name: String,
    pub source_database: String,
    pub target_database: String,
    pub target_connection_name: String,
    pub engine: String,
    pub restore_mode: RestoreMirrorMode,
    pub step_count: usize,
    pub covered_until_utc: String,
    pub script_preview: String,
}

/// Computes a verified Restore / Warm-Standby Mirror plan from WORM manifests for `task` targeting `target_conn`.
/// Supports wildcard `*` across all matching databases for the target engine, native `MsSqlRecoveryClause`
/// rendering with safe path quoting, Linux/Windows separator handling, and honest PostgreSQL globals/mode notes (#96).
pub fn build_standby_restore_plan(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    manifests: &[BackupManifest],
) -> Result<StandbyRestorePlan, String> {
    let relocate_str = match task.relocate_data_dir.as_ref() {
        Some(p) => {
            let s = p.display().to_string();
            if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                return Err("relocate_data_dir must not contain newlines or NUL bytes".to_string());
            }
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };

    let wildcard = task.source_database.trim() == "*" || task.source_database.trim().is_empty();
    let mut grouped: BTreeMap<String, Vec<BackupManifest>> = BTreeMap::new();
    for m in manifests {
        if m.engine != target_conn.engine {
            continue;
        }
        if !wildcard
            && !m
                .database_name
                .eq_ignore_ascii_case(task.source_database.trim())
        {
            continue;
        }
        let key = m
            .source_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&m.database_name)
            .to_ascii_lowercase();
        grouped.entry(key).or_default().push(m.clone());
    }

    if grouped.is_empty() {
        return Err(if wildcard {
            format!(
                "No active {:?} backup manifests available in catalog for standby task.",
                target_conn.engine
            )
        } else {
            format!(
                "No active {:?} backups found for source database '{}'.",
                target_conn.engine,
                task.source_database.trim()
            )
        });
    }

    let custom_target = task
        .target_database_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_linux_target = relocate_str.as_deref().is_some_and(|s| s.starts_with('/'));

    let grouped_vec: Vec<(String, Vec<BackupManifest>)> = grouped.into_iter().collect();
    let target_inputs: Vec<(String, String)> = grouped_vec
        .iter()
        .map(|(k, ms)| (k.clone(), ms[0].database_name.clone()))
        .collect();
    let resolved_targets = disambiguate_standby_targets(wildcard, custom_target, &target_inputs);

    let mut source_dbs = Vec::with_capacity(grouped_vec.len());
    let mut target_dbs = Vec::with_capacity(grouped_vec.len());
    let mut total_steps = 0usize;
    let mut earliest_covered: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut script_blocks = Vec::with_capacity(grouped_vec.len());

    for ((_, filtered), target_db) in grouped_vec.into_iter().zip(resolved_targets) {
        let source_db = filtered[0].database_name.clone();

        let (step_count, covered_utc, block) = match target_conn.engine {
            DatabaseEngine::MsSql => {
                let plan = build_mssql_plan_from_manifests(&filtered, None).map_err(|e| {
                    format!("Failed to resolve MS SQL restore chain for '{source_db}': {e}")
                })?;
                let mut native_steps = Vec::with_capacity(plan.steps.len());
                for (idx, step) in plan.steps.iter().enumerate() {
                    let matched = filtered
                        .iter()
                        .find(|m| m.archive_file_name == step.file_path);
                    let native_path = if is_linux_target {
                        if let Some(m) = matched {
                            format!(
                                "/var/tmp/db2worm-standby/step_{idx:03}_{}/{}",
                                m.backup_id, m.original_file_name
                            )
                        } else {
                            format!("/var/tmp/db2worm-standby/step_{idx:03}/{}", step.file_path)
                        }
                    } else if let Some(m) = matched {
                        format!(
                            r"C:\DB2WORM-Standby\step_{idx:03}_{}\{}",
                            m.backup_id, m.original_file_name
                        )
                    } else {
                        format!(r"C:\DB2WORM-Standby\step_{idx:03}\{}", step.file_path)
                    };
                    native_steps.push((step.backup_kind, native_path));
                }
                let first_full = plan.steps.first();
                let recovery_clause = match task.restore_mode {
                    RestoreMirrorMode::Recovery => MsSqlRecoveryClause::Recovery,
                    RestoreMirrorMode::NoRecovery => MsSqlRecoveryClause::NoRecovery,
                    RestoreMirrorMode::Standby => {
                        let base_dir = relocate_str
                            .as_deref()
                            .unwrap_or(r"C:\DB2WORM-Standby")
                            .trim_end_matches(['\\', '/']);
                        let sep = if base_dir.starts_with('/') { '/' } else { '\\' };
                        MsSqlRecoveryClause::Standby {
                            undo_file_path: format!(
                                "{base_dir}{sep}{}_standby.undo",
                                sanitize_identifier(&target_db)
                            ),
                        }
                    }
                };
                let script = generate_mssql_restore_script_with_options(
                    &target_db,
                    &native_steps,
                    &MsSqlRestoreScriptOptions {
                        allow_overwrite: task.overwrite_existing,
                        stop_at_utc: None,
                        server_utc_offset_minutes: plan
                            .steps
                            .last()
                            .and_then(|s| s.server_utc_offset_minutes)
                            .or_else(|| first_full.and_then(|s| s.server_utc_offset_minutes)),
                        logical_files: first_full
                            .map(|s| s.logical_files.as_slice())
                            .unwrap_or(&[]),
                        relocate_data_dir: relocate_str.as_deref(),
                        recovery_clause,
                        use_checksum: plan
                            .steps
                            .iter()
                            .all(|s| s.has_backup_checksums.unwrap_or(true)),
                        skip_restore_test_suffix_guard: true,
                    },
                )
                .map_err(|e| {
                    format!("Failed to render MS SQL standby script for '{source_db}': {e}")
                })?;
                (plan.steps.len(), plan.covered_until_utc, script)
            }
            DatabaseEngine::PostgreSql => {
                let manifest = select_latest_postgres_manifest(&filtered, None).map_err(|e| {
                    format!("Failed to select PostgreSQL backup for '{source_db}': {e}")
                })?;
                let safe_db = sanitize_identifier(&manifest.database_name);
                let globals_name = format!("{safe_db}_globals.sql");
                let has_globals = matches!(
                    manifest.pg_globals_status,
                    Some(PgGlobalsStatus::Included | PgGlobalsStatus::IncludedNoRolePasswords)
                );
                let mut script = generate_postgres_restore_script_with_options(
                    &target_db,
                    task.overwrite_existing,
                    true,
                    &manifest.original_file_name,
                    has_globals.then_some(globals_name.as_str()),
                )
                .map_err(|e| {
                    format!("Failed to render PostgreSQL standby script for '{source_db}': {e}")
                })?;
                if task.restore_mode != RestoreMirrorMode::Recovery {
                    script = format!(
                        "# NOTE: PostgreSQL logical pg_dump restores always finish online (RECOVERY); {:?} applies to SQL Server log shipping.\n{script}",
                        task.restore_mode
                    );
                }
                (1, manifest.created_at_utc, script)
            }
        };

        source_dbs.push(source_db);
        target_dbs.push(target_db);
        total_steps += step_count;
        earliest_covered = Some(match earliest_covered {
            Some(prev) => prev.min(covered_utc),
            None => covered_utc,
        });
        script_blocks.push(block);
    }

    let covered = earliest_covered
        .map(|ts| ts.to_rfc3339())
        .unwrap_or_default();
    let (engine_label, header) = match target_conn.engine {
        DatabaseEngine::MsSql => (
            "MsSql".to_string(),
            format!(
                "-- Standby Mirror Target: {} ({})\n-- Source WORM Subdir: {}\n-- Mode: {:?}\n-- Databases ({}): {}\n\n",
                target_conn.name,
                target_conn.host,
                task.source_worm_subdir,
                task.restore_mode,
                source_dbs.len(),
                source_dbs.join(", ")
            ),
        ),
        DatabaseEngine::PostgreSql => (
            "PostgreSql".to_string(),
            format!(
                "# Standby Mirror Target: {} ({})\n# Source WORM Subdir: {}\n# Databases ({}): {}\n\n",
                target_conn.name,
                target_conn.host,
                task.source_worm_subdir,
                source_dbs.len(),
                source_dbs.join(", ")
            ),
        ),
    };

    Ok(StandbyRestorePlan {
        task_id: task.id.clone(),
        task_name: task.name.clone(),
        source_database: source_dbs.join(", "),
        target_database: target_dbs.join(", "),
        target_connection_name: target_conn.name.clone(),
        engine: engine_label,
        restore_mode: task.restore_mode,
        step_count: total_steps,
        covered_until_utc: covered,
        script_preview: format!("{header}{}", script_blocks.join("\n\n")),
    })
}

/// Persistent warm-standby cursor & verification state file under `<data_dir>/standby_state.json`.
pub const STANDBY_STATE_FILE: &str = "standby_state.json";

/// Persisted cursor and verification state for one `(task_id, source_key)` warm-standby database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StandbyDbState {
    pub task_id: String,
    pub source_key: String,
    pub source_database: String,
    pub target_database: String,
    pub engine: DatabaseEngine,
    pub applied_full_guid: Option<String>,
    pub applied_recovery_fork_id: Option<String>,
    pub applied_last_lsn: Option<String>,
    pub applied_backup_id: Option<String>,
    pub covered_until_utc: Option<DateTime<Utc>>,
    pub last_sync_utc: Option<DateTime<Utc>>,
    pub last_checkdb_utc: Option<DateTime<Utc>>,
    pub last_checkdb_passed: Option<bool>,
    pub last_checkdb_summary: Option<String>,
    pub verified_full_guid: Option<String>,
    pub last_applied_steps: usize,
    pub last_error: Option<String>,
    /// Hard failover fence set by Emergency Promote (`WITH RECOVERY`): refuses automatic re-seed (#113).
    #[serde(default)]
    pub promoted_at_utc: Option<DateTime<Utc>>,
    /// Most recent FULL backup GUID on which isolated `DBCC CHECKDB` / PG check was attempted (pass OR fail, #113).
    #[serde(default)]
    pub last_attempted_checkdb_full_guid: Option<String>,
    /// Timestamp of the last CHECKDB attempt (used for cooldown on repeated failures, #113).
    #[serde(default)]
    pub last_attempted_checkdb_utc: Option<DateTime<Utc>>,
    /// Last applied restore mode (`NoRecovery` / `Standby` / `Recovery`) for mode-transition detection (#113).
    #[serde(default)]
    pub applied_restore_mode: Option<RestoreMirrorMode>,
}

impl StandbyDbState {
    #[must_use]
    pub fn empty(
        task_id: impl Into<String>,
        source_key: impl Into<String>,
        source_database: impl Into<String>,
        target_database: impl Into<String>,
        engine: DatabaseEngine,
    ) -> Self {
        Self {
            task_id: task_id.into(),
            source_key: source_key.into(),
            source_database: source_database.into(),
            target_database: target_database.into(),
            engine,
            applied_full_guid: None,
            applied_recovery_fork_id: None,
            applied_last_lsn: None,
            applied_backup_id: None,
            covered_until_utc: None,
            last_sync_utc: None,
            last_checkdb_utc: None,
            last_checkdb_passed: None,
            last_checkdb_summary: None,
            verified_full_guid: None,
            last_applied_steps: 0,
            last_error: None,
            promoted_at_utc: None,
            last_attempted_checkdb_full_guid: None,
            last_attempted_checkdb_utc: None,
            applied_restore_mode: None,
        }
    }
}

/// Atomic JSON store tracking incremental warm-standby restore progress and `DBCC CHECKDB` results.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StandbyStateStore {
    pub entries: BTreeMap<String, StandbyDbState>,
}

impl StandbyStateStore {
    #[must_use]
    pub fn entry_key(task_id: &str, source_key: &str) -> String {
        format!(
            "{}::{}",
            task_id.trim().to_ascii_lowercase(),
            source_key.trim().to_ascii_lowercase()
        )
    }

    #[must_use]
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(STANDBY_STATE_FILE);
        if !path.exists() {
            return Self::default();
        }
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "Failed reading standby_state.json; falling back to empty state (#113)");
                return Self::default();
            }
        };
        match serde_json::from_str(&raw) {
            Ok(store) => store,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "Failed parsing standby_state.json; falling back to empty state (#113)");
                Self::default()
            }
        }
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(data_dir).map_err(|e| format!("create data_dir failed: {e}"))?;
        let path = data_dir.join(STANDBY_STATE_FILE);
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize standby state failed: {e}"))?;
        let tmp = data_dir.join(format!(".standby_state.{}.tmp", OperationId::new()));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| format!("create standby state tmp failed: {e}"))?;
            f.write_all(json.as_bytes())
                .map_err(|e| format!("write standby state tmp failed: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync standby state tmp failed: {e}"))?;
        }
        db2worm_core::atomic_replace_file(&tmp, &path)
            .map_err(|e| format!("atomic replace standby_state.json failed: {e}"))
    }

    #[must_use]
    pub fn get(&self, task_id: &str, source_key: &str) -> Option<&StandbyDbState> {
        self.entries.get(&Self::entry_key(task_id, source_key))
    }

    pub fn upsert(&mut self, state: StandbyDbState) {
        let key = Self::entry_key(&state.task_id, &state.source_key);
        self.entries.insert(key, state);
    }

    #[must_use]
    pub fn entries_for_task(&self, task_id: &str) -> Vec<&StandbyDbState> {
        let prefix = format!("{}::", task_id.trim().to_ascii_lowercase());
        self.entries
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v)
            .collect()
    }
}

/// Deterministic incremental sync plan comparing WORM backup chain against live standby state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandbySyncDecision {
    UpToDate,
    /// Transitions a `RESTORING` (`NORECOVERY`) DB to read-only `STANDBY` without needing a full reseed (#113).
    TransitionToStandby,
    /// Refuses automatic overwrite because the standby DB was promoted to production or brought ONLINE after prior mirroring (#113).
    RefusedPromotedOrOnline {
        reason: String,
    },
    ApplyIncremental {
        steps: Vec<BackupHeaderInfo>,
    },
    FullReseed {
        reason: String,
        steps: Vec<BackupHeaderInfo>,
    },
}

fn opt_eq_ignore_ascii_case(a: Option<&str>, b: &str) -> bool {
    a.is_some_and(|v| v.eq_ignore_ascii_case(b))
}

/// Computes the minimal MS SQL restore action (`UpToDate`, `TransitionToStandby`, `ApplyIncremental`,
/// `FullReseed`, or `RefusedPromotedOrOnline` when failover protection trips, #113).
#[must_use]
pub fn plan_incremental_standby_sync(
    plan: &RestorePlan,
    prev_state: Option<&StandbyDbState>,
    db_state: TargetDbState,
    restore_mode: RestoreMirrorMode,
) -> StandbySyncDecision {
    if let Some(prev) = prev_state
        && let Some(promoted_at) = prev.promoted_at_utc
    {
        return StandbySyncDecision::RefusedPromotedOrOnline {
            reason: format!(
                "Standby database '{}' was promoted to production at {} (failover fence active); refusing automatic overwrite.",
                prev.target_database,
                promoted_at.to_rfc3339()
            ),
        };
    }

    let Some(full_step) = plan.steps.first() else {
        return StandbySyncDecision::UpToDate;
    };
    let latest_lsn = plan.steps.last().map_or(0, |s| s.last_lsn);

    if restore_mode == RestoreMirrorMode::Recovery {
        if db_state == TargetDbState::Online
            && let Some(prev) = prev_state
            && opt_eq_ignore_ascii_case(
                prev.applied_full_guid.as_deref(),
                &full_step.backup_set_guid,
            )
            && prev.applied_last_lsn.as_deref() == Some(latest_lsn.to_string().as_str())
        {
            return StandbySyncDecision::UpToDate;
        }
        return StandbySyncDecision::FullReseed {
            reason: "Recovery mode requires full restore to update online copy".to_string(),
            steps: plan.steps.clone(),
        };
    }

    if db_state == TargetDbState::NotFound {
        return StandbySyncDecision::FullReseed {
            reason: "Target standby database does not exist yet".to_string(),
            steps: plan.steps.clone(),
        };
    }
    if db_state == TargetDbState::Online && prev_state.is_some() {
        return StandbySyncDecision::RefusedPromotedOrOnline {
            reason: "Previously mirrored standby database is now ONLINE (possible failover); refusing automatic WITH REPLACE re-seed (#113)."
                .to_string(),
        };
    }
    if !matches!(db_state, TargetDbState::Restoring | TargetDbState::Standby) {
        return StandbySyncDecision::FullReseed {
            reason: format!("Target database is {db_state:?} instead of RESTORING/STANDBY"),
            steps: plan.steps.clone(),
        };
    }

    let Some(prev) = prev_state else {
        return StandbySyncDecision::FullReseed {
            reason: "No prior standby cursor recorded".to_string(),
            steps: plan.steps.clone(),
        };
    };
    if !opt_eq_ignore_ascii_case(
        prev.applied_full_guid.as_deref(),
        &full_step.backup_set_guid,
    ) {
        return StandbySyncDecision::FullReseed {
            reason: "New FULL backup anchor detected in WORM storage".to_string(),
            steps: plan.steps.clone(),
        };
    }
    if !opt_eq_ignore_ascii_case(
        prev.applied_recovery_fork_id.as_deref(),
        &full_step.recovery_fork_id,
    ) {
        return StandbySyncDecision::FullReseed {
            reason: "Recovery fork changed".to_string(),
            steps: plan.steps.clone(),
        };
    }
    let Some(prev_lsn) = prev
        .applied_last_lsn
        .as_deref()
        .and_then(|s| s.parse::<u128>().ok())
    else {
        return StandbySyncDecision::FullReseed {
            reason: "Prior standby LSN cursor missing".to_string(),
            steps: plan.steps.clone(),
        };
    };

    if latest_lsn <= prev_lsn {
        if restore_mode == RestoreMirrorMode::Standby && db_state == TargetDbState::Restoring {
            return StandbySyncDecision::TransitionToStandby;
        }
        return StandbySyncDecision::UpToDate;
    }

    let pending: Vec<BackupHeaderInfo> = plan.steps[1..]
        .iter()
        .filter(|s| s.last_lsn > prev_lsn)
        .cloned()
        .collect();
    let Some(first_pending) = pending.first() else {
        if restore_mode == RestoreMirrorMode::Standby && db_state == TargetDbState::Restoring {
            return StandbySyncDecision::TransitionToStandby;
        }
        return StandbySyncDecision::UpToDate;
    };

    if first_pending.backup_kind == BackupKind::Diff || first_pending.first_lsn <= prev_lsn {
        StandbySyncDecision::ApplyIncremental { steps: pending }
    } else {
        StandbySyncDecision::FullReseed {
            reason: "Incremental LSN continuity mismatch; re-seeding from FULL".to_string(),
            steps: plan.steps.clone(),
        }
    }
}

/// Decides whether isolated `DBCC CHECKDB` / PostgreSQL verification should run for this database now.
/// Enforces case-insensitive GUID matching and a cooldown on repeated failures for the same FULL so a
/// corrupted backup never causes a 24/7 infinite full-restore loop (#113).
#[must_use]
pub fn should_run_checkdb(
    task: &RestoreMirrorTaskConfig,
    prev_state: Option<&StandbyDbState>,
    current_full_id: &str,
    force_verify: bool,
    now_utc: DateTime<Utc>,
) -> bool {
    if force_verify {
        return true;
    }
    if !task.verify_checkdb {
        return false;
    }
    if let Some(hour) = task.checkdb_hour_utc {
        if now_utc.hour() != hour {
            return false;
        }
        if let Some(prev) = prev_state {
            let last_attempt = prev.last_attempted_checkdb_utc.or(prev.last_checkdb_utc);
            let same_day = last_attempt.is_some_and(|t| t.date_naive() == now_utc.date_naive());
            let same_full =
                opt_eq_ignore_ascii_case(prev.verified_full_guid.as_deref(), current_full_id)
                    || opt_eq_ignore_ascii_case(
                        prev.last_attempted_checkdb_full_guid.as_deref(),
                        current_full_id,
                    );
            if same_day && same_full {
                return false;
            }
        }
        return true;
    }
    if let Some(prev) = prev_state {
        if opt_eq_ignore_ascii_case(prev.verified_full_guid.as_deref(), current_full_id) {
            return false;
        }
        if opt_eq_ignore_ascii_case(
            prev.last_attempted_checkdb_full_guid.as_deref(),
            current_full_id,
        ) && let Some(attempted_at) = prev.last_attempted_checkdb_utc.or(prev.last_checkdb_utc)
        {
            let elapsed = (now_utc - attempted_at).abs();
            if elapsed < chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS) {
                return false;
            }
        }
    }
    true
}

/// Evaluates whether the background scheduler should dispatch a warm-standby / nightly CHECKDB task.
#[must_use]
pub fn standby_task_is_due(
    task: &RestoreMirrorTaskConfig,
    state: &StandbyStateStore,
    last_dispatched_utc: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
) -> bool {
    if !task.enabled {
        return false;
    }
    let entries = state.entries_for_task(&task.id);
    // If every tracked DB for this task was promoted to production, do NOT keep scheduling syncs (#113).
    if !entries.is_empty() && entries.iter().all(|e| e.promoted_at_utc.is_some()) {
        return false;
    }
    let last_recorded_sync = entries.iter().filter_map(|e| e.last_sync_utc).max();
    let effective_last_sync = match (last_dispatched_utc, last_recorded_sync) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if task.poll_interval_minutes > 0 {
        let interval = chrono::Duration::minutes(i64::from(task.poll_interval_minutes));
        // Use `.abs()` so backward NTP jumps exceeding the poll interval never freeze standby forever (#124).
        if effective_last_sync.is_none_or(|t| now_utc.signed_duration_since(t).abs() >= interval) {
            return true;
        }
    }

    if task.verify_checkdb
        && let Some(hour) = task.checkdb_hour_utc
        && now_utc.hour() == hour
    {
        let recent_dispatch = last_dispatched_utc.is_some_and(|t| {
            now_utc.signed_duration_since(t).abs() < chrono::Duration::minutes(15)
        });
        if !recent_dispatch
            && (entries.is_empty()
                || entries.iter().any(|e| {
                    e.promoted_at_utc.is_none()
                        && e.last_attempted_checkdb_utc
                            .or(e.last_checkdb_utc)
                            .is_none_or(|t| t.date_naive() != now_utc.date_naive())
                }))
        {
            return true;
        }
    }

    false
}

/// Builds the OS-appropriate standby `.undo` path for SQL Server `WITH STANDBY`.
#[must_use]
pub fn build_standby_undo_path(base_dir: &str, target_db: &str) -> String {
    let clean = base_dir.trim().trim_end_matches(['\\', '/']);
    let sep = if clean.starts_with('/') { '/' } else { '\\' };
    format!(
        "{clean}{sep}{}_standby.undo",
        sanitize_identifier(target_db)
    )
}

/// Pluggable execution layer for live MS SQL & PostgreSQL warm-standby targets (production or test double).
#[async_trait]
pub trait StandbyTargetExecutor: Send + Sync {
    async fn query_mssql_db_state(&self, db_name: &str) -> Result<TargetDbState, String>;
    async fn query_mssql_default_dirs(&self) -> Result<(String, String), String>;
    async fn read_mssql_filelist(
        &self,
        server_backup_path: &str,
    ) -> Result<Vec<MsSqlLogicalFile>, String>;
    async fn disconnect_mssql_sessions(&self, db_name: &str) -> Result<(), String>;
    async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String>;
    async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String>;
    async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String>;
    async fn promote_mssql_database(&self, db_name: &str) -> Result<(), String>;
    fn translate_mssql_backup_path(&self, daemon_local_path: &Path, _work_dir: &Path) -> String {
        daemon_local_path.to_string_lossy().into_owned()
    }
    async fn restore_and_verify_postgres(
        &self,
        target_db: &str,
        dump_path: &Path,
        overwrite_existing: bool,
        drop_after: bool,
    ) -> Result<String, String>;
}

/// Per-database execution report from a warm-standby sync / `DBCC CHECKDB` run.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyDbRunResult {
    pub source_database: String,
    pub target_database: String,
    pub sync_action: String,
    pub applied_steps: usize,
    pub covered_until_utc: Option<String>,
    pub checkdb_ran: bool,
    pub checkdb_passed: Option<bool>,
    pub checkdb_summary: Option<String>,
    pub error: Option<String>,
}

/// Overall report for a warm-standby / nightly verification task run.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyTaskRunSummary {
    pub operation_id: OperationId,
    pub task_id: String,
    pub task_name: String,
    pub results: Vec<StandbyDbRunResult>,
    pub succeeded_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
    pub alert_decision: String,
}

/// Report returned by Emergency Failover (`WITH RECOVERY`) promotion of a standby task.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyPromoteSummary {
    pub operation_id: OperationId,
    pub task_id: String,
    pub promoted_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
}

struct StandbyWorkGuard(PathBuf);

impl Drop for StandbyWorkGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Validates that MS SQL relocation directories and `RESTORE FILELISTONLY` metadata are non-empty
/// and that NO relocated destination file path collides with a source production physical path (#114).
pub(crate) fn validate_mssql_relocated_moves(
    target_db: &str,
    logical_files: &[MsSqlLogicalFile],
    data_dir: &str,
    log_dir: &str,
) -> Result<(), String> {
    if data_dir.trim().is_empty() || log_dir.trim().is_empty() {
        return Err(
            "Target SQL Server relocation directories are empty — configure relocate_data_dir or InstanceDefaultDataPath before running isolated restore (#114)"
                .to_string(),
        );
    }
    if logical_files.is_empty() {
        return Err(
            "RESTORE FILELISTONLY returned 0 logical files; refusing isolated restore without WITH MOVE (#114)"
                .to_string(),
        );
    }
    let mut saw_primary_data = false;
    for (idx, lf) in logical_files.iter().enumerate() {
        let dest =
            build_relocate_dest_path(target_db, idx, lf, data_dir, log_dir, &mut saw_primary_data);
        if dest.trim().eq_ignore_ascii_case(lf.physical_name.trim()) {
            return Err(format!(
                "Refusing isolated restore for '{target_db}': relocated file '{}' collides with source physical path '{}' (#114)",
                dest, lf.physical_name
            ));
        }
    }
    Ok(())
}

async fn resolve_mssql_relocate_dirs(
    task: &RestoreMirrorTaskConfig,
    executor: &dyn StandbyTargetExecutor,
) -> Result<(String, String), String> {
    if let Some(ref reloc) = task.relocate_data_dir {
        let s = reloc.to_string_lossy().trim().to_string();
        if !s.is_empty() {
            return Ok((s.clone(), s));
        }
    }
    let (data_dir, log_dir) = executor.query_mssql_default_dirs().await.map_err(|e| {
        format!(
            "Failed querying target SQL Server InstanceDefaultDataPath (configure relocate_data_dir explicitly): {e}"
        )
    })?;
    let data_clean = data_dir.trim().to_string();
    if data_clean.is_empty() {
        return Err(
            "Target SQL Server InstanceDefaultDataPath is NULL/empty and relocate_data_dir is not configured — refusing restore without WITH MOVE (#114)"
                .to_string(),
        );
    }
    let log_clean = if log_dir.trim().is_empty() {
        data_clean.clone()
    } else {
        log_dir.trim().to_string()
    };
    Ok((data_clean, log_clean))
}

fn save_standby_state_logged(state_store: &StandbyStateStore, data_dir: &Path) {
    if let Err(err) = state_store.save(data_dir) {
        warn!(error = %err, "Failed persisting standby_state.json (#113)");
    }
}

/// Executes Spur 1 (incremental Warm-Standby sync from WORM storage without requiring Server A's SQLite)
/// and Spur 2 (isolated `*_DB2WORM_Check` restore + `DBCC CHECKDB DATA_PURITY` / `pg_restore` with
/// guaranteed drop cleanup and real `RestoreTestRecord` recording).
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
) -> StandbyTaskRunSummary {
    execute_standby_task_with_executor_opt(
        task,
        target_conn,
        backend,
        Some(archiver),
        catalog,
        data_dir,
        archive_password,
        executor,
        force_verify,
        op_id,
    )
    .await
}

/// Extended standby execution entrypoint accepting `Option<&SevenZipArchiver>` so `ArchiveFormat::None`
/// raw native `.bak`/`.trn`/`.dump` timelines sync cleanly even without 7-Zip installed (#115).
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor_opt(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
) -> StandbyTaskRunSummary {
    let mut summary = StandbyTaskRunSummary {
        operation_id: op_id,
        task_id: task.id.clone(),
        task_name: task.name.clone(),
        results: Vec::new(),
        succeeded_dbs: Vec::new(),
        failed_dbs: Vec::new(),
        alert_decision: "none".to_string(),
    };

    let timelines = match reconstruct_all_timelines(backend, &task.source_worm_subdir).await {
        Ok(t) => t,
        Err(err) => {
            summary.failed_dbs.push((
                task.source_worm_subdir.clone(),
                format!(
                    "Failed to scan WORM storage '{}': {err}",
                    task.source_worm_subdir
                ),
            ));
            return summary;
        }
    };

    let wildcard = task.source_database.trim() == "*" || task.source_database.trim().is_empty();
    let matching: Vec<_> = timelines
        .into_iter()
        .filter(|t| {
            t.engine == target_conn.engine
                && (wildcard
                    || t.database_name
                        .eq_ignore_ascii_case(task.source_database.trim()))
        })
        .collect();

    if matching.is_empty() {
        summary.failed_dbs.push((
            task.source_database.clone(),
            format!(
                "No {:?} backups found in WORM folder '{}' matching '{}'",
                target_conn.engine, task.source_worm_subdir, task.source_database
            ),
        ));
        return summary;
    }

    let custom_target = task
        .target_database_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_inputs: Vec<(String, String)> = matching
        .iter()
        .map(|t| {
            let sk = t
                .source_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| t.database_name.clone());
            (sk, t.database_name.clone())
        })
        .collect();
    let resolved_targets = disambiguate_standby_targets(wildcard, custom_target, &target_inputs);
    let mut state_store = StandbyStateStore::load(data_dir);
    let now_utc = Utc::now();

    for (timeline, target_db) in matching.into_iter().zip(resolved_targets) {
        let source_db = timeline.database_name.clone();
        let source_key = timeline
            .source_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| source_db.clone());

        let prev_state = state_store.get(&task.id, &source_key).cloned();
        // When target SQL Server uses a shared `sql_server_staging_dir`, stage extracted files inside
        // `<data_dir>/staging/_standby_*` so the remote mount exposes them to SQL Server (#114).
        let work_dir = if target_conn.sql_server_staging_dir.is_some() {
            data_dir.join("staging").join(format!(
                "_standby_{op_id}_{}",
                sanitize_identifier(&source_db)
            ))
        } else {
            data_dir
                .join("standby_work")
                .join(format!("{op_id}_{}", sanitize_identifier(&source_db)))
        };
        let _cleanup_guard = StandbyWorkGuard(work_dir.clone());

        let db_result = match target_conn.engine {
            DatabaseEngine::MsSql => {
                execute_single_mssql_standby_db(
                    task,
                    &timeline.manifests,
                    &timeline.manifest_dirs,
                    &source_db,
                    &source_key,
                    &target_db,
                    prev_state,
                    &mut state_store,
                    data_dir,
                    &work_dir,
                    backend,
                    archiver,
                    catalog,
                    archive_password,
                    executor,
                    force_verify,
                    now_utc,
                    op_id,
                )
                .await
            }
            DatabaseEngine::PostgreSql => {
                execute_single_postgres_standby_db(
                    task,
                    &timeline.manifests,
                    &timeline.manifest_dirs,
                    &source_db,
                    &source_key,
                    &target_db,
                    prev_state,
                    &mut state_store,
                    data_dir,
                    &work_dir,
                    backend,
                    archiver,
                    catalog,
                    archive_password,
                    executor,
                    force_verify,
                    now_utc,
                    op_id,
                )
                .await
            }
        };

        if let Some(ref err) = db_result.error {
            summary.failed_dbs.push((source_db.clone(), err.clone()));
        } else {
            summary.succeeded_dbs.push(source_db.clone());
        }
        summary.results.push(db_result);
    }

    save_standby_state_logged(&state_store, data_dir);
    summary
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_mssql_standby_db(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
) -> StandbyDbRunResult {
    let mut cur_state = prev_state.clone().unwrap_or_else(|| {
        StandbyDbState::empty(
            &task.id,
            source_key,
            source_db,
            target_db,
            DatabaseEngine::MsSql,
        )
    });
    cur_state.target_database = target_db.to_string();

    let plan = match build_mssql_plan_from_manifests(manifests, None) {
        Ok(p) => p,
        Err(err) => {
            let hint = build_mssql_best_reachable_from_manifests(manifests, None)
                .ok()
                .map(|b| {
                    format!(
                        " (best intact fallback: {})",
                        b.plan.covered_until_utc.to_rfc3339()
                    )
                })
                .unwrap_or_default();
            let msg = format!("Broken MS SQL backup chain for '{source_db}': {err}{hint}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "chain_error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let full_step = &plan.steps[0];
    let latest_step = plan.steps.last().unwrap_or(full_step);
    let latest_backup_id = manifests
        .iter()
        .find(|m| m.archive_file_name == latest_step.file_path)
        .map(|m| m.backup_id.to_string());

    let db_state = match executor.query_mssql_db_state(target_db).await {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("Failed querying state of target DB '{target_db}': {err}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let decision = plan_incremental_standby_sync(
        &plan,
        prev_state.as_ref(),
        db_state.clone(),
        task.restore_mode,
    );

    let mut reusable_full_chain: Option<Vec<(BackupKind, String)>> = None;
    let mut cached_dirs: Option<(String, String)> = None;
    let mut cached_logical_files: Option<Vec<MsSqlLogicalFile>> = None;
    let mut sync_action = "up_to_date".to_string();
    let mut applied_steps = 0usize;

    let sync_res: Result<(), String> = match decision {
        StandbySyncDecision::UpToDate => Ok(()),
        StandbySyncDecision::RefusedPromotedOrOnline { reason } => {
            sync_action = "refused_promoted".to_string();
            warn!(task_id = %task.id, db = target_db, reason = %reason, "Refused automatic standby sync due to failover fence (#113)");
            Err(reason)
        }
        StandbySyncDecision::TransitionToStandby => {
            sync_action = "mode_transition".to_string();
            match resolve_mssql_relocate_dirs(task, executor).await {
                Err(e) => Err(e),
                Ok((data_d, log_d)) => {
                    cached_dirs = Some((data_d.clone(), log_d));
                    let undo = build_standby_undo_path(&data_d, target_db);
                    match (quote_ident(target_db), quote_literal(&undo)) {
                        (Ok(q_db), Ok(q_undo)) => {
                            let sql = format!(
                                "USE [master]; RESTORE DATABASE {q_db} WITH STANDBY = {q_undo};"
                            );
                            match executor.execute_mssql_sql(&sql).await {
                                Ok(()) => {
                                    cur_state.applied_restore_mode =
                                        Some(RestoreMirrorMode::Standby);
                                    applied_steps = 1;
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => Err(e.to_string()),
                    }
                }
            }
        }
        StandbySyncDecision::ApplyIncremental { steps } => {
            sync_action = "incremental".to_string();
            let sub_plan = RestorePlan {
                database_name: plan.database_name.clone(),
                steps,
                stop_at_utc: None,
                covered_until_utc: plan.covered_until_utc,
            };
            let sync_dir = work_dir.join("sync");
            let extracted = stage_and_decrypt_chain_with_options(
                backend,
                &task.source_worm_subdir,
                manifests,
                Some(manifest_dirs),
                &sub_plan,
                archiver,
                archive_password,
                &sync_dir,
            )
            .await
            .map_err(|e| format!("Failed staging incremental chain for '{source_db}': {e}"));
            match extracted {
                Err(e) => Err(e),
                Ok(files) => match resolve_mssql_relocate_dirs(task, executor).await {
                    Err(e) => Err(e),
                    Ok((data_d, log_d)) => {
                        cached_dirs = Some((data_d.clone(), log_d));
                        let mut step_err: Option<String> = None;
                        if matches!(db_state, TargetDbState::Online | TargetDbState::Standby)
                            && let Err(e) = executor.disconnect_mssql_sessions(target_db).await
                        {
                            step_err = Some(e);
                        }
                        if step_err.is_none() {
                            for (idx, (kind, local_path)) in files.iter().enumerate() {
                                let is_last = idx + 1 == files.len();
                                let recovery = step_recovery_for_mode(
                                    task.restore_mode,
                                    is_last,
                                    &data_d,
                                    target_db,
                                );
                                let server_path = executor
                                    .translate_mssql_backup_path(Path::new(local_path), work_dir);
                                let step_meta = &sub_plan.steps[idx];
                                let use_checksum = step_meta.has_backup_checksums.unwrap_or(true);
                                let sql = match build_mssql_restore_step_sql_with_checksum(
                                    target_db,
                                    *kind,
                                    &server_path,
                                    &recovery,
                                    false,
                                    use_checksum,
                                    &[],
                                    None,
                                    None,
                                ) {
                                    Ok(s) => s,
                                    Err(e) => {
                                        step_err = Some(e.to_string());
                                        break;
                                    }
                                };
                                if let Err(e) = executor.execute_mssql_sql(&sql).await {
                                    step_err = Some(e);
                                    break;
                                }
                                // Persist per-step LSN immediately so mid-chain failure never wedges in Msg 4326 (#113)!
                                applied_steps += 1;
                                cur_state.applied_full_guid =
                                    Some(full_step.backup_set_guid.clone());
                                cur_state.applied_recovery_fork_id =
                                    Some(full_step.recovery_fork_id.clone());
                                cur_state.applied_last_lsn = Some(step_meta.last_lsn.to_string());
                                cur_state.covered_until_utc = Some(step_meta.backup_finish_utc);
                                cur_state.applied_restore_mode = Some(if is_last {
                                    task.restore_mode
                                } else {
                                    RestoreMirrorMode::NoRecovery
                                });
                                cur_state.last_applied_steps = applied_steps;
                                state_store.upsert(cur_state.clone());
                                save_standby_state_logged(state_store, data_dir);
                            }
                        }
                        match step_err {
                            Some(e) => Err(e),
                            None => Ok(()),
                        }
                    }
                },
            }
        }
        StandbySyncDecision::FullReseed { reason, steps: _ } => {
            sync_action = "full_reseed".to_string();
            info!(task_id = %task.id, db = source_db, target = target_db, reason = %reason, "Re-seeding warm-standby database from FULL");
            if db_state != TargetDbState::NotFound && !task.overwrite_existing {
                Err(format!(
                    "Target database '{target_db}' already exists ({db_state:?}) and overwrite_existing = false"
                ))
            } else {
                let sync_dir = work_dir.join("sync");
                let extracted = stage_and_decrypt_chain_with_options(
                    backend,
                    &task.source_worm_subdir,
                    manifests,
                    Some(manifest_dirs),
                    &plan,
                    archiver,
                    archive_password,
                    &sync_dir,
                )
                .await
                .map_err(|e| format!("Failed staging FULL chain for '{source_db}': {e}"));
                match extracted {
                    Err(e) => Err(e),
                    Ok(files) => match resolve_mssql_relocate_dirs(task, executor).await {
                        Err(e) => Err(e),
                        Ok((data_d, log_d)) => {
                            cached_dirs = Some((data_d.clone(), log_d.clone()));
                            let first_server_path = executor
                                .translate_mssql_backup_path(Path::new(&files[0].1), work_dir);
                            let lf_res = if full_step.logical_files.is_empty() {
                                executor.read_mssql_filelist(&first_server_path).await
                            } else {
                                Ok(full_step.logical_files.clone())
                            };
                            match lf_res {
                                Err(e) => Err(e),
                                Ok(logical_files) => {
                                    cached_logical_files = Some(logical_files.clone());
                                    let mut step_err: Option<String> = None;
                                    if matches!(
                                        db_state,
                                        TargetDbState::Online | TargetDbState::Standby
                                    ) && let Err(e) =
                                        executor.disconnect_mssql_sessions(target_db).await
                                    {
                                        step_err = Some(e);
                                    }
                                    if step_err.is_none() {
                                        for (idx, (kind, local_path)) in files.iter().enumerate() {
                                            let is_first = idx == 0;
                                            let is_last = idx + 1 == files.len();
                                            let recovery = step_recovery_for_mode(
                                                task.restore_mode,
                                                is_last,
                                                &data_d,
                                                target_db,
                                            );
                                            let server_path = executor.translate_mssql_backup_path(
                                                Path::new(local_path),
                                                work_dir,
                                            );
                                            let step_meta = &plan.steps[idx];
                                            let use_checksum =
                                                step_meta.has_backup_checksums.unwrap_or(true);
                                            let sql =
                                                match build_mssql_restore_step_sql_with_checksum(
                                                    target_db,
                                                    *kind,
                                                    &server_path,
                                                    &recovery,
                                                    is_first && task.overwrite_existing,
                                                    use_checksum,
                                                    if is_first {
                                                        logical_files.as_slice()
                                                    } else {
                                                        &[]
                                                    },
                                                    Some(&data_d),
                                                    Some(&log_d),
                                                ) {
                                                    Ok(s) => s,
                                                    Err(e) => {
                                                        step_err = Some(e.to_string());
                                                        break;
                                                    }
                                                };
                                            if let Err(e) = executor.execute_mssql_sql(&sql).await {
                                                step_err = Some(e);
                                                break;
                                            }
                                            // Persist per-step LSN immediately (#113)!
                                            applied_steps += 1;
                                            cur_state.applied_full_guid =
                                                Some(full_step.backup_set_guid.clone());
                                            cur_state.applied_recovery_fork_id =
                                                Some(full_step.recovery_fork_id.clone());
                                            cur_state.applied_last_lsn =
                                                Some(step_meta.last_lsn.to_string());
                                            cur_state.covered_until_utc =
                                                Some(step_meta.backup_finish_utc);
                                            cur_state.applied_restore_mode = Some(if is_last {
                                                task.restore_mode
                                            } else {
                                                RestoreMirrorMode::NoRecovery
                                            });
                                            cur_state.last_applied_steps = applied_steps;
                                            state_store.upsert(cur_state.clone());
                                            save_standby_state_logged(state_store, data_dir);
                                        }
                                    }
                                    match step_err {
                                        Some(e) => Err(e),
                                        None => {
                                            reusable_full_chain = Some(files);
                                            Ok(())
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    };

    if let Err(err) = sync_res {
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_error = Some(err.clone());
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action,
            applied_steps,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(err),
        };
    }

    // Commit Spur 1 progress immediately so Spur 2 failures never lose standby LSN cursor.
    cur_state.applied_full_guid = Some(full_step.backup_set_guid.clone());
    cur_state.applied_recovery_fork_id = Some(full_step.recovery_fork_id.clone());
    cur_state.applied_last_lsn = Some(latest_step.last_lsn.to_string());
    cur_state.applied_backup_id = latest_backup_id;
    cur_state.covered_until_utc = Some(plan.covered_until_utc);
    cur_state.last_sync_utc = Some(now_utc);
    cur_state.applied_restore_mode = Some(task.restore_mode);
    cur_state.last_applied_steps = applied_steps;
    cur_state.last_error = None;

    // Spur 2: Isolated nightly / post-FULL restore + DBCC CHECKDB (DATA_PURITY) + guaranteed DROP!
    let mut checkdb_ran = false;
    let mut checkdb_passed = None;
    let mut checkdb_summary = None;
    let mut final_error = None;

    if should_run_checkdb(
        task,
        prev_state.as_ref(),
        &full_step.backup_set_guid,
        force_verify,
        now_utc,
    ) {
        checkdb_ran = true;
        let check_started = Instant::now();
        let check_db =
            build_safe_verification_db_name(target_db, DatabaseEngine::MsSql, "_DB2WORM_Check");
        let check_res: Result<(CheckDbReport, usize), String> = async {
            let files = if let Some(reused) = reusable_full_chain {
                reused
            } else {
                let verify_dir = work_dir.join("verify");
                stage_and_decrypt_chain_with_options(
                    backend,
                    &task.source_worm_subdir,
                    manifests,
                    Some(manifest_dirs),
                    &plan,
                    archiver,
                    archive_password,
                    &verify_dir,
                )
                .await
                .map_err(|e| format!("Failed staging chain for CHECKDB on '{source_db}': {e}"))?
            };
            let (data_d, log_d) = match cached_dirs {
                Some(pair) => pair,
                None => resolve_mssql_relocate_dirs(task, executor).await?,
            };
            let first_server_path =
                executor.translate_mssql_backup_path(Path::new(&files[0].1), work_dir);
            let logical_files = match cached_logical_files {
                Some(lf) => lf,
                None if !full_step.logical_files.is_empty() => full_step.logical_files.clone(),
                None => executor.read_mssql_filelist(&first_server_path).await?,
            };
            validate_mssql_relocated_moves(&check_db, &logical_files, &data_d, &log_d)?;

            // Clean any leftover check DB from a prior hard crash before restoring (propagating errors, #114).
            if executor.query_mssql_db_state(&check_db).await? != TargetDbState::NotFound {
                executor.drop_mssql_database(&check_db).await?;
            }

            let inner = async {
                for (idx, (kind, local_path)) in files.iter().enumerate() {
                    let is_first = idx == 0;
                    let is_last = idx + 1 == files.len();
                    let recovery = if is_last {
                        MsSqlStepRecovery::Recovery
                    } else {
                        MsSqlStepRecovery::NoRecovery
                    };
                    let server_path =
                        executor.translate_mssql_backup_path(Path::new(local_path), work_dir);
                    let use_checksum = plan.steps[idx].has_backup_checksums.unwrap_or(true);
                    let sql = build_mssql_restore_step_sql_with_checksum(
                        &check_db,
                        *kind,
                        &server_path,
                        &recovery,
                        false,
                        use_checksum,
                        if is_first {
                            logical_files.as_slice()
                        } else {
                            &[]
                        },
                        Some(&data_d),
                        Some(&log_d),
                    )
                    .map_err(|e| e.to_string())?;
                    executor.execute_mssql_sql(&sql).await?;
                }
                executor.run_mssql_checkdb(&check_db).await
            }
            .await;

            // ALWAYS drop temporary verification DB whether restore/CHECKDB succeeded or failed!
            if let Err(drop_err) = executor.drop_mssql_database(&check_db).await {
                warn!(check_db = %check_db, error = %drop_err, "Failed dropping temporary CHECKDB database");
            }
            inner.map(|report| (report, files.len()))
        }
        .await;

        let duration_secs = check_started.elapsed().as_secs();
        let attempted_at = Utc::now();
        cur_state.last_attempted_checkdb_full_guid = Some(full_step.backup_set_guid.clone());
        cur_state.last_attempted_checkdb_utc = Some(attempted_at);

        match check_res {
            Ok((report, files_restored)) => {
                let passed = report.passed;
                let summary_text = if passed {
                    format!(
                        "Live MS SQL restore + DBCC CHECKDB (DATA_PURITY) passed for '{source_db}' via '{check_db}' ({files_restored} file(s), 0 errors) in {duration_secs}s"
                    )
                } else {
                    format!(
                        "DBCC CHECKDB CORRUPTION DETECTED on '{source_db}' ({} issue(s)): {}",
                        report.issues.len(),
                        report.summary
                    )
                };
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    plan.covered_until_utc,
                    duration_secs,
                    files_restored,
                    passed,
                    &summary_text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(passed);
                cur_state.last_checkdb_summary = Some(summary_text.clone());
                if passed {
                    cur_state.verified_full_guid = Some(full_step.backup_set_guid.clone());
                } else {
                    cur_state.last_error = Some(summary_text.clone());
                    final_error = Some(summary_text.clone());
                }
                checkdb_passed = Some(passed);
                checkdb_summary = Some(summary_text);
            }
            Err(err) => {
                let summary_text = format!(
                    "Isolated restore / DBCC CHECKDB failed for '{source_db}' in {duration_secs}s: {err}"
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    plan.covered_until_utc,
                    duration_secs,
                    plan.steps.len(),
                    false,
                    &summary_text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(false);
                cur_state.last_checkdb_summary = Some(summary_text.clone());
                cur_state.last_error = Some(summary_text.clone());
                checkdb_passed = Some(false);
                checkdb_summary = Some(summary_text.clone());
                final_error = Some(summary_text);
            }
        }
    }

    state_store.upsert(cur_state);
    save_standby_state_logged(state_store, data_dir);

    StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action,
        applied_steps,
        covered_until_utc: Some(plan.covered_until_utc.to_rfc3339()),
        checkdb_ran,
        checkdb_passed,
        checkdb_summary,
        error: final_error,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_postgres_standby_db(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
) -> StandbyDbRunResult {
    let mut cur_state = prev_state.clone().unwrap_or_else(|| {
        StandbyDbState::empty(
            &task.id,
            source_key,
            source_db,
            target_db,
            DatabaseEngine::PostgreSql,
        )
    });
    cur_state.target_database = target_db.to_string();

    if let Some(promoted_at) = cur_state.promoted_at_utc {
        let msg = format!(
            "Standby database '{target_db}' was promoted at {} (failover fence active); refusing automatic overwrite.",
            promoted_at.to_rfc3339()
        );
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_error = Some(msg.clone());
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "refused_promoted".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(msg),
        };
    }

    let manifest = match select_latest_postgres_manifest(manifests, None) {
        Ok(m) => m,
        Err(err) => {
            let msg = format!("No PostgreSQL backup found for '{source_db}': {err}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let latest_id = manifest.backup_id.to_string();
    let up_to_date = prev_state
        .as_ref()
        .is_some_and(|p| p.applied_backup_id.as_deref() == Some(latest_id.as_str()));
    let need_verify =
        should_run_checkdb(task, prev_state.as_ref(), &latest_id, force_verify, now_utc);

    if up_to_date && !need_verify {
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_applied_steps = 0;
        cur_state.last_error = None;
        state_store.upsert(cur_state);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "up_to_date".to_string(),
            applied_steps: 0,
            covered_until_utc: Some(manifest.created_at_utc.to_rfc3339()),
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: None,
        };
    }

    let dump_path = match stage_and_decrypt_postgres_dump_with_options(
        backend,
        &task.source_worm_subdir,
        manifest,
        Some(manifest_dirs),
        archiver,
        archive_password,
        work_dir,
    )
    .await
    {
        Ok((dump, _)) => dump,
        Err(err) => {
            let msg = format!("Failed staging PostgreSQL dump for '{source_db}': {err}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let mut sync_action = "up_to_date".to_string();
    let mut applied_steps = 0usize;
    let mut checkdb_ran = false;
    let mut checkdb_passed = None;
    let mut checkdb_summary = None;
    let mut final_error = None;

    if !up_to_date {
        sync_action = "pg_restore".to_string();
        let sync_started = Instant::now();
        match executor
            .restore_and_verify_postgres(
                target_db,
                Path::new(&dump_path),
                task.overwrite_existing,
                false,
            )
            .await
        {
            Err(err) => {
                let duration_secs = sync_started.elapsed().as_secs();
                cur_state.last_sync_utc = Some(now_utc);
                cur_state.last_error = Some(err.clone());
                if need_verify {
                    let attempted_at = Utc::now();
                    cur_state.last_attempted_checkdb_full_guid = Some(latest_id);
                    cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_passed = Some(false);
                    cur_state.last_checkdb_summary = Some(err.clone());
                    record_standby_restore_test(
                        catalog,
                        op_id,
                        source_db,
                        manifest.created_at_utc,
                        duration_secs,
                        1,
                        false,
                        &err,
                    );
                }
                state_store.upsert(cur_state);
                save_standby_state_logged(state_store, data_dir);
                return StandbyDbRunResult {
                    source_database: source_db.to_string(),
                    target_database: target_db.to_string(),
                    sync_action,
                    applied_steps: 0,
                    covered_until_utc: None,
                    checkdb_ran: need_verify,
                    checkdb_passed: need_verify.then_some(false),
                    checkdb_summary: need_verify.then(|| err.clone()),
                    error: Some(err),
                };
            }
            Ok(detail) => {
                let duration_secs = sync_started.elapsed().as_secs();
                applied_steps = 1;
                cur_state.applied_backup_id = Some(latest_id.clone());
                cur_state.covered_until_utc = Some(manifest.created_at_utc);
                // Live pg_restore + relation verification already validated this dump; avoid redundant double-restore (#113)!
                if need_verify {
                    checkdb_ran = true;
                    let attempted_at = Utc::now();
                    let text = format!(
                        "Live PostgreSQL standby restore verified for '{source_db}' into '{target_db}' in {duration_secs}s: {detail}"
                    );
                    record_standby_restore_test(
                        catalog,
                        op_id,
                        source_db,
                        manifest.created_at_utc,
                        duration_secs,
                        1,
                        true,
                        &text,
                    );
                    cur_state.last_attempted_checkdb_full_guid = Some(latest_id.clone());
                    cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_passed = Some(true);
                    cur_state.last_checkdb_summary = Some(text.clone());
                    cur_state.verified_full_guid = Some(latest_id.clone());
                    checkdb_passed = Some(true);
                    checkdb_summary = Some(text);
                }
            }
        }
    }
    cur_state.last_sync_utc = Some(now_utc);
    cur_state.last_applied_steps = applied_steps;
    cur_state.last_error = None;

    // Isolated re-verification (e.g. `force_verify = true` or scheduled nightly check while mirror is already up-to-date).
    if up_to_date && need_verify {
        checkdb_ran = true;
        let started = Instant::now();
        let check_db = build_safe_verification_db_name(
            target_db,
            DatabaseEngine::PostgreSql,
            "_db2worm_check",
        );
        let res = executor
            .restore_and_verify_postgres(&check_db, Path::new(&dump_path), true, true)
            .await;
        let duration_secs = started.elapsed().as_secs();
        let attempted_at = Utc::now();
        cur_state.last_attempted_checkdb_full_guid = Some(latest_id.clone());
        cur_state.last_attempted_checkdb_utc = Some(attempted_at);
        match res {
            Ok(detail) => {
                let text = format!(
                    "Live PostgreSQL restore verified for '{source_db}' via '{check_db}' in {duration_secs}s: {detail}"
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    manifest.created_at_utc,
                    duration_secs,
                    1,
                    true,
                    &text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(true);
                cur_state.last_checkdb_summary = Some(text.clone());
                cur_state.verified_full_guid = Some(latest_id);
                checkdb_passed = Some(true);
                checkdb_summary = Some(text);
            }
            Err(err) => {
                let text = format!(
                    "Isolated PostgreSQL restore check failed for '{source_db}' in {duration_secs}s: {err}"
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    manifest.created_at_utc,
                    duration_secs,
                    1,
                    false,
                    &text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(false);
                cur_state.last_checkdb_summary = Some(text.clone());
                cur_state.last_error = Some(text.clone());
                checkdb_passed = Some(false);
                checkdb_summary = Some(text.clone());
                final_error = Some(text);
            }
        }
    }

    state_store.upsert(cur_state);
    save_standby_state_logged(state_store, data_dir);

    StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action,
        applied_steps,
        covered_until_utc: Some(manifest.created_at_utc.to_rfc3339()),
        checkdb_ran,
        checkdb_passed,
        checkdb_summary,
        error: final_error,
    }
}

fn step_recovery_for_mode(
    mode: RestoreMirrorMode,
    is_last: bool,
    data_dir: &str,
    target_db: &str,
) -> MsSqlStepRecovery {
    if !is_last {
        return MsSqlStepRecovery::NoRecovery;
    }
    match mode {
        RestoreMirrorMode::NoRecovery => MsSqlStepRecovery::NoRecovery,
        RestoreMirrorMode::Recovery => MsSqlStepRecovery::Recovery,
        RestoreMirrorMode::Standby => MsSqlStepRecovery::Standby {
            undo_file_path: build_standby_undo_path(data_dir, target_db),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn record_standby_restore_test(
    catalog: &Mutex<CatalogStore>,
    op_id: OperationId,
    database_name: &str,
    target_point_in_time_utc: DateTime<Utc>,
    duration_secs: u64,
    files_restored: usize,
    passed: bool,
    summary: &str,
) {
    // Mint a unique OperationId per database record so wildcard `*` standby tasks never overwrite
    // earlier databases' `RestoreTestRecord` rows (`operation_id` is PRIMARY KEY in SQLite, #113)!
    let record_op_id = OperationId::new();
    let rec = RestoreTestRecord {
        operation_id: record_op_id,
        database_name: database_name.to_string(),
        tested_at_utc: Utc::now(),
        target_point_in_time_utc,
        duration_secs,
        files_restored,
        checkdb_passed: passed,
        passed,
        summary: summary.to_string(),
    };
    if let Ok(cat) = catalog.lock() {
        let _ = cat.record_restore_test(&rec);
        let ev = if passed {
            AuditEvent::success(op_id, "standby.checkdb.passed", summary.to_string())
        } else {
            AuditEvent::failure(
                op_id,
                "standby.checkdb.failed",
                "E_CHECKDB_FAILED",
                summary.to_string(),
            )
        };
        let _ = cat.record_audit_event(&ev);
    }
}

/// Emergency Disaster-Recovery Failover: promotes MS SQL warm-standby database(s) from
/// `RESTORING` / `STANDBY` to read-write `ONLINE` (`RESTORE DATABASE [db] WITH RECOVERY`)
/// and persists a hard `promoted_at_utc` failover fence in `standby_state.json` so subsequent
/// scheduler polls can NEVER overwrite the promoted production database (#113).
pub async fn promote_standby_task_with_executor(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    data_dir: &Path,
    target_db_override: Option<&str>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
) -> StandbyPromoteSummary {
    let mut summary = StandbyPromoteSummary {
        operation_id: op_id,
        task_id: task.id.clone(),
        promoted_dbs: Vec::new(),
        failed_dbs: Vec::new(),
    };

    if target_conn.engine != DatabaseEngine::MsSql {
        summary.failed_dbs.push((
            task.id.clone(),
            "Emergency Promote (WITH RECOVERY) applies only to MS SQL warm-standby databases; PostgreSQL mirrors are already online."
                .to_string(),
        ));
        return summary;
    }

    let mut state_store = StandbyStateStore::load(data_dir);
    let targets: Vec<String> = if let Some(explicit) =
        target_db_override.map(str::trim).filter(|s| !s.is_empty())
    {
        vec![explicit.to_string()]
    } else {
        let from_state: Vec<String> = state_store
            .entries_for_task(&task.id)
            .into_iter()
            .map(|e| e.target_database.clone())
            .collect();
        if !from_state.is_empty() {
            from_state
        } else if let Some(explicit_target) = task
            .target_database_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            vec![explicit_target.to_string()]
        } else if task.source_database.trim() != "*" && !task.source_database.trim().is_empty() {
            vec![task.source_database.trim().to_string()]
        } else {
            Vec::new()
        }
    };

    if targets.is_empty() {
        summary.failed_dbs.push((
            task.id.clone(),
            "No standby target databases found to promote. Run a sync first or specify a target database."
                .to_string(),
        ));
        return summary;
    }

    let mut state_dirty = false;
    let promoted_now = Utc::now();
    for db in targets {
        let mut mark_promoted = false;
        match executor.query_mssql_db_state(&db).await {
            Ok(TargetDbState::Online) => {
                summary.promoted_dbs.push(db.clone());
                mark_promoted = true;
            }
            Ok(TargetDbState::NotFound) => {
                summary.failed_dbs.push((
                    db.clone(),
                    format!("Cannot promote '{db}': database does not exist on target SQL Server"),
                ));
            }
            Ok(state) => {
                if state == TargetDbState::Standby
                    && let Err(err) = executor.disconnect_mssql_sessions(&db).await
                {
                    summary.failed_dbs.push((db, err));
                    continue;
                }
                if let Err(err) = executor.promote_mssql_database(&db).await {
                    summary.failed_dbs.push((db, err));
                    continue;
                }
                match executor.query_mssql_db_state(&db).await {
                    Ok(TargetDbState::Online) => {
                        summary.promoted_dbs.push(db.clone());
                        mark_promoted = true;
                    }
                    Ok(other) => summary.failed_dbs.push((
                        db.clone(),
                        format!(
                            "Promote executed for '{db}', but database state is still {other:?}"
                        ),
                    )),
                    Err(err) => summary.failed_dbs.push((db.clone(), err)),
                }
            }
            Err(err) => summary.failed_dbs.push((db.clone(), err)),
        }

        if mark_promoted {
            let prefix = format!("{}::", task.id.trim().to_ascii_lowercase());
            let mut matched_any = false;
            for (k, entry) in &mut state_store.entries {
                if k.starts_with(&prefix) && entry.target_database.eq_ignore_ascii_case(&db) {
                    entry.promoted_at_utc = Some(promoted_now);
                    entry.last_error = None;
                    matched_any = true;
                    state_dirty = true;
                }
            }
            if !matched_any {
                let mut fenced =
                    StandbyDbState::empty(&task.id, &db, &db, &db, DatabaseEngine::MsSql);
                fenced.promoted_at_utc = Some(promoted_now);
                state_store.upsert(fenced);
                state_dirty = true;
            }
        }
    }

    if state_dirty {
        save_standby_state_logged(&state_store, data_dir);
    }

    summary
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use chrono::Utc;
    use db2worm_core::{
        BackupId, BackupKind, MANIFEST_SCHEMA_VERSION, MsSqlLsnMetadata, WormProtectionLevel,
    };
    use tempfile::tempdir;

    use super::*;

    fn sample_mssql_manifest() -> BackupManifest {
        let now = Utc::now();
        let id = BackupId::new();
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: id,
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
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "00000000-0000-0000-0000-000000000001".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "00000000-0000-0000-0000-000000000002".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            tool_version: "1.0.0-rc.4".to_string(),
            source_id: None,
            pg_globals_status: None,
        }
    }

    #[tokio::test]
    async fn health_snapshot_custom_scripts_and_standby_plans_work() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        cfg.server.min_free_disk_gb = 0;
        let snap = collect_host_health_snapshot(&cfg);
        assert!(snap.disk_healthy);
        assert!(!snap.local_ip.is_empty());
        assert!(!snap.warnings.is_empty());

        cfg.server.min_free_disk_gb = u64::MAX / 2;
        let low_disk = collect_host_health_snapshot(&cfg);
        assert!(!low_disk.disk_healthy);

        // Script resolver across all extensions (#93)
        assert!(
            resolve_script_invocation("pre.cmd")
                .0
                .to_ascii_lowercase()
                .contains("cmd")
        );
        assert!(
            resolve_script_invocation("pre.bat")
                .0
                .to_ascii_lowercase()
                .contains("cmd")
        );
        assert!(resolve_script_invocation("pre.sh").0.ends_with("sh"));
        assert!(
            resolve_script_invocation("pre.ps1")
                .0
                .to_ascii_lowercase()
                .contains("p")
        );
        assert_eq!(
            resolve_script_invocation("/usr/local/bin/hook").0,
            "/usr/local/bin/hook"
        );
        assert!(is_sensitive_env_key("DB2WORM_7Z_PASSWORD"));
        assert!(is_sensitive_env_key("MY_SECRET_TOKEN"));
        assert!(is_sensitive_env_key("PGPASSWORD"));
        assert!(is_sensitive_env_key("AWS_SECRET_ACCESS_KEY"));
        assert!(is_sensitive_env_key("AZURE_CLIENT_ID"));
        assert!(is_sensitive_env_key("SMTP_PASS"));
        assert!(!is_sensitive_env_key("PATH"));

        // Safe bounded verification DB names (#114): <= 63B PG, <= 128 chars MS SQL, never equal to base_db!
        let long_pg = "a".repeat(63);
        let safe_pg =
            build_safe_verification_db_name(&long_pg, DatabaseEngine::PostgreSql, "_RestoreTest");
        assert!(safe_pg.len() <= 63);
        assert!(safe_pg.ends_with("_RestoreTest"));
        assert!(!safe_pg.eq_ignore_ascii_case(&long_pg));
        let safe_pg_chk = build_safe_verification_db_name(
            "tenant.prod.db",
            DatabaseEngine::PostgreSql,
            "_db2worm_check",
        );
        assert!(safe_pg_chk.len() <= 63);
        assert!(!safe_pg_chk.contains('.'));
        let long_ms = "m".repeat(128);
        let safe_ms =
            build_safe_verification_db_name(&long_ms, DatabaseEngine::MsSql, "_DB2WORM_Check");
        assert!(safe_ms.len() <= 128);
        assert!(safe_ms.ends_with("_DB2WORM_Check"));
        assert!(!safe_ms.eq_ignore_ascii_case(&long_ms));

        // Without DB2WORM_SCRIPTS_DIR opt-in, run_custom_os_script fails closed (#93)
        if configured_scripts_dir().is_none() {
            assert!(run_custom_os_script("ok.sh", 5).await.is_err());
        }

        // Confinement, metacharacter rejection, directory rejection & outside-root rejection (#93)
        assert!(validate_script_path_in_root("", dir.path()).is_err());
        assert!(validate_script_path_in_root("a&calc.cmd", dir.path()).is_err());
        assert!(validate_script_path_in_root("nonexistent_script_xyz.cmd", dir.path()).is_err());
        assert!(
            validate_script_path_in_root(&dir.path().display().to_string(), dir.path()).is_err()
        );
        let outside_dir = tempfile::tempdir().unwrap();
        let outside_file = outside_dir.path().join("outside.sh");
        std::fs::write(&outside_file, "echo nope\n").unwrap();
        assert!(
            validate_script_path_in_root(&outside_file.display().to_string(), dir.path()).is_err()
        );

        // Real tiny local OS script execution strictly confined to dir.path()
        #[cfg(windows)]
        let (script_file, script_body) = (dir.path().join("ok.cmd"), "@echo hello-hook\r\n");
        #[cfg(not(windows))]
        let (script_file, script_body) = (dir.path().join("ok.sh"), "#!/bin/sh\necho hello-hook\n");
        std::fs::write(&script_file, script_body).unwrap();
        let out = run_custom_os_script_in_dir(&script_file.display().to_string(), dir.path(), 15)
            .await
            .unwrap();
        assert!(out.contains("hello-hook"));
        // Relative path resolves under allowed_root cleanly
        let rel_name = script_file.file_name().unwrap().to_string_lossy();
        let out_rel = run_custom_os_script_in_dir(&rel_name, dir.path(), 15)
            .await
            .unwrap();
        assert!(out_rel.contains("hello-hook"));

        // Non-zero exit script surfaces error & non-dir root is rejected (#93)
        #[cfg(windows)]
        let (fail_file, fail_body) = (
            dir.path().join("fail.cmd"),
            "@echo boom 1>&2\r\n@exit /b 3\r\n",
        );
        #[cfg(not(windows))]
        let (fail_file, fail_body) = (
            dir.path().join("fail.sh"),
            "#!/bin/sh\necho boom >&2\nexit 3\n",
        );
        std::fs::write(&fail_file, fail_body).unwrap();
        assert!(
            run_custom_os_script_in_dir(&fail_file.display().to_string(), dir.path(), 15)
                .await
                .is_err()
        );
        assert!(validate_script_path_in_root("ok.sh", &script_file).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link.sh");
            std::os::unix::fs::symlink(&script_file, &link).unwrap();
            assert!(validate_script_path_in_root(&link.display().to_string(), dir.path()).is_err());
        }

        // Standby plans for MS SQL (NoRecovery, Standby, Recovery) & PostgreSQL
        let mssql_conn = DbmsConnectionConfig {
            id: "mirror-sql".to_string(),
            name: "Standby SQL Server".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.50".to_string(),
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
        };
        let manifest = sample_mssql_manifest();
        let mut task = RestoreMirrorTaskConfig {
            id: "rt-mirror".to_string(),
            name: "ERP Standby".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "eazybusiness".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "mirror-sql".to_string(),
            target_database_name: Some("eazybusiness_Mirror".to_string()),
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: Some(PathBuf::from(r"D:\SQLData")),
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };

        let norec = build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
            .unwrap();
        assert!(norec.script_preview.contains("NORECOVERY"));
        assert!(!norec.script_preview.contains("DBCC CHECKDB"));
        assert!(norec.script_preview.contains("eazybusiness_Mirror"));

        // Preview MUST also succeed when overwrite_existing = false without emitting REPLACE (#113)!
        let mut no_overwrite_task = task.clone();
        no_overwrite_task.overwrite_existing = false;
        let no_overwrite_plan = build_standby_restore_plan(
            &no_overwrite_task,
            &mssql_conn,
            std::slice::from_ref(&manifest),
        )
        .unwrap();
        assert!(!no_overwrite_plan.script_preview.contains("REPLACE"));

        // Standby with single-quote in relocate_data_dir escapes safely & rejects newlines (#96)
        task.restore_mode = RestoreMirrorMode::Standby;
        task.relocate_data_dir = Some(PathBuf::from(r"D:\SQL'Data\"));
        let standby =
            build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
                .unwrap();
        assert!(
            standby
                .script_preview
                .contains(r"STANDBY = N'D:\SQL''Data\eazybusiness_Mirror_standby.undo'")
        );

        let mut bad_reloc = task.clone();
        bad_reloc.relocate_data_dir = Some(PathBuf::from("D:\\SQL\n!!whoami"));
        assert!(
            build_standby_restore_plan(&bad_reloc, &mssql_conn, std::slice::from_ref(&manifest))
                .is_err()
        );

        // Wildcard `*` ALWAYS uses deterministic prefix even with 1 DB, AND disambiguates same-name DBs from 2 servers (#113)!
        let mut second_manifest = manifest.clone();
        second_manifest.backup_id = BackupId::new();
        second_manifest.database_name = "mandant2".to_string();
        second_manifest.archive_file_name = "mandant2_full.7z".to_string();
        second_manifest.original_file_name = "mandant2.bak".to_string();
        let mut linux_multi = task.clone();
        linux_multi.source_database = "*".to_string();
        linux_multi.restore_mode = RestoreMirrorMode::Standby;
        linux_multi.relocate_data_dir = Some(PathBuf::from("/var/opt/mssql/standby/"));
        linux_multi.target_database_name = Some("Mirror".to_string());
        let single_wild =
            build_standby_restore_plan(&linux_multi, &mssql_conn, std::slice::from_ref(&manifest))
                .unwrap();
        assert_eq!(single_wild.target_database, "Mirror_eazybusiness");
        let multi_plan = build_standby_restore_plan(
            &linux_multi,
            &mssql_conn,
            &[manifest.clone(), second_manifest],
        )
        .unwrap();
        assert_eq!(multi_plan.step_count, 2);
        assert!(multi_plan.source_database.contains("eazybusiness"));
        assert!(multi_plan.source_database.contains("mandant2"));
        assert!(
            multi_plan
                .script_preview
                .contains("/var/opt/mssql/standby/Mirror_eazybusiness_standby.undo")
        );
        assert!(
            multi_plan
                .script_preview
                .contains("/var/tmp/db2worm-standby/")
        );
        // Two servers with identical DB name `erp` get distinct disambiguated standby targets (#113)
        let mut srv_a = manifest.clone();
        srv_a.database_name = "erp".to_string();
        srv_a.source_id = Some("mssql:srv-a:1433:-:erp".to_string());
        let mut srv_b = manifest.clone();
        srv_b.backup_id = BackupId::new();
        srv_b.database_name = "erp".to_string();
        srv_b.source_id = Some("mssql:srv-b:1433:-:erp".to_string());
        let mut collide_task = linux_multi.clone();
        collide_task.target_database_name = None;
        let collide_plan =
            build_standby_restore_plan(&collide_task, &mssql_conn, &[srv_a, srv_b]).unwrap();
        let collide_targets: Vec<&str> = collide_plan.target_database.split(", ").collect();
        assert_eq!(collide_targets.len(), 2);
        assert_ne!(collide_targets[0], collide_targets[1]);

        // Empty / mismatched manifests return clean errors
        assert!(build_standby_restore_plan(&task, &mssql_conn, &[]).is_err());
        let mut missing_db_task = task.clone();
        missing_db_task.source_database = "nonexistent".to_string();
        assert!(
            build_standby_restore_plan(
                &missing_db_task,
                &mssql_conn,
                std::slice::from_ref(&manifest)
            )
            .is_err()
        );

        task.restore_mode = RestoreMirrorMode::Recovery;
        task.relocate_data_dir = Some(PathBuf::from("  "));
        let rec = build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
            .unwrap();
        assert!(rec.script_preview.contains("RECOVERY"));
        assert!(rec.script_preview.contains("DBCC CHECKDB"));

        let mut pg_manifest = manifest;
        pg_manifest.engine = DatabaseEngine::PostgreSql;
        pg_manifest.database_name = "shopdb".to_string();
        pg_manifest.original_file_name = "shopdb_FULL.dump".to_string();
        pg_manifest.mssql_lsn = None;
        pg_manifest.pg_globals_status = Some(PgGlobalsStatus::Missing {
            reason: "permission denied".to_string(),
        });
        let pg_conn = DbmsConnectionConfig {
            id: "mirror-pg".to_string(),
            name: "Standby PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "10.0.0.51".to_string(),
            port: Some(5432),
            instance_name: None,
            windows_auth: false,
            username: Some("postgres".to_string()),
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        task.source_database = "shopdb".to_string();
        task.target_database_name = None;
        task.restore_mode = RestoreMirrorMode::NoRecovery;
        let pg_plan =
            build_standby_restore_plan(&task, &pg_conn, std::slice::from_ref(&pg_manifest))
                .unwrap();
        assert!(pg_plan.script_preview.contains("pg_restore"));
        assert!(!pg_plan.script_preview.contains("shopdb_globals.sql"));
        assert!(pg_plan.script_preview.contains("always finish online"));
        assert_eq!(pg_plan.target_database, "shopdb");

        pg_manifest.pg_globals_status = Some(PgGlobalsStatus::Included);
        task.restore_mode = RestoreMirrorMode::Recovery;
        let pg_with_globals = build_standby_restore_plan(&task, &pg_conn, &[pg_manifest]).unwrap();
        assert!(
            pg_with_globals
                .script_preview
                .contains("shopdb_globals.sql")
        );
    }

    struct MockStandbyExecutor {
        db_states: Mutex<BTreeMap<String, TargetDbState>>,
        executed_sql: Mutex<Vec<String>>,
        disconnected: Mutex<Vec<String>>,
        dropped: Mutex<Vec<String>>,
        promoted: Mutex<Vec<String>>,
        pg_calls: Mutex<Vec<(String, bool, bool)>>,
        inject_checkdb_corruption: Mutex<bool>,
        inject_checkdb_exec_err: Mutex<bool>,
        inject_pg_err: Mutex<bool>,
        fail_query_state: Mutex<bool>,
    }

    impl MockStandbyExecutor {
        fn new() -> Self {
            Self {
                db_states: Mutex::new(BTreeMap::new()),
                executed_sql: Mutex::new(Vec::new()),
                disconnected: Mutex::new(Vec::new()),
                dropped: Mutex::new(Vec::new()),
                promoted: Mutex::new(Vec::new()),
                pg_calls: Mutex::new(Vec::new()),
                inject_checkdb_corruption: Mutex::new(false),
                inject_checkdb_exec_err: Mutex::new(false),
                inject_pg_err: Mutex::new(false),
                fail_query_state: Mutex::new(false),
            }
        }
    }

    #[async_trait]
    impl StandbyTargetExecutor for MockStandbyExecutor {
        async fn query_mssql_db_state(&self, db_name: &str) -> Result<TargetDbState, String> {
            if *self.fail_query_state.lock().unwrap() {
                return Err("simulated SQL connect timeout".to_string());
            }
            Ok(self
                .db_states
                .lock()
                .unwrap()
                .get(&db_name.to_ascii_lowercase())
                .cloned()
                .unwrap_or(TargetDbState::NotFound))
        }

        async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
            Ok((
                r"D:\SQLDefault\Data".to_string(),
                r"E:\SQLDefault\Log".to_string(),
            ))
        }

        async fn read_mssql_filelist(
            &self,
            _server_backup_path: &str,
        ) -> Result<Vec<MsSqlLogicalFile>, String> {
            Ok(vec![
                MsSqlLogicalFile {
                    logical_name: "eazy_Data".to_string(),
                    physical_name: r"C:\Old\eazy.mdf".to_string(),
                    file_type: "D".to_string(),
                },
                MsSqlLogicalFile {
                    logical_name: "eazy_Log".to_string(),
                    physical_name: r"C:\Old\eazy_log.ldf".to_string(),
                    file_type: "L".to_string(),
                },
            ])
        }

        async fn disconnect_mssql_sessions(&self, db_name: &str) -> Result<(), String> {
            self.disconnected.lock().unwrap().push(db_name.to_string());
            Ok(())
        }

        async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String> {
            self.executed_sql.lock().unwrap().push(sql.to_string());
            // Track simulated state transitions from executed RESTORE statements (skip leading `USE [master];`)
            let restore_slice = sql.find("RESTORE ").map(|i| &sql[i..]).unwrap_or(sql);
            if let Some(start) = restore_slice.find('[')
                && let Some(end) = restore_slice[start + 1..].find(']')
            {
                let db = restore_slice[start + 1..start + 1 + end].to_ascii_lowercase();
                let next_state = if sql.contains("WITH STANDBY") || sql.contains(", STANDBY =") {
                    TargetDbState::Standby
                } else if sql.contains("NORECOVERY") {
                    TargetDbState::Restoring
                } else {
                    TargetDbState::Online
                };
                self.db_states.lock().unwrap().insert(db, next_state);
            }
            Ok(())
        }

        async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String> {
            if *self.inject_checkdb_exec_err.lock().unwrap() {
                return Err("simulated CHECKDB transport failure".to_string());
            }
            if *self.inject_checkdb_corruption.lock().unwrap() {
                return Ok(CheckDbReport {
                    database_name: db_name.to_string(),
                    passed: false,
                    issues: vec![db2worm_db_mssql::CheckDbIssue {
                        error: 8939,
                        level: 16,
                        state: 98,
                        message: "Table error: Object ID 100, page (1:512) Test failed".to_string(),
                        repair_level: Some("repair_allow_data_loss".to_string()),
                    }],
                    summary: "Err 8939 (Lv 16): Table error: Object ID 100".to_string(),
                });
            }
            Ok(CheckDbReport {
                database_name: db_name.to_string(),
                passed: true,
                issues: Vec::new(),
                summary: format!("DBCC CHECKDB ({db_name}) completed with 0 errors."),
            })
        }

        async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String> {
            self.dropped.lock().unwrap().push(db_name.to_string());
            self.db_states
                .lock()
                .unwrap()
                .remove(&db_name.to_ascii_lowercase());
            Ok(())
        }

        async fn promote_mssql_database(&self, db_name: &str) -> Result<(), String> {
            self.promoted.lock().unwrap().push(db_name.to_string());
            self.db_states
                .lock()
                .unwrap()
                .insert(db_name.to_ascii_lowercase(), TargetDbState::Online);
            Ok(())
        }

        async fn restore_and_verify_postgres(
            &self,
            target_db: &str,
            _dump_path: &Path,
            overwrite_existing: bool,
            drop_after: bool,
        ) -> Result<String, String> {
            self.pg_calls.lock().unwrap().push((
                target_db.to_string(),
                overwrite_existing,
                drop_after,
            ));
            if *self.inject_pg_err.lock().unwrap() {
                return Err("simulated pg_restore failure".to_string());
            }
            Ok(format!("pg_restore verified {target_db} (12 relations)"))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_test_archive(
        backend: &dyn StorageBackend,
        archiver: &SevenZipArchiver,
        subdir: &str,
        db_name: &str,
        engine: DatabaseEngine,
        kind: BackupKind,
        original_file_name: &str,
        payload: &[u8],
        pw: &SecretString,
        created_at: DateTime<Utc>,
        lsn: Option<MsSqlLsnMetadata>,
    ) -> BackupManifest {
        let tmp = tempdir().unwrap();
        let native_path = tmp.path().join(original_file_name);
        std::fs::write(&native_path, payload).unwrap();
        let backup_id = BackupId::new();
        let archive_name = format!(
            "{}_{}_{}.7z",
            sanitize_identifier(db_name),
            kind.as_str(),
            backup_id
        );
        let archive_path = tmp.path().join(&archive_name);
        let packed = archiver
            .compress_file(&native_path, &archive_path, Some(pw))
            .await
            .unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id,
            engine,
            database_name: db_name.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: created_at,
            created_at_epoch: created_at.timestamp(),
            archive_file_name: archive_name,
            archive_size_bytes: packed.archive_size_bytes,
            archive_sha256: packed.archive_sha256,
            original_file_name: original_file_name.to_string(),
            original_size_bytes: payload.len() as u64,
            encrypted: packed.encrypted,
            header_encrypted: packed.header_encrypted,
            compression_level: packed.compression_level,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: lsn,
            tool_version: "1.0.0-rc.4".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        db2worm_storage::upload_backup_atomic(backend, subdir, &archive_path, &manifest)
            .await
            .unwrap();
        manifest
    }

    #[test]
    fn incremental_planner_checkdb_policy_and_state_store_cover_all_branches() {
        use chrono::TimeZone;

        let dir = tempdir().unwrap();
        assert!(StandbyStateStore::load(dir.path()).entries.is_empty());

        let now = Utc.with_ymd_and_hms(2026, 12, 18, 3, 15, 0).unwrap();
        let step_full = BackupHeaderInfo {
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            first_lsn: 100,
            last_lsn: 200,
            checkpoint_lsn: 150,
            database_backup_lsn: 100,
            backup_set_guid: "guid-full-1".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            backup_start_utc: now,
            backup_finish_utc: now,
            is_damaged: false,
            file_path: "erp_full.7z".to_string(),
            server_utc_offset_minutes: None,
            logical_files: Vec::new(),
            has_backup_checksums: Some(true),
        };
        let step_diff = BackupHeaderInfo {
            backup_kind: BackupKind::Diff,
            first_lsn: 200,
            last_lsn: 300,
            differential_base_guid: Some("guid-full-1".to_string()),
            backup_set_guid: "guid-diff-1".to_string(),
            file_path: "erp_diff.7z".to_string(),
            ..step_full.clone()
        };
        let step_log = BackupHeaderInfo {
            backup_kind: BackupKind::Log,
            first_lsn: 300,
            last_lsn: 400,
            backup_set_guid: "guid-log-1".to_string(),
            file_path: "erp_log.7z".to_string(),
            ..step_full.clone()
        };

        let empty_plan = RestorePlan {
            database_name: "erp".to_string(),
            steps: Vec::new(),
            stop_at_utc: None,
            covered_until_utc: now,
        };
        assert_eq!(
            plan_incremental_standby_sync(
                &empty_plan,
                None,
                TargetDbState::NotFound,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::UpToDate
        );

        let full_chain = RestorePlan {
            database_name: "erp".to_string(),
            steps: vec![step_full.clone(), step_diff.clone(), step_log.clone()],
            stop_at_utc: None,
            covered_until_utc: now,
        };

        // Recovery mode re-seeds unless online + matching GUID + LSN
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                None,
                TargetDbState::Online,
                RestoreMirrorMode::Recovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        let mut st = StandbyDbState::empty("t1", "erp", "erp", "erp", DatabaseEngine::MsSql);
        st.applied_full_guid = Some("GUID-FULL-1".to_string()); // uppercase verifies case-insensitive match (#113)
        st.applied_recovery_fork_id = Some("FORK-1".to_string());
        st.applied_last_lsn = Some("400".to_string());
        st.covered_until_utc = Some(now);
        st.last_sync_utc = Some(now);
        st.last_applied_steps = 3;
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Online,
                RestoreMirrorMode::Recovery
            ),
            StandbySyncDecision::UpToDate
        );

        // NoRecovery / Standby state transitions & failover fence (#113)
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::NotFound,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        // Previously mirrored standby DB found ONLINE MUST refuse automatic overwrite (#113)!
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Online,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::RefusedPromotedOrOnline { .. }
        ));
        // Explicit `promoted_at_utc` fence refuses overwrite even in Recovery mode or when NotFound (#113)!
        let mut promoted_st = st.clone();
        promoted_st.promoted_at_utc = Some(now);
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&promoted_st),
                TargetDbState::Online,
                RestoreMirrorMode::Recovery
            ),
            StandbySyncDecision::RefusedPromotedOrOnline { .. }
        ));
        // Switching Restoring -> Standby with no new logs emits TransitionToStandby (#113)!
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Restoring,
                RestoreMirrorMode::Standby
            ),
            StandbySyncDecision::TransitionToStandby
        );
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                None,
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::UpToDate
        );

        // Incremental LOG tail (LSN 300 -> 400)
        st.applied_last_lsn = Some("300".to_string());
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Standby,
                RestoreMirrorMode::Standby
            ),
            StandbySyncDecision::ApplyIncremental {
                steps: vec![step_log.clone()]
            }
        );

        // Incremental DIFF + LOG tail (LSN 200 -> 300..400)
        st.applied_last_lsn = Some("200".to_string());
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::ApplyIncremental {
                steps: vec![step_diff.clone(), step_log.clone()]
            }
        );

        // LSN continuity gap triggers safe FullReseed
        let gapped_log = BackupHeaderInfo {
            first_lsn: 350,
            last_lsn: 450,
            ..step_log.clone()
        };
        let gapped_chain = RestorePlan {
            database_name: "erp".to_string(),
            steps: vec![step_full.clone(), gapped_log],
            stop_at_utc: None,
            covered_until_utc: now,
        };
        st.applied_last_lsn = Some("200".to_string());
        assert!(matches!(
            plan_incremental_standby_sync(
                &gapped_chain,
                Some(&st),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));

        // GUID / Fork / Missing-LSN mismatches trigger FullReseed
        let mut bad_guid = st.clone();
        bad_guid.applied_full_guid = Some("old-guid".to_string());
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&bad_guid),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        let mut bad_fork = st.clone();
        bad_fork.applied_recovery_fork_id = Some("other-fork".to_string());
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&bad_fork),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        let mut bad_lsn = st.clone();
        bad_lsn.applied_last_lsn = None;
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&bad_lsn),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));

        // should_run_checkdb & standby_task_is_due + StandbyStateStore persistence
        let mut task = RestoreMirrorTaskConfig {
            id: "t1".to_string(),
            name: "ERP Standby".to_string(),
            target_connection_id: "sql-b".to_string(),
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
            ..Default::default()
        };
        assert!(should_run_checkdb(&task, None, "guid-full-1", false, now));
        st.verified_full_guid = Some("guid-full-1".to_string());
        st.last_checkdb_utc = Some(now);
        assert!(!should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-1",
            false,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-1",
            true,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-2",
            false,
            now
        ));
        // Failed CHECKDB cooldown suppresses immediate 10-min re-loops on the same FULL (#113)!
        let mut failed_chk = st.clone();
        failed_chk.verified_full_guid = None;
        failed_chk.last_attempted_checkdb_full_guid = Some("guid-full-2".to_string());
        failed_chk.last_attempted_checkdb_utc = Some(now - chrono::Duration::minutes(10));
        assert!(!should_run_checkdb(
            &task,
            Some(&failed_chk),
            "guid-full-2",
            false,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&failed_chk),
            "guid-full-2",
            false,
            now + chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS)
        ));

        task.checkdb_hour_utc = Some(3);
        assert!(!should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-1",
            false,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-2",
            false,
            now
        ));
        // Scheduled checkdb_hour_utc suppresses repeat attempts on the same UTC day and retries next day (#113)!
        let mut failed_chk_day = st.clone();
        failed_chk_day.verified_full_guid = None;
        failed_chk_day.last_attempted_checkdb_full_guid = Some("guid-full-2".to_string());
        failed_chk_day.last_attempted_checkdb_utc = Some(now - chrono::Duration::minutes(10));
        assert!(!should_run_checkdb(
            &task,
            Some(&failed_chk_day),
            "guid-full-2",
            false,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&failed_chk_day),
            "guid-full-2",
            false,
            now + chrono::Duration::days(1)
        ));
        let wrong_hour = Utc.with_ymd_and_hms(2026, 12, 18, 4, 0, 0).unwrap();
        assert!(!should_run_checkdb(
            &task,
            None,
            "guid-full-1",
            false,
            wrong_hour
        ));

        task.verify_checkdb = false;
        assert!(!should_run_checkdb(&task, None, "guid-full-1", false, now));
        assert!(should_run_checkdb(&task, None, "guid-full-1", true, now));

        // StateStore save + reload + due checks
        let mut store = StandbyStateStore::default();
        store.upsert(st.clone());
        store.save(dir.path()).unwrap();
        let loaded = StandbyStateStore::load(dir.path());
        assert_eq!(loaded.entries_for_task("t1").len(), 1);
        assert!(loaded.get("t1", "erp").is_some());

        task.enabled = false;
        assert!(!standby_task_is_due(&task, &loaded, None, now));
        task.enabled = true;
        assert!(!standby_task_is_due(&task, &loaded, None, now));
        let later = now + chrono::Duration::minutes(11);
        assert!(standby_task_is_due(&task, &loaded, None, later));
        assert!(!standby_task_is_due(
            &task,
            &loaded,
            Some(now + chrono::Duration::minutes(5)),
            later
        ));

        // Nightly checkdb hour triggers even with poll_interval_minutes = 0
        task.poll_interval_minutes = 0;
        task.verify_checkdb = true;
        task.checkdb_hour_utc = Some(3);
        let next_day = Utc.with_ymd_and_hms(2026, 12, 19, 3, 5, 0).unwrap();
        assert!(standby_task_is_due(&task, &loaded, None, next_day));
        assert!(!standby_task_is_due(
            &task,
            &loaded,
            Some(next_day - chrono::Duration::minutes(5)),
            next_day
        ));

        assert_eq!(
            build_standby_undo_path(r"D:\SQL\", "eazybusiness"),
            r"D:\SQL\eazybusiness_standby.undo"
        );
        assert_eq!(
            build_standby_undo_path("/var/opt/mssql/", "eazybusiness"),
            "/var/opt/mssql/eazybusiness_standby.undo"
        );
    }

    #[tokio::test]
    async fn live_standby_sync_checkdb_corruption_and_failover_promote_work_e2e() {
        let Ok(sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let pw = SecretString::new("StandbyTestPass#2026!".to_string());
        let executor = MockStandbyExecutor::new();

        let mssql_conn = DbmsConnectionConfig {
            id: "sql-b".to_string(),
            name: "Hotspare SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.50".to_string(),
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
        };
        let mut task = RestoreMirrorTaskConfig {
            id: "rt-erp".to_string(),
            name: "ERP Hotspare".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "sql-b".to_string(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };

        // Empty WORM folder surfaces clear error
        let empty_run = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(!empty_run.failed_dbs.is_empty());

        // 1) Publish encrypted FULL -> FullReseed + automatic isolated DBCC CHECKDB PASS + DROP!
        let t0 = Utc::now() - chrono::Duration::minutes(30);
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "eazybusiness",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            "eazybusiness_FULL.bak",
            b"MSSQL-FULL-PAYLOAD-BYTES",
            &pw,
            t0,
            Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-full-001".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;

        let run1 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run1.failed_dbs.is_empty(), "{:?}", run1.failed_dbs);
        assert_eq!(run1.succeeded_dbs, vec!["eazybusiness"]);
        assert_eq!(run1.results[0].sync_action, "full_reseed");
        assert_eq!(run1.results[0].applied_steps, 1);
        assert!(run1.results[0].checkdb_ran);
        assert_eq!(run1.results[0].checkdb_passed, Some(true));
        // Isolated check DB MUST have been dropped cleanly
        assert!(
            executor
                .dropped
                .lock()
                .unwrap()
                .contains(&"eazybusiness_DB2WORM_Check".to_string())
        );
        // Catalog MUST hold a real passing RestoreTestRecord!
        let tests = catalog.lock().unwrap().list_restore_tests(5).unwrap();
        assert_eq!(tests.len(), 1);
        assert!(tests[0].passed && tests[0].checkdb_passed);

        // 2) Immediate second run is UpToDate & skips redundant CHECKDB
        let run2 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run2.failed_dbs.is_empty());
        assert_eq!(run2.results[0].sync_action, "up_to_date");
        assert!(!run2.results[0].checkdb_ran);

        // 3) Publish incremental LOG (200..300) -> ONLY LOG applied incrementally, no re-seed!
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "eazybusiness",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            "eazybusiness_LOG.trn",
            b"MSSQL-LOG-1-BYTES",
            &pw,
            t0 + chrono::Duration::minutes(10),
            Some(MsSqlLsnMetadata {
                first_lsn: "200".to_string(),
                last_lsn: "300".to_string(),
                checkpoint_lsn: "250".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-log-001".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;
        task.restore_mode = RestoreMirrorMode::Standby;
        let run3 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run3.failed_dbs.is_empty(), "{:?}", run3.failed_dbs);
        assert_eq!(run3.results[0].sync_action, "incremental");
        assert_eq!(run3.results[0].applied_steps, 1);
        assert!(!run3.results[0].checkdb_ran);

        // 4) Next LOG onto STANDBY DB disconnects sessions before applying!
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "eazybusiness",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            "eazybusiness_LOG.trn",
            b"MSSQL-LOG-2-BYTES",
            &pw,
            t0 + chrono::Duration::minutes(20),
            Some(MsSqlLsnMetadata {
                first_lsn: "300".to_string(),
                last_lsn: "400".to_string(),
                checkpoint_lsn: "350".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-log-002".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;
        let run4 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run4.failed_dbs.is_empty(), "{:?}", run4.failed_dbs);
        assert_eq!(run4.results[0].sync_action, "incremental");
        assert!(
            executor
                .disconnected
                .lock()
                .unwrap()
                .contains(&"eazybusiness".to_string())
        );

        // 5) Inject DBCC CHECKDB corruption (Err 8939) + force_verify -> fails loudly AND drops check DB!
        *executor.inject_checkdb_corruption.lock().unwrap() = true;
        let drops_before = executor.dropped.lock().unwrap().len();
        let run5 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert_eq!(run5.failed_dbs.len(), 1);
        assert!(run5.failed_dbs[0].1.contains("8939"));
        assert_eq!(run5.results[0].checkdb_passed, Some(false));
        assert!(executor.dropped.lock().unwrap().len() > drops_before);
        *executor.inject_checkdb_corruption.lock().unwrap() = false;

        // 5b) Inject CHECKDB transport error -> still drops check DB & records failed RestoreTestRecord
        *executor.inject_checkdb_exec_err.lock().unwrap() = true;
        let run5b = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert_eq!(run5b.failed_dbs.len(), 1);
        *executor.inject_checkdb_exec_err.lock().unwrap() = false;

        // 6) Emergency Failover Promote: STANDBY -> ONLINE!
        let promo = promote_standby_task_with_executor(
            &task,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(promo.failed_dbs.is_empty(), "{:?}", promo.failed_dbs);
        assert_eq!(promo.promoted_dbs, vec!["eazybusiness"]);
        // Second promote is idempotent on ONLINE DB
        let promo_again = promote_standby_task_with_executor(
            &task,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(promo_again.promoted_dbs, vec!["eazybusiness"]);
        // Promoting a missing DB returns clean failure
        let promo_missing = promote_standby_task_with_executor(
            &task,
            &mssql_conn,
            &data_dir,
            Some("ghost_db"),
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(promo_missing.failed_dbs.len(), 1);

        // 7) Promoted DB MUST refuse automatic sync even when overwrite_existing = true (#113 P0)!
        let refused_promoted = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(refused_promoted.failed_dbs.len(), 1);
        assert_eq!(refused_promoted.results[0].sync_action, "refused_promoted");
        assert!(refused_promoted.failed_dbs[0].1.contains("failover fence"));

        // Clear promoted fence + state to test overwrite_existing = false against an existing DB
        let mut fresh_store = StandbyStateStore::load(&data_dir);
        fresh_store.entries.clear();
        fresh_store.save(&data_dir).unwrap();
        task.overwrite_existing = false;
        let blocked = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(blocked.failed_dbs.len(), 1);
        assert!(
            blocked.failed_dbs[0]
                .1
                .contains("overwrite_existing = false")
        );
        task.overwrite_existing = true;

        // 8) Broken LSN chain (gap 400 -> 900) alerts loudly with fallback hint
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "eazybusiness",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            "eazybusiness_LOG.trn",
            b"MSSQL-LOG-GAP",
            &pw,
            t0 + chrono::Duration::minutes(25),
            Some(MsSqlLsnMetadata {
                first_lsn: "900".to_string(),
                last_lsn: "950".to_string(),
                checkpoint_lsn: "910".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-log-gap".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;
        let gap_run = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(gap_run.failed_dbs.len(), 1);
        assert_eq!(gap_run.results[0].sync_action, "chain_error");
        assert!(gap_run.failed_dbs[0].1.contains("best intact fallback"));

        // 9) PostgreSQL standby sync + isolated drop_after verify + UpToDate + Promote rejection
        let pg_conn = DbmsConnectionConfig {
            id: "pg-b".to_string(),
            name: "Standby PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "10.0.0.51".to_string(),
            port: Some(5432),
            instance_name: None,
            windows_auth: false,
            username: Some("postgres".to_string()),
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let pg_task = RestoreMirrorTaskConfig {
            id: "rt-pg".to_string(),
            name: "Shop PG Standby".to_string(),
            target_connection_id: "pg-b".to_string(),
            source_database: "shopdb".to_string(),
            ..Default::default()
        };
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "shopdb",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            "shopdb_FULL.dump",
            b"PGDMP\x01\x0e\x00test-pg-custom-dump",
            &pw,
            t0,
            None,
        )
        .await;
        let pg_run1 = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(pg_run1.failed_dbs.is_empty(), "{:?}", pg_run1.failed_dbs);
        assert_eq!(pg_run1.results[0].sync_action, "pg_restore");
        assert_eq!(pg_run1.results[0].checkdb_passed, Some(true));
        let pg_calls = executor.pg_calls.lock().unwrap().clone();
        // Single live restore+verify avoids wasteful PG double-restore on initial sync (#113)!
        assert_eq!(pg_calls.len(), 1);
        assert_eq!(pg_calls[0], ("shopdb".to_string(), true, false));

        // Second PG run is UpToDate
        let pg_run2 = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_run2.results[0].sync_action, "up_to_date");

        // Forced re-verify on an up-to-date PG mirror runs isolated `_db2worm_check` with drop_after = true!
        let pg_force = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert!(pg_force.failed_dbs.is_empty(), "{:?}", pg_force.failed_dbs);
        assert!(pg_force.results[0].checkdb_ran);
        assert_eq!(
            executor.pg_calls.lock().unwrap().last().cloned(),
            Some(("shopdb_db2worm_check".to_string(), true, true))
        );

        // PG promote returns clear diagnostic
        let pg_promo = promote_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_promo.failed_dbs.len(), 1);

        // PG verify failure path records failed RestoreTestRecord
        *executor.inject_pg_err.lock().unwrap() = true;
        let pg_fail = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_fail.failed_dbs.len(), 1);
        assert_eq!(pg_fail.results[0].checkdb_passed, Some(false));
        *executor.inject_pg_err.lock().unwrap() = false;

        // PG promoted failover fence refuses automatic overwrite (#113, lines 2106-2126)
        {
            let mut st_pg = StandbyStateStore::load(&data_dir);
            if let Some(entry) = st_pg.get(&pg_task.id, "shopdb").cloned() {
                let mut fenced = entry;
                fenced.promoted_at_utc = Some(Utc::now());
                st_pg.upsert(fenced);
                st_pg.save(&data_dir).unwrap();
            }
        }
        let pg_fenced = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_fenced.results[0].sync_action, "refused_promoted");
        assert_eq!(pg_fenced.failed_dbs.len(), 1);

        // PG wrong password staging error path (lines 2186-2202)
        let mut pg_task_wrong_pw = pg_task.clone();
        pg_task_wrong_pw.id = "rt-pg-badpw".to_string();
        let bad_pw = SecretString::new("WrongPassphrase!00");
        let pg_bad_pw = execute_standby_task_with_executor(
            &pg_task_wrong_pw,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&bad_pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_bad_pw.results[0].sync_action, "error");
        assert_eq!(pg_bad_pw.failed_dbs.len(), 1);

        // Query-state transport failure & promote-with-empty-state fallbacks
        *executor.fail_query_state.lock().unwrap() = true;
        let fresh_task = RestoreMirrorTaskConfig {
            id: "rt-fresh".to_string(),
            name: "Fresh".to_string(),
            target_connection_id: "sql-b".to_string(),
            source_database: "*".to_string(),
            restore_mode: RestoreMirrorMode::Recovery,
            ..Default::default()
        };
        let promo_empty = promote_standby_task_with_executor(
            &fresh_task,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(promo_empty.failed_dbs.len(), 1);

        let mut named_fresh = fresh_task.clone();
        named_fresh.source_database = "eazybusiness".to_string();
        let promo_err = promote_standby_task_with_executor(
            &named_fresh,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(promo_err.failed_dbs.len(), 1);

        let mut state_err_task = task.clone();
        state_err_task.source_database = "eazybusiness".to_string();
        let _ = execute_standby_task_with_executor(
            &state_err_task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        *executor.fail_query_state.lock().unwrap() = false;

        // Recovery mode step helper check
        assert_eq!(
            step_recovery_for_mode(RestoreMirrorMode::Recovery, true, r"D:\SQL", "db"),
            MsSqlStepRecovery::Recovery
        );
        assert_eq!(
            step_recovery_for_mode(RestoreMirrorMode::Recovery, false, r"D:\SQL", "db"),
            MsSqlStepRecovery::NoRecovery
        );
    }

    #[tokio::test]
    async fn standby_wildcard_records_distinct_restore_tests_persists_partial_lsn_and_supports_raw_format()
     {
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let executor = MockStandbyExecutor::new();

        // Publish TWO raw unarchived (`ArchiveFormat::None`) MS SQL FULL backups for two DBs — ZERO 7-Zip needed (#115)!
        let t0 = Utc::now() - chrono::Duration::minutes(30);
        for (db_name, guid) in [("db_alpha", "guid-alpha-1"), ("db_beta", "guid-beta-1")] {
            let tmp = tempdir().unwrap();
            let raw_file = tmp.path().join(format!("{db_name}_FULL.bak"));
            std::fs::write(&raw_file, b"RAW-MSSQL-FULL-PAYLOAD").unwrap();
            let (sha, sz) = db2worm_core::sha256_file(&raw_file).unwrap();
            let backup_id = BackupId::new();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id,
                engine: DatabaseEngine::MsSql,
                database_name: db_name.to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: false,
                created_at_utc: t0,
                created_at_epoch: t0.timestamp(),
                archive_file_name: format!("{db_name}_FULL_{backup_id}.bak"),
                archive_size_bytes: sz,
                archive_sha256: sha,
                original_file_name: format!("{db_name}_FULL.bak"),
                original_size_bytes: sz,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "200".to_string(),
                    checkpoint_lsn: "150".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: guid.to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-raw-1".to_string(),
                    is_damaged: false,
                    has_backup_checksums: Some(false),
                    ..Default::default()
                }),
                tool_version: "1.0.0-rc.4".to_string(),
                source_id: None,
                pg_globals_status: None,
            };
            db2worm_storage::upload_backup_atomic(&backend, "DB2WORM", &raw_file, &m)
                .await
                .unwrap();
        }

        let mssql_conn = DbmsConnectionConfig {
            id: "sql-raw".to_string(),
            name: "Raw Standby SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.55".to_string(),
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
        };
        let task = RestoreMirrorTaskConfig {
            id: "rt-raw".to_string(),
            name: "Raw Wildcard Standby".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "sql-raw".to_string(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };

        // Run with `archiver = None`! Both DBs sync, CHECKDB runs with NO `CHECKSUM` (avoiding Msg 3187),
        // and BOTH DBs get distinct `RestoreTestRecord` rows in SQLite (#113, #115, #122)!
        let run = execute_standby_task_with_executor_opt(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run.failed_dbs.is_empty(), "{:?}", run.failed_dbs);
        assert_eq!(run.succeeded_dbs.len(), 2);
        let recorded = catalog.lock().unwrap().list_restore_tests(10).unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "wildcard standby MUST store distinct RestoreTestRecord per DB (#113)"
        );
        assert!(
            executor
                .executed_sql
                .lock()
                .unwrap()
                .iter()
                .all(|sql| !sql.contains("CHECKSUM")),
            "backups with has_backup_checksums=false MUST omit WITH CHECKSUM"
        );

        // validate_mssql_relocated_moves fail-closed checks (#114)
        assert!(validate_mssql_relocated_moves("db_check", &[], r"D:\Data", r"D:\Log").is_err());
        let lf = vec![MsSqlLogicalFile {
            logical_name: "prod_Data".to_string(),
            physical_name: r"D:\Data\db_check_0.mdf".to_string(),
            file_type: "D".to_string(),
        }];
        assert!(validate_mssql_relocated_moves("db_check", &lf, "", r"D:\Log").is_err());
        assert!(
            validate_mssql_relocated_moves("db_check", &lf, r"D:\Data", r"D:\Log")
                .unwrap_err()
                .contains("collides with source physical path")
        );

        // Cover safe verification DB naming, disambiguation, state store corrupt load,
        // promoted-task scheduling fence, and TransitionToStandby / already-existing check DB guards.
        let long_pg = "a".repeat(70);
        let pg_check =
            build_safe_verification_db_name(&long_pg, DatabaseEngine::PostgreSql, "_DB2WORM_Check");
        assert!(pg_check.len() <= 63 && !pg_check.eq_ignore_ascii_case(&long_pg));
        let empty_suf = build_safe_verification_db_name("!!!", DatabaseEngine::MsSql, "");
        assert!(empty_suf.len() <= 128 && !empty_suf.is_empty());

        let disamb = disambiguate_standby_targets(
            true,
            None,
            &[
                ("srv1:erp".to_string(), "erp".to_string()),
                ("srv2:erp".to_string(), "erp".to_string()),
            ],
        );
        assert_eq!(disamb.len(), 2);
        assert_ne!(
            disamb[0].to_ascii_lowercase(),
            disamb[1].to_ascii_lowercase()
        );
        let prefixed = disambiguate_standby_targets(
            true,
            Some("mirror"),
            &[("srv1:erp".to_string(), "erp".to_string())],
        );
        assert_eq!(prefixed, vec!["mirror_erp".to_string()]);

        // Corrupt standby_state.json logs warning and falls back to empty state cleanly
        let bad_dir = tempdir().unwrap();
        std::fs::write(bad_dir.path().join("standby_state.json"), "{corrupt").unwrap();
        assert!(StandbyStateStore::load(bad_dir.path()).entries.is_empty());

        // Promoted standby entries pause automatic scheduling
        let now = Utc::now();
        let mut promoted_store = StandbyStateStore::default();
        let mut p_entry =
            StandbyDbState::empty(&task.id, "alpha", "alpha", "alpha", DatabaseEngine::MsSql);
        p_entry.promoted_at_utc = Some(now);
        promoted_store.upsert(p_entry);
        assert!(!standby_task_is_due(&task, &promoted_store, None, now));

        // Pinned checkdb_hour_utc & disabled task scheduling paths
        let mut disabled_task = task.clone();
        disabled_task.enabled = false;
        assert!(!standby_task_is_due(
            &disabled_task,
            &StandbyStateStore::default(),
            None,
            now
        ));
        let mut pinned_task = task.clone();
        pinned_task.poll_interval_minutes = 0;
        pinned_task.verify_checkdb = true;
        pinned_task.checkdb_hour_utc = Some(3);
        let t_0310 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 16, 3, 10, 0).unwrap();
        let empty_store = StandbyStateStore::default();
        assert!(standby_task_is_due(
            &pinned_task,
            &empty_store,
            None,
            t_0310
        ));
        assert!(!standby_task_is_due(
            &pinned_task,
            &empty_store,
            Some(t_0310 - chrono::Duration::minutes(5)),
            t_0310
        ));
        let mut checked_today_store = StandbyStateStore::default();
        let mut checked_entry = StandbyDbState::empty(
            &pinned_task.id,
            "db_alpha",
            "db_alpha",
            "db_alpha",
            DatabaseEngine::MsSql,
        );
        checked_entry.last_checkdb_utc = Some(t_0310 - chrono::Duration::minutes(5));
        checked_today_store.upsert(checked_entry);
        assert!(!standby_task_is_due(
            &pinned_task,
            &checked_today_store,
            None,
            t_0310
        ));

        // validate_mssql_relocated_moves happy path (distinct target paths)
        let ok_lf = vec![
            MsSqlLogicalFile {
                logical_name: "prod_Data".to_string(),
                physical_name: r"C:\OldData\prod.mdf".to_string(),
                file_type: "D".to_string(),
            },
            MsSqlLogicalFile {
                logical_name: "prod_Log".to_string(),
                physical_name: r"C:\OldLog\prod_log.ldf".to_string(),
                file_type: "L".to_string(),
            },
        ];
        assert!(
            validate_mssql_relocated_moves("db_check", &ok_lf, r"D:\NewData", r"E:\NewLog").is_ok()
        );

        // Explicitly relocated standby task exercises `task.relocate_data_dir = Some(...)`
        let mut reloc_task = task.clone();
        reloc_task.relocate_data_dir = Some(PathBuf::from(r"E:\StandbyReloc"));
        let (rd, rl) = resolve_mssql_relocate_dirs(&reloc_task, &executor)
            .await
            .unwrap();
        assert_eq!(rd, r"E:\StandbyReloc");
        assert_eq!(rl, r"E:\StandbyReloc");

        // Failed CHECKDB cooldown suppresses immediate retry and allows retry after cooldown expires
        let mut cd_entry =
            StandbyDbState::empty(&task.id, "beta", "beta", "beta", DatabaseEngine::MsSql);
        cd_entry.last_attempted_checkdb_full_guid = Some("guid-1".to_string());
        cd_entry.last_attempted_checkdb_utc = Some(now - chrono::Duration::minutes(10));
        assert!(!should_run_checkdb(
            &task,
            Some(&cd_entry),
            "guid-1",
            false,
            now
        ));
        cd_entry.last_attempted_checkdb_utc =
            Some(now - chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS + 1));
        assert!(should_run_checkdb(
            &task,
            Some(&cd_entry),
            "guid-1",
            false,
            now
        ));

        // TransitionToStandby live execution path (DB already Restoring, task switched to Standby)
        let mut standby_mode_task = task.clone();
        standby_mode_task.restore_mode = RestoreMirrorMode::Standby;
        standby_mode_task.verify_checkdb = false;
        let run_tr = execute_standby_task_with_executor_opt(
            &standby_mode_task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run_tr.failed_dbs.is_empty(), "{:?}", run_tr.failed_dbs);

        // Leftover verification DB from a prior crash is cleanly dropped before CHECKDB (#114)
        let alpha_check =
            build_safe_verification_db_name("db_alpha", DatabaseEngine::MsSql, "_DB2WORM_Check");
        executor
            .db_states
            .lock()
            .unwrap()
            .insert(alpha_check.to_ascii_lowercase(), TargetDbState::Online);
        let run_cleanup = execute_standby_task_with_executor_opt(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert!(
            run_cleanup.failed_dbs.is_empty(),
            "{:?}",
            run_cleanup.failed_dbs
        );
        assert!(
            executor
                .dropped
                .lock()
                .unwrap()
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&alpha_check)),
            "stale check DB must be dropped before re-verifying"
        );

        // Previously mirrored target DB found ONLINE MUST refuse overwrite (`RefusedPromotedOrOnline`, #113)
        executor
            .db_states
            .lock()
            .unwrap()
            .insert("db_alpha".to_string(), TargetDbState::Online);
        let run_refused = execute_standby_task_with_executor_opt(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(
            run_refused
                .failed_dbs
                .iter()
                .any(|(db, _)| db.eq_ignore_ascii_case("db_alpha")),
            "online standby DB must refuse automatic overwrite: {:?}",
            run_refused.failed_dbs
        );
    }
}
