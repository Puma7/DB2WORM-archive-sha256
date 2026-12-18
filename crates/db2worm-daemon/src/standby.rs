use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use db2worm_core::{
    BackupManifest, DatabaseEngine, GIB, PgGlobalsStatus, available_space_bytes,
    sanitize_identifier,
};
use db2worm_restore::{
    MsSqlRecoveryClause, MsSqlRestoreScriptOptions, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script,
    select_latest_postgres_manifest,
};
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::config::DaemonConfig;
use crate::jobs::{DbmsConnectionConfig, RestoreMirrorMode, RestoreMirrorTaskConfig};

/// Host-level admin opt-in environment variable specifying the confined directory for OS scripts (#93).
pub const SCRIPTS_DIR_ENV: &str = "DB2WORM_SCRIPTS_DIR";

/// Maximum captured stdout/stderr bytes per custom OS script invocation (#93).
const MAX_SCRIPT_OUTPUT_BYTES: u64 = 64 * 1024;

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

/// Returns `true` if an environment variable name holds secrets that MUST NOT be leaked to child scripts (#93).
#[must_use]
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DB2WORM_")
        || upper.contains("PASSWORD")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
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
            if let Some(out) = stdout_pipe {
                let _ = out
                    .take(MAX_SCRIPT_OUTPUT_BYTES)
                    .read_to_end(&mut buf)
                    .await;
            }
            buf
        };
        let read_err = async {
            let mut buf = Vec::new();
            if let Some(err) = stderr_pipe {
                let _ = err
                    .take(MAX_SCRIPT_OUTPUT_BYTES)
                    .read_to_end(&mut buf)
                    .await;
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
    let multi_db = grouped.len() > 1;
    let is_linux_target = relocate_str.as_deref().is_some_and(|s| s.starts_with('/'));

    let mut source_dbs = Vec::with_capacity(grouped.len());
    let mut target_dbs = Vec::with_capacity(grouped.len());
    let mut total_steps = 0usize;
    let mut earliest_covered: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut script_blocks = Vec::with_capacity(grouped.len());

    for (_, filtered) in grouped {
        let source_db = filtered[0].database_name.clone();
        let target_db = match (multi_db, custom_target) {
            (false, Some(t)) => t.to_string(),
            (true, Some(prefix)) => format!("{prefix}_{source_db}"),
            (_, None) => source_db.clone(),
        };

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
                        server_utc_offset_minutes: first_full
                            .and_then(|s| s.server_utc_offset_minutes),
                        logical_files: first_full
                            .map(|s| s.logical_files.as_slice())
                            .unwrap_or(&[]),
                        relocate_data_dir: relocate_str.as_deref(),
                        recovery_clause,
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
                let mut script = generate_postgres_restore_script(
                    &target_db,
                    task.overwrite_existing,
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
        assert!(!is_sensitive_env_key("PATH"));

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
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "mirror-sql".to_string(),
            target_database_name: Some("eazybusiness_Mirror".to_string()),
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: Some(PathBuf::from(r"D:\SQLData")),
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 10,
        };

        let norec = build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
            .unwrap();
        assert!(norec.script_preview.contains("NORECOVERY"));
        assert!(!norec.script_preview.contains("DBCC CHECKDB"));
        assert!(norec.script_preview.contains("eazybusiness_Mirror"));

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

        // Wildcard `*` plans ALL matching databases + Linux `/` paths work cleanly (#96)
        let mut second_manifest = manifest.clone();
        second_manifest.backup_id = BackupId::new();
        second_manifest.database_name = "mandant2".to_string();
        second_manifest.archive_file_name = "mandant2_full.7z".to_string();
        second_manifest.original_file_name = "mandant2.bak".to_string();
        let mut linux_multi = task.clone();
        linux_multi.restore_mode = RestoreMirrorMode::Standby;
        linux_multi.relocate_data_dir = Some(PathBuf::from("/var/opt/mssql/standby/"));
        linux_multi.target_database_name = Some("Mirror".to_string());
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
}
