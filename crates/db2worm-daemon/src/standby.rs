use std::net::UdpSocket;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use db2worm_core::{
    BackupManifest, DatabaseEngine, GIB, available_space_bytes, sanitize_identifier,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script,
    select_latest_postgres_manifest,
};
use serde::Serialize;
use tokio::process::Command;

use crate::config::DaemonConfig;
use crate::jobs::{DbmsConnectionConfig, RestoreMirrorMode, RestoreMirrorTaskConfig};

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
#[must_use]
pub fn detect_local_ip() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("8.8.8.8:80").is_ok()
        && let Ok(addr) = sock.local_addr()
    {
        return addr.ip().to_string();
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

/// Resolves an OS script path (`.ps1`, `.cmd`/`.bat`, `.sh`, or executable) into `(program, args)`.
#[must_use]
pub fn resolve_script_invocation(script_path: &str) -> (String, Vec<String>) {
    let trimmed = script_path.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".ps1") {
        let shell = if cfg!(windows) { "powershell" } else { "pwsh" };
        return (
            shell.to_string(),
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
        return (
            "cmd".to_string(),
            vec!["/C".to_string(), trimmed.to_string()],
        );
    }
    if lower.ends_with(".sh") {
        return ("sh".to_string(), vec![trimmed.to_string()]);
    }
    (trimmed.to_string(), Vec::new())
}

/// Executes an operator-configured OS pre/post-backup script with strict timeout and `kill_on_drop`.
pub async fn run_custom_os_script(script_path: &str, timeout_secs: u64) -> Result<String, String> {
    let trimmed = script_path.trim();
    if trimmed.is_empty() {
        return Err("Custom script path is empty".to_string());
    }
    if !Path::new(trimmed).exists() {
        return Err(format!("Custom script not found: '{trimmed}'"));
    }
    let (program, args) = resolve_script_invocation(trimmed);
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let limit = timeout_secs.clamp(1, 3600);
    let output = tokio::time::timeout(Duration::from_secs(limit), cmd.output())
        .await
        .map_err(|_| format!("Custom script '{trimmed}' timed out after {limit}s"))?
        .map_err(|e| format!("Failed to launch custom script '{trimmed}': {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "Custom script '{trimmed}' exited with {:?}: {stderr}",
            output.status.code()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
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
pub fn build_standby_restore_plan(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    manifests: &[BackupManifest],
) -> Result<StandbyRestorePlan, String> {
    let source_db = if task.source_database.trim() == "*" || task.source_database.trim().is_empty()
    {
        manifests
            .first()
            .map(|m| m.database_name.clone())
            .ok_or_else(|| {
                "No backup manifests available in catalog for standby task.".to_string()
            })?
    } else {
        task.source_database.trim().to_string()
    };

    let filtered: Vec<BackupManifest> = manifests
        .iter()
        .filter(|m| m.database_name.eq_ignore_ascii_case(&source_db))
        .cloned()
        .collect();
    if filtered.is_empty() {
        return Err(format!(
            "No active backups found for source database '{source_db}'."
        ));
    }

    let target_db = task
        .target_database_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| source_db.clone(), str::to_string);

    match target_conn.engine {
        DatabaseEngine::MsSql => {
            let plan = build_mssql_plan_from_manifests(&filtered, None)
                .map_err(|e| format!("Failed to resolve MS SQL restore chain: {e}"))?;
            let mut native_steps = Vec::with_capacity(plan.steps.len());
            for (idx, step) in plan.steps.iter().enumerate() {
                let matched = filtered
                    .iter()
                    .find(|m| m.archive_file_name == step.file_path);
                let native_path = if let Some(m) = matched {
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
            let relocate_str = task
                .relocate_data_dir
                .as_ref()
                .map(|p| p.display().to_string());
            let mut script = generate_mssql_restore_script_with_options(
                &target_db,
                &native_steps,
                &MsSqlRestoreScriptOptions {
                    allow_overwrite: task.overwrite_existing,
                    stop_at_utc: None,
                    server_utc_offset_minutes: first_full.and_then(|s| s.server_utc_offset_minutes),
                    logical_files: first_full
                        .map(|s| s.logical_files.as_slice())
                        .unwrap_or(&[]),
                    relocate_data_dir: relocate_str.as_deref(),
                },
            )
            .map_err(|e| format!("Failed to render MS SQL standby script: {e}"))?;

            // Adjust final recovery clause for warm-standby log-shipping mirrors!
            match task.restore_mode {
                RestoreMirrorMode::Recovery => {}
                RestoreMirrorMode::NoRecovery => {
                    if let Some(pos) = script.rfind(", RECOVERY,") {
                        script.replace_range(pos..pos + ", RECOVERY,".len(), ", NORECOVERY,");
                    } else if let Some(pos) = script.rfind("WITH RECOVERY") {
                        script.replace_range(pos..pos + "WITH RECOVERY".len(), "WITH NORECOVERY");
                    }
                }
                RestoreMirrorMode::Standby => {
                    let undo_dir = relocate_str.as_deref().unwrap_or(r"C:\DB2WORM-Standby");
                    let undo_file = format!(
                        r"{undo_dir}\{}_standby.undo",
                        sanitize_identifier(&target_db)
                    );
                    let clause = format!("STANDBY = N'{undo_file}'");
                    if let Some(pos) = script.rfind(", RECOVERY,") {
                        script
                            .replace_range(pos..pos + ", RECOVERY,".len(), &format!(", {clause},"));
                    } else if let Some(pos) = script.rfind("WITH RECOVERY") {
                        script.replace_range(
                            pos..pos + "WITH RECOVERY".len(),
                            &format!("WITH {clause}"),
                        );
                    }
                }
            }

            Ok(StandbyRestorePlan {
                task_id: task.id.clone(),
                task_name: task.name.clone(),
                source_database: source_db,
                target_database: target_db,
                target_connection_name: target_conn.name.clone(),
                engine: "MsSql".to_string(),
                restore_mode: task.restore_mode,
                step_count: plan.steps.len(),
                covered_until_utc: plan.covered_until_utc.to_rfc3339(),
                script_preview: format!(
                    "-- Standby Mirror Target: {} ({})\n-- Source WORM Subdir: {}\n-- Mode: {:?}\n\n{script}",
                    target_conn.name, target_conn.host, task.source_worm_subdir, task.restore_mode
                ),
            })
        }
        DatabaseEngine::PostgreSql => {
            let manifest = select_latest_postgres_manifest(&filtered, None)
                .map_err(|e| format!("Failed to select PostgreSQL backup: {e}"))?;
            let safe_db = sanitize_identifier(&manifest.database_name);
            let globals = format!("{safe_db}_globals.sql");
            let script = generate_postgres_restore_script(
                &target_db,
                task.overwrite_existing,
                &manifest.original_file_name,
                Some(&globals),
            )
            .map_err(|e| format!("Failed to render PostgreSQL standby script: {e}"))?;
            Ok(StandbyRestorePlan {
                task_id: task.id.clone(),
                task_name: task.name.clone(),
                source_database: source_db,
                target_database: target_db,
                target_connection_name: target_conn.name.clone(),
                engine: "PostgreSql".to_string(),
                restore_mode: task.restore_mode,
                step_count: 1,
                covered_until_utc: manifest.created_at_utc.to_rfc3339(),
                script_preview: format!(
                    "# Standby Mirror Target: {} ({})\n# Source WORM Subdir: {}\n\n{script}",
                    target_conn.name, target_conn.host, task.source_worm_subdir
                ),
            })
        }
    }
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

        // Script resolver across all extensions
        assert_eq!(resolve_script_invocation("pre.cmd").0, "cmd");
        assert_eq!(resolve_script_invocation("pre.bat").0, "cmd");
        assert_eq!(resolve_script_invocation("pre.sh").0, "sh");
        assert!(resolve_script_invocation("pre.ps1").0.contains("p"));
        assert_eq!(
            resolve_script_invocation("/usr/local/bin/hook").0,
            "/usr/local/bin/hook"
        );

        assert!(run_custom_os_script("", 5).await.is_err());
        assert!(
            run_custom_os_script("nonexistent_script_xyz.cmd", 5)
                .await
                .is_err()
        );

        // Real tiny local OS script execution
        #[cfg(windows)]
        let (script_file, script_body) = (dir.path().join("ok.cmd"), "@echo hello-hook\r\n");
        #[cfg(not(windows))]
        let (script_file, script_body) = (dir.path().join("ok.sh"), "#!/bin/sh\necho hello-hook\n");
        std::fs::write(&script_file, script_body).unwrap();
        let out = run_custom_os_script(&script_file.display().to_string(), 15)
            .await
            .unwrap();
        assert!(out.contains("hello-hook"));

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
        assert!(norec.script_preview.contains("eazybusiness_Mirror"));

        task.restore_mode = RestoreMirrorMode::Standby;
        let standby =
            build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
                .unwrap();
        assert!(standby.script_preview.contains("STANDBY = N'"));

        task.restore_mode = RestoreMirrorMode::Recovery;
        let rec = build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
            .unwrap();
        assert!(rec.script_preview.contains("RECOVERY"));

        let mut pg_manifest = manifest;
        pg_manifest.engine = DatabaseEngine::PostgreSql;
        pg_manifest.database_name = "shopdb".to_string();
        pg_manifest.original_file_name = "shopdb_FULL.dump".to_string();
        pg_manifest.mssql_lsn = None;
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
        let pg_plan = build_standby_restore_plan(&task, &pg_conn, &[pg_manifest]).unwrap();
        assert!(pg_plan.script_preview.contains("pg_restore"));
        assert_eq!(pg_plan.target_database, "shopdb");
    }
}
