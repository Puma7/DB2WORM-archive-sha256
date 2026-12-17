use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{
    BackupKind, BackupManifest, MANIFEST_FILE_SUFFIX, OperationId, PART_FILE_SUFFIX,
    verify_file_sha256,
};
use db2worm_db_mssql::{BackupHeaderInfo, resolve_restore_chain};
use db2worm_notify::{AlertDecision, AlertState, evaluate_alert_state};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum WatchError {
    #[error("Backup root directory '{0}' not found or unreadable")]
    RootNotFound(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Core error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("Notification error: {0}")]
    Notify(#[from] db2worm_notify::NotifyError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchConfig {
    pub backup_root: PathBuf,
    pub state_dir: PathBuf,
    pub required_databases: Vec<String>,
    pub max_full_age_hours: i64,
    pub max_log_age_minutes: i64,
    pub check_logs: bool,
    pub quota_bytes: u64,
    pub max_usage_percent: u8,
    pub min_server_free_bytes: u64,
    pub max_stuck_part_age_hours: i64,
    pub reminder_hours: i64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            backup_root: PathBuf::from("/backups/DB2WORM"),
            state_dir: PathBuf::from("/state"),
            required_databases: Vec::new(),
            max_full_age_hours: 26,
            max_log_age_minutes: 45,
            check_logs: false,
            quota_bytes: 0,
            max_usage_percent: 85,
            min_server_free_bytes: 50 * db2worm_core::GIB,
            max_stuck_part_age_hours: 24,
            reminder_hours: db2worm_notify::DEFAULT_REMINDER_HOURS,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VerifiedCache {
    verified_manifests: HashSet<String>,
    corrupt_manifests: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchAuditReport {
    pub operation_id: OperationId,
    pub checked_at_utc: DateTime<Utc>,
    pub manifests_total: usize,
    pub manifests_verified_now: usize,
    pub worm_readonly_archives: usize,
    pub total_used_bytes: u64,
    pub problems: Vec<String>,
    pub healthy: bool,
    pub alert_decision: String,
}

/// Independent NAS-side audit: verifies SHA-256 directly on NAS disk, inspects WORM read-only lock,
/// validates MS SQL LSN chains for gaps, checks backup freshness, quota, and stuck `.part` files.
pub fn run_nas_audit(
    cfg: &WatchConfig,
    now_utc: DateTime<Utc>,
) -> Result<WatchAuditReport, WatchError> {
    let op_id = OperationId::new();
    if !cfg.backup_root.is_dir() {
        return Err(WatchError::RootNotFound(
            cfg.backup_root.display().to_string(),
        ));
    }
    std::fs::create_dir_all(&cfg.state_dir)?;

    let cache_path = cfg.state_dir.join("verified_cache.json");
    let mut cache: VerifiedCache = if cache_path.is_file() {
        serde_json::from_str(&std::fs::read_to_string(&cache_path)?)?
    } else {
        VerifiedCache::default()
    };

    let mut problems = Vec::new();
    let mut manifests_total = 0usize;
    let mut manifests_verified_now = 0usize;
    let mut worm_readonly_archives = 0usize;
    let mut total_used_bytes = 0u64;
    let mut seen_manifest_keys = HashSet::new();
    let mut by_db: HashMap<String, Vec<BackupManifest>> = HashMap::new();
    let mut latest_server_free: Option<(DateTime<Utc>, u64)> = None;

    let mut files = Vec::new();
    collect_files_recursive(&cfg.backup_root, &mut files)?;

    for path in &files {
        let meta = std::fs::metadata(path)?;
        total_used_bytes = total_used_bytes.saturating_add(meta.len());

        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();

        // Flag stuck `.part` files older than threshold.
        if name.ends_with(PART_FILE_SUFFIX)
            && let Ok(modified) = meta.modified()
        {
            let mod_utc: DateTime<Utc> = modified.into();
            if now_utc - mod_utc > Duration::hours(cfg.max_stuck_part_age_hours) {
                problems.push(format!(
                    "Stuck partial upload found on NAS (> {}h old): {}",
                    cfg.max_stuck_part_age_hours, name
                ));
            }
            continue;
        }

        if !name.ends_with(MANIFEST_FILE_SUFFIX) {
            continue;
        }

        manifests_total += 1;
        let rel_key = path
            .strip_prefix(&cfg.backup_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        seen_manifest_keys.insert(rel_key.clone());

        let raw_json = std::fs::read_to_string(path)?;
        let manifest = match BackupManifest::from_json(&raw_json) {
            Ok(m) => m,
            Err(err) => {
                problems.push(format!("Invalid manifest '{rel_key}': {err}"));
                cache.corrupt_manifests.insert(rel_key);
                continue;
            }
        };

        let archive_path = path
            .parent()
            .unwrap_or(&cfg.backup_root)
            .join(&manifest.archive_file_name);

        let cache_key = if archive_path.is_file()
            && let Ok(arch_meta) = std::fs::metadata(&archive_path)
        {
            if arch_meta.permissions().readonly() {
                worm_readonly_archives += 1;
            }
            let mtime_ns = arch_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            format!("{rel_key}|{}|{mtime_ns}", arch_meta.len())
        } else {
            format!("{rel_key}|missing")
        };
        seen_manifest_keys.insert(cache_key.clone());

        if !cache.verified_manifests.contains(&cache_key)
            && !cache.corrupt_manifests.contains(&cache_key)
        {
            if !archive_path.is_file() {
                problems.push(format!(
                    "Missing backup archive for manifest '{rel_key}': {}",
                    manifest.archive_file_name
                ));
                cache.corrupt_manifests.insert(cache_key.clone());
            } else {
                match verify_file_sha256(&archive_path, &manifest.archive_sha256) {
                    Ok(true) => {
                        manifests_verified_now += 1;
                        cache.verified_manifests.insert(cache_key.clone());
                    }
                    Ok(false) => {
                        problems.push(format!(
                            "SHA-256 checksum MISMATCH on NAS for '{}'",
                            manifest.archive_file_name
                        ));
                        cache.corrupt_manifests.insert(cache_key.clone());
                    }
                    Err(err) => {
                        problems.push(format!(
                            "Failed to read '{}' for checksum verification: {err}",
                            manifest.archive_file_name
                        ));
                    }
                }
            }
        } else if cache.corrupt_manifests.contains(&cache_key) {
            if !archive_path.is_file() {
                problems.push(format!(
                    "Missing backup archive for manifest '{rel_key}': {}",
                    manifest.archive_file_name
                ));
            } else {
                problems.push(format!(
                    "SHA-256 checksum MISMATCH on NAS for '{}'",
                    manifest.archive_file_name
                ));
            }
        }

        match latest_server_free {
            Some((ts, _)) if ts >= manifest.created_at_utc => {}
            _ => latest_server_free = Some((manifest.created_at_utc, manifest.server_free_bytes)),
        }

        by_db
            .entry(manifest.database_name.clone())
            .or_default()
            .push(manifest);
    }

    // Prune deleted manifests from local verification cache.
    cache
        .verified_manifests
        .retain(|k| seen_manifest_keys.contains(k));
    cache
        .corrupt_manifests
        .retain(|k| seen_manifest_keys.contains(k));
    std::fs::write(&cache_path, serde_json::to_string_pretty(&cache)?)?;

    // Freshness & LSN continuity checks per required database.
    for db in &cfg.required_databases {
        let Some(db_manifests) = by_db.get(db) else {
            problems.push(format!("Database '{db}': no backup manifests found on NAS"));
            continue;
        };

        let latest_full = db_manifests
            .iter()
            .filter(|m| m.backup_kind == BackupKind::Full)
            .map(|m| m.created_at_utc)
            .max();
        match latest_full {
            Some(ts) if now_utc - ts <= Duration::hours(cfg.max_full_age_hours) => {}
            Some(ts) => problems.push(format!(
                "Database '{db}': latest FULL backup is too old (last: {}, max {}h)",
                ts.to_rfc3339(),
                cfg.max_full_age_hours
            )),
            None => problems.push(format!("Database '{db}': no FULL backup found on NAS")),
        }

        if cfg.check_logs {
            let latest_log = db_manifests
                .iter()
                .filter(|m| m.backup_kind == BackupKind::Log)
                .map(|m| m.created_at_utc)
                .max();
            match latest_log {
                Some(ts) if now_utc - ts <= Duration::minutes(cfg.max_log_age_minutes) => {}
                Some(ts) => problems.push(format!(
                    "Database '{db}': latest LOG backup is too old (last: {}, max {} min)",
                    ts.to_rfc3339(),
                    cfg.max_log_age_minutes
                )),
                None => problems.push(format!("Database '{db}': no LOG backup found on NAS")),
            }
        }

        // Validate MS SQL LSN continuity if manifests carry LSN headers!
        let headers: Vec<BackupHeaderInfo> = db_manifests
            .iter()
            .filter_map(manifest_to_mssql_header)
            .collect();
        if !headers.is_empty()
            && let Err(err) = resolve_restore_chain(&headers, None)
        {
            problems.push(format!("Database '{db}': broken restore chain: {err}"));
        }
    }

    if let Some((_, free_bytes)) = latest_server_free
        && free_bytes < cfg.min_server_free_bytes
    {
        problems.push(format!(
            "Backup server free space critically low: {} GB free (min {} GB)",
            free_bytes / db2worm_core::GIB,
            cfg.min_server_free_bytes / db2worm_core::GIB
        ));
    }

    if let Some(pct) = total_used_bytes
        .saturating_mul(100)
        .checked_div(cfg.quota_bytes)
        && pct >= u64::from(cfg.max_usage_percent)
    {
        problems.push(format!(
            "NAS backup quota nearly full: {}% used ({} GB of {} GB)",
            pct,
            total_used_bytes / db2worm_core::GIB,
            cfg.quota_bytes / db2worm_core::GIB
        ));
    }

    let alert_state_path = cfg.state_dir.join("alert_state.json");
    let mut alert_state = AlertState::load(&alert_state_path)?;
    let decision = evaluate_alert_state(&mut alert_state, &problems, cfg.reminder_hours, now_utc);
    alert_state.save(&alert_state_path)?;

    let healthy = problems.is_empty();
    let decision_label = match &decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    if healthy {
        info!(
            operation_id = %op_id,
            manifests_total,
            manifests_verified_now,
            worm_readonly_archives,
            "NAS watcher audit healthy"
        );
    } else {
        warn!(
            operation_id = %op_id,
            problem_count = problems.len(),
            decision = %decision_label,
            "NAS watcher audit detected issues"
        );
    }

    Ok(WatchAuditReport {
        operation_id: op_id,
        checked_at_utc: now_utc,
        manifests_total,
        manifests_verified_now,
        worm_readonly_archives,
        total_used_bytes,
        problems,
        healthy,
        alert_decision: decision_label,
    })
}

fn manifest_to_mssql_header(m: &BackupManifest) -> Option<BackupHeaderInfo> {
    let lsn = m.mssql_lsn.as_ref()?;
    Some(BackupHeaderInfo {
        file_path: m.archive_file_name.clone(),
        database_name: m.database_name.clone(),
        backup_kind: m.backup_kind,
        is_copy_only: m.is_copy_only,
        is_damaged: lsn.is_damaged,
        first_lsn: lsn.first_lsn.parse::<u128>().ok()?,
        last_lsn: lsn.last_lsn.parse::<u128>().ok()?,
        checkpoint_lsn: lsn.checkpoint_lsn.parse::<u128>().ok()?,
        database_backup_lsn: lsn.database_backup_lsn.parse::<u128>().ok()?,
        backup_set_guid: lsn.backup_set_guid.clone(),
        differential_base_guid: lsn.differential_base_guid.clone(),
        recovery_fork_id: lsn.recovery_fork_id.clone(),
        backup_start_utc: lsn.backup_start_utc.unwrap_or(m.created_at_utc),
        backup_finish_utc: lsn.backup_finish_utc.unwrap_or(m.created_at_utc),
        server_utc_offset_minutes: lsn.server_utc_offset_minutes,
        logical_files: lsn.logical_files.clone(),
    })
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), std::io::Error> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}
