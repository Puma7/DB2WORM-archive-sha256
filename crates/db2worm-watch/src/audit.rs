use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Duration, Timelike, Utc};
use db2worm_core::{
    BackupKind, BackupManifest, DatabaseEngine, MANIFEST_FILE_SUFFIX, OperationId,
    PART_FILE_SUFFIX, is_internal_storage_dir, sha256_file,
};
use db2worm_db_mssql::{BackupHeaderInfo, resolve_restore_chain};
use db2worm_notify::{
    AlertDecision, AlertState, diff_max_age_minutes_in_window, plan_alert_transition,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

const MAX_SCAN_DEPTH: usize = 16;
const SKIPPED_NAS_DIRS: &[&str] = &["#snapshot", "@eaDir", "#recycle"];
/// Maximum `.manifest.json` size (4 MiB) to guard against OOM on corrupt/rogue files (#105).
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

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

    #[error("Watcher audit cancelled by shutdown signal")]
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchConfig {
    pub backup_root: PathBuf,
    pub state_dir: PathBuf,
    /// Optional required database specs: either `"db"` or `"db:mssql:full+diff+log"` / `"db:postgres:full"` (#10).
    pub required_databases: Vec<String>,
    pub max_full_age_hours: i64,
    pub max_diff_age_minutes_day: i64,
    pub max_diff_age_minutes_night: i64,
    pub diff_daytime_start_hour_utc: u32,
    pub diff_daytime_end_hour_utc: u32,
    pub check_diffs: bool,
    pub max_log_age_minutes: i64,
    pub check_logs: bool,
    pub quota_bytes: u64,
    pub max_usage_percent: u8,
    pub min_server_free_bytes: u64,
    pub max_stuck_part_age_hours: i64,
    pub orphan_archive_grace_minutes: i64,
    pub require_worm_locked: bool,
    pub worm_lock_grace_minutes: i64,
    pub verify_scrub_ttl_hours: i64,
    pub allow_empty_inventory: bool,
    pub reminder_hours: i64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            backup_root: PathBuf::from("/backups/DB2WORM"),
            state_dir: PathBuf::from("/state"),
            required_databases: Vec::new(),
            max_full_age_hours: 26,
            max_diff_age_minutes_day: 360,
            max_diff_age_minutes_night: 660,
            diff_daytime_start_hour_utc: 5,
            diff_daytime_end_hour_utc: 21,
            check_diffs: false,
            max_log_age_minutes: 45,
            check_logs: false,
            quota_bytes: 0,
            max_usage_percent: 85,
            min_server_free_bytes: 50 * db2worm_core::GIB,
            max_stuck_part_age_hours: 24,
            orphan_archive_grace_minutes: 30,
            require_worm_locked: false,
            worm_lock_grace_minutes: 15,
            verify_scrub_ttl_hours: 168,
            allow_empty_inventory: false,
            reminder_hours: db2worm_notify::DEFAULT_REMINDER_HOURS,
        }
    }
}

/// Cached SHA-256 computation keyed by relative manifest path; stores the actual computed digest
/// AND inode `ctime_ns` so any change in expected manifest SHA-256 or Linux `chattr -i` immutability
/// unlock is caught immediately (#18, #123).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedArchiveDigest {
    archive_file_name: String,
    size_bytes: u64,
    mtime_ns: u128,
    #[serde(default)]
    ctime_ns: i128,
    computed_sha256: String,
    verified_at_epoch: i64,
    #[serde(default)]
    is_immutable: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VerifiedCache {
    #[serde(default)]
    entries: HashMap<String, CachedArchiveDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchAuditReport {
    pub operation_id: OperationId,
    pub checked_at_utc: DateTime<Utc>,
    pub manifests_total: usize,
    pub manifests_verified_now: usize,
    pub worm_readonly_archives: usize,
    /// Archives confirmed immutable via Linux inode flags (`FS_IMMUTABLE_FL`, #51).
    pub worm_immutable_archives: usize,
    /// `.7z` archives without a matching `.manifest.json` past the grace window (#71).
    pub orphaned_archives: usize,
    pub total_used_bytes: u64,
    pub active_checks: Vec<String>,
    pub problems: Vec<String>,
    pub healthy: bool,
    pub alert_decision: String,
}

/// Planned audit output separating alert computation from `AlertState` persistence so callers
/// persist state ONLY after notification delivery succeeds (#34).
#[derive(Debug, Clone)]
pub struct PlannedWatchAudit {
    pub report: WatchAuditReport,
    pub alert_state_path: PathBuf,
    pub next_alert_state: AlertState,
    pub decision: AlertDecision,
}

#[derive(Debug, Clone)]
struct AuditedBucket {
    display_name: String,
    database_name: String,
    source_id: Option<String>,
    manifests: Vec<BackupManifest>,
}

fn manifest_bucket_key(manifest: &BackupManifest) -> (String, String) {
    if let Some(sid) = manifest
        .source_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (
            sid.to_ascii_lowercase(),
            format!("{} ({sid})", manifest.database_name),
        )
    } else {
        // Scope legacy manifests by engine so same-name MS SQL & PostgreSQL DBs never collide (#123).
        let engine_tag = match manifest.engine {
            DatabaseEngine::MsSql => "mssql",
            DatabaseEngine::PostgreSql => "postgres",
        };
        (
            format!(
                "{engine_tag}:{}",
                manifest.database_name.to_ascii_lowercase()
            ),
            manifest.database_name.clone(),
        )
    }
}

fn manifest_server_key(manifest: &BackupManifest) -> String {
    if let Some(sid) = manifest
        .source_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some((server_part, _db_part)) = sid.rsplit_once(':')
    {
        return server_part.to_ascii_lowercase();
    }
    "default".to_string()
}

fn is_tier_spec_token(token: &str) -> bool {
    !token.is_empty()
        && token.split('+').all(|part| {
            let p = part.trim();
            p.eq_ignore_ascii_case("full")
                || p.eq_ignore_ascii_case("diff")
                || p.eq_ignore_ascii_case("log")
        })
}

fn parse_engine_token(token: &str) -> Option<DatabaseEngine> {
    if token.eq_ignore_ascii_case("mssql") {
        Some(DatabaseEngine::MsSql)
    } else if token.eq_ignore_ascii_case("postgres") || token.eq_ignore_ascii_case("postgresql") {
        Some(DatabaseEngine::PostgreSql)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct DbExpectation {
    name: String,
    engine_override: Option<DatabaseEngine>,
    expect_diff: Option<bool>,
    expect_log: Option<bool>,
}

/// Parses required database specs while preserving colon-delimited `source_id` strings
/// (e.g. `mssql:srv-a:1433:-:eazybusiness`, `mssql:srv-a:1433:-:eazybusiness:mssql:full+diff`,
/// `cache_db:mssql:full+diff`, or plain `eazybusiness`, #123).
fn parse_db_expectation(raw: &str) -> DbExpectation {
    let mut remainder = raw.trim();
    let mut expect_diff = None;
    let mut expect_log = None;
    let mut engine_override = None;

    if let Some((left, last)) = remainder.rsplit_once(':')
        && !left.trim().is_empty()
        && is_tier_spec_token(last.trim())
    {
        let lower = last.trim().to_ascii_lowercase();
        expect_diff = Some(lower.contains("diff"));
        expect_log = Some(lower.contains("log"));
        remainder = left.trim();
    }

    if let Some((left, last)) = remainder.rsplit_once(':')
        && !left.trim().is_empty()
        && let Some(eng) = parse_engine_token(last.trim())
    {
        engine_override = Some(eng);
        remainder = left.trim();
    }

    DbExpectation {
        name: remainder.to_string(),
        engine_override,
        expect_diff,
        expect_log,
    }
}

fn metadata_ctime_ns(meta: &std::fs::Metadata) -> i128 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        i128::from(meta.ctime())
            .saturating_mul(1_000_000_000)
            .saturating_add(i128::from(meta.ctime_nsec()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

fn is_backup_archive_filename(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "7z" | "zip" | "bak" | "trn" | "dump"
            )
        })
}

/// Independent NAS-side audit that returns the report plus pending `AlertState` without committing
/// alert state before notification dispatch (#34).
pub fn run_nas_audit_planned(
    cfg: &WatchConfig,
    now_utc: DateTime<Utc>,
) -> Result<PlannedWatchAudit, WatchError> {
    run_nas_audit_planned_with_cancel(cfg, now_utc, None)
}

/// Same as `run_nas_audit_planned`, checking an optional cooperative cancellation flag during
/// long SHA-256 scrub loops so `SIGTERM` / `SIGINT` stops cleanly without waiting for TB scrubs (#123).
pub fn run_nas_audit_planned_with_cancel(
    cfg: &WatchConfig,
    now_utc: DateTime<Utc>,
    cancel: Option<&AtomicBool>,
) -> Result<PlannedWatchAudit, WatchError> {
    let op_id = OperationId::new();
    if !cfg.backup_root.is_dir() {
        return Err(WatchError::RootNotFound(
            cfg.backup_root.display().to_string(),
        ));
    }
    std::fs::create_dir_all(&cfg.state_dir)?;

    let cache_path = cfg.state_dir.join("verified_cache.json");
    let mut cache: VerifiedCache = if cache_path.is_file() {
        serde_json::from_str(&std::fs::read_to_string(&cache_path)?).unwrap_or_default()
    } else {
        VerifiedCache::default()
    };

    let mut active_checks = vec![
        format!("full_max_age={}h", cfg.max_full_age_hours),
        format!("orphan_grace={}m", cfg.orphan_archive_grace_minutes),
    ];
    if cfg.check_diffs {
        active_checks.push(format!(
            "diff_max_age={}m_day/{}m_night",
            cfg.max_diff_age_minutes_day, cfg.max_diff_age_minutes_night
        ));
    }
    if cfg.check_logs {
        active_checks.push(format!("log_max_age={}m", cfg.max_log_age_minutes));
    }
    if cfg.require_worm_locked {
        active_checks.push(format!(
            "require_worm_locked(grace={}m)",
            cfg.worm_lock_grace_minutes
        ));
    }
    if cfg.quota_bytes > 0 {
        active_checks.push(format!(
            "quota={}GB({}%)",
            cfg.quota_bytes / db2worm_core::GIB,
            cfg.max_usage_percent
        ));
    }

    let mut problems = Vec::new();
    let mut manifests_total = 0usize;
    let mut manifests_verified_now = 0usize;
    let mut worm_readonly_archives = 0usize;
    let mut worm_immutable_archives = 0usize;
    let mut orphaned_archives = 0usize;
    let mut total_used_bytes = 0u64;
    let mut seen_manifest_keys = HashSet::new();
    let mut manifest_referenced_archives: HashSet<PathBuf> = HashSet::new();
    let mut discovered_archives: Vec<(PathBuf, DateTime<Utc>)> = Vec::new();
    let mut by_db: BTreeMap<String, AuditedBucket> = BTreeMap::new();
    let mut latest_server_free_by_server: BTreeMap<String, (DateTime<Utc>, u64)> = BTreeMap::new();
    let mut cache_dirty = false;

    let mut files = Vec::new();
    collect_files_recursive(&cfg.backup_root, 0, &mut files)?;

    let scrub_ttl_secs = cfg.verify_scrub_ttl_hours.saturating_mul(3600);
    let now_epoch = now_utc.timestamp();

    for path in &files {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(WatchError::Cancelled);
        }
        // Gracefully skip files removed concurrently during atomic `.part` -> final renames (#51).
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(WatchError::Io(err)),
        };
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

        if is_backup_archive_filename(name) {
            let mod_utc: DateTime<Utc> = meta
                .modified()
                .map(DateTime::<Utc>::from)
                .unwrap_or(now_utc);
            discovered_archives.push((path.clone(), mod_utc));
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

        if meta.len() > MAX_MANIFEST_BYTES {
            problems.push(format!(
                "Manifest '{rel_key}' exceeds {} MiB safety limit ({} B)",
                MAX_MANIFEST_BYTES / (1024 * 1024),
                meta.len()
            ));
            continue;
        }

        let raw_json = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(WatchError::Io(err)),
        };
        let manifest = match BackupManifest::from_json(&raw_json) {
            Ok(m) => m,
            Err(err) => {
                problems.push(format!("Invalid manifest '{rel_key}': {err}"));
                continue;
            }
        };

        let archive_path = path
            .parent()
            .unwrap_or(&cfg.backup_root)
            .join(&manifest.archive_file_name);
        manifest_referenced_archives.insert(archive_path.clone());

        let arch_meta = match std::fs::metadata(&archive_path) {
            Ok(m) if m.is_file() => m,
            _ => {
                problems.push(format!(
                    "Missing backup archive for manifest '{rel_key}': {}",
                    manifest.archive_file_name
                ));
                if cache.entries.remove(&rel_key).is_some() {
                    cache_dirty = true;
                }
                let (bucket_key, display_name) = manifest_bucket_key(&manifest);
                by_db
                    .entry(bucket_key)
                    .or_insert_with(|| AuditedBucket {
                        display_name,
                        database_name: manifest.database_name.clone(),
                        source_id: manifest.source_id.clone(),
                        manifests: Vec::new(),
                    })
                    .manifests
                    .push(manifest);
                continue;
            }
        };

        let is_readonly = arch_meta.permissions().readonly();
        if is_readonly {
            worm_readonly_archives += 1;
        }
        let mtime_ns = arch_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let ctime_ns = metadata_ctime_ns(&arch_meta);

        // Include `ctime_ns` in cache validation so Linux `chattr -i` unlocks invalidate cached
        // immutability immediately, and honor `verify_scrub_ttl_hours = 0` + backward clock skew (#123).
        let cached_entry = cache.entries.get(&rel_key).filter(|entry| {
            entry.archive_file_name == manifest.archive_file_name
                && entry.size_bytes == arch_meta.len()
                && entry.mtime_ns == mtime_ns
                && entry.ctime_ns == ctime_ns
        });
        let still_fresh = cached_entry.is_some_and(|entry| {
            scrub_ttl_secs > 0
                && now_epoch >= entry.verified_at_epoch
                && (now_epoch - entry.verified_at_epoch) < scrub_ttl_secs
        });
        let cached_immutable = still_fresh && cached_entry.is_some_and(|e| e.is_immutable);
        let is_immutable = if cached_immutable {
            true
        } else if cfg.require_worm_locked {
            detect_linux_immutable_flag(&archive_path)
        } else {
            false
        };
        if is_immutable {
            worm_immutable_archives += 1;
        }
        if cfg.require_worm_locked
            && now_utc - manifest.created_at_utc > Duration::minutes(cfg.worm_lock_grace_minutes)
            && !is_immutable
            && !is_readonly
        {
            problems.push(format!(
                "Archive '{}' is NOT WORM-locked after {} min grace period",
                manifest.archive_file_name, cfg.worm_lock_grace_minutes
            ));
        }

        // Compare cached computed digest against current manifest expected SHA-256 EVERY run (#18)!
        let cached_digest = if still_fresh {
            cached_entry.map(|entry| entry.computed_sha256.clone())
        } else {
            None
        };

        let actual_sha = if let Some(sha) = cached_digest {
            if let Some(entry) = cache.entries.get_mut(&rel_key)
                && entry.is_immutable != is_immutable
            {
                entry.is_immutable = is_immutable;
                cache_dirty = true;
            }
            sha
        } else {
            match sha256_file(&archive_path) {
                Ok((sha, _)) => {
                    manifests_verified_now += 1;
                    cache.entries.insert(
                        rel_key.clone(),
                        CachedArchiveDigest {
                            archive_file_name: manifest.archive_file_name.clone(),
                            size_bytes: arch_meta.len(),
                            mtime_ns,
                            ctime_ns,
                            computed_sha256: sha.clone(),
                            verified_at_epoch: now_epoch,
                            is_immutable,
                        },
                    );
                    cache_dirty = true;
                    sha
                }
                Err(err) => {
                    problems.push(format!(
                        "Failed to read '{}' for checksum verification: {err}",
                        manifest.archive_file_name
                    ));
                    continue;
                }
            }
        };

        if !actual_sha.eq_ignore_ascii_case(&manifest.archive_sha256) {
            problems.push(format!(
                "SHA-256 checksum MISMATCH on NAS for '{}'",
                manifest.archive_file_name
            ));
        }

        let server_key = manifest_server_key(&manifest);
        match latest_server_free_by_server.get(&server_key) {
            Some((ts, _)) if *ts >= manifest.created_at_utc => {}
            _ => {
                latest_server_free_by_server.insert(
                    server_key,
                    (manifest.created_at_utc, manifest.server_free_bytes),
                );
            }
        }

        let (bucket_key, display_name) = manifest_bucket_key(&manifest);
        by_db
            .entry(bucket_key)
            .or_insert_with(|| AuditedBucket {
                display_name,
                database_name: manifest.database_name.clone(),
                source_id: manifest.source_id.clone(),
                manifests: Vec::new(),
            })
            .manifests
            .push(manifest);
    }

    // Report orphaned `.7z` archives without a sibling `.manifest.json` past the grace period (#71).
    for (arch_path, mod_utc) in &discovered_archives {
        if !manifest_referenced_archives.contains(arch_path)
            && now_utc - *mod_utc > Duration::minutes(cfg.orphan_archive_grace_minutes)
        {
            orphaned_archives += 1;
            let rel = arch_path
                .strip_prefix(&cfg.backup_root)
                .unwrap_or(arch_path)
                .to_string_lossy()
                .replace('\\', "/");
            problems.push(format!(
                "Orphaned archive without manifest (> {} min old): {}",
                cfg.orphan_archive_grace_minutes, rel
            ));
        }
    }

    // Prune deleted manifests from local verification cache and persist atomically ONLY when modified (#123).
    let before_retain = cache.entries.len();
    cache.entries.retain(|k, _| seen_manifest_keys.contains(k));
    if cache.entries.len() != before_retain {
        cache_dirty = true;
    }
    if cache_dirty {
        write_file_atomic(&cache_path, &serde_json::to_string_pretty(&cache)?)?;
    }

    // Empty inventory MUST NOT report healthy unless explicitly opted in (#10)!
    if manifests_total == 0 && !cfg.allow_empty_inventory {
        problems.push(
            "No backup manifests found under backup root (empty mount or wrong subdirectory)"
                .to_string(),
        );
    }

    // Build audited DB targets: required specs (case-insensitive, #103) or all discovered buckets (#10, #103).
    let audit_targets: Vec<(String, Option<&AuditedBucket>, DbExpectation)> =
        if !cfg.required_databases.is_empty() {
            let mut targets = Vec::new();
            for raw in cfg
                .required_databases
                .iter()
                .filter(|s| !s.trim().is_empty())
            {
                let exp = parse_db_expectation(raw);
                let matched: Vec<&AuditedBucket> = by_db
                    .values()
                    .filter(|b| {
                        b.database_name.eq_ignore_ascii_case(&exp.name)
                            || b.source_id
                                .as_deref()
                                .is_some_and(|sid| sid.eq_ignore_ascii_case(&exp.name))
                    })
                    .collect();
                if matched.is_empty() {
                    targets.push((exp.name.clone(), None, exp));
                } else {
                    for bucket in matched {
                        targets.push((bucket.display_name.clone(), Some(bucket), exp.clone()));
                    }
                }
            }
            targets
        } else {
            by_db
                .values()
                .map(|bucket| {
                    let exp = DbExpectation {
                        name: bucket.display_name.clone(),
                        engine_override: None,
                        expect_diff: None,
                        expect_log: None,
                    };
                    (bucket.display_name.clone(), Some(bucket), exp)
                })
                .collect()
        };

    for (db, bucket_opt, exp) in &audit_targets {
        let Some(bucket) = bucket_opt else {
            problems.push(format!("Database '{db}': no backup manifests found on NAS"));
            continue;
        };
        let db_manifests = &bucket.manifests;

        let engine = exp
            .engine_override
            .or_else(|| db_manifests.first().map(|m| m.engine))
            .unwrap_or(DatabaseEngine::MsSql);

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

        // DIFF freshness check with active daytime/night window (#71) — MS SQL by default (or explicit override).
        let should_check_diff = exp
            .expect_diff
            .unwrap_or(cfg.check_diffs && engine == DatabaseEngine::MsSql);
        if should_check_diff {
            let max_diff_mins = diff_max_age_minutes_in_window(
                now_utc.hour(),
                cfg.diff_daytime_start_hour_utc,
                cfg.diff_daytime_end_hour_utc,
                cfg.max_diff_age_minutes_day,
                cfg.max_diff_age_minutes_night,
            );
            let latest_diff = db_manifests
                .iter()
                .filter(|m| m.backup_kind == BackupKind::Diff)
                .map(|m| m.created_at_utc)
                .max();
            match latest_diff {
                Some(ts) if now_utc - ts <= Duration::minutes(max_diff_mins) => {}
                Some(ts) => problems.push(format!(
                    "Database '{db}': latest DIFF backup is too old (last: {}, max {} min)",
                    ts.to_rfc3339(),
                    max_diff_mins
                )),
                None => problems.push(format!("Database '{db}': no DIFF backup found on NAS")),
            }
        }

        // LOG freshness check (#10): never falsely demand LOGs from PostgreSQL dump-only DBs!
        let should_check_log = exp
            .expect_log
            .unwrap_or(cfg.check_logs && engine == DatabaseEngine::MsSql);
        if should_check_log {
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

    for (server_key, &(_, free_bytes)) in &latest_server_free_by_server {
        if free_bytes < cfg.min_server_free_bytes {
            let label = if server_key == "default" {
                String::new()
            } else {
                format!(" ({server_key})")
            };
            problems.push(format!(
                "Backup server{label} free space critically low: {} GB free (min {} GB)",
                free_bytes / db2worm_core::GIB,
                cfg.min_server_free_bytes / db2worm_core::GIB
            ));
        }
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
    let current_alert_state = AlertState::load(&alert_state_path)?;
    let (decision, next_alert_state) =
        plan_alert_transition(&current_alert_state, &problems, cfg.reminder_hours, now_utc);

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
            worm_immutable_archives,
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

    Ok(PlannedWatchAudit {
        report: WatchAuditReport {
            operation_id: op_id,
            checked_at_utc: now_utc,
            manifests_total,
            manifests_verified_now,
            worm_readonly_archives,
            worm_immutable_archives,
            orphaned_archives,
            total_used_bytes,
            active_checks,
            problems,
            healthy,
            alert_decision: decision_label,
        },
        alert_state_path,
        next_alert_state,
        decision,
    })
}

/// Convenience wrapper that runs the audit and persists alert state immediately (used in standalone tests).
pub fn run_nas_audit(
    cfg: &WatchConfig,
    now_utc: DateTime<Utc>,
) -> Result<WatchAuditReport, WatchError> {
    let planned = run_nas_audit_planned(cfg, now_utc)?;
    planned.next_alert_state.save(&planned.alert_state_path)?;
    Ok(planned.report)
}

pub fn write_file_atomic(path: &Path, contents: &str) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let tmp_name = format!(".{name}.{}.tmp", OperationId::new());
    let tmp = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) => p.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    db2worm_core::atomic_replace_file(&tmp, path)?;
    Ok(())
}

/// Queries Linux inode immutability (`FS_IMMUTABLE_FL` `'i'` flag via `lsattr -d`) without unsafe code (#51).
fn detect_linux_immutable_flag(path: &Path) -> bool {
    #[cfg(unix)]
    {
        let Ok(out) = std::process::Command::new("lsattr")
            .arg("-d")
            .arg("--")
            .arg(path)
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .split_whitespace()
            .next()
            .is_some_and(|flags| flags.contains('i'))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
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
        has_backup_checksums: lsn.has_backup_checksums,
    })
}

/// Safely walks backup directories without following symlinks, skipping NAS metadata/internal dirs
/// (`#snapshot`, `@eaDir`, `#recycle`, `_worm_probes`, etc.), bounded by `MAX_SCAN_DEPTH` (#51).
fn collect_files_recursive(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), std::io::Error> {
    if depth > MAX_SCAN_DEPTH {
        return Ok(());
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if is_internal_storage_dir(&name_str)
                || SKIPPED_NAS_DIRS
                    .iter()
                    .any(|skip| skip.eq_ignore_ascii_case(&name_str))
            {
                continue;
            }
            collect_files_recursive(&path, depth + 1, out)?;
        } else if ft.is_file() {
            out.push(path);
        }
    }
    Ok(())
}
