use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{BackupId, BackupKind, BackupManifest};
use serde::{Deserialize, Serialize};

pub const DEFAULT_FRESH_FULL_MAX_HOURS: i64 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub retention_days: u32,
    pub worm_lock_days: u32,
    pub require_fresh_full_hours: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            retention_days: 35,
            worm_lock_days: 30,
            require_fresh_full_hours: DEFAULT_FRESH_FULL_MAX_HOURS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPlan {
    pub deletable: Vec<BackupManifest>,
    pub protected_by_worm: usize,
    pub protected_by_chain: usize,
    pub aborted_no_fresh_full: bool,
}

/// Evaluates which backups may be safely purged without breaking any retained
/// FULL -> DIFF -> LOG restore chain or violating active WORM lock timers.
#[must_use]
pub fn plan_retention(
    manifests: &[BackupManifest],
    policy: &RetentionPolicy,
    now_utc: DateTime<Utc>,
) -> RetentionPlan {
    let mut by_db: HashMap<&str, Vec<&BackupManifest>> = HashMap::new();
    for m in manifests {
        by_db.entry(m.database_name.as_str()).or_default().push(m);
    }

    let fresh_cutoff = now_utc - Duration::hours(policy.require_fresh_full_hours);
    let retention_cutoff = now_utc - Duration::days(i64::from(policy.retention_days));
    let worm_cutoff = now_utc - Duration::days(i64::from(policy.worm_lock_days));

    let mut deletable = Vec::new();
    let mut protected_by_worm = 0usize;
    let mut protected_by_chain = 0usize;
    let mut any_aborted = false;

    for db_manifests in by_db.values_mut() {
        db_manifests.sort_by_key(|m| m.created_at_utc);

        let has_fresh_full = db_manifests.iter().any(|m| {
            m.backup_kind == BackupKind::Full && !m.is_copy_only && m.created_at_utc >= fresh_cutoff
        });
        if !has_fresh_full {
            any_aborted = true;
            continue;
        }

        // First determine which backups MUST stay because they are within retention or WORM lock.
        let mut retained_ids: HashSet<BackupId> = HashSet::new();
        for m in db_manifests.iter() {
            if m.created_at_utc >= retention_cutoff || m.created_at_utc >= worm_cutoff {
                retained_ids.insert(m.backup_id);
            }
        }

        // Dependency protection: if ANY retained DIFF or LOG depends on an older FULL (or DIFF),
        // protect that base backup until its dependents expire as well.
        let mut chain_protected_ids: HashSet<BackupId> = HashSet::new();
        for m in db_manifests.iter() {
            if !retained_ids.contains(&m.backup_id) || m.backup_kind == BackupKind::Full {
                continue;
            }
            // Protect the latest non-copy-only FULL before this retained DIFF/LOG.
            let base_full = db_manifests.iter().rev().find(|cand| {
                cand.backup_kind == BackupKind::Full
                    && !cand.is_copy_only
                    && cand.created_at_utc <= m.created_at_utc
            });
            if let Some(full) = base_full {
                if !retained_ids.contains(&full.backup_id) {
                    chain_protected_ids.insert(full.backup_id);
                }
                // If this is a retained LOG, also protect the latest DIFF strictly between base FULL and this LOG.
                if m.backup_kind == BackupKind::Log
                    && let Some(base_diff) = db_manifests.iter().rev().find(|cand| {
                        cand.backup_kind == BackupKind::Diff
                            && cand.created_at_utc >= full.created_at_utc
                            && cand.created_at_utc <= m.created_at_utc
                    })
                    && !retained_ids.contains(&base_diff.backup_id)
                {
                    chain_protected_ids.insert(base_diff.backup_id);
                }
            }
        }

        for m in db_manifests.iter() {
            if m.created_at_utc >= retention_cutoff {
                continue;
            }
            if m.created_at_utc >= worm_cutoff {
                protected_by_worm += 1;
                continue;
            }
            if chain_protected_ids.contains(&m.backup_id) {
                protected_by_chain += 1;
                continue;
            }
            deletable.push((*m).clone());
        }
    }

    deletable.sort_by_key(|m| m.created_at_utc);
    RetentionPlan {
        deletable,
        protected_by_worm,
        protected_by_chain,
        aborted_no_fresh_full: any_aborted,
    }
}
