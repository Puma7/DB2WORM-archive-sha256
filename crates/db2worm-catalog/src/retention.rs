use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{BackupId, BackupKind, BackupManifest, DatabaseEngine};
use serde::{Deserialize, Serialize};

pub const DEFAULT_FRESH_FULL_MAX_HOURS: i64 = 48;
const MAX_POLICY_DAYS: u32 = 365_000;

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

fn same_fork(a: &BackupManifest, b: &BackupManifest) -> bool {
    match (&a.mssql_lsn, &b.mssql_lsn) {
        (Some(la), Some(lb)) => la
            .recovery_fork_id
            .eq_ignore_ascii_case(&lb.recovery_fork_id),
        _ => true,
    }
}

fn diff_matches_full(diff: &BackupManifest, full: &BackupManifest) -> bool {
    if !same_fork(diff, full) {
        return false;
    }
    match (&diff.mssql_lsn, &full.mssql_lsn) {
        (Some(ld), Some(lf)) => ld
            .differential_base_guid
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(&lf.backup_set_guid)),
        _ => true,
    }
}

fn parse_lsn(raw: &str) -> Option<u128> {
    raw.parse::<u128>().ok()
}

/// Evaluates which backups may be safely purged without breaking any retained
/// FULL -> DIFF -> LOG restore chain (including bridge LOGs crossing the retention cutoff, #8),
/// violating active WORM lock timers, or stalling Test-mode COPY_ONLY pruning (#67).
#[must_use]
pub fn plan_retention(
    manifests: &[BackupManifest],
    policy: &RetentionPolicy,
    now_utc: DateTime<Utc>,
) -> RetentionPlan {
    // Group strictly by `(engine, normalized_identity)` matching `CatalogStore::database_summaries`
    // so multi-engine DBs, blank `source_id`, and case-variant DB names never collide or split (#121).
    let mut by_db: HashMap<(DatabaseEngine, String), Vec<&BackupManifest>> = HashMap::new();
    for m in manifests {
        let identity = m
            .source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&m.database_name)
            .to_ascii_lowercase();
        by_db.entry((m.engine, identity)).or_default().push(m);
    }

    let fresh_hours = policy
        .require_fresh_full_hours
        .clamp(0, i64::from(MAX_POLICY_DAYS) * 24);
    let fresh_cutoff = now_utc - Duration::hours(fresh_hours);
    let retention_cutoff =
        now_utc - Duration::days(i64::from(policy.retention_days.min(MAX_POLICY_DAYS)));
    let worm_cutoff =
        now_utc - Duration::days(i64::from(policy.worm_lock_days.min(MAX_POLICY_DAYS)));

    let mut deletable = Vec::new();
    let mut protected_by_worm = 0usize;
    let mut protected_by_chain = 0usize;
    let mut any_aborted = false;

    for db_manifests in by_db.values_mut() {
        db_manifests.sort_by_key(|m| m.created_at_utc);

        let has_regular_backups = db_manifests.iter().any(|m| !m.is_copy_only);
        let has_fresh_regular_full = db_manifests.iter().any(|m| {
            m.backup_kind == BackupKind::Full && !m.is_copy_only && m.created_at_utc >= fresh_cutoff
        });
        let has_fresh_copy_only_full = db_manifests.iter().any(|m| {
            m.backup_kind == BackupKind::Full && m.is_copy_only && m.created_at_utc >= fresh_cutoff
        });

        // Self-contained copy-only FULLs may prune in Test mode once a fresh copy-only (or regular) FULL exists (#67).
        if !has_fresh_regular_full && !has_fresh_copy_only_full {
            any_aborted = true;
            continue;
        }
        if has_regular_backups && !has_fresh_regular_full {
            any_aborted = true;
        }

        // First determine which backups MUST stay because they are within retention or WORM lock.
        let mut retained_ids: HashSet<BackupId> = HashSet::new();
        for m in db_manifests.iter() {
            if m.created_at_utc >= retention_cutoff || m.created_at_utc >= worm_cutoff {
                retained_ids.insert(m.backup_id);
            }
        }

        // Dependency protection (#8): for EVERY retained regular DIFF/LOG, protect its base FULL,
        // matching DIFF base, and ALL intervening bridge LOGs on the same recovery fork.
        let mut chain_protected_ids: HashSet<BackupId> = HashSet::new();
        for m in db_manifests.iter() {
            if !retained_ids.contains(&m.backup_id)
                || m.backup_kind == BackupKind::Full
                || m.is_copy_only
            {
                continue;
            }
            let base_full = db_manifests.iter().rev().find(|cand| {
                cand.backup_kind == BackupKind::Full
                    && !cand.is_copy_only
                    && cand.created_at_utc <= m.created_at_utc
                    && if m.backup_kind == BackupKind::Diff {
                        diff_matches_full(m, cand)
                    } else {
                        same_fork(m, cand)
                    }
            });
            let Some(full) = base_full else {
                // Fail closed (#8): if dependencies cannot be established, protect older regular backups.
                for older in db_manifests.iter() {
                    if !older.is_copy_only && older.created_at_utc <= m.created_at_utc {
                        chain_protected_ids.insert(older.backup_id);
                    }
                }
                continue;
            };

            chain_protected_ids.insert(full.backup_id);

            if m.backup_kind == BackupKind::Log {
                let base_diff = db_manifests.iter().rev().find(|cand| {
                    cand.backup_kind == BackupKind::Diff
                        && !cand.is_copy_only
                        && cand.created_at_utc >= full.created_at_utc
                        && cand.created_at_utc <= m.created_at_utc
                        && diff_matches_full(cand, full)
                });
                let anchor = if let Some(diff) = base_diff {
                    chain_protected_ids.insert(diff.backup_id);
                    diff
                } else {
                    full
                };

                let anchor_last_lsn = anchor
                    .mssql_lsn
                    .as_ref()
                    .and_then(|l| parse_lsn(&l.last_lsn));
                let target_first_lsn = m.mssql_lsn.as_ref().and_then(|l| parse_lsn(&l.first_lsn));

                // Protect ALL bridge LOGs between anchor and retained LOG `m` (#8).
                for cand in db_manifests.iter() {
                    if cand.backup_kind != BackupKind::Log
                        || cand.is_copy_only
                        || !same_fork(cand, m)
                    {
                        continue;
                    }
                    let cand_first = cand
                        .mssql_lsn
                        .as_ref()
                        .and_then(|l| parse_lsn(&l.first_lsn));
                    let cand_last = cand.mssql_lsn.as_ref().and_then(|l| parse_lsn(&l.last_lsn));

                    let bridges_anchor = if let (Some(a_lsn), Some(t_lsn), Some(cf), Some(cl)) =
                        (anchor_last_lsn, target_first_lsn, cand_first, cand_last)
                    {
                        cf <= t_lsn
                            && (cl > a_lsn
                                || (cl == a_lsn && cand.created_at_utc >= anchor.created_at_utc))
                    } else {
                        cand.created_at_utc >= anchor.created_at_utc
                    };

                    if bridges_anchor {
                        chain_protected_ids.insert(cand.backup_id);
                    }
                }
            }
        }

        for m in db_manifests.iter() {
            if m.created_at_utc >= retention_cutoff {
                continue;
            }
            if !m.is_copy_only && !has_fresh_regular_full {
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
