use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use chrono::{DateTime, Utc};
use db2worm_core::{BackupKind, MsSqlLogicalFile, MsSqlLsnMetadata};
use serde::{Deserialize, Serialize};

use crate::error::MsSqlError;

/// Parsed SQL Server backup header (from `RESTORE HEADERONLY` or a reconstructed `.manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupHeaderInfo {
    pub file_path: String,
    pub database_name: String,
    pub backup_kind: BackupKind,
    pub is_copy_only: bool,
    pub is_damaged: bool,
    pub first_lsn: u128,
    pub last_lsn: u128,
    pub checkpoint_lsn: u128,
    pub database_backup_lsn: u128,
    pub backup_set_guid: String,
    pub differential_base_guid: Option<String>,
    pub recovery_fork_id: String,
    pub backup_start_utc: DateTime<Utc>,
    pub backup_finish_utc: DateTime<Utc>,
    #[serde(default)]
    pub server_utc_offset_minutes: Option<i32>,
    #[serde(default)]
    pub logical_files: Vec<MsSqlLogicalFile>,
    #[serde(default)]
    pub has_backup_checksums: Option<bool>,
}

impl BackupHeaderInfo {
    #[must_use]
    pub fn to_manifest_lsn(&self) -> MsSqlLsnMetadata {
        MsSqlLsnMetadata {
            first_lsn: self.first_lsn.to_string(),
            last_lsn: self.last_lsn.to_string(),
            checkpoint_lsn: self.checkpoint_lsn.to_string(),
            database_backup_lsn: self.database_backup_lsn.to_string(),
            backup_set_guid: self.backup_set_guid.clone(),
            differential_base_guid: self.differential_base_guid.clone(),
            recovery_fork_id: self.recovery_fork_id.clone(),
            is_damaged: self.is_damaged,
            backup_start_utc: Some(self.backup_start_utc),
            backup_finish_utc: Some(self.backup_finish_utc),
            server_utc_offset_minutes: self.server_utc_offset_minutes,
            logical_files: self.logical_files.clone(),
            has_backup_checksums: self.has_backup_checksums,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlan {
    pub database_name: String,
    pub steps: Vec<BackupHeaderInfo>,
    pub covered_until_utc: DateTime<Utc>,
    pub stop_at_utc: Option<DateTime<Utc>>,
}

/// Result of best-effort chain resolution (`--latest-reachable` & dashboard recovery point, #9, #66).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BestReachablePlan {
    pub plan: RestorePlan,
    /// Non-`None` when a gap or incomplete tail prevented reaching the latest available backup or requested target.
    pub limitation: Option<String>,
}

struct ChainAttempt {
    plan: RestorePlan,
    gap: Option<(u128, u128, String)>,
    full_is_regular: bool,
}

/// Evaluates a single `(FULL [+ optional DIFF] + contiguous LOGs)` candidate chain.
fn build_chain_from_base(
    full: &BackupHeaderInfo,
    diff: Option<&BackupHeaderInfo>,
    all_valid: &[&BackupHeaderInfo],
    limit: DateTime<Utc>,
    target_utc: Option<DateTime<Utc>>,
) -> ChainAttempt {
    let mut steps = vec![full.clone()];
    let mut current_lsn = full.last_lsn;
    // Guaranteed PITR point: FULL/DIFF recover to their recovery LSN near `backup_finish_utc`,
    // whereas `BACKUP LOG` captures `LastLSN` near `backup_start_utc` (#122).
    let mut covered_until = full.backup_finish_utc;
    let mut last_finish_utc = full.backup_finish_utc;
    let fork_id = full.recovery_fork_id.as_str();

    if let Some(d) = diff {
        current_lsn = d.last_lsn;
        covered_until = d.backup_finish_utc;
        last_finish_utc = d.backup_finish_utc;
        steps.push(d.clone());
    }

    let mut used_paths: HashSet<&str> = HashSet::new();
    let mut candidate_logs: Vec<&BackupHeaderInfo> = all_valid
        .iter()
        .copied()
        .filter(|h| {
            h.backup_kind == BackupKind::Log && h.recovery_fork_id.eq_ignore_ascii_case(fork_id)
        })
        .collect();
    candidate_logs.sort_by_key(|h| (h.first_lsn, h.last_lsn, h.backup_finish_utc));

    let mut log_iter = candidate_logs.iter().enumerate().peekable();
    let mut advancing_heap: BinaryHeap<(u128, usize)> = BinaryHeap::new();
    let mut quiet_by_lsn: HashMap<u128, VecDeque<usize>> = HashMap::new();

    while covered_until < limit {
        while let Some(&(idx, h)) = log_iter.peek() {
            if h.first_lsn > current_lsn {
                break;
            }
            let _ = log_iter.next();
            if h.last_lsn > current_lsn {
                advancing_heap.push((h.last_lsn, idx));
            } else if h.last_lsn == current_lsn {
                // Includes quiet post-FULL/DIFF logs where `first_lsn <= current_lsn && last_lsn == current_lsn` (#122).
                quiet_by_lsn.entry(h.last_lsn).or_default().push_back(idx);
            }
        }

        let mut chosen_idx: Option<usize> = None;
        while let Some((top_last, idx)) = advancing_heap.pop() {
            if top_last < current_lsn {
                break;
            }
            let cand = candidate_logs[idx];
            if used_paths.contains(cand.file_path.as_str()) {
                continue;
            }
            if top_last == current_lsn {
                quiet_by_lsn.entry(current_lsn).or_default().push_back(idx);
                continue;
            }
            chosen_idx = Some(idx);
            break;
        }

        if chosen_idx.is_none()
            && let Some(queue) = quiet_by_lsn.get_mut(&current_lsn)
        {
            while let Some(idx) = queue.pop_front() {
                let cand = candidate_logs[idx];
                if !used_paths.contains(cand.file_path.as_str())
                    && cand.backup_finish_utc > last_finish_utc
                {
                    chosen_idx = Some(idx);
                    break;
                }
            }
        }

        let Some(idx) = chosen_idx else {
            break;
        };

        let chosen = candidate_logs[idx];
        used_paths.insert(chosen.file_path.as_str());
        current_lsn = chosen.last_lsn;
        // Advance guaranteed PITR coverage using `backup_start_utc` for LOG backups so transactions
        // committed during a long-running LOG backup are never silently dropped (#122).
        covered_until = covered_until.max(chosen.backup_start_utc);
        last_finish_utc = last_finish_utc.max(chosen.backup_finish_utc);
        steps.push(chosen.clone());
    }

    let gap = if covered_until < limit {
        candidate_logs
            .iter()
            .copied()
            .find(|h| !used_paths.contains(h.file_path.as_str()) && h.first_lsn > current_lsn)
            .map(|detached| (current_lsn, detached.first_lsn, detached.file_path.clone()))
    } else {
        None
    };

    ChainAttempt {
        plan: RestorePlan {
            database_name: full.database_name.clone(),
            steps,
            covered_until_utc: covered_until,
            stop_at_utc: target_utc,
        },
        gap,
        full_is_regular: !full.is_copy_only,
    }
}

fn filter_valid_headers(
    headers: &[BackupHeaderInfo],
) -> Result<Vec<&BackupHeaderInfo>, MsSqlError> {
    let mut expected_db: Option<&str> = None;
    let mut valid = Vec::new();
    for h in headers {
        if let Some(first_db) = expected_db {
            if !h.database_name.eq_ignore_ascii_case(first_db) {
                return Err(MsSqlError::InvalidInput(format!(
                    "mixed database headers in restore chain ('{first_db}' vs '{}')",
                    h.database_name
                )));
            }
        } else {
            expected_db = Some(h.database_name.as_str());
        }
        if h.is_damaged
            || h.backup_set_guid.trim().is_empty()
            || h.recovery_fork_id.trim().is_empty()
        {
            continue;
        }
        valid.push(h);
    }
    Ok(valid)
}

fn candidate_chains(
    valid: &[&BackupHeaderInfo],
    limit: DateTime<Utc>,
    target_utc: Option<DateTime<Utc>>,
) -> Result<Vec<ChainAttempt>, MsSqlError> {
    let mut fulls: Vec<&BackupHeaderInfo> = valid
        .iter()
        .copied()
        .filter(|h| h.backup_kind == BackupKind::Full && h.backup_finish_utc <= limit)
        .collect();
    if fulls.is_empty() {
        return Err(MsSqlError::NoFullBackupFound);
    }
    // Newest first so any reported gap comes from the newest FULL candidate.
    fulls.sort_by_key(|a| std::cmp::Reverse(a.backup_finish_utc));

    let mut attempts = Vec::new();
    for full in fulls {
        let best_diff = if full.is_copy_only {
            None
        } else {
            valid
                .iter()
                .copied()
                .filter(|h| {
                    h.backup_kind == BackupKind::Diff
                        && h.backup_finish_utc <= limit
                        && h.recovery_fork_id
                            .eq_ignore_ascii_case(&full.recovery_fork_id)
                        && h.differential_base_guid
                            .as_deref()
                            .is_some_and(|g| g.eq_ignore_ascii_case(&full.backup_set_guid))
                })
                .max_by_key(|h| h.backup_finish_utc)
        };
        // Try WITH latest matching DIFF first (fewest logs), then ALSO try FULL-only in case the DIFF
        // sits across a broken log range while FULL + LOGs remain contiguous (#66).
        if let Some(diff) = best_diff {
            attempts.push(build_chain_from_base(
                full,
                Some(diff),
                valid,
                limit,
                target_utc,
            ));
        }
        attempts.push(build_chain_from_base(full, None, valid, limit, target_utc));
    }
    Ok(attempts)
}

/// Resolves a strict, gap-free SQL Server restore chain (`FULL` + optional `DIFF` + ordered `LOG`s).
///
/// Key hardening:
/// - Enforces single `database_name`, rejects damaged headers and empty GUIDs, compares UUIDs case-insensitively (#54).
/// - Evaluates both regular `FULL + DIFF` and `COPY_ONLY FULL` candidates so a newer `COPY_ONLY`
///   never discards an intact regular chain covering `target_utc` (#54).
/// - Handles quiet-night empty transaction logs where `first_lsn == last_lsn == current_lsn`.
/// - Explicitly fails with `MsSqlError::LogGapDetected` if no gap-free chain covers `target_utc` (or latest).
pub fn resolve_restore_chain(
    headers: &[BackupHeaderInfo],
    target_utc: Option<DateTime<Utc>>,
) -> Result<RestorePlan, MsSqlError> {
    let valid = filter_valid_headers(headers)?;
    let limit = target_utc.unwrap_or(DateTime::<Utc>::MAX_UTC);
    let attempts = candidate_chains(&valid, limit, target_utc)?;

    // Prefer a gap-free chain covering `target_utc` (if given):
    // - When `target_utc.is_some()`, every matching intact chain already covers the requested point,
    //   so rank by fewest steps first, then newest base FULL, then regular over COPY_ONLY (#122).
    // - When `target_utc.is_none()`, maximize `covered_until_utc` first, then fewest steps, then regular.
    let intact = attempts
        .iter()
        .filter(|a| a.gap.is_none() && target_utc.is_none_or(|req| a.plan.covered_until_utc >= req))
        .max_by(|a, b| {
            if target_utc.is_some() {
                b.plan
                    .steps
                    .len()
                    .cmp(&a.plan.steps.len())
                    .then_with(|| {
                        a.plan.steps[0]
                            .backup_finish_utc
                            .cmp(&b.plan.steps[0].backup_finish_utc)
                    })
                    .then_with(|| a.full_is_regular.cmp(&b.full_is_regular))
                    .then_with(|| a.plan.covered_until_utc.cmp(&b.plan.covered_until_utc))
            } else {
                a.plan
                    .covered_until_utc
                    .cmp(&b.plan.covered_until_utc)
                    .then_with(|| b.plan.steps.len().cmp(&a.plan.steps.len()))
                    .then_with(|| a.full_is_regular.cmp(&b.full_is_regular))
            }
        });
    if let Some(best) = intact {
        return Ok(best.plan.clone());
    }

    // No intact chain met the request: surface the most actionable failure from the newest candidate.
    if let Some(first_gap) = attempts.iter().find_map(|a| a.gap.clone()) {
        return Err(MsSqlError::LogGapDetected {
            expected_lsn: first_gap.0,
            next_first_lsn: first_gap.1,
            next_file: first_gap.2,
        });
    }

    let best_covered = attempts
        .iter()
        .map(|a| a.plan.covered_until_utc)
        .max()
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    Err(MsSqlError::TargetTimeNotCovered {
        covered_until: best_covered.to_rfc3339(),
        requested: target_utc.unwrap_or(limit).to_rfc3339(),
    })
}

/// Always computes the best reachable consistent recovery point even when a later LSN gap exists,
/// returning any gap or truncation as an explicit `limitation` string (`--latest-reachable` & #9, #66).
pub fn resolve_best_reachable_chain(
    headers: &[BackupHeaderInfo],
    target_utc: Option<DateTime<Utc>>,
) -> Result<BestReachablePlan, MsSqlError> {
    let valid = filter_valid_headers(headers)?;
    let limit = target_utc.unwrap_or(DateTime::<Utc>::MAX_UTC);
    let attempts = candidate_chains(&valid, limit, target_utc)?;

    let best = attempts
        .into_iter()
        .max_by(|a, b| {
            a.plan
                .covered_until_utc
                .cmp(&b.plan.covered_until_utc)
                .then_with(|| a.gap.is_none().cmp(&b.gap.is_none()))
                .then_with(|| b.plan.steps.len().cmp(&a.plan.steps.len()))
                .then_with(|| a.full_is_regular.cmp(&b.full_is_regular))
        })
        .ok_or(MsSqlError::NoFullBackupFound)?;

    let limitation = if let Some((expected_lsn, next_first_lsn, next_file)) = best.gap {
        Some(format!(
            "LSN gap detected after {} (expected LSN <= {expected_lsn}, next log starts at {next_first_lsn} in '{next_file}'); best reachable recovery point is {}",
            best.plan.covered_until_utc.to_rfc3339(),
            best.plan.covered_until_utc.to_rfc3339()
        ))
    } else if let Some(req) = target_utc
        && best.plan.covered_until_utc < req
    {
        Some(format!(
            "Requested target {} is beyond latest available chain; best reachable recovery point is {}",
            req.to_rfc3339(),
            best.plan.covered_until_utc.to_rfc3339()
        ))
    } else {
        None
    };

    let mut plan = best.plan;
    // Only clamp `stop_at_utc` when an explicit target was requested; for latest-reachable restore
    // (`target_utc = None`), omitting `STOPAT` restores the complete intact prefix without Msg 4338 drift (#122).
    if target_utc.is_some() && limitation.is_some() {
        plan.stop_at_utc = Some(plan.covered_until_utc);
    }

    Ok(BestReachablePlan { plan, limitation })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn utc(hour: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, hour, min, 0).unwrap()
    }

    fn hdr(
        path: &str,
        kind: BackupKind,
        first_lsn: u128,
        last_lsn: u128,
        finish: DateTime<Utc>,
        guid: &str,
        diff_base: Option<&str>,
    ) -> BackupHeaderInfo {
        BackupHeaderInfo {
            file_path: path.to_string(),
            database_name: "eazybusiness".to_string(),
            backup_kind: kind,
            is_copy_only: false,
            is_damaged: false,
            first_lsn,
            last_lsn,
            checkpoint_lsn: first_lsn,
            database_backup_lsn: 100,
            backup_set_guid: guid.to_string(),
            differential_base_guid: diff_base.map(ToString::to_string),
            recovery_fork_id: "fork-1".to_string(),
            backup_start_utc: finish,
            backup_finish_utc: finish,
            server_utc_offset_minutes: Some(60),
            logical_files: Vec::new(),
            has_backup_checksums: Some(true),
        }
    }

    #[test]
    fn builds_full_diff_log_chain_to_stopat_target() {
        let headers = vec![
            hdr(
                "full.bak",
                BackupKind::Full,
                100,
                120,
                utc(1, 5),
                "g-full",
                None,
            ),
            hdr(
                "diff.bak",
                BackupKind::Diff,
                200,
                220,
                utc(5, 5),
                "g-diff",
                // Uppercase GUID verifies case-insensitive UUID matching (#54)
                Some("G-FULL"),
            ),
            hdr(
                "log1.trn",
                BackupKind::Log,
                210,
                260,
                utc(5, 15),
                "g-l1",
                None,
            ),
            hdr(
                "log2.trn",
                BackupKind::Log,
                260,
                310,
                utc(5, 25),
                "g-l2",
                None,
            ),
            hdr(
                "log3.trn",
                BackupKind::Log,
                310,
                360,
                utc(5, 35),
                "g-l3",
                None,
            ),
        ];

        let plan = resolve_restore_chain(&headers, Some(utc(5, 20))).unwrap();
        let names: Vec<&str> = plan.steps.iter().map(|s| s.file_path.as_str()).collect();
        assert_eq!(names, vec!["full.bak", "diff.bak", "log1.trn", "log2.trn"]);
        assert_eq!(plan.covered_until_utc, utc(5, 25));

        // Exact STOPAT boundary equal to log1 finish time stops BEFORE log2!
        let exact = resolve_restore_chain(&headers, Some(utc(5, 15))).unwrap();
        let exact_names: Vec<&str> = exact.steps.iter().map(|s| s.file_path.as_str()).collect();
        assert_eq!(exact_names, vec!["full.bak", "diff.bak", "log1.trn"]);

        // DIFF guards: future DIFF after limit, wrong fork DIFF, wrong base GUID DIFF MUST all be rejected!
        let mut wrong_fork_diff = hdr(
            "diff_wrong_fork.bak",
            BackupKind::Diff,
            230,
            240,
            utc(5, 6),
            "g-diff-wf",
            Some("g-full"),
        );
        wrong_fork_diff.recovery_fork_id = "fork-other".to_string();
        let wrong_base_diff = hdr(
            "diff_wrong_base.bak",
            BackupKind::Diff,
            230,
            245,
            utc(5, 7),
            "g-diff-wb",
            Some("g-other-full"),
        );
        let future_diff = hdr(
            "diff_future.bak",
            BackupKind::Diff,
            400,
            450,
            utc(6, 0),
            "g-diff-fut",
            Some("g-full"),
        );
        let mut guarded = headers.clone();
        guarded.push(wrong_fork_diff);
        guarded.push(wrong_base_diff);
        guarded.push(future_diff);
        let plan_guarded = resolve_restore_chain(&guarded, Some(utc(5, 20))).unwrap();
        let guarded_names: Vec<&str> = plan_guarded
            .steps
            .iter()
            .map(|s| s.file_path.as_str())
            .collect();
        assert_eq!(
            guarded_names,
            vec!["full.bak", "diff.bak", "log1.trn", "log2.trn"]
        );
    }

    #[test]
    fn handles_quiet_night_empty_logs_with_equal_first_and_last_lsn() {
        let headers = vec![
            hdr(
                "full.bak",
                BackupKind::Full,
                100,
                120,
                utc(1, 5),
                "g-full",
                None,
            ),
            hdr(
                "log_quiet_1.trn",
                BackupKind::Log,
                120,
                120,
                utc(1, 15),
                "g-l1",
                None,
            ),
            hdr(
                "log_quiet_2.trn",
                BackupKind::Log,
                120,
                120,
                utc(1, 25),
                "g-l2",
                None,
            ),
        ];

        let plan = resolve_restore_chain(&headers, Some(utc(1, 20))).unwrap();
        let names: Vec<&str> = plan.steps.iter().map(|s| s.file_path.as_str()).collect();
        assert_eq!(
            names,
            vec!["full.bak", "log_quiet_1.trn", "log_quiet_2.trn"]
        );
        assert_eq!(plan.covered_until_utc, utc(1, 25));

        let mut with_stale = headers;
        with_stale.push(hdr(
            "stale_quiet.trn",
            BackupKind::Log,
            120,
            120,
            utc(1, 5),
            "g-stale",
            None,
        ));
        let full_quiet_plan = resolve_restore_chain(&with_stale, None).unwrap();
        let full_names: Vec<&str> = full_quiet_plan
            .steps
            .iter()
            .map(|s| s.file_path.as_str())
            .collect();
        assert_eq!(
            full_names,
            vec!["full.bak", "log_quiet_1.trn", "log_quiet_2.trn"]
        );
    }

    #[test]
    fn detects_missing_log_gap_and_offers_best_reachable_point() {
        let headers = vec![
            hdr(
                "full.bak",
                BackupKind::Full,
                100,
                120,
                utc(1, 5),
                "g-full",
                None,
            ),
            hdr(
                "log1.trn",
                BackupKind::Log,
                120,
                150,
                utc(1, 15),
                "g-l1",
                None,
            ),
            // log2 (150..200) is missing!
            hdr(
                "log3.trn",
                BackupKind::Log,
                200,
                250,
                utc(1, 35),
                "g-l3",
                None,
            ),
        ];

        // Strict mode still fails with LogGapDetected.
        let err = resolve_restore_chain(&headers, None).unwrap_err();
        assert!(matches!(
            err,
            MsSqlError::LogGapDetected {
                expected_lsn: 150,
                next_first_lsn: 200,
                ..
            }
        ));

        // Best-reachable mode returns usable FULL + log1 up to 01:15 with explicit limitation (#66)!
        let best = resolve_best_reachable_chain(&headers, None).unwrap();
        let names: Vec<&str> = best
            .plan
            .steps
            .iter()
            .map(|s| s.file_path.as_str())
            .collect();
        assert_eq!(names, vec!["full.bak", "log1.trn"]);
        assert_eq!(best.plan.covered_until_utc, utc(1, 15));
        assert_eq!(best.plan.stop_at_utc, None);
        assert!(best.limitation.as_deref().unwrap().contains("150"));
        assert!(best.limitation.as_deref().unwrap().contains("200"));

        // Target beyond available logs without gap returns limitation + clamped stop_at_utc (#122)
        let no_gap = headers[0..2].to_vec();
        let beyond = resolve_best_reachable_chain(&no_gap, Some(utc(2, 0))).unwrap();
        assert_eq!(beyond.plan.covered_until_utc, utc(1, 15));
        assert_eq!(beyond.plan.stop_at_utc, Some(utc(1, 15)));
        assert!(beyond.limitation.is_some());

        // Intact chain returns limitation = None
        let exact = resolve_best_reachable_chain(&no_gap, Some(utc(1, 15))).unwrap();
        assert!(exact.limitation.is_none());
        assert_eq!(exact.plan.covered_until_utc, utc(1, 15));

        // Regression tests for #122:
        // 1) PITR must advance until `backup_start_utc >= target_utc` (not `backup_finish_utc`)!
        let mut slow_log1 = hdr(
            "slow_log1.trn",
            BackupKind::Log,
            120,
            150,
            utc(1, 20),
            "g-sl1",
            None,
        );
        slow_log1.backup_start_utc = utc(1, 10);
        let mut log2_after = hdr(
            "log2_after.trn",
            BackupKind::Log,
            150,
            190,
            utc(1, 30),
            "g-sl2",
            None,
        );
        log2_after.backup_start_utc = utc(1, 25);
        let pitr_headers = vec![headers[0].clone(), slow_log1, log2_after];
        let pitr_plan = resolve_restore_chain(&pitr_headers, Some(utc(1, 15))).unwrap();
        let pitr_names: Vec<&str> = pitr_plan
            .steps
            .iter()
            .map(|s| s.file_path.as_str())
            .collect();
        assert_eq!(
            pitr_names,
            vec!["full.bak", "slow_log1.trn", "log2_after.trn"]
        );
        assert_eq!(pitr_plan.covered_until_utc, utc(1, 25));

        // 2) Quiet post-FULL log with `first_lsn < last_lsn == current_lsn` is included (#122)!
        let quiet_overlap = hdr(
            "quiet_overlap.trn",
            BackupKind::Log,
            115,
            120,
            utc(1, 15),
            "g-qo",
            None,
        );
        let quiet_plan = resolve_restore_chain(&[headers[0].clone(), quiet_overlap], None).unwrap();
        assert_eq!(quiet_plan.steps.len(), 2);
        assert_eq!(quiet_plan.steps[1].file_path, "quiet_overlap.trn");

        // 3) When `target_utc.is_some()`, prefer the shorter newer chain over an older longer chain (#122)!
        let old_full = hdr(
            "old_full.bak",
            BackupKind::Full,
            10,
            20,
            utc(0, 5),
            "g-oldf",
            None,
        );
        let old_l1 = hdr(
            "old_l1.trn",
            BackupKind::Log,
            20,
            50,
            utc(1, 0),
            "g-ol1",
            None,
        );
        let old_l2 = hdr(
            "old_l2.trn",
            BackupKind::Log,
            50,
            80,
            utc(2, 0),
            "g-ol2",
            None,
        );
        let old_l3 = hdr(
            "old_l3.trn",
            BackupKind::Log,
            80,
            120,
            utc(3, 55),
            "g-ol3",
            None,
        );
        let new_full = hdr(
            "new_full.bak",
            BackupKind::Full,
            100,
            120,
            utc(3, 0),
            "g-newf",
            None,
        );
        let new_l1 = hdr(
            "new_l1.trn",
            BackupKind::Log,
            120,
            140,
            utc(3, 30),
            "g-nl1",
            None,
        );
        let short_plan = resolve_restore_chain(
            &[old_full, old_l1, old_l2, old_l3, new_full, new_l1],
            Some(utc(3, 20)),
        )
        .unwrap();
        let short_names: Vec<&str> = short_plan
            .steps
            .iter()
            .map(|s| s.file_path.as_str())
            .collect();
        assert_eq!(short_names, vec!["new_full.bak", "new_l1.trn"]);
    }

    #[test]
    fn skips_broken_diff_and_falls_back_from_copy_only_to_intact_regular_chain() {
        // Regular FULL at 01:05 + DIFF at 05:05 + LOGs up to 06:00, PLUS a newer COPY_ONLY FULL at 05:30!
        // Requesting 06:00 must NOT get stranded on the COPY_ONLY FULL (#54).
        let mut copy_only = hdr(
            "copy_only_0530.bak",
            BackupKind::Full,
            500,
            510,
            utc(5, 30),
            "g-co",
            None,
        );
        copy_only.is_copy_only = true;
        let headers = vec![
            hdr(
                "full_0105.bak",
                BackupKind::Full,
                100,
                120,
                utc(1, 5),
                "g-full",
                None,
            ),
            hdr(
                "diff_0505.bak",
                BackupKind::Diff,
                200,
                220,
                utc(5, 5),
                "g-diff",
                Some("g-full"),
            ),
            hdr(
                "log_0515.trn",
                BackupKind::Log,
                210,
                300,
                utc(5, 15),
                "g-l1",
                None,
            ),
            hdr(
                "log_0600.trn",
                BackupKind::Log,
                300,
                400,
                utc(6, 0),
                "g-l2",
                None,
            ),
            copy_only,
        ];
        let plan = resolve_restore_chain(&headers, Some(utc(6, 0))).unwrap();
        let names: Vec<&str> = plan.steps.iter().map(|s| s.file_path.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "full_0105.bak",
                "diff_0505.bak",
                "log_0515.trn",
                "log_0600.trn"
            ]
        );

        // Corrupt DIFF is ignored and FULL + LOGs still recover cleanly (#66)
        let mut bad_diff = hdr(
            "bad_diff.bak",
            BackupKind::Diff,
            150,
            180,
            utc(2, 0),
            "g-bdiff",
            Some("g-full"),
        );
        bad_diff.is_damaged = true;
        let skip_diff_headers = vec![
            hdr(
                "full_0105.bak",
                BackupKind::Full,
                100,
                120,
                utc(1, 5),
                "g-full",
                None,
            ),
            bad_diff,
            hdr(
                "log_0215.trn",
                BackupKind::Log,
                120,
                200,
                utc(2, 15),
                "g-l1",
                None,
            ),
        ];
        let recovered = resolve_restore_chain(&skip_diff_headers, Some(utc(2, 15))).unwrap();
        assert_eq!(recovered.steps.len(), 2);
        assert_eq!(recovered.steps[1].file_path, "log_0215.trn");
    }

    #[test]
    fn ignores_damaged_empty_guid_wrong_fork_and_rejects_mixed_databases() {
        let mut damaged_diff = hdr(
            "bad_diff.bak",
            BackupKind::Diff,
            200,
            220,
            utc(5, 5),
            "g-diff",
            Some("g-full"),
        );
        damaged_diff.is_damaged = true;

        let mut empty_guid_full = hdr(
            "empty_guid.bak",
            BackupKind::Full,
            300,
            320,
            utc(6, 0),
            "",
            None,
        );
        empty_guid_full.backup_set_guid = String::new();

        let mut empty_fork_full = hdr(
            "empty_fork.bak",
            BackupKind::Full,
            300,
            320,
            utc(6, 0),
            "g-ef",
            None,
        );
        empty_fork_full.recovery_fork_id = String::new();

        let mut wrong_fork_log = hdr(
            "fork2.trn",
            BackupKind::Log,
            120,
            200,
            utc(1, 15),
            "g-l1",
            None,
        );
        wrong_fork_log.recovery_fork_id = "fork-2".to_string();

        let headers = vec![
            hdr(
                "full.bak",
                BackupKind::Full,
                100,
                120,
                utc(1, 5),
                "g-full",
                None,
            ),
            damaged_diff,
            empty_guid_full,
            empty_fork_full,
            wrong_fork_log,
        ];

        let plan = resolve_restore_chain(&headers, None).unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].file_path, "full.bak");

        // Mixed database headers must be rejected (#54)
        let mut other_db = hdr(
            "other.bak",
            BackupKind::Full,
            100,
            120,
            utc(1, 5),
            "g-other",
            None,
        );
        other_db.database_name = "OtherDB".to_string();
        assert!(matches!(
            resolve_restore_chain(&[headers[0].clone(), other_db], None),
            Err(MsSqlError::InvalidInput(_))
        ));
    }

    #[test]
    fn errors_when_no_full_exists_or_target_time_not_covered() {
        assert!(matches!(
            resolve_restore_chain(&[], None),
            Err(MsSqlError::NoFullBackupFound)
        ));
        assert!(matches!(
            resolve_best_reachable_chain(&[], None),
            Err(MsSqlError::NoFullBackupFound)
        ));

        let headers = vec![hdr(
            "full.bak",
            BackupKind::Full,
            100,
            120,
            utc(5, 0),
            "g-full",
            None,
        )];
        assert!(matches!(
            resolve_restore_chain(&headers, Some(utc(4, 0))),
            Err(MsSqlError::NoFullBackupFound)
        ));
        let err = resolve_restore_chain(&headers, Some(utc(6, 0))).unwrap_err();
        match err {
            MsSqlError::TargetTimeNotCovered {
                covered_until,
                requested,
            } => {
                assert_eq!(covered_until, utc(5, 0).to_rfc3339());
                assert_eq!(requested, utc(6, 0).to_rfc3339());
            }
            other => panic!("expected TargetTimeNotCovered, got {other:?}"),
        }
        let best_beyond = resolve_best_reachable_chain(&headers, Some(utc(6, 0))).unwrap();
        assert_eq!(best_beyond.plan.covered_until_utc, utc(5, 0));
        assert_eq!(best_beyond.plan.stop_at_utc, Some(utc(5, 0)));
        assert!(
            best_beyond
                .limitation
                .as_deref()
                .is_some_and(|m| m.contains("beyond latest available chain"))
        );
        let best_exact = resolve_best_reachable_chain(&headers, Some(utc(5, 0))).unwrap();
        assert!(best_exact.limitation.is_none());
        assert_eq!(best_exact.plan.stop_at_utc, Some(utc(5, 0)));
    }

    #[test]
    fn prefers_regular_full_over_copy_only_and_never_attaches_diff_to_copy_only() {
        let mut copy_only = hdr(
            "copy_only.bak",
            BackupKind::Full,
            100,
            120,
            utc(1, 5),
            "g-co",
            None,
        );
        copy_only.is_copy_only = true;
        let diff_wrong = hdr(
            "diff.bak",
            BackupKind::Diff,
            120,
            140,
            utc(5, 5),
            "g-diff",
            Some("g-co"),
        );

        let plan_co = resolve_restore_chain(&[copy_only.clone(), diff_wrong], None).unwrap();
        assert_eq!(plan_co.steps.len(), 1);
        assert_eq!(plan_co.steps[0].file_path, "copy_only.bak");

        let regular = hdr(
            "regular.bak",
            BackupKind::Full,
            100,
            120,
            utc(1, 5),
            "g-reg",
            None,
        );
        let plan_reg = resolve_restore_chain(&[copy_only.clone(), regular.clone()], None).unwrap();
        assert_eq!(plan_reg.steps[0].file_path, "regular.bak");
        let best_reg = resolve_best_reachable_chain(&[copy_only, regular], None).unwrap();
        assert_eq!(best_reg.plan.steps[0].file_path, "regular.bak");
        assert!(best_reg.limitation.is_none());
        let meta = plan_reg.steps[0].to_manifest_lsn();
        assert_eq!(meta.first_lsn, "100");
        assert_eq!(meta.backup_finish_utc, Some(utc(1, 5)));
        assert_eq!(meta.server_utc_offset_minutes, Some(60));
    }

    #[test]
    fn resolves_1000_log_chain_quickly_without_regression() {
        let mut headers = Vec::with_capacity(1001);
        let base_time = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
        headers.push(hdr(
            "full.bak",
            BackupKind::Full,
            1000,
            1010,
            base_time,
            "g-full",
            None,
        ));
        for i in 0u128..1000 {
            let start = 1010 + i * 10;
            let end = start + 10;
            let t = base_time + chrono::Duration::minutes((i as i64) + 1);
            headers.push(hdr(
                &format!("log_{i:04}.trn"),
                BackupKind::Log,
                start,
                end,
                t,
                &format!("g-{i}"),
                None,
            ));
        }

        let started = std::time::Instant::now();
        let plan = resolve_restore_chain(&headers, None).unwrap();
        let elapsed = started.elapsed();

        assert_eq!(plan.steps.len(), 1001);
        assert!(
            elapsed.as_millis() < 500,
            "1000-log chain resolution took too long: {elapsed:?}"
        );
    }

    #[test]
    fn advancing_heap_discards_regressing_logs_and_promotes_same_lsn_later_finish() {
        // Case A: overlapping shorter log (110..115) left in advancing_heap after longer log (110..130)
        // must be discarded (`top_last < current_lsn`), never appended regressively (kills `< -> ==`).
        let full = hdr(
            "full.bak",
            BackupKind::Full,
            100,
            110,
            utc(1, 0),
            "g-full",
            None,
        );
        let log_short = hdr(
            "log_short.trn",
            BackupKind::Log,
            110,
            115,
            utc(1, 10),
            "g-short",
            None,
        );
        let log_long = hdr(
            "log_long.trn",
            BackupKind::Log,
            110,
            130,
            utc(1, 20),
            "g-long",
            None,
        );
        let plan_a = resolve_restore_chain(&[full.clone(), log_short, log_long], None).unwrap();
        assert_eq!(plan_a.steps.len(), 2);
        assert_eq!(plan_a.steps[1].file_path, "log_long.trn");

        // Case B: two logs with identical `last_lsn = 120` in advancing_heap where the lower-index entry
        // (`first_lsn = 105`, later finish `01:20`) is popped AFTER the higher-index entry (`first_lsn = 110`,
        // earlier finish `01:10`). When popped with `top_last == current_lsn`, it MUST move to `quiet_by_lsn`
        // rather than breaking out of the heap loop (kills `< -> <=`).
        let log_early_idx_late_finish = hdr(
            "log_late.trn",
            BackupKind::Log,
            105,
            120,
            utc(1, 20),
            "g-late",
            None,
        );
        let log_late_idx_early_finish = hdr(
            "log_early.trn",
            BackupKind::Log,
            110,
            120,
            utc(1, 10),
            "g-early",
            None,
        );
        let plan_b = resolve_restore_chain(
            &[full, log_early_idx_late_finish, log_late_idx_early_finish],
            None,
        )
        .unwrap();
        assert_eq!(plan_b.steps.len(), 3);
        assert_eq!(plan_b.steps[1].file_path, "log_early.trn");
        assert_eq!(plan_b.steps[2].file_path, "log_late.trn");
        assert_eq!(plan_b.covered_until_utc, utc(1, 20));
    }
}
