use std::collections::HashSet;

use chrono::{DateTime, Utc};
use db2worm_core::{BackupKind, MsSqlLsnMetadata};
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

/// Resolves a complete, gap-free SQL Server restore chain (`FULL` + optional `DIFF` + ordered `LOG`s).
///
/// Key hardening over naive SQL scripts:
/// - Skips any backup with `is_damaged = true`.
/// - Enforces matching `recovery_fork_id` across the chain.
/// - Handles quiet-night empty transaction logs where `first_lsn == last_lsn == current_lsn`.
/// - Explicitly fails with `MsSqlError::LogGapDetected` if any subsequent log cannot attach.
pub fn resolve_restore_chain(
    headers: &[BackupHeaderInfo],
    target_utc: Option<DateTime<Utc>>,
) -> Result<RestorePlan, MsSqlError> {
    let valid: Vec<&BackupHeaderInfo> = headers.iter().filter(|h| !h.is_damaged).collect();
    let limit = target_utc.unwrap_or(DateTime::<Utc>::MAX_UTC);

    // 1) Pick latest valid FULL backup finished on or before target time.
    //    Prefer regular (non-copy-only) FULL if finished at same/later time.
    let full = valid
        .iter()
        .copied()
        .filter(|h| h.backup_kind == BackupKind::Full && h.backup_finish_utc <= limit)
        .max_by_key(|h| (h.backup_finish_utc, !h.is_copy_only))
        .ok_or(MsSqlError::NoFullBackupFound)?;

    let mut steps = vec![full.clone()];
    let mut current_lsn = full.last_lsn;
    let mut covered_until = full.backup_finish_utc;
    let fork_id = full.recovery_fork_id.as_str();

    // 2) Pick latest valid DIFF matching this FULL backup's GUID and recovery fork.
    if !full.is_copy_only
        && let Some(diff) = valid
            .iter()
            .copied()
            .filter(|h| {
                h.backup_kind == BackupKind::Diff
                    && h.backup_finish_utc <= limit
                    && h.recovery_fork_id == fork_id
                    && h.differential_base_guid.as_deref() == Some(full.backup_set_guid.as_str())
            })
            .max_by_key(|h| h.backup_finish_utc)
    {
        current_lsn = diff.last_lsn;
        covered_until = diff.backup_finish_utc;
        steps.push(diff.clone());
    }

    // 3) Chain LOG backups in LSN order (including empty quiet-night logs where first_lsn == last_lsn).
    let mut used_paths: HashSet<&str> = HashSet::new();
    let mut candidate_logs: Vec<&BackupHeaderInfo> = valid
        .iter()
        .copied()
        .filter(|h| h.backup_kind == BackupKind::Log && h.recovery_fork_id == fork_id)
        .collect();
    candidate_logs.sort_by_key(|h| (h.first_lsn, h.last_lsn, h.backup_finish_utc));

    // O(N log N) sweep using a peekable iterator + max-heap for advancing logs + map for quiet-night logs.
    let mut log_iter = candidate_logs.iter().enumerate().peekable();
    let mut advancing_heap: std::collections::BinaryHeap<(u128, usize)> =
        std::collections::BinaryHeap::new();
    let mut quiet_by_lsn: std::collections::HashMap<u128, std::collections::VecDeque<usize>> =
        std::collections::HashMap::new();

    while covered_until < limit {
        while let Some(&(idx, h)) = log_iter.peek() {
            if h.first_lsn > current_lsn {
                break;
            }
            let _ = log_iter.next();
            if h.last_lsn > h.first_lsn {
                advancing_heap.push((h.last_lsn, idx));
            } else if h.first_lsn == h.last_lsn {
                quiet_by_lsn.entry(h.first_lsn).or_default().push_back(idx);
            }
        }

        let mut chosen_idx: Option<usize> = None;
        while let Some((top_last, idx)) = advancing_heap.pop() {
            if top_last <= current_lsn {
                break;
            }
            let cand = candidate_logs[idx];
            if !used_paths.contains(cand.file_path.as_str()) {
                chosen_idx = Some(idx);
                break;
            }
        }

        if chosen_idx.is_none()
            && let Some(queue) = quiet_by_lsn.get_mut(&current_lsn)
        {
            while let Some(idx) = queue.pop_front() {
                let cand = candidate_logs[idx];
                if !used_paths.contains(cand.file_path.as_str())
                    && cand.backup_finish_utc > covered_until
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
        covered_until = covered_until.max(chosen.backup_finish_utc);
        steps.push(chosen.clone());
    }

    // 4) Detect any detached later log that reveals a missing gap in the chain.
    if covered_until < limit
        && let Some(detached) = candidate_logs
            .iter()
            .copied()
            .find(|h| !used_paths.contains(h.file_path.as_str()) && h.first_lsn > current_lsn)
    {
        return Err(MsSqlError::LogGapDetected {
            expected_lsn: current_lsn,
            next_first_lsn: detached.first_lsn,
            next_file: detached.file_path.clone(),
        });
    }

    if let Some(requested) = target_utc
        && covered_until < requested
    {
        return Err(MsSqlError::TargetTimeNotCovered {
            covered_until: covered_until.to_rfc3339(),
            requested: requested.to_rfc3339(),
        });
    }

    Ok(RestorePlan {
        database_name: full.database_name.clone(),
        steps,
        covered_until_utc: covered_until,
        stop_at_utc: target_utc,
    })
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
                Some("g-full"),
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

        // Exact STOPAT boundary equal to log1 finish time stops BEFORE log2 (kills `<` -> `<=`)!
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

        // Stale quiet log at exact FULL finish timestamp (`120..120`, `utc(1, 5)`) MUST be skipped
        // without falsely triggering `LogGapDetected` when `target_utc = None`!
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
    fn detects_missing_log_gap_immediately() {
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

        let err = resolve_restore_chain(&headers, None).unwrap_err();
        assert!(matches!(
            err,
            MsSqlError::LogGapDetected {
                expected_lsn: 150,
                next_first_lsn: 200,
                ..
            }
        ));
    }

    #[test]
    fn ignores_damaged_backups_and_wrong_recovery_fork() {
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
            wrong_fork_log,
        ];

        let plan = resolve_restore_chain(&headers, None).unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].file_path, "full.bak");
    }

    #[test]
    fn errors_when_no_full_exists_or_target_time_not_covered() {
        assert!(matches!(
            resolve_restore_chain(&[], None),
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
        assert!(matches!(
            resolve_restore_chain(&headers, Some(utc(6, 0))),
            Err(MsSqlError::TargetTimeNotCovered { .. })
        ));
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
        let plan_reg = resolve_restore_chain(&[copy_only, regular], None).unwrap();
        assert_eq!(plan_reg.steps[0].file_path, "regular.bak");
        assert_eq!(plan_reg.steps[0].to_manifest_lsn().first_lsn, "100");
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
}
