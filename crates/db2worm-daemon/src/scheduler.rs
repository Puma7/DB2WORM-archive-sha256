use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{OperatingMode, ScheduleConfig};

/// Minimum quiet period (minutes) without any foreign backup before cutover is permitted.
pub const MIN_FOREIGN_QUIET_MINUTES: i64 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledAction {
    FullCopyOnly,
    FullRegular,
    Diff,
    Log,
    RestoreTest,
}

/// Enforces the OperatingMode invariant across CLI `run-once`, scheduler, and Web UI (#25):
/// in `Test` mode, ONLY `FullCopyOnly` and `RestoreTest` are permitted (never regular FULL/DIFF/LOG!).
pub const fn validate_action_for_mode(
    mode: OperatingMode,
    action: ScheduledAction,
) -> Result<(), &'static str> {
    match (mode, action) {
        (OperatingMode::Test, ScheduledAction::FullRegular) => {
            Err("Regular FULL backups are blocked in Test mode (use COPY_ONLY or run cutover)")
        }
        (OperatingMode::Test, ScheduledAction::Diff) => {
            Err("DIFF backups are blocked in Test mode to protect competing backup tools")
        }
        (OperatingMode::Test, ScheduledAction::Log) => Err(
            "LOG backups are blocked in Test mode to avoid breaking a competing backup tool's log chain",
        ),
        _ => Ok(()),
    }
}

/// Pure, deterministic UTC schedule evaluator (immune to DST jumps).
/// Uses full minute-of-day arithmetic so 45-min / 90-min LOG intervals never reset hourly (#13),
/// and supports overnight DIFF windows across midnight (`start > end`, #68).
#[must_use]
pub fn due_actions_at(
    cfg: &ScheduleConfig,
    mode: OperatingMode,
    now_utc: DateTime<Utc>,
) -> Vec<ScheduledAction> {
    let hour = now_utc.hour();
    let minute = now_utc.minute();
    let weekday = now_utc.weekday().number_from_monday();
    let mut actions = Vec::new();

    if hour == cfg.full_hour_utc && minute == cfg.full_minute_utc {
        match mode {
            OperatingMode::Test => actions.push(ScheduledAction::FullCopyOnly),
            OperatingMode::Production => actions.push(ScheduledAction::FullRegular),
        }
    }

    if mode == OperatingMode::Production {
        let in_diff_window = if cfg.diff_start_hour_utc <= cfg.diff_end_hour_utc {
            hour >= cfg.diff_start_hour_utc && hour <= cfg.diff_end_hour_utc
        } else {
            hour >= cfg.diff_start_hour_utc || hour <= cfg.diff_end_hour_utc
        };
        let hours_since_start = (hour + 24 - cfg.diff_start_hour_utc) % 24;
        if in_diff_window
            && cfg.diff_interval_hours > 0
            && hours_since_start.is_multiple_of(cfg.diff_interval_hours)
            && minute == cfg.diff_minute_utc
        {
            actions.push(ScheduledAction::Diff);
        }

        let minute_of_day = hour * 60 + minute;
        if cfg.log_interval_minutes > 0
            && (minute_of_day % cfg.log_interval_minutes)
                == (cfg.log_offset_minute % cfg.log_interval_minutes)
        {
            actions.push(ScheduledAction::Log);
        }
    }

    if weekday == cfg.restore_test_weekday
        && hour == cfg.restore_test_hour_utc
        && minute == cfg.restore_test_minute_utc
    {
        actions.push(ScheduledAction::RestoreTest);
    }

    actions
}

/// Evaluates all coalesced scheduled slots across `(after_exclusive_utc, through_inclusive_utc]`
/// at 1-minute resolution (capped at 24h) so long backups never silently drop intervening LOG slots (#13).
#[must_use]
pub fn due_actions_in_range(
    cfg: &ScheduleConfig,
    mode: OperatingMode,
    after_exclusive_utc: DateTime<Utc>,
    through_inclusive_utc: DateTime<Utc>,
) -> Vec<ScheduledAction> {
    if through_inclusive_utc <= after_exclusive_utc {
        return Vec::new();
    }
    let start_min = after_exclusive_utc.timestamp().div_euclid(60) + 1;
    let end_min = through_inclusive_utc.timestamp().div_euclid(60);
    let capped_start = start_min.max(end_min - 1439);
    let mut actions = Vec::new();
    for m in capped_start..=end_min {
        if let Some(ts) = DateTime::<Utc>::from_timestamp(m * 60, 0) {
            for act in due_actions_at(cfg, mode, ts) {
                if !actions.contains(&act) {
                    actions.push(act);
                }
            }
        }
    }
    actions
}

/// Computes the next scheduled UTC timestamp strictly after `after_utc` for `target` (#68).
#[must_use]
pub fn next_due_action_after(
    cfg: &ScheduleConfig,
    mode: OperatingMode,
    target: ScheduledAction,
    after_utc: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let start_min = after_utc.timestamp().div_euclid(60) + 1;
    for offset in 0..(8 * 1440) {
        if let Some(ts) = DateTime::<Utc>::from_timestamp((start_min + offset) * 60, 0)
            && due_actions_at(cfg, mode, ts).contains(&target)
        {
            return Some(ts);
        }
    }
    None
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CutoverError {
    #[error("Cutover blocked: restore test from NAS has not been confirmed yet")]
    RestoreNotVerified,

    #[error("Cutover blocked: foreign backup tool (e.g., SqlBak) was not confirmed disabled")]
    ForeignToolNotDisabled,

    #[error(
        "Cutover blocked: foreign backup ran {minutes_ago} min ago (must be quiet for >= {MIN_FOREIGN_QUIET_MINUTES} min)"
    )]
    RecentForeignBackup { minutes_ago: i64 },

    #[error("Cutover failed during regular FULL backup — automatically rolled back to Test mode")]
    FullBackupFailed,

    #[error("Cutover failed during first LOG backup — automatically rolled back to Test mode")]
    FirstLogFailed,

    #[error("Invalid cutover transition: expected phase '{expected:?}', currently in '{actual:?}'")]
    InvalidPhase {
        expected: CutoverPhase,
        actual: CutoverPhase,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CutoverPreconditions {
    pub nas_restore_verified: bool,
    pub foreign_tool_disabled_confirmed: bool,
    pub minutes_since_last_foreign_backup: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CutoverPhase {
    TestParallel,
    AwaitingRegularFull,
    AwaitingFirstLog,
    ProductionActive,
}

/// Guided 3-step safe cutover state machine (prevents broken log chains and forgotten COPY_ONLY).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CutoverStateMachine {
    phase: CutoverPhase,
}

impl Default for CutoverStateMachine {
    fn default() -> Self {
        Self {
            phase: CutoverPhase::TestParallel,
        }
    }
}

impl CutoverStateMachine {
    #[must_use]
    pub const fn phase(&self) -> CutoverPhase {
        self.phase
    }

    #[must_use]
    pub const fn operating_mode(&self) -> OperatingMode {
        match self.phase {
            CutoverPhase::ProductionActive => OperatingMode::Production,
            _ => OperatingMode::Test,
        }
    }

    /// Step 1: Validates preconditions and enters regular FULL backup phase.
    pub fn begin(&mut self, pre: CutoverPreconditions) -> Result<CutoverPhase, CutoverError> {
        if self.phase != CutoverPhase::TestParallel {
            return Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::TestParallel,
                actual: self.phase,
            });
        }
        if !pre.nas_restore_verified {
            return Err(CutoverError::RestoreNotVerified);
        }
        if !pre.foreign_tool_disabled_confirmed {
            return Err(CutoverError::ForeignToolNotDisabled);
        }
        if let Some(mins) = pre.minutes_since_last_foreign_backup
            && mins < MIN_FOREIGN_QUIET_MINUTES
        {
            return Err(CutoverError::RecentForeignBackup { minutes_ago: mins });
        }
        self.phase = CutoverPhase::AwaitingRegularFull;
        Ok(self.phase)
    }

    /// Step 2: Records result of the initial regular (non-COPY_ONLY) FULL backup.
    pub fn on_regular_full_result(
        &mut self,
        succeeded: bool,
    ) -> Result<CutoverPhase, CutoverError> {
        if self.phase != CutoverPhase::AwaitingRegularFull {
            return Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::AwaitingRegularFull,
                actual: self.phase,
            });
        }
        if succeeded {
            self.phase = CutoverPhase::AwaitingFirstLog;
            Ok(self.phase)
        } else {
            self.phase = CutoverPhase::TestParallel;
            Err(CutoverError::FullBackupFailed)
        }
    }

    /// Step 3: Records result of the first LOG backup; activates Production mode only on success.
    pub fn on_first_log_result(&mut self, succeeded: bool) -> Result<CutoverPhase, CutoverError> {
        if self.phase != CutoverPhase::AwaitingFirstLog {
            return Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::AwaitingFirstLog,
                actual: self.phase,
            });
        }
        if succeeded {
            self.phase = CutoverPhase::ProductionActive;
            Ok(self.phase)
        } else {
            self.phase = CutoverPhase::TestParallel;
            Err(CutoverError::FirstLogFailed)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn log_offset_ge_interval_fires_post_midnight_and_cutover_enforces_phases() {
        let sched = ScheduleConfig {
            log_interval_minutes: 10,
            log_offset_minute: 15,
            ..Default::default()
        };
        let t_0005 = Utc.with_ymd_and_hms(2026, 12, 16, 0, 5, 0).unwrap();
        let t_0006 = Utc.with_ymd_and_hms(2026, 12, 16, 0, 6, 0).unwrap();
        let t_0015 = Utc.with_ymd_and_hms(2026, 12, 16, 0, 15, 0).unwrap();
        assert!(
            due_actions_at(&sched, OperatingMode::Production, t_0005)
                .contains(&ScheduledAction::Log)
        );
        assert!(
            !due_actions_at(&sched, OperatingMode::Production, t_0006)
                .contains(&ScheduledAction::Log)
        );
        assert!(
            due_actions_at(&sched, OperatingMode::Production, t_0015)
                .contains(&ScheduledAction::Log)
        );

        let pre = CutoverPreconditions {
            nas_restore_verified: true,
            foreign_tool_disabled_confirmed: true,
            minutes_since_last_foreign_backup: Some(MIN_FOREIGN_QUIET_MINUTES),
        };
        let mut sm = CutoverStateMachine::default();
        assert_eq!(
            sm.on_regular_full_result(true),
            Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::AwaitingRegularFull,
                actual: CutoverPhase::TestParallel,
            })
        );
        assert_eq!(
            sm.on_first_log_result(true),
            Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::AwaitingFirstLog,
                actual: CutoverPhase::TestParallel,
            })
        );
        assert_eq!(sm.phase(), CutoverPhase::TestParallel);

        assert_eq!(sm.begin(pre), Ok(CutoverPhase::AwaitingRegularFull));
        assert_eq!(
            sm.begin(pre),
            Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::TestParallel,
                actual: CutoverPhase::AwaitingRegularFull,
            })
        );
        assert_eq!(
            sm.on_first_log_result(true),
            Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::AwaitingFirstLog,
                actual: CutoverPhase::AwaitingRegularFull,
            })
        );
        assert_eq!(
            sm.on_regular_full_result(true),
            Ok(CutoverPhase::AwaitingFirstLog)
        );
        assert_eq!(
            sm.on_regular_full_result(true),
            Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::AwaitingRegularFull,
                actual: CutoverPhase::AwaitingFirstLog,
            })
        );
        assert_eq!(
            sm.on_first_log_result(true),
            Ok(CutoverPhase::ProductionActive)
        );
        assert_eq!(
            sm.begin(pre),
            Err(CutoverError::InvalidPhase {
                expected: CutoverPhase::TestParallel,
                actual: CutoverPhase::ProductionActive,
            })
        );
    }
}
