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

/// Pure, deterministic UTC schedule evaluator (immune to DST jumps).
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
        if hour >= cfg.diff_start_hour_utc
            && hour <= cfg.diff_end_hour_utc
            && (hour - cfg.diff_start_hour_utc).is_multiple_of(cfg.diff_interval_hours)
            && minute == cfg.diff_minute_utc
        {
            actions.push(ScheduledAction::Diff);
        }

        if minute >= cfg.log_offset_minute
            && (minute - cfg.log_offset_minute).is_multiple_of(cfg.log_interval_minutes)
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
        if succeeded {
            self.phase = CutoverPhase::ProductionActive;
            Ok(self.phase)
        } else {
            self.phase = CutoverPhase::TestParallel;
            Err(CutoverError::FirstLogFailed)
        }
    }
}
