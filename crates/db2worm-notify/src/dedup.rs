use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::NotifyError;

pub const DEFAULT_REMINDER_HOURS: i64 = 6;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertState {
    pub active_fingerprint: Option<String>,
    pub last_notified_utc: Option<DateTime<Utc>>,
}

impl AlertState {
    pub fn load(path: &Path) -> Result<Self, NotifyError> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), NotifyError> {
        if let Some(parent) = non_empty_parent(path) {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }
}

/// Returns `Some(parent)` only when `path` has a non-empty parent directory (prevents `create_dir_all("")` errors).
#[must_use]
pub fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent().filter(|p| !p.as_os_str().is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertDecision {
    /// New or changed problem set: alert immediately.
    SendNewAlert { fingerprint: String },
    /// Same ongoing problem, reminder interval elapsed: send reminder.
    SendReminder { fingerprint: String },
    /// Same problem already reported within reminder window: suppress spam.
    SuppressDuplicate,
    /// Previous alarm cleared completely: send ALL CLEAR / recovery notice.
    SendRecovery,
    /// Healthy before and healthy now: nothing to send.
    HealthyNoOp,
}

/// Computes a stable fingerprint over problem lines by normalizing standalone numbers
/// (e.g., changing free-GB counters do not cause repeated alert spam).
#[must_use]
pub fn fingerprint_problems(problems: &[String]) -> String {
    let mut normalized: Vec<String> = problems.iter().map(|p| normalize_numbers(p)).collect();
    normalized.sort();
    let mut hasher = Sha256::new();
    for line in normalized {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn normalize_numbers(input: &str) -> String {
    input
        .split_whitespace()
        .map(|tok| {
            if tok.chars().all(|c| c.is_ascii_digit()) {
                "N"
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Evaluates whether to send an alert, remind, suppress, or emit ALL CLEAR, and updates `state`.
pub fn evaluate_alert_state(
    state: &mut AlertState,
    problems: &[String],
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> AlertDecision {
    if problems.is_empty() {
        if state.active_fingerprint.is_some() {
            state.active_fingerprint = None;
            state.last_notified_utc = Some(now_utc);
            return AlertDecision::SendRecovery;
        }
        return AlertDecision::HealthyNoOp;
    }

    let fp = fingerprint_problems(problems);
    let same_problem = state.active_fingerprint.as_deref() == Some(fp.as_str());

    if !same_problem {
        state.active_fingerprint = Some(fp.clone());
        state.last_notified_utc = Some(now_utc);
        return AlertDecision::SendNewAlert { fingerprint: fp };
    }

    let reminder_due = state
        .last_notified_utc
        .is_none_or(|last| now_utc - last >= Duration::hours(reminder_hours));

    if reminder_due {
        state.last_notified_utc = Some(now_utc);
        AlertDecision::SendReminder { fingerprint: fp }
    } else {
        AlertDecision::SuppressDuplicate
    }
}

/// Night-window-aware maximum age for DIFF backups (e.g., DIFF runs 05:00..21:00, FULL handles night).
#[must_use]
pub const fn diff_max_age_minutes(
    utc_hour: u32,
    daytime_start_hour: u32,
    daytime_max_minutes: i64,
    night_max_minutes: i64,
) -> i64 {
    if utc_hour >= daytime_start_hour {
        daytime_max_minutes
    } else {
        night_max_minutes
    }
}
