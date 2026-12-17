use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::NotifyError;

pub const DEFAULT_REMINDER_HOURS: i64 = 6;

/// Structured problem identity used for stable alert deduplication immune to ULIDs, paths & archive names (#69).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProblemKey {
    pub source: String,
    pub action: String,
    pub error_code: String,
}

impl ProblemKey {
    #[must_use]
    pub fn new(
        source: impl Into<String>,
        action: impl Into<String>,
        error_code: impl Into<String>,
    ) -> Self {
        Self {
            source: source.into(),
            action: action.into(),
            error_code: error_code.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedIncident {
    pub active_fingerprint: Option<String>,
    pub last_notified_utc: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertState {
    pub active_fingerprint: Option<String>,
    pub last_notified_utc: Option<DateTime<Utc>>,
    /// Per-scope incident tracker so an unrelated or skipped action never clears an unresolved alert (#17).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scoped: BTreeMap<String, ScopedIncident>,
}

impl AlertState {
    pub fn load(path: &Path) -> Result<Self, NotifyError> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Saves alert state atomically via sibling temp file + sync + rename so crashes never corrupt JSON (#52).
    pub fn save(&self, path: &Path) -> Result<(), NotifyError> {
        if let Some(parent) = non_empty_parent(path) {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("alert_state.json");
        let tmp_name = format!(".{file_name}.{}.tmp", db2worm_core::OperationId::new());
        let tmp_path = match non_empty_parent(path) {
            Some(parent) => parent.join(tmp_name),
            None => Path::new(&tmp_name).to_path_buf(),
        };
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(unix)]
        std::fs::rename(&tmp_path, path)?;
        #[cfg(not(unix))]
        {
            // Retry atomic replace on Windows without deleting the live state file first (#99).
            let mut last_err = None;
            for attempt in 0..5 {
                match std::fs::rename(&tmp_path, path) {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(err) => {
                        last_err = Some(err);
                        if attempt < 4 {
                            std::thread::sleep(std::time::Duration::from_millis(25));
                        }
                    }
                }
            }
            if let Some(err) = last_err {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(NotifyError::Io(err));
            }
        }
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

/// Computes a deterministic fingerprint over structured `(source, action, error_code)` keys (#69).
#[must_use]
pub fn fingerprint_problem_keys(keys: &[ProblemKey]) -> String {
    let mut sorted: Vec<String> = keys
        .iter()
        .map(|k| {
            format!(
                "{}|{}|{}",
                k.source.trim(),
                k.action.trim(),
                k.error_code.trim()
            )
        })
        .collect();
    sorted.sort();
    sorted.dedup();
    let mut hasher = Sha256::new();
    for line in sorted {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Computes a stable fingerprint over problem lines by normalizing numbers, units/percentages,
/// timestamps, and 26-char ULIDs so volatile staging paths & counters never trigger alert storms (#52, #69).
#[must_use]
pub fn fingerprint_problems(problems: &[String]) -> String {
    let mut normalized: Vec<String> = problems
        .iter()
        .map(|p| normalize_volatile_tokens(p))
        .collect();
    normalized.sort();
    let mut hasher = Sha256::new();
    for line in normalized {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn is_ulid_token(tok: &str) -> bool {
    tok.len() == 26
        && tok.bytes().all(|b| b.is_ascii_alphanumeric())
        && tok.bytes().any(|b| b.is_ascii_digit())
        && tok.bytes().any(|b| b.is_ascii_uppercase())
}

fn is_numeric_or_timestamp_token(tok: &str) -> bool {
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    if !has_digit {
        return false;
    }
    let numeric_like = tok
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'%' | b'-' | b'+' | b':'));
    let iso_stamp = (tok.len() == 16 || tok.len() == 20) && tok.ends_with('Z') && tok.contains('T');
    numeric_like || iso_stamp
}

fn normalize_token(tok: &str) -> String {
    if is_ulid_token(tok) {
        return "ULID".to_string();
    }
    if let Some((stem, rest)) = tok.split_once('.')
        && is_ulid_token(stem)
    {
        return format!("ULID.{rest}");
    }
    if is_numeric_or_timestamp_token(tok) {
        return "N".to_string();
    }
    tok.to_string()
}

fn normalize_volatile_tokens(input: &str) -> String {
    input
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '/' | '\\' | '\'' | '"' | '(' | ')' | ',' | ';' | '_')
        })
        .filter(|tok| !tok.is_empty())
        .map(normalize_token)
        .collect::<Vec<_>>()
        .join(" ")
}

fn evaluate_incident(
    current: Option<&ScopedIncident>,
    fp: Option<String>,
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> (AlertDecision, Option<ScopedIncident>) {
    let clamped_hours = reminder_hours.max(1);
    let Some(fingerprint) = fp else {
        if current
            .and_then(|c| c.active_fingerprint.as_ref())
            .is_some()
        {
            return (AlertDecision::SendRecovery, None);
        }
        return (AlertDecision::HealthyNoOp, None);
    };

    let same_problem =
        current.and_then(|c| c.active_fingerprint.as_deref()) == Some(fingerprint.as_str());
    if !same_problem {
        return (
            AlertDecision::SendNewAlert {
                fingerprint: fingerprint.clone(),
            },
            Some(ScopedIncident {
                active_fingerprint: Some(fingerprint),
                last_notified_utc: Some(now_utc),
            }),
        );
    }

    let reminder_due = current
        .and_then(|c| c.last_notified_utc)
        .is_none_or(|last| now_utc - last >= Duration::hours(clamped_hours));
    if reminder_due {
        (
            AlertDecision::SendReminder {
                fingerprint: fingerprint.clone(),
            },
            Some(ScopedIncident {
                active_fingerprint: Some(fingerprint),
                last_notified_utc: Some(now_utc),
            }),
        )
    } else {
        (AlertDecision::SuppressDuplicate, current.cloned())
    }
}

/// Non-mutating alert transition planner so callers persist `next_state` ONLY after delivery succeeds (#34).
#[must_use]
pub fn plan_alert_transition(
    current: &AlertState,
    problems: &[String],
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> (AlertDecision, AlertState) {
    let cur_inc = ScopedIncident {
        active_fingerprint: current.active_fingerprint.clone(),
        last_notified_utc: current.last_notified_utc,
    };
    let fp = (!problems.is_empty()).then(|| fingerprint_problems(problems));
    let (decision, next_inc) = evaluate_incident(Some(&cur_inc), fp, reminder_hours, now_utc);
    let mut next = current.clone();
    match &decision {
        AlertDecision::SendRecovery => {
            next.active_fingerprint = None;
            next.last_notified_utc = Some(now_utc);
        }
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. } => {
            if let Some(inc) = next_inc {
                next.active_fingerprint = inc.active_fingerprint;
                next.last_notified_utc = inc.last_notified_utc;
            }
        }
        AlertDecision::SuppressDuplicate | AlertDecision::HealthyNoOp => {}
    }
    (decision, next)
}

/// Evaluates alert deduplication and updates `state` in-place (legacy convenience wrapper).
pub fn evaluate_alert_state(
    state: &mut AlertState,
    problems: &[String],
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> AlertDecision {
    let (decision, next) = plan_alert_transition(state, problems, reminder_hours, now_utc);
    *state = next;
    decision
}

/// Per-scope non-mutating alert transition planner using structured `ProblemKey` fingerprints (#17, #34, #69).
/// Updating one scope (e.g. `Log`) never clears or suppresses an unresolved incident in another scope (e.g. `FullRegular`).
#[must_use]
pub fn plan_scoped_alert_transition(
    current: &AlertState,
    scope: &str,
    problem_keys: &[ProblemKey],
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> (AlertDecision, AlertState) {
    let cur = current.scoped.get(scope);
    let fp = (!problem_keys.is_empty()).then(|| fingerprint_problem_keys(problem_keys));
    let (decision, next_inc) = evaluate_incident(cur, fp, reminder_hours, now_utc);
    let mut next = current.clone();
    match next_inc {
        Some(inc) => {
            next.scoped.insert(scope.to_string(), inc);
        }
        None => {
            next.scoped.remove(scope);
        }
    }
    (decision, next)
}

/// Night-window-aware maximum age for DIFF backups supporting both standard (`start <= end`)
/// and midnight-wraparound (`start > end`) active daytime windows (#52, #71).
#[must_use]
pub const fn diff_max_age_minutes_in_window(
    utc_hour: u32,
    daytime_start_hour: u32,
    daytime_end_hour: u32,
    daytime_max_minutes: i64,
    night_max_minutes: i64,
) -> i64 {
    let is_daytime = if daytime_start_hour <= daytime_end_hour {
        utc_hour >= daytime_start_hour && utc_hour <= daytime_end_hour
    } else {
        utc_hour >= daytime_start_hour || utc_hour <= daytime_end_hour
    };
    if is_daytime {
        daytime_max_minutes
    } else {
        night_max_minutes
    }
}

/// Night-window-aware maximum age for DIFF backups using default evening cutoff `21:00 UTC` (#52).
#[must_use]
pub const fn diff_max_age_minutes(
    utc_hour: u32,
    daytime_start_hour: u32,
    daytime_max_minutes: i64,
    night_max_minutes: i64,
) -> i64 {
    diff_max_age_minutes_in_window(
        utc_hour,
        daytime_start_hour,
        21,
        daytime_max_minutes,
        night_max_minutes,
    )
}
