use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

/// Cross-boundary correlation identifier (`ULID`) attached to every backup, verify,
/// restore, API request, MCP call, and watcher audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OperationId(Ulid);

impl OperationId {
    #[must_use]
    pub fn new() -> Self {
        Self(Ulid::new())
    }

    #[must_use]
    pub fn as_ulid(self) -> Ulid {
        self.0
    }
}

impl Default for OperationId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Structured user-facing error enforcing the observability contract:
/// every error states the problem, the concrete next step, and the correlation `operation_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionableError {
    pub operation_id: OperationId,
    pub code: String,
    pub problem: String,
    pub next_step: String,
}

impl ActionableError {
    #[must_use]
    pub fn new(
        operation_id: OperationId,
        code: impl Into<String>,
        problem: impl Into<String>,
        next_step: impl Into<String>,
    ) -> Self {
        Self {
            operation_id,
            code: code.into(),
            problem: problem.into(),
            next_step: next_step.into(),
        }
    }
}

impl fmt::Display for ActionableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} Next step: {} (operation_id={})",
            self.code, self.problem, self.next_step, self.operation_id
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Warning,
    Failure,
}

/// Structured observability event (never stores secrets or customer data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp_utc: DateTime<Utc>,
    pub operation_id: OperationId,
    pub action: String,
    pub outcome: AuditOutcome,
    pub error_code: Option<String>,
    pub detail: String,
}

impl AuditEvent {
    #[must_use]
    pub fn success(
        operation_id: OperationId,
        action: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            timestamp_utc: Utc::now(),
            operation_id,
            action: action.into(),
            outcome: AuditOutcome::Success,
            error_code: None,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn failure(
        operation_id: OperationId,
        action: impl Into<String>,
        error_code: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            timestamp_utc: Utc::now(),
            operation_id,
            action: action.into(),
            outcome: AuditOutcome::Failure,
            error_code: Some(error_code.into()),
            detail: detail.into(),
        }
    }
}
