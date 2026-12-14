//! Typed errors.
//!
//! Every failure carries a stable code plus a plain-language report saying what
//! happened, why, whether anything on the machine changed, and the next step.
//! DEMANDS.md forbids silent failures: nothing in this crate may resolve a
//! recoverable failure to `()`, and nothing panics on a production path.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod codes {
    pub const STORE: &str = "store";
    pub const CAPTURE: &str = "capture";
    pub const SAFETY_REFUSED: &str = "safety_refused";
    pub const APPROVAL_REQUIRED: &str = "approval_required";
    pub const STALE_PLAN: &str = "stale_plan";
    pub const VERIFY_FAILED: &str = "verify_failed";
    pub const INVALID_INPUT: &str = "invalid_input";
    pub const NOT_FOUND: &str = "not_found";
    pub const UNSUPPORTED: &str = "unsupported";
    pub const IO: &str = "io";
    pub const JSON: &str = "json";
}

/// Machine-readable failure with the operator-facing explanation attached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReport {
    pub code: String,
    pub what: String,
    pub why: String,
    pub next_step: String,
    /// True only when a mutation may already have been applied. Rollback paths
    /// set it so the UI can push the operator straight to verification.
    pub state_changed: bool,
}

#[derive(Debug, Error)]
pub enum OfgError {
    #[error("state store: {0}")]
    Store(String),

    #[error("capture failed in {origin}: {message}")]
    Capture { origin: String, message: String },

    #[error("safety refusal: {0}")]
    SafetyRefused(String),

    #[error("approval required: plan {plan_id} needs approval token {token}")]
    ApprovalRequired { plan_id: String, token: String },

    #[error("plan {plan_id} is stale: {reason}")]
    StalePlan { plan_id: String, reason: String },

    #[error("verification failed: {0}. Everything applied was restored automatically")]
    VerifyFailed(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

impl OfgError {
    pub fn store<S: fmt::Display>(message: S) -> Self {
        Self::Store(message.to_string())
    }

    pub fn capture<S: Into<String>, M: fmt::Display>(source: S, message: M) -> Self {
        Self::Capture {
            origin: source.into(),
            message: message.to_string(),
        }
    }

    pub fn invalid<S: Into<String>>(message: S) -> Self {
        Self::InvalidInput(message.into())
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Store(_) => codes::STORE,
            Self::Capture { .. } => codes::CAPTURE,
            Self::SafetyRefused(_) => codes::SAFETY_REFUSED,
            Self::ApprovalRequired { .. } => codes::APPROVAL_REQUIRED,
            Self::StalePlan { .. } => codes::STALE_PLAN,
            Self::VerifyFailed(_) => codes::VERIFY_FAILED,
            Self::InvalidInput(_) => codes::INVALID_INPUT,
            Self::NotFound(_) => codes::NOT_FOUND,
            Self::Unsupported(_) => codes::UNSUPPORTED,
            Self::Io(_) => codes::IO,
            Self::Json(_) => codes::JSON,
        }
    }

    /// Process exit code: 0 ok, 2 approval required, 3 verification failed,
    /// 4 refused by the safety contract, 1 anything else.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::ApprovalRequired { .. } => 2,
            Self::VerifyFailed(_) => 3,
            Self::SafetyRefused(_) => 4,
            Self::StalePlan { .. } => 5,
            _ => 1,
        }
    }

    pub fn report(&self) -> ErrorReport {
        let (what, why, next_step) = match self {
            Self::Store(m) => (
                "the state store could not be read or written".to_string(),
                m.clone(),
                "check that the database folder exists and is writable, then retry".to_string(),
            ),
            Self::Capture { origin, message } => (
                format!("could not capture {origin}"),
                message.clone(),
                "re-run the command; the failing source is named above and everything else still worked".to_string(),
            ),
            Self::SafetyRefused(m) => (
                "the safety contract refused this action".to_string(),
                m.clone(),
                "nothing was changed. See docs/safety-contract.md for what is protected and why"
                    .to_string(),
            ),
            Self::ApprovalRequired { plan_id, token } => (
                "this change needs an explicit approval".to_string(),
                format!("plan {plan_id} was previewed but not approved"),
                format!("re-run with --approve {token} once the preview looks right"),
            ),
            Self::StalePlan { plan_id, reason } => (
                "the plan was built against a machine state that has since changed".to_string(),
                reason.clone(),
                format!("nothing was changed. Re-run the preview for plan {plan_id} and review it again"),
            ),
            Self::VerifyFailed(m) => (
                "the change was applied but did not verify".to_string(),
                m.clone(),
                "everything applied was restored automatically; run `ofg health` and inspect the audit trail"
                    .to_string(),
            ),
            Self::InvalidInput(m) => (
                "the request was not valid".to_string(),
                m.clone(),
                "fix the input and retry".to_string(),
            ),
            Self::NotFound(m) => (
                "the requested record does not exist".to_string(),
                m.clone(),
                "run `ofg snapshots` to list what is available".to_string(),
            ),
            Self::Unsupported(m) => (
                "this build cannot do that on this platform".to_string(),
                m.clone(),
                "run it on Windows 11 x64, or use a snapshot-only workflow".to_string(),
            ),
            Self::Io(e) => (
                "a file operation failed".to_string(),
                e.to_string(),
                "check the path exists and the process can write to it".to_string(),
            ),
            Self::Json(e) => (
                "a stored or supplied document was not valid JSON".to_string(),
                e.to_string(),
                "if this came from the store, the database row is damaged; re-run the failing command with --json for detail".to_string(),
            ),
        };
        ErrorReport {
            code: self.code().to_string(),
            what,
            why,
            next_step,
            state_changed: matches!(self, Self::VerifyFailed(_)),
        }
    }
}

/// Database failures are store failures everywhere they surface, so callers
/// never have to know which layer produced them.
impl From<rusqlite::Error> for OfgError {
    fn from(error: rusqlite::Error) -> Self {
        OfgError::Store(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, OfgError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_has_code_and_report() {
        let samples = vec![
            OfgError::store("x"),
            OfgError::capture("registry", "access denied"),
            OfgError::SafetyRefused("protected service".into()),
            OfgError::ApprovalRequired {
                plan_id: "p1".into(),
                token: "abc".into(),
            },
            OfgError::StalePlan {
                plan_id: "p1".into(),
                reason: "value drifted".into(),
            },
            OfgError::VerifyFailed("service start type".into()),
            OfgError::invalid("bad address"),
            OfgError::NotFound("snapshot 9".into()),
            OfgError::Unsupported("non-windows".into()),
        ];
        for e in samples {
            let r = e.report();
            assert!(!r.code.is_empty());
            assert!(!r.what.is_empty());
            assert!(!r.next_step.is_empty());
            assert!(e.exit_code() >= 1 && e.exit_code() <= 5);
        }
    }

    #[test]
    fn approval_and_verify_carry_their_own_exit_codes() {
        let a = OfgError::ApprovalRequired {
            plan_id: "p".into(),
            token: "t".into(),
        };
        assert_eq!(a.exit_code(), 2);
        let v = OfgError::VerifyFailed("x".into());
        assert_eq!(v.exit_code(), 3);
        assert!(v.report().state_changed);
    }
}
