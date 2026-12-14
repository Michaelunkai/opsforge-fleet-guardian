//! OpsForge Fleet Guardian engine.
//!
//! The engine owns every piece of state logic: capture, storage, diffing,
//! planning, execution, verification, health scoring and the tamper-evident
//! audit trail. Transports (CLI, MCP, the agent HTTP API) are thin shells and
//! hold no logic of their own.

pub mod audit;
pub mod automation;
pub mod capture;
pub mod cleanup;
pub mod config;
pub mod diff;
pub mod driver_ops;
pub mod drivers;
pub mod env;
pub mod error;
pub mod health;
pub mod model;
pub mod notify;
pub mod registry;
pub mod restore_points;
pub mod rollback;
pub mod safety;
pub mod services;
pub mod startup;
pub mod store;
pub mod sys;
pub mod tasks;
pub mod watchdog;
pub mod timefmt;

pub use error::{ErrorReport, OfgError, Result};
pub use model::{CapturedItem, ItemKind, Snapshot, SnapshotId, SnapshotSummary};
pub use safety::{Decision, Mutation, MutationClass, SafetyContract};
pub use store::Store;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Stable 32-hex prefix of a SHA-256 over the given text. Used to name a plan
/// with the hash of its own contents, so a token can never match a different
/// step list.
pub fn audit_token(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out[..32].to_string()
}
