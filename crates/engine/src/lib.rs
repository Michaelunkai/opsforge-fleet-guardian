//! OpsForge Fleet Guardian engine.
//!
//! The engine owns every piece of state logic: capture, storage, diffing,
//! planning, execution, verification, health scoring and the tamper-evident
//! audit trail. Transports (CLI, MCP, the agent HTTP API) are thin shells and
//! hold no logic of their own.

pub mod audit;
pub mod capture;
pub mod config;
pub mod diff;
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
