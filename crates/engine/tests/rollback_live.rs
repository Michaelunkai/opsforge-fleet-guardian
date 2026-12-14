//! Feature A, end to end, against the real Windows registry.
//!
//! These are not mocks: the test writes real values under
//! `HKCU\Software\OpsForge\Sandbox` (its own key, nothing Windows uses) and a
//! clearly named test variable under `HKCU\Environment`, then proves the whole
//! chain: change -> snapshot -> diff -> plan -> dry run -> refusal without
//! approval -> execute -> verify -> audit -> undo. Everything it creates is
//! removed at the end of the test.

#![cfg(windows)]

use opsforge_engine::capture;
use opsforge_engine::config::WatchConfig;
use opsforge_engine::diff::{self, ChangeKind, Severity};
use opsforge_engine::env::{self, EnvScope};
use opsforge_engine::error::OfgError;
use opsforge_engine::registry;
use opsforge_engine::rollback;
use opsforge_engine::safety::SafetyContract;
use opsforge_engine::store::Store;

const SANDBOX: &str = "HKCU\\Software\\OpsForge\\Sandbox";

/// The integration tests share one real registry key, so they take turns.
/// Cargo runs tests in parallel by default; without this the suite would be
/// flaky for reasons that have nothing to do with the code under test.
static SANDBOX_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_sandbox() -> std::sync::MutexGuard<'static, ()> {
    SANDBOX_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn address(name: &str) -> String {
    format!("reg:{SANDBOX}:{name}")
}

fn read(address: &str) -> Option<(String, String)> {
    registry::read_address(address).expect("read a sandbox value")
}

fn only_values() -> WatchConfig {
    WatchConfig {
        registry_watch: vec![SANDBOX.to_string()],
        watch_user_environment: false,
        watch_machine_environment: false,
        watch_services: false,
        watch_drivers: false,
        watch_run_keys: false,
        watch_startup_folders: false,
        watch_scheduled_tasks: false,
        retention: 20,
        protected_services: Vec::new(),
        watchdogs: Vec::new(),
        notify: Default::default(),
        automations: Vec::new(),
        quiet_hours: None,
    }
}

fn clear_sandbox() {
    for name in ["ValueA", "ValueB", "ValueC"] {
        let _ = registry::apply_value(&address(name), None, Some("sz"));
    }
}

#[test]
fn change_diff_rollback_verify_undo_against_real_state() {
    let _guard = lock_sandbox();
    clear_sandbox();
    registry::apply_value(&address("ValueA"), Some("1"), Some("sz")).expect("seed A");
    registry::apply_value(&address("ValueB"), Some("2"), Some("dword")).expect("seed B");

    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(&dir.path().join("fleet.db")).expect("store");
    let cfg = only_values();
    let contract = SafetyContract::with_defaults();

    let before = capture::take_snapshot(&mut store, &cfg, "before change", "test").expect("snapshot 1");
    assert!(before.items.len() >= 3, "marker plus two values, got {}", before.items.len());
    assert_eq!(read(&address("ValueA")).map(|(v, _)| v).as_deref(), Some("1"));

    // A human (or an installer) changes the machine.
    registry::apply_value(&address("ValueA"), Some("9"), Some("sz")).expect("edit A");
    registry::apply_value(&address("ValueB"), None, Some("dword")).expect("delete B");
    registry::apply_value(&address("ValueC"), Some("3"), Some("sz")).expect("add C");

    let after = capture::take_snapshot(&mut store, &cfg, "after change", "test").expect("snapshot 2");

    let difference = diff::diff(
        &store.load_snapshot(before.id).expect("load before"),
        &store.load_snapshot(after.id).expect("load after"),
        &contract,
    );
    assert_eq!(difference.summary.total, 3, "entries: {:?}", difference.entries);
    assert_eq!(difference.summary.changed, 1);
    assert_eq!(difference.summary.removed, 1);
    assert_eq!(difference.summary.added, 1);
    let changed = difference
        .entries
        .iter()
        .find(|e| e.address == address("ValueA"))
        .expect("ValueA entry");
    assert_eq!(changed.change, ChangeKind::Changed);
    assert_eq!(changed.old.as_deref(), Some("1"));
    assert_eq!(changed.new.as_deref(), Some("9"));
    assert_eq!(changed.severity, Severity::Low);
    assert!(changed.rollbackable);

    let plan = rollback::build_plan(&mut store, &contract, before.id, Some(after.id)).expect("plan");
    assert_eq!(plan.executable_steps().count(), 3, "steps: {:?}", plan.steps);
    assert_eq!(plan.steps.len(), 3);
    assert_eq!(plan.token.len(), 16);

    // Dry run changes nothing.
    let dry = rollback::execute(&mut store, &contract, &cfg, &plan, None, true).expect("dry run");
    assert!(dry.dry_run);
    assert_eq!(dry.applied, 0);
    assert_eq!(read(&address("ValueA")).map(|(v, _)| v).as_deref(), Some("9"));

    // Without approval nothing is touched.
    match rollback::execute(&mut store, &contract, &cfg, &plan, None, false) {
        Err(OfgError::ApprovalRequired { plan_id, token }) => {
            assert_eq!(plan_id, plan.plan_id);
            assert_eq!(token, plan.token);
        }
        other => panic!("expected approval_required, got {other:?}"),
    }
    // A wrong token is not an approval either.
    match rollback::execute(&mut store, &contract, &cfg, &plan, Some("wrong-token"), false) {
        Err(OfgError::ApprovalRequired { .. }) => {}
        other => panic!("expected approval_required, got {other:?}"),
    }
    assert_eq!(read(&address("ValueA")).map(|(v, _)| v).as_deref(), Some("9"));

    // Execute with the token from the preview.
    let outcome = rollback::execute(&mut store, &contract, &cfg, &plan, Some(&plan.token), false)
        .expect("execute");
    assert!(outcome.verified, "checks: {:?}", outcome.checks);
    assert_eq!(outcome.applied, 3);
    assert!(!outcome.auto_rolled_back);
    assert!(outcome.pre_snapshot.is_some());
    assert!(outcome.post_snapshot.is_some());

    assert_eq!(read(&address("ValueA")), Some(("1".to_string(), "sz".to_string())));
    assert_eq!(read(&address("ValueB")), Some(("2".to_string(), "dword".to_string())));
    assert_eq!(read(&address("ValueC")), None, "C must be gone again");

    // The machine now matches the earlier snapshot.
    let checks = rollback::verify_against(&store, before.id).expect("verify against");
    assert!(checks.iter().all(|c| c.ok), "drift: {:?}", checks.iter().filter(|c| !c.ok).collect::<Vec<_>>());

    // Audit chain holds and records the whole story.
    let verification = store.verify_audit().expect("verify audit");
    assert!(verification.ok, "{verification:?}");
    let actions: Vec<String> = store.audit_entries(200).expect("audit").into_iter().map(|e| e.action).collect();
    for expected in ["plan.create", "mutation.apply", "plan.execute"] {
        assert!(actions.iter().any(|a| a == expected), "missing {expected} in {actions:?}");
    }

    // Undo: roll back to the pre-rollback snapshot.
    let pre_id = outcome.pre_snapshot.expect("pre snapshot id");
    let undo = rollback::build_plan(&mut store, &contract, pre_id, None).expect("undo plan");
    let undo_outcome = rollback::execute(&mut store, &contract, &cfg, &undo, Some(&undo.token), false)
        .expect("undo execute");
    assert!(undo_outcome.verified);
    assert_eq!(read(&address("ValueA")).map(|(v, _)| v).as_deref(), Some("9"));
    assert_eq!(read(&address("ValueC")).map(|(v, _)| v).as_deref(), Some("3"));

    clear_sandbox();
}

#[test]
fn a_plan_built_on_a_changed_machine_is_refused_as_stale() {
    let _guard = lock_sandbox();
    clear_sandbox();
    registry::apply_value(&address("ValueA"), Some("1"), Some("sz")).expect("seed A");

    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(&dir.path().join("fleet.db")).expect("store");
    let cfg = only_values();
    let contract = SafetyContract::with_defaults();

    let base = capture::take_snapshot(&mut store, &cfg, "base", "test").expect("snapshot 1");
    registry::apply_value(&address("ValueA"), Some("2"), Some("sz")).expect("change A");
    let target = capture::take_snapshot(&mut store, &cfg, "target", "test").expect("snapshot 2");

    let plan = rollback::build_plan(&mut store, &contract, base.id, Some(target.id)).expect("plan");

    // Someone changes the value again after the preview was shown.
    registry::apply_value(&address("ValueA"), Some("77"), Some("sz")).expect("drift A");

    match rollback::execute(&mut store, &contract, &cfg, &plan, Some(&plan.token), false) {
        Err(OfgError::StalePlan { reason, .. }) => assert!(reason.contains("ValueA"), "{reason}"),
        other => panic!("expected stale_plan, got {other:?}"),
    }
    assert_eq!(read(&address("ValueA")).map(|(v, _)| v).as_deref(), Some("77"));

    clear_sandbox();
}

#[test]
fn an_environment_variable_rolls_back_too() {
    let _guard = lock_sandbox();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(&dir.path().join("fleet.db")).expect("store");
    let mut cfg = only_values();
    cfg.watch_user_environment = true;
    let contract = SafetyContract::with_defaults();

    env::write(EnvScope::User, "OFG_ROLLBACK_TEST", Some("one")).expect("seed env");
    let before = capture::take_snapshot(&mut store, &cfg, "env before", "test").expect("snapshot 1");

    env::write(EnvScope::User, "OFG_ROLLBACK_TEST", Some("two")).expect("change env");
    let after = capture::take_snapshot(&mut store, &cfg, "env after", "test").expect("snapshot 2");

    let plan = rollback::build_plan(&mut store, &contract, before.id, Some(after.id)).expect("plan");
    let outcome = rollback::execute(&mut store, &contract, &cfg, &plan, Some(&plan.token), false)
        .expect("execute");
    assert!(outcome.verified);
    assert_eq!(
        env::read(EnvScope::User, "OFG_ROLLBACK_TEST").expect("read env"),
        Some("one".to_string())
    );

    // Clean up the real user environment.
    env::write(EnvScope::User, "OFG_ROLLBACK_TEST", None).expect("remove env");
    assert_eq!(env::read(EnvScope::User, "OFG_ROLLBACK_TEST").expect("read env"), None);
}
