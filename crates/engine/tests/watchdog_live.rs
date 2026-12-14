//! Watchdog cycle against a real TCP endpoint: open, suppress, resolve,
//! reopen with a flap count. No mocks, no admin rights needed.

use std::net::TcpListener;

use opsforge_engine::store::Store;
use opsforge_engine::watchdog::{self, WatchKind, WatchRule};

fn tcp_rule(id: &str, port: u16) -> WatchRule {
    WatchRule {
        id: id.to_string(),
        enabled: true,
        severity: "high".to_string(),
        cooldown_minutes: 15,
        description: format!("test endpoint on {port}"),
        kind: WatchKind::Tcp {
            host: "127.0.0.1".to_string(),
            port,
            timeout_ms: 500,
        },
    }
}

#[test]
fn incidents_open_suppress_resolve_and_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(&dir.path().join("fleet.db")).expect("store");

    // Reserve a port, then free it so nothing is listening.
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let port = probe.local_addr().expect("addr").port();
    drop(probe);

    let rules = vec![tcp_rule("tcp-test", port)];

    // 1. Failing: one incident opens.
    let report = watchdog::run_cycle(&mut store, &rules).expect("cycle 1");
    assert_eq!(report.failed, 1, "{report:?}");
    assert_eq!(report.opened, vec!["tcp-test".to_string()]);
    let open = store.incidents(true, 10).expect("open incidents");
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].occurrences, 1);
    assert_eq!(open[0].state, "open");
    assert!(open[0].detail.contains("did not accept"));

    // 2. Still failing inside the cooldown: counted, not announced again.
    let report = watchdog::run_cycle(&mut store, &rules).expect("cycle 2");
    assert_eq!(report.suppressed, vec!["tcp-test".to_string()]);
    assert!(report.opened.is_empty(), "{report:?}");
    let open = store.incidents(true, 10).expect("open incidents");
    assert_eq!(open[0].occurrences, 2);

    // 3. The service comes back: the incident resolves by itself.
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("rebind port");
    let report = watchdog::run_cycle(&mut store, &rules).expect("cycle 3");
    assert_eq!(report.resolved, vec!["tcp-test".to_string()]);
    assert!(store.incidents(true, 10).expect("open incidents").is_empty());
    let all = store.incidents(false, 10).expect("all incidents");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].state, "resolved");
    assert!(all[0].resolved_at.is_some());

    // 4. It drops again: a new incident, flagged as flapping.
    drop(listener);
    let report = watchdog::run_cycle(&mut store, &rules).expect("cycle 4");
    assert_eq!(report.opened, vec!["tcp-test".to_string()]);
    let open = store.incidents(true, 10).expect("open incidents");
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].flaps, 1, "reopened within an hour, so it is flapping");
    let all = store.incidents(false, 10).expect("all incidents");
    assert_eq!(all.len(), 2);

    // The resolution is audited like any other state change.
    let actions: Vec<String> = store
        .audit_entries(50)
        .expect("audit")
        .into_iter()
        .map(|e| e.action)
        .collect();
    assert!(actions.iter().any(|a| a == "incident.resolve"), "{actions:?}");
    assert!(store.verify_audit().expect("verify").ok);
}

#[test]
fn disabled_rules_are_not_evaluated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(&dir.path().join("fleet.db")).expect("store");
    let mut rule = tcp_rule("disabled", 1);
    rule.enabled = false;
    let report = watchdog::run_cycle(&mut store, &[rule]).expect("cycle");
    assert_eq!(report.checked, 0);
    assert!(store.incidents(false, 10).expect("incidents").is_empty());
}
