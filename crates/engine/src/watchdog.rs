//! Watchdogs and incidents.
//!
//! A watchdog is a rule with a condition that can be checked without touching
//! anything: is a service running, does a TCP endpoint accept a connection, does
//! a path exist. A failing check opens exactly one incident per rule, keeps a
//! count, honours a per-rule cooldown so a broken thing does not shout every
//! minute, counts flapping, and resolves itself when the check passes again.
//!
//! Watchdogs never fix anything. Healing is a separate, approved action, so a
//! rule can report for days without the machine quietly changing under someone.

use std::collections::BTreeMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::store::Store;
use crate::sys;
use crate::timefmt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum WatchKind {
    /// The service must be running (or must be stopped).
    Service {
        name: String,
        #[serde(default = "default_true")]
        running: bool,
    },
    /// Something must accept a TCP connection.
    Tcp {
        host: String,
        port: u16,
        #[serde(default = "default_timeout")]
        timeout_ms: u64,
    },
    /// A path must exist.
    Path { path: String },
}

fn default_true() -> bool {
    true
}

fn default_timeout() -> u64 {
    1500
}

impl WatchKind {
    pub fn kind_name(&self) -> &'static str {
        match self {
            WatchKind::Service { .. } => "service",
            WatchKind::Tcp { .. } => "tcp",
            WatchKind::Path { .. } => "path",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            WatchKind::Service { name, running } => {
                format!("service {name} should be {}", if *running { "running" } else { "stopped" })
            }
            WatchKind::Tcp { host, port, .. } => format!("{host}:{port} should accept connections"),
            WatchKind::Path { path } => format!("{path} should exist"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// critical | high | medium | low
    #[serde(default = "default_severity")]
    pub severity: String,
    /// Minimum minutes between two notifications for the same open incident.
    #[serde(default = "default_cooldown")]
    pub cooldown_minutes: i64,
    #[serde(default)]
    pub description: String,
    #[serde(flatten)]
    pub kind: WatchKind,
}

fn default_severity() -> String {
    "medium".to_string()
}

fn default_cooldown() -> i64 {
    15
}

impl WatchRule {
    /// A human title for the incident this rule opens.
    pub fn description_or_title(&self) -> String {
        if self.description.trim().is_empty() {
            format!("{}: {}", self.id, self.kind.describe())
        } else {
            self.description.clone()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub rule_id: String,
    pub ok: bool,
    pub detail: String,
    pub observed: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Incident {
    pub id: i64,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub state: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub resolved_at: Option<i64>,
    pub occurrences: i64,
    pub flaps: i64,
    pub last_notified: Option<i64>,
    pub detail: String,
}

impl Incident {
    pub fn is_open(&self) -> bool {
        self.state == "open"
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchReport {
    pub checked: usize,
    pub failed: usize,
    pub opened: Vec<String>,
    pub reopened: Vec<String>,
    /// Failures inside their cooldown: counted, not announced again.
    pub suppressed: Vec<String>,
    pub resolved: Vec<String>,
    pub results: Vec<CheckResult>,
}

fn check(kind: &WatchKind) -> CheckResult {
    match kind {
        WatchKind::Service { name, running } => {
            let states = match sys::service_states() {
                Ok(map) => map,
                Err(e) => {
                    return CheckResult {
                        rule_id: String::new(),
                        ok: false,
                        detail: format!("service state unavailable: {e}"),
                        observed: None,
                    }
                }
            };
            let observed = states.get(&name.to_ascii_lowercase()).cloned();
            let is_running = observed.as_deref() == Some("running");
            let ok = match observed {
                None => false,
                Some(_) => is_running == *running,
            };
            CheckResult {
                rule_id: String::new(),
                ok,
                detail: match &observed {
                    Some(state) => format!(
                        "service {name} is {state}, expected {}",
                        if *running { "running" } else { "stopped" }
                    ),
                    None => format!("service {name} does not exist on this machine"),
                },
                observed,
            }
        }
        WatchKind::Tcp {
            host,
            port,
            timeout_ms,
        } => {
            let target = format!("{host}:{port}");
            let timeout = Duration::from_millis((*timeout_ms).clamp(50, 30_000));
            let ok = match target.to_socket_addrs() {
                Ok(mut addresses) => match addresses.next() {
                    Some(address) => TcpStream::connect_timeout(&address, timeout).is_ok(),
                    None => false,
                },
                Err(_) => false,
            };
            CheckResult {
                rule_id: String::new(),
                ok,
                detail: if ok {
                    format!("{target} accepts connections")
                } else {
                    format!("{target} did not accept a connection within {timeout_ms} ms")
                },
                observed: Some(if ok { "open" } else { "closed" }.to_string()),
            }
        }
        WatchKind::Path { path } => {
            let exists = std::path::Path::new(path).exists();
            CheckResult {
                rule_id: String::new(),
                ok: exists,
                detail: if exists {
                    format!("{path} exists")
                } else {
                    format!("{path} is missing")
                },
                observed: Some(if exists { "present" } else { "missing" }.to_string()),
            }
        }
    }
}

pub fn evaluate(rule: &WatchRule) -> CheckResult {
    let mut result = check(&rule.kind);
    result.rule_id = rule.id.clone();
    result
}

/// Run every enabled rule once and update the incident store.
pub fn run_cycle(store: &mut Store, rules: &[WatchRule]) -> Result<WatchReport> {
    let now = timefmt::now_unix();
    let mut report = WatchReport::default();
    let mut seen: BTreeMap<String, bool> = BTreeMap::new();

    for rule in rules.iter().filter(|r| r.enabled) {
        let result = evaluate(rule);
        report.checked += 1;
        seen.insert(rule.id.clone(), result.ok);

        if !result.ok {
            report.failed += 1;
            let existing = store.open_incident(&rule.id)?;
            match existing {
                None => {
                    store.open_incident_row(rule, &result.detail, now)?;
                    report.opened.push(rule.id.clone());
                }
                Some(incident) => {
                    let had_recent_flap = incident.flaps > 0;
                    store.touch_incident(&rule.id, &result.detail, now)?;
                    let cooled = incident
                        .last_notified
                        .map(|last| now - last >= rule.cooldown_minutes * 60)
                        .unwrap_or(true);
                    if cooled {
                        store.mark_notified(&rule.id, now)?;
                        if had_recent_flap {
                            report.reopened.push(rule.id.clone());
                        } else {
                            report.opened.push(rule.id.clone());
                        }
                    } else {
                        report.suppressed.push(rule.id.clone());
                    }
                }
            }
        } else if let Some(incident) = store.open_incident(&rule.id)? {
            store.resolve_incident(&rule.id, now)?;
            report.resolved.push(rule.id.clone());
            let _ = incident;
        }

        report.results.push(result);
    }

    // Rules that recovered before the store saw them are resolved above; rules
    // removed from the config keep their incidents until someone resolves them.
    Ok(report)
}

/// Deliver one event per incident this cycle announced. Uses the same rule set
/// that produced the report, so a title and severity always match the incident.
pub fn notify_opened(
    report: &WatchReport,
    rules: &[WatchRule],
    config: &crate::notify::NotifierConfig,
) -> Vec<crate::notify::Delivery> {
    let mut deliveries = Vec::new();
    for id in report.opened.iter().chain(report.reopened.iter()) {
        let Some(rule) = rules.iter().find(|rule| &rule.id == id) else {
            continue;
        };
        let detail = report
            .results
            .iter()
            .find(|result| &result.rule_id == id)
            .map(|result| result.detail.clone())
            .unwrap_or_default();
        let event = crate::notify::Notification::for_incident(
            &rule.id,
            &rule.severity,
            &rule.description_or_title(),
            &detail,
            true,
        );
        let outcome = crate::notify::publish(config, &event);
        deliveries.extend(outcome.deliveries);
    }
    deliveries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, kind: WatchKind) -> WatchRule {
        WatchRule {
            id: id.to_string(),
            enabled: true,
            severity: "medium".to_string(),
            cooldown_minutes: 15,
            description: String::new(),
            kind,
        }
    }

    #[test]
    fn a_path_rule_reflects_reality() {
        let dir = tempfile::tempdir().expect("tempdir");
        let present = rule(
            "p1",
            WatchKind::Path {
                path: dir.path().to_string_lossy().to_string(),
            },
        );
        assert!(evaluate(&present).ok);
        let missing = rule(
            "p2",
            WatchKind::Path {
                path: dir.path().join("nope").to_string_lossy().to_string(),
            },
        );
        assert!(!evaluate(&missing).ok);
    }

    #[test]
    fn a_tcp_rule_sees_an_open_and_a_closed_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let open = rule(
            "t1",
            WatchKind::Tcp {
                host: "127.0.0.1".to_string(),
                port,
                timeout_ms: 500,
            },
        );
        assert!(evaluate(&open).ok, "{}", evaluate(&open).detail);
        drop(listener);
        let closed = evaluate(&open);
        assert!(!closed.ok, "{closed:?}");
    }

    #[cfg(windows)]
    #[test]
    fn a_service_rule_reads_real_state() {
        let rpc = rule(
            "s1",
            WatchKind::Service {
                name: "RpcSs".to_string(),
                running: true,
            },
        );
        assert!(evaluate(&rpc).ok, "{}", evaluate(&rpc).detail);
        let absent = rule(
            "s2",
            WatchKind::Service {
                name: "DefinitelyNotAService".to_string(),
                running: true,
            },
        );
        assert!(!evaluate(&absent).ok);
    }
}
