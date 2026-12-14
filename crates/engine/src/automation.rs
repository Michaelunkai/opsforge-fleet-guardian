//! Automation rules: trigger, conditions, action, cooldown, simulation.
//!
//! A rule is data. `simulate` answers what the rule would do right now without
//! touching anything, and `run_due` executes only the rules whose trigger is due
//! and whose conditions hold. Every run is audited with its rule id and outcome.
//! Actions are deliberately non-destructive: take a snapshot, or send a
//! notification. Cleanup needs a human approval and is therefore not an action
//! here, which keeps an automation from deleting anything on its own.

use serde::{Deserialize, Serialize};

use crate::audit::NewAuditEntry;
use crate::error::Result;
use crate::notify::{NotifierConfig, Notification};
use crate::store::Store;
use crate::sys;
use crate::timefmt::{self, local_hour};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "trigger", rename_all = "kebab-case")]
pub enum Trigger {
    /// Due when at least this many hours passed since the last run.
    EveryHours { hours: i64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "condition", rename_all = "kebab-case")]
pub enum Condition {
    /// Only when the machine is on wall power.
    OnAc,
    /// Only when the battery is at or above this percentage.
    BatteryAtLeast { percent: u8 },
    /// Never fire inside these hours (local time, end exclusive, wraps midnight).
    OutsideQuietHours { start_hour: u8, end_hour: u8 },
}

impl Condition {
    pub fn describe(&self) -> String {
        match self {
            Condition::OnAc => "on wall power".to_string(),
            Condition::BatteryAtLeast { percent } => format!("battery at least {percent}%"),
            Condition::OutsideQuietHours { start_hour, end_hour } => {
                format!("outside quiet hours {start_hour:02}:00-{end_hour:02}:00")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum Action {
    /// Capture a snapshot with this label.
    Snapshot { label: String },
    /// Deliver a notification.
    Notify { title: String },
}

impl Action {
    pub fn describe(&self) -> String {
        match self {
            Action::Snapshot { label } => format!("take snapshot {label:?}"),
            Action::Notify { title } => format!("notify {title:?}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(flatten)]
    pub trigger: Trigger,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(flatten)]
    pub action: Action,
}

fn default_true() -> bool {
    true
}

/// Facts a decision depends on, gathered once per cycle.
pub struct Environment {
    pub now: i64,
    pub on_ac: bool,
    pub battery_percent: Option<u8>,
    pub local_hour: u8,
    pub quiet_hours: Option<(u8, u8)>,
    pub last_run: Option<i64>,
}

pub fn environment(now: i64, quiet_hours: Option<(u8, u8)>, last_run: Option<i64>) -> Environment {
    let power = sys::power_status().ok();
    Environment {
        now,
        on_ac: power.map(|p| p.on_ac).unwrap_or(false),
        battery_percent: power.and_then(|p| p.battery_percent),
        local_hour: local_hour(now),
        quiet_hours,
        last_run,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Simulation {
    pub run: bool,
    pub reasons: Vec<String>,
}

fn inside_window(hour: u8, start: u8, end: u8) -> bool {
    if start == end {
        return false;
    }
    if start < end {
        hour >= start && hour < end
    } else {
        hour >= start || hour < end
    }
}

/// What the rule would do right now. Never mutates anything.
pub fn simulate(rule: &AutomationRule, env: &Environment) -> Simulation {
    let mut reasons = Vec::new();
    if !rule.enabled {
        return Simulation {
            run: false,
            reasons: vec!["the rule is disabled".to_string()],
        };
    }

    match &rule.trigger {
        Trigger::EveryHours { hours } => {
            let window = (*hours).max(1) * 3600;
            match env.last_run {
                Some(last) if env.now - last < window => {
                    let wait = (window - (env.now - last)) / 60;
                    return Simulation {
                        run: false,
                        reasons: vec![format!(
                            "cooldown: {} more minute(s) until the next run",
                            wait.max(1)
                        )],
                    };
                }
                Some(last) => reasons.push(format!(
                    "last run {} hour(s) ago",
                    ((env.now - last) / 3600).max(0)
                )),
                None => reasons.push("never run before".to_string()),
            }
        }
    }

    // The configured quiet hours block every rule, whatever its own conditions.
    if let Some((start, end)) = env.quiet_hours {
        if inside_window(env.local_hour, start, end) {
            return Simulation {
                run: false,
                reasons: vec![format!(
                    "quiet hours: local hour {:02}:00 is inside {:02}:00-{:02}:00",
                    env.local_hour, start, end
                )],
            };
        }
    }

    for condition in &rule.conditions {
        match condition {
            Condition::OnAc => {
                if !env.on_ac {
                    return Simulation {
                        run: false,
                        reasons: vec!["condition failed: the machine is on battery".to_string()],
                    };
                }
                reasons.push("on wall power".to_string());
            }
            Condition::BatteryAtLeast { percent } => match env.battery_percent {
                Some(value) if value >= *percent => {
                    reasons.push(format!("battery {value}% >= {percent}%"))
                }
                Some(value) => {
                    return Simulation {
                        run: false,
                        reasons: vec![format!("condition failed: battery {value}% < {percent}%")],
                    }
                }
                None => {
                    return Simulation {
                        run: false,
                        reasons: vec!["condition failed: this machine reports no battery".to_string()],
                    }
                }
            },
            Condition::OutsideQuietHours { start_hour, end_hour } => {
                if inside_window(env.local_hour, *start_hour, *end_hour) {
                    return Simulation {
                        run: false,
                        reasons: vec![format!(
                            "condition failed: {:02}:00 is inside {:02}:00-{:02}:00",
                            env.local_hour, start_hour, end_hour
                        )],
                    };
                }
                reasons.push("outside the rule's own quiet window".to_string());
            }
        }
    }

    reasons.push(format!("would {}", rule.action.describe()));
    Simulation { run: true, reasons }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRun {
    pub rule_id: String,
    pub ran: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationReport {
    pub checked: usize,
    pub ran: Vec<RuleRun>,
    pub skipped: Vec<String>,
}

/// Execute every due rule once. Every branch is audited.
pub fn run_due(
    store: &mut Store,
    rules: &[AutomationRule],
    cfg: &crate::config::WatchConfig,
    notifier: &NotifierConfig,
    quiet_hours: Option<(u8, u8)>,
) -> Result<AutomationReport> {
    let now = timefmt::now_unix();
    let mut report = AutomationReport::default();
    for rule in rules {
        report.checked += 1;
        let last_run = store.automation_last_run(&rule.id)?;
        let env = environment(now, quiet_hours, last_run);
        let simulation = simulate(rule, &env);
        if !simulation.run {
            report.skipped.push(format!(
                "{}: {}",
                rule.id,
                simulation.reasons.join("; ")
            ));
            continue;
        }
        let outcome = match &rule.action {
            Action::Snapshot { label } => {
                let snapshot = crate::capture::take_snapshot(store, cfg, label, "automation")?;
                format!("snapshot {} with {} items", snapshot.id, snapshot.items.len())
            }
            Action::Notify { title } => {
                let report = crate::notify::publish(
                    notifier,
                    &Notification::for_incident(&rule.id, "info", title, &rule.action.describe(), false),
                );
                if report.all_ok() {
                    "notification delivered".to_string()
                } else {
                    format!(
                        "notification failed: {}",
                        report
                            .failed()
                            .map(|d| d.detail.clone())
                            .collect::<Vec<_>>()
                            .join("; ")
                    )
                }
            }
        };
        store.record_automation_run(&rule.id, now, &outcome)?;
        store.append_audit(NewAuditEntry::new(
            "automation",
            "automation.run",
            &rule.id,
            serde_json::json!({"detail": outcome, "reasons": simulation.reasons}),
        ))?;
        report.ran.push(RuleRun {
            rule_id: rule.id.clone(),
            ran: true,
            detail: outcome,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(trigger_hours: i64, conditions: Vec<Condition>) -> AutomationRule {
        AutomationRule {
            id: "r1".to_string(),
            enabled: true,
            trigger: Trigger::EveryHours {
                hours: trigger_hours,
            },
            conditions,
            action: Action::Snapshot {
                label: "auto".to_string(),
            },
        }
    }

    fn env(now: i64, hour: u8, on_ac: bool, battery: Option<u8>, last: Option<i64>) -> Environment {
        Environment {
            now,
            on_ac,
            battery_percent: battery,
            local_hour: hour,
            quiet_hours: None,
            last_run: last,
        }
    }

    #[test]
    fn a_fresh_rule_is_due() {
        let sim = simulate(&rule(6, vec![]), &env(10_000, 12, true, Some(80), None));
        assert!(sim.run, "{sim:?}");
    }

    #[test]
    fn cooldown_blocks_until_the_window_passes() {
        let sim = simulate(&rule(6, vec![]), &env(10_000, 12, true, Some(80), Some(10_000 - 3600)));
        assert!(!sim.run);
        assert!(sim.reasons[0].contains("cooldown"));
        let later = simulate(&rule(6, vec![]), &env(10_000 + 6 * 3600, 12, true, Some(80), Some(10_000)));
        assert!(later.run, "{later:?}");
    }

    #[test]
    fn quiet_hours_block_every_rule() {
        let mut env = env(10_000, 23, true, Some(80), None);
        env.quiet_hours = Some((22, 7));
        let sim = simulate(&rule(1, vec![]), &env);
        assert!(!sim.run);
        assert!(sim.reasons[0].contains("quiet hours"));
    }

    #[test]
    fn battery_and_ac_conditions_are_enforced() {
        let on_battery = simulate(&rule(1, vec![Condition::OnAc]), &env(10_000, 12, false, Some(50), None));
        assert!(!on_battery.run);
        let low = simulate(
            &rule(1, vec![Condition::BatteryAtLeast { percent: 40 }]),
            &env(10_000, 12, true, Some(20), None),
        );
        assert!(!low.run);
        let no_battery = simulate(
            &rule(1, vec![Condition::BatteryAtLeast { percent: 40 }]),
            &env(10_000, 12, true, None, None),
        );
        assert!(!no_battery.run);
        assert!(no_battery.reasons[0].contains("no battery"));
    }

    #[test]
    fn the_rules_own_window_wraps_midnight() {
        let night = simulate(
            &rule(1, vec![Condition::OutsideQuietHours { start_hour: 22, end_hour: 6 }]),
            &env(10_000, 2, true, Some(90), None),
        );
        assert!(!night.run);
        let morning = simulate(
            &rule(1, vec![Condition::OutsideQuietHours { start_hour: 22, end_hour: 6 }]),
            &env(10_000, 9, true, Some(90), None),
        );
        assert!(morning.run, "{morning:?}");
    }

    #[test]
    fn a_disabled_rule_never_runs() {
        let mut r = rule(1, vec![]);
        r.enabled = false;
        assert!(!simulate(&r, &env(10_000, 12, true, Some(80), None)).run);
    }

    #[cfg(windows)]
    #[test]
    fn the_machine_reports_its_power_state() {
        let status = sys::power_status().expect("power status");
        // A desktop reports AC and no battery; a laptop reports a percentage.
        assert!(status.on_ac || status.battery_percent.is_some(), "{status:?}");
    }
}
