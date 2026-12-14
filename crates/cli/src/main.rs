//! `ofg` - the OpsForge Fleet Guardian command line.
//!
//! A thin shell over the engine: every command maps to one engine call, the
//! safety gate lives in the engine, and exit codes tell a script what happened:
//! 0 ok, 2 approval required, 3 verification failed, 4 refused by the safety
//! contract, 5 stale plan, 1 anything else.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use opsforge_engine::capture;
use opsforge_engine::config::{default_db_path, WatchConfig};
use opsforge_engine::diff;
use opsforge_engine::error::{OfgError, Result};
use opsforge_engine::health;
use opsforge_engine::model::ItemKind;
use opsforge_engine::rollback;
use opsforge_engine::safety::SafetyContract;
use opsforge_engine::store::Store;
use opsforge_engine::timefmt;
use serde::Serialize;

#[derive(Parser, Debug)]
#[command(
    name = "ofg",
    version = opsforge_engine::VERSION,
    about = "OpsForge Fleet Guardian: state time machine for Windows"
)]
struct Cli {
    /// State store path (default: %LOCALAPPDATA%\\OpsForge\\fleet.db)
    #[arg(long, global = true, env = "OFG_DB")]
    db: Option<PathBuf>,
    /// Machine-readable output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Capture the machine state into a new snapshot
    Snapshot {
        #[arg(long)]
        label: Option<String>,
        #[arg(long, default_value = "cli")]
        actor: String,
    },
    /// List snapshots, newest first
    Snapshots {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Compare two snapshots
    Diff {
        from: i64,
        to: i64,
        /// Only this kind: registry, service, driver, env, startup, task
        #[arg(long)]
        kind: Option<String>,
        /// Only this severity: info, low, medium, high, critical
        #[arg(long)]
        severity: Option<String>,
    },
    /// Build and store a rollback plan back to a snapshot
    Plan {
        /// Snapshot to return the machine to
        #[arg(long)]
        to: i64,
        /// Snapshot describing the current state (default: newest)
        #[arg(long)]
        from: Option<i64>,
    },
    /// Execute a stored rollback plan
    Rollback {
        #[arg(long)]
        plan: String,
        /// Show the steps without changing anything
        #[arg(long)]
        dry_run: bool,
        /// The token printed by the preview, confirming you saw it
        #[arg(long)]
        approve: Option<String>,
    },
    /// List stored rollback plans
    Plans {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Read the machine and compare it with a snapshot
    Verify {
        #[arg(long)]
        against: i64,
    },
    /// Read the audit trail
    Audit {
        /// Recompute the hash chain
        #[arg(long)]
        verify: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Write the whole chain as JSON lines
        #[arg(long)]
        export: Option<PathBuf>,
    },
    /// Explainable 0-100 health score
    Health,
    /// Run the configured watchdogs once and record incidents
    Watch {
        /// Only evaluate, do not write incidents
        #[arg(long)]
        dry_run: bool,
    },
    /// List incidents opened by watchdogs
    Incidents {
        /// Include resolved incidents
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => {}
        Err(error) => {
            let report = error.report();
            eprintln!("error [{}]: {}", report.code, report.what);
            eprintln!("  why: {}", report.why);
            eprintln!("  next: {}", report.next_step);
            std::process::exit(error.exit_code());
        }
    }
}

fn open_store(db: Option<PathBuf>) -> Result<Store> {
    let path = db.unwrap_or_else(default_db_path);
    Store::open(&path)
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let json = cli.json;
    let db = cli.db.clone();
    match cli.command {
        Command::Snapshot { label, actor } => {
            let mut store = open_store(db)?;
            let cfg = WatchConfig::load_or_default();
            let label = label.unwrap_or_else(|| format!("snapshot {}", timefmt::local_human(timefmt::now_unix())));
            let snapshot = capture::take_snapshot(&mut store, &cfg, &label, &actor)?;
            if json {
                print_json(&snapshot.summary())?;
            } else {
                println!(
                    "snapshot {}  \"{}\"  {} items",
                    snapshot.id,
                    snapshot.label,
                    snapshot.items.len()
                );
                let stats = &snapshot.stats;
                println!(
                    "  services {}  drivers {}  env {}  registry {}  startup {}  tasks {}",
                    stats.get("service").copied().unwrap_or(0),
                    stats.get("driver").copied().unwrap_or(0),
                    stats.get("env").copied().unwrap_or(0),
                    stats.get("registry").copied().unwrap_or(0),
                    stats.get("startup").copied().unwrap_or(0),
                    stats.get("task").copied().unwrap_or(0)
                );
                for warning in &snapshot.warnings {
                    println!("  warning: {warning}");
                }
            }
            Ok(())
        }
        Command::Snapshots { limit } => {
            let store = open_store(db)?;
            let summaries = store.list_snapshots(limit)?;
            if json {
                print_json(&summaries)?;
                return Ok(());
            }
            if summaries.is_empty() {
                println!("no snapshots yet: run `ofg snapshot`");
                return Ok(());
            }
            for summary in summaries {
                println!(
                    "{:>4}  {}  {} items  ({}){}",
                    summary.id,
                    timefmt::local_human(summary.created_at),
                    summary.item_count,
                    timefmt::human_age(summary.created_at, timefmt::now_unix()),
                    if summary.warnings > 0 {
                        format!("  {} warning(s)", summary.warnings)
                    } else {
                        String::new()
                    }
                );
                if !summary.label.is_empty() {
                    println!("      {}", summary.label);
                }
            }
            Ok(())
        }
        Command::Diff {
            from,
            to,
            kind,
            severity,
        } => {
            let store = open_store(db)?;
            let contract = SafetyContract::with_defaults();
            let older = store.load_snapshot(from)?;
            let newer = store.load_snapshot(to)?;
            let mut result = diff::diff(&older, &newer, &contract);
            if let Some(kind) = kind {
                let parsed = ItemKind::parse(&kind)
                    .ok_or_else(|| OfgError::invalid(format!("{kind:?} is not a state kind")))?;
                result.entries.retain(|e| e.kind == parsed);
            }
            if let Some(severity) = severity {
                result
                    .entries
                    .retain(|e| e.severity.as_str().eq_ignore_ascii_case(&severity));
            }
            if json {
                print_json(&result)?;
                return Ok(());
            }
            if result.entries.is_empty() {
                println!("no differences between snapshot {from} and {to}");
                return Ok(());
            }
            println!(
                "{} change(s): {} added, {} removed, {} changed",
                result.summary.total,
                result.summary.added,
                result.summary.removed,
                result.summary.changed
            );
            for cause in &result.likely_causes {
                println!("  likely cause: {cause}");
            }
            for (group, entries) in result.grouped() {
                println!("\n{group}:");
                for entry in entries {
                    println!(
                        "  [{}] {}  {} -> {}",
                        entry.severity.as_str(),
                        entry.address,
                        entry.old.as_deref().unwrap_or("<absent>"),
                        entry.new.as_deref().unwrap_or("<absent>")
                    );
                    if let Some(note) = &entry.note {
                        println!("        {note}");
                    }
                }
            }
            Ok(())
        }
        Command::Plan { to, from } => {
            let mut store = open_store(db)?;
            let contract = SafetyContract::with_defaults();
            let plan = rollback::build_plan(&mut store, &contract, to, from)?;
            if json {
                print_json(&plan)?;
                return Ok(());
            }
            println!("plan {}  ({} step(s), {} skipped)", plan.plan_id, plan.executable_steps().count(), plan.steps.len() - plan.executable_steps().count());
            println!("approval token: {}", plan.token);
            for note in &plan.notes {
                println!("  note: {note}");
            }
            for step in &plan.steps {
                let marker = if step.executable() { "apply" } else { "skip " };
                println!(
                    "  {marker} {}: {} -> {}",
                    step.address,
                    step.from.as_deref().unwrap_or("<absent>"),
                    step.to.as_deref().unwrap_or("<absent>")
                );
            }
            println!("\npreview with: ofg rollback --plan {} --dry-run", plan.plan_id);
            println!("apply with:   ofg rollback --plan {} --approve {}", plan.plan_id, plan.token);
            Ok(())
        }
        Command::Rollback {
            plan,
            dry_run,
            approve,
        } => {
            let mut store = open_store(db)?;
            let contract = SafetyContract::with_defaults();
            let cfg = WatchConfig::load_or_default();
            let stored = store.load_plan(&plan)?;
            let outcome = rollback::execute(&mut store, &contract, &cfg, &stored, approve.as_deref(), dry_run)?;
            if json {
                print_json(&outcome)?;
                return Ok(());
            }
            if outcome.dry_run {
                println!("dry run: {} step(s) would be applied, {} skipped, nothing changed", outcome.detail.len(), outcome.skipped);
                for line in &outcome.detail {
                    println!("  {line}");
                }
                return Ok(());
            }
            println!(
                "rollback {} applied {} step(s), {} skipped, verified {}",
                outcome.plan_id,
                outcome.applied,
                outcome.skipped,
                if outcome.verified { "yes" } else { "no" }
            );
            println!("  pre-rollback snapshot {}", outcome.pre_snapshot.unwrap_or_default());
            println!("  post-rollback snapshot {}", outcome.post_snapshot.unwrap_or_default());
            for check in &outcome.checks {
                println!(
                    "  {} {} (expected {}, got {})",
                    if check.ok { "ok  " } else { "FAIL" },
                    check.address,
                    check.expected.as_deref().unwrap_or("<absent>"),
                    check.actual.as_deref().unwrap_or("<absent>")
                );
            }
            println!("undo with: ofg plan --to {}", outcome.pre_snapshot.unwrap_or_default());
            Ok(())
        }
        Command::Plans { limit } => {
            let store = open_store(db)?;
            let plans = store.plans(limit)?;
            if json {
                print_json(&plans)?;
                return Ok(());
            }
            if plans.is_empty() {
                println!("no rollback plans yet: run `ofg plan --to <snapshot>`");
                return Ok(());
            }
            for plan in plans {
                println!(
                    "{}  target {}  base {}  {} step(s)  {}",
                    plan.plan_id,
                    plan.target_snapshot,
                    plan.base_snapshot,
                    plan.steps.len(),
                    if plan.executed_at.is_some() { "executed" } else { "not executed" }
                );
            }
            Ok(())
        }
        Command::Verify { against } => {
            let store = open_store(db)?;
            let checks = rollback::verify_against(&store, against)?;
            let failures = checks.iter().filter(|c| !c.ok).count();
            if json {
                print_json(&checks)?;
                return Ok(());
            }
            println!(
                "{} of {} addresses still match snapshot {against}",
                checks.len() - failures,
                checks.len()
            );
            for check in checks.iter().filter(|c| !c.ok).take(20) {
                println!(
                    "  drift: {} expected {} got {}",
                    check.address,
                    check.expected.as_deref().unwrap_or("<absent>"),
                    check.actual.as_deref().unwrap_or("<absent>")
                );
            }
            Ok(())
        }
        Command::Audit {
            verify,
            limit,
            export,
        } => {
            let store = open_store(db)?;
            if let Some(path) = export {
                let count = store.export_audit(&path)?;
                println!("exported {count} audit entries to {}", path.display());
            }
            if json {
                let entries = store.audit_entries(limit)?;
                print_json(&entries)?;
                return Ok(());
            }
            if verify {
                let result = store.verify_audit()?;
                if result.ok {
                    println!("audit chain ok: {} entries, head {}", result.entries, result.head_hash.clone().unwrap_or_default());
                } else {
                    println!(
                        "audit chain BROKEN at entry {} (expected {}, found {})",
                        result.broken_at.unwrap_or_default(),
                        result.expected.clone().unwrap_or_default(),
                        result.head_hash.clone().unwrap_or_default()
                    );
                }
            }
            for entry in store.audit_entries(limit)? {
                println!(
                    "{:>5}  {}  {:<16} {:<40} {}",
                    entry.seq,
                    timefmt::local_human(entry.ts),
                    entry.action,
                    entry.subject,
                    entry.actor
                );
            }
            Ok(())
        }
        Command::Watch { dry_run } => {
            let mut store = open_store(db)?;
            let cfg = WatchConfig::load_or_default();
            if cfg.watchdogs.is_empty() {
                println!(
                    "no watchdogs configured: add a watchdogs array to {}",
                    opsforge_engine::config::config_path().display()
                );
                println!(
                    "example rule: {{\"id\":\"spooler\",\"kind\":\"service\",\"name\":\"Spooler\",\"running\":true}}"
                );
                return Ok(());
            }
            if dry_run {
                for rule in cfg.watchdogs.iter().filter(|r| r.enabled) {
                    let result = opsforge_engine::watchdog::evaluate(rule);
                    println!(
                        "  {} {}  {}",
                        if result.ok { "ok  " } else { "FAIL" },
                        rule.id,
                        result.detail
                    );
                }
                return Ok(());
            }
            let report = opsforge_engine::watchdog::run_cycle(&mut store, &cfg.watchdogs)?;
            if json {
                print_json(&report)?;
                return Ok(());
            }
            println!(
                "watch cycle: {} checked, {} failing, {} opened, {} suppressed by cooldown, {} resolved",
                report.checked, report.failed, report.opened.len(), report.suppressed.len(), report.resolved.len()
            );
            for line in &report.results {
                println!(
                    "  {} {}  {}",
                    if line.ok { "ok  " } else { "FAIL" },
                    line.rule_id,
                    line.detail
                );
            }
            Ok(())
        }
        Command::Incidents { all, limit } => {
            let store = open_store(db)?;
            let incidents = store.incidents(!all, limit)?;
            if json {
                print_json(&incidents)?;
                return Ok(());
            }
            if incidents.is_empty() {
                println!("no incidents: run `ofg watch` after adding watchdogs to the config");
                return Ok(());
            }
            for incident in incidents {
                println!(
                    "[{}] {}  {}",
                    incident.severity, incident.state, incident.title
                );
                println!(
                    "      rule {}  seen {} times, first {} , last {}{}",
                    incident.rule_id,
                    incident.occurrences,
                    timefmt::local_human(incident.first_seen),
                    timefmt::local_human(incident.last_seen),
                    if incident.flaps > 0 {
                        format!("  flapping ({} reopen(s) in the last hour)", incident.flaps)
                    } else {
                        String::new()
                    }
                );
                println!("      {}", incident.detail);
            }
            Ok(())
        }
        Command::Health => {
            let store = open_store(db)?;
            let report = health::health(&store)?;
            if json {
                print_json(&report)?;
                return Ok(());
            }
            println!("health {}/100  grade {}", report.score, report.grade);
            println!("  {}", report.headline);
            for deduction in &report.deductions {
                println!("  -{} {}  [{}]", deduction.points, deduction.evidence, deduction.code);
                println!("      next: {}", deduction.next_step);
            }
            Ok(())
        }
    }
}
