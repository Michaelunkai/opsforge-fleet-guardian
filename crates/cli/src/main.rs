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
enum AutomationAction {
    /// Show the configured rules
    List,
    /// Show what each rule would do right now
    Simulate,
    /// Run the rules that are due
    Run,
}

#[derive(Subcommand, Debug)]
enum DriversAction {
    /// Write a JSON backup of every driver on this machine
    Backup {
        /// Where to write it (default: <data dir>\driver-backups\<timestamp>.json)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List drivers, newest data from the live machine
    List {
        /// Only names containing this text
        #[arg(long)]
        contains: Option<String>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Compare a backup file with the live machine
    Compare { file: PathBuf },
    /// Plan or apply a start-type restore from a backup
    Restore {
        file: PathBuf,
        /// Only this driver or service
        #[arg(long)]
        only: Option<String>,
        #[arg(long)]
        dry_run: bool,
        /// The token printed by the preview
        #[arg(long)]
        approve: Option<String>,
    },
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
    /// Driver inventory, backups and drift against a backup
    Drivers {
        #[command(subcommand)]
        action: DriversAction,
    },
    /// Automation rules: list, simulate and run what is due
    Automations {
        #[command(subcommand)]
        action: AutomationAction,
    },
    /// Safe disk cleanup: scan regenerable locations, then delete only what you approve
    Cleanup {
        /// Scan only, with a before/after size report and an approval token
        #[arg(long)]
        scan: bool,
        /// Only these categories (comma separated)
        #[arg(long)]
        only: Option<String>,
        /// The token printed by the scan
        #[arg(long)]
        approve: Option<String>,
        /// Ignore files modified in the last N hours (default 1)
        #[arg(long, default_value_t = 1)]
        min_age_hours: i64,
    },
    /// Send a test notification through the configured channels
    Notify {
        /// Send to the configured channels (default: report the configuration)
        #[arg(long)]
        send: bool,
    },
    /// System Restore points: capability, list and create
    RestorePoints {
        /// Create a restore point with this description (needs --apply)
        #[arg(long)]
        create: Option<String>,
        /// Actually create it; without this the command only reports capability
        #[arg(long)]
        apply: bool,
        #[arg(long, default_value_t = 10)]
        limit: usize,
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
            let deliveries = opsforge_engine::watchdog::notify_opened(&report, &cfg.watchdogs, &cfg.notify);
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
            for delivery in &deliveries {
                println!(
                    "  notify {} {}: {}",
                    if delivery.ok { "sent " } else { "FAIL " },
                    delivery.channel,
                    delivery.detail
                );
            }
            Ok(())
        }
        Command::Drivers { action } => {
            match action {
                DriversAction::Backup { out } => {
                    let backup = opsforge_engine::drivers::collect();
                    let path = out.unwrap_or_else(|| {
                        let stamp = timefmt::now_unix();
                        opsforge_engine::config::data_dir()
                            .join("driver-backups")
                            .join(format!("drivers-{stamp}.json"))
                    });
                    opsforge_engine::drivers::save(&backup, &path)?;
                    if json {
                        print_json(&backup)?;
                        return Ok(());
                    }
                    println!(
                        "driver backup: {} drivers -> {}",
                        backup.driver_count,
                        path.display()
                    );
                    for warning in &backup.warnings {
                        println!("  warning: {warning}");
                    }
                    Ok(())
                }
                DriversAction::List { contains, limit } => {
                    let backup = opsforge_engine::drivers::collect();
                    let needle = contains.unwrap_or_default().to_ascii_lowercase();
                    let shown: Vec<_> = backup
                        .drivers
                        .iter()
                        .filter(|d| {
                            needle.is_empty()
                                || d.name.to_ascii_lowercase().contains(&needle)
                                || d.display.to_ascii_lowercase().contains(&needle)
                        })
                        .take(limit)
                        .collect();
                    if json {
                        print_json(&shown)?;
                        return Ok(());
                    }
                    println!("{} drivers on this machine (showing {})", backup.driver_count, shown.len());
                    for driver in shown {
                        println!(
                            "  {:<28} {:<10} {:<18} {}",
                            driver.name,
                            driver.start_type,
                            driver.driver_type,
                            driver.image_path.as_deref().unwrap_or("<no image path>")
                        );
                    }
                    Ok(())
                }
                DriversAction::Restore {
                    file,
                    only,
                    dry_run,
                    approve,
                } => {
                    let backup = opsforge_engine::drivers::load(&file)?;
                    let contract = SafetyContract::with_defaults();
                    let plan = opsforge_engine::driver_ops::build_plan(
                        &backup,
                        &contract,
                        only.as_deref(),
                    );
                    if dry_run || approve.is_none() {
                        if json {
                            print_json(&plan)?;
                            return Ok(());
                        }
                        println!(
                            "driver restore plan {}: {} step(s), {} refused",
                            plan.plan_id,
                            plan.steps.len(),
                            plan.refused().count()
                        );
                        println!("approval token: {}", plan.token);
                        for note in &plan.notes {
                            println!("  note: {note}");
                        }
                        for step in &plan.steps {
                            println!(
                                "  {:<7} {:<24} {} -> {}{}",
                                step.decision,
                                step.name,
                                step.from,
                                step.to,
                                step
                                    .reason
                                    .as_ref()
                                    .map(|r| format!("  ({r})"))
                                    .unwrap_or_default()
                            );
                        }
                        if approve.is_none() {
                            println!(
                                "
applying creates a System Restore point first. Re-run with --approve {} to apply",
                                plan.token
                            );
                        }
                        return Ok(());
                    }
                    let cfg = opsforge_engine::config::WatchConfig::load_or_default();
                    let mut store = open_store(db)?;
                    let outcome = opsforge_engine::driver_ops::apply(
                        &mut store,
                        &cfg,
                        &plan,
                        approve.as_deref().unwrap_or_default(),
                        false,
                    )?;
                    if json {
                        print_json(&outcome)?;
                        return Ok(());
                    }
                    println!(
                        "driver restore {}: applied {}, refused {}, verified {}",
                        outcome.plan_id, outcome.applied, outcome.refused, outcome.verified
                    );
                    if let Some(point) = &outcome.restore_point {
                        println!("  restore point: {point}");
                    }
                    if let Some(snapshot) = outcome.pre_snapshot {
                        println!("  pre-change snapshot: {snapshot}");
                    }
                    Ok(())
                }
                DriversAction::Compare { file } => {
                    let backup = opsforge_engine::drivers::load(&file)?;
                    let drift = opsforge_engine::drivers::compare(&backup);
                    if json {
                        print_json(&drift)?;
                        return Ok(());
                    }
                    if drift.is_empty() {
                        println!(
                            "no drift: the live machine matches the backup from {}",
                            timefmt::local_human(backup.created_at)
                        );
                        return Ok(());
                    }
                    println!("{} difference(s) against the backup:", drift.len());
                    for entry in &drift {
                        println!(
                            "  {:<10} {:<28} backup {} live {}",
                            entry.kind,
                            entry.name,
                            entry.in_backup.as_deref().unwrap_or("<absent>"),
                            entry.live.as_deref().unwrap_or("<absent>")
                        );
                    }
                    Ok(())
                }
            }
        }
        Command::Automations { action } => {
            let cfg = WatchConfig::load_or_default();
            match action {
                AutomationAction::List => {
                    if json {
                        print_json(&cfg.automations)?;
                        return Ok(());
                    }
                    if cfg.automations.is_empty() {
                        println!("no automation rules in {}", opsforge_engine::config::config_path().display());
                        return Ok(());
                    }
                    for rule in &cfg.automations {
                        println!(
                            "  {} [{}]  every {}h, {} condition(s), {}",
                            rule.id,
                            if rule.enabled { "on" } else { "off" },
                            match rule.trigger { opsforge_engine::automation::Trigger::EveryHours { hours } => hours },
                            rule.conditions.len(),
                            rule.action.describe()
                        );
                        for condition in &rule.conditions {
                            println!("      when {}", condition.describe());
                        }
                    }
                    Ok(())
                }
                AutomationAction::Simulate => {
                    let store = open_store(db)?;
                    if cfg.automations.is_empty() {
                        println!("no automation rules configured");
                        return Ok(());
                    }
                    let now = timefmt::now_unix();
                    let lines: Vec<(String, String)> = cfg
                        .automations
                        .iter()
                        .map(|rule| {
                            let last = store.automation_last_run(&rule.id).unwrap_or(None);
                            let env = opsforge_engine::automation::environment(now, cfg.quiet_hours, last);
                            let sim = opsforge_engine::automation::simulate(rule, &env);
                            (
                                rule.id.clone(),
                                format!(
                                    "{}  {}",
                                    if sim.run { "WOULD RUN" } else { "skipped   " },
                                    sim.reasons.join("; ")
                                ),
                            )
                        })
                        .collect();
                    if json {
                        print_json(&lines)?;
                        return Ok(());
                    }
                    for (id, line) in lines {
                        println!("  {id}: {line}");
                    }
                    Ok(())
                }
                AutomationAction::Run => {
                    let mut store = open_store(db)?;
                    let report = opsforge_engine::automation::run_due(
                        &mut store,
                        &cfg.automations,
                        &cfg,
                        &cfg.notify,
                        cfg.quiet_hours,
                    )?;
                    if json {
                        print_json(&report)?;
                        return Ok(());
                    }
                    println!(
                        "automations: {} checked, {} ran, {} skipped",
                        report.checked,
                        report.ran.len(),
                        report.skipped.len()
                    );
                    for run in &report.ran {
                        println!("  ran {}: {}", run.rule_id, run.detail);
                    }
                    for skip in &report.skipped {
                        println!("  skipped {skip}");
                    }
                    Ok(())
                }
            }
        }
        Command::Cleanup {
            scan: scan_only,
            only,
            approve,
            min_age_hours,
        } => {
            let categories: Vec<String> = only
                .as_deref()
                .map(|list| list.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default();
            let report = opsforge_engine::cleanup::scan(&[], min_age_hours)?;
            let token = opsforge_engine::cleanup::plan_token(&report);
            if scan_only || approve.is_none() {
                if json {
                    print_json(&report)?;
                    return Ok(());
                }
                println!(
                    "cleanup scan: {} location(s), {} bytes in {} file(s) are regenerable",
                    report.candidates.len(),
                    report.total_bytes,
                    report.total_files
                );
                println!(
                    "  free now: {:.2} GB of {:.2} GB",
                    report.free_bytes as f64 / 1_073_741_824.0,
                    report.total_disk_bytes as f64 / 1_073_741_824.0
                );
                for candidate in &report.candidates {
                    println!(
                        "  {:<22} {:>10.2} MB  {:>6} files  risk {}",
                        candidate.category,
                        candidate.bytes as f64 / 1_048_576.0,
                        candidate.files,
                        candidate.risk
                    );
                }
                for skip in &report.skipped {
                    println!("  skipped: {skip}");
                }
                println!("approval token: {token}");
                println!("delete with: ofg cleanup --approve {token}");
                return Ok(());
            }
            let outcome = opsforge_engine::cleanup::clean(&report, approve.as_deref().unwrap_or_default(), &categories)?;
            if json {
                print_json(&outcome)?;
                return Ok(());
            }
            println!(
                "cleanup: deleted {} location(s), {:.2} MB, {} failure(s)",
                outcome.deleted_items,
                outcome.deleted_bytes as f64 / 1_048_576.0,
                outcome.failed.len()
            );
            println!(
                "  free before {:.2} GB, after {:.2} GB",
                outcome.free_before as f64 / 1_073_741_824.0,
                outcome.free_after as f64 / 1_073_741_824.0
            );
            for failure in &outcome.failed {
                println!("  failed: {failure}");
            }
            Ok(())
        }
        Command::Notify { send } => {
            let cfg = WatchConfig::load_or_default();
            if !send {
                if json {
                    print_json(&cfg.notify)?;
                    return Ok(());
                }
                println!(
                    "notify file: {}",
                    cfg.notify
                        .file
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<not configured>".to_string())
                );
                println!(
                    "notify webhook: {}",
                    cfg.notify.webhook_url.as_deref().unwrap_or("<not configured>")
                );
                println!("add a notify block to {} and re-run with --send", opsforge_engine::config::config_path().display());
                return Ok(());
            }
            let report = opsforge_engine::notify::publish(
                &cfg.notify,
                &opsforge_engine::notify::Notification::test(),
            );
            if json {
                print_json(&report)?;
                if !report.all_ok() {
                    std::process::exit(3);
                }
                return Ok(());
            }
            for delivery in &report.deliveries {
                println!(
                    "  {} {}: {}",
                    if delivery.ok { "sent " } else { "FAIL " },
                    delivery.channel,
                    delivery.detail
                );
            }
            if !report.all_ok() {
                std::process::exit(3);
            }
            Ok(())
        }
        Command::RestorePoints { create, apply, limit } => {
            let capability = opsforge_engine::restore_points::capability();
            if let Some(description) = create {
                if !apply {
                    if json {
                        print_json(&capability)?;
                        return Ok(());
                    }
                    println!(
                        "would create a restore point: {}",
                        if capability.can_create { "allowed on this machine" } else { "refused" }
                    );
                    println!("  elevated: {}", capability.elevated);
                    println!("  system restore enabled: {}", capability.system_restore_enabled);
                    for note in &capability.notes {
                        println!("  note: {note}");
                    }
                    println!("re-run with --apply to create it");
                    return Ok(());
                }
                let message = opsforge_engine::restore_points::create(&description)?;
                println!("{message}");
                return Ok(());
            }
            let points = opsforge_engine::restore_points::list(limit)?;
            if json {
                print_json(&points)?;
                return Ok(());
            }
            println!(
                "restore points: {} (elevated {}, system restore enabled {})",
                points.len(),
                capability.elevated,
                capability.system_restore_enabled
            );
            for note in &capability.notes {
                println!("  note: {note}");
            }
            for point in points {
                println!(
                    "  #{:<6} {:<40} {}",
                    point.sequence, point.description, point.created_at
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
