# PLAN - OpsForge Fleet Guardian

## Architecture (as built)

- `crates/engine` (Rust lib): capture, SQLite store with migrations, diff, health,
  rollback planner/executor, safety contract, tamper-evident audit.
- `crates/cli` (`ofg`): every engine capability as a command with exit codes.
- `crates/mcp` (`ofg-mcp`): JSON-RPC over stdio, read-only by default.
- `crates/agent` (`ofg-agent`): read-only HTTP companion on loopback.
- Later: dashboard + tray (native Windows), PowerShell module, site, installer.

Separation rule: no logic in a transport. Every screen and every tool calls the
same engine function that the tests call.

## Milestones

| # | Milestone | Status |
|---|---|---|
| 1 | Foundation: repo, spec, skeleton, CI | done (CI added this session, first green run pending push) |
| 2 | Engine core: capture, store, diff, health, audit | done and tested |
| 3 | Feature A end to end: snapshot, diff, plan, dry run, approval, execute, verify, undo | done and tested against the real registry |
| 4 | CLI over the engine | done |
| 5 | MCP server, permission tiers, real-client verification | done (8 tools, 5 protocol tests) |
| 6 | Read-only agent + JSON API | done |
| 7 | Driver backup/restore + VSS restore points | next |
| 8 | Watchdogs, incidents, event intelligence | pending |
| 9 | Updates/drivers pipeline, never reboot | pending |
| 10 | Fleet, pairing, remote ops | pending |
| 11 | Runbooks, grounded NL operations | pending |
| 12 | Automation rules, safe cleanup | pending |
| 13 | Hardening scanner (never weakens security) | pending |
| 14 | Dashboard + tray + demo mode | pending |
| 15 | Installer, portable, PowerShell module, Pages demo, docs set | pending |
| 16 | Adversarial QA: fresh install, upgrade, uninstall, portable, offline, no-admin,
 corrupted DB, interrupted ops, disk full, network loss, reboot-required,
 locked files, missing deps, demo, every wizard | pending |

## Risks and how they are handled

- **Driver/service safety**: a protected list in code, a refusal path with no
  override, and a plan-level pre-scan that refuses before the first write.
- **Drift between preview and execution**: plans carry their starting values and
  execution re-reads every address first; a mismatch is a hard refusal.
- **Partial application**: every executed step is audited, and a failure or a
  failed verification rolls all applied steps back in reverse order.
- **Registry value types**: DWORD/QWORD/expand-sz/multi-sz/binary are captured
  with their type and restored with it; anything else is reported, not guessed.
- **Eval of the machine's own data**: capture is read-only, tolerant per source,
  and a source that fails becomes a warning on the snapshot, never a silent gap.
