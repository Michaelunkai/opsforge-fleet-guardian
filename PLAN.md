# PLAN — OpsForge Fleet Guardian

## Architecture
- `engine` (Rust lib): state capture, diff, health, rules, rollback, audit.
- `agent` (Rust service): fleet node, watchdogs, remote ops, web companion.
- `cli` + PowerShell module: automation surface.
- `mcp` server: permission-tiered AI tools over engine.
- `dashboard` + tray: native Windows UI; demo mode sample fleet.
- `site`: static demo/docs, GitHub Pages.
- SQLite (migrations) for snapshots/timeline/incidents/audit.

## Milestones
1. Foundation: repo, spec, skeleton, site, CI. (this commit)
2. State capture + snapshot store + diff + timeline (CLI first).
3. Health scoring + incidents + watchdogs + heal actions.
4. Updates/drivers unified engine + rollback.
5. Dashboard UI + tray + demo mode.
6. Fleet agent + pairing + remote ops + mobile companion.
7. MCP server + runbooks + NL ops.
8. Automation rules + cleanup + hardening + audit export.
9. Installer/portable/agent packaging; adversarial QA; site deploy; release.

## Risks
Driver/service safety (approval gates, protected list), VSS/registry edge cases, fleet auth, UI scope. Mitigate: dry-run everywhere, VM integration tests, incremental milestones.
