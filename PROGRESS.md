# PROGRESS - honest status

Last updated: 2026-12-14 (night session, on the owner's Windows 11 x64 machine).
Toolchain used: cargo 1.100.1, rustc 1.100.1, `stable-x86_64-pc-windows-gnu`.
Nothing in this file is a plan. Every line under "Verified" comes from a tool
result in that session.

## Verified in this session

| Check | Result |
|---|---|
| `cargo test --workspace --no-fail-fast` | **59 passed, 0 failed** |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `ofg snapshot` on the live machine | snapshot 1, **1733 items**: services 353, drivers 488, env 127, registry 46, startup 7, tasks 712 |
| `ofg health` | **85/100, grade B**, 1 explained deduction |
| `ofg audit --verify` | chain ok, head hash printed |
| rollback flow on a disposable DB | diff -> plan -> dry run -> refusal -> approved execute -> verify -> undo, all as specified |

Test breakdown:

- **50 engine unit tests** (`cargo test -p opsforge-engine --lib`): registry address
  and value-kind round trips, service start-type mapping, environment scopes,
  capture of real HKCU keys, service table and task tree, diff severity and
  cause inference, health scoring fixtures, typed errors and exit codes,
  audit hash stability, store migrations, snapshot round trip, retention
  pruning, plan round trip, and audit tampering detection.
- **3 integration tests** (`crates/engine/tests/rollback_live.rs`) that write the
  real registry: a sandbox key under `HKCU\\Software\\OpsForge\\Sandbox` and a
  clearly named variable in `HKCU\\Environment`. They change state, snapshot,
  diff, build a plan, dry-run, are refused without the token, execute, verify,
  undo, and detect a stale plan. They clean up after themselves.
- **5 MCP protocol tests** (`crates/mcp/tests/protocol.rs`) that spawn the real
  `ofg-mcp` binary and speak JSON-RPC over stdio: initialize, tools/list (8
  tools, each with an input schema), a real snapshot through the tool, the
  read-only tier refusing `state.rollback` with `-32004`, and engine failures
  keeping their error code.
- **1 agent HTTP test** (`crates/agent/tests/companion.rs`): real socket,
  `/api/v1/meta`, `/api/v1/snapshots`, `/api/v1/audit/verify`, a 400 for a
  malformed diff request, and a 404 for an unknown route.

Live machine evidence:

```
snapshot 1  "milestone 1 evidence"  1733 items
  services 353  drivers 488  env 127  registry 46  startup 7  tasks 712
  warning: 59 service entries had no readable Start value and were skipped

health 85/100  grade B
  1 deduction(s) totalling -15 points
  -15 5 of 69 automatic services are stopped:
      AmdAppCompatSvc, AorusLcdService, AppXSvc, StiSvc, amd3dvcacheSvc

audit chain ok: 1 entries, head 5445cf4d...
```

Rollback evidence (disposable DB, sandbox registry value):

```
dry run: 1 step(s) would be applied, 0 skipped, nothing changed
  would set reg:HKCU\\Software\\OpsForge\\Sandbox:DemoValue from two to <absent>
EXITCODE_UNAPPROVED=2
rollback plan-...-be10d2d767bcf3a3 applied 1 step(s), 0 skipped, verified yes
  pre-rollback snapshot 4
  post-rollback snapshot 5
  ok   reg:HKCU\\...\\DemoValue (expected <absent>, got <absent>)
reg query ... -> The system was unable to find the specified registry value.
```

## What is built

- `crates/engine` - capture (registry, services, drivers, environment, Run keys,
  startup folders, task inventory), SQLite store with two versioned migrations,
  diff engine with severity/risk/cause heuristics, rollback planner and executor
  (dry run, token approval, pre/post snapshots, verification, automatic undo),
  health scoring over measured facts, tamper-evident audit chain.
- `crates/cli` (`ofg`) - snapshot, snapshots, diff, plan, rollback, plans,
  verify, audit (list/verify/export), health. Exit codes: 0 ok, 2 approval
  required, 3 verification failed, 4 safety refusal, 5 stale plan.
- `crates/mcp` (`ofg-mcp`) - MCP server over stdio, 8 tools, read-only tier by
  default, operator tier plus plan token for the one mutation tool.
- `crates/agent` (`ofg-agent`) - read-only HTTP companion, loopback by default.
- `.github/workflows/ci.yml` - Windows build, clippy with `-D warnings`, tests,
  and a CLI smoke run on every push.

## What is NOT built (stubs and gaps)

- **VSS / System Restore** integration: absent. Rollback is item-level only.
- **Drivers**: captured and their start type is restorable; there is no `.inf`
  backup, no driver install/rollback, no problem-device inventory.
- **Scheduled tasks**: inventory only (task tree). Task definitions, triggers
  and actions are not captured, and a task step is reported as not restorable.
- **Service run state**: captured for health, never restored automatically. Only
  the start type is part of a plan.
- **Watchdogs, event intelligence, incidents, performance lab**: not started.
  The health score is the only part of feature B that exists.
- **Updates/drivers pipeline (C)**: not started.
- **Fleet, pairing, remote ops (D)**: not started.
- **Runbooks, natural-language ops (E)**: MCP tools exist; runbooks and the
  grounded NL layer do not.
- **Automation rules, cleanup (F)**: not started.
- **Hardening fixes, posture report (G)**: the safety contract refuses to write
  security values and the audit chain exists; there is no hardening scanner.
- **Dashboard and tray (H)**: not started. Only the read-only agent page exists.
- **Installer, portable build, PowerShell module, site deployment (J, K)**: not
  started. The static site file predates this session and is unchanged.
- **CI cannot run yet: GitHub Actions is disabled for the account.** The workflow
  is committed and active (id 452867395), but the first push produced no run and
  a manual dispatch returned `HTTP 422: Actions has been disabled for this user`.
  Every command the workflow runs was executed locally and passed: build, clippy
  with `-D warnings`, the full test suite, and the CLI smoke run (snapshot,
  snapshots, health, audit --verify). Turning Actions back on is an account
  setting only the owner can change.

## DEMANDS.md coverage (estimate, not a measurement)

| Section | Coverage | What that means |
|---|---|---|
| A state time machine | ~45% | capture, store, diff, plan, rollback, verify, audit, undo; missing VSS, driver backup, timeline UI, export |
| B health / self-healing | ~15% | explainable score only |
| C updates / drivers | 0% | not started |
| D fleet / remote | 0% | not started |
| E AI / MCP | ~25% | 8 tools verified; no runbooks, no NL layer |
| F automation / cleanup | 0% | not started |
| G security / audit | ~30% | hash-chained audit + read-only posture checks; no hardening fixes |
| H UI / UX | ~5% | read-only agent page only |
| I safety contract | ~80% | enforced in code for every mutation this build can perform |
| J deployment / GitHub | ~20% | repo, CI workflow, MIT; no installer, no Pages deploy |
| K docs | ~15% | this file and README; no user/admin/runbook guides |

Overall: **about 15% of DEMANDS.md**, and that number is an estimate with the
per-section table above as its basis. Safety-critical behaviour (I) and the
time-machine core (A) are far ahead of the rest, which is deliberate: breadth
without proof is worthless here.

## Next milestone

1. Make sure CI is green on the first push.
2. Driver backup and restore: export the driver set and its start types before a
   change, restore on demand, refuse anything on the protected list.
3. VSS/System Restore points: create before a driver/app mutation and expose
   restore points in the timeline.
4. Watchdogs and incidents on top of the existing capture loop.
