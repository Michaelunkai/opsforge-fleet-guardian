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

## Watchdogs and incidents (second milestone)

Built and verified in the same session, after the time machine landed:

- `watchdog` module: rules of three checkable kinds (service run state, TCP
  endpoint, path), per-rule cooldown, occurrence counting, flap detection over a
  one-hour window, self-resolving incidents, and an audit entry on every
  resolution. Watchdogs never fix anything: healing stays a separate approved
  action.
- Migration 0003 adds the `incidents` table with a partial unique index so one
  rule can only have one open incident.
- CLI: `ofg watch` (one cycle, `--dry-run` to evaluate only) and `ofg incidents`
  (`--all`, `--json`). Rules live in the `watchdogs` array of `config.json`.
- Two live integration tests (`crates/engine/tests/watchdog_live.rs`) drive a real
  TCP listener: fail -> incident opens; fail again -> suppressed by cooldown but
  counted; listener returns -> incident resolves; listener drops -> new incident,
  flagged as flapping. Disabled rules are proven to be skipped.
- Verified on the live machine with three real rules:

```
--- cycle 1 ---
watch cycle: 3 checked, 2 failing, 2 opened, 0 suppressed by cooldown, 0 resolved
  ok   rpcss  service RpcSs is running, expected running
  FAIL appx  service AppXSvc is stopped, expected running
  FAIL agent-port  127.0.0.1:8787 did not accept a connection within 300 ms
--- cycle 2 ---
watch cycle: 3 checked, 2 failing, 0 opened, 2 suppressed by cooldown, 0 resolved
--- incidents ---
[medium] open  appx: service AppXSvc should be running
      rule appx  seen 2 times
[medium] open  agent-port: 127.0.0.1:8787 should accept connections
      rule agent-port  seen 2 times
```

Test totals after this milestone: **64 tests, 0 failures** (53 engine unit, 3
rollback live, 2 watchdog live, 5 MCP protocol, 1 agent HTTP), clippy clean.

Still missing from feature B: process and HTTP-probe rule kinds, escalation
policy beyond cooldown, correlation into incidents from the event log, the
performance lab, and any notification transport - `ofg watch` is pull, nothing
pushes yet.

## Drivers and restore points (third milestone)

- `drivers` module: a backup is a versioned JSON document holding every driver
  service with its image path, start type, driver kind and delayed-start flag,
  plus machine name and capture time. Save, load (schema-checked) and compare
  against the live machine. Still no binary backup and no install/rollback: the
  start type is what the time machine restores, the `.sys` file stays the
  operator's decision.
- `restore_points` module: capability (elevation plus System Restore policy),
  listing through `Get-ComputerRestorePoint`, and creation through
  `Checkpoint-Computer` behind an explicit `--apply`. Powershell always runs
  with `-NoProfile -NonInteractive`, so no window and no profile side effects.
- CLI: `ofg drivers backup|list|compare` and `ofg restore-points [--create X --apply]`.

Verified on the live machine:

```
driver backup: 488 drivers -> F:\backup\windowsapps\installed\ofg-evidence\drivers.json
  warning: 59 service entries had no readable Start value and were skipped
file size: 135280 bytes
  NVHDA               manual  kernel-driver  \SystemRoot\system32\drivers\nvhda64v.sys
  nvvad_WaveExtensible manual kernel-driver  \SystemRoot\system32\drivers\nvvad64v.sys
compare against the backup -> no drift

restore points: 2 (elevated true, system restore enabled true)
  note: automatic restore points are off (RPSessionInterval = 0); manual points still work
  #577  pcx before fixes 2026-12-14
  #576  Manual Restore Point 2026-12-14 01:41
create dry run: would create a restore point, allowed on this machine, needs --apply
```

**Not verified:** actually creating a restore point. The dry run proves the
capability check and the policy read; `Checkpoint-Computer` itself was not run,
because it changes the machine and that is the owner's call. PROGRESS will say
so until it runs once on purpose.

**Still missing:** driver binary backup and install/rollback, problem-device
inventory, and a notification transport for incidents (`ofg watch` is pull; the
incidents are stored and audited, but nothing pushes them anywhere yet).

Test totals after this milestone: **69 tests, 0 failures** (58 engine unit, 3
rollback live, 2 watchdog live, 5 MCP protocol, 1 agent HTTP), clippy clean.

## Incident notifications (fourth milestone)

- `notify` module: two channels, a JSON-lines file and an HTTP(S) webhook posted
  through `Invoke-WebRequest` (headless, `-NoProfile -NonInteractive`). A
  delivery is called `sent` only on confirmation: the file append succeeded, or
  the webhook answered 2xx. Nothing configured is reported as a failure, not as
  a silent success.
- `ofg watch` now delivers one event per incident it announces; `ofg notify`
  shows the configured channels and `--send` posts a test event (exit 3 on a
  failed delivery).
- Proven end to end with a listening server in the test: the webhook channel
  really posts `POST /hook` with our JSON body and needs a 200 answer.
- Proven live on the machine, file channel:

```
notify file: F:\...\ofg-evidence\incidents.jsonl
notify send -> sent file: appended one line
watch -> 3 checked, 2 failing, 2 opened ... notify sent (twice)
file: 3 lines
{"kind":"test","rule_id":"test",...}
{"kind":"incident","rule_id":"appx","severity":"medium",...}
{"kind":"incident","rule_id":"agent-port",...}
```

Test totals: **73 tests, 0 failures** (62 engine unit, 3 rollback live, 2 watchdog
live, 5 MCP protocol, 1 agent HTTP).

**Not built yet:** driver install/restore with an automatic restore point before
the change. `restore_points::create` exists and its capability dry run is
verified, but no driver mutation path runs it automatically, and no driver change
was executed on the owner's machine. That is the next milestone, and the plan is
preview -> restore point -> approve -> apply start type -> verify -> audit -> undo.

## Driver start-type restore (fifth milestone)

`driver_ops` implements the approved mutation path for driver and service start
types: build a plan from a backup versus the live machine, gate every step
through the safety contract, refuse protected names before anything happens,
require the plan token, create a System Restore point, take a snapshot, apply,
verify each start type, audit, and undo in reverse on any failure.

Live preview on the machine, from a crafted backup (the machine was not changed):

```
driver restore plan drivers-1797212211-68e9ce8d: 2 step(s), 1 refused
approval token: 68e9ce8d32145f0edc51db1ca732c850
  allow   Spooler   manual -> disabled
  refuse  bfe       auto -> disabled  (bfe is on the protected list: changing it
            can lock the operator out or stop the machine)
applying creates a System Restore point first
```

**Not verified:** the apply path end to end. No driver start type was changed on
the owner's machine; doing that needs the owner's explicit go-ahead. What is
proven is the gate, the plan, the refusal, the token requirement (a wrong token
returns `approval_required`), and that a dry run touches nothing. The apply path
is covered by the same engine primitives the rollback tests exercise on the
registry, but it has not run against a real driver.

Test totals: **76 tests, 0 failures** (65 engine unit, 3 rollback live, 2 watchdog
live, 5 MCP protocol, 1 agent HTTP), clippy clean.

## Safe disk cleanup (sixth milestone)

`cleanup` scans a fixed allowlist of regenerable locations only: user temp,
crash dumps, thumbnail cache, Windows temp and the update download cache. There
is no way to point it at anything else: `scan_allowlist` takes an explicit list
and the CLI never passes a user path. Files newer than `min_age_hours` (default
1) are skipped so an in-flight download is not pulled out from under its owner.
Deleting requires a token computed from the exact candidate list; a wrong token
returns `approval_required` and deletes nothing.

A real safety bug was found and fixed during this milestone: the first version
produced one candidate per folder and would have deleted fresh files inside it.
Candidates are now per file, and the test that caught it is still in the suite.

Live scan on the machine:

```
cleanup scan: 38 location(s), 32154928 bytes in 38 file(s) are regenerable
  free now: 1761.59 GB of 1861.57 GB
  update-download-cache  12.96 MB  risk medium
  windows-temp            3.22 MB  risk medium
  thumbnail-cache         1.00 MB  risk low
```

Proven on a real sandbox folder the tests create: two old files are counted
(6144 bytes), a fresh file is skipped with a note, a wrong token deletes
nothing, and the approved token deletes exactly the two files and reports the
bytes. Nothing on the owner's machine was deleted.

Test totals: **79 tests, 0 failures** (68 engine unit, 3 rollback live, 2 watchdog
live, 5 MCP protocol, 1 agent HTTP), clippy clean.

**Not built:** automation rules (triggers, conditions, cooldowns, simulation,
quiet hours). That is the next milestone.
## Automation rules (seventh milestone)

`automation` adds rules as data: an `every-hours` trigger, conditions (`on-ac`,
`battery-at-least <percent>`, own `outside-quiet-hours` window), and an action
that is deliberately non-destructive: take a snapshot, or send a notification.
Cleanup is not an action, so no automation can delete anything on its own.

- `simulate` is pure: it answers what a rule would do now and why, with no side
effects, and it is covered by tests for fresh rules, cooldown, global quiet
hours, AC and battery conditions, a wrapped-midnight window, and a disabled rule.
- `run_due` executes only due rules, records `last_run` in migration 0004, and
  writes an audit entry per run with the reasons that allowed it.
- Battery and wall power come from `GetSystemPowerStatus` through hand-declared
  FFI, so no window and no extra dependency.

Live run on the machine:

```
list: nightly-snapshot every 6h when on wall power; heartbeat every 1h when battery >= 20%
simulate: nightly-snapshot WOULD RUN (on wall power); heartbeat skipped (no battery)
run 1: 2 checked, 1 ran -> snapshot 1; heartbeat skipped (no battery)
run 2: 0 ran -> cooldown: 360 more minute(s); heartbeat skipped (no battery)
audit: chain ok, 2 entries (automation.run, snapshot.create)
quiet-hours check: with [22,7] configured at 03:00 both rules reported
  "quiet hours: local hour 03:00 is inside 22:00-07:00"
```

The snapshot in that run held 0 items because the test config turns every
capture source off on purpose; it proves the action ran and the audit trail,
not the capture (which the earlier milestones prove with 1733 items).

Test totals: **86 tests, 0 failures** (75 engine unit, 3 rollback live, 2 watchdog
live, 5 MCP protocol, 1 agent). Clippy clean.

**Not built:** watchdog-driven triggers (only the schedule trigger), `idle for N
minutes` conditions, and a scheduled runner outside the CLI (`ofg automations
run` is still manual or driven by an external scheduler).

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
