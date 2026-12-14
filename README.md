# OpsForge Fleet Guardian

A Windows fleet operations platform with a state time machine: snapshot what the
machine really is, diff two points in time, and roll back a change you did not
want - with a dry run, an approval token, verification, an audit trail and undo.

Written in Rust. No telemetry, no account, no cloud dependency.

> **Status: early, honest.** The engine, CLI, MCP server and read-only agent are
> built and tested on Windows 11 (59 tests green, clippy clean). Fleet, updates,
> watchdogs, the dashboard and the installer are **not** built yet. See
> [PROGRESS.md](PROGRESS.md) for the exact per-section coverage.

## The problem it solves

Windows changes under you: a driver update flips a service to disabled, an
installer rewrites PATH, a cleaner deletes an autostart entry, and a week later
something stops working with no obvious cause. OpsForge keeps versioned snapshots
of the machine's own configuration - services, drivers, environment, autostart,
watched registry keys - so you can see what changed, what it means, and put it
back.

## Safety model (in code, not in docs)

Every mutation goes through one gate, and the gate is not configurable by a
client:

1. **Refused outright**: reboot, shutdown, sign-out, power state.
2. **Refused by name**: protected services (RPC, DCOM, Event Log, Defender, the
   security stack), protected processes, and security-posture registry keys.
3. **Preview -> approval token -> pre-snapshot -> execute -> verify -> audit**.
   The token is the hash of the exact plan, so an approval can only mean the
   preview that was shown.
4. **Automatic undo**: if verification fails after a change, everything applied
   is put back in reverse order and the call fails with `verify_failed`.
5. **Stale plans are refused**: if the machine drifted since the preview, nothing
   is touched.

## Architecture

```
            +------------------+        +-------------------+
            |  ofg (CLI)       |        |  ofg-mcp          |
            |  snapshots, diff |        |  8 tools, tiered  |
            +--------+---------+        +---------+---------+
                     |                          |
                     v                          v
            +--------------------------------------------+
            |            opsforge-engine                  |
            |  capture | store (SQLite) | diff | health   |
            |  rollback | safety contract | audit chain   |
            +---------------------+----------------------+
                                  |
                        +---------+---------+
                        |  ofg-agent (HTTP) |  read-only companion
                        +-------------------+
```

No logic lives in a transport. The CLI, the MCP server and the agent are shells
over the same engine.

## Quick start

```powershell
cargo build --workspace

# what is on this machine right now (1733 items on a real Windows 11 box)
cargo run -p opsforge-cli -- snapshot --label "before the driver update"

# what changed between two snapshots, with severity and likely cause
cargo run -p opsforge-cli -- diff 1 2

# build a rollback plan and read its approval token
cargo run -p opsforge-cli -- plan --to 1 --from 2

# look before you leap: nothing is changed by a dry run
cargo run -p opsforge-cli -- rollback --plan <plan-id> --dry-run

# execute, verify and audit (the token is the one the preview printed)
cargo run -p opsforge-cli -- rollback --plan <plan-id> --approve <token>

# read-only health score with evidence for every deduction
cargo run -p opsforge-cli -- health

# is the audit chain still intact?
cargo run -p opsforge-cli -- audit --verify
```

State lives in `%LOCALAPPDATA%\\OpsForge\\fleet.db`; watch configuration in
`%LOCALAPPDATA%\\OpsForge\\config.json`. `OFG_DB` and `OFG_DATA_DIR` override both.

Exit codes: `0` ok, `2` approval required, `3` verification failed, `4` refused
by the safety contract, `5` stale plan, `1` anything else.

## MCP server

```powershell
cargo run -p opsforge-mcp                 # read-only tier
cargo run -p opsforge-mcp -- --tier operator
```

Tools: `state.snapshot`, `state.list`, `state.diff`, `state.plan_rollback`,
`state.rollback`, `health.score`, `audit.list`, `audit.verify`. The read-only
tier refuses `state.rollback` with `-32004`; the operator tier still requires the
plan's approval token.

## Agent (read-only HTTP companion)

```powershell
cargo run -p opsforge-agent -- --addr 127.0.0.1:8787
```

`/api/v1/health`, `/api/v1/snapshots`, `/api/v1/snapshots/<id>`,
`/api/v1/diff?from=&to=`, `/api/v1/audit`, `/api/v1/audit/verify`.

## Verified

- 59 tests green (`cargo test --workspace`): 50 engine unit tests, 3 integration
  tests that change the real registry, 5 MCP protocol tests over stdio, 1 agent
  HTTP test.
- `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- Real capture on Windows 11: 1733 items, health 85/100 with an explained
  deduction, audit chain verified, rollback verified end to end.

## Roadmap

1. Driver backup/restore and VSS restore points (next).
2. Watchdogs, incidents and event intelligence.
3. Unified updates/drivers pipeline with the never-reboot rule.
4. Fleet pairing over LAN/Tailscale, remote ops with the same approval gate.
5. Runbooks and grounded natural-language operations.
6. Automation rules and safe disk cleanup.
7. Native dashboard and tray, backed only by real engine APIs.
8. Installer, portable build, PowerShell module, GitHub Pages demo.

## License

MIT. See [LICENSE](LICENSE).
