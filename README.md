<div align="center">

# OpsForge Fleet Guardian

### AI-powered Windows fleet operations, system-state time machine, and self-healing automation

**Git for your entire Windows machine — drift detection, safe healing, approval-gated AI/MCP operations, one beautiful dashboard.**

[![Status](https://img.shields.io/badge/status-foundation%20%2B%20full%20spec-orange?style=for-the-badge)](#status)
[![License](https://img.shields.io/badge/license-MIT-blue?style=for-the-badge)](LICENSE)

</div>

## Status
Foundation repository: complete product specification, architecture plan, progress tracker, handoff for the implementing agent, static demo site (`index.html`, GitHub Pages ready), and Rust project skeleton. Implementation follows [DEMANDS.md](DEMANDS.md) exactly; see [PROGRESS.md](PROGRESS.md) for honest achieved/remaining status and [HANDOFF.md](HANDOFF.md) for continuation instructions.

## Why
Windows power users and SysAdmin/DevOps engineers lose hours to silent drift: updates, drivers, services, tasks, and settings change, breakage appears days later, and nobody can prove what changed. OpsForge versions machine state like git, diffs it, heals safely with approval and rollback, unifies updates/drivers/monitoring/remote fleet control, and exposes it all to AI agents through MCP — daily usefulness plus employer-grade proof of systems engineering.

## Core pillars
- **State time machine:** versioned snapshots, diffs, timeline, rollback.
- **Self-healing:** health scoring, watchdogs, event intelligence, performance lab.
- **Updates & drivers:** unified engine, never reboot without approval.
- **Fleet & remote ops:** secure LAN/Tailscale control, audit, mobile companion.
- **AI/MCP:** permission-tiered tools, verified runbooks, evidence-grounded answers.
- **Safety contract:** preview, approval, snapshot, execute, verify, audit, undo.

## Quick start (foundation)
```powershell
cargo run -- --help
```
Open `index.html` for the static demo site.

## License
MIT. 100% original, free, every feature unlocked.
