//! `ofg-mcp` - a Model Context Protocol server over the engine.
//!
//! JSON-RPC 2.0 on stdin/stdout, one message per line. Read-only by default:
//! a mutation tool refuses unless the server was started with
//! `--tier operator` *and* the call carries the approval token of the plan it
//! executes. The tier is a startup decision, not something a model can talk
//! its way past.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use opsforge_engine::capture;
use opsforge_engine::config::{default_db_path, WatchConfig};
use opsforge_engine::diff;
use opsforge_engine::error::OfgError;
use opsforge_engine::health;
use opsforge_engine::rollback;
use opsforge_engine::safety::SafetyContract;
use opsforge_engine::store::Store;
use serde_json::{json, Value};

const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tier {
    ReadOnly,
    Operator,
}

struct Server {
    tier: Tier,
    db: Option<PathBuf>,
}

fn main() {
    let mut tier = Tier::ReadOnly;
    let mut db = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--tier" => {
                if let Some(value) = args.next() {
                    tier = if value == "operator" {
                        Tier::Operator
                    } else {
                        Tier::ReadOnly
                    };
                }
            }
            "--db" => db = args.next().map(PathBuf::from),
            "--version" => {
                println!("ofg-mcp {}", opsforge_engine::VERSION);
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(64);
            }
        }
    }

    let server = Server { tier, db };
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(e) => {
                eprintln!("stdin error: {e}");
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(e) => {
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {"code": -32700, "message": format!("parse error: {e}")}
                });
                let _ = writeln!(stdout, "{response}");
                let _ = stdout.flush();
                continue;
            }
        };
        let id = request.get("id").cloned();
        let method = request.get("method").and_then(|m| m.as_str()).unwrap_or_default();

        // Notifications take no reply.
        if id.is_none() {
            continue;
        }

        let response = match method {
            "initialize" => Ok(json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "opsforge-fleet-guardian",
                    "version": opsforge_engine::VERSION,
                }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tools() })),
            "tools/call" => {
                let params = request.get("params").cloned().unwrap_or(json!({}));
                let name = params.get("name").and_then(|n| n.as_str()).unwrap_or_default();
                let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
                server.call(name, &arguments)
            }
            other => Err((-32601, format!("unknown method: {other}"))),
        };

        let payload = match response {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": code, "message": message}
            }),
        };
        if writeln!(stdout, "{payload}").is_err() {
            break;
        }
        let _ = stdout.flush();
    }
}

fn tools() -> Value {
    json!([
        {
            "name": "state.snapshot",
            "description": "Capture the machine's current state (services, drivers, environment, autostart, watched registry keys) into a new snapshot with a rollback point.",
            "inputSchema": {"type": "object", "properties": {"label": {"type": "string"}}, "additionalProperties": false}
        },
        {
            "name": "state.list",
            "description": "List snapshots, newest first.",
            "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 100}}, "additionalProperties": false}
        },
        {
            "name": "state.diff",
            "description": "Compare two snapshots: changes with severity, risk, rollbackability and likely causes.",
            "inputSchema": {"type": "object", "properties": {"from": {"type": "integer"}, "to": {"type": "integer"}}, "required": ["from", "to"], "additionalProperties": false}
        },
        {
            "name": "state.plan_rollback",
            "description": "Build a rollback plan back to a snapshot and return its approval token. Changes nothing on the machine.",
            "inputSchema": {"type": "object", "properties": {"to": {"type": "integer"}, "from": {"type": "integer"}}, "required": ["to"], "additionalProperties": false}
        },
        {
            "name": "state.rollback",
            "description": "Execute a stored rollback plan. Requires operator tier and the exact approval token from state.plan_rollback.",
            "inputSchema": {"type": "object", "properties": {"plan": {"type": "string"}, "approve": {"type": "string"}}, "required": ["plan", "approve"], "additionalProperties": false}
        },
        {
            "name": "health.score",
            "description": "Explainable 0-100 health score with deductions, evidence and next steps.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        },
        {
            "name": "audit.list",
            "description": "Newest audit entries (append-only hash chain).",
            "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 500}}, "additionalProperties": false}
        },
        {
            "name": "audit.verify",
            "description": "Recompute the audit hash chain and report the first broken entry, if any.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }
    ])
}

impl Server {
    fn open(&self) -> Result<Store, OfgError> {
        Store::open(&self.db.clone().unwrap_or_else(default_db_path))
    }

    fn call(&self, name: &str, args: &Value) -> Result<Value, (i32, String)> {
        match name {
            "state.snapshot" => {
                let mut store = self.open().map_err(internal)?;
                let cfg = WatchConfig::load_or_default();
                let label = args
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("mcp snapshot")
                    .to_string();
                let snapshot = capture::take_snapshot(&mut store, &cfg, &label, "mcp")
                    .map_err(engine_error)?;
                ok_json(&snapshot.summary())
            }
            "state.list" => {
                let store = self.open().map_err(internal)?;
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
                let list = store.list_snapshots(limit).map_err(engine_error)?;
                ok_json(&list)
            }
            "state.diff" => {
                let store = self.open().map_err(internal)?;
                let from = int_arg(args, "from")?;
                let to = int_arg(args, "to")?;
                let contract = SafetyContract::with_defaults();
                let older = store.load_snapshot(from).map_err(engine_error)?;
                let newer = store.load_snapshot(to).map_err(engine_error)?;
                ok_json(&diff::diff(&older, &newer, &contract))
            }
            "state.plan_rollback" => {
                let mut store = self.open().map_err(internal)?;
                let to = int_arg(args, "to")?;
                let from = args.get("from").and_then(|v| v.as_i64());
                let contract = SafetyContract::with_defaults();
                let plan = rollback::build_plan(&mut store, &contract, to, from).map_err(engine_error)?;
                ok_json(&plan)
            }
            "state.rollback" => {
                if self.tier != Tier::Operator {
                    return Err((
                        -32004,
                        "permission denied: this server runs read-only; start it with --tier operator and pass the plan token".to_string(),
                    ));
                }
                let mut store = self.open().map_err(internal)?;
                let plan_id = args
                    .get("plan")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "missing plan id".to_string()))?;
                let approve = args.get("approve").and_then(|v| v.as_str());
                let stored = store.load_plan(plan_id).map_err(engine_error)?;
                let cfg = WatchConfig::load_or_default();
                let contract = SafetyContract::with_defaults();
                let outcome = rollback::execute(&mut store, &contract, &cfg, &stored, approve, false)
                    .map_err(engine_error)?;
                ok_json(&outcome)
            }
            "health.score" => {
                let store = self.open().map_err(internal)?;
                ok_json(&health::health(&store).map_err(engine_error)?)
            }
            "audit.list" => {
                let store = self.open().map_err(internal)?;
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
                ok_json(&store.audit_entries(limit).map_err(engine_error)?)
            }
            "audit.verify" => {
                let store = self.open().map_err(internal)?;
                ok_json(&store.verify_audit().map_err(engine_error)?)
            }
            other => Err((-32602, format!("unknown tool: {other}"))),
        }
    }
}

fn ok_json<T: serde::Serialize>(value: &T) -> Result<Value, (i32, String)> {
    let text = serde_json::to_string_pretty(value).map_err(|e| (-32603, e.to_string()))?;
    Ok(json!({ "content": [{"type": "text", "text": text}], "isError": false }))
}

fn int_arg(args: &Value, name: &str) -> Result<i64, (i32, String)> {
    args.get(name)
        .and_then(|v| v.as_i64())
        .ok_or((-32602, format!("missing integer argument {name}")))
}

fn internal(error: OfgError) -> (i32, String) {
    (-32603, error.to_string())
}

/// Engine failures keep their code in the message so a client can branch on it.
fn engine_error(error: OfgError) -> (i32, String) {
    let report = error.report();
    (
        -32000,
        format!("[{}] {}: {} ({})", report.code, report.what, report.why, report.next_step),
    )
}
