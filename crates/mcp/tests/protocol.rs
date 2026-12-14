//! A real MCP client over stdio: spawn the server, speak JSON-RPC, prove the
//! tools answer, prove the read-only tier refuses the mutation tool.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

struct Client {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl Client {
    fn start(db: &std::path::Path, tier: &str) -> Self {
        let data_dir = db.parent().expect("db has a parent").to_path_buf();
        let mut child = Command::new(env!("CARGO_BIN_EXE_ofg-mcp"))
            // Test isolation: the child must not inherit the developer's own
            // watch configuration or state store.
            .env("OFG_DATA_DIR", &data_dir)
            .env("OFG_DB", db)
            .arg("--db")
            .arg(db)
            .arg("--tier")
            .arg(tier)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ofg-mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self { child, stdin, stdout }
    }

    fn request(&mut self, id: u32, method: &str, params: Value) -> Value {
        let line = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin, "{line}").expect("write request");
        self.stdin.flush().expect("flush");
        let mut reply = String::new();
        self.stdout.read_line(&mut reply).expect("read reply");
        serde_json::from_str(&reply).expect("parse reply")
    }

    fn initialize(&mut self) {
        let reply = self.request(1, "initialize", json!({}));
        assert_eq!(
            reply["result"]["protocolVersion"],
            json!("2024-11-05"),
            "{reply}"
        );
        assert_eq!(reply["result"]["serverInfo"]["name"], json!("opsforge-fleet-guardian"));
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn initialize_and_list_tools() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut client = Client::start(&dir.path().join("fleet.db"), "read-only");
    client.initialize();

    let reply = client.request(2, "tools/list", json!({}));
    let tools = reply["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(tools.len(), 8, "{names:?}");
    for expected in [
        "state.snapshot",
        "state.list",
        "state.diff",
        "state.plan_rollback",
        "state.rollback",
        "health.score",
        "audit.list",
        "audit.verify",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
    // Every tool must describe its input, or a client cannot call it safely.
    for tool in tools {
        assert!(tool["inputSchema"].is_object(), "{tool}");
        assert!(!tool["description"].as_str().unwrap_or_default().is_empty());
    }
}

#[cfg(windows)]
#[test]
fn a_snapshot_tool_call_really_captures_the_machine() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut client = Client::start(&dir.path().join("fleet.db"), "read-only");
    client.initialize();

    let reply = client.request(
        3,
        "tools/call",
        json!({"name": "state.snapshot", "arguments": {"label": "from mcp test"}}),
    );
    assert_eq!(reply["result"]["isError"], json!(false), "{reply}");
    let text = reply["result"]["content"][0]["text"].as_str().expect("text");
    let summary: Value = serde_json::from_str(text).expect("summary json");
    assert!(summary["item_count"].as_u64().unwrap_or(0) > 100, "{summary}");

    let reply = client.request(4, "tools/call", json!({"name": "state.list", "arguments": {"limit": 5}}));
    let text = reply["result"]["content"][0]["text"].as_str().expect("text");
    assert!(text.contains("from mcp test"), "{text}");

    let reply = client.request(5, "tools/call", json!({"name": "audit.verify", "arguments": {}}));
    let text = reply["result"]["content"][0]["text"].as_str().expect("text");
    assert!(text.contains("\"ok\": true"), "{text}");
}

#[test]
fn the_read_only_tier_refuses_the_mutation_tool() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut client = Client::start(&dir.path().join("fleet.db"), "read-only");
    client.initialize();
    let reply = client.request(
        6,
        "tools/call",
        json!({"name": "state.rollback", "arguments": {"plan": "plan-x", "approve": "token"}}),
    );
    assert_eq!(reply["error"]["code"], json!(-32004), "{reply}");
    assert!(reply["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .contains("read-only"));
}

#[test]
fn engine_failures_keep_their_error_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut client = Client::start(&dir.path().join("fleet.db"), "read-only");
    client.initialize();
    let reply = client.request(
        7,
        "tools/call",
        json!({"name": "state.diff", "arguments": {"from": 1, "to": 2}}),
    );
    let message = reply["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("not_found"), "{message}");
}

#[test]
fn unknown_methods_and_tools_are_reported_not_ignored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut client = Client::start(&dir.path().join("fleet.db"), "read-only");
    client.initialize();
    let reply = client.request(8, "does/not/exist", json!({}));
    assert_eq!(reply["error"]["code"], json!(-32601));
    let reply = client.request(9, "tools/call", json!({"name": "nope", "arguments": {}}));
    assert_eq!(reply["error"]["code"], json!(-32602));
}
