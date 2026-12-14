//! `ofg-agent` - local read-only HTTP companion.
//!
//! Binds to loopback by default and exposes the engine as JSON. Nothing here
//! mutates the machine, so the web companion can ship before the mutation
//! paths are wired; the dashboard reads the same endpoints.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use opsforge_engine::config::default_db_path;
use opsforge_engine::diff;
use opsforge_engine::health;
use opsforge_engine::safety::SafetyContract;
use opsforge_engine::store::Store;
use serde_json::json;

fn main() {
    let mut addr = "127.0.0.1:8787".to_string();
    let mut db: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--addr" => addr = args.next().unwrap_or(addr),
            "--db" => db = args.next().map(PathBuf::from),
            "--version" => {
                println!("ofg-agent {}", opsforge_engine::VERSION);
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(64);
            }
        }
    }
    let db = Arc::new(db.unwrap_or_else(default_db_path));

    let store = match Store::open(&db) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("cannot open the state store: {e}");
            std::process::exit(1);
        }
    };
    drop(store);

    let listener = match TcpListener::bind(&addr) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    let bound = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| addr.clone());
    println!("ofg-agent listening on http://{bound} (read-only, db {})", db.display());

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let db = Arc::clone(&db);
                std::thread::spawn(move || {
                    if let Err(e) = handle(stream, &db) {
                        eprintln!("connection error: {e}");
                    }
                });
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
}

fn handle(mut stream: TcpStream, db: &Path) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    // Drain headers; the parser only needs the request line.
    let mut header = String::new();
    loop {
        header.clear();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" || header == "\n" {
            break;
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };

    if method != "GET" {
        return respond(&mut stream, 405, "text/plain; charset=utf-8", b"read-only: GET only");
    }

    let params = parse_query(query);
    match route(path, &params, db) {
        RouteResult::Json(value) => respond(
            &mut stream,
            200,
            "application/json; charset=utf-8",
            serde_json::to_string_pretty(&value).unwrap_or_default().as_bytes(),
        ),
        RouteResult::Html(html) => {
            respond(&mut stream, 200, "text/html; charset=utf-8", html.as_bytes())
        }
        RouteResult::Error(status, message) => {
            let value = json!({"error": message});
            respond(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                serde_json::to_string_pretty(&value).unwrap_or_default().as_bytes(),
            )
        }
    }
}

enum RouteResult {
    Json(serde_json::Value),
    Html(String),
    Error(u16, String),
}

fn route(path: &str, params: &BTreeMap<String, String>, db: &Path) -> RouteResult {
    let store = match Store::open(db) {
        Ok(store) => store,
        Err(e) => return RouteResult::Error(500, e.to_string()),
    };
    let limit = params
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(20)
        .min(500);

    match path {
        "/" => RouteResult::Html(index_page()),
        "/api/v1/meta" => RouteResult::Json(json!({
            "name": "opsforge-fleet-guardian",
            "version": opsforge_engine::VERSION,
            "mode": "read-only",
        })),
        "/api/v1/health" => match health::health(&store) {
            Ok(report) => RouteResult::Json(serde_json::to_value(report).unwrap_or_default()),
            Err(e) => RouteResult::Error(500, e.to_string()),
        },
        "/api/v1/snapshots" => match store.list_snapshots(limit) {
            Ok(list) => RouteResult::Json(serde_json::to_value(list).unwrap_or_default()),
            Err(e) => RouteResult::Error(500, e.to_string()),
        },
        "/api/v1/audit" => match store.audit_entries(limit) {
            Ok(list) => RouteResult::Json(serde_json::to_value(list).unwrap_or_default()),
            Err(e) => RouteResult::Error(500, e.to_string()),
        },
        "/api/v1/audit/verify" => match store.verify_audit() {
            Ok(result) => RouteResult::Json(serde_json::to_value(result).unwrap_or_default()),
            Err(e) => RouteResult::Error(500, e.to_string()),
        },
        "/api/v1/diff" => {
            let from = params.get("from").and_then(|v| v.parse::<i64>().ok());
            let to = params.get("to").and_then(|v| v.parse::<i64>().ok());
            match (from, to) {
                (Some(from), Some(to)) => {
                    let contract = SafetyContract::with_defaults();
                    match (store.load_snapshot(from), store.load_snapshot(to)) {
                        (Ok(older), Ok(newer)) => {
                            RouteResult::Json(serde_json::to_value(diff::diff(&older, &newer, &contract)).unwrap_or_default())
                        }
                        (Err(e), _) | (_, Err(e)) => RouteResult::Error(404, e.to_string()),
                    }
                }
                _ => RouteResult::Error(400, "diff needs ?from=<id>&to=<id>".to_string()),
            }
        }
        other if other.starts_with("/api/v1/snapshots/") => {
            let id = other.trim_start_matches("/api/v1/snapshots/").parse::<i64>();
            match id {
                Ok(id) => match store.load_snapshot(id) {
                    Ok(snapshot) => RouteResult::Json(serde_json::to_value(snapshot).unwrap_or_default()),
                    Err(e) => RouteResult::Error(404, e.to_string()),
                },
                Err(_) => RouteResult::Error(400, "snapshot id must be a number".to_string()),
            }
        }
        _ => RouteResult::Error(404, format!("no route for {path}")),
    }
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(key.to_string(), value.to_string());
    }
    map
}

fn respond(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn index_page() -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>OpsForge Fleet Guardian - agent</title>
<style>
body{{font:15px/1.5 system-ui,Segoe UI,sans-serif;margin:2rem;background:#0d1117;color:#e6edf3}}
h1{{font-size:1.4rem;margin:0 0 .25rem}}code{{background:#161b22;padding:.15rem .35rem;border-radius:4px}}
a{{color:#58a6ff}} .muted{{color:#8b949e}}
</style></head><body>
<h1>OpsForge Fleet Guardian</h1>
<p class="muted">Local agent v{} - read-only JSON API. The dashboard binds to these endpoints.</p>
<ul>
<li><a href="/api/v1/health">/api/v1/health</a> explainable 0-100 score</li>
<li><a href="/api/v1/snapshots">/api/v1/snapshots</a> snapshot list</li>
<li><code>/api/v1/snapshots/&lt;id&gt;</code> one snapshot with all items</li>
<li><code>/api/v1/diff?from=1&amp;to=2</code> grouped diff</li>
<li><a href="/api/v1/audit">/api/v1/audit</a> audit entries</li>
<li><a href="/api/v1/audit/verify">/api/v1/audit/verify</a> hash chain check</li>
</ul>
<p class="muted">Mutations are not exposed here on purpose: they run through the CLI and the MCP server, both gated by the safety contract.</p>
</body></html>"#,
        opsforge_engine::VERSION
    )
}
