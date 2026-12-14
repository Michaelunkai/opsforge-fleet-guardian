//! The agent's read-only HTTP API, exercised over a real socket.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};

fn start_agent(db: &std::path::Path) -> (std::process::Child, String) {
    let data_dir = db.parent().expect("db has a parent").to_path_buf();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ofg-agent"))
        .env("OFG_DATA_DIR", &data_dir)
        .env("OFG_DB", db)
        .arg("--addr")
        .arg("127.0.0.1:0")
        .arg("--db")
        .arg(db)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ofg-agent");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read banner");
    let addr = line
        .split("http://")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_default()
        .to_string();
    assert!(!addr.is_empty(), "banner was {line:?}");
    (child, addr)
}

fn get(addr: &str, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    write!(stream, "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();
    (status, body)
}

#[test]
fn serves_meta_and_health_and_refuses_unknown_routes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut child, addr) = start_agent(&dir.path().join("fleet.db"));

    let (status, body) = get(&addr, "/api/v1/meta");
    assert_eq!(status, 200);
    assert!(body.contains("read-only"), "{body}");
    assert!(body.contains("opsforge-fleet-guardian"), "{body}");

    let (status, body) = get(&addr, "/api/v1/snapshots");
    assert_eq!(status, 200);
    assert_eq!(body.trim(), "[]");

    let (status, body) = get(&addr, "/api/v1/audit/verify");
    assert_eq!(status, 200);
    assert!(body.contains("\"ok\": true"), "{body}");

    let (status, body) = get(&addr, "/api/v1/diff");
    assert_eq!(status, 400);
    assert!(body.contains("from"), "{body}");

    let (status, _body) = get(&addr, "/api/v1/nope");
    assert_eq!(status, 404);

    let (status, body) = get(&addr, "/");
    assert_eq!(status, 200);
    assert!(body.contains("OpsForge Fleet Guardian"), "{body}");

    let _ = child.kill();
    let _ = child.wait();
}
