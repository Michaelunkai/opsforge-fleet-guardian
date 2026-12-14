//! Incident notifications.
//!
//! Two channels, both real deliveries that are checked rather than assumed:
//!
//! * a file channel that appends one JSON line per event, and
//! * a webhook channel that posts the same event and must answer 2xx.
//!
//! The webhook goes through `powershell.exe -NoProfile -NonInteractive` calling
//! `Invoke-WebRequest`, so https works without adding a TLS stack to the engine
//! and no window can appear. A channel that fails is reported as failed with
//! the reason; a delivery is only called sent when the channel confirms it.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::timefmt;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifierConfig {
    /// Append every event as one JSON line here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    /// POST every event here and require a 2xx answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
}

impl NotifierConfig {
    pub fn is_empty(&self) -> bool {
        self.file.is_none() && self.webhook_url.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    pub at: i64,
    pub kind: String,
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    /// True when this is the first announcement of the incident.
    pub first: bool,
}

impl Notification {
    pub fn for_incident(rule_id: &str, severity: &str, title: &str, detail: &str, first: bool) -> Self {
        Self {
            at: timefmt::now_unix(),
            kind: "incident".to_string(),
            rule_id: rule_id.to_string(),
            severity: severity.to_string(),
            title: title.to_string(),
            detail: detail.to_string(),
            first,
        }
    }

    pub fn test() -> Self {
        Self {
            at: timefmt::now_unix(),
            kind: "test".to_string(),
            rule_id: "test".to_string(),
            severity: "info".to_string(),
            title: "OpsForge notification test".to_string(),
            detail: "if you can read this, the channel works".to_string(),
            first: true,
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    pub channel: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReport {
    pub deliveries: Vec<Delivery>,
}

impl DeliveryReport {
    pub fn all_ok(&self) -> bool {
        !self.deliveries.is_empty() && self.deliveries.iter().all(|d| d.ok)
    }

    pub fn failed(&self) -> impl Iterator<Item = &Delivery> {
        self.deliveries.iter().filter(|d| !d.ok)
    }
}

fn deliver_file(path: &Path, event: &Notification) -> Delivery {
    let result = (|| -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(file, "{}", event.to_json())?;
        file.flush()?;
        Ok(())
    })();
    match result {
        Ok(()) => Delivery {
            channel: "file".to_string(),
            ok: true,
            detail: format!("appended one line to {}", path.display()),
        },
        Err(e) => Delivery {
            channel: "file".to_string(),
            ok: false,
            detail: e.to_string(),
        },
    }
}

fn deliver_webhook(url: &str, event: &Notification) -> Delivery {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Delivery {
            channel: "webhook".to_string(),
            ok: false,
            detail: format!("webhook url must start with http:// or https://, got {url}"),
        };
    }
    // The body travels in a temp file: no quoting bugs with JSON in a command line.
    let temp = std::env::temp_dir().join(format!("ofg-notify-{}.json", event.at));
    if let Err(e) = std::fs::write(&temp, event.to_json()) {
        return Delivery {
            channel: "webhook".to_string(),
            ok: false,
            detail: format!("cannot stage the body: {e}"),
        };
    }
    let script = format!(
        "$ErrorActionPreference='Stop'; $body = Get-Content -Raw -LiteralPath '{}'; try {{ $r = Invoke-WebRequest -Uri '{}' -Method Post -ContentType 'application/json' -Body $body -UseBasicParsing -TimeoutSec 15; Write-Output ('status=' + [int]$r.StatusCode) }} catch {{ Write-Output ('failed=' + $_.Exception.Message); exit 1 }}",
        temp.display(),
        url
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .output();
    let _ = std::fs::remove_file(&temp);
    match output {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            Delivery {
                channel: "webhook".to_string(),
                ok: stdout.contains("status=2"),
                detail: stdout.trim().to_string(),
            }
        }
        Ok(output) => Delivery {
            channel: "webhook".to_string(),
            ok: false,
            detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        },
        Err(e) => Delivery {
            channel: "webhook".to_string(),
            ok: false,
            detail: e.to_string(),
        },
    }
}

/// Deliver one event to every configured channel.
pub fn publish(config: &NotifierConfig, event: &Notification) -> DeliveryReport {
    let mut report = DeliveryReport::default();
    if let Some(file) = &config.file {
        report.deliveries.push(deliver_file(file, event));
    }
    if let Some(url) = &config.webhook_url {
        report.deliveries.push(deliver_webhook(url, event));
    }
    if report.deliveries.is_empty() {
        report.deliveries.push(Delivery {
            channel: "none".to_string(),
            ok: false,
            detail: "no notification channel is configured".to_string(),
        });
    }
    report
}

/// Parse an `http://host:port/path` url into its connection parts.
#[cfg(test)]
fn split_http(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse::<u16>().ok()?),
        None => (authority.to_string(), 80),
    };
    Some((host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    #[test]
    fn the_file_channel_writes_a_line() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("notify.jsonl");
        let config = NotifierConfig {
            file: Some(path.clone()),
            webhook_url: None,
        };
        let report = publish(&config, &Notification::test());
        assert!(report.all_ok(), "{report:?}");
        let body = std::fs::read_to_string(&path).expect("read");
        assert_eq!(body.lines().count(), 1);
        let parsed: Notification = serde_json::from_str(body.lines().next().unwrap()).expect("json");
        assert_eq!(parsed.kind, "test");
    }

    #[test]
    fn no_channel_is_reported_as_a_failure_not_a_silent_success() {
        let report = publish(&NotifierConfig::default(), &Notification::test());
        assert!(!report.all_ok());
        assert!(report.deliveries[0].detail.contains("no notification channel"));
    }

    #[test]
    fn url_parsing_handles_the_forms_we_document() {
        assert_eq!(
            split_http("http://127.0.0.1:9/hook"),
            Some(("127.0.0.1".to_string(), 9, "/hook".to_string()))
        );
        assert_eq!(split_http("https://x/y"), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_webhook_channel_really_posts_to_a_listening_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let url = format!("http://127.0.0.1:{port}/hook");

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            reader.read_line(&mut request_line).expect("request line");
            let mut content_length = 0usize;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).expect("header") == 0 || header == "\r\n" {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = value.trim().parse::<usize>().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_length];
            use std::io::Read;
            reader.read_exact(&mut body).expect("body");
            let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            stream.write_all(response.as_bytes()).expect("respond");
            (request_line, String::from_utf8_lossy(&body).to_string())
        });

        let config = NotifierConfig {
            file: None,
            webhook_url: Some(url),
        };
        let report = publish(&config, &Notification::test());
        let (request_line, body) = server.join().expect("server thread");

        assert!(request_line.starts_with("POST /hook"), "{request_line}");
        let parsed: Notification = serde_json::from_str(&body).expect("posted body is our json");
        assert_eq!(parsed.kind, "test");
        assert!(report.all_ok(), "{report:?}");
        assert!(report.deliveries[0].detail.contains("status=200"));
    }
}
