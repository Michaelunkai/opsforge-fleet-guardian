//! Small time helpers. Every timestamp the engine stores is Unix seconds
//! (UTC); the presentation layer renders it in the operator's local zone.

use chrono::{DateTime, Local, SecondsFormat, TimeZone, Utc};

pub fn now_unix() -> i64 {
    Utc::now().timestamp()
}

/// `2026-12-14T01:22:03Z`
pub fn iso_utc(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|d| d.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_else(|| format!("unix:{ts}"))
}

/// `2026-12-14 03:22` in the machine's local zone.
pub fn local_human(ts: i64) -> String {
    Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| format!("unix:{ts}"))
}

pub fn human_age(ts: i64, now: i64) -> String {
    let secs = now.saturating_sub(ts).max(0);
    if secs < 90 {
        return format!("{secs}s ago");
    }
    let mins = secs / 60;
    if mins < 90 {
        return format!("{mins}m ago");
    }
    let hours = mins / 60;
    if hours < 36 {
        return format!("{hours}h ago");
    }
    format!("{}d ago", hours / 24)
}

/// Local hour of day (0-23) for a Unix timestamp.
pub fn local_hour(ts: i64) -> u8 {
    Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| chrono::Timelike::hour(&d) as u8)
        .unwrap_or(0)
}

pub fn parse_iso_utc(s: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc).timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_roundtrip() {
        let ts = 1_797_000_000;
        let s = iso_utc(ts);
        assert!(s.ends_with('Z'), "{s}");
        assert_eq!(parse_iso_utc(&s), Some(ts));
    }

    #[test]
    fn ages_are_readable() {
        assert_eq!(human_age(100, 130), "30s ago");
        assert_eq!(human_age(0, 600), "10m ago");
        assert_eq!(human_age(0, 7200), "2h ago");
        assert_eq!(human_age(0, 3 * 86_400), "3d ago");
        // Clocks that jumped backwards must not render a negative age.
        assert_eq!(human_age(200, 100), "0s ago");
    }
}
