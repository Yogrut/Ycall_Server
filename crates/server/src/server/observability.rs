//! Privacy-preserving server observability helpers.
//!
//! Session logs must never contain a full client address, a server address,
//! passwords or privilege codes. These helpers centralize address redaction,
//! control-close classification and the periodic stats line so the logging
//! call sites stay small and testable.
use std::error::Error as StdError;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Instant;

/// Keep only the network prefix of a client address; never the source port.
pub(super) fn redact_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => {
            let octets = v4.ip().octets();
            format!("{}.{}.*.*", octets[0], octets[1])
        }
        SocketAddr::V6(v6) => {
            let segments = v6.ip().segments();
            format!("[{:x}:{:x}::/32]", segments[0], segments[1])
        }
    }
}

/// Short, non-reversible display prefix for UIDs and ephemeral voice ids.
pub(super) fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

#[derive(Clone, Debug)]
pub(super) struct ConnectionInfo {
    pub conn_id: u64,
    pub peer: String,
    pub opened: Instant,
    /// The Auth request carried the optional S2 `reconnect: true` flag.
    pub reconnect: bool,
}

impl ConnectionInfo {
    pub(super) fn new(conn_id: u64, peer: SocketAddr, reconnect: bool) -> Self {
        Self {
            conn_id,
            peer: redact_addr(peer),
            opened: Instant::now(),
            reconnect,
        }
    }

    pub(super) fn anonymous() -> Self {
        Self {
            conn_id: 0,
            peer: "unknown".into(),
            opened: Instant::now(),
            reconnect: false,
        }
    }
}

/// A classified transport error. Only the `ErrorKind`/OS code is kept; raw
/// error strings (which may embed a URL or address) are never logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ErrorInfo {
    pub kind: String,
    pub os_error: Option<i32>,
}

impl ErrorInfo {
    fn from_io(error: &std::io::Error) -> Self {
        Self {
            kind: format!("{:?}", error.kind()),
            os_error: error.raw_os_error(),
        }
    }

    pub(super) fn from_error(error: &(dyn StdError + 'static)) -> Self {
        let mut source: Option<&(dyn StdError + 'static)> = Some(error);
        while let Some(current) = source {
            if let Some(io) = current.downcast_ref::<std::io::Error>() {
                return Self::from_io(io);
            }
            source = current.source();
        }
        Self {
            kind: "other".into(),
            os_error: None,
        }
    }

    pub(super) fn timeout() -> Self {
        Self {
            kind: "Timeout".into(),
            os_error: None,
        }
    }

    fn detail(&self) -> String {
        match self.os_error {
            Some(code) => format!("kind={} os_error={code}", self.kind),
            None => format!("kind={}", self.kind),
        }
    }
}

/// Why the control connection ended. `cause` is a stable log code; `detail`
/// carries optional close code / IO kind / replacement connection id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum CloseCause {
    PeerClose {
        code: Option<u16>,
    },
    IoError(ErrorInfo),
    ReadTimeout {
        timeout_ms: u64,
    },
    WriteError(ErrorInfo),
    /// Same-UID reconnect took over this session.
    Replaced {
        by_conn: u64,
    },
    ServerEnd,
    Shutdown,
}

impl CloseCause {
    pub(super) fn code(&self) -> &'static str {
        match self {
            Self::PeerClose { .. } => "peer_close",
            Self::IoError(_) => "io_error",
            Self::ReadTimeout { .. } => "read_timeout",
            Self::WriteError(_) => "write_error",
            Self::Replaced { .. } => "replaced",
            Self::ServerEnd => "server_end",
            Self::Shutdown => "shutdown",
        }
    }

    pub(super) fn detail(&self) -> String {
        match self {
            Self::PeerClose { code } => match code {
                Some(code) => format!("close_code={code}"),
                None => "close_code=none".into(),
            },
            Self::IoError(info) | Self::WriteError(info) => info.detail(),
            Self::ReadTimeout { timeout_ms } => format!("timeout_ms={timeout_ms}"),
            Self::Replaced { by_conn } => format!("by_conn={by_conn}"),
            Self::ServerEnd | Self::Shutdown => String::new(),
        }
    }
}

/// Typed snapshot of the native UDP counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct MediaCounters {
    pub queue_drops: u64,
    pub expired: u64,
    pub limited: u64,
    pub rejected: u64,
    pub oversized: u64,
    pub forwarded: u64,
    pub send_timeouts: u64,
    pub peer_errors: u64,
    pub roams: u64,
    pub codec_rejected: u64,
}

/// Point-in-time server counters used by the periodic INFO line.
#[derive(Clone, Debug, Default)]
pub(super) struct ServerStats {
    pub online: usize,
    pub voices: usize,
    pub media: MediaCounters,
    pub dropped_media: u64,
    pub auth_failures: u64,
    pub control_timeouts: u64,
    pub udp_idle_timeouts: u64,
    pub queue_samples: u64,
    pub queue_mean_us: Option<u64>,
    pub queue_max_us: Option<u64>,
}

fn append_counter(line: &mut String, name: &str, current: u64, previous: Option<u64>) {
    let delta = previous.map_or(0, |previous| current.saturating_sub(previous));
    let _ = write!(line, " {name}_delta={delta} {name}_total={current}");
}

/// One-line, grep-friendly `stats` report. Deltas are 0 for the baseline.
pub(super) fn stats_line(
    interval_ms: u64,
    current: &ServerStats,
    previous: Option<&ServerStats>,
) -> String {
    let mut line = format!(
        "server stats interval_ms={interval_ms} online={} voices={}",
        current.online, current.voices
    );
    let media = &current.media;
    let old = previous.map(|stats| &stats.media);
    append_counter(
        &mut line,
        "forwarded",
        media.forwarded,
        old.map(|media| media.forwarded),
    );
    append_counter(
        &mut line,
        "expired",
        media.expired,
        old.map(|media| media.expired),
    );
    append_counter(
        &mut line,
        "roams",
        media.roams,
        old.map(|media| media.roams),
    );
    append_counter(
        &mut line,
        "codec_rejected",
        media.codec_rejected,
        old.map(|media| media.codec_rejected),
    );
    append_counter(
        &mut line,
        "rejected",
        media.rejected,
        old.map(|media| media.rejected),
    );
    append_counter(
        &mut line,
        "limited",
        media.limited,
        old.map(|media| media.limited),
    );
    append_counter(
        &mut line,
        "oversized",
        media.oversized,
        old.map(|media| media.oversized),
    );
    append_counter(
        &mut line,
        "queue_drops",
        media.queue_drops,
        old.map(|media| media.queue_drops),
    );
    append_counter(
        &mut line,
        "send_timeouts",
        media.send_timeouts,
        old.map(|media| media.send_timeouts),
    );
    append_counter(
        &mut line,
        "peer_errors",
        media.peer_errors,
        old.map(|media| media.peer_errors),
    );
    append_counter(
        &mut line,
        "dropped_media",
        current.dropped_media,
        previous.map(|stats| stats.dropped_media),
    );
    append_counter(
        &mut line,
        "auth_failures",
        current.auth_failures,
        previous.map(|stats| stats.auth_failures),
    );
    append_counter(
        &mut line,
        "control_timeouts",
        current.control_timeouts,
        previous.map(|stats| stats.control_timeouts),
    );
    append_counter(
        &mut line,
        "udp_idle_timeouts",
        current.udp_idle_timeouts,
        previous.map(|stats| stats.udp_idle_timeouts),
    );
    append_counter(
        &mut line,
        "queue_samples",
        current.queue_samples,
        previous.map(|stats| stats.queue_samples),
    );
    let _ = write!(
        line,
        " queue_mean_us={} queue_max_us={}",
        current
            .queue_mean_us
            .map_or_else(|| "-".to_owned(), |value| value.to_string()),
        current
            .queue_max_us
            .map_or_else(|| "-".to_owned(), |value| value.to_string()),
    );
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn peer_addresses_are_redacted_to_prefix_without_port() {
        let v4: SocketAddr = "203.0.113.7:51234".parse().unwrap();
        assert_eq!(redact_addr(v4), "203.0.*.*");
        let v6: SocketAddr = "[2001:db8:1234:5678::1]:443".parse().unwrap();
        let redacted = redact_addr(v6);
        assert_eq!(redacted, "[2001:db8::/32]");
        assert!(!redacted.contains("1234"));
        assert!(!redacted.contains("443"));
        assert!(!redact_addr(v4).contains("51234"));
    }

    #[test]
    fn short_ids_keep_only_eight_characters() {
        assert_eq!(short_id("9f3a2c1d-extra"), "9f3a2c1d");
        assert_eq!(short_id("short"), "short");
    }

    #[test]
    fn error_info_extracts_io_kind_and_os_code_from_a_source_chain() {
        let io = std::io::Error::new(ErrorKind::ConnectionReset, "reset");
        let info = ErrorInfo::from_error(&io);
        assert_eq!(info.kind, "ConnectionReset");
        assert_eq!(info.os_error, None);

        #[derive(Debug)]
        struct Wrapper(std::io::Error);
        impl std::fmt::Display for Wrapper {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("wrapped")
            }
        }
        impl StdError for Wrapper {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                Some(&self.0)
            }
        }
        let wrapped = Wrapper(std::io::Error::from_raw_os_error(10054));
        let info = ErrorInfo::from_error(&wrapped);
        if cfg!(windows) {
            assert_eq!(info.os_error, Some(10054));
            assert_eq!(info.kind, "ConnectionReset");
        } else {
            assert_eq!(info.os_error, Some(10054));
        }
    }

    #[test]
    fn close_causes_have_stable_codes_and_privacy_safe_details() {
        assert_eq!(CloseCause::ServerEnd.code(), "server_end");
        assert_eq!(CloseCause::Shutdown.code(), "shutdown");
        assert_eq!(
            CloseCause::PeerClose { code: Some(1000) }.detail(),
            "close_code=1000"
        );
        assert_eq!(
            CloseCause::ReadTimeout { timeout_ms: 30000 }.detail(),
            "timeout_ms=30000"
        );
        assert_eq!(CloseCause::Replaced { by_conn: 42 }.detail(), "by_conn=42");
        let info = ErrorInfo::from_error(&std::io::Error::new(
            ErrorKind::ConnectionReset,
            "a raw address 203.0.113.7 must not leak",
        ));
        let detail = CloseCause::IoError(info).detail();
        assert!(detail.contains("kind=ConnectionReset"));
        assert!(!detail.contains("203.0.113.7"));
    }

    #[test]
    fn stats_line_reports_required_counters_and_period_deltas() {
        let baseline = ServerStats {
            online: 2,
            voices: 1,
            media: MediaCounters {
                forwarded: 100,
                expired: 3,
                roams: 1,
                codec_rejected: 2,
                rejected: 4,
                ..MediaCounters::default()
            },
            control_timeouts: 0,
            udp_idle_timeouts: 0,
            ..ServerStats::default()
        };
        let current = ServerStats {
            online: 3,
            voices: 2,
            media: MediaCounters {
                forwarded: 160,
                expired: 5,
                roams: 2,
                codec_rejected: 2,
                rejected: 7,
                ..MediaCounters::default()
            },
            control_timeouts: 1,
            udp_idle_timeouts: 2,
            ..ServerStats::default()
        };
        let baseline_line = stats_line(30_000, &baseline, None);
        assert!(baseline_line.starts_with("server stats interval_ms=30000 online=2 voices=1 "));
        assert!(baseline_line.contains("forwarded_delta=0 forwarded_total=100"));
        assert!(baseline_line.contains("expired_total=3"));
        assert!(baseline_line.contains("roams_total=1"));
        assert!(baseline_line.contains("codec_rejected_total=2"));
        let line = stats_line(30_000, &current, Some(&baseline));
        assert!(line.contains("online=3 voices=2"));
        assert!(line.contains("forwarded_delta=60 forwarded_total=160"));
        assert!(line.contains("expired_delta=2 expired_total=5"));
        assert!(line.contains("roams_delta=1 roams_total=2"));
        assert!(line.contains("codec_rejected_delta=0 codec_rejected_total=2"));
        assert!(line.contains("control_timeouts_delta=1 control_timeouts_total=1"));
        assert!(line.contains("udp_idle_timeouts_delta=2 udp_idle_timeouts_total=2"));
        assert!(line.contains("auth_failures_delta=0 auth_failures_total=0"));
    }
}
