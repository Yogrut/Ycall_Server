use anyhow::{bail, Context, Result};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

pub const DEFAULT_CONTROL_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_STATS_INTERVAL_MS: u64 = 30_000;
/// Public repository defaults. They are intentionally uncommon but published;
/// real deployments must override them with their own chosen ports.
pub const DEFAULT_CONTROL_PORT: u16 = 21847;
pub const DEFAULT_MEDIA_PORT: u16 = 27613;
/// Port used by the optional loopback-only health listener when enabled
/// (Docker/compose examples enable it). The native server default is disabled.
#[cfg_attr(not(test), allow(dead_code))]
pub const DEFAULT_HEALTH_PORT: u16 = 29158;
const MIN_CONTROL_TIMEOUT_MS: u64 = 100;
const MAX_CONTROL_TIMEOUT_MS: u64 = 600_000;
const MIN_STATS_INTERVAL_MS: u64 = 10;
const MAX_STATS_INTERVAL_MS: u64 = 3_600_000;

/// Runtime policy for clients that authenticate without opting into the v2
/// channel model. `allow` keeps the legacy compatibility path; `deny` rejects
/// such Auth attempts with an explicit upgrade prompt. This is a deployment
/// switch only and is never written to the database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LegacyClients {
    #[default]
    Allow,
    Deny,
}
impl LegacyClients {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}
pub const LEGACY_CLIENTS_ENV: &str = "YCALL_LEGACY_CLIENTS";

/// Parse the `YCALL_LEGACY_CLIENTS` value. Missing means `allow` (the v19
/// transition default); `allow` and `deny` are accepted case-insensitively
/// with surrounding whitespace ignored. Anything else fails startup.
pub fn legacy_clients_from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<LegacyClients> {
    let Some(raw) = get(LEGACY_CLIENTS_ENV) else {
        return Ok(LegacyClients::Allow);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(LegacyClients::Allow),
        "deny" => Ok(LegacyClients::Deny),
        _ => bail!("{LEGACY_CLIENTS_ENV} 需为 allow 或 deny（当前 {raw:?}）"),
    }
}

pub struct Config {
    pub bind: SocketAddr,
    /// Optional legacy loopback plaintext listener. Default: disabled.
    pub plaintext_bind: Option<SocketAddr>,
    /// Optional loopback-only plaintext health listener. Default: disabled.
    pub health_bind: Option<SocketAddr>,
    pub database: PathBuf,
    pub origins: Vec<String>,
    pub server_origins: Vec<String>,
    pub media_bind: IpAddr,
    pub media_public: Option<IpAddr>,
    pub media_port: u16,
    /// Read timeout for an authenticated control WebSocket (default 30 s).
    pub control_timeout: Duration,
    /// Whether clients without a v2 channel-model opt-in may still log in.
    pub legacy_clients: LegacyClients,
}
impl Config {
    pub fn load() -> Result<Self> {
        let value =
            |key: &str, default: &str| std::env::var(key).unwrap_or_else(|_| default.into());
        if std::env::var_os("YCALL_MEDIA_PORTS").is_some() {
            bail!("YCALL_MEDIA_PORTS 已移除；请改为单端口 YCALL_MEDIA_PORT={DEFAULT_MEDIA_PORT}");
        }
        let media_port: u16 = value("YCALL_MEDIA_PORT", &DEFAULT_MEDIA_PORT.to_string()).parse()?;
        if media_port == 0 {
            bail!("媒体端口不能为 0");
        }
        let origins = origins_list(&value("YCALL_ALLOWED_ORIGINS", &default_allowed_origins()))?;
        let server_origins =
            origins_list(&value("YCALL_SERVER_ORIGINS", &default_server_origins()))?;
        if [
            "YCALL_ADMIN_ENABLED",
            "YCALL_ADMIN_BIND",
            "YCALL_ADMIN_ORIGINS",
        ]
        .iter()
        .any(|key| std::env::var_os(key).is_some())
        {
            tracing::warn!("YCALL_ADMIN_* 已退役并忽略；业务管理通过客户端，本机运维使用 CLI，不再监听通信网页后台");
        }
        let control_timeout = control_timeout_from_env()?;
        let plaintext_bind = optional_loopback_bind(
            "YCALL_PLAINTEXT_BIND",
            std::env::var("YCALL_PLAINTEXT_BIND").ok().as_deref(),
        )?;
        let health_bind = optional_loopback_bind(
            "YCALL_HEALTH_BIND",
            std::env::var("YCALL_HEALTH_BIND").ok().as_deref(),
        )?;
        let legacy_clients = match std::env::var(LEGACY_CLIENTS_ENV) {
            Ok(_) => legacy_clients_from_lookup(|key| std::env::var(key).ok())?,
            Err(std::env::VarError::NotPresent) => LegacyClients::Allow,
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("{LEGACY_CLIENTS_ENV} 不是有效的 UTF-8")
            }
        };
        Ok(Self {
            bind: value("YCALL_BIND", &default_bind()).parse()?,
            plaintext_bind,
            health_bind,
            database: value("YCALL_DATABASE", "data/ycall.sqlite3").into(),
            origins,
            server_origins,
            media_bind: value("YCALL_MEDIA_BIND", "127.0.0.1").parse()?,
            media_public: std::env::var("YCALL_PUBLIC_IP")
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| s.parse())
                .transpose()?,
            media_port,
            control_timeout,
            legacy_clients,
        })
    }
}

fn default_bind() -> String {
    format!("127.0.0.1:{DEFAULT_CONTROL_PORT}")
}

fn default_allowed_origins() -> String {
    format!(
        "https://localhost:{DEFAULT_CONTROL_PORT},https://127.0.0.1:{DEFAULT_CONTROL_PORT},https://localhost:5173,https://127.0.0.1:5173"
    )
}

fn default_server_origins() -> String {
    format!("https://localhost:{DEFAULT_CONTROL_PORT},https://127.0.0.1:{DEFAULT_CONTROL_PORT}")
}

fn env_millis(key: &str, default_ms: u64) -> Result<u64> {
    let Some(raw) = std::env::var_os(key) else {
        return Ok(default_ms);
    };
    let raw = raw
        .into_string()
        .map_err(|_| anyhow::anyhow!("{key} 不是有效的 UTF-8 整数"))?;
    let value = raw
        .trim()
        .parse::<u64>()
        .with_context(|| format!("{key} 需为非负整数毫秒（当前 {raw:?}）"))?;
    Ok(value)
}

pub fn control_timeout_from_env() -> Result<Duration> {
    let ms = env_millis("YCALL_CONTROL_TIMEOUT_MS", DEFAULT_CONTROL_TIMEOUT_MS)?;
    if !(MIN_CONTROL_TIMEOUT_MS..=MAX_CONTROL_TIMEOUT_MS).contains(&ms) {
        bail!(
            "YCALL_CONTROL_TIMEOUT_MS 需在 {MIN_CONTROL_TIMEOUT_MS}..={MAX_CONTROL_TIMEOUT_MS} 之间（当前 {ms}）"
        );
    }
    Ok(Duration::from_millis(ms))
}

/// `YCALL_STATS_INTERVAL_MS`: default 30 s; `0` disables the periodic line.
pub fn stats_interval_from_env() -> Result<Option<Duration>> {
    let ms = env_millis("YCALL_STATS_INTERVAL_MS", DEFAULT_STATS_INTERVAL_MS)?;
    if ms == 0 {
        return Ok(None);
    }
    if !(MIN_STATS_INTERVAL_MS..=MAX_STATS_INTERVAL_MS).contains(&ms) {
        bail!(
            "YCALL_STATS_INTERVAL_MS 需为 0（关闭）或 {MIN_STATS_INTERVAL_MS}..={MAX_STATS_INTERVAL_MS}（当前 {ms}）"
        );
    }
    Ok(Some(Duration::from_millis(ms)))
}
fn origins_list(value: &str) -> Result<Vec<String>> {
    let values: Vec<String> = value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if values.is_empty() {
        bail!("来源列表不能为空");
    }
    let mut normalized = Vec::with_capacity(values.len());
    for value in &values {
        let uri: axum::http::Uri = value.parse().context("来源地址格式无效")?;
        let raw_scheme = uri.scheme_str().unwrap_or_default();
        // WebSocket origins are commonly written as ws:// or wss://. They are
        // equivalent to http:// / https:// origins for browser Origin checks
        // and for Auth.audience, so store the canonical HTTP(S) form.
        let (scheme, default_port) = match raw_scheme {
            "http" | "ws" => ("http", 80),
            "https" | "wss" => ("https", 443),
            _ => bail!("需为完整 HTTP、HTTPS、WS 或 WSS 来源，不含路径、凭据或通配符"),
        };
        let authority = uri.authority().context("来源缺少主机")?;
        let host = authority.host();
        let normalized_authority = match authority.port_u16() {
            Some(0) => bail!("来源端口不能为 0"),
            Some(port) if port == default_port => host.to_owned(),
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let explicit_default_port = authority.port_u16() == Some(default_port);
        if authority.as_str().contains('@')
            || (normalized_authority != authority.as_str() && !explicit_default_port)
            || host != host.to_ascii_lowercase()
            || format!("{raw_scheme}://{authority}") != *value
        {
            bail!("需为完整 HTTP、HTTPS、WS 或 WSS 来源，不含路径、凭据或通配符");
        }
        if authority.as_str().contains('*') {
            bail!("来源不能使用通配符");
        }
        normalized.push(format!("{scheme}://{normalized_authority}"));
    }
    Ok(normalized)
}

fn optional_loopback_bind(key: &str, raw: Option<&str>) -> Result<Option<SocketAddr>> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let address: SocketAddr = raw
        .parse()
        .map_err(|_| anyhow::anyhow!("{key} 需为 IP:端口 形式（示例 127.0.0.1:<example-port>）"))?;
    if !address.ip().is_loopback() {
        bail!("{key} 仅允许回环地址");
    }
    Ok(Some(address))
}
#[cfg(test)]
mod tests {
    use super::*;

    fn temp_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn default_ports_are_the_documented_uncommon_values_and_not_retired() {
        const RETIRED_DEFAULT_PORTS: [u16; 3] = [3040, 3041, 30500];
        assert_eq!(DEFAULT_CONTROL_PORT, 21847);
        assert_eq!(DEFAULT_MEDIA_PORT, 27613);
        assert_eq!(DEFAULT_HEALTH_PORT, 29158);
        for port in [
            DEFAULT_CONTROL_PORT,
            DEFAULT_MEDIA_PORT,
            DEFAULT_HEALTH_PORT,
        ] {
            assert!(
                !RETIRED_DEFAULT_PORTS.contains(&port),
                "default {port} must not reuse a retired port"
            );
        }
        assert_eq!(default_bind(), format!("127.0.0.1:{DEFAULT_CONTROL_PORT}"));
        assert_eq!(
            default_allowed_origins(),
            format!(
                "https://localhost:{DEFAULT_CONTROL_PORT},https://127.0.0.1:{DEFAULT_CONTROL_PORT},https://localhost:5173,https://127.0.0.1:5173"
            )
        );
        assert_eq!(
            default_server_origins(),
            format!(
                "https://localhost:{DEFAULT_CONTROL_PORT},https://127.0.0.1:{DEFAULT_CONTROL_PORT}"
            )
        );
    }

    #[test]
    fn exact_origins_accept_http_and_https_but_reject_credentials_and_paths() {
        let port = temp_port();
        assert!(
            origins_list(&format!(
                "https://voice.example,http://127.0.0.1:{port},http://remote.example:{port},http://192.168.1.2:{port}"
            ))
            .is_ok()
        );
        let mut invalid = vec![
            String::new(),
            "*".into(),
            "https://*.example".into(),
            "https://user@voice.example".into(),
            "https://voice.example/".into(),
            "https://voice.example?a=b".into(),
        ];
        invalid.push(format!("http://localhost:{port}.attacker.example"));
        for origin in invalid {
            assert!(origins_list(&origin).is_err(), "{origin}");
        }
    }

    #[test]
    fn wss_and_ws_origins_normalize_to_https_and_http() {
        let port = temp_port();
        let normalized = origins_list(&format!(
            "wss://voice.example,ws://127.0.0.1:{port},wss://voice.example:443,https://secure.example:8443"
        ))
        .unwrap();
        assert_eq!(
            normalized,
            vec![
                "https://voice.example",
                &format!("http://127.0.0.1:{port}"),
                "https://voice.example",
                "https://secure.example:8443",
            ]
        );
        for origin in [
            "wss://voice.example/",
            "wss://user@voice.example",
            "wss://*.example",
        ] {
            assert!(origins_list(origin).is_err(), "{origin}");
        }
    }

    #[test]
    fn plaintext_and_health_binds_must_be_loopback_and_are_optional() {
        let port = temp_port();
        assert!(optional_loopback_bind("YCALL_PLAINTEXT_BIND", None)
            .unwrap()
            .is_none());
        assert!(optional_loopback_bind("YCALL_HEALTH_BIND", Some("  "))
            .unwrap()
            .is_none());
        assert!(
            optional_loopback_bind("YCALL_PLAINTEXT_BIND", Some(&format!("127.0.0.1:{port}")))
                .unwrap()
                .is_some()
        );
        assert!(
            optional_loopback_bind("YCALL_HEALTH_BIND", Some(&format!("[::1]:{port}")))
                .unwrap()
                .is_some()
        );
        for value in [
            format!("0.0.0.0:{port}"),
            format!("[::]:{port}"),
            format!("192.0.2.1:{port}"),
        ] {
            assert!(
                optional_loopback_bind("YCALL_HEALTH_BIND", Some(&value)).is_err(),
                "{value}"
            );
        }
        assert!(optional_loopback_bind("YCALL_HEALTH_BIND", Some("not-an-address")).is_err());
    }

    #[test]
    fn legacy_clients_switch_defaults_to_allow_and_rejects_unknown_values() {
        assert_eq!(
            legacy_clients_from_lookup(|_| None).unwrap(),
            LegacyClients::Allow
        );
        for raw in ["allow", "ALLOW", " allow "] {
            assert_eq!(
                legacy_clients_from_lookup(|_| Some(raw.into())).unwrap(),
                LegacyClients::Allow,
                "{raw:?}"
            );
        }
        for raw in ["deny", "DENY", " deny "] {
            assert_eq!(
                legacy_clients_from_lookup(|_| Some(raw.into())).unwrap(),
                LegacyClients::Deny,
                "{raw:?}"
            );
        }
        for raw in ["", " ", "true", "false", "1", "0", "denied"] {
            let error = legacy_clients_from_lookup(|_| Some(raw.into())).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("YCALL_LEGACY_CLIENTS"), "{message}");
            assert!(
                message.contains("allow") && message.contains("deny"),
                "{message}"
            );
        }
    }
}
