use anyhow::{bail, Context, Result};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

pub const DEFAULT_CONTROL_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_STATS_INTERVAL_MS: u64 = 30_000;
const MIN_CONTROL_TIMEOUT_MS: u64 = 100;
const MAX_CONTROL_TIMEOUT_MS: u64 = 600_000;
const MIN_STATS_INTERVAL_MS: u64 = 10;
const MAX_STATS_INTERVAL_MS: u64 = 3_600_000;
pub struct Config {
    pub bind: SocketAddr,
    pub database: PathBuf,
    pub origins: Vec<String>,
    pub server_origins: Vec<String>,
    pub media_bind: IpAddr,
    pub media_public: Option<IpAddr>,
    pub media_port: u16,
    /// Read timeout for an authenticated control WebSocket (default 30 s).
    pub control_timeout: Duration,
}
impl Config {
    pub fn load() -> Result<Self> {
        let value =
            |key: &str, default: &str| std::env::var(key).unwrap_or_else(|_| default.into());
        if std::env::var_os("YCALL_MEDIA_PORTS").is_some() {
            bail!("YCALL_MEDIA_PORTS 已移除；请改为单端口 YCALL_MEDIA_PORT=30500");
        }
        let media_port: u16 = value("YCALL_MEDIA_PORT", "30500").parse()?;
        if media_port == 0 {
            bail!("媒体端口不能为 0");
        }
        let origins = origins_list(&value("YCALL_ALLOWED_ORIGINS", "http://localhost:3040,http://127.0.0.1:3040,http://localhost:5173,http://127.0.0.1:5173"))?;
        let server_origins = origins_list(&value(
            "YCALL_SERVER_ORIGINS",
            "http://localhost:3040,http://127.0.0.1:3040",
        ))?;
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
        Ok(Self {
            bind: value("YCALL_BIND", "127.0.0.1:3040").parse()?,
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
        })
    }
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
    for value in &values {
        let uri: axum::http::Uri = value.parse().context("来源地址格式无效")?;
        let scheme = uri.scheme_str().unwrap_or_default();
        let authority = uri.authority().context("来源缺少主机")?;
        let host = authority.host();
        let normalized_authority = match authority.port_u16() {
            Some(0) => bail!("来源端口不能为 0"),
            Some(443) if scheme == "https" => host.to_owned(),
            Some(80) if scheme == "http" => host.to_owned(),
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        if authority.as_str().contains('@')
            || normalized_authority != authority.as_str()
            || host != host.to_ascii_lowercase()
            || format!("{scheme}://{authority}") != *value
            || !matches!(scheme, "http" | "https")
        {
            bail!("需为完整 HTTP 或 HTTPS 来源，不含路径、凭据或通配符");
        }
        if authority.as_str().contains('*') {
            bail!("来源不能使用通配符");
        }
    }
    Ok(values)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_origins_accept_http_and_https_but_reject_credentials_and_paths() {
        assert!(origins_list("https://voice.example,http://127.0.0.1:3040,http://remote.example:3040,http://192.168.1.2:3040").is_ok());
        for origin in [
            "",
            "*",
            "https://*.example",
            "https://user@voice.example",
            "https://voice.example/",
            "https://voice.example?a=b",
            "http://localhost:3040.attacker.example",
        ] {
            assert!(origins_list(origin).is_err(), "{origin}");
        }
    }
}
