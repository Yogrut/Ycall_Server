//! Server TLS identity: a self-signed ECDSA P-256 certificate stored next to
//! the database under `<db>.tls/`. The certificate binds the existing random
//! `server_id` through its SAN URI and is identified by its SPKI SHA-256.
//!
//! The identity is independent of client P-256 identities, the server UUID
//! (which stays unchanged), and the ephemeral Noise key used per voice attempt.

use anyhow::{anyhow, bail, Context, Result};
use axum::serve::Listener;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration as StdDuration;
use time::{Duration, OffsetDateTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::parse_x509_pem;

pub const TLS_DIR_SUFFIX: &str = ".tls";
pub const TLS_KEY_FILE: &str = "server.key";
pub const TLS_CERT_FILE: &str = "server.crt";
const TLS_CERT_DAYS: i64 = 3650;
const NOT_BEFORE_SKEW_MINUTES: i64 = 5;

/// `<db>.tls/`, derived from the database path the same way `<db>.files/` is.
pub fn tls_root(database: &Path) -> PathBuf {
    let mut path = database.as_os_str().to_os_string();
    path.push(TLS_DIR_SUFFIX);
    PathBuf::from(path)
}

pub fn key_path(database: &Path) -> PathBuf {
    tls_root(database).join(TLS_KEY_FILE)
}

pub fn cert_path(database: &Path) -> PathBuf {
    tls_root(database).join(TLS_CERT_FILE)
}

/// A validated, self-signed server TLS identity.
#[derive(Clone)]
pub struct TlsIdentity {
    server_id: String,
    spki_sha256: String,
    key_der: Vec<u8>,
    cert_der: Vec<u8>,
}

impl std::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render key material.
        f.debug_struct("TlsIdentity")
            .field("server_id", &self.server_id)
            .field("spki_sha256", &self.spki_sha256)
            .finish()
    }
}

impl TlsIdentity {
    /// Load an existing identity. Never creates or repairs files.
    pub fn load(database: &Path, server_id: &str) -> Result<Self> {
        ensure_private_key_permissions(&key_path(database))?;
        let key = read_required(&key_path(database), "TLS 私钥")?;
        let cert = read_required(&cert_path(database), "TLS 证书")?;
        validate(server_id, &key, &cert)
    }

    /// Load the identity for `serve`; on a real first start (both key and cert
    /// absent) generate a fresh ECDSA P-256 key and self-signed certificate.
    /// A partial, corrupt, mismatched, or wrong-SAN identity fails closed.
    pub fn load_or_generate(database: &Path, server_id: &str) -> Result<Self> {
        let dir = tls_root(database);
        let key = key_path(database);
        let cert = cert_path(database);
        let key_exists = key.try_exists().context("无法检查 TLS 私钥文件")?;
        let cert_exists = cert.try_exists().context("无法检查 TLS 证书文件")?;
        if !key_exists && !cert_exists {
            create_identity_dir(&dir)?;
            let (key_pem, cert_pem) = generate_identity(server_id)?;
            write_atomic(&key, key_pem.as_bytes(), true)?;
            write_atomic(&cert, cert_pem.as_bytes(), false)?;
            return validate(server_id, &key_pem, &cert_pem);
        }
        if !key_exists || !cert_exists {
            bail!("TLS 身份不完整（私钥或证书缺失）；拒绝自动重建，请恢复备份或由管理员显式续签");
        }
        Self::load(database, server_id)
    }

    /// Reissue the certificate from the existing private key, extending it to
    /// ten years from now. The SPKI (and therefore every client pin) is
    /// unchanged. The private key must exist and be valid; a missing or corrupt
    /// certificate is replaced because this is an explicit administrator action.
    pub fn renew(database: &Path, server_id: &str) -> Result<Self> {
        ensure_private_key_permissions(&key_path(database))?;
        let key_pem = read_required(&key_path(database), "TLS 私钥")?;
        // Validate the private key before using it; never replace a corrupt key.
        let _ = parse_private_key(&key_pem)?;
        let key_pair = KeyPair::from_pem(&key_pem).context("TLS 私钥无法用于证书续签")?;
        let cert_pem = issue_cert(&key_pair, server_id)?;
        create_identity_dir(&tls_root(database))?;
        write_atomic(&cert_path(database), cert_pem.as_bytes(), false)?;
        validate(server_id, &key_pem, &cert_pem)
    }

    /// SPKI SHA-256 in unpadded base64url (43 characters).
    pub fn spki_sha256(&self) -> &str {
        &self.spki_sha256
    }

    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// The single startup/show line: TLS enabled + SPKI fingerprint only.
    pub fn fingerprint_line(&self) -> String {
        format!("TLS 已启用；SPKI SHA-256 指纹：{}", self.spki_sha256)
    }

    /// rustls server configuration: TLS 1.3 only, ALPN http/1.1, no session
    /// tickets. The provider is RING; no global provider installation needed.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| anyhow!("TLS 版本配置失败：{error}"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(self.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone())),
            )
            .map_err(|error| anyhow!("TLS 身份配置失败：{error}"))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }

    /// Raw leaf certificate DER (for diagnostics/tests; never logged).
    pub fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }
}

fn read_required(path: &Path, what: &str) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(value) => Ok(value),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("{what}不存在；请恢复备份或由管理员显式初始化")
        }
        Err(error) => Err(anyhow!("读取 {what} 失败：{error}")),
    }
}

fn ensure_private_key_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("无法检查 TLS 私钥权限：{}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode != 0o600 {
            bail!("TLS 私钥权限不安全（当前 {mode:03o}），必须为 0600；请先修复文件权限");
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn create_identity_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).context("无法创建 TLS 身份目录")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .context("无法设置 TLS 身份目录权限")?;
    }
    Ok(())
}

fn parse_private_key(key_pem: &str) -> Result<SigningKey> {
    let signing = SigningKey::from_pkcs8_pem(key_pem)
        .context("TLS 私钥损坏、不是 PKCS#8 PEM，或不是 ECDSA P-256")?;
    // Ensure the key can produce a PKCS#8 DER for rustls before we persist it.
    signing.to_pkcs8_der().context("TLS 私钥编码失败")?;
    Ok(signing)
}

fn generate_identity(server_id: &str) -> Result<(String, String)> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("TLS 私钥生成失败")?;
    let key_pem = key_pair.serialize_pem();
    let cert_pem = issue_cert(&key_pair, server_id)?;
    Ok((key_pem, cert_pem))
}

fn issue_cert(key_pair: &KeyPair, server_id: &str) -> Result<String> {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::new(Vec::new()).context("TLS 证书参数创建失败")?;
    params.not_before = now - Duration::minutes(NOT_BEFORE_SKEW_MINUTES);
    params.not_after = now + Duration::days(TLS_CERT_DAYS);
    params.is_ca = IsCa::NoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // A fresh positive 127-bit serial for each issuance, including same-key
    // renewals; SPKI (the client pin) is what stays stable, not the cert bytes.
    let mut serial: [u8; 16] = rand::random();
    serial[0] &= 0x7f;
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    params.distinguished_name = {
        let mut name = rcgen::DistinguishedName::new();
        name.push(DnType::CommonName, "Ycall Server");
        name
    };
    let san = format!("urn:ycall:server:{server_id}");
    params.subject_alt_names = vec![SanType::URI(
        san.as_str()
            .try_into()
            .map_err(|_| anyhow!("TLS 证书 SAN URI 无效"))?,
    )];
    let cert = params
        .self_signed(key_pair)
        .map_err(|error| anyhow!("TLS 证书签发失败：{error}"))?;
    Ok(cert.pem())
}

fn validate(server_id: &str, key_pem: &str, cert_pem: &str) -> Result<TlsIdentity> {
    let signing = parse_private_key(key_pem)?;
    let key_der = signing
        .to_pkcs8_der()
        .context("TLS 私钥编码失败")?
        .as_bytes()
        .to_vec();
    let verifying = signing.verifying_key();
    let key_public = verifying.to_encoded_point(false);

    let (_, pem) =
        parse_x509_pem(cert_pem.as_bytes()).map_err(|_| anyhow!("TLS 证书损坏或不是 PEM 证书"))?;
    let cert = pem
        .parse_x509()
        .map_err(|_| anyhow!("TLS 证书损坏或不是 X.509 证书"))?;

    // The certificate is self-signed; verify its signature with its own key.
    cert.verify_signature(None)
        .map_err(|_| anyhow!("TLS 证书自签名校验失败"))?;
    if !cert.validity().is_valid() {
        bail!("TLS 证书不在有效期内");
    }

    let cert_public = cert.public_key().subject_public_key.data.as_ref();
    if cert_public != key_public.as_bytes() {
        bail!("TLS 私钥与证书公钥不匹配");
    }

    let expected_san = format!("urn:ycall:server:{server_id}");
    let san = cert
        .subject_alternative_name()
        .map_err(|_| anyhow!("TLS 证书 SAN 无效"))?
        .ok_or_else(|| anyhow!("TLS 证书缺少 SAN URI"))?;
    let names: Vec<&GeneralName<'_>> = san.value.general_names.iter().collect();
    if names.len() != 1 {
        bail!("TLS 证书 SAN 必须且只能包含一个 server URI");
    }
    match names[0] {
        GeneralName::URI(uri) if *uri == expected_san => {}
        _ => bail!("TLS 证书 SAN URI 与当前 server_id 不匹配"),
    }

    let spki_sha256 = URL_SAFE_NO_PAD.encode(Sha256::digest(cert.public_key().raw));
    Ok(TlsIdentity {
        server_id: server_id.to_owned(),
        spki_sha256,
        key_der,
        cert_der: pem.contents.clone(),
    })
}

fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    #[cfg(not(unix))]
    let _ = private;
    let parent = path.parent().ok_or_else(|| anyhow!("TLS 身份路径无效"))?;
    let temp = parent.join(format!(
        "{}.pending-{:016x}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("tls"),
        rand::random::<u64>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    let mut file = options
        .open(&temp)
        .with_context(|| format!("无法创建 TLS 身份临时文件：{}", temp.display()))?;
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if private { 0o600 } else { 0o644 };
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temp);
        return Err(error).context("写入 TLS 身份文件失败");
    }
    #[cfg(windows)]
    if path.exists() {
        // std::fs::rename cannot replace an existing file on Windows. This is
        // only reached by an explicit renew; the old certificate stays in place
        // until the new one is ready, then is replaced.
        std::fs::remove_file(path).context("无法替换旧 TLS 证书")?;
    }
    std::fs::rename(&temp, path)
        .with_context(|| format!("无法提交 TLS 身份文件：{}", path.display()))?;
    Ok(())
}

const TLS_HANDSHAKE_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const MAX_PENDING_HANDSHAKES: usize = 64;

/// A TCP listener that performs a bounded TLS 1.3 handshake for each accepted
/// connection and yields rustls streams to `axum::serve`.
///
/// The accept loop and handshakes run in background tasks so a slow handshake
/// cannot block new TCP accepts. Failed handshakes are dropped silently: no
/// peer address, port, or TLS error detail is logged. `axum` supplies the peer
/// `SocketAddr` as `ConnectInfo`, exactly as with its built-in TCP listener.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl TlsListener {
    pub async fn bind(bind: SocketAddr, config: Arc<ServerConfig>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let local_addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (tx, rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let task = tokio::spawn(async move {
            let permits = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        tokio::time::sleep(StdDuration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    // Too many concurrent handshakes; drop the new TCP socket.
                    continue;
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    {
                        let _ = tx.send((stream, peer)).await;
                    }
                });
            }
        });
        Ok(Self {
            rx,
            local_addr,
            task,
        })
    }

    pub fn bound_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(accepted) => accepted,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_root_is_a_sibling_of_the_database() {
        let path = Path::new("data/ycall.sqlite3");
        assert_eq!(tls_root(path), Path::new("data/ycall.sqlite3.tls"));
    }

    #[test]
    fn uri_san_format_is_stable() {
        assert_eq!(
            format!(
                "urn:ycall:server:{}",
                "00000000-0000-4000-8000-000000000001"
            ),
            "urn:ycall:server:00000000-0000-4000-8000-000000000001"
        );
    }
}
