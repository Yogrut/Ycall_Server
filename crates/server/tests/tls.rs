use anyhow::Result;
use axum::serve::ListenerExt;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use futures::{SinkExt, StreamExt};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, HandshakeKind, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;
use ycall_server::config::Config;
use ycall_server::identity;
use ycall_server::protocol::Event;
use ycall_server::server::{router, App};
use ycall_server::store::Store;
use ycall_server::tls::{cert_path, key_path, tls_root, TlsIdentity};

fn config(database: PathBuf, origin: &str) -> Config {
    Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        plaintext_bind: None,
        health_bind: None,
        database,
        origins: vec![origin.to_owned()],
        server_origins: vec![origin.to_owned()],
        media_bind: "127.0.0.1".parse().unwrap(),
        media_public: None,
        media_port: 0,
        control_timeout: Duration::from_secs(30),
        legacy_clients: Default::default(),
    }
}

fn server_id_for_test(index: u64) -> String {
    format!("00000000-0000-4000-8000-{index:012}")
}

fn cert_bytes(identity: &TlsIdentity) -> Vec<u8> {
    identity.certificate_der().to_vec()
}

fn cert_pem_bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

#[test]
fn identity_is_generated_validated_and_renewed_without_changing_spki() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("tls.sqlite3");
    let server_id = server_id_for_test(1);

    let first = TlsIdentity::load_or_generate(&database, &server_id).unwrap();
    assert_eq!(
        tls_root(&database),
        PathBuf::from(format!("{}.tls", database.display()))
    );
    assert!(key_path(&database).is_file());
    assert!(cert_path(&database).is_file());
    assert_eq!(first.spki_sha256().len(), 43);
    assert!(first.fingerprint_line().contains("TLS 已启用"));
    assert!(first.fingerprint_line().contains(first.spki_sha256()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_mode = std::fs::metadata(key_path(&database))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let dir_mode = std::fs::metadata(tls_root(&database))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    let cert_der = cert_bytes(&first);
    let cert = X509Certificate::from_der(&cert_der).unwrap().1;
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names.len(), 1);
    assert!(matches!(
        &san.value.general_names[0],
        GeneralName::URI(uri) if *uri == format!("urn:ycall:server:{server_id}")
    ));
    let validity = cert.validity();
    assert!(validity.is_valid());
    let span = validity.not_after.timestamp() - validity.not_before.timestamp();
    assert!(
        (3650 * 86_400..3650 * 86_400 + 600).contains(&span),
        "certificate validity span was {span}s"
    );
    assert_eq!(
        first.spki_sha256(),
        URL_SAFE_NO_PAD.encode(Sha256::digest(cert.public_key().raw))
    );

    let config = first.server_config().unwrap();
    assert_eq!(config.send_tls13_tickets, 0);
    assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);

    // Restart: the exact same key and certificate are reused.
    let restarted = TlsIdentity::load_or_generate(&database, &server_id).unwrap();
    assert_eq!(restarted.spki_sha256(), first.spki_sha256());
    assert_eq!(cert_bytes(&restarted), cert_der);
    let key_before = std::fs::read(key_path(&database)).unwrap();
    let cert_before = std::fs::read(cert_path(&database)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(key_path(&database), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let error = TlsIdentity::load(&database, &server_id).unwrap_err();
        assert!(error.to_string().contains("权限"), "{error}");
        std::fs::set_permissions(key_path(&database), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    // Same-key renewal: SPKI/pin and key files stay identical; cert bytes and
    // validity move forward, and the renewed identity loads again.
    let renewed = TlsIdentity::renew(&database, &server_id).unwrap();
    assert_eq!(renewed.spki_sha256(), first.spki_sha256());
    assert_eq!(std::fs::read(key_path(&database)).unwrap(), key_before);
    let cert_after = std::fs::read(cert_path(&database)).unwrap();
    assert_ne!(cert_after, cert_before);
    assert_ne!(cert_bytes(&renewed), cert_der);
    let reloaded = TlsIdentity::load(&database, &server_id).unwrap();
    assert_eq!(reloaded.spki_sha256(), first.spki_sha256());
    assert!(X509Certificate::from_der(&cert_bytes(&reloaded))
        .unwrap()
        .1
        .validity()
        .is_valid());
}

#[test]
fn identity_fails_closed_on_partial_corrupt_mismatched_or_wrong_san_files() {
    let temp = tempfile::tempdir().unwrap();
    let first_db = temp.path().join("first.sqlite3");
    let second_db = temp.path().join("second.sqlite3");
    let first_id = server_id_for_test(11);
    let second_id = server_id_for_test(12);
    let first = TlsIdentity::load_or_generate(&first_db, &first_id).unwrap();
    let second = TlsIdentity::load_or_generate(&second_db, &second_id).unwrap();
    assert_ne!(first.spki_sha256(), second.spki_sha256());

    // Correct certificate/private key pair under the wrong server_id: SAN mismatch.
    let error = TlsIdentity::load(&first_db, &second_id).unwrap_err();
    assert!(error.to_string().contains("SAN"), "{error}");

    // Private key from another identity: key/cert mismatch.
    let original_key = std::fs::read(key_path(&first_db)).unwrap();
    std::fs::copy(key_path(&second_db), key_path(&first_db)).unwrap();
    let error = TlsIdentity::load(&first_db, &first_id).unwrap_err();
    assert!(error.to_string().contains("不匹配"), "{error}");
    std::fs::write(key_path(&first_db), &original_key).unwrap();

    // Corrupt certificate: parse/self-signature failure.
    let original_cert = cert_pem_bytes(&cert_path(&first_db));
    std::fs::write(cert_path(&first_db), b"not a certificate").unwrap();
    assert!(TlsIdentity::load(&first_db, &first_id).is_err());
    std::fs::write(cert_path(&first_db), &original_cert).unwrap();

    // Corrupt private key: parse failure, and explicit renewal must not overwrite it.
    std::fs::write(key_path(&first_db), b"not a private key").unwrap();
    assert!(TlsIdentity::load(&first_db, &first_id).is_err());
    assert!(TlsIdentity::renew(&first_db, &first_id).is_err());
    std::fs::write(key_path(&first_db), &original_key).unwrap();

    // Missing certificate: normal serving fails closed and does not silently regenerate.
    std::fs::remove_file(cert_path(&first_db)).unwrap();
    let error = TlsIdentity::load_or_generate(&first_db, &first_id).unwrap_err();
    assert!(error.to_string().contains("TLS 身份不完整"), "{error}");
    assert!(!cert_path(&first_db).exists());
    // Same-key renewal also requires a valid current identity; it must not
    // silently turn an incomplete/corrupt pair into a newly trusted pin.
    assert!(TlsIdentity::renew(&first_db, &first_id).is_err());
    assert!(!cert_path(&first_db).exists());
    std::fs::write(cert_path(&first_db), &original_cert).unwrap();

    // Missing private key: serving fails closed and renewal cannot invent a new one.
    std::fs::remove_file(key_path(&first_db)).unwrap();
    assert!(TlsIdentity::load_or_generate(&first_db, &first_id).is_err());
    assert!(TlsIdentity::renew(&first_db, &first_id).is_err());
    assert!(!key_path(&first_db).exists());
}

#[tokio::test]
async fn backup_and_restore_include_the_tls_identity() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("voice.sqlite3");
    let store = Store::open(&database).unwrap();
    let server_id = store.server_id().await.unwrap();
    let original = TlsIdentity::load_or_generate(&database, &server_id).unwrap();
    drop(store);

    let backup = temp.path().join("snapshot.sqlite3");
    Store::backup(&database, &backup).unwrap();
    assert!(backup.is_file());
    assert!(tls_root(&backup).join("server.key").is_file());
    assert!(tls_root(&backup).join("server.crt").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tls_root(&backup).join("server.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Restoring means moving the database together with its same-named .files and
    // .tls directories. Use a fresh path to prove no absolute path is embedded.
    let restored_db = temp.path().join("restored.sqlite3");
    std::fs::copy(&backup, &restored_db).unwrap();
    std::fs::create_dir_all(tls_root(&restored_db)).unwrap();
    for name in ["server.key", "server.crt"] {
        std::fs::copy(
            tls_root(&backup).join(name),
            tls_root(&restored_db).join(name),
        )
        .unwrap();
    }
    let restored = Store::open(&restored_db).unwrap();
    assert_eq!(restored.server_id().await.unwrap(), server_id);
    let identity = TlsIdentity::load(&restored_db, &server_id).unwrap();
    assert_eq!(identity.spki_sha256(), original.spki_sha256());
    assert_eq!(cert_bytes(&identity), cert_bytes(&original));
}

#[derive(Clone)]
struct PinVerifier {
    spki_sha256: String,
    expected_server_id: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
    verified: Arc<AtomicUsize>,
}

impl std::fmt::Debug for PinVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinVerifier")
            .field("spki_sha256", &self.spki_sha256)
            .field("expected_server_id", &self.expected_server_id)
            .finish()
    }
}

impl PinVerifier {
    fn new(identity: &TlsIdentity, expected_server_id: &str) -> Self {
        Self {
            spki_sha256: identity.spki_sha256().to_owned(),
            expected_server_id: expected_server_id.to_owned(),
            provider: Arc::new(rustls::crypto::ring::default_provider()),
            verified: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn verifications(&self) -> usize {
        self.verified.load(Ordering::SeqCst)
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, cert) = X509Certificate::from_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::General("test verifier: bad certificate encoding".into())
        })?;
        let expected_san = format!("urn:ycall:server:{}", self.expected_server_id);
        let san_ok = cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .is_some_and(|san| {
                let names = &san.value.general_names;
                names.len() == 1
                    && matches!(
                        &names[0],
                        GeneralName::URI(uri) if *uri == expected_san.as_str()
                    )
            });
        if !san_ok {
            return Err(rustls::Error::General(
                "test verifier: certificate SAN mismatch".into(),
            ));
        }
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(cert.public_key().raw));
        if digest != self.spki_sha256 {
            return Err(rustls::Error::General(
                "test verifier: certificate SPKI pin mismatch".into(),
            ));
        }
        if !cert.validity().is_valid() {
            return Err(rustls::Error::General(
                "test verifier: certificate outside validity".into(),
            ));
        }
        cert.verify_signature(None)
            .map_err(|_| rustls::Error::General("test verifier: self-signature invalid".into()))?;
        self.verified.fetch_add(1, Ordering::SeqCst);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config(
    verifier: Arc<PinVerifier>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::in_memory_sessions(256);
    Arc::new(config)
}

async fn connect_tls(
    addr: SocketAddr,
    verifier: Arc<PinVerifier>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<TlsStream<TcpStream>> {
    let connector = TlsConnector::from(client_config(verifier, versions));
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from("ycall.invalid").unwrap();
    Ok(connector.connect(name, tcp).await?)
}

struct TlsFixture {
    _temp: tempfile::TempDir,
    app: Arc<App>,
    addr: SocketAddr,
    identity: TlsIdentity,
    task: JoinHandle<()>,
}

async fn tls_fixture() -> TlsFixture {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("tls.sqlite3");
    let store = Store::open(&database).unwrap();
    let server_id = store.server_id().await.unwrap();
    let identity = TlsIdentity::load_or_generate(&database, &server_id).unwrap();
    let listener = ycall_server::tls::TlsListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        identity.server_config().unwrap(),
    )
    .await
    .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap();
    let origin = format!("https://localhost:{}", addr.port());
    let app = App::new(config(database, &origin), store).await.unwrap();
    let listener = listener.tap_io(|_| {});
    let routes = router(app.clone());
    let cancel = app.shutdown.clone();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            routes.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
        .unwrap()
    });
    TlsFixture {
        _temp: temp,
        app,
        addr,
        identity,
        task,
    }
}

impl TlsFixture {
    async fn shutdown(self) {
        self.app.drain().await.unwrap();
        self.task.await.unwrap();
    }
}

#[tokio::test]
async fn tls_listener_accepts_pinned_spki_and_keeps_connect_info_without_health() {
    let fixture = tls_fixture().await;
    let server_id = fixture.identity.server_id().to_owned();
    let verifier = Arc::new(PinVerifier::new(&fixture.identity, &server_id));

    // Same SPKI + SAN and ALPN http/1.1 complete a full TLS 1.3 handshake.
    let mut tls = connect_tls(fixture.addr, verifier.clone(), &[&rustls::version::TLS13])
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(tls.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(verifier.verifications(), 1);

    // Public TLS listener no longer exposes health or a service name.
    tls.write_all(
        b"GET /api/ycall/health HTTP/1.1\r\nHost: ycall.invalid\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    assert!(!response.contains("Ycall"), "{response}");
    assert!(!response.contains("status"), "{response}");

    // The authenticated upgrade handler extracts ConnectInfo<SocketAddr>; reaching
    // Challenge proves the TLS listener preserved peer info through TapIo.
    let tls = connect_tls(fixture.addr, verifier.clone(), &[&rustls::version::TLS13])
        .await
        .unwrap();
    let (mut socket, _response) =
        tokio_tungstenite::client_async("ws://ycall.invalid/api/ycall/ws", tls)
            .await
            .unwrap();
    let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Text(text) = message else {
        panic!("expected text challenge");
    };
    let Event::Challenge { server, nonce, .. } = serde_json::from_str(&text).unwrap() else {
        panic!("expected challenge event");
    };
    assert_eq!(server, server_id);

    // Authenticate over TLS WebSocket with the unchanged signed-challenge path;
    // this exercises ConnectInfo and the normal control/auth router end to end.
    let private = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(private.verifying_key().to_encoded_point(false).as_bytes());
    let audience = format!("https://localhost:{}", fixture.addr.port());
    let signature: Signature =
        private.sign(identity::challenge(&server, &nonce, &audience).as_bytes());
    socket
        .send(Message::Text(
            serde_json::json!({
                "type": "auth",
                "version": 1,
                "audience": audience,
                "public_key": public,
                "signature": STANDARD.encode(signature.to_bytes()),
                "nickname": "tls-test",
                "password": "",
                "channel_password": "",
                "reconnect": false,
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Text(text) = message else {
        panic!("expected welcome text");
    };
    assert!(
        matches!(
            serde_json::from_str::<Event>(&text).unwrap(),
            Event::Welcome { .. }
        ),
        "expected welcome, got {text}"
    );
    let _ = socket.close(None).await;
    drop(socket);

    fixture.shutdown().await;
}

#[tokio::test]
async fn tls_listener_rejects_wrong_spki_and_wrong_san() {
    let fixture = tls_fixture().await;
    let server_id = fixture.identity.server_id().to_owned();

    let wrong_spki = {
        let mut verifier = PinVerifier::new(&fixture.identity, &server_id);
        verifier.spki_sha256 = "A".repeat(43);
        Arc::new(verifier)
    };
    assert!(
        connect_tls(fixture.addr, wrong_spki.clone(), &[&rustls::version::TLS13])
            .await
            .is_err()
    );
    assert_eq!(wrong_spki.verifications(), 0);

    let wrong_san = Arc::new(PinVerifier::new(
        &fixture.identity,
        "00000000-0000-4000-8000-000000000000",
    ));
    assert!(
        connect_tls(fixture.addr, wrong_san.clone(), &[&rustls::version::TLS13])
            .await
            .is_err()
    );
    assert_eq!(wrong_san.verifications(), 0);

    fixture.shutdown().await;
}

#[tokio::test]
async fn tls_listener_rejects_tls12_and_never_resumes_sessions() {
    let fixture = tls_fixture().await;
    let server_id = fixture.identity.server_id().to_owned();
    let verifier = Arc::new(PinVerifier::new(&fixture.identity, &server_id));

    // The server offers TLS 1.3 only, even though this test client can offer 1.2.
    let error = connect_tls(fixture.addr, verifier.clone(), &[&rustls::version::TLS12])
        .await
        .unwrap_err();
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains("ProtocolVersion")
            || rendered.to_ascii_lowercase().contains("protocol")
            || rendered.to_ascii_lowercase().contains("alert"),
        "{rendered}"
    );
    assert_eq!(verifier.verifications(), 0);

    // Two full handshakes, each verifying the SPKI: the server sent no TLS 1.3
    // tickets, so the second connection cannot resume the first session.
    for expected in 1..=2 {
        let tls = connect_tls(fixture.addr, verifier.clone(), &[&rustls::version::TLS13])
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Full),
            "connection {expected} unexpectedly resumed"
        );
        assert_eq!(verifier.verifications(), expected);
    }
    assert_eq!(
        fixture.identity.server_config().unwrap().send_tls13_tickets,
        0
    );

    fixture.shutdown().await;
}

fn reserve_loopback_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn reserve_loopback_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn server_command() -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_ycall-server"));
    command
        .env_clear()
        .env("YCALL_MEDIA_BIND", "127.0.0.1")
        .env("YCALL_ALLOWED_ORIGINS", "http://localhost:5173")
        .env("YCALL_SERVER_ORIGINS", "http://localhost")
        .env("YCALL_STATS_INTERVAL_MS", "0")
        .env("RUST_LOG", "ycall_server=info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for name in ["SystemRoot", "WINDIR", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

async fn wait_for_tls_line(child: &mut tokio::process::Child) -> (String, Vec<String>) {
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut seen = Vec::new();
    let line = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            seen.push(line.clone());
            if line.contains("TLS 已启用") {
                return line;
            }
        }
        panic!("server exited before TLS enabled log");
    })
    .await
    .unwrap();
    (line, seen)
}

fn fingerprint_from_line(line: &str) -> String {
    line.split("指纹：")
        .nth(1)
        .unwrap_or_else(|| panic!("missing fingerprint in {line:?}"))
        .trim()
        .to_owned()
}

#[tokio::test]
async fn cli_identity_lifecycle_startup_logs_and_fingerprint_commands() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("cli.sqlite3");
    let start_args = || {
        let tls_port = reserve_loopback_tcp_port();
        let health_port = reserve_loopback_tcp_port();
        let media_port = reserve_loopback_udp_port();
        (
            tls_port,
            health_port,
            media_port,
            format!("127.0.0.1:{tls_port}"),
            format!("127.0.0.1:{health_port}"),
            media_port.to_string(),
        )
    };

    let (tls_port, health_port, media_port, tls_bind, health_bind, media_port_s) = start_args();
    let mut command = server_command();
    command
        .arg("serve")
        .env("YCALL_DATABASE", &database)
        .env("YCALL_BIND", &tls_bind)
        .env("YCALL_HEALTH_BIND", &health_bind)
        .env("YCALL_MEDIA_PORT", &media_port_s);
    let mut child = command.spawn().unwrap();
    let (line, seen) = wait_for_tls_line(&mut child).await;
    let fingerprint = fingerprint_from_line(&line);
    assert_eq!(fingerprint.len(), 43);
    assert!(line.starts_with("TLS 已启用；SPKI SHA-256 指纹："));

    // Minimal loopback health response (plain HTTP, no service name).
    let health: serde_json::Value = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{health_port}/api/ycall/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health, serde_json::json!({"status": "ok"}));

    child.kill().await.unwrap();
    child.wait().await.unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .as_mut()
        .unwrap()
        .read_to_string(&mut stderr)
        .await
        .unwrap();
    let mut startup_log = seen.join("\n");
    startup_log.push('\n');
    startup_log.push_str(&stderr);
    for forbidden in [
        "PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "127.0.0.1",
        "0.0.0.0",
        "listener ready",
        "port=",
        &format!(":{tls_port}"),
        &format!(":{health_port}"),
        &format!(":{media_port}"),
    ] {
        assert!(
            !startup_log.contains(forbidden),
            "startup log leaked {forbidden:?}: {startup_log}"
        );
    }
    // The fingerprint itself is the only startup information required.
    assert!(startup_log.contains(&fingerprint));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key_path(&database))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let cert_before = cert_pem_bytes(&cert_path(&database));

    // show-tls-fingerprint reads the existing identity without creating listeners.
    let shown = server_command()
        .arg("show-tls-fingerprint")
        .env("YCALL_DATABASE", &database)
        .output()
        .await
        .unwrap();
    assert!(
        shown.status.success(),
        "{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&shown.stdout).trim(), line.trim());

    // Same-key renewal changes the cert but not the fingerprint or the key.
    let key_before = std::fs::read(key_path(&database)).unwrap();
    let renewed = server_command()
        .arg("renew-tls-cert")
        .env("YCALL_DATABASE", &database)
        .output()
        .await
        .unwrap();
    assert!(
        renewed.status.success(),
        "{}",
        String::from_utf8_lossy(&renewed.stderr)
    );
    assert_eq!(
        fingerprint_from_line(&String::from_utf8_lossy(&renewed.stdout)),
        fingerprint
    );
    assert_eq!(std::fs::read(key_path(&database)).unwrap(), key_before);
    assert_ne!(cert_pem_bytes(&cert_path(&database)), cert_before);

    // Restart: the fingerprint is stable across process restarts.
    let (_, _, _, tls_bind2, health_bind2, media_port_s2) = start_args();
    let mut command = server_command();
    command
        .arg("serve")
        .env("YCALL_DATABASE", &database)
        .env("YCALL_BIND", &tls_bind2)
        .env("YCALL_HEALTH_BIND", &health_bind2)
        .env("YCALL_MEDIA_PORT", &media_port_s2);
    let mut child = command.spawn().unwrap();
    let (line2, _seen2) = wait_for_tls_line(&mut child).await;
    assert_eq!(fingerprint_from_line(&line2), fingerprint);
    child.kill().await.unwrap();
    child.wait().await.unwrap();
}

#[tokio::test]
async fn non_loopback_plaintext_and_health_bindings_fail_before_any_data_is_created() {
    for variable in ["YCALL_PLAINTEXT_BIND", "YCALL_HEALTH_BIND"] {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("must-not-exist.sqlite3");
        let bad_port = reserve_loopback_tcp_port();
        let tls_port = reserve_loopback_tcp_port();
        let media_port = reserve_loopback_udp_port();
        let output = server_command()
            .arg("serve")
            .env("YCALL_DATABASE", &database)
            .env("YCALL_BIND", format!("127.0.0.1:{tls_port}"))
            .env("YCALL_MEDIA_PORT", media_port.to_string())
            .env(variable, format!("0.0.0.0:{bad_port}"))
            .output()
            .await
            .unwrap();
        assert!(!output.status.success(), "{variable} unexpectedly accepted");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("仅允许回环地址"), "{variable}: {stderr}");
        assert!(!database.exists());
    }
}

#[tokio::test]
async fn serve_fails_closed_for_corrupt_missing_or_mismatched_tls_identity() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("broken.sqlite3");
    let attempt = |database: &Path| {
        let database = database.to_owned();
        let tls_port = reserve_loopback_tcp_port();
        async move {
            server_command()
                .arg("serve")
                .env("YCALL_DATABASE", database)
                .env("YCALL_BIND", format!("127.0.0.1:{tls_port}"))
                .env("YCALL_MEDIA_PORT", reserve_loopback_udp_port().to_string())
                .output()
                .await
                .unwrap()
        }
    };

    // Generate a valid identity through a real first start, then stop.
    let tls_port = reserve_loopback_tcp_port();
    let mut command = server_command();
    command
        .arg("serve")
        .env("YCALL_DATABASE", &database)
        .env("YCALL_BIND", format!("127.0.0.1:{tls_port}"))
        .env("YCALL_MEDIA_PORT", reserve_loopback_udp_port().to_string());
    let mut child = command.spawn().unwrap();
    let _ = wait_for_tls_line(&mut child).await;
    child.kill().await.unwrap();
    child.wait().await.unwrap();

    let key = std::fs::read(key_path(&database)).unwrap();
    let cert = std::fs::read(cert_path(&database)).unwrap();

    std::fs::write(cert_path(&database), b"corrupted certificate").unwrap();
    let output = attempt(&database).await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("TLS 证书损坏"), "{stderr}");
    assert!(!stderr.contains("PRIVATE KEY"), "{stderr}");
    std::fs::write(cert_path(&database), &cert).unwrap();

    let other_database = temp.path().join("other.sqlite3");
    let _other = TlsIdentity::load_or_generate(&other_database, &server_id_for_test(99)).unwrap();
    let other_key = std::fs::read(key_path(&other_database)).unwrap();
    std::fs::write(key_path(&database), other_key).unwrap();
    let output = attempt(&database).await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("不匹配"), "{stderr}");
    std::fs::write(key_path(&database), &key).unwrap();

    std::fs::remove_file(cert_path(&database)).unwrap();
    let output = attempt(&database).await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("TLS 身份不完整"), "{stderr}");
    assert!(
        !cert_path(&database).exists(),
        "missing cert must not be regenerated"
    );
    std::fs::write(cert_path(&database), &cert).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(key_path(&database), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let output = attempt(&database).await;
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("权限"), "{stderr}");
        std::fs::set_permissions(key_path(&database), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    // A subsequent valid start still works with the restored identity.
    let tls_port = reserve_loopback_tcp_port();
    let mut command = server_command();
    command
        .arg("serve")
        .env("YCALL_DATABASE", &database)
        .env("YCALL_BIND", format!("127.0.0.1:{tls_port}"))
        .env("YCALL_MEDIA_PORT", reserve_loopback_udp_port().to_string());
    let mut child = command.spawn().unwrap();
    let _ = wait_for_tls_line(&mut child).await;
    child.kill().await.unwrap();
    child.wait().await.unwrap();
}
