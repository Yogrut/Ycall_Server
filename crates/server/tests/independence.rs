use base64::{engine::general_purpose::STANDARD, Engine};
use futures::{SinkExt, StreamExt};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::Value;
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};
use ycall_server::{
    identity,
    protocol::{Command, Event},
    store::{AdminActor, Store},
};

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
fn reserve_loopback_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
struct Fixture {
    dir: tempfile::TempDir,
    key: SigningKey,
    public: String,
    uid: String,
}
impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::random(&mut rand::rngs::OsRng);
        let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
        let database = dir.path().join("voice.sqlite3");
        let store = Store::open(&database).unwrap();

        let uid = store.init_admin(public.clone()).await.unwrap();
        store
            .channel(
                AdminActor::Identity(uid.clone()),
                None,
                "Retained channel".into(),
                None,
            )
            .await
            .unwrap();
        // Seed only this disposable fixture's pre-existing file permissions.
        rusqlite::Connection::open(&database)
            .unwrap()
            .execute(
                "UPDATE identities SET upload=1,download=1 WHERE uid=?1",
                [&uid],
            )
            .unwrap();
        std::fs::write(
            dir.path().join("unavailable-accounts.sqlite3"),
            b"not an account database",
        )
        .unwrap();
        std::fs::write(dir.path().join("unavailable.key"), b"test-only-key-marker").unwrap();
        Self {
            dir,
            key,
            public,
            uid,
        }
    }
    fn command(&self) -> tokio::process::Command {
        let tls_port = reserve_loopback_tcp_port();
        let plaintext_port = reserve_loopback_tcp_port();
        let health_port = reserve_loopback_tcp_port();
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_ycall-server"));
        command
            .env_clear()
            .current_dir(self.dir.path())
            .env("YCALL_DATABASE", self.dir.path().join("voice.sqlite3"))
            .env("YCALL_BIND", format!("127.0.0.1:{tls_port}"))
            .env(
                "YCALL_PLAINTEXT_BIND",
                format!("127.0.0.1:{plaintext_port}"),
            )
            .env("YCALL_HEALTH_BIND", format!("127.0.0.1:{health_port}"))
            .env("YCALL_ADMIN_ENABLED", "true")
            .env("YCALL_ADMIN_BIND", "not-a-listener")
            .env("YCALL_ADMIN_ORIGINS", "not-an-origin")
            .env("YCALL_MEDIA_BIND", "127.0.0.1")
            .env(
                "YCALL_MEDIA_PORT",
                std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port()
                    .to_string(),
            )
            .env("YCALL_ALLOWED_ORIGINS", "http://localhost:5173")
            // All account settings are deliberately unusable and must never be parsed.
            .env(
                "YCALL_WEB_DATABASE",
                self.dir.path().join("unavailable-accounts.sqlite3"),
            )
            .env(
                "YCALL_WEB_MASTER_KEY",
                self.dir.path().join("unavailable.key"),
            )
            .env("YCALL_WEB_BIND", "not-an-address")
            .env("YCALL_WEB_ORIGINS", "not-an-origin")
            .env("YCALL_WEB_LOGIN_MAX_FAILURES", "not-a-number")
            .env("RUST_LOG", "ycall_server=info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Preserve OS socket/temp support, never deployment/account configuration.
        for name in ["SystemRoot", "WINDIR", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
    }
    async fn start(&self, legacy: Option<&str>) -> (tokio::process::Child, String, String) {
        self.start_with_env(legacy, &[]).await
    }
    async fn start_with_env(
        &self,
        legacy: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (tokio::process::Child, String, String) {
        let tls_port = reserve_loopback_tcp_port();
        let plaintext_port = reserve_loopback_tcp_port();
        let health_port = reserve_loopback_tcp_port();
        let mut command = self.command();
        command
            .env("YCALL_BIND", format!("127.0.0.1:{tls_port}"))
            .env(
                "YCALL_PLAINTEXT_BIND",
                format!("127.0.0.1:{plaintext_port}"),
            )
            .env("YCALL_HEALTH_BIND", format!("127.0.0.1:{health_port}"))
            .env(
                "YCALL_SERVER_ORIGINS",
                format!("http://127.0.0.1:{plaintext_port}"),
            );
        for (key, value) in extra {
            command.env(key, value);
        }
        command.arg("serve");
        if let Some(value) = legacy {
            command.env("YCALL_WEB_ENABLED", value);
        } else {
            for name in [
                "YCALL_WEB_DATABASE",
                "YCALL_WEB_MASTER_KEY",
                "YCALL_WEB_BIND",
                "YCALL_WEB_ORIGINS",
                "YCALL_WEB_LOGIN_MAX_FAILURES",
            ] {
                command.env_remove(name);
            }
        }
        let mut child = command.spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.contains("TLS 已启用") {
                    return;
                }
            }
            let mut error = String::new();
            child
                .stderr
                .as_mut()
                .unwrap()
                .read_to_string(&mut error)
                .await
                .unwrap();
            panic!("communication process exited before listening: {error}");
        })
        .await
        .unwrap();
        (
            child,
            format!("http://127.0.0.1:{plaintext_port}"),
            format!("http://127.0.0.1:{health_port}"),
        )
    }
    async fn login(&self, base: &str) -> (Socket, String) {
        let (mut socket, _) =
            connect_async(format!("{}/api/ycall/ws", base.replace("http://", "ws://")))
                .await
                .unwrap();
        let Event::Challenge { server, nonce, .. } = event(&mut socket).await else {
            panic!("challenge missing")
        };
        let audience = base;
        let signature: Signature = self
            .key
            .sign(identity::challenge(&server, &nonce, audience).as_bytes());
        send(
            &mut socket,
            Command::Auth {
                version: 1,
                audience: audience.into(),
                public_key: self.public.clone(),
                signature: STANDARD.encode(signature.to_bytes()),
                nickname: "Native local identity".into(),
                password: String::new(),
                channel_password: String::new(),
                reconnect: false,
                channel_model: None,
            },
        )
        .await;
        let Event::Welcome {
            uid,
            session,
            snapshot,
            ..
        } = event(&mut socket).await
        else {
            panic!("welcome missing")
        };
        assert_eq!(uid, self.uid);
        assert!(snapshot
            .channels
            .iter()
            .any(|c| c.name == "Retained channel"));
        let member = snapshot.members.iter().find(|m| m.uid == uid).unwrap();
        assert!(
            member.admin
                && member.permissions.text
                && member.permissions.upload
                && member.permissions.download
        );
        (socket, session)
    }
}
async fn event(socket: &mut Socket) -> Event {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Message::Text(raw) = socket.next().await.unwrap().unwrap() {
                return serde_json::from_str(&raw).unwrap();
            }
        }
    })
    .await
    .unwrap()
}
async fn raw_frame(socket: &mut Socket) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Message::Text(raw) = socket.next().await.unwrap().unwrap() {
                return serde_json::from_str(&raw).unwrap();
            }
        }
    })
    .await
    .unwrap()
}
async fn send(socket: &mut Socket, command: Command) {
    socket
        .send(Message::Text(
            serde_json::to_string(&command).unwrap().into(),
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn communication_runs_without_id_and_ignores_obsolete_account_configuration() {
    let fixture = Fixture::new().await;
    let http = reqwest::Client::new();
    for (index, legacy) in [None, Some("true"), Some("false"), Some("invalid")]
        .into_iter()
        .enumerate()
    {
        let (mut child, base, health_base) = fixture.start(legacy).await;
        assert_eq!(
            http.get(format!("{health_base}/api/ycall/health"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            http.get(format!("{base}/api/ycall/health"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        for path in [
            "/api/health",
            "/api/config",
            "/api/login",
            "/api/me",
            "/api/ycall-bookmarks",
            "/api/account/ycall-identity",
            "/api/social/friends",
            "/api/admin/users",
        ] {
            let response = http.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(response.status(), 404, "unexpected account route: {path}");
        }
        assert_eq!(
            http.post(format!("{base}/api/login"))
                .json(&serde_json::json!({"username":"admin","password":"test-only-password"}))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        let (mut socket, session) = fixture.login(&base).await;
        send(
            &mut socket,
            Command::Text {
                scope: ycall_server::protocol::TextScope::Channel,
                request: "text".into(),
                text: "independent communication".into(),
                channel: None,
            },
        )
        .await;
        loop {
            if let Event::Text { uid, text, .. } = event(&mut socket).await {
                assert_eq!(uid, fixture.uid);
                assert_eq!(text, "independent communication");
                break;
            }
        }
        if index == 0 {
            let response = http
                .put(format!("{base}/api/ycall/files/lobby-voice/retained.txt"))
                .header("origin", "http://localhost:5173")
                .bearer_auth(&session)
                .body("preserved bytes")
                .send()
                .await
                .unwrap();
            assert!(
                response.status().is_success(),
                "upload rejected: {}",
                response.status()
            );
        }
        let response = http
            .get(format!("{base}/api/ycall/files/lobby-voice"))
            .header("origin", "http://localhost:5173")
            .bearer_auth(&session)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let files: Value = response.json().await.unwrap();
        let retained = files["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == "retained.txt")
            .unwrap();
        assert_eq!(retained["size"], 15);
        socket.close(None).await.unwrap();
        child.kill().await.unwrap();
        child.wait().await.unwrap();
        assert_eq!(
            std::fs::read(
                fixture
                    .dir
                    .path()
                    .join("voice.sqlite3.files")
                    .join(retained["id"].as_str().unwrap())
            )
            .unwrap(),
            b"preserved bytes"
        );
        assert_eq!(
            std::fs::read(fixture.dir.path().join("unavailable-accounts.sqlite3")).unwrap(),
            b"not an account database"
        );
        assert_eq!(
            std::fs::read(fixture.dir.path().join("unavailable.key")).unwrap(),
            b"test-only-key-marker"
        );
        assert!(!fixture.dir.path().join("data").exists());
    }
}

#[tokio::test]
async fn migrated_account_commands_exit_before_opening_any_store() {
    let fixture = Fixture::new().await;
    for name in [
        "create-admin",
        "create-user",
        "unlock",
        "reset-password",
        "reset-totp",
        "backup-accounts",
    ] {
        let output = fixture
            .command()
            .arg(name)
            .env(
                "YCALL_DATABASE",
                fixture.dir.path().join("must-not-exist.sqlite3"),
            )
            .env("YCALL_BIND", "invalid-unused-bind")
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("ycall-web"));
        assert!(!fixture.dir.path().join("must-not-exist.sqlite3").exists());
    }
}

#[tokio::test]
async fn retired_panel_cli_rejects_before_reading_config_or_opening_data() {
    let fixture = Fixture::new().await;
    for name in ["recover-admin", "set-admin-password"] {
        let target = fixture.dir.path().join("not-created.sqlite3");
        let output = fixture
            .command()
            .arg(name)
            .env("YCALL_DATABASE", &target)
            .env("YCALL_BIND", "invalid-unused-bind")
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("recover-identity"));
        assert!(!target.exists());
    }
}
#[tokio::test]
async fn fresh_start_delivers_code_after_initialization_and_restart_does_not_repeat_it() {
    let fixture = Fixture::new().await;
    let path = fixture.dir.path().join("fresh-start.sqlite3");
    let occupied_media = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let failed = fixture
        .command()
        .arg("serve")
        .env("YCALL_DATABASE", &path)
        .env(
            "YCALL_MEDIA_PORT",
            occupied_media.local_addr().unwrap().port().to_string(),
        )
        .output()
        .await
        .unwrap();
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stdout).contains("权限码："));
    let database = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        database
            .query_row(
                "SELECT COUNT(*) FROM config WHERE key='privilege_code_issued'",
                [],
                |row| row.get::<_, u32>(0),
            )
            .unwrap(),
        0,
        "failed initialization must not consume first-start delivery"
    );
    drop(database);
    drop(occupied_media);

    let mut original_server = None;
    let mut delivered_code = None;
    for first_start in [true, false] {
        let mut child = fixture
            .command()
            .arg("serve")
            .env("YCALL_DATABASE", &path)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let (code, pending) = tokio::time::timeout(Duration::from_secs(15), async {
            let mut code = None;
            let mut pending = false;
            while let Some(line) = lines.next_line().await.unwrap() {
                if let Some(value) = line.strip_prefix("权限码：") {
                    assert!(code.is_none(), "code must appear only once");
                    code = Some(value.to_owned());
                }
                pending |= line.contains("服务器管理员尚未领取");
                if line.contains("TLS 已启用") {
                    return (code, pending);
                }
            }
            panic!("server exited before ready");
        })
        .await
        .unwrap();
        child.kill().await.unwrap();
        child.wait().await.unwrap();
        assert_eq!(code.is_some(), first_start);
        assert!(
            !pending,
            "unused privilege codes must not produce startup reminders"
        );
        let store = Store::open(&path).unwrap();
        let server = store.server_id().await.unwrap();
        if let Some(original) = &original_server {
            assert_eq!(&server, original);
        } else {
            original_server = Some(server);
        }
        assert!(store.privilege_available().await.unwrap());
        if let Some(code) = code {
            assert_eq!(code.len(), 43);
            let user = store
                .authenticate(fixture.public.clone(), "Tester".into())
                .await
                .unwrap();
            // Keep the code unclaimed until the restart assertion, then prove delivery is usable.
            assert!(!user.admin);
            delivered_code = Some(code);
        } else {
            assert!(
                store
                    .claim_privilege(fixture.uid.clone(), delivered_code.take().unwrap())
                    .await
                    .unwrap()
                    .admin
            );
        }
    }
}

#[tokio::test]
async fn local_cli_recovery_and_code_revocation_are_persistent() {
    let fixture = Fixture::new().await;
    let new = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(new.verifying_key().to_encoded_point(false).as_bytes());
    let uid = identity::key(&public).unwrap().0;
    let output = fixture
        .command()
        .args(["recover-identity", &public])
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = Store::open(&fixture.dir.path().join("voice.sqlite3")).unwrap();
    assert!(store.identity(uid).await.unwrap().admin);
    assert!(store.identity(fixture.uid.clone()).await.unwrap().admin);
    assert_eq!(store.channels().await.unwrap().len(), 3);
    assert!(store.bootstrap_privilege_code().await.unwrap().is_none());
    let path = fixture.dir.path().join("unclaimed.sqlite3");
    let store = Store::open(&path).unwrap();
    let code = store.bootstrap_privilege_code().await.unwrap().unwrap();
    let output = fixture
        .command()
        .arg("revoke-privilege-code")
        .env("YCALL_DATABASE", &path)
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    assert!(!store.privilege_available().await.unwrap());
    assert!(store.bootstrap_privilege_code().await.unwrap().is_none());
    let rotated = fixture
        .command()
        .arg("recover-privilege-code")
        .env("YCALL_DATABASE", &path)
        .output()
        .await
        .unwrap();
    assert!(rotated.status.success());
    let text = String::from_utf8(rotated.stdout).unwrap();
    let replacement = text
        .lines()
        .find_map(|line| line.strip_prefix("权限码："))
        .unwrap()
        .to_owned();
    let user = store.authenticate(public, String::new()).await.unwrap();
    assert!(store.claim_privilege(user.uid.clone(), code).await.is_err());
    assert!(
        store
            .claim_privilege(user.uid, replacement)
            .await
            .unwrap()
            .admin
    );
}

#[tokio::test]
async fn invalid_cli_arguments_never_create_communication_data() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["unknown-command"],
        vec!["recover-identity"],
        vec!["serve", "unexpected"],
    ] {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_ycall-server"));
        command
            .env_clear()
            .current_dir(dir.path())
            .args(args)
            .env("YCALL_DATABASE", dir.path().join("voice.sqlite3"));
        for name in ["SystemRoot", "WINDIR", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let output = command.output().await.unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("命令："));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn legacy_clients_env_switch_allows_or_denies_old_auth_and_rejects_invalid_values() {
    let fixture = Fixture::new().await;
    let raw_url = |base: &str| format!("{}/api/ycall/ws", base.replace("http://", "ws://"));

    // allow: the old Auth shape (no channel_model) still logs in.
    let (mut child, base, _health) = fixture
        .start_with_env(None, &[("YCALL_LEGACY_CLIENTS", "allow")])
        .await;
    let (mut socket, _session) = fixture.login(&base).await;
    socket.close(None).await.unwrap();
    child.kill().await.unwrap();
    child.wait().await.unwrap();

    // deny: the same old Auth is refused with the upgrade prompt and closed;
    // the v2 opt-in on the same process still succeeds.
    let (mut child, base, _health) = fixture
        .start_with_env(None, &[("YCALL_LEGACY_CLIENTS", "deny")])
        .await;
    let (mut legacy_socket, _) = connect_async(raw_url(&base)).await.unwrap();
    let challenge = raw_frame(&mut legacy_socket).await;
    assert_eq!(challenge["type"], "challenge");
    assert_eq!(challenge["version"], 1);
    assert_eq!(challenge["channel_model"], 2);
    let server = challenge["server"].as_str().unwrap();
    let nonce = challenge["nonce"].as_str().unwrap();
    let signature: Signature = fixture
        .key
        .sign(identity::challenge(server, nonce, &base).as_bytes());
    let old_auth = serde_json::json!({
        "type": "auth",
        "version": 1,
        "audience": base,
        "public_key": fixture.public,
        "signature": STANDARD.encode(signature.to_bytes()),
        "nickname": "legacy",
        "password": "",
        "channel_password": "",
    });
    legacy_socket
        .send(Message::Text(old_auth.to_string().into()))
        .await
        .unwrap();
    let end = raw_frame(&mut legacy_socket).await;
    assert_eq!(end["type"], "end");
    assert_eq!(end["message"], "客户端版本过旧，请升级后连接");
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(message) = legacy_socket.next().await {
            match message {
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(Message::Text(raw)) => panic!("unexpected frame before close: {raw}"),
                Ok(_) => {}
            }
        }
    })
    .await
    .unwrap();

    let (mut v2_socket, _) = connect_async(raw_url(&base)).await.unwrap();
    let challenge = raw_frame(&mut v2_socket).await;
    assert_eq!(challenge["type"], "challenge");
    assert_eq!(challenge["channel_model"], 2);
    let server = challenge["server"].as_str().unwrap();
    let nonce = challenge["nonce"].as_str().unwrap();
    let signature: Signature = fixture
        .key
        .sign(identity::challenge(server, nonce, &base).as_bytes());
    let v2_auth = serde_json::json!({
        "type": "auth",
        "version": 1,
        "audience": base,
        "public_key": fixture.public,
        "signature": STANDARD.encode(signature.to_bytes()),
        "nickname": "v2",
        "password": "",
        "channel_password": "",
        "channel_model": 2,
    });
    v2_socket
        .send(Message::Text(v2_auth.to_string().into()))
        .await
        .unwrap();
    let welcome = raw_frame(&mut v2_socket).await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    assert_eq!(welcome["uid"], fixture.uid);
    let members = welcome["snapshot"]["members"].as_array().unwrap();
    let own = members
        .iter()
        .find(|member| member["uid"] == fixture.uid)
        .unwrap();
    assert_eq!(own["channel"], "lobby-voice");
    v2_socket.close(None).await.unwrap();
    child.kill().await.unwrap();
    child.wait().await.unwrap();

    // Invalid values fail startup with a clear message naming the variable.
    let output = fixture
        .command()
        .arg("serve")
        .env("YCALL_LEGACY_CLIENTS", "sometimes")
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("YCALL_LEGACY_CLIENTS"), "stderr: {stderr}");
    assert!(
        stderr.contains("allow") && stderr.contains("deny"),
        "stderr: {stderr}"
    );
}
