//! Storage quota, transfer admission, fixed resource limits and rate-limit
//! integration coverage. Every test uses a temporary database and synthetic
//! local traffic only.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use tower::ServiceExt;
use ycall_server::{
    config::Config,
    identity,
    permissions::{Capability, GroupInput, GroupKind, ALL},
    protocol::{
        Command, Event, HardeningSettings, ManagementCommand, MessageRateSettings, QuotaSettings,
        ServerSettings, StorageUsage, TextScope, TransferSettings,
    },
    server::{router, App},
    store::{AdminActor, Store},
};

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
const ORIGIN: &str = "http://localhost:5173";

fn hardening(
    max_total_bytes: u64,
    min_free_bytes: u64,
    max_per_user: u32,
    max_duration_seconds: u64,
    burst: u32,
    per_second: u32,
) -> HardeningSettings {
    HardeningSettings {
        quota: QuotaSettings {
            max_total_bytes,
            min_free_bytes,
        },
        transfers: TransferSettings {
            max_per_user,
            max_duration_seconds,
        },
        message_rate: MessageRateSettings { burst, per_second },
    }
}

fn png(width: u32, height: u32) -> Vec<u8> {
    let image = image::RgbImage::from_fn(width, height, |x, y| {
        image::Rgb([
            (x * 7 % 251) as u8,
            (y * 11 % 241) as u8,
            ((x + y) * 5 % 239) as u8,
        ])
    });
    let mut encoded = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(image)
        .write_to(&mut encoded, image::ImageFormat::Png)
        .unwrap();
    encoded.into_inner()
}

fn key() -> (SigningKey, String) {
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    (key, public)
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
    .expect("timed out waiting for websocket event")
}

async fn login(url: &str, key: &SigningKey, public: &str) -> (Socket, String, String) {
    let mut request = url
        .replace("http://", "ws://")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    let (mut socket, _) = connect_async(request).await.unwrap();
    let Event::Challenge { server, nonce, .. } = event(&mut socket).await else {
        panic!("missing challenge");
    };
    let audience = url.trim_end_matches("/api/ycall/ws");
    let signature: Signature = key.sign(identity::challenge(&server, &nonce, audience).as_bytes());
    socket
        .send(Message::Text(
            json!({
                "type": "auth",
                "version": 1,
                "audience": audience,
                "public_key": public,
                "signature": STANDARD.encode(signature.to_bytes()),
                "nickname": "hardening-test",
                "password": ""
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let Event::Welcome { session, uid, .. } = event(&mut socket).await else {
        panic!("missing welcome");
    };
    (socket, session, uid)
}

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    app: Arc<App>,
    task: tokio::task::JoinHandle<()>,
    origin: String,
    http: reqwest::Client,
    admin: Socket,
    member: Socket,
    second: Socket,
    admin_token: String,
    member_token: String,
    second_token: String,
    admin_uid: String,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite3");
        let store = Store::open(&path).unwrap();
        let (admin_key, admin_public) = key();
        let admin_uid = store.init_admin(admin_public.clone()).await.unwrap();
        let (member_key, member_public) = key();
        let member_uid = store
            .authenticate(member_public.clone(), String::new())
            .await
            .unwrap()
            .uid;
        let (second_key, second_public) = key();
        let second_uid = store
            .authenticate(second_public.clone(), String::new())
            .await
            .unwrap()
            .uid;
        let group_name = format!("hardening-test-{}", uuid::Uuid::new_v4().simple());
        let mut group_capabilities = ALL.to_vec();
        group_capabilities.retain(|cap| *cap != Capability::AssignChannelGroup);
        store
            .save_group(
                AdminActor::Local,
                GroupInput {
                    id: None,
                    kind: GroupKind::Server,
                    name: group_name.clone(),
                    capabilities: group_capabilities,
                    assignable: vec![],
                },
            )
            .await
            .unwrap();
        let group_id = store
            .permission_config(AdminActor::Local)
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|group| group.name == group_name)
            .unwrap()
            .id;
        for uid in [&member_uid, &second_uid] {
            store
                .assign_server_groups(AdminActor::Local, uid.clone(), vec![group_id.clone()])
                .await
                .unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            plaintext_bind: None,
            health_bind: None,
            database: path.clone(),
            origins: vec![ORIGIN.into()],
            server_origins: vec![origin.clone()],
            media_bind: "127.0.0.1".parse().unwrap(),
            media_public: None,
            media_port: 0,
            control_timeout: Duration::from_secs(30),
            legacy_clients: Default::default(),
        };
        let app = App::new(config, store).await.unwrap();
        let stop = app.shutdown.clone();
        let service = router(app.clone());
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                service.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(stop.cancelled_owned())
            .await
            .unwrap()
        });
        let url = origin.clone() + "/api/ycall/ws";
        let (admin, admin_token, welcome_admin_uid) = login(&url, &admin_key, &admin_public).await;
        assert_eq!(welcome_admin_uid, admin_uid);
        let (member, member_token, welcome_member_uid) =
            login(&url, &member_key, &member_public).await;
        assert_eq!(welcome_member_uid, member_uid);
        let (second, second_token, welcome_second_uid) =
            login(&url, &second_key, &second_public).await;
        assert_eq!(welcome_second_uid, second_uid);
        Self {
            _dir: dir,
            path,
            app,
            task,
            origin,
            http: reqwest::Client::new(),
            admin,
            member,
            second,
            admin_token,
            member_token,
            second_token,
            admin_uid,
        }
    }

    fn authority(&self) -> &str {
        self.origin.strip_prefix("http://").unwrap()
    }

    async fn command(&mut self, socket: &str, command: Command) -> (bool, String) {
        let request = command.request().to_owned();
        let target = match socket {
            "admin" => &mut self.admin,
            "member" => &mut self.member,
            "second" => &mut self.second,
            _ => panic!("unknown socket"),
        };
        target
            .send(Message::Text(
                serde_json::to_string(&command).unwrap().into(),
            ))
            .await
            .unwrap();
        loop {
            if let Event::Result {
                request: r,
                ok,
                message,
            } = event(target).await
            {
                if r == request {
                    return (ok, message);
                }
            }
        }
    }

    async fn manage(&mut self, command: Value) -> (bool, String) {
        let request = uuid::Uuid::new_v4().to_string();
        self.admin
            .send(Message::Text(
                json!({"type":"manage","request":request,"command":command})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        loop {
            if let Event::Result {
                request: r,
                ok,
                message,
            } = event(&mut self.admin).await
            {
                if r == request {
                    return (ok, message);
                }
            }
        }
    }

    async fn set_hardening(&mut self, settings: &HardeningSettings) -> (bool, String) {
        self.manage(json!({"type":"hardening_settings","settings":settings}))
            .await
    }

    async fn set_hardening_capturing_push(
        &mut self,
        settings: &HardeningSettings,
    ) -> (bool, String, Option<ServerSettings>) {
        let request = uuid::Uuid::new_v4().to_string();
        self.admin
            .send(Message::Text(
                json!({
                    "type": "manage",
                    "request": request,
                    "command": {"type":"hardening_settings","settings":settings}
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        let mut pushed = None;
        loop {
            match event(&mut self.admin).await {
                Event::ServerSettings {
                    request: r,
                    settings,
                } if r.is_empty() => {
                    pushed = Some(settings);
                }
                Event::Result {
                    request: r,
                    ok,
                    message,
                } if r == request => {
                    return (ok, message, pushed);
                }
                _ => {}
            }
        }
    }

    async fn server_settings(&mut self) -> ServerSettings {
        let request = uuid::Uuid::new_v4().to_string();
        self.admin
            .send(Message::Text(
                serde_json::to_string(&Command::ServerSettings {
                    request: request.clone(),
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
        loop {
            match event(&mut self.admin).await {
                Event::ServerSettings {
                    request: r,
                    settings,
                } if r == request => return settings,
                _ => {}
            }
        }
    }

    async fn set_file_limits(&mut self, max_bytes: u64, upload_bps: u64, download_bps: u64) {
        let (ok, message) = self
            .manage(json!({"type":"file_limits","limits":{
                "max_bytes": max_bytes,
                "upload_bps": upload_bps,
                "download_bps": download_bps
            }}))
            .await;
        assert!(ok, "file_limits rejected: {message}");
    }

    fn usage(&self) -> StorageUsage {
        self.app.storage_usage_for_test()
    }

    async fn wait_usage(&self, predicate: impl Fn(&StorageUsage) -> bool) -> StorageUsage {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let usage = self.usage();
                if predicate(&usage) {
                    break usage;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("usage did not converge")
    }

    async fn wait_pending(&self, files: i64, attachments: i64) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let db = Connection::open(&self.path).unwrap();
                let f: i64 = db
                    .query_row("SELECT COUNT(*) FROM files WHERE ready=0", [], |r| r.get(0))
                    .unwrap();
                let a: i64 = db
                    .query_row("SELECT COUNT(*) FROM attachments WHERE ready<=0", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                if f == files && a == attachments {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("incomplete rows did not converge");
    }

    async fn put(
        &self,
        token: &str,
        path: &str,
        body: impl Into<reqwest::Body>,
    ) -> reqwest::Response {
        self.http
            .put(format!("{}{path}", self.origin))
            .header("authorization", format!("Bearer {token}"))
            .body(body)
            .send()
            .await
            .unwrap()
    }

    async fn put_channel(
        &self,
        token: &str,
        name: &str,
        body: impl Into<reqwest::Body>,
    ) -> reqwest::Response {
        self.put(token, &format!("/api/ycall/files/lobby-voice/{name}"), body)
            .await
    }

    async fn put_attachment(
        &self,
        token: &str,
        name: &str,
        body: impl Into<reqwest::Body>,
    ) -> reqwest::Response {
        self.put(
            token,
            &format!("/api/ycall/attachments/lobby-voice/{name}"),
            body,
        )
        .await
    }

    async fn raw_upload(
        &self,
        token: &str,
        name: &str,
        length: u64,
        initial: &[u8],
    ) -> tokio::net::TcpStream {
        let mut socket = tokio::net::TcpStream::connect(self.authority())
            .await
            .unwrap();
        let header = format!(
            "PUT /api/ycall/files/lobby-voice/{name} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nContent-Length: {length}\r\n\r\n",
            self.authority()
        );
        socket.write_all(header.as_bytes()).await.unwrap();
        if !initial.is_empty() {
            socket.write_all(initial).await.unwrap();
        }
        socket
    }

    async fn raw_chunked_upload(&self, token: &str, name: &str, chunks: &[&[u8]]) -> String {
        let mut socket = tokio::net::TcpStream::connect(self.authority())
            .await
            .unwrap();
        let header = format!(
            "PUT /api/ycall/files/lobby-voice/{name} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            self.authority()
        );
        socket.write_all(header.as_bytes()).await.unwrap();
        for chunk in chunks {
            socket
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await
                .unwrap();
            socket.write_all(chunk).await.unwrap();
            socket.write_all(b"\r\n").await.unwrap();
        }
        socket.write_all(b"0\r\n\r\n").await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    async fn raw_response(&self, socket: &mut tokio::net::TcpStream) -> String {
        let mut response = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut response))
            .await
            .expect("timed out reading raw HTTP response");
        // A server-side timeout/abort may reset the connection immediately
        // after the response; the bytes already read are still the response.
        let _ = read;
        String::from_utf8_lossy(&response).into_owned()
    }

    async fn ticket_path(&self, token: &str, attachment: bool, id: &str) -> reqwest::Response {
        let prefix = if attachment {
            "/api/ycall/attachments/lobby-voice"
        } else {
            "/api/ycall/files/lobby-voice"
        };
        self.http
            .post(format!("{}{prefix}/{id}/ticket", self.origin))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap()
    }

    async fn oneshot(&self, method: &str, path: &str, token: Option<&str>, body: Body) -> Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        router(self.app.clone())
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn history(&mut self, request: &str) -> (bool, String, bool) {
        self.member
            .send(Message::Text(
                serde_json::to_string(&Command::History {
                    request: request.into(),
                    scope: TextScope::Channel,
                    before: None,
                    limit: None,
                    channel: None,
                })
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
        let mut saw_history = false;
        loop {
            match event(&mut self.member).await {
                Event::History { request: r, .. } if r == request => saw_history = true,
                Event::Result {
                    request: r,
                    ok,
                    message,
                } if r == request => {
                    return (ok, message, saw_history);
                }
                _ => {}
            }
        }
    }

    /// Stop the test server but keep the temporary directory alive for callers
    /// that need to reopen the database or inspect files after shutdown.
    /// Drop the returned `TempDir` only after those assertions finish.
    async fn close(self) -> tempfile::TempDir {
        let Fixture {
            _dir, app, task, ..
        } = self;
        app.shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), app.drain()).await;
        task.abort();
        let _ = task.await;
        drop(app);
        _dir
    }
}

#[tokio::test]
async fn hardening_settings_validate_push_audit_persist_and_expose_usage() {
    let mut f = Fixture::new().await;
    let initial = f.server_settings().await;
    assert_eq!(initial.hardening, HardeningSettings::default());
    assert_eq!(initial.usage.used_bytes, 0);
    assert_eq!(initial.usage.reserved_bytes, 0);
    assert!(
        initial.usage.disk_free_bytes.is_some(),
        "the real disk probe must work in this environment"
    );

    // Invalid values are rejected with Chinese messages and change nothing.
    let invalid = hardening(2_147_483_648, 0, 5, 1800, 5, 2);
    let (ok, message, pushed) = f.set_hardening_capturing_push(&invalid).await;
    assert!(!ok, "max_per_user=5 must be rejected");
    assert!(message.contains("每用户同时传输数"), "{message}");
    assert!(pushed.is_none(), "rejected settings must not be pushed");
    assert_eq!(
        f.server_settings().await.hardening,
        HardeningSettings::default()
    );
    let audit_path = f.path.clone();
    let audit_count = move || -> i64 {
        Connection::open(&audit_path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE action='hardening_settings' AND target='server'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(audit_count(), 0);
    for bad in [
        hardening(9_007_199_254_740_992, 0, 1, 1800, 5, 2),
        hardening(1, 9_007_199_254_740_992, 1, 1800, 5, 2),
        hardening(1, 0, 1, 86_401, 5, 2),
        hardening(1, 0, 1, 1800, 0, 2),
        hardening(1, 0, 1, 1800, 5, 101),
    ] {
        let (ok, message) = f.set_hardening(&bad).await;
        assert!(!ok, "{bad:?} must be rejected: {message}");
    }
    assert_eq!(
        f.server_settings().await.hardening,
        HardeningSettings::default()
    );
    assert_eq!(audit_count(), 0);

    // A normal member cannot change hardening settings.
    let (ok, message) = f
        .command(
            "member",
            Command::Manage {
                request: "member-hardening".into(),
                command: ManagementCommand::HardeningSettings {
                    settings: hardening(1_000, 0, 1, 10, 2, 1),
                },
            },
        )
        .await;
    assert!(!ok, "ordinary members must not manage hardening");
    assert!(message.contains("需要管理员权限"), "{message}");
    assert_eq!(
        f.server_settings().await.hardening,
        HardeningSettings::default()
    );

    // A valid save is audited, pushed to administrators and applied immediately.
    let valid = hardening(1_000_000, 0, 1, 2, 2, 1);
    let (ok, message, pushed) = f.set_hardening_capturing_push(&valid).await;
    assert!(ok, "{message}");
    let pushed = pushed.expect("administrators receive a ServerSettings push");
    assert_eq!(pushed.hardening, valid);
    assert_eq!(audit_count(), 1);
    let stored: String = Connection::open(&f.path)
        .unwrap()
        .query_row(
            "SELECT value FROM config WHERE key='hardening_settings'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<HardeningSettings>(&stored).unwrap(),
        valid
    );
    let actor: String = Connection::open(&f.path)
        .unwrap()
        .query_row(
            "SELECT actor FROM audit WHERE action='hardening_settings' ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(actor, f.admin_uid);

    // Message rate uses the new burst/rate immediately and applies to admins.
    for index in 0..2 {
        let (ok, message) = f
            .command(
                "admin",
                Command::Text {
                    request: format!("rate-{index}"),
                    text: format!("message {index}"),
                    scope: TextScope::Channel,
                    channel: None,
                },
            )
            .await;
        assert!(ok, "burst message {index}: {message}");
    }
    let (ok, message) = f
        .command(
            "admin",
            Command::Text {
                request: "rate-limited".into(),
                text: "one too many".into(),
                scope: TextScope::Channel,
                channel: None,
            },
        )
        .await;
    assert!(!ok, "third message must exceed burst 2");
    assert!(message.contains("发送过于频繁"), "{message}");
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let (ok, message) = f
        .command(
            "admin",
            Command::Text {
                request: "rate-refilled".into(),
                text: "refilled".into(),
                scope: TextScope::Channel,
                channel: None,
            },
        )
        .await;
    assert!(ok, "one token should refill after ~1s: {message}");

    // usage is a read-only snapshot computed from the coordinator.
    let response = f
        .put_channel(&f.admin_token, "usage.txt", b"12345".to_vec())
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let settings = f.server_settings().await;
    assert_eq!(settings.hardening, valid);
    assert_eq!(settings.usage.used_bytes, 5);
    assert_eq!(settings.usage.channel_files_bytes, 5);
    assert_eq!(settings.usage.attachments_bytes, 0);
    assert_eq!(settings.usage.thumbnails_bytes, 0);
    assert_eq!(settings.usage.reserved_bytes, 0);
    let db_path = f.path.clone();
    let _dir = f.close().await;
    assert!(
        db_path.is_file(),
        "close() must keep the temporary database alive while the caller retains the TempDir"
    );
    // Reopening the database preserves the saved hardening row.
    let reopened = Store::open(&db_path).unwrap();
    assert_eq!(reopened.hardening_settings().await.unwrap(), valid);
}

#[tokio::test]
async fn quota_reservations_block_overcommit_and_release_on_disconnect() {
    let mut f = Fixture::new().await;
    let (ok, message) = f.set_hardening(&hardening(1_000, 0, 4, 1800, 5, 2)).await;
    assert!(ok, "{message}");

    // Client A declares 600 bytes and then stalls after sending a partial body.
    let mut stalled = f
        .raw_upload(&f.admin_token, "stalled.bin", 600, b"partial")
        .await;
    let usage = f.wait_usage(|usage| usage.reserved_bytes == 600).await;
    assert_eq!(usage.used_bytes, 0);
    assert_eq!(usage.channel_files_bytes, 0);
    assert_eq!(usage.reserved_bytes, 600);

    // A completed 400-byte upload fits under the 1000-byte quota.
    let within = f
        .put_channel(&f.admin_token, "within.bin", vec![b'x'; 400])
        .await;
    assert_eq!(within.status(), StatusCode::OK);
    let usage = f.usage();
    assert_eq!(usage.used_bytes, 400);
    assert_eq!(usage.channel_files_bytes, 400);
    assert_eq!(usage.reserved_bytes, 600);

    // 400 used + 600 reserved already equals the quota; even one more byte is
    // rejected before any row/object is created.
    let over = f
        .put_channel(&f.admin_token, "over.bin", vec![b'y'; 1])
        .await;
    assert_eq!(over.status(), StatusCode::CONFLICT);
    let body: Value = over.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("服务器存储配额不足"),
        "{body}"
    );
    let count: i64 = Connection::open(&f.path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM files WHERE name='over.bin'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0, "rejected over-quota upload created a DB row");
    assert_eq!(f.usage().used_bytes, 400);
    assert_eq!(f.usage().reserved_bytes, 600);

    // Aborting client A cleans up its `.part` object and `ready=0` row, then
    // releases exactly its declared reservation.
    stalled.shutdown().await.unwrap();
    let response = f.raw_response(&mut stalled).await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    assert!(response.contains("文件未保存"), "{response}");
    f.wait_pending(0, 0).await;
    let usage = f.wait_usage(|usage| usage.reserved_bytes == 0).await;
    assert_eq!(usage.used_bytes, 400);
    let mut root = f.path.as_os_str().to_owned();
    root.push(".files");
    let entries = std::fs::read_dir(PathBuf::from(root)).unwrap().count();
    assert_eq!(
        entries, 2,
        "only .lock and the completed object may remain after cleanup"
    );

    // The freed quota is immediately reusable exactly up to the boundary.
    let after = f
        .put_channel(&f.admin_token, "after.bin", vec![b'z'; 600])
        .await;
    assert_eq!(after.status(), StatusCode::OK);
    let usage = f.usage();
    assert_eq!(usage.used_bytes, 1_000);
    assert_eq!(usage.channel_files_bytes, 1_000);
    assert_eq!(usage.reserved_bytes, 0);
    let full = f
        .put_channel(&f.admin_token, "full.bin", vec![b'w'; 1])
        .await;
    assert_eq!(full.status(), StatusCode::CONFLICT);
    f.close().await;
}

#[tokio::test]
async fn chunked_upload_reserves_maximum_then_settles_actual_size() {
    let mut f = Fixture::new().await;
    let (ok, message) = f.set_hardening(&hardening(10_000, 0, 4, 1800, 5, 2)).await;
    assert!(ok, "{message}");
    f.set_file_limits(10_000, 0, 0).await;

    // Without Content-Length the reservation is the per-file maximum (10000),
    // exactly filling the quota. The 6-byte body settles to 6 used bytes and the
    // remaining 9994 reserved bytes are released.
    let response = f
        .raw_chunked_upload(&f.admin_token, "streamed.bin", &[b"abc", b"def"])
        .await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "chunked upload failed: {response}"
    );
    let usage = f.usage();
    assert_eq!(usage.used_bytes, 6);
    assert_eq!(usage.channel_files_bytes, 6);
    assert_eq!(usage.reserved_bytes, 0);
    let id: String = Connection::open(&f.path)
        .unwrap()
        .query_row(
            "SELECT id FROM files WHERE name='streamed.bin' AND ready=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        std::fs::read(format!("{}.files/{id}", f.path.display())).unwrap(),
        b"abcdef"
    );

    // A second chunked upload still reserves the 10000-byte maximum, which no
    // longer fits (6 used + 10000 > 10000), even though its actual body is tiny.
    let rejected = f
        .raw_chunked_upload(&f.admin_token, "too-big-by-reservation.bin", &[b"x"])
        .await;
    assert!(
        rejected.starts_with("HTTP/1.1 409"),
        "chunked reservation must respect quota: {rejected}"
    );
    assert!(rejected.contains("服务器存储配额不足"), "{rejected}");
    let count: i64 = Connection::open(&f.path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM files WHERE name='too-big-by-reservation.bin'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(f.usage().used_bytes, 6);
    assert_eq!(f.usage().reserved_bytes, 0);

    // A declared 9994-byte upload fits exactly to the 10000-byte boundary.
    let exact = f
        .put_channel(&f.admin_token, "exact.bin", vec![b'e'; 9_994])
        .await;
    assert_eq!(exact.status(), StatusCode::OK);
    let usage = f.usage();
    assert_eq!(usage.used_bytes, 10_000);
    assert_eq!(usage.reserved_bytes, 0);
    f.close().await;
}

#[tokio::test]
async fn thumbnail_projection_is_checked_before_attachment_commit() {
    let original = png(8, 6);
    let (original_size, thumbnail_size) = {
        let mut probe = Fixture::new().await;
        let (ok, message) = probe
            .set_hardening(&hardening(10_000_000, 0, 2, 1800, 5, 2))
            .await;
        assert!(ok, "{message}");
        let response = probe
            .put_attachment(&probe.admin_token, "measure.png", original.clone())
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let usage = probe.usage();
        assert_eq!(usage.attachments_bytes, original.len() as u64);
        assert!(
            usage.thumbnails_bytes > 0,
            "the test image must produce a non-empty thumbnail"
        );
        let sizes = (usage.attachments_bytes, usage.thumbnails_bytes);
        probe.close().await;
        sizes
    };
    let total = original_size + thumbnail_size;

    // The original alone fits, but original + thumbnail exceeds the quota by one
    // byte. The attachment must not become ready and all space is released.
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(total - 1, 0, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    let rejected = f
        .put_attachment(&f.admin_token, "over-projection.png", original.clone())
        .await;
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    let body: Value = rejected.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("服务器存储配额不足"),
        "{body}"
    );
    let usage = f.usage();
    assert_eq!(usage.used_bytes, 0);
    assert_eq!(usage.attachments_bytes, 0);
    assert_eq!(usage.thumbnails_bytes, 0);
    assert_eq!(usage.reserved_bytes, 0);
    {
        let db = Connection::open(&f.path).unwrap();
        for table in ["attachments", "attachment_thumbnails"] {
            let count: i64 = db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "{table} must be empty after projection rejection");
        }
    }
    let mut root = f.path.as_os_str().to_owned();
    root.push(".files");
    assert_eq!(std::fs::read_dir(PathBuf::from(root)).unwrap().count(), 1);

    // Allowing exactly original + thumbnail succeeds and reports both components.
    let (ok, message) = f.set_hardening(&hardening(total, 0, 2, 1800, 5, 2)).await;
    assert!(ok, "{message}");
    let accepted = f
        .put_attachment(&f.admin_token, "exact-projection.png", original)
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let usage = f.usage();
    assert_eq!(usage.attachments_bytes, original_size);
    assert_eq!(usage.thumbnails_bytes, thumbnail_size);
    assert_eq!(usage.used_bytes, total);
    assert_eq!(usage.reserved_bytes, 0);
    f.close().await;
}

#[tokio::test]
async fn quota_409_disk_threshold_507_and_calibration_failure_keep_chat_alive() {
    let mut f = Fixture::new().await;
    let max_safe = 9_007_199_254_740_991u64;

    // Disk threshold failure (507) is distinct from quota failure (409).
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, max_safe, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    let disk = f
        .put_channel(&f.admin_token, "threshold.bin", vec![b'd'; 16])
        .await;
    assert_eq!(disk.status(), StatusCode::INSUFFICIENT_STORAGE);
    let body: Value = disk.json().await.unwrap();
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("磁盘剩余空间不足"), "{message}");
    assert!(!message.contains("未保存"), "{message}");
    assert_eq!(f.usage().used_bytes, 0);
    assert_eq!(f.usage().reserved_bytes, 0);
    let count: i64 = Connection::open(&f.path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM files WHERE name='threshold.bin'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);

    // When both limits would fail, quota is checked first and wins (409).
    let (ok, message) = f
        .set_hardening(&hardening(100, max_safe, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    let quota = f
        .put_channel(&f.admin_token, "quota-first.bin", vec![b'q'; 200])
        .await;
    assert_eq!(quota.status(), StatusCode::CONFLICT);
    let body: Value = quota.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("服务器存储配额不足"),
        "{body}"
    );

    // Zero disables both numeric limits; uploads work normally again.
    let (ok, message) = f.set_hardening(&hardening(0, 0, 2, 1800, 5, 2)).await;
    assert!(ok, "{message}");
    let allowed = f
        .put_channel(&f.admin_token, "limits-off.bin", b"ok!".to_vec())
        .await;
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_eq!(f.usage().used_bytes, 3);

    // A failed calibration closes uploads with 507 while text/control continue.
    f.app.set_quota_calibrated_for_test(false);
    let blocked = f
        .put_channel(&f.admin_token, "uncalibrated.bin", b"x".to_vec())
        .await;
    assert_eq!(blocked.status(), StatusCode::INSUFFICIENT_STORAGE);
    let body: Value = blocked.json().await.unwrap();
    assert!(
        body["message"].as_str().unwrap().contains("尚未完成校准"),
        "{body}"
    );
    assert_eq!(f.usage().reserved_bytes, 0);
    let (ok, message) = f
        .command(
            "admin",
            Command::Text {
                request: "text-during-calibration-failure".into(),
                text: "chat still works".into(),
                scope: TextScope::Channel,
                channel: None,
            },
        )
        .await;
    assert!(ok, "text must continue while uploads are closed: {message}");
    let (ok, message) = f
        .command(
            "admin",
            Command::Ping {
                request: "control-during-calibration-failure".into(),
            },
        )
        .await;
    assert!(
        ok,
        "control/voice signalling must stay available: {message}"
    );

    // Once calibration is healthy again, uploads resume.
    f.app.set_quota_calibrated_for_test(true);
    let recovered = f
        .put_channel(&f.admin_token, "recovered.bin", b"yes".to_vec())
        .await;
    assert_eq!(recovered.status(), StatusCode::OK);
    assert_eq!(f.usage().used_bytes, 6);
    f.close().await;
}

#[tokio::test]
async fn per_user_transfers_cover_uploads_and_downloads_and_release() {
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");

    // A file for later downloads, then slow the shared download pacer so a
    // held response keeps its per-user transfer slot.
    let uploaded = f
        .put_channel(&f.admin_token, "download-target.bin", vec![b'D'; 4_096])
        .await;
    assert_eq!(uploaded.status(), StatusCode::OK);
    let file_id = uploaded.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.set_file_limits(50_000_000, 0, 1_024).await;

    // Two stalled member uploads occupy both per-user slots.
    let mut first = f
        .raw_upload(&f.member_token, "member-1.bin", 100, b"a")
        .await;
    let mut second = f
        .raw_upload(&f.member_token, "member-2.bin", 100, b"b")
        .await;
    f.wait_usage(|usage| usage.reserved_bytes == 200).await;

    let third = f
        .put_channel(&f.member_token, "member-3.bin", b"c".to_vec())
        .await;
    assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: Value = third.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("同时传输数量已达上限"),
        "{body}"
    );

    // A different identity still has its own slots (global slots remain 4).
    let other = f
        .put_channel(&f.second_token, "second-uid.bin", b"other".to_vec())
        .await;
    assert_eq!(other.status(), StatusCode::OK);

    // Downloads share the same per-user budget: with two uploads active, a
    // member download receives 429 and consumes its one-use ticket.
    let ticket = f.ticket_path(&f.member_token, false, &file_id).await;
    assert_eq!(ticket.status(), StatusCode::OK);
    let link = ticket.json::<Value>().await.unwrap()["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let blocked_download = f
        .http
        .get(format!("{}{link}", f.origin))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_download.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: Value = blocked_download.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("同时传输数量已达上限"),
        "{body}"
    );

    // Aborting one stalled upload releases a slot; the member can transfer again.
    first.shutdown().await.unwrap();
    let response = f.raw_response(&mut first).await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    f.wait_pending(1, 0).await;
    f.wait_usage(|usage| usage.reserved_bytes == 100).await;
    let one = f
        .put_channel(&f.member_token, "one-upload.bin", b"one".to_vec())
        .await;
    assert_eq!(one.status(), StatusCode::OK);
    f.wait_pending(1, 0).await;

    // One stalled upload + one slow download also fill the member budget, so a
    // further upload is rejected until the download connection is closed.
    let ticket = f.ticket_path(&f.member_token, false, &file_id).await;
    assert_eq!(ticket.status(), StatusCode::OK);
    let link = ticket.json::<Value>().await.unwrap()["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let slow_download = f
        .http
        .get(format!("{}{link}", f.origin))
        .send()
        .await
        .unwrap();
    assert_eq!(slow_download.status(), StatusCode::OK);
    let blocked = f
        .put_channel(&f.member_token, "combined-full.bin", b"x".to_vec())
        .await;
    assert_eq!(
        blocked.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "an active download must count toward the same per-user transfer budget"
    );
    drop(slow_download);
    let mut attempts = 0;
    let released = loop {
        let response = f
            .put_channel(
                &f.member_token,
                "released-after-download.bin",
                b"ok".to_vec(),
            )
            .await;
        if response.status() != StatusCode::TOO_MANY_REQUESTS {
            break response;
        }
        attempts += 1;
        assert!(attempts < 100, "download slot was not released");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(released.status(), StatusCode::OK);

    // Tear down the remaining stalled upload and verify reservations drain.
    second.shutdown().await.unwrap();
    let _ = f.raw_response(&mut second).await;
    f.wait_pending(0, 0).await;
    f.wait_usage(|usage| usage.reserved_bytes == 0).await;
    f.close().await;
}

#[tokio::test]
async fn upload_idle_and_total_duration_timeouts_clean_partial_state() {
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    f.app.set_transfer_idle_for_test(Duration::from_millis(150));

    // Stalled body: idle watchdog (test-shortened from the fixed 30 s) aborts
    // with 408, cleanup removes the `.part` object and `ready=0` row, and the
    // reservation is released.
    let mut stalled = f
        .raw_upload(&f.admin_token, "idle-timeout.bin", 1024, b"partial")
        .await;
    let response = f.raw_response(&mut stalled).await;
    assert!(response.starts_with("HTTP/1.1 408"), "{response}");
    assert!(response.contains("上传接收超时"), "{response}");
    f.wait_pending(0, 0).await;
    f.wait_usage(|usage| usage.reserved_bytes == 0).await;
    let mut root = f.path.as_os_str().to_owned();
    root.push(".files");
    assert_eq!(
        std::fs::read_dir(PathBuf::from(root)).unwrap().count(),
        1,
        "only .lock may remain after interrupted upload cleanup"
    );
    let retry = f
        .put_channel(&f.admin_token, "idle-timeout.bin", b"complete".to_vec())
        .await;
    assert_eq!(retry.status(), StatusCode::OK);

    // Slow drip: each byte arrives well inside the idle window, so only the
    // absolute 1-second transfer duration limit can stop it.
    f.app.set_transfer_idle_for_test(Duration::from_secs(30));
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 2, 1, 5, 2))
        .await;
    assert!(ok, "{message}");
    let mut slow = f
        .raw_upload(&f.admin_token, "slow-drip.bin", 100, b"")
        .await;
    // Drip one byte every 250 ms for four writes, then stop and wait. The last
    // byte arrives at ~0.75 s, inside the 30 s idle window, so only the 1 s
    // total-duration deadline can abort this upload.
    for _ in 0..4 {
        if slow.write_all(b"x").await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let response = f.raw_response(&mut slow).await;
    assert!(response.starts_with("HTTP/1.1 408"), "{response}");
    assert!(response.contains("上传时间过长"), "{response}");
    f.wait_pending(0, 0).await;
    f.wait_usage(|usage| usage.reserved_bytes == 0).await;
    let retry = f
        .put_channel(&f.admin_token, "slow-drip.bin", b"after timeout".to_vec())
        .await;
    assert_eq!(retry.status(), StatusCode::OK);
    f.close().await;
}

#[tokio::test]
async fn download_idle_and_total_duration_timeouts_truncate_and_release() {
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 1, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    let body = vec![b'R'; 64 * 1024];
    let uploaded = f
        .put_channel(&f.admin_token, "download-timeout.bin", body.clone())
        .await;
    assert_eq!(uploaded.status(), StatusCode::OK);
    let file_id = uploaded.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let ticket = f.ticket_path(&f.admin_token, false, &file_id).await;
    assert_eq!(ticket.status(), StatusCode::OK);
    let link = ticket.json::<Value>().await.unwrap()["path"]
        .as_str()
        .unwrap()
        .to_owned();

    // Idle download: the consumer holds the response without polling its body.
    // The mpsc(1) bridge fills, the fixed idle watchdog (test-shortened to
    // 100 ms) fires, and the body is truncated instead of delivering 64 KiB.
    f.app.set_transfer_idle_for_test(Duration::from_millis(100));
    let response = f.oneshot("GET", &link, None, Body::empty()).await;
    assert_eq!(response.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("truncated body should close cleanly")
        .to_bytes();
    assert!(
        bytes.len() < body.len(),
        "idle download must be truncated, got {} bytes",
        bytes.len()
    );
    assert_eq!(
        bytes.len(),
        16 * 1024,
        "only one buffered chunk is delivered"
    );

    // With max_per_user=1 the next download only succeeds if the timed-out
    // transfer guard was actually released.
    f.app.set_transfer_idle_for_test(Duration::from_secs(30));
    let ticket = f.ticket_path(&f.admin_token, false, &file_id).await;
    assert_eq!(ticket.status(), StatusCode::OK);
    let link = ticket.json::<Value>().await.unwrap()["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = f.oneshot("GET", &link, None, Body::empty()).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "idle timeout must release the per-user transfer slot"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.len(), body.len());

    // Total-duration download: throttle the server pacer so an 8 KiB response
    // cannot finish before the 1-second absolute limit, while continuously
    // polling the body (so the idle watchdog does not fire).
    let slow_body = vec![b'T'; 8 * 1024];
    let uploaded = f
        .put_channel(&f.admin_token, "download-total.bin", slow_body.clone())
        .await;
    assert_eq!(uploaded.status(), StatusCode::OK);
    let slow_id = uploaded.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.set_file_limits(50_000_000, 0, 2_048).await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 1, 1, 5, 2))
        .await;
    assert!(ok, "{message}");
    let ticket = f.ticket_path(&f.admin_token, false, &slow_id).await;
    assert_eq!(ticket.status(), StatusCode::OK);
    let link = ticket.json::<Value>().await.unwrap()["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let start = Instant::now();
    let response = f.oneshot("GET", &link, None, Body::empty()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let received = match response.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => bytes::Bytes::new(),
    };
    let elapsed = start.elapsed();
    assert!(
        received.len() < slow_body.len(),
        "total-duration limit must truncate the download"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "download timeout took too long: {elapsed:?}"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Release the slot as well: restore normal limits and upload with the same
    // max_per_user=1 identity.
    f.set_file_limits(50_000_000, 0, 0).await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 1, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    let after = f
        .put_channel(&f.admin_token, "after-download-timeout.bin", b"ok".to_vec())
        .await;
    assert_eq!(
        after.status(),
        StatusCode::OK,
        "timed-out download must release its transfer slot"
    );
    f.close().await;
}

#[tokio::test]
async fn channel_file_and_attachment_record_limits_return_409_and_release() {
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");

    // 1999 existing channel files (including ready rows without objects) make
    // the next 0-byte upload the 2000th record.
    {
        let mut db = Connection::open(&f.path).unwrap();
        let tx = db.transaction().unwrap();
        for index in 0..1_999 {
            tx.execute(
                "INSERT INTO files(id,channel,name,directory,size,ready,created)
                 VALUES(?1,'lobby-voice',?2,'/',0,1,0)",
                rusqlite::params![
                    format!("seed-file-{index}"),
                    format!("seed-file-{index:04}.txt")
                ],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let exact = f
        .put_channel(&f.admin_token, "at-file-limit.txt", Vec::<u8>::new())
        .await;
    assert_eq!(exact.status(), StatusCode::OK);
    let over = f
        .put_channel(&f.admin_token, "over-file-limit.txt", Vec::<u8>::new())
        .await;
    assert_eq!(over.status(), StatusCode::CONFLICT);
    let body: Value = over.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("此频道文件数量已达上限"),
        "{body}"
    );
    let count: i64 = Connection::open(&f.path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM files WHERE channel='lobby-voice'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 2_000);
    Connection::open(&f.path)
        .unwrap()
        .execute("DELETE FROM files WHERE name='seed-file-0000.txt'", [])
        .unwrap();
    let after_delete = f
        .put_channel(&f.admin_token, "after-file-delete.txt", Vec::<u8>::new())
        .await;
    assert_eq!(after_delete.status(), StatusCode::OK);
    assert_eq!(
        Connection::open(&f.path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM files WHERE channel='lobby-voice'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        2_000
    );

    // 4999 published attachments fill the per-channel attachment budget to its
    // next upload; the 5000th succeeds and the 5001st is rejected with 409.
    {
        let mut db = Connection::open(&f.path).unwrap();
        let tx = db.transaction().unwrap();
        for index in 0..4_999 {
            tx.execute(
                "INSERT INTO attachments(id,channel,name,owner,size,ready,published,created,kind,mime,width,height,legacy)
                 VALUES(?1,'lobby-voice',?2,'seed-owner',0,1,1,0,'file','application/octet-stream',NULL,NULL,0)",
                rusqlite::params![format!("seed-attach-{index}"), format!("seed-attach-{index:04}.bin")],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let exact = f
        .put_attachment(&f.admin_token, "at-attachment-limit.txt", b"a".to_vec())
        .await;
    assert_eq!(exact.status(), StatusCode::OK);
    let over = f
        .put_attachment(&f.admin_token, "over-attachment-limit.txt", b"b".to_vec())
        .await;
    assert_eq!(over.status(), StatusCode::CONFLICT);
    let body: Value = over.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("此频道附件数量已达上限"),
        "{body}"
    );
    assert_eq!(
        Connection::open(&f.path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM attachments WHERE channel='lobby-voice'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        5_000
    );
    Connection::open(&f.path)
        .unwrap()
        .execute(
            "DELETE FROM attachments WHERE name='seed-attach-0000.bin'",
            [],
        )
        .unwrap();
    let after_delete = f
        .put_attachment(&f.admin_token, "after-attachment-delete.txt", b"c".to_vec())
        .await;
    assert_eq!(after_delete.status(), StatusCode::OK);
    f.close().await;
}

#[tokio::test]
async fn pending_attachment_limit_is_per_user_and_released() {
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    {
        let mut db = Connection::open(&f.path).unwrap();
        let tx = db.transaction().unwrap();
        for index in 0..19 {
            tx.execute(
                "INSERT INTO attachments(id,channel,name,owner,size,ready,published,created,kind,mime,width,height,legacy)
                 VALUES(?1,'lobby-voice',?2,?3,0,1,0,0,'file','application/octet-stream',NULL,NULL,0)",
                rusqlite::params![
                    format!("seed-pending-{index}"),
                    format!("seed-pending-{index:02}.bin"),
                    f.admin_uid
                ],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let twentieth = f
        .put_attachment(&f.admin_token, "twentieth.txt", b"20".to_vec())
        .await;
    assert_eq!(twentieth.status(), StatusCode::OK);
    let over = f
        .put_attachment(&f.admin_token, "twenty-first.txt", b"21".to_vec())
        .await;
    assert_eq!(over.status(), StatusCode::CONFLICT);
    let body: Value = over.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("待发布附件数量已达上限"),
        "{body}"
    );
    // The limit is per owner: another identity still has its own pending budget.
    let other = f
        .put_attachment(&f.member_token, "member-pending.txt", b"ok".to_vec())
        .await;
    assert_eq!(other.status(), StatusCode::OK);
    // Publishing (or deleting) one pending row immediately frees a slot.
    Connection::open(&f.path)
        .unwrap()
        .execute(
            "UPDATE attachments SET published=1 WHERE id='seed-pending-0'",
            [],
        )
        .unwrap();
    let released = f
        .put_attachment(&f.admin_token, "released.txt", b"ok".to_vec())
        .await;
    assert_eq!(released.status(), StatusCode::OK);
    f.close().await;
}

#[tokio::test]
async fn ticket_limit_is_per_user_and_released_on_use_expiry_and_delete() {
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    let uploaded = f
        .put_channel(&f.admin_token, "ticket-target.bin", b"ticket".to_vec())
        .await;
    assert_eq!(uploaded.status(), StatusCode::OK);
    let file_id = uploaded.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut links = Vec::new();
    for _ in 0..8 {
        let response = f.ticket_path(&f.admin_token, false, &file_id).await;
        assert_eq!(response.status(), StatusCode::OK);
        let path = response.json::<Value>().await.unwrap()["path"]
            .as_str()
            .unwrap()
            .to_owned();
        links.push(path);
    }
    let ninth = f.ticket_path(&f.admin_token, false, &file_id).await;
    assert_eq!(ninth.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: Value = ninth.json().await.unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("下载票据数量已达上限"),
        "{body}"
    );

    // Using one ticket consumes it and frees a per-user slot.
    let response = f.oneshot("GET", &links[0], None, Body::empty()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"ticket");
    let replacement = f.ticket_path(&f.admin_token, false, &file_id).await;
    assert_eq!(replacement.status(), StatusCode::OK);

    // Deleting the file invalidates all remaining tickets for it.
    let delete = f
        .http
        .delete(format!(
            "{}/api/ycall/files/lobby-voice/{file_id}",
            f.origin
        ))
        .header("authorization", format!("Bearer {}", f.admin_token))
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::NO_CONTENT);

    // Expired tickets are reclaimed on the next creation (and by the periodic
    // sweep in production).
    let uploaded = f
        .put_channel(&f.admin_token, "ticket-expiry.bin", b"expiry".to_vec())
        .await;
    assert_eq!(uploaded.status(), StatusCode::OK);
    let file_id = uploaded.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.app
        .files
        .set_ticket_ttl_for_test(Duration::from_millis(500));
    for _ in 0..8 {
        let response = f.ticket_path(&f.admin_token, false, &file_id).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    let full = f.ticket_path(&f.admin_token, false, &file_id).await;
    assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
    tokio::time::sleep(Duration::from_millis(650)).await;
    let after_expiry = f.ticket_path(&f.admin_token, false, &file_id).await;
    assert_eq!(
        after_expiry.status(),
        StatusCode::OK,
        "expired tickets must release the per-user budget"
    );
    f.close().await;
}

#[tokio::test]
async fn history_bucket_and_concurrency_are_fixed_and_release_permits() {
    let mut f = Fixture::new().await;
    let slots = f.app.history_slots_for_test();
    assert_eq!(slots.available_permits(), 4);
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(slots.clone().try_acquire_owned().unwrap());
    }
    // Concurrency full returns a friendly WS failure and emits no History event.
    let (ok, message, saw_history) = f.history("history-busy").await;
    assert!(!ok);
    assert!(message.contains("历史请求繁忙，请稍后重试"), "{message}");
    assert!(!saw_history);

    // Releasing one permit lets the next request run; it consumes one of the
    // fixed 10 burst tokens.
    held.pop();
    let (ok, message, saw_history) = f.history("history-after-release").await;
    assert!(ok, "{message}");
    assert!(saw_history);
    drop(held);

    // Exhaust the remaining 9 burst tokens (10 total with the request above).
    for index in 0..9 {
        let (ok, message, saw_history) = f.history(&format!("history-burst-{index}")).await;
        assert!(ok, "history burst {index}: {message}");
        assert!(saw_history);
    }
    let (ok, message, saw_history) = f.history("history-over-burst").await;
    assert!(
        !ok,
        "the 11th immediate history request must be rate-limited"
    );
    assert!(
        message.contains("历史请求过于频繁，请稍后再试"),
        "{message}"
    );
    assert!(!saw_history);
    // The connection survives a rate-limit rejection.
    let (ok, message) = f
        .command(
            "member",
            Command::Ping {
                request: "history-still-online".into(),
            },
        )
        .await;
    assert!(ok, "{message}");

    // At 2 pages/second one token returns after ~0.6 s.
    tokio::time::sleep(Duration::from_millis(650)).await;
    let (ok, message, saw_history) = f.history("history-refilled").await;
    assert!(ok, "history token did not refill: {message}");
    assert!(saw_history);
    // All four semaphore permits are available again once handlers finish.
    assert_eq!(f.app.history_slots_for_test().available_permits(), 4);
    f.close().await;
}

#[tokio::test]
async fn image_analysis_concurrency_is_fixed_at_two_and_skips_non_images() {
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    let slots = f.app.image_analysis_slots_for_test();
    assert_eq!(slots.available_permits(), 2);
    let first = slots.clone().try_acquire_owned().unwrap();
    let second = slots.clone().try_acquire_owned().unwrap();

    // Both image-analysis permits are held: an image attachment is rejected
    // with 429, and its partial object/row is cleaned up.
    let blocked = f
        .put_attachment(&f.admin_token, "blocked.png", png(8, 6))
        .await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: Value = blocked.json().await.unwrap();
    assert!(
        body["message"].as_str().unwrap().contains("图片处理繁忙"),
        "{body}"
    );
    f.wait_pending(0, 0).await;
    f.wait_usage(|usage| usage.reserved_bytes == 0).await;
    assert_eq!(
        Connection::open(&f.path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM attachments WHERE name='blocked.png'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );

    // Ordinary file attachments never consume the image semaphore.
    let plain = f
        .put_attachment(&f.admin_token, "plain.txt", b"not an image".to_vec())
        .await;
    assert_eq!(plain.status(), StatusCode::OK);

    // Releasing one permit lets one image through; after it completes the
    // permit is returned (the other is still held by this test).
    drop(first);
    let one = f.put_attachment(&f.admin_token, "one.png", png(8, 6)).await;
    assert_eq!(one.status(), StatusCode::OK);
    assert_eq!(slots.available_permits(), 1);
    drop(second);
    let two = f.put_attachment(&f.admin_token, "two.png", png(8, 6)).await;
    assert_eq!(two.status(), StatusCode::OK);
    assert_eq!(slots.available_permits(), 2);
    let usage = f.usage();
    assert!(usage.thumbnails_bytes > 0);
    assert_eq!(usage.reserved_bytes, 0);
    f.close().await;
}

#[tokio::test]
async fn periodic_quota_task_reconciles_metadata_usage() {
    let mut f = Fixture::new().await;
    let (ok, message) = f
        .set_hardening(&hardening(2_147_483_648, 0, 2, 1800, 5, 2))
        .await;
    assert!(ok, "{message}");
    let uploaded = f
        .put_channel(&f.admin_token, "reconcile.bin", b"12345".to_vec())
        .await;
    assert_eq!(uploaded.status(), StatusCode::OK);
    assert_eq!(f.usage().used_bytes, 5);

    // Simulate a missed incremental update: metadata now says 123 bytes while
    // the in-memory counter still says 5. The periodic task (normally 5 min)
    // reconciles from SQLite; live reservations are preserved by design.
    Connection::open(&f.path)
        .unwrap()
        .execute("UPDATE files SET size=123 WHERE name='reconcile.bin'", [])
        .unwrap();
    let task = ycall_server::hardening::spawn_quota_task(f.app.clone(), Duration::from_millis(40));
    let usage = f.wait_usage(|usage| usage.used_bytes == 123).await;
    assert_eq!(usage.channel_files_bytes, 123);
    assert_eq!(usage.reserved_bytes, 0);
    task.abort();
    let _ = task.await;
    f.close().await;
}
