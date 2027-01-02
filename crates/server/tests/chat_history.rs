//! Core integration coverage for durable chat history: live event metadata,
//! restart persistence, pagination/cursors, byte budget and read permissions.
//!
//! Every test owns a temporary database and synthetic identities; nothing here
//! touches real data, real ports or real network addresses.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use tower::ServiceExt;
use ycall_server::{
    config::Config,
    identity,
    permissions::{GroupDefaults, GroupKind},
    protocol::{FileEntry, HistoryMessage},
    server::{router, App},
    store::{AdminActor, Store},
};

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const HISTORY_PAGE_DEFAULT: usize = 50;
const HISTORY_PAGE_MAX: usize = 100;
const HISTORY_PAGE_BYTES: usize = 48 * 1024;
const INVALID_LIMIT: &str = "历史条数需在 1–100";
const INVALID_CURSOR: &str = "历史游标无效";
const READ_DENIED: &str = "没有读取此频道消息的权限";
/// Server-level privileges needed by a member that sends every kind of live
/// history record (channel text, server broadcast and an attachment caption).
const SENDER_CAPS: &[&str] = &[
    "view_channel",
    "join_voice",
    "read_messages",
    "list_files",
    "text",
    "attach_files",
    "upload",
    "download",
    "server_text",
];

fn config(path: std::path::PathBuf, origin: String) -> Config {
    Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        plaintext_bind: None,
        health_bind: None,
        database: path,

        origins: vec!["http://localhost:5173".into()],
        server_origins: vec![origin],
        media_bind: "127.0.0.1".parse().unwrap(),
        media_public: None,
        media_port: 0,
        control_timeout: std::time::Duration::from_secs(30),
        legacy_clients: Default::default(),
    }
}

async fn value(response: Response) -> Value {
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

/// Read one raw control event so tests can assert both values and key
/// presence (e.g. `channel: null`, `next: null`, `attachment: null`).
async fn next_raw(socket: &mut Socket) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match socket
                .next()
                .await
                .expect("control socket closed")
                .expect("control socket error")
            {
                Message::Text(raw) => {
                    return serde_json::from_str(&raw).expect("control event must be JSON")
                }
                Message::Close(_) => panic!("control socket closed while waiting for an event"),
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for a control event")
}

async fn send(socket: &mut Socket, event: Value) {
    socket
        .send(Message::Text(event.to_string().into()))
        .await
        .expect("send control command");
}

/// Read events until the `result` matching `request`, returning every event
/// that arrived in between (snapshots/notices caused by management commands
/// are intentionally ignored by callers).
async fn finish_raw(socket: &mut Socket, request: &str) -> (Vec<Value>, bool, String) {
    let mut events = Vec::new();
    loop {
        let raw = next_raw(socket).await;
        if raw["type"] == "result" && raw["request"].as_str() == Some(request) {
            let ok = raw["ok"].as_bool().expect("command result.ok");
            let message = raw["message"].as_str().unwrap_or_default().to_owned();
            return (events, ok, message);
        }
        events.push(raw);
    }
}

fn find_event<'a>(events: &'a [Value], kind: &str) -> &'a Value {
    events
        .iter()
        .find(|event| event["type"] == kind)
        .unwrap_or_else(|| panic!("missing {kind} event in {events:?}"))
}

async fn text(socket: &mut Socket, scope: &str, body: &str) -> (Vec<Value>, bool, String) {
    let request = format!("text-{}", uuid::Uuid::new_v4());
    send(
        socket,
        json!({"type": "text", "request": &request, "text": body, "scope": scope}),
    )
    .await;
    finish_raw(socket, &request).await
}

async fn publish(socket: &mut Socket, file: &str, caption: &str) -> (Vec<Value>, bool, String) {
    let request = format!("publish-{}", uuid::Uuid::new_v4());
    send(
        socket,
        json!({"type": "attachment", "request": &request, "file": file, "text": caption}),
    )
    .await;
    finish_raw(socket, &request).await
}

async fn join(socket: &mut Socket, channel: &str) -> (Vec<Value>, bool, String) {
    let request = format!("join-{}", uuid::Uuid::new_v4());
    send(
        socket,
        json!({"type": "join", "request": &request, "channel": channel, "password": ""}),
    )
    .await;
    finish_raw(socket, &request).await
}

/// A parsed `Event::History` plus the raw JSON envelope.
#[derive(Debug)]
struct Page {
    raw: Value,
    messages: Vec<HistoryMessage>,
    channel: Option<String>,
    next: Option<String>,
    scope: String,
}

fn parse_history(raw: Value, request: &str, scope: &str) -> Page {
    assert_eq!(raw["type"], "history");
    assert_eq!(raw["request"].as_str(), Some(request));
    assert_eq!(raw["scope"].as_str(), Some(scope));
    assert!(raw["messages"].is_array(), "messages must be an array");
    // Both fields are part of the protocol even when their value is null.
    let channel = raw
        .get("channel")
        .expect("history JSON must always contain channel")
        .as_str()
        .map(str::to_owned);
    let next = raw
        .get("next")
        .expect("history JSON must always contain next")
        .as_str()
        .map(str::to_owned);
    let messages: Vec<HistoryMessage> =
        serde_json::from_value(raw["messages"].clone()).expect("history message shape");
    Page {
        raw,
        messages,
        channel,
        next,
        scope: scope.to_owned(),
    }
}

/// Send `history` and wait for the matching `history` event and `result`.
/// `Err(message)` means the request failed and no `history` event was emitted.
async fn history_raw(
    socket: &mut Socket,
    scope: &str,
    before: Option<&str>,
    limit: Option<Value>,
) -> Result<Page, String> {
    let request = format!("history-{}", uuid::Uuid::new_v4());
    let mut command = json!({"type": "history", "request": &request, "scope": scope});
    if let Some(before) = before {
        command["before"] = json!(before);
    }
    if let Some(limit) = limit {
        command["limit"] = limit;
    }
    send(socket, command).await;
    let mut page = None;
    loop {
        let raw = next_raw(socket).await;
        if raw["request"].as_str() != Some(request.as_str()) {
            // Snapshots, notices and text events caused by other activity.
            continue;
        }
        match raw["type"].as_str() {
            Some("history") => {
                assert!(
                    page.is_none(),
                    "one history request must produce exactly one history event"
                );
                page = Some(parse_history(raw, &request, scope));
            }
            Some("result") => {
                let ok = raw["ok"].as_bool().expect("history result.ok");
                let message = raw["message"].as_str().unwrap_or_default().to_owned();
                if ok {
                    return Ok(page.expect("successful history request must emit a history event"));
                }
                assert!(
                    page.is_none(),
                    "rejected history request must not emit a history event"
                );
                return Err(message);
            }
            _ => {}
        }
    }
}

/// `limit == None` omits the field (server default); pass
/// `history_raw(..., Some(Value::Null))` to send an explicit `"limit": null`.
async fn history(
    socket: &mut Socket,
    scope: &str,
    before: Option<&str>,
    limit: Option<u16>,
) -> Result<Page, String> {
    history_raw(socket, scope, before, limit.map(Value::from)).await
}

fn history_texts(page: &Page) -> Vec<&str> {
    page.messages.iter().map(|m| m.text.as_str()).collect()
}

fn tiny_png() -> Vec<u8> {
    let mut encoded = std::io::Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8, 6)
        .write_to(&mut encoded, image::ImageFormat::Png)
        .unwrap();
    encoded.into_inner()
}

fn sql(f: &Fixture) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(f.app.config.database.clone()).expect("open test database");
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db
}

/// Insert a text-only history row directly, as documented for bulk pagination
/// fixtures. Attachment messages are always produced through the real API.
fn insert_message(
    db: &rusqlite::Connection,
    scope: &str,
    channel: Option<&str>,
    uid: &str,
    nickname: &str,
    text: &str,
    created_at: i64,
) -> i64 {
    db.execute(
        "INSERT INTO messages(scope,channel,uid,nickname,text,created_at)
         VALUES(?1,?2,?3,?4,?5,?6)",
        rusqlite::params![scope, channel, uid, nickname, text, created_at],
    )
    .expect("insert history fixture message");
    db.last_insert_rowid()
}

struct Member {
    socket: Socket,
    uid: String,
    token: String,
}

async fn connect_and_challenge(url: &str) -> (Socket, Value) {
    let mut request = url
        .replace("http://", "ws://")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", "http://localhost:5173".parse().unwrap());
    let (mut socket, _) = connect_async(request).await.expect("websocket connect");
    let challenge = next_raw(&mut socket).await;
    assert_eq!(
        challenge["type"], "challenge",
        "first control event must be challenge: {challenge}"
    );
    (socket, challenge)
}

impl Member {
    async fn login(url: &str, key: &SigningKey, nickname: &str) -> Self {
        let (socket, challenge) = connect_and_challenge(url).await;
        Self::auth(socket, &challenge, key, nickname, url).await
    }

    async fn auth(
        mut socket: Socket,
        challenge: &Value,
        key: &SigningKey,
        nickname: &str,
        url: &str,
    ) -> Self {
        let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
        let server = challenge["server"].as_str().expect("challenge.server");
        let nonce = challenge["nonce"].as_str().expect("challenge.nonce");
        let audience = url.trim_end_matches("/api/ycall/ws");
        let signature: Signature =
            key.sign(identity::challenge(server, nonce, audience).as_bytes());
        send(
            &mut socket,
            json!({
                "type": "auth",
                "version": 1,
                "audience": audience,
                "public_key": public,
                "signature": STANDARD.encode(signature.to_bytes()),
                "nickname": nickname,
                "password": "",
            }),
        )
        .await;
        let welcome = next_raw(&mut socket).await;
        assert_eq!(
            welcome["type"], "welcome",
            "authentication did not succeed: {welcome}"
        );
        Self {
            socket,
            uid: welcome["uid"].as_str().expect("welcome.uid").to_owned(),
            token: welcome["session"]
                .as_str()
                .expect("welcome.session")
                .to_owned(),
        }
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    admin_key: SigningKey,
    admin_uid: String,
    administrator: Member,
    app: Arc<App>,
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite3");
        let store = Store::open(&path).unwrap();
        // Explicit member groups keep every test independent of the additive
        // guest fallback: fresh identities start with read_messages through the
        // channel group, but no text/attachment/server-text grants.
        store
            .save_group_defaults(
                AdminActor::Local,
                GroupDefaults {
                    server: "server-members".into(),
                    channel: "channel-members".into(),
                    creator: "channel-creators".into(),
                },
            )
            .await
            .unwrap();
        let admin_key = SigningKey::random(&mut rand::rngs::OsRng);
        store
            .init_admin(
                STANDARD.encode(admin_key.verifying_key().to_encoded_point(false).as_bytes()),
            )
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = App::new(config(path, origin.clone()), store).await.unwrap();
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
        let url = origin + "/api/ycall/ws";
        let administrator = Member::login(&url, &admin_key, "admin").await;
        let admin_uid = administrator.uid.clone();
        Self {
            dir,
            admin_key,
            admin_uid,
            administrator,
            app,
            url,
            task,
        }
    }

    async fn login_key(&self, key: &SigningKey, nickname: &str) -> Member {
        Member::login(&self.url, key, nickname).await
    }

    async fn login_named(&self, nickname: &str) -> Member {
        Member::login(
            &self.url,
            &SigningKey::random(&mut rand::rngs::OsRng),
            nickname,
        )
        .await
    }

    async fn request(&self, method: &str, path: &str, token: &str, body: Body) -> Response {
        router(self.app.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .header("origin", "http://localhost:5173")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn admin(&mut self, command: Value) -> (bool, String) {
        let request = format!("manage-{}", uuid::Uuid::new_v4());
        send(
            &mut self.administrator.socket,
            json!({"type": "manage", "request": &request, "command": command}),
        )
        .await;
        loop {
            let raw = next_raw(&mut self.administrator.socket).await;
            if raw["type"] == "result" && raw["request"].as_str() == Some(request.as_str()) {
                let ok = raw["ok"].as_bool().expect("management result.ok");
                let message = raw["message"].as_str().unwrap_or_default().to_owned();
                return (ok, message);
            }
        }
    }

    async fn group_id(&self, kind: GroupKind, name: &str) -> Option<String> {
        self.app
            .store
            .permission_config(AdminActor::Local)
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|group| group.kind == kind && group.name == name)
            .map(|group| group.id)
    }

    async fn save_group(&mut self, kind: GroupKind, name: &str, capabilities: &[&str]) -> String {
        let id = self.group_id(kind, name).await;
        let (ok, message) = self
            .admin(json!({
                "type": "save_group",
                "config": {
                    "id": id,
                    "kind": kind,
                    "name": name,
                    "capabilities": capabilities,
                    "assignable": [],
                }
            }))
            .await;
        assert!(ok, "save_group({name}) failed: {message}");
        self.group_id(kind, name)
            .await
            .expect("saved group must exist")
    }

    /// Replace a member's server groups with one group named after its UID.
    async fn set_server_caps(&mut self, uid: &str, capabilities: &[&str]) -> bool {
        let group = self.save_group(GroupKind::Server, uid, capabilities).await;
        let (ok, _) = self
            .admin(json!({"type": "server_groups", "uid": uid, "groups": [group]}))
            .await;
        ok
    }

    async fn assign_channel_group(&mut self, uid: &str, channel: &str, group: &str) -> bool {
        let (ok, _) = self
            .admin(json!({"type": "channel_group", "uid": uid, "channel": channel, "group": group}))
            .await;
        ok
    }

    async fn create_channel(&mut self, name: &str) -> String {
        let (ok, message) = self
            .admin(json!({"type": "channel", "id": null, "name": name, "kind": "text"}))
            .await;
        assert!(ok, "creating channel {name} failed: {message}");
        self.app
            .store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|channel| channel.name == name)
            .expect("created channel must exist")
            .id
    }

    async fn upload_attachment(
        &self,
        token: &str,
        channel: &str,
        filename: &str,
        bytes: &[u8],
    ) -> (StatusCode, Value) {
        let response = self
            .request(
                "PUT",
                &format!("/api/ycall/attachments/{channel}/{filename}"),
                token,
                Body::from(bytes.to_vec()),
            )
            .await;
        let status = response.status();
        let body = value(response).await;
        (status, body)
    }

    /// Stop the server, wait for a clean drain, then start a new App/router on
    /// the same database file and a fresh ephemeral port.
    async fn restart(&mut self) {
        self.administrator.socket.close(None).await.unwrap();
        self.app.drain().await.expect("old server drained");
        let task = std::mem::replace(&mut self.task, tokio::spawn(async {}));
        task.await.expect("old server task");
        let path = self.dir.path().join("server.sqlite3");
        let store = Store::open(&path).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = App::new(config(path, origin.clone()), store).await.unwrap();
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
        let url = origin + "/api/ycall/ws";
        let administrator = Member::login(&url, &self.admin_key, "admin").await;
        assert_eq!(
            administrator.uid, self.admin_uid,
            "administrator identity must survive a restart"
        );
        self.app = app;
        self.url = url;
        self.administrator = administrator;
        self.task = task;
    }

    async fn close(mut self) {
        self.administrator.socket.close(None).await.unwrap();
        self.app.drain().await.unwrap();
        self.task.await.unwrap();
    }
}

#[tokio::test]
async fn challenge_and_live_history_events_expose_seq_created_at_and_history_fields() {
    let mut f = Fixture::new().await;

    // The pre-auth challenge advertises durable chat history.
    let (probe, challenge) = connect_and_challenge(&f.url).await;
    assert_eq!(
        challenge["chat_history"], true,
        "Challenge must advertise chat_history=true: {challenge}"
    );
    assert_eq!(challenge["version"], 1);
    let observer_key = SigningKey::random(&mut rand::rngs::OsRng);
    let mut observer = Member::auth(probe, &challenge, &observer_key, "observer", &f.url).await;

    let sender_key = SigningKey::random(&mut rand::rngs::OsRng);
    let mut sender = f.login_key(&sender_key, "sender").await;
    assert!(
        f.set_server_caps(&sender.uid, SENDER_CAPS).await,
        "sender privileges must be granted"
    );

    // --- Channel text: live event carries seq/created_at that match history ---
    let (events, ok, message) = text(&mut sender.socket, "channel", "live channel hello").await;
    assert!(ok, "sending channel text failed: {message}");
    let live_text = find_event(&events, "text").clone();
    assert_eq!(live_text["channel"], "lobby-voice");
    assert_eq!(live_text["uid"], sender.uid.as_str());
    assert_eq!(live_text["nickname"], "sender");
    assert_eq!(live_text["text"], "live channel hello");
    let text_seq = live_text["seq"]
        .as_i64()
        .expect("realtime Text.seq must be serialized");
    let text_created = live_text["created_at"]
        .as_i64()
        .expect("realtime Text.created_at must be serialized");
    let seen_by_observer = loop {
        let raw = next_raw(&mut observer.socket).await;
        if raw["type"] == "text" {
            break raw;
        }
    };
    assert_eq!(seen_by_observer["seq"].as_i64(), Some(text_seq));
    assert_eq!(seen_by_observer["created_at"].as_i64(), Some(text_created));
    assert_eq!(seen_by_observer["text"], "live channel hello");

    let page = history(&mut observer.socket, "channel", None, Some(100))
        .await
        .expect("channel history must be readable");
    assert_eq!(page.scope, "channel");
    assert_eq!(page.channel.as_deref(), Some("lobby-voice"));
    assert!(page.raw.get("channel").is_some());
    assert!(page.raw.get("next").is_some());
    assert!(
        page.raw["next"].is_null(),
        "single page has no older cursor"
    );
    assert_eq!(page.messages.len(), 1);
    let newest = &page.messages[0];
    assert_eq!(newest.text, "live channel hello");
    assert_eq!(newest.seq, text_seq);
    assert_eq!(newest.created_at, text_created);
    assert_eq!(newest.uid, sender.uid);
    assert_eq!(newest.nickname, "sender");
    assert_eq!(newest.attachment, None);
    let raw_message = &page.raw["messages"][0];
    assert!(
        raw_message.get("attachment").is_some(),
        "attachment key must always be present: {raw_message}"
    );
    assert!(raw_message["attachment"].is_null());

    // --- Server broadcast: same metadata contract, no channel, own stream ---
    let (events, ok, message) = text(&mut sender.socket, "server", "live server broadcast").await;
    assert!(ok, "sending server broadcast failed: {message}");
    let live_server = find_event(&events, "server_text").clone();
    assert_eq!(live_server["uid"], sender.uid.as_str());
    assert_eq!(live_server["nickname"], "sender");
    assert_eq!(live_server["text"], "live server broadcast");
    assert!(live_server.get("channel").is_none());
    let server_seq = live_server["seq"]
        .as_i64()
        .expect("realtime ServerText.seq must be serialized");
    let server_created = live_server["created_at"]
        .as_i64()
        .expect("realtime ServerText.created_at must be serialized");

    let server_page = history(&mut observer.socket, "server", None, None)
        .await
        .expect("server history must be readable");
    assert_eq!(server_page.scope, "server");
    assert_eq!(server_page.channel, None);
    assert!(
        server_page.raw.get("channel").is_some(),
        "server history JSON must still contain channel"
    );
    assert!(server_page.raw["channel"].is_null());
    assert!(server_page.raw.get("next").is_some());
    assert!(server_page.raw["next"].is_null());
    assert_eq!(
        server_page.messages.len(),
        1,
        "server scope must not include channel text"
    );
    let server_newest = &server_page.messages[0];
    assert_eq!(server_newest.text, "live server broadcast");
    assert_eq!(server_newest.seq, server_seq);
    assert_eq!(server_newest.created_at, server_created);
    assert_eq!(server_newest.uid, sender.uid);
    assert_eq!(server_newest.attachment, None);
    assert!(server_page.raw["messages"][0].get("attachment").is_some());
    assert!(server_page.raw["messages"][0]["attachment"].is_null());

    // --- Attachment: upload alone creates no history; publishing writes one ---
    let png = tiny_png();
    let (status, uploaded) = f
        .upload_attachment(&sender.token, "lobby-voice", "live.png", &png)
        .await;
    assert_eq!(status, StatusCode::OK, "upload failed: {uploaded}");
    let upload_entry: FileEntry = serde_json::from_value(uploaded).expect("upload FileEntry");
    assert_eq!(upload_entry.name, "live.png");
    assert_eq!(
        upload_entry.kind,
        Some(ycall_server::protocol::AttachmentKind::Image)
    );
    assert_eq!(upload_entry.mime.as_deref(), Some("image/png"));
    assert_eq!(
        (upload_entry.width, upload_entry.height),
        (Some(8), Some(6))
    );
    assert_eq!(upload_entry.size, png.len() as u64);
    assert!(upload_entry.created.is_some());

    let settings = f.app.store.chat_settings().await.unwrap();
    assert_eq!(
        settings.attachment_retention_days, 30,
        "fresh servers default to 30-day attachment retention"
    );
    let (ready, published, legacy, created): (i64, i64, i64, Option<i64>) = sql(&f)
        .query_row(
            "SELECT ready,published,legacy,created FROM attachments WHERE id=?1",
            [upload_entry.id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("uploaded attachment row");
    assert_eq!(
        (ready, published, legacy),
        (1, 0, 0),
        "fresh upload is usable, unpublished and non-legacy"
    );
    assert!(
        created.is_some(),
        "upload records the timestamp used by the retention policy"
    );

    let before_publish = history(&mut observer.socket, "channel", None, Some(100))
        .await
        .expect("channel history before publishing");
    assert_eq!(
        history_texts(&before_publish),
        vec!["live channel hello"],
        "an unpublished upload must not appear in history"
    );
    assert!(before_publish
        .messages
        .iter()
        .all(|m| m.attachment.is_none()));

    let caption = "live attachment caption";
    let (events, ok, message) = publish(&mut sender.socket, &upload_entry.id, caption).await;
    assert!(ok, "publishing attachment failed: {message}");
    let live_attachment = find_event(&events, "attachment").clone();
    assert_eq!(live_attachment["channel"], "lobby-voice");
    assert_eq!(live_attachment["uid"], sender.uid.as_str());
    assert_eq!(live_attachment["nickname"], "sender");
    assert_eq!(live_attachment["text"], caption);
    let live_file: FileEntry =
        serde_json::from_value(live_attachment["file"].clone()).expect("attachment event file");
    assert_eq!(live_file, upload_entry);
    let att_seq = live_attachment["seq"]
        .as_i64()
        .expect("realtime Attachment.seq must be serialized");
    let att_created = live_attachment["created_at"]
        .as_i64()
        .expect("realtime Attachment.created_at must be serialized");
    let (published_flag, legacy_flag): (i64, i64) = sql(&f)
        .query_row(
            "SELECT published,legacy FROM attachments WHERE id=?1",
            [upload_entry.id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("attachment row after publish");
    assert_eq!((published_flag, legacy_flag), (1, 0));

    let after_publish = history(&mut observer.socket, "channel", None, Some(100))
        .await
        .expect("channel history after publishing");
    assert_eq!(
        history_texts(&after_publish),
        vec![caption, "live channel hello"]
    );
    let newest = &after_publish.messages[0];
    assert_eq!(newest.seq, att_seq);
    assert_eq!(newest.created_at, att_created);
    assert_eq!(newest.uid, sender.uid);
    assert_eq!(newest.nickname, "sender");
    assert_eq!(newest.text, caption);
    assert_eq!(newest.attachment.as_ref(), Some(&upload_entry));
    assert!(after_publish.raw["messages"][0]["attachment"].is_object());
    assert!(after_publish.raw["messages"][0].get("attachment").is_some());
    assert!(after_publish.messages[1].attachment.is_none());

    // The server broadcast remains the only server-scoped message.
    let server_after = history(&mut observer.socket, "server", None, Some(100))
        .await
        .expect("server history after attachment");
    assert_eq!(history_texts(&server_after), vec!["live server broadcast"]);

    observer.socket.close(None).await.unwrap();
    sender.socket.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn history_persists_channel_server_and_attachment_messages_across_restart() {
    let mut f = Fixture::new().await;
    let sender_key = SigningKey::random(&mut rand::rngs::OsRng);
    let mut sender = f.login_key(&sender_key, "alice").await;
    let sender_uid = sender.uid.clone();
    assert!(f.set_server_caps(&sender.uid, SENDER_CAPS).await);
    let mut observer = f.login_named("bob").await;

    // Channel text.
    let (events, ok, message) = text(&mut sender.socket, "channel", "persisted channel text").await;
    assert!(ok, "sending channel text failed: {message}");
    let live_text = find_event(&events, "text").clone();
    let text_seq = live_text["seq"].as_i64().expect("live text seq");
    let text_created = live_text["created_at"]
        .as_i64()
        .expect("live text created_at");

    // Server broadcast (not part of the channel stream).
    let (events, ok, message) =
        text(&mut sender.socket, "server", "persisted server broadcast").await;
    assert!(ok, "sending server broadcast failed: {message}");
    let live_server = find_event(&events, "server_text").clone();
    let server_seq = live_server["seq"].as_i64().expect("live server seq");
    let server_created = live_server["created_at"]
        .as_i64()
        .expect("live server created_at");

    // Attachment message with caption and a synthetic PNG.
    let png = tiny_png();
    let (status, uploaded) = f
        .upload_attachment(&sender.token, "lobby-voice", "persisted.png", &png)
        .await;
    assert_eq!(status, StatusCode::OK, "upload failed: {uploaded}");
    let entry: FileEntry = serde_json::from_value(uploaded).expect("upload FileEntry");
    let (events, ok, message) = publish(
        &mut sender.socket,
        &entry.id,
        "persisted attachment caption",
    )
    .await;
    assert!(ok, "publishing attachment failed: {message}");
    let live_attachment = find_event(&events, "attachment").clone();
    let att_seq = live_attachment["seq"]
        .as_i64()
        .expect("live attachment seq");
    let att_created = live_attachment["created_at"]
        .as_i64()
        .expect("live attachment created_at");
    assert_eq!(
        live_attachment["file"],
        serde_json::to_value(&entry).unwrap(),
        "live Attachment.file must equal the upload metadata"
    );
    assert!(
        att_seq > text_seq,
        "attachment message follows channel text"
    );
    assert_eq!(
        f.app
            .store
            .chat_settings()
            .await
            .unwrap()
            .attachment_retention_days,
        30,
        "default 30-day retention applies to uploaded attachments"
    );
    let (ready, published_flag, legacy, created): (i64, i64, i64, Option<i64>) = sql(&f)
        .query_row(
            "SELECT ready,published,legacy,created FROM attachments WHERE id=?1",
            [entry.id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("attachment row before restart");
    assert_eq!((ready, published_flag, legacy), (1, 1, 0));
    assert!(created.is_some());
    let linked_messages: i64 = sql(&f)
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE attachment_id=?1",
            [entry.id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        linked_messages, 1,
        "exactly one history row references the attachment"
    );

    // Shut every session down and rebuild the App from the same database.
    sender.socket.close(None).await.unwrap();
    observer.socket.close(None).await.unwrap();
    f.restart().await;

    // Same identity, new nickname: history must keep the nickname stored with
    // each message and the durable high-water timestamp/sequence.
    let mut sender = f.login_key(&sender_key, "alice-again").await;
    assert_eq!(sender.uid, sender_uid, "identity persists across restart");
    let mut observer = f.login_named("bob-again").await;

    let page = history(&mut observer.socket, "channel", None, Some(100))
        .await
        .expect("channel history after restart");
    assert_eq!(page.scope, "channel");
    assert_eq!(page.channel.as_deref(), Some("lobby-voice"));
    assert_eq!(page.next, None, "all channel messages fit on one page");
    assert_eq!(
        history_texts(&page),
        vec!["persisted attachment caption", "persisted channel text"]
    );
    let restored_attachment = &page.messages[0];
    assert_eq!(restored_attachment.seq, att_seq);
    assert_eq!(restored_attachment.created_at, att_created);
    assert_eq!(restored_attachment.uid, sender_uid);
    assert_eq!(
        restored_attachment.nickname, "alice",
        "history keeps the sender nickname captured at write time"
    );
    assert_eq!(restored_attachment.text, "persisted attachment caption");
    assert_eq!(
        restored_attachment.attachment.as_ref(),
        Some(&entry),
        "attachment metadata must be identical after restart"
    );
    let restored_text = &page.messages[1];
    assert_eq!(restored_text.seq, text_seq);
    assert_eq!(restored_text.created_at, text_created);
    assert_eq!(restored_text.uid, sender_uid);
    assert_eq!(restored_text.nickname, "alice");
    assert_eq!(restored_text.text, "persisted channel text");
    assert_eq!(restored_text.attachment, None);

    let server_page = history(&mut observer.socket, "server", None, Some(100))
        .await
        .expect("server history after restart");
    assert_eq!(server_page.channel, None);
    assert_eq!(server_page.next, None);
    assert_eq!(server_page.messages.len(), 1);
    let restored_server = &server_page.messages[0];
    assert_eq!(restored_server.seq, server_seq);
    assert_eq!(restored_server.created_at, server_created);
    assert_eq!(restored_server.uid, sender_uid);
    assert_eq!(restored_server.nickname, "alice");
    assert_eq!(restored_server.text, "persisted server broadcast");
    assert_eq!(restored_server.attachment, None);

    // The attachment object itself still downloads byte-for-byte after restart.
    let ticket_response = f
        .request(
            "POST",
            &format!("/api/ycall/attachments/lobby-voice/{}/ticket", entry.id),
            &sender.token,
            Body::empty(),
        )
        .await;
    assert_eq!(ticket_response.status(), StatusCode::OK);
    let ticket = value(ticket_response).await;
    let download = f
        .request("GET", ticket["path"].as_str().unwrap(), "", Body::empty())
        .await;
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(
        download.into_body().collect().await.unwrap().to_bytes(),
        png
    );

    // A new message after restart sorts above the restored rows and continues
    // the durable sequence/timestamp timeline.
    let (events, ok, message) = text(&mut sender.socket, "channel", "after restart").await;
    assert!(ok, "sending after restart failed: {message}");
    let live_after = find_event(&events, "text").clone();
    let after_seq = live_after["seq"].as_i64().expect("after-restart seq");
    let after_created = live_after["created_at"]
        .as_i64()
        .expect("after-restart created_at");
    assert!(after_seq > att_seq, "new message continues the sequence");
    assert!(
        after_created >= att_created,
        "created_at high-water mark must survive restart"
    );
    let after = history(&mut observer.socket, "channel", None, Some(100))
        .await
        .expect("channel history after a new message");
    assert_eq!(
        history_texts(&after),
        vec![
            "after restart",
            "persisted attachment caption",
            "persisted channel text"
        ]
    );
    assert_eq!(after.messages[0].seq, after_seq);
    assert_eq!(after.messages[0].created_at, after_created);
    assert_eq!(after.messages[1].seq, att_seq);
    assert_eq!(after.messages[2].seq, text_seq);

    observer.socket.close(None).await.unwrap();
    sender.socket.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn history_pagination_defaults_limits_and_cursor_walk() {
    let f = Fixture::new().await;
    let mut reader = f.login_named("reader").await;

    // Empty history still carries every envelope field; channel history has a
    // channel while server history has channel=null.
    let empty = history(&mut reader.socket, "channel", None, None)
        .await
        .expect("empty channel history must succeed");
    assert!(empty.messages.is_empty());
    assert_eq!(empty.next, None);
    assert_eq!(empty.channel.as_deref(), Some("lobby-voice"));
    assert_eq!(empty.scope, "channel");
    assert!(empty.raw["messages"].as_array().unwrap().is_empty());
    assert!(empty.raw.get("next").is_some());
    assert!(empty.raw["next"].is_null());
    let empty_server = history(&mut reader.socket, "server", None, None)
        .await
        .expect("empty server history must succeed");
    assert!(empty_server.messages.is_empty());
    assert_eq!(empty_server.next, None);
    assert_eq!(empty_server.channel, None);
    assert!(empty_server.raw.get("channel").is_some());
    assert!(empty_server.raw["channel"].is_null());
    assert!(empty_server.raw.get("next").is_some());
    assert_eq!(empty_server.scope, "server");

    // Seed 120 channel messages with strictly increasing timestamps.
    let base = 1_700_000_000_000i64;
    {
        let db = sql(&f);
        for index in 0..120 {
            insert_message(
                &db,
                "channel",
                Some("lobby-voice"),
                "seed-user",
                "seed",
                &format!("message {index:03}"),
                base + index * 1000,
            );
        }
    }
    let expected: Vec<i64> = {
        let db = sql(&f);
        let mut statement = db
            .prepare(
                "SELECT seq FROM messages WHERE scope='channel' AND channel='lobby-voice'
                 ORDER BY created_at DESC, seq DESC",
            )
            .unwrap();
        let rows = statement
            .query_map([], |row| row.get::<_, i64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        rows
    };
    assert_eq!(
        expected.len(),
        120,
        "all seeded rows must be visible to SQL"
    );

    // Omitted limit defaults to 50; an explicit null behaves the same.
    let default = history(&mut reader.socket, "channel", None, None)
        .await
        .expect("default page");
    assert_eq!(default.messages.len(), HISTORY_PAGE_DEFAULT);
    assert_eq!(default.messages.first().unwrap().seq, expected[0]);
    assert_eq!(
        default.messages.last().unwrap().seq,
        expected[HISTORY_PAGE_DEFAULT - 1]
    );
    assert!(
        default.next.is_some(),
        "120 messages exceed the default 50-message page"
    );
    let default_cursor = default.next.clone().unwrap();
    let null_limit = history_raw(&mut reader.socket, "channel", None, Some(Value::Null))
        .await
        .expect("explicit null limit");
    assert_eq!(null_limit.messages, default.messages);
    assert_eq!(null_limit.next, Some(default_cursor.clone()));

    // limit=1 and limit=100 (the maximum accepted value) both work.
    let one = history(&mut reader.socket, "channel", None, Some(1))
        .await
        .expect("limit 1");
    assert_eq!(one.messages.len(), 1);
    assert_eq!(one.messages[0].seq, expected[0]);
    assert!(one.next.is_some());

    let maximum = history(
        &mut reader.socket,
        "channel",
        None,
        Some(HISTORY_PAGE_MAX as u16),
    )
    .await
    .expect("limit 100");
    assert_eq!(maximum.messages.len(), HISTORY_PAGE_MAX);
    assert_eq!(maximum.messages.first().unwrap().seq, expected[0]);
    assert_eq!(
        maximum.messages.last().unwrap().seq,
        expected[HISTORY_PAGE_MAX - 1]
    );
    assert!(
        maximum.next.is_some(),
        "120 messages do not fit in a 100-message page"
    );

    // Walking the cursor yields every message exactly once, newest first.
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let page = history(
            &mut reader.socket,
            "channel",
            cursor.as_deref(),
            Some(HISTORY_PAGE_MAX as u16),
        )
        .await
        .expect("cursor page");
        pages += 1;
        assert!(
            !page.messages.is_empty(),
            "non-terminal pages must contain messages"
        );
        seen.extend(page.messages.iter().map(|message| message.seq));
        cursor = page.next.clone();
        if cursor.is_none() {
            assert_eq!(
                page.messages.len(),
                120 - HISTORY_PAGE_MAX,
                "the last page contains the remainder"
            );
            break;
        }
    }
    assert_eq!(pages, 2);
    assert_eq!(
        seen, expected,
        "cursor pagination must yield every message once, newest first"
    );

    // 0 and anything above 100 are rejected without a history event.
    for invalid in [0u16, (HISTORY_PAGE_MAX + 1) as u16, u16::MAX] {
        let error = history(&mut reader.socket, "channel", None, Some(invalid))
            .await
            .expect_err("out-of-range limit must be rejected");
        assert_eq!(error, INVALID_LIMIT, "limit {invalid}");
    }

    // Rejected requests leave the connection and existing cursors usable.
    let rest = history(
        &mut reader.socket,
        "channel",
        Some(&default_cursor),
        Some(HISTORY_PAGE_MAX as u16),
    )
    .await
    .expect("cursor after rejected limits");
    assert_eq!(rest.messages.len(), 120 - HISTORY_PAGE_DEFAULT);
    assert_eq!(
        rest.messages.first().unwrap().seq,
        expected[HISTORY_PAGE_DEFAULT]
    );
    assert_eq!(
        rest.messages.last().unwrap().seq,
        expected[119],
        "the remainder ends at the oldest message"
    );
    assert_eq!(rest.next, None);

    reader.socket.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn channel_history_follows_current_channel_and_revocable_read_messages() {
    let mut f = Fixture::new().await;
    let side = f.create_channel("side").await;
    let base = 1_700_000_300_000i64;
    let (lobby_one, lobby_two, lobby_three, side_one, side_two, server_one, server_two) = {
        let db = sql(&f);
        let lobby_one = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "lobby-one",
            base + 1,
        );
        let lobby_two = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "lobby-two",
            base + 2,
        );
        let lobby_three = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "lobby-three",
            base + 3,
        );
        let side_one = insert_message(
            &db,
            "channel",
            Some(&side),
            "seed",
            "seed",
            "side-secret-one",
            base + 4,
        );
        let side_two = insert_message(
            &db,
            "channel",
            Some(&side),
            "seed",
            "seed",
            "side-secret-two",
            base + 5,
        );
        let server_one =
            insert_message(&db, "server", None, "seed", "seed", "server-one", base + 6);
        let server_two =
            insert_message(&db, "server", None, "seed", "seed", "server-two", base + 7);
        (
            lobby_one,
            lobby_two,
            lobby_three,
            side_one,
            side_two,
            server_one,
            server_two,
        )
    };
    assert!(
        lobby_one < lobby_two
            && lobby_two < lobby_three
            && lobby_three < side_one
            && side_one < side_two
            && side_two < server_one
            && server_one < server_two,
        "seeded sequences must match insertion order"
    );

    let mut alice = f.login_named("alice").await;
    let mut bob = f.login_named("bob").await;

    // Alice starts in lobby. Channel scope returns only lobby messages; server
    // scope returns only server broadcasts.
    let lobby = history(&mut alice.socket, "channel", None, Some(100))
        .await
        .expect("alice lobby history");
    assert_eq!(lobby.scope, "channel");
    assert_eq!(lobby.channel.as_deref(), Some("lobby-voice"));
    assert_eq!(
        history_texts(&lobby),
        vec!["lobby-three", "lobby-two", "lobby-one"]
    );
    assert_eq!(lobby.next, None);
    let server = history(&mut alice.socket, "server", None, Some(100))
        .await
        .expect("alice server history");
    assert_eq!(server.scope, "server");
    assert_eq!(server.channel, None);
    assert_eq!(history_texts(&server), vec!["server-two", "server-one"]);

    // Cursors bound to each stream.
    let lobby_first = history(&mut alice.socket, "channel", None, Some(1))
        .await
        .expect("alice lobby first page");
    assert_eq!(history_texts(&lobby_first), vec!["lobby-three"]);
    let lobby_cursor = lobby_first
        .next
        .clone()
        .expect("older lobby messages remain");
    let server_first = history(&mut alice.socket, "server", None, Some(1))
        .await
        .expect("alice server first page");
    assert_eq!(history_texts(&server_first), vec!["server-two"]);
    let server_cursor = server_first
        .next
        .clone()
        .expect("older server messages remain");

    // A server-scope cursor cannot read channel history, and malformed or
    // tampered cursors are rejected with the same error.
    assert_eq!(
        history(&mut alice.socket, "channel", Some(&server_cursor), None)
            .await
            .unwrap_err(),
        INVALID_CURSOR,
        "server cursor must not be accepted for channel scope"
    );
    assert_eq!(
        history(&mut alice.socket, "channel", Some("not-a-cursor"), None)
            .await
            .unwrap_err(),
        INVALID_CURSOR,
        "garbage cursors must be rejected"
    );
    let mut tampered = lobby_cursor.clone().into_bytes();
    tampered[0] = if tampered[0] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).unwrap();
    assert_eq!(
        history(&mut alice.socket, "channel", Some(&tampered), None)
            .await
            .unwrap_err(),
        INVALID_CURSOR,
        "tampered cursors must be rejected"
    );

    // Bob, an ordinary lobby member, reads only lobby history.
    let bob_lobby = history(&mut bob.socket, "channel", None, Some(100))
        .await
        .expect("bob lobby history");
    assert_eq!(
        history_texts(&bob_lobby),
        vec!["lobby-three", "lobby-two", "lobby-one"]
    );

    // The administrator is bound to the current channel exactly like a member;
    // there is no channel parameter that could select another room.
    let admin_lobby = history(&mut f.administrator.socket, "channel", None, Some(100))
        .await
        .expect("admin lobby history");
    assert_eq!(admin_lobby.channel.as_deref(), Some("lobby-voice"));
    assert_eq!(
        history_texts(&admin_lobby),
        vec!["lobby-three", "lobby-two", "lobby-one"]
    );
    let admin_first = history(&mut f.administrator.socket, "channel", None, Some(1))
        .await
        .expect("admin lobby first page");
    assert_eq!(history_texts(&admin_first), vec!["lobby-three"]);
    let admin_lobby_cursor = admin_first
        .next
        .clone()
        .expect("older lobby messages remain");
    let admin_server = history(&mut f.administrator.socket, "server", None, Some(100))
        .await
        .expect("admin server history");
    assert_eq!(
        history_texts(&admin_server),
        vec!["server-two", "server-one"]
    );

    // Alice switches channel: channel scope now returns only the new channel,
    // while the lobby-bound and server-bound cursors are rejected.
    let (_events, ok, message) = join(&mut alice.socket, &side).await;
    assert!(ok, "alice joining side failed: {message}");
    let side_page = history(&mut alice.socket, "channel", None, Some(100))
        .await
        .expect("alice side history");
    assert_eq!(side_page.channel.as_deref(), Some(side.as_str()));
    assert_eq!(
        history_texts(&side_page),
        vec!["side-secret-two", "side-secret-one"]
    );
    assert_eq!(
        history(&mut alice.socket, "channel", Some(&lobby_cursor), None)
            .await
            .unwrap_err(),
        INVALID_CURSOR,
        "a lobby cursor must not cross into another channel"
    );
    assert_eq!(
        history(&mut alice.socket, "server", Some(&lobby_cursor), None)
            .await
            .unwrap_err(),
        INVALID_CURSOR,
        "a channel cursor must not cross into server scope"
    );
    let side_first = history(&mut alice.socket, "channel", None, Some(1))
        .await
        .expect("alice side first page");
    assert_eq!(history_texts(&side_first), vec!["side-secret-two"]);
    let side_cursor = side_first.next.clone().expect("older side messages remain");
    assert_eq!(
        history(&mut alice.socket, "server", Some(&side_cursor), None)
            .await
            .unwrap_err(),
        INVALID_CURSOR,
        "a side cursor must not cross into server scope"
    );
    let alice_server = history(&mut alice.socket, "server", None, Some(100))
        .await
        .expect("alice server history while in side");
    assert_eq!(
        history_texts(&alice_server),
        vec!["server-two", "server-one"]
    );

    // Admin is still in lobby: a cursor obtained from side is rejected there.
    assert_eq!(
        history(
            &mut f.administrator.socket,
            "channel",
            Some(&side_cursor),
            None
        )
        .await
        .unwrap_err(),
        INVALID_CURSOR,
        "a side cursor must not be accepted while the current channel is lobby"
    );
    let admin_still_lobby = history(&mut f.administrator.socket, "channel", None, Some(100))
        .await
        .expect("admin lobby history again");
    assert_eq!(
        history_texts(&admin_still_lobby),
        vec!["lobby-three", "lobby-two", "lobby-one"]
    );

    // Admin switches to side: only side history is returned and the old lobby
    // cursor is invalid. Administrator status never widens the channel scope.
    let (_events, ok, message) = join(&mut f.administrator.socket, &side).await;
    assert!(ok, "admin joining side failed: {message}");
    let admin_side = history(&mut f.administrator.socket, "channel", None, Some(100))
        .await
        .expect("admin side history");
    assert_eq!(admin_side.channel.as_deref(), Some(side.as_str()));
    assert_eq!(
        history_texts(&admin_side),
        vec!["side-secret-two", "side-secret-one"]
    );
    assert_eq!(
        history(
            &mut f.administrator.socket,
            "channel",
            Some(&admin_lobby_cursor),
            None
        )
        .await
        .unwrap_err(),
        INVALID_CURSOR,
        "the admin's lobby cursor is invalid after switching channels"
    );
    let admin_server_after = history(&mut f.administrator.socket, "server", None, Some(100))
        .await
        .expect("admin server history after switching");
    assert_eq!(
        history_texts(&admin_server_after),
        vec!["server-two", "server-one"]
    );

    // Revoking read_messages in the current channel rejects further channel
    // history on the live socket, while server history remains readable by any
    // authenticated session.
    let restricted = f
        .save_group(
            GroupKind::Channel,
            "history-restricted",
            &["view_channel", "join_voice"],
        )
        .await;
    assert!(
        f.assign_channel_group(&bob.uid, "lobby-voice", &restricted)
            .await,
        "assigning the restricted channel group must succeed"
    );
    let denied = history(&mut bob.socket, "channel", None, None)
        .await
        .expect_err("channel history must be rejected after read_messages is revoked");
    assert_eq!(denied, READ_DENIED);
    let bob_server = history(&mut bob.socket, "server", None, Some(100))
        .await
        .expect("server history stays readable to an authenticated member without read_messages");
    assert_eq!(bob_server.channel, None);
    assert_eq!(history_texts(&bob_server), vec!["server-two", "server-one"]);

    bob.socket.close(None).await.unwrap();
    alice.socket.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn history_hides_unpublished_attachments_and_other_channels_while_server_history_stays_open()
{
    let mut f = Fixture::new().await;
    let side = f.create_channel("side").await;
    let base = 1_700_000_400_000i64;
    let (lobby_seq, side_seq) = {
        let db = sql(&f);
        let lobby_seq = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "lobby-visible",
            base,
        );
        let side_seq = insert_message(
            &db,
            "channel",
            Some(&side),
            "seed",
            "seed",
            "side-only",
            base + 1,
        );
        (lobby_seq, side_seq)
    };
    assert!(lobby_seq < side_seq);

    let uploader_key = SigningKey::random(&mut rand::rngs::OsRng);
    let mut uploader = f.login_key(&uploader_key, "uploader").await;
    assert!(f.set_server_caps(&uploader.uid, SENDER_CAPS).await);
    let mut observer = f.login_named("observer").await;
    let mut restricted = f.login_named("restricted").await;

    // A server broadcast is readable by every authenticated session, including
    // a member whose channel read permission is removed below.
    let (events, ok, message) = text(&mut uploader.socket, "server", "server-visible").await;
    assert!(ok, "sending server broadcast failed: {message}");
    let live_server = find_event(&events, "server_text").clone();
    let server_seq = live_server["seq"].as_i64().expect("server seq");
    let server_created = live_server["created_at"]
        .as_i64()
        .expect("server created_at");

    let restricted_group = f
        .save_group(
            GroupKind::Channel,
            "history-no-read",
            &["view_channel", "join_voice"],
        )
        .await;
    assert!(
        f.assign_channel_group(&restricted.uid, "lobby-voice", &restricted_group)
            .await
    );

    for member in [&mut uploader, &mut observer, &mut f.administrator] {
        let server = history(&mut member.socket, "server", None, Some(100))
            .await
            .expect("server history for an authenticated session");
        assert_eq!(server.channel, None);
        assert_eq!(history_texts(&server), vec!["server-visible"]);
        let newest = &server.messages[0];
        assert_eq!(newest.seq, server_seq);
        assert_eq!(newest.created_at, server_created);
        assert_eq!(newest.attachment, None);
        assert!(server.raw["messages"][0].get("attachment").is_some());
        assert!(server.raw["messages"][0]["attachment"].is_null());
    }

    // Restricted member: channel history is denied, server history is not.
    let restricted_denied = history(&mut restricted.socket, "channel", None, None)
        .await
        .expect_err("a member without read_messages cannot read channel history");
    assert_eq!(restricted_denied, READ_DENIED);
    let restricted_server = history(&mut restricted.socket, "server", None, Some(100))
        .await
        .expect("server history is readable without read_messages");
    assert_eq!(history_texts(&restricted_server), vec!["server-visible"]);

    // Upload a draft attachment. It is stored but unpublished, so it must not
    // appear in any history stream and its id must not leak.
    let png = tiny_png();
    let (status, uploaded) = f
        .upload_attachment(&uploader.token, "lobby-voice", "draft.png", &png)
        .await;
    assert_eq!(status, StatusCode::OK, "upload failed: {uploaded}");
    let draft: FileEntry = serde_json::from_value(uploaded).expect("draft FileEntry");

    let uploader_lobby = history(&mut uploader.socket, "channel", None, Some(100))
        .await
        .expect("uploader lobby history before publish");
    assert_eq!(history_texts(&uploader_lobby), vec!["lobby-visible"]);
    assert!(uploader_lobby
        .messages
        .iter()
        .all(|m| m.attachment.is_none()));
    assert!(
        !uploader_lobby.raw.to_string().contains(&draft.id),
        "unpublished attachment id leaked into channel history"
    );
    let observer_lobby = history(&mut observer.socket, "channel", None, Some(100))
        .await
        .expect("observer lobby history before publish");
    assert_eq!(history_texts(&observer_lobby), vec!["lobby-visible"]);
    assert!(!observer_lobby.raw.to_string().contains(&draft.id));
    let admin_lobby = history(&mut f.administrator.socket, "channel", None, Some(100))
        .await
        .expect("admin lobby history before publish");
    assert_eq!(history_texts(&admin_lobby), vec!["lobby-visible"]);
    assert!(!admin_lobby.raw.to_string().contains(&draft.id));
    let uploader_server = history(&mut uploader.socket, "server", None, Some(100))
        .await
        .expect("server history before publish");
    assert_eq!(history_texts(&uploader_server), vec!["server-visible"]);
    assert!(!uploader_server.raw.to_string().contains(&draft.id));

    // Observer moves to side: channel history shows side content only, never
    // lobby content or the lobby draft; server history stays the same.
    let (_events, ok, message) = join(&mut observer.socket, &side).await;
    assert!(ok, "observer joining side failed: {message}");
    let observer_side = history(&mut observer.socket, "channel", None, Some(100))
        .await
        .expect("observer side history before publish");
    assert_eq!(observer_side.channel.as_deref(), Some(side.as_str()));
    assert_eq!(history_texts(&observer_side), vec!["side-only"]);
    assert!(!observer_side.raw.to_string().contains("lobby-visible"));
    assert!(!observer_side.raw.to_string().contains(&draft.id));
    let observer_server = history(&mut observer.socket, "server", None, Some(100))
        .await
        .expect("observer server history while in side");
    assert_eq!(history_texts(&observer_server), vec!["server-visible"]);

    // Publishing turns the draft into exactly one channel message. It appears
    // in lobby history only, never in side or server history.
    let caption = "published caption";
    let (events, ok, message) = publish(&mut uploader.socket, &draft.id, caption).await;
    assert!(ok, "publishing draft failed: {message}");
    let live_attachment = find_event(&events, "attachment").clone();
    let att_seq = live_attachment["seq"].as_i64().expect("attachment seq");
    let att_created = live_attachment["created_at"]
        .as_i64()
        .expect("attachment created_at");
    assert_eq!(live_attachment["file"]["id"], draft.id.as_str());
    assert_eq!(
        live_attachment["file"],
        serde_json::to_value(&draft).unwrap(),
        "live attachment metadata must equal the published draft"
    );

    let uploader_after = history(&mut uploader.socket, "channel", None, Some(100))
        .await
        .expect("uploader lobby history after publish");
    assert_eq!(
        history_texts(&uploader_after),
        vec![caption, "lobby-visible"]
    );
    let published_message = &uploader_after.messages[0];
    assert_eq!(published_message.seq, att_seq);
    assert_eq!(published_message.created_at, att_created);
    assert_eq!(published_message.attachment.as_ref(), Some(&draft));
    assert!(uploader_after.raw["messages"][0]["attachment"].is_object());
    assert!(uploader_after.messages[1].attachment.is_none());

    let admin_after = history(&mut f.administrator.socket, "channel", None, Some(100))
        .await
        .expect("admin lobby history after publish");
    assert_eq!(history_texts(&admin_after), vec![caption, "lobby-visible"]);
    assert_eq!(admin_after.messages[0].attachment.as_ref(), Some(&draft));
    assert!(
        !admin_after.raw.to_string().contains("side-only"),
        "lobby history must not expose another channel's content"
    );

    let observer_side_after = history(&mut observer.socket, "channel", None, Some(100))
        .await
        .expect("observer side history after publish");
    assert_eq!(history_texts(&observer_side_after), vec!["side-only"]);
    assert!(observer_side_after
        .messages
        .iter()
        .all(|message| message.attachment.is_none()));
    assert!(!observer_side_after.raw.to_string().contains(&draft.id));
    assert!(!observer_side_after.raw.to_string().contains(caption));

    for member in [&mut uploader, &mut observer, &mut f.administrator] {
        let server = history(&mut member.socket, "server", None, Some(100))
            .await
            .expect("server history after publish");
        assert_eq!(
            history_texts(&server),
            vec!["server-visible"],
            "attachment captions stay channel-scoped"
        );
        assert!(server
            .messages
            .iter()
            .all(|message| message.attachment.is_none()));
        assert!(!server.raw.to_string().contains(&draft.id));
    }

    // Revocation survives another member's publish: channel still denied,
    // server history still readable.
    let restricted_after = history(&mut restricted.socket, "channel", None, None)
        .await
        .expect_err("revoked channel read must remain denied");
    assert_eq!(restricted_after, READ_DENIED);
    let restricted_server_after = history(&mut restricted.socket, "server", None, Some(100))
        .await
        .expect("server history remains readable after revocation");
    assert_eq!(
        history_texts(&restricted_server_after),
        vec!["server-visible"]
    );

    restricted.socket.close(None).await.unwrap();
    observer.socket.close(None).await.unwrap();
    uploader.socket.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn history_orders_same_millisecond_by_seq_and_old_pages_stay_stable() {
    let mut f = Fixture::new().await;
    let mut reader = f.login_named("reader").await;
    let base = 1_700_000_100_000i64;

    // created_at is the primary key (newest first); seq DESC breaks ties inside
    // one millisecond. Timestamps deliberately do not follow insertion order.
    let (tie1, tie2, tie3, older1, older2, newest) = {
        let db = sql(&f);
        let tie1 = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "tie-1",
            base,
        );
        let tie2 = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "tie-2",
            base,
        );
        let tie3 = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "tie-3",
            base,
        );
        let older1 = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "older-1",
            base - 1000,
        );
        let older2 = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "older-2",
            base - 1000,
        );
        let newest = insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            "seed",
            "newest",
            base + 1000,
        );
        (tie1, tie2, tie3, older1, older2, newest)
    };
    assert!(tie1 < tie2 && tie2 < tie3);
    assert!(tie3 < older1 && older1 < older2 && older2 < newest);

    let page = history(&mut reader.socket, "channel", None, Some(100))
        .await
        .expect("full ordering page");
    assert_eq!(
        page.messages
            .iter()
            .map(|message| message.seq)
            .collect::<Vec<_>>(),
        vec![newest, tie3, tie2, tie1, older2, older1],
        "newest first, then created_at DESC, seq DESC"
    );
    assert_eq!(
        page.messages
            .iter()
            .map(|message| message.created_at)
            .collect::<Vec<_>>(),
        vec![base + 1000, base, base, base, base - 1000, base - 1000],
        "same-millisecond rows must share one timestamp"
    );
    assert_eq!(page.next, None);

    // A page whose last row is in the middle of the tied millisecond.
    let first = history(&mut reader.socket, "channel", None, Some(3))
        .await
        .expect("first page");
    assert_eq!(
        first
            .messages
            .iter()
            .map(|message| message.seq)
            .collect::<Vec<_>>(),
        vec![newest, tie3, tie2]
    );
    assert_eq!(first.messages[1].created_at, first.messages[2].created_at);
    let cursor = first.next.clone().expect("older rows remain");
    assert!(
        cursor
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "cursor must be unpadded base64url, got {cursor:?}"
    );
    assert!(
        !cursor.contains('=') && !cursor.contains('/') && !cursor.contains('+'),
        "cursor must use the URL-safe alphabet"
    );
    assert!(
        !cursor.contains("lobby-voice"),
        "cursor must not expose the channel name in clear text"
    );

    // A live message arrives after the first page was handed out.
    let sender_key = SigningKey::random(&mut rand::rngs::OsRng);
    let mut sender = f.login_key(&sender_key, "writer").await;
    assert!(f.set_server_caps(&sender.uid, SENDER_CAPS).await);
    let (events, ok, message) = text(&mut sender.socket, "channel", "arrived after page one").await;
    assert!(ok, "sending live text failed: {message}");
    let live = find_event(&events, "text").clone();
    let live_seq = live["seq"].as_i64().expect("live seq");
    let live_created = live["created_at"].as_i64().expect("live created_at");
    assert!(live_seq > newest, "live message gets the next sequence");
    assert!(
        live_created >= base + 1000,
        "live message sorts at or above the newest seeded row"
    );

    // Continuation of the old snapshot: no new message, no duplicates, and the
    // remainder of the tied millisecond stays in seq DESC order.
    let second = history(&mut reader.socket, "channel", Some(&cursor), None)
        .await
        .expect("second page through the old cursor");
    assert_eq!(
        second
            .messages
            .iter()
            .map(|message| message.seq)
            .collect::<Vec<_>>(),
        vec![tie1, older2, older1]
    );
    assert_eq!(second.next, None);
    assert!(second
        .messages
        .iter()
        .all(|message| message.seq != live_seq && message.text != "arrived after page one"));

    // A fresh first page now starts with the live message.
    let refreshed = history(&mut reader.socket, "channel", None, Some(3))
        .await
        .expect("fresh first page");
    assert_eq!(
        refreshed
            .messages
            .iter()
            .map(|message| message.seq)
            .collect::<Vec<_>>(),
        vec![live_seq, newest, tie3]
    );
    assert_eq!(refreshed.messages[0].created_at, live_created);

    // The old cursor is immutable: it still returns exactly the older page.
    let second_again = history(&mut reader.socket, "channel", Some(&cursor), Some(3))
        .await
        .expect("old cursor after new message");
    assert_eq!(
        second_again
            .messages
            .iter()
            .map(|message| message.seq)
            .collect::<Vec<_>>(),
        vec![tie1, older2, older1]
    );
    assert_eq!(second_again.next, None);

    sender.socket.close(None).await.unwrap();
    reader.socket.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn history_byte_budget_truncates_pages_and_keeps_at_least_one_message() {
    let f = Fixture::new().await;
    let mut reader = f.login_named("reader").await;
    let base = 1_700_000_200_000i64;
    let big_text = "x".repeat(4000);

    // 20 maximum-sized text messages: the 48 KiB byte budget binds long before
    // the 100-message limit.
    let mut expected = Vec::new();
    {
        let db = sql(&f);
        for index in 0..20 {
            expected.push(insert_message(
                &db,
                "channel",
                Some("lobby-voice"),
                "seed",
                "seed",
                &big_text,
                base + index,
            ));
        }
    }
    expected.reverse();

    let page = history(&mut reader.socket, "channel", None, Some(100))
        .await
        .expect("byte-budget page");
    assert!(
        !page.messages.is_empty(),
        "a budget-truncated page must keep at least one message"
    );
    assert!(
        page.messages.len() < 20,
        "20 x 4000-byte messages cannot fit into one 48 KiB page"
    );
    assert!(page
        .messages
        .iter()
        .all(|message| message.text.len() == 4000));
    let page_bytes = serde_json::to_vec(&page.raw["messages"]).unwrap().len();
    assert!(
        page_bytes <= HISTORY_PAGE_BYTES,
        "serialized messages array is {page_bytes} bytes, over the 48 KiB budget"
    );
    let cursor = page
        .next
        .clone()
        .expect("byte-budget cut must offer a cursor");

    // The first omitted message must be the one that did not fit.
    let next_page = history(&mut reader.socket, "channel", Some(&cursor), Some(100))
        .await
        .expect("continuation after byte-budget cut");
    assert!(!next_page.messages.is_empty());
    let omitted_bytes = serde_json::to_vec(&next_page.messages[0]).unwrap().len();
    assert!(
        page_bytes + 1 + omitted_bytes > HISTORY_PAGE_BYTES,
        "the next message ({omitted_bytes} bytes) would also have fit into {page_bytes} bytes"
    );

    // Walk the remainder: every page respects the budget and no message is
    // repeated or lost.
    let mut seen: Vec<i64> = page.messages.iter().map(|message| message.seq).collect();
    let mut current = next_page;
    loop {
        let bytes = serde_json::to_vec(&current.raw["messages"]).unwrap().len();
        assert!(
            bytes <= HISTORY_PAGE_BYTES,
            "continuation page is {bytes} bytes, over the 48 KiB budget"
        );
        assert!(
            !current.messages.is_empty(),
            "continuation pages must not be empty"
        );
        seen.extend(current.messages.iter().map(|message| message.seq));
        match current.next.clone() {
            Some(cursor) => {
                current = history(&mut reader.socket, "channel", Some(&cursor), Some(100))
                    .await
                    .expect("next budget page");
            }
            None => break,
        }
    }
    assert_eq!(
        seen, expected,
        "budget pagination must yield every message exactly once, newest first"
    );

    // A single row larger than the whole budget is still returned as a
    // one-message page instead of an empty page, and the cursor continues with
    // the older messages. (A synthetic nickname is the only way to produce such
    // a row: valid API input caps text at 4000 bytes and nicknames at 64 chars.)
    let oversized_seq = {
        let db = sql(&f);
        insert_message(
            &db,
            "channel",
            Some("lobby-voice"),
            "seed",
            &"n".repeat(52_000),
            "oversized-single",
            base + 10_000,
        )
    };
    let huge = history(&mut reader.socket, "channel", None, Some(100))
        .await
        .expect("over-budget first message page");
    assert_eq!(
        huge.messages.len(),
        1,
        "the first message is always included, and nothing else can fit beside it"
    );
    assert_eq!(huge.messages[0].seq, oversized_seq);
    assert_eq!(huge.messages[0].text, "oversized-single");
    let huge_bytes = serde_json::to_vec(&huge.raw["messages"]).unwrap().len();
    assert!(
        huge_bytes > HISTORY_PAGE_BYTES,
        "fixture message ({huge_bytes} bytes) must exceed the budget"
    );
    let huge_cursor = huge
        .next
        .clone()
        .expect("older messages remain after an over-budget single-message page");

    let after_huge = history(&mut reader.socket, "channel", Some(&huge_cursor), Some(100))
        .await
        .expect("continuation after oversized message");
    assert_eq!(
        after_huge.messages.first().unwrap().seq,
        expected[0],
        "the cursor resumes at the newest older message"
    );
    let mut seen_after: Vec<i64> = huge.messages.iter().map(|message| message.seq).collect();
    let mut current = after_huge;
    loop {
        assert!(!current.messages.is_empty());
        assert!(current
            .messages
            .iter()
            .all(|message| message.seq != oversized_seq));
        seen_after.extend(current.messages.iter().map(|message| message.seq));
        match current.next.clone() {
            Some(cursor) => {
                current = history(&mut reader.socket, "channel", Some(&cursor), Some(100))
                    .await
                    .expect("next page after oversized message");
            }
            None => break,
        }
    }
    let mut expected_with_oversized = vec![oversized_seq];
    expected_with_oversized.extend_from_slice(&expected);
    assert_eq!(
        seen_after, expected_with_oversized,
        "all messages remain reachable, starting with the over-budget one"
    );

    reader.socket.close(None).await.unwrap();
    f.close().await;
}
