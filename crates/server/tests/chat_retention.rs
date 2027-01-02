use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{
    io::Cursor,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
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
    permissions::GroupDefaults,
    protocol::{ChatSettings, Event, HistoryMessage, ServerSettings, TextRetention},
    server::{router, spawn_history_task, App},
    store::{AdminActor, Store},
};

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const DAY_MS: i64 = 86_400_000;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn now_secs() -> i64 {
    now_ms().div_euclid(1000)
}

fn png_bytes() -> Vec<u8> {
    let mut encoded = Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8, 6)
        .write_to(&mut encoded, image::ImageFormat::Png)
        .unwrap();
    encoded.into_inner()
}

fn files_root(db: &Path) -> PathBuf {
    let mut root = db.as_os_str().to_owned();
    root.push(".files");
    PathBuf::from(root)
}

fn config(path: PathBuf, origin: String) -> Config {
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
        control_timeout: Duration::from_secs(30),
        legacy_clients: Default::default(),
    }
}

async fn value(response: Response) -> Value {
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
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

async fn login_key(url: &str, key: &SigningKey) -> (Socket, String, String) {
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let mut request = url
        .replace("http://", "ws://")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", "http://localhost:5173".parse().unwrap());
    let (mut socket, _) = connect_async(request).await.unwrap();
    let Event::Challenge {
        server,
        nonce,
        chat_history,
        ..
    } = event(&mut socket).await
    else {
        panic!("challenge")
    };
    assert!(chat_history, "history-capable server expected");
    let audience = url.trim_end_matches("/api/ycall/ws");
    let signature: Signature = key.sign(identity::challenge(&server, &nonce, audience).as_bytes());
    socket
        .send(Message::Text(
            json!({
                "type":"auth","version":1,"audience":audience,"public_key":public,
                "signature":STANDARD.encode(signature.to_bytes()),"nickname":"retention-test","password":""
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let Event::Welcome { session, uid, .. } = event(&mut socket).await else {
        panic!("welcome")
    };
    (socket, session, uid)
}

async fn login(url: &str) -> (Socket, String, String) {
    login_key(url, &SigningKey::random(&mut rand::rngs::OsRng)).await
}

/// Send a raw protocol command and collect every server event up to its Result.
async fn raw_command(socket: &mut Socket, message: Value) -> (bool, String, Vec<Event>) {
    let request = message["request"].as_str().expect("request id").to_owned();
    socket
        .send(Message::Text(message.to_string().into()))
        .await
        .unwrap();
    let mut events = Vec::new();
    loop {
        match event(socket).await {
            Event::Result {
                request: r,
                ok,
                message,
            } if r == request => return (ok, message, events),
            Event::End { message } => {
                panic!("connection ended while waiting for {request}: {message}")
            }
            other => events.push(other),
        }
    }
}

async fn result_command(socket: &mut Socket, message: Value) -> (bool, String) {
    let (ok, message, _) = raw_command(socket, message).await;
    (ok, message)
}

async fn join(socket: &mut Socket, channel: &str) -> (bool, String) {
    result_command(
        socket,
        json!({
            "type":"join",
            "request":format!("join-{}", uuid::Uuid::new_v4()),
            "channel":channel
        }),
    )
    .await
}

async fn publish_attachment(socket: &mut Socket, id: &str, text: &str) -> (bool, String) {
    result_command(
        socket,
        json!({
            "type":"attachment",
            "request":format!("publish-{}", uuid::Uuid::new_v4()),
            "file":id,
            "text":text
        }),
    )
    .await
}

async fn history(
    socket: &mut Socket,
    scope: &str,
    limit: Option<u16>,
) -> (Vec<HistoryMessage>, Option<String>) {
    let request = format!("history-{}", uuid::Uuid::new_v4());
    let mut command = json!({"type":"history","request":request,"scope":scope});
    if let Some(limit) = limit {
        command["limit"] = json!(limit);
    }
    socket
        .send(Message::Text(command.to_string().into()))
        .await
        .unwrap();
    let mut page = None;
    loop {
        match event(socket).await {
            Event::History {
                request: r,
                messages,
                next,
                ..
            } if r == request => page = Some((messages, next)),
            Event::Result {
                request: r,
                ok,
                message,
            } if r == request => {
                assert!(ok, "history request failed: {message}");
                return page.expect("history response event missing");
            }
            Event::End { message } => {
                panic!("connection ended while waiting for history: {message}")
            }
            _ => {}
        }
    }
}

fn insert_text(
    db: &Connection,
    scope: &str,
    channel: Option<&str>,
    text: &str,
    created_at: i64,
) -> i64 {
    db.execute(
        "INSERT INTO messages(scope,channel,uid,nickname,text,attachment_id,created_at)
         VALUES(?1,?2,'seed','seed',?3,NULL,?4)",
        params![scope, channel, text, created_at],
    )
    .unwrap();
    db.last_insert_rowid()
}

#[allow(clippy::too_many_arguments)]
fn insert_attachment(
    db: &Connection,
    root: &Path,
    id: &str,
    channel: &str,
    created_ms: i64,
    ready: i64,
    published: i64,
    legacy: i64,
    with_object: bool,
    with_thumbnail: bool,
) {
    let created = created_ms.div_euclid(1000);
    db.execute(
        "INSERT INTO attachments(id,channel,name,owner,size,ready,published,created,kind,mime,width,height,legacy)
         VALUES(?1,?2,?3,'seed-owner',4,?4,?5,?6,'image','image/png',8,6,?7)",
        params![
            id,
            channel,
            format!("seed-{id}.png"),
            ready,
            published,
            created,
            legacy
        ],
    )
    .unwrap();
    if with_object {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(root.join(id), b"seed").unwrap();
    }
    if with_thumbnail {
        db.execute(
            "INSERT INTO attachment_thumbnails(attachment_id,mime,width,height,bytes,created_at)
             VALUES(?1,'image/jpeg',8,6,X'FFD8FFE0',?2)",
            params![id, created],
        )
        .unwrap();
    }
}

fn insert_attachment_message(
    db: &Connection,
    channel: &str,
    attachment_id: &str,
    text: &str,
    created_at: i64,
) -> i64 {
    db.execute(
        "INSERT INTO messages(scope,channel,uid,nickname,text,attachment_id,created_at)
         VALUES('channel',?1,'seed-owner','seed-owner',?2,?3,?4)",
        params![channel, text, attachment_id, created_at],
    )
    .unwrap();
    db.last_insert_rowid()
}

struct Booted {
    app: Arc<App>,
    socket: Socket,
    token: String,
    uid: String,
    administrator: Socket,
    admin_uid: String,
    task: tokio::task::JoinHandle<()>,
}

async fn boot(db: &Path, admin_key: &SigningKey, fresh: bool) -> Booted {
    let store = Store::open(db).unwrap();
    if fresh {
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
        store
            .init_admin(
                STANDARD.encode(admin_key.verifying_key().to_encoded_point(false).as_bytes()),
            )
            .await
            .unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = App::new(config(db.to_path_buf(), origin.clone()), store)
        .await
        .unwrap();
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
    let (administrator, _, admin_uid) = login_key(&url, admin_key).await;
    let (socket, token, uid) = login(&url).await;
    Booted {
        app,
        socket,
        token,
        uid,
        administrator,
        admin_uid,
        task,
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    db_path: PathBuf,
    admin_key: SigningKey,
    app: Arc<App>,
    socket: Socket,
    token: String,
    uid: String,
    administrator: tokio::sync::Mutex<Socket>,
    admin_uid: String,
    task: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("server.sqlite3");
        let admin_key = SigningKey::random(&mut rand::rngs::OsRng);
        let booted = boot(&db_path, &admin_key, true).await;
        Self::assemble(dir, db_path, admin_key, booted)
    }

    fn assemble(
        dir: tempfile::TempDir,
        db_path: PathBuf,
        admin_key: SigningKey,
        booted: Booted,
    ) -> Self {
        Self {
            _dir: dir,
            db_path,
            admin_key,
            app: booted.app,
            socket: booted.socket,
            token: booted.token,
            uid: booted.uid,
            administrator: tokio::sync::Mutex::new(booted.administrator),
            admin_uid: booted.admin_uid,
            task: booted.task,
        }
    }

    fn db(&self) -> Connection {
        let connection = Connection::open(&self.db_path).unwrap();
        connection.busy_timeout(Duration::from_secs(5)).unwrap();
        connection
    }

    fn root(&self) -> PathBuf {
        files_root(&self.db_path)
    }

    fn object_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = std::fs::read_dir(self.root())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != ".lock")
            .collect();
        ids.sort();
        ids
    }

    fn count(&self, sql: &str) -> i64 {
        self.db().query_row(sql, [], |row| row.get(0)).unwrap()
    }

    fn scalar(&self, sql: &str, params: impl rusqlite::Params) -> i64 {
        self.db().query_row(sql, params, |row| row.get(0)).unwrap()
    }

    async fn wait_for<F: FnMut() -> bool>(&self, mut condition: F, what: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if condition() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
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

    async fn upload_attachment(
        &self,
        channel: &str,
        name: &str,
        bytes: Vec<u8>,
        token: &str,
    ) -> String {
        let response = self
            .request(
                "PUT",
                &format!("/api/ycall/attachments/{channel}/{name}"),
                token,
                Body::from(bytes),
            )
            .await;
        let status = response.status();
        let body = value(response).await;
        assert_eq!(status, StatusCode::OK, "attachment upload failed: {body}");
        body["id"].as_str().unwrap().to_owned()
    }

    async fn upload_png(&self, channel: &str, name: &str, token: &str) -> String {
        self.upload_attachment(channel, name, png_bytes(), token)
            .await
    }

    async fn upload_channel_file(&self, channel: &str, name: &str, token: &str) -> String {
        let response = self
            .request(
                "PUT",
                &format!("/api/ycall/files/{channel}/{name}"),
                token,
                Body::from("channel file"),
            )
            .await;
        let status = response.status();
        let body = value(response).await;
        assert_eq!(status, StatusCode::OK, "channel file upload failed: {body}");
        body["id"].as_str().unwrap().to_owned()
    }

    /// Create a private server group holding `capabilities` and assign it to
    /// `uid`, mirroring the fixture in tests/files.rs.
    async fn grant(&self, uid: &str, capabilities: &[&str]) {
        let config = self
            .app
            .store
            .permission_config(AdminActor::Local)
            .await
            .unwrap();
        let id = config
            .groups
            .iter()
            .find(|group| group.name == uid)
            .map(|group| group.id.clone());
        let mut granted = vec![
            "view_channel",
            "subscribe",
            "join_voice",
            "read_messages",
            "list_files",
        ];
        granted.extend_from_slice(capabilities);
        let (ok, message) = self
            .admin(json!({
                "type":"save_group",
                "config":{"id":id,"kind":"server","name":uid,"capabilities":granted,"assignable":[]}
            }))
            .await;
        assert!(ok, "save_group for {uid}: {message}");
        let group = self
            .app
            .store
            .permission_config(AdminActor::Local)
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|group| group.name == uid)
            .unwrap();
        let (ok, message) = self
            .admin(json!({"type":"server_groups","uid":uid,"groups":[group.id]}))
            .await;
        assert!(ok, "assign group for {uid}: {message}");
    }

    async fn admin(&self, command: Value) -> (bool, String) {
        let (ok, message, _) = self.admin_events(command).await;
        (ok, message)
    }

    async fn admin_events(&self, command: Value) -> (bool, String, Vec<Event>) {
        let mut socket = self.administrator.lock().await;
        let request = format!("manage-{}", uuid::Uuid::new_v4());
        socket
            .send(Message::Text(
                json!({"type":"manage","request":request,"command":command})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let mut events = Vec::new();
        loop {
            match event(&mut socket).await {
                Event::Result {
                    request: r,
                    ok,
                    message,
                } if r == request => return (ok, message, events),
                Event::End { message } => {
                    panic!("administrator connection ended: {message}")
                }
                other => events.push(other),
            }
        }
    }

    async fn admin_raw(&self, message: Value) -> (bool, String, Vec<Event>) {
        let mut socket = self.administrator.lock().await;
        raw_command(&mut socket, message).await
    }

    async fn admin_settings(&self) -> ServerSettings {
        let mut socket = self.administrator.lock().await;
        let request = format!("settings-{}", uuid::Uuid::new_v4());
        socket
            .send(Message::Text(
                json!({"type":"server_settings","request":request})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let mut settings = None;
        loop {
            match event(&mut socket).await {
                Event::ServerSettings {
                    request: r,
                    settings: current,
                } if r == request => settings = Some(current),
                Event::Result {
                    request: r,
                    ok,
                    message,
                } if r == request => {
                    assert!(ok, "server_settings failed: {message}");
                    return settings.expect("server settings response missing");
                }
                Event::End { message } => {
                    panic!("administrator connection ended: {message}")
                }
                _ => {}
            }
        }
    }

    async fn create_channel(&self, name: &str, kind: &str, lifetime: &str) -> String {
        let (ok, message) = self
            .admin(json!({
                "type":"configure_channel",
                "config":{
                    "id":null,
                    "name":name,
                    "kind":kind,
                    "lifetime":lifetime,
                    "after":null,
                    "make_default":false,
                    "password":{"mode":"keep"}
                }
            }))
            .await;
        assert!(ok, "create channel {name}: {message}");
        self.app
            .store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|channel| channel.name == name)
            .expect("created channel")
            .id
    }

    async fn shutdown(&mut self) {
        let _ = self.socket.close(None).await;
        let _ = self.administrator.get_mut().close(None).await;
        self.app.drain().await.unwrap();
        let task = std::mem::replace(&mut self.task, tokio::spawn(async {}));
        task.await.unwrap();
    }

    async fn start(&mut self) {
        let booted = boot(&self.db_path, &self.admin_key, false).await;
        self.app = booted.app;
        self.socket = booted.socket;
        self.token = booted.token;
        self.uid = booted.uid;
        *self.administrator.get_mut() = booted.administrator;
        self.admin_uid = booted.admin_uid;
        self.task = booted.task;
    }

    async fn restart(&mut self) {
        self.shutdown().await;
        self.start().await;
    }

    async fn close(mut self) {
        self.shutdown().await;
    }

    /// Invariants expected once a cleanup round (or startup recovery) settled:
    /// no message points at a missing/unpublished attachment, no thumbnail
    /// outlives its attachment, no pending rows remain, and every object file is
    /// tracked by exactly one ready row (and vice versa).
    fn assert_history_consistent(&self) {
        let db = self.db();
        let dangling: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM messages m
                 WHERE m.attachment_id IS NOT NULL AND NOT EXISTS (
                     SELECT 1 FROM attachments a
                     WHERE a.id=m.attachment_id AND a.ready=1 AND a.published=1
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            dangling, 0,
            "messages must not reference missing or unpublished attachments"
        );
        let orphan_thumbnails: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM attachment_thumbnails t
                 WHERE NOT EXISTS (
                     SELECT 1 FROM attachments a WHERE a.id=t.attachment_id AND a.ready=1
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            orphan_thumbnails, 0,
            "thumbnails must not outlive attachments"
        );
        let pending: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM attachments WHERE ready<=0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pending, 0, "pending attachment rows must be resolved");
        let pending_files: i64 = db
            .query_row("SELECT COUNT(*) FROM files WHERE ready<=0", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            pending_files, 0,
            "pending channel file rows must be resolved"
        );
        let mut statement = db
            .prepare(
                "SELECT id FROM files WHERE ready=1
                 UNION ALL SELECT id FROM attachments WHERE ready=1",
            )
            .unwrap();
        let mut tracked: Vec<String> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        tracked.sort();
        assert_eq!(
            self.object_ids(),
            tracked,
            "every object must be tracked and every ready row must have an object"
        );
    }
}

#[tokio::test]
async fn chat_settings_are_validated_audited_pushed_and_persisted_across_restart() {
    let mut f = Fixture::new().await;
    let defaults = ChatSettings::default();
    assert_eq!(defaults.attachment_max_bytes, 25 * 1024 * 1024);
    assert_eq!(defaults.text_retention, TextRetention::Keep);
    assert_eq!(defaults.attachment_retention_days, 30);
    assert_eq!(
        f.admin_settings().await.chat,
        defaults,
        "a fresh database exposes the documented defaults"
    );

    // Saving chat settings is an administrator operation.
    let (ok, message) = result_command(
        &mut f.socket,
        json!({
            "type":"manage",
            "request":"member-chat-settings",
            "command":{
                "type":"chat_settings",
                "settings":{
                    "attachment_max_bytes":1048576,
                    "text_retention":{"mode":"days","days":7},
                    "attachment_retention_days":0
                }
            }
        }),
    )
    .await;
    assert!(!ok);
    assert_eq!(message, "需要管理员权限");
    assert_eq!(f.app.store.chat_settings().await.unwrap(), defaults);
    assert_eq!(
        f.count("SELECT COUNT(*) FROM audit WHERE action='chat_settings'"),
        0
    );

    // Every retention field is validated before anything is written or audited.
    for (settings, expected) in [
        (
            json!({"attachment_max_bytes":1023,"text_retention":{"mode":"keep"},"attachment_retention_days":30}),
            "聊天附件上限需在 1024–1073741824 字节之间",
        ),
        (
            json!({"attachment_max_bytes":1073741825,"text_retention":{"mode":"keep"},"attachment_retention_days":30}),
            "聊天附件上限需在 1024–1073741824 字节之间",
        ),
        (
            json!({"attachment_max_bytes":1048576,"text_retention":{"mode":"days","days":0},"attachment_retention_days":30}),
            "文字保留天数需在 1–3650 之间",
        ),
        (
            json!({"attachment_max_bytes":1048576,"text_retention":{"mode":"days","days":3651},"attachment_retention_days":30}),
            "文字保留天数需在 1–3650 之间",
        ),
        (
            json!({"attachment_max_bytes":1048576,"text_retention":{"mode":"recent_per_channel","limit":0},"attachment_retention_days":30}),
            "每频道保留条数需在 1–1000000 之间",
        ),
        (
            json!({"attachment_max_bytes":1048576,"text_retention":{"mode":"recent_per_channel","limit":1000001},"attachment_retention_days":30}),
            "每频道保留条数需在 1–1000000 之间",
        ),
        (
            json!({"attachment_max_bytes":1048576,"text_retention":{"mode":"keep"},"attachment_retention_days":3651}),
            "附件保留天数需为 0–3650（0 表示永久保留）",
        ),
    ] {
        let (ok, message) = f
            .admin(json!({"type":"chat_settings","settings":settings}))
            .await;
        assert!(!ok, "{settings} must be rejected");
        assert_eq!(message, expected, "{settings}");
    }
    assert_eq!(f.app.store.chat_settings().await.unwrap(), defaults);
    assert_eq!(
        f.count("SELECT COUNT(*) FROM audit WHERE action='chat_settings'"),
        0
    );
    assert_eq!(f.admin_settings().await.chat, defaults);

    // Boundary values are accepted.
    let boundary = ChatSettings {
        attachment_max_bytes: 1024,
        text_retention: TextRetention::Days { days: 3650 },
        attachment_retention_days: 0,
    };
    let (ok, message) = f
        .admin(json!({"type":"chat_settings","settings":&boundary}))
        .await;
    assert!(ok, "{message}");
    assert_eq!(f.app.store.chat_settings().await.unwrap(), boundary);

    // A valid save commits, audits the signed-in administrator, pushes
    // `ServerSettings.chat` to administrators and refreshes the live cache.
    let expected = ChatSettings {
        attachment_max_bytes: 2 * 1024 * 1024,
        text_retention: TextRetention::Days { days: 7 },
        attachment_retention_days: 14,
    };
    let (ok, message, events) = f
        .admin_events(json!({"type":"chat_settings","settings":&expected}))
        .await;
    assert!(ok, "{message}");
    let pushes: Vec<&ServerSettings> = events
        .iter()
        .filter_map(|event| match event {
            Event::ServerSettings { request, settings } if request.is_empty() => Some(settings),
            _ => None,
        })
        .collect();
    assert_eq!(
        pushes.len(),
        1,
        "the saved chat settings are published once"
    );
    assert_eq!(pushes[0].chat, expected);
    let stored: ChatSettings = serde_json::from_str(
        &f.db()
            .query_row(
                "SELECT value FROM config WHERE key='chat_settings'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stored, expected);
    assert_eq!(f.app.store.chat_settings().await.unwrap(), expected);
    assert_eq!(f.admin_settings().await.chat, expected);
    let audit: Vec<(String, String)> = {
        let db = f.db();
        let mut statement = db
            .prepare("SELECT actor,target FROM audit WHERE action='chat_settings' ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(
        audit,
        vec![
            (f.admin_uid.clone(), "server".to_owned()),
            (f.admin_uid.clone(), "server".to_owned()),
        ],
        "each accepted save is audited with action=chat_settings target=server"
    );

    // A rejected change after a successful save leaves the cache and audit log alone.
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":1048576,
                "text_retention":{"mode":"recent_per_channel","limit":0},
                "attachment_retention_days":30
            }
        }))
        .await;
    assert!(!ok);
    assert_eq!(message, "每频道保留条数需在 1–1000000 之间");
    assert_eq!(f.admin_settings().await.chat, expected);
    assert_eq!(
        f.count("SELECT COUNT(*) FROM audit WHERE action='chat_settings'"),
        2
    );

    // The saved settings survive a full server restart and reappear in
    // `ServerSettings.chat` without being reseeded from the environment.
    f.restart().await;
    assert_eq!(
        f.admin_settings().await.chat,
        expected,
        "persisted chat settings survive restart"
    );
    assert_eq!(f.app.store.chat_settings().await.unwrap(), expected);
    f.close().await;
}

#[tokio::test]
async fn changing_chat_settings_wakes_the_history_task_without_waiting_for_its_interval() {
    let mut f = Fixture::new().await;
    let now = now_ms();
    // A pending row proves when the immediate startup pass has finished; the
    // task is then parked waiting for its (one hour) ticker or a notify.
    let pending_id = uuid::Uuid::new_v4().to_string();
    {
        let db = f.db();
        insert_attachment(
            &db,
            &f.root(),
            &pending_id,
            "lobby-voice",
            now - 10 * DAY_MS,
            -1,
            1,
            0,
            true,
            false,
        );
    }
    let task = spawn_history_task(f.app.clone(), Duration::from_secs(3600));
    f.wait_for(
        || {
            f.scalar(
                "SELECT COUNT(*) FROM attachments WHERE id=?1",
                [&pending_id],
            ) == 0
                && !f.root().join(&pending_id).exists()
        },
        "the initial history pass to finish",
    )
    .await;

    {
        let db = f.db();
        insert_text(
            &db,
            "channel",
            Some("lobby-voice"),
            "wake-old-channel",
            now - 2 * DAY_MS,
        );
        insert_text(&db, "server", None, "wake-old-server", now - 2 * DAY_MS);
        insert_text(&db, "channel", Some("lobby-voice"), "wake-new-channel", now);
        insert_text(&db, "server", None, "wake-new-server", now);
    }
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":0
            }
        }))
        .await;
    assert!(ok, "{message}");
    // The ticker is one hour away; only notify_one() can trigger this cleanup.
    let started = std::time::Instant::now();
    f.wait_for(
        || f.count("SELECT COUNT(*) FROM messages WHERE text LIKE 'wake-old-%'") == 0,
        "the settings change to wake the history task",
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "cleanup must not wait for the periodic interval"
    );
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE text LIKE 'wake-new-%'"),
        2
    );
    assert!(!f.root().join(&pending_id).exists());

    f.shutdown().await;
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("history task must exit when shutdown is cancelled")
        .unwrap();
}

#[tokio::test]
async fn text_retention_keep_preserves_old_channel_and_server_text() {
    let f = Fixture::new().await;
    let now = now_ms();
    {
        let db = f.db();
        insert_text(
            &db,
            "channel",
            Some("lobby-voice"),
            "keep-old-channel",
            now - 30 * DAY_MS,
        );
        insert_text(&db, "channel", Some("lobby-voice"), "keep-new-channel", now);
        insert_text(&db, "server", None, "keep-old-server", now - 30 * DAY_MS);
        insert_text(&db, "server", None, "keep-new-server", now);
    }
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"keep"},
                "attachment_retention_days":0
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages"),
        4,
        "Keep retains old text in both channel and server streams"
    );
    assert_eq!(
        f.count(
            "SELECT COUNT(*) FROM messages WHERE text IN ('keep-old-channel','keep-old-server')"
        ),
        2
    );
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn text_retention_days_expires_only_old_pure_text_in_channel_and_server_streams() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files"]).await;
    // A real attachment message, backdated well past the text cutoff.
    let attachment = f.upload_png("lobby-voice", "retained.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &attachment, "kept-caption").await;
    assert!(ok, "{message}");
    let now = now_ms();
    {
        let db = f.db();
        db.execute(
            "UPDATE messages SET created_at=?1 WHERE attachment_id=?2",
            params![now - 5 * DAY_MS, attachment],
        )
        .unwrap();
        db.execute(
            "UPDATE attachments SET created=?1 WHERE id=?2",
            params![now_secs() - 5 * 86400, attachment],
        )
        .unwrap();
        insert_text(
            &db,
            "channel",
            Some("lobby-voice"),
            "old-channel",
            now - 2 * DAY_MS,
        );
        insert_text(&db, "channel", Some("lobby-voice"), "new-channel", now);
        insert_text(&db, "server", None, "old-server", now - 2 * DAY_MS);
        insert_text(&db, "server", None, "new-server", now);
    }
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":0
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    let texts: Vec<String> = {
        let db = f.db();
        let mut statement = db
            .prepare("SELECT text FROM messages ORDER BY text")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(
        texts,
        vec!["kept-caption", "new-channel", "new-server"],
        "old pure text expires in both streams; attachment messages are never text-expired"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=1",
            [&attachment]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&attachment]
        ),
        1
    );
    assert!(f.root().join(&attachment).exists());
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn text_retention_recent_per_channel_applies_per_channel_and_to_the_server_stream() {
    let f = Fixture::new().await;
    let second = f.create_channel("second", "text", "permanent").await;
    let now = now_ms();
    let attachment = uuid::Uuid::new_v4().to_string();
    {
        let db = f.db();
        for (index, text) in ["lobby-a1", "lobby-a2", "lobby-a3", "lobby-a4"]
            .into_iter()
            .enumerate()
        {
            insert_text(
                &db,
                "channel",
                Some("lobby-voice"),
                text,
                now - (4 - index as i64) * DAY_MS,
            );
        }
        for (index, text) in ["second-b1", "second-b2", "second-b3"]
            .into_iter()
            .enumerate()
        {
            insert_text(
                &db,
                "channel",
                Some(&second),
                text,
                now - (3 - index as i64) * DAY_MS,
            );
        }
        for (index, text) in ["server-s1", "server-s2", "server-s3", "server-s4"]
            .into_iter()
            .enumerate()
        {
            insert_text(&db, "server", None, text, now - (4 - index as i64) * DAY_MS);
        }
        // The oldest message in the lobby is an attachment message. It must
        // neither count toward the retained text limit nor be deleted by it.
        insert_attachment(
            &db,
            &f.root(),
            &attachment,
            "lobby-voice",
            now - 10 * DAY_MS,
            1,
            1,
            0,
            true,
            true,
        );
        insert_attachment_message(
            &db,
            "lobby-voice",
            &attachment,
            "lobby-attachment",
            now - 10 * DAY_MS,
        );
    }
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"recent_per_channel","limit":2},
                "attachment_retention_days":0
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    let texts: Vec<String> = {
        let db = f.db();
        let mut statement = db
            .prepare("SELECT text FROM messages ORDER BY text")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(
        texts,
        vec![
            "lobby-a3",
            "lobby-a4",
            "lobby-attachment",
            "second-b2",
            "second-b3",
            "server-s3",
            "server-s4",
        ],
        "each channel keeps its newest two text messages and the server stream keeps its newest two"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1",
            [&attachment]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&attachment]
        ),
        1
    );
    assert!(f.root().join(&attachment).exists());
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn attachment_retention_days_deletes_whole_message_object_and_thumbnail() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files"]).await;
    let expired = f.upload_png("lobby-voice", "expired.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &expired, "expired caption").await;
    assert!(ok, "{message}");
    let kept = f.upload_png("lobby-voice", "kept.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &kept, "kept caption").await;
    assert!(ok, "{message}");
    let now = now_ms();
    {
        let db = f.db();
        db.execute(
            "UPDATE messages SET created_at=?1 WHERE attachment_id=?2",
            params![now - 3 * DAY_MS, expired],
        )
        .unwrap();
        // attachments.created is stored in seconds; make the metadata old too.
        db.execute(
            "UPDATE attachments SET created=created-?1 WHERE id=?2",
            params![3 * 86400, expired],
        )
        .unwrap();
    }
    // Preconditions: the expired attachment is published with a thumbnail and object.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=1",
            [&expired]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&expired]
        ),
        1
    );
    assert!(f.root().join(&expired).exists());

    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":1
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();

    // The expired attachment message disappears in full: caption, row,
    // thumbnail blob and object file.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE attachment_id=?1 OR text='expired caption'",
            [&expired]
        ),
        0
    );
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM attachments WHERE id=?1", [&expired]),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&expired]
        ),
        0
    );
    assert!(!f.root().join(&expired).exists());

    // The fresh attachment message, caption, object and thumbnail remain.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE attachment_id=?1 AND text='kept caption'",
            [&kept]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=1",
            [&kept]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&kept]
        ),
        1
    );
    assert!(f.root().join(&kept).exists());

    // History only exposes the retained message, still with its attachment metadata.
    let (messages, next) = history(&mut f.socket, "channel", None).await;
    assert!(next.is_none());
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].text, "kept caption");
    let attachment = messages[0].attachment.as_ref().expect("attachment entry");
    assert_eq!(attachment.id, kept);
    assert_eq!(attachment.thumbnail.as_ref().unwrap().width, 8);
    assert_eq!(attachment.thumbnail.as_ref().unwrap().height, 6);
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn attachment_retention_zero_keeps_old_attachments_and_text_policy_never_expires_them() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files"]).await;
    let forever = f.upload_png("lobby-voice", "forever.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &forever, "forever caption").await;
    assert!(ok, "{message}");
    let now = now_ms();
    {
        let db = f.db();
        db.execute(
            "UPDATE messages SET created_at=?1 WHERE attachment_id=?2",
            params![now - 400 * DAY_MS, forever],
        )
        .unwrap();
        db.execute(
            "UPDATE attachments SET created=?1 WHERE id=?2",
            params![now_secs() - 400 * 86400, forever],
        )
        .unwrap();
        // An old pure text message shows that the text policy did run this round.
        insert_text(
            &db,
            "channel",
            Some("lobby-voice"),
            "old-pure-text",
            now - 2 * DAY_MS,
        );
    }
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":0
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE text='old-pure-text'"),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE attachment_id=?1 AND text='forever caption'",
            [&forever]
        ),
        1,
        "text retention never deletes attachment messages"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=1 AND legacy=0",
            [&forever]
        ),
        1,
        "attachment_retention_days=0 keeps old attachments forever"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&forever]
        ),
        1
    );
    assert!(f.root().join(&forever).exists());
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn channel_files_are_untouched_by_history_retention() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files", "upload"]).await;
    let file = f
        .upload_channel_file("lobby-voice", "keep.txt", &f.token)
        .await;
    let attachment = f.upload_png("lobby-voice", "expire.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &attachment, "expired caption").await;
    assert!(ok, "{message}");
    let now = now_ms();
    {
        let db = f.db();
        db.execute(
            "UPDATE files SET created=?1 WHERE id=?2",
            params![now_secs() - 400 * 86400, file],
        )
        .unwrap();
        db.execute(
            "UPDATE messages SET created_at=?1 WHERE attachment_id=?2",
            params![now - 3 * DAY_MS, attachment],
        )
        .unwrap();
        db.execute(
            "UPDATE attachments SET created=created-?1 WHERE id=?2",
            params![3 * 86400, attachment],
        )
        .unwrap();
    }
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":1
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    // The old message attachment expires...
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1",
            [&attachment]
        ),
        0
    );
    assert!(!f.root().join(&attachment).exists());
    // ...while the channel file row and object are outside history cleanup.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM files WHERE id=?1 AND ready=1",
            [&file]
        ),
        1
    );
    assert!(f.root().join(&file).exists());
    let page = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    let listed = page["files"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], file.as_str());
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn unpublished_attachments_older_than_a_day_are_cleaned_within_the_grace_period() {
    let f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files"]).await;
    let old_image = f.upload_png("lobby-voice", "draft-old.png", &f.token).await;
    let young_image = f
        .upload_png("lobby-voice", "draft-young.png", &f.token)
        .await;
    let old_text = f
        .upload_attachment("lobby-voice", "draft-old.txt", b"draft".to_vec(), &f.token)
        .await;
    let now_s = now_secs();
    {
        let db = f.db();
        db.execute(
            "UPDATE attachments SET created=?1 WHERE id=?2",
            params![now_s - 25 * 3600, old_image],
        )
        .unwrap();
        db.execute(
            "UPDATE attachments SET created=?1 WHERE id=?2",
            params![now_s - 25 * 3600, old_text],
        )
        .unwrap();
        db.execute(
            "UPDATE attachments SET created=?1 WHERE id=?2",
            params![now_s - 23 * 3600, young_image],
        )
        .unwrap();
    }
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=0",
            [&old_image]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&old_image]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&young_image]
        ),
        1
    );
    // Both retention policies are permissive: only the 24h unpublished grace applies.
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"keep"},
                "attachment_retention_days":0
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    for id in [&old_image, &old_text] {
        assert_eq!(
            f.scalar("SELECT COUNT(*) FROM attachments WHERE id=?1", [id]),
            0,
            "unpublished attachment older than 24h must be removed"
        );
        assert_eq!(
            f.scalar(
                "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
                [id]
            ),
            0
        );
        assert!(!f.root().join(id).exists());
    }
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=0",
            [&young_image]
        ),
        1,
        "a draft inside the 24h grace period is kept"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&young_image]
        ),
        1
    );
    assert!(f.root().join(&young_image).exists());
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn v16_attachments_migrate_to_legacy_and_are_never_retained_or_published() {
    // Build a real v17 database, strip the v17 schema down to the v16 shape and
    // set `user_version=16`, then let the ordinary startup path migrate it.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy.sqlite3");
    let admin_key = SigningKey::random(&mut rand::rngs::OsRng);
    let store = Store::open(&db_path).unwrap();
    store
        .init_admin(STANDARD.encode(admin_key.verifying_key().to_encoded_point(false).as_bytes()))
        .await
        .unwrap();
    drop(store);
    let root = files_root(&db_path);
    let now_s = now_secs();
    let old_published = uuid::Uuid::new_v4().to_string();
    let old_unpublished = uuid::Uuid::new_v4().to_string();
    let recent_legacy = uuid::Uuid::new_v4().to_string();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "DROP INDEX IF EXISTS attachments_cleanup;
             DROP TABLE IF EXISTS messages;
             DROP TABLE IF EXISTS attachment_thumbnails;
             ALTER TABLE attachments DROP COLUMN legacy;
             ALTER TABLE attachments DROP COLUMN kind;
             ALTER TABLE attachments DROP COLUMN mime;
             ALTER TABLE attachments DROP COLUMN width;
             ALTER TABLE attachments DROP COLUMN height;
             PRAGMA user_version=16;",
        )
        .unwrap();
        std::fs::create_dir_all(&root).unwrap();
        for (id, published, created) in [
            (&old_published, 1, now_s - 40 * 86400),
            (&old_unpublished, 0, now_s - 40 * 86400),
            (&recent_legacy, 0, now_s),
        ] {
            conn.execute(
                "INSERT INTO attachments(id,channel,name,owner,size,ready,published,created)
                 VALUES(?1,'lobby',?2,'v16-owner',4,1,?3,?4)",
                params![id, format!("legacy-{id}.png"), published, created],
            )
            .unwrap();
            std::fs::write(root.join(id), b"v16").unwrap();
        }
    }
    let booted = boot(&db_path, &admin_key, false).await;
    let mut f = Fixture::assemble(dir, db_path, admin_key, booted);
    let legacy: Vec<i64> = {
        let db = f.db();
        let mut statement = db.prepare("SELECT legacy FROM attachments").unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(legacy.len(), 3);
    assert!(
        legacy.iter().all(|value| *value == 1),
        "v16 attachments are marked legacy=1 by migration"
    );
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages"),
        0,
        "v16 attachments never enter history"
    );

    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":1
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    // Neither retention nor the unpublished-24h rule touches legacy attachments.
    for id in [&old_published, &old_unpublished, &recent_legacy] {
        assert_eq!(
            f.scalar(
                "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND legacy=1",
                [id]
            ),
            1,
            "legacy attachment {id} must survive retention"
        );
        assert!(f.root().join(id).exists());
    }
    assert_eq!(f.count("SELECT COUNT(*) FROM messages"), 0);
    assert_eq!(f.count("SELECT COUNT(*) FROM attachment_thumbnails"), 0);

    // Publishing a legacy attachment is rejected and leaves history untouched.
    for id in [&old_published, &old_unpublished, &recent_legacy] {
        let (ok, message, _) = f
            .admin_raw(json!({
                "type":"attachment",
                "request":format!("legacy-{id}"),
                "file":id,
                "text":"must not publish"
            }))
            .await;
        assert!(!ok, "legacy attachment {id} must not be publishable");
        assert_eq!(message, "附件不存在、尚未上传完成、不属于你或已发布");
    }
    assert_eq!(f.count("SELECT COUNT(*) FROM messages"), 0);
    let (messages, next) = history(&mut f.socket, "channel", None).await;
    assert!(
        messages.is_empty(),
        "legacy attachments are not part of history"
    );
    assert!(next.is_none());
    assert_eq!(f.count("SELECT COUNT(*) FROM messages"), 0);
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn history_cleanup_drains_multiple_batches_and_leaves_no_orphans() {
    let f = Fixture::new().await;
    let now = now_ms();
    let root = f.root();
    {
        let mut db = f.db();
        let tx = db.transaction().unwrap();
        // More than two full 100-row batches of pure text...
        for index in 0..230 {
            insert_text(
                &tx,
                "channel",
                Some("lobby-voice"),
                &format!("old-text-{index:03}"),
                now - 5 * DAY_MS + index as i64,
            );
        }
        // ...and more than one batch of attachment messages, each with an
        // object and a thumbnail.
        for index in 0..115 {
            let id = uuid::Uuid::new_v4().to_string();
            insert_attachment(
                &tx,
                &root,
                &id,
                "lobby-voice",
                now - 5 * DAY_MS + index as i64,
                1,
                1,
                0,
                true,
                true,
            );
            insert_attachment_message(
                &tx,
                "lobby-voice",
                &id,
                &format!("old-attachment-{index:03}"),
                now - 5 * DAY_MS + index as i64,
            );
        }
        insert_text(&tx, "channel", Some("lobby-voice"), "fresh-text", now);
        insert_text(&tx, "server", None, "fresh-server", now);
        tx.commit().unwrap();
    }
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":1
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages"),
        2,
        "one round drains every batch and leaves only fresh messages"
    );
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE text IN ('fresh-text','fresh-server')"),
        2
    );
    assert_eq!(f.count("SELECT COUNT(*) FROM attachments"), 0);
    assert_eq!(f.count("SELECT COUNT(*) FROM attachment_thumbnails"), 0);
    assert!(
        f.object_ids().is_empty(),
        "every expired object is removed: {:?}",
        f.object_ids()
    );
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn pending_attachment_cleanup_survives_a_failed_object_deletion_and_retries() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files"]).await;
    let blocked = f.upload_png("lobby-voice", "blocked.png", &f.token).await;
    let missing = f.upload_png("lobby-voice", "missing.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &blocked, "blocked caption").await;
    assert!(ok, "{message}");
    let (ok, message) = publish_attachment(&mut f.socket, &missing, "missing caption").await;
    assert!(ok, "{message}");
    // Crash window: the messages are already gone and both rows are pending.
    {
        let db = f.db();
        db.execute(
            "DELETE FROM messages WHERE attachment_id IN (?1,?2)",
            params![blocked, missing],
        )
        .unwrap();
        db.execute(
            "UPDATE attachments SET ready=-1 WHERE id IN (?1,?2)",
            params![blocked, missing],
        )
        .unwrap();
    }
    // One object is already missing. The other path is now a directory, so
    // remove_file fails even though the logical object is already gone.
    std::fs::remove_file(f.root().join(&missing)).unwrap();
    std::fs::remove_file(f.root().join(&blocked)).unwrap();
    std::fs::create_dir(f.root().join(&blocked)).unwrap();
    // Old pure text must still be expired even though one pending object cannot
    // be removed; a stuck attachment must not stall the rest of the round.
    let now = now_ms();
    insert_text(
        &f.db(),
        "channel",
        Some("lobby-voice"),
        "old-text-during-failed-pending",
        now - 2 * DAY_MS,
    );
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":0
            }
        }))
        .await;
    assert!(ok, "{message}");
    f.app.maintain_history().await.unwrap();
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE text='old-text-during-failed-pending'"),
        0,
        "retention continues after a pending object deletion fails"
    );

    // A pending row whose object is already missing is finalized immediately.
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM attachments WHERE id=?1", [&missing]),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&missing]
        ),
        0
    );
    assert!(!f.root().join(&missing).exists());

    // A failed object deletion keeps the durable pending marker (and its
    // thumbnail) for the next maintenance round or startup. No message dangles.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=-1",
            [&blocked]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&blocked]
        ),
        1
    );
    assert_eq!(f.count("SELECT COUNT(*) FROM messages"), 0);
    assert!(f.root().join(&blocked).is_dir());

    // Once the object path can be removed, the next round finishes cleanup.
    std::fs::remove_dir(f.root().join(&blocked)).unwrap();
    f.app.maintain_history().await.unwrap();
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM attachments WHERE id=?1", [&blocked]),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&blocked]
        ),
        0
    );
    assert!(!f.root().join(&blocked).exists());
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn startup_recovery_cleans_pending_attachments_and_repairs_history_references() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files"]).await;
    // Real uploads give us valid objects and thumbnails to corrupt afterwards.
    let with_object = f.upload_png("lobby-voice", "p-object.png", &f.token).await;
    let missing_object = f.upload_png("lobby-voice", "p-missing.png", &f.token).await;
    let blocked_object = f.upload_png("lobby-voice", "p-blocked.png", &f.token).await;
    let unpublished = f.upload_png("lobby-voice", "u.png", &f.token).await;
    let valid = f.upload_png("lobby-voice", "v.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &valid, "valid-caption").await;
    assert!(ok, "{message}");
    f.shutdown().await;

    let now = now_ms();
    let old_secs = now_secs() - 40 * 86400;
    {
        let db = f.db();
        // Pending states as a crash between message deletion and object removal
        // leaves them: `ready=-1` with the message already gone (or still there).
        for (id, message_text) in [
            (&with_object, None),
            (&missing_object, Some("pending-missing")),
            (&blocked_object, Some("pending-blocked")),
        ] {
            db.execute(
                "UPDATE attachments SET ready=-1, published=1, created=?1 WHERE id=?2",
                params![old_secs, id],
            )
            .unwrap();
            if let Some(text) = message_text {
                insert_attachment_message(&db, "lobby-voice", id, text, now - 3 * DAY_MS);
            }
        }
        // An old, ready but unpublished attachment whose message must not
        // outlive it after reference repair.
        db.execute(
            "UPDATE attachments SET created=?1 WHERE id=?2",
            params![old_secs, unpublished],
        )
        .unwrap();
        insert_attachment_message(
            &db,
            "lobby-voice",
            &unpublished,
            "unpublished-message",
            now - 3 * DAY_MS,
        );
        // A message whose attachment row does not exist at all.
        insert_attachment_message(
            &db,
            "lobby-voice",
            &uuid::Uuid::new_v4().to_string(),
            "dangling-message",
            now - 3 * DAY_MS,
        );
        // An orphan thumbnail with no attachment row.
        db.execute(
            "INSERT INTO attachment_thumbnails(attachment_id,mime,width,height,bytes,created_at)
             VALUES(?1,'image/jpeg',1,1,X'FF',?2)",
            params![uuid::Uuid::new_v4().to_string(), old_secs],
        )
        .unwrap();
    }
    // One object is already gone; one is replaced by a directory so its
    // deletion fails during startup.
    std::fs::remove_file(f.root().join(&missing_object)).unwrap();
    std::fs::remove_file(f.root().join(&blocked_object)).unwrap();
    std::fs::create_dir(f.root().join(&blocked_object)).unwrap();
    f.start().await;

    // Files::open finalized the pending rows whose objects could be removed.
    for id in [&with_object, &missing_object] {
        assert_eq!(
            f.scalar("SELECT COUNT(*) FROM attachments WHERE id=?1", [id]),
            0,
            "startup must finalize pending attachment {id}"
        );
        assert!(!f.root().join(id).exists());
    }
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&missing_object]
        ),
        0
    );
    // A locked object stays pending, but its already-deleted message and
    // thumbnail are repaired.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=-1",
            [&blocked_object]
        ),
        1
    );
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE text='pending-blocked'"),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&blocked_object]
        ),
        0
    );
    assert!(f.root().join(&blocked_object).is_dir());
    // Messages pointing at an unpublished or missing attachment are repaired.
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE text='unpublished-message'"),
        0
    );
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE text='dangling-message'"),
        0
    );
    // The orphan thumbnail is removed. The unpublished attachment row itself
    // stays until the next retention round.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=0",
            [&unpublished]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&unpublished]
        ),
        1
    );
    // Valid history survived the restart and is readable.
    let (messages, next) = history(&mut f.socket, "channel", None).await;
    assert!(next.is_none());
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].text, "valid-caption");
    assert_eq!(messages[0].attachment.as_ref().unwrap().id, valid);

    // Release the blocked object. `Files::open` retries pending deletions on the
    // next startup and finalizes the row that previously failed.
    std::fs::remove_dir(f.root().join(&blocked_object)).unwrap();
    f.restart().await;
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1",
            [&blocked_object]
        ),
        0,
        "Files::open retries a pending attachment whose earlier object deletion failed"
    );
    assert!(!f.root().join(&blocked_object).exists());
    // The next maintenance round expires the old unpublished draft.
    f.app.maintain_history().await.unwrap();
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1",
            [&unpublished]
        ),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&unpublished]
        ),
        0
    );
    assert!(!f.root().join(&unpublished).exists());
    assert_eq!(f.count("SELECT COUNT(*) FROM messages"), 1);
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1",
            [&valid]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&valid]
        ),
        1
    );
    assert!(f.root().join(&valid).exists());
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn chat_sends_and_history_reads_keep_working_during_a_cleanup_round() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files"]).await;
    let now = now_ms();
    let root = f.root();
    let blocked_pending = uuid::Uuid::new_v4().to_string();
    {
        let mut db = f.db();
        let tx = db.transaction().unwrap();
        for index in 0..220 {
            insert_text(
                &tx,
                "channel",
                Some("lobby-voice"),
                &format!("expired-text-{index:03}"),
                now - 5 * DAY_MS + index as i64,
            );
        }
        for index in 0..180 {
            let id = uuid::Uuid::new_v4().to_string();
            insert_attachment(
                &tx,
                &root,
                &id,
                "lobby-voice",
                now - 5 * DAY_MS + index as i64,
                1,
                1,
                0,
                true,
                true,
            );
            insert_attachment_message(
                &tx,
                "lobby-voice",
                &id,
                &format!("expired-attachment-{index:03}"),
                now - 5 * DAY_MS + index as i64,
            );
        }
        // A pending object whose path is a directory makes the cleanup round
        // spend its retry budget without holding SQLite; live chat must still
        // proceed during that window and during the retention batches after it.
        insert_attachment(
            &tx,
            &root,
            &blocked_pending,
            "lobby-voice",
            now - 10 * DAY_MS,
            -1,
            1,
            0,
            false,
            false,
        );
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir(root.join(&blocked_pending)).unwrap();
        tx.commit().unwrap();
    }
    // A fresh attachment uploaded before cleanup starts; it is published while
    // the cleanup is deleting the seeded rows and objects.
    let fresh = f
        .upload_png("lobby-voice", "concurrent.png", &f.token)
        .await;
    let (ok, message) = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{
                "attachment_max_bytes":26214400,
                "text_retention":{"mode":"days","days":1},
                "attachment_retention_days":1
            }
        }))
        .await;
    assert!(ok, "{message}");
    let cleaner = {
        let app = f.app.clone();
        tokio::spawn(async move { app.maintain_history().await })
    };

    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"during-1","text":"during-1"}),
    )
    .await;
    assert!(ok, "{message}");
    assert!(
        !cleaner.is_finished(),
        "the cleanup round must still be running while live chat is served"
    );
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"during-2","text":"during-2"}),
    )
    .await;
    assert!(ok, "{message}");
    let (first_page, _) = history(&mut f.socket, "channel", Some(100)).await;
    assert!(!first_page.is_empty());
    let (ok, message) = publish_attachment(&mut f.socket, &fresh, "during-attachment").await;
    assert!(ok, "{message}");
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"during-3","text":"during-3"}),
    )
    .await;
    assert!(ok, "{message}");
    let (second_page, _) = history(&mut f.socket, "channel", Some(100)).await;
    assert!(second_page.iter().any(|message| message.text == "during-1"));
    assert!(second_page.iter().any(|message| message.text == "during-2"));
    assert!(second_page.iter().any(|message| message.text == "during-3"));
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"ping","request":"during-ping"}),
    )
    .await;
    assert!(ok, "{message}");
    cleaner.await.unwrap().unwrap();
    // The blocked pending object is the only attachment row left; after the
    // retry delay it is still a durable `ready=-1` marker.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=-1",
            [&blocked_pending]
        ),
        1
    );
    assert_eq!(f.count("SELECT COUNT(*) FROM messages"), 4);
    assert!(f.root().join(&blocked_pending).is_dir());
    std::fs::remove_dir(f.root().join(&blocked_pending)).unwrap();
    f.app.maintain_history().await.unwrap();

    // Cleanup removed all seeded history; sends and reads during the round are intact.
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE text LIKE 'expired-%'"),
        0
    );
    assert_eq!(f.count("SELECT COUNT(*) FROM messages"), 4);
    let (messages, next) = history(&mut f.socket, "channel", None).await;
    assert!(next.is_none());
    let texts: Vec<&str> = messages
        .iter()
        .map(|message| message.text.as_str())
        .collect();
    assert_eq!(
        texts,
        vec!["during-3", "during-attachment", "during-2", "during-1"]
    );
    assert_eq!(messages[1].attachment.as_ref().unwrap().id, fresh);
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=1",
            [&fresh]
        ),
        1
    );
    assert_eq!(f.count("SELECT COUNT(*) FROM attachments"), 1);
    assert_eq!(f.count("SELECT COUNT(*) FROM attachment_thumbnails"), 1);
    assert_eq!(f.object_ids(), vec![fresh.clone()]);
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn explicit_channel_deletion_cascades_history_and_attachments_with_audit_while_files_block_it(
) {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files", "upload", "delete_files"])
        .await;

    // Deleting a channel is an administrator operation and the default channel
    // can never be deleted.
    let (ok, message) = result_command(
        &mut f.socket,
        json!({
            "type":"manage",
            "request":"member-delete-default",
            "command":{"type":"delete_channel","id":"lobby-voice"}
        }),
    )
    .await;
    assert!(!ok);
    assert_eq!(message, "权限不足");
    let (ok, message) = f
        .admin(json!({"type":"delete_channel","id":"lobby-voice"}))
        .await;
    assert!(!ok);
    assert_eq!(message, "不能删除默认频道");
    assert_eq!(
        f.count("SELECT COUNT(*) FROM channels WHERE id='lobby-voice'"),
        1
    );

    // A permanent text channel with a pure text message, a published attachment
    // message, an unpublished new attachment and a legacy v16 attachment.
    let doomed = f.create_channel("doomed", "text", "permanent").await;
    let (ok, message) = join(&mut f.socket, &doomed).await;
    assert!(ok, "{message}");
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"doomed-text","text":"doomed text"}),
    )
    .await;
    assert!(ok, "{message}");
    let published = f.upload_png(&doomed, "published.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &published, "doomed caption").await;
    assert!(ok, "{message}");
    let pending = f.upload_png(&doomed, "pending.png", &f.token).await;
    let legacy = uuid::Uuid::new_v4().to_string();
    {
        let db = f.db();
        insert_attachment(
            &db,
            &f.root(),
            &legacy,
            &doomed,
            now_ms() - 10 * DAY_MS,
            1,
            0,
            1,
            true,
            false,
        );
    }
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE channel=?1",
            [&doomed]
        ),
        3
    );
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM messages WHERE channel=?1", [&doomed]),
        2
    );

    let (ok, message) = f.admin(json!({"type":"delete_channel","id":&doomed})).await;
    assert!(ok, "{message}");
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM channels WHERE id=?1", [&doomed]),
        0
    );
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM messages WHERE channel=?1", [&doomed]),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE channel=?1",
            [&doomed]
        ),
        0
    );
    // Deletion covers every attachment kind, including the legacy row, and
    // removes objects and thumbnails.
    for id in [&published, &pending, &legacy] {
        assert_eq!(
            f.scalar("SELECT COUNT(*) FROM attachments WHERE id=?1", [id]),
            0
        );
        assert_eq!(
            f.scalar(
                "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
                [id]
            ),
            0
        );
        assert!(!f.root().join(id).exists());
    }
    let audits: Vec<(String, String, String)> = {
        let db = f.db();
        let mut statement = db
            .prepare(
                "SELECT actor,action,target FROM audit
                 WHERE action IN ('delete_channel','delete_channel_history') ORDER BY id",
            )
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(
        audits,
        vec![
            (
                f.admin_uid.clone(),
                "delete_channel".to_owned(),
                doomed.clone()
            ),
            (
                f.admin_uid.clone(),
                "delete_channel_history".to_owned(),
                format!("{doomed} messages=2 attachments=3")
            ),
        ],
        "explicit channel deletion audits both the channel and the removed history counts"
    );

    // The former occupant returns to the default channel and can chat there.
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"after-delete","text":"back in lobby"}),
    )
    .await;
    assert!(ok, "{message}");
    assert_eq!(
        f.count(
            "SELECT COUNT(*) FROM messages WHERE channel='lobby-voice' AND text='back in lobby'"
        ),
        1
    );

    // Channel files still block explicit deletion: the channel, its message and
    // its file are left untouched by the failed attempt.
    let blocked = f.create_channel("blocked", "text", "permanent").await;
    let (ok, message) = join(&mut f.socket, &blocked).await;
    assert!(ok, "{message}");
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"blocked-text","text":"blocked text"}),
    )
    .await;
    assert!(ok, "{message}");
    let blocked_attachment = f.upload_png(&blocked, "blocked.png", &f.token).await;
    let (ok, message) =
        publish_attachment(&mut f.socket, &blocked_attachment, "blocked caption").await;
    assert!(ok, "{message}");
    let file = f.upload_channel_file(&blocked, "keep.txt", &f.token).await;
    let (ok, message) = f
        .admin(json!({"type":"delete_channel","id":&blocked}))
        .await;
    assert!(!ok);
    assert_eq!(message, "频道中有频道文件，不能删除");
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM channels WHERE id=?1", [&blocked]),
        1
    );
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM messages WHERE channel=?1", [&blocked]),
        2
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND published=1",
            [&blocked_attachment]
        ),
        1,
        "a rejected channel deletion must not mark its attachments pending"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&blocked_attachment]
        ),
        1
    );
    assert!(f.root().join(&blocked_attachment).exists());
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM files WHERE id=?1 AND ready=1",
            [&file]
        ),
        1
    );
    assert!(f.root().join(&file).exists());

    // Once the channel file is deleted through the file API, deletion succeeds.
    let response = f
        .request(
            "DELETE",
            &format!("/api/ycall/files/{blocked}/{file}"),
            &f.token,
            Body::empty(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let (ok, message) = f
        .admin(json!({"type":"delete_channel","id":&blocked}))
        .await;
    assert!(ok, "{message}");
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM channels WHERE id=?1", [&blocked]),
        0
    );
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM messages WHERE channel=?1", [&blocked]),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE channel=?1",
            [&blocked]
        ),
        0
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&blocked_attachment]
        ),
        0
    );
    assert!(!f.root().join(&blocked_attachment).exists());
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM files WHERE id=?1", [&file]),
        0
    );
    assert!(!f.root().join(&file).exists());
    let history_audits: Vec<String> = {
        let db = f.db();
        let mut statement = db
            .prepare("SELECT target FROM audit WHERE action='delete_channel_history' ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(
        history_audits,
        vec![
            format!("{doomed} messages=2 attachments=3"),
            format!("{blocked} messages=2 attachments=1")
        ],
        "the rejected deletion wrote no history audit entry"
    );
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn temporary_channel_cleanup_removes_history_and_new_attachments() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files"]).await;
    // History in the default channel must survive another channel's cleanup.
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"lobby-text","text":"lobby stays"}),
    )
    .await;
    assert!(ok, "{message}");
    let temporary = f.create_channel("temp-room", "text", "temporary").await;
    let (ok, message) = join(&mut f.socket, &temporary).await;
    assert!(ok, "{message}");
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"temp-text","text":"temp text"}),
    )
    .await;
    assert!(ok, "{message}");
    let published = f.upload_png(&temporary, "temp.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &published, "temp caption").await;
    assert!(ok, "{message}");
    let unpublished = f
        .upload_png(&temporary, "temp-unpublished.png", &f.token)
        .await;
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE channel=?1",
            [&temporary]
        ),
        2
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE channel=?1",
            [&temporary]
        ),
        2
    );

    // The last member leaves: the temporary channel, its messages and all of
    // its (new) attachments are removed, including the unpublished draft.
    let (ok, message) = join(&mut f.socket, "lobby-voice").await;
    assert!(ok, "{message}");
    f.wait_for(
        || {
            f.scalar("SELECT COUNT(*) FROM channels WHERE id=?1", [&temporary]) == 0
                && f.scalar(
                    "SELECT COUNT(*) FROM attachments WHERE channel=?1",
                    [&temporary],
                ) == 0
                && f.scalar(
                    "SELECT COUNT(*) FROM messages WHERE channel=?1",
                    [&temporary],
                ) == 0
        },
        "temporary channel cleanup (channel, history and attachments) to finish",
    )
    .await;
    for id in [&published, &unpublished] {
        assert_eq!(
            f.scalar("SELECT COUNT(*) FROM attachments WHERE id=?1", [id]),
            0
        );
        assert_eq!(
            f.scalar(
                "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
                [id]
            ),
            0
        );
        assert!(!f.root().join(id).exists());
    }
    assert_eq!(
        f.count("SELECT COUNT(*) FROM messages WHERE channel='lobby-voice' AND text='lobby stays'"),
        1
    );
    let (messages, next) = history(&mut f.socket, "channel", None).await;
    assert!(next.is_none());
    assert_eq!(
        messages
            .iter()
            .map(|message| message.text.as_str())
            .collect::<Vec<_>>(),
        vec!["lobby stays"]
    );
    f.assert_history_consistent();
    f.close().await;
}

#[tokio::test]
async fn temporary_channel_cleanup_skips_channels_with_channel_files_or_legacy_attachments() {
    let mut f = Fixture::new().await;
    f.grant(&f.uid, &["text", "attach_files", "upload", "delete_files"])
        .await;

    // 1) A channel file protects the temporary channel until the file is gone.
    let with_file = f.create_channel("temp-files", "text", "temporary").await;
    let (ok, message) = join(&mut f.socket, &with_file).await;
    assert!(ok, "{message}");
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"file-protected-text","text":"file-protected text"}),
    )
    .await;
    assert!(ok, "{message}");
    let file = f
        .upload_channel_file(&with_file, "keep.txt", &f.token)
        .await;
    let protected = f.upload_png(&with_file, "protected.png", &f.token).await;
    let (ok, message) = publish_attachment(&mut f.socket, &protected, "protected caption").await;
    assert!(ok, "{message}");
    let (ok, message) = join(&mut f.socket, "lobby-voice").await;
    assert!(ok, "{message}");
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM channels WHERE id=?1", [&with_file]),
        1,
        "a channel file keeps the temporary channel"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM files WHERE id=?1 AND ready=1",
            [&file]
        ),
        1
    );
    assert!(f.root().join(&file).exists());
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE channel=?1 AND text='file-protected text'",
            [&with_file]
        ),
        1,
        "history in a file-protected temporary channel is not deleted"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE channel=?1",
            [&with_file]
        ),
        1,
        "a file-protected temporary channel keeps its new attachments"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE channel=?1 AND text='protected caption'",
            [&with_file]
        ),
        1
    );
    // Rejoin, delete the channel file, leave again: cleanup may now run.
    let (ok, message) = join(&mut f.socket, &with_file).await;
    assert!(ok, "{message}");
    let response = f
        .request(
            "DELETE",
            &format!("/api/ycall/files/{with_file}/{file}"),
            &f.token,
            Body::empty(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let (ok, message) = join(&mut f.socket, "lobby-voice").await;
    assert!(ok, "{message}");
    f.wait_for(
        || {
            f.scalar("SELECT COUNT(*) FROM channels WHERE id=?1", [&with_file]) == 0
                && f.scalar(
                    "SELECT COUNT(*) FROM attachments WHERE channel=?1",
                    [&with_file],
                ) == 0
                && f.scalar(
                    "SELECT COUNT(*) FROM messages WHERE channel=?1",
                    [&with_file],
                ) == 0
        },
        "file-protected temporary channel to be removed after its file deletion",
    )
    .await;
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM files WHERE id=?1", [&file]),
        0
    );
    assert!(!f.root().join(&file).exists());
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE channel=?1",
            [&with_file]
        ),
        0,
        "history goes with the temporary channel once its file protection is gone"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&protected]
        ),
        0
    );
    assert!(!f.root().join(&protected).exists());

    // 2) A legacy v16 attachment protects the temporary channel, including
    // against startup cleanup.
    let with_legacy = f.create_channel("temp-legacy", "text", "temporary").await;
    let legacy = uuid::Uuid::new_v4().to_string();
    {
        let db = f.db();
        insert_attachment(
            &db,
            &f.root(),
            &legacy,
            &with_legacy,
            now_ms() - 400 * DAY_MS,
            1,
            0,
            1,
            true,
            true,
        );
    }
    let (ok, message) = join(&mut f.socket, &with_legacy).await;
    assert!(ok, "{message}");
    let (ok, message) = result_command(
        &mut f.socket,
        json!({"type":"text","request":"legacy-protected-text","text":"legacy-protected text"}),
    )
    .await;
    assert!(ok, "{message}");
    let (ok, message) = join(&mut f.socket, "lobby-voice").await;
    assert!(ok, "{message}");
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM channels WHERE id=?1", [&with_legacy]),
        1,
        "a legacy attachment keeps the temporary channel"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND legacy=1",
            [&legacy]
        ),
        1
    );
    assert!(f.root().join(&legacy).exists());
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE channel=?1 AND text='legacy-protected text'",
            [&with_legacy]
        ),
        1,
        "history in a legacy-protected temporary channel is not deleted"
    );
    // App::new calls cleanup_channels(None) before Files::open; the legacy row
    // still protects the channel, and Files::open leaves ready legacy objects alone.
    f.restart().await;
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM channels WHERE id=?1", [&with_legacy]),
        1,
        "startup cleanup skips legacy-protected temporary channels"
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachments WHERE id=?1 AND ready=1 AND legacy=1",
            [&legacy]
        ),
        1
    );
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&legacy]
        ),
        1
    );
    assert!(f.root().join(&legacy).exists());
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM messages WHERE channel=?1",
            [&with_legacy]
        ),
        1,
        "startup cleanup leaves the legacy-protected channel and its history untouched"
    );
    f.assert_history_consistent();
    f.close().await;
}
