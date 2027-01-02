//! Channel-model protocol/session tests at the raw WebSocket frame level.
//!
//! Legacy frames are built exactly like `client-chat-c4` sends them (old Auth
//! shape, no `channel_model`, old command shapes) and the returned raw JSON is
//! checked without using server protocol types for the legacy path. v2 frames
//! opt in with `channel_model: 2` only after observing the Challenge bit.

use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures::{SinkExt, StreamExt};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};
use ycall_server::{
    config::{Config, LegacyClients},
    identity,
    permissions::{Capability, Capability::*, GroupInput, GroupKind},
    protocol::{
        ChannelKind, ChannelLifetime, ChannelPasswordChange, ChannelUpdate, FileLimits,
        ManagementCommand,
    },
    server::{router, App},
    store::{AdminActor, Store},
};

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const LEGACY_DENIED: &str = "客户端版本过旧，请升级后连接";
const UNSUPPORTED_MODEL: &str = "不支持的频道模型版本";
const TEXT_JOIN_REJECTED: &str = "文字频道不能加入，请查看该频道";
const NO_VOICE_REJECTED: &str = "当前未加入语音频道，请先加入语音频道";
const LEGACY_MODEL_REJECTED: &str = "此连接使用旧版频道模型，请升级客户端后重新连接";
const TEXT_VIEW_VOICE_REJECTED: &str = "只能查看文字频道，不能查看语音频道";
const TEXT_TARGET_UNAVAILABLE: &str = "频道不存在或没有访问权限";
const TEXT_REQUIRED: &str = "请指定目标频道";
const TEXT_SEND_VOICE_REJECTED: &str = "语音频道不支持发送文字";
const ATTACHMENT_SEND_VOICE_REJECTED: &str = "语音频道不支持发送附件";
const TEXT_VIEW_PERMISSION_REJECTED: &str = "没有查看此频道消息的权限";
const TEXT_READ_PERMISSION_REJECTED: &str = "没有读取此频道消息的权限";
const TEXT_PASSWORD_REQUIRED: &str = "此频道需要密码，请先查看该频道并输入密码";
const TEXT_NOT_VIEWING: &str = "当前未查看该频道，请先查看该频道";
const SERVER_TEXT_CHANNEL_REJECTED: &str = "服务器消息不能指定频道";
const SERVER_HISTORY_CHANNEL_REJECTED: &str = "服务器历史不能指定频道";
const TEXT_VIEW_CLEARED_PASSWORD: &str = "频道密码已更改，请重新查看";
const TEXT_VIEW_CLEARED_DELETED: &str = "频道已删除";
const TEXT_VIEW_RATE_REJECTED: &str = "切换文字频道过于频繁，请稍后再试";
const MESSAGE_RATE_REJECTED: &str = "发送过于频繁，请稍后再试";
const HISTORY_RATE_REJECTED: &str = "历史请求过于频繁，请稍后再试";

fn key() -> (SigningKey, String) {
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    (key, public)
}

fn uid_of(public: &str) -> String {
    identity::key(public).unwrap().0
}
fn tiny_png() -> Vec<u8> {
    let image = image::RgbImage::from_pixel(8, 8, image::Rgb([10, 20, 30]));
    let mut bytes = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(image)
        .write_to(&mut bytes, image::ImageFormat::Png)
        .unwrap();
    bytes.into_inner()
}

struct TestServer {
    _temp: tempfile::TempDir,
    app: Arc<App>,
    url: String,
    audience: String,
    task: tokio::task::JoinHandle<()>,
}

struct Admin {
    key: SigningKey,
    public: String,
    uid: String,
}

async fn admin_credentials(store: &Store) -> Admin {
    let (key, public) = key();
    let uid = store.init_admin(public.clone()).await.unwrap();
    Admin { key, public, uid }
}

fn temp_store() -> (tempfile::TempDir, Store) {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("channels.sqlite3")).unwrap();
    (temp, store)
}

async fn start(temp: tempfile::TempDir, store: Store, legacy_clients: LegacyClients) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let audience = format!("http://{addr}");
    let config = Config {
        bind: addr,
        plaintext_bind: None,
        health_bind: None,
        database: "unused".into(),
        origins: vec![audience.clone()],
        server_origins: vec![audience.clone()],
        media_bind: "127.0.0.1".parse().unwrap(),
        media_public: None,
        media_port: 0,
        control_timeout: Duration::from_secs(30),
        legacy_clients,
    };
    let app = App::new(config, store).await.unwrap();
    let url = format!("ws://{addr}/api/ycall/ws");
    let cancel = app.shutdown.clone();
    let serving = app.clone();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            router(serving).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
        .unwrap();
    });
    TestServer {
        _temp: temp,
        app,
        url,
        audience,
        task,
    }
}

impl TestServer {
    async fn stop(self) {
        self.app.drain().await.unwrap();
        self.task.await.unwrap();
    }
}

async fn start_fresh(legacy_clients: LegacyClients) -> TestServer {
    let (temp, store) = temp_store();
    start(temp, store, legacy_clients).await
}

async fn start_with_admin(legacy_clients: LegacyClients) -> (TestServer, Admin) {
    let (temp, store) = temp_store();
    let admin = admin_credentials(&store).await;
    (start(temp, store, legacy_clients).await, admin)
}

async fn next_frame(ws: &mut Socket) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(raw))) => {
                    return serde_json::from_str(&raw).unwrap();
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                other => panic!("expected a JSON text frame, got {other:?}"),
            }
        }
    })
    .await
    .expect("frame timeout")
}

async fn until_frame(ws: &mut Socket, what: &str, predicate: impl Fn(&Value) -> bool) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = next_frame(ws).await;
            if predicate(&frame) {
                return frame;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

async fn wait_close(ws: &mut Socket) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                Some(Ok(Message::Text(raw))) => panic!("unexpected frame before close: {raw}"),
                Some(Ok(_)) => {}
            }
        }
    })
    .await
    .expect("socket did not close");
}

async fn connect_challenge(server: &TestServer) -> (Socket, Value) {
    let (mut ws, _) = connect_async(&server.url).await.unwrap();
    let challenge = next_frame(&mut ws).await;
    assert_eq!(challenge["type"], "challenge");
    assert_eq!(challenge["version"], 1, "VERSION stays 1");
    assert_eq!(
        challenge["channel_model"], 2,
        "server advertises channel_model capability"
    );
    for required in [
        "server",
        "nonce",
        "password_required",
        "channel_password_required",
    ] {
        assert!(
            challenge.get(required).is_some(),
            "old required Challenge field {required} missing: {challenge}"
        );
    }
    assert!(challenge["server"].is_string());
    assert!(challenge["nonce"].is_string());
    assert!(challenge["password_required"].is_boolean());
    assert!(challenge["channel_password_required"].is_boolean());
    assert_eq!(challenge["reconnect"], true);
    assert_eq!(challenge["chat_history"], true);
    (ws, challenge)
}

/// Build an Auth frame. With `channel_model: None` and `reconnect: false` this
/// is exactly the old client's JSON shape: no `channel_model`, no extra keys.
#[allow(clippy::too_many_arguments)]
async fn send_auth(
    ws: &mut Socket,
    challenge: &Value,
    server: &TestServer,
    key: &SigningKey,
    public: &str,
    nickname: &str,
    password: &str,
    channel_password: &str,
    reconnect: bool,
    channel_model: Option<u32>,
) -> Value {
    let server_id = challenge["server"].as_str().unwrap();
    let nonce = challenge["nonce"].as_str().unwrap();
    let signature: Signature =
        key.sign(identity::challenge(server_id, nonce, &server.audience).as_bytes());
    let mut frame = json!({
        "type": "auth",
        "version": 1,
        "audience": server.audience,
        "public_key": public,
        "signature": STANDARD.encode(signature.to_bytes()),
        "nickname": nickname,
        "password": password,
        "channel_password": channel_password,
    });
    if reconnect {
        frame["reconnect"] = json!(true);
    }
    if let Some(model) = channel_model {
        frame["channel_model"] = json!(model);
    }
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
    next_frame(ws).await
}

#[allow(clippy::too_many_arguments)]
async fn login(
    server: &TestServer,
    key: &SigningKey,
    public: &str,
    nickname: &str,
    password: &str,
    channel_password: &str,
    reconnect: bool,
    channel_model: Option<u32>,
) -> (Socket, Value) {
    let (mut ws, challenge) = connect_challenge(server).await;
    let event = send_auth(
        &mut ws,
        &challenge,
        server,
        key,
        public,
        nickname,
        password,
        channel_password,
        reconnect,
        channel_model,
    )
    .await;
    (ws, event)
}

async fn login_legacy(
    server: &TestServer,
    key: &SigningKey,
    public: &str,
    nickname: &str,
) -> (Socket, Value) {
    login(server, key, public, nickname, "", "", false, None).await
}

async fn login_v2(
    server: &TestServer,
    key: &SigningKey,
    public: &str,
    nickname: &str,
) -> (Socket, Value) {
    login(server, key, public, nickname, "", "", false, Some(2)).await
}

async fn login_admin(server: &TestServer, admin: &Admin) -> Socket {
    let (mut ws, welcome) = login_v2(server, &admin.key, &admin.public, "管理员").await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    // Keep the administrator out of voice so test member lists stay focused.
    let outcome = run_command(
        &mut ws,
        json!({"type": "leave_voice", "request": "admin-leave"}),
    )
    .await;
    assert!(outcome.ok, "admin leave_voice: {}", outcome.message);
    ws
}

async fn expect_auth_end(
    server: &TestServer,
    key: &SigningKey,
    public: &str,
    password: &str,
    channel_password: &str,
    channel_model: Option<u32>,
    expected: &str,
) {
    let (mut ws, challenge) = connect_challenge(server).await;
    let frame = send_auth(
        &mut ws,
        &challenge,
        server,
        key,
        public,
        "失败测试",
        password,
        channel_password,
        false,
        channel_model,
    )
    .await;
    assert_eq!(frame["type"], "end", "unexpected auth reply: {frame}");
    assert_eq!(frame["message"].as_str().unwrap(), expected);
    wait_close(&mut ws).await;
}

#[derive(Debug)]
struct Outcome {
    ok: bool,
    message: String,
    events: Vec<Value>,
}

impl Outcome {
    fn events_of(&self, kind: &str) -> Vec<&Value> {
        self.events
            .iter()
            .filter(|event| event["type"] == kind)
            .collect()
    }

    fn snapshot_where(&self, predicate: impl Fn(&Value) -> bool) -> Option<&Value> {
        self.events.iter().rev().find_map(|event| {
            (event["type"] == "snapshot" && predicate(&event["snapshot"]))
                .then_some(&event["snapshot"])
        })
    }
}

async fn run_command(ws: &mut Socket, frame: Value) -> Outcome {
    let request = frame["request"].as_str().unwrap().to_owned();
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
    let mut events = Vec::new();
    loop {
        let event = next_frame(ws).await;
        if event["type"] == "result" && event["request"] == request {
            return Outcome {
                ok: event["ok"].as_bool().unwrap(),
                message: event["message"].as_str().unwrap_or_default().to_owned(),
                events,
            };
        }
        events.push(event);
    }
}

async fn ping(ws: &mut Socket) -> bool {
    run_command(
        ws,
        json!({"type": "ping", "request": uuid::Uuid::new_v4().to_string()}),
    )
    .await
    .ok
}

async fn manage(admin: &mut Socket, command: ManagementCommand) -> Outcome {
    run_command(
        admin,
        json!({
            "type": "manage",
            "request": format!("manage-{}", uuid::Uuid::new_v4()),
            "command": serde_json::to_value(command).unwrap(),
        }),
    )
    .await
}

async fn manage_ok(admin: &mut Socket, command: ManagementCommand) -> Outcome {
    let outcome = manage(admin, command).await;
    assert!(outcome.ok, "management command failed: {}", outcome.message);
    outcome
}

fn member<'a>(snapshot: &'a Value, uid: &str) -> Option<&'a Value> {
    snapshot["members"]
        .as_array()?
        .iter()
        .find(|member| member["uid"] == uid)
}

fn channel_ids(snapshot: &Value) -> Vec<String> {
    snapshot["channels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|channel| channel["id"].as_str().unwrap().to_owned())
        .collect()
}

/// Mirror the old client's strict snapshot validation: every member (including
/// self) must have a string channel that exists in the listed channels, and
/// every kind must be the old `text`/`voice` pair.
fn assert_legacy_snapshot(snapshot: &Value) {
    let channels = channel_ids(snapshot);
    for channel in snapshot["channels"].as_array().unwrap() {
        assert!(
            matches!(channel["kind"].as_str(), Some("text" | "voice")),
            "legacy Channel.kind must stay text/voice: {channel}"
        );
        for old_field in ["id", "name", "password_required", "is_default"] {
            assert!(
                channel.get(old_field).is_some(),
                "legacy Channel field {old_field} missing: {channel}"
            );
        }
    }
    assert!(!snapshot["members"].as_array().unwrap().is_empty());
    for member in snapshot["members"].as_array().unwrap() {
        let channel = member["channel"]
            .as_str()
            .unwrap_or_else(|| panic!("legacy snapshot member has non-string channel: {member}"));
        assert!(
            channels.iter().any(|id| id == channel),
            "legacy member channel {channel} not in snapshot channels: {member}"
        );
    }
}

/// v2 snapshots may carry `null` only for the viewer itself.
fn assert_v2_snapshot(snapshot: &Value, self_uid: &str) {
    let channels = channel_ids(snapshot);
    for member in snapshot["members"].as_array().unwrap() {
        if member["uid"] == self_uid && member["channel"].is_null() {
            continue;
        }
        let channel = member["channel"]
            .as_str()
            .unwrap_or_else(|| panic!("v2 snapshot member has invalid channel: {member}"));
        assert!(
            channels.iter().any(|id| id == channel),
            "v2 member channel {channel} not listed: {member}"
        );
    }
}

async fn create_channel(
    server: &TestServer,
    admin: &mut Socket,
    name: &str,
    kind: ChannelKind,
    lifetime: ChannelLifetime,
) -> String {
    manage_ok(
        admin,
        ManagementCommand::ConfigureChannel {
            config: ChannelUpdate {
                audio_bitrate: None,
                description: None,
                id: None,
                name: name.into(),
                kind,
                lifetime,
                after: None,
                password: ChannelPasswordChange::Keep,
                make_default: false,
            },
        },
    )
    .await;
    server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|channel| channel.name == name)
        .unwrap_or_else(|| panic!("created channel {name} not found"))
        .id
}

async fn group_id(server: &TestServer, name: &str) -> String {
    server
        .app
        .store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|group| group.name == name)
        .unwrap_or_else(|| panic!("group {name} not found"))
        .id
}

async fn create_group(
    server: &TestServer,
    admin: &mut Socket,
    name: &str,
    kind: GroupKind,
    capabilities: Vec<ycall_server::permissions::Capability>,
) -> String {
    manage_ok(
        admin,
        ManagementCommand::SaveGroup {
            config: GroupInput {
                id: None,
                kind,
                name: name.into(),
                capabilities,
                assignable: vec![],
            },
        },
    )
    .await;
    group_id(server, name).await
}

async fn assign_channel_group(admin: &mut Socket, uid: &str, channel: &str, group: Option<String>) {
    manage_ok(
        admin,
        ManagementCommand::ChannelGroup {
            uid: uid.into(),
            channel: channel.into(),
            group,
        },
    )
    .await;
}
async fn assign_server_groups(admin: &mut Socket, uid: &str, groups: Vec<String>) {
    manage_ok(
        admin,
        ManagementCommand::ServerGroups {
            uid: uid.into(),
            groups,
        },
    )
    .await;
}

#[tokio::test]
async fn legacy_raw_frames_keep_old_handshake_current_channel_commands_and_snapshot_shape() {
    // An old administrator client has the permissions needed to exercise the
    // legacy channel Text/History frames without changing any defaults.
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let (mut ws, welcome) = login_legacy(&server, &admin.key, &admin.public, "旧客户端").await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    let uid = welcome["uid"].as_str().unwrap().to_owned();
    assert!(welcome["server"].is_string());
    assert!(welcome["session"].is_string());
    assert!(welcome["tracks"].is_number());
    let snapshot = &welcome["snapshot"];
    assert_legacy_snapshot(snapshot);
    assert_eq!(
        member(snapshot, &uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert!(channel_ids(snapshot).iter().any(|id| id == "lobby-text"));
    assert!(channel_ids(snapshot).iter().any(|id| id == "lobby-voice"));
    assert!(member(snapshot, &uid).unwrap()["permissions"]["speak"].is_boolean());

    // Old Join frame (no new fields) still accepts text channels and moves the
    // single legacy current channel.
    let joined = run_command(
        &mut ws,
        json!({"type": "join", "request": "legacy-join-text", "channel": "lobby-text"}),
    )
    .await;
    assert!(joined.ok, "legacy text Join: {}", joined.message);
    let snapshot = joined
        .snapshot_where(|snapshot| {
            member(snapshot, &uid).is_some_and(|member| member["channel"] == "lobby-text")
        })
        .expect("legacy Join did not publish its current channel");
    assert_legacy_snapshot(snapshot);

    // Old channel Text frame without scope/channel extras.
    let sent = run_command(
        &mut ws,
        json!({"type": "text", "request": "legacy-text", "text": "old-client-message"}),
    )
    .await;
    assert!(sent.ok, "legacy channel text: {}", sent.message);
    let text = sent
        .events_of("text")
        .into_iter()
        .find(|event| event["text"] == "old-client-message")
        .expect("legacy Text event missing");
    assert_eq!(text["channel"], "lobby-text");
    assert_eq!(text["uid"], json!(uid));
    assert!(text["seq"].is_number());
    assert!(text["created_at"].is_number());

    // Old channel History frame.
    let history = run_command(
        &mut ws,
        json!({"type": "history", "request": "legacy-history", "scope": "channel"}),
    )
    .await;
    assert!(history.ok, "legacy channel history: {}", history.message);
    let history_event = history
        .events_of("history")
        .into_iter()
        .find(|event| event["request"] == "legacy-history")
        .expect("legacy History event missing");
    assert_eq!(history_event["channel"], "lobby-text");
    assert!(history_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["text"] == "old-client-message"));

    // Legacy Join to Voice also keeps old behavior and snapshot shape.
    let joined = run_command(
        &mut ws,
        json!({"type": "join", "request": "legacy-join-voice", "channel": "lobby-voice"}),
    )
    .await;
    assert!(joined.ok, "legacy voice Join: {}", joined.message);
    let snapshot = joined
        .snapshot_where(|snapshot| {
            member(snapshot, &uid).is_some_and(|member| member["channel"] == "lobby-voice")
        })
        .expect("legacy voice Join snapshot missing");
    assert_legacy_snapshot(snapshot);

    // A legacy session asking for the v2-only leave command is rejected at the
    // business layer (Result ok=false), and the connection keeps working.
    let leave = run_command(
        &mut ws,
        json!({"type": "leave_voice", "request": "legacy-leave"}),
    )
    .await;
    assert!(!leave.ok);
    assert_eq!(leave.message, LEGACY_MODEL_REJECTED);
    assert!(
        ping(&mut ws).await,
        "legacy connection must survive leave_voice"
    );
    ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn legacy_snapshots_hide_v2_voice_less_members_and_never_expose_null() {
    let (temp, store) = temp_store();
    let admin = admin_credentials(&store).await;
    let server = start(temp, store, LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;

    let (a_key, a_public) = key();
    let (b_key, b_public) = key();
    let (c_key, c_public) = key();
    let (d_key, d_public) = key();
    let c_uid = uid_of(&c_public);

    // Server-level capabilities apply to every channel, so removing JoinVoice
    // from C's server group (while keeping View/Subscribe/Read) makes the v2
    // login voice-less while still able to see voice members.
    let no_join = create_group(
        &server,
        &mut admin_ws,
        "stage2-no-join-server",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    // Create C's identity so the server-group assignment can precede login.
    server
        .app
        .store
        .authenticate(c_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &c_uid, vec![no_join]).await;

    let (mut a_ws, a_welcome) = login_legacy(&server, &a_key, &a_public, "legacy-A").await;
    let a_uid = a_welcome["uid"].as_str().unwrap().to_owned();
    let joined = run_command(
        &mut a_ws,
        json!({"type": "join", "request": "a-text", "channel": "lobby-text"}),
    )
    .await;
    assert!(joined.ok);
    let (mut b_ws, b_welcome) = login_legacy(&server, &b_key, &b_public, "legacy-B").await;
    let b_uid = b_welcome["uid"].as_str().unwrap().to_owned();

    let (mut c_ws, c_welcome) = login(
        &server,
        &c_key,
        &c_public,
        "v2-C",
        "",
        "ignored",
        false,
        Some(2),
    )
    .await;
    assert_eq!(c_welcome["type"], "welcome", "{c_welcome}");
    assert_eq!(c_welcome["uid"], json!(c_uid));
    let c_snapshot = &c_welcome["snapshot"];
    assert_v2_snapshot(c_snapshot, &c_uid);
    assert!(member(c_snapshot, &c_uid).unwrap()["channel"].is_null());
    assert_eq!(
        member(c_snapshot, &c_uid).unwrap()["permissions"]["speak"],
        false
    );
    // v2 viewer: legacy B in voice is visible; legacy A in text and the admin
    // with no voice are not.
    assert!(member(c_snapshot, &b_uid).is_some());
    assert_eq!(
        member(c_snapshot, &b_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert!(member(c_snapshot, &a_uid).is_none());
    assert!(member(c_snapshot, &admin.uid).is_none());

    let (mut d_ws, d_welcome) = login_v2(&server, &d_key, &d_public, "v2-D").await;
    let d_uid = d_welcome["uid"].as_str().unwrap().to_owned();
    assert_eq!(d_welcome["type"], "welcome");
    assert_eq!(
        member(&d_welcome["snapshot"], &d_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    let d_snapshot = &d_welcome["snapshot"];
    assert_v2_snapshot(d_snapshot, &d_uid);
    assert!(member(d_snapshot, &b_uid).is_some());
    assert!(
        member(d_snapshot, &c_uid).is_none(),
        "voice-less v2 peer must be hidden from another v2 viewer"
    );
    assert!(
        member(d_snapshot, &a_uid).is_none(),
        "legacy text occupant is not a voice member"
    );
    assert!(member(d_snapshot, &admin.uid).is_none());

    // Legacy viewer A receives snapshots that include the v2 voice member D as
    // a string, while v2 voice-less C is absent and no null ever appears.
    let legacy_snapshot = until_frame(&mut a_ws, "legacy snapshot with v2 voice member", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &d_uid).is_some()
            && member(&frame["snapshot"], &b_uid).is_some()
    })
    .await;
    let snapshot = &legacy_snapshot["snapshot"];
    assert_legacy_snapshot(snapshot);
    assert!(
        member(snapshot, &c_uid).is_none(),
        "legacy snapshot must omit v2 voice-less member"
    );
    assert_eq!(
        member(snapshot, &d_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert_eq!(
        member(snapshot, &a_uid).unwrap()["channel"],
        json!("lobby-text")
    );
    assert_eq!(
        member(snapshot, &b_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert!(
        !serde_json::to_string(snapshot)
            .unwrap()
            .contains("\"channel\":null"),
        "legacy snapshot must not contain null channels: {snapshot}"
    );

    // Legacy viewer B (in voice) sees A in text (old rule) and excludes C.
    let b_snapshot = until_frame(&mut b_ws, "legacy B snapshot", |frame| {
        frame["type"] == "snapshot" && member(&frame["snapshot"], &d_uid).is_some()
    })
    .await;
    let snapshot = &b_snapshot["snapshot"];
    assert_legacy_snapshot(snapshot);
    assert!(member(snapshot, &a_uid).is_some());
    assert!(member(snapshot, &c_uid).is_none());

    c_ws.close(None).await.unwrap();
    d_ws.close(None).await.unwrap();
    a_ws.close(None).await.unwrap();
    b_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn pure_v2_text_attachment_upload_publish_and_download_end_to_end() {
    // No legacy connection exists in this test (and legacy Auth is denied):
    // the whole text-channel attachment path is v2-only.
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage4-pure-attachment",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage4-pure-attachment-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &t1, Some(writer)).await;
    let (mut ws, welcome) = login_v2(&server, &key, &public, "pure-v2").await;
    let token = welcome["session"].as_str().unwrap().to_owned();
    let client = reqwest::Client::new();
    let image = tiny_png();

    // Before view_text, attachment upload to the Text target is rejected even
    // though the user has View+Read+Text+AttachFiles there.
    let not_viewing = client
        .put(format!(
            "{}/api/ycall/attachments/{t1}/before-view.png",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .body(image.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(not_viewing.status(), reqwest::StatusCode::FORBIDDEN);

    // v2 attachment upload to a Voice target is a type error (409) before any
    // row/quota is created.
    let voice = client
        .put(format!(
            "{}/api/ycall/attachments/lobby-voice/denied.png",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .body(image.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(voice.status(), reqwest::StatusCode::CONFLICT);
    let voice_body: Value = voice.json().await.unwrap();
    assert_eq!(voice_body["message"], "语音频道不支持上传附件");

    let viewed = run_command(
        &mut ws,
        json!({"type":"view_text","request":"pure-view","channel":t1}),
    )
    .await;
    assert!(viewed.ok, "{}", viewed.message);
    let draft = upload_draft(&server, &token, &t1, "pure.png", &image).await;
    let file_id = draft["id"]
        .as_str()
        .unwrap_or_else(|| panic!("draft id missing: {draft}"))
        .to_owned();
    let published = run_command(
        &mut ws,
        json!({"type":"attachment","request":"pure-publish","channel":t1,"file":file_id,"text":"pure v2 caption"}),
    )
    .await;
    assert!(published.ok, "{}", published.message);
    let event = event_of(&published, "attachment").expect("publisher attachment event");
    assert_eq!(event["channel"], json!(t1));
    assert_eq!(event["file"]["id"], json!(file_id));

    let history = run_command(
        &mut ws,
        json!({"type":"history","request":"pure-history","scope":"channel","channel":t1}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let history_event = event_of(&history, "history").expect("pure v2 history");
    assert!(history_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["text"] == "pure v2 caption"
            && message["attachment"]["id"] == json!(file_id)));

    // Preview and thumbnail require ReadMessages only (the user has it).
    for route in ["preview", "thumbnail"] {
        let response = client
            .get(format!(
                "{}/api/ycall/attachments/{t1}/{file_id}/{route}",
                server.audience
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK, "{route} failed");
        assert!(!response.bytes().await.unwrap().is_empty());
    }

    // Ticket download returns the original bytes and is one-time.
    let ticket = client
        .post(format!(
            "{}/api/ycall/attachments/{t1}/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(ticket.status(), reqwest::StatusCode::OK);
    let ticket: Value = ticket.json().await.unwrap();
    let path = ticket["path"].as_str().expect("attachment ticket path");
    let download = client
        .get(format!("{}{path}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(download.status(), reqwest::StatusCode::OK);
    assert_eq!(download.bytes().await.unwrap().as_ref(), image.as_slice());
    let replay = client
        .get(format!("{}{path}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn legacy_clients_deny_switch_and_channel_model_negotiation() {
    // Deny: old Auth (omitted model) and explicit model 0 are refused with the
    // upgrade prompt; unsupported models are refused explicitly; v2 still works.
    let denied = start_fresh(LegacyClients::Deny).await;
    let (key, public) = key();
    expect_auth_end(&denied, &key, &public, "", "", None, LEGACY_DENIED).await;
    expect_auth_end(&denied, &key, &public, "", "", Some(0), LEGACY_DENIED).await;
    expect_auth_end(&denied, &key, &public, "", "", Some(1), UNSUPPORTED_MODEL).await;
    expect_auth_end(&denied, &key, &public, "", "", Some(3), UNSUPPORTED_MODEL).await;

    let (mut v2_ws, v2_welcome) =
        login(&denied, &key, &public, "v2-on-deny", "", "", false, Some(2)).await;
    assert_eq!(v2_welcome["type"], "welcome", "{v2_welcome}");
    assert_eq!(
        member(&v2_welcome["snapshot"], v2_welcome["uid"].as_str().unwrap()).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert!(ping(&mut v2_ws).await);
    v2_ws.close(None).await.unwrap();
    denied.stop().await;

    // Allow: an explicit model 0 is still legacy, and unsupported values still
    // fail Auth rather than silently becoming legacy.
    let allowed = start_fresh(LegacyClients::Allow).await;
    let (mut zero_ws, welcome) = login(
        &allowed,
        &key,
        &public,
        "zero-legacy",
        "",
        "",
        false,
        Some(0),
    )
    .await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    let uid = welcome["uid"].as_str().unwrap();
    assert_legacy_snapshot(&welcome["snapshot"]);
    assert_eq!(
        member(&welcome["snapshot"], uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    zero_ws.close(None).await.unwrap();
    expect_auth_end(&allowed, &key, &public, "", "", Some(1), UNSUPPORTED_MODEL).await;
    expect_auth_end(&allowed, &key, &public, "", "", Some(4), UNSUPPORTED_MODEL).await;
    allowed.stop().await;
}

#[tokio::test]
async fn v2_login_password_and_permission_matrix() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: "lobby-voice".into(),
            password: Some("voice-secret".into()),
        },
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: "lobby-text".into(),
            password: Some("text-secret".into()),
        },
    )
    .await;
    // The Challenge flag keeps its legacy-target meaning because Auth opt-in
    // happens after Challenge; with a default voice it equals that password
    // requirement for both modes.
    let (mut probe, challenge) = connect_challenge(&server).await;
    assert_eq!(challenge["channel_password_required"], true);
    probe.close(None).await.unwrap();

    let (a_key, a_public) = key();
    expect_auth_end(
        &server,
        &a_key,
        &a_public,
        "",
        "",
        Some(2),
        "频道密码不正确",
    )
    .await;
    expect_auth_end(
        &server,
        &a_key,
        &a_public,
        "",
        "wrong-secret",
        Some(2),
        "频道密码不正确",
    )
    .await;
    let (mut a_ws, a_welcome) = login(
        &server,
        &a_key,
        &a_public,
        "v2-A",
        "",
        "voice-secret",
        false,
        Some(2),
    )
    .await;
    assert_eq!(a_welcome["type"], "welcome", "{a_welcome}");
    let a_uid = a_welcome["uid"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&a_welcome["snapshot"], &a_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert_v2_snapshot(&a_welcome["snapshot"], &a_uid);

    // B lacks JoinVoice, so v2 logs in voice-less and does not verify (or
    // reject on) the default voice password in this case.
    let (b_key, b_public) = key();
    let b_uid = uid_of(&b_public);
    let no_join = create_group(
        &server,
        &mut admin_ws,
        "pw-no-join",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    server
        .app
        .store
        .authenticate(b_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &b_uid, vec![no_join]).await;
    let (mut b_ws, b_welcome) = login(
        &server,
        &b_key,
        &b_public,
        "v2-B",
        "",
        "not-the-password",
        false,
        Some(2),
    )
    .await;
    assert_eq!(b_welcome["type"], "welcome", "{b_welcome}");
    let b_snapshot = &b_welcome["snapshot"];
    assert_eq!(member(b_snapshot, &b_uid).unwrap()["channel"], Value::Null);
    assert_eq!(
        member(b_snapshot, &b_uid).unwrap()["permissions"],
        json!({
            "speak": false,
            "text": false,
            "attach_files": false,
            "upload": false,
            "download": false,
            "delete_files": false,
        })
    );
    assert_v2_snapshot(b_snapshot, &b_uid);
    assert_eq!(
        member(b_snapshot, &a_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert!(member(b_snapshot, &admin.uid).is_none());

    a_ws.close(None).await.unwrap();
    b_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_login_without_default_voice_ignores_text_password_and_legacy_takeover_falls_back_to_text(
) {
    let (temp, store) = temp_store();
    let path = temp.path().join("channels.sqlite3");
    drop(store);
    let hash = Argon2::default()
        .hash_password(
            b"text-secret",
            &SaltString::generate(&mut rand::rngs::OsRng),
        )
        .unwrap()
        .to_string();
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute(
            "UPDATE channels SET password_hash=?1 WHERE id='lobby-text'",
            [&hash],
        )
        .unwrap();
        db.execute("DELETE FROM config WHERE key='default_voice_channel'", [])
            .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(store.default_voice_channel().await.unwrap(), None);
    assert_eq!(store.default_channel().await.unwrap(), "lobby-text");
    let server = start(temp, store, LegacyClients::Allow).await;

    let (key, public) = key();
    let (mut ws, challenge) = connect_challenge(&server).await;
    // Legacy default target is the protected default text channel, so the
    // shared Challenge flag stays true. v2 ignores it when no default voice
    // exists and never verifies the default text password at Auth.
    assert_eq!(challenge["channel_password_required"], true);
    let welcome = send_auth(
        &mut ws,
        &challenge,
        &server,
        &key,
        &public,
        "text-default-v2",
        "",
        "wrong-text-password",
        false,
        Some(2),
    )
    .await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    let uid = welcome["uid"].as_str().unwrap().to_owned();
    let snapshot = &welcome["snapshot"];
    assert_v2_snapshot(snapshot, &uid);
    assert_eq!(member(snapshot, &uid).unwrap()["channel"], Value::Null);
    assert_eq!(
        member(snapshot, &uid).unwrap()["permissions"],
        json!({
            "speak": false,
            "text": false,
            "attach_files": false,
            "upload": false,
            "download": false,
            "delete_files": false,
        })
    );
    assert!(channel_ids(snapshot).iter().any(|id| id == "lobby-text"));
    assert!(channel_ids(snapshot).iter().any(|id| id == "lobby-voice"));
    let text_channel = snapshot["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|channel| channel["id"] == "lobby-text")
        .unwrap();
    assert_eq!(text_channel["password_required"], true);
    assert_eq!(text_channel["is_default_text"], true);
    let voice_channel = snapshot["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|channel| channel["id"] == "lobby-voice")
        .unwrap();
    assert_eq!(voice_channel["is_default_voice"], false);

    // v2 Auth ignores the default text password, but explicit history/view_text
    // on that protected Text channel still requires unlocking with that password.
    let history_locked = run_command(
        &mut ws,
        json!({"type":"history","request":"default-text-locked","scope":"channel","channel":"lobby-text"}),
    )
    .await;
    assert!(!history_locked.ok);
    assert_eq!(history_locked.message, TEXT_PASSWORD_REQUIRED);
    let view_wrong = run_command(
        &mut ws,
        json!({"type":"view_text","request":"default-text-wrong","channel":"lobby-text","password":"wrong"}),
    )
    .await;
    assert!(!view_wrong.ok);
    assert_eq!(view_wrong.message, "频道密码不正确");
    let view_ok = run_command(
        &mut ws,
        json!({"type":"view_text","request":"default-text-view","channel":"lobby-text","password":"text-secret"}),
    )
    .await;
    assert!(view_ok.ok, "{}", view_ok.message);
    let history_unlocked = run_command(
        &mut ws,
        json!({"type":"history","request":"default-text-unlocked","scope":"channel","channel":"lobby-text"}),
    )
    .await;
    assert!(history_unlocked.ok, "{}", history_unlocked.message);
    let history_event = event_of(&history_unlocked, "history").expect("default text history");
    assert_eq!(history_event["channel"], json!("lobby-text"));

    // A legacy reconnect with a missing/wrong default-text password fails and
    // leaves the existing v2 voice-less session untouched.
    let (mut failed_ws, legacy_challenge) = connect_challenge(&server).await;
    let failed = send_auth(
        &mut failed_ws,
        &legacy_challenge,
        &server,
        &key,
        &public,
        "legacy-bad",
        "",
        "",
        true,
        None,
    )
    .await;
    assert_eq!(failed["type"], "end");
    assert_eq!(failed["message"], "频道密码不正确");
    wait_close(&mut failed_ws).await;
    assert!(
        ping(&mut ws).await,
        "failed reconnect must not disturb old session"
    );
    // The failed reconnect also leaves the v2 session's unlock/view intact.
    let history_after_failed_reconnect = run_command(
        &mut ws,
        json!({"type":"history","request":"default-text-after-failed","scope":"channel","channel":"lobby-text"}),
    )
    .await;
    assert!(
        history_after_failed_reconnect.ok,
        "{}",
        history_after_failed_reconnect.message
    );

    // Legacy reconnect with the correct password: old v2 state has no voice
    // channel to inherit, so legacy falls back to the legacy default target
    // (the default text channel) and receives the old snapshot shape.
    let (mut legacy_ws, legacy_welcome) = login(
        &server,
        &key,
        &public,
        "legacy-reconnect",
        "",
        "text-secret",
        true,
        None,
    )
    .await;
    assert_eq!(legacy_welcome["type"], "welcome", "{legacy_welcome}");
    assert_eq!(legacy_welcome["uid"], json!(uid));
    let legacy_snapshot = &legacy_welcome["snapshot"];
    assert_legacy_snapshot(legacy_snapshot);
    assert_eq!(
        member(legacy_snapshot, &uid).unwrap()["channel"],
        json!("lobby-text")
    );
    let end = until_frame(&mut ws, "replaced v2 session", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "此身份已在另一连接重新登录");
    wait_close(&mut ws).await;

    legacy_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_server_scope_text_and_history_are_unchanged() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let (user_key, user_public) = key();
    let (mut user_ws, _user_welcome) = login_v2(&server, &user_key, &user_public, "v2-user").await;

    let denied = run_command(
        &mut user_ws,
        json!({"type":"text","request":"server-denied","scope":"server","text":"hello"}),
    )
    .await;
    assert!(!denied.ok);
    assert_eq!(denied.message, "没有发送服务器消息的权限");

    let sent = run_command(
        &mut admin_ws,
        json!({"type":"text","request":"server-ok","scope":"server","text":"v2 server notice"}),
    )
    .await;
    assert!(sent.ok, "{}", sent.message);
    let server_text = sent
        .events_of("server_text")
        .into_iter()
        .find(|event| event["text"] == "v2 server notice")
        .expect("server_text event missing");
    assert_eq!(server_text["uid"], json!(admin.uid));
    assert!(server_text["seq"].is_number());
    let received = until_frame(&mut user_ws, "server text", |frame| {
        frame["type"] == "server_text" && frame["text"] == "v2 server notice"
    })
    .await;
    assert_eq!(received["type"], "server_text");

    let history = run_command(
        &mut user_ws,
        json!({"type":"history","request":"server-history","scope":"server"}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let history_event = history
        .events_of("history")
        .into_iter()
        .find(|event| event["request"] == "server-history")
        .expect("server history event missing");
    assert_eq!(history_event["channel"], Value::Null);
    assert!(history_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["text"] == "v2 server notice"));

    user_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_join_leave_voice_controls_and_explicit_text_view_semantics() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let other = create_channel(
        &server,
        &mut admin_ws,
        "other-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "chat-text",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: text.clone(),
            password: Some("text-secret".into()),
        },
    )
    .await;

    let (key, public) = key();
    let (mut ws, welcome) = login_v2(&server, &key, &public, "v2-voice").await;
    let uid = welcome["uid"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&welcome["snapshot"], &uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert_v2_snapshot(&welcome["snapshot"], &uid);
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-text-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;
    assign_channel_group(&mut admin_ws, &uid, &text, Some(writer)).await;

    // v2 join to a text channel: exact Chinese business error, before any
    // password prompt, leaving the current voice location untouched.
    let denied = run_command(
        &mut ws,
        json!({"type":"join","request":"join-text","channel":text,"password":"wrong-text-password"}),
    )
    .await;
    assert!(!denied.ok);
    assert_eq!(denied.message, TEXT_JOIN_REJECTED);
    let still_voice = run_command(
        &mut ws,
        json!({"type":"voice","request":"voice-still-default"}),
    )
    .await;
    assert!(
        still_voice.ok,
        "failed text join changed the voice location: {}",
        still_voice.message
    );
    assert_eq!(still_voice.events_of("voice_endpoint").len(), 1);
    assert!(
        run_command(&mut ws, json!({"type":"voice_stop","request":"stop-probe"}))
            .await
            .ok
    );

    let joined = run_command(
        &mut ws,
        json!({"type":"join","request":"join-other","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let snapshot = joined
        .snapshot_where(|snapshot| {
            member(snapshot, &uid).is_some_and(|member| member["channel"] == json!(other))
        })
        .expect("join snapshot missing");
    assert_v2_snapshot(snapshot, &uid);

    // Stage 3 replaces the stage-2 refusal: view_text is Voice-rejected and
    // channel-scope text commands need an explicit Text target and a current
    // text view. Without a channel target the server never falls back to the
    // voice channel.
    for frame in [
        json!({"type":"view_text","request":"view-voice","channel":other}),
        json!({"type":"view_text","request":"view-missing","channel":"does-not-exist"}),
        json!({"type":"text","request":"text-no-channel","text":"should not go to voice"}),
        json!({"type":"history","request":"history-no-channel","scope":"channel"}),
        json!({"type":"attachment","request":"attachment-no-channel","file":"missing"}),
    ] {
        let outcome = run_command(&mut ws, frame).await;
        assert!(!outcome.ok);
        let message = outcome.message.as_str();
        assert!(
            matches!(
                message,
                TEXT_VIEW_VOICE_REJECTED | "频道不存在或没有访问权限" | "请指定目标频道"
            ),
            "unexpected error: {message}"
        );
    }
    // The protected Text channel stays locked: channel-scope send before
    // view_text cannot silently target the voice channel and reports the
    // missing unlock (the writer group grants Text/AttachFiles).
    let locked = run_command(
        &mut ws,
        json!({"type":"text","request":"text-locked","channel":text,"text":"before view"}),
    )
    .await;
    assert!(!locked.ok);
    assert_eq!(locked.message, "此频道需要密码，请先查看该频道并输入密码");
    let wrong = run_command(
        &mut ws,
        json!({"type":"view_text","request":"view-wrong","channel":text,"password":"wrong"}),
    )
    .await;
    assert!(!wrong.ok);
    assert_eq!(wrong.message, "频道密码不正确");
    let viewed = run_command(
        &mut ws,
        json!({"type":"view_text","request":"view-ok","channel":text,"password":"text-secret"}),
    )
    .await;
    assert!(viewed.ok, "{}", viewed.message);
    let sent = run_command(
        &mut ws,
        json!({"type":"text","request":"text-target","channel":text,"text":"hello target"}),
    )
    .await;
    assert!(sent.ok, "{}", sent.message);
    assert!(sent
        .events_of("text")
        .iter()
        .any(|event| event["channel"] == json!(text) && event["text"] == "hello target"));
    let history = run_command(
        &mut ws,
        json!({"type":"history","request":"history-target","scope":"channel","channel":text}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let history_event = history
        .events_of("history")
        .into_iter()
        .find(|event| event["request"] == "history-target")
        .expect("explicit history event missing");
    assert_eq!(history_event["channel"], json!(text));
    assert!(history_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["text"] == "hello target"));

    let voice_out = run_command(&mut ws, json!({"type":"voice","request":"voice-other"})).await;
    assert!(voice_out.ok, "{}", voice_out.message);
    let endpoint = voice_out
        .events_of("voice_endpoint")
        .into_iter()
        .next()
        .expect("voice_endpoint missing");
    let voice_id = endpoint["voice"].as_str().unwrap().to_owned();

    let leave = run_command(&mut ws, json!({"type":"leave_voice","request":"leave"})).await;
    assert!(leave.ok, "{}", leave.message);
    assert!(leave
        .events_of("voice_state")
        .iter()
        .any(|event| event["voice"] == json!(voice_id) && event["state"] == "stopped"));
    let snapshot = leave
        .snapshot_where(|snapshot| {
            member(snapshot, &uid).is_some_and(|member| member["channel"].is_null())
        })
        .expect("leave snapshot missing");
    assert_v2_snapshot(snapshot, &uid);
    assert_eq!(
        member(snapshot, &uid).unwrap()["permissions"],
        json!({
            "speak": false,
            "text": false,
            "attach_files": false,
            "upload": false,
            "download": false,
            "delete_files": false,
        })
    );
    assert_eq!(member(snapshot, &uid).unwrap()["priority"], false);
    // Text view and its unlock are independent of the voice location: leaving
    // voice keeps the text channel viewable/sendable without re-entering it.
    let sent_after_leave = run_command(
        &mut ws,
        json!({"type":"text","request":"text-after-leave","channel":text,"text":"after leave"}),
    )
    .await;
    assert!(sent_after_leave.ok, "{}", sent_after_leave.message);
    let again_view = run_command(
        &mut ws,
        json!({"type":"view_text","request":"view-again","channel":text}),
    )
    .await;
    assert!(
        again_view.ok,
        "already unlocked text channel must not require the password again: {}",
        again_view.message
    );

    let again = run_command(
        &mut ws,
        json!({"type":"leave_voice","request":"leave-again"}),
    )
    .await;
    assert!(again.ok);
    assert!(again
        .events
        .iter()
        .all(|event| event["type"] != "voice_state" && event["type"] != "snapshot"));

    let no_voice = run_command(&mut ws, json!({"type":"voice","request":"voice-none"})).await;
    assert!(!no_voice.ok);
    assert_eq!(no_voice.message, NO_VOICE_REJECTED);
    let controls = run_command(
        &mut ws,
        json!({"type":"controls","request":"on-none","send":true,"receive":true}),
    )
    .await;
    assert!(!controls.ok);
    assert_eq!(controls.message, NO_VOICE_REJECTED);
    assert!(
        run_command(
            &mut ws,
            json!({"type":"controls","request":"off-none","send":false,"receive":false})
        )
        .await
        .ok
    );
    assert!(
        run_command(&mut ws, json!({"type":"voice_stop","request":"stop-none"}))
            .await
            .ok
    );

    let missing = run_command(
        &mut ws,
        json!({"type":"join","request":"join-missing","channel":"does-not-exist"}),
    )
    .await;
    assert!(!missing.ok);
    assert_eq!(missing.message, "频道不存在");
    let denied_again = run_command(
        &mut ws,
        json!({"type":"join","request":"join-text-again","channel":text,"password":"text-secret"}),
    )
    .await;
    assert!(!denied_again.ok);
    assert_eq!(denied_again.message, TEXT_JOIN_REJECTED);
    assert!(ping(&mut ws).await);

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_takeover_inherits_voice_only_and_preserves_cross_mode_fallbacks() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let other = create_channel(
        &server,
        &mut admin_ws,
        "takeover-other-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;

    // (1) v2 in a non-default voice -> v2 reconnect inherits that voice, slot
    // and nickname; the old connection is replaced.
    let (voice_key, voice_public) = key();
    let (mut old_ws, old_welcome) =
        login_v2(&server, &voice_key, &voice_public, "takeover-v2-old").await;
    let voice_uid = old_welcome["uid"].as_str().unwrap().to_owned();
    let joined = run_command(
        &mut old_ws,
        json!({"type":"join","request":"join-other","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let joined_snapshot = joined
        .snapshot_where(|snapshot| {
            member(snapshot, &voice_uid).is_some_and(|member| member["channel"] == json!(other))
        })
        .expect("join snapshot missing");
    let old_slot = member(joined_snapshot, &voice_uid).unwrap()["slot"].clone();
    // Grant UsePriority and priority in the old voice so the same-channel v2
    // takeover can prove it retains priority (the stricter v2 rule only keeps
    // priority when the voice location is inherited unchanged).
    let other_priority = create_group(
        &server,
        &mut admin_ws,
        "takeover-other-priority",
        GroupKind::Channel,
        vec![UsePriority],
    )
    .await;
    assign_channel_group(&mut admin_ws, &voice_uid, &other, Some(other_priority)).await;
    let priority = manage(
        &mut admin_ws,
        ManagementCommand::Priority {
            uid: voice_uid.clone(),
            channel: other.clone(),
            enabled: true,
        },
    )
    .await;
    assert!(priority.ok, "{}", priority.message);
    let _ = until_frame(&mut old_ws, "takeover priority snapshot", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &voice_uid).is_some_and(|member| {
                member["channel"] == json!(other) && member["priority"] == true
            })
    })
    .await;
    let (mut new_ws, new_welcome) = login(
        &server,
        &voice_key,
        &voice_public,
        "ignored-new-nickname",
        "",
        "",
        true,
        Some(2),
    )
    .await;
    assert_eq!(new_welcome["type"], "welcome", "{new_welcome}");
    let new_snapshot = &new_welcome["snapshot"];
    assert_v2_snapshot(new_snapshot, &voice_uid);
    let inherited = member(new_snapshot, &voice_uid).unwrap();
    assert_eq!(
        inherited["channel"],
        json!(other),
        "v2 reconnect must inherit the old voice location"
    );
    assert_eq!(inherited["nickname"], json!("takeover-v2-old"));
    assert_eq!(inherited["slot"], old_slot);
    assert_eq!(
        inherited["priority"], true,
        "same-voice v2 takeover retains priority"
    );
    let end = until_frame(&mut old_ws, "old v2 replaced", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "此身份已在另一连接重新登录");
    wait_close(&mut old_ws).await;
    new_ws.close(None).await.unwrap();

    // (2) v2 in a voice channel -> legacy reconnect inherits that voice and
    // receives legacy-shaped snapshots.
    let (voice2_key, voice2_public) = key();
    let (mut old2_ws, old2_welcome) = login_v2(
        &server,
        &voice2_key,
        &voice2_public,
        "takeover-v2-for-legacy",
    )
    .await;
    let voice2_uid = old2_welcome["uid"].as_str().unwrap().to_owned();
    let joined = run_command(
        &mut old2_ws,
        json!({"type":"join","request":"join-other-2","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let (mut legacy2_ws, legacy2_welcome) = login(
        &server,
        &voice2_key,
        &voice2_public,
        "legacy-takeover",
        "",
        "",
        true,
        None,
    )
    .await;
    assert_eq!(legacy2_welcome["type"], "welcome", "{legacy2_welcome}");
    assert_legacy_snapshot(&legacy2_welcome["snapshot"]);
    assert_eq!(
        member(&legacy2_welcome["snapshot"], &voice2_uid).unwrap()["channel"],
        json!(other),
        "legacy reconnect may inherit a v2 voice location"
    );
    let end = until_frame(&mut old2_ws, "old v2 replaced by legacy", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "此身份已在另一连接重新登录");
    wait_close(&mut old2_ws).await;
    legacy2_ws.close(None).await.unwrap();

    // (3) legacy sitting in a text channel -> v2 reconnect must not adopt the
    // text channel as a voice location; it falls back to the default voice.
    let (text_key, text_public) = key();
    let (mut old3_ws, old3_welcome) =
        login_legacy(&server, &text_key, &text_public, "legacy-text-old").await;
    let text_uid = old3_welcome["uid"].as_str().unwrap().to_owned();
    let joined = run_command(
        &mut old3_ws,
        json!({"type":"join","request":"join-text","channel":"lobby-text"}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let (mut new3_ws, new3_welcome) = login(
        &server,
        &text_key,
        &text_public,
        "v2-new",
        "",
        "",
        true,
        Some(2),
    )
    .await;
    assert_eq!(new3_welcome["type"], "welcome", "{new3_welcome}");
    assert_v2_snapshot(&new3_welcome["snapshot"], &text_uid);
    assert_eq!(
        member(&new3_welcome["snapshot"], &text_uid).unwrap()["channel"],
        json!("lobby-voice"),
        "v2 takeover must not inherit a legacy text channel"
    );
    let end = until_frame(&mut old3_ws, "old legacy replaced by v2", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "此身份已在另一连接重新登录");
    wait_close(&mut old3_ws).await;
    new3_ws.close(None).await.unwrap();

    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_takeover_from_voice_less_falls_back_to_default_voice_after_permission_grant() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let no_join = create_group(
        &server,
        &mut admin_ws,
        "takeover-no-join",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let allow_voice = create_group(
        &server,
        &mut admin_ws,
        "takeover-allow-voice",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, JoinVoice, ReadMessages, ListFiles],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &uid, vec![no_join]).await;

    let (mut first_ws, first_welcome) = login_v2(&server, &key, &public, "v2-first").await;
    assert_eq!(
        member(&first_welcome["snapshot"], &uid).unwrap()["channel"],
        Value::Null
    );
    // Reconnect while still unpermitted: old voice-less state is not a voice
    // to inherit and the default voice is still unavailable, so it stays null.
    let (mut second_ws, second_welcome) =
        login(&server, &key, &public, "v2-second", "", "", true, Some(2)).await;
    assert_eq!(second_welcome["type"], "welcome", "{second_welcome}");
    assert_eq!(
        member(&second_welcome["snapshot"], &uid).unwrap()["channel"],
        Value::Null
    );
    let end = until_frame(&mut first_ws, "first replaced", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "此身份已在另一连接重新登录");
    wait_close(&mut first_ws).await;

    // Grant JoinVoice: the voice-less session must survive the permission
    // refresh (no channel-scoped disconnect), then a reconnect falls back to
    // the now-permitted default voice.
    assign_server_groups(&mut admin_ws, &uid, vec![allow_voice]).await;
    let snapshot = until_frame(&mut second_ws, "grant snapshot", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &uid).is_some_and(|member| member["channel"].is_null())
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &uid);
    assert_eq!(
        member(&snapshot["snapshot"], &uid).unwrap()["permissions"]["speak"],
        false
    );
    assert!(ping(&mut second_ws).await);

    let (mut third_ws, third_welcome) =
        login(&server, &key, &public, "v2-third", "", "", true, Some(2)).await;
    assert_eq!(third_welcome["type"], "welcome", "{third_welcome}");
    assert_v2_snapshot(&third_welcome["snapshot"], &uid);
    assert_eq!(
        member(&third_welcome["snapshot"], &uid).unwrap()["channel"],
        json!("lobby-voice"),
        "voice-less reconnect falls back to the permitted default voice"
    );
    let end = until_frame(&mut second_ws, "second replaced", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "此身份已在另一连接重新登录");
    wait_close(&mut second_ws).await;
    third_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_permission_revocation_keeps_voice_less_sessions_and_stops_or_disconnects_voice_sessions(
) {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let no_join = create_group(
        &server,
        &mut admin_ws,
        "perm-no-join",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let blank = create_group(
        &server,
        &mut admin_ws,
        "perm-blank",
        GroupKind::Server,
        vec![],
    )
    .await;

    // N: v2 no-voice login, then loses all channel capabilities (even
    // ViewChannel). The voice-less session must remain connected.
    let (n_key, n_public) = key();
    let n_uid = uid_of(&n_public);
    server
        .app
        .store
        .authenticate(n_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &n_uid, vec![no_join.clone()]).await;
    let (mut n_ws, n_welcome) = login_v2(&server, &n_key, &n_public, "v2-N").await;
    assert_eq!(
        member(&n_welcome["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );
    assign_server_groups(&mut admin_ws, &n_uid, vec![blank]).await;
    let snapshot = until_frame(&mut n_ws, "revoked voice-less snapshot", |frame| {
        frame["type"] == "snapshot" && channel_ids(&frame["snapshot"]).is_empty()
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &n_uid);
    assert_eq!(
        member(&snapshot["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );
    assert_eq!(
        member(&snapshot["snapshot"], &n_uid).unwrap()["permissions"],
        json!({
            "speak": false,
            "text": false,
            "attach_files": false,
            "upload": false,
            "download": false,
            "delete_files": false,
        })
    );
    assert!(
        ping(&mut n_ws).await,
        "voice-less v2 session must not be disconnected by channel revocation"
    );
    let denied_join = run_command(
        &mut n_ws,
        json!({"type":"join","request":"n-join-revoked","channel":"lobby-voice"}),
    )
    .await;
    assert!(!denied_join.ok);
    assert_eq!(denied_join.message, "没有进入频道的权限");

    // V: a v2 voice member losing JoinVoice is disconnected by the existing
    // voice rule; logging in again succeeds voice-less.
    let (v_key, v_public) = key();
    let v_uid = uid_of(&v_public);
    let (mut v_ws, v_welcome) = login_v2(&server, &v_key, &v_public, "v2-V").await;
    assert_eq!(
        member(&v_welcome["snapshot"], &v_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assign_server_groups(&mut admin_ws, &v_uid, vec![no_join.clone()]).await;
    let end = until_frame(&mut v_ws, "voice revocation end", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "频道访问权限已撤销，已断开服务器");
    wait_close(&mut v_ws).await;
    // Reconnect (which also covers a cleanup race with the just-ended session)
    // proves the identity can return voice-less.
    let (mut v_again, v_again_welcome) = login(
        &server,
        &v_key,
        &v_public,
        "v2-V-again",
        "",
        "",
        true,
        Some(2),
    )
    .await;
    assert_eq!(v_again_welcome["type"], "welcome", "{v_again_welcome}");
    assert_eq!(
        member(&v_again_welcome["snapshot"], &v_uid).unwrap()["channel"],
        Value::Null
    );
    assert_v2_snapshot(&v_again_welcome["snapshot"], &v_uid);

    // S: a v2 voice member losing Speak has media stopped but stays in the
    // voice channel; restoring Speak restores the permission projection.
    let (s_key, s_public) = key();
    let (mut s_ws, s_welcome) = login_v2(&server, &s_key, &s_public, "v2-S").await;
    let s_uid = s_welcome["uid"].as_str().unwrap().to_owned();
    let voice_out = run_command(&mut s_ws, json!({"type":"voice","request":"s-voice"})).await;
    assert!(voice_out.ok, "{}", voice_out.message);
    let voice_id = voice_out
        .events_of("voice_endpoint")
        .into_iter()
        .next()
        .expect("voice_endpoint missing")["voice"]
        .as_str()
        .unwrap()
        .to_owned();
    let no_speak = create_group(
        &server,
        &mut admin_ws,
        "perm-no-speak",
        GroupKind::Channel,
        vec![ViewChannel, Subscribe, JoinVoice, ReadMessages, ListFiles],
    )
    .await;
    assign_channel_group(&mut admin_ws, &s_uid, "lobby-voice", Some(no_speak)).await;
    let state = until_frame(&mut s_ws, "speak revocation voice state", |frame| {
        frame["type"] == "voice_state" && frame["voice"] == json!(voice_id)
    })
    .await;
    assert_eq!(state["state"], "stopped");
    let snapshot = until_frame(&mut s_ws, "speak revoked snapshot", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &s_uid).is_some_and(|member| {
                member["channel"] == json!("lobby-voice") && member["permissions"]["speak"] == false
            })
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &s_uid);
    let denied = run_command(
        &mut s_ws,
        json!({"type":"controls","request":"speak-denied","send":true,"receive":true}),
    )
    .await;
    assert!(!denied.ok);
    assert_eq!(denied.message, "没有发言权限");
    assert!(ping(&mut s_ws).await);
    // Remove the channel group override -> default channel-guests restores Speak.
    assign_channel_group(&mut admin_ws, &s_uid, "lobby-voice", None).await;
    let snapshot = until_frame(&mut s_ws, "speak restored snapshot", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &s_uid).is_some_and(|member| {
                member["channel"] == json!("lobby-voice") && member["permissions"]["speak"] == true
            })
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &s_uid);

    n_ws.close(None).await.unwrap();
    v_again.close(None).await.unwrap();
    s_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_priority_requires_voice_and_leave_voice_cleans_temporary_channel() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let temp = create_channel(
        &server,
        &mut admin_ws,
        "temp-voice",
        ChannelKind::Voice,
        ChannelLifetime::Temporary,
    )
    .await;
    let joined = run_command(
        &mut admin_ws,
        json!({"type":"join","request":"join-temp","channel":temp}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let snapshot = joined
        .snapshot_where(|snapshot| {
            member(snapshot, &admin.uid).is_some_and(|member| member["channel"] == json!(temp))
        })
        .expect("temp join snapshot missing");
    assert_v2_snapshot(snapshot, &admin.uid);

    let voice_out = run_command(
        &mut admin_ws,
        json!({"type":"voice","request":"voice-temp"}),
    )
    .await;
    assert!(voice_out.ok, "{}", voice_out.message);
    let voice_id = voice_out
        .events_of("voice_endpoint")
        .into_iter()
        .next()
        .expect("voice_endpoint missing")["voice"]
        .as_str()
        .unwrap()
        .to_owned();

    let priority = manage(
        &mut admin_ws,
        ManagementCommand::Priority {
            uid: admin.uid.clone(),
            channel: temp.clone(),
            enabled: true,
        },
    )
    .await;
    assert!(priority.ok, "{}", priority.message);
    assert!(priority.events_of("priority").iter().any(|event| {
        event["voice"] == json!(voice_id)
            && event["uid"] == json!(admin.uid)
            && event["enabled"] == true
    }));
    let snapshot = priority
        .snapshot_where(|snapshot| {
            member(snapshot, &admin.uid).is_some_and(|member| {
                member["priority"] == true && member["channel"] == json!(temp)
            })
        })
        .expect("priority snapshot missing");
    assert_v2_snapshot(snapshot, &admin.uid);

    // Last occupant leaves a temporary voice channel: media stops, priority
    // and location clear, and the temporary channel is removed.
    let leave = run_command(
        &mut admin_ws,
        json!({"type":"leave_voice","request":"leave-temp"}),
    )
    .await;
    assert!(leave.ok, "{}", leave.message);
    assert!(leave
        .events_of("voice_state")
        .iter()
        .any(|event| { event["voice"] == json!(voice_id) && event["state"] == "stopped" }));
    let snapshot = leave
        .snapshot_where(|snapshot| {
            member(snapshot, &admin.uid)
                .is_some_and(|member| member["channel"].is_null() && member["priority"] == false)
        })
        .expect("leave temp snapshot missing");
    assert_v2_snapshot(snapshot, &admin.uid);
    assert!(
        !channel_ids(snapshot).iter().any(|id| id == &temp),
        "temporary voice channel must disappear after its last occupant leaves: {snapshot}"
    );
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .all(|channel| channel.id != temp));
    let again = run_command(
        &mut admin_ws,
        json!({"type":"leave_voice","request":"leave-temp-again"}),
    )
    .await;
    assert!(again.ok);
    assert!(again
        .events
        .iter()
        .all(|event| event["type"] != "voice_state" && event["type"] != "snapshot"));

    // Priority cannot be enabled on a voice-less member.
    let denied = manage(
        &mut admin_ws,
        ManagementCommand::Priority {
            uid: admin.uid.clone(),
            channel: "lobby-voice".into(),
            enabled: true,
        },
    )
    .await;
    assert!(!denied.ok);
    assert_eq!(denied.message, "成员已离开目标频道");
    assert!(ping(&mut admin_ws).await);
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_remove_member_moves_to_default_voice_or_voice_less_and_rejects_voice_less_targets() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let other = create_channel(
        &server,
        &mut admin_ws,
        "rm-other-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let no_join_server = create_group(
        &server,
        &mut admin_ws,
        "rm-no-join-server",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let other_join = create_group(
        &server,
        &mut admin_ws,
        "rm-other-join",
        GroupKind::Channel,
        vec![JoinVoice],
    )
    .await;
    let other_ops = create_group(
        &server,
        &mut admin_ws,
        "rm-other-priority",
        GroupKind::Channel,
        vec![UsePriority],
    )
    .await;

    // U: ordinary guest, auto-enters lobby-voice, moves to other-voice with
    // UsePriority there.
    let (u_key, u_public) = key();
    let (mut u_ws, u_welcome) = login_v2(&server, &u_key, &u_public, "rm-U").await;
    let u_uid = u_welcome["uid"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&u_welcome["snapshot"], &u_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    let joined = run_command(
        &mut u_ws,
        json!({"type":"join","request":"u-other","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    assign_channel_group(&mut admin_ws, &u_uid, &other, Some(other_ops)).await;
    let priority = manage(
        &mut admin_ws,
        ManagementCommand::Priority {
            uid: u_uid.clone(),
            channel: other.clone(),
            enabled: true,
        },
    )
    .await;
    assert!(priority.ok, "{}", priority.message);
    let _ = until_frame(&mut u_ws, "u priority snapshot", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &u_uid).is_some_and(|member| {
                member["priority"] == true && member["channel"] == json!(other)
            })
    })
    .await;

    // W: no JoinVoice on the default voice (server group without JoinVoice),
    // but JoinVoice granted specifically on other-voice. W therefore logs in
    // voice-less and can still join other-voice explicitly.
    let (w_key, w_public) = key();
    let w_uid = uid_of(&w_public);
    server
        .app
        .store
        .authenticate(w_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &w_uid, vec![no_join_server.clone()]).await;
    assign_channel_group(&mut admin_ws, &w_uid, &other, Some(other_join)).await;
    let (mut w_ws, w_welcome) = login_v2(&server, &w_key, &w_public, "rm-W").await;
    assert_eq!(
        member(&w_welcome["snapshot"], &w_uid).unwrap()["channel"],
        Value::Null
    );
    let joined = run_command(
        &mut w_ws,
        json!({"type":"join","request":"w-other","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let snapshot = joined
        .snapshot_where(|snapshot| {
            member(snapshot, &w_uid).is_some_and(|member| member["channel"] == json!(other))
        })
        .expect("w join snapshot missing");
    assert_v2_snapshot(snapshot, &w_uid);

    // N: voice-less target that the kick command cannot move.
    let (n_key, n_public) = key();
    let n_uid = uid_of(&n_public);
    server
        .app
        .store
        .authenticate(n_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &n_uid, vec![no_join_server]).await;
    let (mut n_ws, n_welcome) = login_v2(&server, &n_key, &n_public, "rm-N").await;
    assert_eq!(
        member(&n_welcome["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );

    // Protect the default voice with a password: RemoveMember must verify it.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: "lobby-voice".into(),
            password: Some("voice-pass".into()),
        },
    )
    .await;
    let denied = manage(
        &mut admin_ws,
        ManagementCommand::RemoveMember {
            uid: u_uid.clone(),
            channel: other.clone(),
            password: String::new(),
        },
    )
    .await;
    assert!(!denied.ok);
    assert_eq!(denied.message, "频道密码不正确");
    let moved = manage(
        &mut admin_ws,
        ManagementCommand::RemoveMember {
            uid: u_uid.clone(),
            channel: other.clone(),
            password: "voice-pass".into(),
        },
    )
    .await;
    assert!(moved.ok, "{}", moved.message);
    let snapshot = until_frame(&mut u_ws, "u moved to default voice", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &u_uid).is_some_and(|member| {
                member["channel"] == json!("lobby-voice") && member["priority"] == false
            })
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &u_uid);
    let notice = until_frame(&mut u_ws, "u returned notice", |frame| {
        frame["type"] == "notice" && frame["message"] == "你已被踢出频道，已返回默认频道"
    })
    .await;
    assert_eq!(notice["message"], json!("你已被踢出频道，已返回默认频道"));
    assert!(ping(&mut u_ws).await);

    // Already in destination / stale source keep the old error semantics.
    let already = manage(
        &mut admin_ws,
        ManagementCommand::RemoveMember {
            uid: u_uid.clone(),
            channel: "lobby-voice".into(),
            password: "voice-pass".into(),
        },
    )
    .await;
    assert!(!already.ok);
    assert_eq!(already.message, "成员已在目标频道");
    let stale = manage(
        &mut admin_ws,
        ManagementCommand::RemoveMember {
            uid: u_uid.clone(),
            channel: other.clone(),
            password: "voice-pass".into(),
        },
    )
    .await;
    assert!(!stale.ok);
    assert_eq!(stale.message, "成员已离开目标频道");

    // Voice-less target is rejected before any password/destination logic.
    let no_voice_target = manage(
        &mut admin_ws,
        ManagementCommand::RemoveMember {
            uid: n_uid.clone(),
            channel: "lobby-voice".into(),
            password: "wrong-password".into(),
        },
    )
    .await;
    assert!(!no_voice_target.ok);
    assert_eq!(no_voice_target.message, "成员未加入语音频道");
    assert!(ping(&mut n_ws).await);

    // W may join other-voice but not the default voice: RemoveMember moves W
    // to the voice-less state (ignoring the destination password because no
    // destination is available) and never sends W to a text channel.
    let moved = manage(
        &mut admin_ws,
        ManagementCommand::RemoveMember {
            uid: w_uid.clone(),
            channel: other,
            password: "ignored-password".into(),
        },
    )
    .await;
    assert!(moved.ok, "{}", moved.message);
    let snapshot = until_frame(&mut w_ws, "w moved voice-less", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &w_uid).is_some_and(|member| member["channel"].is_null())
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &w_uid);
    assert_eq!(
        member(&snapshot["snapshot"], &w_uid).unwrap()["permissions"],
        json!({
            "speak": false,
            "text": false,
            "attach_files": false,
            "upload": false,
            "download": false,
            "delete_files": false,
        })
    );
    let notice = until_frame(&mut w_ws, "w voice-less notice", |frame| {
        frame["type"] == "notice" && frame["message"] == "你已被踢出频道，当前未加入语音频道"
    })
    .await;
    assert_eq!(
        notice["message"],
        json!("你已被踢出频道，当前未加入语音频道")
    );
    assert!(ping(&mut w_ws).await);

    u_ws.close(None).await.unwrap();
    w_ws.close(None).await.unwrap();
    n_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_delete_channel_moves_voice_occupants_per_mode_and_leaves_voice_less_untouched() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let other = create_channel(
        &server,
        &mut admin_ws,
        "del-other-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let no_join_server = create_group(
        &server,
        &mut admin_ws,
        "del-no-join-server",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let other_join = create_group(
        &server,
        &mut admin_ws,
        "del-other-join",
        GroupKind::Channel,
        vec![JoinVoice],
    )
    .await;

    // U: v2 voice occupant with default voice available.
    let (u_key, u_public) = key();
    let (mut u_ws, u_welcome) = login_v2(&server, &u_key, &u_public, "del-U").await;
    let u_uid = u_welcome["uid"].as_str().unwrap().to_owned();
    let joined = run_command(
        &mut u_ws,
        json!({"type":"join","request":"u-other","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);

    // L: legacy occupant of the deleted voice channel.
    let (l_key, l_public) = key();
    let (mut l_ws, l_welcome) = login_legacy(&server, &l_key, &l_public, "del-L").await;
    let l_uid = l_welcome["uid"].as_str().unwrap().to_owned();
    let joined = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-other","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);

    // W: v2 occupant of the deleted channel without access to the default
    // voice (JoinVoice only on other-voice).
    let (w_key, w_public) = key();
    let w_uid = uid_of(&w_public);
    server
        .app
        .store
        .authenticate(w_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &w_uid, vec![no_join_server.clone()]).await;
    assign_channel_group(&mut admin_ws, &w_uid, &other, Some(other_join)).await;
    let (mut w_ws, w_welcome) = login_v2(&server, &w_key, &w_public, "del-W").await;
    assert_eq!(
        member(&w_welcome["snapshot"], &w_uid).unwrap()["channel"],
        Value::Null
    );
    let joined = run_command(
        &mut w_ws,
        json!({"type":"join","request":"w-other","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);

    // N: v2 voice-less observer; can view the deleted channel but is not an
    // occupant and must stay connected with no location.
    let (n_key, n_public) = key();
    let n_uid = uid_of(&n_public);
    server
        .app
        .store
        .authenticate(n_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &n_uid, vec![no_join_server]).await;
    let (mut n_ws, n_welcome) = login_v2(&server, &n_key, &n_public, "del-N").await;
    assert_eq!(
        member(&n_welcome["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );

    let deleted = manage(
        &mut admin_ws,
        ManagementCommand::DeleteChannel { id: other.clone() },
    )
    .await;
    assert!(deleted.ok, "{}", deleted.message);
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .all(|channel| channel.id != other));

    // U returns to the default voice (v2 snapshot shape).
    let snapshot = until_frame(&mut u_ws, "u moved to default voice", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &u_uid)
                .is_some_and(|member| member["channel"] == json!("lobby-voice"))
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &u_uid);
    let _ = until_frame(&mut u_ws, "u delete notice", |frame| {
        frame["type"] == "notice" && frame["message"] == "所在频道已删除，已返回默认频道"
    })
    .await;
    assert!(ping(&mut u_ws).await);

    // W cannot enter the default voice -> voice-less, explicit notice.
    let snapshot = until_frame(&mut w_ws, "w moved voice-less", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &w_uid).is_some_and(|member| member["channel"].is_null())
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &w_uid);
    assert_eq!(
        member(&snapshot["snapshot"], &w_uid).unwrap()["permissions"],
        json!({
            "speak": false,
            "text": false,
            "attach_files": false,
            "upload": false,
            "download": false,
            "delete_files": false,
        })
    );
    assert!(!channel_ids(&snapshot["snapshot"])
        .iter()
        .any(|id| id == &other));
    let _ = until_frame(&mut w_ws, "w delete notice", |frame| {
        frame["type"] == "notice" && frame["message"] == "所在频道已删除，当前未加入语音频道"
    })
    .await;
    assert!(ping(&mut w_ws).await);

    // Legacy L keeps the old destination and old notice/snapshot shape.
    let snapshot = until_frame(&mut l_ws, "l moved to default voice", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &l_uid)
                .is_some_and(|member| member["channel"] == json!("lobby-voice"))
    })
    .await;
    assert_legacy_snapshot(&snapshot["snapshot"]);
    assert!(!channel_ids(&snapshot["snapshot"])
        .iter()
        .any(|id| id == &other));
    let _ = until_frame(&mut l_ws, "l delete notice", |frame| {
        frame["type"] == "notice" && frame["message"] == "所在频道已删除，已返回默认频道"
    })
    .await;
    assert!(ping(&mut l_ws).await);

    // N receives the observer notice, keeps its null location and stays
    // connected; the deleted room disappears from its channel list.
    let snapshot = until_frame(&mut n_ws, "n observer snapshot", |frame| {
        frame["type"] == "snapshot"
            && !channel_ids(&frame["snapshot"])
                .iter()
                .any(|id| id == &other)
    })
    .await;
    assert_v2_snapshot(&snapshot["snapshot"], &n_uid);
    assert_eq!(
        member(&snapshot["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );
    let _ = until_frame(&mut n_ws, "n observer notice", |frame| {
        frame["type"] == "notice" && frame["message"] == "频道“del-other-voice”已删除"
    })
    .await;
    assert!(ping(&mut n_ws).await);

    u_ws.close(None).await.unwrap();
    w_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
    n_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_kick_ends_voice_and_voice_less_sessions_cleanly() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let no_join = create_group(
        &server,
        &mut admin_ws,
        "kick-no-join",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let (n_key, n_public) = key();
    let n_uid = uid_of(&n_public);
    server
        .app
        .store
        .authenticate(n_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &n_uid, vec![no_join]).await;
    let (mut n_ws, n_welcome) = login_v2(&server, &n_key, &n_public, "kick-N").await;
    assert_eq!(
        member(&n_welcome["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );
    let (v_key, v_public) = key();
    let (mut v_ws, v_welcome) = login_v2(&server, &v_key, &v_public, "kick-V").await;
    let v_uid = v_welcome["uid"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&v_welcome["snapshot"], &v_uid).unwrap()["channel"],
        json!("lobby-voice")
    );

    for (uid, ws) in [(&n_uid, &mut n_ws), (&v_uid, &mut v_ws)] {
        let kicked = manage(
            &mut admin_ws,
            ManagementCommand::Kick {
                uid: uid.clone(),
                ban: false,
            },
        )
        .await;
        assert!(kicked.ok, "{}", kicked.message);
        let end = until_frame(ws, "kick end", |frame| frame["type"] == "end").await;
        assert_eq!(end["message"], "你已被管理员踢出服务器");
        wait_close(ws).await;
    }

    // Both identities can immediately log in again (the kicked sessions are
    // removed; no stale voice location or duplicate-session record remains).
    let (mut n_again, n_again_welcome) = login_v2(&server, &n_key, &n_public, "kick-N-again").await;
    assert_eq!(n_again_welcome["type"], "welcome", "{n_again_welcome}");
    assert_eq!(
        member(&n_again_welcome["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );
    let (mut v_again, v_again_welcome) = login_v2(&server, &v_key, &v_public, "kick-V-again").await;
    assert_eq!(v_again_welcome["type"], "welcome", "{v_again_welcome}");
    assert_eq!(
        member(&v_again_welcome["snapshot"], &v_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    n_again.close(None).await.unwrap();
    v_again.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn command_parser_keeps_strict_fields_and_legacy_target_rejection() {
    let server = start_fresh(LegacyClients::Allow).await;
    let (key, public) = key();
    let (mut ws, welcome) = login_legacy(&server, &key, &public, "shape-legacy").await;
    assert_eq!(welcome["type"], "welcome");
    // A legacy session may not use the new explicit target field: it parses as
    // an optional field but is rejected as a business error without closing
    // the old connection.
    let legacy_target = run_command(
        &mut ws,
        json!({"type":"text","request":"legacy-target","text":"x","channel":"lobby-text"}),
    )
    .await;
    assert!(!legacy_target.ok);
    assert_eq!(legacy_target.message, LEGACY_MODEL_REJECTED);
    assert!(ping(&mut ws).await);
    // A truly unknown field is still a parse-layer error and ends the socket.
    ws.send(Message::Text(
        json!({"type":"text","request":"unknown-field","text":"x","bogus":true})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let end = until_frame(&mut ws, "unknown-field end", |frame| frame["type"] == "end").await;
    assert_eq!(end["type"], "end");
    assert_eq!(end["message"], "无效的客户端请求");
    wait_close(&mut ws).await;

    // Known v2 commands reject unknown fields at the parse layer too.
    let (mut ws2, challenge) = connect_challenge(&server).await;
    let welcome = send_auth(
        &mut ws2,
        &challenge,
        &server,
        &key,
        &public,
        "shape-v2",
        "",
        "",
        false,
        Some(2),
    )
    .await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    ws2.send(Message::Text(
        json!({"type":"view_text","request":"bad-fields","channel":"lobby-text","bogus":1})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let end = until_frame(&mut ws2, "view_text unknown-field end", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["type"], "end");
    assert_eq!(end["message"], "无效的客户端请求");
    wait_close(&mut ws2).await;

    // An unknown command type is still parsed as an invalid request.
    let (mut ws3, challenge) = connect_challenge(&server).await;
    let welcome = send_auth(
        &mut ws3,
        &challenge,
        &server,
        &key,
        &public,
        "shape-v2-2",
        "",
        "",
        false,
        Some(2),
    )
    .await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    ws3.send(Message::Text(
        json!({"type":"view_presence","request":"unknown-command"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let end = until_frame(&mut ws3, "unknown-command end", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "无效的客户端请求");
    wait_close(&mut ws3).await;
    server.stop().await;
}

async fn list_files(
    server: &TestServer,
    token: &str,
    channel: &str,
) -> (reqwest::StatusCode, Value) {
    let response = reqwest::Client::new()
        .get(format!("{}/api/ycall/files/{channel}", server.audience))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.json().await.unwrap_or(Value::Null);
    (status, body)
}

#[tokio::test]
async fn v2_http_file_access_uses_explicit_targets_while_legacy_requires_current_channel() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let no_join = create_group(
        &server,
        &mut admin_ws,
        "http-no-join",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let (n_key, n_public) = key();
    let n_uid = uid_of(&n_public);
    server
        .app
        .store
        .authenticate(n_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &n_uid, vec![no_join]).await;
    let (mut n_ws, n_welcome) = login_v2(&server, &n_key, &n_public, "http-N").await;
    let n_token = n_welcome["session"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&n_welcome["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );
    let (v_key, v_public) = key();
    let (mut v_ws, v_welcome) = login_v2(&server, &v_key, &v_public, "http-V").await;
    let v_token = v_welcome["session"].as_str().unwrap().to_owned();
    let (l_key, l_public) = key();
    let (mut l_ws, l_welcome) = login_legacy(&server, &l_key, &l_public, "http-L").await;
    let l_token = l_welcome["session"].as_str().unwrap().to_owned();

    // Stage 4: v2 HTTP authorization uses the explicit target channel, not a
    // current voice location or text view. A voice-less session with
    // View+ListFiles may list both Text and Voice channel files.
    for channel in ["lobby-voice", "lobby-text"] {
        let (status, body) = list_files(&server, &n_token, channel).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{channel}: {body}");
        assert!(body["files"].is_array());
    }
    // A v2 voice session likewise lists a Text target (and its own Voice
    // target) by explicit path, then keeps that access after leave_voice.
    for channel in ["lobby-voice", "lobby-text"] {
        let (status, body) = list_files(&server, &v_token, channel).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{channel}: {body}");
    }
    let left = run_command(
        &mut v_ws,
        json!({"type":"leave_voice","request":"http-leave-voice"}),
    )
    .await;
    assert!(left.ok, "{}", left.message);
    for channel in ["lobby-voice", "lobby-text"] {
        let (status, body) = list_files(&server, &v_token, channel).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{channel}: {body}");
    }
    // Legacy HTTP behavior is unchanged: the path must equal its single
    // current channel. It cannot use target auth to list another channel.
    let (status, body) = list_files(&server, &l_token, "lobby-voice").await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert!(body["files"].is_array());
    let (status, body) = list_files(&server, &l_token, "lobby-text").await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert!(body["message"]
        .as_str()
        .unwrap_or_default()
        .contains("没有此频道的文件操作权限"));

    n_ws.close(None).await.unwrap();
    v_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn voice_archive_history_and_attachments_are_read_only_for_v2() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage4-voice-archive-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;
    let image = tiny_png();

    // Seed a legacy Voice archive: only a legacy session may write to Voice
    // during the transition, and v2 must read it back through D2.
    let (l_key, l_public) = key();
    let l_uid = uid_of(&l_public);
    server
        .app
        .store
        .authenticate(l_public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &l_uid, "lobby-voice", Some(writer)).await;
    let (mut l_ws, l_welcome) = login_legacy(&server, &l_key, &l_public, "voice-archive-L").await;
    let l_token = l_welcome["session"].as_str().unwrap().to_owned();
    let draft = upload_draft(&server, &l_token, "lobby-voice", "legacy-voice.png", &image).await;
    let file_id = draft["id"]
        .as_str()
        .unwrap_or_else(|| panic!("legacy voice draft id missing: {draft}"))
        .to_owned();
    let legacy_published = run_command(
        &mut l_ws,
        json!({"type":"attachment","request":"legacy-voice-publish","file":file_id,"text":"legacy voice archive"}),
    )
    .await;
    assert!(legacy_published.ok, "{}", legacy_published.message);

    // A current v2 voice member can read the archive history, preview,
    // thumbnail, ticket and download the old attachment.
    let (v_key, v_public) = key();
    let v_uid = uid_of(&v_public);
    server
        .app
        .store
        .authenticate(v_public.clone(), String::new())
        .await
        .unwrap();
    let (mut v_ws, v_welcome) = login_v2(&server, &v_key, &v_public, "voice-archive-V").await;
    let v_token = v_welcome["session"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&v_welcome["snapshot"], &v_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    let history = run_command(
        &mut v_ws,
        json!({"type":"history","request":"v-voice-history","scope":"channel","channel":"lobby-voice"}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let history_event = event_of(&history, "history").expect("voice archive history");
    assert_eq!(history_event["channel"], json!("lobby-voice"));
    assert!(history_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["text"] == "legacy voice archive"
            && message["attachment"]["id"] == json!(file_id)));

    let client = reqwest::Client::new();
    for route in ["preview", "thumbnail"] {
        let response = client
            .get(format!(
                "{}/api/ycall/attachments/lobby-voice/{file_id}/{route}",
                server.audience
            ))
            .bearer_auth(&v_token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK, "{route}");
        assert!(!response.bytes().await.unwrap().is_empty());
    }
    let ticket = client
        .post(format!(
            "{}/api/ycall/attachments/lobby-voice/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&v_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ticket.status(), reqwest::StatusCode::OK);
    let ticket: Value = ticket.json().await.unwrap();
    let path = ticket["path"].as_str().expect("voice archive ticket path");
    let download = client
        .get(format!("{}{path}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(download.status(), reqwest::StatusCode::OK);
    assert_eq!(download.bytes().await.unwrap().as_ref(), image.as_slice());

    // A voice-less v2 user with View+ReadMessages (and no JoinVoice,
    // Subscribe, Download or current membership) can also read the archive:
    // D2 does not require text_view/Subscribe/current voice membership for an
    // unprotected Voice target.
    let reader = create_group(
        &server,
        &mut admin_ws,
        "stage4-voice-archive-reader",
        GroupKind::Server,
        vec![ViewChannel, ReadMessages, ListFiles],
    )
    .await;
    let (n_key, n_public) = key();
    let n_uid = uid_of(&n_public);
    server
        .app
        .store
        .authenticate(n_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &n_uid, vec![reader]).await;
    let (mut n_ws, n_welcome) = login_v2(&server, &n_key, &n_public, "voice-archive-N").await;
    let n_token = n_welcome["session"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&n_welcome["snapshot"], &n_uid).unwrap()["channel"],
        Value::Null
    );
    let n_history = run_command(
        &mut n_ws,
        json!({"type":"history","request":"n-voice-history","scope":"channel","channel":"lobby-voice"}),
    )
    .await;
    assert!(n_history.ok, "{}", n_history.message);
    let n_event = event_of(&n_history, "history").expect("voice-less archive history");
    assert_eq!(n_event["channel"], json!("lobby-voice"));
    let n_ticket = client
        .post(format!(
            "{}/api/ycall/attachments/lobby-voice/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&n_token)
        .send()
        .await
        .unwrap();
    assert_eq!(n_ticket.status(), reqwest::StatusCode::OK);
    let n_ticket: Value = n_ticket.json().await.unwrap();
    let n_path = n_ticket["path"]
        .as_str()
        .expect("voice-less archive ticket");
    let n_download = client
        .get(format!("{}{n_path}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(n_download.status(), reqwest::StatusCode::OK);
    assert_eq!(n_download.bytes().await.unwrap().as_ref(), image.as_slice());

    // v2 writes to Voice remain rejected: HTTP upload 409, WS publish/text and
    // view_text all report the precise Voice type errors.
    let denied_upload = client
        .put(format!(
            "{}/api/ycall/attachments/lobby-voice/v2-denied.png",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&v_token)
        .body(image.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(denied_upload.status(), reqwest::StatusCode::CONFLICT);
    let denied_body: Value = denied_upload.json().await.unwrap();
    assert_eq!(denied_body["message"], "语音频道不支持上传附件");
    for (frame, expected) in [
        (
            json!({"type":"attachment","request":"v-voice-attach","channel":"lobby-voice","file":file_id,"text":"x"}),
            "语音频道不支持发送附件",
        ),
        (
            json!({"type":"text","request":"v-voice-text","channel":"lobby-voice","text":"x"}),
            "语音频道不支持发送文字",
        ),
        (
            json!({"type":"view_text","request":"v-voice-view","channel":"lobby-voice"}),
            "只能查看文字频道，不能查看语音频道",
        ),
    ] {
        let outcome = run_command(&mut v_ws, frame).await;
        assert!(!outcome.ok);
        assert_eq!(outcome.message, expected);
    }

    // Legacy writes still extend the archive during the transition; v2 sees
    // the new legacy message on its next explicit history read.
    let draft2 = upload_draft(
        &server,
        &l_token,
        "lobby-voice",
        "legacy-voice-2.png",
        &image,
    )
    .await;
    let file2 = draft2["id"]
        .as_str()
        .unwrap_or_else(|| panic!("legacy second draft id missing: {draft2}"))
        .to_owned();
    let legacy_published2 = run_command(
        &mut l_ws,
        json!({"type":"attachment","request":"legacy-voice-publish-2","file":file2,"text":"legacy voice archive 2"}),
    )
    .await;
    assert!(legacy_published2.ok, "{}", legacy_published2.message);
    let history2 = run_command(
        &mut v_ws,
        json!({"type":"history","request":"v-voice-history-2","scope":"channel","channel":"lobby-voice"}),
    )
    .await;
    assert!(history2.ok, "{}", history2.message);
    let event2 = event_of(&history2, "history").expect("second voice archive history");
    assert!(event2["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["text"] == "legacy voice archive 2"
            && message["attachment"]["id"] == json!(file2)));

    l_ws.close(None).await.unwrap();
    v_ws.close(None).await.unwrap();
    n_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

async fn wait_channel_removed(server: &TestServer, id: &str) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let channels = server.app.store.channels().await.unwrap();
            if channels.iter().all(|channel| channel.id != id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("temporary channel {id} was not cleaned up"));
}

#[tokio::test]
async fn v2_temporary_voice_channels_are_cleaned_when_last_occupant_is_revoked_or_kicked() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let revoked_temp = create_channel(
        &server,
        &mut admin_ws,
        "temp-revoke-voice",
        ChannelKind::Voice,
        ChannelLifetime::Temporary,
    )
    .await;
    let kicked_temp = create_channel(
        &server,
        &mut admin_ws,
        "temp-kick-voice",
        ChannelKind::Voice,
        ChannelLifetime::Temporary,
    )
    .await;
    let no_join = create_group(
        &server,
        &mut admin_ws,
        "temp-cleanup-no-join",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;

    // R: joins a temporary voice channel and starts media; revoking JoinVoice
    // disconnects R (voice rule) and the disconnect cleanup removes the now
    // empty temporary channel.
    let (r_key, r_public) = key();
    let (mut r_ws, r_welcome) = login_v2(&server, &r_key, &r_public, "temp-R").await;
    let r_uid = r_welcome["uid"].as_str().unwrap().to_owned();
    let joined = run_command(
        &mut r_ws,
        json!({"type":"join","request":"r-temp","channel":revoked_temp}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    assert!(
        run_command(&mut r_ws, json!({"type":"voice","request":"r-voice"}))
            .await
            .ok
    );
    assign_server_groups(&mut admin_ws, &r_uid, vec![no_join]).await;
    let end = until_frame(&mut r_ws, "revoked temp occupant end", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "频道访问权限已撤销，已断开服务器");
    wait_close(&mut r_ws).await;
    wait_channel_removed(&server, &revoked_temp).await;
    // R may log in again voice-less; the revoked temporary location is gone.
    let (mut r_again, r_again_welcome) = login_v2(&server, &r_key, &r_public, "temp-R-again").await;
    assert_eq!(r_again_welcome["type"], "welcome", "{r_again_welcome}");
    assert_eq!(
        member(&r_again_welcome["snapshot"], &r_uid).unwrap()["channel"],
        Value::Null
    );
    assert!(!channel_ids(&r_again_welcome["snapshot"])
        .iter()
        .any(|id| id == &revoked_temp));

    // K: joins another temporary voice channel and is kicked from the server;
    // disconnect cleanup removes that channel as well.
    let (k_key, k_public) = key();
    let (mut k_ws, k_welcome) = login_v2(&server, &k_key, &k_public, "temp-K").await;
    let k_uid = k_welcome["uid"].as_str().unwrap().to_owned();
    let joined = run_command(
        &mut k_ws,
        json!({"type":"join","request":"k-temp","channel":kicked_temp}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    assert!(
        run_command(&mut k_ws, json!({"type":"voice","request":"k-voice"}))
            .await
            .ok
    );
    let kicked = manage(
        &mut admin_ws,
        ManagementCommand::Kick {
            uid: k_uid.clone(),
            ban: false,
        },
    )
    .await;
    assert!(kicked.ok, "{}", kicked.message);
    let end = until_frame(&mut k_ws, "kicked temp occupant end", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["message"], "你已被管理员踢出服务器");
    wait_close(&mut k_ws).await;
    wait_channel_removed(&server, &kicked_temp).await;
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .all(|channel| channel.id != kicked_temp && channel.id != revoked_temp));

    r_again.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

async fn update_group_caps(
    admin: &mut Socket,
    server: &TestServer,
    name: &str,
    kind: GroupKind,
    capabilities: Vec<Capability>,
) {
    let id = group_id(server, name).await;
    manage_ok(
        admin,
        ManagementCommand::SaveGroup {
            config: GroupInput {
                id: Some(id),
                kind,
                name: name.into(),
                capabilities,
                assignable: vec![],
            },
        },
    )
    .await;
}

async fn upload_draft(
    server: &TestServer,
    token: &str,
    channel: &str,
    filename: &str,
    body: &[u8],
) -> Value {
    let response = reqwest::Client::new()
        .put(format!(
            "{}/api/ycall/attachments/{channel}/{filename}",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(token)
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    assert!(status.is_success(), "draft upload failed {status}: {value}");
    value
}

async fn upload_channel_file(
    server: &TestServer,
    token: &str,
    channel: &str,
    filename: &str,
    body: &[u8],
) -> Value {
    let response = reqwest::Client::new()
        .put(format!(
            "{}/api/ycall/files/{channel}/{filename}",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(token)
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    assert!(
        status.is_success(),
        "channel upload failed {status}: {value}"
    );
    value
}

async fn delete_channel_file(server: &TestServer, token: &str, channel: &str, id: &str) {
    let response = reqwest::Client::new()
        .delete(format!(
            "{}/api/ycall/files/{channel}/{id}",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::NO_CONTENT,
        "channel file delete failed"
    );
}

/// Start a raw HTTP/1.1 upload and send only part of its declared body.
async fn raw_partial_put(
    server: &TestServer,
    token: &str,
    path: &str,
    content_length: usize,
    initial: &[u8],
) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let authority = server.audience.strip_prefix("http://").unwrap();
    let mut socket = tokio::net::TcpStream::connect(authority).await.unwrap();
    let request = format!(
        "PUT {path} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {token}\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    socket.write_all(initial).await.unwrap();
    socket.flush().await.unwrap();
    socket
}

/// Read a raw HTTP response, tolerating a connection reset after the response.
async fn raw_http_response(socket: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut response = Vec::new();
    match tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut response)).await {
        Ok(Ok(_)) | Ok(Err(_)) => {}
        Err(_) => panic!("raw HTTP response timed out"),
    }
    String::from_utf8_lossy(&response).into_owned()
}

async fn frames_for(ws: &mut Socket, duration: Duration) -> Vec<Value> {
    let deadline = Instant::now() + duration;
    let mut frames = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, next_frame(ws)).await {
            Ok(frame) => frames.push(frame),
            Err(_) => break,
        }
    }
    frames
}

async fn drain_frames(ws: &mut Socket) {
    let _ = frames_for(ws, Duration::from_millis(140)).await;
}

async fn wait_reconnect_notice(ws: &mut Socket) {
    let _ = until_frame(ws, "reconnect notice", |frame| {
        frame["type"] == "notice"
            && frame["message"]
                .as_str()
                .is_some_and(|message| message.contains("重新连接"))
    })
    .await;
}

async fn assert_no_reconnect_notice(ws: &mut Socket) {
    let frames = frames_for(ws, Duration::from_millis(260)).await;
    assert!(
        !frames.iter().any(|frame| {
            frame["type"] == "notice"
                && frame["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("重新连接"))
        }),
        "unexpected reconnect notice: {frames:?}"
    );
}

async fn wait_text_view_cleared(ws: &mut Socket, channel: &str, reason: &str) -> Value {
    until_frame(ws, "text_view_cleared", |frame| {
        frame["type"] == "text_view_cleared"
            && frame["channel"] == json!(channel)
            && frame["reason"] == json!(reason)
    })
    .await
}

async fn assert_no_frames_of_type(ws: &mut Socket, kind: &str) {
    let frames = frames_for(ws, Duration::from_millis(220)).await;
    assert!(
        !frames.iter().any(|frame| frame["type"] == kind),
        "unexpected {kind} frames: {frames:?}"
    );
}

fn event_of<'a>(outcome: &'a Outcome, kind: &str) -> Option<&'a Value> {
    outcome.events.iter().find(|event| event["type"] == kind)
}

fn password_update(id: &str, name: &str, password: Option<&str>) -> ChannelUpdate {
    password_update_with_lifetime(id, name, ChannelLifetime::Permanent, password)
}

fn password_update_with_lifetime(
    id: &str,
    name: &str,
    lifetime: ChannelLifetime,
    password: Option<&str>,
) -> ChannelUpdate {
    ChannelUpdate {
        audio_bitrate: None,
        description: None,
        id: Some(id.into()),
        name: name.into(),
        kind: ChannelKind::Text,
        lifetime,
        after: None,
        password: match password {
            Some(value) => ChannelPasswordChange::Set {
                value: value.into(),
            },
            None => ChannelPasswordChange::Clear,
        },
        make_default: false,
    }
}

#[tokio::test]
async fn v2_view_text_password_unlock_switches_and_clear_rules() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-unlock-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-unlock-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t3 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-unlock-three",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: t1.clone(),
            password: Some("p1".into()),
        },
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: t3.clone(),
            password: Some("q1".into()),
        },
    )
    .await;

    // User A: wrong passwords never change the existing view; a successful
    // unlock survives switching views; password Set (both management paths)
    // clears view+unlock and sends text_view_cleared; Clear keeps the view.
    let (a_key, a_public) = key();
    let a_uid = uid_of(&a_public);
    server
        .app
        .store
        .authenticate(a_public.clone(), String::new())
        .await
        .unwrap();
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-unlock-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;
    assign_channel_group(&mut admin_ws, &a_uid, &t1, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &a_uid, &t2, Some(writer.clone())).await;
    let (mut a_ws, _a_welcome) = login_v2(&server, &a_key, &a_public, "v2-unlock-A").await;

    let wrong = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-wrong","channel":t1,"password":"nope"}),
    )
    .await;
    assert!(!wrong.ok);
    assert_eq!(wrong.message, "频道密码不正确");
    let first = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-first","channel":t1,"password":"p1"}),
    )
    .await;
    assert!(first.ok, "{}", first.message);
    // Switching to t2 preserves t1's unlock; switching back needs no password.
    let switched = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-t2","channel":t2}),
    )
    .await;
    assert!(switched.ok, "{}", switched.message);
    let t2_sent = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-t2-send","channel":t2,"text":"on t2"}),
    )
    .await;
    assert!(t2_sent.ok, "{}", t2_sent.message);
    // A wrong password on another protected channel (t3 is not unlocked) must
    // not clear the current t2 view.
    let wrong_again = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-wrong-again","channel":t3,"password":"bad"}),
    )
    .await;
    assert!(!wrong_again.ok);
    assert_eq!(wrong_again.message, "频道密码不正确");
    let still_t2 = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-still-t2","channel":t2,"text":"still t2"}),
    )
    .await;
    assert!(still_t2.ok, "{}", still_t2.message);
    let back = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-back","channel":t1}),
    )
    .await;
    assert!(
        back.ok,
        "t1 was unlocked earlier and must not ask for the password again: {}",
        back.message
    );

    // ChannelPassword Clear keeps A viewing t1 and removes the unlock; sending
    // works immediately while protected.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: t1.clone(),
            password: None,
        },
    )
    .await;
    let sent = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-clear-send","channel":t1,"text":"after clear"}),
    )
    .await;
    assert!(sent.ok, "{}", sent.message);

    // ChannelPassword Set clears A's view and unlock and notifies.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: t1.clone(),
            password: Some("p2".into()),
        },
    )
    .await;
    let _ = wait_text_view_cleared(&mut a_ws, &t1, TEXT_VIEW_CLEARED_PASSWORD).await;
    let after_set = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-after-set","channel":t1,"text":"blocked"}),
    )
    .await;
    assert!(!after_set.ok);
    assert_eq!(after_set.message, TEXT_PASSWORD_REQUIRED);
    let old_pw = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-old-pw","channel":t1,"password":"p1"}),
    )
    .await;
    assert!(!old_pw.ok);
    assert_eq!(old_pw.message, "频道密码不正确");
    let new_pw = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-new-pw","channel":t1,"password":"p2"}),
    )
    .await;
    assert!(new_pw.ok, "{}", new_pw.message);

    // ConfigureChannel Set has the same revocation contract, and Clear keeps
    // the current view.
    let name = server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|channel| channel.id == t1)
        .unwrap()
        .name;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ConfigureChannel {
            config: password_update(&t1, &name, Some("p3")),
        },
    )
    .await;
    let _ = wait_text_view_cleared(&mut a_ws, &t1, TEXT_VIEW_CLEARED_PASSWORD).await;
    let old_pw2 = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-old-pw2","channel":t1,"password":"p2"}),
    )
    .await;
    assert!(!old_pw2.ok);
    assert_eq!(old_pw2.message, "频道密码不正确");
    let new_pw2 = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-new-pw2","channel":t1,"password":"p3"}),
    )
    .await;
    assert!(new_pw2.ok, "{}", new_pw2.message);
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ConfigureChannel {
            config: password_update(&t1, &name, None),
        },
    )
    .await;
    let sent_after_configure_clear = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-configure-clear","channel":t1,"text":"kept view"}),
    )
    .await;
    assert!(
        sent_after_configure_clear.ok,
        "{}",
        sent_after_configure_clear.message
    );

    // User B: unview_text keeps unlocks. B views protected t1 (set p1 again),
    // unviews it, and can view it again without a password.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: t1.clone(),
            password: Some("p1".into()),
        },
    )
    .await;
    let (b_key, b_public) = key();
    let (mut b_ws, _) = login_v2(&server, &b_key, &b_public, "v2-unlock-B").await;
    let b_uid = uid_of(&b_public);
    assign_channel_group(&mut admin_ws, &b_uid, &t1, Some(writer)).await;
    let b_view = run_command(
        &mut b_ws,
        json!({"type":"view_text","request":"b-view","channel":t1,"password":"p1"}),
    )
    .await;
    assert!(b_view.ok, "{}", b_view.message);
    let b_unview = run_command(
        &mut b_ws,
        json!({"type":"unview_text","request":"b-unview"}),
    )
    .await;
    assert!(b_unview.ok, "{}", b_unview.message);
    assert!(b_unview
        .events
        .iter()
        .all(|event| event["type"] != "text_view_cleared" && event["type"] != "snapshot"));
    let b_view_again = run_command(
        &mut b_ws,
        json!({"type":"view_text","request":"b-view-again","channel":t1}),
    )
    .await;
    assert!(
        b_view_again.ok,
        "unview_text must keep unlocks: {}",
        b_view_again.message
    );

    b_ws.close(None).await.unwrap();
    a_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_view_text_requires_target_permissions_and_enforces_password_for_admins() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: "lobby-text".into(),
            password: Some("default-text-pass".into()),
        },
    )
    .await;

    // Different capability profiles: none, View only, View+Read (no Subscribe),
    // and View+Subscribe (no Read). All are voice-less (no JoinVoice) so
    // channel revocation never drives a voice disconnect.
    let profiles = [
        ("view-none", vec![]),
        ("view-only", vec![ViewChannel]),
        (
            "view-read-no-sub",
            vec![ViewChannel, ReadMessages, ListFiles],
        ),
        ("view-sub-no-read", vec![ViewChannel, Subscribe]),
    ];
    let mut sockets = Vec::new();
    for (index, (name, caps)) in profiles.into_iter().enumerate() {
        let (key, public) = key();
        let uid = uid_of(&public);
        server
            .app
            .store
            .authenticate(public.clone(), String::new())
            .await
            .unwrap();
        let group = create_group(&server, &mut admin_ws, name, GroupKind::Server, caps).await;
        assign_server_groups(&mut admin_ws, &uid, vec![group]).await;
        let (ws, welcome) = login_v2(&server, &key, &public, &format!("v2-{name}")).await;
        assert_eq!(welcome["type"], "welcome", "{welcome}");
        assert_eq!(
            member(&welcome["snapshot"], &uid).unwrap()["channel"],
            Value::Null,
            "{name} must log in voice-less"
        );
        sockets.push((index, ws));
    }
    let mut sockets: Vec<Socket> = sockets.into_iter().map(|(_, ws)| ws).collect();
    // 0: no View -> uniform unavailable for both text and voice/existing targets.
    for target in ["lobby-text", "lobby-voice", "does-not-exist"] {
        let outcome = run_command(
            &mut sockets[0],
            json!({"type":"view_text","request":"none-view","channel":target}),
        )
        .await;
        assert!(!outcome.ok);
        assert_eq!(outcome.message, TEXT_TARGET_UNAVAILABLE, "{target}");
    }
    // 1: View only can distinguish a Voice target, but lacks Subscribe+Read.
    let voice = run_command(
        &mut sockets[1],
        json!({"type":"view_text","request":"view-voice","channel":"lobby-voice"}),
    )
    .await;
    assert!(!voice.ok);
    assert_eq!(voice.message, TEXT_VIEW_VOICE_REJECTED);
    let missing_caps = run_command(
        &mut sockets[1],
        json!({"type":"view_text","request":"view-text","channel":"lobby-text"}),
    )
    .await;
    assert!(!missing_caps.ok);
    assert_eq!(missing_caps.message, TEXT_VIEW_PERMISSION_REJECTED);
    // 2/3: each missing one of Subscribe/ReadMessages is rejected.
    for socket in sockets[2..=3].iter_mut() {
        let outcome = run_command(
            socket,
            json!({"type":"view_text","request":"view-incomplete","channel":"lobby-text"}),
        )
        .await;
        assert!(!outcome.ok);
        assert_eq!(outcome.message, TEXT_VIEW_PERMISSION_REJECTED);
    }

    // Administrators bypass capabilities but not target type or password rules.
    let admin_voice = run_command(
        &mut admin_ws,
        json!({"type":"view_text","request":"admin-voice","channel":"lobby-voice"}),
    )
    .await;
    assert!(!admin_voice.ok);
    assert_eq!(admin_voice.message, TEXT_VIEW_VOICE_REJECTED);
    let admin_missing = run_command(
        &mut admin_ws,
        json!({"type":"view_text","request":"admin-missing","channel":"missing-text"}),
    )
    .await;
    assert!(!admin_missing.ok);
    assert_eq!(admin_missing.message, TEXT_TARGET_UNAVAILABLE);
    let admin_no_pw = run_command(
        &mut admin_ws,
        json!({"type":"view_text","request":"admin-no-pw","channel":"lobby-text"}),
    )
    .await;
    assert!(!admin_no_pw.ok);
    assert_eq!(admin_no_pw.message, "频道密码不正确");
    let admin_ok = run_command(
        &mut admin_ws,
        json!({"type":"view_text","request":"admin-ok","channel":"lobby-text","password":"default-text-pass"}),
    )
    .await;
    assert!(admin_ok.ok, "{}", admin_ok.message);

    for mut ws in sockets {
        ws.close(None).await.unwrap();
    }
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_explicit_targets_require_text_channel_current_view_and_server_scope_pairing() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-target-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-target-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let voice = create_channel(
        &server,
        &mut admin_ws,
        "stage3-target-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let (user_key, user_public) = key();
    let user_uid = uid_of(&user_public);
    server
        .app
        .store
        .authenticate(user_public.clone(), String::new())
        .await
        .unwrap();
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-target-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;
    assign_channel_group(&mut admin_ws, &user_uid, &t1, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &user_uid, &t2, Some(writer)).await;
    let (mut ws, _) = login_v2(&server, &user_key, &user_public, "v2-target").await;

    // Missing targets and server-scope/channel pairing are business errors.
    for (frame, expected) in [
        (
            json!({"type":"text","request":"no-channel","text":"x"}),
            TEXT_REQUIRED,
        ),
        (
            json!({"type":"attachment","request":"no-channel","file":"missing"}),
            TEXT_REQUIRED,
        ),
        (
            json!({"type":"history","request":"no-channel","scope":"channel"}),
            TEXT_REQUIRED,
        ),
        (
            json!({"type":"text","request":"server-with-channel","scope":"server","channel":t1,"text":"x"}),
            SERVER_TEXT_CHANNEL_REJECTED,
        ),
        (
            json!({"type":"history","request":"server-with-channel","scope":"server","channel":t1}),
            SERVER_HISTORY_CHANNEL_REJECTED,
        ),
        (
            json!({"type":"text","request":"missing-target","channel":"missing","text":"x"}),
            TEXT_TARGET_UNAVAILABLE,
        ),
        (
            json!({"type":"attachment","request":"missing-target","channel":"missing","file":"missing"}),
            TEXT_TARGET_UNAVAILABLE,
        ),
        (
            json!({"type":"history","request":"missing-target","scope":"channel","channel":"missing"}),
            TEXT_TARGET_UNAVAILABLE,
        ),
        (
            json!({"type":"text","request":"voice-target","channel":voice,"text":"x"}),
            TEXT_SEND_VOICE_REJECTED,
        ),
        (
            json!({"type":"attachment","request":"voice-target","channel":voice,"file":"missing"}),
            ATTACHMENT_SEND_VOICE_REJECTED,
        ),
    ] {
        let outcome = run_command(&mut ws, frame).await;
        assert!(!outcome.ok, "{expected}: {outcome:?}");
        assert_eq!(outcome.message, expected);
    }
    // D2: a Voice channel is a read-only archive for v2. This user has
    // ViewChannel+ReadMessages and the channel is unprotected, so the old
    // Voice history is readable without text_view or Subscribe. Writing
    // (text/attachment) above is still rejected.
    let voice_history = run_command(
        &mut ws,
        json!({"type":"history","request":"voice-archive","scope":"channel","channel":voice}),
    )
    .await;
    assert!(voice_history.ok, "{}", voice_history.message);
    let voice_event = event_of(&voice_history, "history").expect("voice archive history");
    assert_eq!(voice_event["channel"], json!(voice));
    // Sending (text or attachment) requires viewing the unprotected target...
    for frame in [
        json!({"type":"text","request":"not-viewing-text","channel":t1,"text":"x"}),
        json!({"type":"attachment","request":"not-viewing-attachment","channel":t1,"file":"missing"}),
    ] {
        let outcome = run_command(&mut ws, frame).await;
        assert!(!outcome.ok);
        assert_eq!(outcome.message, TEXT_NOT_VIEWING);
    }
    // Channel-scope history has the same current-view requirement as
    // text/attachment, so it is rejected before view_text.
    let no_view_history = run_command(
        &mut ws,
        json!({"type":"history","request":"history-no-view","scope":"channel","channel":t1}),
    )
    .await;
    assert!(!no_view_history.ok);
    assert_eq!(no_view_history.message, TEXT_NOT_VIEWING);

    // View t1, send two messages, then prove unview rejects both text sends
    // and channel-scope history for the old target.
    assert!(
        run_command(
            &mut ws,
            json!({"type":"view_text","request":"view-t1","channel":t1})
        )
        .await
        .ok
    );
    for (request, text) in [("m1", "m1 on t1"), ("m2", "m2 on t1")] {
        let sent = run_command(
            &mut ws,
            json!({"type":"text","request":request,"channel":t1,"text":text}),
        )
        .await;
        assert!(sent.ok, "{}", sent.message);
    }
    // Joining a voice channel changes only the voice location; text_view and
    // explicit-target sends remain available.
    let joined_voice = run_command(
        &mut ws,
        json!({"type":"join","request":"join-target-voice","channel":voice}),
    )
    .await;
    assert!(joined_voice.ok, "{}", joined_voice.message);
    let sent_in_voice = run_command(
        &mut ws,
        json!({"type":"text","request":"while-in-voice","channel":t1,"text":"while in voice"}),
    )
    .await;
    assert!(sent_in_voice.ok, "{}", sent_in_voice.message);
    let unview = run_command(&mut ws, json!({"type":"unview_text","request":"unview-t1"})).await;
    assert!(unview.ok, "{}", unview.message);
    let unview_again = run_command(
        &mut ws,
        json!({"type":"unview_text","request":"unview-t1-again"}),
    )
    .await;
    assert!(unview_again.ok, "{}", unview_again.message);
    let after_unview = run_command(
        &mut ws,
        json!({"type":"text","request":"after-unview","channel":t1,"text":"blocked"}),
    )
    .await;
    assert!(!after_unview.ok);
    assert_eq!(after_unview.message, TEXT_NOT_VIEWING);
    let after_unview_history = run_command(
        &mut ws,
        json!({"type":"history","request":"history-after-unview","scope":"channel","channel":t1}),
    )
    .await;
    assert!(!after_unview_history.ok);
    assert_eq!(after_unview_history.message, TEXT_NOT_VIEWING);
    assert!(
        run_command(
            &mut ws,
            json!({"type":"view_text","request":"view-t1-again","channel":t1})
        )
        .await
        .ok
    );
    let t1_history = run_command(
        &mut ws,
        json!({"type":"history","request":"t1-history","scope":"channel","channel":t1}),
    )
    .await;
    assert!(t1_history.ok, "{}", t1_history.message);
    let t1_history_event = event_of(&t1_history, "history")
        .expect("t1 history event")
        .clone();
    assert_eq!(t1_history_event["channel"], json!(t1));
    let t1_texts: Vec<&str> = t1_history_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|message| message["text"].as_str())
        .collect();
    assert_eq!(t1_texts, vec!["while in voice", "m2 on t1", "m1 on t1"]);

    // A cursor is bound to scope+target (replayed on t2 after switching).
    let page = run_command(
        &mut ws,
        json!({"type":"history","request":"t1-page","scope":"channel","channel":t1,"limit":1}),
    )
    .await;
    assert!(page.ok, "{}", page.message);
    let cursor = event_of(&page, "history").expect("page event")["next"]
        .as_str()
        .expect("pagination cursor")
        .to_owned();

    // View t2, send there, and prove t1/t2 messages and audiences stay
    // isolated: channel-scope history for the old channel is rejected once the
    // view has moved, while the new target is readable and its cursor binding
    // rejects the old t1 cursor.
    assert!(
        run_command(
            &mut ws,
            json!({"type":"view_text","request":"view-t2","channel":t2})
        )
        .await
        .ok
    );
    let t2_sent = run_command(
        &mut ws,
        json!({"type":"text","request":"t2-send","channel":t2,"text":"m3 on t2"}),
    )
    .await;
    assert!(t2_sent.ok, "{}", t2_sent.message);
    let old_channel_history = run_command(
        &mut ws,
        json!({"type":"history","request":"history-old-channel","scope":"channel","channel":t1}),
    )
    .await;
    assert!(!old_channel_history.ok);
    assert_eq!(old_channel_history.message, TEXT_NOT_VIEWING);
    let wrong_target = run_command(
        &mut ws,
        json!({"type":"history","request":"wrong-cursor","scope":"channel","channel":t2,"before":cursor}),
    )
    .await;
    assert!(!wrong_target.ok);
    assert_eq!(wrong_target.message, "历史游标无效");
    let t2_history = run_command(
        &mut ws,
        json!({"type":"history","request":"t2-history","scope":"channel","channel":t2}),
    )
    .await;
    assert!(t2_history.ok, "{}", t2_history.message);
    let t2_history_event = event_of(&t2_history, "history")
        .expect("t2 history event")
        .clone();
    let t2_texts: Vec<&str> = t2_history_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|message| message["text"].as_str())
        .collect();
    assert_eq!(t2_texts, vec!["m3 on t2"]);
    let t1_not_current = run_command(
        &mut ws,
        json!({"type":"text","request":"t1-while-viewing-t2","channel":t1,"text":"blocked"}),
    )
    .await;
    assert!(!t1_not_current.ok);
    assert_eq!(t1_not_current.message, TEXT_NOT_VIEWING);

    // Server-scope history stays channel-less and does not expose channel
    // messages; it is usable regardless of the current text_view.
    let server_history = run_command(
        &mut ws,
        json!({"type":"history","request":"server-history","scope":"server"}),
    )
    .await;
    assert!(server_history.ok, "{}", server_history.message);
    let server_event = event_of(&server_history, "history")
        .expect("server history event")
        .clone();
    assert_eq!(server_event["channel"], Value::Null);
    assert!(server_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|message| message["text"]
            .as_str()
            .is_none_or(|text| !text.contains(" on t"))));

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_explicit_target_permissions_are_checked_against_the_target() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-perm-text",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let group_text = create_group(
        &server,
        &mut admin_ws,
        "stage3-perm-text-only",
        GroupKind::Channel,
        vec![Text],
    )
    .await;
    let group_attach = create_group(
        &server,
        &mut admin_ws,
        "stage3-perm-attach-only",
        GroupKind::Channel,
        vec![AttachFiles],
    )
    .await;
    let group_text_attach = create_group(
        &server,
        &mut admin_ws,
        "stage3-perm-text-attach",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;
    let group_no_read = create_group(
        &server,
        &mut admin_ws,
        "stage3-perm-no-read",
        GroupKind::Server,
        vec![ViewChannel, Subscribe],
    )
    .await;
    let group_no_view = create_group(
        &server,
        &mut admin_ws,
        "stage3-perm-no-view",
        GroupKind::Server,
        vec![Subscribe, ReadMessages],
    )
    .await;

    async fn v2_user(
        server: &TestServer,
        admin_ws: &mut Socket,
        name: &str,
        server_group: Option<String>,
        channel_group: Option<String>,
        channel: &str,
    ) -> Socket {
        let (key, public) = key();
        let uid = uid_of(&public);
        server
            .app
            .store
            .authenticate(public.clone(), String::new())
            .await
            .unwrap();
        if let Some(group) = server_group {
            assign_server_groups(admin_ws, &uid, vec![group]).await;
        }
        if let Some(group) = channel_group {
            assign_channel_group(admin_ws, &uid, channel, Some(group)).await;
        }
        let (ws, welcome) = login_v2(server, &key, &public, name).await;
        assert_eq!(welcome["type"], "welcome", "{welcome}");
        ws
    }

    // Q: default guest, views the target but has neither Text nor AttachFiles.
    let mut q = v2_user(&server, &mut admin_ws, "perm-Q", None, None, &text).await;
    let q_view = run_command(
        &mut q,
        json!({"type":"view_text","request":"q-view","channel":text}),
    )
    .await;
    assert!(q_view.ok, "{}", q_view.message);
    let q_text = run_command(
        &mut q,
        json!({"type":"text","request":"q-text","channel":text,"text":"nope"}),
    )
    .await;
    assert!(!q_text.ok);
    assert_eq!(q_text.message, "没有发送频道消息的权限");
    let q_attach = run_command(
        &mut q,
        json!({"type":"attachment","request":"q-attach","channel":text,"file":"missing"}),
    )
    .await;
    assert!(!q_attach.ok);
    assert_eq!(q_attach.message, "没有发送消息的权限，请管理员授权");
    let q_history = run_command(
        &mut q,
        json!({"type":"history","request":"q-history","scope":"channel","channel":text}),
    )
    .await;
    assert!(q_history.ok, "{}", q_history.message);

    // P: Text only — channel text works, attachment lacks AttachFiles.
    let mut p = v2_user(
        &server,
        &mut admin_ws,
        "perm-P",
        None,
        Some(group_text),
        &text,
    )
    .await;
    assert!(
        run_command(
            &mut p,
            json!({"type":"view_text","request":"p-view","channel":text})
        )
        .await
        .ok
    );
    let p_text = run_command(
        &mut p,
        json!({"type":"text","request":"p-text","channel":text,"text":"allowed"}),
    )
    .await;
    assert!(p_text.ok, "{}", p_text.message);
    let p_attach = run_command(
        &mut p,
        json!({"type":"attachment","request":"p-attach","channel":text,"file":"missing"}),
    )
    .await;
    assert!(!p_attach.ok);
    assert_eq!(p_attach.message, "没有发送附件的权限，请管理员授权");

    // A: AttachFiles only — Text is still required first for attachment publish.
    let mut attach_only = v2_user(
        &server,
        &mut admin_ws,
        "perm-A",
        None,
        Some(group_attach),
        &text,
    )
    .await;
    assert!(
        run_command(
            &mut attach_only,
            json!({"type":"view_text","request":"a-view","channel":text})
        )
        .await
        .ok
    );
    let a_text = run_command(
        &mut attach_only,
        json!({"type":"text","request":"a-text","channel":text,"text":"nope"}),
    )
    .await;
    assert!(!a_text.ok);
    assert_eq!(a_text.message, "没有发送频道消息的权限");
    let a_attach = run_command(
        &mut attach_only,
        json!({"type":"attachment","request":"a-attach","channel":text,"file":"missing"}),
    )
    .await;
    assert!(!a_attach.ok);
    assert_eq!(a_attach.message, "没有发送消息的权限，请管理员授权");

    // R: View+Subscribe but no ReadMessages; channel group adds Text/AttachFiles.
    // Type is checked before per-target capabilities, and history reports the
    // missing read capability on the target.
    let mut no_read = v2_user(
        &server,
        &mut admin_ws,
        "perm-R",
        Some(group_no_read),
        Some(group_text_attach.clone()),
        &text,
    )
    .await;
    for (frame, expected) in [
        (
            json!({"type":"view_text","request":"r-view","channel":text}),
            TEXT_VIEW_PERMISSION_REJECTED,
        ),
        (
            json!({"type":"text","request":"r-text","channel":text,"text":"x"}),
            TEXT_VIEW_PERMISSION_REJECTED,
        ),
        (
            json!({"type":"attachment","request":"r-attach","channel":text,"file":"missing"}),
            TEXT_VIEW_PERMISSION_REJECTED,
        ),
        (
            json!({"type":"history","request":"r-history","scope":"channel","channel":text}),
            TEXT_READ_PERMISSION_REJECTED,
        ),
        (
            json!({"type":"view_text","request":"r-voice","channel":"lobby-voice"}),
            TEXT_VIEW_VOICE_REJECTED,
        ),
        (
            json!({"type":"text","request":"r-voice","channel":"lobby-voice","text":"x"}),
            TEXT_SEND_VOICE_REJECTED,
        ),
        (
            json!({"type":"attachment","request":"r-voice","channel":"lobby-voice","file":"missing"}),
            ATTACHMENT_SEND_VOICE_REJECTED,
        ),
        (
            json!({"type":"history","request":"r-voice","scope":"channel","channel":"lobby-voice"}),
            TEXT_READ_PERMISSION_REJECTED,
        ),
    ] {
        let outcome = run_command(&mut no_read, frame).await;
        assert!(!outcome.ok, "{expected}: {outcome:?}");
        assert_eq!(outcome.message, expected);
    }

    // H: no ViewChannel anywhere (even with channel-group Text/AttachFiles):
    // every explicit target operation uses the uniform unavailable response.
    let mut no_view = v2_user(
        &server,
        &mut admin_ws,
        "perm-H",
        Some(group_no_view),
        Some(group_text_attach),
        &text,
    )
    .await;
    for frame in [
        json!({"type":"view_text","request":"h-view","channel":text}),
        json!({"type":"text","request":"h-text","channel":text,"text":"x"}),
        json!({"type":"attachment","request":"h-attach","channel":text,"file":"missing"}),
        json!({"type":"history","request":"h-history","scope":"channel","channel":text}),
    ] {
        let outcome = run_command(&mut no_view, frame).await;
        assert!(!outcome.ok);
        assert_eq!(outcome.message, TEXT_TARGET_UNAVAILABLE);
    }

    for mut ws in [q, p, attach_only, no_read, no_view] {
        ws.close(None).await.unwrap();
    }
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_channel_events_follow_text_view_audience_with_legacy_union_and_server_broadcast() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-audience-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-audience-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-audience-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;
    let legacy_writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-audience-legacy-writer",
        GroupKind::Channel,
        vec![Text],
    )
    .await;

    // All v2 users are in the same default voice room to prove fan-out follows
    // text views rather than voice occupancy.
    let (a_key, a_public) = key();
    let a_uid = uid_of(&a_public);
    let (b_key, b_public) = key();
    let b_uid = uid_of(&b_public);
    let (c_key, c_public) = key();
    let c_uid = uid_of(&c_public);
    let (l_key, l_public) = key();
    let l_uid = uid_of(&l_public);
    for public in [&a_public, &b_public, &c_public, &l_public] {
        server
            .app
            .store
            .authenticate(public.to_string(), String::new())
            .await
            .unwrap();
    }
    assign_channel_group(&mut admin_ws, &a_uid, &t1, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &b_uid, &t2, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &b_uid, &t1, Some(writer)).await;
    assign_channel_group(&mut admin_ws, &l_uid, &t1, Some(legacy_writer.clone())).await;
    assign_channel_group(&mut admin_ws, &l_uid, &t2, Some(legacy_writer)).await;

    let (mut a_ws, a_welcome) = login_v2(&server, &a_key, &a_public, "aud-A").await;
    let (mut b_ws, b_welcome) = login_v2(&server, &b_key, &b_public, "aud-B").await;
    let (mut d_ws, d_welcome) = login_v2(&server, &c_key, &c_public, "aud-D").await;
    let (mut l_ws, l_welcome) = login_legacy(&server, &l_key, &l_public, "aud-L").await;
    assert_eq!(a_welcome["type"], "welcome");
    assert_eq!(b_welcome["type"], "welcome");
    assert_eq!(d_welcome["type"], "welcome");
    assert_eq!(l_welcome["type"], "welcome");
    assert_eq!(
        member(&a_welcome["snapshot"], &a_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert_eq!(
        member(&b_welcome["snapshot"], &b_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert_eq!(
        member(&d_welcome["snapshot"], &c_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    assert!(
        run_command(
            &mut a_ws,
            json!({"type":"view_text","request":"a-view","channel":t1})
        )
        .await
        .ok
    );
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-view","channel":t2})
        )
        .await
        .ok
    );
    // D (aud-D) intentionally views no text channel.
    let l_joined = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-join","channel":t1}),
    )
    .await;
    assert!(l_joined.ok, "{}", l_joined.message);
    for ws in [&mut a_ws, &mut b_ws, &mut d_ws, &mut l_ws, &mut admin_ws] {
        drain_frames(ws).await;
    }

    // A on t1 only reaches A (its own echo) and legacy L (current channel t1),
    // not B viewing t2 nor D who views nothing — even though all are in the
    // same voice room.
    let a_sent = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-send","channel":t1,"text":"from A on t1"}),
    )
    .await;
    assert!(a_sent.ok, "{}", a_sent.message);
    assert!(event_of(&a_sent, "text")
        .is_some_and(|event| event["channel"] == json!(t1) && event["text"] == "from A on t1"));
    let l_got = until_frame(&mut l_ws, "legacy t1 text", |frame| {
        frame["type"] == "text" && frame["text"] == "from A on t1"
    })
    .await;
    assert_eq!(l_got["channel"], json!(t1));
    assert_no_frames_of_type(&mut b_ws, "text").await;
    assert_no_frames_of_type(&mut d_ws, "text").await;

    // B on t2 reaches only B; A (t1), D (none), and L (legacy current t1) do
    // not receive it.
    let b_sent = run_command(
        &mut b_ws,
        json!({"type":"text","request":"b-send","channel":t2,"text":"from B on t2"}),
    )
    .await;
    assert!(b_sent.ok, "{}", b_sent.message);
    assert!(event_of(&b_sent, "text")
        .is_some_and(|event| event["channel"] == json!(t2) && event["text"] == "from B on t2"));
    assert_no_frames_of_type(&mut a_ws, "text").await;
    assert_no_frames_of_type(&mut d_ws, "text").await;
    assert_no_frames_of_type(&mut l_ws, "text").await;

    // Legacy sender in t1 reaches v2 A (viewing t1) and its own legacy echo,
    // but not B viewing t2 nor D.
    let l_sent = run_command(
        &mut l_ws,
        json!({"type":"text","request":"l-send","text":"from legacy on t1"}),
    )
    .await;
    assert!(l_sent.ok, "{}", l_sent.message);
    assert!(event_of(&l_sent, "text").is_some_and(|event| {
        event["channel"] == json!(t1) && event["text"] == "from legacy on t1"
    }));
    let a_got_legacy = until_frame(&mut a_ws, "v2 viewer gets legacy t1 text", |frame| {
        frame["type"] == "text" && frame["text"] == "from legacy on t1"
    })
    .await;
    assert_eq!(a_got_legacy["channel"], json!(t1));
    assert_no_frames_of_type(&mut b_ws, "text").await;
    assert_no_frames_of_type(&mut d_ws, "text").await;

    // View switch moves the realtime subscription: B switches from t2 to t1
    // and now receives A's t1 message; after unview_text B stops receiving.
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-view-t1","channel":t1})
        )
        .await
        .ok
    );
    let a_second = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-send-2","channel":t1,"text":"after B switched"}),
    )
    .await;
    assert!(a_second.ok, "{}", a_second.message);
    let b_got = until_frame(&mut b_ws, "B receives after switch", |frame| {
        frame["type"] == "text" && frame["text"] == "after B switched"
    })
    .await;
    assert_eq!(b_got["channel"], json!(t1));
    assert_no_frames_of_type(&mut d_ws, "text").await;
    let l_second = until_frame(&mut l_ws, "legacy gets after switch", |frame| {
        frame["type"] == "text" && frame["text"] == "after B switched"
    })
    .await;
    assert_eq!(l_second["channel"], json!(t1));
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"unview_text","request":"b-unview"})
        )
        .await
        .ok
    );
    let a_third = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-send-3","channel":t1,"text":"after B unviewed"}),
    )
    .await;
    assert!(a_third.ok, "{}", a_third.message);
    assert_no_frames_of_type(&mut b_ws, "text").await;
    let _ = until_frame(&mut l_ws, "legacy gets after unview", |frame| {
        frame["type"] == "text" && frame["text"] == "after B unviewed"
    })
    .await;

    // ServerText stays a server-wide broadcast to every active session,
    // regardless of text view or legacy/v2 mode.
    let server_sent = run_command(
        &mut admin_ws,
        json!({"type":"text","request":"server-all","scope":"server","text":"server to everyone"}),
    )
    .await;
    assert!(server_sent.ok, "{}", server_sent.message);
    for ws in [&mut a_ws, &mut b_ws, &mut d_ws, &mut l_ws] {
        let got = until_frame(ws, "server text broadcast", |frame| {
            frame["type"] == "server_text" && frame["text"] == "server to everyone"
        })
        .await;
        assert_eq!(got["text"], "server to everyone");
    }

    a_ws.close(None).await.unwrap();
    b_ws.close(None).await.unwrap();
    d_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_attachment_upload_publish_uses_explicit_text_target_audience_and_history() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-attachment-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-attachment-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-attachment-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;

    let (u_key, u_public) = key();
    let u_uid = uid_of(&u_public);
    let (b_key, b_public) = key();
    let (c_key, c_public) = key();
    let (d_key, d_public) = key();
    let (l_key, l_public) = key();
    for public in [&u_public, &b_public, &c_public, &d_public, &l_public] {
        server
            .app
            .store
            .authenticate(public.to_string(), String::new())
            .await
            .unwrap();
    }
    assign_channel_group(&mut admin_ws, &u_uid, &t1, Some(writer)).await;

    // Pure v2: the uploader logs in with channel_model=2, views t1 (required
    // for attachment HTTP upload in stage 4), uploads a draft directly, then
    // publishes it by explicit target. No legacy session is involved.
    let (mut u_ws, u_welcome) =
        login(&server, &u_key, &u_public, "att-U", "", "", true, Some(2)).await;
    assert_eq!(u_welcome["type"], "welcome", "{u_welcome}");
    let u_token = u_welcome["session"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&u_welcome["snapshot"], &u_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    let (mut b_ws, _) = login_v2(&server, &b_key, &b_public, "att-B").await;
    let (mut c_ws, _) = login_v2(&server, &c_key, &c_public, "att-C").await;
    let (mut d_ws, _) = login_v2(&server, &d_key, &d_public, "att-D").await;
    let (mut l_ws, _) = login_legacy(&server, &l_key, &l_public, "att-L").await;
    assert!(
        run_command(
            &mut u_ws,
            json!({"type":"view_text","request":"u-view","channel":t1})
        )
        .await
        .ok
    );
    let draft = upload_draft(
        &server,
        &u_token,
        &t1,
        "stage4-draft.txt",
        b"stage4 attachment bytes",
    )
    .await;
    let file_id = draft["id"]
        .as_str()
        .unwrap_or_else(|| panic!("draft id missing: {draft}"))
        .to_owned();
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-view","channel":t1})
        )
        .await
        .ok
    );
    assert!(
        run_command(
            &mut c_ws,
            json!({"type":"view_text","request":"c-view","channel":t2})
        )
        .await
        .ok
    );
    let legacy_joined = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-join","channel":t1}),
    )
    .await;
    assert!(legacy_joined.ok, "{}", legacy_joined.message);
    for ws in [
        &mut u_ws,
        &mut b_ws,
        &mut c_ws,
        &mut d_ws,
        &mut l_ws,
        &mut admin_ws,
    ] {
        drain_frames(ws).await;
    }

    let published = run_command(
        &mut u_ws,
        json!({"type":"attachment","request":"publish","channel":t1,"file":file_id,"text":"stage3 caption"}),
    )
    .await;
    assert!(published.ok, "{}", published.message);
    let own_event = event_of(&published, "attachment").expect("publisher attachment event");
    assert_eq!(own_event["channel"], json!(t1));
    assert_eq!(own_event["text"], "stage3 caption");
    assert_eq!(own_event["file"]["id"], json!(file_id));
    let b_got = until_frame(&mut b_ws, "v2 t1 viewer attachment", |frame| {
        frame["type"] == "attachment" && frame["file"]["id"] == json!(file_id)
    })
    .await;
    assert_eq!(b_got["channel"], json!(t1));
    let l_got = until_frame(&mut l_ws, "legacy t1 attachment", |frame| {
        frame["type"] == "attachment" && frame["file"]["id"] == json!(file_id)
    })
    .await;
    assert_eq!(l_got["channel"], json!(t1));
    assert_no_frames_of_type(&mut c_ws, "attachment").await;
    assert_no_frames_of_type(&mut d_ws, "attachment").await;

    // Explicit-target history shows the attachment message on t1 only.
    let t1_history = run_command(
        &mut b_ws,
        json!({"type":"history","request":"t1-history","scope":"channel","channel":t1}),
    )
    .await;
    assert!(t1_history.ok, "{}", t1_history.message);
    let t1_event = event_of(&t1_history, "history").expect("t1 history");
    assert_eq!(t1_event["channel"], json!(t1));
    assert!(t1_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| {
            message["text"] == "stage3 caption" && message["attachment"]["id"] == json!(file_id)
        }));
    let t2_history = run_command(
        &mut c_ws,
        json!({"type":"history","request":"t2-history","scope":"channel","channel":t2}),
    )
    .await;
    assert!(t2_history.ok, "{}", t2_history.message);
    let t2_event = event_of(&t2_history, "history").expect("t2 history");
    assert!(t2_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|message| message["text"] != "stage3 caption"));

    u_ws.close(None).await.unwrap();
    b_ws.close(None).await.unwrap();
    c_ws.close(None).await.unwrap();
    d_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_text_password_set_clears_all_v2_views_and_unlocks_but_legacy_current_member_stays() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-legacy-password",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let other_text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-legacy-other",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: text.clone(),
            password: Some("p1".into()),
        },
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-legacy-password-writer",
        GroupKind::Channel,
        vec![Text],
    )
    .await;

    let (a_key, a_public) = key();
    let a_uid = uid_of(&a_public);
    let (b_key, b_public) = key();
    let b_uid = uid_of(&b_public);
    let (l_key, l_public) = key();
    let l_uid = uid_of(&l_public);
    for public in [&a_public, &b_public, &l_public] {
        server
            .app
            .store
            .authenticate(public.to_string(), String::new())
            .await
            .unwrap();
    }
    for uid in [&a_uid, &b_uid, &l_uid] {
        assign_channel_group(&mut admin_ws, uid, &text, Some(writer.clone())).await;
    }

    let (mut a_ws, _) = login_v2(&server, &a_key, &a_public, "legacy-pw-A").await;
    let (mut b_ws, _) = login_v2(&server, &b_key, &b_public, "legacy-pw-B").await;
    let (mut l_ws, _) = login_legacy(&server, &l_key, &l_public, "legacy-pw-L").await;
    assert!(
        run_command(
            &mut a_ws,
            json!({"type":"view_text","request":"a-view","channel":text,"password":"p1"})
        )
        .await
        .ok
    );
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-view","channel":text,"password":"p1"})
        )
        .await
        .ok
    );
    // B unlocks t1 then views another channel; its t1 unlock must be cleared
    // without a forced-clear event because it is not currently viewing t1.
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-view-other","channel":other_text})
        )
        .await
        .ok
    );
    let joined = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-join","channel":text,"password":"p1"}),
    )
    .await;
    assert!(joined.ok, "legacy protected Text join: {}", joined.message);
    for ws in [&mut a_ws, &mut b_ws, &mut l_ws, &mut admin_ws] {
        drain_frames(ws).await;
    }

    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: text.clone(),
            password: Some("p2".into()),
        },
    )
    .await;
    // A is currently viewing t1 -> forced clear with event.
    let _ = wait_text_view_cleared(&mut a_ws, &text, TEXT_VIEW_CLEARED_PASSWORD).await;
    let a_frames = frames_for(&mut a_ws, Duration::from_millis(180)).await;
    let a_snapshot = a_frames
        .iter()
        .rev()
        .find(|frame| frame["type"] == "snapshot")
        .expect("snapshot after text password change");
    assert_eq!(
        member(&a_snapshot["snapshot"], &a_uid).unwrap()["channel"],
        json!("lobby-voice"),
        "text password change must not kick the voice session"
    );
    assert_v2_snapshot(&a_snapshot["snapshot"], &a_uid);
    // B (unlocked t1 but viewing another channel) gets no cleared event.
    let b_frames = frames_for(&mut b_ws, Duration::from_millis(220)).await;
    assert!(
        !b_frames
            .iter()
            .any(|frame| frame["type"] == "text_view_cleared"),
        "non-viewer must not receive text_view_cleared: {b_frames:?}"
    );
    // Legacy L keeps its current Text channel (old rule), gets no new event,
    // and can still send old-style channel text.
    let l_frames = frames_for(&mut l_ws, Duration::from_millis(220)).await;
    assert!(
        !l_frames
            .iter()
            .any(|frame| frame["type"] == "text_view_cleared"),
        "legacy session must not receive text_view_cleared: {l_frames:?}"
    );
    let l_snapshot = l_frames
        .iter()
        .find(|frame| frame["type"] == "snapshot")
        .expect("legacy snapshot after password change");
    assert_eq!(
        member(&l_snapshot["snapshot"], &l_uid).unwrap()["channel"],
        json!(text)
    );
    assert_legacy_snapshot(&l_snapshot["snapshot"]);
    let legacy_sent = run_command(
        &mut l_ws,
        json!({"type":"text","request":"legacy-send","text":"legacy still here"}),
    )
    .await;
    assert!(legacy_sent.ok, "{}", legacy_sent.message);
    assert!(event_of(&legacy_sent, "text").is_some_and(
        |event| event["channel"] == json!(text) && event["text"] == "legacy still here"
    ));
    assert_no_frames_of_type(&mut a_ws, "text").await;

    // A was cleared: old view cannot send, old password is rejected, new
    // password works and re-establishes the view.
    let a_after = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-after","channel":text,"text":"blocked"}),
    )
    .await;
    assert!(!a_after.ok);
    assert_eq!(a_after.message, TEXT_PASSWORD_REQUIRED);
    let a_old = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-old","channel":text,"password":"p1"}),
    )
    .await;
    assert!(!a_old.ok);
    assert_eq!(a_old.message, "频道密码不正确");
    let a_new = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-new","channel":text,"password":"p2"}),
    )
    .await;
    assert!(a_new.ok, "{}", a_new.message);
    let a_sent = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-new-send","channel":text,"text":"new password works"}),
    )
    .await;
    assert!(a_sent.ok, "{}", a_sent.message);

    // B's t1 unlock was cleared even though it was viewing other_text.
    let b_old = run_command(
        &mut b_ws,
        json!({"type":"view_text","request":"b-old","channel":text,"password":"p1"}),
    )
    .await;
    assert!(!b_old.ok);
    assert_eq!(b_old.message, "频道密码不正确");
    let b_new = run_command(
        &mut b_ws,
        json!({"type":"view_text","request":"b-new","channel":text,"password":"p2"}),
    )
    .await;
    assert!(b_new.ok, "{}", b_new.message);

    // Clearing the password removes unlocks but keeps A's current view.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: text.clone(),
            password: None,
        },
    )
    .await;
    let a_clear_send = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-clear-send","channel":text,"text":"view kept"}),
    )
    .await;
    assert!(a_clear_send.ok, "{}", a_clear_send.message);
    let l_still = run_command(
        &mut l_ws,
        json!({"type":"text","request":"l-still","text":"legacy after clear"}),
    )
    .await;
    assert!(l_still.ok, "{}", l_still.message);

    a_ws.close(None).await.unwrap();
    b_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn history_rejects_a_user_without_subscribe_on_an_unprotected_text_channel() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-history-no-sub",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let no_sub = create_group(
        &server,
        &mut admin_ws,
        "stage3-history-no-sub-group",
        GroupKind::Server,
        vec![ViewChannel, ReadMessages, ListFiles],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &uid, vec![no_sub]).await;
    let (mut ws, welcome) = login_v2(&server, &key, &public, "history-no-sub").await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    assert_eq!(
        member(&welcome["snapshot"], &uid).unwrap()["channel"],
        Value::Null
    );
    // ViewChannel+ReadMessages exist, but Subscribe is missing: neither
    // view_text nor channel-scope history can pass on this unprotected target.
    let history = run_command(
        &mut ws,
        json!({"type":"history","request":"no-sub-history","scope":"channel","channel":text}),
    )
    .await;
    assert!(!history.ok);
    assert_eq!(history.message, TEXT_VIEW_PERMISSION_REJECTED);
    let view = run_command(
        &mut ws,
        json!({"type":"view_text","request":"no-sub-view","channel":text}),
    )
    .await;
    assert!(!view.ok);
    assert_eq!(view.message, TEXT_VIEW_PERMISSION_REJECTED);
    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn history_is_rejected_after_unview_text() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-history-unview",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-history-unview-writer",
        GroupKind::Channel,
        vec![Text],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &text, Some(writer)).await;
    let (mut ws, _) = login_v2(&server, &key, &public, "history-unview").await;
    assert!(
        run_command(
            &mut ws,
            json!({"type":"view_text","request":"unview-test-view","channel":text})
        )
        .await
        .ok
    );
    let sent = run_command(
        &mut ws,
        json!({"type":"text","request":"unview-test-send","channel":text,"text":"still here"}),
    )
    .await;
    assert!(sent.ok, "{}", sent.message);
    let while_viewing = run_command(
        &mut ws,
        json!({"type":"history","request":"unview-history-ok","scope":"channel","channel":text}),
    )
    .await;
    assert!(while_viewing.ok, "{}", while_viewing.message);
    assert!(
        event_of(&while_viewing, "history").is_some_and(|event| event["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|message| message["text"] == "still here"))
    );
    let unview = run_command(
        &mut ws,
        json!({"type":"unview_text","request":"unview-test"}),
    )
    .await;
    assert!(unview.ok, "{}", unview.message);
    let after_unview = run_command(
        &mut ws,
        json!({"type":"history","request":"unview-history-denied","scope":"channel","channel":text}),
    )
    .await;
    assert!(!after_unview.ok);
    assert_eq!(after_unview.message, TEXT_NOT_VIEWING);
    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn history_is_rejected_for_the_old_channel_after_switching_view() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-history-switch-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-history-switch-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-history-switch-writer",
        GroupKind::Channel,
        vec![Text],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &t1, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &uid, &t2, Some(writer)).await;
    let (mut ws, _) = login_v2(&server, &key, &public, "history-switch").await;
    assert!(
        run_command(
            &mut ws,
            json!({"type":"view_text","request":"switch-view-one","channel":t1})
        )
        .await
        .ok
    );
    let sent_one = run_command(
        &mut ws,
        json!({"type":"text","request":"switch-send-one","channel":t1,"text":"message on one"}),
    )
    .await;
    assert!(sent_one.ok, "{}", sent_one.message);
    assert!(
        run_command(
            &mut ws,
            json!({"type":"view_text","request":"switch-view-two","channel":t2})
        )
        .await
        .ok
    );
    let sent_two = run_command(
        &mut ws,
        json!({"type":"text","request":"switch-send-two","channel":t2,"text":"message on two"}),
    )
    .await;
    assert!(sent_two.ok, "{}", sent_two.message);
    let old_history = run_command(
        &mut ws,
        json!({"type":"history","request":"switch-old-history","scope":"channel","channel":t1}),
    )
    .await;
    assert!(!old_history.ok);
    assert_eq!(old_history.message, TEXT_NOT_VIEWING);
    let current_history = run_command(
        &mut ws,
        json!({"type":"history","request":"switch-current-history","scope":"channel","channel":t2}),
    )
    .await;
    assert!(current_history.ok, "{}", current_history.message);
    let event = event_of(&current_history, "history").expect("current history event");
    assert_eq!(event["channel"], json!(t2));
    let texts: Vec<&str> = event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|message| message["text"].as_str())
        .collect();
    assert_eq!(texts, vec!["message on two"]);
    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_permission_revocation_clears_text_view_and_temp_text_channel_but_keeps_text_attach_loss_viewing(
) {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let temp = create_channel(
        &server,
        &mut admin_ws,
        "stage3-rv-temp",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-rv-text",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let protected = create_channel(
        &server,
        &mut admin_ws,
        "stage3-rv-protected",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: protected.clone(),
            password: Some("prot-pass".into()),
        },
    )
    .await;
    let base_caps = vec![ViewChannel, Subscribe, ReadMessages, ListFiles];
    let server_group = create_group(
        &server,
        &mut admin_ws,
        "stage3-rv-server",
        GroupKind::Server,
        base_caps.clone(),
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-rv-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;
    let (u_key, u_public) = key();
    let u_uid = uid_of(&u_public);
    server
        .app
        .store
        .authenticate(u_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &u_uid, vec![server_group]).await;
    for channel in [&temp, &text, &protected] {
        assign_channel_group(&mut admin_ws, &u_uid, channel, Some(writer.clone())).await;
    }
    let (mut u_ws, welcome) = login_v2(&server, &u_key, &u_public, "v2-rv").await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    assert_eq!(
        member(&welcome["snapshot"], &u_uid).unwrap()["channel"],
        Value::Null
    );

    // Viewing only a temporary Text channel: losing Subscribe clears the view,
    // notifies, and removes the now-empty temporary channel.
    assert!(
        run_command(
            &mut u_ws,
            json!({"type":"view_text","request":"view-temp","channel":temp})
        )
        .await
        .ok
    );
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-server",
        GroupKind::Server,
        vec![ViewChannel, ReadMessages, ListFiles],
    )
    .await;
    let _ = wait_text_view_cleared(&mut u_ws, &temp, TEXT_VIEW_PERMISSION_REJECTED).await;
    wait_channel_removed(&server, &temp).await;
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .all(|channel| channel.id != temp));
    assert!(ping(&mut u_ws).await, "voice-less v2 stays connected");

    // Restore Subscribe; now ReadMessages loss clears the permanent target.
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-server",
        GroupKind::Server,
        base_caps.clone(),
    )
    .await;
    assert!(
        run_command(
            &mut u_ws,
            json!({"type":"view_text","request":"view-text-1","channel":text})
        )
        .await
        .ok
    );
    let sent = run_command(
        &mut u_ws,
        json!({"type":"text","request":"send-1","channel":text,"text":"rv allowed"}),
    )
    .await;
    assert!(sent.ok, "{}", sent.message);
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-server",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ListFiles],
    )
    .await;
    let _ = wait_text_view_cleared(&mut u_ws, &text, TEXT_VIEW_PERMISSION_REJECTED).await;
    let after_read_loss = run_command(
        &mut u_ws,
        json!({"type":"text","request":"send-after-read-loss","channel":text,"text":"blocked"}),
    )
    .await;
    assert!(!after_read_loss.ok);
    assert_eq!(after_read_loss.message, TEXT_VIEW_PERMISSION_REJECTED);
    assert!(ping(&mut u_ws).await);

    // Restore both; ViewChannel loss clears + disconnects only voice; this
    // voice-less session stays connected and target operations become uniform
    // unavailable (no channel probing).
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-server",
        GroupKind::Server,
        base_caps.clone(),
    )
    .await;
    assert!(
        run_command(
            &mut u_ws,
            json!({"type":"view_text","request":"view-text-2","channel":text})
        )
        .await
        .ok
    );
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-server",
        GroupKind::Server,
        vec![Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let _ = wait_text_view_cleared(&mut u_ws, &text, TEXT_VIEW_PERMISSION_REJECTED).await;
    let after_view_loss = run_command(
        &mut u_ws,
        json!({"type":"text","request":"send-after-view-loss","channel":text,"text":"blocked"}),
    )
    .await;
    assert!(!after_view_loss.ok);
    assert_eq!(after_view_loss.message, TEXT_TARGET_UNAVAILABLE);
    assert!(ping(&mut u_ws).await);

    // Restore capabilities and prove Text/AttachFiles loss does NOT clear view:
    // subsequent writes fail with specific permission errors while history and
    // the existing view stay usable.
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-server",
        GroupKind::Server,
        base_caps.clone(),
    )
    .await;
    assert!(
        run_command(
            &mut u_ws,
            json!({"type":"view_text","request":"view-text-3","channel":text})
        )
        .await
        .ok
    );
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-writer",
        GroupKind::Channel,
        vec![AttachFiles],
    )
    .await;
    let no_text_frames = frames_for(&mut u_ws, Duration::from_millis(220)).await;
    assert!(
        !no_text_frames
            .iter()
            .any(|frame| frame["type"] == "text_view_cleared"),
        "losing Text must keep the view: {no_text_frames:?}"
    );
    let no_text = run_command(
        &mut u_ws,
        json!({"type":"text","request":"send-no-text","channel":text,"text":"blocked"}),
    )
    .await;
    assert!(!no_text.ok);
    assert_eq!(no_text.message, "没有发送频道消息的权限");
    let history = run_command(
        &mut u_ws,
        json!({"type":"history","request":"history-no-text","scope":"channel","channel":text}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-writer",
        GroupKind::Channel,
        vec![Text],
    )
    .await;
    let no_attach_frames = frames_for(&mut u_ws, Duration::from_millis(220)).await;
    assert!(
        !no_attach_frames
            .iter()
            .any(|frame| frame["type"] == "text_view_cleared"),
        "losing AttachFiles must keep the view: {no_attach_frames:?}"
    );
    let no_attach = run_command(
        &mut u_ws,
        json!({"type":"attachment","request":"attach-no-perm","channel":text,"file":"missing"}),
    )
    .await;
    assert!(!no_attach.ok);
    assert_eq!(no_attach.message, "没有发送附件的权限，请管理员授权");
    let restored_text = run_command(
        &mut u_ws,
        json!({"type":"text","request":"send-text-restored","channel":text,"text":"works"}),
    )
    .await;
    assert!(restored_text.ok, "{}", restored_text.message);
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;

    // A permission revocation (Subscribe) clears the view but retains the
    // channel unlock: after restoring Subscribe, viewing the protected target
    // again needs no password.
    assert!(run_command(
        &mut u_ws,
        json!({"type":"view_text","request":"view-protected","channel":protected,"password":"prot-pass"})
    )
    .await
    .ok);
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-server",
        GroupKind::Server,
        vec![ViewChannel, ReadMessages, ListFiles],
    )
    .await;
    let _ = wait_text_view_cleared(&mut u_ws, &protected, TEXT_VIEW_PERMISSION_REJECTED).await;
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage3-rv-server",
        GroupKind::Server,
        base_caps,
    )
    .await;
    let view_unlocked = run_command(
        &mut u_ws,
        json!({"type":"view_text","request":"view-protected-unlocked","channel":protected}),
    )
    .await;
    assert!(
        view_unlocked.ok,
        "permission loss must not remove the password unlock: {}",
        view_unlocked.message
    );

    u_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_temporary_text_channels_follow_viewers_disconnect_switch_and_legacy_occupancy() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let temp1 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-temp-text-one",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    let temp2 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-temp-text-two",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    let temp3 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-temp-text-three",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    let perm = create_channel(
        &server,
        &mut admin_ws,
        "stage3-temp-permanent",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let (a_key, a_public) = key();
    let (mut a_ws, _) = login_v2(&server, &a_key, &a_public, "temp-text-A").await;
    let (b_key, b_public) = key();
    let (mut b_ws, _) = login_v2(&server, &b_key, &b_public, "temp-text-B").await;
    let (l_key, l_public) = key();
    let (mut l_ws, _) = login_legacy(&server, &l_key, &l_public, "temp-text-L").await;

    // Two v2 viewers: switching one view away keeps the temp channel because
    // the other viewer still occupies it; unviewing the last one removes it.
    assert!(
        run_command(
            &mut a_ws,
            json!({"type":"view_text","request":"a-temp1","channel":temp1})
        )
        .await
        .ok
    );
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-temp1","channel":temp1})
        )
        .await
        .ok
    );
    let switched = run_command(
        &mut a_ws,
        json!({"type":"view_text","request":"a-perm","channel":perm}),
    )
    .await;
    assert!(switched.ok, "{}", switched.message);
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|channel| channel.id == temp1));
    let b_unview = run_command(
        &mut b_ws,
        json!({"type":"unview_text","request":"b-unview-temp1"}),
    )
    .await;
    assert!(b_unview.ok, "{}", b_unview.message);
    wait_channel_removed(&server, &temp1).await;

    // Disconnect of the last viewer releases a temporary text channel through
    // session cleanup.
    assert!(
        run_command(
            &mut a_ws,
            json!({"type":"view_text","request":"a-temp2","channel":temp2})
        )
        .await
        .ok
    );
    a_ws.close(None).await.unwrap();
    wait_channel_removed(&server, &temp2).await;

    // A legacy current channel counts as occupancy alongside v2 text viewers:
    // the v2 viewer leaving does not delete it until the legacy member moves.
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-temp3","channel":temp3})
        )
        .await
        .ok
    );
    let l_join = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-temp3","channel":temp3}),
    )
    .await;
    assert!(l_join.ok, "{}", l_join.message);
    let b_unview3 = run_command(
        &mut b_ws,
        json!({"type":"unview_text","request":"b-unview-temp3"}),
    )
    .await;
    assert!(b_unview3.ok, "{}", b_unview3.message);
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|channel| channel.id == temp3));
    let l_move = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-leave-temp3","channel":"lobby-voice"}),
    )
    .await;
    assert!(l_move.ok, "{}", l_move.message);
    wait_channel_removed(&server, &temp3).await;
    let remaining = server.app.store.channels().await.unwrap();
    assert!(remaining
        .iter()
        .all(|channel| channel.id != temp1 && channel.id != temp2 && channel.id != temp3));
    assert!(remaining.iter().any(|channel| channel.id == perm));

    b_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn reconnect_notice_is_filtered_by_snapshot_visibility_for_voice_text_and_voice_less_members()
{
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-notice-text",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let hidden_group = create_group(
        &server,
        &mut admin_ws,
        "stage3-notice-no-subscribe",
        GroupKind::Server,
        vec![ViewChannel, JoinVoice, ReadMessages, ListFiles],
    )
    .await;
    let no_join_group = create_group(
        &server,
        &mut admin_ws,
        "stage3-notice-no-join",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;

    // Hidden legacy and v2 observers lack Subscribe, so no member (including
    // the reconnecting one) appears in their Snapshot.members.
    let (l_hid_key, l_hid_public) = key();
    let l_hid_uid = uid_of(&l_hid_public);
    let (v_hid_key, v_hid_public) = key();
    let v_hid_uid = uid_of(&v_hid_public);
    let (m2_key, m2_public) = key();
    let m2_uid = uid_of(&m2_public);
    for public in [&l_hid_public, &v_hid_public, &m2_public] {
        server
            .app
            .store
            .authenticate(public.to_string(), String::new())
            .await
            .unwrap();
    }
    assign_server_groups(&mut admin_ws, &l_hid_uid, vec![hidden_group.clone()]).await;
    assign_server_groups(&mut admin_ws, &v_hid_uid, vec![hidden_group]).await;
    assign_server_groups(&mut admin_ws, &m2_uid, vec![no_join_group]).await;

    let (l_vis_key, l_vis_public) = key();
    let (v_vis_key, v_vis_public) = key();
    let (m_key, m_public) = key();
    let (m3_key, m3_public) = key();
    let (mut l_vis, _) = login_legacy(&server, &l_vis_key, &l_vis_public, "notice-L-vis").await;
    let (mut v_vis, _) = login_v2(&server, &v_vis_key, &v_vis_public, "notice-V-vis").await;
    let (mut l_hid, _) = login(
        &server,
        &l_hid_key,
        &l_hid_public,
        "notice-L-hid",
        "",
        "",
        false,
        None,
    )
    .await;
    let (mut v_hid, _) = login(
        &server,
        &v_hid_key,
        &v_hid_public,
        "notice-V-hid",
        "",
        "",
        false,
        Some(2),
    )
    .await;

    // (1) v2 member in the default voice room: visible legacy and v2
    // observers get the reconnect notice; observers without Subscribe do not.
    let (mut m_old, _) = login_v2(&server, &m_key, &m_public, "notice-M-voice").await;
    for ws in [
        &mut l_vis,
        &mut v_vis,
        &mut l_hid,
        &mut v_hid,
        &mut admin_ws,
    ] {
        drain_frames(ws).await;
    }
    let (mut m_new, m_welcome) = login(
        &server,
        &m_key,
        &m_public,
        "notice-M-voice",
        "",
        "",
        true,
        Some(2),
    )
    .await;
    assert_eq!(m_welcome["type"], "welcome", "{m_welcome}");
    wait_reconnect_notice(&mut l_vis).await;
    wait_reconnect_notice(&mut v_vis).await;
    assert_no_reconnect_notice(&mut l_hid).await;
    assert_no_reconnect_notice(&mut v_hid).await;
    let _ = until_frame(&mut m_old, "old M voice replaced", |frame| {
        frame["type"] == "end"
    })
    .await;
    wait_close(&mut m_old).await;
    m_new.close(None).await.unwrap();

    // (2) v2 voice-less member: appears in no viewer's snapshot -> nobody
    // receives a reconnect notice.
    let (mut m2_old, m2_welcome) = login_v2(&server, &m2_key, &m2_public, "notice-M2").await;
    assert_eq!(
        member(&m2_welcome["snapshot"], &m2_uid).unwrap()["channel"],
        Value::Null
    );
    for ws in [
        &mut l_vis,
        &mut v_vis,
        &mut l_hid,
        &mut v_hid,
        &mut admin_ws,
    ] {
        drain_frames(ws).await;
    }
    let (mut m2_new, m2_re_welcome) = login(
        &server,
        &m2_key,
        &m2_public,
        "notice-M2",
        "",
        "",
        true,
        Some(2),
    )
    .await;
    assert_eq!(m2_re_welcome["type"], "welcome", "{m2_re_welcome}");
    assert_no_reconnect_notice(&mut l_vis).await;
    assert_no_reconnect_notice(&mut v_vis).await;
    assert_no_reconnect_notice(&mut l_hid).await;
    assert_no_reconnect_notice(&mut v_hid).await;
    let _ = until_frame(&mut m2_old, "old M2 replaced", |frame| {
        frame["type"] == "end"
    })
    .await;
    wait_close(&mut m2_old).await;
    m2_new.close(None).await.unwrap();

    // (3) legacy member in a Text channel: legacy viewers with View+Subscribe
    // still see it (old behavior), while even a v2 viewer actively viewing
    // that same Text channel does not see it in Snapshot.members and receives
    // no reconnect notice.
    assert!(
        run_command(
            &mut v_vis,
            json!({"type":"view_text","request":"v-vis-view","channel":text})
        )
        .await
        .ok
    );
    let (mut m3_old, _) = login_legacy(&server, &m3_key, &m3_public, "notice-M3-legacy").await;
    let joined = run_command(
        &mut m3_old,
        json!({"type":"join","request":"m3-join","channel":text}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    for ws in [
        &mut l_vis,
        &mut v_vis,
        &mut l_hid,
        &mut v_hid,
        &mut admin_ws,
    ] {
        drain_frames(ws).await;
    }
    let (mut m3_new, m3_welcome) = login(
        &server,
        &m3_key,
        &m3_public,
        "notice-M3-legacy",
        "",
        "",
        true,
        None,
    )
    .await;
    assert_eq!(m3_welcome["type"], "welcome", "{m3_welcome}");
    assert_eq!(
        member(&m3_welcome["snapshot"], &uid_of(&m3_public)).unwrap()["channel"],
        json!(text)
    );
    wait_reconnect_notice(&mut l_vis).await;
    assert_no_reconnect_notice(&mut v_vis).await;
    assert_no_reconnect_notice(&mut l_hid).await;
    assert_no_reconnect_notice(&mut v_hid).await;
    let _ = until_frame(&mut m3_old, "old M3 replaced", |frame| {
        frame["type"] == "end"
    })
    .await;
    wait_close(&mut m3_old).await;
    m3_new.close(None).await.unwrap();

    l_vis.close(None).await.unwrap();
    v_vis.close(None).await.unwrap();
    l_hid.close(None).await.unwrap();
    v_hid.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_delete_text_channel_clears_views_and_deleting_voice_preserves_text_view() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-delete-text",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let other_text = create_channel(
        &server,
        &mut admin_ws,
        "stage3-delete-other-text",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let voice = create_channel(
        &server,
        &mut admin_ws,
        "stage3-delete-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-delete-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles],
    )
    .await;

    let (a_key, a_public) = key();
    let a_uid = uid_of(&a_public);
    let (b_key, b_public) = key();
    let (d_key, d_public) = key();
    let d_uid = uid_of(&d_public);
    let (c_key, c_public) = key();
    let c_uid = uid_of(&c_public);
    for public in [&a_public, &b_public, &d_public, &c_public] {
        server
            .app
            .store
            .authenticate(public.to_string(), String::new())
            .await
            .unwrap();
    }
    assign_channel_group(&mut admin_ws, &a_uid, &text, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &d_uid, &other_text, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &c_uid, "lobby-text", Some(writer)).await;

    let (mut a_ws, _) = login_v2(&server, &a_key, &a_public, "delete-A").await;
    let (mut b_ws, _) = login_v2(&server, &b_key, &b_public, "delete-B").await;
    let (mut d_ws, _) = login_v2(&server, &d_key, &d_public, "delete-D").await;
    let (mut c_ws, _) = login_v2(&server, &c_key, &c_public, "delete-C").await;
    assert!(
        run_command(
            &mut a_ws,
            json!({"type":"view_text","request":"a-view","channel":text})
        )
        .await
        .ok
    );
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-view","channel":text})
        )
        .await
        .ok
    );
    let a_sent = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-send","channel":text,"text":"before delete"}),
    )
    .await;
    assert!(a_sent.ok, "{}", a_sent.message);
    assert!(
        run_command(
            &mut c_ws,
            json!({"type":"view_text","request":"c-view","channel":"lobby-text"})
        )
        .await
        .ok
    );
    let c_sent = run_command(
        &mut c_ws,
        json!({"type":"text","request":"c-send","channel":"lobby-text","text":"default stays"}),
    )
    .await;
    assert!(c_sent.ok, "{}", c_sent.message);

    // D joins a custom voice channel and views a text channel independently.
    let joined = run_command(
        &mut d_ws,
        json!({"type":"join","request":"d-join","channel":voice}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    assert!(
        run_command(
            &mut d_ws,
            json!({"type":"view_text","request":"d-view","channel":other_text})
        )
        .await
        .ok
    );

    // Delete the viewed Text channel: both v2 viewers are cleared and notified
    // (while keeping their voice positions); the channel disappears.
    let deleted = manage(
        &mut admin_ws,
        ManagementCommand::DeleteChannel { id: text.clone() },
    )
    .await;
    assert!(deleted.ok, "{}", deleted.message);
    let _ = wait_text_view_cleared(&mut a_ws, &text, TEXT_VIEW_CLEARED_DELETED).await;
    let _ = wait_text_view_cleared(&mut b_ws, &text, TEXT_VIEW_CLEARED_DELETED).await;
    let a_frames = frames_for(&mut a_ws, Duration::from_millis(220)).await;
    let a_snapshot = a_frames
        .iter()
        .rev()
        .find(|frame| frame["type"] == "snapshot")
        .expect("snapshot after text channel deletion");
    assert_eq!(
        member(&a_snapshot["snapshot"], &a_uid).unwrap()["channel"],
        json!("lobby-voice"),
        "deleting a text channel must not move the voice location"
    );
    assert!(!channel_ids(&a_snapshot["snapshot"])
        .iter()
        .any(|id| id == &text));
    let a_missing = run_command(
        &mut a_ws,
        json!({"type":"text","request":"a-after-delete","channel":text,"text":"gone"}),
    )
    .await;
    assert!(!a_missing.ok);
    assert_eq!(a_missing.message, TEXT_TARGET_UNAVAILABLE);
    let b_frames = frames_for(&mut b_ws, Duration::from_millis(180)).await;
    assert!(b_frames.iter().any(|frame| {
        frame["type"] == "snapshot" && !channel_ids(&frame["snapshot"]).iter().any(|id| id == &text)
    }));

    // Deleting D's custom voice channel relocates D's voice but preserves its
    // independent text view/unlock state and ability to send to other_text.
    let deleted_voice = manage(
        &mut admin_ws,
        ManagementCommand::DeleteChannel { id: voice.clone() },
    )
    .await;
    assert!(deleted_voice.ok, "{}", deleted_voice.message);
    let d_moved = until_frame(&mut d_ws, "D moved by voice deletion", |frame| {
        frame["type"] == "snapshot"
            && member(&frame["snapshot"], &d_uid)
                .is_some_and(|member| member["channel"] == json!("lobby-voice"))
    })
    .await;
    assert!(!channel_ids(&d_moved["snapshot"])
        .iter()
        .any(|id| id == &voice));
    let d_sent = run_command(
        &mut d_ws,
        json!({"type":"text","request":"d-send","channel":other_text,"text":"text view survived"}),
    )
    .await;
    assert!(d_sent.ok, "{}", d_sent.message);
    assert!(event_of(&d_sent, "text").is_some_and(|event| {
        event["channel"] == json!(other_text) && event["text"] == "text view survived"
    }));

    // A failed deletion (protected default Text channel) must not clear the
    // viewer's current view.
    for ws in [&mut c_ws, &mut admin_ws] {
        drain_frames(ws).await;
    }
    let failed = manage(
        &mut admin_ws,
        ManagementCommand::DeleteChannel {
            id: "lobby-text".into(),
        },
    )
    .await;
    assert!(!failed.ok);
    assert_eq!(failed.message, "不能删除默认频道");
    let c_frames = frames_for(&mut c_ws, Duration::from_millis(200)).await;
    assert!(
        !c_frames
            .iter()
            .any(|frame| frame["type"] == "text_view_cleared"),
        "failed delete must not clear text view: {c_frames:?}"
    );
    let c_still = run_command(
        &mut c_ws,
        json!({"type":"text","request":"c-still","channel":"lobby-text","text":"still viewed"}),
    )
    .await;
    assert!(c_still.ok, "{}", c_still.message);

    a_ws.close(None).await.unwrap();
    b_ws.close(None).await.unwrap();
    d_ws.close(None).await.unwrap();
    c_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn explicit_targets_share_message_and_history_buckets_and_view_text_has_its_own_fixed_bucket()
{
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-rate-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-rate-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    // Test-local runtime settings: lower the message bucket to 2 burst / 1 per
    // second to prove cross-target sharing without changing any defaults.
    let mut hardening = server.app.store.hardening_settings().await.unwrap();
    hardening.message_rate.burst = 2;
    hardening.message_rate.per_second = 1;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::HardeningSettings {
            settings: hardening,
        },
    )
    .await;

    let base_caps = vec![ViewChannel, Subscribe, ReadMessages, ListFiles, ServerText];
    let server_group = create_group(
        &server,
        &mut admin_ws,
        "stage3-rate-server",
        GroupKind::Server,
        base_caps,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage3-rate-writer",
        GroupKind::Channel,
        vec![Text],
    )
    .await;
    let (r_key, r_public) = key();
    let r_uid = uid_of(&r_public);
    server
        .app
        .store
        .authenticate(r_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &r_uid, vec![server_group]).await;
    assign_channel_group(&mut admin_ws, &r_uid, &t1, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &r_uid, &t2, Some(writer)).await;
    let (mut r_ws, _) = login_v2(&server, &r_key, &r_public, "rate-R").await;

    // Invalid target/view checks happen before the message bucket: two failed
    // sends must not consume the two available message tokens.
    let invalid = run_command(
        &mut r_ws,
        json!({"type":"text","request":"rate-voice","channel":"lobby-voice","text":"x"}),
    )
    .await;
    assert!(!invalid.ok);
    assert_eq!(invalid.message, TEXT_SEND_VOICE_REJECTED);
    let not_viewing = run_command(
        &mut r_ws,
        json!({"type":"text","request":"rate-not-viewing","channel":t1,"text":"x"}),
    )
    .await;
    assert!(!not_viewing.ok);
    assert_eq!(not_viewing.message, TEXT_NOT_VIEWING);

    // One message token on t1 + one on t2 use the same UID bucket; the third
    // message (server scope) must be rejected even though its target differs.
    assert!(
        run_command(
            &mut r_ws,
            json!({"type":"view_text","request":"r-view-t1","channel":t1})
        )
        .await
        .ok
    );
    let first = run_command(
        &mut r_ws,
        json!({"type":"text","request":"rate-first","channel":t1,"text":"token one"}),
    )
    .await;
    assert!(first.ok, "{}", first.message);
    assert!(
        run_command(
            &mut r_ws,
            json!({"type":"view_text","request":"r-view-t2","channel":t2})
        )
        .await
        .ok
    );
    let second = run_command(
        &mut r_ws,
        json!({"type":"text","request":"rate-second","channel":t2,"text":"token two"}),
    )
    .await;
    assert!(second.ok, "{}", second.message);
    let third = run_command(
        &mut r_ws,
        json!({"type":"text","request":"rate-third","scope":"server","text":"token three"}),
    )
    .await;
    assert!(!third.ok);
    assert_eq!(third.message, MESSAGE_RATE_REJECTED);

    // Reading history across both targets requires switching the current view
    // (view bucket has spare capacity); the history bucket remains per UID and
    // is shared across the two targets.
    assert!(
        run_command(
            &mut r_ws,
            json!({"type":"view_text","request":"r-view-t1-again","channel":t1})
        )
        .await
        .ok
    );
    let mut current = t1.clone();
    let mut history_rate_limited = false;
    for (chunk, target) in [&t1, &t2, &t1, &t2].into_iter().enumerate() {
        if current != *target {
            let viewed = run_command(
                &mut r_ws,
                json!({"type":"view_text","request":format!("rate-view-{chunk}"),"channel":target}),
            )
            .await;
            assert!(viewed.ok, "{}", viewed.message);
            current = target.clone();
        }
        for sub in 0..4 {
            let index = chunk * 4 + sub;
            let outcome = run_command(
                &mut r_ws,
                json!({"type":"history","request":format!("rate-history-{index}"),"scope":"channel","channel":target}),
            )
            .await;
            if !outcome.ok {
                assert_eq!(outcome.message, HISTORY_RATE_REJECTED);
                history_rate_limited = true;
                break;
            }
        }
        if history_rate_limited {
            break;
        }
    }
    assert!(
        history_rate_limited,
        "rapid history requests across targets must share the per-UID history bucket"
    );

    // Admin has a fresh message bucket and can view rapidly. The fixed
    // view_text bucket rejects after the burst, but never consumes the message
    // bucket: a channel text send still succeeds after view rate limiting.
    let mut view_rate_limited = false;
    for index in 0..14 {
        let outcome = run_command(
            &mut admin_ws,
            json!({"type":"view_text","request":format!("admin-view-{index}"),"channel":"lobby-text"}),
        )
        .await;
        if !outcome.ok {
            assert_eq!(outcome.message, TEXT_VIEW_RATE_REJECTED);
            view_rate_limited = true;
            break;
        }
    }
    assert!(
        view_rate_limited,
        "rapid view_text switches must hit the fixed view bucket"
    );
    let admin_sent = run_command(
        &mut admin_ws,
        json!({"type":"text","request":"admin-view-independent-send","channel":"lobby-text","text":"still allowed"}),
    )
    .await;
    assert!(
        admin_sent.ok,
        "view_text must not consume the message bucket: {}",
        admin_sent.message
    );

    r_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn legacy_v2_commands_and_explicit_target_fields_are_business_errors_without_disconnect() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let (mut ws, welcome) =
        login_legacy(&server, &admin.key, &admin.public, "legacy-new-shapes").await;
    assert_eq!(welcome["type"], "welcome");
    for (request, frame, expected) in [
        (
            "legacy-view",
            json!({"type":"view_text","request":"legacy-view","channel":"lobby-text"}),
            LEGACY_MODEL_REJECTED,
        ),
        (
            "legacy-unview",
            json!({"type":"unview_text","request":"legacy-unview"}),
            LEGACY_MODEL_REJECTED,
        ),
        (
            "legacy-text-target",
            json!({"type":"text","request":"legacy-text-target","text":"x","channel":"lobby-text"}),
            LEGACY_MODEL_REJECTED,
        ),
        (
            "legacy-history-target",
            json!({"type":"history","request":"legacy-history-target","scope":"channel","channel":"lobby-text"}),
            LEGACY_MODEL_REJECTED,
        ),
        (
            "legacy-attachment-target",
            json!({"type":"attachment","request":"legacy-attachment-target","file":"missing","channel":"lobby-text"}),
            LEGACY_MODEL_REJECTED,
        ),
    ] {
        let outcome = run_command(&mut ws, frame).await;
        assert!(!outcome.ok, "{request}");
        assert_eq!(outcome.message, expected, "{request}");
        assert!(ping(&mut ws).await, "{request} must not disconnect legacy");
    }

    // Legacy's original commands still work exactly as before (no explicit
    // target field, current channel semantics, same error/notice shapes).
    let joined = run_command(
        &mut ws,
        json!({"type":"join","request":"legacy-join-text","channel":"lobby-text"}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let sent = run_command(
        &mut ws,
        json!({"type":"text","request":"legacy-old-shape","text":"old shape still works"}),
    )
    .await;
    assert!(sent.ok, "{}", sent.message);
    let event = event_of(&sent, "text").expect("legacy text event");
    assert_eq!(event["channel"], json!("lobby-text"));
    let history = run_command(
        &mut ws,
        json!({"type":"history","request":"legacy-old-history","scope":"channel"}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let history_event = event_of(&history, "history").expect("legacy history event");
    assert_eq!(history_event["channel"], json!("lobby-text"));
    assert!(history_event["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["text"] == "old shape still works"));
    ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn file_deleted_event_follows_text_view_audience_with_legacy_union() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-file-event-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage3-file-event-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let ops = create_group(
        &server,
        &mut admin_ws,
        "stage3-file-ops",
        GroupKind::Channel,
        vec![Upload, DeleteFiles],
    )
    .await;
    let (owner_key, owner_public) = key();
    let owner_uid = uid_of(&owner_public);
    server
        .app
        .store
        .authenticate(owner_public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &owner_uid, &t1, Some(ops)).await;

    // A v2 owner uploads/deletes a channel file in the explicit target t1.
    // HTTP target auth now reaches this path directly; FileDeleted follows the
    // stage-3 viewer audience (owner must view t1 to receive its own event)
    // plus legacy current-channel members.
    let (mut owner_ws, owner_welcome) =
        login_v2(&server, &owner_key, &owner_public, "file-owner").await;
    let owner_token = owner_welcome["session"].as_str().unwrap().to_owned();
    let owner_view = run_command(
        &mut owner_ws,
        json!({"type":"view_text","request":"owner-view","channel":t1}),
    )
    .await;
    assert!(owner_view.ok, "{}", owner_view.message);
    let (a_key, a_public) = key();
    let (mut a_ws, _) = login_v2(&server, &a_key, &a_public, "file-A").await;
    let (c_key, c_public) = key();
    let (mut c_ws, _) = login_v2(&server, &c_key, &c_public, "file-C").await;
    let (d_key, d_public) = key();
    let (mut d_ws, _) = login_v2(&server, &d_key, &d_public, "file-D").await;
    let (l_key, l_public) = key();
    let (mut l_ws, _) = login_legacy(&server, &l_key, &l_public, "file-L").await;
    assert!(
        run_command(
            &mut a_ws,
            json!({"type":"view_text","request":"a-view","channel":t1})
        )
        .await
        .ok
    );
    assert!(
        run_command(
            &mut c_ws,
            json!({"type":"view_text","request":"c-view","channel":t2})
        )
        .await
        .ok
    );
    let l_joined = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-join","channel":t1}),
    )
    .await;
    assert!(l_joined.ok, "{}", l_joined.message);

    let uploaded = upload_channel_file(
        &server,
        &owner_token,
        &t1,
        "stage3-event-file.txt",
        b"file event bytes",
    )
    .await;
    let file_id = uploaded["id"]
        .as_str()
        .unwrap_or_else(|| panic!("uploaded file id missing: {uploaded}"))
        .to_owned();
    for ws in [
        &mut owner_ws,
        &mut a_ws,
        &mut c_ws,
        &mut d_ws,
        &mut l_ws,
        &mut admin_ws,
    ] {
        drain_frames(ws).await;
    }
    delete_channel_file(&server, &owner_token, &t1, &file_id).await;
    let owner_event = until_frame(&mut owner_ws, "owner file_deleted", |frame| {
        frame["type"] == "file_deleted" && frame["file"] == json!(file_id)
    })
    .await;
    assert_eq!(owner_event["channel"], json!(t1));
    let a_event = until_frame(&mut a_ws, "v2 viewer file_deleted", |frame| {
        frame["type"] == "file_deleted" && frame["file"] == json!(file_id)
    })
    .await;
    assert_eq!(a_event["channel"], json!(t1));
    let l_event = until_frame(&mut l_ws, "legacy t1 file_deleted", |frame| {
        frame["type"] == "file_deleted" && frame["file"] == json!(file_id)
    })
    .await;
    assert_eq!(l_event["channel"], json!(t1));
    assert_no_frames_of_type(&mut c_ws, "file_deleted").await;
    assert_no_frames_of_type(&mut d_ws, "file_deleted").await;

    owner_ws.close(None).await.unwrap();
    a_ws.close(None).await.unwrap();
    c_ws.close(None).await.unwrap();
    d_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_takeover_does_not_inherit_text_view_or_unlock_and_releases_old_temp_text() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let protected = create_channel(
        &server,
        &mut admin_ws,
        "stage3-takeover-protected",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let temp = create_channel(
        &server,
        &mut admin_ws,
        "stage3-takeover-temp",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: protected.clone(),
            password: Some("takeover-pass".into()),
        },
    )
    .await;

    let (key, public) = key();
    let (mut first_ws, _) = login_v2(&server, &key, &public, "takeover-text").await;
    assert!(run_command(
        &mut first_ws,
        json!({"type":"view_text","request":"first-view","channel":protected,"password":"takeover-pass"})
    )
    .await
    .ok);
    // The first unlock works.
    let unlocked_history = run_command(
        &mut first_ws,
        json!({"type":"history","request":"first-history","scope":"channel","channel":protected}),
    )
    .await;
    assert!(unlocked_history.ok, "{}", unlocked_history.message);

    // S2 takeover starts with a fresh text state: neither the view nor the
    // protected channel unlock is inherited.
    let (mut second_ws, second_welcome) = login(
        &server,
        &key,
        &public,
        "takeover-text",
        "",
        "",
        true,
        Some(2),
    )
    .await;
    assert_eq!(second_welcome["type"], "welcome", "{second_welcome}");
    let locked_history = run_command(
        &mut second_ws,
        json!({"type":"history","request":"second-history","scope":"channel","channel":protected}),
    )
    .await;
    assert!(!locked_history.ok);
    assert_eq!(locked_history.message, TEXT_PASSWORD_REQUIRED);
    let view_without_pw = run_command(
        &mut second_ws,
        json!({"type":"view_text","request":"second-view-no-pw","channel":protected}),
    )
    .await;
    assert!(!view_without_pw.ok);
    assert_eq!(view_without_pw.message, "频道密码不正确");
    let _ = until_frame(&mut first_ws, "first text session replaced", |frame| {
        frame["type"] == "end"
    })
    .await;
    wait_close(&mut first_ws).await;

    // Now view a temporary Text channel and take over again: the replacement
    // gets no text view, and the old session's cleanup releases the temporary
    // channel because no viewer remains.
    assert!(
        run_command(
            &mut second_ws,
            json!({"type":"view_text","request":"second-view-temp","channel":temp})
        )
        .await
        .ok
    );
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|channel| channel.id == temp));
    let (mut third_ws, third_welcome) = login(
        &server,
        &key,
        &public,
        "takeover-text",
        "",
        "",
        true,
        Some(2),
    )
    .await;
    assert_eq!(third_welcome["type"], "welcome", "{third_welcome}");
    let _ = until_frame(&mut second_ws, "second text session replaced", |frame| {
        frame["type"] == "end"
    })
    .await;
    wait_close(&mut second_ws).await;
    wait_channel_removed(&server, &temp).await;
    // The replacement cannot history/read or send to the temp channel without
    // establishing a new view (history itself is allowed by plan matrix only if
    // the channel still exists; it must no longer exist).
    let gone = run_command(
        &mut third_ws,
        json!({"type":"history","request":"third-history","scope":"channel","channel":temp}),
    )
    .await;
    assert!(!gone.ok);
    assert_eq!(gone.message, TEXT_TARGET_UNAVAILABLE);

    third_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn password_set_cleans_temporary_text_channels_unless_a_legacy_current_occupant_remains() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let cp_clean = create_channel(
        &server,
        &mut admin_ws,
        "stage3-pw-temp-cp-clean",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    let cfg_clean = create_channel(
        &server,
        &mut admin_ws,
        "stage3-pw-temp-cfg-clean",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    let cfg_legacy = create_channel(
        &server,
        &mut admin_ws,
        "stage3-pw-temp-cfg-legacy",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    let cp_legacy = create_channel(
        &server,
        &mut admin_ws,
        "stage3-pw-temp-cp-legacy",
        ChannelKind::Text,
        ChannelLifetime::Temporary,
    )
    .await;
    let (a_key, a_public) = key();
    let (mut a_ws, _) = login_v2(&server, &a_key, &a_public, "pw-temp-A").await;
    let (b_key, b_public) = key();
    let (mut b_ws, _) = login_v2(&server, &b_key, &b_public, "pw-temp-B").await;
    let (l_key, l_public) = key();
    let (mut l_ws, _) = login_legacy(&server, &l_key, &l_public, "pw-temp-L").await;

    // ChannelPassword Set: the last v2 viewer is cleared and the resulting
    // empty temporary Text channel is cleaned up.
    assert!(
        run_command(
            &mut a_ws,
            json!({"type":"view_text","request":"a-cp-clean","channel":cp_clean})
        )
        .await
        .ok
    );
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: cp_clean.clone(),
            password: Some("cp-clean-pass".into()),
        },
    )
    .await;
    let _ = wait_text_view_cleared(&mut a_ws, &cp_clean, TEXT_VIEW_CLEARED_PASSWORD).await;
    wait_channel_removed(&server, &cp_clean).await;
    let a_frames = frames_for(&mut a_ws, Duration::from_millis(200)).await;
    let a_snapshot = a_frames
        .iter()
        .rev()
        .find(|frame| frame["type"] == "snapshot")
        .expect("snapshot after temporary password cleanup");
    assert!(!channel_ids(&a_snapshot["snapshot"])
        .iter()
        .any(|id| id == &cp_clean));
    assert!(!a_snapshot["snapshot"]["access"]["channels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["channel"] == json!(cp_clean)));

    // ConfigureChannel Set has the same cleanup behavior.
    assert!(
        run_command(
            &mut a_ws,
            json!({"type":"view_text","request":"a-cfg-clean","channel":cfg_clean})
        )
        .await
        .ok
    );
    let cfg_clean_name = server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|channel| channel.id == cfg_clean)
        .unwrap()
        .name;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ConfigureChannel {
            config: password_update_with_lifetime(
                &cfg_clean,
                &cfg_clean_name,
                ChannelLifetime::Temporary,
                Some("cfg-clean-pass"),
            ),
        },
    )
    .await;
    let _ = wait_text_view_cleared(&mut a_ws, &cfg_clean, TEXT_VIEW_CLEARED_PASSWORD).await;
    wait_channel_removed(&server, &cfg_clean).await;

    // ConfigureChannel Set with a legacy current occupant: the v2 viewer is
    // cleared, but the temp channel stays until the legacy member moves away.
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-cfg-legacy","channel":cfg_legacy})
        )
        .await
        .ok
    );
    let l_join = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-cfg-legacy","channel":cfg_legacy}),
    )
    .await;
    assert!(l_join.ok, "{}", l_join.message);
    let cfg_legacy_name = server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|channel| channel.id == cfg_legacy)
        .unwrap()
        .name;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ConfigureChannel {
            config: password_update_with_lifetime(
                &cfg_legacy,
                &cfg_legacy_name,
                ChannelLifetime::Temporary,
                Some("cfg-legacy-pass"),
            ),
        },
    )
    .await;
    let _ = wait_text_view_cleared(&mut b_ws, &cfg_legacy, TEXT_VIEW_CLEARED_PASSWORD).await;
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|channel| channel.id == cfg_legacy));
    let l_move = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-cfg-legacy-leave","channel":"lobby-voice"}),
    )
    .await;
    assert!(l_move.ok, "{}", l_move.message);
    wait_channel_removed(&server, &cfg_legacy).await;

    // ChannelPassword Set with a legacy current occupant likewise keeps the
    // channel until that legacy member moves.
    assert!(
        run_command(
            &mut b_ws,
            json!({"type":"view_text","request":"b-cp-legacy","channel":cp_legacy})
        )
        .await
        .ok
    );
    let l_join2 = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-cp-legacy","channel":cp_legacy}),
    )
    .await;
    assert!(l_join2.ok, "{}", l_join2.message);
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: cp_legacy.clone(),
            password: Some("cp-legacy-pass".into()),
        },
    )
    .await;
    let _ = wait_text_view_cleared(&mut b_ws, &cp_legacy, TEXT_VIEW_CLEARED_PASSWORD).await;
    assert!(server
        .app
        .store
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|channel| channel.id == cp_legacy));
    let l_move2 = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-cp-legacy-leave","channel":"lobby-voice"}),
    )
    .await;
    assert!(l_move2.ok, "{}", l_move2.message);
    wait_channel_removed(&server, &cp_legacy).await;

    let remaining = server.app.store.channels().await.unwrap();
    assert!(remaining.iter().all(|channel| channel.id != cp_clean
        && channel.id != cfg_clean
        && channel.id != cfg_legacy
        && channel.id != cp_legacy));
    a_ws.close(None).await.unwrap();
    b_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn voice_password_unlock_and_membership_control_archive_and_files() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let voice = create_channel(
        &server,
        &mut admin_ws,
        "stage4-protected-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let ops = create_group(
        &server,
        &mut admin_ws,
        "stage4-protected-voice-ops",
        GroupKind::Channel,
        vec![Upload, Download, RenameFiles, DeleteFiles],
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: voice.clone(),
            password: Some("voice-secret".into()),
        },
    )
    .await;
    let (u_key, u_public) = key();
    let u_uid = uid_of(&u_public);
    server
        .app
        .store
        .authenticate(u_public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &u_uid, &voice, Some(ops)).await;
    let (mut u_ws, u_welcome) = login_v2(&server, &u_key, &u_public, "protected-voice-U").await;
    let u_token = u_welcome["session"].as_str().unwrap().to_owned();
    assert_eq!(
        member(&u_welcome["snapshot"], &u_uid).unwrap()["channel"],
        json!("lobby-voice")
    );
    let client = reqwest::Client::new();

    // Not a member and not unlocked: archive and target files require the
    // password; no row or quota is created by the rejected upload.
    let history = run_command(
        &mut u_ws,
        json!({"type":"history","request":"locked-voice-history","scope":"channel","channel":voice}),
    )
    .await;
    assert!(!history.ok);
    assert_eq!(history.message, TEXT_PASSWORD_REQUIRED);
    let (status, body) = list_files(&server, &u_token, &voice).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["message"], TEXT_PASSWORD_REQUIRED);
    let upload = client
        .put(format!(
            "{}/api/ycall/files/{voice}/locked.txt",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&u_token)
        .body("locked")
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), reqwest::StatusCode::FORBIDDEN);
    let upload_body: Value = upload.json().await.unwrap();
    assert_eq!(upload_body["message"], TEXT_PASSWORD_REQUIRED);

    let wrong = run_command(
        &mut u_ws,
        json!({"type":"join","request":"wrong-voice-join","channel":voice,"password":"wrong"}),
    )
    .await;
    assert!(!wrong.ok);
    assert_eq!(wrong.message, "频道密码不正确");
    let joined = run_command(
        &mut u_ws,
        json!({"type":"join","request":"voice-join","channel":voice,"password":"voice-secret"}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);

    // Current membership + verified password unlock the archive and files.
    let history = run_command(
        &mut u_ws,
        json!({"type":"history","request":"member-voice-history","scope":"channel","channel":voice}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let (status, body) = list_files(&server, &u_token, &voice).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let uploaded = upload_channel_file(
        &server,
        &u_token,
        &voice,
        "voice-file.txt",
        b"voice file bytes",
    )
    .await;
    let file_id = uploaded["id"]
        .as_str()
        .unwrap_or_else(|| panic!("voice file id missing: {uploaded}"))
        .to_owned();
    let ticket = client
        .post(format!(
            "{}/api/ycall/files/{voice}/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&u_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ticket.status(), reqwest::StatusCode::OK);
    let ticket: Value = ticket.json().await.unwrap();
    let old_path = ticket["path"].as_str().unwrap().to_owned();

    // Leaving keeps the verified unlock; a non-member can still read the
    // archive and use target files/tickets.
    let left = run_command(
        &mut u_ws,
        json!({"type":"leave_voice","request":"voice-leave"}),
    )
    .await;
    assert!(left.ok, "{}", left.message);
    let history = run_command(
        &mut u_ws,
        json!({"type":"history","request":"unlocked-voice-history","scope":"channel","channel":voice}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let (status, body) = list_files(&server, &u_token, &voice).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");

    // Password Set clears every v2 unlock and revokes the target's transfers
    // and tickets; the old ticket cannot be revived by a later unlock.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: voice.clone(),
            password: Some("voice-secret-2".into()),
        },
    )
    .await;
    let history = run_command(
        &mut u_ws,
        json!({"type":"history","request":"set-locked-history","scope":"channel","channel":voice}),
    )
    .await;
    assert!(!history.ok);
    assert_eq!(history.message, TEXT_PASSWORD_REQUIRED);
    let (status, body) = list_files(&server, &u_token, &voice).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["message"], TEXT_PASSWORD_REQUIRED);
    let old_ticket = client
        .get(format!("{}{old_path}", server.audience))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            old_ticket.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "old ticket survived password Set: {}",
        old_ticket.status()
    );

    // Re-join with the new password, then Set again while the user is a
    // current member: membership is not kicked, unlock is cleared, and the
    // current-member exemption still permits archive/file reads.
    let joined = run_command(
        &mut u_ws,
        json!({"type":"join","request":"voice-join-2","channel":voice,"password":"voice-secret-2"}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: voice.clone(),
            password: Some("voice-secret-3".into()),
        },
    )
    .await;
    let history = run_command(
        &mut u_ws,
        json!({"type":"history","request":"member-after-set-history","scope":"channel","channel":voice}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let (status, body) = list_files(&server, &u_token, &voice).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let left = run_command(
        &mut u_ws,
        json!({"type":"leave_voice","request":"voice-leave-2"}),
    )
    .await;
    assert!(left.ok, "{}", left.message);
    let history = run_command(
        &mut u_ws,
        json!({"type":"history","request":"after-leave-set-history","scope":"channel","channel":voice}),
    )
    .await;
    assert!(!history.ok);
    assert_eq!(history.message, TEXT_PASSWORD_REQUIRED);
    let (status, body) = list_files(&server, &u_token, &voice).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["message"], TEXT_PASSWORD_REQUIRED);

    // Auth on a protected default voice also records its unlock: after
    // leave_voice the user can still read that archive and files until Set.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: "lobby-voice".into(),
            password: Some("default-voice-secret".into()),
        },
    )
    .await;
    let (a_key, a_public) = key();
    let (mut a_ws, a_welcome) = login(
        &server,
        &a_key,
        &a_public,
        "protected-default-auth",
        "",
        "default-voice-secret",
        false,
        Some(2),
    )
    .await;
    assert_eq!(a_welcome["type"], "welcome", "{a_welcome}");
    let a_token = a_welcome["session"].as_str().unwrap().to_owned();
    let left = run_command(
        &mut a_ws,
        json!({"type":"leave_voice","request":"default-leave"}),
    )
    .await;
    assert!(left.ok, "{}", left.message);
    let history = run_command(
        &mut a_ws,
        json!({"type":"history","request":"default-unlocked-history","scope":"channel","channel":"lobby-voice"}),
    )
    .await;
    assert!(history.ok, "{}", history.message);
    let (status, body) = list_files(&server, &a_token, "lobby-voice").await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: "lobby-voice".into(),
            password: Some("default-voice-secret-2".into()),
        },
    )
    .await;
    let history = run_command(
        &mut a_ws,
        json!({"type":"history","request":"default-set-history","scope":"channel","channel":"lobby-voice"}),
    )
    .await;
    assert!(!history.ok);
    assert_eq!(history.message, TEXT_PASSWORD_REQUIRED);

    u_ws.close(None).await.unwrap();
    a_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn v2_channel_files_authorize_explicit_text_and_voice_targets() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage4-files-text",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let voice = create_channel(
        &server,
        &mut admin_ws,
        "stage4-files-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let ops = create_group(
        &server,
        &mut admin_ws,
        "stage4-files-ops",
        GroupKind::Channel,
        vec![Upload, Download, RenameFiles, DeleteFiles],
    )
    .await;
    let (u_key, u_public) = key();
    let uid = uid_of(&u_public);
    server
        .app
        .store
        .authenticate(u_public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &text, Some(ops.clone())).await;
    assign_channel_group(&mut admin_ws, &uid, &voice, Some(ops)).await;
    let (mut ws, welcome) = login_v2(&server, &u_key, &u_public, "files-target").await;
    let token = welcome["session"].as_str().unwrap().to_owned();
    let left = run_command(
        &mut ws,
        json!({"type":"leave_voice","request":"files-leave"}),
    )
    .await;
    assert!(left.ok, "{}", left.message);
    let client = reqwest::Client::new();
    let image = tiny_png();

    // Both Text and Voice channel files work from a voice-less v2 session and
    // without text_view; target permissions are the only file gate.
    let mut ids = Vec::new();
    for (channel, name) in [(&text, "text-file.png"), (&voice, "voice-file.png")] {
        let uploaded = upload_channel_file(&server, &token, channel, name, &image).await;
        ids.push((
            channel.clone(),
            uploaded["id"]
                .as_str()
                .unwrap_or_else(|| panic!("file id missing: {uploaded}"))
                .to_owned(),
        ));
        let (status, body) = list_files(&server, &token, channel).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{channel}: {body}");
        assert!(body["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|file| file["name"] == json!(name)));
        // Folder creation uses the target Upload permission too.
        let folder = client
            .post(format!("{}/api/ycall/folders/{channel}", server.audience))
            .header("origin", &server.audience)
            .bearer_auth(&token)
            .json(&json!({"name":"docs","directory":"/"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            folder.status(),
            reqwest::StatusCode::CREATED,
            "{channel} folder"
        );
    }

    let (text_id, voice_id) = (&ids[0].1, &ids[1].1);
    // Rename and preview a Text target file while never viewing that Text
    // channel; download via ticket and delete a Voice target file.
    let renamed = client
        .post(format!(
            "{}/api/ycall/files/{text}/{text_id}/rename",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .json(&json!({"name":"text-renamed.png"}))
        .send()
        .await
        .unwrap();
    assert_eq!(renamed.status(), reqwest::StatusCode::NO_CONTENT);
    let (status, body) = list_files(&server, &token, &text).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert!(body["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|file| file["name"] == "text-renamed.png"));
    for (channel, id) in [(&text, text_id), (&voice, voice_id)] {
        let preview = client
            .get(format!(
                "{}/api/ycall/files/{channel}/{id}/preview",
                server.audience
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(
            preview.status(),
            reqwest::StatusCode::OK,
            "{channel} preview"
        );
        assert!(!preview.bytes().await.unwrap().is_empty());
        let ticket = client
            .post(format!(
                "{}/api/ycall/files/{channel}/{id}/ticket",
                server.audience
            ))
            .header("origin", &server.audience)
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(ticket.status(), reqwest::StatusCode::OK, "{channel} ticket");
        let ticket: Value = ticket.json().await.unwrap();
        let path = ticket["path"].as_str().expect("channel file ticket path");
        let download = client
            .get(format!("{}{path}", server.audience))
            .send()
            .await
            .unwrap();
        assert_eq!(download.status(), reqwest::StatusCode::OK);
        assert_eq!(download.bytes().await.unwrap().as_ref(), image.as_slice());
    }
    let deleted = client
        .delete(format!(
            "{}/api/ycall/files/{voice}/{voice_id}",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), reqwest::StatusCode::NO_CONTENT);
    let (status, body) = list_files(&server, &token, &voice).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert!(body["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|file| file["id"] != json!(voice_id)));

    // Direction capabilities stay independent: a user with Upload+ListFiles
    // but no Download can upload/list, while ticket creation is denied.
    let no_download = create_group(
        &server,
        &mut admin_ws,
        "stage4-files-no-download",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let upload_only = create_group(
        &server,
        &mut admin_ws,
        "stage4-files-upload-only",
        GroupKind::Channel,
        vec![Upload],
    )
    .await;
    let (r_key, r_public) = key();
    let r_uid = uid_of(&r_public);
    server
        .app
        .store
        .authenticate(r_public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &r_uid, vec![no_download]).await;
    assign_channel_group(&mut admin_ws, &r_uid, &text, Some(upload_only)).await;
    let (mut r_ws, r_welcome) = login_v2(&server, &r_key, &r_public, "files-restricted").await;
    let r_token = r_welcome["session"].as_str().unwrap().to_owned();
    let restricted = upload_channel_file(
        &server,
        &r_token,
        &text,
        "restricted.txt",
        b"uploaded without download",
    )
    .await;
    let restricted_id = restricted["id"]
        .as_str()
        .unwrap_or_else(|| panic!("restricted upload id missing: {restricted}"))
        .to_owned();
    let (status, body) = list_files(&server, &r_token, &text).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let denied_ticket = client
        .post(format!(
            "{}/api/ycall/files/{text}/{restricted_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&r_token)
        .send()
        .await
        .unwrap();
    assert_eq!(denied_ticket.status(), reqwest::StatusCode::FORBIDDEN);
    let denied_voice = client
        .put(format!(
            "{}/api/ycall/files/{voice}/restricted.txt",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&r_token)
        .body("no upload on this target")
        .send()
        .await
        .unwrap();
    assert_eq!(denied_voice.status(), reqwest::StatusCode::FORBIDDEN);

    ws.close(None).await.unwrap();
    r_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn unview_text_cancels_target_transfers_and_tickets_but_keeps_other_target() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage4-cancel-unview-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage4-cancel-unview-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let ops = create_group(
        &server,
        &mut admin_ws,
        "stage4-cancel-unview-ops",
        GroupKind::Channel,
        vec![Upload, Download, RenameFiles, DeleteFiles],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &t1, Some(ops.clone())).await;
    assign_channel_group(&mut admin_ws, &uid, &t2, Some(ops)).await;
    let (mut ws, welcome) = login_v2(&server, &key, &public, "cancel-unview").await;
    let token = welcome["session"].as_str().unwrap().to_owned();
    let client = reqwest::Client::new();
    let viewed = run_command(
        &mut ws,
        json!({"type":"view_text","request":"cancel-view","channel":t1}),
    )
    .await;
    assert!(viewed.ok, "{}", viewed.message);

    let one = upload_channel_file(&server, &token, &t1, "one.bin", b"one").await;
    let one_id = one["id"].as_str().unwrap().to_owned();
    let two = upload_channel_file(&server, &token, &t2, "two.bin", b"two").await;
    let two_id = two["id"].as_str().unwrap().to_owned();
    let large: Vec<u8> = (0..65536).map(|n| (n % 251) as u8).collect();
    let large_entry = upload_channel_file(&server, &token, &t1, "large.bin", &large).await;
    let large_id = large_entry["id"].as_str().unwrap().to_owned();
    let ticket_path = |id: &str, channel: &str| {
        let client = client.clone();
        let audience = server.audience.clone();
        let token = token.clone();
        let id = id.to_owned();
        let channel = channel.to_owned();
        async move {
            let response = client
                .post(format!("{audience}/api/ycall/files/{channel}/{id}/ticket"))
                .header("origin", &audience)
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            response.json::<Value>().await.unwrap()["path"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let one_ticket = ticket_path(&one_id, &t1).await;
    let two_ticket = ticket_path(&two_id, &t2).await;

    // Slow the large download, start it, and start a partial upload to t1.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::FileLimits {
            limits: FileLimits {
                max_bytes: 50_000_000,
                upload_bps: 0,
                download_bps: 1,
            },
        },
    )
    .await;
    let slow_ticket = ticket_path(&large_id, &t1).await;
    let slow = client
        .get(format!("{}{slow_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(slow.status(), reqwest::StatusCode::OK);
    let mut partial = raw_partial_put(
        &server,
        &token,
        &format!("/api/ycall/files/{t1}/inflight.bin"),
        1024,
        b"partial",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // unview_text revokes the whole t1 target scope: in-flight upload and
    // download stop and the old t1 ticket is rejected, while t2 stays alive.
    let unview = run_command(
        &mut ws,
        json!({"type":"unview_text","request":"cancel-unview"}),
    )
    .await;
    assert!(unview.ok, "{}", unview.message);
    let partial_response = raw_http_response(&mut partial).await;
    assert!(
        partial_response.starts_with("HTTP/1.1 403"),
        "in-flight upload was not cancelled: {partial_response}"
    );
    let slow_body = tokio::time::timeout(Duration::from_secs(3), slow.bytes()).await;
    assert!(
        slow_body.is_ok_and(|result| result.is_err()),
        "in-flight download was not cancelled by unview_text"
    );
    let old_one = client
        .get(format!("{}{one_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            old_one.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "old t1 ticket survived unview_text: {}",
        old_one.status()
    );
    let two_download = client
        .get(format!("{}{two_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(two_download.status(), reqwest::StatusCode::OK);
    assert_eq!(two_download.bytes().await.unwrap().as_ref(), b"two");

    // A new t1 channel-file request is allowed (unlock/View/Download remain);
    // only the old in-flight operations and tickets were revoked.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::FileLimits {
            limits: FileLimits::default(),
        },
    )
    .await;
    let (status, body) = list_files(&server, &token, &t1).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let fresh_ticket = ticket_path(&one_id, &t1).await;
    let fresh_download = client
        .get(format!("{}{fresh_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(fresh_download.status(), reqwest::StatusCode::OK);
    assert_eq!(fresh_download.bytes().await.unwrap().as_ref(), b"one");

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn view_text_switch_cancels_attachment_upload_but_keeps_old_channel_ticket() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage4-switch-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage4-switch-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage4-switch-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles, Upload, Download],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &t1, Some(writer)).await;
    let (mut ws, welcome) = login_v2(&server, &key, &public, "switch-attach").await;
    let token = welcome["session"].as_str().unwrap().to_owned();
    let client = reqwest::Client::new();
    let viewed = run_command(
        &mut ws,
        json!({"type":"view_text","request":"switch-view-one","channel":t1}),
    )
    .await;
    assert!(viewed.ok, "{}", viewed.message);

    // Channel-file upload/ticket on t1 do not require text_view and must
    // survive switching the view to t2.
    let file = upload_channel_file(&server, &token, &t1, "keep.bin", b"keep me").await;
    let file_id = file["id"].as_str().unwrap().to_owned();
    let ticket = client
        .post(format!(
            "{}/api/ycall/files/{t1}/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(ticket.status(), reqwest::StatusCode::OK);
    let ticket: Value = ticket.json().await.unwrap();
    let path = ticket["path"].as_str().unwrap().to_owned();

    // Attachment upload requires the current view, so switching away cancels
    // an in-flight upload to the old target.
    let mut partial = raw_partial_put(
        &server,
        &token,
        &format!("/api/ycall/attachments/{t1}/inflight.png"),
        1024,
        b"partial",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let switched = run_command(
        &mut ws,
        json!({"type":"view_text","request":"switch-view-two","channel":t2}),
    )
    .await;
    assert!(switched.ok, "{}", switched.message);
    let partial_response = raw_http_response(&mut partial).await;
    assert!(
        partial_response.starts_with("HTTP/1.1 403"),
        "attachment upload was not cancelled on view switch: {partial_response}"
    );

    // The old t1 channel-file ticket remains valid (only Attach was revoked).
    let old_ticket = client
        .get(format!("{}{path}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(old_ticket.status(), reqwest::StatusCode::OK);
    assert_eq!(old_ticket.bytes().await.unwrap().as_ref(), b"keep me");

    // A new attachment upload to t1 is now rejected because the session is
    // viewing t2; channel-file listing on t1 still works.
    let denied = client
        .put(format!(
            "{}/api/ycall/attachments/{t1}/denied.png",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .body(tiny_png())
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
    let (status, body) = list_files(&server, &token, &t1).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn leave_voice_cancels_voice_target_but_preserves_text_target_ticket() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let voice = create_channel(
        &server,
        &mut admin_ws,
        "stage4-leave-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage4-leave-text",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let ops = create_group(
        &server,
        &mut admin_ws,
        "stage4-leave-ops",
        GroupKind::Channel,
        vec![Upload, Download, RenameFiles, DeleteFiles],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &voice, Some(ops.clone())).await;
    assign_channel_group(&mut admin_ws, &uid, &text, Some(ops)).await;
    let (mut ws, welcome) = login_v2(&server, &key, &public, "leave-cancel").await;
    let token = welcome["session"].as_str().unwrap().to_owned();
    let client = reqwest::Client::new();
    let joined = run_command(
        &mut ws,
        json!({"type":"join","request":"leave-join","channel":voice}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);

    let voice_file = upload_channel_file(&server, &token, &voice, "voice.bin", b"voice").await;
    let voice_id = voice_file["id"].as_str().unwrap().to_owned();
    let text_file = upload_channel_file(&server, &token, &text, "text.bin", b"text").await;
    let text_id = text_file["id"].as_str().unwrap().to_owned();
    let ticket = |channel: String, id: String| {
        let client = client.clone();
        let audience = server.audience.clone();
        let token = token.clone();
        async move {
            let response = client
                .post(format!("{audience}/api/ycall/files/{channel}/{id}/ticket"))
                .header("origin", &audience)
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            response.json::<Value>().await.unwrap()["path"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let voice_ticket = ticket(voice.clone(), voice_id.clone()).await;
    let text_ticket = ticket(text.clone(), text_id).await;
    let mut partial = raw_partial_put(
        &server,
        &token,
        &format!("/api/ycall/files/{voice}/inflight.bin"),
        1024,
        b"partial",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let left = run_command(
        &mut ws,
        json!({"type":"leave_voice","request":"leave-cancel"}),
    )
    .await;
    assert!(left.ok, "{}", left.message);
    let partial_response = raw_http_response(&mut partial).await;
    assert!(
        partial_response.starts_with("HTTP/1.1 403"),
        "voice-target upload was not cancelled by leave_voice: {partial_response}"
    );
    let old_voice = client
        .get(format!("{}{voice_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            old_voice.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "voice ticket survived leave_voice: {}",
        old_voice.status()
    );
    let text_download = client
        .get(format!("{}{text_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(text_download.status(), reqwest::StatusCode::OK);
    assert_eq!(text_download.bytes().await.unwrap().as_ref(), b"text");

    // After leaving, new target requests on the (unprotected) Voice channel
    // are allowed again; only the old target scope/ticket was revoked.
    let (status, body) = list_files(&server, &token, &voice).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let fresh_ticket = ticket(voice.clone(), voice_id).await;
    let fresh_download = client
        .get(format!("{}{fresh_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(fresh_download.status(), reqwest::StatusCode::OK);
    assert_eq!(fresh_download.bytes().await.unwrap().as_ref(), b"voice");

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn permission_revocation_cancels_affected_target_directions() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage4-perm-target",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let ops = create_group(
        &server,
        &mut admin_ws,
        "stage4-perm-ops",
        GroupKind::Channel,
        vec![Upload, Download],
    )
    .await;
    let no_download = create_group(
        &server,
        &mut admin_ws,
        "stage4-perm-no-download",
        GroupKind::Server,
        vec![ViewChannel, Subscribe, ReadMessages, ListFiles],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_server_groups(&mut admin_ws, &uid, vec![no_download]).await;
    assign_channel_group(&mut admin_ws, &uid, &text, Some(ops)).await;
    let (mut ws, welcome) = login_v2(&server, &key, &public, "perm-target").await;
    let token = welcome["session"].as_str().unwrap().to_owned();
    let client = reqwest::Client::new();
    let file = upload_channel_file(&server, &token, &text, "perm.bin", b"perm bytes").await;
    let file_id = file["id"].as_str().unwrap().to_owned();
    let make_ticket = || {
        let client = client.clone();
        let audience = server.audience.clone();
        let token = token.clone();
        let text = text.clone();
        let file_id = file_id.clone();
        async move {
            let response = client
                .post(format!(
                    "{audience}/api/ycall/files/{text}/{file_id}/ticket"
                ))
                .header("origin", &audience)
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            response.json::<Value>().await.unwrap()["path"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let first_ticket = make_ticket().await;
    let mut partial = raw_partial_put(
        &server,
        &token,
        &format!("/api/ycall/files/{text}/inflight.bin"),
        1024,
        b"partial",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Revoke Upload only: the in-flight upload is cancelled, while the
    // existing download ticket and new downloads keep working.
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage4-perm-ops",
        GroupKind::Channel,
        vec![Download],
    )
    .await;
    let partial_response = raw_http_response(&mut partial).await;
    assert!(
        partial_response.starts_with("HTTP/1.1 403"),
        "in-flight upload was not cancelled by Upload loss: {partial_response}"
    );
    let still_valid = client
        .get(format!("{}{first_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(still_valid.status(), reqwest::StatusCode::OK);
    assert_eq!(still_valid.bytes().await.unwrap().as_ref(), b"perm bytes");
    let second_ticket = make_ticket().await;
    let new_upload = client
        .put(format!(
            "{}/api/ycall/files/{text}/after-upload-loss.bin",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .body("denied")
        .send()
        .await
        .unwrap();
    assert_eq!(new_upload.status(), reqwest::StatusCode::FORBIDDEN);

    // Revoke Download: the remaining ticket is invalidated, while list access
    // (ListFiles from the server group) remains.
    update_group_caps(
        &mut admin_ws,
        &server,
        "stage4-perm-ops",
        GroupKind::Channel,
        vec![],
    )
    .await;
    let invalidated = client
        .get(format!("{}{second_ticket}", server.audience))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            invalidated.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "download ticket survived Download loss: {}",
        invalidated.status()
    );
    let (status, body) = list_files(&server, &token, &text).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn delete_channel_cancels_target_draft_and_ticket_and_preserves_other_target() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let t1 = create_channel(
        &server,
        &mut admin_ws,
        "stage4-delete-target-one",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let t2 = create_channel(
        &server,
        &mut admin_ws,
        "stage4-delete-target-two",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage4-delete-target-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles, Upload, Download],
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &t1, Some(writer.clone())).await;
    assign_channel_group(&mut admin_ws, &uid, &t2, Some(writer)).await;
    let (mut ws, welcome) = login_v2(&server, &key, &public, "delete-target").await;
    let token = welcome["session"].as_str().unwrap().to_owned();
    let client = reqwest::Client::new();
    let image = tiny_png();
    let viewed = run_command(
        &mut ws,
        json!({"type":"view_text","request":"delete-view","channel":t1}),
    )
    .await;
    assert!(viewed.ok, "{}", viewed.message);
    let draft = upload_draft(&server, &token, &t1, "published.png", &image).await;
    let attachment_id = draft["id"].as_str().unwrap().to_owned();
    let published = run_command(
        &mut ws,
        json!({"type":"attachment","request":"delete-publish","channel":t1,"file":attachment_id,"text":"to delete"}),
    )
    .await;
    assert!(published.ok, "{}", published.message);
    let attachment_ticket = client
        .post(format!(
            "{}/api/ycall/attachments/{t1}/{attachment_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(attachment_ticket.status(), reqwest::StatusCode::OK);
    let attachment_ticket: Value = attachment_ticket.json().await.unwrap();
    let attachment_path = attachment_ticket["path"].as_str().unwrap().to_owned();

    // Unrelated t2 channel-file ticket must survive deletion of t1.
    let file2 = upload_channel_file(&server, &token, &t2, "keep.bin", b"keep t2").await;
    let file2_id = file2["id"].as_str().unwrap().to_owned();
    let ticket2 = client
        .post(format!(
            "{}/api/ycall/files/{t2}/{file2_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(ticket2.status(), reqwest::StatusCode::OK);
    let ticket2: Value = ticket2.json().await.unwrap();
    let path2 = ticket2["path"].as_str().unwrap().to_owned();

    // An in-flight attachment upload draft to t1 must be cancelled when the
    // target channel is deleted.
    let mut partial = raw_partial_put(
        &server,
        &token,
        &format!("/api/ycall/attachments/{t1}/inflight.png"),
        1024,
        b"partial",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::DeleteChannel { id: t1.clone() },
    )
    .await;
    let cleared = wait_text_view_cleared(&mut ws, &t1, TEXT_VIEW_CLEARED_DELETED).await;
    assert_eq!(cleared["channel"], json!(t1));
    let partial_response = raw_http_response(&mut partial).await;
    assert!(
        partial_response.starts_with("HTTP/1.1 403"),
        "attachment draft was not cancelled by DeleteChannel: {partial_response}"
    );
    let old_attachment = client
        .get(format!("{}{attachment_path}", server.audience))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            old_attachment.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "attachment ticket survived DeleteChannel: {}",
        old_attachment.status()
    );
    let other_download = client
        .get(format!("{}{path2}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(other_download.status(), reqwest::StatusCode::OK);
    assert_eq!(other_download.bytes().await.unwrap().as_ref(), b"keep t2");
    let (status, body) = list_files(&server, &token, &t1).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn file_deleted_voice_target_notifies_legacy_current_member_but_not_v2() {
    let (server, admin) = start_with_admin(LegacyClients::Allow).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let voice = create_channel(
        &server,
        &mut admin_ws,
        "stage4-file-event-voice",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    let ops = create_group(
        &server,
        &mut admin_ws,
        "stage4-file-event-ops",
        GroupKind::Channel,
        vec![Upload, DeleteFiles, ListFiles],
    )
    .await;
    let (actor_key, actor_public) = key();
    let actor_uid = uid_of(&actor_public);
    server
        .app
        .store
        .authenticate(actor_public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &actor_uid, &voice, Some(ops)).await;
    let (mut actor_ws, actor_welcome) =
        login_v2(&server, &actor_key, &actor_public, "file-event-actor").await;
    let actor_token = actor_welcome["session"].as_str().unwrap().to_owned();

    let (l_key, l_public) = key();
    let (mut l_ws, _) = login_legacy(&server, &l_key, &l_public, "file-event-L").await;
    let joined = run_command(
        &mut l_ws,
        json!({"type":"join","request":"l-voice-join","channel":voice}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let (v_key, v_public) = key();
    let (mut v_ws, _) = login_v2(&server, &v_key, &v_public, "file-event-V").await;
    let joined = run_command(
        &mut v_ws,
        json!({"type":"join","request":"v-voice-join","channel":voice}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    let (t_key, t_public) = key();
    let (mut t_ws, _) = login_v2(&server, &t_key, &t_public, "file-event-T").await;
    let viewed = run_command(
        &mut t_ws,
        json!({"type":"view_text","request":"t-view","channel":"lobby-text"}),
    )
    .await;
    assert!(viewed.ok, "{}", viewed.message);

    let uploaded = upload_channel_file(
        &server,
        &actor_token,
        &voice,
        "stage4-voice-event.bin",
        b"voice channel file",
    )
    .await;
    let file_id = uploaded["id"].as_str().unwrap().to_owned();
    for ws in [
        &mut admin_ws,
        &mut actor_ws,
        &mut l_ws,
        &mut v_ws,
        &mut t_ws,
    ] {
        drain_frames(ws).await;
    }
    delete_channel_file(&server, &actor_token, &voice, &file_id).await;

    // Legacy current-channel members still receive FileDeleted. v2 follows
    // the stage-3 viewer rule, which has no subscription for a Voice target,
    // so even the v2 actor and a current v2 voice occupant do not receive it.
    let legacy_event = until_frame(&mut l_ws, "legacy voice file_deleted", |frame| {
        frame["type"] == "file_deleted" && frame["file"] == json!(file_id)
    })
    .await;
    assert_eq!(legacy_event["channel"], json!(voice));
    assert_no_frames_of_type(&mut v_ws, "file_deleted").await;
    assert_no_frames_of_type(&mut t_ws, "file_deleted").await;
    assert_no_frames_of_type(&mut actor_ws, "file_deleted").await;

    l_ws.close(None).await.unwrap();
    v_ws.close(None).await.unwrap();
    t_ws.close(None).await.unwrap();
    actor_ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn text_password_set_cancels_target_upload_and_old_ticket_stays_dead() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let text = create_channel(
        &server,
        &mut admin_ws,
        "stage4-text-password-target",
        ChannelKind::Text,
        ChannelLifetime::Permanent,
    )
    .await;
    let writer = create_group(
        &server,
        &mut admin_ws,
        "stage4-text-password-writer",
        GroupKind::Channel,
        vec![Text, AttachFiles, Upload, Download],
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: text.clone(),
            password: Some("text-secret-1".into()),
        },
    )
    .await;
    let (key, public) = key();
    let uid = uid_of(&public);
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    assign_channel_group(&mut admin_ws, &uid, &text, Some(writer)).await;
    let (mut ws, welcome) = login_v2(&server, &key, &public, "text-password").await;
    let token = welcome["session"].as_str().unwrap().to_owned();
    let client = reqwest::Client::new();
    let viewed = run_command(
        &mut ws,
        json!({"type":"view_text","request":"text-view","channel":text,"password":"text-secret-1"}),
    )
    .await;
    assert!(viewed.ok, "{}", viewed.message);
    let file = upload_channel_file(&server, &token, &text, "file.bin", b"text file").await;
    let file_id = file["id"].as_str().unwrap().to_owned();
    let ticket = client
        .post(format!(
            "{}/api/ycall/files/{text}/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(ticket.status(), reqwest::StatusCode::OK);
    let ticket: Value = ticket.json().await.unwrap();
    let old_path = ticket["path"].as_str().unwrap().to_owned();
    let mut partial = raw_partial_put(
        &server,
        &token,
        &format!("/api/ycall/files/{text}/inflight.bin"),
        1024,
        b"partial",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: text.clone(),
            password: Some("text-secret-2".into()),
        },
    )
    .await;
    let cleared = wait_text_view_cleared(&mut ws, &text, TEXT_VIEW_CLEARED_PASSWORD).await;
    assert_eq!(cleared["channel"], json!(text));
    let partial_response = raw_http_response(&mut partial).await;
    assert!(
        partial_response.starts_with("HTTP/1.1 403"),
        "in-flight upload was not cancelled by Text password Set: {partial_response}"
    );
    let old_ticket = client
        .get(format!("{}{old_path}", server.audience))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            old_ticket.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "old Text ticket survived password Set: {}",
        old_ticket.status()
    );

    // Re-unlocking with the new password creates a fresh target scope; the
    // old ticket must stay dead rather than revive with the new unlock.
    let viewed = run_command(
        &mut ws,
        json!({"type":"view_text","request":"text-view-2","channel":text,"password":"text-secret-2"}),
    )
    .await;
    assert!(viewed.ok, "{}", viewed.message);
    let dead = client
        .get(format!("{}{old_path}", server.audience))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            dead.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "old ticket revived after re-unlock: {}",
        dead.status()
    );
    let fresh = client
        .post(format!(
            "{}/api/ycall/files/{text}/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(fresh.status(), reqwest::StatusCode::OK);
    let fresh: Value = fresh.json().await.unwrap();
    let fresh_path = fresh["path"].as_str().unwrap();
    let download = client
        .get(format!("{}{fresh_path}", server.audience))
        .send()
        .await
        .unwrap();
    assert_eq!(download.status(), reqwest::StatusCode::OK);
    assert_eq!(download.bytes().await.unwrap().as_ref(), b"text file");
    let (status, body) = list_files(&server, &token, &text).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert!(body["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|file| file["name"] != "inflight.bin"));

    // Clear is also a password change: it removes the unlock and revokes the
    // target's tickets, but keeps the current text view (the user can still
    // read/send) and a new request succeeds without a password.
    let clear_ticket = client
        .post(format!(
            "{}/api/ycall/files/{text}/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(clear_ticket.status(), reqwest::StatusCode::OK);
    let clear_ticket: Value = clear_ticket.json().await.unwrap();
    let clear_path = clear_ticket["path"].as_str().unwrap().to_owned();
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: text.clone(),
            password: None,
        },
    )
    .await;
    let cleared_old = client
        .get(format!("{}{clear_path}", server.audience))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            cleared_old.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "ticket survived password Clear: {}",
        cleared_old.status()
    );
    let history = run_command(
        &mut ws,
        json!({"type":"history","request":"clear-history","scope":"channel","channel":text}),
    )
    .await;
    assert!(
        history.ok,
        "Clear must keep the current view: {}",
        history.message
    );
    let after_clear = client
        .post(format!(
            "{}/api/ycall/files/{text}/{file_id}/ticket",
            server.audience
        ))
        .header("origin", &server.audience)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_clear.status(), reqwest::StatusCode::OK);

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn delete_channel_does_not_auto_enter_protected_default_voice_without_unlock() {
    let (server, admin) = start_with_admin(LegacyClients::Deny).await;
    let mut admin_ws = login_admin(&server, &admin).await;
    let other = create_channel(
        &server,
        &mut admin_ws,
        "stage4-delete-protected-other",
        ChannelKind::Voice,
        ChannelLifetime::Permanent,
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: "lobby-voice".into(),
            password: Some("default-secret-1".into()),
        },
    )
    .await;
    let (key, public) = key();
    server
        .app
        .store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    // Default groups include JoinVoice on the protected default voice, so the
    // user can Auth into it with the password, then move to `other`.
    let (mut ws, welcome) = login(
        &server,
        &key,
        &public,
        "protected-fallback",
        "",
        "default-secret-1",
        false,
        Some(2),
    )
    .await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    let joined = run_command(
        &mut ws,
        json!({"type":"join","request":"join-other","channel":other}),
    )
    .await;
    assert!(joined.ok, "{}", joined.message);
    // The default voice password changes while the user is in `other`: its
    // unlock is cleared and it is no longer a current member.
    manage_ok(
        &mut admin_ws,
        ManagementCommand::ChannelPassword {
            id: "lobby-voice".into(),
            password: Some("default-secret-2".into()),
        },
    )
    .await;
    manage_ok(
        &mut admin_ws,
        ManagementCommand::DeleteChannel { id: other.clone() },
    )
    .await;
    let notice = until_frame(&mut ws, "voice-less deletion notice", |frame| {
        frame["type"] == "notice" && frame["message"] == "所在频道已删除，当前未加入语音频道"
    })
    .await;
    assert_eq!(notice["message"], "所在频道已删除，当前未加入语音频道");

    // Without a password-verified unlock, the user must not inherit the
    // protected default voice's archive/file access through deletion fallback.
    let history = run_command(
        &mut ws,
        json!({"type":"history","request":"fallback-history","scope":"channel","channel":"lobby-voice"}),
    )
    .await;
    assert!(!history.ok);
    assert_eq!(history.message, TEXT_PASSWORD_REQUIRED);
    let token = welcome["session"].as_str().unwrap().to_owned();
    let (status, body) = list_files(&server, &token, "lobby-voice").await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["message"], TEXT_PASSWORD_REQUIRED);

    ws.close(None).await.unwrap();
    admin_ws.close(None).await.unwrap();
    server.stop().await;
}
