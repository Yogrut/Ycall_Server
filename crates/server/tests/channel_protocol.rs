//! Stage 2 protocol/session-state tests at the raw WebSocket frame level.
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
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};
use ycall_server::{
    config::{Config, LegacyClients},
    identity,
    permissions::{Capability::*, GroupInput, GroupKind},
    protocol::{
        ChannelKind, ChannelLifetime, ChannelPasswordChange, ChannelUpdate, ManagementCommand,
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
const V2_TEXT_UNAVAILABLE: &str = "新版频道模型尚未启用文字频道操作";

fn key() -> (SigningKey, String) {
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    (key, public)
}

fn uid_of(public: &str) -> String {
    identity::key(public).unwrap().0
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
async fn v2_join_leave_voice_controls_and_deferred_channel_text_semantics() {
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

    // Stage 2 defers channel-scoped text operations for v2 sessions; none may
    // silently target the current voice channel.
    for frame in [
        json!({"type":"text","request":"text-channel","text":"should not go to voice"}),
        json!({"type":"text","request":"text-channel-empty","text":""}),
        json!({"type":"attachment","request":"attachment-channel","file":"missing","text":""}),
        json!({"type":"history","request":"history-channel","scope":"channel"}),
        json!({"type":"history","request":"history-channel-bad-limit","scope":"channel","limit":0}),
    ] {
        let outcome = run_command(&mut ws, frame).await;
        assert!(!outcome.ok);
        assert_eq!(outcome.message, V2_TEXT_UNAVAILABLE);
    }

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
async fn command_parser_still_denies_unknown_fields_and_unimplemented_future_commands() {
    let server = start_fresh(LegacyClients::Allow).await;
    let (key, public) = key();
    let (mut ws, welcome) = login_legacy(&server, &key, &public, "shape-legacy").await;
    assert_eq!(welcome["type"], "welcome");
    // A legacy/non-opted-in session may not smuggle a future channel target
    // field into the old command shape.
    ws.send(Message::Text(
        json!({"type":"text","request":"future-field","text":"x","channel":"lobby-text"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let end = until_frame(&mut ws, "unknown-field end", |frame| frame["type"] == "end").await;
    assert_eq!(end["type"], "end");
    assert_eq!(end["message"], "无效的客户端请求");
    wait_close(&mut ws).await;

    // Stage 3+ commands such as view_text are not accepted yet (no half-new
    // command surface in stage 2).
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
        json!({"type":"view_text","request":"future-command","channel":"lobby-text"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let end = until_frame(&mut ws2, "unimplemented-command end", |frame| {
        frame["type"] == "end"
    })
    .await;
    assert_eq!(end["type"], "end");
    assert_eq!(end["message"], "无效的客户端请求");
    wait_close(&mut ws2).await;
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
async fn v2_voice_less_http_file_access_is_denied_while_current_channel_paths_remain() {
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

    // v2 voice-less session: no current channel, so the unchanged HTTP file
    // path denies it (stage 4 replaces this with target-based authorization).
    for channel in ["lobby-voice", "lobby-text"] {
        let (status, body) = list_files(&server, &n_token, channel).await;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{channel}: {body}");
        assert!(body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("没有此频道的文件操作权限"));
    }
    // Stage 2 does not change HTTP authorization: legacy and v2-with-voice
    // sessions still use the old current-channel file path.
    let (status, body) = list_files(&server, &v_token, "lobby-voice").await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert!(body["files"].is_array());
    let (status, _) = list_files(&server, &v_token, "lobby-text").await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    let (status, body) = list_files(&server, &l_token, "lobby-voice").await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert!(body["files"].is_array());

    n_ws.close(None).await.unwrap();
    v_ws.close(None).await.unwrap();
    l_ws.close(None).await.unwrap();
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
