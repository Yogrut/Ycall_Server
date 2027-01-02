mod common;
use base64::{engine::general_purpose::STANDARD, Engine};
use common::TestPermissions;
use futures::{SinkExt, StreamExt};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::{sync::Arc, time::Duration};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use ycall_server::{
    config::Config,
    identity,
    protocol::{Command, Event, Permissions},
    server::{diagnostics, health_router, router, spawn_stats_task, App},
    store::{AdminActor, Store},
};
type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

#[test]
fn media_control_accepts_only_the_native_endpoint_request() {
    use serde_json::json;
    assert!(serde_json::from_value::<Command>(json!({"type":"voice","request":"native"})).is_ok());
    for input in [
        json!({"type":"voice","request":"old","sdp":"v=0"}),
        json!({"type":"speaker_ready","request":"old","voice":"old","slot":0,"publisher":"old"}),
        json!({"type":"native_voice","request":"duplicate"}),
    ] {
        assert!(serde_json::from_value::<Command>(input).is_err());
    }
}
#[test]
fn direct_grant_and_supplementary_group_fields_are_not_protocol_operations() {
    use ycall_server::protocol::ManagementCommand;
    for input in [
        serde_json::json!({"type":"grant","uid":"user","permissions":{"speak":true,"text":true}}),
        serde_json::json!({"type":"server_groups","uid":"user","groups":[],"direct":null}),
        serde_json::json!({"type":"server_groups","uid":"user","groups":[],"direct":{"speak":true,"text":true}}),
    ] {
        assert!(serde_json::from_value::<ManagementCommand>(input).is_err());
    }
    assert!(serde_json::from_value::<ManagementCommand>(
        serde_json::json!({"type":"server_groups","uid":"user","groups":[]})
    )
    .is_ok());
}

#[tokio::test]
async fn group_assignment_and_revocation_push_live_access_without_reconnecting() {
    use ycall_server::{
        permissions::{Capability, GroupDefaults, GroupInput, GroupKind},
        protocol::ManagementCommand,
    };
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("assign-live.sqlite3")).unwrap();
    // This regression isolates explicit group assignments. server-guests now
    // carries default Text, so give the test its own ViewChannel baseline that
    // intentionally has no Text and make it the default server group.
    store
        .save_group(
            AdminActor::Local,
            GroupInput {
                id: None,
                kind: GroupKind::Server,
                name: "live baseline".into(),
                capabilities: vec![
                    Capability::ViewChannel,
                    Capability::Subscribe,
                    Capability::JoinVoice,
                    Capability::ReadMessages,
                    Capability::ListFiles,
                ],
                assignable: vec![],
            },
        )
        .await
        .unwrap();
    let baseline = store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|g| g.kind == GroupKind::Server && g.name == "live baseline")
        .unwrap()
        .id;
    store
        .save_group_defaults(
            AdminActor::Local,
            GroupDefaults {
                server: baseline.clone(),
                channel: "channel-members".into(),
                creator: "channel-creators".into(),
            },
        )
        .await
        .unwrap();
    let (owner_key, owner_public) = key();
    store.init_admin(owner_public.clone()).await.unwrap();
    let (member_key, member_public) = key();
    let uid = store
        .authenticate(member_public.clone(), String::new())
        .await
        .unwrap()
        .uid;
    let mut ids = Vec::new();
    for kind in [GroupKind::Channel, GroupKind::Server] {
        store
            .save_group(
                AdminActor::Local,
                GroupInput {
                    id: None,
                    kind,
                    name: "live text".into(),
                    capabilities: if kind == GroupKind::Server {
                        vec![
                            Capability::ViewChannel,
                            Capability::Subscribe,
                            Capability::JoinVoice,
                            Capability::Text,
                        ]
                    } else {
                        vec![Capability::Text]
                    },
                    assignable: vec![],
                },
            )
            .await
            .unwrap();
        ids.push(
            store
                .permission_config(AdminActor::Local)
                .await
                .unwrap()
                .groups
                .into_iter()
                .find(|g| g.kind == kind && g.name == "live text")
                .unwrap()
                .id,
        );
    }
    let (app, url, task) = start(store.clone()).await;
    let (mut owner, _) = login(&url, &owner_key, &owner_public, "").await;
    let (mut member, welcome) = login(&url, &member_key, &member_public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    // The recipient keeps the same signed control socket throughout all six
    // mutations. Only authoritative pushed snapshots satisfy these assertions.
    for (server, id) in ids.into_iter().enumerate() {
        for enabled in [true, false] {
            let mutation = if server == 0 {
                ManagementCommand::ChannelGroup {
                    uid: uid.clone(),
                    channel: "lobby-voice".into(),
                    group: enabled.then(|| id.clone()),
                }
            } else {
                let mut groups = vec![baseline.clone()];
                if enabled {
                    groups.push(id.clone());
                }
                ManagementCommand::ServerGroups {
                    uid: uid.clone(),
                    groups,
                }
            };
            assert!(
                command(
                    &mut owner,
                    Command::Manage {
                        request: "group".into(),
                        command: mutation
                    }
                )
                .await
                .0
            );
            let Event::Snapshot { snapshot } = until(&mut member, |event| matches!(event,
                Event::Snapshot { snapshot } if snapshot.members.iter().any(|m| m.uid == uid && m.permissions.text == enabled)
            )).await else { unreachable!() };
            assert_eq!(
                snapshot
                    .access
                    .unwrap()
                    .can(Capability::Text, Some("lobby-voice")),
                enabled
            );
        }
    }
    for enabled in [true, false] {
        assert!(
            command(
                &mut owner,
                Command::Manage {
                    request: "admin".into(),
                    command: ManagementCommand::Administrator {
                        uid: uid.clone(),
                        enabled
                    },
                }
            )
            .await
            .0
        );
        let Event::Snapshot { snapshot } = until(&mut member, |event| matches!(event,
            Event::Snapshot { snapshot } if snapshot.members.iter().any(|m| m.uid == uid && m.admin == enabled)
        )).await else { unreachable!() };
        assert_eq!(snapshot.access.unwrap().admin, enabled);
    }
    assert!(!store.access(uid).await.unwrap().admin);
    let _ = owner.close(None).await;
    let _ = member.close(None).await;
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn message_rate_limit_is_per_uid_shared_across_scopes_and_keeps_connections() {
    use ycall_server::protocol::TextScope;
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("message-rate.sqlite3")).unwrap();
    let (admin_key, admin_public) = key();
    let admin_uid = store.init_admin(admin_public.clone()).await.unwrap();
    // New-install server-guests is the voice/read baseline only; grant the
    // second identity Text explicitly to test per-UID isolation.
    let (member_key, member_public) = key();
    let member_uid = store
        .authenticate(member_public.clone(), String::new())
        .await
        .unwrap()
        .uid;
    store
        .set_group_rights(
            AdminActor::Identity(admin_uid),
            member_uid,
            Permissions {
                speak: true,
                text: true,
                ..Permissions::default()
            },
        )
        .await
        .unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (mut admin, welcome) = login(&url, &admin_key, &admin_public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    for index in 0..5 {
        let (ok, message) = command(
            &mut admin,
            Command::Text {
                scope: TextScope::Channel,
                request: format!("burst-{index}"),
                text: format!("message {index}"),
                channel: None,
            },
        )
        .await;
        assert!(ok, "{message}");
    }
    admin
        .send(Message::Text(
            serde_json::to_string(&Command::Text {
                scope: TextScope::Server,
                request: "limited".into(),
                text: "too fast".into(),
                channel: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    loop {
        match event(&mut admin).await {
            Event::ServerText { text, .. } | Event::Text { text, .. } if text == "too fast" => {
                panic!("rate-limited message was broadcast")
            }
            Event::Result {
                request,
                ok,
                message,
            } if request == "limited" => {
                assert!(!ok);
                assert!(message.contains("发送过于频繁"), "{message}");
                break;
            }
            _ => {}
        }
    }
    assert!(
        command(
            &mut admin,
            Command::Ping {
                request: "still-online".into()
            }
        )
        .await
        .0
    );
    let (mut member, welcome) = login(&url, &member_key, &member_public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    let (ok, message) = command(
        &mut member,
        Command::Text {
            scope: TextScope::Channel,
            request: "separate".into(),
            text: "other uid".into(),
            channel: None,
        },
    )
    .await;
    assert!(ok, "{message}");
    admin.close(None).await.unwrap();
    member.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);
impl LogBuffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}
struct LogWriter(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;
    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}
static LOGS: std::sync::OnceLock<LogBuffer> = std::sync::OnceLock::new();
/// Process-wide capture. Every test runs on its own Tokio runtime; a
/// thread-local subscriber would miss events emitted by worker threads.
fn logs() -> &'static LogBuffer {
    LOGS.get_or_init(|| {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        buffer
    })
}

async fn shutdown(
    app: &Arc<App>,
    server_task: tokio::task::JoinHandle<()>,
    extra: Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(extra) = extra {
        extra.abort();
        let _ = extra.await;
    }
    app.shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), app.drain()).await;
    server_task.abort();
    let _ = server_task.await;
}

#[tokio::test]
async fn control_read_timeout_is_logged_as_read_timeout_without_full_addresses() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("timeout.sqlite3")).unwrap();
    let (key, public) = key();
    store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    let buffer = logs();
    let (app, url, server_task) = start_with(store, Duration::from_millis(150)).await;

    let (mut ws, welcome) = login(&url, &key, &public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    let next = tokio::time::timeout(
        Duration::from_secs(2),
        until(&mut ws, |event| matches!(event, Event::End { .. })),
    )
    .await
    .expect("control read timeout must close the session");
    assert!(
        matches!(&next, Event::End { message } if message.contains("控制连接读取超时")),
        "read_timeout End must explain the timeout, got: {next:?}"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let diagnostics = diagnostics(&app).await;
        if diagnostics["control_timeouts"].as_u64() == Some(1) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "control timeout was not counted: {diagnostics}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Allow the writer to finish and the final control_close line to flush.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let logs = buffer.text();
    assert!(
        logs.contains("session_open"),
        "missing session_open: {logs}"
    );
    assert!(
        logs.contains("control_close"),
        "missing control_close: {logs}"
    );
    assert!(
        logs.contains("cause=read_timeout"),
        "missing timeout cause: {logs}"
    );
    assert!(
        logs.contains("detail=timeout_ms=150"),
        "missing configured timeout detail: {logs}"
    );
    let close_line = logs
        .lines()
        .find(|line| line.contains("control_close") && line.contains("cause=read_timeout"))
        .expect("control_close read_timeout line");
    assert!(
        close_line.contains("控制连接读取超时") && close_line.contains("150 ms 无消息"),
        "read_timeout reason must match its cause: {close_line}"
    );
    assert!(
        !close_line.contains("客户端接收过慢"),
        "slow-client emit overwrote the read_timeout reason: {close_line}"
    );
    assert!(
        logs.contains("peer=127.0.*.* "),
        "peer must be redacted to a prefix without port: {logs}"
    );
    assert!(
        !logs.contains("peer=127.0.*.*:"),
        "redacted peer must not contain a source port: {logs}"
    );
    assert!(
        !logs.contains("127.0.0.1"),
        "full peer/server address leaked into logs: {logs}"
    );
    shutdown(&app, server_task, None).await;
}

#[tokio::test]
async fn normal_peer_close_is_logged_as_peer_close_with_redacted_peer() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("peer-close.sqlite3")).unwrap();
    let (key, public) = key();
    store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    let buffer = logs();
    let (app, url, server_task) = start(store).await;

    let (mut ws, welcome) = login(&url, &key, &public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    ws.close(None).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if diagnostics(&app).await["members"].as_u64() == Some(0) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "session did not close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let logs = buffer.text();
    assert!(
        logs.contains("session_open"),
        "missing session_open: {logs}"
    );
    assert!(
        logs.contains("control_close"),
        "missing control_close: {logs}"
    );
    assert!(
        logs.contains("cause=peer_close"),
        "normal close must be peer_close: {logs}"
    );
    assert!(
        logs.contains("peer=127.0.*.* "),
        "missing redacted peer: {logs}"
    );
    assert!(!logs.contains("peer=127.0.*.*:"));
    assert!(
        !logs.contains("127.0.0.1"),
        "full peer/server address leaked into logs: {logs}"
    );
    shutdown(&app, server_task, None).await;
}

#[tokio::test]
async fn periodic_stats_task_logs_required_counters_without_addresses() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("stats.sqlite3")).unwrap();
    let (app, _url, server_task) = start(store).await;
    let buffer = logs();
    let stats_task = spawn_stats_task(app.clone(), Duration::from_millis(60));
    tokio::time::sleep(Duration::from_millis(180)).await;
    let logs = buffer.text();
    stats_task.abort();
    let _ = stats_task.await;

    assert!(
        logs.contains("server stats interval_ms=60"),
        "missing periodic stats line: {logs}"
    );
    for required in [
        "online=",
        "voices=",
        "forwarded_delta=",
        "forwarded_total=",
        "expired_delta=",
        "expired_total=",
        "roams_delta=",
        "roams_total=",
        "codec_rejected_delta=",
        "codec_rejected_total=",
        "control_timeouts_delta=",
        "udp_idle_timeouts_delta=",
        "auth_failures_delta=",
    ] {
        assert!(logs.contains(required), "stats missing {required}: {logs}");
    }
    assert!(
        !logs.contains("127.0.0.1"),
        "full peer/server address leaked into stats logs: {logs}"
    );
    shutdown(&app, server_task, None).await;
}

#[tokio::test]
async fn failed_authentication_is_logged_without_credentials_or_full_addresses() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("auth-fail.sqlite3")).unwrap();
    let (_key, public) = key();
    store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    let (other_key, _other_public) = key();
    let buffer = logs();
    let (app, url, server_task) = start(store).await;

    // Sign the challenge with a different identity key than the claimed public key.
    let audience = url
        .trim_end_matches("/api/ycall/ws")
        .replacen("ws://", "http://", 1);
    let (mut ws, event) = login_credentials(
        &url,
        &other_key,
        &public,
        "SuperSecret-Test-123",
        &audience,
        "",
    )
    .await;
    assert!(matches!(event, Event::End { .. }));
    let _ = ws.close(None).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if diagnostics(&app).await["auth_failures"].as_u64() == Some(1) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "auth failure not counted"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let logs = buffer.text();
    assert!(
        logs.contains("session_auth_failed"),
        "missing auth failure event: {logs}"
    );
    assert!(
        logs.contains("peer=127.0.*.* "),
        "missing redacted auth-failure peer: {logs}"
    );
    assert!(!logs.contains("peer=127.0.*.*:"));
    assert!(
        !logs.contains(&public),
        "public key must not be logged: {logs}"
    );
    assert!(
        !logs.contains("127.0.0.1"),
        "full peer/server address leaked into logs: {logs}"
    );
    assert!(
        !logs.contains("SuperSecret-Test-123"),
        "auth-failure log must not include the supplied password: {logs}"
    );
    shutdown(&app, server_task, None).await;
}

#[tokio::test]
async fn hardening_logs_never_expose_message_text_filenames_tokens_or_full_addresses() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("log-privacy.sqlite3")).unwrap();
    let (key, public) = key();
    store.init_admin(public.clone()).await.unwrap();
    let buffer = logs();
    let (app, url, server_task) = start(store).await;
    let (mut socket, welcome) = login(&url, &key, &public, "").await;
    let Event::Welcome { session, uid, .. } = welcome else {
        panic!("missing welcome");
    };

    let marker = uuid::Uuid::new_v4().simple().to_string();
    let filename = format!("private-{marker}.txt");
    let file_body = format!("SECRET-FILE-BODY-{marker}");
    let message_body = format!("SECRET-MESSAGE-BODY-{marker}");
    let (ok, message) = command(
        &mut socket,
        Command::Text {
            request: "privacy-text".into(),
            text: message_body.clone(),
            scope: ycall_server::protocol::TextScope::Channel,
            channel: None,
        },
    )
    .await;
    assert!(ok, "privacy text failed: {message}");

    let origin = url
        .trim_end_matches("/api/ycall/ws")
        .replacen("ws://", "http://", 1);
    let uploaded = reqwest::Client::new()
        .put(format!("{origin}/api/ycall/files/lobby-voice/{filename}"))
        .header("authorization", format!("Bearer {session}"))
        .body(file_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(uploaded.status().as_u16(), 200);
    tokio::time::sleep(Duration::from_millis(120)).await;

    let logs = buffer.text();
    let short_uid = &uid[..uid.len().min(8)];
    assert!(
        logs.contains("quota_calibrated"),
        "missing quota log: {logs}"
    );
    assert!(
        logs.contains(&format!("uid={short_uid}")),
        "session_open must keep the short UID: {logs}"
    );
    assert!(
        logs.contains("nickname=同名用户"),
        "session_open must keep the nickname: {logs}"
    );
    assert!(
        !logs.contains(&filename),
        "filename leaked into logs: {logs}"
    );
    assert!(
        !logs.contains(&file_body),
        "file content leaked into logs: {logs}"
    );
    assert!(
        !logs.contains(&message_body),
        "message body leaked into logs: {logs}"
    );
    assert!(
        !logs.contains(&session),
        "session token leaked into logs: {logs}"
    );
    assert!(!logs.contains(&uid), "full UID leaked into logs: {logs}");
    assert!(
        !logs.contains(&temp.path().display().to_string()),
        "database path leaked into logs: {logs}"
    );
    assert!(!logs.contains("127.0.0.1"), "full address leaked: {logs}");
    assert!(
        !logs.contains("peer=127.0.*.*:"),
        "source port leaked in peer: {logs}"
    );
    shutdown(&app, server_task, None).await;
}

#[tokio::test]
async fn saved_permissions_and_settings_push_to_other_clients_with_current_authorization() {
    use ycall_server::{
        permissions::{Capability, GroupInput, GroupKind},
        protocol::ManagementCommand,
    };
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("push.sqlite3")).unwrap();
    let (owner_key, owner_public) = key();
    store.init_admin(owner_public.clone()).await.unwrap();
    let (admin_key, admin_public) = key();
    let administrator = store
        .authenticate(admin_public.clone(), String::new())
        .await
        .unwrap()
        .uid;
    store
        .appoint_admin(AdminActor::Local, administrator, true)
        .await
        .unwrap();
    let (viewer_key, viewer_public) = key();
    let viewer_uid = store
        .authenticate(viewer_public.clone(), String::new())
        .await
        .unwrap()
        .uid;
    let (member_key, member_public) = key();
    let uid = store
        .authenticate(member_public.clone(), String::new())
        .await
        .unwrap()
        .uid;
    for (name, kind, caps) in [
        (
            "viewer",
            GroupKind::Server,
            vec![
                Capability::ViewPermissions,
                Capability::ViewChannel,
                Capability::Subscribe,
                Capability::JoinVoice,
            ],
        ),
        ("speech", GroupKind::Channel, vec![Capability::Speak]),
    ] {
        store
            .save_group(
                AdminActor::Local,
                GroupInput {
                    id: None,
                    kind,
                    name: name.into(),
                    capabilities: caps,
                    assignable: vec![],
                },
            )
            .await
            .unwrap();
    }
    let groups = store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups;
    let viewer_group = groups
        .iter()
        .find(|g| g.name == "viewer")
        .unwrap()
        .id
        .clone();
    let speech = groups
        .iter()
        .find(|g| g.name == "speech")
        .unwrap()
        .id
        .clone();
    store
        .assign_server_groups(
            AdminActor::Local,
            viewer_uid,
            vec![viewer_group, "server-guests".into()],
        )
        .await
        .unwrap();
    store
        .assign_channel_group(
            AdminActor::Local,
            uid.clone(),
            "lobby-voice".into(),
            Some(speech.clone()),
        )
        .await
        .unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (mut owner, _) = login(&url, &owner_key, &owner_public, "").await;
    let (mut other_admin, _) = login(&url, &admin_key, &admin_public, "").await;
    let (mut viewer, welcome) = login(&url, &viewer_key, &viewer_public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    let (mut member, welcome) = login(&url, &member_key, &member_public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    for enabled in [false, true] {
        let caps = if enabled {
            vec![Capability::Speak]
        } else {
            vec![]
        };
        assert!(
            command(
                &mut owner,
                Command::Manage {
                    request: "save".into(),
                    command: ManagementCommand::SaveGroup {
                        config: GroupInput {
                            id: Some(speech.clone()),
                            kind: GroupKind::Channel,
                            name: "speech".into(),
                            capabilities: caps.clone(),
                            assignable: vec![]
                        }
                    }
                }
            )
            .await
            .0
        );
        let Event::Permissions { config, .. } = until(
            &mut viewer,
            |e| matches!(e, Event::Permissions { request, .. } if request.is_empty()),
        )
        .await
        else {
            unreachable!()
        };
        assert!(!config.editable);
        assert_eq!(
            config
                .groups
                .iter()
                .find(|g| g.id == speech)
                .unwrap()
                .capabilities,
            caps
        );
        until(
            &mut other_admin,
            |e| matches!(e, Event::Permissions { request, .. } if request.is_empty()),
        )
        .await;
        loop {
            match event(&mut member).await {
                Event::Permissions { .. } | Event::ServerSettings { .. } => {
                    panic!("ordinary member received management data")
                }
                Event::Snapshot { snapshot }
                    if snapshot
                        .members
                        .iter()
                        .any(|m| m.uid == uid && m.permissions.speak == enabled) =>
                {
                    break
                }
                _ => {}
            }
        }
    }
    let mut settings = settings_reply(&mut owner).await;
    settings.config.name = "Live settings".into();
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "settings".into(),
                command: ManagementCommand::ServerSettings {
                    config: settings.config,
                    limits: settings.limits,
                    password: None
                }
            }
        )
        .await
        .0
    );
    let Event::ServerSettings { settings, .. } = until(
        &mut other_admin,
        |e| matches!(e, Event::ServerSettings { request, .. } if request.is_empty()),
    )
    .await
    else {
        unreachable!()
    };
    assert_eq!(settings.config.name, "Live settings");
    let Event::Snapshot { snapshot } = until(&mut member, |e| matches!(e, Event::Snapshot { snapshot } if snapshot.server.as_ref().is_some_and(|s| s.name == "Live settings"))).await else { unreachable!() };
    assert_eq!(snapshot.server.unwrap().name, "Live settings");
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "rename".into(),
                command: ManagementCommand::ServerInfo {
                    name: Some("Live rename".into()),
                    welcome: None
                }
            }
        )
        .await
        .0
    );
    let Event::ServerSettings { settings, .. } = until(
        &mut other_admin,
        |e| matches!(e, Event::ServerSettings { request, .. } if request.is_empty()),
    )
    .await
    else {
        unreachable!()
    };
    assert_eq!(settings.config.name, "Live rename");
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "ban".into(),
                command: ManagementCommand::Kick {
                    uid: uid.clone(),
                    ban: true
                }
            }
        )
        .await
        .0
    );
    let Event::Bans { uids, .. } = until(
        &mut other_admin,
        |e| matches!(e, Event::Bans { request, .. } if request.is_empty()),
    )
    .await
    else {
        unreachable!()
    };
    assert!(uids.contains(&uid));
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "unban".into(),
                command: ManagementCommand::Unban { uid: uid.clone() }
            }
        )
        .await
        .0
    );
    let Event::Bans { uids, .. } = until(
        &mut other_admin,
        |e| matches!(e, Event::Bans { request, .. } if request.is_empty()),
    )
    .await
    else {
        unreachable!()
    };
    assert!(!uids.contains(&uid));
    for socket in [&mut owner, &mut other_admin, &mut viewer, &mut member] {
        let _ = socket.close(None).await;
    }
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn retired_outer_management_commands_are_rejected_without_mutating_data() {
    use serde_json::json;
    use ycall_server::protocol::{FileLimits, ServerConfig};
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("retired-commands.sqlite3")).unwrap();
    let (private, public) = key();
    store.init_admin(public.clone()).await.unwrap();
    store
        .channel(AdminActor::Local, None, "Retained".into(), None)
        .await
        .unwrap();
    let channels = serde_json::to_value(store.channels().await.unwrap()).unwrap();
    let target = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "Retained")
        .unwrap()
        .id;
    let original = store.server_config().await.unwrap();
    let marker = store.server_id().await.unwrap();
    let (app, url, task) = start(store.clone()).await;
    for payload in [
        json!({"type":"configure_server","request":"old","config":ServerConfig { name: "Should not change".into(), ..original.clone() },"limits":FileLimits::default(),"password":"abc12"}),
        json!({"type":"channel","request":"old","id":null,"name":"Should not exist","kind":"voice"}),
        json!({"type":"delete_channel","request":"old","id":target}),
        json!({"type":"channel_password","request":"old","id":target,"password":"abc12"}),
    ] {
        let (mut socket, welcome) = login(&url, &private, &public, "").await;
        assert!(matches!(welcome, Event::Welcome { .. }));
        socket
            .send(Message::Text(payload.to_string().into()))
            .await
            .unwrap();
        assert!(
            matches!(until(&mut socket, |e| matches!(e, Event::End { .. })).await,
            Event::End { message } if message == "无效的客户端请求")
        );
        let _ = socket.close(None).await;
    }
    assert_eq!(
        serde_json::to_value(store.channels().await.unwrap()).unwrap(),
        channels
    );
    assert_eq!(store.server_config().await.unwrap(), original);
    assert_eq!(store.server_id().await.unwrap(), marker);
    let (mut socket, _) = login(&url, &private, &public, "").await;
    assert!(
        command(
            &mut socket,
            Command::Manage {
                request: "current".into(),
                command: ycall_server::protocol::ManagementCommand::Channel {
                    id: Some(target.clone()),
                    name: "Managed".into(),
                    kind: None,
                },
            }
        )
        .await
        .0
    );
    assert!(store
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|c| c.id == target && c.name == "Managed" && !c.password_required));
    let _ = socket.close(None).await;
    app.drain().await.unwrap();
    task.await.unwrap();
}

// Legacy direct-grant regressions need a baseline without the new guest's
// Speak/Download allows; guest defaults have separate signed connection coverage.
async fn legacy_group_defaults(store: &Store) {
    store
        .save_group_defaults(
            AdminActor::Local,
            ycall_server::permissions::GroupDefaults {
                server: "server-members".into(),
                channel: "channel-members".into(),
                creator: "channel-creators".into(),
            },
        )
        .await
        .unwrap();
}

async fn transport_ping(socket: &mut Socket) {
    let payload = bytes::Bytes::from_static(b"transport-heartbeat");
    socket.send(Message::Pong(payload.clone())).await.unwrap();
    socket.send(Message::Ping(payload.clone())).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Pong(data) => {
                    assert_eq!(data, payload);
                    break;
                }
                Message::Text(raw) => {
                    let event: Event = serde_json::from_str(&raw).unwrap();
                    assert!(
                        !matches!(event, Event::End { .. }),
                        "transport heartbeat ended the connection: {event:?}"
                    );
                }
                other => panic!("unexpected response to transport heartbeat: {other:?}"),
            }
        }
    })
    .await
    .expect("transport heartbeat did not receive its Pong");
}

#[tokio::test]
async fn websocket_control_frames_preserve_authentication() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("test.sqlite3")).unwrap();

    let (app, url, task) = start(store).await;
    let (private, public) = key();
    let (mut socket, _) = connect_async(&url).await.unwrap();
    let Event::Challenge { server, nonce, .. } = event(&mut socket).await else {
        panic!("missing challenge")
    };
    transport_ping(&mut socket).await;
    let audience = url
        .trim_end_matches("/api/ycall/ws")
        .replacen("ws://", "http://", 1);
    let signature: Signature =
        private.sign(identity::challenge(&server, &nonce, &audience).as_bytes());
    socket
        .send(Message::Text(
            serde_json::to_string(&Command::Auth {
                channel_password: String::new(),
                version: 1,
                audience,
                public_key: public,
                signature: STANDARD.encode(signature.to_bytes()),
                nickname: "heartbeat-test".into(),
                password: String::new(),
                reconnect: false,
                channel_model: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    assert!(matches!(event(&mut socket).await, Event::Welcome { .. }));
    assert!(
        command(
            &mut socket,
            Command::Ping {
                request: "after-auth".into()
            }
        )
        .await
        .0
    );
    socket.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn websocket_control_frames_preserve_authenticated_commands() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("test.sqlite3")).unwrap();

    let (app, url, task) = start(store).await;
    let (private, public) = key();
    let (mut socket, welcome) = login(&url, &private, &public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    transport_ping(&mut socket).await;
    assert!(
        command(
            &mut socket,
            Command::Ping {
                request: "after-heartbeat".into()
            }
        )
        .await
        .0
    );
    socket
        .send(Message::Binary(
            serde_json::to_vec(&Command::Ping {
                request: "binary-is-not-a-command".into(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    assert!(matches!(event(&mut socket).await, Event::End { .. }));
    socket.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn invalid_request_ids_end_the_control_connection() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("test.sqlite3")).unwrap();

    let (app, url, task) = start(store).await;
    for request in [String::new(), "x".repeat(65)] {
        let (private, public) = key();
        let (mut socket, welcome) = login(&url, &private, &public, "").await;
        assert!(matches!(welcome, Event::Welcome { .. }));
        assert!(
            command(
                &mut socket,
                Command::Ping {
                    request: "x".repeat(64)
                }
            )
            .await
            .0
        );
        socket
            .send(Message::Text(
                serde_json::to_string(&Command::VoiceStop { request })
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
        assert!(
            matches!(until(&mut socket, |e| matches!(e, Event::End { .. })).await,
            Event::End { message } if message == "请求标识无效")
        );
        socket.close(None).await.unwrap();
    }
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn communication_exposes_no_panel_routes_and_still_authenticates() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("test.sqlite3")).unwrap();

    let (app, url, task) = start(store).await;
    let origin = url
        .trim_end_matches("/api/ycall/ws")
        .replacen("ws:", "http:", 1);
    let http = reqwest::Client::new();
    for path in ["/", "/admin/", "/api/admin/session", "/admin/admin.js"] {
        assert_eq!(
            http.get(format!("{origin}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }
    // The public/control router no longer exposes any health endpoint.
    assert_eq!(
        http.get(format!("{origin}/api/ycall/health"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    // Health is a separate loopback listener with a minimal status-only body.
    let health_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_addr = health_listener.local_addr().unwrap();
    let health_app = app.clone();
    let health_task = tokio::spawn(async move {
        axum::serve(health_listener, health_router(health_app))
            .await
            .unwrap()
    });
    let health = http
        .get(format!("http://{health_addr}/api/ycall/health"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(health, serde_json::json!({"status": "ok"}));
    health_task.abort();
    let (private, public) = key();
    let (mut socket, reply) = login(&url, &private, &public, "").await;
    assert!(matches!(reply, Event::Welcome { .. }));
    let _ = socket.close(None).await;
    app.drain().await.unwrap();
    task.await.unwrap();
}
struct Admin {
    store: Store,
    state: tokio::sync::Mutex<(Socket, ycall_server::protocol::Snapshot)>,
}
struct Reply {
    status: reqwest::StatusCode,
    value: serde_json::Value,
}
impl Reply {
    fn status(&self) -> reqwest::StatusCode {
        self.status
    }
    async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, serde_json::Error> {
        serde_json::from_value(self.value)
    }
}
impl Admin {
    async fn new(ws: &str, store: &Store) -> Self {
        let (private, public) = key();
        store.recover_identity(public.clone()).await.unwrap();
        let (socket, welcome) = login(ws, &private, &public, "").await;
        let Event::Welcome { snapshot, .. } = welcome else {
            panic!("administrator login")
        };
        Self {
            state: tokio::sync::Mutex::new((socket, snapshot)),
            store: store.clone(),
        }
    }
    async fn request(&self, path: &str, data: Option<serde_json::Value>) -> Reply {
        let mut state = self.state.lock().await;
        let request = uuid::Uuid::new_v4().to_string();
        let command = if path == "session" {
            Command::Ping {
                request: request.clone(),
            }
        } else {
            match serde_json::from_value(data.unwrap()) {
                Ok(command) => Command::Manage {
                    request: request.clone(),
                    command,
                },
                Err(_) => {
                    return Reply {
                        status: reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                        value: serde_json::json!({"message":"invalid command"}),
                    }
                }
            }
        };
        state
            .0
            .send(Message::Text(
                serde_json::to_string(&command).unwrap().into(),
            ))
            .await
            .unwrap();
        loop {
            match event(&mut state.0).await {
                Event::Snapshot { snapshot } => state.1 = snapshot,
                Event::Result {
                    request: r,
                    ok,
                    message,
                } if r == request => {
                    let status = if ok {
                        200
                    } else if message == "服务端管理操作失败，请查看服务端日志" {
                        500
                    } else {
                        400
                    };
                    return Reply {
                        status: reqwest::StatusCode::from_u16(status).unwrap(),
                        value: serde_json::json!({"message":message,"snapshot":state.1}),
                    };
                }
                Event::End { message } => panic!("administrator disconnected: {message}"),
                _ => {}
            }
        }
    }
    async fn group_rights(&self, uid: &str, p: Permissions) -> bool {
        use ycall_server::permissions::{Capability::*, GroupKind};
        let all = self
            .store
            .permission_config(ycall_server::store::AdminActor::Local)
            .await
            .unwrap();
        let id = all
            .groups
            .iter()
            .find(|g| g.name == uid && g.kind == GroupKind::Server)
            .map(|g| g.id.clone());
        let mut caps = vec![ViewChannel, Subscribe, JoinVoice, ReadMessages, ListFiles];
        for (cap, on) in [
            (Speak, p.speak),
            (Text, p.text),
            (AttachFiles, p.attach_files),
            (Upload, p.upload),
            (Download, p.download),
            (DeleteFiles, p.delete_files),
        ] {
            if on {
                caps.push(cap);
            }
        }
        if !self.command(serde_json::json!({"type":"save_group","config":{"id":id,"kind":"server","name":uid,"capabilities":caps,"assignable":[]}})).await { return false; }
        let group = self
            .store
            .permission_config(ycall_server::store::AdminActor::Local)
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|g| g.name == uid && g.kind == GroupKind::Server)
            .unwrap();
        self.command(serde_json::json!({"type":"server_groups","uid":uid,"groups":[group.id]}))
            .await
    }
    async fn command(&self, command: serde_json::Value) -> bool {
        self.request("command", Some(command))
            .await
            .status()
            .is_success()
    }
}
#[tokio::test]
async fn client_management_internal_failures_roll_back_without_exposing_storage_errors() {
    use serde_json::json;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("management.sqlite3");
    let store = Store::open(&path).unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &app.store).await;
    let (private, public) = key();
    let (mut member, welcome) = login(&url, &private, &public, "").await;
    let Event::Welcome { uid, .. } = welcome else {
        panic!("missing member");
    };

    for command in [
        json!({"type":"channel","id":null,"name":" "}),
        json!({"type":"delete_channel","id":"lobby-voice"}),
        json!({"type":"delete_channel","id":"missing"}),
        json!({"type":"server_groups","uid":"missing","groups":[]}),
        json!({"type":"unban","uid":"missing"}),
    ] {
        assert_eq!(admin.request("command", Some(command)).await.status(), 400);
    }
    let db = rusqlite::Connection::open(&path).unwrap();
    // Fail a real transaction after its data write, at the mandatory audit insert.
    db.execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test-only audit failure'); END;").unwrap();
    for command in [
        json!({"type":"channel","id":null,"name":"must roll back"}),
        json!({"type":"server_groups","uid":uid,"groups":["server-members"]}),
    ] {
        let response = admin.request("command", Some(command)).await;
        assert_eq!(
            response.status(),
            500,
            "storage failure was presented as a bad request"
        );
        let body = response.json::<serde_json::Value>().await.unwrap();
        assert_eq!(body["message"], "服务端管理操作失败，请查看服务端日志");
    }
    assert_eq!(store.channels().await.unwrap().len(), 2);
    assert_eq!(
        store
            .access(uid.clone())
            .await
            .unwrap()
            .permissions("lobby-voice"),
        Permissions {
            speak: true,
            ..Permissions::default()
        }
    );
    let state = admin
        .request("session", None)
        .await
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(state["snapshot"]["channels"].as_array().unwrap().len(), 2);
    assert_eq!(
        state["snapshot"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["uid"] == uid)
            .unwrap()["permissions"],
        json!(Permissions {
            speak: true,
            ..Permissions::default()
        })
    );
    assert!(
        !command(
            &mut member,
            Command::Text {
                scope: ycall_server::protocol::TextScope::Server,
                request: "still-denied".into(),
                text: "denied".into(),
                channel: None,
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut member,
            Command::Controls {
                request: "still-allowed".into(),
                send: true,
                receive: true
            }
        )
        .await
        .0
    );

    db.execute_batch("DROP TRIGGER fail_audit;").unwrap();
    assert!(
        admin
            .command(json!({"type":"channel","id":null,"name":"healthy write"}))
            .await
    );
    assert!(
        admin
            .group_rights(
                &uid,
                serde_json::from_value(serde_json::json!({"speak":true,"text":true})).unwrap()
            )
            .await
    );
    assert_eq!(store.channels().await.unwrap().len(), 3);
    for action in ["server_groups", "channel"] {
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM audit WHERE action=?1",
                [action],
                |row| row.get::<_, u32>(0)
            )
            .unwrap(),
            1
        );
    }
    member.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn retired_http_routes_cannot_authorize_even_with_legacy_credentials_or_cookies() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("retired.sqlite3");
    let store = Store::open(&path).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "INSERT INTO config VALUES('admin_password','test-only-retired-hash')",
        [],
    )
    .unwrap();
    let (app, url, task) = start(store.clone()).await;
    let origin = url
        .trim_end_matches("/api/ycall/ws")
        .replace("ws:", "http:");
    let http = reqwest::Client::new();
    for path in [
        "/admin/",
        "/admin/admin.js",
        "/admin/admin.css",
        "/api/admin/session",
        "/api/admin/command",
        "/api/admin/login",
    ] {
        for method in [reqwest::Method::GET, reqwest::Method::POST] {
            let response = http
                .request(method, format!("{origin}{path}"))
                .header("cookie", "ycall_admin=test-only-cookie")
                .header("x-ycall-csrf", "test-only-csrf")
                .header("origin", &origin)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 404);
            assert!(response.headers().get("set-cookie").is_none());
        }
    }
    let (private, public) = key();
    let (mut socket, welcome) = login(&url, &private, &public, "").await;
    assert!(matches!(welcome,Event::Welcome { snapshot,.. } if !snapshot.members[0].admin));
    assert!(
        !command(
            &mut socket,
            Command::Manage {
                request: "denied".into(),
                command: serde_json::from_value(
                    serde_json::json!({"type":"channel","id":null,"name":"not-authorized"})
                )
                .unwrap()
            }
        )
        .await
        .0
    );
    socket.send(Message::Text(serde_json::json!({"type":"manage","request":"forged-actor","command":{"type":"channel","id":null,"name":"forged","actor":"cli"}}).to_string().into())).await.unwrap();
    assert!(matches!(
        until(&mut socket, |e| matches!(e, Event::End { .. })).await,
        Event::End { .. }
    ));
    assert_eq!(store.channels().await.unwrap().len(), 2);
    assert_eq!(
        db.query_row(
            "SELECT value FROM config WHERE key='admin_password'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "test-only-retired-hash"
    );
    let _ = socket.close(None).await;
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn signed_administrators_control_live_clients_and_members_cannot_forge_authority() {
    use serde_json::json;
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("ycall.sqlite3")).unwrap();
    let (observer_key, observer_public) = key();
    let observer_uid = store.init_admin(observer_public.clone()).await.unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &app.store).await;
    let (member_key, member_public) = key();
    let mut bad = url.clone().into_client_request().unwrap();
    bad.headers_mut()
        .insert("origin", "https://untrusted.example".parse().unwrap());
    assert!(connect_async(bad).await.is_err());
    let (mut relayed, rejected) = login_audience(
        &url,
        &member_key,
        &member_public,
        "",
        "https://hostile.example",
    )
    .await;
    assert!(matches!(rejected,Event::End{message} if message.contains("身份认证地址未配置")));
    let _ = relayed.close(None).await;
    assert!(store
        .identity(identity::key(&member_public).unwrap().0)
        .await
        .is_err());
    let (mut observer, welcome) = login(&url, &observer_key, &observer_public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    let (mut member, welcome) = login(&url, &member_key, &member_public, "").await;
    let Event::Welcome {
        uid: member_uid,
        snapshot,
        ..
    } = welcome
    else {
        panic!("missing welcome")
    };
    assert_eq!(snapshot.members.len(), 3);
    let (mut duplicate, e) = login(&url, &member_key, &member_public, "").await;
    assert!(matches!(e, Event::End { .. }));
    let _ = duplicate.close(None).await;
    assert!(
        !command(
            &mut member,
            Command::Text {
                scope: ycall_server::protocol::TextScope::Server,
                request: "denied".into(),
                text: "denied".into(),
                channel: None,
            }
        )
        .await
        .0
    );
    assert!(
        admin
            .group_rights(
                &member_uid,
                serde_json::from_value(serde_json::json!({"speak":true,"text":true})).unwrap()
            )
            .await
    );
    assert!(
        command(
            &mut member,
            Command::Text {
                scope: ycall_server::protocol::TextScope::Channel,
                request: "text".into(),
                text: "hello".into(),
                channel: None,
            }
        )
        .await
        .0
    );
    assert!(
        matches!(until(&mut observer,|e|matches!(e,Event::Text{..})).await,Event::Text{text,..} if text=="hello")
    );
    assert!(
        admin
            .command(json!({"type":"channel","id":null,"name":"隔离频道"}))
            .await
    );
    let id = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "隔离频道")
        .unwrap()
        .id;
    assert!(
        command(
            &mut member,
            Command::Join {
                password: String::new(),
                request: "join".into(),
                channel: id.clone()
            }
        )
        .await
        .0
    );

    assert!(
        !admin
            .command(json!({"type":"delete_channel","id":"lobby-voice"}))
            .await
    );
    assert!(
        admin
            .command(json!({"type":"channel","id":id,"name":"已改名"}))
            .await
    );
    assert!(
        command(
            &mut member,
            Command::Text {
                scope: ycall_server::protocol::TextScope::Channel,
                request: "private".into(),
                text: "only-here".into(),
                channel: None,
            }
        )
        .await
        .0
    );
    observer
        .send(Message::Text(
            serde_json::to_string(&Command::Ping {
                request: "barrier".into(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    loop {
        let e = event(&mut observer).await;
        assert!(!matches!(&e,Event::Text{text,..} if text=="only-here"));
        if matches!(e,Event::Result{request,..} if request=="barrier") {
            break;
        }
    }
    assert!(
        admin
            .group_rights(
                &member_uid,
                serde_json::from_value(serde_json::json!({"speak":false,"text":false})).unwrap()
            )
            .await
    );
    assert!(
        !command(
            &mut member,
            Command::Text {
                scope: ycall_server::protocol::TextScope::Channel,
                request: "stale".into(),
                text: "denied".into(),
                channel: None,
            }
        )
        .await
        .0
    );
    for ban in [false, true] {
        assert_eq!(
            admin
                .request(
                    "command",
                    Some(json!({"type":"kick","uid":observer_uid,"ban":ban}))
                )
                .await
                .status(),
            400
        );
    }
    assert!(
        command(
            &mut observer,
            Command::Ping {
                request: "admin-still-online".into()
            }
        )
        .await
        .0
    );
    assert!(!store.identity(observer_uid.clone()).await.unwrap().banned);
    assert!(
        admin
            .command(json!({"type":"kick","uid":member_uid,"ban":true}))
            .await
    );
    assert!(
        matches!(until(&mut member,|e|matches!(e,Event::End{..})).await,Event::End{message} if message.contains("封禁"))
    );
    let (mut denied, e) = login(&url, &member_key, &member_public, "").await;
    assert!(matches!(e, Event::End { .. }));
    let _ = denied.close(None).await;
    assert!(
        admin
            .command(json!({"type":"unban","uid":member_uid}))
            .await
    );
    // An ordinary member cannot use the same management command, even when it names an admin target.
    let (mut unauthorized, _) = login(&url, &member_key, &member_public, "").await;
    assert!(
        !command(
            &mut unauthorized,
            Command::Manage {
                request: "unauthorized".into(),
                command: serde_json::from_value(
                    json!({"type":"server_groups","uid":observer_uid,"groups":[]})
                )
                .unwrap()
            }
        )
        .await
        .0
    );
    unauthorized.close(None).await.unwrap();
    // Actor fields/top-level legacy commands cannot forge local CLI authority.
    observer.send(Message::Text(json!({"type":"grant","request":"forged","uid":member_uid,"permissions":{"speak":true,"text":true}}).to_string().into())).await.unwrap();
    assert!(
        matches!(until(&mut observer,|e|matches!(e,Event::End{..})).await,Event::End{message} if message.contains("无效"))
    );
    let (mut member, e) = login(&url, &member_key, &member_public, "").await;
    assert!(matches!(e, Event::Welcome { .. }));
    assert!(
        admin
            .command(json!({"type":"delete_channel","id":id}))
            .await
    );
    app.drain().await.unwrap();
    assert!(matches!(
        until(&mut member, |e| matches!(e, Event::End { .. })).await,
        Event::End { .. }
    ));
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
}
fn key() -> (SigningKey, String) {
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    (key, public)
}
async fn event(ws: &mut Socket) -> Event {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Message::Text(raw) = ws.next().await.unwrap().unwrap() {
                return serde_json::from_str(&raw).unwrap();
            }
        }
    })
    .await
    .unwrap()
}
async fn until(ws: &mut Socket, predicate: impl Fn(&Event) -> bool) -> Event {
    loop {
        let e = event(ws).await;
        if predicate(&e) {
            return e;
        }
    }
}
async fn command(ws: &mut Socket, command: Command) -> (bool, String) {
    let request = command.request().to_owned();
    ws.send(Message::Text(
        serde_json::to_string(&command).unwrap().into(),
    ))
    .await
    .unwrap();
    let Event::Result { ok, message, .. } = until(
        ws,
        |e| matches!(e,Event::Result{request:r,..} if r==&request),
    )
    .await
    else {
        unreachable!()
    };
    (ok, message)
}
async fn login(url: &str, key: &SigningKey, public: &str, password: &str) -> (Socket, Event) {
    let audience = url
        .trim_end_matches("/api/ycall/ws")
        .replacen("ws://", "http://", 1);
    login_audience(url, key, public, password, &audience).await
}
async fn login_audience(
    url: &str,
    key: &SigningKey,
    public: &str,
    password: &str,
    audience: &str,
) -> (Socket, Event) {
    login_credentials(url, key, public, password, audience, "").await
}
async fn login_credentials(
    url: &str,
    key: &SigningKey,
    public: &str,
    password: &str,
    audience: &str,
    channel_password: &str,
) -> (Socket, Event) {
    let (mut ws, _) = connect_async(url).await.unwrap();
    let Event::Challenge { server, nonce, .. } = event(&mut ws).await else {
        panic!("missing challenge")
    };
    let signature: Signature = key.sign(identity::challenge(&server, &nonce, audience).as_bytes());
    ws.send(Message::Text(
        serde_json::to_string(&Command::Auth {
            channel_password: channel_password.into(),
            version: 1,
            audience: audience.into(),
            public_key: public.into(),
            signature: STANDARD.encode(signature.to_bytes()),
            nickname: "同名用户".into(),
            password: password.into(),
            reconnect: false,
            channel_model: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let event = event(&mut ws).await;
    (ws, event)
}

/// Auth with the S2 explicit reconnect flag (Challenge capability asserted).
async fn login_takeover(
    url: &str,
    key: &SigningKey,
    public: &str,
    password: &str,
    nickname: &str,
    channel_password: &str,
) -> (Socket, Event) {
    let audience = url
        .trim_end_matches("/api/ycall/ws")
        .replacen("ws://", "http://", 1);
    let (mut ws, _) = connect_async(url).await.unwrap();
    let Event::Challenge {
        server,
        nonce,
        reconnect,
        ..
    } = event(&mut ws).await
    else {
        panic!("missing challenge")
    };
    assert!(reconnect, "S2 Challenge must advertise reconnect takeover");
    let signature: Signature = key.sign(identity::challenge(&server, &nonce, &audience).as_bytes());
    ws.send(Message::Text(
        serde_json::to_string(&Command::Auth {
            channel_password: channel_password.into(),
            version: 1,
            audience,
            public_key: public.into(),
            signature: STANDARD.encode(signature.to_bytes()),
            nickname: nickname.into(),
            password: password.into(),
            reconnect: true,
            channel_model: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let event = event(&mut ws).await;
    (ws, event)
}

async fn start(store: Store) -> (Arc<App>, String, tokio::task::JoinHandle<()>) {
    start_with(store, Duration::from_secs(30)).await
}
async fn start_with(
    store: Store,
    control_timeout: Duration,
) -> (Arc<App>, String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config {
        bind: listener.local_addr().unwrap(),
        plaintext_bind: None,
        health_bind: None,
        database: "unused".into(),
        origins: vec![format!("http://{}", listener.local_addr().unwrap())],
        server_origins: vec![format!("http://{}", listener.local_addr().unwrap())],
        media_bind: "127.0.0.1".parse().unwrap(),
        media_public: None,
        media_port: 0,
        control_timeout,
        legacy_clients: Default::default(),
    };
    let app = App::new(config, store).await.unwrap();
    let url = format!("ws://{}/api/ycall/ws", listener.local_addr().unwrap());
    let cancel = app.shutdown.clone();
    let server = app.clone();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            router(server).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
        .unwrap();
    });
    (app, url, task)
}
#[tokio::test]
async fn identities_admission_permissions_and_channels_survive_restart_without_legacy_changes() {
    let temp = tempfile::tempdir().unwrap();
    let legacy = temp.path().join("old.sqlite3");
    {
        let conn = rusqlite::Connection::open(&legacy).unwrap();
        conn.execute_batch(
            "CREATE TABLE users(id TEXT,identity BLOB); INSERT INTO users VALUES('old',X'010203');",
        )
        .unwrap();
    }
    let old = std::fs::read(&legacy).unwrap();
    assert!(Store::open(&legacy).is_err());
    assert_eq!(std::fs::read(&legacy).unwrap(), old);
    let path = temp.path().join("ycall.sqlite3");
    let store = Store::open(&path).unwrap();
    let server = store.server_id().await.unwrap();
    let (_, admin) = key();
    let (_, member) = key();
    assert!(
        !store
            .authenticate(member.clone(), "".into())
            .await
            .unwrap()
            .admin
    );
    let admin_uid = store.init_admin(admin.clone()).await.unwrap();
    assert!(store.init_admin(member.clone()).await.is_err());
    let user = store.authenticate(member.clone(), "".into()).await.unwrap();
    assert!(!user.admin);
    assert_eq!(
        store
            .access(user.uid.clone())
            .await
            .unwrap()
            .permissions("lobby-voice"),
        Permissions {
            speak: true,
            ..Permissions::default()
        }
    );
    assert!(store
        .set_group_rights(
            AdminActor::Identity(user.uid.clone()),
            admin_uid.clone(),
            Permissions::default()
        )
        .await
        .is_err());
    store
        .set_group_rights(
            AdminActor::Identity(admin_uid.clone()),
            user.uid.clone(),
            Permissions {
                speak: true,
                text: true,
                ..Permissions::default()
            },
        )
        .await
        .unwrap();
    store
        .channel(
            AdminActor::Identity(admin_uid.clone()),
            None,
            "第二频道".into(),
            None,
        )
        .await
        .unwrap();
    store.set_password(Some("Test12345".into())).await.unwrap();
    assert!(store
        .authenticate(member.clone(), "wrong".into())
        .await
        .is_err());
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.server_id().await.unwrap(), server);
    let restored = store
        .authenticate(member.clone(), "Test12345".into())
        .await
        .unwrap();
    assert_eq!(restored.uid, user.uid);
    assert!(store.access(restored.uid).await.unwrap().can(
        ycall_server::permissions::Capability::Text,
        Some("lobby-voice")
    ));
    assert_eq!(store.channels().await.unwrap().len(), 3);
    store
        .ban(
            AdminActor::Identity(admin_uid.clone()),
            user.uid.clone(),
            true,
        )
        .await
        .unwrap();
    assert!(store
        .authenticate(member.clone(), "Test12345".into())
        .await
        .is_err());
    store
        .ban(AdminActor::Identity(admin_uid), user.uid, false)
        .await
        .unwrap();
    store.set_password(None).await.unwrap();
    assert!(store.authenticate(member, "".into()).await.is_ok());
    assert_eq!(std::fs::read(legacy).unwrap(), old);
    let backup = temp.path().join("snapshot.sqlite3");
    Store::backup(&path, &backup).unwrap();
    assert!(Store::backup(&path, &backup).is_err());
    let restored = Store::open(&backup).unwrap();
    assert_eq!(restored.server_id().await.unwrap(), server);
}

#[tokio::test]
async fn channel_passwords_gate_membership_preserve_existing_members_and_cover_default_admission() {
    use serde_json::json;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("private.sqlite3");
    let store = Store::open(&path).unwrap();
    store
        .channel(AdminActor::Local, None, "Private".into(), None)
        .await
        .unwrap();
    let channel = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "Private")
        .unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &app.store).await;
    assert!(
        admin
            .command(json!({"type":"channel_password","id":channel.id,"password":"first-secret"}))
            .await
    );
    let (mut unauthenticated, _) = connect_async(&url).await.unwrap();
    assert!(matches!(
        event(&mut unauthenticated).await,
        Event::Challenge { .. }
    ));
    unauthenticated.send(Message::Text(serde_json::json!({"type":"join","request":"no-identity","channel":channel.id,"password":"first-secret"}).to_string().into())).await.unwrap();
    assert!(
        matches!(event(&mut unauthenticated).await,Event::End{message} if message.contains("先验证身份"))
    );
    let _ = unauthenticated.close(None).await;
    let hash: String = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT password_hash FROM channels WHERE id=?1",
            [&channel.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(hash.starts_with("$argon2id$"));
    assert!(!hash.contains("first-secret"));
    assert!(
        store
            .channels()
            .await
            .unwrap()
            .iter()
            .find(|c| c.id == channel.id)
            .unwrap()
            .password_required
    );
    let (private, public) = key();
    let (mut member, welcome) = login(&url, &private, &public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    let result = command(
        &mut member,
        Command::Join {
            request: "wrong".into(),
            channel: channel.id.clone(),
            password: "wrong".into(),
        },
    )
    .await;
    assert!(!result.0 && result.1.contains("频道密码不正确"));
    let state = admin
        .request("session", None)
        .await
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(
        state["snapshot"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| !m["admin"].as_bool().unwrap())
            .unwrap()["channel"],
        "lobby-voice"
    );
    assert!(!state.to_string().contains("first-secret"));
    assert!(!state.to_string().contains("argon2"));
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "correct".into(),
                channel: channel.id.clone(),
                password: "first-secret".into()
            }
        )
        .await
        .0
    );
    assert!(
        admin
            .command(json!({"type":"channel_password","id":channel.id,"password":"next-secret"}))
            .await
    );
    let state = admin
        .request("session", None)
        .await
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(
        state["snapshot"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| !m["admin"].as_bool().unwrap())
            .unwrap()["channel"],
        channel.id
    );
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "same".into(),
                channel: channel.id.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "leave".into(),
                channel: "lobby-voice".into(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut member,
            Command::Join {
                request: "old-password".into(),
                channel: channel.id.clone(),
                password: "first-secret".into()
            }
        )
        .await
        .0
    );
    assert!(
        admin
            .command(json!({"type":"channel_password","id":channel.id,"password":null}))
            .await
    );
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "open".into(),
                channel: channel.id.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        !admin
            .command(json!({"type":"channel_password","id":channel.id,"password":""}))
            .await
    );
    assert!(
        !admin
            .command(json!({"type":"channel_password","id":"missing","password":"valid"}))
            .await
    );
    assert!(
        admin
            .command(
                json!({"type":"channel_password","id":"lobby-voice","password":"lobby-secret"})
            )
            .await
    );
    let audience = url
        .trim_end_matches("/api/ycall/ws")
        .replace("ws://", "http://");
    let (private, public) = key();
    let (mut denied, response) = login(&url, &private, &public, "").await;
    assert!(matches!(response,Event::End{message} if message.contains("频道密码不正确")));
    let _ = denied.close(None).await;
    let (mut accepted, response) =
        login_credentials(&url, &private, &public, "", &audience, "lobby-secret").await;
    assert!(matches!(response, Event::Welcome { .. }));
    accepted.close(None).await.unwrap();
    member.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
    drop(app);
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert!(
        reopened
            .channels()
            .await
            .unwrap()
            .iter()
            .find(|c| c.id == "lobby-voice")
            .unwrap()
            .password_required
    );
    let version: u32 = rusqlite::Connection::open(&path)
        .unwrap()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 19);
}

#[tokio::test]
async fn text_channels_reject_voice_and_type_changes_even_when_empty() {
    use serde_json::json;
    use ycall_server::protocol::ChannelKind;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("kinds.sqlite3");
    let store = Store::open(&path).unwrap();
    store
        .channel(
            AdminActor::Local,
            None,
            "Text".into(),
            Some(ChannelKind::Text),
        )
        .await
        .unwrap();
    let text = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.kind == ChannelKind::Text)
        .unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &app.store).await;
    let (private, public) = key();
    let (mut member, welcome) = login(&url, &private, &public, "").await;
    let Event::Welcome { uid, snapshot, .. } = welcome else {
        panic!("welcome missing")
    };
    assert_eq!(
        snapshot
            .channels
            .iter()
            .find(|c| c.id == text.id)
            .unwrap()
            .kind,
        ChannelKind::Text
    );
    assert!(
        admin
            .group_rights(
                &uid,
                serde_json::from_value(
                    serde_json::json!({"speak":true,"text":true,"upload":true,"download":true})
                )
                .unwrap()
            )
            .await
    );
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "join-text".into(),
                channel: text.id.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    // The native media request is rejected before allocating a transport on text channels.
    let result = command(
        &mut member,
        Command::Voice {
            request: "deny-voice".into(),
        },
    )
    .await;
    assert!(!result.0 && result.1.contains("文字频道不支持语音"));
    for (send, receive) in [(true, false), (false, true), (true, true)] {
        let result = command(
            &mut member,
            Command::Controls {
                request: format!("deny-{send}-{receive}"),
                send,
                receive,
            },
        )
        .await;
        assert!(!result.0 && result.1.contains("文字频道不支持语音"));
    }
    assert!(
        command(
            &mut member,
            Command::Controls {
                request: "off".into(),
                send: false,
                receive: false
            }
        )
        .await
        .0
    );
    member
        .send(Message::Text(
            serde_json::to_string(&Command::Text {
                scope: ycall_server::protocol::TextScope::Channel,
                request: "text".into(),
                text: "hello text channel".into(),
                channel: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let message = until(&mut member, |e| matches!(e, Event::Text { .. })).await;
    assert!(
        matches!(message,Event::Text{channel,text:body,..} if channel==text.id && body=="hello text channel")
    );
    assert!(matches!(
        until(
            &mut member,
            |e| matches!(e,Event::Result{request,..} if request=="text")
        )
        .await,
        Event::Result { ok: true, .. }
    ));
    assert!(
        !admin
            .command(json!({"type":"channel","id":text.id,"name":"Text","kind":"voice"}))
            .await
    );
    // Renaming without kind preserves the existing type (older admin callers).
    assert!(
        admin
            .command(json!({"type":"channel","id":text.id,"name":"Renamed"}))
            .await
    );
    assert_eq!(
        store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.id == text.id)
            .unwrap()
            .kind,
        ChannelKind::Text
    );
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "back".into(),
                channel: "lobby-voice".into(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        !admin
            .command(json!({"type":"channel","id":text.id,"name":"Renamed","kind":"voice"}))
            .await
    );
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "new-voice".into(),
                channel: "lobby-voice".into(),
                password: String::new()
            }
        )
        .await
        .0
    );
    member
        .send(Message::Text(
            serde_json::to_string(&Command::Voice {
                request: "allowed-voice".into(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    assert!(matches!(
        until(
            &mut member,
            |e| matches!(e,Event::VoiceEndpoint{request,..} if request=="allowed-voice")
        )
        .await,
        Event::VoiceEndpoint { .. }
    ));
    assert!(
        command(
            &mut member,
            Command::VoiceStop {
                request: "stop".into()
            }
        )
        .await
        .0
    );
    member.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn privilege_claim_enables_channel_management_only_for_the_redeeming_identity() {
    use ycall_server::protocol::ChannelKind;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("claim.sqlite3");
    let store = Store::open(&path).unwrap();

    let code = store.bootstrap_privilege_code().await.unwrap().unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (private, public) = key();
    let (mut owner, welcome) = login(&url, &private, &public, "").await;
    let Event::Welcome {
        uid,
        privilege_available,
        snapshot,
        ..
    } = welcome
    else {
        panic!("welcome missing")
    };
    assert!(privilege_available);
    assert!(
        !snapshot
            .members
            .iter()
            .find(|m| m.uid == uid)
            .unwrap()
            .admin
    );
    assert!(!serde_json::to_string(&snapshot).unwrap().contains(&code));
    let (other_private, other_public) = key();
    let (mut other, _) = login(&url, &other_private, &other_public, "").await;
    assert!(
        !command(
            &mut owner,
            Command::Manage {
                request: "before".into(),
                command: ycall_server::protocol::ManagementCommand::Channel {
                    id: None,
                    name: "Denied".into(),
                    kind: Some(ChannelKind::Text)
                },
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut owner,
            Command::ClaimPrivilege {
                request: "wrong".into(),
                code: "invalid".into()
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut owner,
            Command::ClaimPrivilege {
                request: "claim".into(),
                code: code.clone()
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut other,
            Command::ClaimPrivilege {
                request: "spent".into(),
                code
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut other,
            Command::Manage {
                request: "other".into(),
                command: ycall_server::protocol::ManagementCommand::Channel {
                    id: None,
                    name: "Denied".into(),
                    kind: Some(ChannelKind::Text)
                },
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "create".into(),
                command: ycall_server::protocol::ManagementCommand::Channel {
                    id: None,
                    name: "Owned".into(),
                    kind: Some(ChannelKind::Text)
                },
            }
        )
        .await
        .0
    );
    let channel = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "Owned")
        .unwrap();
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "password".into(),
                command: ycall_server::protocol::ManagementCommand::ChannelPassword {
                    id: channel.id.clone(),
                    password: Some("channel-secret".into())
                },
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut other,
            Command::Manage {
                request: "deny-password".into(),
                command: ycall_server::protocol::ManagementCommand::ChannelPassword {
                    id: channel.id.clone(),
                    password: Some("changed".into())
                },
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut other,
            Command::Manage {
                request: "deny-delete".into(),
                command: ycall_server::protocol::ManagementCommand::DeleteChannel {
                    id: channel.id.clone()
                },
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "rename".into(),
                command: ycall_server::protocol::ManagementCommand::Channel {
                    id: Some(channel.id.clone()),
                    name: "Renamed".into(),
                    kind: None
                },
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "delete".into(),
                command: ycall_server::protocol::ManagementCommand::DeleteChannel {
                    id: channel.id
                },
            }
        )
        .await
        .0
    );
    owner.close(None).await.unwrap();
    other.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
    drop(app);
    let (app, url, task) = start(store.clone()).await;
    let (mut owner, welcome) = login(&url, &private, &public, "").await;
    let Event::Welcome {
        privilege_available,
        snapshot,
        ..
    } = welcome
    else {
        panic!("welcome missing")
    };
    assert!(!privilege_available);
    assert!(
        snapshot
            .members
            .iter()
            .find(|m| m.uid == uid)
            .unwrap()
            .admin
    );
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "after-restart".into(),
                command: ycall_server::protocol::ManagementCommand::Channel {
                    id: None,
                    name: "Retained admin".into(),
                    kind: Some(ChannelKind::Voice)
                },
            }
        )
        .await
        .0
    );
    owner.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn privilege_claim_authorizes_only_signed_communication_identity_and_survives_reconnect() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("claim.sqlite3");
    let store = Store::open(&path).unwrap();
    let code = store.bootstrap_privilege_code().await.unwrap().unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (private, public) = key();
    let (mut socket, welcome) = login(&url, &private, &public, "").await;
    let Event::Welcome { uid, .. } = welcome else {
        panic!("welcome")
    };
    let create = || Command::Manage {
        request: uuid::Uuid::new_v4().to_string(),
        command: serde_json::from_value(
            serde_json::json!({"type":"channel","id":null,"name":"claimed"}),
        )
        .unwrap(),
    };
    assert!(!command(&mut socket, create()).await.0);
    assert!(
        command(
            &mut socket,
            Command::ClaimPrivilege {
                request: "claim".into(),
                code: code.clone()
            }
        )
        .await
        .0
    );
    assert!(command(&mut socket, create()).await.0);
    assert!(
        !command(
            &mut socket,
            Command::ClaimPrivilege {
                request: "used".into(),
                code
            }
        )
        .await
        .0
    );
    assert!(store.identity(uid).await.unwrap().admin);
    socket.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
    let reopened = Store::open(&path).unwrap();
    assert!(reopened.bootstrap_privilege_code().await.unwrap().is_none());
    let (app, url, task) = start(reopened).await;
    let (mut socket, welcome) = login(&url, &private, &public, "").await;
    assert!(matches!(welcome,Event::Welcome{snapshot,..} if snapshot.members[0].admin));
    assert!(
        command(
            &mut socket,
            Command::ServerSettings {
                request: "read".into()
            }
        )
        .await
        .0
    );
    socket.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn only_server_capacity_limits_admission_and_old_channel_limits_are_inert() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("server-capacity.db");
    let store = Store::open(&path).unwrap();
    let (ak, ap) = key();
    store.init_admin(ap.clone()).await.unwrap();
    store
        .channel(AdminActor::Local, None, "A".into(), None)
        .await
        .unwrap();
    let room = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "A")
        .unwrap()
        .id;
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("UPDATE channels SET max_members=1", []).unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (mut admin, _) = login(&url, &ak, &ap, "").await;
    let mut settings = settings_reply(&mut admin).await;
    settings.config.max_members = 3;
    assert!(
        command(
            &mut admin,
            Command::Manage {
                request: "server-limit".into(),
                command: ycall_server::protocol::ManagementCommand::ServerSettings {
                    config: settings.config,
                    limits: settings.limits,
                    password: None
                },
            }
        )
        .await
        .0
    );
    let (k1, p1) = key();
    let (mut one, w1) = login(&url, &k1, &p1, "").await;
    let (k2, p2) = key();
    let (mut two, w2) = login(&url, &k2, &p2, "").await;
    assert!(matches!(w1, Event::Welcome { .. }));
    let Event::Welcome { snapshot, .. } = w2 else {
        panic!("third connection should enter lobby despite old limit=1")
    };
    assert_eq!(snapshot.members.len(), 3);
    assert!(serde_json::to_value(snapshot.channels)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c.get("max_members").is_none()));
    for socket in [&mut one, &mut two] {
        assert!(
            command(
                socket,
                Command::Join {
                    request: "same-room".into(),
                    channel: room.clone(),
                    password: String::new()
                }
            )
            .await
            .0
        );
    }
    let (k3, p3) = key();
    let (mut denied, result) = login(&url, &k3, &p3, "").await;
    assert!(matches!(result, Event::End { message } if message.contains("服务器人数已达上限")));
    let _ = denied.close(None).await;
    assert_eq!(
        db.query_row(
            "SELECT max_members FROM channels WHERE id=?1",
            [&room],
            |r| r.get::<_, u16>(0)
        )
        .unwrap(),
        1
    );
    for socket in [&mut admin, &mut one, &mut two] {
        socket.close(None).await.unwrap();
    }
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn server_settings_are_authorized_atomic_persistent_and_independent_of_panel_credentials() {
    use ycall_server::protocol::{FileLimits, ServerConfig};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("settings.sqlite3");
    let store = Store::open(&path).unwrap();

    let panel = retired_credentials(&path);
    legacy_group_defaults(&store).await;
    let marker = store.server_id().await.unwrap();
    let (private, public) = key();
    let uid = store.init_admin(public.clone()).await.unwrap();
    let (other_key, other_public) = key();
    let (app, url, task) = start(store.clone()).await;
    let (mut owner, _) = login(&url, &private, &public, "").await;
    let (mut other, _) = login(&url, &other_key, &other_public, "").await;
    let original_other = store
        .access(identity::key(&other_public).unwrap().0)
        .await
        .unwrap()
        .permissions("lobby-voice");
    let original = settings_reply(&mut owner).await;
    assert_eq!(original.config, ServerConfig::default());
    assert!(
        !command(
            &mut other,
            Command::ServerSettings {
                request: "denied-read".into()
            }
        )
        .await
        .0
    );
    let config = ServerConfig {
        icon: None,
        name: "Configured server".into(),
        welcome: "Welcome\nHave fun".into(),
        max_members: 2,
        flood: ycall_server::protocol::FloodLimits {
            commands_per_second: 40,
            connections_per_minute: 120,
        },
    };
    let limits = FileLimits {
        max_bytes: 15_000_000,
        upload_bps: 2_000_000,
        download_bps: 3_000_000,
    };
    assert!(
        !command(
            &mut other,
            Command::Manage {
                request: "denied-write".into(),
                command: ycall_server::protocol::ManagementCommand::ServerSettings {
                    config: config.clone(),
                    limits: limits.clone(),
                    password: None
                },
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "configure".into(),
                command: ycall_server::protocol::ManagementCommand::ServerSettings {
                    config: config.clone(),
                    limits: limits.clone(),
                    password: Some("Settings123".into())
                },
            }
        )
        .await
        .0
    );
    let saved = settings_reply(&mut owner).await;
    assert_eq!(saved.config, config);
    assert_eq!(saved.limits, limits);
    assert!(saved.password_required);
    assert_eq!(app.files.limits(), limits);
    assert!(
        store
            .access(uid.clone())
            .await
            .unwrap()
            .permissions("lobby-voice")
            .speak
    );
    assert_eq!(retired_credentials(&path), panel);
    let snapshot = until(&mut other,|e|matches!(e,Event::Snapshot{snapshot} if snapshot.server.as_ref().is_some_and(|s|s.name=="Configured server"))).await;
    assert!(!serde_json::to_string(&snapshot)
        .unwrap()
        .contains("Settings123"));
    assert!(
        command(
            &mut other,
            Command::Ping {
                request: "existing-still-connected".into()
            }
        )
        .await
        .0
    );
    // Invalid configuration and password leave all persisted and runtime values intact.
    for (invalid, invalid_limits, password) in [
        (
            ServerConfig {
                max_members: 21,
                ..config.clone()
            },
            limits.clone(),
            None,
        ),
        (
            config.clone(),
            FileLimits {
                max_bytes: 0,
                ..limits.clone()
            },
            None,
        ),
        (config.clone(), limits.clone(), Some("tiny".into())),
    ] {
        assert!(
            !command(
                &mut owner,
                Command::Manage {
                    request: "invalid".into(),
                    command: ycall_server::protocol::ManagementCommand::ServerSettings {
                        config: invalid,
                        limits: invalid_limits,
                        password
                    },
                }
            )
            .await
            .0
        );
        let current = settings_reply(&mut owner).await;
        assert_eq!(current.config, config);
        assert_eq!(current.limits, limits);
        assert!(current.password_required);
    }
    // Omission retains the password. An explicit empty string clears it.
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "preserve".into(),
                command: ycall_server::protocol::ManagementCommand::ServerSettings {
                    config: config.clone(),
                    limits: limits.clone(),
                    password: None
                },
            }
        )
        .await
        .0
    );
    assert!(settings_reply(&mut owner).await.password_required);
    let (new_key, new_public) = key();
    let (mut rejected, result) = login(&url, &new_key, &new_public, "wrong").await;
    assert!(matches!(result,Event::End{message} if message.contains("密码")));
    let _ = rejected.close(None).await;
    let (mut full, result) = login(&url, &new_key, &new_public, "Settings123").await;
    assert!(matches!(result,Event::End{message} if message.contains("人数已达上限")));
    let _ = full.close(None).await;
    let config = ServerConfig {
        max_members: 3,
        ..config
    };
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "clear".into(),
                command: ycall_server::protocol::ManagementCommand::ServerSettings {
                    config: config.clone(),
                    limits: limits.clone(),
                    password: Some(String::new())
                },
            }
        )
        .await
        .0
    );
    assert!(!settings_reply(&mut owner).await.password_required);
    let (mut fresh, welcome) = login(&url, &new_key, &new_public, "").await;
    let Event::Welcome { snapshot, .. } = welcome else {
        panic!("new member could not join")
    };
    let new_uid = identity::key(&new_public).unwrap().0;
    assert_eq!(
        snapshot
            .members
            .iter()
            .find(|m| m.uid == new_uid)
            .unwrap()
            .permissions,
        Permissions {
            speak: false,
            text: false,
            attach_files: false,
            upload: false,
            download: false,
            delete_files: false
        }
    );
    assert_eq!(
        store
            .access(identity::key(&other_public).unwrap().0)
            .await
            .unwrap()
            .permissions("lobby-voice"),
        original_other
    );
    owner.close(None).await.unwrap();
    other.close(None).await.unwrap();
    fresh.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
    drop(app);
    drop(store);
    let restored = Store::open(&path).unwrap();
    assert_eq!(restored.server_id().await.unwrap(), marker);
    assert_eq!(restored.server_config().await.unwrap(), config);
    assert_eq!(restored.file_limits().await.unwrap(), limits);
    assert_eq!(retired_credentials(&path), panel);
    assert!(restored.identity(uid).await.unwrap().admin);
    let (app, url, task) = start(restored).await;
    let (mut owner, welcome) = login(&url, &private, &public, "").await;
    assert!(
        matches!(welcome,Event::Welcome{snapshot,..} if snapshot.server.as_ref().unwrap().name=="Configured server")
    );
    assert_eq!(settings_reply(&mut owner).await.config, config);
    owner.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn configured_connection_attempt_limit_rejects_further_handshakes() {
    use ycall_server::protocol::FileLimits;
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("flood.sqlite3")).unwrap();
    let (private, public) = key();
    store.init_admin(public.clone()).await.unwrap();
    let (app, url, task) = start(store).await;
    let (mut owner, _) = login(&url, &private, &public, "").await;
    let settings = settings_reply(&mut owner).await;
    let mut config = settings.config;
    config.flood.connections_per_minute = 2;
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "flood".into(),
                command: ycall_server::protocol::ManagementCommand::ServerSettings {
                    config,
                    limits: FileLimits::default(),
                    password: None
                },
            }
        )
        .await
        .0
    );
    let (mut second, _) = connect_async(&url).await.unwrap();
    assert!(matches!(event(&mut second).await, Event::Challenge { .. }));
    let error = connect_async(&url).await.unwrap_err();
    assert!(
        matches!(error,tokio_tungstenite::tungstenite::Error::Http(response) if response.status()==429)
    );
    second.close(None).await.unwrap();
    owner.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn configured_command_budget_ends_only_the_flooding_control_connection() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("command-budget.sqlite3")).unwrap();
    let (private, public) = key();
    store.init_admin(public.clone()).await.unwrap();
    let (app, url, task) = start(store).await;
    let (mut owner, _) = login(&url, &private, &public, "").await;
    let settings = settings_reply(&mut owner).await;
    let mut config = settings.config;
    config.flood.commands_per_second = 1;
    assert!(
        command(
            &mut owner,
            Command::Manage {
                request: "budget".into(),
                command: ycall_server::protocol::ManagementCommand::ServerSettings {
                    config,
                    limits: settings.limits,
                    password: None
                },
            }
        )
        .await
        .0
    );
    let (other_key, other_public) = key();
    let (mut other, welcome) = login(&url, &other_key, &other_public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    assert!(
        command(
            &mut other,
            Command::Ping {
                request: "one".into()
            }
        )
        .await
        .0
    );
    other
        .send(Message::Text(
            serde_json::to_string(&Command::Ping {
                request: "two".into(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    assert!(
        matches!(until(&mut other,|e|matches!(e,Event::End{..})).await, Event::End{message} if message=="控制请求过于频繁，连接已结束")
    );
    // The server remains available to an independent new connection.
    let (mut fresh, _) = connect_async(&url).await.unwrap();
    assert!(matches!(event(&mut fresh).await, Event::Challenge { .. }));
    fresh.close(None).await.unwrap();
    let _ = other.close(None).await;
    owner.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn audio_controls_publish_member_state_to_peers_and_late_joiners() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("test.sqlite3")).unwrap();

    let (app, url, task) = start(store).await;
    let (private, public) = key();
    let (mut speaker, welcome) = login(&url, &private, &public, "").await;
    let Event::Welcome { uid, .. } = welcome else {
        panic!("welcome missing")
    };
    let (other_private, other_public) = key();
    let (mut observer, _) = login(&url, &other_private, &other_public, "").await;
    for (send, receive) in [(true, true), (false, true), (false, false), (true, false)] {
        assert!(
            command(
                &mut speaker,
                Command::Controls {
                    request: format!("state-{send}-{receive}"),
                    send,
                    receive,
                }
            )
            .await
            .0
        );
        let Event::Snapshot { snapshot } = until(&mut observer, |event| {
            matches!(event, Event::Snapshot { snapshot } if snapshot.members.iter().any(|m|
                m.uid == uid && m.input_muted != send && m.output_muted != receive))
        })
        .await
        else {
            unreachable!()
        };
        let member = snapshot.members.iter().find(|m| m.uid == uid).unwrap();
        assert!(!member.admin);
        assert!(member.permissions.speak);
        let other = snapshot.members.iter().find(|m| m.uid != uid).unwrap();
        assert!(other.input_muted);
        assert!(!other.output_muted);
    }
    let (late_private, late_public) = key();
    let (mut late, welcome) = login(&url, &late_private, &late_public, "").await;
    let Event::Welcome { snapshot, .. } = welcome else {
        panic!("welcome missing")
    };
    let member = snapshot.members.iter().find(|m| m.uid == uid).unwrap();
    assert!(!member.input_muted && member.output_muted);
    for socket in [&mut speaker, &mut observer, &mut late] {
        socket.close(None).await.unwrap();
    }
    app.drain().await.unwrap();
    task.await.unwrap();
}

fn retired_credentials(path: &std::path::Path) -> Vec<(String, String)> {
    let db = rusqlite::Connection::open(path).unwrap();
    let mut query = db
        .prepare("SELECT key,value FROM config WHERE key LIKE 'admin_%' ORDER BY key")
        .unwrap();
    query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

async fn settings_reply(socket: &mut Socket) -> ycall_server::protocol::ServerSettings {
    socket
        .send(Message::Text(
            serde_json::to_string(&Command::ServerSettings {
                request: "read-settings".into(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let Event::ServerSettings { settings, .. } = until(socket, |event| {
        matches!(event, Event::ServerSettings { .. })
    })
    .await
    else {
        unreachable!()
    };
    assert!(matches!(
        until(
            socket,
            |e| matches!(e,Event::Result{request,..} if request=="read-settings")
        )
        .await,
        Event::Result { ok: true, .. }
    ));
    settings
}

#[tokio::test]
async fn banned_identity_pages_are_bounded_authorized_and_unban_uses_the_signed_actor() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("bans.sqlite3");
    let store = Store::open(&path).unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &store).await;
    let (private, public) = key();
    let (mut member, welcome) = login(&url, &private, &public, "").await;
    assert!(matches!(welcome, Event::Welcome { .. }));
    assert!(
        !command(
            &mut member,
            Command::Bans {
                request: "denied-list".into(),
                after: String::new()
            }
        )
        .await
        .0
    );
    let mut expected = Vec::new();
    for _ in 0..101 {
        let (_, public) = key();
        let uid = store.authenticate(public, String::new()).await.unwrap().uid;
        store
            .ban(AdminActor::Local, uid.clone(), true)
            .await
            .unwrap();
        expected.push(uid);
    }
    expected.sort();
    let mut state = admin.state.lock().await;
    let first = ban_page(&mut state.0, "").await;
    assert_eq!(first.0, expected[..100]);
    assert_eq!(first.1.as_deref(), Some(expected[99].as_str()));
    let second = ban_page(&mut state.0, first.1.as_ref().unwrap()).await;
    assert_eq!(second.0, expected[100..]);
    assert!(second.1.is_none());
    assert!(
        !command(
            &mut state.0,
            Command::Bans {
                request: "invalid-cursor".into(),
                after: "invalid".into()
            }
        )
        .await
        .0
    );
    let own = state
        .1
        .members
        .iter()
        .find(|m| m.admin)
        .unwrap()
        .uid
        .clone();
    drop(state);
    assert!(
        admin
            .command(serde_json::json!({"type":"unban","uid":expected[0]}))
            .await
    );
    assert!(!store.identity(expected[0].clone()).await.unwrap().banned);
    let db = rusqlite::Connection::open(&path).unwrap();
    let audit: String = db
        .query_row(
            "SELECT actor FROM audit WHERE action='unban' ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(audit, own);
    // UI/runtime still has the original admin snapshot; storage is the authority for each command.
    db.execute("UPDATE identities SET admin=0 WHERE uid=?1", [own])
        .unwrap();
    assert!(
        !admin
            .command(serde_json::json!({"type":"channel","id":null,"name":"must not create"}))
            .await
    );
    assert_eq!(store.channels().await.unwrap().len(), 2);
    member.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}
#[tokio::test]
async fn default_text_only_database_still_admits_into_the_legacy_text_target() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("default-text.sqlite3");
    let store = Store::open(&path).unwrap();
    drop(store);
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute("DELETE FROM config WHERE key='default_voice_channel'", [])
            .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.default_text_channel().await.unwrap().as_deref(),
        Some("lobby-text")
    );
    assert_eq!(store.default_voice_channel().await.unwrap(), None);
    assert_eq!(store.default_channel().await.unwrap(), "lobby-text");
    let channels = store.channels().await.unwrap();
    assert!(channels.iter().any(|channel| channel.id == "lobby-text"
        && channel.is_default
        && channel.is_default_text));
    let (app, url, task) = start(store).await;
    let (private, public) = key();
    let (mut member, event) = login(&url, &private, &public, "").await;
    let Event::Welcome { uid, snapshot, .. } = event else {
        panic!("legacy text default admission failed")
    };
    assert_eq!(
        snapshot
            .members
            .iter()
            .find(|member| member.uid == uid)
            .unwrap()
            .channel
            .as_deref(),
        Some("lobby-text")
    );
    member.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

async fn ban_page(socket: &mut Socket, after: &str) -> (Vec<String>, Option<String>) {
    let request = uuid::Uuid::new_v4().to_string();
    socket
        .send(Message::Text(
            serde_json::to_string(&Command::Bans {
                request: request.clone(),
                after: after.into(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let Event::Bans { uids, next, .. } = until(
        socket,
        |e| matches!(e,Event::Bans{request:r,..} if r==&request),
    )
    .await
    else {
        unreachable!()
    };
    assert!(matches!(
        until(
            socket,
            |e| matches!(e,Event::Result{request:r,..} if r==&request)
        )
        .await,
        Event::Result { ok: true, .. }
    ));
    (uids, next)
}

#[tokio::test]
async fn unified_channel_edit_is_atomic_orders_channels_and_enforces_lifetimes() {
    use serde_json::json;
    use ycall_server::protocol::ChannelLifetime;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("channel-settings.sqlite3");
    let store = Store::open(&path).unwrap();
    let marker = store.server_id().await.unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &store).await;
    let configure = |id: Option<&str>,
                     name: &str,
                     lifetime: &str,
                     after: Option<&str>,
                     password: serde_json::Value| json!({"type":"configure_channel","config":{"id":id,"name":name,"kind":"voice","lifetime":lifetime,"after":after,"password":password}});
    assert!(
        admin
            .command(configure(
                None,
                "ephemeral",
                "temporary",
                Some("lobby-voice"),
                json!({"mode":"set","value":"test-channel-pass"})
            ))
            .await
    );
    let ephemeral = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "ephemeral")
        .unwrap();
    assert!(ephemeral.password_required);
    assert_eq!(ephemeral.lifetime, ChannelLifetime::Temporary);
    assert!(
        admin
            .command(configure(
                None,
                "second",
                "permanent",
                Some("lobby-voice"),
                json!({"mode":"keep"})
            ))
            .await
    );
    let second = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "second")
        .unwrap();
    assert!(
        admin
            .command(configure(
                None,
                "retained",
                "permanent",
                None,
                json!({"mode":"keep"})
            ))
            .await
    );
    let retained = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "retained")
        .unwrap();
    assert_eq!(
        store
            .channels()
            .await
            .unwrap()
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        vec!["大厅", "retained", "语音大厅", "second", "ephemeral"]
    );
    // Invalid placement and audit failure must roll back every field, including the password.
    assert!(
        !admin
            .command(configure(
                Some(&ephemeral.id),
                "bad",
                "permanent",
                Some("missing"),
                json!({"mode":"clear"})
            ))
            .await
    );
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TRIGGER fail_channel_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;").unwrap();
    assert!(
        !admin
            .command(configure(
                Some(&ephemeral.id),
                "bad",
                "permanent",
                None,
                json!({"mode":"clear"})
            ))
            .await
    );
    db.execute_batch("DROP TRIGGER fail_channel_audit;")
        .unwrap();
    assert_eq!(
        store.channels().await.unwrap().last().unwrap().name,
        "ephemeral"
    );
    assert!(
        store
            .channels()
            .await
            .unwrap()
            .last()
            .unwrap()
            .password_required
    );
    assert!(
        !admin
            .command(configure(
                Some("lobby-voice"),
                "default",
                "temporary",
                None,
                json!({"mode":"keep"})
            ))
            .await
    );
    // A normal signed identity cannot use the new management command.
    let (private, public) = key();
    let (mut member, _) = login(&url, &private, &public, "").await;
    let command_data = serde_json::from_value(configure(
        Some(&ephemeral.id),
        "bad",
        "permanent",
        None,
        json!({"mode":"clear"}),
    ))
    .unwrap();
    assert!(
        !command(
            &mut member,
            Command::Manage {
                request: "denied-unified-edit".into(),
                command: command_data
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut member,
            Command::Join {
                request: "wrong-password".into(),
                channel: ephemeral.id.clone(),
                password: "wrong".into()
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "correct-password".into(),
                channel: ephemeral.id.clone(),
                password: "test-channel-pass".into()
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "leave-temp".into(),
                channel: "lobby-voice".into(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(!store
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|c| c.id == ephemeral.id));
    // Permanent channels survive leaving, disconnect and restart.
    assert!(
        command(
            &mut member,
            Command::Join {
                request: "join-semi".into(),
                channel: second.id.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    member.close(None).await.unwrap();
    assert!(store
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|c| c.id == second.id));
    // Empty non-permanent channels with files/attachments are retained to protect data.
    assert!(
        admin
            .command(configure(
                None,
                "with-file",
                "temporary",
                None,
                json!({"mode":"keep"})
            ))
            .await
    );
    let protected = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "with-file")
        .unwrap();
    db.execute(
        "INSERT INTO files(id,channel,name,size,ready) VALUES('retained-index',?1,'keep.bin',2,1)",
        [&protected.id],
    )
    .unwrap();
    assert!(
        admin
            .command(configure(
                Some(&retained.id),
                "renamed",
                "permanent",
                Some("lobby-voice"),
                json!({"mode":"set","value":"second-pass"})
            ))
            .await
    );
    assert!(
        admin
            .command(configure(
                Some(&retained.id),
                "renamed",
                "permanent",
                Some("lobby-voice"),
                json!({"mode":"clear"})
            ))
            .await
    );
    assert!(
        !store
            .channels()
            .await
            .unwrap()
            .iter()
            .find(|c| c.id == retained.id)
            .unwrap()
            .password_required
    );
    app.drain().await.unwrap();
    task.await.unwrap();
    drop(admin);
    drop(app);
    let (restarted, _, task) = start(store.clone()).await;
    let channels = store.channels().await.unwrap();
    assert!(channels.iter().any(|c| c.id == second.id));
    assert!(channels
        .iter()
        .any(|c| c.id == retained.id && c.name == "renamed"));
    assert!(channels.iter().any(|c| c.id == protected.id));
    assert_eq!(store.server_id().await.unwrap(), marker);
    restarted.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn channel_use_is_immutable_in_both_management_commands() {
    use serde_json::json;
    use ycall_server::protocol::ChannelKind;
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("immutable-channel.sqlite3")).unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &store).await;
    for kind in [ChannelKind::Text, ChannelKind::Voice] {
        store
            .channel(AdminActor::Local, None, "original".into(), Some(kind))
            .await
            .unwrap();
        let channel = store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.name == "original")
            .unwrap();
        let other = if kind == ChannelKind::Text {
            "voice"
        } else {
            "text"
        };
        assert!(
            !admin
                .command(json!({"type":"channel","id":channel.id,"name":"changed","kind":other}))
                .await
        );
        assert!(!admin.command(json!({"type":"configure_channel","config":{
            "id":channel.id,"name":"changed","kind":other,"lifetime":"temporary",
            "after":null,"make_default":false,"password":{"mode":"set","value":"must-not-apply"}
        }})).await);
        let unchanged = store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.id == channel.id)
            .unwrap();
        assert_eq!(unchanged.kind, kind);
        assert_eq!(unchanged.name, "original");
        assert!(!unchanged.password_required);
        assert_eq!(
            unchanged.lifetime,
            ycall_server::protocol::ChannelLifetime::Permanent
        );
        assert!(
            admin
                .command(json!({"type":"configure_channel","config":{
                    "id":channel.id,"name":"renamed","kind":kind.as_str(),"lifetime":"permanent",
                    "after":null,"make_default":false,"password":{"mode":"keep"}
                }}))
                .await
        );
    }
    // A channel can become first using only real predecessor channels.
    let voice = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .filter(|c| c.kind == ChannelKind::Voice)
        .collect::<Vec<_>>();
    for (channel, after) in [(&voice[1], &voice[0]), (&voice[0], &voice[1])] {
        assert!(
            admin
                .command(json!({"type":"configure_channel","config":{
                    "id":channel.id,"name":channel.name,"kind":"voice","lifetime":"permanent",
                    "after":after.id,"make_default":false,"password":{"mode":"keep"}
                }}))
                .await
        );
    }
    let reordered = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .filter(|c| c.kind == ChannelKind::Voice)
        .map(|c| c.id)
        .collect::<Vec<_>>();
    assert_eq!(reordered, vec![voice[1].id.clone(), voice[0].id.clone()]);
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn default_channel_controls_new_admission_is_atomic_and_survives_restart() {
    use serde_json::json;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("default.sqlite3");
    let store = Store::open(&path).unwrap();
    let marker = store.server_id().await.unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &store).await;
    let config = |id: Option<&str>,
                  kind: &str,
                  lifetime: &str,
                  make_default: bool,
                  password: serde_json::Value| json!({"type":"configure_channel","config":{"id":id,"name":"Landing","kind":kind,"lifetime":lifetime,"after":null,"make_default":make_default,"password":password}});
    assert!(
        admin
            .command(config(
                None,
                "voice",
                "permanent",
                false,
                json!({"mode":"set","value":"landing-pass"})
            ))
            .await
    );
    let landing = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "Landing")
        .unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TRIGGER deny_default_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;").unwrap();
    assert!(
        !admin
            .command(config(
                Some(&landing.id),
                "voice",
                "permanent",
                true,
                json!({"mode":"clear"})
            ))
            .await
    );
    db.execute_batch("DROP TRIGGER deny_default_audit;")
        .unwrap();
    assert_eq!(store.default_channel().await.unwrap(), "lobby-voice");
    assert!(
        store
            .channels()
            .await
            .unwrap()
            .iter()
            .find(|c| c.id == landing.id)
            .unwrap()
            .password_required
    );
    assert!(
        !admin
            .command(config(
                Some(&landing.id),
                "voice",
                "temporary",
                true,
                json!({"mode":"keep"})
            ))
            .await
    );
    assert_eq!(store.default_channel().await.unwrap(), "lobby-voice");
    assert!(
        admin
            .command(config(
                Some(&landing.id),
                "voice",
                "permanent",
                true,
                json!({"mode":"keep"})
            ))
            .await
    );
    assert_eq!(store.default_channel().await.unwrap(), landing.id);
    let channels = store.channels().await.unwrap();
    assert_eq!(channels.iter().filter(|c| c.is_default).count(), 1);
    assert!(
        channels
            .iter()
            .find(|c| c.id == landing.id)
            .unwrap()
            .is_default
    );
    let channels = store.channels().await.unwrap();
    assert!(
        channels
            .iter()
            .find(|c| c.id == landing.id)
            .unwrap()
            .is_default_voice
    );
    assert_eq!(
        store.default_text_channel().await.unwrap().as_deref(),
        Some("lobby-text")
    );
    assert!(
        !admin
            .command(json!({"type":"delete_channel","id":landing.id}))
            .await
    );
    // Already connected clients are not moved. The default password applies to new arrivals.
    let state = admin.request("session", None).await.value;
    assert_eq!(state["snapshot"]["members"][0]["channel"], "lobby-voice");
    let (private, public) = key();
    let audience = url
        .trim_end_matches("/api/ycall/ws")
        .replacen("ws://", "http://", 1);
    let (mut denied, event) =
        login_credentials(&url, &private, &public, "", &audience, "wrong").await;
    assert!(matches!(event, Event::End { .. }));
    let _ = denied.close(None).await;
    let (mut member, event) =
        login_credentials(&url, &private, &public, "", &audience, "landing-pass").await;
    let Event::Welcome { uid, snapshot, .. } = event else {
        panic!("default channel admission failed")
    };
    assert_eq!(
        snapshot
            .members
            .iter()
            .find(|m| m.uid == uid)
            .unwrap()
            .channel
            .as_deref(),
        Some(landing.id.as_str())
    );
    let denied_command = serde_json::from_value(config(
        Some("lobby-voice"),
        "voice",
        "permanent",
        true,
        json!({"mode":"keep"}),
    ))
    .unwrap();
    assert!(
        !command(
            &mut member,
            Command::Manage {
                request: "deny-default".into(),
                command: denied_command
            }
        )
        .await
        .0
    );
    assert_eq!(store.default_channel().await.unwrap(), landing.id);
    // Legacy channel edits do not reset the selected default; clearing its password is atomic.
    assert!(
        admin
            .command(json!({"type":"channel","id":landing.id,"name":"Landing renamed"}))
            .await
    );
    assert_eq!(store.default_channel().await.unwrap(), landing.id);
    assert!(
        admin
            .command(config(
                Some(&landing.id),
                "voice",
                "permanent",
                false,
                json!({"mode":"clear"})
            ))
            .await
    );
    member.close(None).await.unwrap();
    {
        let mut state = admin.state.lock().await;
        assert!(
            command(
                &mut state.0,
                Command::Join {
                    request: "leave-former-default".into(),
                    channel: landing.id.clone(),
                    password: String::new()
                }
            )
            .await
            .0
        );
    }
    assert!(
        admin
            .command(json!({"type":"delete_channel","id":"lobby-voice"}))
            .await
    );
    app.drain().await.unwrap();
    task.await.unwrap();
    drop(admin);
    drop(app);
    drop(store);
    drop(db);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.server_id().await.unwrap(), marker);
    assert_eq!(reopened.default_channel().await.unwrap(), landing.id);
    assert!(!reopened
        .channels()
        .await
        .unwrap()
        .iter()
        .any(|c| c.id == "lobby-voice"));
    let (app, url, task) = start(reopened).await;
    let (mut member, event) = login(&url, &private, &public, "").await;
    let Event::Welcome { uid, snapshot, .. } = event else {
        panic!("restarted default channel admission failed")
    };
    assert_eq!(
        snapshot
            .members
            .iter()
            .find(|m| m.uid == uid)
            .unwrap()
            .channel
            .as_deref(),
        Some(landing.id.as_str())
    );
    member.close(None).await.unwrap();
    app.drain().await.unwrap();
    task.await.unwrap();
}

// Real signed WebSocket commands, not only Store helpers: capabilities are refreshed on
// the existing connection and every forged channel/target is checked by the Server.
#[tokio::test]
async fn channel_kick_is_scoped_preserves_connection_and_checks_default_password_and_admin() {
    use serde_json::json;
    use ycall_server::permissions::{Capability::*, GroupInput, GroupKind};
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("channel-kick.db")).unwrap();
    let (ak, ap) = key();
    let admin_uid = store.init_admin(ap.clone()).await.unwrap();
    let (mk, mp) = key();
    let moderator = store
        .authenticate(mp.clone(), String::new())
        .await
        .unwrap()
        .uid;
    for name in ["A", "B"] {
        store
            .channel(AdminActor::Local, None, name.into(), None)
            .await
            .unwrap();
    }
    let rooms = store.channels().await.unwrap();
    let a = rooms.iter().find(|c| c.name == "A").unwrap().id.clone();
    let b = rooms.iter().find(|c| c.name == "B").unwrap().id.clone();
    store
        .save_group(
            AdminActor::Local,
            GroupInput {
                id: None,
                kind: GroupKind::Channel,
                name: "踢出 A".into(),
                capabilities: vec![ViewChannel, RemoveMember],
                assignable: vec![],
            },
        )
        .await
        .unwrap();
    let group = store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|g| g.name == "踢出 A")
        .unwrap()
        .id;
    store
        .assign_channel_group(AdminActor::Local, moderator.clone(), a.clone(), Some(group))
        .await
        .unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (mut admin, _) = login(&url, &ak, &ap, "").await;
    let (mut actor, _) = login(&url, &mk, &mp, "").await;
    let (uk, up) = key();
    let (mut target, welcome) = login(&url, &uk, &up, "").await;
    let Event::Welcome { uid, .. } = welcome else {
        panic!("welcome")
    };
    async fn manage(socket: &mut Socket, value: serde_json::Value) -> bool {
        command(
            socket,
            Command::Manage {
                request: uuid::Uuid::new_v4().to_string(),
                command: serde_json::from_value(value).unwrap(),
            },
        )
        .await
        .0
    }
    assert!(
        command(
            &mut target,
            Command::Join {
                request: "b".into(),
                channel: b.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        !manage(
            &mut actor,
            json!({"type":"remove_member","uid":uid,"channel":a})
        )
        .await,
        "stale source rejected"
    );
    assert!(
        !manage(
            &mut actor,
            json!({"type":"remove_member","uid":uid,"channel":b})
        )
        .await,
        "A grant cannot kick B"
    );
    assert!(
        command(
            &mut target,
            Command::Join {
                request: "a".into(),
                channel: a.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        manage(
            &mut actor,
            json!({"type":"remove_member","uid":uid,"channel":a})
        )
        .await
    );
    let Event::Snapshot { snapshot } = until(&mut target, |e| matches!(e, Event::Snapshot { snapshot } if snapshot.members.iter().any(|m| m.uid == uid && m.channel.as_deref() == Some("lobby-voice")))).await else { unreachable!() };
    assert!(snapshot
        .members
        .iter()
        .any(|m| m.uid == uid && m.channel.as_deref() == Some("lobby-voice")));
    assert!(
        command(
            &mut target,
            Command::Ping {
                request: "still-connected".into()
            }
        )
        .await
        .0
    );
    assert!(
        manage(
            &mut admin,
            json!({"type":"channel_password","id":"lobby-voice","password":"default-pass"})
        )
        .await
    );
    assert!(
        command(
            &mut target,
            Command::Join {
                request: "a-again".into(),
                channel: a.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        !manage(
            &mut actor,
            json!({"type":"remove_member","uid":uid,"channel":a})
        )
        .await
    );
    assert!(
        manage(
            &mut actor,
            json!({"type":"remove_member","uid":uid,"channel":a,"password":"default-pass"})
        )
        .await
    );
    assert!(
        command(
            &mut admin,
            Command::Join {
                request: "admin-a".into(),
                channel: a.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        !manage(
            &mut actor,
            json!({"type":"remove_member","uid":admin_uid,"channel":a,"password":"default-pass"})
        )
        .await
    );
    assert!(!manage(&mut actor, json!({"type":"kick","uid":uid,"ban":false})).await);
    assert!(
        manage(
            &mut admin,
            json!({"type":"rename_group","id":"server-administrators","name":"本服管理"})
        )
        .await
    );
    assert!(store.access(admin_uid).await.unwrap().admin);
    for socket in [&mut admin, &mut actor, &mut target] {
        socket.close(None).await.unwrap();
    }
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn groups_scope_live_revocation_and_protected_admin_survive_hostile_commands() {
    use serde_json::json;
    use ycall_server::permissions::{Capability::*, GroupInput, GroupKind};
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("groups.sqlite3")).unwrap();
    legacy_group_defaults(&store).await;
    let (ak, ap) = key();
    let admin_uid = store.init_admin(ap.clone()).await.unwrap();
    let (uk, up) = key();
    let uid = identity::key(&up).unwrap().0;
    store.authenticate(up.clone(), String::new()).await.unwrap();
    store
        .set_group_rights(
            AdminActor::Local,
            uid.clone(),
            Permissions {
                speak: false,
                text: false,
                attach_files: false,
                upload: false,
                download: false,
                delete_files: false,
            },
        )
        .await
        .unwrap();
    store
        .channel(AdminActor::Local, None, "A".into(), None)
        .await
        .unwrap();
    store
        .channel(AdminActor::Local, None, "B".into(), None)
        .await
        .unwrap();
    let rooms = store.channels().await.unwrap();
    let a = rooms.iter().find(|c| c.name == "A").unwrap().id.clone();
    let b = rooms.iter().find(|c| c.name == "B").unwrap().id.clone();
    store
        .save_group(
            AdminActor::Local,
            GroupInput {
                id: None,
                kind: GroupKind::Channel,
                name: "A editor".into(),
                capabilities: vec![
                    ViewChannel,
                    Subscribe,
                    ReadMessages,
                    JoinVoice,
                    Speak,
                    Text,
                    Upload,
                    EditName,
                    SetPriority,
                    RemoveMember,
                ],
                assignable: vec![],
            },
        )
        .await
        .unwrap();
    let group = store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|g| g.name == "A editor")
        .unwrap()
        .id;
    store
        .assign_channel_group(
            AdminActor::Local,
            uid.clone(),
            a.clone(),
            Some(group.clone()),
        )
        .await
        .unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (mut admin, _) = login(&url, &ak, &ap, "").await;
    let (mut user, _) = login(&url, &uk, &up, "").await;
    async fn manage(ws: &mut Socket, value: serde_json::Value) -> (bool, String) {
        command(
            ws,
            Command::Manage {
                request: "groups".into(),
                command: serde_json::from_value(value).unwrap(),
            },
        )
        .await
    }
    assert!(
        command(
            &mut user,
            Command::Join {
                request: "join".into(),
                channel: a.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut admin,
            Command::Join {
                request: "admin-join".into(),
                channel: a.clone(),
                password: String::new()
            }
        )
        .await
        .0
    );
    let Event::Snapshot{snapshot}=until(&mut user,|e|matches!(e,Event::Snapshot{snapshot} if snapshot.members.iter().any(|m|m.uid==admin_uid && m.channel.as_deref()==Some(a.as_str())))).await else{unreachable!()};
    assert_eq!(snapshot.members.len(), 2);
    assert!(
        manage(
            &mut user,
            json!({"type":"channel","id":a,"name":"A renamed"})
        )
        .await
        .0
    );
    assert!(
        !manage(&mut user, json!({"type":"channel","id":b,"name":"stolen"}))
            .await
            .0
    );
    for attack in [
        serde_json::json!({"type":"rename_group","id":group,"name":"不能改组定义"}),
        json!({"type":"administrator","uid":uid,"enabled":true}),
        json!({"type":"server_groups","uid":uid,"groups":["server-administrators"]}),
        json!({"type":"kick","uid":admin_uid,"ban":false}),
        json!({"type":"kick","uid":admin_uid,"ban":true}),
        json!({"type":"remove_member","uid":admin_uid,"channel":a}),
        json!({"type":"priority","uid":admin_uid,"channel":"lobby-voice","enabled":false}),
    ] {
        assert!(!manage(&mut user, attack).await.0);
    }
    // Receive-only and member subscription are independent. Removing Subscribe from
    // A's explicit group filters snapshots without disconnecting a valid A member.
    let mut caps = vec![
        ViewChannel,
        ReadMessages,
        JoinVoice,
        Speak,
        Text,
        Upload,
        EditName,
        SetPriority,
        RemoveMember,
    ];
    assert!(manage(&mut admin,json!({"type":"save_group","config":{"id":group,"kind":"channel","name":"A editor","capabilities":caps,"assignable":[]}})).await.0);
    let Event::Snapshot{snapshot}=until(&mut user,|e|matches!(e,Event::Snapshot{snapshot} if snapshot.access.as_ref().is_some_and(|s|s.channels.iter().any(|c|c.channel==a && !c.capabilities.contains(&Subscribe))))).await else{unreachable!()};
    assert!(!snapshot
        .members
        .iter()
        .any(|m| m.uid == admin_uid && m.channel.as_deref() == Some(a.as_str())));
    assert!(
        command(
            &mut user,
            Command::Controls {
                request: "on".into(),
                send: true,
                receive: true
            }
        )
        .await
        .0
    );
    caps.retain(|c| *c != Speak && *c != Upload && *c != EditName && *c != ReadMessages);
    assert!(manage(&mut admin,json!({"type":"save_group","config":{"id":group,"kind":"channel","name":"A editor","capabilities":caps,"assignable":[]}})).await.0);
    let Event::Snapshot{snapshot}=until(&mut user,|e|matches!(e,Event::Snapshot{snapshot} if snapshot.members.iter().any(|m|m.uid==uid && !m.permissions.speak))).await else{unreachable!()};
    assert!(
        snapshot
            .members
            .iter()
            .find(|m| m.uid == uid)
            .unwrap()
            .input_muted
    );
    assert!(
        !command(
            &mut user,
            Command::Controls {
                request: "stale".into(),
                send: true,
                receive: true
            }
        )
        .await
        .0
    );
    assert!(
        !manage(
            &mut user,
            json!({"type":"channel","id":a,"name":"stale page"})
        )
        .await
        .0
    );
    assert!(
        command(
            &mut admin,
            Command::Text {
                scope: ycall_server::protocol::TextScope::Channel,
                request: "hidden-message".into(),
                text: "not readable".into(),
                channel: None,
            }
        )
        .await
        .0
    );
    user.send(Message::Text(
        serde_json::to_string(&Command::Ping {
            request: "barrier".into(),
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    loop {
        match event(&mut user).await {
            Event::Text { .. } => panic!("read revocation leaked a new message"),
            Event::Result { request, .. } if request == "barrier" => break,
            _ => {}
        }
    }

    assert!(
        manage(
            &mut admin,
            json!({"type":"channel","id":b,"name":"admin can edit B"})
        )
        .await
        .0
    );
    assert!(
        !manage(
            &mut admin,
            json!({"type":"administrator","uid":admin_uid,"enabled":false})
        )
        .await
        .0
    );
    let _ = user.close(None).await;
    let _ = admin.close(None).await;
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn occupied_channel_deletion_returns_members_to_default_with_reason_and_preserves_boundaries()
{
    use ycall_server::{
        permissions::{Capability::*, GroupInput, GroupKind},
        protocol::ManagementCommand,
    };
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("occupied-delete.db")).unwrap();
    let (ak, ap) = key();
    store.init_admin(ap.clone()).await.unwrap();
    let (mk, mp) = key();
    let uid = store
        .authenticate(mp.clone(), String::new())
        .await
        .unwrap()
        .uid;
    for name in ["A", "B"] {
        store
            .channel(AdminActor::Local, None, name.into(), None)
            .await
            .unwrap();
    }
    let channels = store.channels().await.unwrap();
    let a = channels.iter().find(|c| c.name == "A").unwrap().id.clone();
    let b = channels.iter().find(|c| c.name == "B").unwrap().id.clone();
    store
        .save_group(
            AdminActor::Local,
            GroupInput {
                id: None,
                kind: GroupKind::Channel,
                name: "delete A".into(),
                capabilities: vec![ViewChannel, DeleteChannel],
                assignable: vec![],
            },
        )
        .await
        .unwrap();
    let group = store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|g| g.name == "delete A")
        .unwrap()
        .id;
    store
        .assign_channel_group(AdminActor::Local, uid, a.clone(), Some(group))
        .await
        .unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (mut admin, _) = login(&url, &ak, &ap, "").await;
    let (mut member, _) = login(&url, &mk, &mp, "").await;
    for socket in [&mut admin, &mut member] {
        assert!(
            command(
                socket,
                Command::Join {
                    request: "join".into(),
                    channel: a.clone(),
                    password: String::new()
                }
            )
            .await
            .0
        );
    }
    for id in [b.clone(), a.clone(), "lobby-voice".into()] {
        assert!(
            !command(
                &mut member,
                Command::Manage {
                    request: uuid::Uuid::new_v4().to_string(),
                    command: ManagementCommand::DeleteChannel { id }
                }
            )
            .await
            .0
        );
    }
    assert!(store.channels().await.unwrap().iter().any(|c| c.id == a));
    assert!(
        command(
            &mut admin,
            Command::Manage {
                request: "delete occupied".into(),
                command: ManagementCommand::DeleteChannel { id: a.clone() },
            }
        )
        .await
        .0
    );
    assert!(matches!(until(&mut member, |e| matches!(e, Event::Snapshot { snapshot } if snapshot.members.iter().all(|m| m.channel.as_deref() == Some("lobby-voice")))).await, Event::Snapshot { .. }));
    assert!(matches!(until(&mut member, |e| matches!(e, Event::Notice { message } if message == "所在频道已删除，已返回默认频道")).await, Event::Notice { .. }));
    for socket in [&mut admin, &mut member] {
        assert!(
            command(
                socket,
                Command::Ping {
                    request: "still connected".into()
                }
            )
            .await
            .0
        );
    }
    assert!(store.channels().await.unwrap().iter().any(|c| c.id == b));
    assert!(!store.channels().await.unwrap().iter().any(|c| c.id == a));
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn server_picture_save_is_authorized_persistent_and_pushed_to_connected_clients() {
    use ycall_server::protocol::ManagementCommand;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("picture.db");
    let store = Store::open(&path).unwrap();
    let (ak, ap) = key();
    store.init_admin(ap.clone()).await.unwrap();
    let (app, url, task) = start(store.clone()).await;
    let (mut admin, _) = login(&url, &ak, &ap, "").await;
    let (uk, up) = key();
    let (mut user, _) = login(&url, &uk, &up, "").await;
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8, 8)
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    let icon = format!(
        "data:image/png;base64,{}",
        STANDARD.encode(png.into_inner())
    );
    let mut config = store.server_config().await.unwrap();
    config.icon = Some(icon.clone());
    let limits = store.file_limits().await.unwrap();
    let update = |config| Command::Manage {
        request: uuid::Uuid::new_v4().to_string(),
        command: ManagementCommand::ServerSettings {
            config,
            limits: limits.clone(),
            password: None,
        },
    };
    assert!(!command(&mut user, update(config.clone())).await.0);
    assert!(store.server_config().await.unwrap().icon.is_none());
    assert!(command(&mut admin, update(config.clone())).await.0);
    let event=until(&mut user,|e|matches!(e,Event::Snapshot{snapshot} if snapshot.server.as_ref().and_then(|s|s.icon.as_ref())==Some(&icon))).await;
    assert!(matches!(event, Event::Snapshot { .. }));
    config.icon = Some("data:image/svg+xml;base64,PHN2Zz4=".into());
    assert!(!command(&mut admin, update(config)).await.0);
    assert_eq!(
        store.server_config().await.unwrap().icon,
        Some(icon.clone())
    );
    app.drain().await.unwrap();
    task.await.unwrap();
    drop(app);
    drop(store);
    assert_eq!(
        Store::open(&path)
            .unwrap()
            .server_config()
            .await
            .unwrap()
            .icon,
        Some(icon)
    );
}

#[tokio::test]
async fn committed_permissions_notify_only_the_affected_member_without_reconnect() {
    use ycall_server::permissions::{Capability::*, GroupInput, GroupKind};
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("activity.db")).unwrap();
    let (ak, ap) = key();
    store.init_admin(ap.clone()).await.unwrap();
    let (uk, up) = key();
    let uid = store
        .authenticate(up.clone(), String::new())
        .await
        .unwrap()
        .uid;
    store
        .save_group(
            AdminActor::Local,
            GroupInput {
                id: None,
                kind: GroupKind::Server,
                name: "speakers".into(),
                capabilities: vec![ViewChannel, JoinVoice, Speak, Text, ReadMessages, Upload],
                assignable: vec![],
            },
        )
        .await
        .unwrap();
    let group = store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|g| g.name == "speakers")
        .unwrap()
        .id;
    let (app, url, task) = start(store.clone()).await;
    let (mut admin, _) = login(&url, &ak, &ap, "").await;
    let (mut user, _) = login(&url, &uk, &up, "").await;
    let (okey, op) = key();
    let (mut observer, _) = login(&url, &okey, &op, "").await;
    for (groups, expected, speak) in [
        (vec![group.clone()], "已赋予服务器组", true),
        (vec![], "已收回服务器组", false),
    ] {
        assert!(
            command(
                &mut admin,
                Command::Manage {
                    request: uuid::Uuid::new_v4().to_string(),
                    command: ycall_server::protocol::ManagementCommand::ServerGroups {
                        uid: uid.clone(),
                        groups,
                    }
                }
            )
            .await
            .0
        );
        assert!(
            matches!(until(&mut user, |e| matches!(e, Event::Notice { .. })).await,
            Event::Notice { message } if message.starts_with(expected))
        );
        assert!(
            matches!(until(&mut user, |e| matches!(e, Event::Snapshot { .. })).await,
            Event::Snapshot { snapshot } if snapshot.members.iter().find(|m| m.uid == uid).unwrap().permissions.upload == speak)
        );
        assert!(
            command(
                &mut user,
                Command::Ping {
                    request: "still here".into()
                }
            )
            .await
            .0
        );
    }
    observer
        .send(Message::Text(
            serde_json::to_string(&Command::Ping {
                request: "barrier".into(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    loop {
        match event(&mut observer).await {
            Event::Notice { .. } => panic!("private permission activity leaked to another member"),
            Event::Result { request, .. } if request == "barrier" => break,
            _ => {}
        }
    }
    let _ = admin.close(None).await;
    let _ = user.close(None).await;
    let _ = observer.close(None).await;
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn server_text_requires_server_group_and_reaches_all_rooms_while_channel_text_stays_local() {
    use ycall_server::{
        permissions::{Capability::*, GroupInput, GroupKind},
        protocol::{ManagementCommand, TextScope},
    };
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("text-scopes.db")).unwrap();
    let (ak, ap) = key();
    store.init_admin(ap.clone()).await.unwrap();
    let (ck, cp) = key();
    let channel_uid = store
        .authenticate(cp.clone(), String::new())
        .await
        .unwrap()
        .uid;
    let (bk, bp) = key();
    let broadcast_uid = store
        .authenticate(bp.clone(), String::new())
        .await
        .unwrap()
        .uid;
    let (ok, op) = key();
    let observer_uid = store
        .authenticate(op.clone(), String::new())
        .await
        .unwrap()
        .uid;
    store
        .channel(AdminActor::Local, None, "A".into(), None)
        .await
        .unwrap();
    let a = store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "A")
        .unwrap()
        .id;
    for (kind, name, caps) in [
        (
            GroupKind::Channel,
            "channel admin",
            vec![ViewChannel, JoinVoice, Speak, Text, EditName],
        ),
        (
            GroupKind::Server,
            "broadcast",
            vec![ViewChannel, JoinVoice, ServerText],
        ),
        (
            GroupKind::Server,
            "receive only",
            vec![ViewChannel, JoinVoice],
        ),
    ] {
        store
            .save_group(
                AdminActor::Local,
                GroupInput {
                    id: None,
                    kind,
                    name: name.into(),
                    capabilities: caps,
                    assignable: vec![],
                },
            )
            .await
            .unwrap();
    }
    assert!(store
        .save_group(
            AdminActor::Local,
            GroupInput {
                id: None,
                kind: GroupKind::Channel,
                name: "forbidden broadcast".into(),
                capabilities: vec![ViewChannel, ServerText],
                assignable: vec![]
            }
        )
        .await
        .is_err());
    let config = store.permission_config(AdminActor::Local).await.unwrap();
    let group = |name: &str| {
        config
            .groups
            .iter()
            .find(|g| g.name == name)
            .unwrap()
            .id
            .clone()
    };
    store
        .assign_channel_group(
            AdminActor::Local,
            channel_uid.clone(),
            a.clone(),
            Some(group("channel admin")),
        )
        .await
        .unwrap();
    store
        .assign_server_groups(
            AdminActor::Local,
            broadcast_uid.clone(),
            vec![group("broadcast")],
        )
        .await
        .unwrap();
    store
        .assign_server_groups(
            AdminActor::Local,
            observer_uid.clone(),
            vec![group("receive only")],
        )
        .await
        .unwrap();
    assert!(!store
        .access(observer_uid)
        .await
        .unwrap()
        .can(ReadMessages, Some("lobby-voice")));
    let (app, url, task) = start(store.clone()).await;
    let (mut admin, _) = login(&url, &ak, &ap, "").await;
    let (mut channel_user, _) = login(&url, &ck, &cp, "").await;
    let (mut broadcaster, _) = login(&url, &bk, &bp, "").await;
    let (mut observer, _) = login(&url, &ok, &op, "").await;
    assert!(
        command(
            &mut channel_user,
            Command::Join {
                request: "join A".into(),
                channel: a,
                password: String::new()
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut channel_user,
            Command::Text {
                request: "channel cannot broadcast".into(),
                text: "forbidden".into(),
                scope: TextScope::Server,
                channel: None,
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut channel_user,
            Command::Text {
                request: "local".into(),
                text: "only A".into(),
                scope: TextScope::Channel,
                channel: None,
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut broadcaster,
            Command::Text {
                request: "server permission is not channel permission".into(),
                text: "denied channel".into(),
                scope: TextScope::Channel,
                channel: None,
            }
        )
        .await
        .0
    );
    observer
        .send(Message::Text(
            serde_json::to_string(&Command::Ping {
                request: "local barrier".into(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    loop {
        match event(&mut observer).await {
            Event::Text { .. } | Event::ServerText { .. } => {
                panic!("channel text or rejected broadcast leaked")
            }
            Event::Result { request, .. } if request == "local barrier" => break,
            _ => {}
        }
    }
    assert!(
        command(
            &mut broadcaster,
            Command::Text {
                request: "broadcast".into(),
                text: "all online members".into(),
                scope: TextScope::Server,
                channel: None,
            }
        )
        .await
        .0
    );
    for socket in [&mut channel_user, &mut observer, &mut admin] {
        assert!(
            matches!(until(socket, |e| matches!(e, Event::ServerText { .. })).await, Event::ServerText { text, .. } if text == "all online members")
        );
    }
    assert!(
        command(
            &mut admin,
            Command::Manage {
                request: "revoke broadcast".into(),
                command: ManagementCommand::ServerGroups {
                    uid: broadcast_uid,
                    groups: vec![],
                }
            }
        )
        .await
        .0
    );
    assert!(
        !command(
            &mut broadcaster,
            Command::Text {
                request: "revoked on same socket".into(),
                text: "revoked".into(),
                scope: TextScope::Server,
                channel: None,
            }
        )
        .await
        .0
    );
    for socket in [
        &mut admin,
        &mut channel_user,
        &mut broadcaster,
        &mut observer,
    ] {
        let _ = socket.close(None).await;
    }
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn reconnect_takeover_inherits_channel_slot_runtime_and_notifies_once() {
    use serde_json::json;
    use std::time::Instant;
    use ycall_server::protocol::Snapshot;

    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("reconnect-takeover.sqlite3")).unwrap();
    let buffer = logs();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &app.store).await;

    let (member_key, member_public) = key();
    // The takeover target is an administrator so it has UsePriority; this lets
    // the test observe that priority=true is inherited by the replacement.
    let target_uid = app
        .store
        .recover_identity(member_public.clone())
        .await
        .unwrap();
    let (mut old, old_welcome) = login(&url, &member_key, &member_public, "").await;
    let Event::Welcome {
        uid: member_uid,
        snapshot: old_snapshot,
        ..
    } = old_welcome
    else {
        panic!("member login must Welcome")
    };
    assert_eq!(member_uid, target_uid);
    let old_member = old_snapshot
        .members
        .iter()
        .find(|member| member.uid == member_uid)
        .expect("member in own welcome")
        .clone();

    assert!(
        admin
            .command(json!({"type":"channel","id":null,"name":"接管频道","kind":"voice"}))
            .await
    );
    let channel = app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|channel| channel.name == "接管频道")
        .expect("created takeover channel");
    assert!(
        command(
            &mut old,
            Command::Join {
                request: "takeover-join".into(),
                channel: channel.id.clone(),
                password: String::new(),
            }
        )
        .await
        .0
    );
    assert!(
        command(
            &mut old,
            Command::Controls {
                request: "takeover-controls".into(),
                send: true,
                receive: true,
            }
        )
        .await
        .0
    );
    assert!(
        admin
            .command(json!({
                "type": "priority",
                "uid": member_uid,
                "channel": channel.id,
                "enabled": true
            }))
            .await
    );

    let (bob_key, bob_public) = key();
    let (mut bob, bob_welcome) = login(&url, &bob_key, &bob_public, "").await;
    assert!(matches!(bob_welcome, Event::Welcome { .. }));
    assert!(
        command(
            &mut bob,
            Command::Join {
                request: "bob-join".into(),
                channel: channel.id.clone(),
                password: String::new(),
            }
        )
        .await
        .0
    );
    let baseline: Snapshot =
        serde_json::from_value(admin.request("session", None).await.value["snapshot"].clone())
            .expect("admin baseline snapshot");
    let baseline_order: Vec<String> = baseline
        .members
        .iter()
        .map(|member| member.uid.clone())
        .collect();
    let baseline_member = baseline
        .members
        .iter()
        .find(|member| member.uid == member_uid)
        .expect("member in baseline")
        .clone();
    assert_eq!(
        baseline_member.channel.as_deref(),
        Some(channel.id.as_str())
    );
    assert_eq!(baseline_member.slot, old_member.slot);
    assert_eq!(baseline_member.nickname, old_member.nickname);
    assert!(baseline_member.priority);
    assert!(
        !baseline_member.input_muted,
        "Controls send must be observable"
    );
    assert!(!baseline_member.output_muted);

    // Drain bob's pre-takeover snapshots so the takeover window is counted alone.
    let drain_deadline = Instant::now() + Duration::from_millis(400);
    loop {
        let remaining = drain_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if tokio::time::timeout(remaining, event(&mut bob))
            .await
            .is_err()
        {
            break;
        }
    }

    let (mut new_member, welcome) =
        login_takeover(&url, &member_key, &member_public, "", "改名尝试", "").await;
    let Event::Welcome {
        snapshot: new_snapshot,
        uid: new_uid,
        ..
    } = welcome
    else {
        panic!("reconnect takeover must Welcome")
    };
    assert_eq!(new_uid, member_uid);
    let inherited = new_snapshot
        .members
        .iter()
        .find(|member| member.uid == member_uid)
        .expect("member in takeover welcome")
        .clone();
    assert_eq!(inherited.slot, baseline_member.slot, "slot is inherited");
    assert_eq!(
        inherited.channel.as_deref(),
        Some(channel.id.as_str()),
        "old channel is inherited"
    );
    assert_eq!(
        inherited.nickname, baseline_member.nickname,
        "old nickname is inherited, not replaced by the Auth nickname"
    );
    assert_eq!(inherited.priority, baseline_member.priority);
    assert_eq!(inherited.input_muted, baseline_member.input_muted);
    assert_eq!(inherited.output_muted, baseline_member.output_muted);
    assert_eq!(inherited.permissions, baseline_member.permissions);
    assert_eq!(
        new_snapshot
            .members
            .iter()
            .map(|member| member.uid.clone())
            .collect::<Vec<_>>(),
        baseline_order,
        "takeover snapshot order is stable (slot sorted)"
    );
    assert_eq!(
        new_snapshot
            .members
            .iter()
            .filter(|member| member.uid == member_uid)
            .count(),
        1
    );

    let old_end = until(&mut old, |event| matches!(event, Event::End { .. })).await;
    let Event::End { message } = old_end else {
        unreachable!()
    };
    assert!(
        message.contains("重新登录") || message.contains("另一连接"),
        "old session end message: {message}"
    );
    let _ = old.close(None).await;

    let mut bob_kinds = Vec::new();
    let mut notices = Vec::new();
    let mut takeover_members = None;
    let deadline = Instant::now() + Duration::from_millis(700);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, event(&mut bob)).await {
            Ok(Event::Snapshot { snapshot }) => {
                bob_kinds.push("snapshot");
                takeover_members = Some(snapshot.members);
            }
            Ok(Event::Notice { message }) => {
                bob_kinds.push("notice");
                notices.push(message);
            }
            Ok(Event::End { message }) => panic!("observer ended during takeover: {message}"),
            Ok(_) => bob_kinds.push("other"),
            Err(_) => break,
        }
    }
    assert_eq!(
        bob_kinds,
        vec!["snapshot", "notice"],
        "other members see exactly one snapshot then one reconnect notice (no leave/join)"
    );
    assert_eq!(notices, vec!["同名用户 重新连接".to_owned()]);
    let takeover_members = takeover_members.expect("takeover snapshot for observer");
    assert_eq!(
        takeover_members
            .iter()
            .map(|member| member.uid.clone())
            .collect::<Vec<_>>(),
        baseline_order
    );
    let observed_member = takeover_members
        .iter()
        .find(|member| member.uid == member_uid)
        .expect("member in observer snapshot");
    assert_eq!(observed_member.slot, baseline_member.slot);
    assert_eq!(
        observed_member.channel.as_deref(),
        Some(channel.id.as_str())
    );

    // Old cleanup runs after the replacement is in the map: it must see
    // Arc::ptr_eq false and leave the new session and snapshot alone.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        command(
            &mut new_member,
            Command::Ping {
                request: "after-old-cleanup".into(),
            }
        )
        .await
        .0,
        "old cleanup must not remove the replacement"
    );
    let log_text = buffer.text();
    assert!(
        log_text.contains("session_replaced old_conn="),
        "missing session_replaced log"
    );
    assert!(
        log_text.contains("reconnect=true inherited=true"),
        "missing new session_open reconnect/inherited log"
    );
    assert!(
        log_text.contains("cause=replaced"),
        "missing old control_close cause=replaced log"
    );
    assert!(
        log_text.contains("detail=by_conn="),
        "missing old control_close replaced detail"
    );

    // A normal duplicate login (no reconnect flag) is still rejected and does
    // not disturb the replacement.
    let (mut duplicate, rejected) = login(&url, &member_key, &member_public, "").await;
    assert!(matches!(rejected, Event::End { .. }));
    let _ = duplicate.close(None).await;
    assert!(
        command(
            &mut new_member,
            Command::Ping {
                request: "after-duplicate".into(),
            }
        )
        .await
        .0
    );

    let _ = new_member.close(None).await;
    let _ = bob.close(None).await;
    drop(admin);
    app.drain().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn failed_reconnect_admission_keeps_the_old_session_untouched() {
    use ycall_server::protocol::Snapshot;

    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("reconnect-rejected.sqlite3")).unwrap();
    let (app, url, task) = start(store.clone()).await;
    let admin = Admin::new(&url, &app.store).await;
    let (member_key, member_public) = key();
    let (mut old, welcome) = login(&url, &member_key, &member_public, "").await;
    let Event::Welcome { uid, .. } = welcome else {
        panic!("member login must Welcome")
    };

    // Ban directly in the store so the old socket is NOT kicked by management.
    // This exercises admit's own banned check: it must reject before eviction.
    store
        .ban(AdminActor::Local, uid.clone(), true)
        .await
        .unwrap();
    let (mut rejected, outcome) =
        login_takeover(&url, &member_key, &member_public, "", "改名尝试", "").await;
    let Event::End { message } = outcome else {
        panic!("banned reconnect must be rejected")
    };
    assert!(message.contains("封禁"), "unexpected rejection: {message}");
    let _ = rejected.close(None).await;

    assert!(
        command(
            &mut old,
            Command::Ping {
                request: "old-still-here".into(),
            }
        )
        .await
        .0,
        "a rejected reconnect must leave the old session untouched"
    );
    let snapshot: Snapshot =
        serde_json::from_value(admin.request("session", None).await.value["snapshot"].clone())
            .expect("admin snapshot after rejected reconnect");
    assert_eq!(
        snapshot
            .members
            .iter()
            .filter(|member| member.uid == uid)
            .count(),
        1,
        "old member must remain exactly once"
    );

    store
        .ban(AdminActor::Local, uid.clone(), false)
        .await
        .unwrap();
    let _ = old.close(None).await;
    drop(admin);
    app.drain().await.unwrap();
    task.await.unwrap();
}
