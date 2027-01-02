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
    protocol::Event,
    server::{router, App},
    store::Store,
};
type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
struct Fixture {
    _dir: tempfile::TempDir,
    app: Arc<App>,
    socket: Socket,
    token: String,
    uid: String,
    url: String,
    administrator: tokio::sync::Mutex<Socket>,
    task: tokio::task::JoinHandle<()>,
}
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
async fn event(socket: &mut Socket) -> Event {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Message::Text(raw) = socket.next().await.unwrap().unwrap() {
                return serde_json::from_str(&raw).unwrap();
            }
        }
    })
    .await
    .unwrap()
}
async fn login(url: &str) -> (Socket, String, String) {
    login_key(url, &SigningKey::random(&mut rand::rngs::OsRng)).await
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
    let Event::Challenge { server, nonce, .. } = event(&mut socket).await else {
        panic!("challenge")
    };
    let audience = url.trim_end_matches("/api/ycall/ws");
    let signature: Signature = key.sign(identity::challenge(&server, &nonce, audience).as_bytes());
    socket.send(Message::Text(json!({"type":"auth","version":1,"audience":audience,"public_key":public,"signature":STANDARD.encode(signature.to_bytes()),"nickname":"file-test","password":""}).to_string().into())).await.unwrap();
    let Event::Welcome { session, uid, .. } = event(&mut socket).await else {
        panic!("welcome")
    };
    (socket, session, uid)
}
impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite3");
        let store = Store::open(&path).unwrap();
        // This fixture tests explicit five-bit revocation without additive guest
        // grants. The guest integration test below switches defaults explicitly.
        store
            .save_group_defaults(
                ycall_server::store::AdminActor::Local,
                ycall_server::permissions::GroupDefaults {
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
        let (administrator, _, _) = login_key(&url, &admin_key).await;
        let (socket, token, uid) = login(&url).await;
        Self {
            _dir: dir,
            app,
            socket,
            token,
            uid,
            url,
            administrator: tokio::sync::Mutex::new(administrator),
            task,
        }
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
    async fn admin(&self, command: Value) -> Response {
        let mut socket = self.administrator.lock().await;
        let request = uuid::Uuid::new_v4().to_string();
        socket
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
            } = event(&mut socket).await
            {
                if r == request {
                    return Response::builder()
                        .status(if ok {
                            StatusCode::OK
                        } else {
                            StatusCode::BAD_REQUEST
                        })
                        .body(Body::from(json!({"message":message}).to_string()))
                        .unwrap();
                }
            }
        }
    }
    async fn group_rights(&self, uid: &str, rights: Value) -> Response {
        let config = self
            .app
            .store
            .permission_config(ycall_server::store::AdminActor::Local)
            .await
            .unwrap();
        let id = config
            .groups
            .iter()
            .find(|g| g.name == uid)
            .map(|g| g.id.clone());
        let mut capabilities = vec![
            "view_channel",
            "subscribe",
            "join_voice",
            "read_messages",
            "list_files",
        ];
        for name in [
            "speak",
            "text",
            "attach_files",
            "upload",
            "download",
            "delete_files",
        ] {
            if rights[name] == true {
                capabilities.push(name);
            }
        }
        let response = self.admin(json!({"type":"save_group","config":{"id":id,"kind":"server","name":uid,"capabilities":capabilities,"assignable":[]}})).await;
        if response.status() != StatusCode::OK {
            return response;
        }
        let group = self
            .app
            .store
            .permission_config(ycall_server::store::AdminActor::Local)
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|g| g.name == uid)
            .unwrap();
        self.admin(json!({"type":"server_groups","uid":uid,"groups":[group.id]}))
            .await
    }
    async fn set_group_rights(&self, uid: &str, upload: bool, download: bool) {
        let response = self
            .group_rights(
                uid,
                json!({"speak":true,"text":false,"upload":upload,"download":download}),
            )
            .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            value(response).await
        );
    }
    async fn ticket(&self, token: &str, id: &str) -> String {
        let response = self
            .request(
                "POST",
                &format!("/api/ycall/files/lobby-voice/{id}/ticket"),
                token,
                Body::empty(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        value(response).await["path"].as_str().unwrap().into()
    }
    async fn set_hardening(&self, max_per_user: u32, max_duration_seconds: u64) -> Response {
        self.admin(json!({
            "type": "hardening_settings",
            "settings": {
                "quota": {"max_total_bytes": 2147483648u64, "min_free_bytes": 0},
                "transfers": {
                    "max_per_user": max_per_user,
                    "max_duration_seconds": max_duration_seconds
                },
                "message_rate": {"burst": 5, "per_second": 2}
            }
        }))
        .await
    }
    async fn close(mut self) {
        self.socket.close(None).await.unwrap();
        self.administrator.get_mut().close(None).await.unwrap();
        self.app.drain().await.unwrap();
        self.task.await.unwrap();
    }
    fn pending_count(&self) -> usize {
        rusqlite::Connection::open(self.app.config.database.clone())
            .unwrap()
            .query_row("SELECT count(*) FROM files WHERE ready=0", [], |r| r.get(0))
            .unwrap()
    }
    fn file_root(&self) -> std::path::PathBuf {
        let mut path = self.app.config.database.as_os_str().to_owned();
        path.push(".files");
        path.into()
    }
    async fn wait_pending(&self, count: usize) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while self.pending_count() != count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("file worker did not reach its expected reservation state");
    }
}

async fn post_attachment(socket: &mut Socket, id: &str, request: &str) -> bool {
    socket
        .send(Message::Text(
            json!({"type":"attachment","request":request,"file":id})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result {
            request: key, ok, ..
        } = event(socket).await
        {
            if key == request {
                return ok;
            }
        }
    }
}
async fn attachment_request(socket: &mut Socket, id: &str, request: &str) -> (bool, bool) {
    socket
        .send(Message::Text(
            json!({"type":"attachment","request":request,"file":id})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let mut published = false;
    loop {
        match event(socket).await {
            Event::Attachment { .. } => published = true,
            Event::Result {
                request: key, ok, ..
            } if key == request => return (ok, published),
            _ => {}
        }
    }
}

#[tokio::test]
async fn guest_defaults_allow_voice_read_and_list_but_reject_text_download_uploads_and_management()
{
    let f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    let file = value(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/guest.txt",
            &f.token,
            Body::from("guest bytes"),
        )
        .await,
    )
    .await;
    let id = file["id"].as_str().unwrap();
    assert_eq!(f.admin(json!({"type":"group_defaults","defaults":{"server":"server-guests","channel":"channel-guests","creator":"channel-creators"}})).await.status(), StatusCode::OK);
    let (mut guest, token, uid) = login(&f.url).await;
    let access = f.app.store.access(uid.clone()).await.unwrap();
    assert_eq!(access.channels[0].group, "channel-guests");
    assert_eq!(
        access.channels[0].local,
        vec![ycall_server::permissions::Capability::Speak]
    );
    assert!(access.sources.iter().any(|s| s.id == "server-guests"));
    assert!(!access.admin);
    let effective = access.permissions("lobby-voice");
    assert!(effective.speak);
    assert!(
        !effective.text
            && !effective.download
            && !effective.upload
            && !effective.attach_files
            && !effective.delete_files,
        "v18 guest baseline grants voice/read/list only"
    );
    let listed = f
        .request("GET", "/api/ycall/files/lobby-voice", &token, Body::empty())
        .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let ticket = f
        .request(
            "POST",
            &format!("/api/ycall/files/lobby-voice/{id}/ticket"),
            &token,
            Body::empty(),
        )
        .await;
    assert_eq!(
        ticket.status(),
        StatusCode::FORBIDDEN,
        "guest Text/Download defaults are off; only listing/reading remains"
    );
    for path in [
        "/api/ycall/files/lobby-voice/denied.txt",
        "/api/ycall/attachments/lobby-voice/denied.txt",
    ] {
        assert_eq!(
            f.request("PUT", path, &token, Body::from("denied"))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall/attachments/lobby-voice",
            &token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN,
        "attachment upload limits require Text + AttachFiles"
    );
    assert_eq!(
        f.request(
            "DELETE",
            &format!("/api/ycall/files/lobby-voice/{id}"),
            &token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    for (request, command, expected) in [
        (
            "speak",
            json!({"type":"controls","send":true,"receive":true}),
            true,
        ),
        ("text", json!({"type":"text","text":"denied"}), false),
        (
            "delete",
            json!({"type":"manage","command":{"type":"delete_group","id":"server-guests"}}),
            false,
        ),
        (
            "self-upgrade",
            json!({"type":"manage","command":{"type":"server_groups","uid":uid,"groups":["server-administrators"]}}),
            false,
        ),
    ] {
        let mut command = command;
        command["request"] = json!(request);
        guest
            .send(Message::Text(command.to_string().into()))
            .await
            .unwrap();
        loop {
            if let Event::Result {
                request: key, ok, ..
            } = event(&mut guest).await
            {
                if key == request {
                    assert_eq!(ok, expected, "{request}");
                    break;
                }
            }
        }
    }
    guest.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn file_delete_requires_its_own_permission_invalidates_links_and_keeps_message_attachments() {
    let mut f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    let response = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/kept.txt",
            &f.token,
            Body::from("original"),
        )
        .await;
    let id = value(response).await["id"].as_str().unwrap().to_owned();
    let path = format!("/api/ycall/files/lobby-voice/{id}");
    let link = f.ticket(&f.token, &id).await;
    assert_eq!(
        f.request("DELETE", &path, &f.token, Body::empty())
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":true,"upload":true,"download":true,"delete_files":true})
        )
        .await
        .status(),
        StatusCode::OK
    );
    let attachment = value(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/kept.txt",
            &f.token,
            Body::from("message"),
        )
        .await,
    )
    .await;
    let attachment_id = attachment["id"].as_str().unwrap();
    assert!(post_attachment(&mut f.socket, attachment_id, "publish").await);
    assert_eq!(
        f.request(
            "DELETE",
            &format!("/api/ycall/files/other/{id}"),
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.request(
            "DELETE",
            &format!("/api/ycall/files/lobby-voice/{attachment_id}"),
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        f.request("DELETE", &path, &f.token, Body::empty())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    loop {
        if let Event::FileDeleted { channel, file } = event(&mut f.socket).await {
            assert_eq!(channel, "lobby-voice");
            assert_eq!(file, id);
            break;
        }
    }
    assert_eq!(
        f.request("GET", &link, "", Body::empty()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        f.request("POST", &format!("{path}/ticket"), &f.token, Body::empty())
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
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
    assert!(page["files"].as_array().unwrap().is_empty());
    let mut root = f.app.config.database.as_os_str().to_owned();
    root.push(".files");
    assert!(!std::path::PathBuf::from(&root).join(&id).exists());
    assert!(std::path::PathBuf::from(&root).join(attachment_id).exists());
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/kept.txt",
            &f.token,
            Body::from("replacement")
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request("DELETE", &path, &f.token, Body::empty())
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    f.set_group_rights(&f.uid, true, true).await; // The fixture group no longer includes DeleteFiles.
    let listed = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    let replacement = listed["files"][0]["id"].as_str().unwrap();
    assert_eq!(
        f.request(
            "DELETE",
            &format!("/api/ycall/files/lobby-voice/{replacement}"),
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    f.close().await;
}

#[tokio::test]
async fn deleting_a_file_stops_its_active_download_and_preserves_other_objects() {
    let f = Fixture::new().await;
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"upload":true,"download":true,"delete_files":true})
        )
        .await
        .status(),
        StatusCode::OK
    );
    let file = value(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/stream.bin",
            &f.token,
            Body::from(vec![1u8; 65536]),
        )
        .await,
    )
    .await;
    assert_eq!(f.admin(json!({"type":"file_limits","limits":{"max_bytes":100000,"upload_bps":0,"download_bps":1}})).await.status(),StatusCode::OK);
    let id = file["id"].as_str().unwrap();
    let link = f.ticket(&f.token, id).await;
    let response = f.request("GET", &link, "", Body::empty()).await;
    let body = tokio::spawn(async move { response.into_body().collect().await });
    assert_eq!(
        f.request(
            "DELETE",
            &format!("/api/ycall/files/lobby-voice/{id}"),
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let result = tokio::time::timeout(Duration::from_secs(2), body)
        .await
        .unwrap()
        .unwrap();
    assert!(result.is_err() || result.unwrap().to_bytes().len() < 65536);
    f.close().await;
}

#[tokio::test]
async fn message_attachments_are_independent_owned_and_published_before_preview_or_download() {
    use std::io::Cursor;
    let mut f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/same.png",
            &f.token,
            Body::from("denied")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN,
        "text permission is required for message uploads"
    );
    let (mut stranger, stranger_token, stranger_uid) = login(&f.url).await;
    for uid in [&f.uid, &stranger_uid] {
        assert_eq!(
            f.group_rights(
                uid,
                json!({"speak":true,"text":true,"attach_files":true,"upload":true,"download":true})
            )
            .await
            .status(),
            StatusCode::OK
        );
    }
    let mut encoded = Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8, 6)
        .write_to(&mut encoded, image::ImageFormat::Png)
        .unwrap();
    let bytes = encoded.into_inner();
    let mut ids = Vec::new();
    for _ in 0..2 {
        let response = f
            .request(
                "PUT",
                "/api/ycall/attachments/lobby-voice/same.png",
                &f.token,
                Body::from(bytes.clone()),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        ids.push(value(response).await["id"].as_str().unwrap().to_owned());
    }
    assert_ne!(
        ids[0], ids[1],
        "message filenames never collide with each other"
    );
    let channel_file = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/same.png",
            &f.token,
            Body::from("channel file"),
        )
        .await;
    assert_eq!(channel_file.status(), StatusCode::OK);
    let channel_id = value(channel_file).await["id"].as_str().unwrap().to_owned();
    assert!(!post_attachment(&mut f.socket, &channel_id, "wrong-kind").await);
    let id = &ids[0];
    let preview = format!("/api/ycall/attachments/lobby-voice/{id}/preview");
    assert_eq!(
        f.request("GET", &preview, &f.token, Body::empty())
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert!(!post_attachment(&mut stranger, id, "wrong-owner").await);
    assert!(post_attachment(&mut f.socket, id, "published").await);
    let response = f
        .request("GET", &preview, &stranger_token, Body::empty())
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    // Chat image previews are now the server-generated, EXIF-free thumbnail
    // (opaque images are JPEG), while the original bytes remain downloadable.
    assert_eq!(response.headers()["content-type"], "image/jpeg");
    let preview_bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_ne!(preview_bytes.as_ref(), bytes.as_slice());
    let thumbnail = image::load_from_memory(&preview_bytes).unwrap();
    assert_eq!((thumbnail.width(), thumbnail.height()), (8, 6));
    for path in [
        format!("/api/ycall/files/lobby-voice/{id}/preview"),
        format!("/api/ycall/attachments/lobby-voice/{channel_id}/preview"),
    ] {
        assert_eq!(
            f.request("GET", &path, &f.token, Body::empty())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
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
    assert_eq!(page["files"].as_array().unwrap().len(), 1);
    assert_eq!(page["files"][0]["id"], channel_id);
    let limits = value(
        f.request(
            "GET",
            "/api/ycall/attachments/lobby-voice",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert!(
        limits.get("files").is_none(),
        "attachments do not expose a file browser"
    );
    let ticket = value(
        f.request(
            "POST",
            &format!("/api/ycall/attachments/lobby-voice/{id}/ticket"),
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    let response = f
        .request("GET", ticket["path"].as_str().unwrap(), "", Body::empty())
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        bytes
    );
    f.set_group_rights(&stranger_uid, true, false).await;
    assert_eq!(
        f.request("GET", &preview, &stranger_token, Body::empty())
            .await
            .status(),
        StatusCode::OK
    );
    stranger.close(None).await.unwrap();
    f.app.drain().await.unwrap();
    let backup = f._dir.path().join("separated-backup.sqlite3");
    Store::backup(&f.app.config.database, &backup).unwrap();
    let db = rusqlite::Connection::open(&backup).unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM attachments", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM files", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        1
    );
    let mut root = backup.as_os_str().to_owned();
    root.push(".files");
    assert_eq!(
        std::fs::read(std::path::PathBuf::from(root).join(id)).unwrap(),
        bytes
    );
    f.close().await;
}

#[tokio::test]
async fn permissions_size_collision_ticket_and_download_bytes_are_enforced() {
    let f = Fixture::new().await;
    let path = "/api/ycall/files/lobby-voice";
    assert_eq!(
        f.request("GET", path, "forged", Body::empty())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        f.request("GET", "/api/ycall/files/other", &f.token, Body::empty())
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.request(
            "PUT",
            &format!("{path}/test.txt"),
            &f.token,
            Body::from("data")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    f.set_group_rights(&f.uid, true, false).await;
    let limits =
        json!({"type":"file_limits","limits":{"max_bytes":4,"upload_bps":0,"download_bps":0}});
    assert_eq!(f.admin(limits).await.status(), StatusCode::OK);
    let response = f
        .request(
            "PUT",
            &format!("{path}/%E4%B8%AD.txt"),
            &f.token,
            Body::from("data"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let entry = value(response).await;
    assert_eq!(entry["name"], "中.txt");
    let id = entry["id"].as_str().unwrap();
    assert_eq!(
        f.request(
            "PUT",
            &format!("{path}/%E4%B8%AD.txt"),
            &f.token,
            Body::from("xxxx")
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        f.request(
            "PUT",
            &format!("{path}/large.txt"),
            &f.token,
            Body::from("12345")
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        f.request("PUT", &format!("{path}/empty.txt"), &f.token, Body::empty())
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request(
            "PUT",
            &format!("{path}/%2E%2E%2Fbad"),
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        f.request(
            "POST",
            &format!("{path}/{id}/ticket"),
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    f.set_group_rights(&f.uid, true, true).await;
    let link = f.ticket(&f.token, id).await;
    let response = f.request("GET", &link, "", Body::empty()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["content-length"], "4");
    assert!(response.headers()["content-disposition"]
        .to_str()
        .unwrap()
        .contains("%E4%B8%AD"));
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "data"
    );
    assert_eq!(
        f.request("GET", &link, "", Body::empty()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let denied_link = f.ticket(&f.token, id).await;
    f.set_group_rights(&f.uid, true, false).await;
    assert_eq!(
        f.request("GET", &denied_link, "", Body::empty())
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let listed = value(f.request("GET", path, &f.token, Body::empty()).await).await;
    assert_eq!(listed["files"].as_array().unwrap().len(), 2);
    f.wait_pending(0).await;
    let preflight = router(f.app.clone())
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri(path)
                .header("origin", "http://localhost:5173")
                .header("access-control-request-method", "PUT")
                .header(
                    "access-control-request-headers",
                    "authorization,content-type",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        preflight.headers()["access-control-allow-origin"],
        "http://localhost:5173"
    );
    f.close().await;
}

#[tokio::test]
async fn cancelled_or_revoked_uploads_cleanup_owned_resources() {
    let f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    for revoke in [false, true] {
        let (tx, rx) =
            tokio::sync::mpsc::channel::<std::result::Result<bytes::Bytes, std::io::Error>>(1);
        let stream =
            futures::stream::unfold(rx, |mut rx| async { rx.recv().await.map(|v| (v, rx)) });
        let request = Request::put("/api/ycall/files/lobby-voice/pending.txt")
            .header("authorization", format!("Bearer {}", f.token))
            .body(Body::from_stream(stream))
            .unwrap();
        let task = tokio::spawn(router(f.app.clone()).oneshot(request));
        tx.send(Ok(bytes::Bytes::from_static(b"partial")))
            .await
            .unwrap();
        f.wait_pending(1).await;
        if revoke {
            f.set_group_rights(&f.uid, false, true).await;
            assert_eq!(task.await.unwrap().unwrap().status(), StatusCode::FORBIDDEN);
        } else {
            task.abort();
            let _ = task.await;
        }
        f.wait_pending(0).await;
        let listed = value(
            f.request(
                "GET",
                "/api/ycall/files/lobby-voice",
                &f.token,
                Body::empty(),
            )
            .await,
        )
        .await;
        assert_eq!(listed["files"], json!([]));
        let mut root = f.app.config.database.as_os_str().to_owned();
        root.push(".files");
        assert_eq!(
            std::fs::read_dir(std::path::PathBuf::from(root))
                .unwrap()
                .count(),
            1,
            "partial object remained beside the lock file"
        );
    }
    f.close().await;
}

#[tokio::test]
async fn interrupted_http_uploads_release_capacity_and_allow_same_name_retry() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    // This regression fills all four global transfer slots with one UID, so
    // raise the per-user cap to 4 while keeping the global limit at 4.
    assert_eq!(
        f.set_hardening(4, 1800).await.status(),
        StatusCode::OK,
        "test hardening settings must be accepted"
    );
    let authority = f
        .url
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let mut sockets = Vec::new();
    for index in 0..4 {
        let mut socket = tokio::net::TcpStream::connect(authority).await.unwrap();
        let request = format!(
            "PUT /api/ycall/files/lobby-voice/interrupted-{index}.txt HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nContent-Length: 1024\r\n\r\npartial",
            f.token,
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        sockets.push(socket);
    }
    f.wait_pending(4).await;
    let busy = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/fifth.txt",
            &f.token,
            Body::empty(),
        )
        .await;
    assert_eq!(busy.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(f.pending_count(), 4, "rejected upload reserved a file");
    f.socket
        .send(Message::Text(
            json!({"type":"ping","request":"files-busy"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut f.socket).await {
            if request == "files-busy" {
                assert!(ok, "blocked file bodies also blocked control requests");
                break;
            }
        }
    }
    // End the real HTTP request before Content-Length bytes. Reading the error
    // response observes worker completion; the DB row alone precedes permit release.
    let mut interrupted = sockets.pop().unwrap();
    interrupted.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        interrupted.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    assert!(response.contains("文件未保存"), "{response}");
    drop(interrupted);
    f.wait_pending(3).await;
    let retry = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/interrupted-3.txt",
            &f.token,
            Body::from("complete"),
        )
        .await;
    assert_eq!(retry.status(), StatusCode::OK);
    let id = value(retry).await["id"].as_str().unwrap().to_owned();
    let link = f.ticket(&f.token, &id).await;
    let http = reqwest::Client::new();
    let origin = f.url.trim_end_matches("/api/ycall/ws");
    let data = http
        .get(format!("{origin}{link}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(data, "complete");
    drop(sockets);
    f.wait_pending(0).await;
    assert_eq!(std::fs::read_dir(f.file_root()).unwrap().count(), 2);
    f.close().await;
}

#[tokio::test]
async fn failed_file_index_commit_removes_object_and_retry_preserves_existing_files() {
    let f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    let kept = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/kept.txt",
            &f.token,
            Body::from("keep"),
        )
        .await;
    assert_eq!(kept.status(), StatusCode::OK);
    let kept = value(kept).await;
    let db = rusqlite::Connection::open(&f.app.config.database).unwrap();
    // Deterministic metadata failure after the payload is flushed to disk.
    // This exercises rollback/cleanup, not an actual full filesystem.
    db.execute_batch("CREATE TRIGGER reject_file_commit BEFORE UPDATE OF ready ON files WHEN NEW.name='failed.txt' BEGIN SELECT RAISE(ABORT,'injected file commit failure'); END;").unwrap();
    let response = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/failed.txt",
            &f.token,
            Body::from("not committed"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        value(response).await["message"],
        "文件操作失败，请检查服务端存储"
    );
    f.wait_pending(0).await;
    assert_eq!(std::fs::read_dir(f.file_root()).unwrap().count(), 2);
    assert_eq!(
        std::fs::read(f.file_root().join(kept["id"].as_str().unwrap())).unwrap(),
        b"keep"
    );
    db.execute_batch("DROP TRIGGER reject_file_commit;")
        .unwrap();
    drop(db);
    let retry = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/failed.txt",
            &f.token,
            Body::from("recovered"),
        )
        .await;
    assert_eq!(retry.status(), StatusCode::OK);
    let listed = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(listed["files"].as_array().unwrap().len(), 2);
    f.close().await;
}

#[tokio::test]
async fn missing_or_truncated_download_objects_fail_without_exhausting_transfer_slots() {
    let f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    let response = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/data.txt",
            &f.token,
            Body::from("original"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let entry = value(response).await;
    let id = entry["id"].as_str().unwrap();
    let path = f.file_root().join(id);
    for missing in [true, false] {
        if missing {
            std::fs::remove_file(&path).unwrap();
        } else {
            std::fs::write(&path, b"short").unwrap();
        }
        // More than the four available transfer slots: every failure must release one.
        for _ in 0..5 {
            let link = f.ticket(&f.token, id).await;
            let response = f.request("GET", &link, "", Body::empty()).await;
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(
                value(response).await["message"],
                "文件操作失败，请检查服务端存储"
            );
        }
    }
    std::fs::write(&path, b"original").unwrap();
    let link = f.ticket(&f.token, id).await;
    let origin = f.url.trim_end_matches("/api/ycall/ws");
    let response = reqwest::Client::new()
        .get(format!("{origin}{link}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap(), "original");
    f.close().await;
}

#[tokio::test]
async fn multiple_connections_share_upload_and_download_bandwidth() {
    let f = Fixture::new().await;
    let (mut second, token, uid) = login(&f.url).await;
    f.set_group_rights(&f.uid, true, true).await;
    f.set_group_rights(&uid, true, true).await;
    assert_eq!(
        f.admin(
            json!({"type":"file_limits","limits":{"max_bytes":64,"upload_bps":4,"download_bps":4}})
        )
        .await
        .status(),
        StatusCode::OK
    );
    let start = tokio::time::Instant::now();
    let (a, b) = tokio::join!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/a.txt",
            &f.token,
            Body::from("abcd")
        ),
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/b.txt",
            &token,
            Body::from("efgh")
        )
    );
    assert_eq!(a.status(), StatusCode::OK);
    assert_eq!(b.status(), StatusCode::OK);
    assert!(
        start.elapsed() >= Duration::from_millis(900),
        "upload limit was per connection"
    );
    let a = value(a).await;
    let b = value(b).await;
    let a = f.ticket(&f.token, a["id"].as_str().unwrap()).await;
    let b = f.ticket(&token, b["id"].as_str().unwrap()).await;
    let start = tokio::time::Instant::now();
    let (a, b) = tokio::join!(
        async {
            f.request("GET", &a, "", Body::empty())
                .await
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        },
        async {
            f.request("GET", &b, "", Body::empty())
                .await
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        }
    );
    assert_eq!(a, "abcd");
    assert_eq!(b, "efgh");
    assert!(
        start.elapsed() >= Duration::from_millis(900),
        "download limit was per connection"
    );
    second.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn incomplete_objects_recover_on_restart_and_storage_has_one_owner() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.sqlite3");
    let store = Store::open(&path).unwrap();
    let files = ycall_server::files::Files::open(&store).await.unwrap();
    assert!(ycall_server::files::Files::open(&store).await.is_err());
    drop(files);
    let id = uuid::Uuid::new_v4().to_string();
    let mut root = path.as_os_str().to_owned();
    root.push(".files");
    let root = std::path::PathBuf::from(root);
    std::fs::write(root.join(&id), "incomplete").unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute(
        "INSERT INTO files(id,channel,name) VALUES(?1,'lobby-voice','incomplete')",
        [&id],
    )
    .unwrap();
    let deleting = uuid::Uuid::new_v4().to_string();
    std::fs::write(root.join(&deleting), "interrupted deletion").unwrap();
    conn.execute(
        "INSERT INTO files(id,channel,name,ready) VALUES(?1,'lobby-voice','deleting',-1)",
        [&deleting],
    )
    .unwrap();
    let attachment = uuid::Uuid::new_v4().to_string();
    std::fs::write(root.join(&attachment), "unfinished attachment").unwrap();
    conn.execute(
        "INSERT INTO attachments(id,channel,name,owner) VALUES(?1,'lobby-voice','unfinished','fixture')",
        [&attachment],
    )
    .unwrap();
    let files = ycall_server::files::Files::open(&store).await.unwrap();
    assert!(!root.join(id).exists());
    assert!(!root.join(deleting).exists());
    assert!(!root.join(attachment).exists());
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM attachments", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row("SELECT count(*) FROM files", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        0
    );
    drop(files);
}

#[tokio::test]
async fn download_revocation_and_shutdown_cancel_workers_even_without_body_reads() {
    use sha2::{Digest, Sha256};
    let f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    let bytes: Vec<u8> = (0..65536).map(|n| (n % 251) as u8).collect();
    let response = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/binary.bin",
            &f.token,
            Body::from(bytes.clone()),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let entry = value(response).await;
    let id = entry["id"].as_str().unwrap();
    assert_eq!(
        f.admin(json!({"type":"file_limits","limits":{
            "max_bytes":50_000_000,"upload_bps":0,"download_bps":1
        }}))
        .await
        .status(),
        StatusCode::OK
    );
    let http = reqwest::Client::new();
    let origin = f.url.trim_end_matches("/api/ycall/ws");
    let link = f.ticket(&f.token, id).await;
    let response = http.get(format!("{origin}{link}")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    f.set_group_rights(&f.uid, true, false).await;
    let incomplete = tokio::time::timeout(Duration::from_secs(3), response.bytes())
        .await
        .expect("revoked HTTP download remained open");
    assert!(
        incomplete.is_err(),
        "truncated HTTP body was reported as a complete download"
    );
    f.set_group_rights(&f.uid, true, true).await;
    assert_eq!(
        f.admin(json!({"type":"file_limits","limits":{
            "max_bytes":50_000_000,"upload_bps":0,"download_bps":0
        }}))
        .await
        .status(),
        StatusCode::OK
    );
    let link = f.ticket(&f.token, id).await;
    let response = http
        .get(format!("{origin}{link}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let received = response.bytes().await.unwrap();
    assert_eq!(Sha256::digest(&received), Sha256::digest(&bytes));
    let link = f.ticket(&f.token, id).await;
    let held = f.request("GET", &link, "", Body::empty()).await;
    tokio::time::timeout(Duration::from_secs(3), f.app.drain())
        .await
        .expect("unread download kept a worker alive")
        .unwrap();
    drop(held);
    // The closed App may still be owned by callers; successful drain releases
    // the filesystem lock too, allowing a genuine restart on the same data.
    let reopened = ycall_server::files::Files::open(&f.app.store)
        .await
        .unwrap();
    drop(reopened);
    f.close().await;
}

#[tokio::test]
async fn channel_change_cancels_upload_and_backup_restores_completed_files() {
    let mut f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    let response = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/kept.txt",
            &f.token,
            Body::from("kept"),
        )
        .await;
    let id = value(response).await["id"].as_str().unwrap().to_owned();
    let backup = f._dir.path().join("backup.sqlite3");
    assert!(Store::backup(&f.app.config.database, &backup).is_err());
    assert!(!backup.exists());
    assert_eq!(
        f.admin(json!({"type":"channel","id":null,"name":"second"}))
            .await
            .status(),
        StatusCode::OK
    );
    let channel = f
        .app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id != "lobby-voice")
        .unwrap()
        .id;
    let (tx, rx) =
        tokio::sync::mpsc::channel::<std::result::Result<bytes::Bytes, std::io::Error>>(1);
    let stream = futures::stream::unfold(rx, |mut rx| async { rx.recv().await.map(|v| (v, rx)) });
    let request = Request::put("/api/ycall/files/lobby-voice/pending.txt")
        .header("authorization", format!("Bearer {}", f.token))
        .body(Body::from_stream(stream))
        .unwrap();
    let task = tokio::spawn(router(f.app.clone()).oneshot(request));
    tx.send(Ok(bytes::Bytes::from_static(b"partial")))
        .await
        .unwrap();
    f.wait_pending(1).await;
    f.socket
        .send(Message::Text(
            json!({"type":"join","request":"join","channel":channel})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut f.socket).await {
            if request == "join" {
                assert!(ok);
                break;
            }
        }
    }
    assert_eq!(task.await.unwrap().unwrap().status(), StatusCode::FORBIDDEN);
    f.wait_pending(0).await;
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    f.app.drain().await.unwrap();
    Store::backup(&f.app.config.database, &backup).unwrap();
    let restored = Store::open(&backup).unwrap();
    assert_eq!(
        restored.server_id().await.unwrap(),
        f.app.store.server_id().await.unwrap()
    );
    assert_eq!(restored.file_limits().await.unwrap(), f.app.files.limits());
    let mut root = backup.as_os_str().to_owned();
    root.push(".files");
    assert_eq!(
        std::fs::read(std::path::PathBuf::from(root).join(id)).unwrap(),
        b"kept"
    );
    let files = ycall_server::files::Files::open(&restored).await.unwrap();
    drop(files);
    f.close().await;
}

#[tokio::test]
async fn v2_migration_preserves_identity_and_existing_grants_without_file_privileges() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v2.sqlite3");
    let store = Store::open(&path).unwrap();

    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let user = store.authenticate(public, String::new()).await.unwrap();
    let server = store.server_id().await.unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("UPDATE identities SET text=1 WHERE uid=?1", [&user.uid])
        .unwrap();
    // Simulate a real v2 database: only the legacy lobby channel/default existed.
    conn.execute_batch("DELETE FROM config WHERE key IN ('default_text_channel','default_voice_channel'); INSERT INTO config(key,value) VALUES('default_channel','lobby'); DELETE FROM channels; INSERT INTO channels(id,name) VALUES('lobby','大厅');").unwrap();
    conn.execute_batch("ALTER TABLE attachments DROP COLUMN created; ALTER TABLE channels DROP COLUMN kind; ALTER TABLE channels DROP COLUMN password_hash; ALTER TABLE identities DROP COLUMN upload; ALTER TABLE identities DROP COLUMN download; DROP TABLE files; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=2;").unwrap();
    drop(conn);
    drop(store);
    let store = Store::open(&path).unwrap();
    let migrated = store.identity(user.uid.clone()).await.unwrap();
    assert_eq!(migrated.uid, user.uid);
    let effective = store
        .access(migrated.uid)
        .await
        .unwrap()
        .permissions("lobby");
    assert!(!effective.text && !effective.upload && !effective.download);
    assert_eq!(store.server_id().await.unwrap(), server);
    assert_eq!(store.file_limits().await.unwrap().max_bytes, 50_000_000);
}

#[tokio::test]
async fn attachment_messages_and_image_previews_use_channel_and_live_permissions() {
    use std::io::Cursor;
    let mut f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, false).await;
    let mut first = None;
    for (index, format) in [
        image::ImageFormat::Jpeg,
        image::ImageFormat::Png,
        image::ImageFormat::Gif,
        image::ImageFormat::WebP,
    ]
    .into_iter()
    .enumerate()
    {
        let mut encoded = Cursor::new(Vec::new());
        image::DynamicImage::new_rgb8(8, 6)
            .write_to(&mut encoded, format)
            .unwrap();
        let bytes = encoded.into_inner();
        // The extension deliberately disagrees for three formats; the server sniffs bytes.
        let response = f
            .request(
                "PUT",
                &format!("/api/ycall/files/lobby-voice/image-{index}.jpg"),
                &f.token,
                Body::from(bytes.clone()),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let entry = value(response).await;
        let id = entry["id"].as_str().unwrap();
        let path = format!("/api/ycall/files/lobby-voice/{id}/preview");
        assert_eq!(
            f.request("GET", &path, &f.token, Body::empty())
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        f.set_group_rights(&f.uid, true, true).await;
        let response = f.request("GET", &path, &f.token, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], format.to_mime_type());
        assert!(response.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("inline;"));
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            bytes
        );
        assert_eq!(
            f.request(
                "GET",
                &format!("/api/ycall/files/other/{id}/preview"),
                &f.token,
                Body::empty()
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        if first.is_none() {
            first = Some(id.to_owned());
        }
        f.set_group_rights(&f.uid, true, false).await;
    }
    let id = first.unwrap();
    f.socket
        .send(Message::Text(
            json!({"type":"attachment","request":"denied","file":id})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut f.socket).await {
            if request == "denied" {
                assert!(!ok);
                break;
            }
        }
    }
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({
                "speak":true,"text":true,"attach_files":true,"upload":true,"download":true
            })
        )
        .await
        .status(),
        StatusCode::OK
    );
    let response = f
        .request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/message.png",
            &f.token,
            Body::from("attachment"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let id = value(response).await["id"].as_str().unwrap().to_owned();
    f.socket
        .send(Message::Text(
            json!({"type":"attachment","request":"long-caption","file":id,"text":"字".repeat(1334)})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        match event(&mut f.socket).await {
            Event::Result { request, ok, .. } if request == "long-caption" => {
                assert!(!ok, "caption uses the existing 4000-byte message limit");
                break;
            }
            Event::Attachment { .. } => panic!("invalid caption must not publish the file"),
            _ => {}
        }
    }
    f.socket
        .send(Message::Text(
            json!({"type":"attachment","request":"sent","file":id,"text":"image caption"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let mut seen = false;
    loop {
        match event(&mut f.socket).await {
            Event::Attachment {
                uid,
                channel,
                file,
                text,
                ..
            } => {
                assert!(!seen, "one attachment and caption produce only one event");
                assert_eq!(text, "image caption");
                assert_eq!(uid, f.uid);
                assert_eq!(channel, "lobby-voice");
                assert_eq!(file.id, id);
                seen = true;
            }
            Event::Result { request, ok, .. } if request == "sent" => {
                assert!(ok && seen);
                break;
            }
            Event::Text { .. } => panic!("caption must not become a separate text message"),
            _ => {}
        }
    }
    // Repeating the publish command must not publish or broadcast the same attachment twice.
    f.socket
        .send(Message::Text(
            json!({"type":"attachment","request":"duplicate","file":id,"text":"image caption"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        match event(&mut f.socket).await {
            Event::Attachment { .. } => {
                panic!("an already published attachment must not publish again")
            }
            Event::Result { request, ok, .. } if request == "duplicate" => {
                assert!(
                    !ok,
                    "duplicate publish must fail instead of pretending success"
                );
                break;
            }
            _ => {}
        }
    }
    for (name, bytes) in [
        ("fake.png", b"<svg onload='alert(1)'/>".as_slice()),
        ("office.docx", b"PK-test-office-document".as_slice()),
    ] {
        let response = f
            .request(
                "PUT",
                &format!("/api/ycall/files/lobby-voice/{name}"),
                &f.token,
                Body::from(bytes.to_vec()),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let id = value(response).await["id"].as_str().unwrap().to_owned();
        let response = f
            .request(
                "GET",
                &format!("/api/ycall/files/lobby-voice/{id}/preview"),
                &f.token,
                Body::empty(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let link = f.ticket(&f.token, &id).await;
        let response = f.request("GET", &link, "", Body::empty()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["content-type"],
            "application/octet-stream"
        );
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            bytes
        );
    }
    f.socket
        .send(Message::Text(
            json!({"type":"attachment","request":"missing","file":"unknown"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut f.socket).await {
            if request == "missing" {
                assert!(!ok);
                break;
            }
        }
    }
    f.close().await;
}

#[tokio::test]
async fn attachments_stay_in_the_channel_and_preview_limits_do_not_block_original_downloads() {
    use std::io::Cursor;
    let mut f = Fixture::new().await;
    let (mut other, _, uid) = login(&f.url).await;
    for uid in [&f.uid, &uid] {
        assert_eq!(
            f.group_rights(
                uid,
                json!({
                    "speak":true,"text":true,"attach_files":true,"upload":true,"download":true
                })
            )
            .await
            .status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        f.admin(json!({"type":"channel","id":null,"name":"isolated"}))
            .await
            .status(),
        StatusCode::OK
    );
    let isolated = f
        .app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id != "lobby-voice")
        .unwrap()
        .id;
    other
        .send(Message::Text(
            json!({"type":"join","request":"move","channel":isolated})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut other).await {
            if request == "move" {
                assert!(ok);
                break;
            }
        }
    }
    let mut encoded = Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8193, 1)
        .write_to(&mut encoded, image::ImageFormat::Png)
        .unwrap();
    let bytes = encoded.into_inner();
    let response = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/wide.png",
            &f.token,
            Body::from(bytes.clone()),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let id = value(response).await["id"].as_str().unwrap().to_owned();
    let preview = f
        .request(
            "GET",
            &format!("/api/ycall/files/lobby-voice/{id}/preview"),
            &f.token,
            Body::empty(),
        )
        .await;
    assert_eq!(preview.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let link = f.ticket(&f.token, &id).await;
    assert_eq!(
        f.request("GET", &link, "", Body::empty())
            .await
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
        bytes
    );
    let response = f
        .request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/wide.png",
            &f.token,
            Body::from(bytes),
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(value(response).await["message"]
        .as_str()
        .unwrap()
        .contains("请上传到频道文件"));
    let mut encoded = Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8, 6)
        .write_to(&mut encoded, image::ImageFormat::Png)
        .unwrap();
    let response = f
        .request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/small.png",
            &f.token,
            Body::from(encoded.into_inner()),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let id = value(response).await["id"].as_str().unwrap().to_owned();
    f.socket
        .send(Message::Text(
            json!({"type":"attachment","request":"scoped","file":id})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut f.socket).await {
            if request == "scoped" {
                assert!(ok);
                break;
            }
        }
    }
    other
        .send(Message::Text(
            json!({"type":"attachment","request":"cross-channel","file":id})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        match event(&mut other).await {
            Event::Attachment { .. } => panic!("another channel received the attachment"),
            Event::Result { request, ok, .. } if request == "cross-channel" => {
                assert!(!ok);
                break;
            }
            _ => {}
        }
    }
    let oversized = vec![0; 16 * 1024 * 1024 + 1];
    let response = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/large.png",
            &f.token,
            Body::from(oversized),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let id = value(response).await["id"].as_str().unwrap().to_owned();
    assert_eq!(
        f.request(
            "GET",
            &format!("/api/ycall/files/lobby-voice/{id}/preview"),
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    other.close(None).await.unwrap();
    f.close().await;
}

#[tokio::test]
async fn failed_private_channel_join_cannot_read_or_upload_its_files() {
    let mut f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    assert_eq!(
        f.admin(json!({"type":"channel","id":null,"name":"private"}))
            .await
            .status(),
        StatusCode::OK
    );
    let id = f
        .app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "private")
        .unwrap()
        .id;
    assert_eq!(
        f.admin(json!({"type":"channel_password","id":id,"password":"secret"}))
            .await
            .status(),
        StatusCode::OK
    );
    f.socket
        .send(Message::Text(
            json!({"type":"join","request":"denied","channel":id,"password":"wrong"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut f.socket).await {
            if request == "denied" {
                assert!(!ok);
                break;
            }
        }
    }
    for (method, path, body) in [
        ("GET", format!("/api/ycall/files/{id}"), Body::empty()),
        (
            "PUT",
            format!("/api/ycall/files/{id}/blocked.txt"),
            Body::from("denied"),
        ),
    ] {
        assert_eq!(
            f.request(method, &path, &f.token, body).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    f.socket
        .send(Message::Text(
            json!({"type":"join","request":"allowed","channel":id,"password":"secret"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut f.socket).await {
            if request == "allowed" {
                assert!(ok);
                break;
            }
        }
    }
    assert_eq!(
        f.request(
            "PUT",
            &format!("/api/ycall/files/{id}/allowed.txt"),
            &f.token,
            Body::from("allowed")
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    f.close().await;
}
#[tokio::test]
async fn large_uploads_use_the_configured_limit_over_real_http() {
    let f = Fixture::new().await;
    f.set_group_rights(&f.uid, true, true).await;
    let http = reqwest::Client::new();
    let origin = f.url.trim_end_matches("/api/ycall/ws");
    let data = vec![42u8; 17 * 1024 * 1024 + 1];
    let response = http
        .put(format!("{origin}/api/ycall/files/lobby-voice/large.zip"))
        .bearer_auth(&f.token)
        .body(data.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let entry: Value = response.json().await.unwrap();
    assert_eq!(entry["size"], data.len());
    let path = f.ticket(&f.token, entry["id"].as_str().unwrap()).await;
    let restored = http
        .get(format!("{origin}{path}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(restored.as_ref(), data);
    assert_eq!(f.admin(json!({"type":"file_limits","limits":{"max_bytes":15_000_000,"upload_bps":0,"download_bps":0}})).await.status(),StatusCode::OK);
    // Ask for the early response before sending the disallowed payload. This
    // verifies HTTP rejection without racing Windows' abort of an unread body.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let address = origin.trim_start_matches("http://");
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    socket.write_all(format!("PUT /api/ycall/files/lobby-voice/rejected.zip HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",f.token,data.len()).as_bytes()).await.unwrap();
    let mut rejection = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut rejection))
        .await
        .unwrap()
        .unwrap();
    let rejection = String::from_utf8(rejection).unwrap();
    assert!(rejection.starts_with("HTTP/1.1 413"), "{rejection}");
    assert!(rejection.contains("文件超过单文件大小上限"));
    let page = f
        .request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty(),
        )
        .await;
    let page = value(page).await;
    assert_eq!(page["files"].as_array().unwrap().len(), 1);
    assert_eq!(page["limits"]["max_bytes"], 15_000_000);
    assert_eq!(f.pending_count(), 0);
    f.close().await;
}

#[tokio::test]
async fn legacy_raw_http_frames_keep_current_channel_auth_and_join_cancellation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut f = Fixture::new().await;
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({
                "speak": true,
                "text": true,
                "attach_files": true,
                "upload": true,
                "download": true,
                "delete_files": true
            })
        )
        .await
        .status(),
        StatusCode::OK
    );
    let authority = f
        .url
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let raw = |request: String| {
        let authority = authority.clone();
        async move {
            let mut socket = tokio::net::TcpStream::connect(&authority).await.unwrap();
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut response))
                .await;
            String::from_utf8_lossy(&response).into_owned()
        }
    };
    let split_body = |response: &str| -> Value {
        let (_, body) = response
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("raw HTTP response had no body: {response}"));
        serde_json::from_str(body).unwrap_or_else(|_| panic!("raw JSON body: {body}"))
    };

    // Legacy still requires the path channel to equal its single current
    // channel and keeps the old 403 message; no token is still 401.
    let no_token = raw(format!(
        "GET /api/ycall/files/lobby-voice HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    ))
    .await;
    assert!(no_token.starts_with("HTTP/1.1 401"), "{no_token}");
    let other = raw(format!(
        "GET /api/ycall/files/lobby-text HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        f.token
    ))
    .await;
    assert!(other.starts_with("HTTP/1.1 403"), "{other}");
    assert!(
        other.contains("没有此频道的文件操作权限，或连接已改变"),
        "{other}"
    );

    // Raw channel-file upload, attachment upload (legacy may still write
    // Voice), ticket and download keep their old behavior.
    let upload = raw(format!(
        "PUT /api/ycall/files/lobby-voice/raw.txt HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        f.token
    ))
    .await;
    assert!(upload.starts_with("HTTP/1.1 200"), "{upload}");
    let uploaded = split_body(&upload);
    let id = uploaded["id"].as_str().expect("raw upload id").to_owned();
    let attachment = raw(format!(
        "PUT /api/ycall/attachments/lobby-voice/raw.bin HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        f.token
    ))
    .await;
    assert!(
        attachment.starts_with("HTTP/1.1 200"),
        "legacy Voice attachment upload regressed: {attachment}"
    );
    let ticket = raw(format!(
        "POST /api/ycall/files/lobby-voice/{id}/ticket HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        f.token
    ))
    .await;
    assert!(ticket.starts_with("HTTP/1.1 200"), "{ticket}");
    let ticket_body = split_body(&ticket);
    let path = ticket_body["path"].as_str().expect("raw ticket path");
    let download = raw(format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    ))
    .await;
    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
    assert!(download.ends_with("hello"), "{download}");
    assert!(
        download
            .to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{download}"
    );

    // Legacy Join still cancels an in-flight raw upload on the old channel;
    // after the join the old target is 403 and the new current channel is 200.
    assert_eq!(
        f.admin(json!({"type":"channel","id":null,"name":"second"}))
            .await
            .status(),
        StatusCode::OK
    );
    let second = f
        .app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|channel| channel.id != "lobby-voice")
        .unwrap()
        .id;
    let mut partial = tokio::net::TcpStream::connect(&authority).await.unwrap();
    partial
        .write_all(
            format!(
                "PUT /api/ycall/files/lobby-voice/pending.txt HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nContent-Length: 1024\r\n\r\npartial",
                f.token
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    f.wait_pending(1).await;
    f.socket
        .send(Message::Text(
            json!({"type":"join","request":"raw-join","channel":second})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        if let Event::Result { request, ok, .. } = event(&mut f.socket).await {
            if request == "raw-join" {
                assert!(ok);
                break;
            }
        }
    }
    let mut partial_response = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        partial.read_to_end(&mut partial_response),
    )
    .await;
    let partial_response = String::from_utf8_lossy(&partial_response).into_owned();
    assert!(
        partial_response.starts_with("HTTP/1.1 403"),
        "legacy Join did not cancel raw upload: {partial_response}"
    );
    f.wait_pending(0).await;
    let old_channel = raw(format!(
        "GET /api/ycall/files/lobby-voice HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        f.token
    ))
    .await;
    assert!(old_channel.starts_with("HTTP/1.1 403"), "{old_channel}");
    let new_channel = raw(format!(
        "GET /api/ycall/files/{second} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        f.token
    ))
    .await;
    assert!(new_channel.starts_with("HTTP/1.1 200"), "{new_channel}");

    f.close().await;
}

#[tokio::test]
async fn folders_enforce_permissions_paths_namespace_and_empty_deletion() {
    let f = Fixture::new().await;
    async fn create(f: &Fixture, directory: &str, name: &str) -> Response {
        router(f.app.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ycall/folders/lobby-voice")
                    .header("authorization", format!("Bearer {}", f.token))
                    .header("origin", "http://localhost:5173")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"directory":directory,"name":name}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    }
    assert_eq!(
        create(&f, "/", "资料").await.status(),
        StatusCode::FORBIDDEN
    );
    f.set_group_rights(&f.uid, true, true).await;
    assert_eq!(create(&f, "/", "资料").await.status(), StatusCode::CREATED);
    assert_eq!(
        create(&f, "/", "资料").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        create(&f, "/资料", "子目录").await.status(),
        StatusCode::CREATED
    );
    for path in ["/../secret", "/资料/", "/资料//nested", "/资料\\nested"] {
        assert_eq!(
            create(&f, path, "bad").await.status(),
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    assert_eq!(
        create(&f, "/missing", "bad").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/same.txt",
            &f.token,
            Body::from("root")
        )
        .await
        .status(),
        StatusCode::OK
    );
    let uploaded = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/same.txt?directory=%2F%E8%B5%84%E6%96%99",
            &f.token,
            Body::from("nested"),
        )
        .await;
    assert_eq!(uploaded.status(), StatusCode::OK);
    let entry = value(uploaded).await;
    let root = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(root["directory"], "/");
    assert_eq!(root["folders"], json!(["资料"]));
    assert_eq!(root["files"].as_array().unwrap().len(), 1);
    assert_ne!(root["files"][0]["id"], entry["id"]);
    let nested = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice?directory=%2F%E8%B5%84%E6%96%99&search=SaMe",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(nested["files"][0]["size"], 6);
    assert_eq!(nested["folders"], json!([]));
    let no_match = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice?directory=%2F%E8%B5%84%E6%96%99&search=absent",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(no_match["files"], json!([]));
    let ticket = f.ticket(&f.token, entry["id"].as_str().unwrap()).await;
    let data = f
        .request("GET", &ticket, "", Body::empty())
        .await
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(data.as_ref(), b"nested");
    assert_eq!(
        create(&f, "/", "same.txt").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/%E8%B5%84%E6%96%99",
            &f.token,
            Body::from("bad")
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let folder_path = "/api/ycall/folders/lobby-voice?directory=%2F%E8%B5%84%E6%96%99";
    assert_eq!(
        f.request("DELETE", folder_path, &f.token, Body::empty())
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":false,"upload":true,"download":true,"delete_files":true})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request("DELETE", folder_path, &f.token, Body::empty())
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(f.request("DELETE","/api/ycall/folders/lobby-voice?directory=%2F%E8%B5%84%E6%96%99%2F%E5%AD%90%E7%9B%AE%E5%BD%95",&f.token,Body::empty()).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(
        f.request(
            "DELETE",
            "/api/ycall/folders/lobby-voice?directory=%2F",
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        f.request(
            "DELETE",
            &format!(
                "/api/ycall/files/lobby-voice/{}",
                entry["id"].as_str().unwrap()
            ),
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.request("DELETE", folder_path, &f.token, Body::empty())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    f.set_group_rights(&f.uid, false, true).await;
    assert_eq!(
        create(&f, "/", "revoked").await.status(),
        StatusCode::FORBIDDEN
    );
    f.close().await;
}

#[tokio::test]
async fn folder_listing_keeps_pagination_and_search_inside_the_selected_directory() {
    let f = Fixture::new().await;
    let mut db = rusqlite::Connection::open(f._dir.path().join("server.sqlite3")).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute_batch(
        "INSERT INTO folders VALUES('lobby-voice','/docs','/','docs');
        INSERT INTO folders VALUES('lobby-voice','/other','/','other');
        INSERT INTO folders VALUES('lobby-voice','/docs/Note10 plans','/docs','Note10 plans');",
    )
    .unwrap();
    for i in 0..102 {
        tx.execute(
            "INSERT INTO files(id,channel,directory,name,ready) VALUES(?1,'lobby-voice','/docs',?2,1)",
            rusqlite::params![uuid::Uuid::new_v4().to_string(), format!("Note{i:03}.txt")],
        )
        .unwrap();
    }
    tx.execute("INSERT INTO files(id,channel,directory,name,ready) VALUES(?1,'lobby-voice','/', 'root-only.txt',1)",[uuid::Uuid::new_v4().to_string()]).unwrap();
    tx.execute("INSERT INTO files(id,channel,directory,name,ready) VALUES(?1,'lobby-voice','/other','other-only.txt',1)",[uuid::Uuid::new_v4().to_string()]).unwrap();
    tx.commit().unwrap();
    drop(db);
    let page = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice?directory=%2Fdocs",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(page["files"].as_array().unwrap().len(), 100);
    assert_eq!(page["next"], "Note099.txt");
    let second = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice?directory=%2Fdocs&after=Note099.txt",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(second["files"].as_array().unwrap().len(), 2);
    assert!(second["next"].is_null());
    let search = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice?directory=%2Fdocs&search=note10",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(search["files"].as_array().unwrap().len(), 2);
    assert_eq!(search["folders"], json!(["Note10 plans"]));
    let root = value(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(root["files"].as_array().unwrap().len(), 1);
    assert_eq!(root["folders"], json!(["docs", "other"]));
    f.close().await;
}

#[tokio::test]
async fn attachment_limits_and_channel_file_permissions_are_independent() {
    let mut f = Fixture::new().await;
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":false,"upload":false,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall/attachments/lobby-voice",
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN,
        "attachment upload limits require AttachFiles"
    );
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/no-attach.txt",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/denied.txt",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":true,"upload":false,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.admin(
            json!({"type":"file_limits","limits":{"max_bytes":1,"upload_bps":4096,"download_bps":4096}})
        )
        .await
        .status(),
        StatusCode::OK
    );
    // Attachment size follows ChatSettings, not the channel-file FileLimits.
    assert_eq!(
        f.admin(json!({
            "type":"chat_settings",
            "settings":{"attachment_max_bytes":1024,"text_retention":{"mode":"keep"},"attachment_retention_days":30}
        }))
        .await
        .status(),
        StatusCode::OK
    );
    let limits = value(
        f.request(
            "GET",
            "/api/ycall/attachments/lobby-voice",
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    assert_eq!(limits["limits"]["max_bytes"], 1024);
    assert_eq!(limits["limits"]["upload_bps"], 4096);
    assert_eq!(limits["limits"]["download_bps"], 4096);
    let response = f
        .request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/message.txt",
            &f.token,
            Body::from("message attachment"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let entry = value(response).await;
    let id = entry["id"].as_str().unwrap().to_owned();
    assert!(post_attachment(&mut f.socket, &id, "publish-with-attach").await);
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/denied.txt",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let link = value(
        f.request(
            "POST",
            &format!("/api/ycall/attachments/lobby-voice/{id}/ticket"),
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await;
    let downloaded = f
        .request("GET", link["path"].as_str().unwrap(), "", Body::empty())
        .await;
    assert_eq!(downloaded.status(), StatusCode::OK);
    assert_eq!(
        &downloaded.into_body().collect().await.unwrap().to_bytes()[..],
        b"message attachment"
    );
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
    assert!(page["files"].as_array().unwrap().is_empty());
    let response = f
        .request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/oversize.bin",
            &f.token,
            Body::from(vec![0; 1025]),
        )
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("请上传到频道文件"));
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":false,"attach_files":true,"upload":true,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/no-text.bin",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let file = value(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/allowed.txt",
            &f.token,
            Body::from("x"),
        )
        .await,
    )
    .await;
    assert!(file["created"].as_i64().unwrap() > 0);
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":false,"upload":true,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/no-attach-again.bin",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let file = value(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/allowed-again.txt",
            &f.token,
            Body::from("x"),
        )
        .await,
    )
    .await;
    assert!(file["created"].as_i64().unwrap() > 0);
    f.close().await;
}

#[tokio::test]
async fn attachment_permission_matrix_is_separate_from_text_and_upload() {
    let mut f = Fixture::new().await;
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":true,"upload":false,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    let never = value(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/never.txt",
            &f.token,
            Body::from("ok"),
        )
        .await,
    )
    .await;
    let never_id = never["id"].as_str().unwrap().to_owned();
    let (ok, published) = attachment_request(&mut f.socket, &never_id, "publish-allowed").await;
    assert!(ok && published);
    let retry = value(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/retry.txt",
            &f.token,
            Body::from("retry"),
        )
        .await,
    )
    .await;
    let retry_id = retry["id"].as_str().unwrap().to_owned();

    // Text on, AttachFiles off: attachments denied; channel file Upload still works.
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":false,"upload":true,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/no-attach.bin",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let (ok, published) = attachment_request(&mut f.socket, &retry_id, "publish-no-attach").await;
    assert!(!ok && !published, "publishing needs AttachFiles");
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/upload-only.txt",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::OK
    );

    // AttachFiles on, Text off: both attachment upload and publish need Text.
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":false,"attach_files":true,"upload":true,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall/attachments/lobby-voice",
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/no-text.bin",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let (ok, published) = attachment_request(&mut f.socket, &retry_id, "publish-no-text").await;
    assert!(!ok && !published, "publishing needs Text");
    f.socket
        .send(Message::Text(
            json!({"type":"text","request":"text-no-text","text":"denied"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        match event(&mut f.socket).await {
            Event::Text { .. } => panic!("text must not broadcast without Text"),
            Event::Result { request, ok, .. } if request == "text-no-text" => {
                assert!(!ok);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/upload-with-text-off.txt",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Restore both: the previously denied attachment can now be published once.
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":true,"upload":false,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    let (ok, published) = attachment_request(&mut f.socket, &retry_id, "publish-retry").await;
    assert!(ok && published);
    assert_eq!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/denied-again.txt",
            &f.token,
            Body::from("x")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    f.close().await;
}

#[tokio::test]
async fn attachments_share_file_upload_and_download_bandwidth() {
    let mut f = Fixture::new().await;
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":true,"upload":true,"download":true})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.admin(
            json!({"type":"file_limits","limits":{"max_bytes":65536,"upload_bps":65536,"download_bps":65536}})
        )
        .await
        .status(),
        StatusCode::OK
    );
    let channel_bytes = vec![b'c'; 32 * 1024];
    let attachment_bytes = vec![b'a'; 32 * 1024];
    let upload_start = std::time::Instant::now();
    let (channel, attachment) = tokio::join!(
        f.request(
            "PUT",
            "/api/ycall/files/lobby-voice/shared.bin",
            &f.token,
            Body::from(channel_bytes.clone())
        ),
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/shared.bin",
            &f.token,
            Body::from(attachment_bytes.clone())
        )
    );
    assert_eq!(channel.status(), StatusCode::OK);
    assert_eq!(attachment.status(), StatusCode::OK);
    assert!(
        upload_start.elapsed() >= Duration::from_millis(500),
        "attachment uploads must share the channel-file upload limiter"
    );
    let channel_entry = value(channel).await;
    let attachment_entry = value(attachment).await;
    let channel_id = channel_entry["id"].as_str().unwrap().to_owned();
    let attachment_id = attachment_entry["id"].as_str().unwrap().to_owned();
    assert!(post_attachment(&mut f.socket, &attachment_id, "publish-bandwidth").await);
    let channel_link = f.ticket(&f.token, &channel_id).await;
    let attachment_link = value(
        f.request(
            "POST",
            &format!("/api/ycall/attachments/lobby-voice/{attachment_id}/ticket"),
            &f.token,
            Body::empty(),
        )
        .await,
    )
    .await["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let download_start = std::time::Instant::now();
    let (channel_body, attachment_body) = tokio::join!(
        async {
            f.request("GET", &channel_link, "", Body::empty())
                .await
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        },
        async {
            f.request("GET", &attachment_link, "", Body::empty())
                .await
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        }
    );
    assert!(
        download_start.elapsed() >= Duration::from_millis(500),
        "attachment downloads must share the channel-file download limiter"
    );
    assert_eq!(channel_body.as_ref(), channel_bytes.as_slice());
    assert_eq!(attachment_body.as_ref(), attachment_bytes.as_slice());
    f.close().await;
}

#[tokio::test]
async fn attachment_publish_shares_the_text_message_rate_limit() {
    let mut f = Fixture::new().await;
    assert_eq!(
        f.group_rights(
            &f.uid,
            json!({"speak":true,"text":true,"attach_files":true,"upload":false,"download":false})
        )
        .await
        .status(),
        StatusCode::OK
    );
    let entry = value(
        f.request(
            "PUT",
            "/api/ycall/attachments/lobby-voice/limited-publish.txt",
            &f.token,
            Body::from("x"),
        )
        .await,
    )
    .await;
    let id = entry["id"].as_str().unwrap().to_owned();
    for index in 0..5 {
        let request = format!("burst-{index}");
        f.socket
            .send(Message::Text(
                json!({"type":"text","request":request,"text":format!("message {index}")})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        loop {
            if let Event::Result {
                request: key,
                ok,
                message,
            } = event(&mut f.socket).await
            {
                if key == request {
                    assert!(ok, "{message}");
                    break;
                }
            }
        }
    }
    f.socket
        .send(Message::Text(
            json!({"type":"attachment","request":"limited-publish","file":id})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        match event(&mut f.socket).await {
            Event::Attachment { .. } => panic!("rate-limited attachment was published"),
            Event::Result {
                request,
                ok,
                message,
            } if request == "limited-publish" => {
                assert!(!ok);
                assert!(message.contains("发送过于频繁"), "{message}");
                break;
            }
            _ => {}
        }
    }
    let db = rusqlite::Connection::open(&f.app.config.database).unwrap();
    let published: bool = db
        .query_row(
            "SELECT published=1 FROM attachments WHERE id=?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        !published,
        "rate-limited publish must not mark the attachment"
    );
    f.close().await;
}

#[tokio::test]
async fn upload_and_message_revocations_cancel_only_their_own_streams() {
    let f = Fixture::new().await;
    for revoke in ["upload", "text", "attach_files"] {
        assert_eq!(
            f.group_rights(
                &f.uid,
                json!({"speak":true,"text":true,"attach_files":true,"upload":true,"download":false})
            )
            .await
            .status(),
            StatusCode::OK
        );
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(2);
        let stream =
            futures::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) });
        let service = router(f.app.clone());
        let token = f.token.clone();
        let name = format!("revoke-{revoke}.bin");
        let upload_name = name.clone();
        let request = tokio::spawn(async move {
            service
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!("/api/ycall/attachments/lobby-voice/{upload_name}"))
                        .header("authorization", format!("Bearer {token}"))
                        .header("origin", "http://localhost:5173")
                        .body(Body::from_stream(stream))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tx.send(Ok(axum::body::Bytes::from_static(b"first")))
            .await
            .unwrap();
        let db = rusqlite::Connection::open(&f.app.config.database).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM attachments WHERE name=?1)",
                        [name.as_str()],
                        |r| r.get::<_, bool>(0),
                    )
                    .unwrap()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let grant = match revoke {
            "upload" => {
                json!({"speak":true,"text":true,"attach_files":true,"upload":false,"download":false})
            }
            "text" => {
                json!({"speak":true,"text":false,"attach_files":true,"upload":false,"download":false})
            }
            "attach_files" => {
                json!({"speak":true,"text":true,"attach_files":false,"upload":false,"download":false})
            }
            _ => unreachable!(),
        };
        assert_eq!(f.group_rights(&f.uid, grant).await.status(), StatusCode::OK);
        drop(tx);
        let response = tokio::time::timeout(Duration::from_secs(3), request)
            .await
            .unwrap()
            .unwrap();
        let expected_ok = revoke == "upload";
        assert_eq!(
            response.status(),
            if expected_ok {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
        let present: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM attachments WHERE name=?1 AND ready=1)",
                [name.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(present, expected_ok);
    }
    f.close().await;
}

#[tokio::test]
async fn channel_groups_separate_file_listing_upload_rename_and_cancel_revoked_streams() {
    use ycall_server::store::AdminActor;
    let f = Fixture::new().await;
    assert_eq!(f.admin(json!({"type":"save_group","config":{"id":null,"kind":"channel","name":"file worker","capabilities":["view_channel","join_voice","upload","rename_files"],"assignable":[]}})).await.status(),StatusCode::OK);
    let group = f
        .app
        .store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|g| g.name == "file worker")
        .unwrap()
        .id;
    assert_eq!(
        f.admin(json!({"type":"channel_group","uid":f.uid,"channel":"lobby-voice","group":group}))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall/files/lobby-voice",
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall/upload-limits/lobby-voice",
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::OK
    );
    let r = f
        .request(
            "PUT",
            "/api/ycall/files/lobby-voice/original.txt",
            &f.token,
            Body::from("preserved bytes"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    let id = value(r).await["id"].as_str().unwrap().to_owned();
    let rename = |name: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/ycall/files/lobby-voice/{id}/rename"))
            .header("authorization", format!("Bearer {}", f.token))
            .header("origin", "http://localhost:5173")
            .header("content-type", "application/json")
            .body(Body::from(json!({"name":name}).to_string()))
            .unwrap()
    };
    assert_eq!(
        router(f.app.clone())
            .oneshot(rename("new.txt"))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        std::fs::read(f.file_root().join(&id)).unwrap(),
        b"preserved bytes"
    );
    assert_eq!(
        router(f.app.clone())
            .oneshot(rename("../escape"))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(2);
    let stream =
        futures::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) });
    let service = router(f.app.clone());
    let token = f.token.clone();
    let pending = tokio::spawn(async move {
        service
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/ycall/files/lobby-voice/pending.bin")
                    .header("authorization", format!("Bearer {token}"))
                    .header("origin", "http://localhost:5173")
                    .body(Body::from_stream(stream))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    tx.send(Ok(axum::body::Bytes::from_static(b"first")))
        .await
        .unwrap();
    f.wait_pending(1).await;
    assert_eq!(f.admin(json!({"type":"save_group","config":{"id":group,"kind":"channel","name":"file worker","capabilities":["view_channel","join_voice"],"assignable":[]}})).await.status(),StatusCode::OK);
    let response = tokio::time::timeout(Duration::from_secs(3), pending)
        .await
        .expect("group revoke must cancel without caller EOF")
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    drop(tx);
    assert_eq!(
        router(f.app.clone())
            .oneshot(rename("stale.txt"))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall/upload-limits/lobby-voice",
            &f.token,
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(f.pending_count(), 0);
    f.close().await;
}
