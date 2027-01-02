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
    protocol::{Event, FileEntry, HistoryMessage, ServerSettings, TextScope},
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
    assert!(chat_history, "new servers advertise chat history");
    let audience = url.trim_end_matches("/api/ycall/ws");
    let signature: Signature = key.sign(identity::challenge(&server, &nonce, audience).as_bytes());
    socket
        .send(Message::Text(
            json!({
                "type":"auth","version":1,"audience":audience,"public_key":public,
                "signature":STANDARD.encode(signature.to_bytes()),"nickname":"attachment-test","password":""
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

struct Page {
    scope: TextScope,
    channel: Option<String>,
    messages: Vec<HistoryMessage>,
    next: Option<String>,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite3");
        let store = Store::open(&path).unwrap();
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
        let fixture = Self {
            _dir: dir,
            app,
            socket,
            token,
            uid,
            administrator: tokio::sync::Mutex::new(administrator),
            task,
        };
        fixture
            .group_rights(
                &fixture.uid,
                json!({"speak":true,"text":true,"attach_files":true,"upload":true,"download":true,"delete_files":false}),
            )
            .await;
        fixture
    }

    async fn request_with(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Body,
        headers: &[(&str, &str)],
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("origin", "http://localhost:5173");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        router(self.app.clone())
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn request(&self, method: &str, path: &str, token: &str, body: Body) -> Response {
        self.request_with(method, path, token, body, &[]).await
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

    async fn group_rights(&self, uid: &str, rights: Value) {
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
        let response = self
            .admin(json!({"type":"save_group","config":{"id":id,"kind":"server","name":uid,"capabilities":capabilities,"assignable":[]}}))
            .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            value(response).await
        );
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
        let response = self
            .admin(json!({"type":"server_groups","uid":uid,"groups":[group.id]}))
            .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            value(response).await
        );
    }

    async fn upload(&self, name: &str, bytes: Vec<u8>, content_type: Option<&str>) -> Response {
        let path = format!("/api/ycall/attachments/lobby-voice/{name}");
        let headers: Vec<(&str, &str)> = content_type
            .map(|value| vec![("content-type", value)])
            .unwrap_or_default();
        self.request_with("PUT", &path, &self.token, Body::from(bytes), &headers)
            .await
    }

    async fn preview(&self, id: &str) -> Response {
        self.request(
            "GET",
            &format!("/api/ycall/attachments/lobby-voice/{id}/preview"),
            &self.token,
            Body::empty(),
        )
        .await
    }

    async fn thumbnail(&self, id: &str) -> Response {
        self.request(
            "GET",
            &format!("/api/ycall/attachments/lobby-voice/{id}/thumbnail"),
            &self.token,
            Body::empty(),
        )
        .await
    }

    async fn download_original(&self, id: &str) -> Response {
        let ticket = value(
            self.request(
                "POST",
                &format!("/api/ycall/attachments/lobby-voice/{id}/ticket"),
                &self.token,
                Body::empty(),
            )
            .await,
        )
        .await;
        let path = ticket["path"].as_str().unwrap().to_owned();
        self.request("GET", &path, "", Body::empty()).await
    }

    async fn publish(
        &mut self,
        id: &str,
        text: &str,
        request: &str,
    ) -> (bool, String, Option<FileEntry>) {
        self.socket
            .send(Message::Text(
                json!({"type":"attachment","request":request,"file":id,"text":text})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let mut file = None;
        loop {
            match event(&mut self.socket).await {
                Event::Attachment { file: f, .. } if f.id == id => file = Some(f),
                Event::Result {
                    request: r,
                    ok,
                    message,
                } if r == request => return (ok, message, file),
                _ => {}
            }
        }
    }

    async fn history(
        &mut self,
        scope: &str,
        before: Option<&str>,
        limit: Option<u16>,
        request: &str,
    ) -> (bool, String, Option<Page>) {
        let mut command = json!({"type":"history","request":request,"scope":scope});
        if let Some(before) = before {
            command["before"] = json!(before);
        }
        if let Some(limit) = limit {
            command["limit"] = json!(limit);
        }
        self.socket
            .send(Message::Text(command.to_string().into()))
            .await
            .unwrap();
        let mut page = None;
        loop {
            match event(&mut self.socket).await {
                Event::History {
                    request: r,
                    scope,
                    channel,
                    messages,
                    next,
                } if r == request => {
                    page = Some(Page {
                        scope,
                        channel,
                        messages,
                        next,
                    });
                }
                Event::Result {
                    request: r,
                    ok,
                    message,
                } if r == request => return (ok, message, page),
                _ => {}
            }
        }
    }

    async fn server_settings(&self) -> (bool, String, Option<ServerSettings>) {
        let mut socket = self.administrator.lock().await;
        let request = "attachment-settings".to_owned();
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
                    settings: value,
                } if r == request => settings = Some(value),
                Event::Result {
                    request: r,
                    ok,
                    message,
                } if r == request => return (ok, message, settings),
                _ => {}
            }
        }
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.app.config.database).unwrap()
    }

    fn object_ids(&self) -> Vec<String> {
        let mut root = self.app.config.database.as_os_str().to_owned();
        root.push(".files");
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name != ".lock" {
                ids.push(name);
            }
        }
        ids.sort();
        ids
    }

    fn attachment_ids(&self) -> Vec<String> {
        let mut ids = self
            .db()
            .prepare("SELECT id FROM attachments ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        ids.sort();
        ids
    }

    async fn close(mut self) {
        self.socket.close(None).await.unwrap();
        self.administrator.get_mut().close(None).await.unwrap();
        self.app.drain().await.unwrap();
        self.task.await.unwrap();
    }
}

fn jpeg_with_exif_orientation_6_and_gps(data: &[u8]) -> Vec<u8> {
    assert!(data.starts_with(&[0xFF, 0xD8]));
    // Little-endian TIFF: IFD0 has Orientation=6 (rotate 90 CW) and a GPS IFD
    // pointer; the GPS IFD contains GPSLatitudeRef='N'. The exact GPS values are
    // not needed: the test checks that the segment is present in the original
    // download and absent from the re-encoded thumbnail.
    let tiff: Vec<u8> = vec![
        b'I', b'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00, // header, IFD0 offset 8
        0x02, 0x00, // two IFD0 entries
        0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00,
        0x00, // Orientation=6
        0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x26, 0x00, 0x00,
        0x00, // GPS IFD at 38
        0x00, 0x00, 0x00, 0x00, // next IFD
        0x01, 0x00, // one GPS entry
        0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, b'N', 0x00, 0x00,
        0x00, // GPSLatitudeRef
        0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(tiff.len(), 56);
    let mut out = Vec::new();
    out.extend_from_slice(&data[..2]);
    out.extend_from_slice(&[0xFF, 0xE1]);
    out.extend_from_slice(&((2 + 6 + tiff.len()) as u16).to_be_bytes());
    out.extend_from_slice(b"Exif\0\0");
    out.extend_from_slice(&tiff);
    out.extend_from_slice(&data[2..]);
    out
}

fn jpeg_40x20() -> Vec<u8> {
    let image = image::RgbImage::from_fn(40, 20, |x, _| {
        if x < 20 {
            image::Rgb([255, 0, 0])
        } else {
            image::Rgb([0, 0, 255])
        }
    });
    let mut encoded = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(image)
        .write_to(&mut encoded, image::ImageFormat::Jpeg)
        .unwrap();
    encoded.into_inner()
}

fn png(bytes_width: u32, bytes_height: u32, rgba: bool) -> Vec<u8> {
    let mut encoded = std::io::Cursor::new(Vec::new());
    if rgba {
        let image = image::RgbaImage::from_fn(bytes_width, bytes_height, |x, _| {
            if x < bytes_width / 2 {
                image::Rgba([255, 0, 0, 0])
            } else {
                image::Rgba([0, 255, 0, 255])
            }
        });
        image::DynamicImage::ImageRgba8(image)
            .write_to(&mut encoded, image::ImageFormat::Png)
            .unwrap();
    } else {
        let image = image::RgbImage::from_fn(bytes_width, bytes_height, |x, y| {
            if (x + y) % 2 == 0 {
                image::Rgb([255, 0, 0])
            } else {
                image::Rgb([0, 0, 255])
            }
        });
        image::DynamicImage::ImageRgb8(image)
            .write_to(&mut encoded, image::ImageFormat::Png)
            .unwrap();
    }
    encoded.into_inner()
}

fn animated_gif() -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let mut encoder = image::codecs::gif::GifEncoder::new(&mut bytes);
        let red = image::RgbaImage::from_pixel(80, 60, image::Rgba([255, 0, 0, 255]));
        let blue = image::RgbaImage::from_pixel(80, 60, image::Rgba([0, 0, 255, 255]));
        encoder
            .encode_frame(image::Frame::from_parts(
                red,
                0,
                0,
                image::Delay::from_numer_denom_ms(100, 1),
            ))
            .unwrap();
        encoder
            .encode_frame(image::Frame::from_parts(
                blue,
                0,
                0,
                image::Delay::from_numer_denom_ms(100, 1),
            ))
            .unwrap();
    }
    bytes
}

fn webp_64x48() -> Vec<u8> {
    let image = image::RgbaImage::from_fn(64, 48, |x, y| {
        if (x + y) % 2 == 0 {
            image::Rgba([10, 200, 30, 255])
        } else {
            image::Rgba([200, 20, 180, 255])
        }
    });
    let mut bytes = Vec::new();
    let encoder = image::codecs::webp::WebPEncoder::new_lossless(&mut bytes);
    encoder
        .encode(image.as_raw(), 64, 48, image::ExtendedColorType::Rgba8)
        .unwrap();
    bytes
}

fn ftyp(major: &[u8; 4], compatible: &[&[u8; 4]]) -> Vec<u8> {
    let size = 16 + compatible.len() * 4;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(size as u32).to_be_bytes());
    bytes.extend_from_slice(b"ftyp");
    bytes.extend_from_slice(major);
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    for brand in compatible {
        bytes.extend_from_slice(*brand);
    }
    bytes
}

#[tokio::test]
async fn jpeg_thumbnail_applies_orientation_strips_exif_and_original_download_keeps_bytes() {
    let mut f = Fixture::new().await;
    let original = jpeg_with_exif_orientation_6_and_gps(&jpeg_40x20());
    assert!(original.windows(6).any(|w| w == b"Exif\0\0"));

    // Filename and client Content-Type are deliberately misleading: only bytes count.
    let response = f
        .upload("photo.bin", original.clone(), Some("text/plain"))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let entry = value(response).await;
    let id = entry["id"].as_str().unwrap().to_owned();
    assert_eq!(entry["kind"], "image");
    assert_eq!(entry["mime"], "image/jpeg");
    // Orientation 6 rotates 40x20 into 20x40; metadata records oriented pixels.
    assert_eq!(entry["width"], 20);
    assert_eq!(entry["height"], 40);
    assert_eq!(entry["thumbnail"]["width"], 20);
    assert_eq!(entry["thumbnail"]["height"], 40);
    assert_eq!(entry["thumbnail"]["mime"], "image/jpeg");
    assert_eq!(entry["size"], original.len());
    assert!(entry["created"].as_i64().unwrap() > 0);

    let (ok, message, published) = f.publish(&id, "带说明的图片", "publish-exif").await;
    assert!(ok, "{message}");
    let published = published.expect("live attachment event");
    assert_eq!(published.kind.as_ref().unwrap().as_str(), "image");
    assert_eq!(published.mime.as_deref(), Some("image/jpeg"));
    assert_eq!((published.width, published.height), (Some(20), Some(40)));
    let (ok, message, page) = f.history("channel", None, None, "history-exif").await;
    assert!(ok, "{message}");
    let page = page.unwrap();
    assert_eq!(page.scope, TextScope::Channel);
    assert_eq!(page.channel.as_deref(), Some("lobby-voice"));
    assert_eq!(page.next, None);
    assert_eq!(page.messages.len(), 1);
    assert_eq!(page.messages[0].text, "带说明的图片");
    let attachment = page.messages[0].attachment.as_ref().unwrap();
    assert_eq!(attachment.id, id);
    assert_eq!(attachment.kind, published.kind);
    assert_eq!(attachment.mime, published.mime);
    assert_eq!(attachment.thumbnail, published.thumbnail);

    let preview = f.preview(&id).await;
    assert_eq!(preview.status(), StatusCode::OK);
    assert_eq!(preview.headers()["content-type"], "image/jpeg");
    let preview_bytes = preview.into_body().collect().await.unwrap().to_bytes();
    assert_ne!(preview_bytes.as_ref(), original.as_slice());
    assert!(
        !preview_bytes.windows(6).any(|w| w == b"Exif\0\0"),
        "thumbnail must not carry EXIF"
    );
    let thumbnail = f.thumbnail(&id).await;
    assert_eq!(thumbnail.status(), StatusCode::OK);
    assert_eq!(thumbnail.headers()["content-type"], "image/jpeg");
    let thumbnail_bytes = thumbnail.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        preview_bytes, thumbnail_bytes,
        "/preview serves the same thumbnail"
    );
    let decoded = image::load_from_memory(&thumbnail_bytes).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (20, 40));
    let rgb = decoded.to_rgb8();
    // Rotate90 turns the original left-red half into the top half.
    let top = rgb.get_pixel(10, 5).0;
    let bottom = rgb.get_pixel(10, 35).0;
    assert!(top[0] > 180 && top[1] < 90 && top[2] < 90, "top: {top:?}");
    assert!(bottom[2] > 180 && bottom[0] < 90, "bottom: {bottom:?}");

    let original_response = f.download_original(&id).await;
    assert_eq!(original_response.status(), StatusCode::OK);
    assert_eq!(
        original_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        original.as_slice(),
        "original attachment download preserves bytes, including EXIF"
    );

    let db = f.db();
    let row: (String, String, Option<u32>, Option<u32>, i64, i64, i64) = db
        .query_row(
            "SELECT kind,mime,width,height,ready,published,legacy FROM attachments WHERE id=?1",
            [&id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        row,
        (
            "image".into(),
            "image/jpeg".into(),
            Some(20),
            Some(40),
            1,
            1,
            0
        )
    );
    let thumb: (String, i64, i64, usize) = db
        .query_row(
            "SELECT mime,width,height,length(bytes) FROM attachment_thumbnails WHERE attachment_id=?1",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? as usize)),
        )
        .unwrap();
    assert_eq!(thumb.0, "image/jpeg");
    assert_eq!((thumb.1, thumb.2), (20, 40));
    assert_eq!(thumb.3, thumbnail_bytes.len());
    f.close().await;
}

#[tokio::test]
async fn png_alpha_stays_png_gif_uses_first_frame_and_webp_is_detected_by_content() {
    let mut f = Fixture::new().await;

    // Large RGBA PNG downscales to 512x256 and keeps transparency in a PNG thumbnail.
    let big = png(600, 300, true);
    let response = f
        .upload(
            "transparent.dat",
            big.clone(),
            Some("application/octet-stream"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let entry = value(response).await;
    let big_id = entry["id"].as_str().unwrap().to_owned();
    assert_eq!(entry["mime"], "image/png");
    assert_eq!(
        (entry["width"].as_u64(), entry["height"].as_u64()),
        (Some(600), Some(300))
    );
    assert_eq!(
        (
            entry["thumbnail"]["width"].as_u64(),
            entry["thumbnail"]["height"].as_u64()
        ),
        (Some(512), Some(256))
    );

    // Small opaque PNG is re-encoded as JPEG without upscaling.
    let small = png(8, 6, false);
    let response = f.upload("small.png", small.clone(), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let small_entry = value(response).await;
    let small_id = small_entry["id"].as_str().unwrap().to_owned();
    assert_eq!(small_entry["mime"], "image/png");
    assert_eq!(small_entry["thumbnail"]["mime"], "image/jpeg");
    assert_eq!(
        (
            small_entry["thumbnail"]["width"].as_u64(),
            small_entry["thumbnail"]["height"].as_u64()
        ),
        (Some(8), Some(6))
    );

    // Animated GIF: only the first (red) frame becomes the thumbnail.
    let gif = animated_gif();
    let response = f.upload("anim.png", gif.clone(), Some("image/png")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let gif_entry = value(response).await;
    let gif_id = gif_entry["id"].as_str().unwrap().to_owned();
    assert_eq!(gif_entry["mime"], "image/gif");
    assert_eq!(
        (gif_entry["width"].as_u64(), gif_entry["height"].as_u64()),
        (Some(80), Some(60))
    );

    // WebP content with a .png name and PNG Content-Type is still WebP.
    let webp = webp_64x48();
    let response = f
        .upload("really.png", webp.clone(), Some("image/png"))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let webp_entry = value(response).await;
    let webp_id = webp_entry["id"].as_str().unwrap().to_owned();
    assert_eq!(webp_entry["mime"], "image/webp");
    assert_eq!(
        (webp_entry["width"].as_u64(), webp_entry["height"].as_u64()),
        (Some(64), Some(48))
    );

    for (id, text, request) in [
        (&big_id, "png-alpha", "publish-png"),
        (&small_id, "png-small", "publish-small"),
        (&gif_id, "gif-first-frame", "publish-gif"),
        (&webp_id, "webp", "publish-webp"),
    ] {
        let (ok, message, published) = f.publish(id, text, request).await;
        assert!(ok, "{message}");
        assert!(published.is_some());
    }

    let preview = f.preview(&big_id).await;
    assert_eq!(preview.status(), StatusCode::OK);
    assert_eq!(preview.headers()["content-type"], "image/png");
    let bytes = preview.into_body().collect().await.unwrap().to_bytes();
    let decoded = image::load_from_memory(&bytes).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (512, 256));
    let rgba = decoded.to_rgba8();
    assert!(
        rgba.get_pixel(4, 4).0[3] < 64,
        "transparent half stays transparent"
    );
    assert!(
        rgba.get_pixel(500, 4).0[3] > 200,
        "opaque half stays opaque"
    );

    let gif_preview = f.preview(&gif_id).await;
    assert_eq!(gif_preview.status(), StatusCode::OK);
    let gif_type = gif_preview.headers()["content-type"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        gif_type == "image/png" || gif_type == "image/jpeg",
        "{gif_type}"
    );
    let gif_bytes = gif_preview.into_body().collect().await.unwrap().to_bytes();
    let gif_frame = image::load_from_memory(&gif_bytes).unwrap().to_rgb8();
    assert_eq!((gif_frame.width(), gif_frame.height()), (80, 60));
    let center = gif_frame.get_pixel(40, 30).0;
    assert!(
        center[0] > 150 && center[1] < 120 && center[2] < 120,
        "first frame should be red, got {center:?}"
    );

    let webp_preview = f.preview(&webp_id).await;
    assert_eq!(webp_preview.status(), StatusCode::OK);
    let webp_bytes = webp_preview.into_body().collect().await.unwrap().to_bytes();
    let webp_image = image::load_from_memory(&webp_bytes).unwrap();
    assert_eq!((webp_image.width(), webp_image.height()), (64, 48));

    // Original bytes are never rewritten or re-encoded.
    let original = f.download_original(&webp_id).await;
    assert_eq!(original.status(), StatusCode::OK);
    assert_eq!(
        original
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        webp.as_slice()
    );
    f.close().await;
}

#[tokio::test]
async fn video_and_generic_files_download_only_without_thumbnails() {
    let mut f = Fixture::new().await;
    let mp4 = ftyp(b"isom", &[b"isom", b"mp42"]);
    let mov = ftyp(b"qt  ", &[b"qt  "]);
    let heic = ftyp(b"heic", &[b"mif1", b"heic"]);
    // EBML header with a WebM DocType; Matroska has no webm bytes and is generic.
    let mut webm = vec![0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01];
    webm.extend_from_slice(b"webm");
    let mut matroska = vec![0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01];
    matroska.extend_from_slice(b"matroska");
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>".to_vec();
    let html = b"<!doctype html><html><body>not an image</body></html>".to_vec();

    let cases = vec![
        (
            "clip.jpg",
            mp4.clone(),
            Some("image/jpeg"),
            "video",
            "video/mp4",
        ),
        ("movie.bin", mov.clone(), None, "video", "video/quicktime"),
        ("walk.webm", webm.clone(), None, "video", "video/webm"),
        (
            "not-video.webm",
            matroska.clone(),
            None,
            "file",
            "application/octet-stream",
        ),
        (
            "photo.jpg",
            heic.clone(),
            Some("image/jpeg"),
            "file",
            "application/octet-stream",
        ),
        (
            "image.png",
            svg.clone(),
            Some("image/png"),
            "file",
            "application/octet-stream",
        ),
        (
            "note.svg",
            html.clone(),
            Some("image/svg+xml"),
            "file",
            "application/octet-stream",
        ),
    ];
    let mut ids = Vec::new();
    for (name, bytes, content_type, expected_kind, mime) in cases {
        let response = f.upload(name, bytes, content_type).await;
        assert_eq!(response.status(), StatusCode::OK, "{name}");
        let entry = value(response).await;
        let id = entry["id"].as_str().unwrap().to_owned();
        assert_eq!(entry["mime"], mime, "{name}");
        assert!(
            entry.get("thumbnail").is_none(),
            "{name} must not have a thumbnail"
        );
        assert!(
            entry.get("width").is_none(),
            "{name} must not have image dimensions"
        );
        let kind = entry["kind"].as_str().unwrap();
        assert_eq!(kind, expected_kind, "{name}");
        ids.push(id);
    }

    // Publish all seven; the token bucket bursts 5 then refills 2/second.
    for (index, id) in ids.iter().enumerate() {
        if index == 5 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let (ok, message, _) = f
            .publish(id, &format!("case-{index}"), &format!("publish-{index}"))
            .await;
        assert!(ok, "{message}");
    }
    let (ok, message, page) = f.history("channel", None, None, "history-files").await;
    assert!(ok, "{message}");
    let page = page.unwrap();
    assert_eq!(page.messages.len(), 7);
    let kinds: Vec<_> = page
        .messages
        .iter()
        .map(|m| m.attachment.as_ref().unwrap().kind)
        .collect();
    // Newest first: HTML, SVG, HEIC and Matroska are generic files; then the
    // three video containers (oldest is MP4).
    assert_eq!(
        kinds,
        vec![
            Some(ycall_server::protocol::AttachmentKind::File),
            Some(ycall_server::protocol::AttachmentKind::File),
            Some(ycall_server::protocol::AttachmentKind::File),
            Some(ycall_server::protocol::AttachmentKind::File),
            Some(ycall_server::protocol::AttachmentKind::Video),
            Some(ycall_server::protocol::AttachmentKind::Video),
            Some(ycall_server::protocol::AttachmentKind::Video),
        ]
    );
    let video_attachment = page.messages[6].attachment.as_ref().unwrap();
    assert_eq!(video_attachment.mime.as_deref(), Some("video/mp4"));
    assert_eq!(video_attachment.thumbnail, None);
    assert_eq!(
        (video_attachment.width, video_attachment.height),
        (None, None)
    );

    let mp4_id = &ids[0];
    assert_eq!(f.thumbnail(mp4_id).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        f.preview(mp4_id).await.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let original = f.download_original(mp4_id).await;
    assert_eq!(original.status(), StatusCode::OK);
    assert_eq!(
        original
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        mp4.as_slice()
    );
    let svg_id = &ids[5];
    assert_eq!(
        f.preview(svg_id).await.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(f.thumbnail(svg_id).await.status(), StatusCode::NOT_FOUND);
    let original = f.download_original(svg_id).await;
    assert_eq!(
        original
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        svg.as_slice(),
        "SVG is stored as opaque bytes and never inlined"
    );
    f.close().await;
}

#[tokio::test]
async fn attachment_size_limit_comes_from_chat_settings_and_rejections_leave_no_artifacts() {
    let f = Fixture::new().await;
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
    assert_eq!(limits["limits"]["max_bytes"], 25 * 1024 * 1024);
    assert_eq!(limits["limits"]["upload_bps"], 0);
    assert_eq!(limits["limits"]["download_bps"], 0);

    let response = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{"attachment_max_bytes":1024,"text_retention":{"mode":"keep"},"attachment_retention_days":30}
        }))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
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

    // Exactly at the limit is accepted.
    let response = f.upload("exact.bin", vec![7; 1024], None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let exact = value(response).await;
    assert_eq!(exact["size"], 1024);
    assert_eq!(exact["kind"], "file");

    // Over the limit (streamed, no Content-Length header) is rejected clearly.
    let before_objects = f.object_ids();
    let response = f.upload("too-big.bin", vec![0; 1025], None).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body = value(response).await;
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("请上传到频道文件"),
        "{body}"
    );
    assert_eq!(
        f.object_ids(),
        before_objects,
        "oversized upload leaves no object"
    );
    let big_rows: u32 = f
        .db()
        .query_row(
            "SELECT COUNT(*) FROM attachments WHERE name='too-big.bin'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(big_rows, 0, "oversized upload leaves no attachment row");

    // Oversized declared Content-Length is rejected before the body is consumed.
    let response = f
        .request_with(
            "PUT",
            "/api/ycall/attachments/lobby-voice/declared.bin",
            &f.token,
            Body::from(vec![0; 1025]),
            &[("content-length", "1025")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(value(response).await["message"]
        .as_str()
        .unwrap()
        .contains("请上传到频道文件"));
    assert_eq!(f.object_ids(), before_objects);

    // Restore the default limit before testing damaged/over-dimension images so
    // they reach content analysis instead of being rejected by size.
    let response = f
        .admin(json!({
            "type":"chat_settings",
            "settings":{"attachment_max_bytes":26214400,"text_retention":{"mode":"keep"},"attachment_retention_days":30}
        }))
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Corrupt and over-dimension images are rejected instead of becoming "files".
    let before_objects = f.object_ids();
    let corrupt =
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xFF\xD9".to_vec();
    for (name, bytes) in [
        ("broken.jpg", corrupt),
        ("too-wide.png", png(8193, 1, false)),
        ("cut.png", png(64, 64, false)[..40].to_vec()),
    ] {
        let response = f.upload(name, bytes, Some("image/jpeg")).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name}"
        );
        let body = value(response).await;
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("请上传到频道文件"),
            "{name}: {body}"
        );
    }
    assert_eq!(
        f.object_ids(),
        before_objects,
        "rejected images leave no objects"
    );
    let bad_rows: u32 = f
        .db()
        .query_row(
            "SELECT COUNT(*) FROM attachments WHERE name IN ('broken.jpg','too-wide.png','cut.png')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(bad_rows, 0);
    assert_eq!(f.attachment_ids(), before_objects);

    // A valid upload still works after failed attempts, and no untracked file exists.
    let response = f.upload("ok.png", png(12, 8, false), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(f.attachment_ids(), f.object_ids());

    // Invalid settings are rejected atomically and do not change the live limit.
    for settings in [
        json!({"attachment_max_bytes":1023,"text_retention":{"mode":"keep"},"attachment_retention_days":30}),
        json!({"attachment_max_bytes":1073741825,"text_retention":{"mode":"keep"},"attachment_retention_days":30}),
        json!({"attachment_max_bytes":1024,"text_retention":{"mode":"days","days":0},"attachment_retention_days":30}),
        json!({"attachment_max_bytes":1024,"text_retention":{"mode":"recent_per_channel","limit":0},"attachment_retention_days":30}),
        json!({"attachment_max_bytes":1024,"text_retention":{"mode":"keep"},"attachment_retention_days":3651}),
    ] {
        let response = f
            .admin(json!({"type":"chat_settings","settings":settings}))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{settings}");
        let body = value(response).await;
        assert!(!body["message"].as_str().unwrap().is_empty());
    }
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
    assert_eq!(
        limits["limits"]["max_bytes"], 26214400,
        "invalid saves must not change the live limit"
    );
    let audit: i64 = f
        .db()
        .query_row(
            "SELECT COUNT(*) FROM audit WHERE action='chat_settings' AND target='server'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(audit, 2, "both valid settings saves are audited");

    let (ok, message, settings) = f.server_settings().await;
    assert!(ok, "{message}");
    let chat = settings.expect("server settings").chat;
    assert_eq!(chat.attachment_max_bytes, 26214400);
    assert_eq!(chat.attachment_retention_days, 30);
    assert_eq!(
        chat.text_retention,
        ycall_server::protocol::TextRetention::Keep
    );
    f.close().await;
}
