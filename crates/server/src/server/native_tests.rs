use super::*;
use crate::permissions::{GroupInput, GroupKind};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use tokio::task::JoinSet;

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

async fn event(events: &mut mpsc::Receiver<Event>, kind: &str) -> Event {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = events.recv().await.expect("event channel closed");
            if serde_json::to_value(&event).unwrap()["type"] == kind {
                return event;
            }
        }
    })
    .await
    .expect("event timeout")
}

async fn command(app: &Arc<App>, owner: &Arc<Session>, command: Command) -> Result<()> {
    handle(
        app,
        owner,
        PendingCommand {
            command,
            voice_cancel: owner.cancel.child_token(),
        },
    )
    .await
}

async fn fixture() -> (tempfile::TempDir, Arc<App>) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("native.sqlite3");
    let store = Store::open(&path).unwrap();
    store
        .channel(
            AdminActor::Local,
            None,
            "text".into(),
            Some(ChannelKind::Text),
        )
        .await
        .unwrap();
    store
        .channel(
            AdminActor::Local,
            None,
            "other".into(),
            Some(ChannelKind::Voice),
        )
        .await
        .unwrap();
    let app = App::new(
        Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            plaintext_bind: None,
            health_bind: None,
            database: path,
            origins: vec!["http://localhost".into()],
            server_origins: vec!["http://localhost".into()],
            media_bind: "127.0.0.1".parse().unwrap(),
            media_public: None,
            media_port: 0,
            control_timeout: Duration::from_secs(30),
            legacy_clients: Default::default(),
        },
        store,
    )
    .await
    .unwrap();
    (temp, app)
}

async fn member(app: &Arc<App>) -> (SigningKey, Arc<Session>, mpsc::Receiver<Event>) {
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let uid = app
        .store
        .authenticate(public, String::new())
        .await
        .unwrap()
        .uid;
    let channel = app.store.default_channel().await.unwrap();
    let (session, events) =
        admit_legacy(app, "native test".into(), uid, &channel, None, None, None)
            .await
            .unwrap();
    (key, session, events)
}
/// Admit a v2 session directly (the raw-WS tests cover the Auth negotiation).
/// `voice` mirrors what Auth would have verified and passed to `admit`; `None`
/// creates the voice-less v2 state.
async fn v2_member(
    app: &Arc<App>,
    voice: Option<&str>,
) -> (SigningKey, Arc<Session>, mpsc::Receiver<Event>) {
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let uid = app
        .store
        .authenticate(public, String::new())
        .await
        .unwrap()
        .uid;
    let (channel, hash) = match voice {
        Some(channel) => {
            let hash = check_channel_password(app, channel, String::new())
                .await
                .unwrap();
            (Some(channel.to_owned()), hash)
        }
        None => (None, None),
    };
    let (session, events) = admit(
        app,
        "native v2 test".into(),
        uid,
        SessionMode::V2,
        channel.as_deref(),
        hash,
        None,
        None,
    )
    .await
    .unwrap();
    (key, session, events)
}

async fn cleanup(app: Arc<App>) {
    let sessions: Vec<_> = app.hub.lock().await.sessions.values().cloned().collect();
    for session in sessions {
        session.cancel.cancel();
        session.stop_voice().await;
    }
    app.hub.lock().await.sessions.clear();
    app.drain().await.unwrap();
}

struct Client {
    socket: UdpSocket,
    cipher: Cipher,
    proof: Vec<u8>,
}
impl Client {
    async fn connect(
        app: &Arc<App>,
        session: &Arc<Session>,
        events: &mut mpsc::Receiver<Event>,
        key: &SigningKey,
    ) -> Self {
        command(
            app,
            session,
            Command::Voice {
                request: "native".into(),
            },
        )
        .await
        .unwrap();
        let Event::VoiceEndpoint {
            voice,
            protocol,
            address,
            server_key,
            max_datagram,
            max_opus,
            ..
        } = event(events, "voice_endpoint").await
        else {
            unreachable!()
        };
        assert_eq!(protocol, 2);
        assert_eq!(max_datagram, 1200);
        assert_eq!(max_opus, 960);
        let id = Uuid::parse_str(&voice).unwrap();
        let prologue = format!("Ycall/native/v2/{}/{id}", app.server_id);
        let remote = STANDARD.decode(server_key).unwrap();
        let mut handshake = Builder::new(PATTERN.parse().unwrap())
            .remote_public_key(&remote)
            .unwrap()
            .prologue(prologue.as_bytes())
            .unwrap()
            .build_initiator()
            .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        let mut buffer = [0; MAX_DATAGRAM];
        let n = handshake.write_message(&[], &mut buffer).unwrap();
        let mut hello = header(id, 0);
        hello.extend_from_slice(&buffer[..n]);
        socket.send(&hello).await.unwrap();
        let response = receive(&socket).await;
        // Lost handshake response: bounded retransmission returns identical bytes.
        socket.send(&hello).await.unwrap();
        assert_eq!(receive(&socket).await, response);
        handshake
            .read_message(&response[HEADER..], &mut buffer)
            .unwrap();
        let hash = STANDARD.encode(handshake.get_handshake_hash());
        let message = identity::challenge(&app.server_id, &hash, &format!("Ycall/native/v2/{id}"));
        let signature: Signature = key.sign(message.as_bytes());
        let mut auth = vec![AUTH];
        auth.extend_from_slice(key.verifying_key().to_encoded_point(false).as_bytes());
        auth.extend_from_slice(&signature.to_bytes());
        let mut cipher = Cipher::new(id, handshake.into_stateless_transport_mode().unwrap());
        let proof = cipher.seal(&auth).unwrap();
        socket.send(&proof).await.unwrap();
        if identity::key(&STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()))
            .unwrap()
            .0
            == session.member.read().unwrap().uid
        {
            let ready = receive(&socket).await;
            // Lost Ready is recovered with the same ciphertext/nonce, not new encryption.
            socket.send(&proof).await.unwrap();
            assert_eq!(receive(&socket).await, ready);
            assert_eq!(cipher.open(&ready).unwrap().0, vec![READY]);
            let state = event(events, "voice_state").await;
            assert!(matches!(state, Event::VoiceState { state, .. } if state == "connected"));
        }
        Self {
            socket,
            cipher,
            proof,
        }
    }
    async fn send(&mut self, plain: &[u8]) -> Vec<u8> {
        let packet = self.cipher.seal(plain).unwrap();
        self.socket.send(&packet).await.unwrap();
        packet
    }
    async fn audio(&mut self, sequence: u16, marker: u8) -> Vec<u8> {
        let mut plain = vec![AUDIO, CODEC_OPUS];
        plain.extend_from_slice(&sequence.to_be_bytes());
        plain.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
        plain.extend_from_slice(&[0xf8, 0xff, marker]);
        self.send(&plain).await
    }
    async fn recv(&mut self) -> Vec<u8> {
        self.cipher.open(&receive(&self.socket).await).unwrap().0
    }
    async fn barrier(&mut self) {
        self.send(&[PING, 0, 0, 0, 0, 0, 0, 0, 9]).await;
        loop {
            if self.recv().await[0] == PONG {
                break;
            }
        }
    }
}
async fn receive(socket: &UdpSocket) -> Vec<u8> {
    let mut bytes = [0; MAX_DATAGRAM + 1];
    let n = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    bytes[..n].to_vec()
}

#[tokio::test]
async fn native_real_udp_rejects_forgery_replay_and_oversize_without_poisoning_nonce() {
    let (_temp, app) = fixture().await;
    let (key, owner, mut events) = member(&app).await;
    let mut client = Client::connect(&app, &owner, &mut events, &key).await;
    let mut broadcast = app
        .hub
        .lock()
        .await
        .rooms
        .iter()
        .find(|r| r.channel.id == "lobby-voice")
        .unwrap()
        .media
        .subscribe();
    command(
        &app,
        &owner,
        Command::Controls {
            request: "open".into(),
            send: true,
            receive: true,
        },
    )
    .await
    .unwrap();
    let packet = client.audio(1, 7).await;
    let frame = tokio::time::timeout(Duration::from_secs(2), broadcast.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.uid, owner.member.read().unwrap().uid);
    assert_eq!(frame.packet.payload.as_ref(), &[0xf8, 0xff, 7]);
    client.socket.send(&packet).await.unwrap();
    let mut corrupt = packet.clone();
    corrupt[HEADER..HEADER + 8].copy_from_slice(&1_000_000u64.to_be_bytes());
    *corrupt.last_mut().unwrap() ^= 1;
    client.socket.send(&corrupt).await.unwrap();
    let mut too_long = header(client.cipher.id, 2);
    too_long.resize(MAX_DATAGRAM + 10, 0);
    client.socket.send(&too_long).await.unwrap();
    client.barrier().await;
    assert!(broadcast.try_recv().is_err());
    client.audio(2, 8).await;
    let frame = tokio::time::timeout(Duration::from_secs(2), broadcast.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.packet.payload.as_ref(), &[0xf8, 0xff, 8]);
    assert!(app.media.stats.rejected.load(Ordering::Relaxed) >= 2);
    assert!(!client.proof.is_empty());
    cleanup(app).await;
}

#[tokio::test]
async fn native_foreign_identity_cannot_bind_authenticated_control_session() {
    let (_temp, app) = fixture().await;
    let (_key, owner, mut events) = member(&app).await;
    let wrong = SigningKey::random(&mut rand::rngs::OsRng);
    let _client = Client::connect(&app, &owner, &mut events, &wrong).await;
    assert!(
        matches!(event(&mut events, "voice_state").await, Event::VoiceState { state, .. } if state == "failed")
    );
    assert!(app.media.routes.lock().unwrap().is_empty());
    assert!(!owner.cancel.is_cancelled());
    cleanup(app).await;
}

#[tokio::test]
async fn native_fanout_isolates_channels_and_stops_old_routes_on_move_revoke_and_stop() {
    let (_temp, app) = fixture().await;
    let (a_key, a, mut a_events) = member(&app).await;
    let (b_key, b, mut b_events) = member(&app).await;
    let (c_key, c, mut c_events) = member(&app).await;
    let other = app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "other")
        .unwrap()
        .id;
    command(
        &app,
        &c,
        Command::Join {
            request: "other".into(),
            channel: other.clone(),
            password: String::new(),
        },
    )
    .await
    .unwrap();
    let mut sender = Client::connect(&app, &a, &mut a_events, &a_key).await;
    let mut receiver = Client::connect(&app, &b, &mut b_events, &b_key).await;
    let mut isolated = Client::connect(&app, &c, &mut c_events, &c_key).await;
    command(
        &app,
        &a,
        Command::Controls {
            request: "open".into(),
            send: true,
            receive: true,
        },
    )
    .await
    .unwrap();
    sender.audio(1, 31).await;
    let audio = receiver.recv().await;
    assert_eq!(audio[0], AUDIO);
    assert_eq!(audio[1], a.member.read().unwrap().slot as u8);
    assert_eq!(audio[3], CODEC_OPUS);
    assert_eq!(u16::from_be_bytes([audio[6], audio[7]]), 1);
    assert_eq!(
        u32::from_be_bytes([audio[8], audio[9], audio[10], audio[11]]),
        960
    );
    assert_eq!(&audio[audio.len() - 3..], &[0xf8, 0xff, 31]);
    isolated.barrier().await; // No frame was delivered to the other room.
    assert!(tokio::time::timeout(
        Duration::from_millis(80),
        isolated.socket.recv(&mut [0; 1200])
    )
    .await
    .is_err());
    let old_id = sender.cipher.id;
    command(
        &app,
        &a,
        Command::Join {
            request: "move".into(),
            channel: other,
            password: String::new(),
        },
    )
    .await
    .unwrap();
    assert!(!app.media.routes.lock().unwrap().contains_key(&old_id));
    sender.audio(2, 32).await;
    assert!(tokio::time::timeout(
        Duration::from_millis(80),
        receiver.socket.recv(&mut [0; 1200])
    )
    .await
    .is_err());
    // Revoke via a real channel group, then use the same refresh path as management.
    app.store
        .save_group(
            AdminActor::Local,
            GroupInput {
                id: None,
                kind: GroupKind::Channel,
                name: "silent".into(),
                capabilities: vec![],
                assignable: vec![],
            },
        )
        .await
        .unwrap();
    let group = app
        .store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|g| g.name == "silent")
        .unwrap()
        .id;
    let b_uid = b.member.read().unwrap().uid.clone();
    app.store
        .assign_channel_group(AdminActor::Local, b_uid, "lobby-voice".into(), Some(group))
        .await
        .unwrap();
    {
        let mut hub = app.hub.lock().await;
        tokio::time::timeout(Duration::from_secs(2), refresh_access(&app, &mut hub))
            .await
            .unwrap()
            .unwrap();
    }
    assert!(b.voice.lock().await.is_none());
    assert!(!b.speak.load(Ordering::Acquire));
    assert!(command(
        &app,
        &b,
        Command::Controls {
            request: "denied".into(),
            send: true,
            receive: true
        }
    )
    .await
    .is_err());
    command(
        &app,
        &c,
        Command::VoiceStop {
            request: "stop".into(),
        },
    )
    .await
    .unwrap();
    assert!(c.voice.lock().await.is_none());
    cleanup(app).await;
}

#[tokio::test]
async fn native_queue_keeps_latest_timestamp_and_shutdown_releases_listener() {
    let inbox = Inbox::default();
    for i in 0..17 {
        inbox.push(Datagram {
            bytes: vec![i],
            from: "127.0.0.1:1".parse().unwrap(),
            at: Instant::now(),
        });
    }
    assert_eq!(inbox.recv().await.bytes, vec![1]);
    assert_eq!(inbox.stats.queue_drops.load(Ordering::Relaxed), 1);
    let (_temp, app) = fixture().await;
    let (key, owner, mut events) = member(&app).await;
    let _client = Client::connect(&app, &owner, &mut events, &key).await;
    let address = app.media.address;
    app.shutdown.cancel();
    assert!(
        matches!(event(&mut events, "voice_state").await, Event::VoiceState { state, .. } if state == "stopped")
    );
    cleanup(app).await;
    UdpSocket::bind(address)
        .await
        .expect("native listener retained after owner drop");
}

#[test]
fn replay_window_accepts_reordering_but_not_duplicates_or_old_generations() {
    let mut replay = Replay::default();
    assert!(replay.accepts(0));
    replay.commit(0);
    assert!(!replay.accepts(0));
    replay.commit(130);
    // 128 behind is inside the widened 256-bit window.
    assert!(replay.accepts(2));
    assert!(replay.accepts(3));
    replay.commit(3);
    assert!(!replay.accepts(3));
    assert!(replay.accepts(129));
    // A jump past the window drops everything older than 256.
    replay.commit(430);
    assert!(!replay.accepts(174));
    assert!(replay.accepts(175));
}

#[tokio::test]
async fn native_pending_handshake_cancels_without_waiting_and_text_channels_are_rejected() {
    let (_temp, app) = fixture().await;
    let (_, owner, mut events) = member(&app).await;
    command(
        &app,
        &owner,
        Command::Voice {
            request: "pending".into(),
        },
    )
    .await
    .unwrap();
    event(&mut events, "voice_endpoint").await;
    assert_eq!(app.media.routes.lock().unwrap().len(), 1);
    tokio::time::timeout(
        Duration::from_secs(1),
        command(
            &app,
            &owner,
            Command::VoiceStop {
                request: "cancel".into(),
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(app.media.routes.lock().unwrap().is_empty());
    let text = app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "text")
        .unwrap()
        .id;
    command(
        &app,
        &owner,
        Command::Join {
            request: "text".into(),
            channel: text,
            password: String::new(),
        },
    )
    .await
    .unwrap();
    assert!(command(
        &app,
        &owner,
        Command::Voice {
            request: "denied".into()
        }
    )
    .await
    .is_err());
    assert!(owner.voice.lock().await.is_none());
    cleanup(app).await;
}

#[tokio::test]
async fn native_v2_no_voice_rejects_voice_and_enabling_controls_without_side_effects() {
    let (_temp, app) = fixture().await;
    let (_key, owner, mut events) = v2_member(&app, None).await;
    assert_eq!(owner.member.read().unwrap().channel, None);
    assert_eq!(
        owner.member.read().unwrap().permissions,
        Permissions::none()
    );
    assert!(!owner.speak.load(Ordering::Acquire));
    let before = owner.transmission.load(Ordering::Acquire);
    let error = command(
        &app,
        &owner,
        Command::Voice {
            request: "no-voice".into(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), NO_VOICE_REJECTED);
    for (send, receive) in [(true, true), (true, false), (false, true)] {
        let error = command(
            &app,
            &owner,
            Command::Controls {
                request: "no-voice-controls".into(),
                send,
                receive,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), NO_VOICE_REJECTED, "{send}/{receive}");
    }
    // Rejected attempts neither start media nor change the media generation.
    assert_eq!(owner.transmission.load(Ordering::Acquire), before);
    assert!(owner.voice.lock().await.is_none());
    assert!(app.media.routes.lock().unwrap().is_empty());
    // Disabling controls, VoiceStop, and leave_voice are allowed voice-less.
    command(
        &app,
        &owner,
        Command::Controls {
            request: "off".into(),
            send: false,
            receive: false,
        },
    )
    .await
    .unwrap();
    command(
        &app,
        &owner,
        Command::VoiceStop {
            request: "stop".into(),
        },
    )
    .await
    .unwrap();
    command(
        &app,
        &owner,
        Command::LeaveVoice {
            request: "leave".into(),
        },
    )
    .await
    .unwrap();
    command(
        &app,
        &owner,
        Command::LeaveVoice {
            request: "leave-again".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(owner.member.read().unwrap().channel, None);
    assert_eq!(
        owner.member.read().unwrap().permissions,
        Permissions::none()
    );
    assert!(owner.voice.lock().await.is_none());
    assert!(app.media.routes.lock().unwrap().is_empty());
    while let Ok(event) = events.try_recv() {
        let kind = serde_json::to_value(&event).unwrap()["type"].clone();
        assert!(
            kind != "voice_endpoint" && kind != "voice_state",
            "unexpected media event for a voice-less session: {kind}"
        );
    }
    cleanup(app).await;
}

#[tokio::test]
async fn native_v2_voice_routes_audio_and_leave_voice_stops_media_and_clears_location() {
    let (_temp, app) = fixture().await;
    let (sender_key, sender, mut sender_events) = v2_member(&app, Some("lobby-voice")).await;
    let (receiver_key, receiver, mut receiver_events) = v2_member(&app, Some("lobby-voice")).await;
    assert_eq!(
        sender.member.read().unwrap().channel.as_deref(),
        Some("lobby-voice")
    );
    let mut sender_client = Client::connect(&app, &sender, &mut sender_events, &sender_key).await;
    let mut receiver_client =
        Client::connect(&app, &receiver, &mut receiver_events, &receiver_key).await;
    command(
        &app,
        &sender,
        Command::Controls {
            request: "open".into(),
            send: true,
            receive: true,
        },
    )
    .await
    .unwrap();
    sender_client.audio(1, 41).await;
    let audio = receiver_client.recv().await;
    assert_eq!(audio[0], AUDIO);
    assert_eq!(audio[1], sender.member.read().unwrap().slot as u8);
    assert_eq!(audio[3], CODEC_OPUS);
    assert_eq!(&audio[audio.len() - 3..], &[0xf8, 0xff, 41]);
    let first_id = sender_client.cipher.id;

    // VoiceStop stops only media: the v2 voice location remains unchanged.
    command(
        &app,
        &sender,
        Command::VoiceStop {
            request: "stop-media".into(),
        },
    )
    .await
    .unwrap();
    assert!(sender.voice.lock().await.is_none());
    assert!(!app.media.routes.lock().unwrap().contains_key(&first_id));
    assert_eq!(
        sender.member.read().unwrap().channel.as_deref(),
        Some("lobby-voice")
    );
    assert!(
        matches!(event(&mut sender_events, "voice_state").await, Event::VoiceState { state, .. } if state == "stopped")
    );
    sender_client.send(&[PING, 0, 0, 0, 0, 0, 0, 0, 9]).await;
    assert!(tokio::time::timeout(
        Duration::from_millis(120),
        sender_client.socket.recv(&mut [0; MAX_DATAGRAM])
    )
    .await
    .is_err());

    // A new media attempt can start while the location is still held.
    let mut sender_again = Client::connect(&app, &sender, &mut sender_events, &sender_key).await;
    let second_id = sender_again.cipher.id;
    assert_ne!(second_id, first_id);
    command(
        &app,
        &sender,
        Command::Controls {
            request: "open-again".into(),
            send: true,
            receive: true,
        },
    )
    .await
    .unwrap();
    sender_again.audio(2, 42).await;
    let audio = receiver_client.recv().await;
    assert_eq!(&audio[audio.len() - 3..], &[0xf8, 0xff, 42]);

    // leave_voice cancels media, clears priority/location/permissions, removes
    // the route and emits the existing stopped VoiceState event.
    command(
        &app,
        &sender,
        Command::LeaveVoice {
            request: "leave".into(),
        },
    )
    .await
    .unwrap();
    assert!(sender.voice.lock().await.is_none());
    assert!(!app.media.routes.lock().unwrap().contains_key(&second_id));
    assert_eq!(sender.member.read().unwrap().channel, None);
    assert_eq!(
        sender.member.read().unwrap().permissions,
        Permissions::none()
    );
    assert!(!sender.speak.load(Ordering::Acquire));
    assert!(!sender.priority.load(Ordering::Acquire));
    assert!(
        matches!(event(&mut sender_events, "voice_state").await, Event::VoiceState { state, .. } if state == "stopped")
    );
    sender_again.send(&[PING, 0, 0, 0, 0, 0, 0, 0, 9]).await;
    assert!(tokio::time::timeout(
        Duration::from_millis(120),
        sender_again.socket.recv(&mut [0; MAX_DATAGRAM])
    )
    .await
    .is_err());

    // Idempotent second leave: no duplicate stopped event and no state change.
    command(
        &app,
        &sender,
        Command::LeaveVoice {
            request: "leave-again".into(),
        },
    )
    .await
    .unwrap();
    let mut extra_voice_states = 0;
    while let Ok(event) = sender_events.try_recv() {
        if matches!(event, Event::VoiceState { .. }) {
            extra_voice_states += 1;
        }
    }
    assert_eq!(extra_voice_states, 0);
    assert_eq!(sender.member.read().unwrap().channel, None);
    assert!(sender.voice.lock().await.is_none());
    assert!(!app.media.routes.lock().unwrap().contains_key(&second_id));

    // The receiver still has a route until it leaves, then its route dies too.
    let receiver_id = receiver_client.cipher.id;
    command(
        &app,
        &receiver,
        Command::LeaveVoice {
            request: "leave-receiver".into(),
        },
    )
    .await
    .unwrap();
    assert!(receiver.voice.lock().await.is_none());
    assert!(!app.media.routes.lock().unwrap().contains_key(&receiver_id));
    assert_eq!(receiver.member.read().unwrap().channel, None);
    assert!(
        matches!(event(&mut receiver_events, "voice_state").await, Event::VoiceState { state, .. } if state == "stopped")
    );
    cleanup(app).await;
}

#[tokio::test]
async fn native_v2_pending_handshake_cancels_on_leave_voice_and_can_restart() {
    let (_temp, app) = fixture().await;
    let (key, owner, mut events) = v2_member(&app, None).await;
    let other = app
        .store
        .channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "other")
        .unwrap()
        .id;
    command(
        &app,
        &owner,
        Command::Join {
            request: "join-other".into(),
            channel: other.clone(),
            password: String::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        owner.member.read().unwrap().channel.as_deref(),
        Some(other.as_str())
    );
    command(
        &app,
        &owner,
        Command::Voice {
            request: "pending".into(),
        },
    )
    .await
    .unwrap();
    let Event::VoiceEndpoint { voice: first, .. } = event(&mut events, "voice_endpoint").await
    else {
        unreachable!()
    };
    let first_id = Uuid::parse_str(&first).unwrap();
    assert!(app.media.routes.lock().unwrap().contains_key(&first_id));

    // leave_voice joins the pending media worker (cancel path) instead of
    // waiting for its 10 s handshake deadline.
    tokio::time::timeout(
        Duration::from_secs(2),
        command(
            &app,
            &owner,
            Command::LeaveVoice {
                request: "leave".into(),
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(app.media.routes.lock().unwrap().is_empty());
    assert!(owner.voice.lock().await.is_none());
    assert_eq!(owner.member.read().unwrap().channel, None);
    assert_eq!(
        owner.member.read().unwrap().permissions,
        Permissions::none()
    );
    assert!(
        matches!(event(&mut events, "voice_state").await, Event::VoiceState { state, .. } if state == "stopped")
    );
    assert!(!app.media.routes.lock().unwrap().contains_key(&first_id));

    // A fresh join + media start works after the cancelled attempt.
    command(
        &app,
        &owner,
        Command::Join {
            request: "join-default".into(),
            channel: "lobby-voice".into(),
            password: String::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        owner.member.read().unwrap().channel.as_deref(),
        Some("lobby-voice")
    );
    let client = Client::connect(&app, &owner, &mut events, &key).await;
    assert!(app
        .media
        .routes
        .lock()
        .unwrap()
        .contains_key(&client.cipher.id));
    cleanup(app).await;
}

#[tokio::test]
async fn native_shared_listener_survives_an_unreachable_peer() {
    let endpoint = NativeUdp::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    endpoint.socket.send_to(b"probe", address).await.unwrap();
    // Give a real OS ICMP Port Unreachable a bounded observation window. Systems
    // that suppress ICMP still have to deliver the following live-peer packet.
    tokio::select! {
        _ = endpoint.cancel.cancelled() => panic!("one peer killed the shared listener"),
        _ = tokio::time::sleep(Duration::from_millis(150)) => {}
    }
    let route = Arc::new(Inbox::default());
    let id = Uuid::new_v4();
    endpoint
        .routes
        .lock()
        .unwrap()
        .insert(id, Arc::downgrade(&route));
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.send_to(&header(id, 0), endpoint.address)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), route.recv())
        .await
        .unwrap();
    assert!(endpoint.healthy());
    endpoint.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "explicit 20-native-client, 4-sender, 10-second UDP forwarding measurement"]
async fn native_twenty_clients_four_senders_measure_forwarding() {
    let (_temp, app) = fixture().await;
    let mut clients = Vec::new();
    let mut sessions = Vec::new();
    for i in 0..20 {
        let (key, owner, mut events) = member(&app).await;
        clients.push(Client::connect(&app, &owner, &mut events, &key).await);
        command(
            &app,
            &owner,
            Command::Controls {
                request: "load".into(),
                send: i < 4,
                receive: true,
            },
        )
        .await
        .unwrap();
        sessions.push((owner, events));
    }
    let start = Instant::now();
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut tasks = JoinSet::new();
    for (index, mut client) in clients.into_iter().enumerate() {
        tasks.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut received = 0;
            let mut sent = 0u16;
            let mut ages = Vec::with_capacity(2500);
            let mut bytes = [0; MAX_DATAGRAM];
            loop {
                tokio::select! {
                    // Stop producers first, then keep every socket alive while
                    // the last admitted datagrams drain. Simultaneous socket close
                    // otherwise measures teardown ICMP as steady-state packet loss.
                    _ = tokio::time::sleep_until(end + Duration::from_millis(200)) => break,
                    _ = tick.tick(), if index < 4 && tokio::time::Instant::now() < end => {
                        sent += 1;
                        let stamp = (start.elapsed().as_micros() * 48 / 1000) as u32;
                        let mut data = vec![AUDIO];
                        data.extend_from_slice(&sent.to_be_bytes());
                        data.extend_from_slice(&stamp.to_be_bytes());
                        data.extend_from_slice(&[0xf8, 0xff, 0xfe]); // Opus silence, not PCM or a synthetic codec.
                        client.send(&data).await;
                    }
                    result = client.socket.recv(&mut bytes) => {
                        let n = result.unwrap();
                        let data = client.cipher.open(&bytes[..n]).unwrap().0;
                        assert_eq!(data[0], AUDIO);
                        let stamp = u32::from_be_bytes(data[8..12].try_into().unwrap());
                        let micros = start.elapsed().as_micros().saturating_sub(u128::from(stamp) * 1000 / 48);
                        received += 1;
                        if ages.len() < 5000 { ages.push(micros as u64); }
                    }
                }
            }
            (u64::from(sent), received, ages)
        });
    }
    let mut sent = 0;
    let mut received = 0;
    let mut ages = Vec::new();
    while let Some(task) = tasks.join_next().await {
        let (s, r, samples) = task.unwrap();
        sent += s;
        received += r;
        ages.extend(samples);
    }
    ages.sort_unstable();
    assert!(!ages.is_empty());
    let stats = app.media.counters();
    println!(
        "native_load={}",
        serde_json::json!({
            "clients":20, "senders":4, "seconds":10, "sent":sent, "received":received,
            "expected_fanout":sent * 19, "p50_us":ages[ages.len()/2],
            "p95_us":ages[ages.len()*95/100], "p99_us":ages[ages.len()*99/100],
            "max_us":ages.last(), "server":stats,
            "scope":"loopback debug encrypted Opus forwarding; not physical audio or WAN"
        })
    );
    assert!(
        received >= sent * 19 * 9 / 10,
        "unexpectedly high loopback loss"
    );
    assert_eq!(stats["limited"], 0);
    assert_eq!(stats["rejected"], 0);
    cleanup(app).await;
    drop(sessions);
}

#[tokio::test]
async fn native_replacement_does_not_cancel_the_control_generation() {
    let (_temp, app) = fixture().await;
    let (_key, owner, mut events) = member(&app).await;
    let control = owner.cancel.child_token();
    native::start(&app, &owner, "first".into(), control.clone())
        .await
        .unwrap();
    let Event::VoiceEndpoint { voice: first, .. } = event(&mut events, "voice_endpoint").await
    else {
        panic!()
    };
    native::start(&app, &owner, "second".into(), control.clone())
        .await
        .unwrap();
    let Event::VoiceEndpoint { voice: second, .. } = event(&mut events, "voice_endpoint").await
    else {
        panic!()
    };
    assert_ne!(first, second);
    assert!(!control.is_cancelled());
    assert!(!owner
        .voice
        .lock()
        .await
        .as_ref()
        .unwrap()
        .cancel
        .is_cancelled());
    control.cancel();
    owner.stop_voice().await;
    cleanup(app).await;
}

#[test]
fn downstream_audio_v2_header_carries_slot_priority_codec_epoch_sequence_and_timestamp() {
    let frame = Frame {
        slot: 3,
        uid: "u".repeat(43),
        codec: CODEC_OPUS,
        packet: OpusPacket {
            sequence_number: 7,
            timestamp: 960,
            payload: bytes::Bytes::copy_from_slice(&[0xf8, 0xff]),
        },
        source: CancellationToken::new(),
        transmission: Arc::new(AtomicU64::new(5)),
        epoch: 5,
        at: Instant::now(),
        priority: Arc::new(AtomicBool::new(true)),
    };
    let data = encode_audio(&frame);
    assert_eq!(data.len(), 14);
    assert_eq!(&data[..4], &[AUDIO, 3, 1, CODEC_OPUS]);
    assert_eq!(u16::from_be_bytes([data[4], data[5]]), 5);
    assert_eq!(u16::from_be_bytes([data[6], data[7]]), 7);
    assert_eq!(
        u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
        960
    );
    assert_eq!(&data[12..], &[0xf8, 0xff]);
}

#[test]
fn roam_updates_are_limited_to_one_per_interval() {
    let now = Instant::now();
    assert!(roam_allowed(None, now));
    assert!(!roam_allowed(Some(now - Duration::from_millis(100)), now));
    assert!(roam_allowed(Some(now - ROAM_INTERVAL), now));
}

#[tokio::test]
async fn native_drops_unknown_codec_ids() {
    let (_temp, app) = fixture().await;
    let (a_key, a, mut a_events) = member(&app).await;
    let (b_key, b, mut b_events) = member(&app).await;
    let mut sender = Client::connect(&app, &a, &mut a_events, &a_key).await;
    let mut receiver = Client::connect(&app, &b, &mut b_events, &b_key).await;
    command(
        &app,
        &a,
        Command::Controls {
            request: "open".into(),
            send: true,
            receive: true,
        },
    )
    .await
    .unwrap();
    let mut unknown = vec![AUDIO, 1];
    unknown.extend_from_slice(&1u16.to_be_bytes());
    unknown.extend_from_slice(&0u32.to_be_bytes());
    unknown.extend_from_slice(&[0xf8, 0xff]);
    sender.send(&unknown).await;
    let mut buffer = [0; MAX_DATAGRAM];
    assert!(tokio::time::timeout(
        Duration::from_millis(150),
        receiver.socket.recv(&mut buffer)
    )
    .await
    .is_err());
    assert_eq!(app.media.stats.codec_rejected.load(Ordering::Relaxed), 1);
    sender.audio(2, 9).await;
    let audio = receiver.recv().await;
    assert_eq!(&audio[audio.len() - 3..], &[0xf8, 0xff, 9]);
    cleanup(app).await;
}

#[tokio::test]
async fn native_roams_only_for_authenticated_newer_packets_and_limits_updates() {
    let captured = logs();
    let (_temp, app) = fixture().await;
    let (a_key, a, mut a_events) = member(&app).await;
    let (b_key, b, mut b_events) = member(&app).await;
    let mut sender = Client::connect(&app, &a, &mut a_events, &a_key).await;
    let mut receiver = Client::connect(&app, &b, &mut b_events, &b_key).await;
    command(
        &app,
        &a,
        Command::Controls {
            request: "open".into(),
            send: true,
            receive: true,
        },
    )
    .await
    .unwrap();

    let first_packet = sender.audio(1, 1).await;
    let first = receiver.recv().await;
    assert_eq!(&first[first.len() - 3..], &[0xf8, 0xff, 1]);

    // Unauthenticated and replayed datagrams from another address must not move it.
    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    rogue.connect(app.media.address).await.unwrap();
    rogue.send(b"not-a-packet").await.unwrap();
    rogue.send(&first_packet).await.unwrap();
    let ping = sender.cipher.seal(&[PING, 0, 0, 0, 0, 0, 0, 0, 9]).unwrap();
    sender.socket.send(&ping).await.unwrap();
    let raw = receive(&sender.socket).await;
    assert_eq!(sender.cipher.open(&raw).unwrap().0[0], PONG);
    assert_eq!(app.media.stats.roams.load(Ordering::Relaxed), 0);

    // A newer authenticated packet from a new address moves the downlink there.
    let second_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    second_socket.connect(app.media.address).await.unwrap();
    let first_socket = std::mem::replace(&mut sender.socket, second_socket);
    sender.audio(2, 2).await;
    let second = receiver.recv().await;
    assert_eq!(&second[second.len() - 3..], &[0xf8, 0xff, 2]);
    assert_eq!(app.media.stats.roams.load(Ordering::Relaxed), 1);

    // A third address inside the interval is ignored; the second stays current.
    let third = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    third.connect(app.media.address).await.unwrap();
    let too_soon = sender.cipher.seal(&[PING, 0, 0, 0, 0, 0, 0, 0, 9]).unwrap();
    third.send(&too_soon).await.unwrap();
    let mut buffer = [0; 256];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), third.recv(&mut buffer))
            .await
            .is_err()
    );
    assert_eq!(app.media.stats.roams.load(Ordering::Relaxed), 1);

    // PING is answered at the current address.
    let ping = sender.cipher.seal(&[PING, 0, 0, 0, 0, 0, 0, 0, 9]).unwrap();
    sender.socket.send(&ping).await.unwrap();
    let raw = receive(&sender.socket).await;
    assert_eq!(sender.cipher.open(&raw).unwrap().0[0], PONG);

    // The old address receives nothing.
    let mut buffer = [0; 256];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), first_socket.recv(&mut buffer))
            .await
            .is_err()
    );
    let still_here = sender.cipher.seal(&[PING, 0, 0, 0, 0, 0, 0, 0, 9]).unwrap();
    sender.socket.send(&still_here).await.unwrap();
    let raw = receive(&sender.socket).await;
    assert_eq!(sender.cipher.open(&raw).unwrap().0[0], PONG);
    cleanup(app).await;
    let captured = captured.text();
    assert!(
        captured.contains("voice_start"),
        "missing voice_start log: {captured}"
    );
    assert!(
        captured.contains("voice_ready"),
        "missing voice_ready log: {captured}"
    );
    assert!(
        captured.contains("voice_roam"),
        "missing voice_roam log: {captured}"
    );
    assert!(
        captured.contains("old_peer=127.0.*.*") && captured.contains("new_peer=127.0.*.*"),
        "roam peers must be redacted: {captured}"
    );
    assert!(
        captured.contains("voice_close") && captured.contains("cause=voice_stop"),
        "missing voice_close/voice_stop log: {captured}"
    );
    assert!(
        !captured.contains("127.0.0.1"),
        "full peer/server address leaked into voice logs: {captured}"
    );
}

#[tokio::test]
async fn native_udp_idle_timeout_is_counted_and_logged() {
    let captured = logs();
    let (_temp, app) = fixture().await;
    let (a_key, a, mut a_events) = member(&app).await;
    let _client = Client::connect(&app, &a, &mut a_events, &a_key).await;
    // No valid authenticated datagram for IDLE_LIMIT (30 s).
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    let state = event(&mut a_events, "voice_state").await;
    assert!(
        matches!(&state, Event::VoiceState { state, .. } if state == "failed"),
        "idle voice worker must fail: {state:?}"
    );
    assert_eq!(app.udp_idle_timeouts.load(Ordering::Relaxed), 1);
    tokio::time::resume();
    cleanup(app).await;
    let captured = captured.text();
    assert!(
        captured.contains("voice_idle_timeout"),
        "missing voice_idle_timeout log: {captured}"
    );
    assert!(
        captured.contains("idle_ms=30000"),
        "missing idle timeout detail: {captured}"
    );
    assert!(
        !captured.contains("127.0.0.1"),
        "full peer/server address leaked into voice logs: {captured}"
    );
}

#[test]
fn admission_limits_bytes_without_a_packet_ceiling() {
    let mut admission = Admission::default();
    // The retired 120 packets/second ceiling rejected 10 ms frames and redundancy.
    for _ in 0..1000 {
        assert!(admission.accept(52));
    }
    assert!(admission.accept(20_000));
    assert!(!admission.accept(1));
}

#[test]
fn replay_window_accepts_unseen_packets_within_256_and_rejects_older() {
    let mut replay = Replay::default();
    replay.commit(1000);
    assert!(replay.accepts(999));
    replay.commit(999);
    assert!(!replay.accepts(999));
    assert!(replay.accepts(745));
    replay.commit(745);
    assert!(!replay.accepts(745));
    assert!(!replay.accepts(744));
}

#[test]
fn replay_window_resets_when_jumping_past_the_window() {
    let mut replay = Replay::default();
    replay.commit(10);
    replay.commit(310);
    assert!(replay.accepts(55));
    assert!(!replay.accepts(54));
}
