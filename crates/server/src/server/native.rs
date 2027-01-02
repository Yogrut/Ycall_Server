//! Native UDP owns only encrypted media transport. Control Session owns its
//! lifetime and permissions; Room owns fan-out. No worker takes the Hub lock,
//! because moves/revocations stop and join workers while holding that lock.
use super::observability::{redact_addr, short_id, MediaCounters};
use super::*;
use snow::{Builder, HandshakeState, StatelessTransportState};
use std::sync::{Mutex as StdMutex, Weak};
use tokio::{net::UdpSocket, sync::Notify, task::JoinHandle};
use uuid::Uuid;
use zeroize::Zeroizing;

const PATTERN: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
const MAX_DATAGRAM: usize = 1200;
const MAX_OPUS: usize = 960;
const HEADER: usize = 20;
const AUTH: u8 = 0;
const READY: u8 = 1;
const AUDIO: u8 = 2;
const PING: u8 = 3;
const PONG: u8 = 4;
// Reserved for receiver loss/jitter feedback; v2 only reserves the type.
const FEEDBACK: u8 = 5;
// Wire version. `protocol::VERSION` is the control protocol version, not this.
const WIRE_VERSION: u8 = 2;
// A captured, newer packet relayed from another address can misdirect the
// downlink for about one interval; the real client's following packets are
// dropped during that window, then move the peer back. WireGuard accepts the
// same trade-off; the short interval only damps address flapping.
const ROAM_INTERVAL: Duration = Duration::from_millis(200);
// v2 defines only Opus; unknown codec ids are dropped so listeners never see
// payloads they cannot decode.
const CODEC_OPUS: u8 = 0;
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
const IDLE_LIMIT: Duration = Duration::from_secs(30);
// Byte budget per session. A 120 packets/second ceiling rejected 10 ms frames
// and redundancy; the byte budget alone bounds the packet rate because every
// valid datagram has a fixed minimum size.
const MAX_BYTES_PER_SECOND: usize = 72_000;
// 256-bit replay window: about one second of five-speaker fan-out at 250 pps.
const REPLAY_WINDOW: u64 = 256;

struct Datagram {
    bytes: Vec<u8>,
    from: SocketAddr,
    at: Instant,
}

#[derive(Default)]
struct Inbox {
    queue: StdMutex<VecDeque<Datagram>>,
    ready: Notify,
    stats: Arc<Stats>,
}
impl Inbox {
    fn push(&self, packet: Datagram) {
        let mut queue = self.queue.lock().unwrap();
        // 16 packets is a burst budget, not a playout buffer. Keep fresh audio;
        // the original socket timestamp still enforces the 160 ms deadline.
        if queue.len() == 16 {
            queue.pop_front();
            self.stats.queue_drops.fetch_add(1, Ordering::Relaxed);
        }
        queue.push_back(packet);
        self.ready.notify_one();
    }
    async fn recv(&self) -> Datagram {
        loop {
            let notified = self.ready.notified();
            if let Some(packet) = self.queue.lock().unwrap().pop_front() {
                return packet;
            }
            notified.await;
        }
    }
}

pub(super) struct NativeUdp {
    socket: Arc<UdpSocket>,
    address: SocketAddr,
    routes: Arc<StdMutex<HashMap<Uuid, Weak<Inbox>>>>,
    cancel: CancellationToken,
    reader: Mutex<Option<JoinHandle<()>>>,
    stats: Arc<Stats>,
}
#[derive(Default)]
struct Stats {
    queue_drops: AtomicU64,
    expired: AtomicU64,
    limited: AtomicU64,
    rejected: AtomicU64,
    oversized: AtomicU64,
    forwarded: AtomicU64,
    send_timeouts: AtomicU64,
    peer_errors: AtomicU64,
    roams: AtomicU64,
    codec_rejected: AtomicU64,
}
impl NativeUdp {
    #[cfg(test)]
    pub(super) fn address(&self) -> SocketAddr {
        self.address
    }
    pub(super) fn healthy(&self) -> bool {
        !self.cancel.is_cancelled()
    }
    pub(super) fn counters(&self) -> serde_json::Value {
        serde_json::json!({
            "queue_drops": self.stats.queue_drops.load(Ordering::Relaxed),
            "expired": self.stats.expired.load(Ordering::Relaxed),
            "limited": self.stats.limited.load(Ordering::Relaxed),
            "rejected": self.stats.rejected.load(Ordering::Relaxed),
            "oversized": self.stats.oversized.load(Ordering::Relaxed),
            "forwarded": self.stats.forwarded.load(Ordering::Relaxed),
            "send_timeouts": self.stats.send_timeouts.load(Ordering::Relaxed),
            "peer_errors": self.stats.peer_errors.load(Ordering::Relaxed),
            "roams": self.stats.roams.load(Ordering::Relaxed),
            "codec_rejected": self.stats.codec_rejected.load(Ordering::Relaxed),
        })
    }
    pub(super) fn media_counters(&self) -> MediaCounters {
        MediaCounters {
            queue_drops: self.stats.queue_drops.load(Ordering::Relaxed),
            expired: self.stats.expired.load(Ordering::Relaxed),
            limited: self.stats.limited.load(Ordering::Relaxed),
            rejected: self.stats.rejected.load(Ordering::Relaxed),
            oversized: self.stats.oversized.load(Ordering::Relaxed),
            forwarded: self.stats.forwarded.load(Ordering::Relaxed),
            send_timeouts: self.stats.send_timeouts.load(Ordering::Relaxed),
            peer_errors: self.stats.peer_errors.load(Ordering::Relaxed),
            roams: self.stats.roams.load(Ordering::Relaxed),
            codec_rejected: self.stats.codec_rejected.load(Ordering::Relaxed),
        }
    }
    pub(super) async fn bind(bind: SocketAddr, public: Option<IpAddr>) -> Result<Self> {
        if bind.ip().is_unspecified() && public.is_none() {
            bail!("原生语音监听任意地址时须配置 YCALL_PUBLIC_IP");
        }
        let socket = Arc::new(UdpSocket::bind(bind).await.context("原生 UDP 监听失败")?);
        let mut address = socket.local_addr()?;
        if let Some(ip) = public {
            if ip.is_unspecified() || ip.is_ipv4() != address.is_ipv4() {
                bail!("原生语音发布 IP 与监听地址不匹配");
            }
            address.set_ip(ip);
        }
        let routes = Arc::new(StdMutex::new(HashMap::<Uuid, Weak<Inbox>>::new()));
        let cancel = CancellationToken::new();
        let stats = Arc::new(Stats::default());
        let input = socket.clone();
        let registry = routes.clone();
        let stopped = cancel.clone();
        let reader_stats = stats.clone();
        let reader = tokio::spawn(async move {
            // Windows reports WSAEMSGSIZE rather than a truncated length when
            // recv_from's buffer is too small. Read a full UDP datagram and reject
            // oversized packets below; hostile input must not kill the listener.
            let mut bytes = [0; 65_536];
            loop {
                let result = tokio::select! {
                    biased;
                    _ = stopped.cancelled() => break,
                    packet = input.recv_from(&mut bytes) => packet,
                };
                let (len, from) = match result {
                    Ok(value) => value,
                    // For UDP, an ICMP Port Unreachable describes one previous
                    // datagram, not the shared socket's lifetime (Winsock recvfrom).
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        reader_stats.peer_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    Err(error) => {
                        tracing::error!(%error, "native UDP receive failed");
                        break;
                    }
                };
                let at = Instant::now();
                if !(HEADER..=MAX_DATAGRAM).contains(&len)
                    || bytes[..3] != [b'Y', b'C', WIRE_VERSION]
                    || !matches!(bytes[3], 0 | 2)
                {
                    continue;
                }
                let id = Uuid::from_slice(&bytes[4..HEADER]).unwrap();
                let route = registry.lock().unwrap().get(&id).and_then(Weak::upgrade);
                if let Some(route) = route {
                    route.push(Datagram {
                        bytes: bytes[..len].to_vec(),
                        from,
                        at,
                    });
                }
            }
            stopped.cancel();
        });
        Ok(Self {
            socket,
            address,
            routes,
            cancel,
            reader: Mutex::new(Some(reader)),
            stats,
        })
    }
    pub(super) async fn close(&self) {
        self.cancel.cancel();
        if let Some(reader) = self.reader.lock().await.take() {
            if let Err(error) = reader.await {
                tracing::error!(%error, "native UDP reader stopped unexpectedly");
            }
        }
    }
}
impl Drop for NativeUdp {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub(super) struct NativeRun {
    pub(super) id: String,
    pub(super) cancel: CancellationToken,
    job: JoinHandle<()>,
}
impl NativeRun {
    pub(super) async fn stop(self) {
        self.cancel.cancel();
        if let Err(error) = self.job.await {
            tracing::error!(%error, "native media worker stopped unexpectedly");
        }
    }
}

struct Route {
    id: Uuid,
    registry: Arc<StdMutex<HashMap<Uuid, Weak<Inbox>>>>,
}
impl Drop for Route {
    fn drop(&mut self) {
        self.registry.lock().unwrap().remove(&self.id);
    }
}

pub(super) async fn start(
    app: &Arc<App>,
    owner: &Arc<Session>,
    request: String,
    cancel: CancellationToken,
) -> Result<()> {
    // The ordered control stream cancels the parent on VoiceStop. Each media
    // attempt needs its own child: replacing one attempt must not poison the
    // parent token reused by later Voice commands on this control connection.
    let cancel = cancel.child_token();
    let endpoint = &app.media;
    if cancel.is_cancelled() || endpoint.cancel.is_cancelled() {
        bail!("原生语音已停止");
    }
    let own = owner.member.read().unwrap().clone();
    // v2 voice-less sessions have no media context. Reject before touching any
    // media state; legacy sessions always carry a current channel (which may be
    // a text channel and is rejected below with the old error).
    let Some(voice_channel) = own.channel.clone() else {
        bail!("{NO_VOICE_REJECTED}");
    };
    owner.stop_voice().await;
    let generation = owner.transmission.load(Ordering::Acquire);
    let hub = app.hub.lock().await;
    require_voice_channel(&hub, &voice_channel)?;
    if !voice_context_valid(owner, &voice_channel, generation) || cancel.is_cancelled() {
        bail!("语音启动期间频道或权限已改变");
    }
    let media = hub
        .rooms
        .iter()
        .find(|r| r.channel.id == voice_channel)
        .context("频道不存在")?
        .media
        .clone();
    let id = Uuid::new_v4();
    // The NK server key belongs to this one admitted attempt, not a new identity.
    // P-256 proof below binds the handshake to the existing authenticated UID.
    let mut keys = Builder::new(PATTERN.parse()?).generate_keypair()?;
    // snow::Keypair is a plain Vec owner. Keep its temporary private material in
    // a zeroizing guard even when constructing the responder returns an error.
    let private = Zeroizing::new(std::mem::take(&mut keys.private));
    let prologue = format!("Ycall/native/v2/{}/{id}", app.server_id);
    let handshake = Builder::new(PATTERN.parse()?)
        .local_private_key(&private)?
        .prologue(prologue.as_bytes())?
        .build_responder()?;
    let inbox = Arc::new(Inbox {
        stats: endpoint.stats.clone(),
        ..Default::default()
    });
    endpoint
        .routes
        .lock()
        .unwrap()
        .insert(id, Arc::downgrade(&inbox));
    let route = Route {
        id,
        registry: endpoint.routes.clone(),
    };
    let transport = Worker {
        id,
        owner: owner.clone(),
        own,
        socket: endpoint.socket.clone(),
        inbox,
        endpoint_cancel: endpoint.cancel.clone(),
        cancel: cancel.clone(),
        server_id: app.server_id.clone(),
        app: Arc::downgrade(app),
        stats: endpoint.stats.clone(),
        down: media.subscribe(),
        media,
    };
    let job = tokio::spawn(async move {
        let _route = route;
        let (result, close_cause) = tokio::select! {
            biased;
            _ = transport.cancel.cancelled() => (Ok(()), "voice_stop"),
            _ = transport.owner.cancel.cancelled() => (Ok(()), "control_closed"),
            _ = transport.endpoint_cancel.cancelled() => (Ok(()), "shutdown"),
            result = transport.run(handshake) => (result, "ended"),
        };
        transport.cancel.cancel();
        transport.owner.send.store(false, Ordering::Release);
        let conn = transport.owner.conn_id;
        let uid = short_id(&transport.own.uid);
        let voice = short_id(&id.to_string());
        match &result {
            Ok(()) => tracing::info!(
                conn = conn,
                uid = %uid,
                voice = %voice,
                cause = %close_cause,
                "voice_close"
            ),
            Err(error) => tracing::info!(
                conn = conn,
                uid = %uid,
                voice = %voice,
                cause = %close_cause,
                error = %error,
                "voice_close"
            ),
        }
        // No Hub lock here: the caller may be joining this task under that lock.
        if result.is_err() {
            transport.owner.emit(Event::VoiceState {
                voice: id.to_string(),
                state: "failed".into(),
            });
        } else {
            transport.owner.emit(Event::VoiceState {
                voice: id.to_string(),
                state: "stopped".into(),
            });
        }
    });
    *owner.voice.lock().await = Some(NativeRun {
        id: id.to_string(),
        cancel,
        job,
    });
    {
        let own = owner.member.read().unwrap();
        tracing::info!(
            conn = owner.conn_id,
            uid = %short_id(&own.uid),
            voice = %short_id(&id.to_string()),
            channel = %voice_channel,
            peer = %owner.peer,
            "voice_start"
        );
    }
    owner.emit(Event::VoiceEndpoint {
        request,
        voice: id.to_string(),
        protocol: WIRE_VERSION,
        address: endpoint.address.to_string(),
        server_key: STANDARD.encode(keys.public),
        max_datagram: MAX_DATAGRAM as u16,
        max_opus: MAX_OPUS as u16,
    });
    Ok(())
}

struct Worker {
    id: Uuid,
    owner: Arc<Session>,
    own: Member,
    socket: Arc<UdpSocket>,
    inbox: Arc<Inbox>,
    endpoint_cancel: CancellationToken,
    cancel: CancellationToken,
    server_id: String,
    app: Weak<App>,
    stats: Arc<Stats>,
    down: broadcast::Receiver<Frame>,
    media: broadcast::Sender<Frame>,
}
impl Worker {
    async fn send(&self, address: SocketAddr, bytes: &[u8]) -> Result<bool> {
        // Congestion expires this datagram, not the authenticated media session.
        // Only an actual socket error stops it; audio is never re-sent.
        match tokio::time::timeout(
            Duration::from_millis(20),
            self.socket.send_to(bytes, address),
        )
        .await
        {
            Ok(Ok(_)) => Ok(true),
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                self.stats.peer_errors.fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
            Ok(Err(error)) => Err(error.into()),
            Err(_) => {
                self.stats.send_timeouts.fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
        }
    }
    async fn run(&self, mut handshake: HandshakeState) -> Result<()> {
        let deadline = tokio::time::Instant::now() + HANDSHAKE_LIMIT;
        let hello = tokio::time::timeout_at(deadline, self.inbox.recv()).await?;
        if hello.bytes[3] != 0 || hello.at.elapsed() > HANDSHAKE_LIMIT {
            bail!("原生语音握手无效");
        }
        let mut plain = [0; MAX_DATAGRAM];
        if handshake.read_message(&hello.bytes[HEADER..], &mut plain)? != 0 {
            bail!("原生握手不接收业务数据");
        }
        // The handshake pins the first source address. After the AUTH proof is
        // verified, a newer authenticated packet from another address may move it.
        let mut peer = hello.from;
        let mut response = header(self.id, 1);
        let mut output = [0; MAX_DATAGRAM];
        let n = handshake.write_message(&[], &mut output)?;
        response.extend_from_slice(&output[..n]);
        let hash = STANDARD.encode(handshake.get_handshake_hash());
        let mut cipher = Cipher::new(self.id, handshake.into_stateless_transport_mode()?);
        self.send(peer, &response).await?;
        let mut retries = 0;
        let proof = loop {
            tokio::task::consume_budget().await;
            let packet = tokio::time::timeout_at(deadline, self.inbox.recv()).await?;
            if packet.from != peer {
                continue;
            }
            if packet.bytes == hello.bytes && retries < 3 {
                retries += 1;
                self.send(peer, &response).await?;
            } else if let Ok((data, _)) = cipher.open(&packet.bytes) {
                break (data, packet.bytes);
            }
        };
        let (proof, proof_packet) = proof;
        if proof.len() != 130 || proof[0] != AUTH {
            bail!("原生语音身份数据无效");
        }
        let uid = identity::verify(
            &STANDARD.encode(&proof[1..66]),
            &STANDARD.encode(&proof[66..]),
            &self.server_id,
            &hash,
            &format!("Ycall/native/v2/{}", self.id),
        )?;
        if uid != self.own.uid {
            bail!("原生语音身份与控制连接不匹配");
        }
        let ready = cipher.seal(&[READY])?;
        self.send(peer, &ready).await?;
        self.owner.emit(Event::VoiceState {
            voice: self.id.to_string(),
            state: "connected".into(),
        });
        tracing::info!(
            conn = self.owner.conn_id,
            uid = %short_id(&self.own.uid),
            voice = %short_id(&self.id.to_string()),
            peer = %redact_addr(peer),
            "voice_ready"
        );
        let mut down = self.down.resubscribe();
        let mut idle = tokio::time::Instant::now() + IDLE_LIMIT;
        let mut admission = Admission::default();
        let mut last_roam: Option<Instant> = None;
        loop {
            // Custom in-memory inboxes do not consume Tokio's cooperative budget
            // themselves. Yield under a flood and fairly poll both media directions.
            tokio::task::consume_budget().await;
            tokio::select! {
                _ = tokio::time::sleep_until(idle) => {
                    if let Some(app) = self.app.upgrade() {
                        app.udp_idle_timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::info!(
                        conn = self.owner.conn_id,
                        uid = %short_id(&self.own.uid),
                        voice = %short_id(&self.id.to_string()),
                        idle_ms = IDLE_LIMIT.as_millis() as u64,
                        "voice_idle_timeout"
                    );
                    bail!("原生语音保活超时");
                },
                packet = self.inbox.recv() => {
                    if !admission.accept(packet.bytes.len()) {
                        self.stats.limited.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // A lost Ready can be recovered by replaying exactly the already
                    // verified proof. Re-send cached ciphertext, never re-encrypt nonce 0.
                    if packet.bytes == proof_packet && packet.from == peer && retries < 3 && tokio::time::Instant::now() < deadline {
                        retries += 1;
                        self.send(peer, &ready).await?;
                        continue;
                    }
                    let Ok((data, newest)) = cipher.open(&packet.bytes) else {
                        self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    idle = tokio::time::Instant::now() + IDLE_LIMIT;
                    if packet.from != peer {
                        // Only a packet that passed AEAD and carries a strictly newer
                        // sequence may move the peer, at most once per ROAM_INTERVAL.
                        if !newest || !roam_allowed(last_roam, Instant::now()) {
                            continue;
                        }
                        let old_peer = redact_addr(peer);
                        let new_peer = redact_addr(packet.from);
                        peer = packet.from;
                        last_roam = Some(Instant::now());
                        self.stats.roams.fetch_add(1, Ordering::Relaxed);
                        tracing::info!(
                            conn = self.owner.conn_id,
                            uid = %short_id(&self.own.uid),
                            voice = %short_id(&self.id.to_string()),
                            old_peer = %old_peer,
                            new_peer = %new_peer,
                            "voice_roam"
                        );
                    }
                    match data.first().copied() {
                        Some(AUDIO) if (9..=8 + MAX_OPUS).contains(&data.len()) => {
                            if packet.at.elapsed() > MAX_PACKET_AGE {
                                self.stats.expired.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            if !self.owner.send.load(Ordering::Acquire)
                                || !self.owner.speak.load(Ordering::Acquire) { continue; }
                            let epoch = self.owner.transmission.load(Ordering::Acquire);
                            let codec = data[1];
                            if codec != CODEC_OPUS {
                                self.stats.codec_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let _ = self.media.send(Frame {
                                slot: self.own.slot as usize,
                                uid: self.own.uid.clone(),
                                codec,
                                packet: OpusPacket {
                                    sequence_number: u16::from_be_bytes(data[2..4].try_into().unwrap()),
                                    timestamp: u32::from_be_bytes(data[4..8].try_into().unwrap()),
                                    payload: bytes::Bytes::copy_from_slice(&data[8..]),
                                },
                                source: self.cancel.clone(), transmission: self.owner.transmission.clone(),
                                epoch, at: packet.at, priority: self.owner.priority.clone(),
                            });
                        }
                        // Reserved in v2: receiver feedback would be parsed here.
                        Some(FEEDBACK) => {}
                        Some(PING) if data.len() == 9 => {
                            let mut reply = data;
                            reply[0] = PONG;
                            self.send(peer, &cipher.seal(&reply)?).await?;
                        }
                        _ => {}
                    }
                }
                frame = down.recv() => {
                    let frame = match frame {
                        Ok(frame) => frame,
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            if let Some(app) = self.app.upgrade() { app.dropped_media.fetch_add(n, Ordering::Relaxed); }
                            continue;
                        }
                        Err(_) => return Ok(()),
                    };
                    if !accepts_frame(&self.owner, &frame) { continue; }
                    if frame.packet.payload.len() > MAX_OPUS {
                        self.stats.oversized.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let data = encode_audio(&frame);
                    let sealed = cipher.seal(&data)?;
                    // Check again after encoding; never send a queued old generation.
                    if !accepts_frame(&self.owner, &frame) { continue; }
                    if let Some(app) = self.app.upgrade() {
                        let age = frame.at.elapsed().as_micros() as u64;
                        app.queue_samples.fetch_add(1, Ordering::Relaxed);
                        app.queue_micros.fetch_add(age, Ordering::Relaxed);
                        app.queue_max_micros.fetch_max(age, Ordering::Relaxed);
                    }
                    if self.send(peer, &sealed).await? {
                        self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "native_tests.rs"]
mod tests;

// v2 keeps the 20-byte clear header. snow's stateless transport API has no
// associated data, so the header is not AEAD-authenticated; every field is
// checked by equality instead (magic/version/kind in `open`, session UUID
// against this cipher), so tampering only drops the packet.
fn header(id: Uuid, kind: u8) -> Vec<u8> {
    let mut data = Vec::with_capacity(MAX_DATAGRAM);
    data.extend_from_slice(&[b'Y', b'C', WIRE_VERSION, kind]);
    data.extend_from_slice(id.as_bytes());
    data
}

/// v2 downlink AUDIO: type, slot, priority, codec, epoch (u16), sequence,
/// timestamp, payload. The 43-byte speaker UID and publisher string are gone;
/// listeners resolve slot to UID from the control snapshot.
fn encode_audio(frame: &Frame) -> Vec<u8> {
    let mut data = Vec::with_capacity(12 + frame.packet.payload.len());
    data.extend_from_slice(&[
        AUDIO,
        frame.slot as u8,
        u8::from(frame.priority.load(Ordering::Acquire)),
        frame.codec,
    ]);
    data.extend_from_slice(&(frame.epoch as u16).to_be_bytes());
    data.extend_from_slice(&frame.packet.sequence_number.to_be_bytes());
    data.extend_from_slice(&frame.packet.timestamp.to_be_bytes());
    data.extend_from_slice(&frame.packet.payload);
    data
}

struct Cipher {
    id: Uuid,
    state: StatelessTransportState,
    next: u64,
    replay: Replay,
}
impl Cipher {
    fn new(id: Uuid, state: StatelessTransportState) -> Self {
        Self {
            id,
            state,
            next: 0,
            replay: Replay::default(),
        }
    }
    fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.len() + HEADER + 8 + 16 > MAX_DATAGRAM {
            bail!("语音包过长");
        }
        let nonce = self.next;
        // Consume a nonce even when sending fails; no key/nonce may encrypt twice.
        self.next = self
            .next
            .checked_add(1)
            .context("原生语音密钥使用次数已达上限")?;
        let mut result = header(self.id, 2);
        result.extend_from_slice(&nonce.to_be_bytes());
        let mut encrypted = [0; MAX_DATAGRAM];
        let n = self.state.write_message(nonce, plain, &mut encrypted)?;
        result.extend_from_slice(&encrypted[..n]);
        Ok(result)
    }
    fn open(&mut self, packet: &[u8]) -> Result<(Vec<u8>, bool)> {
        if !(HEADER + 8 + 16..=MAX_DATAGRAM).contains(&packet.len())
            || packet[..4] != [b'Y', b'C', WIRE_VERSION, 2]
            || packet[4..HEADER] != *self.id.as_bytes()
        {
            bail!("语音包头无效");
        }
        let nonce = u64::from_be_bytes(packet[HEADER..HEADER + 8].try_into().unwrap());
        if !self.replay.accepts(nonce) {
            bail!("重复或过期语音包");
        }
        let newest = self.replay.is_newest(nonce);
        let mut plain = [0; MAX_DATAGRAM];
        let n = self
            .state
            .read_message(nonce, &packet[HEADER + 8..], &mut plain)?;
        // A forged large nonce must never advance the receive window.
        self.replay.commit(nonce);
        Ok((plain[..n].to_vec(), newest))
    }
}

#[derive(Default)]
struct Replay {
    latest: Option<u64>,
    // Bit 0 is `latest`; bit n is `latest - n`.
    seen: [u64; 4],
}
impl Replay {
    fn is_newest(&self, nonce: u64) -> bool {
        self.latest.is_none_or(|last| nonce > last)
    }
    fn accepts(&self, nonce: u64) -> bool {
        match self.latest {
            None => true,
            Some(last) if nonce > last => true,
            Some(last) => {
                let delta = last - nonce;
                delta < REPLAY_WINDOW && self.seen[(delta / 64) as usize] & (1 << (delta % 64)) == 0
            }
        }
    }
    fn commit(&mut self, nonce: u64) {
        match self.latest {
            None => {
                self.latest = Some(nonce);
                self.seen = [1, 0, 0, 0];
            }
            Some(last) if nonce > last => {
                self.seen = shift_seen(&self.seen, nonce - last);
                self.seen[0] |= 1;
                self.latest = Some(nonce);
            }
            Some(last) => {
                let delta = last - nonce;
                if delta < REPLAY_WINDOW {
                    self.seen[(delta / 64) as usize] |= 1 << (delta % 64);
                }
            }
        }
    }
}

fn roam_allowed(previous: Option<Instant>, now: Instant) -> bool {
    previous.is_none_or(|last| now.saturating_duration_since(last) >= ROAM_INTERVAL)
}

/// Shift the window so that old bit `n` becomes bit `n + delta`; bit 0 is newest.
fn shift_seen(seen: &[u64; 4], delta: u64) -> [u64; 4] {
    if delta >= REPLAY_WINDOW {
        return [0; 4];
    }
    let words = (delta / 64) as usize;
    let bits = (delta % 64) as u32;
    let mut out = [0u64; 4];
    for index in (words..4).rev() {
        let source = index - words;
        out[index] = seen[source] << bits;
        if bits > 0 && source > 0 {
            out[index] |= seen[source - 1] >> (64 - bits);
        }
    }
    out
}

struct Admission {
    start: Instant,
    bytes: usize,
}
impl Default for Admission {
    fn default() -> Self {
        Self {
            start: Instant::now(),
            bytes: 0,
        }
    }
}
impl Admission {
    fn accept(&mut self, size: usize) -> bool {
        if self.start.elapsed() >= Duration::from_secs(1) {
            *self = Self::default();
        }
        self.bytes += size;
        self.bytes <= MAX_BYTES_PER_SECOND
    }
}
