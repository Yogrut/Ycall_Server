use crate::permissions::{AccessState, Capability::*};
use crate::{
    config::{Config, LegacyClients},
    files::{self, Access, Direction, FileKind, FileLocation, Files},
    hardening::{
        error_category, Quota, QuotaReservation, TokenBuckets, TransferGuard, TransferLimiter,
        HISTORY_BURST, HISTORY_CONCURRENCY, HISTORY_PER_SECOND, IMAGE_ANALYSIS_CONCURRENCY,
    },
    history, identity,
    media::{OpusPacket, MAX_PACKET_AGE, TRACKS},
    protocol::{
        Channel, ChannelKind, ChannelPasswordChange, ChatSettings, Command, Event, FileEntry,
        HardeningSettings, ManagementCommand, Member, Permissions, ServerConfig, ServerInfo,
        ServerSettings, Snapshot, StorageUsage, TextScope, CHANNEL_MODEL_V2, VERSION,
    },
    store::{AdminActor, Busy, Rejected, Store},
};
use anyhow::{bail, Context, Result};
use axum::{
    extract::{
        ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures::{SinkExt, StreamExt};
use rand::RngCore;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, mpsc, Mutex, Semaphore};
use tokio_util::sync::CancellationToken;

mod native;
mod observability;

use observability::{
    redact_addr, short_id, stats_line, CloseCause, ConnectionInfo, ErrorInfo, ServerStats,
};

#[derive(Clone)]
struct Frame {
    slot: usize,
    uid: String,
    codec: u8,
    packet: OpusPacket,
    source: CancellationToken,
    transmission: Arc<AtomicU64>,
    epoch: u64,
    at: Instant,
    priority: Arc<AtomicBool>,
}
struct Room {
    channel: Channel,
    media: broadcast::Sender<Frame>,
}
struct Hub {
    server: ServerConfig,
    rooms: Vec<Room>,
    sessions: HashMap<String, Arc<Session>>,
}
struct Session {
    token: String,
    /// Negotiated once during Auth and fixed for the lifetime of this session.
    mode: SessionMode,
    files: RwLock<FileScope>,
    access: RwLock<AccessState>,
    priority: Arc<AtomicBool>,
    member: RwLock<Member>,
    out: mpsc::Sender<Event>,
    cancel: CancellationToken,
    reason: Arc<RwLock<String>>,
    send: AtomicBool,
    receive: AtomicBool,
    speak: AtomicBool,
    transmission: Arc<AtomicU64>,
    muted: RwLock<HashSet<String>>,
    voice: Mutex<Option<native::NativeRun>>,
    conn_id: u64,
    peer: String,
    opened: Instant,
    close_cause: RwLock<Option<CloseCause>>,
    reconnected: bool,
    inherited_channel: bool,
}
/// Runtime state copied from a same-UID session being replaced by S2 takeover.
struct TakeoverState {
    conn_id: u64,
    nickname: String,
    /// Nullable voice position (v2) or the legacy current channel.
    channel: Option<String>,
    slot: u16,
    priority: bool,
    send: bool,
    receive: bool,
    transmission: u64,
    muted: HashSet<String>,
}
struct FileScope {
    channel: CancellationToken,
    upload: CancellationToken,
    // Revoking channel-file upload must not interrupt message attachments.
    message: CancellationToken,
    message_read: CancellationToken,
    download: CancellationToken,
}
impl FileScope {
    fn new(parent: &CancellationToken) -> Self {
        let channel = parent.child_token();
        Self {
            upload: channel.child_token(),
            message: channel.child_token(),
            message_read: channel.child_token(),
            download: channel.child_token(),
            channel,
        }
    }
}
struct PendingCommand {
    command: Command,
    voice_cancel: CancellationToken,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionMode {
    Legacy,
    V2,
}
impl SessionMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::V2 => "v2",
        }
    }
}
const MESSAGE_RATE_REJECTED: &str = "发送过于频繁，请稍后再试";
const LEGACY_MODEL_REJECTED: &str = "此连接使用旧版频道模型，请升级客户端后重新连接";
const LEGACY_CLIENTS_DENIED: &str = "客户端版本过旧，请升级后连接";
const UNSUPPORTED_CHANNEL_MODEL: &str = "不支持的频道模型版本";
const TEXT_CHANNEL_JOIN_REJECTED: &str = "文字频道不能加入，请查看该频道";
const NO_VOICE_REJECTED: &str = "当前未加入语音频道，请先加入语音频道";
/// v2 text-channel commands are added in stage 3. Until then the legacy
/// channel-scoped text shapes are rejected for v2 sessions instead of being
/// silently interpreted against the voice channel.
const V2_TEXT_UNAVAILABLE: &str = "新版频道模型尚未启用文字频道操作";
pub struct App {
    pub config: Config,
    pub store: Store,
    pub files: Files,
    server_id: String,
    hub: Mutex<Hub>,
    sockets: Arc<Semaphore>,
    pub(crate) auth: Arc<Semaphore>,
    pub(crate) management: crate::management::Operations,
    attempts: std::sync::Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    message_buckets: TokenBuckets,
    history_buckets: TokenBuckets,
    pub(crate) history_slots: Arc<Semaphore>,
    pub(crate) image_analysis: Arc<Semaphore>,
    pub(crate) quota: Arc<Quota>,
    pub(crate) transfers: Arc<TransferLimiter>,
    pub(crate) hardening: RwLock<HardeningSettings>,
    transfer_idle_override_ms: AtomicU64,
    pub(crate) chat: RwLock<ChatSettings>,
    history_notify: tokio::sync::Notify,
    media: native::NativeUdp,
    pub shutdown: CancellationToken,
    pub dropped_media: AtomicU64,
    queue_samples: AtomicU64,
    queue_micros: AtomicU64,
    queue_max_micros: AtomicU64,
    next_conn_id: AtomicU64,
    auth_failures: AtomicU64,
    control_timeouts: AtomicU64,
    udp_idle_timeouts: AtomicU64,
}
impl Session {
    fn can(&self, cap: crate::permissions::Capability, channel: &str) -> bool {
        self.access.read().unwrap().can(cap, Some(channel))
    }

    fn emit(&self, event: Event) {
        if self.out.try_send(event).is_err() {
            self.end("客户端接收过慢，连接已结束");
        }
    }
    fn end(&self, message: &str) {
        self.end_with(CloseCause::ServerEnd, message);
    }
    /// First close wins: cause and reason are recorded together, so a late
    /// `emit()` failure ("客户端接收过慢") cannot overwrite a read timeout,
    /// peer close, takeover or shutdown reason.
    fn end_with(&self, cause: CloseCause, message: &str) {
        let mut slot = self
            .close_cause
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if slot.is_none() {
            *slot = Some(cause);
            *self
                .reason
                .write()
                .unwrap_or_else(|error| error.into_inner()) = message.into();
        }
        drop(slot);
        self.cancel.cancel();
    }
    fn mark_close(&self, cause: CloseCause) {
        let mut slot = self
            .close_cause
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if slot.is_none() {
            *slot = Some(cause);
        }
    }
    async fn stop_voice(&self) {
        // Invalidate queued media and pending handshakes before joining their owner.
        self.transmission.fetch_add(1, Ordering::AcqRel);
        self.send.store(false, Ordering::Release);
        if let Some(run) = self.voice.lock().await.take() {
            run.stop().await;
        }
    }
}
impl App {
    pub async fn new(config: Config, store: Store) -> Result<Arc<Self>> {
        let server_id = store.server_id().await?;
        let server = store.server_config().await?;
        let media = native::NativeUdp::bind(
            SocketAddr::new(config.media_bind, config.media_port),
            config.media_public,
        )
        .await?;
        // Temporary channels and their history are removed first; Files::open
        // then resumes cleanup of every attachment marked `ready=-1`.
        store.cleanup_channels(None).await?;
        let files = Files::open(&store).await?;
        let chat = store.chat_settings().await?;
        let hardening = store.hardening_settings().await?;
        let quota = Quota::new(store.file_root());
        match quota.calibrate(&store).await {
            Ok(usage) => tracing::info!(
                used_bytes = usage.used_bytes,
                reserved_bytes = usage.reserved_bytes,
                channel_files_bytes = usage.channel_files_bytes,
                attachments_bytes = usage.attachments_bytes,
                thumbnails_bytes = usage.thumbnails_bytes,
                unreferenced_bytes = usage.unreferenced_bytes,
                disk_free_bytes = usage.disk_free_bytes.unwrap_or(0),
                disk_free_known = usage.disk_free_bytes.is_some(),
                "quota_calibrated"
            ),
            Err(error) => tracing::error!(
                error = %error_category(&error),
                "quota calibration failed; uploads are closed until a later calibration succeeds"
            ),
        }
        let rooms = store
            .channels()
            .await?
            .into_iter()
            .map(|channel| Room {
                channel,
                media: broadcast::channel(16).0,
            })
            .collect();
        Ok(Arc::new(Self {
            config,
            store,
            files,
            server_id,
            hub: Mutex::new(Hub {
                server,
                rooms,
                sessions: HashMap::new(),
            }),
            sockets: Arc::new(Semaphore::new(40)),
            auth: Arc::new(Semaphore::new(2)),
            management: crate::management::Operations::default(),
            attempts: std::sync::Mutex::new(HashMap::new()),
            message_buckets: TokenBuckets::new(),
            history_buckets: TokenBuckets::new(),
            history_slots: Arc::new(Semaphore::new(HISTORY_CONCURRENCY)),
            image_analysis: Arc::new(Semaphore::new(IMAGE_ANALYSIS_CONCURRENCY)),
            quota,
            transfers: TransferLimiter::new(),
            hardening: RwLock::new(hardening),
            transfer_idle_override_ms: AtomicU64::new(0),
            chat: RwLock::new(chat),
            history_notify: tokio::sync::Notify::new(),
            media,
            shutdown: CancellationToken::new(),
            dropped_media: AtomicU64::new(0),
            queue_samples: AtomicU64::new(0),
            queue_micros: AtomicU64::new(0),
            queue_max_micros: AtomicU64::new(0),
            next_conn_id: AtomicU64::new(1),
            auth_failures: AtomicU64::new(0),
            control_timeouts: AtomicU64::new(0),
            udp_idle_timeouts: AtomicU64::new(0),
        }))
    }
    pub(crate) async fn attempt(&self, ip: IpAddr) -> bool {
        let limit = self.hub.lock().await.server.flood.connections_per_minute as usize;
        let now = Instant::now();
        let mut all = self.attempts.lock().unwrap();
        all.retain(|_, q| {
            q.back()
                .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60))
        });
        if !all.contains_key(&ip) && all.len() >= 1024 {
            return false;
        }
        let q = all.entry(ip).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            q.pop_front();
        }
        if q.len() >= limit {
            return false;
        }
        q.push_back(now);
        true
    }
    fn allow_message(&self, uid: &str) -> bool {
        let (burst, per_second) = {
            let settings = self.hardening.read().unwrap();
            (
                f64::from(settings.message_rate.burst),
                f64::from(settings.message_rate.per_second),
            )
        };
        self.message_buckets
            .allow(uid, burst, per_second, Instant::now())
    }
    fn allow_history(&self, uid: &str) -> bool {
        self.history_buckets
            .allow(uid, HISTORY_BURST, HISTORY_PER_SECOND, Instant::now())
    }
    pub(crate) fn transfer_idle(&self) -> Duration {
        crate::hardening::transfer_idle_timeout(
            self.transfer_idle_override_ms.load(Ordering::Relaxed),
        )
    }
    pub(crate) fn acquire_transfer(
        &self,
        uid: &str,
    ) -> std::result::Result<TransferGuard, files::Error> {
        let max = self.hardening.read().unwrap().transfers.max_per_user as usize;
        self.transfers.acquire(uid, max).map_err(|_| {
            files::Error::new(
                StatusCode::TOO_MANY_REQUESTS,
                "同时传输数量已达上限，请等待已有传输完成",
            )
        })
    }
    /// Test-only hook: shorten the normally fixed 30 s idle watchdog. This is
    /// not exposed through protocol, environment or administrator settings.
    #[doc(hidden)]
    pub fn set_transfer_idle_for_test(&self, duration: Duration) {
        self.transfer_idle_override_ms
            .store(duration.as_millis() as u64, Ordering::Relaxed);
    }
    /// Test-only hook: simulate a failed startup calibration without changing
    /// real storage. Uploads must then be refused while chat/voice continue.
    #[doc(hidden)]
    pub fn set_quota_calibrated_for_test(&self, calibrated: bool) {
        self.quota.set_calibrated_for_test(calibrated);
    }
    /// Test-only access to the fixed image-analysis semaphore.
    #[doc(hidden)]
    pub fn image_analysis_slots_for_test(&self) -> Arc<Semaphore> {
        Arc::clone(&self.image_analysis)
    }
    /// Test-only access to the fixed history-concurrency semaphore.
    #[doc(hidden)]
    pub fn history_slots_for_test(&self) -> Arc<Semaphore> {
        Arc::clone(&self.history_slots)
    }
    /// Test-only usage snapshot without a websocket round trip.
    #[doc(hidden)]
    pub fn storage_usage_for_test(&self) -> StorageUsage {
        self.quota.usage()
    }
    /// Test-only immediate metadata reconciliation (the production task runs
    /// the same operation every five minutes).
    #[doc(hidden)]
    pub async fn reconcile_quota_for_test(&self) -> Result<()> {
        self.quota.reconcile(&self.store).await
    }
    pub async fn drain(&self) -> Result<()> {
        self.shutdown.cancel();
        // Each socket owns removal and media cleanup. This bound also handles a stuck transport.
        let result = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if self.hub.lock().await.sessions.is_empty()
                    && self.management.idle()
                    && self.files.idle()
                    && self.store.idle()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        self.media.close().await;
        if result.is_ok() {
            self.files.close();
        }
        result.context("会话、文件或管理操作清理超时")
    }
    pub(crate) async fn file_access(
        &self,
        token: &str,
        channel: &str,
        direction: Option<Direction>,
    ) -> std::result::Result<Access, files::Error> {
        if self.shutdown.is_cancelled() {
            return Err(files::shutting_down());
        }
        let hub = self.hub.lock().await;
        let session = checked_file_session(&hub, token, channel, direction)?;
        let scope = session.files.read().unwrap();
        let uid = session.member.read().unwrap().uid.clone();
        let cancel = match direction {
            Some(Direction::Upload) => &scope.upload,
            Some(Direction::Attach) => &scope.message,
            Some(Direction::MessageRead) => &scope.message_read,
            Some(Direction::Rename) => &scope.channel,
            Some(Direction::Download) => &scope.download,
            Some(Direction::Delete) => &scope.channel,
            None => &scope.channel,
        }
        .clone();
        let access = Access {
            token: token.to_owned(),
            channel: channel.to_owned(),
            uid,
            cancel,
        };
        Ok(access)
    }
    pub(crate) async fn reserve_file(
        &self,
        access: &Access,
        id: String,
        location: FileLocation,
        kind: FileKind,
    ) -> std::result::Result<bool, files::Error> {
        let hub = self.hub.lock().await;
        if access.cancel.is_cancelled() {
            return Err(files::denied());
        }
        let session = checked_file_session(
            &hub,
            &access.token,
            &access.channel,
            Some(kind.upload_direction()),
        )?;
        let own = session.member.read().unwrap().clone();
        Ok(self
            .store
            .reserve_file(access.channel.clone(), id, location, kind, own.uid)
            .await?)
    }
    pub(crate) async fn create_directory(
        &self,
        access: &Access,
        location: FileLocation,
    ) -> std::result::Result<(), files::Error> {
        let hub = self.hub.lock().await;
        if access.cancel.is_cancelled() {
            return Err(files::denied());
        }
        checked_file_session(
            &hub,
            &access.token,
            &access.channel,
            Some(Direction::Upload),
        )?;
        Ok(self
            .store
            .create_directory(access.channel.clone(), location)
            .await?)
    }
    pub(crate) async fn delete_directory(
        &self,
        access: &Access,
        directory: String,
    ) -> std::result::Result<(), files::Error> {
        let hub = self.hub.lock().await;
        if access.cancel.is_cancelled() {
            return Err(files::denied());
        }
        checked_file_session(
            &hub,
            &access.token,
            &access.channel,
            Some(Direction::Delete),
        )?;
        Ok(self
            .store
            .delete_directory(access.channel.clone(), directory)
            .await?)
    }
    pub(crate) async fn rename_file(
        &self,
        access: &Access,
        id: String,
        name: String,
    ) -> std::result::Result<(), files::Error> {
        let _hub = self.hub.lock().await;
        if access.cancel.is_cancelled() {
            return Err(files::denied());
        }
        checked_file_session(
            &_hub,
            &access.token,
            &access.channel,
            Some(Direction::Rename),
        )?;
        self.store
            .rename_file(access.channel.clone(), id, name)
            .await
            .map_err(files::Error::from)
    }
    pub(crate) async fn begin_file_delete(
        &self,
        access: &Access,
        id: String,
    ) -> std::result::Result<(), files::Error> {
        let hub = self.hub.lock().await;
        if access.cancel.is_cancelled() {
            return Err(files::denied());
        }
        checked_file_session(
            &hub,
            &access.token,
            &access.channel,
            Some(Direction::Delete),
        )?;
        if self
            .store
            .mark_file_deleted(access.channel.clone(), id.clone())
            .await?
            .is_none()
        {
            return Err(files::not_found());
        }
        self.files.invalidate(&id);
        Ok(())
    }
    pub(crate) async fn file_deleted(&self, channel: &str, id: String) {
        let hub = self.hub.lock().await;
        for session in hub.sessions.values().filter(|s| {
            s.member.read().unwrap().channel.as_deref() == Some(channel)
                && s.can(ListFiles, channel)
        }) {
            session.emit(Event::FileDeleted {
                channel: channel.to_owned(),
                file: id.clone(),
            });
        }
    }
    pub(crate) async fn finish_file(
        &self,
        access: &Access,
        reservation: &mut QuotaReservation,
        id: String,
        size: u64,
        kind: FileKind,
    ) -> std::result::Result<(), files::Error> {
        let hub = self.hub.lock().await;
        if access.cancel.is_cancelled() {
            return Err(files::denied());
        }
        checked_file_session(
            &hub,
            &access.token,
            &access.channel,
            Some(kind.upload_direction()),
        )?;
        let _op = self.quota.begin_op().await;
        self.quota
            .check_file_completion(reservation, size)
            .map_err(files::Error::from)?;
        self.store
            .complete_file(id, size, kind)
            .await
            .map_err(files::Error::from)?;
        self.quota.commit_file(reservation, size);
        Ok(())
    }
    /// Commit an uploaded chat attachment (metadata + thumbnail) after checking
    /// that the uploader is still attached to the channel with `AttachFiles`.
    pub(crate) async fn finish_attachment(
        &self,
        access: &Access,
        reservation: &mut QuotaReservation,
        id: String,
        size: u64,
        spec: files::AnalyzedAttachment,
    ) -> std::result::Result<FileEntry, files::Error> {
        let hub = self.hub.lock().await;
        if access.cancel.is_cancelled() {
            return Err(files::denied());
        }
        checked_file_session(
            &hub,
            &access.token,
            &access.channel,
            Some(Direction::Attach),
        )?;
        let thumbnail = spec
            .thumbnail
            .as_ref()
            .map_or(0, |thumbnail| thumbnail.bytes.len() as u64);
        let settings = self.hardening.read().unwrap().clone();
        let _op = self.quota.begin_op().await;
        self.quota
            .check_attachment_completion(reservation, size, thumbnail, &settings)
            .map_err(files::Error::from)?;
        let entry = self
            .store
            .complete_attachment(id, size, spec)
            .await
            .map_err(files::Error::from)?;
        self.quota.commit_attachment(reservation, size, thumbnail);
        Ok(entry)
    }
    /// One maintenance pass: first finish pending (`ready=-1`) attachment
    /// deletions, then apply retention in bounded batches. Each batch commits a
    /// short DB transaction and performs file I/O outside it, so chat, voice and
    /// history reads are not blocked by a whole cleanup round.
    pub async fn maintain_history(&self) -> Result<()> {
        loop {
            if self.shutdown.is_cancelled() {
                return Ok(());
            }
            let ids = self
                .store
                .pending_attachment_ids(history::CLEANUP_BATCH)
                .await?;
            if ids.is_empty() {
                break;
            }
            let mut failed = false;
            for id in &ids {
                if self.shutdown.is_cancelled() {
                    return Ok(());
                }
                if let Err(error) =
                    files::purge_pending_attachment(&self.files, &self.store, &self.quota, id).await
                {
                    tracing::error!(%error, attachment = %short_id(id), "pending attachment cleanup failed; will retry");
                    failed = true;
                }
            }
            if failed {
                break;
            }
        }
        let settings = self.store.chat_settings().await?;
        loop {
            if self.shutdown.is_cancelled() {
                break;
            }
            let batch = self
                .store
                .cleanup_history_batch(
                    history::now_ms_for_cleanup(),
                    &settings,
                    history::CLEANUP_BATCH,
                )
                .await?;
            for id in &batch.pending {
                if self.shutdown.is_cancelled() {
                    return Ok(());
                }
                if let Err(error) =
                    files::purge_pending_attachment(&self.files, &self.store, &self.quota, id).await
                {
                    tracing::error!(%error, attachment = %short_id(id), "expired attachment cleanup failed; will retry");
                }
            }
            if !batch.more {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }
}
async fn cleanup_empty_channel(app: &Arc<App>, hub: &mut Hub, channel: String) {
    if hub
        .sessions
        .values()
        .any(|s| s.member.read().unwrap().channel.as_deref() == Some(channel.as_str()))
    {
        return;
    }
    match app.store.cleanup_channels(Some(channel)).await {
        Ok(deleted) => {
            hub.rooms
                .retain(|room| !deleted.channels.contains(&room.channel.id));
            if !deleted.attachments.is_empty() {
                let app = Arc::clone(app);
                // File removal runs after the room is usable again, never while
                // the caller holds the hub lock.
                tokio::spawn(async move {
                    for id in deleted.attachments {
                        if let Err(error) =
                            files::purge_pending_attachment(&app.files, &app.store, &app.quota, &id)
                                .await
                        {
                            tracing::error!(%error, attachment = %short_id(&id), "temporary channel attachment cleanup failed; will retry");
                        }
                    }
                });
            }
        }
        Err(error) => tracing::error!(%error,"temporary channel cleanup failed"),
    }
}
/// Remove a finished session from the hub and release any channel it alone
/// occupied. This also runs for a session replaced by S2 takeover: the
/// replacement already owns the map entry, so only a location it did not
/// inherit is considered. If the replacement has disconnected before this old
/// task runs, nothing holds the old channel either and an empty temporary
/// channel must still be cleaned up.
async fn finish_session_cleanup(
    app: &Arc<App>,
    hub: &mut Hub,
    uid: &str,
    session: &Arc<Session>,
    old_channel: Option<String>,
) {
    let still_current = hub
        .sessions
        .get(uid)
        .is_some_and(|current| Arc::ptr_eq(current, session));
    if still_current {
        hub.sessions.remove(uid);
        // A v2 session without a voice location never appeared in other
        // viewers' member lists, so removing it needs no cleanup or refresh.
        if let Some(old_channel) = old_channel {
            cleanup_empty_channel(app, hub, old_channel).await;
            notify(hub);
        }
        return;
    }
    let old_channel_released = hub
        .sessions
        .get(uid)
        .is_none_or(|current| current.member.read().unwrap().channel != old_channel);
    if old_channel_released {
        if let Some(old_channel) = old_channel {
            cleanup_empty_channel(app, hub, old_channel).await;
            notify(hub);
        }
    }
}
fn checked_file_session<'a>(
    hub: &'a Hub,
    token: &str,
    channel: &str,
    direction: Option<Direction>,
) -> std::result::Result<&'a Arc<Session>, files::Error> {
    let session = hub
        .sessions
        .values()
        .find(|session| session.token == token && !session.cancel.is_cancelled())
        .ok_or_else(files::unauthorized)?;
    let own = session.member.read().unwrap();
    // Stage 2 keeps the legacy current-channel file authorization for v2
    // sessions that have a voice location; v2 without a voice location has no
    // current channel and is denied until stage 4 adds target-based file auth.
    let Some(own_channel) = own.channel.as_deref() else {
        return Err(files::denied());
    };
    let allowed = match direction {
        Some(Direction::Upload) => session.can(Upload, own_channel),
        Some(Direction::Attach) => {
            session.can(Text, own_channel) && session.can(AttachFiles, own_channel)
        }
        Some(Direction::MessageRead) => session.can(ReadMessages, own_channel),
        Some(Direction::Download) => session.can(Download, own_channel),
        Some(Direction::Delete) => session.can(DeleteFiles, own_channel),
        Some(Direction::Rename) => session.can(RenameFiles, own_channel),
        None => session.can(ListFiles, own_channel),
    };
    if own_channel != channel || !allowed {
        return Err(files::denied());
    }
    Ok(session)
}
fn snapshot(hub: &Hub, viewer: &Session) -> Snapshot {
    let access = viewer.access.read().unwrap().clone();
    let own = viewer.member.read().unwrap().uid.clone();
    let viewer_is_v2 = viewer.mode == SessionMode::V2;
    let mut members: Vec<Member> = hub
        .sessions
        .values()
        .filter(|s| !s.cancel.is_cancelled())
        .filter(|s| {
            let m = s.member.read().unwrap();
            if m.uid == own {
                return true;
            }
            // Legacy snapshots never contain a null channel: v2 sessions with
            // no voice location are simply absent from the member list.
            let Some(channel) = m.channel.as_deref() else {
                return false;
            };
            // v2 viewers only see voice occupants (plus themselves): legacy
            // sessions sitting in a text channel are not voice members.
            if viewer_is_v2
                && !hub
                    .rooms
                    .iter()
                    .any(|r| r.channel.id == channel && r.channel.kind == ChannelKind::Voice)
            {
                return false;
            }
            access.can(ViewChannel, Some(channel)) && access.can(Subscribe, Some(channel))
        })
        .map(|s| {
            let mut member = s.member.read().unwrap().clone();
            member.priority = s.priority.load(Ordering::Acquire);
            member.input_muted = !s.send.load(Ordering::Acquire);
            member.output_muted = !s.receive.load(Ordering::Acquire);
            member
        })
        .collect();
    // Stable listener-visible order (slot first) so reconnect/takeover does not
    // reshuffle members merely because the map was rehashed.
    members.sort_by(|a, b| a.slot.cmp(&b.slot).then_with(|| a.uid.cmp(&b.uid)));
    Snapshot {
        access: Some(access.clone().public()),
        server: Some(ServerInfo {
            icon: hub.server.icon.clone(),
            name: hub.server.name.clone(),
            welcome: hub.server.welcome.clone(),
            max_members: hub.server.max_members,
        }),
        channels: hub
            .rooms
            .iter()
            .filter(|r| access.can(ViewChannel, Some(&r.channel.id)))
            .map(|r| r.channel.clone())
            .collect(),
        members,
    }
}
fn notify(hub: &Hub) {
    for s in hub.sessions.values() {
        s.emit(Event::Snapshot {
            snapshot: snapshot(hub, s),
        });
    }
}
// Compare committed authorization, not group labels or newly created channels.
// One activity per refresh keeps large group edits within the control queue bound.
fn permission_notice(hub: &Hub, old: &AccessState, new: &AccessState) -> Option<String> {
    let mut messages = Vec::new();
    for source in new.sources.iter().filter(|s| s.id != "server-guests") {
        if !old.sources.iter().any(|s| s.id == source.id) {
            messages.push(format!("已赋予服务器组“{}”", source.name));
        }
    }
    for source in old.sources.iter().filter(|s| s.id != "server-guests") {
        if !new.sources.iter().any(|s| s.id == source.id) {
            messages.push(format!("已收回服务器组“{}”", source.name));
        }
    }
    for channel in &new.channels {
        let Some(previous) = old.channels.iter().find(|c| c.channel == channel.channel) else {
            continue;
        };
        if previous.group != channel.group
            && (old.can(ViewChannel, Some(&channel.channel))
                || new.can(ViewChannel, Some(&channel.channel)))
        {
            if let Some(room) = hub.rooms.iter().find(|r| r.channel.id == channel.channel) {
                messages.push(format!(
                    "频道“{}”的频道组已改为“{}”",
                    room.channel.name, channel.group_name
                ));
            }
        }
    }
    let changed = old.admin != new.admin
        || old.server != new.server
        || new.channels.iter().any(|c| {
            old.channels.iter().any(|p| {
                p.channel == c.channel
                    && (p.capabilities != c.capabilities || p.assignable != c.assignable)
            })
        });
    if messages.is_empty() {
        return changed.then(|| "你的权限已更新".into());
    }
    // Group/default edits can affect every channel. Keep the targeted payload bounded.
    let mut message = messages.into_iter().take(4).collect::<Vec<_>>().join("；");
    if message.chars().count() > 512 {
        message = message.chars().take(512).collect();
    }
    Some(message)
}
// Hub ownership serializes permission mutations with file admission and command execution.
// The database remains authoritative; replacing each snapshot cancels only revoked scopes.
async fn refresh_access(app: &App, hub: &Hub) -> Result<()> {
    for target in hub.sessions.values() {
        if target.cancel.is_cancelled() {
            continue;
        }
        let own = target.member.read().unwrap().clone();
        let access = app.store.access(own.uid.clone()).await?;
        let permissions = match (target.mode, own.channel.as_deref()) {
            (SessionMode::Legacy, Some(channel)) => {
                let p = access.permissions(channel);
                let voice = hub
                    .rooms
                    .iter()
                    .any(|r| r.channel.id == channel && r.channel.kind == ChannelKind::Voice);
                if !access.can(ViewChannel, Some(channel))
                    || (voice && !access.can(JoinVoice, Some(channel)))
                {
                    target.end("频道访问权限已撤销，已断开服务器");
                    target.stop_voice().await;
                    continue;
                }
                p
            }
            (SessionMode::V2, Some(channel)) => {
                let p = access.permissions(channel);
                // A v2 voice location is always a Voice channel. Losing either
                // capability follows the existing disconnect rule for voice
                // members; a stale/missing room also cannot remain current.
                let voice = hub
                    .rooms
                    .iter()
                    .any(|r| r.channel.id == channel && r.channel.kind == ChannelKind::Voice);
                if !voice
                    || !access.can(ViewChannel, Some(channel))
                    || !access.can(JoinVoice, Some(channel))
                {
                    target.end("频道访问权限已撤销，已断开服务器");
                    target.stop_voice().await;
                    continue;
                }
                p
            }
            // A v2 session with no voice location has no channel-scoped
            // permission projection and must never be disconnected just
            // because it cannot enter some channel.
            (SessionMode::V2, None) => Permissions::none(),
            // Legacy sessions always have a current channel. Never leave a
            // stale location behind if that invariant is ever violated.
            (SessionMode::Legacy, None) => {
                target.end("频道访问权限已撤销，已断开服务器");
                target.stop_voice().await;
                continue;
            }
        };
        if target.speak.swap(permissions.speak, Ordering::AcqRel) && !permissions.speak {
            target.send.store(false, Ordering::Release);
            target.stop_voice().await;
        }
        if let Some(channel) = own.channel.as_deref() {
            let old = target.access.read().unwrap();
            let mut scope = target.files.write().unwrap();
            if (own.permissions.text && !permissions.text)
                || (own.permissions.attach_files && !permissions.attach_files)
            {
                scope.message.cancel();
                scope.message = scope.channel.child_token();
            }
            if own.permissions.upload && !permissions.upload {
                scope.upload.cancel();
                scope.upload = scope.channel.child_token();
            }
            if own.permissions.download && !permissions.download {
                scope.download.cancel();
                scope.download = scope.channel.child_token();
            }
            if old.can(ReadMessages, Some(channel)) && !access.can(ReadMessages, Some(channel)) {
                scope.message_read.cancel();
                scope.message_read = scope.channel.child_token();
            }
        }
        match own.channel.as_deref() {
            Some(channel) => {
                if !access.can(UsePriority, Some(channel))
                    && target.priority.swap(false, Ordering::AcqRel)
                {
                    emit_priority(hub, &own.uid, channel, false).await;
                }
            }
            None => {
                // Nothing can hold priority without a voice location.
                target.priority.store(false, Ordering::Release);
            }
        }
        {
            let mut m = target.member.write().unwrap();
            m.admin = access.admin;
            m.permissions = permissions;
        }
        let previous = std::mem::replace(&mut *target.access.write().unwrap(), access.clone());
        if let Some(message) = permission_notice(hub, &previous, &access) {
            target.emit(Event::Notice { message });
        }
    }
    // Push committed definitions only to current permission viewers. Request-less
    // updates share the existing response shape; ordinary members get no config.
    let viewers = hub
        .sessions
        .values()
        .filter(|s| !s.cancel.is_cancelled() && s.access.read().unwrap().can(ViewPermissions, None))
        .collect::<Vec<_>>();
    if !viewers.is_empty() {
        let config = app.store.permission_config(AdminActor::Local).await?;
        for target in viewers {
            target.emit(Event::Permissions {
                request: String::new(),
                config: crate::permissions::PermissionConfig {
                    groups: config.groups.clone(),
                    defaults: config.defaults.clone(),
                    editable: target.access.read().unwrap().admin,
                },
            });
        }
    }
    Ok(())
}
async fn current_settings(app: &App, hub: &Hub) -> Result<ServerSettings> {
    let hardening = app.hardening.read().unwrap().clone();
    Ok(ServerSettings {
        config: hub.server.clone(),
        limits: app.files.limits(),
        password_required: app.store.password_hash().await?.is_some(),
        chat: app.chat.read().unwrap().clone(),
        usage: app.quota.usage(),
        hardening,
    })
}
async fn publish_settings(app: &App, hub: &Hub) -> Result<()> {
    let settings = current_settings(app, hub).await?;
    for target in hub
        .sessions
        .values()
        .filter(|s| !s.cancel.is_cancelled() && s.access.read().unwrap().admin)
    {
        target.emit(Event::ServerSettings {
            request: String::new(),
            settings: settings.clone(),
        });
    }
    Ok(())
}
async fn publish_bans(app: &App, hub: &Hub) -> Result<()> {
    let (uids, next) = app.store.bans(AdminActor::Local, String::new()).await?;
    for target in hub
        .sessions
        .values()
        .filter(|s| !s.cancel.is_cancelled() && s.access.read().unwrap().can(Unban, None))
    {
        target.emit(Event::Bans {
            request: String::new(),
            uids: uids.clone(),
            next: next.clone(),
        });
    }
    Ok(())
}
async fn emit_priority(hub: &Hub, uid: &str, channel: &str, enabled: bool) {
    for target in hub
        .sessions
        .values()
        .filter(|s| s.member.read().unwrap().channel.as_deref() == Some(channel))
    {
        if let Some(run) = target.voice.lock().await.as_ref() {
            target.emit(Event::Priority {
                voice: run.id.clone(),
                uid: uid.into(),
                enabled,
            });
        }
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/api/ycall/ws", get(upgrade))
        .merge(files::routes(&app))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(app)
}

/// Loopback-only health listener router. It is never merged into the public
/// control/file router and returns only a minimal status (no service name,
/// protocol version, counters, or other unauthenticated details).
pub fn health_router(app: Arc<App>) -> Router {
    Router::new()
        .route("/api/ycall/health", get(health))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(app)
}
async fn security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "referrer-policy",
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    headers.insert("content-security-policy",axum::http::HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"));
    response
}
async fn health(State(app): State<Arc<App>>) -> impl IntoResponse {
    let healthy = app.media.healthy();
    (
        if healthy {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        axum::Json(serde_json::json!({"status":if healthy {"ok"} else {"media-unavailable"}})),
    )
}
/// In-process diagnostics for embedding and isolated load tests; no network administration route.
pub async fn diagnostics(app: &Arc<App>) -> serde_json::Value {
    let sessions: Vec<_> = app.hub.lock().await.sessions.values().cloned().collect();
    let mut voices = 0;
    for session in &sessions {
        if let Ok(active) = session.voice.try_lock() {
            if active
                .as_ref()
                .is_some_and(|run| !run.cancel.is_cancelled())
            {
                voices += 1;
            }
        }
    }
    let samples = app.queue_samples.load(Ordering::Relaxed);
    serde_json::json!({"members":sessions.len(),"voices":voices,"media":app.media.counters(),
        "broadcast_lagged":app.dropped_media.load(Ordering::Relaxed),"broadcast_queue_samples":samples,
        "broadcast_queue_mean_us":app.queue_micros.load(Ordering::Relaxed).checked_div(samples),
        "broadcast_queue_max_us":if samples>0 {Some(app.queue_max_micros.load(Ordering::Relaxed))}else{None},
        "auth_failures":app.auth_failures.load(Ordering::Relaxed),
        "control_timeouts":app.control_timeouts.load(Ordering::Relaxed),
        "udp_idle_timeouts":app.udp_idle_timeouts.load(Ordering::Relaxed)})
}

async fn collect_stats(app: &Arc<App>) -> ServerStats {
    let sessions: Vec<_> = app.hub.lock().await.sessions.values().cloned().collect();
    let mut voices = 0;
    for session in &sessions {
        if let Ok(active) = session.voice.try_lock() {
            if active
                .as_ref()
                .is_some_and(|run| !run.cancel.is_cancelled())
            {
                voices += 1;
            }
        }
    }
    let queue_samples = app.queue_samples.load(Ordering::Relaxed);
    ServerStats {
        online: sessions.len(),
        voices,
        media: app.media.media_counters(),
        dropped_media: app.dropped_media.load(Ordering::Relaxed),
        auth_failures: app.auth_failures.load(Ordering::Relaxed),
        control_timeouts: app.control_timeouts.load(Ordering::Relaxed),
        udp_idle_timeouts: app.udp_idle_timeouts.load(Ordering::Relaxed),
        queue_samples,
        queue_mean_us: app
            .queue_micros
            .load(Ordering::Relaxed)
            .checked_div(queue_samples),
        queue_max_us: (queue_samples > 0).then(|| app.queue_max_micros.load(Ordering::Relaxed)),
    }
}

/// Spawn the INFO periodic stats line. The task exits when `app.shutdown`
/// is cancelled; the first line is the startup baseline.
pub fn spawn_stats_task(app: Arc<App>, interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = interval.max(Duration::from_millis(10));
        let interval_ms = interval.as_millis() as u64;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        let mut previous: Option<ServerStats> = None;
        loop {
            let current = collect_stats(&app).await;
            let line = stats_line(interval_ms, &current, previous.as_ref());
            tracing::info!(target: "ycall_server::stats", "{line}");
            previous = Some(current);
            tokio::select! {
                _ = app.shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }
        }
    })
}
/// Spawn the chat history maintenance task: an initial pass at startup, then
/// every `interval` or immediately after a settings change. It exits when
/// `app.shutdown` is cancelled; at most one round runs at a time.
pub fn spawn_history_task(app: Arc<App>, interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = interval.max(Duration::from_millis(10));
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            if let Err(error) = app.maintain_history().await {
                tracing::error!(%error, "chat history maintenance failed");
            }
            tokio::select! {
                _ = app.shutdown.cancelled() => break,
                _ = ticker.tick() => {}
                _ = app.history_notify.notified() => {}
            }
        }
    })
}

async fn upgrade(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if let Some(origin) = headers.get("origin") {
        if !origin
            .to_str()
            .ok()
            .is_some_and(|s| app.config.origins.iter().any(|o| o == s))
        {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    if !app.attempt(peer.ip()).await {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Ok(permit) = app.sockets.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.max_message_size(70000)
        .max_frame_size(70000)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            if socket_session(app, socket, peer).await.is_err() {
                tracing::debug!("Ycall control connection ended with error");
            }
        })
}
async fn send(socket: &mut WebSocket, event: &Event) -> Result<()> {
    tokio::time::timeout(
        Duration::from_secs(5),
        socket.send(Message::Text(serde_json::to_string(event)?.into())),
    )
    .await??;
    Ok(())
}
enum Incoming {
    Text(Utf8Bytes),
    Closed { code: Option<u16> },
    Binary,
}

async fn receive_text(
    socket: &mut (impl futures::Stream<Item = std::result::Result<Message, axum::Error>> + Unpin),
) -> Result<Incoming, axum::Error> {
    loop {
        match socket.next().await.transpose()? {
            Some(Message::Text(raw)) => return Ok(Incoming::Text(raw)),
            // Axum answers Ping automatically. Keep transport control frames out
            // of the JSON protocol without restarting its authentication/idle timeout.
            Some(Message::Ping(_) | Message::Pong(_)) => {}
            Some(Message::Close(frame)) => {
                return Ok(Incoming::Closed {
                    code: frame.map(|frame| frame.code),
                });
            }
            None => return Ok(Incoming::Closed { code: None }),
            Some(Message::Binary(_)) => return Ok(Incoming::Binary),
        }
    }
}
async fn socket_session(app: Arc<App>, mut socket: WebSocket, peer: SocketAddr) -> Result<()> {
    let conn_id = app.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let peer_text = redact_addr(peer);
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let nonce = STANDARD.encode(bytes);
    // Existing Challenge fields keep their legacy meaning so old clients are
    // unaffected: `channel_password_required` describes the legacy default
    // login target (voice when configured, otherwise text). When a default
    // voice exists, that is also the password a v2 client needs for Auth; a
    // v2 client ignores it when no default voice exists.
    let default_channel = app.store.default_channel().await?;
    send(
        &mut socket,
        &Event::Challenge {
            version: VERSION,
            channel_model: CHANNEL_MODEL_V2,
            server: app.server_id.clone(),
            nonce: nonce.clone(),
            password_required: app.store.password_hash().await?.is_some(),
            channel_password_required: app
                .store
                .channel_password_hash(default_channel.clone())
                .await?
                .is_some(),
            reconnect: true,
            chat_history: true,
        },
    )
    .await?;
    let result = async {
        let raw = match receive_text(&mut socket).await? {
            Incoming::Text(raw) => raw,
            Incoming::Closed { .. } => bail!("缺少身份认证"),
            Incoming::Binary => bail!("控制连接只支持 JSON 文本"),
        };
        let Command::Auth {
            version,
            audience,
            public_key,
            signature,
            nickname,
            password,
            channel_password,
            reconnect,
            channel_model,
        } = serde_json::from_str(&raw)?
        else {
            bail!("请先验证身份");
        };
        if version != VERSION {
            bail!("客户端协议版本不兼容");
        }
        // Channel model is negotiated independently of VERSION: no opt-in (or
        // an explicit 0) keeps legacy semantics, 2 selects v2, anything else is
        // rejected before identity verification. Legacy clients are only
        // refused here when the deployment explicitly denies them.
        let mode = match channel_model {
            None | Some(0) => SessionMode::Legacy,
            Some(CHANNEL_MODEL_V2) => SessionMode::V2,
            Some(_) => bail!(UNSUPPORTED_CHANNEL_MODEL),
        };
        if mode == SessionMode::Legacy && app.config.legacy_clients == LegacyClients::Deny {
            bail!(LEGACY_CLIENTS_DENIED);
        }
        // Bind proof to the address chosen by the client, never to an address
        // supplied by a challenge from another server.
        if !app.config.server_origins.contains(&audience) {
            bail!("身份认证地址未配置，请联系部署者检查 YCALL_SERVER_ORIGINS");
        }
        let nickname = nickname.trim().to_owned();
        if nickname.is_empty()
            || nickname.chars().count() > 64
            || nickname.chars().any(char::is_control)
        {
            bail!("昵称需 1–64 个可显示字符");
        }
        let _permit = app
            .auth
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("身份验证繁忙，请重新连接"))?;
        identity::verify(&public_key, &signature, &app.server_id, &nonce, &audience)?;
        let (identity, server_hash) = app
            .store
            .authenticate_verified(public_key, password)
            .await?;
        drop(_permit);
        let (channel, hash) = match mode {
            SessionMode::Legacy => {
                let hash = check_channel_password(&app, &default_channel, channel_password).await?;
                (Some(default_channel.clone()), hash)
            }
            SessionMode::V2 => {
                // v2 auto-enters the default voice only when it exists and the
                // user may enter it. If the candidate does not exist or is not
                // permitted, login succeeds voice-less and ignores the channel
                // password (there is no voice channel password to verify).
                let default_voice = app.store.default_voice_channel().await?;
                let access = app.store.access(identity.uid.clone()).await?;
                match default_voice_candidate(&access, default_voice.as_deref()) {
                    Some(voice) => {
                        let hash = check_channel_password(&app, &voice, channel_password).await?;
                        (Some(voice), hash)
                    }
                    None => (None, None),
                }
            }
        };
        admit(
            &app,
            nickname,
            identity.uid,
            mode,
            channel.as_deref(),
            hash,
            server_hash,
            Some(ConnectionInfo::new(conn_id, peer, reconnect)),
        )
        .await
    };
    let (session, mut outgoing) = match tokio::time::timeout(Duration::from_secs(15), result).await
    {
        Ok(Ok(value)) => value,
        other => {
            let message = match other {
                Ok(Err(e)) => e.to_string(),
                _ => "身份验证超时".into(),
            };
            app.auth_failures.fetch_add(1, Ordering::Relaxed);
            tracing::info!(
                conn = conn_id,
                peer = %peer_text,
                reason = %message,
                "session_auth_failed"
            );
            let _ = send(&mut socket, &Event::End { message }).await;
            return Ok(());
        }
    };
    let uid = session.member.read().unwrap().uid.clone();
    {
        let own = session.member.read().unwrap();
        tracing::info!(
            conn = session.conn_id,
            uid = %short_id(&own.uid),
            nickname = %own.nickname,
            channel = %own.channel.as_deref().unwrap_or("-"),
            channel_model = session.mode.as_str(),
            slot = own.slot,
            peer = %session.peer,
            reconnect = session.reconnected,
            inherited = session.inherited_channel,
            "session_open"
        );
    }
    let (mut sink, mut stream) = socket.split();
    let writer_session = session.clone();
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {biased; _=writer_session.cancel.cancelled()=>break,event=outgoing.recv()=>{
                let Some(event)=event else{break;};let Ok(raw)=serde_json::to_string(&event) else{break;};
                match tokio::time::timeout(Duration::from_secs(5),sink.send(Message::Text(raw.into()))).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        writer_session.mark_close(CloseCause::WriteError(ErrorInfo::from_error(&error)));
                        break;
                    }
                    Err(_) => {
                        writer_session.mark_close(CloseCause::WriteError(ErrorInfo::timeout()));
                        break;
                    }
                }
            }}
        }
        writer_session.cancel.cancel();
        let end = Event::End {
            message: writer_session.reason.read().unwrap().clone(),
        };
        if let Ok(raw) = serde_json::to_string(&end) {
            let _ =
                tokio::time::timeout(Duration::from_secs(1), sink.send(Message::Text(raw.into())))
                    .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), sink.close()).await;
    });
    let (commands, mut queue) = mpsc::channel::<PendingCommand>(8);
    let owner = session.clone();
    let server = app.clone();
    let worker = tokio::spawn(async move {
        loop {
            let pending = tokio::select! {biased;_=owner.cancel.cancelled()=>break,command=queue.recv()=>{let Some(command)=command else{break;};command}};
            let request = pending.command.request().to_owned();
            let management = matches!(
                &pending.command,
                Command::Manage { .. } | Command::Bans { .. } | Command::ServerSettings { .. }
            );
            let result = handle(&server, &owner, pending).await;
            owner.emit(Event::Result {
                request,
                ok: result.is_ok(),
                message: result
                    .err()
                    .map(|error| {
                        if management
                            && error.downcast_ref::<Rejected>().is_none()
                            && error.downcast_ref::<Busy>().is_none()
                        {
                            tracing::error!(error = %error, "communication management failed");
                            "服务端管理操作失败，请查看服务端日志".into()
                        } else {
                            error.to_string()
                        }
                    })
                    .unwrap_or_default(),
            });
        }
    });
    let mut voice_cancel = session.cancel.child_token();
    let mut budget = app.hub.lock().await.server.flood.commands_per_second;
    let mut window = Instant::now();
    let control_timeout = app.config.control_timeout;
    loop {
        let message = tokio::select! {
            _ = session.cancel.cancelled() => break,
            message = tokio::time::timeout(control_timeout, receive_text(&mut stream)) => message,
        };
        let raw = match message {
            Ok(Ok(Incoming::Text(raw))) => raw,
            Ok(Ok(Incoming::Closed { code })) => {
                session.mark_close(CloseCause::PeerClose { code });
                break;
            }
            Ok(Ok(Incoming::Binary)) => {
                session.end("控制连接只支持 JSON 文本");
                break;
            }
            Ok(Err(error)) => {
                session.mark_close(CloseCause::IoError(ErrorInfo::from_error(&error)));
                break;
            }
            Err(_) => {
                app.control_timeouts.fetch_add(1, Ordering::Relaxed);
                let timeout_ms = control_timeout.as_millis() as u64;
                session.end_with(
                    CloseCause::ReadTimeout { timeout_ms },
                    &format!("控制连接读取超时（{timeout_ms} ms 无消息），连接已结束"),
                );
                break;
            }
        };
        if window.elapsed() >= Duration::from_secs(1) {
            budget = app.hub.lock().await.server.flood.commands_per_second;
            window = Instant::now();
        }
        if budget == 0 {
            session.end("控制请求过于频繁，连接已结束");
            break;
        }
        budget -= 1;
        match serde_json::from_str::<Command>(&raw) {
            Ok(command) => {
                if command.request().is_empty() || command.request().len() > 64 {
                    session.end("请求标识无效");
                    break;
                }
                let stopping = matches!(command, Command::VoiceStop { .. });
                if commands
                    .try_send(PendingCommand {
                        command,
                        voice_cancel: voice_cancel.clone(),
                    })
                    .is_err()
                {
                    session.end("客户端请求队列已满，连接已结束");
                    break;
                }
                if stopping {
                    // Interrupt earlier media waits without bypassing ordered command cleanup.
                    // Later starts belong to a new token and cannot revive cancelled work.
                    voice_cancel.cancel();
                    voice_cancel = session.cancel.child_token();
                }
            }
            Err(_) => {
                session.end("无效的客户端请求");
                break;
            }
        }
    }
    session.cancel.cancel();
    if app.shutdown.is_cancelled() {
        session.mark_close(CloseCause::Shutdown);
    } else {
        session.mark_close(CloseCause::ServerEnd);
    }
    drop(commands);
    // Finish any already-authorized storage mutation before removing its runtime state.
    let _ = worker.await;
    session.stop_voice().await;
    {
        let mut hub = app.hub.lock().await;
        let old_channel = session.member.read().unwrap().channel.clone();
        finish_session_cleanup(&app, &mut hub, &uid, &session, old_channel).await;
    }
    let _ = writer.await;
    let cause = session
        .close_cause
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone()
        .unwrap_or(CloseCause::ServerEnd);
    let reason = session
        .reason
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    tracing::info!(
        conn = session.conn_id,
        uid = %short_id(&uid),
        duration_ms = session.opened.elapsed().as_millis() as u64,
        cause = %cause.code(),
        detail = %cause.detail(),
        reason = %reason,
        peer = %session.peer,
        "control_close"
    );
    Ok(())
}
async fn check_channel_password(
    app: &App,
    channel: &str,
    password: String,
) -> Result<Option<String>> {
    let hash = app.store.channel_password_hash(channel.to_owned()).await?;
    if let Some(hash) = &hash {
        let _permit = app
            .auth
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("身份验证繁忙，请稍后重新加入"))?;
        crate::store::verify_channel_password(hash.clone(), password).await?;
    }
    Ok(hash)
}

// Admission carries the verified Auth target (nullable for v2) in addition to
// the existing connection/credential fields already supplied by socket_session.
#[allow(clippy::too_many_arguments)]
async fn admit(
    app: &App,
    nickname: String,
    uid: String,
    mode: SessionMode,
    channel: Option<&str>,
    channel_hash: Option<String>,
    server_hash: Option<String>,
    connection: Option<ConnectionInfo>,
) -> Result<(Arc<Session>, mpsc::Receiver<Event>)> {
    let connection = connection.unwrap_or_else(ConnectionInfo::anonymous);
    let reconnect_requested = connection.reconnect;
    let mut hub = app.hub.lock().await;
    let old_session = hub.sessions.get(&uid).cloned();
    if old_session.is_some() && !reconnect_requested {
        bail!("此身份已在另一客户端连接，请先断开原连接");
    }
    // Replacing an existing same-UID session does not change the occupancy.
    if old_session.is_none() && hub.sessions.len() >= hub.server.max_members as usize {
        bail!("服务器人数已达上限（{} 人）", hub.server.max_members);
    }
    // Grants/bans use this lock too. Credentials were checked before acquiring it,
    // so only mutable identity state is refreshed here, without repeating Argon2.
    let identity = app.store.identity(uid.clone()).await?;
    if app.shutdown.is_cancelled() {
        bail!("服务端正在关闭");
    }
    if identity.banned {
        bail!("此身份已被服务器封禁");
    }
    if app.store.password_hash().await? != server_hash {
        bail!("服务器密码已更改，请重新连接");
    }
    match mode {
        SessionMode::Legacy => {
            let default = app.store.default_channel().await?;
            if channel != Some(default.as_str())
                || app.store.channel_password_hash(default).await? != channel_hash
            {
                bail!("频道配置已改变，请重新连接");
            }
        }
        SessionMode::V2 => {
            // Only a verified Auth default-voice target is revalidated here;
            // a voice-less v2 login does not depend on the default voice.
            if let Some(voice) = channel {
                if app.store.default_voice_channel().await?.as_deref() != Some(voice)
                    || app.store.channel_password_hash(voice.to_owned()).await? != channel_hash
                {
                    bail!("频道配置已改变，请重新连接");
                }
            }
        }
    }
    let access = app.store.access(uid.clone()).await?;

    // Capture the old session only after every admission check succeeded, so a
    // rejected reconnect never disturbs the current member.
    let old: Option<TakeoverState> = old_session.as_ref().map(|session| {
        let member = session.member.read().unwrap().clone();
        TakeoverState {
            conn_id: session.conn_id,
            nickname: member.nickname,
            channel: member.channel,
            slot: member.slot,
            priority: session.priority.load(Ordering::Acquire),
            send: session.send.load(Ordering::Acquire),
            receive: session.receive.load(Ordering::Acquire),
            transmission: session.transmission.load(Ordering::Acquire),
            muted: session.muted.read().unwrap().clone(),
        }
    });

    // S2 takeover inherits the old location when it still exists and the
    // refreshed access permits it; otherwise it falls back to the authenticated
    // default target. v2 only inherits a Voice channel, so a legacy session
    // sitting in a text channel is never adopted as a v2 voice location.
    let mut member_channel: Option<String>;
    let mut inherited_channel = false;
    match mode {
        SessionMode::Legacy => {
            let default = channel.context("缺少准入频道")?;
            member_channel = Some(default.to_owned());
            if let Some(state) = &old {
                if let Some(old_channel) = state.channel.as_deref() {
                    if let Some(room) = hub.rooms.iter().find(|room| room.channel.id == old_channel)
                    {
                        if access.can(ViewChannel, Some(old_channel))
                            && (room.channel.kind != ChannelKind::Voice
                                || access.can(JoinVoice, Some(old_channel)))
                        {
                            if old_channel != default {
                                inherited_channel = true;
                            }
                            member_channel = Some(old_channel.to_owned());
                        }
                    }
                }
            }
            // Legacy fallback validation keeps the original error behavior.
            let target = member_channel.as_deref().context("缺少准入频道")?;
            let room = hub
                .rooms
                .iter()
                .find(|r| r.channel.id == target)
                .context(Rejected("频道不存在"))?;
            if !access.can(ViewChannel, Some(target))
                || (room.channel.kind == ChannelKind::Voice && !access.can(JoinVoice, Some(target)))
            {
                bail!(Rejected("没有进入默认频道的权限"));
            }
        }
        SessionMode::V2 => {
            // Auth only passes Some(...) after verifying the default voice
            // password. Never auto-enter a voice that was not verified; if the
            // verified default is no longer usable under fresh access, remain
            // voice-less instead of failing the whole login.
            let mut candidate = channel.map(|value| value.to_owned());
            if let Some(voice) = candidate.as_deref() {
                let usable = hub
                    .rooms
                    .iter()
                    .any(|r| r.channel.id == voice && r.channel.kind == ChannelKind::Voice)
                    && access.can(ViewChannel, Some(voice))
                    && access.can(JoinVoice, Some(voice));
                if !usable {
                    candidate = None;
                }
            }
            member_channel = candidate;
            if let Some(state) = &old {
                if let Some(old_channel) = state.channel.as_deref() {
                    if let Some(room) = hub.rooms.iter().find(|room| room.channel.id == old_channel)
                    {
                        if room.channel.kind == ChannelKind::Voice
                            && access.can(ViewChannel, Some(old_channel))
                            && access.can(JoinVoice, Some(old_channel))
                        {
                            if channel != Some(old_channel) {
                                inherited_channel = true;
                            }
                            member_channel = Some(old_channel.to_owned());
                        }
                    }
                }
            }
        }
    }
    let permissions = member_channel
        .as_deref()
        .map_or_else(Permissions::none, |channel| access.permissions(channel));
    let privilege_available = app.store.privilege_available().await?;

    let slot = if let Some(state) = &old {
        // Keep the listener-visible slot stable across takeover.
        state.slot
    } else {
        (0..TRACKS as u16)
            .find(|slot| {
                hub.sessions
                    .values()
                    .all(|s| s.member.read().unwrap().slot != *slot)
            })
            .context("成员容量已满")?
    };
    let nickname = old
        .as_ref()
        .map_or(nickname, |state| state.nickname.clone());
    let priority = if mode == SessionMode::Legacy {
        // Legacy takeover keeps the original priority inheritance rule.
        old.as_ref().is_some_and(|state| state.priority)
    } else {
        // v2 only carries priority when the voice location is inherited
        // unchanged and UsePriority still permits it there. A fallback voice
        // or a voice-less fallback never reuses an old channel's priority.
        old.as_ref().is_some_and(|state| {
            state.priority
                && state.channel.is_some()
                && state.channel.as_deref() == member_channel.as_deref()
                && member_channel
                    .as_deref()
                    .is_some_and(|channel| access.can(UsePriority, Some(channel)))
        })
    };
    let send = old.as_ref().is_some_and(|state| state.send) && permissions.speak;
    let receive = old.as_ref().is_none_or(|state| state.receive);
    let transmission = old.as_ref().map_or(0, |state| state.transmission);
    let muted = old
        .as_ref()
        .map(|state| state.muted.clone())
        .unwrap_or_default();
    let (out, rx) = mpsc::channel(128);
    let cancel = app.shutdown.child_token();
    let session = Arc::new(Session {
        token: uuid::Uuid::new_v4().to_string(),
        mode,
        files: RwLock::new(FileScope::new(&cancel)),
        access: RwLock::new(access),
        priority: Arc::new(AtomicBool::new(priority)),
        member: RwLock::new(Member {
            priority,
            uid: uid.clone(),
            nickname: nickname.clone(),
            channel: member_channel,
            slot,
            admin: identity.admin,
            permissions: permissions.clone(),
            input_muted: !send,
            output_muted: !receive,
        }),
        out,
        cancel,
        reason: Arc::new(RwLock::new("服务器连接已结束".into())),
        send: AtomicBool::new(send),
        receive: AtomicBool::new(receive),
        speak: AtomicBool::new(permissions.speak),
        transmission: Arc::new(AtomicU64::new(transmission)),
        muted: RwLock::new(muted),
        voice: Mutex::new(None),
        conn_id: connection.conn_id,
        peer: connection.peer,
        opened: connection.opened,
        close_cause: RwLock::new(None),
        reconnected: old.is_some(),
        inherited_channel,
    });

    if let Some(state) = &old {
        if let Some(current) = &old_session {
            current.end_with(
                CloseCause::Replaced {
                    by_conn: connection.conn_id,
                },
                "此身份已在另一连接重新登录",
            );
        }
        tracing::info!(
            old_conn = state.conn_id,
            new_conn = connection.conn_id,
            uid = %short_id(&uid),
            "session_replaced"
        );
    }
    // Atomic same-UID replacement: no map gap and exactly one snapshot for the
    // other members. The old cleanup task later sees Arc::ptr_eq false and
    // must not remove/notify this new session.
    hub.sessions.insert(uid.clone(), session.clone());
    session.emit(Event::Welcome {
        privilege_available,
        uid: uid.clone(),
        server: app.server_id.clone(),
        session: session.token.clone(),
        tracks: TRACKS as u16,
        snapshot: snapshot(&hub, &session),
    });
    notify(&hub);
    if old.is_some() {
        // At most one "reconnected" event for other online members; never a
        // leave/join pair. The reconnecting member itself does not receive it.
        let notice = format!("{nickname} 重新连接");
        for other in hub.sessions.values() {
            let other_uid = other.member.read().unwrap().uid.clone();
            if other_uid != uid && !other.cancel.is_cancelled() {
                other.emit(Event::Notice {
                    message: notice.clone(),
                });
            }
        }
    }
    Ok((session, rx))
}

async fn handle(app: &Arc<App>, session: &Arc<Session>, pending: PendingCommand) -> Result<()> {
    if session.cancel.is_cancelled() {
        bail!("连接已结束");
    }
    match pending.command {
        Command::Permissions { request } => {
            let actor = AdminActor::Identity(session.member.read().unwrap().uid.clone());
            session.emit(Event::Permissions {
                request,
                config: app.store.permission_config(actor).await?,
            });
        }
        Command::GroupMember {
            request,
            uid,
            channel,
        } => {
            let actor = AdminActor::Identity(session.member.read().unwrap().uid.clone());
            session.emit(Event::GroupMember {
                request,
                member: app.store.group_member(actor, uid, channel).await?,
            });
        }
        Command::Ping { .. } => {}
        Command::Manage { command, .. } => {
            let actor = AdminActor::Identity(session.member.read().unwrap().uid.clone());
            manage_as(app, command, actor).await?;
        }
        Command::Bans { request, after } => {
            let actor = AdminActor::Identity(session.member.read().unwrap().uid.clone());
            let (uids, next) = app.store.bans(actor, after).await?;
            session.emit(Event::Bans {
                request,
                uids,
                next,
            });
        }
        Command::ServerSettings { request } => {
            let actor = AdminActor::Identity(session.member.read().unwrap().uid.clone());
            let hub = app.hub.lock().await;
            app.store.require_admin(actor).await?;
            let settings = current_settings(app, &hub).await?;
            session.emit(Event::ServerSettings { request, settings });
        }
        Command::ClaimPrivilege { code, .. } => {
            let hub = app.hub.lock().await;
            if session.cancel.is_cancelled() || app.shutdown.is_cancelled() {
                bail!("连接已结束");
            }
            let uid = session.member.read().unwrap().uid.clone();
            app.store.claim_privilege(uid, code).await?;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        Command::Join {
            channel, password, ..
        } => {
            if session.member.read().unwrap().channel.as_deref() == Some(channel.as_str()) {
                return Ok(());
            }
            let v2 = session.mode == SessionMode::V2;
            if v2 {
                // v2 join only accepts voice channels. Type matching is a
                // business error reported before password verification, and a
                // failed join leaves the current voice location untouched.
                let hub = app.hub.lock().await;
                if session.cancel.is_cancelled() || app.shutdown.is_cancelled() {
                    bail!("连接已结束");
                }
                let room = hub
                    .rooms
                    .iter()
                    .find(|r| r.channel.id == channel)
                    .context(Rejected("频道不存在"))?;
                if room.channel.kind != ChannelKind::Voice {
                    bail!(Rejected(TEXT_CHANNEL_JOIN_REJECTED));
                }
            }
            let hash = check_channel_password(app, &channel, password).await?;
            let mut hub = app.hub.lock().await;
            if session.cancel.is_cancelled() || app.shutdown.is_cancelled() {
                bail!("连接已结束");
            }
            if app.store.channel_password_hash(channel.clone()).await? != hash {
                bail!("频道配置已改变，请重新加入");
            }
            if v2 {
                check_join_voice(&hub, session, &channel)?;
            } else {
                check_join(&hub, session, &channel)?;
            }
            session.stop_voice().await;
            session.priority.store(false, Ordering::Release);
            {
                let mut scope = session.files.write().unwrap();
                scope.channel.cancel();
                *scope = FileScope::new(&session.cancel);
            }
            let previous = session.member.write().unwrap().channel.replace(channel);
            if let Some(previous) = previous {
                cleanup_empty_channel(app, &mut hub, previous).await;
            }
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        Command::Text { text, scope, .. } => {
            if session.mode == SessionMode::V2 && scope == TextScope::Channel {
                bail!(V2_TEXT_UNAVAILABLE);
            }
            // Persist and broadcast while holding the hub lock so live event
            // order matches durable `seq` order across concurrent senders.
            let hub = app.hub.lock().await;
            let own = session.member.read().unwrap().clone();
            if text.trim().is_empty() || text.len() > 4000 {
                bail!("消息需 1–4000 字节");
            }
            match scope {
                TextScope::Server => {
                    // Server broadcasts require a Server-scoped grant. A channel
                    // administrator cannot gain this through channel membership.
                    if !session.access.read().unwrap().can(ServerText, None) {
                        bail!("没有发送服务器消息的权限");
                    }
                    if !app.allow_message(&own.uid) {
                        bail!("{MESSAGE_RATE_REJECTED}");
                    }
                    let message = app
                        .store
                        .append_text_message(
                            TextScope::Server,
                            None,
                            own.uid.clone(),
                            own.nickname.clone(),
                            text.clone(),
                        )
                        .await?;
                    for target in hub.sessions.values().filter(|s| !s.cancel.is_cancelled()) {
                        target.emit(Event::ServerText {
                            uid: own.uid.clone(),
                            nickname: own.nickname.clone(),
                            text: text.clone(),
                            seq: Some(message.seq),
                            created_at: Some(message.created_at),
                        });
                    }
                }
                TextScope::Channel => {
                    let channel = own.channel.clone().context("频道不存在")?;
                    if !own.permissions.text {
                        bail!("没有发送频道消息的权限");
                    }
                    if !app.allow_message(&own.uid) {
                        bail!("{MESSAGE_RATE_REJECTED}");
                    }
                    let message = app
                        .store
                        .append_text_message(
                            TextScope::Channel,
                            Some(channel.clone()),
                            own.uid.clone(),
                            own.nickname.clone(),
                            text.clone(),
                        )
                        .await?;
                    for target in hub.sessions.values().filter(|s| {
                        !s.cancel.is_cancelled()
                            && s.member.read().unwrap().channel.as_deref() == Some(channel.as_str())
                            && s.can(ReadMessages, &channel)
                    }) {
                        target.emit(Event::Text {
                            uid: own.uid.clone(),
                            nickname: own.nickname.clone(),
                            channel: channel.clone(),
                            text: text.clone(),
                            seq: Some(message.seq),
                            created_at: Some(message.created_at),
                        });
                    }
                }
            }
        }
        Command::Voice { request } => {
            native::start(app, session, request, pending.voice_cancel).await?;
        }
        Command::Attachment { file, text, .. } => {
            if session.mode == SessionMode::V2 {
                bail!(V2_TEXT_UNAVAILABLE);
            }
            // Validate before publishing: caption and file form one channel event.
            if text.len() > 4000 {
                bail!("消息长度不能超过 4000 字节");
            }
            // Persistence (`published=1` + message insert) and broadcast share the
            // hub lock, so a failed DB write is never broadcast and live order
            // matches history order.
            let hub = app.hub.lock().await;
            let own = session.member.read().unwrap().clone();
            let channel = own.channel.clone().context("频道不存在")?;
            if !own.permissions.text {
                bail!("没有发送消息的权限，请管理员授权");
            }
            if !own.permissions.attach_files {
                bail!("没有发送附件的权限，请管理员授权");
            }
            if !app.allow_message(&own.uid) {
                bail!("{MESSAGE_RATE_REJECTED}");
            }
            let message = app
                .store
                .append_attachment_message(
                    channel.clone(),
                    own.uid.clone(),
                    own.nickname.clone(),
                    file,
                    text,
                )
                .await?
                .context("附件不存在、尚未上传完成、不属于你或已发布")?;
            let attachment = message.attachment.context("附件元数据缺失")?;
            let event = Event::Attachment {
                uid: own.uid,
                nickname: own.nickname,
                channel: channel.clone(),
                file: attachment,
                text: message.text,
                seq: Some(message.seq),
                created_at: Some(message.created_at),
            };
            for target in hub.sessions.values().filter(|s| {
                s.member.read().unwrap().channel.as_deref() == Some(channel.as_str())
                    && s.can(ReadMessages, &channel)
            }) {
                target.emit(event.clone());
            }
        }
        Command::History {
            request,
            scope,
            before,
            limit,
        } => {
            if session.mode == SessionMode::V2 && scope == TextScope::Channel {
                bail!(V2_TEXT_UNAVAILABLE);
            }
            let own = session.member.read().unwrap().clone();
            let limit = match limit {
                None => history::HISTORY_PAGE_DEFAULT,
                Some(value) if (1..=history::HISTORY_PAGE_MAX as u16).contains(&value) => {
                    usize::from(value)
                }
                Some(_) => bail!("历史条数需在 1–100"),
            };
            let (db_channel, event_channel) = match scope {
                TextScope::Server => (None, None),
                TextScope::Channel => {
                    let channel = own.channel.clone().context("频道不存在")?;
                    if !session.can(ReadMessages, &channel) {
                        bail!("没有读取此频道消息的权限");
                    }
                    (Some(channel.clone()), Some(channel))
                }
            };
            let before = before
                .as_deref()
                .map(|raw| history::decode_history_cursor(raw, scope, db_channel.as_deref()))
                .transpose()?;
            let _history_permit = app
                .history_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| anyhow::anyhow!("历史请求繁忙，请稍后重试"))?;
            if !app.allow_history(&own.uid) {
                bail!("历史请求过于频繁，请稍后再试");
            }
            let candidates = app
                .store
                .history_messages(scope, db_channel.clone(), before, limit + 1)
                .await?;
            let candidate_count = candidates.len();
            let mut messages = Vec::new();
            let mut bytes = 2usize;
            for message in candidates {
                let len = serde_json::to_vec(&message)?.len();
                let extra = len + usize::from(!messages.is_empty());
                if !messages.is_empty() && bytes + extra > history::HISTORY_PAGE_BYTES {
                    break;
                }
                bytes += extra;
                messages.push(message);
                if messages.len() == limit {
                    break;
                }
            }
            let has_more = messages.len() < candidate_count;
            let next = if has_more {
                messages.last().map(|message| {
                    history::encode_history_cursor(
                        scope,
                        db_channel.as_deref(),
                        message.created_at,
                        message.seq,
                    )
                })
            } else {
                None
            };
            session.emit(Event::History {
                request,
                scope,
                channel: event_channel,
                messages,
                next,
            });
        }
        Command::VoiceStop { .. } => {
            session.stop_voice().await;
        }
        Command::LeaveVoice { .. } => {
            if session.mode == SessionMode::Legacy {
                bail!(LEGACY_MODEL_REJECTED);
            }
            let mut hub = app.hub.lock().await;
            if session.cancel.is_cancelled() || app.shutdown.is_cancelled() {
                bail!("连接已结束");
            }
            let previous = session.member.read().unwrap().channel.clone();
            let Some(previous) = previous else {
                // Idempotent when already voice-less: no media generation bump,
                // no cleanup/refresh, and no duplicate VoiceState event.
                session.priority.store(false, Ordering::Release);
                return Ok(());
            };
            session.stop_voice().await;
            session.priority.store(false, Ordering::Release);
            {
                // Stage 2 keeps the legacy single-current-channel FileScope
                // for v2 voice sessions (HTTP target auth is stage 4), so
                // leaving the voice channel cancels in-flight current-channel
                // transfers exactly like switching channels does.
                let mut scope = session.files.write().unwrap();
                scope.channel.cancel();
                *scope = FileScope::new(&session.cancel);
            }
            session.member.write().unwrap().channel = None;
            cleanup_empty_channel(app, &mut hub, previous).await;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        Command::Controls { send, receive, .. } => {
            let hub = app.hub.lock().await;
            let channel = session.member.read().unwrap().channel.clone();
            if send || receive {
                match (session.mode, channel.as_deref()) {
                    (SessionMode::V2, None) => bail!(NO_VOICE_REJECTED),
                    (_, Some(channel)) => require_voice_channel(&hub, channel)?,
                    (SessionMode::Legacy, None) => bail!("频道不存在"),
                }
            }
            if send && !session.speak.load(Ordering::Acquire) {
                bail!("没有发言权限");
            }
            let sending = session.send.swap(send, Ordering::AcqRel);
            if sending != send {
                session.transmission.fetch_add(1, Ordering::AcqRel);
            }
            let receiving = session.receive.swap(receive, Ordering::AcqRel);
            if sending != send || receiving != receive {
                notify(&hub);
            }
        }
        Command::PersonalMute { uids, .. } => {
            if uids.len() > TRACKS || uids.iter().any(|u| u.len() != 43) {
                bail!("个人静音列表无效");
            }
            *session.muted.write().unwrap() = uids.into_iter().collect();
        }
        Command::Auth { .. } => bail!("此连接已完成身份认证"),
    }
    Ok(())
}

#[cfg(test)]
async fn manage(app: &Arc<App>, command: ManagementCommand) -> Result<()> {
    manage_as(app, command, AdminActor::Local).await
}
#[cfg(test)]
async fn admit_legacy(
    app: &App,
    nickname: String,
    uid: String,
    channel: &str,
    channel_hash: Option<String>,
    server_hash: Option<String>,
    connection: Option<ConnectionInfo>,
) -> Result<(Arc<Session>, mpsc::Receiver<Event>)> {
    admit(
        app,
        nickname,
        uid,
        SessionMode::Legacy,
        Some(channel),
        channel_hash,
        server_hash,
        connection,
    )
    .await
}
async fn manage_as(app: &Arc<App>, command: ManagementCommand, actor: AdminActor) -> Result<()> {
    let _permit = app
        .management
        .0
        .clone()
        .try_acquire_owned()
        .map_err(|_| Rejected("管理操作繁忙"))?;
    let result = apply_management(app, command, actor).await;
    result.map_err(|error| {
        if error.downcast_ref::<Rejected>().is_some() || error.downcast_ref::<Busy>().is_some() {
            error
        } else {
            tracing::error!(error = %error, "communication management failed");
            anyhow::anyhow!(Rejected("服务端管理操作失败，请查看服务端日志"))
        }
    })
}
async fn apply_management(
    app: &Arc<App>,
    command: ManagementCommand,
    actor: AdminActor,
) -> Result<()> {
    if app.shutdown.is_cancelled() {
        bail!("服务端正在关闭");
    }
    match command {
        ManagementCommand::SaveGroup { config } => {
            let hub = app.hub.lock().await;
            app.store.save_group(actor, config).await?;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::RenameGroup { id, name } => {
            let hub = app.hub.lock().await;
            app.store.rename_group(actor, id, name).await?;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::DeleteGroup { id } => {
            let hub = app.hub.lock().await;
            app.store.delete_group(actor, id).await?;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::GroupDefaults { defaults } => {
            let hub = app.hub.lock().await;
            app.store.save_group_defaults(actor, defaults).await?;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::ServerGroups { uid, groups } => {
            let hub = app.hub.lock().await;
            app.store.assign_server_groups(actor, uid, groups).await?;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::ChannelGroup {
            uid,
            channel,
            group,
        } => {
            let hub = app.hub.lock().await;
            app.store
                .assign_channel_group(actor, uid, channel, group)
                .await?;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::Administrator { uid, enabled } => {
            let hub = app.hub.lock().await;
            app.store.appoint_admin(actor, uid, enabled).await?;
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::RemoveMember {
            uid,
            channel,
            password,
        } => {
            remove_member(app, actor, uid, channel, password).await?;
        }
        ManagementCommand::Priority {
            uid,
            channel,
            enabled,
        } => {
            let hub = app.hub.lock().await;
            app.store
                .check_priority(actor, uid.clone(), channel.clone(), enabled)
                .await?;
            let target = hub.sessions.get(&uid).context(Rejected("成员已离线"))?;
            if target.member.read().unwrap().channel.as_deref() != Some(channel.as_str()) {
                bail!(Rejected("成员已离开目标频道"));
            }
            require_voice_channel(&hub, &channel)?;
            target.priority.store(enabled, Ordering::Release);
            emit_priority(&hub, &uid, &channel, enabled).await;
            notify(&hub);
        }
        ManagementCommand::ServerInfo { name, welcome } => {
            let mut hub = app.hub.lock().await;
            hub.server = app.store.patch_server_info(actor, name, welcome).await?;
            publish_settings(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::ConfigureChannel { config } => {
            if matches!(config.password, ChannelPasswordChange::Set { .. }) {
                app.store
                    .authorize(
                        actor.clone(),
                        if config.id.is_some() {
                            EditPassword
                        } else if config.lifetime == crate::protocol::ChannelLifetime::Temporary {
                            CreateTemporary
                        } else {
                            CreatePermanent
                        },
                        config.id.clone(),
                    )
                    .await?;
            }
            let hash = match &config.password {
                ChannelPasswordChange::Keep => None,
                ChannelPasswordChange::Clear => Some(None),
                ChannelPasswordChange::Set { value } => {
                    Some(crate::store::hash_channel_password(Some(value.clone())).await?)
                }
            };
            let mut hub = app.hub.lock().await;
            let changed = config.id.clone();
            let previous_ids: HashSet<_> = hub.rooms.iter().map(|r| r.channel.id.clone()).collect();
            app.store.configure_channel(actor, config, hash).await?;
            let channels = app.store.channels().await?;
            let mut rooms = Vec::with_capacity(channels.len());
            for channel in channels {
                let media = hub
                    .rooms
                    .iter()
                    .find(|r| r.channel.id == channel.id)
                    .map(|r| r.media.clone())
                    .unwrap_or_else(|| broadcast::channel(16).0);
                rooms.push(Room { channel, media });
            }
            hub.rooms = rooms;
            refresh_access(app, &hub).await?;
            notify(&hub);
            let affected = hub.rooms.iter().find(|r| {
                changed.as_ref().map_or_else(
                    || !previous_ids.contains(&r.channel.id),
                    |id| r.channel.id == *id,
                )
            });
            if let Some(room) = affected {
                let message = format!(
                    "频道“{}”{}",
                    room.channel.name,
                    if changed.is_some() {
                        "的设置已更新"
                    } else {
                        "已创建"
                    }
                );
                for target in hub
                    .sessions
                    .values()
                    .filter(|s| !s.cancel.is_cancelled() && s.can(ViewChannel, &room.channel.id))
                {
                    target.emit(Event::Notice {
                        message: message.clone(),
                    });
                }
            }
        }
        ManagementCommand::ServerSettings {
            config,
            limits,
            password,
        } => {
            let password = app
                .store
                .prepare_server_password(actor.clone(), password)
                .await?;
            let mut hub = app.hub.lock().await;
            app.store
                .save_server_settings(actor, config.clone(), limits.clone(), password)
                .await?;
            hub.server = config;
            app.files.configure(limits);
            publish_settings(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::FileLimits { limits } => {
            let hub = app.hub.lock().await;
            app.store.set_file_limits_as(actor, limits.clone()).await?;
            app.files.configure(limits);
            publish_settings(app, &hub).await?;
        }
        ManagementCommand::ChatSettings { settings } => {
            let hub = app.hub.lock().await;
            app.store
                .save_chat_settings(actor, settings.clone())
                .await?;
            *app.chat.write().unwrap() = settings;
            publish_settings(app, &hub).await?;
            // Apply a tightened retention policy immediately instead of waiting
            // for the next periodic tick.
            app.history_notify.notify_one();
            notify(&hub);
        }
        ManagementCommand::HardeningSettings { settings } => {
            let hub = app.hub.lock().await;
            app.store
                .save_hardening_settings(actor, settings.clone())
                .await?;
            *app.hardening.write().unwrap() = settings;
            publish_settings(app, &hub).await?;
        }
        ManagementCommand::Channel { id, name, kind } => {
            let mut hub = app.hub.lock().await;
            app.store.channel(actor, id, name, kind).await?;
            let channels = app.store.channels().await?;
            for channel in channels {
                if let Some(room) = hub.rooms.iter_mut().find(|r| r.channel.id == channel.id) {
                    room.channel = channel;
                } else {
                    hub.rooms.push(Room {
                        channel,
                        media: broadcast::channel(16).0,
                    });
                }
            }
            refresh_access(app, &hub).await?;
            notify(&hub);
        }
        ManagementCommand::ChannelPassword { id, password } => {
            app.store
                .authorize(actor.clone(), EditPassword, Some(id.clone()))
                .await?;
            let hash = crate::store::hash_channel_password(password).await?;
            let mut hub = app.hub.lock().await;
            let required = hash.is_some();
            app.store
                .set_channel_password_hash(actor, id.clone(), hash)
                .await?;
            let room = hub
                .rooms
                .iter_mut()
                .find(|r| r.channel.id == id)
                .context("频道状态不一致")?;
            room.channel.password_required = required;
            notify(&hub);
        }
        ManagementCommand::DeleteChannel { id, .. } => {
            // Serialize admission and deletion. Validate every fallback before committing:
            // a failed deletion must neither remove the room nor move any occupant.
            let mut hub = app.hub.lock().await;
            let legacy_destination = app.store.default_channel().await?;
            // Legacy occupants return to the legacy default target (old rule).
            // v2 voice occupants prefer the default voice when permitted and
            // otherwise become voice-less; they never fall back to a text channel.
            let candidates: Vec<_> = hub
                .sessions
                .values()
                .filter(|s| {
                    !s.cancel.is_cancelled()
                        && s.member.read().unwrap().channel.as_deref() == Some(id.as_str())
                })
                .cloned()
                .collect();
            let mut targets: Vec<(Arc<Session>, Option<String>)> = Vec::new();
            for target in candidates {
                let destination = match target.mode {
                    SessionMode::Legacy => {
                        check_join(&hub, &target, &legacy_destination)?;
                        Some(legacy_destination.clone())
                    }
                    SessionMode::V2 => {
                        let uid = target.member.read().unwrap().uid.clone();
                        let access = app.store.access(uid).await?;
                        let default_voice = app.store.default_voice_channel().await?;
                        default_voice_candidate(&access, default_voice.as_deref())
                    }
                };
                targets.push((target, destination));
            }
            let channel_name = hub
                .rooms
                .iter()
                .find(|r| r.channel.id == id)
                .map(|r| r.channel.name.clone())
                .unwrap_or_else(|| id.clone());
            let observers: Vec<_> = hub
                .sessions
                .values()
                .filter(|s| {
                    !s.cancel.is_cancelled()
                        && s.member.read().unwrap().channel.as_deref() != Some(id.as_str())
                        && s.can(ViewChannel, &id)
                })
                .cloned()
                .collect();
            // Administrative returns retain the authenticated Server session. The
            // default password is for admission; destination permissions still apply.
            let pending_attachments = app
                .store
                .delete_channel(
                    actor,
                    id.clone(),
                    targets
                        .iter()
                        .map(|(s, _)| s.member.read().unwrap().uid.clone())
                        .collect(),
                )
                .await?;
            for (target, destination) in &targets {
                target.stop_voice().await;
                {
                    let mut scope = target.files.write().unwrap();
                    scope.channel.cancel();
                    *scope = FileScope::new(&target.cancel);
                }
                target.member.write().unwrap().channel = destination.clone();
                target.priority.store(false, Ordering::Release);
            }
            hub.rooms.retain(|r| r.channel.id != id);
            refresh_access(app, &hub).await?;
            notify(&hub);
            for observer in observers {
                observer.emit(Event::Notice {
                    message: format!("频道“{channel_name}”已删除"),
                });
            }
            for (target, destination) in targets {
                target.emit(Event::Notice {
                    message: if target.mode == SessionMode::V2 && destination.is_none() {
                        "所在频道已删除，当前未加入语音频道".into()
                    } else {
                        "所在频道已删除，已返回默认频道".into()
                    },
                });
            }
            // Message attachment objects are removed after the room and occupants
            // are consistent. A failed deletion keeps `ready=-1` for the history
            // task / next startup to retry.
            drop(hub);
            let mut cleanup_failed = false;
            for attachment in pending_attachments {
                if let Err(error) =
                    files::purge_pending_attachment(&app.files, &app.store, &app.quota, &attachment)
                        .await
                {
                    tracing::error!(%error, attachment = %short_id(&attachment), "deleted channel attachment cleanup failed; will retry");
                    cleanup_failed = true;
                }
            }
            if cleanup_failed {
                app.history_notify.notify_one();
            }
        }
        ManagementCommand::Kick { uid, ban, .. } => {
            let hub = app.hub.lock().await;
            let target = hub.sessions.get(&uid).context(Rejected("成员已离线"))?;
            if ban {
                app.store.ban(actor, uid, true).await?;
            } else {
                app.store.kick(actor, uid).await?;
            }
            target.end(if ban {
                "此身份已被管理员封禁"
            } else {
                "你已被管理员踢出服务器"
            });
            target.stop_voice().await;
            if ban {
                publish_bans(app, &hub).await?;
            }
        }
        ManagementCommand::Unban { uid, .. } => {
            let hub = app.hub.lock().await;
            app.store.ban(actor, uid, false).await?;
            publish_bans(app, &hub).await?;
        }
    }
    Ok(())
}
fn check_join(hub: &Hub, session: &Session, channel: &str) -> Result<()> {
    let room = hub
        .rooms
        .iter()
        .find(|r| r.channel.id == channel)
        .context(Rejected("频道不存在"))?;
    if !session.can(ViewChannel, channel)
        || (room.channel.kind == ChannelKind::Voice && !session.can(JoinVoice, channel))
    {
        bail!(Rejected("没有进入频道的权限"));
    }
    Ok(())
}
fn check_join_voice(hub: &Hub, session: &Session, channel: &str) -> Result<()> {
    let room = hub
        .rooms
        .iter()
        .find(|r| r.channel.id == channel)
        .context(Rejected("频道不存在"))?;
    if room.channel.kind != ChannelKind::Voice {
        bail!(Rejected(TEXT_CHANNEL_JOIN_REJECTED));
    }
    if !session.can(ViewChannel, channel) || !session.can(JoinVoice, channel) {
        bail!(Rejected("没有进入频道的权限"));
    }
    Ok(())
}
/// The default voice channel a v2 login or transition may enter: it must exist
/// and the target identity must hold both `ViewChannel` and `JoinVoice` there.
/// Otherwise the v2 session stays/becomes voice-less instead of failing login.
fn default_voice_candidate(access: &AccessState, default_voice: Option<&str>) -> Option<String> {
    default_voice
        .filter(|channel| {
            access.can(ViewChannel, Some(*channel)) && access.can(JoinVoice, Some(*channel))
        })
        .map(str::to_owned)
}
async fn remove_member(
    app: &Arc<App>,
    actor: AdminActor,
    uid: String,
    source: String,
    password: String,
) -> Result<()> {
    let mode = {
        let hub = app.hub.lock().await;
        hub.sessions.get(&uid).map(|session| session.mode)
    };
    if mode == Some(SessionMode::V2) {
        return remove_voice_member(app, actor, uid, source, password).await;
    }
    // Legacy removal keeps the original single-current-channel behavior.
    let destination = app.store.default_channel().await?;
    let hash = check_channel_password(app, &destination, password).await?;
    let mut hub = app.hub.lock().await;
    let target = hub
        .sessions
        .get(&uid)
        .context(Rejected("成员已离线"))?
        .clone();
    if target.mode != SessionMode::Legacy {
        bail!(Rejected("成员状态已改变，请重试"));
    }
    let previous = target
        .member
        .read()
        .unwrap()
        .channel
        .clone()
        .context(Rejected("成员未加入语音频道"))?;
    if previous == destination {
        bail!(Rejected("成员已在目标频道"));
    }
    if source != previous {
        bail!(Rejected("成员已离开目标频道"));
    }
    require_voice_channel(&hub, &previous)?;
    if app.store.default_channel().await? != destination {
        bail!(Rejected("默认频道已改变"));
    }
    app.store
        .check_remove_member(actor, uid, &previous, &destination)
        .await?;
    check_join(&hub, &target, &destination)?;
    if app.store.channel_password_hash(destination.clone()).await? != hash {
        bail!(Rejected("频道密码已改变"));
    }
    target.stop_voice().await;
    {
        let mut scope = target.files.write().unwrap();
        scope.channel.cancel();
        *scope = FileScope::new(&target.cancel);
    }
    target.member.write().unwrap().channel = Some(destination);
    target.priority.store(false, Ordering::Release);
    cleanup_empty_channel(app, &mut hub, previous).await;
    refresh_access(app, &hub).await?;
    notify(&hub);
    target.emit(Event::Notice {
        message: "你已被踢出频道，已返回默认频道".into(),
    });
    Ok(())
}
/// v2 `RemoveMember` moves a voice occupant back to the default voice (when it
/// exists and the target may enter it) or to the voice-less state. It never
/// applies the legacy default-text destination and never touches a v2 member
/// that has no voice location.
async fn remove_voice_member(
    app: &Arc<App>,
    actor: AdminActor,
    uid: String,
    source: String,
    password: String,
) -> Result<()> {
    let (peeked_target, previous, default_voice, destination) = {
        let hub = app.hub.lock().await;
        let target = hub
            .sessions
            .get(&uid)
            .context(Rejected("成员已离线"))?
            .clone();
        if target.mode != SessionMode::V2 {
            bail!(Rejected("成员状态已改变，请重试"));
        }
        let previous = target
            .member
            .read()
            .unwrap()
            .channel
            .clone()
            .context(Rejected("成员未加入语音频道"))?;
        if source != previous {
            bail!(Rejected("成员已离开目标频道"));
        }
        require_voice_channel(&hub, &previous)?;
        let access = app.store.access(uid.clone()).await?;
        let default_voice = app.store.default_voice_channel().await?;
        let destination = default_voice_candidate(&access, default_voice.as_deref());
        if destination.as_deref() == Some(previous.as_str()) {
            bail!(Rejected("成员已在目标频道"));
        }
        (target, previous, default_voice, destination)
    };
    // Password verification is the only expensive step; keep it outside the
    // hub lock and revalidate the complete plan underneath the lock below.
    let verified_hash = match destination.as_deref() {
        Some(channel) => Some(check_channel_password(app, channel, password).await?),
        None => None,
    };
    let mut hub = app.hub.lock().await;
    let target = hub
        .sessions
        .get(&uid)
        .context(Rejected("成员已离线"))?
        .clone();
    if !Arc::ptr_eq(&target, &peeked_target) || target.mode != SessionMode::V2 {
        bail!(Rejected("成员状态已改变，请重试"));
    }
    if target.member.read().unwrap().channel.as_deref() != Some(previous.as_str()) {
        bail!(Rejected("成员已离开目标频道"));
    }
    require_voice_channel(&hub, &previous)?;
    let access = app.store.access(uid.clone()).await?;
    let latest_default = app.store.default_voice_channel().await?;
    let latest_destination = default_voice_candidate(&access, latest_default.as_deref());
    if latest_default != default_voice || latest_destination != destination {
        bail!(Rejected("默认频道已改变"));
    }
    if let Some(channel) = destination.as_deref() {
        check_join_voice(&hub, &target, channel)?;
        let current_hash = app.store.channel_password_hash(channel.to_owned()).await?;
        if Some(current_hash) != verified_hash {
            bail!(Rejected("频道密码已改变"));
        }
    }
    app.store
        .check_remove_member_to(actor, uid, &previous, destination.as_deref())
        .await?;
    target.stop_voice().await;
    {
        let mut scope = target.files.write().unwrap();
        scope.channel.cancel();
        *scope = FileScope::new(&target.cancel);
    }
    let returned = destination.is_some();
    target.member.write().unwrap().channel = destination;
    target.priority.store(false, Ordering::Release);
    cleanup_empty_channel(app, &mut hub, previous).await;
    refresh_access(app, &hub).await?;
    notify(&hub);
    target.emit(Event::Notice {
        message: if returned {
            "你已被踢出频道，已返回默认频道".into()
        } else {
            "你已被踢出频道，当前未加入语音频道".into()
        },
    });
    Ok(())
}
fn require_voice_channel(hub: &Hub, channel: &str) -> Result<()> {
    let room = hub
        .rooms
        .iter()
        .find(|r| r.channel.id == channel)
        .context("频道不存在")?;
    if room.channel.kind != ChannelKind::Voice {
        bail!(Rejected("文字频道不支持语音"));
    }
    Ok(())
}
fn voice_context_valid(session: &Session, channel: &str, generation: u64) -> bool {
    !session.cancel.is_cancelled()
        && session.member.read().unwrap().channel.as_deref() == Some(channel)
        && session.transmission.load(Ordering::Acquire) == generation
        && session.can(ViewChannel, channel)
        && session.can(JoinVoice, channel)
}

// Both media transports consume the same authoritative channel frames. Check
// generation at egress as well as ingress so mute/revoke cannot leak queued audio.
fn accepts_frame(session: &Session, frame: &Frame) -> bool {
    !frame.source.is_cancelled()
        && frame.transmission.load(Ordering::Acquire) == frame.epoch
        && frame.at.elapsed() <= MAX_PACKET_AGE
        && frame.uid != session.member.read().unwrap().uid
        && session.receive.load(Ordering::Acquire)
        && !session.muted.read().unwrap().contains(&frame.uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Permissions;
    use crate::test_permissions::TestPermissions;
    async fn admission_fixture() -> (tempfile::TempDir, Arc<App>, String) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("admission.sqlite3");
        let store = Store::open(&path).unwrap();

        let private = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let public = STANDARD.encode(private.verifying_key().to_encoded_point(false).as_bytes());
        store
            .authenticate(public.clone(), String::new())
            .await
            .unwrap();
        let config = Config {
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
        };
        (temp, App::new(config, store).await.unwrap(), public)
    }

    #[tokio::test]
    async fn drain_reports_timeout_and_still_closes_media() {
        let (_temp, app, _) = admission_fixture().await;
        // Hold one real operation slot: no mutation or arbitrary delay is needed
        // to keep the existing shutdown completion condition pending.
        let operation = app.management.0.clone().try_acquire_owned().unwrap();
        let address = app.media.address();
        let error = app
            .drain()
            .await
            .expect_err("drain silently reported completion with an unfinished operation");
        assert!(error
            .downcast_ref::<tokio::time::error::Elapsed>()
            .is_some());
        assert!(app.shutdown.is_cancelled());
        assert!(!app.media.healthy());
        assert!(!app.management.idle());
        drop(operation);
        app.drain().await.unwrap();
        drop(app);
        tokio::net::UdpSocket::bind(address)
            .await
            .expect("timed-out drain retained the media socket after its owner was released");
    }

    #[tokio::test]
    async fn drain_waits_for_database_work_after_its_request_owner_is_gone() {
        let (_temp, app, _) = admission_fixture().await;
        let (entered, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::sync_channel(1);
        let store = app.store.clone();
        let caller = tokio::spawn(async move {
            store
                .call(move |_| {
                    let _ = entered.send(());
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(())
                })
                .await
        });
        ready.await.unwrap();
        caller.abort();
        let mut draining = Box::pin(app.drain());
        assert!(futures::poll!(draining.as_mut()).is_pending());
        let retained_media_until_sql_finishes = app.media.healthy();
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), draining)
            .await
            .unwrap()
            .unwrap();
        assert!(
            retained_media_until_sql_finishes,
            "drain finished before detached SQL work"
        );
        assert!(app.store.idle());
    }

    #[tokio::test]
    async fn admission_rejects_a_server_password_changed_after_verification() {
        let (_temp, app, public) = admission_fixture().await;
        let (identity, verified) = app
            .store
            .authenticate_verified(public, String::new())
            .await
            .unwrap();
        let config = app.store.server_config().await.unwrap();
        manage(
            &app,
            ManagementCommand::ServerSettings {
                config,
                limits: app.files.limits(),
                password: Some("NewServer123".into()),
            },
        )
        .await
        .unwrap();
        let result = admit_legacy(
            &app,
            "pending".into(),
            identity.uid,
            "lobby-voice",
            None,
            verified,
            None,
        )
        .await;
        assert!(result
            .err()
            .unwrap()
            .to_string()
            .contains("服务器密码已更改"));
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn admission_rejects_a_channel_password_changed_after_verification() {
        let (_temp, app, public) = admission_fixture().await;
        let identity = app.store.authenticate(public, String::new()).await.unwrap();
        let hash = check_channel_password(&app, "lobby-voice", String::new())
            .await
            .unwrap();
        manage(
            &app,
            ManagementCommand::ChannelPassword {
                id: "lobby-voice".into(),
                password: Some("new-secret".into()),
            },
        )
        .await
        .unwrap();
        assert!(admit_legacy(
            &app,
            "pending".into(),
            identity.uid,
            "lobby-voice",
            hash,
            None,
            None
        )
        .await
        .is_err());
        assert!(app.hub.lock().await.sessions.is_empty());
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn admission_rejects_a_default_channel_changed_after_challenge() {
        use crate::protocol::{ChannelLifetime, ChannelUpdate};
        let (_temp, app, public) = admission_fixture().await;
        let identity = app.store.authenticate(public, String::new()).await.unwrap();
        manage(
            &app,
            ManagementCommand::ConfigureChannel {
                config: ChannelUpdate {
                    audio_bitrate: None,
                    description: None,
                    id: None,
                    name: "new default".into(),
                    kind: ChannelKind::Voice,
                    lifetime: ChannelLifetime::Permanent,
                    after: None,
                    password: ChannelPasswordChange::Keep,
                    make_default: true,
                },
            },
        )
        .await
        .unwrap();
        assert!(admit_legacy(
            &app,
            "pending".into(),
            identity.uid,
            "lobby-voice",
            None,
            None,
            None
        )
        .await
        .is_err());
        assert!(app.hub.lock().await.sessions.is_empty());
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn v2_admission_rejects_a_default_voice_password_changed_after_verification() {
        let (_temp, app, public) = admission_fixture().await;
        let identity = app.store.authenticate(public, String::new()).await.unwrap();
        let hash = check_channel_password(&app, "lobby-voice", String::new())
            .await
            .unwrap();
        manage(
            &app,
            ManagementCommand::ChannelPassword {
                id: "lobby-voice".into(),
                password: Some("new-secret".into()),
            },
        )
        .await
        .unwrap();
        assert!(admit(
            &app,
            "v2 pending".into(),
            identity.uid,
            SessionMode::V2,
            Some("lobby-voice"),
            hash,
            None,
            None
        )
        .await
        .is_err());
        assert!(app.hub.lock().await.sessions.is_empty());
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn v2_admission_rejects_a_default_voice_changed_after_verification() {
        use crate::protocol::{ChannelLifetime, ChannelUpdate};
        let (_temp, app, public) = admission_fixture().await;
        let identity = app.store.authenticate(public, String::new()).await.unwrap();
        let hash = check_channel_password(&app, "lobby-voice", String::new())
            .await
            .unwrap();
        manage(
            &app,
            ManagementCommand::ConfigureChannel {
                config: ChannelUpdate {
                    audio_bitrate: None,
                    description: None,
                    id: None,
                    name: "new v2 default".into(),
                    kind: ChannelKind::Voice,
                    lifetime: ChannelLifetime::Permanent,
                    after: None,
                    password: ChannelPasswordChange::Keep,
                    make_default: true,
                },
            },
        )
        .await
        .unwrap();
        assert!(admit(
            &app,
            "v2 pending".into(),
            identity.uid,
            SessionMode::V2,
            Some("lobby-voice"),
            hash,
            None,
            None
        )
        .await
        .is_err());
        assert!(app.hub.lock().await.sessions.is_empty());
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn v2_admission_falls_back_voice_less_when_default_voice_permission_is_removed_after_verification(
    ) {
        use crate::permissions::{Capability, GroupInput, GroupKind};
        let (_temp, app, public) = admission_fixture().await;
        let identity = app.store.authenticate(public, String::new()).await.unwrap();
        let uid = identity.uid.clone();
        let hash = check_channel_password(&app, "lobby-voice", String::new())
            .await
            .unwrap();
        // Auth observed a permitted default voice; a concurrent grant change
        // before admit leaves View/Subscribe but removes JoinVoice.
        manage(
            &app,
            ManagementCommand::SaveGroup {
                config: GroupInput {
                    id: None,
                    kind: GroupKind::Server,
                    name: "admit-no-join".into(),
                    capabilities: vec![
                        Capability::ViewChannel,
                        Capability::Subscribe,
                        Capability::ReadMessages,
                        Capability::ListFiles,
                    ],
                    assignable: vec![],
                },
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
            .find(|group| group.name == "admit-no-join")
            .unwrap()
            .id;
        manage(
            &app,
            ManagementCommand::ServerGroups {
                uid: uid.clone(),
                groups: vec![group],
            },
        )
        .await
        .unwrap();
        let (session, mut events) = admit(
            &app,
            "v2 fallback".into(),
            uid.clone(),
            SessionMode::V2,
            Some("lobby-voice"),
            hash,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(session.member.read().unwrap().channel, None);
        assert_eq!(
            session.member.read().unwrap().permissions,
            Permissions::none()
        );
        assert!(!session.speak.load(Ordering::Acquire));
        assert!(!session.send.load(Ordering::Acquire));
        let Some(Event::Welcome { snapshot, .. }) = events.recv().await else {
            panic!("missing v2 welcome")
        };
        let own = snapshot
            .members
            .iter()
            .find(|member| member.uid == uid)
            .unwrap();
        assert_eq!(own.channel, None);
        assert_eq!(own.permissions, Permissions::none());
        assert!(handle(
            &app,
            &session,
            PendingCommand {
                command: Command::Voice {
                    request: "no-voice".into(),
                },
                voice_cancel: session.cancel.child_token(),
            },
        )
        .await
        .is_err());
        session.cancel.cancel();
        app.hub.lock().await.sessions.remove(&uid);
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn v2_admission_clears_priority_when_the_old_voice_cannot_be_inherited() {
        let (_temp, app, public) = admission_fixture().await;
        let identity = app.store.authenticate(public, String::new()).await.unwrap();
        let uid = identity.uid.clone();
        let (old, _events) = admit_legacy(
            &app,
            "old".into(),
            uid.clone(),
            "lobby-voice",
            None,
            None,
            None,
        )
        .await
        .unwrap();
        // Simulate an old voice location that no longer exists while priority
        // was enabled there. The v2 reconnect falls back to the default voice.
        old.priority.store(true, Ordering::Release);
        old.member.write().unwrap().channel = Some("missing-voice".into());
        let hash = check_channel_password(&app, "lobby-voice", String::new())
            .await
            .unwrap();
        let (session, _events) = admit(
            &app,
            "reconnected".into(),
            uid.clone(),
            SessionMode::V2,
            Some("lobby-voice"),
            hash,
            None,
            Some(ConnectionInfo::new(
                99,
                "127.0.0.1:1".parse().unwrap(),
                true,
            )),
        )
        .await
        .unwrap();
        assert_eq!(
            session.member.read().unwrap().channel.as_deref(),
            Some("lobby-voice")
        );
        assert!(
            !session.priority.load(Ordering::Acquire),
            "priority from a non-inherited voice location must not survive"
        );
        session.end("test finished");
        app.hub.lock().await.sessions.remove(&uid);
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn takeover_cleanup_removes_temporary_channel_when_replacement_already_disconnected() {
        use crate::protocol::{ChannelLifetime, ChannelUpdate};
        let (_temp, app, public) = admission_fixture().await;
        let identity = app.store.authenticate(public, String::new()).await.unwrap();
        let (old, _events) = admit_legacy(
            &app,
            "old".into(),
            identity.uid.clone(),
            "lobby-voice",
            None,
            None,
            None,
        )
        .await
        .unwrap();
        manage(
            &app,
            ManagementCommand::ConfigureChannel {
                config: ChannelUpdate {
                    audio_bitrate: None,
                    description: None,
                    id: None,
                    name: "race-temp-voice".into(),
                    kind: ChannelKind::Voice,
                    lifetime: ChannelLifetime::Temporary,
                    after: None,
                    password: ChannelPasswordChange::Keep,
                    make_default: false,
                },
            },
        )
        .await
        .unwrap();
        let temp = app
            .store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|channel| channel.name == "race-temp-voice")
            .unwrap()
            .id;
        // Simulate the S2 takeover race: the old voice location is temporary,
        // the replacement moved elsewhere (or voice-less), and that replacement
        // already disconnected before this old task obtained the hub lock.
        old.member.write().unwrap().channel = Some(temp.clone());
        let mut hub = app.hub.lock().await;
        hub.sessions.remove(&identity.uid);
        finish_session_cleanup(&app, &mut hub, &identity.uid, &old, Some(temp.clone())).await;
        assert!(!hub.rooms.iter().any(|room| room.channel.id == temp));
        drop(hub);
        assert!(app
            .store
            .channels()
            .await
            .unwrap()
            .iter()
            .all(|channel| channel.id != temp));
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn admission_uses_permissions_changed_after_authentication() {
        let (_temp, app, public) = admission_fixture().await;
        let authenticated = app
            .store
            .authenticate(public.clone(), String::new())
            .await
            .unwrap();
        let uid = authenticated.uid.clone();
        let (old, _old_events) = admit_legacy(
            &app,
            "old".into(),
            authenticated.uid,
            "lobby-voice",
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let pending = app.store.authenticate(public, String::new()).await.unwrap();
        // Assign an explicit empty group instead of the Guest fallback; direct
        // false values cannot deny capabilities granted by an effective group.
        manage(
            &app,
            ManagementCommand::ServerGroups {
                uid: uid.clone(),
                groups: vec!["server-members".into()],
            },
        )
        .await
        .unwrap();
        manage(
            &app,
            ManagementCommand::ChannelGroup {
                uid: uid.clone(),
                channel: "lobby-voice".into(),
                group: Some("channel-members".into()),
            },
        )
        .await
        .unwrap();
        let permissions = Permissions {
            speak: false,
            text: true,
            ..Permissions::default()
        };
        app.store
            .set_group_rights(AdminActor::Local, uid.clone(), permissions.clone())
            .await
            .unwrap();
        old.cancel.cancel();
        app.hub.lock().await.sessions.remove(&uid);
        let (current, mut events) = admit_legacy(
            &app,
            "reconnected".into(),
            pending.uid,
            "lobby-voice",
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(current.member.read().unwrap().permissions, permissions);
        assert!(!current.speak.load(Ordering::Acquire));
        let Some(Event::Welcome { snapshot, .. }) = events.recv().await else {
            panic!("missing welcome")
        };
        assert_eq!(snapshot.members[0].permissions, permissions);
        assert!(handle(
            &app,
            &current,
            PendingCommand {
                command: Command::Controls {
                    request: "denied".into(),
                    send: true,
                    receive: true
                },
                voice_cancel: current.cancel.child_token(),
            }
        )
        .await
        .is_err());
        current.cancel.cancel();
        app.hub.lock().await.sessions.remove(&uid);
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn admission_rejects_a_ban_committed_after_authentication() {
        let (_temp, app, public) = admission_fixture().await;
        let authenticated = app
            .store
            .authenticate(public.clone(), String::new())
            .await
            .unwrap();
        let uid = authenticated.uid.clone();
        let (old, _events) = admit_legacy(
            &app,
            "old".into(),
            authenticated.uid,
            "lobby-voice",
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let pending = app.store.authenticate(public, String::new()).await.unwrap();
        manage(
            &app,
            ManagementCommand::Kick {
                uid: uid.clone(),
                ban: true,
            },
        )
        .await
        .unwrap();
        assert!(old.cancel.is_cancelled());
        app.hub.lock().await.sessions.remove(&uid);
        assert!(
            admit_legacy(
                &app,
                "reconnected".into(),
                pending.uid,
                "lobby-voice",
                None,
                None,
                None
            )
            .await
            .is_err(),
            "a stale authentication snapshot bypassed the ban"
        );
        assert!(app.hub.lock().await.sessions.is_empty());
        assert!(app.store.identity(uid).await.unwrap().banned);
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn admission_rejects_authentication_completed_before_shutdown() {
        let (_temp, app, public) = admission_fixture().await;
        let pending = app.store.authenticate(public, String::new()).await.unwrap();
        app.drain().await.unwrap();
        assert!(
            admit_legacy(
                &app,
                "too late".into(),
                pending.uid,
                "lobby-voice",
                None,
                None,
                None
            )
            .await
            .is_err(),
            "a member was admitted after drain completed"
        );
        assert!(app.hub.lock().await.sessions.is_empty());
    }

    #[tokio::test]
    async fn read_timeout_reason_is_not_overwritten_by_late_slow_client_emit() {
        let (_temp, app, public) = admission_fixture().await;
        let uid = crate::identity::key(&public).unwrap().0;
        let (session, _rx) =
            admit_legacy(&app, "slow".into(), uid, "lobby-voice", None, None, None)
                .await
                .unwrap();
        let timeout_message = "控制连接读取超时（150 ms 无消息），连接已结束";
        session.end_with(CloseCause::ReadTimeout { timeout_ms: 150 }, timeout_message);
        // Fill the 128-event outbound queue (Welcome + 127 notices), then make
        // emit() fail. The late "客户端接收过慢，连接已结束" path must neither
        // change the first cause nor overwrite its reason.
        for _ in 0..200 {
            session.emit(Event::Notice {
                message: "fill".into(),
            });
        }
        let cause = session
            .close_cause
            .read()
            .unwrap()
            .clone()
            .expect("timeout cause recorded");
        assert!(
            matches!(cause, CloseCause::ReadTimeout { timeout_ms: 150 }),
            "first cause must remain read_timeout: {cause:?}"
        );
        assert_eq!(
            *session.reason.read().unwrap(),
            timeout_message,
            "late slow-client emit must not overwrite the read_timeout reason"
        );
        app.hub.lock().await.sessions.clear();
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn pending_voice_cannot_survive_move_away_and_back_or_channel_revocation() {
        let (_temp, app, public) = admission_fixture().await;
        let uid = crate::identity::key(&public).unwrap().0;
        let (session, _) =
            admit_legacy(&app, "pending".into(), uid, "lobby-voice", None, None, None)
                .await
                .unwrap();
        let before = session.transmission.load(Ordering::Acquire);
        assert!(voice_context_valid(&session, "lobby-voice", before));
        session.member.write().unwrap().channel = Some("elsewhere".into());
        session.stop_voice().await;
        session.member.write().unwrap().channel = Some("lobby-voice".into());
        assert!(
            !voice_context_valid(&session, "lobby-voice", before),
            "returning to the same ID must not revive an old media handshake"
        );
        let now = session.transmission.load(Ordering::Acquire);
        assert!(voice_context_valid(&session, "lobby-voice", now));
        session
            .access
            .write()
            .unwrap()
            .channels
            .iter_mut()
            .for_each(|c| c.capabilities.retain(|cap| *cap != JoinVoice));
        assert!(!voice_context_valid(&session, "lobby-voice", now));
        session.end("test finished");
        app.hub.lock().await.sessions.clear();
        app.drain().await.unwrap();
    }

    #[tokio::test]
    async fn accepted_management_finishes_after_client_disconnect_and_keeps_its_budget() {
        use futures::{SinkExt, StreamExt};
        use p256::ecdsa::{signature::Signer, Signature};
        use tokio_tungstenite::{connect_async, tungstenite::Message as Wire};
        let (_temp, app, public) = admission_fixture().await;
        let private = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let admin_public =
            STANDARD.encode(private.verifying_key().to_encoded_point(false).as_bytes());
        app.store
            .recover_identity(admin_public.clone())
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routes = router(app.clone());
        let cancel = app.shutdown.clone();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            axum::serve(
                listener,
                routes.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(cancel.cancelled_owned())
            .await
            .unwrap();
        });
        let (mut socket, _) = connect_async(format!("ws://{address}/api/ycall/ws"))
            .await
            .unwrap();
        let Wire::Text(challenge) = socket.next().await.unwrap().unwrap() else {
            panic!("challenge")
        };
        let Event::Challenge { server, nonce, .. } = serde_json::from_str(&challenge).unwrap()
        else {
            panic!("challenge")
        };
        let signature: Signature = private
            .sign(crate::identity::challenge(&server, &nonce, "http://localhost").as_bytes());
        socket.send(Wire::Text(serde_json::json!({"type":"auth","version":1,"audience":"http://localhost","public_key":admin_public,"signature":STANDARD.encode(signature.to_bytes()),"nickname":"operator","password":""}).to_string().into())).await.unwrap();
        let Wire::Text(welcome) = socket.next().await.unwrap().unwrap() else {
            panic!("welcome")
        };
        assert!(matches!(
            serde_json::from_str::<Event>(&welcome).unwrap(),
            Event::Welcome { .. }
        ));
        let accepted_session = app
            .hub
            .lock()
            .await
            .sessions
            .values()
            .next()
            .unwrap()
            .clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let store = app.store.clone();
        let blocker = tokio::spawn(async move {
            store
                .call(move |_| {
                    ready_tx.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(())
                })
                .await
                .unwrap();
        });
        ready_rx.await.unwrap();
        socket.send(Wire::Text(serde_json::json!({"type":"manage","request":"owned","command":{"type":"channel","id":null,"name":"committed once"}}).to_string().into())).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while app.management.0.available_permits() == 4 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        socket.close(None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), accepted_session.cancel.cancelled())
            .await
            .unwrap();
        assert_eq!(app.management.0.available_permits(), 3);
        release_tx.send(()).unwrap();
        blocker.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !app.hub.lock().await.sessions.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        app.drain().await.unwrap();
        serving.await.unwrap();
        assert!(app.management.idle());
        assert_eq!(
            app.store
                .channels()
                .await
                .unwrap()
                .iter()
                .filter(|c| c.name == "committed once")
                .count(),
            1
        );
        assert!(
            !app.store
                .authenticate(public, String::new())
                .await
                .unwrap()
                .admin
        );
    }
}
