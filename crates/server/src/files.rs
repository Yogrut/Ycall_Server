use crate::{
    hardening::{
        error_category, Quota, QuotaError, QuotaReservation, GLOBAL_DOWNLOAD_TICKETS,
        GLOBAL_TRANSFERS, MAX_ATTACHMENTS_PER_CHANNEL, MAX_CHANNEL_FILES_PER_CHANNEL,
        MAX_DOWNLOAD_TICKETS_PER_USER, MAX_PENDING_ATTACHMENTS_PER_USER,
    },
    history::attachment_kind_from_sql,
    protocol::{AttachmentKind, FileEntry, FileLimits, ThumbnailInfo},
    server::App,
    store::{is_storage_full, Busy, LimitReached, Rejected, StorageFull, Store},
};
use anyhow::{bail, Context, Result};
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use bytes::Bytes;
use futures::FutureExt;
use futures::StreamExt;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::json;
use std::panic::AssertUnwindSafe;
use std::{
    collections::{HashMap, HashSet},
    io::{BufReader, Read},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
};
use tokio_util::sync::CancellationToken;
use tower_http::cors::CorsLayer;

const CHUNK: usize = 16 * 1024;
const THUMBNAIL_EDGE: u32 = 512;
const THUMBNAIL_JPEG_QUALITY: u8 = 80;
const IMAGE_EDGE_LIMIT: u32 = 8192;
const IMAGE_PIXEL_LIMIT: u64 = 24_000_000;
const IMAGE_ALLOC_LIMIT: u64 = 64 * 1024 * 1024;
const ATTACHMENT_TOO_LARGE: &str = "附件超过大小上限，请上传到频道文件";
const ATTACHMENT_IMAGE_INVALID: &str =
    "图片无法解析或尺寸超过限制，请压缩后重试；大文件请上传到频道文件";
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileKind {
    Channel,
    Attachment,
}
impl FileKind {
    pub(crate) fn upload_direction(self) -> Direction {
        match self {
            Self::Channel => Direction::Upload,
            Self::Attachment => Direction::Attach,
        }
    }
    fn read_direction(self) -> Option<Direction> {
        match self {
            Self::Channel => Some(Direction::Download),
            Self::Attachment => Some(Direction::MessageRead),
        }
    }
    fn table(self) -> &'static str {
        match self {
            Self::Channel => "files",
            Self::Attachment => "attachments",
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Upload,
    Attach,
    MessageRead,
    Rename,
    Download,
    Delete,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileLocation {
    pub name: String,
    #[serde(default = "root_directory")]
    pub directory: String,
}
fn root_directory() -> String {
    "/".into()
}
#[derive(Deserialize)]
struct Directory {
    #[serde(default = "root_directory")]
    directory: String,
}
pub(crate) struct Access {
    pub token: String,
    pub channel: String,
    pub uid: String,
    pub cancel: CancellationToken,
}
pub struct Files {
    root: PathBuf,
    lock: Mutex<Option<std::fs::File>>,
    limits: RwLock<FileLimits>,
    operations: Arc<Semaphore>,
    upload: Pacer,
    download: Pacer,
    tickets: Mutex<HashMap<String, Ticket>>,
    ticket_ttl_ms: AtomicU64,
    objects: Mutex<HashMap<String, CancellationToken>>,
}
struct Ticket {
    access: Access,
    entry: FileEntry,
    kind: FileKind,
    expires: std::time::Instant,
}
// One scheduler per direction for the entire service, not per HTTP connection.
struct Pacer {
    rate: std::sync::atomic::AtomicU64,
    next: tokio::sync::Mutex<tokio::time::Instant>,
}
impl Pacer {
    fn new(rate: u64) -> Self {
        Self {
            rate: rate.into(),
            next: tokio::sync::Mutex::new(tokio::time::Instant::now()),
        }
    }
    async fn chunk(&self, available: usize) -> usize {
        use std::sync::atomic::Ordering;
        let mut next = self.next.lock().await;
        let rate = self.rate.load(Ordering::Acquire);
        let size = available.min(CHUNK).min(if rate == 0 {
            CHUNK
        } else {
            rate.min(CHUNK as u64) as usize
        });
        let now = tokio::time::Instant::now();
        if rate == 0 {
            *next = now;
            return size;
        }
        let at = (*next).max(now);
        tokio::time::sleep_until(at).await;
        *next = at + Duration::from_secs_f64(size as f64 / rate as f64);
        size
    }
}
#[derive(Debug)]
pub(crate) struct Error(StatusCode, &'static str);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"message":self.1}))).into_response()
    }
}
impl Error {
    pub(crate) fn new(status: StatusCode, message: &'static str) -> Self {
        Self(status, message)
    }
}
impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Self {
        if error.downcast_ref::<Busy>().is_some() {
            return Self(StatusCode::SERVICE_UNAVAILABLE, "通信存储繁忙");
        }
        if let Some(full) = error.downcast_ref::<StorageFull>() {
            return Self(StatusCode::INSUFFICIENT_STORAGE, full.0);
        }
        if let Some(quota) = error.downcast_ref::<QuotaError>() {
            return Self(quota.status(), quota.message());
        }
        if let Some(limit) = error.downcast_ref::<LimitReached>() {
            return Self(StatusCode::CONFLICT, limit.0);
        }
        if is_storage_full(&error) {
            return Self(
                StatusCode::INSUFFICIENT_STORAGE,
                "服务器存储空间不足，文件未保存",
            );
        }
        if let Some(rejected) = error.downcast_ref::<Rejected>() {
            return Self(StatusCode::BAD_REQUEST, rejected.0);
        }
        tracing::error!(%error, "file operation failed");
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "文件操作失败，请检查服务端存储",
        )
    }
}
impl From<QuotaError> for Error {
    fn from(error: QuotaError) -> Self {
        Self(error.status(), error.message())
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn database_capacity_rejection_is_service_unavailable() {
        let response = Error::from(anyhow::Error::from(Busy)).into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        anyhow::Error::from(error).into()
    }
}
pub(crate) fn denied() -> Error {
    Error(
        StatusCode::FORBIDDEN,
        "没有此频道的文件操作权限，或连接已改变",
    )
}
pub(crate) fn unauthorized() -> Error {
    Error(StatusCode::UNAUTHORIZED, "请先连接服务器")
}
pub(crate) fn not_found() -> Error {
    Error(StatusCode::NOT_FOUND, "文件不存在")
}
pub(crate) fn shutting_down() -> Error {
    Error(StatusCode::SERVICE_UNAVAILABLE, "服务端正在关闭")
}
type Api<T> = std::result::Result<T, Error>;

impl Files {
    pub async fn open(store: &Store) -> Result<Self> {
        let root = store.file_root();
        let directory = root.clone();
        let lock = tokio::task::spawn_blocking(move || -> Result<_> {
            std::fs::create_dir_all(&directory)?;
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(directory.join(".lock"))?;
            lock.try_lock()
                .map_err(|e| anyhow::anyhow!("文件存储已由另一服务占用：{e}"))?;
            Ok(lock)
        })
        .await??;
        // Only incomplete objects reserved by this database are removed. No user
        // filename is ever used as a filesystem path. `ready=-1` marks a message
        // attachment whose message is already gone and whose object/row cleanup
        // must be resumed here after a crash or failed deletion. A locked object
        // stays indexed so startup can continue and the next recovery retries it.
        let mut blocked = HashSet::new();
        loop {
            let pending = store
                .call(|db| {
                    Ok(db
                        .prepare("SELECT id,0 FROM files WHERE ready<=0 UNION ALL SELECT id,1 FROM attachments WHERE ready<=0 LIMIT 100")?
                        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()?)
                })
                .await?;
            if pending.is_empty() {
                break;
            }
            let mut progressed = false;
            for (id, attachment) in pending {
                if blocked.contains(&id) {
                    continue;
                }
                uuid::Uuid::parse_str(&id).context("文件索引 ID 损坏")?;
                match remove_upload_files(&root, &id).await {
                    Ok(()) => {
                        store
                            .discard_file(
                                id,
                                if attachment {
                                    FileKind::Attachment
                                } else {
                                    FileKind::Channel
                                },
                            )
                            .await?;
                        progressed = true;
                    }
                    Err(error) => {
                        tracing::error!(%error, "startup file cleanup failed; keeping index for retry");
                        blocked.insert(id);
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        // No upload can be active before the listener starts, so any remaining
        // `.part` object is a stale partial. Remove it best-effort; a failed
        // removal is still counted as unreferenced bytes by startup calibration.
        let partial_root = root.clone();
        match tokio::task::spawn_blocking(move || {
            let mut removed = 0usize;
            for entry in std::fs::read_dir(&partial_root)? {
                let entry = entry?;
                let name = entry.file_name();
                if name.to_string_lossy().ends_with(".part")
                    && entry.file_type()?.is_file()
                    && std::fs::remove_file(entry.path()).is_ok()
                {
                    removed += 1;
                }
            }
            Ok::<usize, std::io::Error>(removed)
        })
        .await
        {
            Ok(Ok(removed)) if removed > 0 => {
                tracing::info!(partials = removed, "startup upload partials removed");
            }
            Ok(Err(error)) => {
                tracing::warn!(
                    error = %error_category(&anyhow::Error::from(error)),
                    "startup upload partial cleanup incomplete"
                );
            }
            Err(error) => {
                tracing::warn!(
                    error = %error_category(&anyhow::Error::from(error)),
                    "startup upload partial cleanup failed"
                );
            }
            _ => {}
        }
        // Defensive repair: a message must never point at a missing/unpublished
        // attachment, and no thumbnail may outlive its attachment.
        crate::history::repair_history_references(store).await?;
        let limits = store.file_limits().await?;
        Ok(Self {
            root,
            lock: Mutex::new(Some(lock)),
            operations: Arc::new(Semaphore::new(GLOBAL_TRANSFERS)),
            upload: Pacer::new(limits.upload_bps),
            download: Pacer::new(limits.download_bps),
            limits: RwLock::new(limits),
            tickets: Mutex::new(HashMap::new()),
            ticket_ttl_ms: AtomicU64::new(30_000),
            objects: Mutex::new(HashMap::new()),
        })
    }
    pub fn limits(&self) -> FileLimits {
        self.limits.read().unwrap().clone()
    }
    pub(crate) fn configure(&self, limits: FileLimits) {
        use std::sync::atomic::Ordering;
        self.upload.rate.store(limits.upload_bps, Ordering::Release);
        self.download
            .rate
            .store(limits.download_bps, Ordering::Release);
        *self.limits.write().unwrap() = limits;
    }
    pub(crate) fn idle(&self) -> bool {
        self.operations.available_permits() == GLOBAL_TRANSFERS
    }
    /// Drop expired or revoked download tickets. Counts are derived from this
    /// live map, so sweeping is also the RAII-equivalent release for ticket
    /// capacity (plus removal on consumption and invalidation on deletion).
    pub(crate) fn sweep_tickets(&self) -> usize {
        let now = std::time::Instant::now();
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let before = tickets.len();
        tickets.retain(|_, ticket| ticket.expires > now && !ticket.access.cancel.is_cancelled());
        before.saturating_sub(tickets.len())
    }
    /// Test-only hook: shorten the fixed 30 s one-use download ticket TTL.
    #[doc(hidden)]
    pub fn set_ticket_ttl_for_test(&self, duration: Duration) {
        self.ticket_ttl_ms
            .store(duration.as_millis() as u64, Ordering::Relaxed);
    }
    fn ticket_ttl(&self) -> Duration {
        Duration::from_millis(self.ticket_ttl_ms.load(Ordering::Relaxed))
    }
    pub(crate) fn close(&self) {
        self.tickets.lock().unwrap().clear();
        for token in self.objects.lock().unwrap().values() {
            token.cancel();
        }
        self.lock.lock().unwrap().take();
    }
    fn object(&self, id: &str) -> CancellationToken {
        self.objects
            .lock()
            .unwrap()
            .entry(id.to_owned())
            .or_default()
            .clone()
    }
    pub(crate) fn invalidate(&self, id: &str) {
        self.object(id).cancel();
        self.tickets
            .lock()
            .unwrap()
            .retain(|_, ticket| ticket.entry.id != id);
    }
    fn reserve(&self, app: &App) -> Api<OwnedSemaphorePermit> {
        let permit = self
            .operations
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error(StatusCode::TOO_MANY_REQUESTS, "文件传输繁忙，请稍后重试"))?;
        if app.shutdown.is_cancelled() {
            return Err(shutting_down());
        }
        Ok(permit)
    }
}
async fn remove_object(path: PathBuf) -> Result<()> {
    match fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
async fn remove_upload_files(root: &std::path::Path, id: &str) -> Result<()> {
    remove_object(root.join(id)).await?;
    remove_object(root.join(format!("{id}.part"))).await?;
    Ok(())
}
fn name(value: &str) -> Api<()> {
    if value.trim().is_empty()
        || value.len() > 255
        || [".", ".."].contains(&value)
        || value
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(Error(
            StatusCode::BAD_REQUEST,
            "文件名无效，不能包含路径，最多 255 字节",
        ));
    }
    Ok(())
}
fn directory(value: &str) -> Api<()> {
    if value == "/" {
        return Ok(());
    }
    if !value.starts_with('/') || value.len() > 1024 || value.split('/').count() > 17 {
        return Err(Error(StatusCode::BAD_REQUEST, "文件夹路径无效或层级过深"));
    }
    for segment in value[1..].split('/') {
        name(segment)?;
    }
    Ok(())
}
fn child_directory(parent: &str, name: &str) -> String {
    format!("{}/{name}", parent.trim_end_matches('/'))
}
fn require_directory(db: &rusqlite::Connection, channel: &str, directory: &str) -> Result<()> {
    if directory != "/"
        && !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM folders WHERE channel=?1 AND path=?2)",
            params![channel, directory],
            |r| r.get::<_, bool>(0),
        )?
    {
        bail!(Rejected("文件夹不存在，请刷新查看"));
    }
    Ok(())
}
pub fn validate_limits(limits: &FileLimits) -> Result<()> {
    const MAX: u64 = 9_007_199_254_740_991;
    if limits.max_bytes == 0
        || limits.max_bytes > MAX
        || limits.upload_bps > MAX
        || limits.download_bps > MAX
    {
        bail!(Rejected(
            "文件大小须为正整数，带宽为非负整数，均不能超过安全整数范围"
        ));
    }
    Ok(())
}
impl Store {
    pub async fn file_limits(&self) -> Result<FileLimits> {
        self.call(|db| {
            let value: Option<String> = db
                .query_row(
                    "SELECT value FROM config WHERE key='file_limits'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let limits = value
                .map(|v| serde_json::from_str(&v))
                .transpose()?
                .unwrap_or_default();
            validate_limits(&limits)?;
            Ok(limits)
        })
        .await
    }
    pub(crate) async fn set_file_limits_as(
        &self,
        actor: crate::store::AdminActor,
        limits: FileLimits,
    ) -> Result<()> {
        validate_limits(&limits)?;
        self.call(move |db| {
            let tx = db.transaction()?;
            crate::store::admin(&tx, &actor)?;
            tx.execute("INSERT INTO config VALUES('file_limits',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [serde_json::to_string(&limits)?])?;
            crate::store::audit(&tx, actor.audit_name(), "file_limits", "server")?;
            tx.commit()?; Ok(())
        }).await
    }
    pub(crate) async fn reserve_file(
        &self,
        channel: String,
        id: String,
        location: FileLocation,
        kind: FileKind,
        owner: String,
    ) -> Result<bool> {
        self.call(move |db| {
            let FileLocation { name, directory } = location;
            let tx = db.transaction()?;
            let inserted = if kind == FileKind::Attachment {
                let channel_count: usize = tx.query_row(
                    "SELECT COUNT(*) FROM attachments WHERE channel=?1",
                    [&channel],
                    |r| r.get(0),
                )?;
                if channel_count >= MAX_ATTACHMENTS_PER_CHANNEL {
                    bail!(LimitReached("此频道附件数量已达上限，请稍后重试"));
                }
                // Every unpublished row counts, including ready=0 uploads and
                // durable pending-cleanup markers, so concurrent uploads cannot
                // race past the per-user pending cap.
                let pending_count: usize = tx.query_row(
                    "SELECT COUNT(*) FROM attachments WHERE owner=?1 AND published=0",
                    [&owner],
                    |r| r.get(0),
                )?;
                if pending_count >= MAX_PENDING_ATTACHMENTS_PER_USER {
                    bail!(LimitReached("待发布附件数量已达上限，请先发布已有附件"));
                }
                tx.execute(
                    "INSERT INTO attachments(id,channel,name,owner) VALUES(?1,?2,?3,?4)",
                    params![id, channel, name, owner],
                )? == 1
            } else {
                require_directory(&tx, &channel, &directory)?;
                if tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM folders WHERE channel=?1 AND path=?2)",
                    params![channel, child_directory(&directory, &name)],
                    |r| r.get::<_, bool>(0),
                )? {
                    return Ok(false);
                }
                let channel_count: usize = tx.query_row(
                    "SELECT COUNT(*) FROM files WHERE channel=?1",
                    [&channel],
                    |r| r.get(0),
                )?;
                if channel_count >= MAX_CHANNEL_FILES_PER_CHANNEL {
                    bail!(LimitReached("此频道文件数量已达上限，请清理后重试"));
                }
                tx.execute(
                    "INSERT INTO files(id,channel,directory,name) VALUES(?1,?2,?3,?4) ON CONFLICT(channel,directory,name) DO NOTHING",
                    params![id, channel, directory, name],
                )? == 1
            };
            tx.commit()?;
            Ok(inserted)
        }).await
    }
    pub(crate) async fn rename_file(
        &self,
        channel: String,
        id: String,
        name: String,
    ) -> Result<()> {
        self.call(move|db| {
            let tx=db.transaction()?;
            let directory:Option<String>=tx.query_row("SELECT directory FROM files WHERE channel=?1 AND id=?2 AND ready=1",params![channel,id],|r|r.get(0)).optional()?;
            let directory=directory.context(crate::store::Rejected("文件不存在"))?;
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM files WHERE channel=?1 AND directory=?2 AND name=?3 AND id!=?4 UNION ALL SELECT 1 FROM folders WHERE channel=?1 AND parent=?2 AND name=?3)",params![channel,directory,name,id],|r|r.get::<_,bool>(0))? {bail!(crate::store::Rejected("同名文件已存在"));}
            tx.execute("UPDATE files SET name=?1 WHERE channel=?2 AND id=?3",params![name,channel,id])?;
            tx.commit()?;Ok(())
        }).await
    }
    pub(crate) async fn complete_file(&self, id: String, size: u64, kind: FileKind) -> Result<()> {
        self.call(move |db| {
            if db.execute(
                &format!(
                    "UPDATE {} SET size=?2,ready=1,created=unixepoch() WHERE id=?1 AND ready=0",
                    kind.table()
                ),
                params![id, size],
            )? != 1
            {
                bail!("文件上传索引丢失");
            }
            Ok(())
        })
        .await
    }
    /// Finish a chat attachment upload: metadata, thumbnail and `ready=1` commit
    /// atomically. The row stays `published=0` until its message is inserted.
    pub(crate) async fn complete_attachment(
        &self,
        id: String,
        size: u64,
        spec: AnalyzedAttachment,
    ) -> Result<FileEntry> {
        self.call(move |db| {
            let tx = db.transaction()?;
            let changed = tx.execute(
                "UPDATE attachments SET size=?2,ready=1,created=unixepoch(),kind=?3,mime=?4,width=?5,height=?6,legacy=0 WHERE id=?1 AND ready=0",
                params![id, size, spec.kind.as_str(), spec.mime, spec.width, spec.height],
            )?;
            if changed != 1 {
                bail!("文件上传索引丢失");
            }
            if let Some(thumbnail) = spec.thumbnail {
                tx.execute(
                    "INSERT INTO attachment_thumbnails(attachment_id,mime,width,height,bytes,created_at) VALUES(?1,?2,?3,?4,?5,unixepoch())",
                    params![id, thumbnail.mime, thumbnail.width, thumbnail.height, thumbnail.bytes],
                )?;
            }
            let entry = attachment_entry(&tx, &id, false)?.context("附件元数据缺失")?;
            tx.commit()?;
            Ok(entry)
        })
        .await
    }
    pub(crate) async fn discard_file(&self, id: String, kind: FileKind) -> Result<Discarded> {
        self.call(move |db| {
            match kind {
                FileKind::Channel => {
                    let tx = db.transaction()?;
                    let object_bytes: Option<u64> = tx
                        .query_row(
                            "SELECT size FROM files WHERE id=?1 AND ready<=0",
                            [&id],
                            |r| r.get(0),
                        )
                        .optional()?;
                    tx.execute("DELETE FROM files WHERE id=?1 AND ready<=0", [&id])?;
                    tx.commit()?;
                    Ok(Discarded {
                        object_bytes: object_bytes.unwrap_or(0),
                        thumbnail_bytes: 0,
                    })
                }
                FileKind::Attachment => {
                    let tx = db.transaction()?;
                    let pending: Option<(u64, i64)> = tx
                        .query_row(
                            "SELECT a.size,
                                    COALESCE((SELECT length(bytes) FROM attachment_thumbnails WHERE attachment_id=a.id),0)
                             FROM attachments a WHERE a.id=?1 AND a.ready<=0",
                            [&id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    if pending.is_some() {
                        tx.execute(
                            "DELETE FROM attachment_thumbnails WHERE attachment_id=?1",
                            [&id],
                        )?;
                        // Defensive: message deletion and ready=-1 are committed
                        // together, so this only matters for a damaged database.
                        tx.execute("DELETE FROM messages WHERE attachment_id=?1", [&id])?;
                        tx.execute("DELETE FROM attachments WHERE id=?1 AND ready<=0", [&id])?;
                    }
                    tx.commit()?;
                    let (object_bytes, thumbnail_bytes) = pending.unwrap_or((0, 0));
                    Ok(Discarded {
                        object_bytes,
                        thumbnail_bytes: u64::try_from(thumbnail_bytes).unwrap_or(0),
                    })
                }
            }
        })
        .await
    }
    async fn listed_files(
        &self,
        channel: String,
        page: Page,
    ) -> Result<(Vec<FileEntry>, Vec<String>)> {
        self.call(move |db| {
            require_directory(db, &channel, &page.directory)?;
            let files = db.prepare("SELECT id,name,size,created FROM files WHERE channel=?1 AND directory=?2 AND ready=1 AND name>?3 AND instr(lower(name),lower(?4))>0 ORDER BY name LIMIT 101")?.query_map(params![channel,page.directory,page.after,page.search], row)?.collect::<rusqlite::Result<_>>()?;
            let folders = db.prepare("SELECT name FROM folders WHERE channel=?1 AND parent=?2 AND instr(lower(name),lower(?3))>0 ORDER BY name")?.query_map(params![channel,page.directory,page.search],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
            Ok((files, folders))
        }).await
    }
    pub(crate) async fn create_directory(
        &self,
        channel: String,
        location: FileLocation,
    ) -> Result<()> {
        self.call(move |db| {
            let tx = db.transaction()?;
            require_directory(&tx, &channel, &location.directory)?;
            let count: u32 = tx.query_row("SELECT count(*) FROM folders WHERE channel=?1",[&channel],|r|r.get(0))?;
            if count >= 256 { bail!(Rejected("每个频道最多 256 个文件夹")); }
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM files WHERE channel=?1 AND directory=?2 AND name=?3)",params![channel,location.directory,location.name],|r|r.get::<_,bool>(0))? {
                bail!(Rejected("同名文件已存在或正在上传"));
            }
            if tx.execute("INSERT INTO folders(channel,path,parent,name) VALUES(?1,?2,?3,?4) ON CONFLICT DO NOTHING",params![channel,child_directory(&location.directory,&location.name),location.directory,location.name])? != 1 {
                bail!(Rejected("同名文件夹已存在"));
            }
            tx.commit()?;
            Ok(())
        }).await
    }
    pub(crate) async fn delete_directory(&self, channel: String, directory: String) -> Result<()> {
        self.call(move |db| {
            let tx = db.transaction()?;
            if directory == "/" || tx.query_row("SELECT EXISTS(SELECT 1 FROM files WHERE channel=?1 AND directory=?2) OR EXISTS(SELECT 1 FROM folders WHERE channel=?1 AND parent=?2)",params![channel,directory],|r|r.get::<_,bool>(0))? {
                bail!(Rejected("只能删除空文件夹"));
            }
            if tx.execute("DELETE FROM folders WHERE channel=?1 AND path=?2",params![channel,directory])? != 1 { bail!(Rejected("文件夹不存在")); }
            tx.commit()?;
            Ok(())
        }).await
    }
    pub(crate) async fn download_file(
        &self,
        channel: String,
        id: String,
        kind: FileKind,
    ) -> Result<Option<FileEntry>> {
        self.call(move |db| {
            match kind {
                FileKind::Channel => Ok(db
                    .query_row(
                        "SELECT id,name,size,created FROM files WHERE channel=?1 AND id=?2 AND ready=1",
                        params![channel, id],
                        row,
                    )
                    .optional()?),
                FileKind::Attachment => {
                    let exists: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM attachments WHERE id=?1 AND channel=?2 AND ready=1 AND published=1)",
                        params![id, channel],
                        |r| r.get(0),
                    )?;
                    if !exists {
                        return Ok(None);
                    }
                    Ok(attachment_entry(db, &id, true)?)
                }
            }
        })
        .await
    }
    /// Images are served to the message UI through their EXIF-free SQLite
    /// thumbnail. Channel files and legacy (v16) attachments have no thumbnail.
    pub(crate) async fn attachment_thumbnail(
        &self,
        channel: String,
        id: String,
    ) -> Result<Option<(String, Vec<u8>)>> {
        self.call(move |db| {
            Ok(db
                .query_row(
                    "SELECT t.mime,t.bytes FROM attachment_thumbnails t
                     JOIN attachments a ON a.id=t.attachment_id
                     WHERE t.attachment_id=?1 AND a.channel=?2 AND a.ready=1 AND a.published=1",
                    params![id, channel],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)),
                )
                .optional()?)
        })
        .await
    }
    pub(crate) async fn mark_file_deleted(
        &self,
        channel: String,
        id: String,
    ) -> Result<Option<FileEntry>> {
        self.call(move |db| {
            let tx = db.transaction()?;
            let entry = tx
                .query_row(
                    "SELECT id,name,size,created FROM files WHERE channel=?1 AND id=?2 AND ready IN (1,-1)",
                    params![channel, id],
                    row,
                )
                .optional()?;
            if entry.is_some() {
                tx.execute("UPDATE files SET ready=-1 WHERE id=?1", [id])?;
            }
            tx.commit()?;
            Ok(entry)
        })
        .await
    }
}
fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<FileEntry> {
    Ok(FileEntry {
        id: r.get(0)?,
        name: r.get(1)?,
        size: r.get(2)?,
        created: r.get(3)?,
        kind: None,
        mime: None,
        width: None,
        height: None,
        thumbnail: None,
    })
}
/// Read an attachment's public metadata. History, live attachment events and
/// download/ticket lookups all use this function so kind, MIME, dimensions and
/// thumbnail presence never diverge between paths.
pub(crate) fn attachment_entry(
    db: &rusqlite::Connection,
    id: &str,
    published_only: bool,
) -> rusqlite::Result<Option<FileEntry>> {
    let row = db
        .query_row(
            "SELECT id,name,size,created,kind,mime,width,height FROM attachments
             WHERE id=?1 AND ready=1 AND (?2=0 OR published=1)",
            params![id, published_only],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<u32>>(6)?,
                    r.get::<_, Option<u32>>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((id, name, size, created, kind, mime, width, height)) = row else {
        return Ok(None);
    };
    let thumbnail = db
        .query_row(
            "SELECT mime,width,height FROM attachment_thumbnails WHERE attachment_id=?1",
            [&id],
            |r| {
                Ok(ThumbnailInfo {
                    mime: r.get(0)?,
                    width: r.get(1)?,
                    height: r.get(2)?,
                })
            },
        )
        .optional()?;
    Ok(Some(FileEntry {
        id,
        name,
        size,
        created,
        kind: Some(attachment_kind_from_sql(&kind)),
        mime: Some(mime),
        width,
        height,
        thumbnail,
    }))
}

pub(crate) struct ThumbnailBlob {
    pub(crate) mime: &'static str,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) bytes: Vec<u8>,
}
/// Bytes belonging to rows removed by `discard_file`, used to release quota
/// only after the database transaction and object removal both succeeded.
pub(crate) struct Discarded {
    pub object_bytes: u64,
    pub thumbnail_bytes: u64,
}

/// Result of server-side content inspection for a finished upload.
pub(crate) struct AnalyzedAttachment {
    pub(crate) kind: AttachmentKind,
    pub(crate) mime: &'static str,
    pub(crate) width: Option<u32>,
    pub(crate) height: Option<u32>,
    pub(crate) thumbnail: Option<ThumbnailBlob>,
}

/// Delete a pending (`ready=-1`) attachment object and then its DB row. The
/// message was already deleted in the same transaction that set `ready=-1`, so
/// any failure here leaves a durable, retryable marker and never an orphan file
/// that the database forgot about. Existing downloads/tickets are invalidated.
pub(crate) async fn purge_pending_attachment(
    files: &Files,
    store: &Store,
    quota: &Arc<Quota>,
    id: &str,
) -> Result<()> {
    uuid::Uuid::parse_str(id).context("附件索引 ID 损坏")?;
    files.invalidate(id);
    // Serialize row/object deletion and quota release with reconciliation.
    let _op = quota.begin_op().await;
    let mut last_error = None;
    for attempt in 0..5 {
        match remove_upload_files(&files.root, id).await {
            Ok(()) => {
                let discarded = store
                    .discard_file(id.to_owned(), FileKind::Attachment)
                    .await?;
                quota.release_attachment(discarded.object_bytes, discarded.thumbnail_bytes);
                return Ok(());
            }
            Err(error) => {
                last_error = Some(error);
                if attempt < 4 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("删除附件对象失败")))
}
fn origin(app: &App, headers: &HeaderMap) -> Api<()> {
    if let Some(value) = headers.get(header::ORIGIN) {
        if !value
            .to_str()
            .ok()
            .is_some_and(|origin| app.config.origins.iter().any(|o| o == origin))
        {
            return Err(denied());
        }
    }
    Ok(())
}
async fn access(
    app: &App,
    headers: &HeaderMap,
    channel: &str,
    direction: Option<Direction>,
) -> Api<Access> {
    origin(app, headers)?;
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(unauthorized)?;
    app.file_access(token, channel, direction).await
}
#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    after: String,
    #[serde(default = "root_directory")]
    directory: String,
    #[serde(default)]
    search: String,
}
async fn list(
    State(app): State<Arc<App>>,
    Path(channel): Path<String>,
    Query(page): Query<Page>,
    headers: HeaderMap,
) -> Api<Json<serde_json::Value>> {
    let access = access(&app, &headers, &channel, None).await?;
    directory(&page.directory)?;
    if page.after.len() > 255 || page.search.len() > 256 {
        return Err(Error(StatusCode::BAD_REQUEST, "文件列表查询参数过长"));
    }
    let current = page.directory.clone();
    let (mut entries, folders) = app.store.listed_files(channel, page).await?;
    if access.cancel.is_cancelled() {
        return Err(denied());
    }
    let next = if entries.len() > 100 {
        entries.truncate(100);
        entries.last().map(|f| f.name.clone())
    } else {
        None
    };
    Ok(Json(
        json!({"files":entries,"folders":folders,"directory":current,"next":next,"limits":app.files.limits()}),
    ))
}
async fn create_folder(
    State(app): State<Arc<App>>,
    Path(channel): Path<String>,
    headers: HeaderMap,
    Json(location): Json<FileLocation>,
) -> Api<StatusCode> {
    name(&location.name)?;
    directory(&location.directory)?;
    directory(&child_directory(&location.directory, &location.name))?;
    let access = access(&app, &headers, &channel, Some(Direction::Upload)).await?;
    let permit = app.files.reserve(&app)?;
    tokio::spawn(async move {
        let _permit = permit;
        app.create_directory(&access, location).await?;
        Ok(StatusCode::CREATED)
    })
    .await
    .map_err(|e| Error::from(anyhow::Error::from(e)))?
}
async fn delete_folder(
    State(app): State<Arc<App>>,
    Path(channel): Path<String>,
    Query(query): Query<Directory>,
    headers: HeaderMap,
) -> Api<StatusCode> {
    directory(&query.directory)?;
    let access = access(&app, &headers, &channel, Some(Direction::Delete)).await?;
    let permit = app.files.reserve(&app)?;
    tokio::spawn(async move {
        let _permit = permit;
        app.delete_directory(&access, query.directory).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(|e| Error::from(anyhow::Error::from(e)))?
}
async fn upload(
    State(app): State<Arc<App>>,
    Path((channel, filename)): Path<(String, String)>,
    Query(query): Query<Directory>,
    headers: HeaderMap,
    body: Body,
) -> Api<Json<FileEntry>> {
    upload_with(
        app,
        channel,
        FileLocation {
            name: filename,
            directory: query.directory,
        },
        headers,
        body,
        FileKind::Channel,
    )
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    name: String,
}
async fn rename_file(
    State(app): State<Arc<App>>,
    Path((channel, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<Rename>,
) -> Api<StatusCode> {
    name(&input.name)?;
    let access = access(&app, &headers, &channel, Some(Direction::Rename)).await?;
    app.rename_file(&access, id, input.name).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn upload_limits(
    State(app): State<Arc<App>>,
    Path(channel): Path<String>,
    headers: HeaderMap,
) -> Api<Json<serde_json::Value>> {
    access(&app, &headers, &channel, Some(Direction::Upload)).await?;
    Ok(Json(json!({"limits":app.files.limits()})))
}
async fn delete_file(
    State(app): State<Arc<App>>,
    Path((channel, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Api<StatusCode> {
    let access = access(&app, &headers, &channel, Some(Direction::Delete)).await?;
    let permit = app.files.reserve(&app)?;
    // The worker completes a committed deletion even if the HTTP client goes away.
    tokio::spawn(async move {
        let _permit = permit;
        app.begin_file_delete(&access, id.clone()).await?;
        let _op = app.quota.begin_op().await;
        for attempt in 0..5 {
            match remove_object(app.files.root.join(&id)).await {
                Ok(()) => break,
                Err(error)
                    if attempt < 4
                        && cfg!(windows)
                        && error
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|io| matches!(io.raw_os_error(), Some(32 | 33))) =>
                {
                    // A cancelled Windows reader can briefly retain a sharing lock.
                    tokio::time::sleep(Duration::from_millis(25)).await
                }
                Err(error) => return Err(Error::from(error)),
            }
        }
        let discarded = app
            .store
            .discard_file(id.clone(), FileKind::Channel)
            .await?;
        app.quota.release_channel_file(discarded.object_bytes);
        drop(_op);
        app.file_deleted(&channel, id).await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(|error| Error::from(anyhow::Error::from(error)))?
}
async fn upload_attachment(
    State(app): State<Arc<App>>,
    Path((channel, filename)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Api<Json<FileEntry>> {
    upload_with(
        app,
        channel,
        FileLocation {
            name: filename,
            directory: root_directory(),
        },
        headers,
        body,
        FileKind::Attachment,
    )
    .await
}
async fn attachment_limits(
    State(app): State<Arc<App>>,
    Path(channel): Path<String>,
    headers: HeaderMap,
) -> Api<Json<serde_json::Value>> {
    access(&app, &headers, &channel, Some(Direction::Attach)).await?;
    let limits = app.files.limits();
    let max_bytes = app.chat.read().unwrap().attachment_max_bytes;
    Ok(Json(json!({"limits": FileLimits {
        max_bytes,
        upload_bps: limits.upload_bps,
        download_bps: limits.download_bps,
    }})))
}
fn upload_too_large(kind: FileKind) -> Error {
    match kind {
        FileKind::Attachment => Error(StatusCode::PAYLOAD_TOO_LARGE, ATTACHMENT_TOO_LARGE),
        FileKind::Channel => Error(StatusCode::PAYLOAD_TOO_LARGE, "文件超过单文件大小上限"),
    }
}
async fn upload_with(
    app: Arc<App>,
    channel: String,
    location: FileLocation,
    headers: HeaderMap,
    body: Body,
    kind: FileKind,
) -> Api<Json<FileEntry>> {
    name(&location.name)?;
    directory(&location.directory)?;
    let mut access = access(&app, &headers, &channel, Some(kind.upload_direction())).await?;
    access.cancel = access.cancel.child_token();
    let _cancel_on_disconnect = access.cancel.clone().drop_guard();
    let transfer = app.acquire_transfer(&access.uid)?;
    let permit = app.files.reserve(&app)?;
    let max = if kind == FileKind::Attachment {
        app.chat.read().unwrap().attachment_max_bytes
    } else {
        app.files.limits().max_bytes
    };
    let length = headers
        .get(header::CONTENT_LENGTH)
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(Error(StatusCode::BAD_REQUEST, "文件长度无效"))
        })
        .transpose()?;
    if length.is_some_and(|n| n > max) {
        return Err(upload_too_large(kind));
    }
    // The worker owns reservation, file and cleanup even if the HTTP handler drops.
    tokio::spawn(async move {
        let _permit = permit;
        let _transfer = transfer;
        upload_owned(app, access, location, body, length, max, kind)
            .await
            .map(Json)
    })
    .await
    .map_err(|e| Error::from(anyhow::Error::from(e)))?
}
async fn wait_for_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}
fn too_long(kind: FileKind) -> Error {
    match kind {
        FileKind::Attachment => Error(StatusCode::REQUEST_TIMEOUT, "附件上传时间过长，已取消"),
        FileKind::Channel => Error(StatusCode::REQUEST_TIMEOUT, "文件上传时间过长，已取消"),
    }
}
fn upload_cleanup_error() -> Error {
    Error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "上传已中止，但临时文件清理未完成，请稍后重试",
    )
}
async fn cleanup_failed_upload(
    app: &Arc<App>,
    id: &str,
    kind: FileKind,
    reservation: &mut QuotaReservation,
) -> bool {
    app.files.invalidate(id);
    let cleanup = async {
        remove_upload_files(&app.files.root, id).await?;
        app.store.discard_file(id.to_owned(), kind).await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    match cleanup {
        Ok(()) => true,
        Err(error) => {
            // The partial object or `ready=0` row may still exist. Keep the
            // reservation counted until startup calibration or retry.
            reservation.hold();
            let short: String = id.chars().take(8).collect();
            tracing::error!(
                object = %short,
                error = %error_category(&error),
                "upload cleanup failed; reservation retained"
            );
            false
        }
    }
}
async fn upload_owned(
    app: Arc<App>,
    access: Access,
    location: FileLocation,
    body: Body,
    length: Option<u64>,
    max: u64,
    kind: FileKind,
) -> Api<FileEntry> {
    let id = uuid::Uuid::new_v4().to_string();
    let settings = app.hardening.read().unwrap().clone();
    let declared = length.unwrap_or(max);
    let mut reservation = app
        .quota
        .reserve(&settings, declared)
        .await
        .map_err(Error::from)?;
    if !app
        .reserve_file(&access, id.clone(), location.clone(), kind)
        .await?
    {
        // The guard releases the reservation on drop.
        return Err(Error(
            StatusCode::CONFLICT,
            "同名文件已存在或正在上传，不会覆盖",
        ));
    }
    let part_path = app.files.root.join(format!("{id}.part"));
    let final_path = app.files.root.join(&id);
    // The reservation is owned by this task. Any early return or panic cleans
    // the partial object/row and then drops the guard, releasing the bytes.
    let inner = upload_inner(
        &app,
        &access,
        &location,
        body,
        length,
        max,
        kind,
        &id,
        &part_path,
        &final_path,
        &mut reservation,
    );
    let result = match AssertUnwindSafe(inner).catch_unwind().await {
        Ok(result) => result,
        Err(_) => Err(Error::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "文件上传失败，请检查服务端存储",
        )),
    };
    match result {
        Ok(entry) => Ok(entry),
        Err(error) => {
            if !reservation.is_active() {
                // The database commit already succeeded; never delete a
                // committed object merely because a later step panicked.
                return Err(Error::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "文件已保存，但响应生成失败，请刷新确认",
                ));
            }
            let cleaned = cleanup_failed_upload(&app, &id, kind, &mut reservation).await;
            if cleaned {
                Err(error)
            } else {
                Err(upload_cleanup_error())
            }
        }
    }
}
#[allow(clippy::too_many_arguments)]
async fn upload_inner(
    app: &Arc<App>,
    access: &Access,
    location: &FileLocation,
    body: Body,
    length: Option<u64>,
    max: u64,
    kind: FileKind,
    id: &str,
    part_path: &std::path::Path,
    final_path: &std::path::Path,
    reservation: &mut QuotaReservation,
) -> Api<FileEntry> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(part_path)
        .await?;
    let idle = app.transfer_idle();
    let max_duration_seconds = app.hardening.read().unwrap().transfers.max_duration_seconds;
    let deadline = (max_duration_seconds > 0)
        .then(|| tokio::time::Instant::now() + Duration::from_secs(max_duration_seconds));
    let mut stream = body.into_data_stream();
    let mut size = 0u64;
    loop {
        let chunk = tokio::select! {
            biased;
            _ = access.cancel.cancelled() => return Err(denied()),
            _ = wait_for_deadline(deadline) => return Err(too_long(kind)),
            next = tokio::time::timeout(idle, stream.next()) => next.map_err(|_| Error(StatusCode::REQUEST_TIMEOUT, "上传接收超时"))?,
        };
        let Some(chunk) = chunk else { break };
        let mut chunk =
            chunk.map_err(|_| Error(StatusCode::BAD_REQUEST, "上传连接中断，文件未保存"))?;
        size = size
            .checked_add(chunk.len() as u64)
            .filter(|n| *n <= max)
            .ok_or_else(|| upload_too_large(kind))?;
        while !chunk.is_empty() {
            let n = tokio::select! {
                biased;
                _ = access.cancel.cancelled() => return Err(denied()),
                _ = wait_for_deadline(deadline) => return Err(too_long(kind)),
                n = app.files.upload.chunk(chunk.len()) => n,
            };
            let data = chunk.split_to(n);
            tokio::select! {
                biased;
                _ = access.cancel.cancelled() => return Err(denied()),
                _ = wait_for_deadline(deadline) => return Err(too_long(kind)),
                result = file.write_all(&data) => result?,
            };
        }
    }
    if length.is_some_and(|expected| expected != size) {
        return Err(Error(StatusCode::BAD_REQUEST, "上传长度不完整，文件未保存"));
    }
    if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
        return Err(too_long(kind));
    }
    file.sync_all().await?;
    drop(file);
    fs::rename(part_path, final_path).await?;
    match kind {
        FileKind::Channel => {
            app.finish_file(access, reservation, id.to_owned(), size, kind)
                .await?;
            Ok(FileEntry {
                id: id.to_owned(),
                name: location.name.clone(),
                size,
                created: Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64,
                ),
                kind: None,
                mime: None,
                width: None,
                height: None,
                thumbnail: None,
            })
        }
        FileKind::Attachment => {
            // Decoding/thumbnail encoding runs off the async workers; the
            // uploaded bytes are on disk and the row is still `ready=0`.
            let analyzed_path = final_path.to_owned();
            let image_slots = Arc::clone(&app.image_analysis);
            let spec = tokio::task::spawn_blocking(move || {
                analyze_attachment(&analyzed_path, image_slots)
            })
            .await
            .map_err(|error| Error::from(anyhow::Error::from(error)))??;
            app.finish_attachment(access, reservation, id.to_owned(), size, spec)
                .await
        }
    }
}
async fn ticket(
    State(app): State<Arc<App>>,
    Path((channel, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Api<Json<serde_json::Value>> {
    ticket_with(app, channel, id, headers, FileKind::Channel).await
}
async fn attachment_ticket(
    State(app): State<Arc<App>>,
    Path((channel, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Api<Json<serde_json::Value>> {
    ticket_with(app, channel, id, headers, FileKind::Attachment).await
}
async fn ticket_with(
    app: Arc<App>,
    channel: String,
    id: String,
    headers: HeaderMap,
    kind: FileKind,
) -> Api<Json<serde_json::Value>> {
    let access = access(&app, &headers, &channel, kind.read_direction()).await?;
    let entry = app
        .store
        .download_file(channel, id, kind)
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND, "文件不存在"))?;
    if access.cancel.is_cancelled() {
        return Err(denied());
    }
    let mut all = app.files.tickets.lock().unwrap();
    let now = std::time::Instant::now();
    all.retain(|_, t| t.expires > now && !t.access.cancel.is_cancelled());
    let own_count = all
        .values()
        .filter(|ticket| ticket.access.uid == access.uid)
        .count();
    if own_count >= MAX_DOWNLOAD_TICKETS_PER_USER {
        return Err(Error(
            StatusCode::TOO_MANY_REQUESTS,
            "下载票据数量已达上限，请稍后重试",
        ));
    }
    if all.len() >= GLOBAL_DOWNLOAD_TICKETS {
        return Err(Error(
            StatusCode::TOO_MANY_REQUESTS,
            "下载准备繁忙，请稍后重试",
        ));
    }
    let token = uuid::Uuid::new_v4().to_string();
    all.insert(
        token.clone(),
        Ticket {
            access,
            entry,
            kind,
            expires: now + app.files.ticket_ttl(),
        },
    );
    Ok(Json(
        json!({"path":format!("/api/ycall/file-download/{token}")}),
    ))
}
async fn download(
    State(app): State<Arc<App>>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Api<Response> {
    origin(&app, &headers)?;
    let ticket = app
        .files
        .tickets
        .lock()
        .unwrap()
        .remove(&token)
        .filter(|t| t.expires > std::time::Instant::now())
        .ok_or(Error(
            StatusCode::UNAUTHORIZED,
            "下载链接已失效，请重新下载",
        ))?;
    if ticket.access.cancel.is_cancelled() {
        return Err(denied());
    }
    let access = app
        .file_access(
            &ticket.access.token,
            &ticket.access.channel,
            ticket.kind.read_direction(),
        )
        .await?;
    file_response(app, access, ticket.entry, false).await
}

async fn preview(
    State(app): State<Arc<App>>,
    Path((channel, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Api<Response> {
    preview_with(app, channel, id, headers, FileKind::Channel).await
}
async fn attachment_preview(
    State(app): State<Arc<App>>,
    Path((channel, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Api<Response> {
    preview_with(app, channel, id, headers, FileKind::Attachment).await
}
async fn attachment_thumbnail_route(
    State(app): State<Arc<App>>,
    Path((channel, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Api<Response> {
    let access = access(&app, &headers, &channel, Some(Direction::MessageRead)).await?;
    let (mime, bytes) = app
        .store
        .attachment_thumbnail(channel, id)
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND, "缩略图不存在"))?;
    if access.cancel.is_cancelled() {
        return Err(denied());
    }
    Ok(thumbnail_response(mime, bytes))
}
fn thumbnail_response(mime: String, bytes: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(bytes));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&mime)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
async fn preview_with(
    app: Arc<App>,
    channel: String,
    id: String,
    headers: HeaderMap,
    kind: FileKind,
) -> Api<Response> {
    let access = access(&app, &headers, &channel, kind.read_direction()).await?;
    // New chat images always have a server-generated, EXIF-free thumbnail;
    // `/preview` serves it instead of the original bytes. Channel files and
    // legacy v16 attachments keep the previous original-image preview path.
    if kind == FileKind::Attachment {
        if let Some((mime, bytes)) = app
            .store
            .attachment_thumbnail(channel.clone(), id.clone())
            .await?
        {
            if access.cancel.is_cancelled() {
                return Err(denied());
            }
            return Ok(thumbnail_response(mime, bytes));
        }
    }
    let entry = app
        .store
        .download_file(channel, id, kind)
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND, "文件不存在"))?;
    file_response(app, access, entry, true).await
}

async fn file_response(
    app: Arc<App>,
    access: Access,
    entry: FileEntry,
    preview: bool,
) -> Api<Response> {
    let object = app.files.object(&entry.id);
    if object.is_cancelled() {
        return Err(Error(StatusCode::NOT_FOUND, "文件已删除"));
    }
    let transfer = app.acquire_transfer(&access.uid)?;
    let permit = app.files.reserve(&app)?;
    if preview && entry.size > 16 * 1024 * 1024 {
        return Err(Error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "图片超过 16 MiB 预览上限，请下载查看",
        ));
    }
    let file = fs::File::open(app.files.root.join(&entry.id)).await?;
    if file.metadata().await?.len() != entry.size {
        return Err(Error::from(anyhow::anyhow!("文件长度与索引不一致")));
    }
    let (file, mime, permit, transfer) = if preview {
        let source = file.into_std().await;
        // The parser owns the file and transfer slot even if its HTTP future drops.
        let (source, mime, permit, transfer) = tokio::task::spawn_blocking(move || {
            image_type(source).map(|(source, mime)| (source, mime, permit, transfer))
        })
        .await
        .map_err(|e| Error::from(anyhow::Error::from(e)))??;
        (fs::File::from_std(source), mime, permit, transfer)
    } else {
        (file, "application/octet-stream", permit, transfer)
    };
    if access.cancel.is_cancelled() || object.is_cancelled() {
        return Err(denied());
    }
    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(1);
    let size = entry.size;
    let idle = app.transfer_idle();
    let max_duration_seconds = app.hardening.read().unwrap().transfers.max_duration_seconds;
    let deadline = (max_duration_seconds > 0)
        .then(|| tokio::time::Instant::now() + Duration::from_secs(max_duration_seconds));
    tokio::spawn(async move {
        let _permit = permit;
        let _transfer = transfer;
        let mut file = file;
        let copying = async {
            let mut remaining = size;
            while remaining > 0 {
                let available = remaining.min(CHUNK as u64) as usize;
                let n = app.files.download.chunk(available).await;
                let mut data = vec![0; n];
                file.read_exact(&mut data).await?;
                if tokio::time::timeout(idle, tx.send(Ok(Bytes::from(data))))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "download stalled")
                    })?
                    .is_err()
                {
                    return Ok::<_, std::io::Error>(());
                }
                remaining -= n as u64;
            }
            Ok(())
        };
        let result = tokio::select! {
            biased;
            _ = access.cancel.cancelled() => Ok(()),
            _ = object.cancelled() => Ok(()),
            _ = tx.closed() => Ok(()),
            _ = wait_for_deadline(deadline) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "download time limit exceeded",
            )),
            result = copying => result,
        };
        if let Err(error) = result {
            tracing::error!(%error, "file download failed");
            let _ = tx.try_send(Err(error));
        }
    });
    let stream = futures::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|data| (data, rx))
    });
    let filename: String = entry
        .name
        .as_bytes()
        .iter()
        .map(|byte| format!("%{byte:02X}"))
        .collect();
    Ok((
        [
            (header::CONTENT_TYPE, mime.to_owned()),
            (header::CONTENT_LENGTH, size.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!(
                    "{}; filename=\"download\"; filename*=UTF-8''{filename}",
                    if preview { "inline" } else { "attachment" }
                ),
            ),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

const IMAGE_FTYP_BRANDS: [[u8; 4]; 12] = [
    *b"heic", *b"heix", *b"hevc", *b"hevx", *b"mif1", *b"msf1", *b"avif", *b"avis", *b"heim",
    *b"heis", *b"hevm", *b"hevs",
];
const VIDEO_FTYP_BRANDS: [[u8; 4]; 26] = [
    *b"isom", *b"iso2", *b"iso3", *b"iso4", *b"iso5", *b"iso6", *b"iso7", *b"iso8", *b"iso9",
    *b"mp41", *b"mp42", *b"mp71", *b"M4V ", *b"M4VH", *b"M4VP", *b"MSNV", *b"qt  ", *b"f4v ",
    *b"F4V ", *b"avc1", *b"dash", *b"mmp4", *b"NDAS", *b"NDSC", *b"NDSH", *b"NDSM",
];

fn invalid_attachment_image() -> Error {
    Error(StatusCode::UNPROCESSABLE_ENTITY, ATTACHMENT_IMAGE_INVALID)
}

fn read_prefix(path: &std::path::Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let mut buffer = vec![0u8; limit];
    let mut filled = 0;
    while filled < limit {
        match file.read(&mut buffer[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// Detect the small set of video containers we accept. This is deliberately
/// stricter than "anything with an ftyp box": HEIC/AVIF/other image brands are
/// image containers, and Matroska (non-WebM) is treated as a generic file.
fn detect_video(prefix: &[u8]) -> Option<(AttachmentKind, &'static str)> {
    if prefix.len() >= 12 && &prefix[4..8] == b"ftyp" {
        let major: [u8; 4] = prefix[8..12].try_into().ok()?;
        if IMAGE_FTYP_BRANDS.contains(&major) {
            return None;
        }
        let size = u32::from_be_bytes(prefix[0..4].try_into().ok()?) as usize;
        let mut brands = vec![major];
        let end = if size >= 16 {
            size.min(prefix.len())
        } else {
            16.min(prefix.len())
        };
        let mut offset = 16;
        while offset + 4 <= end {
            if let Ok(brand) = <[u8; 4]>::try_from(&prefix[offset..offset + 4]) {
                brands.push(brand);
            }
            offset += 4;
        }
        if brands.iter().any(|brand| VIDEO_FTYP_BRANDS.contains(brand)) {
            let mime = if major == *b"qt  " {
                "video/quicktime"
            } else {
                "video/mp4"
            };
            return Some((AttachmentKind::Video, mime));
        }
        return None;
    }
    if prefix.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])
        && prefix.windows(4).any(|window| window == b"webm")
    {
        return Some((AttachmentKind::Video, "video/webm"));
    }
    None
}

fn analyze_attachment(
    path: &std::path::Path,
    image_slots: Arc<Semaphore>,
) -> Api<AnalyzedAttachment> {
    let file = std::fs::File::open(path)?;
    let reader = image::ImageReader::new(BufReader::new(file)).with_guessed_format()?;
    let format = reader.format();
    if let Some(format) = format {
        if matches!(
            format,
            image::ImageFormat::Jpeg
                | image::ImageFormat::Png
                | image::ImageFormat::Gif
                | image::ImageFormat::WebP
        ) {
            // Only image decoding/thumbnail encoding consumes this fixed
            // server-wide semaphore; ordinary file/video uploads never do.
            let _permit = image_slots
                .try_acquire_owned()
                .map_err(|_| Error(StatusCode::TOO_MANY_REQUESTS, "图片处理繁忙，请稍后重试"))?;
            return analyze_image(reader, format);
        }
    }
    let prefix = read_prefix(path, 4096)?;
    if let Some((kind, mime)) = detect_video(&prefix) {
        return Ok(AnalyzedAttachment {
            kind,
            mime,
            width: None,
            height: None,
            thumbnail: None,
        });
    }
    Ok(AnalyzedAttachment {
        kind: AttachmentKind::File,
        mime: "application/octet-stream",
        width: None,
        height: None,
        thumbnail: None,
    })
}

fn analyze_image(
    mut reader: image::ImageReader<BufReader<std::fs::File>>,
    format: image::ImageFormat,
) -> Api<AnalyzedAttachment> {
    use image::{ImageDecoder as _, ImageFormat};
    let mime = match format {
        ImageFormat::Jpeg => "image/jpeg",
        ImageFormat::Png => "image/png",
        ImageFormat::Gif => "image/gif",
        ImageFormat::WebP => "image/webp",
        _ => return Err(invalid_attachment_image()),
    };
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(IMAGE_EDGE_LIMIT);
    limits.max_image_height = Some(IMAGE_EDGE_LIMIT);
    limits.max_alloc = Some(IMAGE_ALLOC_LIMIT);
    reader.limits(limits);
    let mut decoder = reader
        .into_decoder()
        .map_err(|_| invalid_attachment_image())?;
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut image =
        image::DynamicImage::from_decoder(decoder).map_err(|_| invalid_attachment_image())?;
    image.apply_orientation(orientation);
    let (width, height) = (image.width(), image.height());
    if width == 0
        || height == 0
        || width > IMAGE_EDGE_LIMIT
        || height > IMAGE_EDGE_LIMIT
        || u64::from(width) * u64::from(height) > IMAGE_PIXEL_LIMIT
    {
        return Err(invalid_attachment_image());
    }
    // Never upscale: small images are re-encoded at their original dimensions.
    let thumbnail_image = if width > THUMBNAIL_EDGE || height > THUMBNAIL_EDGE {
        image.thumbnail(THUMBNAIL_EDGE, THUMBNAIL_EDGE)
    } else {
        image
    };
    let (thumbnail_width, thumbnail_height) = (thumbnail_image.width(), thumbnail_image.height());
    // Re-encoding from decoded pixels drops EXIF/GPS/comments. Orientation has
    // already been applied above, so the thumbnail is upright.
    let (thumbnail_mime, bytes) = if thumbnail_image.color().has_alpha() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        thumbnail_image
            .write_to(&mut cursor, ImageFormat::Png)
            .map_err(|_| invalid_attachment_image())?;
        ("image/png", cursor.into_inner())
    } else {
        let mut cursor = std::io::Cursor::new(Vec::new());
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut cursor, THUMBNAIL_JPEG_QUALITY)
            .encode_image(&thumbnail_image)
            .map_err(|_| invalid_attachment_image())?;
        ("image/jpeg", cursor.into_inner())
    };
    Ok(AnalyzedAttachment {
        kind: AttachmentKind::Image,
        mime,
        width: Some(width),
        height: Some(height),
        thumbnail: Some(ThumbnailBlob {
            mime: thumbnail_mime,
            width: thumbnail_width,
            height: thumbnail_height,
            bytes,
        }),
    })
}

fn image_type(mut file: std::fs::File) -> Api<(std::fs::File, &'static str)> {
    use std::io::{BufReader, Seek};
    let mut reader = image::ImageReader::new(BufReader::new(&mut file)).with_guessed_format()?;
    let mime = match reader.format() {
        Some(image::ImageFormat::Jpeg) => "image/jpeg",
        Some(image::ImageFormat::Png) => "image/png",
        Some(image::ImageFormat::Gif) => "image/gif",
        Some(image::ImageFormat::WebP) => "image/webp",
        _ => {
            return Err(Error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "仅预览 JPEG、PNG、WebP、GIF 图片，请下载其他文件",
            ))
        }
    };
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let (width, height) = reader.into_dimensions().map_err(|error| {
        if matches!(error, image::ImageError::Limits(_)) {
            Error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "图片尺寸超过预览上限，请下载查看",
            )
        } else {
            Error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "图片无法预览，请下载查看",
            )
        }
    })?;
    if width == 0
        || height == 0
        || width > 8192
        || height > 8192
        || u64::from(width) * u64::from(height) > 24_000_000
    {
        return Err(Error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "图片尺寸超过预览上限，请下载查看",
        ));
    }
    file.rewind()?;
    Ok((file, mime))
}
pub fn routes(app: &App) -> Router<Arc<App>> {
    let origins: Vec<HeaderValue> = app
        .config
        .origins
        .iter()
        .map(|o| o.parse().expect("validated origin"))
        .collect();
    Router::new()
        .route(
            "/api/ycall/folders/{channel}",
            post(create_folder)
                .delete(delete_folder)
                .layer(DefaultBodyLimit::max(2048)),
        )
        .route("/api/ycall/files/{channel}", get(list))
        .route("/api/ycall/upload-limits/{channel}", get(upload_limits))
        .route(
            "/api/ycall/files/{channel}/{id}/rename",
            post(rename_file).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/api/ycall/files/{channel}/{filename}",
            put(upload).delete(delete_file),
        )
        .route("/api/ycall/files/{channel}/{id}/ticket", post(ticket))
        .route("/api/ycall/files/{channel}/{id}/preview", get(preview))
        .route("/api/ycall/attachments/{channel}", get(attachment_limits))
        .route(
            "/api/ycall/attachments/{channel}/{filename}",
            put(upload_attachment),
        )
        .route(
            "/api/ycall/attachments/{channel}/{id}/ticket",
            post(attachment_ticket),
        )
        .route(
            "/api/ycall/attachments/{channel}/{id}/preview",
            get(attachment_preview),
        )
        .route(
            "/api/ycall/attachments/{channel}/{id}/thumbnail",
            get(attachment_thumbnail_route),
        )
        .route("/api/ycall/file-download/{token}", get(download))
        .layer(DefaultBodyLimit::disable())
        .layer(axum::middleware::map_response(
            |mut response: Response| async {
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            },
        ))
        .layer(
            CorsLayer::new()
                .allow_origin(origins)
                .allow_methods([Method::GET, Method::PUT, Method::POST, Method::DELETE])
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]),
        )
}
