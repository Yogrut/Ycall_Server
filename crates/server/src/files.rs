use crate::{
    protocol::{FileEntry, FileLimits},
    server::App,
    store::{Busy, Rejected, Store},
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
use futures::StreamExt;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
};
use tokio_util::sync::CancellationToken;
use tower_http::cors::CorsLayer;

const TRANSFERS: usize = 4;
const MESSAGE_BYTES: u64 = 8 * 1024 * 1024;
const CHUNK: usize = 16 * 1024;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileKind {
    Channel,
    Attachment,
}
impl FileKind {
    pub(crate) fn upload_direction(self) -> Direction {
        match self {
            Self::Channel => Direction::Upload,
            Self::Attachment => Direction::Message,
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
    Message,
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
impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Self {
        if error.downcast_ref::<Busy>().is_some() {
            return Self(StatusCode::SERVICE_UNAVAILABLE, "通信存储繁忙");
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
        // filename is ever used as a filesystem path.
        loop {
            let pending = store
                .call(|db| {
                    Ok(db
                        .prepare("SELECT id,0 FROM files WHERE ready<=0 UNION ALL SELECT id,1 FROM attachments WHERE ready=0 LIMIT 100")?
                        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()?)
                })
                .await?;
            if pending.is_empty() {
                break;
            }
            for (id, attachment) in pending {
                uuid::Uuid::parse_str(&id).context("文件索引 ID 损坏")?;
                remove_object(root.join(&id)).await?;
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
            }
        }
        let limits = store.file_limits().await?;
        Ok(Self {
            root,
            lock: Mutex::new(Some(lock)),
            operations: Arc::new(Semaphore::new(TRANSFERS)),
            upload: Pacer::new(limits.upload_bps),
            download: Pacer::new(limits.download_bps),
            limits: RwLock::new(limits),
            tickets: Mutex::new(HashMap::new()),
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
        self.operations.available_permits() == TRANSFERS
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
            .map_err(|_| Error(StatusCode::SERVICE_UNAVAILABLE, "文件传输繁忙，请稍后重试"))?;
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
            Ok(if kind == FileKind::Attachment {
                db.execute("INSERT INTO attachments(id,channel,name,owner) VALUES(?1,?2,?3,?4)", params![id,channel,name,owner])? == 1
            } else {
                require_directory(db, &channel, &directory)?;
                if db.query_row("SELECT EXISTS(SELECT 1 FROM folders WHERE channel=?1 AND path=?2)",params![channel,child_directory(&directory,&name)],|r|r.get::<_,bool>(0))? { return Ok(false); }
                db.execute("INSERT INTO files(id,channel,directory,name) VALUES(?1,?2,?3,?4) ON CONFLICT(channel,directory,name) DO NOTHING", params![id,channel,directory,name])? == 1
            })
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
    async fn discard_file(&self, id: String, kind: FileKind) -> Result<()> {
        self.call(move |db| {
            db.execute(
                &format!("DELETE FROM {} WHERE id=?1 AND ready<=0", kind.table()),
                [id],
            )?;
            Ok(())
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
            Ok(db
                .query_row(
                    &format!(
                        "SELECT id,name,size,created FROM {} WHERE channel=?1 AND id=?2 AND ready=1{}",
                        kind.table(),
                        if kind == FileKind::Attachment {
                            " AND published=1"
                        } else {
                            ""
                        }
                    ),
                    params![channel, id],
                    row,
                )
                .optional()?)
        })
        .await
    }
    pub(crate) async fn publish_attachment(
        &self,
        channel: String,
        owner: String,
        id: String,
    ) -> Result<Option<FileEntry>> {
        self.call(move |db| {
            let tx = db.transaction()?;
            if tx.execute("UPDATE attachments SET published=1 WHERE id=?1 AND channel=?2 AND owner=?3 AND ready=1",params![id,channel,owner])? != 1 { return Ok(None); }
            let entry=tx.query_row("SELECT id,name,size,created FROM attachments WHERE id=?1",[id],row)?;
            tx.commit()?; Ok(Some(entry))
        }).await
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
    })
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
        app.store
            .discard_file(id.clone(), FileKind::Channel)
            .await?;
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
    access(&app, &headers, &channel, Some(Direction::Message)).await?;
    Ok(Json(
        json!({"limits": FileLimits { max_bytes: MESSAGE_BYTES, upload_bps: 0, download_bps: 0 }}),
    ))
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
    let permit = app.files.reserve(&app)?;
    let max = if kind == FileKind::Attachment {
        MESSAGE_BYTES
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
        return Err(Error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "文件超过单文件大小上限",
        ));
    }
    // The worker owns reservation, file and cleanup even if the HTTP handler drops.
    tokio::spawn(async move {
        let _permit = permit;
        upload_owned(app, access, location, body, length, max, kind)
            .await
            .map(Json)
    })
    .await
    .map_err(|e| Error::from(anyhow::Error::from(e)))?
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
    if !app
        .reserve_file(&access, id.clone(), location.clone(), kind)
        .await?
    {
        return Err(Error(
            StatusCode::CONFLICT,
            "同名文件已存在或正在上传，不会覆盖",
        ));
    }
    let path = app.files.root.join(&id);
    let mut owned = false;
    let result = async {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await?;
        owned = true;
        let mut stream = body.into_data_stream();
        let mut size = 0u64;
        loop {
            let chunk = tokio::select! {
                biased;
                _ = access.cancel.cancelled() => return Err(denied()),
                next = tokio::time::timeout(Duration::from_secs(30), stream.next()) => next.map_err(|_| Error(StatusCode::REQUEST_TIMEOUT, "上传接收超时"))?,
            };
            let Some(chunk) = chunk else { break };
            let mut chunk = chunk.map_err(|_| {
                Error(StatusCode::BAD_REQUEST, "上传连接中断，文件未保存")
            })?;
            size = size
                .checked_add(chunk.len() as u64)
                .filter(|n| *n <= max)
                .ok_or(Error(StatusCode::PAYLOAD_TOO_LARGE, "文件超过单文件大小上限"))?;
            while !chunk.is_empty() {
                let n = tokio::select! {
                    biased;
                    _ = access.cancel.cancelled() => return Err(denied()),
                    n = async { if kind == FileKind::Attachment { chunk.len().min(CHUNK) } else { app.files.upload.chunk(chunk.len()).await } } => n,
                };
                let data = chunk.split_to(n);
                tokio::select! {
                    biased;
                    _ = access.cancel.cancelled() => return Err(denied()),
                    result = file.write_all(&data) => result?,
                };
            }
        }
        if length.is_some_and(|expected| expected != size) {
            return Err(Error(StatusCode::BAD_REQUEST, "上传长度不完整，文件未保存"));
        }
        file.sync_all().await?;
        drop(file);
        app.finish_file(&access, id.clone(), size, kind).await?;
        Ok(FileEntry {
            id: id.clone(),
            name: location.name,
            size,
            created: Some(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64),
        })
    }.await;
    if result.is_err() {
        // Keep the reservation if disk cleanup fails, so startup can recover it.
        if owned {
            remove_object(path).await?;
        }
        app.store.discard_file(id, kind).await?;
    }
    result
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
    if all.len() >= 40 {
        return Err(Error(
            StatusCode::SERVICE_UNAVAILABLE,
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
            expires: now + Duration::from_secs(30),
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
    file_response(app, access, ticket.entry, false, ticket.kind).await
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
async fn preview_with(
    app: Arc<App>,
    channel: String,
    id: String,
    headers: HeaderMap,
    kind: FileKind,
) -> Api<Response> {
    let access = access(&app, &headers, &channel, kind.read_direction()).await?;
    let entry = app
        .store
        .download_file(channel, id, kind)
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND, "文件不存在"))?;
    file_response(app, access, entry, true, kind).await
}

async fn file_response(
    app: Arc<App>,
    access: Access,
    entry: FileEntry,
    preview: bool,
    kind: FileKind,
) -> Api<Response> {
    let object = app.files.object(&entry.id);
    if object.is_cancelled() {
        return Err(Error(StatusCode::NOT_FOUND, "文件已删除"));
    }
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
    let (file, mime, permit) = if preview {
        let source = file.into_std().await;
        // The parser owns the file and transfer slot even if its HTTP future drops.
        let (source, mime, permit) = tokio::task::spawn_blocking(move || {
            image_type(source).map(|(source, mime)| (source, mime, permit))
        })
        .await
        .map_err(|e| Error::from(anyhow::Error::from(e)))??;
        (fs::File::from_std(source), mime, permit)
    } else {
        (file, "application/octet-stream", permit)
    };
    if access.cancel.is_cancelled() || object.is_cancelled() {
        return Err(denied());
    }
    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(1);
    let size = entry.size;
    tokio::spawn(async move {
        let _permit = permit;
        let mut file = file;
        let copying = async {
            let mut remaining = size;
            while remaining > 0 {
                let available = remaining.min(CHUNK as u64) as usize;
                let n = if kind == FileKind::Attachment {
                    available
                } else {
                    app.files.download.chunk(available).await
                };
                let mut data = vec![0; n];
                file.read_exact(&mut data).await?;
                if tokio::time::timeout(Duration::from_secs(30), tx.send(Ok(Bytes::from(data))))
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
