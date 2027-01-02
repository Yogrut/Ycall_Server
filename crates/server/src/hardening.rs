//! Storage quota, transfer admission, token buckets and v18 hardening settings.
//!
//! Reservations live only in memory: the `.files/.lock` makes the server the
//! single writer of the database and object directory, so startup calibration
//! after a crash is authoritative and no reservation table is required.
use crate::{
    permissions,
    protocol::{HardeningSettings, StorageUsage},
    store::{AdminActor, Rejected, Store},
};
use anyhow::{bail, Context, Result};
use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};

pub const MAX_TOTAL_BYTES_SAFE: u64 = 9_007_199_254_740_991;
/// Global transfer slots (channel files, attachments, folders, deletions, reads).
pub const GLOBAL_TRANSFERS: usize = 4;
pub const MAX_CHANNEL_FILES_PER_CHANNEL: usize = 2_000;
pub const MAX_ATTACHMENTS_PER_CHANNEL: usize = 5_000;
pub const MAX_PENDING_ATTACHMENTS_PER_USER: usize = 20;
pub const MAX_DOWNLOAD_TICKETS_PER_USER: usize = 8;
pub const GLOBAL_DOWNLOAD_TICKETS: usize = 40;
pub const HISTORY_BURST: f64 = 10.0;
pub const HISTORY_PER_SECOND: f64 = 2.0;
pub const HISTORY_CONCURRENCY: usize = 4;
/// Fixed v2 `view_text` switch/password-attempt limiter. This is a code-level
/// token bucket like the history bucket, not a HardeningSettings field and not
/// part of quota-s5's configurable/default limits.
pub const VIEW_TEXT_BURST: f64 = 10.0;
pub const VIEW_TEXT_PER_SECOND: f64 = 2.0;
pub const IMAGE_ANALYSIS_CONCURRENCY: usize = 2;
pub const TRANSFER_IDLE: Duration = Duration::from_secs(30);
pub const TOKEN_BUCKET_IDLE: Duration = Duration::from_secs(60);
pub const MAX_TOKEN_BUCKETS: usize = 1024;
pub const MAX_TRANSFER_DURATION_SECONDS: u64 = 24 * 60 * 60;
pub const MAX_MESSAGE_RATE: u32 = 100;

pub const ENV_MAX_TOTAL_BYTES: &str = "YCALL_QUOTA_MAX_TOTAL_BYTES";
pub const ENV_MIN_FREE_BYTES: &str = "YCALL_QUOTA_MIN_FREE_BYTES";
pub const ENV_MAX_TRANSFERS_PER_USER: &str = "YCALL_TRANSFER_MAX_PER_USER";
pub const ENV_MAX_TRANSFER_SECONDS: &str = "YCALL_TRANSFER_MAX_DURATION_SECONDS";
pub const ENV_MESSAGE_BURST: &str = "YCALL_MESSAGE_RATE_BURST";
pub const ENV_MESSAGE_PER_SECOND: &str = "YCALL_MESSAGE_RATE_PER_SECOND";

pub fn validate_settings(settings: &HardeningSettings) -> Result<()> {
    if settings.quota.max_total_bytes > MAX_TOTAL_BYTES_SAFE {
        bail!(Rejected("总配额不能超过安全整数范围"));
    }
    if settings.quota.min_free_bytes > MAX_TOTAL_BYTES_SAFE {
        bail!(Rejected("磁盘剩余保护阈值不能超过安全整数范围"));
    }
    if settings.transfers.max_per_user as usize > GLOBAL_TRANSFERS {
        bail!(Rejected("每用户同时传输数需为 0–4（0 表示不限）"));
    }
    if settings.transfers.max_duration_seconds > MAX_TRANSFER_DURATION_SECONDS {
        bail!(Rejected("传输总时长上限需为 0（不限）或 1–86400 秒"));
    }
    if settings.message_rate.burst == 0 || settings.message_rate.burst > MAX_MESSAGE_RATE {
        bail!(Rejected("文字限流突发需为 1–100 条"));
    }
    if settings.message_rate.per_second == 0 || settings.message_rate.per_second > MAX_MESSAGE_RATE
    {
        bail!(Rejected("文字限流速率需为 1–100 条/秒"));
    }
    Ok(())
}

fn parse_u64_env(get: &impl Fn(&str) -> Option<String>, key: &str) -> Result<Option<u64>> {
    let Some(raw) = get(key).filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };
    raw.trim()
        .parse::<u64>()
        .map(Some)
        .with_context(|| format!("{key} 需为非负整数（当前 {raw:?}）"))
}

fn parse_u32_env(get: &impl Fn(&str) -> Option<String>, key: &str) -> Result<Option<u32>> {
    let Some(raw) = get(key).filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };
    raw.trim()
        .parse::<u32>()
        .map(Some)
        .with_context(|| format!("{key} 需为非负整数（当前 {raw:?}）"))
}

/// Build initial hardening settings from the process environment. They are
/// only written once, during the v17 -> v18 migration (or first fresh startup).
pub fn settings_from_env() -> Result<HardeningSettings> {
    settings_from_lookup(|key| std::env::var(key).ok())
}

pub fn settings_from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<HardeningSettings> {
    let mut settings = HardeningSettings::default();
    if let Some(value) = parse_u64_env(&get, ENV_MAX_TOTAL_BYTES)? {
        settings.quota.max_total_bytes = value;
    }
    if let Some(value) = parse_u64_env(&get, ENV_MIN_FREE_BYTES)? {
        settings.quota.min_free_bytes = value;
    }
    if let Some(value) = parse_u32_env(&get, ENV_MAX_TRANSFERS_PER_USER)? {
        settings.transfers.max_per_user = value;
    }
    if let Some(value) = parse_u64_env(&get, ENV_MAX_TRANSFER_SECONDS)? {
        settings.transfers.max_duration_seconds = value;
    }
    if let Some(value) = parse_u32_env(&get, ENV_MESSAGE_BURST)? {
        settings.message_rate.burst = value;
    }
    if let Some(value) = parse_u32_env(&get, ENV_MESSAGE_PER_SECOND)? {
        settings.message_rate.per_second = value;
    }
    validate_settings(&settings)?;
    Ok(settings)
}

pub(crate) fn read_settings(db: &Connection) -> Result<HardeningSettings> {
    let value: Option<String> = db
        .query_row(
            "SELECT value FROM config WHERE key='hardening_settings'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let settings = value
        .map(|value| serde_json::from_str::<HardeningSettings>(&value))
        .transpose()?
        .unwrap_or_default();
    validate_settings(&settings)?;
    Ok(settings)
}

/// v17 -> v18: seed hardening settings once and narrow the built-in guest group
/// to the voice-only baseline when it still carries the historical default set.
/// No tables or columns are added; reservations stay in memory.
pub(crate) fn migrate(db: &Connection) -> Result<()> {
    let seeded: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM config WHERE key='hardening_settings')",
        [],
        |r| r.get(0),
    )?;
    if !seeded {
        let settings = settings_from_env()?;
        validate_settings(&settings)?;
        db.execute(
            "INSERT INTO config VALUES('hardening_settings',?1)",
            [serde_json::to_string(&settings)?],
        )?;
    }
    permissions::migrate_guest_defaults(db)?;
    Ok(())
}

impl Store {
    pub async fn hardening_settings(&self) -> Result<HardeningSettings> {
        self.call(|db| read_settings(db)).await
    }

    pub(crate) async fn save_hardening_settings(
        &self,
        actor: AdminActor,
        settings: HardeningSettings,
    ) -> Result<()> {
        validate_settings(&settings)?;
        self.call(move |db| {
            let tx = db.transaction()?;
            crate::store::admin(&tx, &actor)?;
            tx.execute(
                "INSERT INTO config VALUES('hardening_settings',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [serde_json::to_string(&settings)?],
            )?;
            crate::store::audit(&tx, actor.audit_name(), "hardening_settings", "server")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

fn query_usage(db: &Connection) -> Result<(u64, u64, u64)> {
    let (channel, attachments, thumbnails): (i64, i64, i64) = db.query_row(
        "SELECT
            (SELECT COALESCE(SUM(size),0) FROM files WHERE ready IN (1,-1)),
            (SELECT COALESCE(SUM(size),0) FROM attachments WHERE ready IN (1,-1)),
            (SELECT COALESCE(SUM(length(bytes)),0) FROM attachment_thumbnails)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let channel = u64::try_from(channel).context("频道文件用量无效")?;
    let attachments = u64::try_from(attachments).context("附件用量无效")?;
    let thumbnails = u64::try_from(thumbnails).context("缩略图用量无效")?;
    Ok((channel, attachments, thumbnails))
}

fn scan_object_bytes(root: &Path) -> Result<u64> {
    let mut total = 0u64;
    for entry in std::fs::read_dir(root).context("无法读取文件存储目录")? {
        let entry = entry.context("无法读取文件存储项")?;
        if entry.file_name() == ".lock" {
            continue;
        }
        let metadata = entry.metadata().context("无法读取文件存储项元数据")?;
        if metadata.is_file() {
            total = total
                .checked_add(metadata.len())
                .context("文件存储用量溢出")?;
        }
    }
    Ok(total)
}

#[cfg(windows)]
fn available_bytes(root: &Path) -> Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let path: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free = 0u64;
    // SAFETY: `path` is NUL-terminated and the output pointer is valid for the
    // duration of the call. Remaining optional outputs are null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(free)
}

#[cfg(unix)]
fn available_bytes(root: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(root.as_os_str().as_bytes()).context("文件存储路径无效")?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid C string and `stat` is writable.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    (stat.f_bavail as u64)
        .checked_mul(stat.f_frsize as u64)
        .context("可用磁盘空间溢出")
}

type Probe = Arc<dyn Fn(&Path) -> Result<u64> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuotaError {
    Exceeded,
    DiskThreshold,
    DiskUnavailable,
    NotCalibrated,
    Internal,
}

impl std::fmt::Display for QuotaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for QuotaError {}

impl QuotaError {
    pub(crate) fn status(self) -> StatusCode {
        match self {
            Self::Exceeded => StatusCode::CONFLICT,
            Self::DiskThreshold | Self::DiskUnavailable | Self::NotCalibrated | Self::Internal => {
                StatusCode::INSUFFICIENT_STORAGE
            }
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Exceeded => "服务器存储配额不足，请清理旧文件或附件后重试",
            Self::DiskThreshold => {
                "服务器磁盘剩余空间不足，暂不接受新的上传，请稍后重试或联系管理员"
            }
            Self::DiskUnavailable => "无法确认服务器剩余磁盘空间，暂不接受上传，请稍后重试",
            Self::NotCalibrated => "服务器存储状态尚未完成校准，暂不接受上传，请稍后重试",
            Self::Internal => "服务器存储状态异常，请稍后重试",
        }
    }
}

#[derive(Clone, Copy)]
struct ReservationInfo {
    declared: u64,
}

struct QuotaState {
    used_bytes: u64,
    reserved_bytes: u64,
    channel_files_bytes: u64,
    attachments_bytes: u64,
    thumbnails_bytes: u64,
    unreferenced_bytes: u64,
    reservations: HashMap<u64, ReservationInfo>,
    next_reservation: u64,
    calibrated: bool,
}

impl QuotaState {
    fn new() -> Self {
        Self {
            used_bytes: 0,
            reserved_bytes: 0,
            channel_files_bytes: 0,
            attachments_bytes: 0,
            thumbnails_bytes: 0,
            unreferenced_bytes: 0,
            reservations: HashMap::new(),
            next_reservation: 1,
            calibrated: false,
        }
    }
}

/// In-process quota coordinator. All mutations that depend on database rows
/// take `ops` first, then the state lock; the database is changed while `ops`
/// is held so a five-minute reconciliation cannot race a completion/release.
/// Reservation guards only take the lightweight state lock when dropped.
pub struct Quota {
    root: PathBuf,
    state: Mutex<QuotaState>,
    ops: AsyncMutex<()>,
    probe: Probe,
}

impl Quota {
    pub(crate) fn new(root: PathBuf) -> Arc<Self> {
        Self::with_probe(root, Arc::new(available_bytes))
    }

    fn with_probe(root: PathBuf, probe: Probe) -> Arc<Self> {
        Arc::new(Self {
            root,
            state: Mutex::new(QuotaState::new()),
            ops: AsyncMutex::new(()),
            probe,
        })
    }

    pub(crate) async fn begin_op(&self) -> AsyncMutexGuard<'_, ()> {
        self.ops.lock().await
    }

    pub(crate) fn is_calibrated(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .calibrated
    }

    pub(crate) fn set_calibrated_for_test(&self, calibrated: bool) {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .calibrated = calibrated;
    }

    fn probe_free(&self) -> Result<u64> {
        (self.probe)(&self.root)
    }

    /// Rebuild the in-memory baseline from physical objects + SQLite metadata.
    /// Called once at startup after `Files::open` has removed incomplete rows.
    pub(crate) async fn calibrate(&self, store: &Store) -> Result<StorageUsage> {
        let _op = self.begin_op().await;
        let result: Result<()> = async {
            let (channel, attachments, thumbnails) = store
                .call(|db| query_usage(db))
                .await
                .context("无法读取存储元数据")?;
            let root = self.root.clone();
            let physical = tokio::task::spawn_blocking(move || scan_object_bytes(&root))
                .await
                .context("文件存储扫描任务失败")??;
            let db_files = channel
                .checked_add(attachments)
                .context("存储元数据用量溢出")?;
            let unreferenced = physical.saturating_sub(db_files);
            let used = channel
                .checked_add(attachments)
                .and_then(|value| value.checked_add(thumbnails))
                .and_then(|value| value.checked_add(unreferenced))
                .context("存储用量溢出")?;
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            // Startup calibration is authoritative; any previous reservations
            // belong to dead requests from an earlier process.
            state.used_bytes = used;
            state.reserved_bytes = 0;
            state.channel_files_bytes = channel;
            state.attachments_bytes = attachments;
            state.thumbnails_bytes = thumbnails;
            state.unreferenced_bytes = unreferenced;
            state.reservations.clear();
            state.calibrated = true;
            Ok(())
        }
        .await;
        if result.is_err() {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.calibrated = false;
        }
        result?;
        Ok(self.usage())
    }

    /// Refresh persistent counters from SQLite, preserving live reservations
    /// and the startup physical-object baseline (`unreferenced_bytes`).
    pub(crate) async fn reconcile(&self, store: &Store) -> Result<()> {
        let _op = self.begin_op().await;
        let (channel, attachments, thumbnails) = store
            .call(|db| query_usage(db))
            .await
            .context("无法读取存储元数据")?;
        let used = channel
            .checked_add(attachments)
            .and_then(|value| value.checked_add(thumbnails))
            .context("存储用量溢出")?;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let used = used
            .checked_add(state.unreferenced_bytes)
            .context("存储用量溢出")?;
        state.used_bytes = used;
        state.channel_files_bytes = channel;
        state.attachments_bytes = attachments;
        state.thumbnails_bytes = thumbnails;
        Ok(())
    }

    pub(crate) fn usage(&self) -> StorageUsage {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let disk_free_bytes = self.probe_free().ok();
        StorageUsage {
            used_bytes: state.used_bytes,
            reserved_bytes: state.reserved_bytes,
            channel_files_bytes: state.channel_files_bytes,
            attachments_bytes: state.attachments_bytes,
            thumbnails_bytes: state.thumbnails_bytes,
            unreferenced_bytes: state.unreferenced_bytes,
            disk_free_bytes,
        }
    }

    /// Atomically check quota/disk limits and reserve `declared` bytes. The
    /// caller owns the returned guard and must finalize it on success; dropping
    /// it on any ordinary failure releases the reservation.
    pub(crate) async fn reserve(
        self: &Arc<Self>,
        settings: &HardeningSettings,
        declared: u64,
    ) -> std::result::Result<QuotaReservation, QuotaError> {
        let _op = self.begin_op().await;
        let quota_on = settings.quota.max_total_bytes > 0;
        let disk_on = settings.quota.min_free_bytes > 0;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        // Calibration is a prerequisite for accepting any upload, including
        // deployments that later disable both numeric limits.
        if !state.calibrated {
            return Err(QuotaError::NotCalibrated);
        }
        if quota_on {
            let projected =
                (state.used_bytes as u128) + (state.reserved_bytes as u128) + (declared as u128);
            if projected > settings.quota.max_total_bytes as u128 {
                return Err(QuotaError::Exceeded);
            }
        }
        if disk_on {
            let free = self.probe_free().map_err(|_| QuotaError::DiskUnavailable)?;
            let needed = (settings.quota.min_free_bytes as u128)
                + (state.reserved_bytes as u128)
                + (declared as u128);
            if (free as u128) < needed {
                return Err(QuotaError::DiskThreshold);
            }
        }
        let id = state.next_reservation;
        state.next_reservation = state.next_reservation.wrapping_add(1).max(1);
        state.reservations.insert(id, ReservationInfo { declared });
        state.reserved_bytes = state.reserved_bytes.saturating_add(declared);
        Ok(QuotaReservation {
            quota: Arc::clone(self),
            id,
            declared,
            active: true,
        })
    }

    fn check_completion(&self, guard: &QuotaReservation, actual: u64) -> Result<(), QuotaError> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if !guard.active || !state.reservations.contains_key(&guard.id) || actual > guard.declared {
            return Err(QuotaError::Internal);
        }
        Ok(())
    }

    /// Validate a channel-file completion while the caller holds `ops`.
    pub(crate) fn check_file_completion(
        &self,
        guard: &QuotaReservation,
        actual: u64,
    ) -> Result<(), QuotaError> {
        self.check_completion(guard, actual)
    }

    /// Validate the final attachment projection (`actual + thumbnail`) before
    /// its database commit. The caller holds `ops`, so no new reservation can
    /// interleave between this check and the commit.
    pub(crate) fn check_attachment_completion(
        &self,
        guard: &QuotaReservation,
        actual: u64,
        thumbnail: u64,
        settings: &HardeningSettings,
    ) -> Result<(), QuotaError> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if !guard.active || !state.reservations.contains_key(&guard.id) || actual > guard.declared {
            return Err(QuotaError::Internal);
        }
        let quota_on = settings.quota.max_total_bytes > 0;
        let disk_on = settings.quota.min_free_bytes > 0;
        if !state.calibrated {
            return Err(QuotaError::NotCalibrated);
        }
        let other_reserved = state.reserved_bytes.saturating_sub(guard.declared) as u128;
        if quota_on {
            let projected = (state.used_bytes as u128)
                + other_reserved
                + (actual as u128)
                + (thumbnail as u128);
            if projected > settings.quota.max_total_bytes as u128 {
                return Err(QuotaError::Exceeded);
            }
        }
        if disk_on {
            let free = self.probe_free().map_err(|_| QuotaError::DiskUnavailable)?;
            let needed =
                (settings.quota.min_free_bytes as u128) + other_reserved + (thumbnail as u128);
            if (free as u128) < needed {
                return Err(QuotaError::DiskThreshold);
            }
        }
        Ok(())
    }

    /// Commit a completed channel file. Caller holds `ops` and has just
    /// committed the corresponding database row.
    pub(crate) fn commit_file(&self, guard: &mut QuotaReservation, actual: u64) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(info) = state.reservations.remove(&guard.id) {
            state.reserved_bytes = state.reserved_bytes.saturating_sub(info.declared);
        }
        state.used_bytes = state.used_bytes.saturating_add(actual);
        state.channel_files_bytes = state.channel_files_bytes.saturating_add(actual);
        guard.active = false;
    }

    /// Commit a completed attachment (object + optional thumbnail). Caller
    /// holds `ops` and has just committed metadata and thumbnail rows.
    pub(crate) fn commit_attachment(
        &self,
        guard: &mut QuotaReservation,
        actual: u64,
        thumbnail: u64,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(info) = state.reservations.remove(&guard.id) {
            state.reserved_bytes = state.reserved_bytes.saturating_sub(info.declared);
        }
        let total = actual.saturating_add(thumbnail);
        state.used_bytes = state.used_bytes.saturating_add(total);
        state.attachments_bytes = state.attachments_bytes.saturating_add(actual);
        state.thumbnails_bytes = state.thumbnails_bytes.saturating_add(thumbnail);
        guard.active = false;
    }

    /// Release a channel file's tracked bytes after object+row removal. Caller
    /// holds `ops` so reconciliation cannot observe the release out of order.
    pub(crate) fn release_channel_file(&self, object_bytes: u64) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.used_bytes = state.used_bytes.saturating_sub(object_bytes);
        state.channel_files_bytes = state.channel_files_bytes.saturating_sub(object_bytes);
    }

    /// Release an attachment's object and thumbnail bytes after both are gone.
    pub(crate) fn release_attachment(&self, object_bytes: u64, thumbnail_bytes: u64) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let total = object_bytes.saturating_add(thumbnail_bytes);
        state.used_bytes = state.used_bytes.saturating_sub(total);
        state.attachments_bytes = state.attachments_bytes.saturating_sub(object_bytes);
        state.thumbnails_bytes = state.thumbnails_bytes.saturating_sub(thumbnail_bytes);
    }
}

/// RAII reservation. A normal failure drops the guard and releases the exact
/// reserved bytes. If object/row cleanup itself fails, `hold()` leaves the
/// bytes accounted conservatively until startup calibration reclaims them.
pub(crate) struct QuotaReservation {
    quota: Arc<Quota>,
    id: u64,
    declared: u64,
    active: bool,
}

impl QuotaReservation {
    pub(crate) fn is_active(&self) -> bool {
        self.active
    }

    pub(crate) fn hold(&mut self) {
        self.active = false;
    }
}

impl Drop for QuotaReservation {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = self
            .quota
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(info) = state.reservations.remove(&self.id) {
            state.reserved_bytes = state.reserved_bytes.saturating_sub(info.declared);
        }
        self.active = false;
    }
}

/// Per-UID simultaneous transfer counter (uploads + downloads/previews).
/// Guards are held by the worker task, so dropping the HTTP future or a panic
/// still runs `Drop` and returns the slot.
pub(crate) struct TransferLimiter {
    active: Mutex<HashMap<String, usize>>,
}

impl TransferLimiter {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn acquire(
        self: &Arc<Self>,
        uid: &str,
        max: usize,
    ) -> std::result::Result<TransferGuard, ()> {
        if max == 0 {
            return Ok(TransferGuard {
                limiter: None,
                uid: String::new(),
            });
        }
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let count = active.entry(uid.to_owned()).or_insert(0);
        if *count >= max {
            return Err(());
        }
        *count += 1;
        Ok(TransferGuard {
            limiter: Some(Arc::clone(self)),
            uid: uid.to_owned(),
        })
    }
}

pub(crate) struct TransferGuard {
    limiter: Option<Arc<TransferLimiter>>,
    uid: String,
}

impl Drop for TransferGuard {
    fn drop(&mut self) {
        let Some(limiter) = &self.limiter else {
            return;
        };
        let mut active = limiter
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(count) = active.get_mut(&self.uid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                active.remove(&self.uid);
            }
        }
    }
}

struct TokenBucket {
    tokens: f64,
    last: Instant,
}

/// Bounded per-UID token buckets. Idle buckets (empty for at least 60 s) are
/// reclaimed; when all 1024 slots are active, a new UID is rejected instead of
/// evicting a possibly active bucket. A per-UID limiter is not a Sybil defence:
/// a fresh identity starts with a fresh bucket.
pub(crate) struct TokenBuckets {
    buckets: Mutex<HashMap<String, TokenBucket>>,
}

impl TokenBuckets {
    pub(crate) fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn allow(&self, uid: &str, burst: f64, rate_per_second: f64, now: Instant) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        buckets.retain(|_, bucket| now.saturating_duration_since(bucket.last) < TOKEN_BUCKET_IDLE);
        if let Some(bucket) = buckets.get_mut(uid) {
            return bucket.take(now, burst, rate_per_second);
        }
        if buckets.len() >= MAX_TOKEN_BUCKETS {
            return false;
        }
        let mut bucket = TokenBucket {
            tokens: burst,
            last: now,
        };
        let allowed = bucket.take(now, burst, rate_per_second);
        buckets.insert(uid.to_owned(), bucket);
        allowed
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
    }
}

impl TokenBucket {
    fn take(&mut self, now: Instant, burst: f64, rate_per_second: f64) -> bool {
        let elapsed = now.saturating_duration_since(self.last);
        let refill = elapsed.as_secs_f64() * rate_per_second;
        // A lowered burst must clamp the existing bucket immediately.
        self.tokens = (self.tokens.min(burst) + refill).min(burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Duration of a transfer's idle watchdog. The production default is 30 s;
/// tests may inject a shorter value without exposing another setting.
pub(crate) fn transfer_idle_timeout(test_override_ms: u64) -> Duration {
    if test_override_ms == 0 {
        TRANSFER_IDLE
    } else {
        Duration::from_millis(test_override_ms)
    }
}

/// 5-minute reconciliation task. If startup calibration failed, retry the full
/// physical calibration instead of accepting uploads on a zero baseline.
pub fn spawn_quota_task(
    app: Arc<crate::server::App>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(10)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = app.shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    app.files.sweep_tickets();
                    if app.quota.is_calibrated() {
                        if let Err(error) = app.quota.reconcile(&app.store).await {
                            tracing::warn!(error = %error_category(&error), "quota reconciliation failed; keeping previous usage");
                        }
                    } else if let Err(error) = app.quota.calibrate(&app.store).await {
                        tracing::warn!(error = %error_category(&error), "quota calibration retry failed; uploads remain closed");
                    }
                }
            }
        }
    })
}

/// Coarse, privacy-safe error classification for new hardening logs.
pub fn error_category(error: &anyhow::Error) -> &'static str {
    if error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    }) {
        return "permission";
    }
    if error.chain().any(|cause| {
        cause.downcast_ref::<rusqlite::Error>().is_some()
            || cause.downcast_ref::<crate::store::Busy>().is_some()
    }) {
        return "database";
    }
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<std::io::Error>().is_some())
    {
        return "io";
    }
    "other"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::MessageRateSettings;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn defaults_and_environment_initial_values_are_validated() {
        assert_eq!(
            settings_from_lookup(env(&[])).unwrap(),
            HardeningSettings::default()
        );
        let custom = settings_from_lookup(env(&[
            (ENV_MAX_TOTAL_BYTES, "0"),
            (ENV_MIN_FREE_BYTES, "1048576"),
            (ENV_MAX_TRANSFERS_PER_USER, "4"),
            (ENV_MAX_TRANSFER_SECONDS, "0"),
            (ENV_MESSAGE_BURST, "10"),
            (ENV_MESSAGE_PER_SECOND, "5"),
        ]))
        .unwrap();
        assert_eq!(custom.quota.max_total_bytes, 0);
        assert_eq!(custom.quota.min_free_bytes, 1_048_576);
        assert_eq!(custom.transfers.max_per_user, 4);
        assert_eq!(custom.transfers.max_duration_seconds, 0);
        assert_eq!(
            custom.message_rate,
            MessageRateSettings {
                burst: 10,
                per_second: 5
            }
        );

        for pairs in [
            vec![(ENV_MAX_TOTAL_BYTES, "-1")],
            vec![(ENV_MAX_TOTAL_BYTES, "9007199254740992")],
            vec![(ENV_MAX_TRANSFERS_PER_USER, "5")],
            vec![(ENV_MAX_TRANSFER_SECONDS, "86401")],
            vec![(ENV_MESSAGE_BURST, "0")],
            vec![(ENV_MESSAGE_PER_SECOND, "101")],
            vec![(ENV_MAX_TRANSFER_SECONDS, "abc")],
        ] {
            assert!(
                settings_from_lookup(env(&pairs)).is_err(),
                "{pairs:?} must be rejected"
            );
        }
        // Blank/whitespace values are treated as unset.
        let blank = settings_from_lookup(env(&[
            (ENV_MAX_TOTAL_BYTES, "  "),
            (ENV_MESSAGE_PER_SECOND, ""),
        ]))
        .unwrap();
        assert_eq!(blank, HardeningSettings::default());
    }

    #[test]
    fn settings_validation_covers_ranges_and_zero_semantics() {
        let mut settings = HardeningSettings::default();
        settings.quota.max_total_bytes = 0;
        settings.quota.min_free_bytes = 0;
        settings.transfers.max_per_user = 0;
        settings.transfers.max_duration_seconds = 0;
        validate_settings(&settings).unwrap();
        settings.transfers.max_per_user = 4;
        validate_settings(&settings).unwrap();
        for mutate in [
            |s: &mut HardeningSettings| s.quota.max_total_bytes = MAX_TOTAL_BYTES_SAFE + 1,
            |s: &mut HardeningSettings| s.quota.min_free_bytes = MAX_TOTAL_BYTES_SAFE + 1,
            |s: &mut HardeningSettings| s.transfers.max_per_user = 5,
            |s: &mut HardeningSettings| {
                s.transfers.max_duration_seconds = MAX_TRANSFER_DURATION_SECONDS + 1
            },
            |s: &mut HardeningSettings| s.message_rate.burst = 0,
            |s: &mut HardeningSettings| s.message_rate.per_second = 101,
        ] {
            let mut invalid = HardeningSettings::default();
            mutate(&mut invalid);
            assert!(validate_settings(&invalid).is_err());
        }
    }

    #[test]
    fn token_buckets_do_not_evict_active_buckets_and_fail_closed_when_full() {
        let buckets = TokenBuckets::new();
        let now = Instant::now();
        let target = "target-uid";
        assert!(buckets.allow(target, 1.0, 0.0, now));
        assert!(!buckets.allow(target, 1.0, 0.0, now));
        for index in 1..MAX_TOKEN_BUCKETS {
            let uid = format!("active-{index}");
            assert!(buckets.allow(&uid, 1.0, 0.0, now));
        }
        assert_eq!(buckets.len(), MAX_TOKEN_BUCKETS);

        // The target bucket is exhausted but still inside the 60 s active
        // window. Filling the table must not evict it and hand out a new burst.
        assert!(!buckets.allow(target, 1.0, 0.0, now));
        assert!(!buckets.allow("late-new-uid", 1.0, 0.0, now));
        assert_eq!(buckets.len(), MAX_TOKEN_BUCKETS);

        // After all buckets are idle for >= 60 s, slots are reclaimed.
        let later = now + Duration::from_secs(60);
        assert!(buckets.allow("late-new-uid", 1.0, 0.0, later));
        assert_eq!(buckets.len(), 1);
    }

    #[test]
    fn lowered_message_burst_clamps_existing_bucket_immediately() {
        let buckets = TokenBuckets::new();
        let now = Instant::now();
        // Start with a large burst (10 tokens) and consume one, then lower the
        // burst to 3 and verify the old surplus cannot be spent.
        assert!(buckets.allow("uid", 10.0, 2.0, now));
        for _ in 0..3 {
            assert!(buckets.allow("uid", 3.0, 2.0, now));
        }
        assert!(!buckets.allow("uid", 3.0, 2.0, now));
        // Old burst size must not be restored.
        assert!(buckets.allow("uid", 3.0, 2.0, now + Duration::from_millis(500)));
        assert!(!buckets.allow("uid", 3.0, 2.0, now + Duration::from_millis(500)));
    }

    #[test]
    fn transfer_guard_counts_and_releases_per_uid() {
        let limiter = TransferLimiter::new();
        let first = limiter.acquire("a", 2).unwrap();
        let second = limiter.acquire("a", 2).unwrap();
        assert!(limiter.acquire("a", 2).is_err());
        assert!(limiter.acquire("b", 2).is_ok());
        drop(first);
        assert!(limiter.acquire("a", 2).is_ok());
        drop(second);
        // Zero means unlimited and does not consume entries.
        assert!(limiter.acquire("c", 0).is_ok());
    }

    #[tokio::test]
    async fn calibration_and_probe_failures_are_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("quota.db")).unwrap();
        let bad_root = temp.path().join("not-a-directory");
        std::fs::write(&bad_root, b"file").unwrap();
        let broken = Quota::new(bad_root);
        assert!(broken.calibrate(&store).await.is_err());
        assert!(!broken.is_calibrated());
        let mut disabled = HardeningSettings::default();
        disabled.quota.max_total_bytes = 0;
        disabled.quota.min_free_bytes = 0;
        assert_eq!(
            broken.reserve(&disabled, 0).await.err(),
            Some(QuotaError::NotCalibrated),
            "calibration failure blocks uploads even when numeric limits are disabled"
        );

        let root = temp.path().join("probe-root");
        std::fs::create_dir(&root).unwrap();
        let failing_probe = Quota::with_probe(
            root.clone(),
            Arc::new(|_| Err(anyhow::anyhow!("raw path 203.0.113.9 must not leak"))),
        );
        failing_probe.calibrate(&store).await.unwrap();
        assert_eq!(
            failing_probe
                .reserve(&HardeningSettings::default(), 10)
                .await
                .err(),
            Some(QuotaError::DiskUnavailable)
        );

        let low_space = Quota::with_probe(root, Arc::new(|_| Ok(100)));
        low_space.calibrate(&store).await.unwrap();
        let mut settings = HardeningSettings::default();
        settings.quota.max_total_bytes = 0;
        settings.quota.min_free_bytes = 200;
        assert_eq!(
            low_space.reserve(&settings, 10).await.err(),
            Some(QuotaError::DiskThreshold)
        );
        settings.quota.min_free_bytes = 0;
        settings.quota.max_total_bytes = 100;
        assert_eq!(
            low_space.reserve(&settings, 101).await.err(),
            Some(QuotaError::Exceeded)
        );
        assert_eq!(
            low_space.reserve(&settings, 100).await.err(),
            None,
            "used+reserved may equal the quota exactly"
        );
    }

    #[tokio::test]
    async fn reservation_guard_releases_declared_bytes_on_drop() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("files-root");
        std::fs::create_dir(&root).unwrap();
        let store = Store::open(&temp.path().join("reserve.db")).unwrap();
        let quota = Quota::with_probe(root, Arc::new(|_| Ok(1_000_000)));
        quota.calibrate(&store).await.unwrap();
        let mut settings = HardeningSettings::default();
        settings.quota.min_free_bytes = 0;
        let first = quota.reserve(&settings, 30).await.unwrap();
        let second = quota.reserve(&settings, 20).await.unwrap();
        let usage = quota.usage();
        assert_eq!(usage.reserved_bytes, 50);
        assert_eq!(usage.used_bytes, 0);
        drop(first);
        assert_eq!(quota.usage().reserved_bytes, 20);
        drop(second);
        assert_eq!(quota.usage().reserved_bytes, 0);
    }

    #[tokio::test]
    async fn reservation_and_transfer_guards_release_during_panic_unwind() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("panic-root");
        std::fs::create_dir(&root).unwrap();
        let store = Store::open(&temp.path().join("panic.db")).unwrap();
        let quota = Quota::with_probe(root, Arc::new(|_| Ok(1_000_000)));
        quota.calibrate(&store).await.unwrap();
        let mut settings = HardeningSettings::default();
        settings.quota.min_free_bytes = 0;
        let panic_quota = Arc::clone(&quota);
        let join = tokio::spawn(async move {
            let _guard = panic_quota.reserve(&settings, 77).await.unwrap();
            panic!("injected panic while holding a quota reservation");
        });
        assert!(join.await.is_err(), "the task must unwind");
        assert_eq!(
            quota.usage().reserved_bytes,
            0,
            "unwinding drops the reservation guard and releases reserved bytes"
        );

        let limiter = TransferLimiter::new();
        let panic_limiter = Arc::clone(&limiter);
        let join = tokio::spawn(async move {
            let _guard = panic_limiter.acquire("uid", 1).unwrap();
            panic!("injected panic while holding a transfer slot");
        });
        assert!(join.await.is_err());
        assert!(
            limiter.acquire("uid", 1).is_ok(),
            "unwinding drops the transfer guard and returns the per-user slot"
        );
    }

    #[tokio::test]
    async fn calibration_and_reconciliation_account_for_objects_thumbnails_and_orphans() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("objects");
        std::fs::create_dir(&root).unwrap();
        let store = Store::open(&temp.path().join("usage.db")).unwrap();
        store
            .call(|db| {
                db.execute_batch(
                    "INSERT INTO files(id,channel,name,directory,size,ready,created)
                     VALUES('channel-ready','lobby','a','/',10,1,0),
                           ('channel-pending-delete','lobby','b','/',7,-1,0);
                     INSERT INTO attachments(id,channel,name,owner,size,ready,published,created,kind,mime,width,height,legacy)
                     VALUES('attachment-ready','lobby','c','uid',20,1,1,0,'file','application/octet-stream',NULL,NULL,0);
                     INSERT INTO attachment_thumbnails(attachment_id,mime,width,height,bytes,created_at)
                     VALUES('attachment-ready','image/jpeg',1,1,X'010203',0);",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        std::fs::write(root.join("channel-ready"), vec![0u8; 10]).unwrap();
        std::fs::write(root.join("channel-pending-delete"), vec![0u8; 7]).unwrap();
        std::fs::write(root.join("attachment-ready"), vec![0u8; 20]).unwrap();
        // An unindexed object (e.g. a failed-delete remnant or manual file) is
        // counted physically and exposed as unreferenced bytes.
        std::fs::write(root.join("orphan"), vec![0u8; 5]).unwrap();

        let quota = Quota::with_probe(root, Arc::new(|_| Ok(1_000_000)));
        let usage = quota.calibrate(&store).await.unwrap();
        assert_eq!(usage.channel_files_bytes, 17);
        assert_eq!(usage.attachments_bytes, 20);
        assert_eq!(usage.thumbnails_bytes, 3);
        assert_eq!(usage.unreferenced_bytes, 5);
        assert_eq!(usage.used_bytes, 45);
        assert_eq!(usage.reserved_bytes, 0);

        // Reconciliation follows persistent metadata while preserving the
        // startup unreferenced baseline and ignoring live deletions performed
        // outside SQLite.
        store
            .call(|db| {
                db.execute("DELETE FROM attachments WHERE id='attachment-ready'", [])?;
                db.execute(
                    "DELETE FROM attachment_thumbnails WHERE attachment_id='attachment-ready'",
                    [],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        quota.reconcile(&store).await.unwrap();
        let usage = quota.usage();
        assert_eq!(usage.channel_files_bytes, 17);
        assert_eq!(usage.attachments_bytes, 0);
        assert_eq!(usage.thumbnails_bytes, 0);
        assert_eq!(usage.unreferenced_bytes, 5);
        assert_eq!(usage.used_bytes, 22);
    }

    #[test]
    fn error_category_never_returns_raw_error_text() {
        let permission = anyhow::Error::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "secret path /tmp/private 203.0.113.9",
        ));
        assert_eq!(error_category(&permission), "permission");
        let io = anyhow::Error::from(std::io::Error::other(
            "203.0.113.9:51234 secret-filename.txt",
        ));
        assert_eq!(error_category(&io), "io");
        let other = anyhow::anyhow!("token and nickname must not be logged");
        assert_eq!(error_category(&other), "other");
    }
}
