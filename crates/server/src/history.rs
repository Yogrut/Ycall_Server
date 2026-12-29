//! Durable chat history, retention settings and attachment cleanup state.
//!
//! Messages are plain-text server-side records. Attachment objects live in the
//! database's `.files` directory; small thumbnails live in SQLite. Deletion is a
//! two-phase, crash-recoverable state machine driven by `attachments.ready`:
//! `ready=1` is usable, `ready=-1` means the message is already gone and the
//! object/thumbnail/row must be removed by recovery or the cleanup task.
use crate::{
    files::attachment_entry,
    protocol::{AttachmentKind, ChatSettings, HistoryMessage, TextRetention, TextScope},
    store::{admin, audit, is_storage_full, AdminActor, Rejected, StorageFull, Store},
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const HISTORY_PAGE_DEFAULT: usize = 50;
pub(crate) const HISTORY_PAGE_MAX: usize = 100;
/// Serialized `messages` array budget. The control WebSocket frame limit is
/// 70,000 bytes and the envelope/cursor are small, so 48 KiB leaves headroom.
pub(crate) const HISTORY_PAGE_BYTES: usize = 48 * 1024;
pub(crate) const CLEANUP_BATCH: usize = 100;
pub(crate) const UNPUBLISHED_ATTACHMENT_GRACE_MS: i64 = 24 * 60 * 60 * 1000;

const MIN_ATTACHMENT_MAX_BYTES: u64 = 1024;
const MAX_ATTACHMENT_MAX_BYTES: u64 = 1 << 30;
const MAX_RETENTION_DAYS: u32 = 3650;
const MAX_RECENT_MESSAGES: u32 = 1_000_000;
const ATTACHMENT_MAX_ENV: &str = "YCALL_CHAT_ATTACHMENT_MAX_BYTES";
const TEXT_MODE_ENV: &str = "YCALL_CHAT_TEXT_RETENTION_MODE";
const TEXT_DAYS_ENV: &str = "YCALL_CHAT_TEXT_RETENTION_DAYS";
const TEXT_RECENT_ENV: &str = "YCALL_CHAT_TEXT_RETENTION_RECENT";
const ATTACHMENT_DAYS_ENV: &str = "YCALL_CHAT_ATTACHMENT_RETENTION_DAYS";

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

pub(crate) fn validate_chat_settings(settings: &ChatSettings) -> Result<()> {
    if !(MIN_ATTACHMENT_MAX_BYTES..=MAX_ATTACHMENT_MAX_BYTES)
        .contains(&settings.attachment_max_bytes)
    {
        bail!(Rejected("聊天附件上限需在 1024–1073741824 字节之间"));
    }
    if settings.attachment_retention_days > MAX_RETENTION_DAYS {
        bail!(Rejected("附件保留天数需为 0–3650（0 表示永久保留）"));
    }
    match settings.text_retention {
        TextRetention::Keep => {}
        TextRetention::Days { days } => {
            if !(1..=MAX_RETENTION_DAYS).contains(&days) {
                bail!(Rejected("文字保留天数需在 1–3650 之间"));
            }
        }
        TextRetention::RecentPerChannel { limit } => {
            if !(1..=MAX_RECENT_MESSAGES).contains(&limit) {
                bail!(Rejected("每频道保留条数需在 1–1000000 之间"));
            }
        }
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

/// Build the initial `ChatSettings` from environment variables. The result is
/// only written while the database has no `chat_settings` row; a saved database
/// value always takes precedence afterwards.
pub(crate) fn chat_settings_from_env() -> Result<ChatSettings> {
    chat_settings_from_lookup(|key| std::env::var(key).ok())
}

pub(crate) fn chat_settings_from_lookup(
    get: impl Fn(&str) -> Option<String>,
) -> Result<ChatSettings> {
    let mut settings = ChatSettings::default();
    if let Some(value) = parse_u64_env(&get, ATTACHMENT_MAX_ENV)? {
        settings.attachment_max_bytes = value;
    }
    let mode = get(TEXT_MODE_ENV)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    settings.text_retention = match mode.as_deref() {
        None | Some("keep") => TextRetention::Keep,
        Some("days") => {
            let days = parse_u32_env(&get, TEXT_DAYS_ENV)?.context(
                "YCALL_CHAT_TEXT_RETENTION_MODE=days 时需设置 YCALL_CHAT_TEXT_RETENTION_DAYS",
            )?;
            TextRetention::Days { days }
        }
        Some("recent_per_channel") => {
            let limit = parse_u32_env(&get, TEXT_RECENT_ENV)?.context(
                "YCALL_CHAT_TEXT_RETENTION_MODE=recent_per_channel 时需设置 YCALL_CHAT_TEXT_RETENTION_RECENT",
            )?;
            TextRetention::RecentPerChannel { limit }
        }
        Some(other) => bail!(
            "YCALL_CHAT_TEXT_RETENTION_MODE 需为 keep、days 或 recent_per_channel（当前 {other:?}）"
        ),
    };
    if let Some(value) = parse_u32_env(&get, ATTACHMENT_DAYS_ENV)? {
        settings.attachment_retention_days = value;
    }
    validate_chat_settings(&settings)?;
    Ok(settings)
}

fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(db.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name=?1)"),
        [column],
        |r| r.get::<_, bool>(0),
    )?)
}

/// v16 -> v17 migration. Append-only: existing users, groups, channels, files
/// and attachments are preserved; existing attachments are marked `legacy=1`
/// and are never inserted into history or auto-cleaned.
pub(crate) fn migrate(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS messages (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            scope TEXT NOT NULL CHECK (scope IN ('channel','server')),
            channel TEXT,
            uid TEXT NOT NULL,
            nickname TEXT NOT NULL,
            text TEXT NOT NULL,
            attachment_id TEXT,
            created_at INTEGER NOT NULL,
            CHECK ((scope = 'channel' AND channel IS NOT NULL)
                OR (scope = 'server' AND channel IS NULL)),
            CHECK (length(CAST(text AS BLOB)) <= 4000),
            CHECK (attachment_id IS NULL OR scope = 'channel'),
            UNIQUE (attachment_id)
        );
        CREATE INDEX IF NOT EXISTS messages_channel_page
            ON messages(channel, created_at DESC, seq DESC) WHERE scope='channel';
        CREATE INDEX IF NOT EXISTS messages_server_page
            ON messages(created_at DESC, seq DESC) WHERE scope='server';
        CREATE INDEX IF NOT EXISTS messages_created ON messages(created_at, seq);
        CREATE TABLE IF NOT EXISTS attachment_thumbnails (
            attachment_id TEXT PRIMARY KEY,
            mime TEXT NOT NULL,
            width INTEGER NOT NULL,
            height INTEGER NOT NULL,
            bytes BLOB NOT NULL,
            created_at INTEGER NOT NULL
        );",
    )?;
    for (column, definition) in [
        ("kind", "TEXT NOT NULL DEFAULT 'file'"),
        ("mime", "TEXT NOT NULL DEFAULT 'application/octet-stream'"),
        ("width", "INTEGER"),
        ("height", "INTEGER"),
    ] {
        if !has_column(db, "attachments", column)? {
            db.execute_batch(&format!(
                "ALTER TABLE attachments ADD COLUMN {column} {definition}"
            ))?;
        }
    }
    let added_legacy = !has_column(db, "attachments", "legacy")?;
    if added_legacy {
        db.execute_batch(
            "ALTER TABLE attachments ADD COLUMN legacy INTEGER NOT NULL DEFAULT 0;
             UPDATE attachments SET legacy=1;",
        )?;
    }
    // Created after the v17 columns exist; deliberately does not reference
    // `created` so legacy downgrade test fixtures can still drop that column.
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS attachments_cleanup
            ON attachments(ready, published, legacy);",
    )?;
    let seeded: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM config WHERE key='chat_settings')",
        [],
        |r| r.get(0),
    )?;
    if !seeded {
        let settings = chat_settings_from_env()?;
        validate_chat_settings(&settings)?;
        db.execute(
            "INSERT INTO config VALUES('chat_settings',?1)",
            [serde_json::to_string(&settings)?],
        )?;
    }
    Ok(())
}

pub(crate) fn read_chat_settings(db: &Connection) -> Result<ChatSettings> {
    let value: Option<String> = db
        .query_row(
            "SELECT value FROM config WHERE key='chat_settings'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let settings = value
        .map(|value| serde_json::from_str::<ChatSettings>(&value))
        .transpose()?
        .unwrap_or_default();
    validate_chat_settings(&settings)?;
    Ok(settings)
}

fn message_error(error: anyhow::Error, message: &'static str) -> anyhow::Error {
    if is_storage_full(&error) {
        anyhow::Error::new(StorageFull(message))
    } else {
        error
    }
}

/// Startup consistency repair (called by `Files::open` after incomplete and
/// pending attachments were handled). Messages must reference a usable,
/// published attachment; thumbnails must belong to a usable attachment.
pub(crate) async fn repair_history_references(store: &Store) -> Result<()> {
    store
        .call(|db| {
            let tx = db.transaction()?;
            tx.execute(
                "DELETE FROM messages WHERE attachment_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM attachments
                    WHERE id=messages.attachment_id AND ready=1 AND published=1
                 )",
                [],
            )?;
            tx.execute(
                "DELETE FROM attachment_thumbnails WHERE NOT EXISTS (
                    SELECT 1 FROM attachments
                    WHERE id=attachment_thumbnails.attachment_id AND ready=1
                 )",
                [],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
}

impl Store {
    pub async fn chat_settings(&self) -> Result<ChatSettings> {
        self.call(|db| read_chat_settings(db)).await
    }

    pub async fn save_chat_settings(
        &self,
        actor: AdminActor,
        settings: ChatSettings,
    ) -> Result<()> {
        validate_chat_settings(&settings)?;
        self.call(move |db| {
            let tx = db.transaction()?;
            admin(&tx, &actor)?;
            tx.execute(
                "INSERT INTO config VALUES('chat_settings',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [serde_json::to_string(&settings)?],
            )?;
            audit(&tx, actor.audit_name(), "chat_settings", "server")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn append_text_message(
        &self,
        scope: TextScope,
        channel: Option<String>,
        uid: String,
        nickname: String,
        text: String,
    ) -> Result<HistoryMessage> {
        self.call(move |db| {
            let tx = db.transaction()?;
            let message =
                insert_message(&tx, scope, channel.as_deref(), &uid, &nickname, &text, None)?;
            tx.commit()?;
            Ok(message)
        })
        .await
        .map_err(|error| message_error(error, "服务器存储空间不足，消息未保存"))
    }

    /// Atomically mark an attachment published and insert its single channel
    /// message. Returns `None` for already-published, foreign, missing or legacy
    /// attachments.
    pub async fn append_attachment_message(
        &self,
        channel: String,
        owner: String,
        nickname: String,
        id: String,
        text: String,
    ) -> Result<Option<HistoryMessage>> {
        self.call(move |db| {
            let tx = db.transaction()?;
            let changed = tx.execute(
                "UPDATE attachments SET published=1 WHERE id=?1 AND channel=?2 AND owner=?3 AND ready=1 AND published=0 AND legacy=0",
                params![id, channel, owner],
            )?;
            if changed != 1 {
                return Ok(None);
            }
            let mut message = insert_message(
                &tx,
                TextScope::Channel,
                Some(&channel),
                &owner,
                &nickname,
                &text,
                Some(&id),
            )?;
            let file = attachment_entry(&tx, &id, true)?
                .context("附件元数据缺失，发布已回滚")?;
            message.attachment = Some(file);
            tx.commit()?;
            Ok(Some(message))
        })
        .await
        .map_err(|error| message_error(error, "服务器存储空间不足，附件消息未保存"))
    }

    pub async fn pending_attachment_ids(&self, limit: usize) -> Result<Vec<String>> {
        self.call(move |db| {
            Ok(db
                .prepare("SELECT id FROM attachments WHERE ready=-1 ORDER BY id LIMIT ?1")?
                .query_map([limit.min(1000) as i64], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
    }

    pub async fn history_messages(
        &self,
        scope: TextScope,
        channel: Option<String>,
        before: Option<(i64, i64)>,
        fetch: usize,
    ) -> Result<Vec<HistoryMessage>> {
        self.call(move |db| {
            let (scope_sql, channel) = match scope {
                TextScope::Channel => (
                    "channel",
                    Some(channel.context(Rejected("缺少历史查询频道"))?),
                ),
                TextScope::Server => ("server", None),
            };
            let fetch = fetch.clamp(1, HISTORY_PAGE_MAX + 1) as i64;
            let mut rows = Vec::new();
            if let Some((created_at, seq)) = before {
                let mut statement = db.prepare(
                    "SELECT seq,uid,nickname,text,attachment_id,created_at FROM messages
                     WHERE scope=?1 AND (?2 IS NULL OR channel=?2)
                       AND (created_at < ?3 OR (created_at = ?3 AND seq < ?4))
                     ORDER BY created_at DESC, seq DESC LIMIT ?5",
                )?;
                for row in statement.query_map(
                    params![scope_sql, channel, created_at, seq, fetch],
                    message_row,
                )? {
                    rows.push(row?);
                }
            } else {
                let mut statement = db.prepare(
                    "SELECT seq,uid,nickname,text,attachment_id,created_at FROM messages
                     WHERE scope=?1 AND (?2 IS NULL OR channel=?2)
                     ORDER BY created_at DESC, seq DESC LIMIT ?3",
                )?;
                for row in statement.query_map(params![scope_sql, channel, fetch], message_row)? {
                    rows.push(row?);
                }
            }
            let mut messages = Vec::with_capacity(rows.len());
            for (seq, uid, nickname, text, attachment_id, created_at) in rows {
                let attachment = match attachment_id {
                    Some(id) => attachment_entry(db, &id, true)?,
                    None => None,
                };
                messages.push(HistoryMessage {
                    seq,
                    uid,
                    nickname,
                    text,
                    created_at,
                    attachment,
                });
            }
            Ok(messages)
        })
        .await
    }

    /// Mark one batch of expired/orphan rows. Messages disappear in the same
    /// transaction that marks their attachment `ready=-1`; object deletion is
    /// done by the caller afterwards and is resumed from `ready=-1` on failure.
    pub(crate) async fn cleanup_history_batch(
        &self,
        now_ms: i64,
        settings: &ChatSettings,
        limit: usize,
    ) -> Result<CleanupBatch> {
        let settings = settings.clone();
        self.call(move |db| {
            let tx = db.transaction()?;
            let limit = limit.max(1);
            let mut remaining = limit;
            let mut pending = Vec::new();
            let mut work = 0usize;

            if remaining > 0 {
                match settings.text_retention {
                    TextRetention::Keep => {}
                    TextRetention::Days { days } => {
                        let cutoff = now_ms - i64::from(days) * 86_400_000;
                        let deleted = tx.execute(
                            "DELETE FROM messages WHERE seq IN (
                                SELECT seq FROM messages
                                WHERE attachment_id IS NULL AND created_at < ?1
                                ORDER BY created_at ASC, seq ASC LIMIT ?2
                             )",
                            params![cutoff, remaining as i64],
                        )?;
                        remaining -= deleted.min(remaining);
                        work += deleted;
                    }
                    TextRetention::RecentPerChannel { limit: keep } => {
                        let mut channels = tx
                            .prepare(
                                "SELECT DISTINCT channel FROM messages
                                 WHERE scope='channel' AND attachment_id IS NULL AND channel IS NOT NULL",
                            )?
                            .query_map([], |r| r.get::<_, String>(0))?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        channels.sort();
                        for channel in channels {
                            if remaining == 0 {
                                break;
                            }
                            let deleted = purge_oldest_text(
                                &tx,
                                "channel",
                                Some(&channel),
                                keep,
                                remaining,
                            )?;
                            remaining -= deleted;
                            work += deleted;
                        }
                        if remaining > 0 {
                            let deleted =
                                purge_oldest_text(&tx, "server", None, keep, remaining)?;
                            remaining -= deleted;
                            work += deleted;
                        }
                    }
                }
            }

            if remaining > 0 && settings.attachment_retention_days > 0 {
                let cutoff =
                    now_ms - i64::from(settings.attachment_retention_days) * 86_400_000;
                let rows = tx
                    .prepare(
                        "SELECT seq,attachment_id FROM messages
                         WHERE attachment_id IS NOT NULL AND created_at < ?1
                         ORDER BY created_at ASC, seq ASC LIMIT ?2",
                    )?
                    .query_map(params![cutoff, remaining as i64], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for (seq, id) in rows {
                    tx.execute("UPDATE attachments SET ready=-1 WHERE id=?1", [&id])?;
                    tx.execute("DELETE FROM messages WHERE seq=?1", [seq])?;
                    pending.push(id);
                    remaining -= 1;
                    work += 1;
                }
            }

            if remaining > 0 {
                // Uploads that were never published have no message. Only v17
                // rows are eligible; pre-v17 attachments stay legacy forever.
                let now_secs = now_ms.div_euclid(1000);
                let cutoff_secs = now_secs - UNPUBLISHED_ATTACHMENT_GRACE_MS / 1000;
                let ids = tx
                    .prepare(
                        "SELECT id FROM attachments
                         WHERE legacy=0 AND ready=1 AND published=0 AND created IS NOT NULL AND created < ?1
                           AND NOT EXISTS (SELECT 1 FROM messages WHERE attachment_id=attachments.id)
                         ORDER BY created ASC, id ASC LIMIT ?2",
                    )?
                    .query_map(params![cutoff_secs, remaining as i64], |r| {
                        r.get::<_, String>(0)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for id in ids {
                    tx.execute("UPDATE attachments SET ready=-1 WHERE id=?1", [&id])?;
                    pending.push(id);
                    work += 1;
                }
            }
            tx.commit()?;
            Ok(CleanupBatch {
                pending,
                // Conservative: an exact-limit batch may have more work; the
                // next batch will observe none and stop.
                more: work >= limit,
            })
        })
        .await
    }
}

pub(crate) struct CleanupBatch {
    pub(crate) pending: Vec<String>,
    pub(crate) more: bool,
}

fn message_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(i64, String, String, String, Option<String>, i64)> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn insert_message(
    db: &Connection,
    scope: TextScope,
    channel: Option<&str>,
    uid: &str,
    nickname: &str,
    text: &str,
    attachment_id: Option<&str>,
) -> Result<HistoryMessage> {
    if text.len() > 4000 {
        bail!(Rejected("消息长度不能超过 4000 字节"));
    }
    let (scope_sql, channel) = match scope {
        TextScope::Channel => ("channel", Some(channel.context(Rejected("缺少消息频道"))?)),
        TextScope::Server => ("server", None),
    };
    if scope_sql == "server" && attachment_id.is_some() {
        bail!("服务器消息不能带附件");
    }
    let now = unix_ms();
    let last: Option<i64> =
        db.query_row("SELECT MAX(created_at) FROM messages", [], |r| r.get(0))?;
    // Keep a persisted high-water mark in addition to MAX(created_at): when
    // cleanup removes the newest rows, a wall-clock rollback must still not
    // make a new message sort before an older page's cursor.
    let high_water: Option<i64> = db
        .query_row(
            "SELECT value FROM config WHERE key='chat_last_created_at'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|value| value.parse::<i64>().ok());
    let created_at = now
        .max(last.unwrap_or(i64::MIN))
        .max(high_water.unwrap_or(i64::MIN));
    db.execute(
        "INSERT INTO config VALUES('chat_last_created_at',?1)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        [created_at.to_string()],
    )?;
    db.execute(
        "INSERT INTO messages(scope,channel,uid,nickname,text,attachment_id,created_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            scope_sql,
            channel,
            uid,
            nickname,
            text,
            attachment_id,
            created_at
        ],
    )?;
    Ok(HistoryMessage {
        seq: db.last_insert_rowid(),
        uid: uid.to_owned(),
        nickname: nickname.to_owned(),
        text: text.to_owned(),
        created_at,
        attachment: None,
    })
}

/// Delete oldest text-only messages beyond the newest `keep` in one stream.
fn purge_oldest_text(
    db: &Connection,
    scope: &str,
    channel: Option<&str>,
    keep: u32,
    remaining: usize,
) -> Result<usize> {
    let (count, _) = if let Some(channel) = channel {
        let count: i64 = db.query_row(
            "SELECT COUNT(*) FROM messages
             WHERE scope=?1 AND channel=?2 AND attachment_id IS NULL",
            params![scope, channel],
            |r| r.get(0),
        )?;
        (count, ())
    } else {
        let count: i64 = db.query_row(
            "SELECT COUNT(*) FROM messages WHERE scope=?1 AND attachment_id IS NULL",
            [scope],
            |r| r.get(0),
        )?;
        (count, ())
    };
    let excess = count.saturating_sub(i64::from(keep));
    if excess <= 0 {
        return Ok(0);
    }
    let delete = usize::try_from(excess).unwrap_or(usize::MAX).min(remaining);
    let deleted = if let Some(channel) = channel {
        db.execute(
            "DELETE FROM messages WHERE seq IN (
                SELECT seq FROM messages
                WHERE scope=?1 AND channel=?2 AND attachment_id IS NULL
                ORDER BY created_at ASC, seq ASC LIMIT ?3
             )",
            params![scope, channel, delete as i64],
        )?
    } else {
        db.execute(
            "DELETE FROM messages WHERE seq IN (
                SELECT seq FROM messages
                WHERE scope=?1 AND attachment_id IS NULL
                ORDER BY created_at ASC, seq ASC LIMIT ?2
             )",
            params![scope, delete as i64],
        )?
    };
    Ok(deleted)
}

fn scope_name(scope: TextScope) -> &'static str {
    match scope {
        TextScope::Channel => "channel",
        TextScope::Server => "server",
    }
}

#[derive(Serialize, Deserialize)]
struct CursorPayload {
    v: u8,
    scope: String,
    #[serde(default)]
    channel: Option<String>,
    created_at: i64,
    seq: i64,
}

pub(crate) fn encode_history_cursor(
    scope: TextScope,
    channel: Option<&str>,
    created_at: i64,
    seq: i64,
) -> String {
    let payload = CursorPayload {
        v: 1,
        scope: scope_name(scope).to_owned(),
        channel: channel.map(str::to_owned),
        created_at,
        seq,
    };
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap_or_default())
}

pub(crate) fn decode_history_cursor(
    raw: &str,
    scope: TextScope,
    channel: Option<&str>,
) -> Result<(i64, i64)> {
    let decoded = URL_SAFE_NO_PAD
        .decode(raw)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<CursorPayload>(&bytes).ok())
        .filter(|payload| {
            payload.v == 1
                && payload.scope == scope_name(scope)
                && payload.channel == channel.map(str::to_owned)
        })
        .context(Rejected("历史游标无效"))?;
    Ok((decoded.created_at, decoded.seq))
}

/// Exposed for the file layer and tests: maps a DB attachment string.
pub(crate) fn attachment_kind_from_sql(value: &str) -> AttachmentKind {
    match value {
        "image" => AttachmentKind::Image,
        "video" => AttachmentKind::Video,
        _ => AttachmentKind::File,
    }
}

/// Exposed for cleanup tests and the server task.
pub(crate) fn now_ms_for_cleanup() -> i64 {
    unix_ms()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn chat_settings_defaults_and_environment_initial_values() {
        assert_eq!(
            ChatSettings::default().attachment_max_bytes,
            25 * 1024 * 1024
        );
        assert_eq!(ChatSettings::default().attachment_retention_days, 30);
        assert_eq!(
            chat_settings_from_lookup(env(&[])).unwrap(),
            ChatSettings::default()
        );
        let custom = chat_settings_from_lookup(env(&[
            (ATTACHMENT_MAX_ENV, "1048576"),
            (TEXT_MODE_ENV, "days"),
            (TEXT_DAYS_ENV, "7"),
            (ATTACHMENT_DAYS_ENV, "0"),
        ]))
        .unwrap();
        assert_eq!(custom.attachment_max_bytes, 1_048_576);
        assert_eq!(custom.text_retention, TextRetention::Days { days: 7 });
        assert_eq!(custom.attachment_retention_days, 0);
        let recent = chat_settings_from_lookup(env(&[
            (TEXT_MODE_ENV, "recent_per_channel"),
            (TEXT_RECENT_ENV, "250"),
        ]))
        .unwrap();
        assert_eq!(
            recent.text_retention,
            TextRetention::RecentPerChannel { limit: 250 }
        );
    }

    #[test]
    fn chat_settings_environment_is_validated() {
        for pairs in [
            vec![(ATTACHMENT_MAX_ENV, "1")],
            vec![(ATTACHMENT_MAX_ENV, "not-a-number")],
            vec![(TEXT_MODE_ENV, "days")],
            vec![(TEXT_MODE_ENV, "days"), (TEXT_DAYS_ENV, "0")],
            vec![(TEXT_MODE_ENV, "recent_per_channel")],
            vec![
                (TEXT_MODE_ENV, "recent_per_channel"),
                (TEXT_RECENT_ENV, "0"),
            ],
            vec![(TEXT_MODE_ENV, "unknown")],
            vec![(ATTACHMENT_DAYS_ENV, "3651")],
        ] {
            assert!(chat_settings_from_lookup(env(&pairs)).is_err(), "{pairs:?}");
        }
    }

    #[test]
    fn history_cursor_is_opaque_and_bound_to_its_stream() {
        let cursor = encode_history_cursor(TextScope::Channel, Some("lobby"), 1234, 99);
        assert!(!cursor.contains("lobby"));
        assert_eq!(
            decode_history_cursor(&cursor, TextScope::Channel, Some("lobby")).unwrap(),
            (1234, 99)
        );
        assert!(decode_history_cursor(&cursor, TextScope::Channel, Some("other")).is_err());
        assert!(decode_history_cursor(&cursor, TextScope::Server, None).is_err());
        assert!(decode_history_cursor("not-a-cursor", TextScope::Channel, Some("lobby")).is_err());
    }
}

#[cfg(test)]
mod durability_tests;
