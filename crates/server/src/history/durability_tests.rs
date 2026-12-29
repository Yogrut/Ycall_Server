//! Disk-full and durability unit tests for chat persistence.
//!
//! SQLite `SQLITE_FULL` is simulated on the store's own connection by capping
//! the connection-local `PRAGMA max_page_count` at the current `page_count`:
//! writes that need new pages then fail with `SQLITE_FULL` just like a full
//! disk, without touching real disk space. Raising the cap again lets later
//! writes proceed on the same connection.
//!
//! Run with:
//! `cargo test -p ycall-server --lib history::durability_tests --offline`

use crate::{
    files::{AnalyzedAttachment, Error as FilesError, FileKind, FileLocation, ThumbnailBlob},
    protocol::{AttachmentKind, ChatSettings, TextRetention, TextScope},
    store::{is_storage_full, StorageFull, Store},
};
use axum::{
    body::to_bytes,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use rusqlite::{params, OptionalExtension};
use std::{io, path::PathBuf};
use tempfile::TempDir;

const CHANNEL: &str = "lobby";
const UID: &str = "durability-uid";
const NICK: &str = "耐久测试用户";
const MESSAGE_FULL: &str = "服务器存储空间不足，消息未保存";
const ATTACHMENT_MESSAGE_FULL: &str = "服务器存储空间不足，附件消息未保存";
const FILE_FULL: &str = "服务器存储空间不足，文件未保存";
/// A single blob much larger than the free space of a freshly opened database
/// (and larger than any freelist it can have), so inserting it deterministically
/// needs new pages and hits the connection's page cap.
const INJECTED_BLOB_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Fixtures and helpers
// ---------------------------------------------------------------------------

struct Fixture {
    store: Store,
    // Kept last so the database connection is dropped before the directory.
    _dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("创建临时目录");
        let path = dir.path().join("history.sqlite3");
        let store = Store::open(&path).expect("打开临时数据库");
        std::fs::create_dir_all(store.file_root()).expect("创建附件对象目录");
        Self { store, _dir: dir }
    }

    fn object_path(&self, id: &str) -> PathBuf {
        self.store.file_root().join(id)
    }
}

/// Cap the connection at its current page count. Any statement that has to
/// allocate a page now fails with `SQLITE_FULL`; no real disk needs to be full.
async fn cap_database_to_current_pages(store: &Store) -> i64 {
    let pages: i64 = store
        .call(|db| Ok(db.pragma_query_value(None, "page_count", |row| row.get(0))?))
        .await
        .expect("读取 page_count");
    store
        .call(move |db| {
            db.pragma_update(None, "max_page_count", pages)?;
            Ok(())
        })
        .await
        .expect("设置 max_page_count");
    pages
}

/// Raise the page cap again so the same connection can continue writing.
async fn lift_page_cap(store: &Store) {
    store
        .call(|db| {
            db.pragma_update(None, "max_page_count", 200_000i64)?;
            Ok(())
        })
        .await
        .expect("恢复 max_page_count");
}

async fn high_water(store: &Store) -> Option<String> {
    store
        .call(|db| {
            Ok(db
                .query_row(
                    "SELECT value FROM config WHERE key='chat_last_created_at'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .optional()?)
        })
        .await
        .expect("读取 high-water")
}

async fn message_count(store: &Store) -> i64 {
    store
        .call(|db| {
            Ok(db.query_row("SELECT COUNT(*) FROM messages", [], |row| {
                row.get::<_, i64>(0)
            })?)
        })
        .await
        .expect("统计消息数")
}

async fn count_messages_with_text(store: &Store, text: &str) -> i64 {
    let text = text.to_owned();
    store
        .call(move |db| {
            Ok(db.query_row(
                "SELECT COUNT(*) FROM messages WHERE text=?1",
                params![text],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await
        .expect("统计指定文本消息")
}

async fn count_messages_like(store: &Store, pattern: &str) -> i64 {
    let pattern = pattern.to_owned();
    store
        .call(move |db| {
            Ok(db.query_row(
                "SELECT COUNT(*) FROM messages WHERE text LIKE ?1",
                params![pattern],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await
        .expect("按模式统计消息")
}

async fn count_messages_with_attachment(store: &Store, id: &str) -> i64 {
    let id = id.to_owned();
    store
        .call(move |db| {
            Ok(db.query_row(
                "SELECT COUNT(*) FROM messages WHERE attachment_id=?1",
                params![id],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await
        .expect("统计附件消息")
}

async fn probe_count(store: &Store) -> i64 {
    store
        .call(|db| {
            Ok(
                db.query_row("SELECT COUNT(*) FROM cleanup_failure_probe", [], |row| {
                    row.get::<_, i64>(0)
                })?,
            )
        })
        .await
        .expect("统计清理失败注入行")
}

#[derive(Debug)]
struct AttachmentRow {
    ready: i64,
    published: i64,
    legacy: i64,
    kind: String,
    mime: String,
    width: Option<u32>,
    height: Option<u32>,
    created: Option<i64>,
    size: u64,
}

async fn attachment_row(store: &Store, id: &str) -> AttachmentRow {
    let id = id.to_owned();
    store
        .call(move |db| {
            Ok(db.query_row(
                "SELECT ready,published,legacy,kind,mime,width,height,created,size
                 FROM attachments WHERE id=?1",
                params![id],
                |row| {
                    Ok(AttachmentRow {
                        ready: row.get(0)?,
                        published: row.get(1)?,
                        legacy: row.get(2)?,
                        kind: row.get(3)?,
                        mime: row.get(4)?,
                        width: row.get(5)?,
                        height: row.get(6)?,
                        created: row.get(7)?,
                        size: row.get(8)?,
                    })
                },
            )?)
        })
        .await
        .expect("读取附件行")
}

async fn thumbnail_row(store: &Store, id: &str) -> Option<(String, u32, u32, Vec<u8>)> {
    let id = id.to_owned();
    store
        .call(move |db| {
            Ok(db
                .query_row(
                    "SELECT mime,width,height,bytes FROM attachment_thumbnails WHERE attachment_id=?1",
                    params![id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?)
        })
        .await
        .expect("读取缩略图")
}

async fn json_message(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("读取响应体");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("响应体应为 JSON");
    value
        .get("message")
        .and_then(|message| message.as_str())
        .unwrap_or_default()
        .to_owned()
}

/// A 4000-byte channel text message whose prefix makes every attempt unique.
fn filler_text(attempt: usize) -> String {
    let mut text = format!("disk-full-fill-{attempt:05}-");
    text.push_str(&"x".repeat(4000 - text.len()));
    assert_eq!(text.len(), 4000);
    text
}

/// A 4000-byte text message with a known, unique prefix.
fn labeled_text(prefix: &str) -> String {
    let mut text = prefix.to_owned();
    assert!(text.len() < 4000);
    text.push_str(&"x".repeat(4000 - text.len()));
    assert_eq!(text.len(), 4000);
    text
}

/// Deterministic "noisy" bytes: no compression, so a large thumbnail really
/// needs many SQLite overflow pages.
fn noisy_bytes(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut bytes = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        bytes.push((state >> 33) as u8);
    }
    bytes
}

/// Synthetic analyzed image; only `thumbnail.bytes` size matters for the
/// allocation failure, the thumbnail must still be valid metadata for the UI.
fn image_spec(thumbnail_bytes: usize) -> AnalyzedAttachment {
    AnalyzedAttachment {
        kind: AttachmentKind::Image,
        mime: "image/png",
        width: Some(640),
        height: Some(480),
        thumbnail: Some(ThumbnailBlob {
            mime: "image/png",
            width: 512,
            height: 512,
            bytes: noisy_bytes(thumbnail_bytes),
        }),
    }
}

/// Reserve, complete and publish-free (`ready=1`, `published=0`) an attachment
/// row plus its fake object file in `<db>.files/<id>`.
async fn create_ready_attachment(
    fixture: &Fixture,
    id: &str,
    owner: &str,
    channel: &str,
) -> PathBuf {
    let store = &fixture.store;
    let reserved = store
        .reserve_file(
            channel.to_owned(),
            id.to_owned(),
            FileLocation {
                name: "photo.png".to_owned(),
                directory: "/".to_owned(),
            },
            FileKind::Attachment,
            owner.to_owned(),
        )
        .await
        .expect("预留附件行");
    assert!(reserved, "新附件 ID 应预留成功");
    let entry = store
        .complete_attachment(id.to_owned(), 4096, image_spec(1024))
        .await
        .expect("完成附件上传");
    assert_eq!(entry.id, id);
    let path = fixture.object_path(id);
    std::fs::write(&path, b"fake attachment object").expect("写入假对象文件");
    assert!(path.is_file());
    path
}

struct FilledToFull {
    error: anyhow::Error,
    failed_text: String,
    high_water_before: Option<String>,
    message_count_before: i64,
}

/// Chat write paths map raw SQLite/OS storage-full errors to `StorageFull`
/// with a user-facing Chinese message; assert that mapping and its wording.
fn assert_chat_storage_full(error: &anyhow::Error, expected: &'static str) {
    let full = error.downcast_ref::<StorageFull>().unwrap_or_else(|| {
        panic!("应映射为 StorageFull，实际错误：{error:#}");
    });
    assert_eq!(full.0, expected);
    assert_eq!(error.to_string(), expected);
}

/// Commit 4000-byte channel messages until the page cap forces `SQLITE_FULL`.
/// The failing append must report the user-facing text error and leave neither
/// a message nor a high-water change behind.
async fn fill_text_history_until_full(store: &Store) -> FilledToFull {
    cap_database_to_current_pages(store).await;
    let mut attempt = 0usize;
    loop {
        let text = filler_text(attempt);
        let high_water_before = high_water(store).await;
        let message_count_before = message_count(store).await;
        match store
            .append_text_message(
                TextScope::Channel,
                Some(CHANNEL.to_owned()),
                UID.to_owned(),
                NICK.to_owned(),
                text.clone(),
            )
            .await
        {
            Ok(_) => {
                attempt += 1;
                assert!(
                    attempt < 10_000,
                    "插入 10000 条 4000 字节消息后仍未触发 SQLITE_FULL"
                );
            }
            Err(error) => {
                assert_chat_storage_full(&error, MESSAGE_FULL);
                let high_water_after = high_water(store).await;
                assert_eq!(
                    high_water_after, high_water_before,
                    "SQLITE_FULL 后 high-water 必须随事务回滚"
                );
                let count_after = message_count(store).await;
                assert_eq!(
                    count_after, message_count_before,
                    "SQLITE_FULL 后不得留下消息"
                );
                assert_eq!(
                    count_messages_with_text(store, &text).await,
                    0,
                    "失败的消息不得写入"
                );
                return FilledToFull {
                    error,
                    failed_text: text,
                    high_water_before,
                    message_count_before,
                };
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn text_message_disk_full_reports_clear_error_rolls_back_and_recovers() {
    let fixture = Fixture::new();
    let store = &fixture.store;

    let FilledToFull {
        error,
        failed_text,
        high_water_before,
        message_count_before,
    } = fill_text_history_until_full(store).await;

    assert_eq!(error.to_string(), MESSAGE_FULL);
    // The failing transaction rolled back completely: no message, no cursor
    // high-water change, so a later message cannot sort before older rows.
    let hw_after = high_water(store).await;
    assert_eq!(hw_after, high_water_before);
    let count_after = message_count(store).await;
    assert_eq!(count_after, message_count_before);
    assert_eq!(count_messages_with_text(store, &failed_text).await, 0);

    // The chat-layer StorageFull error keeps its own message when it crosses
    // the file error boundary: 507 + the chat message, not the file message.
    let response = FilesError::from(error).into_response();
    assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(json_message(response).await, MESSAGE_FULL);

    lift_page_cap(store).await;
    let recovered = store
        .append_text_message(
            TextScope::Channel,
            Some(CHANNEL.to_owned()),
            UID.to_owned(),
            NICK.to_owned(),
            "恢复后发送的消息".to_owned(),
        )
        .await
        .expect("恢复页数上限后应能继续发送");
    if let Some(previous) = high_water_before
        .as_deref()
        .and_then(|value| value.parse::<i64>().ok())
    {
        assert!(
            recovered.created_at >= previous,
            "恢复后的消息 created_at 不得早于持久化 high-water"
        );
    }
    let hw_after_recovery = high_water(store).await;
    assert_eq!(
        hw_after_recovery,
        Some(recovered.created_at.to_string()),
        "恢复发送后 high-water 应推进到新消息时间"
    );

    let next = store
        .append_text_message(
            TextScope::Channel,
            Some(CHANNEL.to_owned()),
            UID.to_owned(),
            NICK.to_owned(),
            "恢复后发送的第二条消息".to_owned(),
        )
        .await
        .expect("恢复后应能连续发送");
    assert!(next.seq > recovered.seq);
    assert!(next.created_at >= recovered.created_at);

    let history = store
        .history_messages(TextScope::Channel, Some(CHANNEL.to_owned()), None, 200)
        .await
        .expect("读取历史");
    assert!(history
        .iter()
        .any(|message| message.seq == recovered.seq && message.text == "恢复后发送的消息"));
    assert!(history.iter().any(|message| message.seq == next.seq));
    assert!(!history.iter().any(|message| message.text == failed_text));
    assert_eq!(
        count_messages_with_text(store, &failed_text).await,
        0,
        "恢复后失败消息仍不得出现在库中"
    );
}

#[tokio::test]
async fn attachment_message_disk_full_keeps_attachment_unpublished_and_retry_succeeds() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let id = uuid::Uuid::new_v4().to_string();
    let object_path = create_ready_attachment(&fixture, &id, UID, CHANNEL).await;

    // Fill the database with plain text messages only; the attachment must stay
    // ready=1, published=0, legacy=0 and untouched.
    let FilledToFull {
        high_water_before,
        message_count_before,
        ..
    } = fill_text_history_until_full(store).await;
    let before = attachment_row(store, &id).await;
    assert_eq!(
        (before.ready, before.published, before.legacy),
        (1, 0, 0),
        "填充文本消息不得触碰附件状态"
    );
    assert!(object_path.is_file());

    let caption = labeled_text("disk-full-attachment-caption-");
    let error = store
        .append_attachment_message(
            CHANNEL.to_owned(),
            UID.to_owned(),
            NICK.to_owned(),
            id.clone(),
            caption.clone(),
        )
        .await
        .expect_err("满库时发布附件消息应失败");
    assert_chat_storage_full(&error, ATTACHMENT_MESSAGE_FULL);

    // Rollback: attachment is still publishable, no message was inserted, the
    // high-water mark did not move, and the object/thumbnail are intact.
    let after = attachment_row(store, &id).await;
    assert_eq!(
        (after.ready, after.published, after.legacy),
        (1, 0, 0),
        "SQLITE_FULL 后附件必须保持 ready=1、published=0，可重试发布"
    );
    let hw_after = high_water(store).await;
    assert_eq!(hw_after, high_water_before, "失败不得推进 high-water");
    let count_after = message_count(store).await;
    assert_eq!(count_after, message_count_before, "失败不得留下消息");
    assert_eq!(count_messages_with_attachment(store, &id).await, 0);
    assert_eq!(count_messages_with_text(store, &caption).await, 0);
    assert!(object_path.is_file(), "失败回滚不得删除附件对象");
    assert!(
        thumbnail_row(store, &id).await.is_some(),
        "失败回滚不得删除已完成的缩略图"
    );

    let response = FilesError::from(error).into_response();
    assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(json_message(response).await, ATTACHMENT_MESSAGE_FULL);

    // Recovery: the very same attachment can now be published exactly once.
    lift_page_cap(store).await;
    let message = store
        .append_attachment_message(
            CHANNEL.to_owned(),
            UID.to_owned(),
            NICK.to_owned(),
            id.clone(),
            caption.clone(),
        )
        .await
        .expect("恢复页数上限后发布附件消息应成功")
        .expect("附件应仍可发布（ready=1, published=0）");
    assert_eq!(message.text, caption);
    assert_eq!(
        message.attachment.as_ref().map(|entry| entry.id.as_str()),
        Some(id.as_str())
    );
    if let Some(previous) = high_water_before
        .as_deref()
        .and_then(|value| value.parse::<i64>().ok())
    {
        assert!(
            message.created_at >= previous,
            "重试消息的 created_at 不得早于 high-water"
        );
    }
    let hw_after_retry = high_water(store).await;
    assert_eq!(
        hw_after_retry,
        Some(message.created_at.to_string()),
        "重试成功后 high-water 应推进到新消息时间"
    );

    let after_retry = attachment_row(store, &id).await;
    assert_eq!(
        (after_retry.ready, after_retry.published, after_retry.legacy),
        (1, 1, 0),
        "重试成功后附件应已发布"
    );
    assert_eq!(count_messages_with_attachment(store, &id).await, 1);
    assert_eq!(count_messages_with_text(store, &caption).await, 1);
    assert!(object_path.is_file());

    // Publishing the same attachment again must not insert a second message.
    let duplicate = store
        .append_attachment_message(
            CHANNEL.to_owned(),
            UID.to_owned(),
            NICK.to_owned(),
            id.clone(),
            "重复发布不应插入第二条消息".to_owned(),
        )
        .await
        .expect("重复发布请求不应报错");
    assert!(duplicate.is_none(), "已发布的附件再次发布应返回 None");
    assert_eq!(count_messages_with_attachment(store, &id).await, 1);

    let history = store
        .history_messages(TextScope::Channel, Some(CHANNEL.to_owned()), None, 100)
        .await
        .expect("读取历史");
    let listed = history
        .iter()
        .find(|entry| entry.seq == message.seq)
        .expect("附件消息应出现在历史中");
    let attachment = listed.attachment.as_ref().expect("历史消息应带附件元数据");
    assert_eq!(attachment.id, id);
    assert_eq!(
        attachment.thumbnail.as_ref().map(|thumbnail| (
            thumbnail.mime.as_str(),
            thumbnail.width,
            thumbnail.height
        )),
        Some(("image/png", 512, 512))
    );
}

#[tokio::test]
async fn complete_attachment_disk_full_rolls_back_metadata_and_thumbnail_then_recovers() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let id = uuid::Uuid::new_v4().to_string();
    let reserved = store
        .reserve_file(
            CHANNEL.to_owned(),
            id.clone(),
            FileLocation {
                name: "photo.png".to_owned(),
                directory: "/".to_owned(),
            },
            FileKind::Attachment,
            UID.to_owned(),
        )
        .await
        .expect("预留附件行");
    assert!(reserved, "附件 ID 应唯一并预留成功");
    let object_path = fixture.object_path(&id);
    std::fs::write(&object_path, b"fake-uploaded-attachment-object").expect("写入假对象文件");
    assert!(object_path.is_file());

    let initial = attachment_row(store, &id).await;
    assert_eq!(
        (initial.ready, initial.published, initial.legacy),
        (0, 0, 0)
    );
    assert_eq!(
        (initial.kind.as_str(), initial.mime.as_str()),
        ("file", "application/octet-stream")
    );
    assert_eq!(
        (initial.width, initial.height, initial.created),
        (None, None, None)
    );

    let FilledToFull {
        high_water_before,
        message_count_before,
        ..
    } = fill_text_history_until_full(store).await;

    // Metadata update + 256 KiB noisy thumbnail insert, both inside one tx.
    let size = 300 * 1024u64;
    let spec = image_spec(256 * 1024);
    let expected_bytes = spec.thumbnail.as_ref().expect("缩略图").bytes.clone();
    let error = store
        .complete_attachment(id.clone(), size, spec)
        .await
        .expect_err("满库时完成附件（写入元数据/缩略图）应失败");
    assert!(
        is_storage_full(&error),
        "应触发 SQLITE_FULL，实际错误：{error:#}"
    );

    // The whole completion rolled back: the row is still the reserved ready=0
    // placeholder, with no metadata and no thumbnail.
    let after_failure = attachment_row(store, &id).await;
    assert_eq!(
        (
            after_failure.ready,
            after_failure.published,
            after_failure.legacy
        ),
        (0, 0, 0),
        "失败后附件必须仍为未就绪（ready=0），可由启动清理或用户重试"
    );
    assert_eq!(
        (after_failure.kind.as_str(), after_failure.mime.as_str()),
        ("file", "application/octet-stream"),
        "元数据更新必须随事务回滚"
    );
    assert_eq!(
        (
            after_failure.width,
            after_failure.height,
            after_failure.created
        ),
        (None, None, None),
        "宽高与完成时间必须随事务回滚"
    );
    assert_eq!(after_failure.size, 0, "文件大小必须随事务回滚");
    assert!(
        thumbnail_row(store, &id).await.is_none(),
        "失败后不得留下缩略图"
    );
    assert_eq!(high_water(store).await, high_water_before);
    assert_eq!(message_count(store).await, message_count_before);
    assert!(
        object_path.is_file(),
        "完成附件不触碰对象文件，失败后对象仍在"
    );

    let response = FilesError::from(error).into_response();
    assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(json_message(response).await, FILE_FULL);

    // Recovery: retry the same upload row with the same spec.
    lift_page_cap(store).await;
    let spec = image_spec(256 * 1024);
    let entry = store
        .complete_attachment(id.clone(), size, spec)
        .await
        .expect("恢复页数上限后应能完成附件");
    assert_eq!(entry.id, id);
    assert_eq!(entry.name, "photo.png");
    assert_eq!(entry.size, size);
    assert_eq!(entry.kind, Some(AttachmentKind::Image));
    assert_eq!(entry.mime.as_deref(), Some("image/png"));
    assert_eq!((entry.width, entry.height), (Some(640), Some(480)));
    assert!(entry.created.is_some());
    let thumbnail = entry.thumbnail.as_ref().expect("返回条目应包含缩略图信息");
    assert_eq!(
        (thumbnail.mime.as_str(), thumbnail.width, thumbnail.height),
        ("image/png", 512, 512)
    );

    let row = attachment_row(store, &id).await;
    assert_eq!(
        (row.ready, row.published, row.legacy),
        (1, 0, 0),
        "complete_attachment 只置 ready=1，不发布"
    );
    assert_eq!(row.size, size);
    assert_eq!(
        (row.kind.as_str(), row.mime.as_str()),
        ("image", "image/png")
    );
    assert_eq!((row.width, row.height), (Some(640), Some(480)));
    assert!(row.created.is_some());
    let (mime, width, height, bytes) = thumbnail_row(store, &id).await.expect("缩略图应已写入");
    assert_eq!((mime.as_str(), width, height), ("image/png", 512, 512));
    assert_eq!(bytes.len(), 256 * 1024);
    assert_eq!(bytes, expected_bytes);
    assert!(object_path.is_file());

    // The completed attachment is immediately usable for a history message.
    let message = store
        .append_attachment_message(
            CHANNEL.to_owned(),
            UID.to_owned(),
            NICK.to_owned(),
            id.clone(),
            "恢复后发布的图片".to_owned(),
        )
        .await
        .expect("发布附件消息")
        .expect("附件应可发布");
    let history = store
        .history_messages(TextScope::Channel, Some(CHANNEL.to_owned()), None, 100)
        .await
        .expect("读取历史");
    let listed = history
        .iter()
        .find(|entry| entry.seq == message.seq)
        .expect("附件消息应出现在历史中");
    let attachment = listed.attachment.as_ref().expect("历史消息应带附件元数据");
    assert_eq!(attachment.id, id);
    assert_eq!(
        attachment.thumbnail.as_ref().map(|thumbnail| (
            thumbnail.mime.as_str(),
            thumbnail.width,
            thumbnail.height
        )),
        Some(("image/png", 512, 512))
    );
}

#[tokio::test]
async fn cleanup_history_batch_disk_full_rolls_back_and_resumes_after_recovery() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let now = super::now_ms_for_cleanup();
    let old_ts = now - 40 * 86_400_000;
    let settings = ChatSettings {
        attachment_max_bytes: 25 * 1024 * 1024,
        text_retention: TextRetention::Days { days: 7 },
        attachment_retention_days: 30,
    };

    // Old text messages (eligible through TextRetention::Days).
    for index in 0..3 {
        store
            .append_text_message(
                TextScope::Channel,
                Some(CHANNEL.to_owned()),
                UID.to_owned(),
                NICK.to_owned(),
                format!("old-text-{index}"),
            )
            .await
            .expect("写入旧文本消息");
    }
    // Old attachment message (eligible through attachment_retention_days).
    let attachment_id = uuid::Uuid::new_v4().to_string();
    let object_path = create_ready_attachment(&fixture, &attachment_id, UID, CHANNEL).await;
    store
        .append_attachment_message(
            CHANNEL.to_owned(),
            UID.to_owned(),
            NICK.to_owned(),
            attachment_id.clone(),
            "old-attachment-caption".to_owned(),
        )
        .await
        .expect("写入旧附件消息")
        .expect("旧附件应可发布");
    // Fresh text message that must survive every cleanup attempt.
    store
        .append_text_message(
            TextScope::Channel,
            Some(CHANNEL.to_owned()),
            UID.to_owned(),
            NICK.to_owned(),
            "fresh-message-keep".to_owned(),
        )
        .await
        .expect("写入新文本消息");
    let attachment_for_update = attachment_id.clone();
    store
        .call(move |db| {
            db.execute(
                "UPDATE messages SET created_at=?1 WHERE text LIKE 'old-text-%' OR attachment_id=?2",
                params![old_ts, attachment_for_update],
            )?;
            Ok(())
        })
        .await
        .expect("回填旧消息时间");

    // Pure DELETEs do not allocate new pages, so a page cap alone cannot make a
    // cleanup fail. Inject a test-only AFTER DELETE trigger that writes a 1 MiB
    // blob into a probe table: it forces a real SQLITE_FULL inside the cleanup
    // transaction, proving rollback and later resumption through production code.
    store
        .call(move |db| {
            db.execute_batch(&format!(
                "CREATE TABLE cleanup_failure_probe(
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     payload BLOB NOT NULL
                 );
                 CREATE TRIGGER cleanup_failure_probe_after_delete AFTER DELETE ON messages
                 BEGIN
                     INSERT INTO cleanup_failure_probe(payload) VALUES(zeroblob({INJECTED_BLOB_BYTES}));
                 END;"
            ))?;
            Ok(())
        })
        .await
        .expect("安装清理失败注入触发器");

    // Fill the database to FULL with 4000-byte text messages (all fresh, so
    // they are not candidates for retention).
    let FilledToFull {
        high_water_before,
        message_count_before,
        ..
    } = fill_text_history_until_full(store).await;
    let total_before = message_count(store).await;
    assert_eq!(total_before, message_count_before);
    let old_text_before = count_messages_like(store, "old-text-%").await;
    assert_eq!(old_text_before, 3);
    assert_eq!(
        count_messages_with_attachment(store, &attachment_id).await,
        1
    );
    let attachment_before = attachment_row(store, &attachment_id).await;
    assert_eq!(
        (attachment_before.ready, attachment_before.published),
        (1, 1)
    );
    assert!(thumbnail_row(store, &attachment_id).await.is_some());
    assert_eq!(probe_count(store).await, 0);

    let error = match store.cleanup_history_batch(now, &settings, 100).await {
        Ok(_) => panic!("满库时清理事务应失败"),
        Err(error) => error,
    };
    assert!(
        is_storage_full(&error),
        "应触发 SQLITE_FULL，实际错误：{error:#}"
    );

    // The failed batch must be a complete no-op: no message removed, the
    // attachment not marked ready=-1, no probe write, high-water untouched.
    let total_after = message_count(store).await;
    assert_eq!(total_after, total_before, "失败的清理必须回滚全部删除");
    assert_eq!(
        count_messages_like(store, "old-text-%").await,
        old_text_before
    );
    assert_eq!(
        count_messages_with_attachment(store, &attachment_id).await,
        1,
        "失败的清理不得删除附件消息"
    );
    assert_eq!(
        count_messages_with_text(store, "fresh-message-keep").await,
        1,
        "新消息不应被误删"
    );
    let attachment_after_failure = attachment_row(store, &attachment_id).await;
    assert_eq!(
        (
            attachment_after_failure.ready,
            attachment_after_failure.published
        ),
        (1, 1),
        "失败的清理不得把附件标为 ready=-1"
    );
    assert!(
        thumbnail_row(store, &attachment_id).await.is_some(),
        "失败的清理不得删除缩略图"
    );
    assert_eq!(probe_count(store).await, 0, "失败的触发器写入必须回滚");
    assert_eq!(
        high_water(store).await,
        high_water_before,
        "失败的清理不得改动 high-water"
    );
    assert!(object_path.is_file(), "清理事务不触碰对象文件");

    let response = FilesError::from(error).into_response();
    assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(json_message(response).await, FILE_FULL);

    // Recovery: lift the cap and run the same batch again; it now commits.
    lift_page_cap(store).await;
    let batch = store
        .cleanup_history_batch(now, &settings, 100)
        .await
        .expect("恢复页数上限后清理应成功");
    assert_eq!(batch.pending, vec![attachment_id.clone()]);
    assert!(!batch.more);
    assert_eq!(count_messages_like(store, "old-text-%").await, 0);
    assert_eq!(
        count_messages_with_attachment(store, &attachment_id).await,
        0
    );
    assert_eq!(
        count_messages_with_text(store, "fresh-message-keep").await,
        1
    );
    assert_eq!(
        message_count(store).await,
        total_before - 4,
        "应恰好删除 3 条旧文本和 1 条旧附件消息"
    );
    let attachment_after_success = attachment_row(store, &attachment_id).await;
    assert_eq!(
        (
            attachment_after_success.ready,
            attachment_after_success.published
        ),
        (-1, 1),
        "清理只把附件标为 ready=-1，等待调用方 purge_pending_attachment"
    );
    assert!(
        thumbnail_row(store, &attachment_id).await.is_some(),
        "缩略图/对象由调用方随后清理，cleanup 事务本身不删除"
    );
    assert!(object_path.is_file());
    let pending = store
        .pending_attachment_ids(100)
        .await
        .expect("读取待清理附件");
    assert!(pending.contains(&attachment_id));
    assert_eq!(
        probe_count(store).await,
        4,
        "每次删除触发一次注入写入，证明恢复后的清理确实提交"
    );

    // A second batch after recovery has nothing left to do.
    let second = store
        .cleanup_history_batch(now, &settings, 100)
        .await
        .expect("再次清理应成功且无事可做");
    assert!(second.pending.is_empty());
    assert!(!second.more);
    assert_eq!(message_count(store).await, total_before - 4);
    assert_eq!(probe_count(store).await, 4);
}

#[tokio::test]
async fn files_error_maps_sqlite_disk_full_to_507() {
    let fixture = Fixture::new();
    let store = &fixture.store;

    // No text-fill loop here: a single 1 MiB write needs new pages under the
    // page cap and yields a raw SQLite DiskFull error from `Store::call`.
    cap_database_to_current_pages(store).await;
    let sql = format!(
        "INSERT INTO config VALUES('durability_disk_full_probe', zeroblob({INJECTED_BLOB_BYTES}))"
    );
    let error = store
        .call(move |db| {
            db.execute(&sql, [])?;
            Ok(())
        })
        .await
        .expect_err("满页上限下的大写入应返回 SQLITE_FULL");
    assert!(
        is_storage_full(&error),
        "应识别 SQLite DiskFull 错误链：{error:#}"
    );
    let sqlite_error = error
        .downcast_ref::<rusqlite::Error>()
        .expect("错误链应保留 rusqlite::Error");
    assert!(
        matches!(
            sqlite_error,
            rusqlite::Error::SqliteFailure(code, _) if code.code == rusqlite::ErrorCode::DiskFull
        ),
        "实际错误：{sqlite_error:?}"
    );
    let probe_after_failure = store
        .call(|db| {
            Ok(db.query_row(
                "SELECT COUNT(*) FROM config WHERE key='durability_disk_full_probe'",
                [],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await
        .expect("检查探测行");
    assert_eq!(probe_after_failure, 0, "SQLITE_FULL 后不得留下部分行");

    let response = FilesError::from(error).into_response();
    assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(json_message(response).await, FILE_FULL);

    // The connection remains usable once the page cap is lifted.
    lift_page_cap(store).await;
    store
        .call(|db| {
            db.execute(
                "INSERT INTO config VALUES('durability_disk_full_probe', 'ok')",
                [],
            )?;
            Ok(())
        })
        .await
        .expect("恢复页数上限后连接应仍可写入");
    let probe_after_recovery = store
        .call(|db| {
            Ok(db.query_row(
                "SELECT COUNT(*) FROM config WHERE key='durability_disk_full_probe'",
                [],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await
        .expect("检查恢复后的探测行");
    assert_eq!(probe_after_recovery, 1);
}

#[tokio::test]
async fn files_error_maps_os_disk_full_to_507() {
    // Windows ERROR_DISK_FULL (112) and Unix ENOSPC (28), both direct and with
    // anyhow context as an OS write error would normally arrive.
    for raw in [112i32, 28i32] {
        let error = anyhow::Error::from(io::Error::from_raw_os_error(raw));
        assert!(is_storage_full(&error), "raw OS error {raw} 应判定为磁盘满");
        let response = FilesError::from(error).into_response();
        assert_eq!(
            response.status(),
            StatusCode::INSUFFICIENT_STORAGE,
            "raw OS error {raw}"
        );
        assert_eq!(
            json_message(response).await,
            FILE_FULL,
            "raw OS error {raw}"
        );
    }

    let error = anyhow::Error::from(io::Error::from_raw_os_error(112)).context("写入附件对象失败");
    assert!(is_storage_full(&error), "错误链中的 OS 磁盘满应被识别");
    let response = FilesError::from(error).into_response();
    assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(json_message(response).await, FILE_FULL);

    // `From<std::io::Error> for files::Error` uses the same mapping.
    let response = FilesError::from(io::Error::from_raw_os_error(28)).into_response();
    assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(json_message(response).await, FILE_FULL);

    // Chat-layer StorageFull messages (text and attachment variants) keep
    // their own wording even when converted through files::Error.
    for message in [MESSAGE_FULL, ATTACHMENT_MESSAGE_FULL] {
        let response = FilesError::from(anyhow::Error::new(StorageFull(message))).into_response();
        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(json_message(response).await, message);
    }
}

#[tokio::test]
async fn ordinary_errors_are_not_storage_full() {
    assert!(!is_storage_full(&anyhow::anyhow!("普通数据库错误")));
    assert!(!is_storage_full(&anyhow::Error::from(
        rusqlite::Error::QueryReturnedNoRows
    )));

    let response = FilesError::from(anyhow::anyhow!("普通数据库错误")).into_response();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        json_message(response).await,
        "文件操作失败，请检查服务端存储"
    );

    // A real validation error from the chat path must not be classified as a
    // full disk and must not become 507.
    let fixture = Fixture::new();
    let error = fixture
        .store
        .append_text_message(
            TextScope::Channel,
            Some(CHANNEL.to_owned()),
            UID.to_owned(),
            NICK.to_owned(),
            "y".repeat(4001),
        )
        .await
        .expect_err("超过 4000 字节的消息应被拒绝");
    assert!(
        !is_storage_full(&error),
        "校验错误不应判定为存储满：{error:#}"
    );
    assert_eq!(error.to_string(), "消息长度不能超过 4000 字节");
    let response = FilesError::from(error).into_response();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_message(response).await, "消息长度不能超过 4000 字节");
    assert_eq!(
        message_count(&fixture.store).await,
        0,
        "被拒绝的消息不应写入"
    );
}
