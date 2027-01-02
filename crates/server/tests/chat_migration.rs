//! v16 -> v17 migration, rollback and chat-history backup/restore coverage.
//! All databases, identities, attachments and object files here are synthetic
//! and live in `tempfile` directories.

mod common;
mod legacy_fixture;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use common::TestPermissions;
use futures::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use legacy_fixture::reset_to_legacy_lobby;
use p256::ecdsa::{signature::Signer, SigningKey};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use tower::ServiceExt;
use ycall_server::{
    config::Config,
    files::Files,
    identity,
    permissions::{Capability, GroupInput, GroupKind},
    protocol::{
        AttachmentKind, ChannelKind, ChatSettings, Event, HistoryMessage, Permissions, TextScope,
    },
    server::{router, App},
    store::{AdminActor, Store},
};

const APPLICATION_ID: u32 = 0x5943_414c;
const V16_ATTACHMENT_COLUMNS: [&str; 8] = [
    "id",
    "channel",
    "name",
    "owner",
    "size",
    "ready",
    "published",
    "created",
];
const V17_ATTACHMENT_COLUMNS: [&str; 13] = [
    "id",
    "channel",
    "name",
    "owner",
    "size",
    "ready",
    "published",
    "created",
    "kind",
    "mime",
    "width",
    "height",
    "legacy",
];
const V17_INDEXES: [&str; 5] = [
    "attachments_channel",
    "attachments_cleanup",
    "messages_channel_page",
    "messages_server_page",
    "messages_created",
];
const V17_ONLY_INDEXES: [&str; 4] = [
    "attachments_cleanup",
    "messages_channel_page",
    "messages_server_page",
    "messages_created",
];
const PRESERVED_TABLES: [&str; 8] = [
    "identities",
    "channels",
    "permission_groups",
    "server_group_members",
    "channel_group_members",
    "files",
    "folders",
    "audit",
];
const ALL_TABLES: [&str; 12] = [
    "config",
    "identities",
    "channels",
    "permission_groups",
    "server_group_members",
    "channel_group_members",
    "files",
    "folders",
    "audit",
    "attachments",
    "messages",
    "attachment_thumbnails",
];

// ---------------------------------------------------------------------------
// Schema and snapshot helpers
// ---------------------------------------------------------------------------

fn user_version(db: &Connection) -> u32 {
    db.pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

fn application_id(db: &Connection) -> u32 {
    db.pragma_query_value(None, "application_id", |row| row.get(0))
        .unwrap()
}

fn has_table(db: &Connection, name: &str) -> bool {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |row| row.get(0),
    )
    .unwrap()
}

fn has_index(db: &Connection, name: &str) -> bool {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name=?1)",
        [name],
        |row| row.get(0),
    )
    .unwrap()
}

fn columns(db: &Connection, table: &str) -> Vec<String> {
    db.prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

fn assert_columns(db: &Connection, table: &str, expected: &[&str]) {
    assert_eq!(
        columns(db, table),
        expected
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
        "columns of {table}"
    );
}

fn chat_settings_row(db: &Connection) -> Option<String> {
    db.query_row(
        "SELECT value FROM config WHERE key='chat_settings'",
        [],
        |row| row.get(0),
    )
    .optional()
    .unwrap()
}
fn hardening_settings_row(db: &Connection) -> Option<String> {
    db.query_row(
        "SELECT value FROM config WHERE key='hardening_settings'",
        [],
        |row| row.get(0),
    )
    .optional()
    .unwrap()
}

fn count(db: &Connection, table: &str) -> i64 {
    db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

/// Deterministic, order-independent rendering of every row of a SELECT. Debug
/// formatting keeps SQLite types distinct (Integer/Real/Text/Blob/Null).
fn select_rows(db: &Connection, sql: &str) -> Vec<String> {
    let mut statement = db.prepare(sql).unwrap();
    let column_count = statement.column_count();
    let mut rows = statement
        .query_map([], |row| {
            let mut cells = Vec::with_capacity(column_count);
            for index in 0..column_count {
                let value: rusqlite::types::Value = row.get(index)?;
                cells.push(format!("{value:?}"));
            }
            Ok(format!("[{}]", cells.join(",")))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    rows.sort();
    rows
}

fn table_rows(db: &Connection, table: &str) -> Vec<String> {
    select_rows(db, &format!("SELECT * FROM {table}"))
}

fn full_snapshot(db: &Connection) -> BTreeMap<&'static str, Vec<String>> {
    ALL_TABLES
        .into_iter()
        .map(|table| (table, table_rows(db, table)))
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshots {
    /// Config rows other than the rows seeded by v17/v18 migrations.
    config_preserved: Vec<String>,
    tables: BTreeMap<&'static str, Vec<String>>,
    /// The v16 attachment projection (without the v17 columns).
    attachments_v16: Vec<String>,
}

fn snapshot(db: &Connection) -> Snapshots {
    Snapshots {
        config_preserved: select_rows(
            db,
            "SELECT key,value FROM config WHERE key NOT IN ('chat_settings','hardening_settings','default_channel','default_text_channel','default_voice_channel')",
        ),
        tables: PRESERVED_TABLES
            .into_iter()
            .map(|table| (table, table_rows(db, table)))
            .collect(),
        attachments_v16: select_rows(
            db,
            "SELECT id,channel,name,owner,size,ready,published,created FROM attachments",
        ),
    }
}

fn assert_v16_shape(db: &Connection) {
    assert_eq!(application_id(db), APPLICATION_ID);
    assert_eq!(user_version(db), 16);
    assert!(!has_table(db, "messages"), "v16 must not have messages");
    assert!(
        !has_table(db, "attachment_thumbnails"),
        "v16 must not have attachment_thumbnails"
    );
    assert_columns(db, "attachments", &V16_ATTACHMENT_COLUMNS);
    for index in V17_ONLY_INDEXES {
        assert!(
            !has_index(db, index),
            "v16 must not have the v17 index {index}"
        );
    }
    assert!(
        has_index(db, "attachments_channel"),
        "pre-v17 attachment index must remain"
    );
    assert!(
        chat_settings_row(db).is_none(),
        "v16 must not have a chat_settings row"
    );
}

fn assert_v19_shape(db: &Connection) {
    assert_eq!(application_id(db), APPLICATION_ID);
    assert_eq!(user_version(db), 19);
    assert!(has_table(db, "messages"));
    assert!(has_table(db, "attachment_thumbnails"));
    assert_columns(db, "attachments", &V17_ATTACHMENT_COLUMNS);
    assert_columns(
        db,
        "messages",
        &[
            "seq",
            "scope",
            "channel",
            "uid",
            "nickname",
            "text",
            "attachment_id",
            "created_at",
        ],
    );
    assert_columns(
        db,
        "attachment_thumbnails",
        &[
            "attachment_id",
            "mime",
            "width",
            "height",
            "bytes",
            "created_at",
        ],
    );
    for index in V17_INDEXES {
        assert!(has_index(db, index), "v17 must have index {index}");
    }
    assert!(
        hardening_settings_row(db).is_some(),
        "v18 must seed hardening_settings"
    );
}

// ---------------------------------------------------------------------------
// Realistic v16 fixture
// ---------------------------------------------------------------------------

struct LegacyAttachment {
    id: String,
    channel: String,
    name: String,
    owner: String,
    size: i64,
    ready: i64,
    published: i64,
    created: i64,
    bytes: Vec<u8>,
}

fn legacy(
    id: &str,
    channel: &str,
    name: &str,
    owner: &str,
    published: i64,
    created: i64,
    bytes: &[u8],
) -> LegacyAttachment {
    LegacyAttachment {
        id: id.to_owned(),
        channel: channel.to_owned(),
        name: name.to_owned(),
        owner: owner.to_owned(),
        size: bytes.len() as i64,
        ready: 1,
        published,
        created,
        bytes: bytes.to_vec(),
    }
}

struct V16Seed {
    files_root: PathBuf,
    server_id: String,
    admin_uid: String,
    member_uid: String,
    member_group: String,
    retained_channel: String,
    legacy: Vec<LegacyAttachment>,
    channel_file_id: String,
    channel_file_bytes: Vec<u8>,
    snapshots: Snapshots,
}

fn assert_objects_intact(seed: &V16Seed) {
    for attachment in &seed.legacy {
        assert_eq!(
            std::fs::read(seed.files_root.join(&attachment.id)).unwrap(),
            attachment.bytes,
            "object bytes for {}",
            attachment.name
        );
    }
    assert_eq!(
        std::fs::read(seed.files_root.join(&seed.channel_file_id)).unwrap(),
        seed.channel_file_bytes,
        "channel file object bytes"
    );
}

/// Build a realistic v16 database: identities, the retired default groups plus
/// a custom member group, a channel-group assignment, two channels, a folder,
/// a channel file and three v16 attachment rows (published and unpublished),
/// all with object bytes in `<db>.files`. Then guarantee the on-disk shape is
/// really v16 before returning it.
async fn seed_v16(path: &Path) -> V16Seed {
    let files_root = PathBuf::from(format!("{}.files", path.display()));
    let store = Store::open(path).unwrap();
    let server_id = store.server_id().await.unwrap();
    assert_eq!(store.default_channel().await.unwrap(), "lobby-voice");
    reset_to_legacy_lobby(path);

    let admin_public = STANDARD.encode(
        SigningKey::random(&mut rand::rngs::OsRng)
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes(),
    );
    let admin_uid = store.init_admin(admin_public).await.unwrap();
    let member_public = STANDARD.encode(
        SigningKey::random(&mut rand::rngs::OsRng)
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes(),
    );
    let member_uid = store
        .authenticate(member_public, String::new())
        .await
        .unwrap()
        .uid;
    assert_ne!(admin_uid, member_uid);

    // A custom server group keeps explicit rights for the member.
    store
        .set_group_rights(
            AdminActor::Local,
            member_uid.clone(),
            Permissions {
                speak: false,
                text: true,
                attach_files: true,
                upload: true,
                download: true,
                delete_files: false,
            },
        )
        .await
        .unwrap();
    store
        .channel(
            AdminActor::Local,
            None,
            "Retained".into(),
            Some(ChannelKind::Text),
        )
        .await
        .unwrap();
    let channels = store.channels().await.unwrap();
    assert_eq!(channels.len(), 2);
    let retained_channel = channels
        .iter()
        .find(|channel| channel.name == "Retained")
        .unwrap()
        .id
        .clone();
    // An explicit channel-group row must survive the upgrade too.
    store
        .assign_channel_group(
            AdminActor::Local,
            member_uid.clone(),
            retained_channel.clone(),
            Some("channel-members".into()),
        )
        .await
        .unwrap();
    let member_group = store
        .permission_config(AdminActor::Local)
        .await
        .unwrap()
        .groups
        .into_iter()
        .find(|group| group.kind == GroupKind::Server && group.name == member_uid)
        .unwrap()
        .id;
    drop(store);

    // A channel file inside a folder, independent of chat attachments.
    let channel_file_id = "44444444-4444-4444-8444-444444444444".to_owned();
    let channel_file_bytes = b"channel file bytes".to_vec();
    {
        let db = Connection::open(path).unwrap();
        db.execute_batch(
            "INSERT INTO folders(channel,path,parent,name) VALUES('lobby','/kept','/','kept');",
        )
        .unwrap();
        db.execute(
            "INSERT INTO files(id,channel,name,directory,size,ready,created)
             VALUES(?1,'lobby','kept.bin','/kept',?2,1,?3)",
            params![
                channel_file_id,
                channel_file_bytes.len() as i64,
                1_700_000_000i64
            ],
        )
        .unwrap();
    }
    std::fs::create_dir_all(&files_root).unwrap();
    std::fs::write(files_root.join(&channel_file_id), &channel_file_bytes).unwrap();

    // Downgrade the freshly created database to the real v16 schema.
    {
        let db = Connection::open(path).unwrap();
        db.execute_batch(
            "DROP INDEX IF EXISTS attachments_cleanup;
             DROP TABLE IF EXISTS messages;
             DROP TABLE IF EXISTS attachment_thumbnails;
             ALTER TABLE attachments DROP COLUMN legacy;
             ALTER TABLE attachments DROP COLUMN kind;
             ALTER TABLE attachments DROP COLUMN mime;
             ALTER TABLE attachments DROP COLUMN width;
             ALTER TABLE attachments DROP COLUMN height;
             DELETE FROM config WHERE key IN ('chat_settings','chat_last_created_at','hardening_settings');
             DELETE FROM audit WHERE action='guest_default_permissions';
             PRAGMA user_version=16;",
        )
        .unwrap();
        assert_v16_shape(&db);
    }

    // Only v16 columns exist here; the v17 defaults are added by the migration.
    let legacy = vec![
        legacy(
            "11111111-1111-4111-8111-111111111111",
            "lobby",
            "legacy-photo.png",
            &member_uid,
            1,
            1_700_000_001,
            b"legacy-photo",
        ),
        legacy(
            "22222222-2222-4222-8222-222222222222",
            &retained_channel,
            "legacy-note.txt",
            &member_uid,
            1,
            1_700_000_002,
            b"legacy!",
        ),
        legacy(
            "33333333-3333-4333-8333-333333333333",
            "lobby",
            "legacy-draft.bin",
            &member_uid,
            0,
            1_700_000_003,
            b"draft",
        ),
    ];
    let snapshots = {
        let db = Connection::open(path).unwrap();
        for attachment in &legacy {
            db.execute(
                "INSERT INTO attachments(id,channel,name,owner,size,ready,published,created)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    attachment.id,
                    attachment.channel,
                    attachment.name,
                    attachment.owner,
                    attachment.size,
                    attachment.ready,
                    attachment.published,
                    attachment.created,
                ],
            )
            .unwrap();
        }
        std::fs::write(files_root.join(&legacy[0].id), &legacy[0].bytes).unwrap();
        std::fs::write(files_root.join(&legacy[1].id), &legacy[1].bytes).unwrap();
        std::fs::write(files_root.join(&legacy[2].id), &legacy[2].bytes).unwrap();
        snapshot(&db)
    };

    V16Seed {
        files_root,
        server_id,
        admin_uid,
        member_uid,
        member_group,
        retained_channel,
        legacy,
        channel_file_id,
        channel_file_bytes,
        snapshots,
    }
}

fn assert_v16_attachments_marked_legacy(db: &Connection, seed: &V16Seed) {
    let legacy_count: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM attachments WHERE legacy=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(legacy_count, seed.legacy.len() as i64);
    for attachment in &seed.legacy {
        let row: (String, String, Option<u32>, Option<u32>, i64) = db
            .query_row(
                "SELECT kind,mime,width,height,legacy FROM attachments WHERE id=?1",
                [&attachment.id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            row,
            (
                "file".to_owned(),
                "application/octet-stream".to_owned(),
                None,
                None,
                1,
            ),
            "v17 defaults for legacy attachment {}",
            attachment.name
        );
    }
}

// ---------------------------------------------------------------------------
// v16 -> v17 upgrade
// ---------------------------------------------------------------------------

#[tokio::test]
async fn v16_migration_preserves_existing_data_and_marks_only_old_attachments_legacy() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v16.sqlite3");
    let seed = seed_v16(&path).await;
    assert_objects_intact(&seed);
    {
        let db = Connection::open(&path).unwrap();
        assert_v16_shape(&db);
        assert_eq!(snapshot(&db), seed.snapshots);
    }

    let store = Store::open(&path).unwrap();

    // Existing identity, channel and permission state is still served correctly.
    assert_eq!(store.server_id().await.unwrap(), seed.server_id);
    assert_eq!(store.default_channel().await.unwrap(), "lobby");
    assert_eq!(
        store.default_voice_channel().await.unwrap().as_deref(),
        Some("lobby")
    );
    assert_eq!(store.default_text_channel().await.unwrap(), None);
    let channels = store.channels().await.unwrap();
    assert_eq!(channels.len(), 2);
    let retained = channels
        .iter()
        .find(|channel| channel.id == seed.retained_channel)
        .unwrap();
    assert_eq!(retained.name, "Retained");
    assert_eq!(retained.kind, ChannelKind::Text);
    assert!(channels.iter().any(|channel| channel.id == "lobby"
        && channel.is_default
        && channel.kind == ChannelKind::Voice));
    let admin = store.identity(seed.admin_uid.clone()).await.unwrap();
    assert!(admin.admin && !admin.banned);
    let member = store.identity(seed.member_uid.clone()).await.unwrap();
    assert!(!member.admin && !member.banned);
    let member_access = store.access(seed.member_uid.clone()).await.unwrap();
    assert!(!member_access.admin);
    assert_eq!(
        member_access.permissions(&seed.retained_channel),
        Permissions {
            speak: false,
            text: true,
            attach_files: true,
            upload: true,
            download: true,
            delete_files: false,
        }
    );
    assert_eq!(
        member_access.permissions("lobby"),
        Permissions {
            speak: true,
            text: true,
            attach_files: true,
            upload: true,
            download: true,
            delete_files: false,
        }
    );
    assert!(store.access(seed.admin_uid.clone()).await.unwrap().admin);
    let permissions = store.permission_config(AdminActor::Local).await.unwrap();
    let member_group = permissions
        .groups
        .iter()
        .find(|group| group.id == seed.member_group)
        .expect("custom member group survived");
    assert_eq!(member_group.name, seed.member_uid);
    for capability in [
        Capability::Text,
        Capability::AttachFiles,
        Capability::Upload,
        Capability::Download,
    ] {
        assert!(member_group.capabilities.contains(&capability));
    }
    assert!(!member_group.capabilities.contains(&Capability::DeleteFiles));

    // The first upgrade seeds default chat settings (this binary does not set
    // YCALL_CHAT_* variables).
    assert_eq!(
        store.chat_settings().await.unwrap(),
        ChatSettings::default()
    );

    // Raw state: schema, legacy flags, empty history and untouched old data.
    let new_attachment_id = "55555555-5555-4555-8555-555555555555".to_owned();
    {
        let db = Connection::open(&path).unwrap();
        assert_v19_shape(&db);
        assert_eq!(count(&db, "messages"), 0);
        assert_eq!(count(&db, "attachment_thumbnails"), 0);
        assert_eq!(count(&db, "attachments"), seed.legacy.len() as i64);
        assert_v16_attachments_marked_legacy(&db, &seed);
        assert_eq!(
            snapshot(&db),
            seed.snapshots,
            "v16 rows other than the added chat_settings/legacy marker must be unchanged"
        );
        let raw = chat_settings_row(&db).expect("chat_settings row");
        assert_eq!(
            serde_json::from_str::<ChatSettings>(&raw).unwrap(),
            ChatSettings::default()
        );

        // New v17 attachments default to legacy=0 and participate in history.
        let new_bytes = b"new attachment bytes".to_vec();
        let new_thumb = b"fake-thumbnail-bytes".to_vec();
        let new_created = 1_700_000_500i64;
        std::fs::write(seed.files_root.join(&new_attachment_id), &new_bytes).unwrap();
        db.execute(
            "INSERT INTO attachments(id,channel,name,owner,size,ready,published,created,kind,mime,width,height,legacy)
             VALUES(?1,'lobby','new-photo.png',?2,?3,1,0,?4,'image','image/png',4,3,0)",
            params![
                new_attachment_id,
                seed.member_uid,
                new_bytes.len() as i64,
                new_created
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO attachment_thumbnails(attachment_id,mime,width,height,bytes,created_at)
             VALUES(?1,'image/jpeg',4,3,?2,?3)",
            params![new_attachment_id, new_thumb, new_created],
        )
        .unwrap();
    }

    let published = store
        .append_attachment_message(
            "lobby".into(),
            seed.member_uid.clone(),
            "member".into(),
            new_attachment_id.clone(),
            "new attachment".into(),
        )
        .await
        .unwrap()
        .expect("a new v17 attachment should publish");
    let attachment = published.attachment.expect("published attachment metadata");
    assert_eq!(attachment.id, new_attachment_id);
    assert_eq!(attachment.kind, Some(AttachmentKind::Image));
    assert_eq!(attachment.mime.as_deref(), Some("image/png"));
    assert_eq!((attachment.width, attachment.height), (Some(4), Some(3)));
    let thumbnail = attachment.thumbnail.expect("thumbnail metadata");
    assert_eq!(thumbnail.mime, "image/jpeg");
    assert_eq!((thumbnail.width, thumbnail.height), (4, 3));

    let text_message = store
        .append_text_message(
            TextScope::Channel,
            Some("lobby".into()),
            seed.member_uid.clone(),
            "member".into(),
            "post-migration text".into(),
        )
        .await
        .unwrap();
    assert!(text_message.seq > published.seq);
    let channel_history = store
        .history_messages(TextScope::Channel, Some("lobby".into()), None, 50)
        .await
        .unwrap();
    assert_eq!(channel_history.len(), 2);
    assert_eq!(channel_history[0].text, "post-migration text");
    assert_eq!(channel_history[1].text, "new attachment");
    assert_eq!(
        channel_history[1].attachment.as_ref().unwrap().id,
        new_attachment_id
    );
    assert!(store
        .history_messages(TextScope::Server, None, None, 50)
        .await
        .unwrap()
        .is_empty());

    // Startup repair must keep valid v17 history and never clean legacy rows.
    let files = Files::open(&store).await.unwrap();
    drop(files);
    {
        let db = Connection::open(&path).unwrap();
        assert_eq!(count(&db, "messages"), 2);
        assert_eq!(count(&db, "attachment_thumbnails"), 1);
        assert_eq!(count(&db, "attachments"), 4);
        assert_v16_attachments_marked_legacy(&db, &seed);
        assert_objects_intact(&seed);
        assert_eq!(
            std::fs::read(seed.files_root.join(&new_attachment_id)).unwrap(),
            b"new attachment bytes"
        );
    }

    // Reopening an already migrated database is a no-op.
    let before_reopen = {
        let db = Connection::open(&path).unwrap();
        full_snapshot(&db)
    };
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(
        reopened.chat_settings().await.unwrap(),
        ChatSettings::default()
    );
    let reopened_history = reopened
        .history_messages(TextScope::Channel, Some("lobby".into()), None, 50)
        .await
        .unwrap();
    assert_eq!(reopened_history, channel_history);
    drop(reopened);
    let db = Connection::open(&path).unwrap();
    assert_v19_shape(&db);
    assert_eq!(
        full_snapshot(&db),
        before_reopen,
        "reopening an already v17 database must not change any table"
    );
    assert_v16_attachments_marked_legacy(&db, &seed);
    assert_objects_intact(&seed);
}

// ---------------------------------------------------------------------------
// Failure injection and rollback
// ---------------------------------------------------------------------------

fn assert_v16_rollback_state(path: &Path, seed: &V16Seed) {
    let db = Connection::open(path).unwrap();
    assert_eq!(application_id(&db), APPLICATION_ID);
    assert_eq!(user_version(&db), 16, "failed migration must keep v16");
    assert_columns(&db, "attachments", &V16_ATTACHMENT_COLUMNS);
    assert!(!has_table(&db, "attachment_thumbnails"));
    for index in V17_ONLY_INDEXES {
        assert!(
            !has_index(&db, index),
            "index {index} leaked past the rolled-back transaction"
        );
    }
    assert!(has_index(&db, "attachments_channel"));
    assert!(
        chat_settings_row(&db).is_none(),
        "rolled-back migration must not seed chat_settings"
    );
    assert_eq!(count(&db, "attachments"), seed.legacy.len() as i64);
    assert_eq!(
        snapshot(&db),
        seed.snapshots,
        "failed migration must not alter any pre-existing data"
    );
    assert_objects_intact(seed);
}

/// After the conflicting v16 object is removed, the untouched database must
/// still upgrade cleanly and preserve every old row.
fn assert_fixed_database_upgrades_cleanly(path: &Path, seed: &V16Seed) {
    let store = Store::open(path).unwrap();
    drop(store);
    let db = Connection::open(path).unwrap();
    assert_v19_shape(&db);
    let after = snapshot(&db);
    assert_eq!(after.tables, seed.snapshots.tables);
    assert_eq!(after.attachments_v16, seed.snapshots.attachments_v16);
    assert_eq!(after.config_preserved, seed.snapshots.config_preserved);
    assert!(chat_settings_row(&db).is_some());
    assert_eq!(count(&db, "messages"), 0);
    assert_eq!(count(&db, "attachment_thumbnails"), 0);
    assert_eq!(count(&db, "attachments"), seed.legacy.len() as i64);
    assert_v16_attachments_marked_legacy(&db, seed);
    assert_objects_intact(seed);
}

#[tokio::test]
async fn v16_migration_failure_with_a_conflicting_messages_table_rolls_back() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v16-conflicting-messages.sqlite3");
    let seed = seed_v16(&path).await;

    // A pre-existing incompatible `messages` table makes CREATE INDEX fail
    // inside history::migrate -> Store::open must roll back and return Err.
    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE messages(seq INTEGER PRIMARY KEY); INSERT INTO messages(seq) VALUES(7);",
        )
        .unwrap();
    }
    let error = match Store::open(&path) {
        Ok(_) => panic!("migration unexpectedly succeeded with an incompatible messages table"),
        Err(error) => error,
    };
    let message = format!("{error:#}");
    assert!(
        message.contains("no such column"),
        "unexpected migration error: {message}"
    );

    let db = Connection::open(&path).unwrap();
    assert_eq!(
        columns(&db, "messages"),
        vec!["seq".to_owned()],
        "the pre-existing messages table must keep its own structure"
    );
    let sql: String = db
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='messages'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        sql.contains("CREATE TABLE messages(seq INTEGER PRIMARY KEY)"),
        "{sql}"
    );
    assert_eq!(
        db.query_row("SELECT seq FROM messages", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        7,
        "pre-existing rows in the conflicting table must survive"
    );
    drop(db);
    assert_v16_rollback_state(&path, &seed);

    // Removing the conflict leaves a valid v16 database that can still migrate.
    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DROP TABLE messages;").unwrap();
    }
    assert_fixed_database_upgrades_cleanly(&path, &seed);
}

#[tokio::test]
async fn v16_migration_failure_after_adding_attachment_columns_rolls_back_all_ddl() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v16-conflicting-cleanup.sqlite3");
    let seed = seed_v16(&path).await;

    // Taking the v17 index name with a table makes the final CREATE INDEX fail
    // only after messages/thumbnails and all five attachments columns were
    // created, so rollback must undo both CREATE TABLE and ALTER TABLE.
    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE attachments_cleanup(keep INTEGER); INSERT INTO attachments_cleanup(keep) VALUES(42);",
        )
        .unwrap();
    }
    let error = match Store::open(&path) {
        Ok(_) => {
            panic!("migration unexpectedly succeeded with a conflicting attachments_cleanup table")
        }
        Err(error) => error,
    };
    let message = format!("{error:#}");
    assert!(
        message.contains("attachments_cleanup"),
        "unexpected migration error: {message}"
    );

    {
        let db = Connection::open(&path).unwrap();
        assert!(has_table(&db, "attachments_cleanup"));
        assert!(!has_index(&db, "attachments_cleanup"));
        assert_eq!(columns(&db, "attachments_cleanup"), vec!["keep".to_owned()]);
        assert_eq!(
            db.query_row("SELECT keep FROM attachments_cleanup", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            42
        );
    }
    assert_v16_rollback_state(&path, &seed);

    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DROP TABLE attachments_cleanup;").unwrap();
    }
    assert_fixed_database_upgrades_cleanly(&path, &seed);
}

// ---------------------------------------------------------------------------
// Backup and restore: real server, real uploads/thumbnail, real reads
// ---------------------------------------------------------------------------

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

fn test_config(path: PathBuf, origin: String) -> Config {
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
        control_timeout: Duration::from_secs(30),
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
    let signature: p256::ecdsa::Signature =
        key.sign(identity::challenge(&server, &nonce, audience).as_bytes());
    socket
        .send(Message::Text(
            json!({
                "type": "auth",
                "version": 1,
                "audience": audience,
                "public_key": public,
                "signature": STANDARD.encode(signature.to_bytes()),
                "nickname": "migration-test",
                "password": ""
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

struct RunningServer {
    app: Arc<App>,
    socket: Socket,
    token: String,
    uid: String,
    task: tokio::task::JoinHandle<()>,
}

async fn start_server(path: PathBuf, key: &SigningKey) -> RunningServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let store = Store::open(&path).unwrap();
    let app = App::new(test_config(path, origin.clone()), store)
        .await
        .unwrap();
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
    let (socket, token, uid) = login_key(&url, key).await;
    RunningServer {
        app,
        socket,
        token,
        uid,
        task,
    }
}

impl RunningServer {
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

    async fn send_request(&mut self, command: Value) -> (bool, Vec<Event>) {
        let request = command["request"].as_str().expect("request id").to_owned();
        self.socket
            .send(Message::Text(command.to_string().into()))
            .await
            .unwrap();
        let mut seen = Vec::new();
        loop {
            match event(&mut self.socket).await {
                Event::Result {
                    request: got, ok, ..
                } if got == request => return (ok, seen),
                other => seen.push(other),
            }
        }
    }

    async fn command_ok(&mut self, command: Value) {
        let request = command["request"].as_str().unwrap().to_owned();
        let (ok, _) = self.send_request(command).await;
        assert!(ok, "command {request} failed");
    }

    async fn history(&mut self, scope: &str) -> Vec<HistoryMessage> {
        let request = format!("history-{}", uuid::Uuid::new_v4());
        self.socket
            .send(Message::Text(
                json!({"type": "history", "request": request, "scope": scope, "limit": 50})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        loop {
            if let Event::History {
                request: got,
                messages,
                next,
                ..
            } = event(&mut self.socket).await
            {
                if got == request {
                    assert!(next.is_none(), "test history must fit in one page");
                    return messages;
                }
            }
        }
    }

    async fn ticket_download(&self, ticket_path: &str) -> Vec<u8> {
        let response = self
            .request("POST", ticket_path, &self.token, Body::empty())
            .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "ticket request for {ticket_path}"
        );
        let body = value(response).await;
        let path = body["path"].as_str().expect("ticket path").to_owned();
        let response = self.request("GET", &path, "", Body::empty()).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "download for {ticket_path}"
        );
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    async fn stop_and_backup(mut self, source: &Path, backup: &Path) {
        self.socket.close(None).await.unwrap();
        self.app.drain().await.unwrap();
        Store::backup(source, backup).unwrap();
        self.task.await.unwrap();
    }

    async fn shutdown(mut self) {
        self.socket.close(None).await.unwrap();
        self.app.drain().await.unwrap();
        self.task.await.unwrap();
    }
}

async fn upload(server: &RunningServer, path: &str, bytes: Vec<u8>) -> Value {
    let response = server
        .request("PUT", path, &server.token, Body::from(bytes))
        .await;
    let status = response.status();
    let body = value(response).await;
    assert_eq!(status, StatusCode::OK, "upload {path}: {body}");
    body
}

/// Grants the common member permissions plus `ServerText`, which the backup
/// scenario uses for a server-wide message. The shared helper exposes only the
/// six wire permission flags, so extend the same custom group afterwards.
async fn grant_member_with_server_text(store: &Store, uid: &str) {
    store
        .set_group_rights(
            AdminActor::Local,
            uid.to_owned(),
            Permissions {
                speak: false,
                text: true,
                attach_files: true,
                upload: true,
                download: true,
                delete_files: false,
            },
        )
        .await
        .unwrap();
    let config = store.permission_config(AdminActor::Local).await.unwrap();
    let group = config
        .groups
        .into_iter()
        .find(|group| group.kind == GroupKind::Server && group.name == uid)
        .unwrap();
    let mut capabilities = group.capabilities.clone();
    if !capabilities.contains(&Capability::ServerText) {
        capabilities.push(Capability::ServerText);
    }
    store
        .save_group(
            AdminActor::Local,
            GroupInput {
                id: Some(group.id),
                kind: GroupKind::Server,
                name: uid.to_owned(),
                capabilities,
                assignable: group.assignable.clone(),
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn backup_and_restore_keep_chat_history_thumbnails_metadata_and_objects() {
    let source_dir = tempfile::tempdir().unwrap();
    let db_path = source_dir.path().join("server.sqlite3");
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());

    // Grant the member through a real group before the server starts so the
    // backup also has to carry the permission that allows reading attachments.
    let uid = {
        let store = Store::open(&db_path).unwrap();
        let uid = store.authenticate(public, String::new()).await.unwrap().uid;
        grant_member_with_server_text(&store, &uid).await;
        uid
    };
    let mut server = start_server(db_path.clone(), &key).await;
    assert_eq!(server.uid, uid);

    // Real PNG so the server generates and stores a JPEG thumbnail in SQLite.
    let mut encoded = std::io::Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8, 6)
        .write_to(&mut encoded, image::ImageFormat::Png)
        .unwrap();
    let image_bytes = encoded.into_inner();
    let photo_upload = upload(
        &server,
        "/api/ycall/attachments/lobby-voice/photo.png",
        image_bytes.clone(),
    )
    .await;
    let photo_id = photo_upload["id"].as_str().unwrap().to_owned();
    let note_bytes = b"attachment note bytes".to_vec();
    let note_upload = upload(
        &server,
        "/api/ycall/attachments/lobby-voice/note.txt",
        note_bytes.clone(),
    )
    .await;
    let note_id = note_upload["id"].as_str().unwrap().to_owned();
    let channel_bytes = b"channel file bytes".to_vec();
    let channel_upload = upload(
        &server,
        "/api/ycall/files/lobby-voice/channel.bin",
        channel_bytes.clone(),
    )
    .await;
    let channel_file_id = channel_upload["id"].as_str().unwrap().to_owned();

    server
        .command_ok(json!({
            "type": "attachment",
            "request": "publish-photo",
            "file": photo_id,
            "text": "photo caption"
        }))
        .await;
    server
        .command_ok(json!({
            "type": "attachment",
            "request": "publish-note",
            "file": note_id,
            "text": "note caption"
        }))
        .await;
    server
        .command_ok(json!({"type": "text", "request": "channel-text", "text": "channel hello"}))
        .await;
    server
        .command_ok(json!({
            "type": "text",
            "request": "server-text",
            "text": "server hello",
            "scope": "server"
        }))
        .await;

    // Establish the expected history before taking the backup.
    let channel_before = server
        .app
        .store
        .history_messages(TextScope::Channel, Some("lobby-voice".into()), None, 50)
        .await
        .unwrap();
    let server_before = server
        .app
        .store
        .history_messages(TextScope::Server, None, None, 50)
        .await
        .unwrap();
    assert_eq!(channel_before.len(), 3);
    assert_eq!(server_before.len(), 1);
    let photo_message = channel_before
        .iter()
        .find(|message| message.text == "photo caption")
        .unwrap();
    let photo = photo_message.attachment.as_ref().unwrap();
    assert_eq!(photo.id, photo_id);
    assert_eq!(photo.kind, Some(AttachmentKind::Image));
    assert_eq!(photo.mime.as_deref(), Some("image/png"));
    assert_eq!((photo.width, photo.height), (Some(8), Some(6)));
    let thumb_info = photo.thumbnail.as_ref().unwrap();
    assert_eq!(thumb_info.mime, "image/jpeg");
    assert_eq!((thumb_info.width, thumb_info.height), (8, 6));
    let note_message = channel_before
        .iter()
        .find(|message| message.text == "note caption")
        .unwrap();
    let note = note_message.attachment.as_ref().unwrap();
    assert_eq!(note.id, note_id);
    assert_eq!(note.kind, Some(AttachmentKind::File));
    assert_eq!(note.mime.as_deref(), Some("application/octet-stream"));
    assert_eq!((note.width, note.height), (None, None));
    assert!(note.thumbnail.is_none());

    let source_root = PathBuf::from(format!("{}.files", db_path.display()));
    assert_eq!(
        std::fs::read(source_root.join(&photo_id)).unwrap(),
        image_bytes
    );
    assert_eq!(
        std::fs::read(source_root.join(&note_id)).unwrap(),
        note_bytes
    );
    assert_eq!(
        std::fs::read(source_root.join(&channel_file_id)).unwrap(),
        channel_bytes
    );

    let source_rows: BTreeMap<&'static str, Vec<String>>;
    let thumb_bytes: Vec<u8>;
    {
        let db = Connection::open(&db_path).unwrap();
        source_rows = full_snapshot(&db);
        let stored_photo: (String, String, Option<u32>, Option<u32>, i64, i64, i64) = db
            .query_row(
                "SELECT kind,mime,width,height,legacy,ready,published FROM attachments WHERE id=?1",
                [&photo_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            stored_photo,
            (
                "image".to_owned(),
                "image/png".to_owned(),
                Some(8),
                Some(6),
                0,
                1,
                1,
            )
        );
        let stored_note: (String, String, Option<u32>, Option<u32>, i64, i64, i64) = db
            .query_row(
                "SELECT kind,mime,width,height,legacy,ready,published FROM attachments WHERE id=?1",
                [&note_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            stored_note,
            (
                "file".to_owned(),
                "application/octet-stream".to_owned(),
                None,
                None,
                0,
                1,
                1,
            )
        );
        assert_eq!(count(&db, "messages"), 4);
        assert_eq!(count(&db, "attachment_thumbnails"), 1);
        thumb_bytes = db
            .query_row(
                "SELECT bytes FROM attachment_thumbnails WHERE attachment_id=?1",
                [&photo_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!thumb_bytes.is_empty());
        assert_ne!(
            thumb_bytes, image_bytes,
            "the thumbnail must be the server-generated image, not the original"
        );
    }

    // Stop the server (releasing the .files lock) before backing up.
    let backup_dir = tempfile::tempdir().unwrap();
    let backup_path = backup_dir.path().join("restored.sqlite3");
    server.stop_and_backup(&db_path, &backup_path).await;

    // The SQLite backup carries every chat table, and only ready=1 objects are
    // copied into the backup's .files directory.
    let backup_root = PathBuf::from(format!("{}.files", backup_path.display()));
    assert!(backup_path.is_file());
    assert!(backup_root.is_dir());
    let mut backup_objects: Vec<String> = std::fs::read_dir(&backup_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    backup_objects.sort();
    let mut expected_objects = vec![photo_id.clone(), note_id.clone(), channel_file_id.clone()];
    expected_objects.sort();
    assert_eq!(backup_objects, expected_objects);
    for (id, bytes) in [
        (&photo_id, &image_bytes),
        (&note_id, &note_bytes),
        (&channel_file_id, &channel_bytes),
    ] {
        assert_eq!(&std::fs::read(backup_root.join(id)).unwrap(), bytes);
    }
    {
        let db = Connection::open(&backup_path).unwrap();
        assert_v19_shape(&db);
        assert_eq!(
            full_snapshot(&db),
            source_rows,
            "backup must copy messages, thumbnails, attachments and permissions verbatim"
        );
        let copied_thumb: Vec<u8> = db
            .query_row(
                "SELECT bytes FROM attachment_thumbnails WHERE attachment_id=?1",
                [&photo_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(copied_thumb, thumb_bytes);
        let default_settings = serde_json::to_string(&ChatSettings::default()).unwrap();
        assert_eq!(chat_settings_row(&db), Some(default_settings));
    }

    // Restore and run a brand-new server from the backup. No permission is
    // re-granted: reading history, previews and downloads all rely on the
    // backed-up groups.
    let mut restored = start_server(backup_path.clone(), &key).await;
    assert_eq!(restored.uid, uid);
    let restored_access = restored.app.store.access(uid.clone()).await.unwrap();
    assert!(!restored_access.admin);
    assert_eq!(
        restored_access.permissions("lobby-voice"),
        Permissions {
            speak: true,
            text: true,
            attach_files: true,
            upload: true,
            download: true,
            delete_files: false,
        }
    );
    assert_eq!(restored.history("channel").await, channel_before);
    assert_eq!(restored.history("server").await, server_before);

    // Thumbnail and preview endpoints serve the SQLite blob restored from backup.
    for path in [
        format!("/api/ycall/attachments/lobby-voice/{photo_id}/thumbnail"),
        format!("/api/ycall/attachments/lobby-voice/{photo_id}/preview"),
    ] {
        let response = restored
            .request("GET", &path, &restored.token, Body::empty())
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.headers()["content-type"], "image/jpeg", "{path}");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), thumb_bytes.as_slice(), "{path}");
    }

    // Original attachment and channel-file bytes are downloadable after restore.
    assert_eq!(
        restored
            .ticket_download(&format!(
                "/api/ycall/attachments/lobby-voice/{photo_id}/ticket"
            ))
            .await,
        image_bytes
    );
    assert_eq!(
        restored
            .ticket_download(&format!(
                "/api/ycall/attachments/lobby-voice/{note_id}/ticket"
            ))
            .await,
        note_bytes
    );
    assert_eq!(
        restored
            .ticket_download(&format!(
                "/api/ycall/files/lobby-voice/{channel_file_id}/ticket"
            ))
            .await,
        channel_bytes
    );

    // History still accepts new messages after a restore.
    restored
        .command_ok(json!({"type": "text", "request": "after-restore", "text": "post-restore"}))
        .await;
    let channel_after = restored.history("channel").await;
    assert_eq!(channel_after.len(), 4);
    assert_eq!(channel_after[0].text, "post-restore");
    assert_eq!(&channel_after[1..], channel_before.as_slice());

    restored.shutdown().await;
}
