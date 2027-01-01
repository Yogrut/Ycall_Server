//! Stage 1 (schema v19 data layer) coverage: fresh seeds, old-default
//! migration, row-level preservation, migration rollback and backup/restore.
//! All data is synthetic and lives in temporary directories.

use base64::{engine::general_purpose::STANDARD, Engine};
use p256::ecdsa::SigningKey;
use rusqlite::Connection;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use ycall_server::{
    protocol::{ChannelKind, ChannelLifetime},
    store::Store,
};

const PRESERVED_TABLES: [&str; 11] = [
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

type Snapshot = BTreeMap<&'static str, Vec<String>>;

fn version(path: &Path) -> u32 {
    Connection::open(path)
        .unwrap()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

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

fn table_snapshot(db: &Connection) -> Snapshot {
    PRESERVED_TABLES
        .into_iter()
        .map(|table| (table, select_rows(db, &format!("SELECT * FROM {table}"))))
        .collect()
}

fn snapshot(path: &Path) -> Snapshot {
    table_snapshot(&Connection::open(path).unwrap())
}

fn config_rows_from(db: &Connection) -> BTreeMap<String, String> {
    db.prepare("SELECT key,value FROM config ORDER BY key")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn config_rows(path: &Path) -> BTreeMap<String, String> {
    config_rows_from(&Connection::open(path).unwrap())
}

struct V18Fixture {
    path: PathBuf,
    files_root: PathBuf,
    tables: Snapshot,
    config: BTreeMap<String, String>,
    legacy_uid: String,
}

const OBJECTS: [(&str, &[u8]); 3] = [
    ("11111111-1111-4111-8111-111111111111", b"legacy-bytes"),
    ("22222222-2222-4222-8222-222222222222", b"text-bytes"),
    ("33333333-3333-4333-8333-333333333333", b"file"),
];

fn assert_objects(root: &Path) {
    for (id, expected) in OBJECTS {
        assert_eq!(
            std::fs::read(root.join(id)).unwrap(),
            expected,
            "object {id} bytes"
        );
    }
}

/// Build a realistic legacy v18 database (text/voice channels, permissions,
/// messages, attachments/thumbnails, files/folders and object bytes) whose
/// `default_channel` has the requested kind. Both a legacy voice and a legacy
/// text channel exist so the non-default role is never inferred automatically.
async fn build_v18_fixture(temp: &tempfile::TempDir, default_kind: &str) -> V18Fixture {
    let path = temp.path().join("v18.sqlite3");
    let files_root = PathBuf::from(format!("{}.files", path.display()));
    let store = Store::open(&path).unwrap();
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let legacy_uid = store.authenticate(public, String::new()).await.unwrap().uid;
    drop(store);

    std::fs::create_dir_all(&files_root).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "DELETE FROM channel_group_members WHERE channel IN ('lobby-text','lobby-voice');
         DELETE FROM config WHERE key IN ('default_text_channel','default_voice_channel');
         DELETE FROM channels WHERE id IN ('lobby-text','lobby-voice');
         INSERT INTO channels(id,name,kind,lifetime,position,description,audio_bitrate)
             VALUES('lobby','大厅','voice','permanent',0,'旧大厅',48000);
         INSERT INTO channels(id,name,kind,lifetime,position,description,audio_bitrate)
             VALUES('legacy-text','旧文字','text','permanent',0,'旧文字频道',48000);
         INSERT INTO channels(id,name,kind,lifetime,position,description,audio_bitrate)
             VALUES('legacy-voice','旧语音','voice','permanent',1,'旧语音频道',48000);",
    )
    .unwrap();
    let old_default = if default_kind == "text" {
        "legacy-text"
    } else {
        "lobby"
    };
    db.execute(
        "INSERT INTO config(key,value) VALUES('default_channel',?1)",
        [old_default],
    )
    .unwrap();
    db.execute(
        "INSERT INTO channel_group_members(uid,channel,group_id)
         VALUES(?1,'legacy-text','channel-creators')",
        [&legacy_uid],
    )
    .unwrap();
    db.execute(
        "INSERT INTO attachments(id,channel,name,owner,size,ready,published,created,kind,mime,width,height,legacy)
         VALUES('11111111-1111-4111-8111-111111111111','lobby','old.bin',?1,12,1,1,1700000000,'file','application/octet-stream',NULL,NULL,1)",
        [&legacy_uid],
    )
    .unwrap();
    db.execute(
        "INSERT INTO attachments(id,channel,name,owner,size,ready,published,created,kind,mime,width,height,legacy)
         VALUES('22222222-2222-4222-8222-222222222222','legacy-text','new.bin',?1,8,1,1,1700000003,'file','application/octet-stream',NULL,NULL,0)",
        [&legacy_uid],
    )
    .unwrap();
    db.execute(
        "INSERT INTO attachment_thumbnails(attachment_id,mime,width,height,bytes,created_at)
         VALUES('22222222-2222-4222-8222-222222222222','image/png',4,3,X'89504E47',1700000003)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO messages(scope,channel,uid,nickname,text,attachment_id,created_at)
         VALUES('channel','lobby',?1,'旧成员','大厅旧消息',NULL,1700000001)",
        [&legacy_uid],
    )
    .unwrap();
    db.execute(
        "INSERT INTO messages(scope,channel,uid,nickname,text,attachment_id,created_at)
         VALUES('channel','lobby',?1,'旧成员','附件旧消息','11111111-1111-4111-8111-111111111111',1700000002)",
        [&legacy_uid],
    )
    .unwrap();
    db.execute(
        "INSERT INTO messages(scope,channel,uid,nickname,text,attachment_id,created_at)
         VALUES('channel','legacy-text',?1,'旧成员','文字旧消息','22222222-2222-4222-8222-222222222222',1700000004)",
        [&legacy_uid],
    )
    .unwrap();
    db.execute(
        "INSERT INTO messages(scope,channel,uid,nickname,text,attachment_id,created_at)
         VALUES('server',NULL,?1,'旧成员','服务器旧消息',NULL,1700000005)",
        [&legacy_uid],
    )
    .unwrap();
    db.execute(
        "INSERT INTO files(id,channel,name,directory,size,ready,created)
         VALUES('33333333-3333-4333-8333-333333333333','legacy-text','keep.txt','/',4,1,1700000006)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO folders(channel,path,parent,name) VALUES('legacy-text','/old','/','old')",
        [],
    )
    .unwrap();
    for (id, bytes) in OBJECTS {
        std::fs::write(files_root.join(id), bytes).unwrap();
    }
    db.pragma_update(None, "user_version", 18).unwrap();
    let tables = table_snapshot(&db);
    let config = config_rows_from(&db);
    drop(db);
    V18Fixture {
        path,
        files_root,
        tables,
        config,
        legacy_uid,
    }
}

fn expected_config(fixture: &V18Fixture, kind: &str) -> BTreeMap<String, String> {
    let mut expected = fixture.config.clone();
    expected.remove("default_channel");
    if kind == "text" {
        expected.insert("default_text_channel".to_owned(), "legacy-text".to_owned());
    } else {
        expected.insert("default_voice_channel".to_owned(), "lobby".to_owned());
    }
    expected
}

async fn assert_migrated_fixture(fixture: &V18Fixture, kind: &str) {
    let store = Store::open(&fixture.path).unwrap();
    assert_eq!(version(&fixture.path), 19);
    if kind == "text" {
        assert_eq!(
            store.default_text_channel().await.unwrap().as_deref(),
            Some("legacy-text")
        );
        assert_eq!(store.default_voice_channel().await.unwrap(), None);
        assert_eq!(store.default_channel().await.unwrap(), "legacy-text");
    } else {
        assert_eq!(
            store.default_voice_channel().await.unwrap().as_deref(),
            Some("lobby")
        );
        assert_eq!(store.default_text_channel().await.unwrap(), None);
        assert_eq!(store.default_channel().await.unwrap(), "lobby");
    }
    let channels = store.channels().await.unwrap();
    assert_eq!(channels.len(), 3);
    let by_id = |id: &str| channels.iter().find(|channel| channel.id == id).unwrap();
    let legacy_text = by_id("legacy-text");
    let lobby = by_id("lobby");
    let legacy_voice = by_id("legacy-voice");
    assert_eq!(legacy_text.name, "旧文字");
    assert_eq!(legacy_text.kind, ChannelKind::Text);
    assert_eq!(legacy_text.lifetime, ChannelLifetime::Permanent);
    assert_eq!(lobby.name, "大厅");
    assert_eq!(lobby.kind, ChannelKind::Voice);
    assert_eq!(legacy_voice.kind, ChannelKind::Voice);
    assert_eq!(legacy_text.is_default, kind == "text");
    assert_eq!(legacy_text.is_default_text, kind == "text");
    assert!(!legacy_text.is_default_voice);
    assert_eq!(lobby.is_default, kind == "voice");
    assert_eq!(lobby.is_default_voice, kind == "voice");
    assert!(!lobby.is_default_text);
    assert!(!legacy_voice.is_default);
    assert!(!legacy_voice.is_default_text);
    assert!(!legacy_voice.is_default_voice);
    assert_eq!(
        store.default_text_channel().await.unwrap().as_deref(),
        (kind == "text").then_some("legacy-text")
    );
    assert_eq!(
        store.default_voice_channel().await.unwrap().as_deref(),
        (kind == "voice").then_some("lobby")
    );
    drop(store);

    // Every pre-existing row and object byte is identical; only config
    // default keys and the version marker changed.
    assert_eq!(snapshot(&fixture.path), fixture.tables);
    assert_eq!(config_rows(&fixture.path), expected_config(fixture, kind));
    assert_objects(&fixture.files_root);
}

#[tokio::test]
async fn fresh_v19_seeds_both_default_channels_and_reopen_is_idempotent() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("fresh.sqlite3");
    let store = Store::open(&path).unwrap();
    assert_eq!(version(&path), 19);

    let db = Connection::open(&path).unwrap();
    let rows: Vec<(String, String, String, String, i64)> = db
        .prepare("SELECT id,name,kind,lifetime,position FROM channels ORDER BY position,rowid")
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![
            (
                "lobby-text".to_owned(),
                "大厅".to_owned(),
                "text".to_owned(),
                "permanent".to_owned(),
                0
            ),
            (
                "lobby-voice".to_owned(),
                "语音大厅".to_owned(),
                "voice".to_owned(),
                "permanent".to_owned(),
                0
            ),
        ]
    );
    let config = config_rows_from(&db);
    assert_eq!(
        config.get("default_text_channel").map(String::as_str),
        Some("lobby-text")
    );
    assert_eq!(
        config.get("default_voice_channel").map(String::as_str),
        Some("lobby-voice")
    );
    assert!(!config.contains_key("default_channel"));
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM channel_group_members WHERE channel IN ('lobby-text','lobby-voice')",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0,
        "fresh default seeds rely on the default channel group, not explicit rows"
    );
    drop(db);

    assert_eq!(
        store.default_text_channel().await.unwrap().as_deref(),
        Some("lobby-text")
    );
    assert_eq!(
        store.default_voice_channel().await.unwrap().as_deref(),
        Some("lobby-voice")
    );
    assert_eq!(store.default_channel().await.unwrap(), "lobby-voice");
    let channels = store.channels().await.unwrap();
    let text = channels.iter().find(|c| c.id == "lobby-text").unwrap();
    let voice = channels.iter().find(|c| c.id == "lobby-voice").unwrap();
    assert!(text.is_default_text && !text.is_default_voice && !text.is_default);
    assert!(voice.is_default_voice && !voice.is_default_text && voice.is_default);
    assert_eq!(text.kind, ChannelKind::Text);
    assert_eq!(voice.kind, ChannelKind::Voice);
    assert!(!text.password_required && !voice.password_required);
    drop(store);

    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.channels().await.unwrap().len(), 2);
    assert_eq!(reopened.default_channel().await.unwrap(), "lobby-voice");
    assert_eq!(
        reopened.default_text_channel().await.unwrap().as_deref(),
        Some("lobby-text")
    );
    assert_eq!(version(&path), 19);
}

#[tokio::test]
async fn v18_voice_default_lobby_maps_to_default_voice_and_preserves_every_row() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = build_v18_fixture(&temp, "voice").await;
    assert_eq!(version(&fixture.path), 18);
    assert!(!fixture.legacy_uid.is_empty());
    assert_migrated_fixture(&fixture, "voice").await;
}

#[tokio::test]
async fn v18_text_default_maps_to_default_text_without_auto_picking_voice() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = build_v18_fixture(&temp, "text").await;
    assert_eq!(version(&fixture.path), 18);
    assert_migrated_fixture(&fixture, "text").await;
}

#[tokio::test]
async fn v19_migration_failure_rolls_back_config_and_version() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = build_v18_fixture(&temp, "voice").await;
    {
        let db = Connection::open(&fixture.path).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_v19_default_split BEFORE DELETE ON config
             WHEN OLD.key='default_channel'
             BEGIN SELECT RAISE(ABORT,'test-only v19 failure'); END;",
        )
        .unwrap();
    }
    let error = match Store::open(&fixture.path) {
        Ok(_) => panic!("v19 migration unexpectedly succeeded with its final config write blocked"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("test-only v19 failure"),
        "failure should come from the v19 migration transaction: {error:#}"
    );
    {
        let db = Connection::open(&fixture.path).unwrap();
        assert_eq!(version(&fixture.path), 18);
        assert_eq!(config_rows_from(&db), fixture.config);
        assert_eq!(table_snapshot(&db), fixture.tables);
        assert!(config_rows_from(&db).contains_key("default_channel"));
        assert!(!config_rows_from(&db).contains_key("default_voice_channel"));
        assert!(!config_rows_from(&db).contains_key("default_text_channel"));
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM channels", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            3
        );
    }
    assert_objects(&fixture.files_root);

    {
        let db = Connection::open(&fixture.path).unwrap();
        db.execute_batch("DROP TRIGGER fail_v19_default_split;")
            .unwrap();
    }
    assert_migrated_fixture(&fixture, "voice").await;
}

#[tokio::test]
async fn v18_and_v19_backups_restore_defaults_rows_and_objects() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = build_v18_fixture(&temp, "voice").await;

    // A pre-upgrade backup is the rollback material: raw v18 version and old
    // default key survive unchanged, together with all rows and objects.
    let pre_backup = temp.path().join("pre-v19-backup.sqlite3");
    Store::backup(&fixture.path, &pre_backup).unwrap();
    {
        let db = Connection::open(&pre_backup).unwrap();
        assert_eq!(version(&pre_backup), 18);
        assert_eq!(config_rows_from(&db), fixture.config);
        assert_eq!(table_snapshot(&db), fixture.tables);
    }
    assert_objects(&PathBuf::from(format!("{}.files", pre_backup.display())));

    assert_migrated_fixture(&fixture, "voice").await;

    // A post-upgrade backup restores the split defaults, flags and data.
    let post_backup = temp.path().join("post-v19-backup.sqlite3");
    Store::backup(&fixture.path, &post_backup).unwrap();
    {
        let db = Connection::open(&post_backup).unwrap();
        assert_eq!(version(&post_backup), 19);
        assert_eq!(config_rows_from(&db), expected_config(&fixture, "voice"));
        assert_eq!(table_snapshot(&db), fixture.tables);
    }
    assert_objects(&PathBuf::from(format!("{}.files", post_backup.display())));
    let restored = Store::open(&post_backup).unwrap();
    assert_eq!(
        restored.default_voice_channel().await.unwrap().as_deref(),
        Some("lobby")
    );
    assert_eq!(restored.default_text_channel().await.unwrap(), None);
    assert_eq!(restored.default_channel().await.unwrap(), "lobby");
    let channels = restored.channels().await.unwrap();
    assert_eq!(channels.len(), 3);
    assert!(channels
        .iter()
        .any(|channel| channel.id == "lobby" && channel.is_default_voice));
}
