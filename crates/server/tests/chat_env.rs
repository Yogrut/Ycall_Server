//! `YCALL_CHAT_*` variables are process-wide. Every scenario lives in this one
//! test in its own test binary so no other test can observe the mutated
//! environment, and the environment is restored even when an assertion panics.

use rusqlite::{Connection, OptionalExtension};
use std::path::Path;
use ycall_server::{
    protocol::{ChatSettings, TextRetention},
    store::Store,
};

const CHAT_ENV_KEYS: [&str; 5] = [
    "YCALL_CHAT_ATTACHMENT_MAX_BYTES",
    "YCALL_CHAT_TEXT_RETENTION_MODE",
    "YCALL_CHAT_TEXT_RETENTION_DAYS",
    "YCALL_CHAT_TEXT_RETENTION_RECENT",
    "YCALL_CHAT_ATTACHMENT_RETENTION_DAYS",
];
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

struct EnvGuard;

impl EnvGuard {
    fn clean() -> Self {
        clear_chat_env();
        Self
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        clear_chat_env();
    }
}

fn clear_chat_env() {
    for key in CHAT_ENV_KEYS {
        std::env::remove_var(key);
    }
}

fn set_chat_env(pairs: &[(&str, &str)]) {
    clear_chat_env();
    for (key, value) in pairs {
        std::env::set_var(key, value);
    }
}

fn user_version(db: &Connection) -> u32 {
    db.pragma_query_value(None, "user_version", |row| row.get(0))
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

fn has_column(db: &Connection, table: &str, column: &str) -> bool {
    db.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name=?1)"),
        [column],
        |row| row.get(0),
    )
    .unwrap()
}

fn assert_columns(db: &Connection, table: &str, expected: &[&str]) {
    let actual: Vec<String> = db
        .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        actual,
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

fn saved_chat_settings(path: &Path) -> ChatSettings {
    let db = Connection::open(path).unwrap();
    let raw = chat_settings_row(&db).expect("chat_settings row must exist after migration");
    serde_json::from_str(&raw).unwrap()
}

/// Turn a freshly opened v17 database into the exact v16 shape minus the
/// chat settings row: no v17 tables/columns/indexes and no seeded settings.
fn downgrade_to_unseeded_v16(path: &Path) {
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
         DELETE FROM config WHERE key IN ('chat_settings','chat_last_created_at');
         DELETE FROM config WHERE key IN ('default_text_channel','default_voice_channel');
         DELETE FROM channels WHERE id IN ('lobby-text','lobby-voice');
         INSERT OR IGNORE INTO channels(id,name,kind,lifetime,position) VALUES('lobby','大厅','voice','permanent',0);
         INSERT OR REPLACE INTO config(key,value) VALUES('default_channel','lobby');
         PRAGMA user_version=16;",
    )
    .unwrap();
    assert_eq!(user_version(&db), 16);
    assert_columns(&db, "attachments", &V16_ATTACHMENT_COLUMNS);
    assert!(!has_table(&db, "messages"));
    assert!(!has_table(&db, "attachment_thumbnails"));
    assert!(!has_column(&db, "attachments", "legacy"));
    assert!(chat_settings_row(&db).is_none());
}

#[tokio::test]
async fn chat_environment_seeds_only_the_first_v17_migration_and_invalid_values_roll_back() {
    let _env = EnvGuard::clean();
    let temp = tempfile::tempdir().unwrap();

    // 1. Without overrides, the documented defaults are persisted on first open.
    let defaults_path = temp.path().join("defaults.sqlite3");
    let store = Store::open(&defaults_path).unwrap();
    let defaults = store.chat_settings().await.unwrap();
    assert_eq!(defaults, ChatSettings::default());
    assert_eq!(defaults.attachment_max_bytes, 25 * 1024 * 1024);
    assert_eq!(defaults.text_retention, TextRetention::Keep);
    assert_eq!(defaults.attachment_retention_days, 30);
    drop(store);
    assert_eq!(user_version(&Connection::open(&defaults_path).unwrap()), 19);
    assert_eq!(saved_chat_settings(&defaults_path), ChatSettings::default());

    // 2. A v16 database without a chat_settings row takes its initial v17 values
    //    from the environment during the upgrade transaction.
    let custom_path = temp.path().join("custom.sqlite3");
    drop(Store::open(&custom_path).unwrap());
    downgrade_to_unseeded_v16(&custom_path);
    set_chat_env(&[
        ("YCALL_CHAT_ATTACHMENT_MAX_BYTES", "1048576"),
        ("YCALL_CHAT_TEXT_RETENTION_MODE", "days"),
        ("YCALL_CHAT_TEXT_RETENTION_DAYS", "7"),
        ("YCALL_CHAT_ATTACHMENT_RETENTION_DAYS", "0"),
    ]);
    let store = Store::open(&custom_path).unwrap();
    let custom = store.chat_settings().await.unwrap();
    assert_eq!(
        custom,
        ChatSettings {
            attachment_max_bytes: 1_048_576,
            text_retention: TextRetention::Days { days: 7 },
            attachment_retention_days: 0,
        }
    );
    drop(store);
    assert_eq!(user_version(&Connection::open(&custom_path).unwrap()), 19);
    assert_eq!(saved_chat_settings(&custom_path), custom);

    // 3. Once the row exists, changed environment values never overwrite it.
    set_chat_env(&[
        ("YCALL_CHAT_ATTACHMENT_MAX_BYTES", "2097152"),
        ("YCALL_CHAT_TEXT_RETENTION_MODE", "recent_per_channel"),
        ("YCALL_CHAT_TEXT_RETENTION_RECENT", "250"),
        ("YCALL_CHAT_ATTACHMENT_RETENTION_DAYS", "5"),
    ]);
    let store = Store::open(&custom_path).unwrap();
    assert_eq!(store.chat_settings().await.unwrap(), custom);
    drop(store);
    assert_eq!(saved_chat_settings(&custom_path), custom);

    // Invalid environment values are not even parsed when the database already
    // owns the saved settings.
    set_chat_env(&[
        ("YCALL_CHAT_ATTACHMENT_MAX_BYTES", "1"),
        ("YCALL_CHAT_TEXT_RETENTION_MODE", "unknown"),
    ]);
    let store = Store::open(&custom_path).unwrap();
    assert_eq!(store.chat_settings().await.unwrap(), custom);
    drop(store);
    assert_eq!(saved_chat_settings(&custom_path), custom);

    // 4. An invalid environment on an unseeded v16 database fails the upgrade.
    //    Every DDL statement of the migration must roll back with it.
    set_chat_env(&[]);
    let invalid_path = temp.path().join("invalid.sqlite3");
    drop(Store::open(&invalid_path).unwrap());
    downgrade_to_unseeded_v16(&invalid_path);
    let invalid_cases: &[&[(&str, &str)]] = &[
        &[("YCALL_CHAT_ATTACHMENT_MAX_BYTES", "1")],
        &[("YCALL_CHAT_ATTACHMENT_MAX_BYTES", "1073741825")],
        &[("YCALL_CHAT_ATTACHMENT_MAX_BYTES", "not-a-number")],
        &[("YCALL_CHAT_TEXT_RETENTION_MODE", "days")],
        &[
            ("YCALL_CHAT_TEXT_RETENTION_MODE", "days"),
            ("YCALL_CHAT_TEXT_RETENTION_DAYS", "0"),
        ],
        &[
            ("YCALL_CHAT_TEXT_RETENTION_MODE", "days"),
            ("YCALL_CHAT_TEXT_RETENTION_DAYS", "3651"),
        ],
        &[("YCALL_CHAT_TEXT_RETENTION_MODE", "recent_per_channel")],
        &[
            ("YCALL_CHAT_TEXT_RETENTION_MODE", "recent_per_channel"),
            ("YCALL_CHAT_TEXT_RETENTION_RECENT", "0"),
        ],
        &[
            ("YCALL_CHAT_TEXT_RETENTION_MODE", "recent_per_channel"),
            ("YCALL_CHAT_TEXT_RETENTION_RECENT", "1000001"),
        ],
        &[("YCALL_CHAT_TEXT_RETENTION_MODE", "unknown")],
        &[("YCALL_CHAT_ATTACHMENT_RETENTION_DAYS", "3651")],
    ];
    for pairs in invalid_cases {
        set_chat_env(pairs);
        let result = Store::open(&invalid_path);
        assert!(
            result.is_err(),
            "invalid chat environment was accepted: {pairs:?}"
        );
        let db = Connection::open(&invalid_path).unwrap();
        assert_eq!(user_version(&db), 16, "{pairs:?}");
        assert_columns(&db, "attachments", &V16_ATTACHMENT_COLUMNS);
        assert!(!has_table(&db, "messages"), "{pairs:?}");
        assert!(!has_table(&db, "attachment_thumbnails"), "{pairs:?}");
        assert!(!has_column(&db, "attachments", "legacy"), "{pairs:?}");
        assert!(!has_column(&db, "attachments", "kind"), "{pairs:?}");
        assert!(!has_column(&db, "attachments", "mime"), "{pairs:?}");
        assert!(
            chat_settings_row(&db).is_none(),
            "failed upgrade must not persist chat_settings: {pairs:?}"
        );
    }

    // 5. Clearing the environment lets the same database migrate with defaults.
    set_chat_env(&[]);
    let store = Store::open(&invalid_path).unwrap();
    assert_eq!(
        store.chat_settings().await.unwrap(),
        ChatSettings::default()
    );
    drop(store);
    {
        let db = Connection::open(&invalid_path).unwrap();
        assert_eq!(user_version(&db), 19);
        assert!(has_table(&db, "messages"));
        assert!(has_table(&db, "attachment_thumbnails"));
        assert!(has_column(&db, "attachments", "legacy"));
    }
    assert_eq!(saved_chat_settings(&invalid_path), ChatSettings::default());

    // 6. `recent_per_channel` is seeded too; unspecified fields keep defaults.
    let recent_path = temp.path().join("recent.sqlite3");
    drop(Store::open(&recent_path).unwrap());
    downgrade_to_unseeded_v16(&recent_path);
    set_chat_env(&[
        ("YCALL_CHAT_TEXT_RETENTION_MODE", "recent_per_channel"),
        ("YCALL_CHAT_TEXT_RETENTION_RECENT", "250"),
    ]);
    let store = Store::open(&recent_path).unwrap();
    let recent = store.chat_settings().await.unwrap();
    assert_eq!(
        recent,
        ChatSettings {
            attachment_max_bytes: 25 * 1024 * 1024,
            text_retention: TextRetention::RecentPerChannel { limit: 250 },
            attachment_retention_days: 30,
        }
    );
    drop(store);
    assert_eq!(saved_chat_settings(&recent_path), recent);
}
