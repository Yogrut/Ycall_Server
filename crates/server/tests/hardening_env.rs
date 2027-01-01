//! `YCALL_QUOTA_*`, `YCALL_TRANSFER_*` and `YCALL_MESSAGE_RATE_*` are
//! process-wide. Every scenario lives in this single test in its own binary so
//! no parallel test can observe the mutated environment.

use base64::{engine::general_purpose::STANDARD, Engine};
use p256::ecdsa::SigningKey;
use rusqlite::Connection;
use std::path::Path;
use ycall_server::{
    protocol::{HardeningSettings, MessageRateSettings, QuotaSettings, TransferSettings},
    store::Store,
};

const ENV_KEYS: [&str; 6] = [
    "YCALL_QUOTA_MAX_TOTAL_BYTES",
    "YCALL_QUOTA_MIN_FREE_BYTES",
    "YCALL_TRANSFER_MAX_PER_USER",
    "YCALL_TRANSFER_MAX_DURATION_SECONDS",
    "YCALL_MESSAGE_RATE_BURST",
    "YCALL_MESSAGE_RATE_PER_SECOND",
];
const OLD_GUEST_JSON: &str =
    r#"["view_channel","subscribe","join_voice","read_messages","list_files","download","text"]"#;
const BASIC_JSON: &str =
    r#"["view_channel","subscribe","join_voice","read_messages","list_files"]"#;

struct EnvGuard;
impl EnvGuard {
    fn clean() -> Self {
        clear_env();
        Self
    }
}
impl Drop for EnvGuard {
    fn drop(&mut self) {
        clear_env();
    }
}
fn clear_env() {
    for key in ENV_KEYS {
        std::env::remove_var(key);
    }
}
fn set_env(pairs: &[(&str, &str)]) {
    clear_env();
    for (key, value) in pairs {
        std::env::set_var(key, value);
    }
}
fn version(path: &Path) -> u32 {
    Connection::open(path)
        .unwrap()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}
fn hardening_row(path: &Path) -> Option<String> {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT value FROM config WHERE key='hardening_settings'",
            [],
            |row| row.get(0),
        )
        .ok()
}
fn guest_caps(path: &Path) -> String {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT capabilities FROM permission_groups WHERE id='server-guests'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}
fn guest_audit_count(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM audit WHERE actor='migration' AND action='guest_default_permissions' AND target='server-guests'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// Build a realistic v17 database: old standard guests, no hardening row and
/// no v18 audit record, plus one identity and one retained channel-file row.
async fn seed_v17(path: &Path) -> String {
    let store = Store::open(path).unwrap();
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let uid = store.authenticate(public, String::new()).await.unwrap().uid;
    drop(store);
    let db = Connection::open(path).unwrap();
    db.execute(
        "UPDATE permission_groups SET capabilities=?1 WHERE id='server-guests'",
        [OLD_GUEST_JSON],
    )
    .unwrap();
    db.execute("DELETE FROM config WHERE key IN ('hardening_settings')", [])
        .unwrap();
    db.execute(
        "DELETE FROM audit WHERE action='guest_default_permissions'",
        [],
    )
    .unwrap();
    db.execute_batch(
        "DELETE FROM config WHERE key IN ('default_text_channel','default_voice_channel');
         DELETE FROM channels WHERE id IN ('lobby-text','lobby-voice');
         INSERT OR IGNORE INTO channels(id,name,kind,lifetime,position) VALUES('lobby','大厅','voice','permanent',0);
         INSERT OR REPLACE INTO config(key,value) VALUES('default_channel','lobby');",
    )
    .unwrap();
    db.execute(
        "INSERT INTO files(id,channel,directory,name,size,ready,created)
         VALUES('retained-file','lobby','/','retained.txt',4,1,1700000000)",
        [],
    )
    .unwrap();
    db.pragma_update(None, "user_version", 17).unwrap();
    assert_eq!(version(path), 17);
    assert_eq!(guest_caps(path), OLD_GUEST_JSON);
    assert!(hardening_row(path).is_none());
    assert_eq!(guest_audit_count(path), 0);
    uid
}

#[tokio::test]
async fn hardening_environment_seeds_only_on_first_v18_migration_and_rolls_back_cleanly() {
    let _env = EnvGuard::clean();
    let temp = tempfile::tempdir().unwrap();

    // 1. Fresh v18 installation reads the six environment variables as initial
    //    values; the guest seed is the new BASIC baseline.
    set_env(&[
        ("YCALL_QUOTA_MAX_TOTAL_BYTES", "123456789"),
        ("YCALL_QUOTA_MIN_FREE_BYTES", "0"),
        ("YCALL_TRANSFER_MAX_PER_USER", "3"),
        ("YCALL_TRANSFER_MAX_DURATION_SECONDS", "42"),
        ("YCALL_MESSAGE_RATE_BURST", "7"),
        ("YCALL_MESSAGE_RATE_PER_SECOND", "3"),
    ]);
    let fresh = temp.path().join("fresh.sqlite3");
    let store = Store::open(&fresh).unwrap();
    let expected = HardeningSettings {
        quota: QuotaSettings {
            max_total_bytes: 123_456_789,
            min_free_bytes: 0,
        },
        transfers: TransferSettings {
            max_per_user: 3,
            max_duration_seconds: 42,
        },
        message_rate: MessageRateSettings {
            burst: 7,
            per_second: 3,
        },
    };
    assert_eq!(store.hardening_settings().await.unwrap(), expected);
    assert_eq!(version(&fresh), 19);
    assert_eq!(guest_caps(&fresh), BASIC_JSON);
    assert_eq!(guest_audit_count(&fresh), 1);
    drop(store);

    // 2. A v17 database without a hardening row takes the environment values
    //    during the single v17 -> v18 transaction, even though env changed from
    //    the fresh-database values.
    clear_env();
    let upgraded = temp.path().join("upgraded.sqlite3");
    let uid = seed_v17(&upgraded).await;
    set_env(&[
        ("YCALL_QUOTA_MAX_TOTAL_BYTES", "2147483648"),
        ("YCALL_QUOTA_MIN_FREE_BYTES", "1048576"),
        ("YCALL_TRANSFER_MAX_PER_USER", "1"),
        ("YCALL_TRANSFER_MAX_DURATION_SECONDS", "0"),
        ("YCALL_MESSAGE_RATE_BURST", "10"),
        ("YCALL_MESSAGE_RATE_PER_SECOND", "5"),
    ]);
    let store = Store::open(&upgraded).unwrap();
    let upgraded_settings = HardeningSettings {
        quota: QuotaSettings {
            max_total_bytes: 2_147_483_648,
            min_free_bytes: 1_048_576,
        },
        transfers: TransferSettings {
            max_per_user: 1,
            max_duration_seconds: 0,
        },
        message_rate: MessageRateSettings {
            burst: 10,
            per_second: 5,
        },
    };
    assert_eq!(store.hardening_settings().await.unwrap(), upgraded_settings);
    assert_eq!(version(&upgraded), 19);
    assert_eq!(guest_caps(&upgraded), BASIC_JSON);
    assert_eq!(guest_audit_count(&upgraded), 1);
    assert_eq!(store.identity(uid.clone()).await.unwrap().uid, uid);
    assert_eq!(store.default_channel().await.unwrap(), "lobby");
    let retained: String = Connection::open(&upgraded)
        .unwrap()
        .query_row(
            "SELECT name FROM files WHERE id='retained-file' AND ready=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, "retained.txt");
    drop(store);

    // 3. Once the row exists, changing env (even to invalid values) neither
    //    overwrites it nor blocks opening the database.
    {
        let db = Connection::open(&upgraded).unwrap();
        db.pragma_update(None, "user_version", 17).unwrap();
    }
    set_env(&[
        ("YCALL_QUOTA_MAX_TOTAL_BYTES", "not-a-number"),
        ("YCALL_TRANSFER_MAX_PER_USER", "99"),
    ]);
    let store = Store::open(&upgraded).unwrap();
    assert_eq!(version(&upgraded), 19);
    assert_eq!(store.hardening_settings().await.unwrap(), upgraded_settings);
    assert_eq!(guest_audit_count(&upgraded), 1);
    assert_eq!(
        hardening_row(&upgraded)
            .map(|raw| serde_json::from_str::<HardeningSettings>(&raw).unwrap()),
        Some(upgraded_settings.clone())
    );
    drop(store);

    // 4. An invalid environment on an unseeded v17 database fails the whole
    //    v18 transaction: version, settings, permissions and audit are unchanged.
    clear_env();
    let invalid = temp.path().join("invalid.sqlite3");
    let invalid_uid = seed_v17(&invalid).await;
    let invalid_cases: &[&[(&str, &str)]] = &[
        &[("YCALL_QUOTA_MAX_TOTAL_BYTES", "9007199254740992")],
        &[("YCALL_QUOTA_MAX_TOTAL_BYTES", "-1")],
        &[("YCALL_QUOTA_MIN_FREE_BYTES", "not-a-number")],
        &[("YCALL_TRANSFER_MAX_PER_USER", "5")],
        &[("YCALL_TRANSFER_MAX_DURATION_SECONDS", "86401")],
        &[("YCALL_MESSAGE_RATE_BURST", "0")],
        &[("YCALL_MESSAGE_RATE_PER_SECOND", "101")],
    ];
    for pairs in invalid_cases {
        set_env(pairs);
        assert!(
            Store::open(&invalid).is_err(),
            "invalid hardening environment was accepted: {pairs:?}"
        );
        assert_eq!(version(&invalid), 17, "{pairs:?}");
        assert_eq!(guest_caps(&invalid), OLD_GUEST_JSON, "{pairs:?}");
        assert_eq!(guest_audit_count(&invalid), 0, "{pairs:?}");
        assert!(
            hardening_row(&invalid).is_none(),
            "rolled-back migration must not seed hardening_settings: {pairs:?}"
        );
        // Existing data remains intact after every failed attempt.
        let db = Connection::open(&invalid).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM identities WHERE uid=?1",
                [&invalid_uid],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    // 5. Clearing the environment lets the same database upgrade with defaults.
    clear_env();
    let store = Store::open(&invalid).unwrap();
    assert_eq!(version(&invalid), 19);
    assert_eq!(
        store.hardening_settings().await.unwrap(),
        HardeningSettings::default()
    );
    assert_eq!(guest_caps(&invalid), BASIC_JSON);
    assert_eq!(guest_audit_count(&invalid), 1);
    assert!(hardening_row(&invalid).is_some());

    // 6. Blank/whitespace environment values count as unset (fresh database).
    drop(store);
    set_env(&[
        ("YCALL_QUOTA_MAX_TOTAL_BYTES", "   "),
        ("YCALL_MESSAGE_RATE_BURST", ""),
    ]);
    let blank = temp.path().join("blank.sqlite3");
    let store = Store::open(&blank).unwrap();
    assert_eq!(
        store.hardening_settings().await.unwrap(),
        HardeningSettings::default()
    );
    drop(store);
    // A helper-only sanity check for persisted bytes after the migration.
    let raw = hardening_row(&blank).unwrap();
    assert_eq!(
        serde_json::from_str::<HardeningSettings>(&raw).unwrap(),
        HardeningSettings::default()
    );
}
