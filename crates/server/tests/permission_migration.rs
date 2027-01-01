//! v18 default-permission migration and fresh-install seed coverage.

use base64::{engine::general_purpose::STANDARD, Engine};
use p256::ecdsa::SigningKey;
use rusqlite::{params, Connection};
use std::path::Path;
use ycall_server::{
    permissions::{Capability, ALL},
    protocol::Permissions,
    store::{AdminActor, Store},
};

const BASIC_JSON: &str =
    r#"["view_channel","subscribe","join_voice","read_messages","list_files"]"#;
const OLD_GUEST_JSON: &str =
    r#"["view_channel","subscribe","join_voice","read_messages","list_files","download","text"]"#;

fn public_key() -> String {
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes())
}

fn capabilities(db: &Connection, id: &str) -> String {
    db.query_row(
        "SELECT capabilities FROM permission_groups WHERE id=?1",
        [id],
        |row| row.get(0),
    )
    .unwrap()
}

fn set_capabilities(db: &Connection, id: &str, raw: &str) {
    db.execute(
        "UPDATE permission_groups SET capabilities=?2 WHERE id=?1",
        params![id, raw],
    )
    .unwrap();
}

fn guest_audit_count(db: &Connection) -> i64 {
    db.query_row(
        "SELECT COUNT(*) FROM audit WHERE actor='migration' AND action='guest_default_permissions' AND target='server-guests'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn other_groups(db: &Connection) -> Vec<String> {
    db.prepare(
        "SELECT id||':'||kind||':'||name||':'||protected||':'||capabilities||':'||assignable
         FROM permission_groups WHERE id<>'server-guests' ORDER BY id",
    )
    .unwrap()
    .query_map([], |row| row.get(0))
    .unwrap()
    .collect::<rusqlite::Result<Vec<_>>>()
    .unwrap()
}

fn version(path: &Path) -> u32 {
    Connection::open(path)
        .unwrap()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

fn all_permissions() -> Permissions {
    Permissions {
        speak: true,
        text: true,
        attach_files: true,
        upload: true,
        download: true,
        delete_files: true,
    }
}

#[tokio::test]
async fn fresh_v19_database_seeds_only_the_voice_read_baseline_for_guests() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("fresh.db");
    let store = Store::open(&path).unwrap();
    assert_eq!(version(&path), 19);
    {
        let db = Connection::open(&path).unwrap();
        assert_eq!(capabilities(&db, "server-guests"), BASIC_JSON);
        assert_eq!(capabilities(&db, "channel-guests"), r#"["speak"]"#);
        assert_eq!(capabilities(&db, "server-members"), "[]");
        assert_eq!(
            guest_audit_count(&db),
            1,
            "fresh v18 seed narrows the historical standard guest defaults with an audit record"
        );
        assert!(db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM config WHERE key='hardening_settings')",
                [],
                |row| row.get::<_, bool>(0)
            )
            .unwrap());
    }

    let admin_key = public_key();
    let admin_uid = store.init_admin(admin_key).await.unwrap();
    let admin = store.access(admin_uid).await.unwrap();
    assert!(admin.admin);
    assert!(ALL.iter().all(|cap| admin.can(*cap, Some("lobby-voice"))));
    assert_eq!(admin.permissions("lobby-voice"), all_permissions());

    let member_uid = store
        .authenticate(public_key(), String::new())
        .await
        .unwrap()
        .uid;
    let member = store.access(member_uid).await.unwrap();
    assert!(!member.admin);
    // The channel-guests fallback grants Speak; everything else beyond BASIC
    // (Text/Download/Upload/AttachFiles/DeleteFiles) is absent.
    assert_eq!(member.permissions("lobby-voice"), Permissions::default());
    assert!(!member.server.contains(&Capability::Text));
    assert!(!member.server.contains(&Capability::Download));
    assert!(!member.server.contains(&Capability::Upload));
    assert!(!member.server.contains(&Capability::AttachFiles));
    assert!(member.server.contains(&Capability::ReadMessages));
    assert_eq!(member.permissions("lobby-text"), Permissions::default());
    let channels = store.channels().await.unwrap();
    assert_eq!(channels.len(), 2);
    assert!(channels
        .iter()
        .any(|channel| channel.id == "lobby-text" && channel.is_default_text));
    assert!(channels
        .iter()
        .any(|channel| channel.id == "lobby-voice" && channel.is_default_voice));
}

#[tokio::test]
async fn v17_standard_guest_set_is_narrowed_atomically_with_audit_others_untouched() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("standard.db");
    let store = Store::open(&path).unwrap();
    let admin_uid = store.init_admin(public_key()).await.unwrap();
    let member_uid = store
        .authenticate(public_key(), String::new())
        .await
        .unwrap()
        .uid;
    drop(store);

    let (other_before, custom_group_before, old_order) = {
        let db = Connection::open(&path).unwrap();
        // The comparison is set-based: a standard group stored in a different
        // order still matches the historical default set.
        let old_order = r#"["text","download","view_channel","subscribe","join_voice","read_messages","list_files"]"#;
        set_capabilities(&db, "server-guests", old_order);
        // Another group with the same old set must not be changed; only the
        // built-in default guest group is in scope.
        db.execute(
            "INSERT INTO permission_groups(id,kind,name,protected,capabilities,assignable)
             VALUES('copy-of-guests','server','Copy',0,?1,'[]')",
            [OLD_GUEST_JSON],
        )
        .unwrap();
        set_capabilities(
            &db,
            "channel-creators",
            r#"["view_channel","speak","edit_name","text"]"#,
        );
        db.execute("DELETE FROM config WHERE key IN ('hardening_settings')", [])
            .unwrap();
        db.execute(
            "DELETE FROM audit WHERE action='guest_default_permissions'",
            [],
        )
        .unwrap();
        db.pragma_update(None, "user_version", 17).unwrap();
        (
            other_groups(&db),
            capabilities(&db, "copy-of-guests"),
            old_order,
        )
    };
    assert_eq!(version(&path), 17);
    {
        let db = Connection::open(&path).unwrap();
        assert_eq!(guest_audit_count(&db), 0);
    }

    let store = Store::open(&path).unwrap();
    assert_eq!(version(&path), 19);
    {
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            capabilities(&db, "server-guests"),
            BASIC_JSON,
            "old standard set {old_order} must become the exact BASIC baseline"
        );
        assert_eq!(capabilities(&db, "copy-of-guests"), custom_group_before);
        assert_eq!(other_groups(&db), other_before);
        assert_eq!(guest_audit_count(&db), 1);
        let (actor, action, target): (String, String, String) = db
            .query_row(
                "SELECT actor,action,target FROM audit WHERE action='guest_default_permissions'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (actor.as_str(), action.as_str(), target.as_str()),
            ("migration", "guest_default_permissions", "server-guests")
        );
    }

    let admin = store.access(admin_uid).await.unwrap();
    assert!(admin.admin);
    assert_eq!(admin.permissions("lobby"), all_permissions());
    let member = store.access(member_uid).await.unwrap();
    assert_eq!(member.permissions("lobby"), Permissions::default());
    assert!(!member.server.contains(&Capability::Text));
    assert!(!member.server.contains(&Capability::Download));
}

#[tokio::test]
async fn customized_guest_group_is_left_untouched_and_not_audited() {
    for (index, custom) in [
        r#"["view_channel","subscribe","join_voice","read_messages","list_files","download","text","attach_files"]"#,
        r#"["view_channel","subscribe","join_voice","read_messages","list_files","download"]"#,
        r#"["view_channel","subscribe","join_voice","read_messages","list_files","download","text","move_members"]"#,
    ]
    .into_iter()
    .enumerate()
    {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(format!("custom-{index}.db"));
        let store = Store::open(&path).unwrap();
        let admin_uid = store.init_admin(public_key()).await.unwrap();
        drop(store);
        let other_before = {
            let db = Connection::open(&path).unwrap();
            set_capabilities(&db, "server-guests", custom);
            db.execute(
                "DELETE FROM config WHERE key IN ('hardening_settings')",
                [],
            )
            .unwrap();
            db.execute(
                "DELETE FROM audit WHERE action='guest_default_permissions'",
                [],
            )
            .unwrap();
            db.pragma_update(None, "user_version", 17).unwrap();
            other_groups(&db)
        };
        let store = Store::open(&path).unwrap();
        assert_eq!(version(&path), 19);
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            capabilities(&db, "server-guests"),
            custom,
            "customized server-guests must be preserved byte-for-byte"
        );
        assert_eq!(other_groups(&db), other_before);
        assert_eq!(
            guest_audit_count(&db),
            0,
            "no downgrade audit for customized guest groups"
        );
        let admin = store.access(admin_uid).await.unwrap();
        assert!(admin.admin);
        assert_eq!(admin.permissions("lobby"), all_permissions());
    }
}

#[tokio::test]
async fn v18_permission_change_failure_rolls_back_settings_and_version() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("rollback.db");
    let store = Store::open(&path).unwrap();
    let admin_uid = store.init_admin(public_key()).await.unwrap();
    drop(store);
    {
        let db = Connection::open(&path).unwrap();
        set_capabilities(&db, "server-guests", OLD_GUEST_JSON);
        db.execute("DELETE FROM config WHERE key IN ('hardening_settings')", [])
            .unwrap();
        db.execute(
            "DELETE FROM audit WHERE action='guest_default_permissions'",
            [],
        )
        .unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_guest_downgrade BEFORE UPDATE ON permission_groups
             WHEN OLD.id='server-guests'
             BEGIN SELECT RAISE(ABORT,'test-only guest downgrade failure'); END;",
        )
        .unwrap();
        db.pragma_update(None, "user_version", 17).unwrap();
    }
    assert!(Store::open(&path).is_err());
    {
        let db = Connection::open(&path).unwrap();
        assert_eq!(version(&path), 17);
        assert_eq!(capabilities(&db, "server-guests"), OLD_GUEST_JSON);
        assert_eq!(guest_audit_count(&db), 0);
        assert!(
            !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM config WHERE key='hardening_settings')",
                [],
                |row| row.get::<_, bool>(0)
            )
            .unwrap(),
            "v18 settings seed must roll back with the failed permission change"
        );
    }
    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DROP TRIGGER fail_guest_downgrade;")
            .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(version(&path), 19);
    {
        let db = Connection::open(&path).unwrap();
        assert_eq!(capabilities(&db, "server-guests"), BASIC_JSON);
        assert_eq!(guest_audit_count(&db), 1);
        assert!(db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM config WHERE key='hardening_settings')",
                [],
                |row| row.get::<_, bool>(0)
            )
            .unwrap());
    }
    let admin = store.access(admin_uid).await.unwrap();
    assert!(admin.admin);
    assert_eq!(admin.permissions("lobby"), all_permissions());
    // A subsequent normal open is idempotent.
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(version(&path), 19);
    {
        let db = Connection::open(&path).unwrap();
        assert_eq!(capabilities(&db, "server-guests"), BASIC_JSON);
        assert_eq!(guest_audit_count(&db), 1);
    }
    drop(reopened);
}

#[tokio::test]
async fn v18_migration_keeps_other_admin_paths_authorized_after_standard_downgrade() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("admin.db");
    let store = Store::open(&path).unwrap();
    let admin_uid = store.init_admin(public_key()).await.unwrap();
    drop(store);
    {
        let db = Connection::open(&path).unwrap();
        set_capabilities(&db, "server-guests", OLD_GUEST_JSON);
        db.execute("DELETE FROM config WHERE key IN ('hardening_settings')", [])
            .unwrap();
        db.execute(
            "DELETE FROM audit WHERE action='guest_default_permissions'",
            [],
        )
        .unwrap();
        db.pragma_update(None, "user_version", 17).unwrap();
    }
    let store = Store::open(&path).unwrap();
    // Admin authority comes from identities.admin, not from a mutable group row.
    assert!(store.identity(admin_uid.clone()).await.unwrap().admin);
    assert!(store
        .authorize(
            AdminActor::Identity(admin_uid.clone()),
            Capability::Upload,
            Some("lobby".into())
        )
        .await
        .is_ok());
    let access = store.access(admin_uid).await.unwrap();
    assert!(access.admin);
    assert_eq!(access.permissions("lobby"), all_permissions());
    // Non-admin management/upload checks still fail.
    let member = store
        .authenticate(public_key(), String::new())
        .await
        .unwrap()
        .uid;
    assert!(store
        .authorize(
            AdminActor::Identity(member.clone()),
            Capability::Upload,
            Some("lobby".into())
        )
        .await
        .is_err());
    assert!(!store
        .access(member)
        .await
        .unwrap()
        .can(Capability::AttachFiles, Some("lobby")));
}
