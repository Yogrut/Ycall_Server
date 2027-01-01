mod common;
mod legacy_fixture;
use common::TestPermissions;
use legacy_fixture::{install_legacy_lobby, reset_to_legacy_lobby};
use ycall_server::store::Store;

#[tokio::test]
async fn v6_migration_preserves_identity_and_existing_rights_without_granting_file_deletion() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ycall_server::{protocol::Permissions, store::AdminActor};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v6.sqlite3");
    let store = Store::open(&path).unwrap();
    let server = store.server_id().await.unwrap();
    let mut users = Vec::new();
    for _ in 0..2 {
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        users.push(
            store
                .authenticate(
                    STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()),
                    String::new(),
                )
                .await
                .unwrap(),
        );
    }
    let code = store.bootstrap_privilege_code().await.unwrap().unwrap();
    store
        .claim_privilege(users[0].uid.clone(), code)
        .await
        .unwrap();
    let rights = Permissions {
        speak: false,
        text: true,
        attach_files: false,
        upload: true,
        download: true,
        delete_files: false,
    };
    store
        .set_group_rights(AdminActor::Local, users[1].uid.clone(), rights.clone())
        .await
        .unwrap();
    reset_to_legacy_lobby(&path);
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("ALTER TABLE identities DROP COLUMN delete_files; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=6;")
        .unwrap();
    drop(db);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.server_id().await.unwrap(), server);
    let admin = store.identity(users[0].uid.clone()).await.unwrap();
    assert!(
        admin.admin
            && store.access(admin.uid.clone()).await.unwrap().can(
                ycall_server::permissions::Capability::DeleteFiles,
                Some("lobby")
            )
    );
    let member = store.identity(users[1].uid.clone()).await.unwrap();
    assert_eq!(member.uid, users[1].uid);
    let effective = store.access(member.uid).await.unwrap().permissions("lobby");
    assert!(effective.text && effective.upload && effective.download && !effective.delete_files);
    assert!(store.bootstrap_privilege_code().await.unwrap().is_none());
}
fn legacy_secret(path: &std::path::Path) -> Option<String> {
    use rusqlite::OptionalExtension;
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT value FROM config WHERE key='admin_password'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}
#[tokio::test]
async fn concurrent_schema_creation_keeps_one_instance_and_one_code() {
    let temp = tempfile::tempdir().unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let path = temp.path().join("new.sqlite3");
        tasks.spawn(async move {
            let store = tokio::task::spawn_blocking(move || Store::open(&path).unwrap())
                .await
                .unwrap();
            (
                store.server_id().await.unwrap(),
                store.bootstrap_privilege_code().await.unwrap().is_some(),
            )
        });
    }
    let mut ids = std::collections::HashSet::new();
    let mut issued = 0;
    while let Some(result) = tasks.join_next().await {
        let (id, code) = result.unwrap();
        ids.insert(id);
        issued += usize::from(code);
    }
    assert_eq!(ids.len(), 1);
    assert_eq!(issued, 1);
}
#[tokio::test]
async fn local_recovery_restores_original_uid_revokes_codes_and_preserves_old_records() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("local.sqlite3");
    let store = Store::open(&path).unwrap();
    let marker = store.server_id().await.unwrap();
    let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let uid = store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap()
        .uid;
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("INSERT INTO config VALUES('admin_password','test-only-legacy-hash'); INSERT INTO config VALUES('admin_username','legacy-operator'); INSERT INTO files(id,channel,name,size,ready) VALUES('retained','lobby-voice','retained.bin',7,1);").unwrap();
    let code = store.bootstrap_privilege_code().await.unwrap().unwrap();
    store.revoke_privilege_code().await.unwrap();
    assert!(!store.privilege_available().await.unwrap());
    assert!(store.bootstrap_privilege_code().await.unwrap().is_none());
    assert!(store.claim_privilege(uid.clone(), code).await.is_err());
    let old = store.recover_privilege_code().await.unwrap();
    store
        .ban(ycall_server::store::AdminActor::Local, uid.clone(), true)
        .await
        .unwrap();
    assert!(store.recover_identity("invalid-key".into()).await.is_err());
    assert_eq!(store.recover_identity(public.clone()).await.unwrap(), uid);
    assert!(store.claim_privilege(uid.clone(), old).await.is_err());
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.server_id().await.unwrap(), marker);
    let restored = store.authenticate(public, String::new()).await.unwrap();
    assert_eq!(restored.uid, uid);
    assert!(restored.admin && !restored.banned);
    let effective = store
        .access(restored.uid)
        .await
        .unwrap()
        .permissions("lobby-voice");
    assert!(effective.speak && effective.text && effective.upload && effective.download);
    assert!(store.bootstrap_privilege_code().await.unwrap().is_none());
    assert_eq!(
        legacy_secret(&path).as_deref(),
        Some("test-only-legacy-hash")
    );
    assert_eq!(
        db.query_row("SELECT size FROM files WHERE id='retained'", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        7
    );
}
#[tokio::test]
async fn v1_database_upgrades_without_resetting_retired_credentials() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("legacy.sqlite3");
    let store = Store::open(&path).unwrap();
    let id = store.server_id().await.unwrap();
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    install_legacy_lobby(&db);
    db.execute_batch("INSERT INTO config VALUES('admin_password','test-only-old-hash'); ALTER TABLE channels DROP COLUMN kind; ALTER TABLE channels DROP COLUMN password_hash; ALTER TABLE identities DROP COLUMN upload; ALTER TABLE identities DROP COLUMN download; DROP TABLE files; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=1;").unwrap();
    drop(db);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.server_id().await.unwrap(), id);
    assert_eq!(legacy_secret(&path).as_deref(), Some("test-only-old-hash"));
    assert!(store.bootstrap_privilege_code().await.unwrap().is_some());
}
#[tokio::test]
async fn v3_channel_migration_keeps_identity_channels_and_file_index() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v3.sqlite3");
    let store = Store::open(&path).unwrap();
    reset_to_legacy_lobby(&path);

    let server = store.server_id().await.unwrap();
    let hash = legacy_secret(&path);
    store
        .channel(
            ycall_server::store::AdminActor::Local,
            None,
            "Retained".into(),
            None,
        )
        .await
        .unwrap();
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("INSERT INTO files(id,channel,name,size,ready) VALUES('existing-file','lobby','retained.txt',7,1); ALTER TABLE channels DROP COLUMN kind; ALTER TABLE channels DROP COLUMN password_hash; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=3;").unwrap();
    drop(db);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.server_id().await.unwrap(), server);
    assert_eq!(legacy_secret(&path), hash);
    assert_eq!(store.channels().await.unwrap().len(), 2);
    assert!(store
        .channels()
        .await
        .unwrap()
        .iter()
        .all(|c| !c.password_required));
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT size FROM files WHERE id='existing-file'", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        7
    );
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))
            .unwrap(),
        19
    );
}

#[tokio::test]
async fn v5_attachment_migration_preserves_existing_files_and_server_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy-v5.sqlite3");
    let original = Store::open(&path).unwrap();
    let server = original.server_id().await.unwrap();
    reset_to_legacy_lobby(&path);
    drop(original);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("INSERT INTO files(id,channel,name,size,ready) VALUES('legacy','lobby','uploaded.png',9,1); DROP TABLE attachments; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=5;").unwrap();
    drop(db);
    let migrated = Store::open(&path).unwrap();
    assert_eq!(migrated.server_id().await.unwrap(), server);
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT size FROM files WHERE id='legacy'", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        9
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM attachments", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn v4_channel_kind_migration_preserves_existing_data() {
    use ycall_server::{protocol::ChannelKind, store::AdminActor};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v4.sqlite3");
    let store = Store::open(&path).unwrap();
    reset_to_legacy_lobby(&path);

    let server = store.server_id().await.unwrap();
    let admin = legacy_secret(&path);
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("UPDATE channels SET password_hash='retained-hash' WHERE id='lobby'; INSERT INTO files(id,channel,name,size,ready) VALUES('existing','lobby','retained.txt',7,1); ALTER TABLE channels DROP COLUMN kind; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=4;").unwrap();
    drop(db);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.server_id().await.unwrap(), server);
    assert_eq!(legacy_secret(&path), admin);
    assert!(store
        .channels()
        .await
        .unwrap()
        .iter()
        .all(|c| c.kind == ChannelKind::Voice && c.password_required));
    store
        .channel(
            AdminActor::Local,
            None,
            "Text".into(),
            Some(ChannelKind::Text),
        )
        .await
        .unwrap();
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.channels().await.unwrap()[1].kind, ChannelKind::Text);
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT password_hash FROM channels WHERE id='lobby'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "retained-hash"
    );
    assert_eq!(
        db.query_row("SELECT size FROM files WHERE id='existing'", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        7
    );
    assert!(db
        .execute("UPDATE channels SET kind='invalid'", [])
        .is_err());
}

#[tokio::test]
async fn privilege_code_is_issued_once_consumed_atomically_and_survives_restart() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ycall_server::protocol::Permissions;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("privilege.sqlite3");
    let store = Store::open(&path).unwrap();

    let password_hash = legacy_secret(&path);
    let server = store.server_id().await.unwrap();
    let mut issuance = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let store = store.clone();
        issuance.spawn(async move { store.bootstrap_privilege_code().await.unwrap() });
    }
    let mut codes = Vec::new();
    while let Some(result) = issuance.join_next().await {
        if let Some(code) = result.unwrap() {
            codes.push(code);
        }
    }
    assert_eq!(codes.len(), 1);
    let code = codes.pop().unwrap();
    assert_eq!(code.len(), 43);
    assert!(store.privilege_available().await.unwrap());
    let mut users = Vec::new();
    for _ in 0..2 {
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        users.push(
            store
                .authenticate(
                    STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()),
                    String::new(),
                )
                .await
                .unwrap()
                .uid,
        );
    }
    let mut wrong = code.clone().into_bytes();
    wrong[0] = if wrong[0] == b'A' { b'B' } else { b'A' };
    assert!(store
        .claim_privilege(users[0].clone(), String::from_utf8(wrong).unwrap())
        .await
        .is_err());
    assert!(store.privilege_available().await.unwrap());
    let values = rusqlite::Connection::open(&path)
        .unwrap()
        .prepare("SELECT value FROM config")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(!values.iter().any(|value| value.contains(&code)));
    let mut claims = tokio::task::JoinSet::new();
    for uid in &users {
        let store = store.clone();
        let code = code.clone();
        let uid = uid.clone();
        claims.spawn(async move { store.claim_privilege(uid, code).await });
    }
    let mut winners = Vec::new();
    while let Some(result) = claims.join_next().await {
        if let Ok(identity) = result.unwrap() {
            winners.push(identity);
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(
        store
            .access(winners[0].uid.clone())
            .await
            .unwrap()
            .permissions("lobby"),
        Permissions {
            speak: true,
            text: true,
            attach_files: true,
            upload: true,
            download: true,
            delete_files: true
        }
    );
    assert!(winners[0].admin);
    assert!(!store.privilege_available().await.unwrap());
    for uid in &users {
        assert!(store
            .claim_privilege(uid.clone(), code.clone())
            .await
            .is_err());
    }
    drop(store);
    let store = Store::open(&path).unwrap();
    assert!(store.bootstrap_privilege_code().await.unwrap().is_none());
    assert!(!store.privilege_available().await.unwrap());
    assert!(store.identity(winners[0].uid.clone()).await.unwrap().admin);
    assert_eq!(store.server_id().await.unwrap(), server);
    assert_eq!(legacy_secret(&path), password_hash);
    assert!(store.recover_privilege_code().await.is_err());
}

#[tokio::test]
async fn privilege_code_recovery_rotates_only_explicitly_and_banned_identity_cannot_consume_it() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ycall_server::store::AdminActor;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("code.sqlite3");
    let store = Store::open(&path).unwrap();

    let old = store.bootstrap_privilege_code().await.unwrap().unwrap();
    drop(store);
    let store = Store::open(&path).unwrap();
    assert!(store.bootstrap_privilege_code().await.unwrap().is_none());
    let code = store.recover_privilege_code().await.unwrap();
    assert_ne!(old, code);
    let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let uid = store
        .authenticate(
            STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()),
            String::new(),
        )
        .await
        .unwrap()
        .uid;
    assert!(store.claim_privilege(uid.clone(), old).await.is_err());
    store
        .ban(AdminActor::Local, uid.clone(), true)
        .await
        .unwrap();
    assert!(store
        .claim_privilege(uid.clone(), code.clone())
        .await
        .is_err());
    assert!(store.privilege_available().await.unwrap());
    store
        .ban(AdminActor::Local, uid.clone(), false)
        .await
        .unwrap();
    assert!(store.claim_privilege(uid, code).await.unwrap().admin);
}

#[tokio::test]
async fn v7_channels_migrate_in_order_as_permanent_without_changing_identity_or_passwords() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ycall_server::{protocol::ChannelLifetime, store::AdminActor};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v7.sqlite3");
    let store = Store::open(&path).unwrap();
    reset_to_legacy_lobby(&path);
    let server = store.server_id().await.unwrap();
    let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let public = STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let identity = store
        .authenticate(public.clone(), String::new())
        .await
        .unwrap();
    store
        .channel(AdminActor::Local, None, "second".into(), None)
        .await
        .unwrap();
    let before = store
        .channels()
        .await
        .unwrap()
        .iter()
        .map(|c| c.id.clone())
        .collect::<Vec<_>>();
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("UPDATE channels SET password_hash='retained-test-hash' WHERE id='lobby'; ALTER TABLE channels DROP COLUMN lifetime; ALTER TABLE channels DROP COLUMN position; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=7;").unwrap();
    drop(db);
    let reopened = Store::open(&path).unwrap();
    let channels = reopened.channels().await.unwrap();
    assert_eq!(
        channels.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
        before
    );
    assert!(channels
        .iter()
        .all(|c| c.lifetime == ChannelLifetime::Permanent));
    assert!(channels[0].password_required);
    assert_eq!(reopened.server_id().await.unwrap(), server);
    assert_eq!(
        reopened
            .authenticate(public, String::new())
            .await
            .unwrap()
            .uid,
        identity.uid
    );
}

#[tokio::test]
async fn v8_migration_adds_the_default_without_resetting_existing_data() {
    use ycall_server::store::AdminActor;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v8.sqlite3");
    let store = Store::open(&path).unwrap();
    reset_to_legacy_lobby(&path);
    let marker = store.server_id().await.unwrap();
    store
        .channel(AdminActor::Local, None, "retained".into(), None)
        .await
        .unwrap();
    let before = store
        .channels()
        .await
        .unwrap()
        .iter()
        .map(|c| c.id.clone())
        .collect::<Vec<_>>();
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("DELETE FROM config WHERE key='default_channel'; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=8;")
        .unwrap();
    drop(db);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.default_channel().await.unwrap(), "lobby");
    assert_eq!(store.server_id().await.unwrap(), marker);
    let channels = store.channels().await.unwrap();
    assert_eq!(
        channels.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
        before
    );
    assert_eq!(channels.iter().filter(|c| c.is_default).count(), 1);
    assert!(
        channels
            .iter()
            .find(|c| c.id == "lobby")
            .unwrap()
            .is_default
    );
}

#[tokio::test]
async fn v9_directory_migration_preserves_file_objects_identity_and_backup() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v9.sqlite3");
    let store = Store::open(&path).unwrap();
    reset_to_legacy_lobby(&path);
    let server = store.server_id().await.unwrap();
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "DROP TABLE files; DROP TABLE folders;
        CREATE TABLE files(id TEXT PRIMARY KEY,channel TEXT NOT NULL,name TEXT NOT NULL,
            size INTEGER NOT NULL DEFAULT 0,ready INTEGER NOT NULL DEFAULT 0,UNIQUE(channel,name));
        INSERT INTO files VALUES('11111111-1111-4111-8111-111111111111','lobby','original.txt',8,1);
        ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=9;",
    )
    .unwrap();
    drop(db);
    let object_root = std::path::PathBuf::from(format!("{}.files", path.display()));
    std::fs::create_dir(&object_root).unwrap();
    std::fs::write(
        object_root.join("11111111-1111-4111-8111-111111111111"),
        b"original",
    )
    .unwrap();
    let upgraded = Store::open(&path).unwrap();
    assert_eq!(upgraded.server_id().await.unwrap(), server);
    drop(upgraded);
    let db = rusqlite::Connection::open(&path).unwrap();
    let file: (String, String, u64, bool) = db
        .query_row(
            "SELECT id,directory,size,ready FROM files WHERE name='original.txt'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        file,
        (
            "11111111-1111-4111-8111-111111111111".into(),
            "/".into(),
            8,
            true
        )
    );
    db.execute(
        "INSERT INTO folders VALUES('lobby','/saved','/','saved')",
        [],
    )
    .unwrap();
    drop(db);
    let snapshot = temp.path().join("snapshot.sqlite3");
    Store::backup(&path, &snapshot).unwrap();
    let restored = Store::open(&snapshot).unwrap();
    assert_eq!(restored.server_id().await.unwrap(), server);
    let db = rusqlite::Connection::open(&snapshot).unwrap();
    assert_eq!(
        db.query_row("SELECT path FROM folders", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "/saved"
    );
    assert_eq!(
        std::fs::read(format!(
            "{}.files/11111111-1111-4111-8111-111111111111",
            snapshot.display()
        ))
        .unwrap(),
        b"original"
    );
}

#[tokio::test]
async fn v10_dates_upgrade_preserves_files_and_leaves_unknown_dates_null() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v10.sqlite3");
    let store = Store::open(&path).unwrap();
    reset_to_legacy_lobby(&path);
    let server = store.server_id().await.unwrap();
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("INSERT INTO folders VALUES('lobby','/saved','/','saved');
        INSERT INTO files(id,channel,name,directory,size,ready) VALUES('retained','lobby','kept.txt','/saved',7,1);
        ALTER TABLE files DROP COLUMN created; ALTER TABLE attachments DROP COLUMN created; ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=10;").unwrap();
    drop(db);
    let upgraded = Store::open(&path).unwrap();
    assert_eq!(upgraded.server_id().await.unwrap(), server);
    let db = rusqlite::Connection::open(&path).unwrap();
    let row: (String, String, u64, Option<i64>) = db
        .query_row(
            "SELECT name,directory,size,created FROM files WHERE id='retained'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(row, ("kept.txt".into(), "/saved".into(), 7, None));
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))
            .unwrap(),
        19
    );
}

#[tokio::test]
async fn v11_permission_migration_preserves_identifiers_grants_objects_and_admins() {
    use ycall_server::{
        identity, permissions::Capability, protocol::Permissions, store::AdminActor,
    };
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("v11.sqlite3");
    let store = Store::open(&path).unwrap();
    reset_to_legacy_lobby(&path);
    let server = store.server_id().await.unwrap();
    use base64::{engine::general_purpose::STANDARD, Engine};
    let public_key = || {
        STANDARD.encode(
            p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng)
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        )
    };
    let admin = store.init_admin(public_key()).await.unwrap();
    let public = public_key();
    let user = identity::key(&public).unwrap().0;
    store.authenticate(public, String::new()).await.unwrap();
    store
        .set_group_rights(
            AdminActor::Local,
            user.clone(),
            Permissions {
                speak: false,
                text: true,
                attach_files: false,
                upload: false,
                download: true,
                delete_files: false,
            },
        )
        .await
        .unwrap();
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("DROP TABLE channel_group_members;DROP TABLE server_group_members;DROP TABLE permission_groups;DELETE FROM config WHERE key='permission_defaults';ALTER TABLE channels DROP COLUMN description;ALTER TABLE channels DROP COLUMN max_members;
        INSERT INTO files(id,channel,name,size,ready) VALUES('retained','lobby','keep.txt',4,1);ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=11;").unwrap();
    drop(db);
    let root = std::path::PathBuf::from(format!("{}.files", path.display()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("retained"), b"keep").unwrap();
    let upgraded = Store::open(&path).unwrap();
    assert_eq!(upgraded.server_id().await.unwrap(), server);
    let access = upgraded.access(user.clone()).await.unwrap();
    assert!(!access.can(Capability::Speak, Some("lobby")));
    assert!(!access.can(Capability::Text, Some("lobby")));
    assert!(!access.can(Capability::Download, Some("lobby")));
    assert!(!access.can(Capability::Upload, Some("lobby")));
    assert!(!access.can(Capability::DeleteFiles, Some("lobby")));
    assert!(upgraded.access(admin).await.unwrap().admin);
    assert_eq!(std::fs::read(root.join("retained")).unwrap(), b"keep");
    drop(upgraded);
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT name FROM files WHERE id='retained'", [], |r| r
            .get::<_, String>(
            0
        ))
        .unwrap(),
        "keep.txt"
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM server_group_members WHERE uid=?1",
            [&user],
            |r| r.get::<_, u32>(0)
        )
        .unwrap(),
        1
    );
    drop(db);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.server_id().await.unwrap(), server);
    assert!(!reopened
        .access(user)
        .await
        .unwrap()
        .can(Capability::Speak, Some("lobby")));
}
