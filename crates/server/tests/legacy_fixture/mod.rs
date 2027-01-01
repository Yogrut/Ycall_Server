//! Test-only legacy fixture helpers (not included by the server library).

/// Convert a freshly seeded v19 database into the legacy single-`lobby`
/// channel shape used by historical-migration fixtures. This deletes only the
/// v19 seed channels/default keys and restores the old `default_channel` key;
/// it is test-fixture setup, never production migration code.
pub fn install_legacy_lobby(db: &rusqlite::Connection) {
    db.execute_batch(
        "DELETE FROM channel_group_members WHERE channel IN ('lobby-text','lobby-voice');
         DELETE FROM config WHERE key IN ('default_text_channel','default_voice_channel');
         DELETE FROM channels WHERE id IN ('lobby-text','lobby-voice');
         INSERT OR IGNORE INTO channels(id,name) VALUES('lobby','大厅');
         INSERT OR REPLACE INTO config(key,value) VALUES('default_channel','lobby');",
    )
    .unwrap();
}

pub fn reset_to_legacy_lobby(path: &std::path::Path) {
    let db = rusqlite::Connection::open(path).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    install_legacy_lobby(&db);
}
