use crate::permissions::{self, Capability::*};
use crate::{
    identity,
    protocol::{Channel, ChannelKind, ChannelLifetime, ChannelUpdate},
};
use anyhow::{bail, Context, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::sync::Semaphore;
// Local is reserved for host-side CLI operations. Wire commands always use the authenticated UID.
#[derive(Clone)]
pub enum AdminActor {
    Identity(String),
    Local,
}
// Expected rule rejections may be shown to callers; storage/runtime faults may not.
#[derive(Debug)]
pub(crate) struct Rejected(pub &'static str);
impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Rejected {}
/// A bounded record/resource limit was reached. HTTP file routes surface this
/// as 409 so clients can distinguish capacity limits from malformed requests.
#[derive(Debug)]
pub(crate) struct LimitReached(pub &'static str);
impl std::fmt::Display for LimitReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for LimitReached {}
#[derive(Debug)]
pub(crate) struct Busy;
impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("通信存储繁忙")
    }
}
impl std::error::Error for Busy {}
#[derive(Debug)]
pub(crate) struct StorageFull(pub &'static str);
impl std::fmt::Display for StorageFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for StorageFull {}
/// True when any error in the chain reports SQLite FULL or an OS "disk full"
/// write failure. Callers turn this into a clear user-visible error and never
/// publish partial chat state.
pub(crate) fn is_storage_full(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        if let Some(sql) = cause.downcast_ref::<rusqlite::Error>() {
            return matches!(
                sql,
                rusqlite::Error::SqliteFailure(e, _) if e.code == rusqlite::ErrorCode::DiskFull
            );
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return io.kind() == std::io::ErrorKind::StorageFull
                || matches!(io.raw_os_error(), Some(28 | 39 | 112 | 122));
        }
        false
    })
}
impl AdminActor {
    pub(crate) fn audit_name(&self) -> &str {
        match self {
            Self::Identity(uid) => uid,
            Self::Local => "cli",
        }
    }
}
#[derive(Clone)]
pub struct Store(Arc<Mutex<Connection>>, Arc<PathBuf>, Arc<Semaphore>);
// Covers the 20 session command owners plus bounded HTTP/host-operation bursts.
// This is a capacity policy, not a claim of simultaneous SQLite execution.
const DATABASE_JOBS: usize = 64;
const LEGACY_DEFAULT_KEY: &str = "default_channel";
const DEFAULT_TEXT_KEY: &str = "default_text_channel";
const DEFAULT_VOICE_KEY: &str = "default_voice_channel";
const FRESH_TEXT_CHANNEL_ID: &str = "lobby-text";
const FRESH_TEXT_CHANNEL_NAME: &str = "大厅";
const FRESH_VOICE_CHANNEL_ID: &str = "lobby-voice";
const FRESH_VOICE_CHANNEL_NAME: &str = "语音大厅";
fn config_value(db: &Connection, key: &str) -> Result<Option<String>> {
    Ok(db
        .query_row("SELECT value FROM config WHERE key=?1", [key], |r| r.get(0))
        .optional()?)
}
fn default_roles(db: &Connection) -> Result<(Option<String>, Option<String>)> {
    Ok((
        config_value(db, DEFAULT_TEXT_KEY)?,
        config_value(db, DEFAULT_VOICE_KEY)?,
    ))
}
fn legacy_default_channel(db: &Connection) -> Result<Option<String>> {
    let (text, voice) = default_roles(db)?;
    Ok(voice.or(text))
}
fn ensure_legacy_default_channel(db: &Connection) -> Result<String> {
    legacy_default_channel(db)?.context("默认频道不存在，请恢复有效的通信数据库")
}
fn default_role_key(kind: ChannelKind) -> &'static str {
    match kind {
        ChannelKind::Text => DEFAULT_TEXT_KEY,
        ChannelKind::Voice => DEFAULT_VOICE_KEY,
    }
}
fn validate_default_channels(db: &Connection) -> Result<()> {
    let (text, voice) = default_roles(db)?;
    if let Some(id) = &text {
        let kind: Option<String> = db
            .query_row("SELECT kind FROM channels WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        if kind.as_deref() != Some("text") {
            bail!("默认文字频道不存在或类型不正确，请恢复有效的通信数据库");
        }
    }
    if let Some(id) = &voice {
        let kind: Option<String> = db
            .query_row("SELECT kind FROM channels WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        if kind.as_deref() != Some("voice") {
            bail!("默认语音频道不存在或类型不正确，请恢复有效的通信数据库");
        }
    }
    if text.is_none() && voice.is_none() {
        bail!("默认频道不存在，请恢复有效的通信数据库");
    }
    Ok(())
}
fn recover_legacy_default_and_migrate(tx: &Connection) -> Result<()> {
    // Keep the historical v1-v18 recovery for malformed/legacy databases that
    // have no old default row. A normal v18 database already has one, so this
    // inserts nothing and leaves every existing channel untouched.
    tx.execute(
        "INSERT OR IGNORE INTO channels(id,name) SELECT 'lobby','大厅' WHERE NOT EXISTS(SELECT 1 FROM config WHERE key='default_channel')",
        [],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO config VALUES('default_channel','lobby')",
        [],
    )?;
    let old: String = tx.query_row(
        "SELECT value FROM config WHERE key=?1",
        [LEGACY_DEFAULT_KEY],
        |r| r.get(0),
    )?;
    let kind: Option<String> = tx
        .query_row("SELECT kind FROM channels WHERE id=?1", [&old], |r| {
            r.get(0)
        })
        .optional()?;
    let key = match kind.as_deref() {
        Some("text") => DEFAULT_TEXT_KEY,
        Some("voice") => DEFAULT_VOICE_KEY,
        _ => bail!("默认频道不存在，请恢复有效的通信数据库"),
    };
    tx.execute(
        "INSERT INTO config(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, old],
    )?;
    tx.execute("DELETE FROM config WHERE key=?1", [LEGACY_DEFAULT_KEY])?;
    Ok(())
}
fn seed_fresh_default_channels(tx: &Connection) -> Result<()> {
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM config WHERE key IN (?1,?2))",
        params![DEFAULT_TEXT_KEY, DEFAULT_VOICE_KEY],
        |r| r.get::<_, bool>(0),
    )? {
        bail!("新数据库的默认频道配置无效，请恢复有效的通信数据库");
    }
    tx.execute(
        "INSERT INTO channels(id,name,kind,lifetime,position) VALUES(?1,?2,'text','permanent',0)",
        params![FRESH_TEXT_CHANNEL_ID, FRESH_TEXT_CHANNEL_NAME],
    )?;
    tx.execute(
        "INSERT INTO channels(id,name,kind,lifetime,position) VALUES(?1,?2,'voice','permanent',0)",
        params![FRESH_VOICE_CHANNEL_ID, FRESH_VOICE_CHANNEL_NAME],
    )?;
    tx.execute(
        "INSERT INTO config(key,value) VALUES(?1,?2),(?3,?4)",
        params![
            DEFAULT_TEXT_KEY,
            FRESH_TEXT_CHANNEL_ID,
            DEFAULT_VOICE_KEY,
            FRESH_VOICE_CHANNEL_ID
        ],
    )?;
    Ok(())
}
#[derive(Clone)]
pub struct Identity {
    pub uid: String,
    pub admin: bool,
    pub banned: bool,
}
/// Result of removing temporary channels. `attachments` lists object IDs that
/// were marked `ready=-1`; their files/thumbnails/rows are purged afterwards.
pub(crate) struct CleanedChannels {
    pub(crate) channels: Vec<String>,
    pub(crate) attachments: Vec<String>,
}
impl Store {
    pub fn backup(source: &Path, destination: &Path) -> Result<()> {
        let conn = Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let application: u32 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
        if application != 0x5943414c {
            bail!("该文件不是 Ycall 数据库；旧数据须用原备份流程");
        }
        let root = file_root(source);
        let output_root = file_root(destination);
        let tls_source = crate::tls::tls_root(source);
        let tls_output = crate::tls::tls_root(destination);
        let _lock = if root.exists() {
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(root.join(".lock"))?;
            lock.try_lock()
                .map_err(|e| anyhow::anyhow!("请先停止服务端再备份频道文件：{e}"))?;
            Some(lock)
        } else {
            None
        };
        if output_root.exists() {
            bail!("备份附属文件目录已存在，请使用新的备份路径");
        }
        if tls_output.exists() {
            bail!("备份附属 TLS 目录已存在，请使用新的备份路径");
        }
        if tls_source.exists()
            && (!crate::tls::key_path(source).is_file() || !crate::tls::cert_path(source).is_file())
        {
            bail!("TLS 身份不完整，拒绝生成不完整备份；请先修复或恢复 TLS 身份");
        }
        let version: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let files = if version >= 3 {
            conn.prepare(if version >= 6 { "SELECT id FROM files WHERE ready=1 UNION ALL SELECT id FROM attachments WHERE ready=1" } else { "SELECT id FROM files WHERE ready=1" })?
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            Vec::new()
        };
        for id in &files {
            uuid::Uuid::parse_str(id).context("文件索引 ID 损坏")?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(destination)
            .context("备份路径须为不存在的新文件")?;
        drop(file);
        let mut output = Connection::open(destination)?;
        rusqlite::backup::Backup::new(&conn, &mut output)?.run_to_completion(
            64,
            std::time::Duration::from_millis(5),
            None,
        )?;
        if !files.is_empty() {
            std::fs::create_dir(&output_root)?;
            for id in files {
                std::fs::copy(root.join(&id), output_root.join(&id))
                    .context("频道文件备份未完成；请勿使用不完整备份")?;
            }
        }
        if tls_source.exists() {
            copy_tls_directory(&tls_source, &tls_output)
                .context("TLS 身份备份未完成；请勿使用不完整备份")?;
        }
        Ok(())
    }
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Identification and migration must share one snapshot. Concurrent first
        // startup could otherwise combine an old application_id with new tables.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let application: u32 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let count: u32 = tx.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )?;
        if application != 0x5943414c && count > 0 {
            bail!("该数据库不属于 Ycall；旧账户/TS 数据库须原样保留，请使用单独路径");
        }
        let version: u32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version > 19 {
            bail!("Ycall 数据库版本较新，不能降级打开");
        }
        let fresh = version == 0;
        tx.execute_batch("PRAGMA application_id=1497579852; CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS identities(uid TEXT PRIMARY KEY,public_key TEXT NOT NULL,admin INTEGER NOT NULL DEFAULT 0,speak INTEGER NOT NULL DEFAULT 1,text INTEGER NOT NULL DEFAULT 0,banned INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS channels(id TEXT PRIMARY KEY,name TEXT NOT NULL); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL); PRAGMA user_version=2;")?;
        if version < 3 {
            tx.execute_batch("ALTER TABLE identities ADD COLUMN upload INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE identities ADD COLUMN download INTEGER NOT NULL DEFAULT 0;
                CREATE TABLE files(id TEXT PRIMARY KEY,channel TEXT NOT NULL,name TEXT NOT NULL,
                size INTEGER NOT NULL DEFAULT 0,ready INTEGER NOT NULL DEFAULT 0,UNIQUE(channel,name));")?;
        }
        // Retired panel records remain intact for backup compatibility; never authenticate them.
        if version < 4 {
            tx.execute_batch("ALTER TABLE channels ADD COLUMN password_hash TEXT;")?;
        }
        if version < 5 {
            tx.execute_batch("ALTER TABLE channels ADD COLUMN kind TEXT NOT NULL DEFAULT 'voice' CHECK(kind IN ('text','voice'));")?;
        }
        // Message uploads have their own namespace. Never infer legacy purpose from filenames.
        tx.execute_batch("CREATE TABLE IF NOT EXISTS attachments(id TEXT PRIMARY KEY,channel TEXT NOT NULL,name TEXT NOT NULL,
            owner TEXT NOT NULL,size INTEGER NOT NULL DEFAULT 0,ready INTEGER NOT NULL DEFAULT 0,published INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS attachments_channel ON attachments(channel);")?;
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('identities') WHERE name='delete_files')",[],|r|r.get::<_,bool>(0))? {
            tx.execute_batch("ALTER TABLE identities ADD COLUMN delete_files INTEGER NOT NULL DEFAULT 0;")?;
        }
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('channels') WHERE name='lifetime')",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            tx.execute_batch("ALTER TABLE channels ADD COLUMN lifetime TEXT NOT NULL DEFAULT 'permanent' CHECK(lifetime IN ('temporary','permanent'));
                ALTER TABLE channels ADD COLUMN position INTEGER NOT NULL DEFAULT 0;
                UPDATE channels SET position=rowid;")?;
        }
        if version < 10 {
            // Preserve object IDs and bytes; existing channel files stay in the root directory.
            tx.execute_batch(
                "ALTER TABLE files RENAME TO files_before_directories;
                CREATE TABLE files(id TEXT PRIMARY KEY,channel TEXT NOT NULL,name TEXT NOT NULL,
                    directory TEXT NOT NULL DEFAULT '/',size INTEGER NOT NULL DEFAULT 0,
                    ready INTEGER NOT NULL DEFAULT 0,UNIQUE(channel,directory,name));
                INSERT INTO files(id,channel,name,size,ready)
                    SELECT id,channel,name,size,ready FROM files_before_directories;
                DROP TABLE files_before_directories;
                CREATE TABLE IF NOT EXISTS folders(channel TEXT NOT NULL,path TEXT NOT NULL,
                    parent TEXT NOT NULL,name TEXT NOT NULL,PRIMARY KEY(channel,path),
                    UNIQUE(channel,parent,name));",
            )?;
        }
        if version < 11 {
            // Unknown historical upload dates remain NULL; object IDs and bytes are untouched.
            for table in ["files", "attachments"] {
                if !tx.query_row(&format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name='created')"),[],|r|r.get::<_,bool>(0))? {
                    tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN created INTEGER;"))?;
                }
            }
        }
        if version < 12 {
            crate::permissions::migrate(&tx)?;
            for (column, definition) in [
                ("description", "TEXT NOT NULL DEFAULT ''"),
                ("max_members", "INTEGER NOT NULL DEFAULT 20"),
            ] {
                if !tx.query_row(&format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('channels') WHERE name='{column}')"),[],|r|r.get::<_,bool>(0))? {
                    tx.execute_batch(&format!("ALTER TABLE channels ADD COLUMN {column} {definition}"))?;
                }
            }
        }
        if version < 13 {
            crate::permissions::migrate_guests(&tx)?;
        }
        // v14 retires direct grants. Keep historical columns for backup inspection,
        // but prevent old binaries from reopening this database and reactivating them.
        // Preserve existing channels at the previous 48 kbps sender limit.
        if version < 15 {
            tx.execute_batch("ALTER TABLE channels ADD COLUMN audio_bitrate INTEGER NOT NULL DEFAULT 48000 CHECK(audio_bitrate BETWEEN 12000 AND 128000);")?;
        }
        if version < 16 {
            crate::permissions::migrate_attachment_permission(&tx)?;
        }
        if version < 17 {
            crate::history::migrate(&tx)?;
        }
        if version < 18 {
            crate::hardening::migrate(&tx)?;
        }
        if fresh {
            seed_fresh_default_channels(&tx)?;
        } else if version < 19 {
            recover_legacy_default_and_migrate(&tx)?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO config VALUES('server_id',?1)",
            [uuid::Uuid::new_v4().to_string()],
        )?;
        validate_default_channels(&tx)?;
        tx.pragma_update(None, "user_version", 19)?;
        tx.commit()?;
        Ok(Self(
            Arc::new(Mutex::new(conn)),
            Arc::new(path.to_owned()),
            Arc::new(Semaphore::new(DATABASE_JOBS)),
        ))
    }
    pub(crate) fn file_root(&self) -> PathBuf {
        file_root(&self.1)
    }
    pub(crate) fn idle(&self) -> bool {
        self.2.available_permits() == DATABASE_JOBS
    }
    pub(crate) async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let conn = self.0.clone();
        // A started spawn_blocking job cannot be aborted by dropping its caller.
        // Its permit therefore lives inside the SQL closure, including lock wait.
        let permit = self.2.clone().try_acquire_owned().map_err(|_| Busy)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut conn = conn.lock().map_err(|_| anyhow::anyhow!("存储不可用"))?;
            f(&mut conn)
        })
        .await?
    }
    pub async fn server_id(&self) -> Result<String> {
        self.call(|c| {
            Ok(
                c.query_row("SELECT value FROM config WHERE key='server_id'", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .await
    }
    pub async fn password_hash(&self) -> Result<Option<String>> {
        self.call(|c| {
            Ok(
                c.query_row("SELECT value FROM config WHERE key='password'", [], |r| {
                    r.get(0)
                })
                .optional()?,
            )
        })
        .await
    }
    pub async fn set_password(&self, password: Option<String>) -> Result<()> {
        self.call(move |c| {
            let hash = if let Some(password) = password { crate::settings::validate_server_password(&password)?;
                Some(Argon2::default().hash_password(password.as_bytes(),&SaltString::generate(&mut rand::rngs::OsRng)).map_err(|e|anyhow::anyhow!(e.to_string()))?.to_string()) } else { None };
            let tx = c.transaction()?;
            if let Some(hash)=hash { tx.execute("INSERT INTO config VALUES('password',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[hash])?; } else { tx.execute("DELETE FROM config WHERE key='password'",[])?; }
            audit(&tx,"cli","admission","server")?; tx.commit()?; Ok(())
        }).await
    }
    // A random bearer code is stored only as a digest. The issued marker survives
    // redemption so restarting cannot silently create another administrator.
    pub async fn bootstrap_privilege_code(&self) -> Result<Option<String>> {
        self.call(|c| {
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM identities WHERE admin=1) OR EXISTS(SELECT 1 FROM config WHERE key='privilege_code_issued')", [], |r| r.get::<_,bool>(0))? {
                return Ok(None);
            }
            let code = issue_privilege_code(&tx)?;
            tx.commit()?;
            Ok(Some(code))
        }).await
    }
    pub async fn recover_privilege_code(&self) -> Result<String> {
        self.call(|c| {
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM identities WHERE admin=1)",
                [],
                |r| r.get::<_, bool>(0),
            )? {
                bail!(Rejected("已有服务器管理员，请使用原管理员身份"));
            }
            let code = issue_privilege_code(&tx)?;
            tx.commit()?;
            Ok(code)
        })
        .await
    }
    pub async fn privilege_available(&self) -> Result<bool> {
        self.call(|c| Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM config WHERE key='privilege_code_hash') AND NOT EXISTS(SELECT 1 FROM identities WHERE admin=1)", [], |r|r.get(0))?)).await
    }
    pub async fn claim_privilege(&self, uid: String, code: String) -> Result<Identity> {
        if code.len() != 43
            || !code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!(Rejected("权限码无效或已使用"));
        }
        let hash = privilege_digest(&code);
        self.call(move |c| {
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let identity = read(&tx, &uid)?;
            if identity.banned {
                bail!(Rejected("此身份已被服务器封禁"));
            }
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM identities WHERE admin=1)",
                [],
                |r| r.get::<_, bool>(0),
            )? || tx.execute(
                "DELETE FROM config WHERE key='privilege_code_hash' AND value=?1",
                [hash],
            )? != 1
            {
                bail!(Rejected("权限码无效或已使用"));
            }
            tx.execute("UPDATE identities SET admin=1 WHERE uid=?1", [&uid])?;
            audit(&tx, &uid, "claim_privilege", &uid)?;
            let identity = read(&tx, &uid)?;
            tx.commit()?;
            Ok(identity)
        })
        .await
    }
    // Explicit local recovery adds/restores a trusted identity without replacing other users.
    pub async fn recover_identity(&self, public: String) -> Result<String> {
        let (uid, _) = identity::key(&public)?;
        self.call(move |db| {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute("INSERT INTO identities(uid,public_key,admin) VALUES(?1,?2,1) ON CONFLICT(uid) DO UPDATE SET admin=1,banned=0", params![uid,public])?;
            revoke_code(&tx)?;
            audit(&tx, "cli", "recover_identity", &uid)?;
            tx.commit()?; Ok(uid)
        }).await
    }
    pub async fn revoke_privilege_code(&self) -> Result<()> {
        self.call(|db| {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            revoke_code(&tx)?;
            audit(&tx, "cli", "revoke_privilege_code", "server")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn bans(
        &self,
        actor: AdminActor,
        after: String,
    ) -> Result<(Vec<String>, Option<String>)> {
        if !after.is_empty()
            && (after.len() != 43
                || !after
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            bail!(Rejected("封禁列表游标无效"));
        }
        self.call(move |db| {
            permissions::require(db, &actor, Unban, None)?;
            let mut query = db.prepare(
                "SELECT uid FROM identities WHERE banned=1 AND uid>?1 ORDER BY uid LIMIT 101",
            )?;
            let mut uids = query
                .query_map([after], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let next = if uids.len() > 100 {
                uids.truncate(100);
                uids.last().cloned()
            } else {
                None
            };
            Ok((uids, next))
        })
        .await
    }
    pub async fn authenticate(&self, public: String, password: String) -> Result<Identity> {
        self.authenticate_verified(public, password)
            .await
            .map(|(identity, _)| identity)
    }
    pub(crate) async fn authenticate_verified(
        &self,
        public: String,
        password: String,
    ) -> Result<(Identity, Option<String>)> {
        let (uid, _) = identity::key(&public)?;
        self.call(move |c| {
            let password_hash = c
                .query_row("SELECT value FROM config WHERE key='password'", [], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            if let Some(hash) = &password_hash {
                if password.len() > 256
                    || Argon2::default()
                        .verify_password(
                            password.as_bytes(),
                            &PasswordHash::new(hash)
                                .map_err(|_| anyhow::anyhow!("准入配置无效"))?,
                        )
                        .is_err()
                {
                    bail!("服务器密码不正确");
                }
            }
            // The identity and its initial server group must appear atomically.
            let tx = c.transaction()?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO identities(uid,public_key) VALUES(?1,?2)",
                params![uid, public],
            )?;
            if inserted == 1 {
                crate::permissions::add_new_identity(&tx, &uid)?;
            }
            let identity = read(&tx, &uid)?;
            if identity.banned {
                bail!("此身份已被服务器封禁");
            }
            tx.commit()?;
            Ok((identity, password_hash))
        })
        .await
    }
    pub async fn init_admin(&self, public: String) -> Result<String> {
        let (uid, _) = identity::key(&public)?;
        self.call(move|c| { let tx = c.transaction()?;
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM identities WHERE admin=1)",[],|r|r.get::<_,bool>(0))? { bail!("管理员已初始化；不能由初始化命令替换"); }
            tx.execute("INSERT INTO identities(uid,public_key,admin) VALUES(?1,?2,1) ON CONFLICT(uid) DO UPDATE SET admin=1,banned=0",params![uid,public])?;
            tx.execute("DELETE FROM config WHERE key='privilege_code_hash'", [])?;
            audit(&tx,"cli","init_admin",&uid)?;tx.commit()?;Ok(uid)
        }).await
    }
    pub async fn channels(&self) -> Result<Vec<Channel>> {
        self.call(|c| {
            Ok(c.prepare(
                "SELECT id,name,password_hash IS NOT NULL,kind,lifetime,id=COALESCE((SELECT value FROM config WHERE key='default_voice_channel'),(SELECT value FROM config WHERE key='default_text_channel'),''),description,audio_bitrate,id=COALESCE((SELECT value FROM config WHERE key='default_text_channel'),''),id=COALESCE((SELECT value FROM config WHERE key='default_voice_channel'),'') FROM channels ORDER BY position,rowid",
            )?
            .query_map([], |r| {
                Ok(Channel {
                    audio_bitrate:r.get(7)?,
                    description:r.get(6)?,
                    id: r.get(0)?,
                    name: r.get(1)?,
                    password_required: r.get(2)?,
                    is_default: r.get(5)?,
                    is_default_text: r.get(8)?,
                    is_default_voice: r.get(9)?,
                    kind: match r.get::<_, String>(3)?.as_str() {
                        "text" => ChannelKind::Text,
                        "voice" => ChannelKind::Voice,
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    },
                    lifetime: match r.get::<_, String>(4)?.as_str() {
                        "temporary" => ChannelLifetime::Temporary,
                        "permanent" => ChannelLifetime::Permanent,
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    },
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
    /// Legacy single-default target used by the existing current-channel
    /// runtime until channel-model v2 is enabled. It prefers the default voice
    /// channel and falls back to the default text channel.
    pub async fn default_channel(&self) -> Result<String> {
        self.call(|c| ensure_legacy_default_channel(c)).await
    }
    pub async fn default_text_channel(&self) -> Result<Option<String>> {
        self.call(|c| config_value(c, DEFAULT_TEXT_KEY)).await
    }
    pub async fn default_voice_channel(&self) -> Result<Option<String>> {
        self.call(|c| config_value(c, DEFAULT_VOICE_KEY)).await
    }
    pub(crate) async fn channel_password_hash(&self, id: String) -> Result<Option<String>> {
        self.call(move |c| {
            c.query_row(
                "SELECT password_hash FROM channels WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .context(Rejected("频道不存在"))
        })
        .await
    }
    pub(crate) async fn set_channel_password_hash(
        &self,
        actor: AdminActor,
        id: String,
        hash: Option<String>,
    ) -> Result<()> {
        self.call(move |c| {
            let tx = c.transaction()?;
            permissions::require(&tx, &actor, EditPassword, Some(&id))?;
            if tx.execute(
                "UPDATE channels SET password_hash=?1 WHERE id=?2",
                params![hash, id],
            )? != 1
            {
                bail!(Rejected("频道不存在"));
            }
            audit(&tx, actor.audit_name(), "channel_password", &id)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn ban(&self, actor: AdminActor, uid: String, banned: bool) -> Result<()> {
        self.call(move |c| {
            let tx = c.transaction()?;
            permissions::require(&tx, &actor, if banned { Ban } else { Unban }, None)?;
            if read(&tx, &uid)?.admin {
                bail!(Rejected("不能处罚管理员"));
            }
            tx.execute(
                "UPDATE identities SET banned=?1 WHERE uid=?2",
                params![banned, uid],
            )?;
            audit(
                &tx,
                actor.audit_name(),
                if banned { "ban" } else { "unban" },
                &uid,
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn kick(&self, actor: AdminActor, uid: String) -> Result<()> {
        self.call(move |c| {
            let tx = c.transaction()?;
            permissions::require(&tx, &actor, Kick, None)?;
            if read(&tx, &uid)?.admin {
                bail!(Rejected("不能处罚管理员"));
            }
            audit(&tx, actor.audit_name(), "kick", &uid)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn channel(
        &self,
        actor: AdminActor,
        id: Option<String>,
        name: String,
        kind: Option<ChannelKind>,
    ) -> Result<()> {
        let name = name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 64 {
            bail!(Rejected("频道名称需 1–64 个字符"));
        }
        self.call(move |c| {
            let tx = c.transaction()?;

            if let Some(id) = id {
                permissions::require(&tx,&actor,EditName,Some(&id))?;
                if let Some(kind) = kind {
                    check_channel_kind(&tx, &id, kind)?;
                }
                if tx.execute(
                    "UPDATE channels SET name=?1 WHERE id=?2",
                    params![name, id],
                )? != 1
                {
                    bail!(Rejected("频道不存在"));
                }
            } else {
                permissions::require(&tx,&actor,CreatePermanent,None)?;
                let created=uuid::Uuid::new_v4().to_string();
                if tx.query_row("SELECT count(*) FROM channels", [], |r| {
                    r.get::<_, usize>(0)
                })? >= 32
                {
                    bail!(Rejected("最多 32 个频道"));
                }
                tx.execute(
                    "INSERT INTO channels(id,name,kind,position) VALUES(?1,?2,?3,(SELECT COALESCE(MAX(position),0)+1 FROM channels))",
                    params![
                        created,
                        name,
                        kind.unwrap_or_default().as_str()
                    ],
                )?;
                permissions::add_creator(&tx,&actor,&created)?;
            }
            audit(&tx, actor.audit_name(), "channel", &name)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub(crate) async fn configure_channel(
        &self,
        actor: AdminActor,
        update: ChannelUpdate,
        hash: Option<Option<String>>,
    ) -> Result<()> {
        if update.audio_bitrate.is_some_and(|rate| {
            !(12_000..=128_000).contains(&rate) || update.kind != ChannelKind::Voice
        }) {
            bail!(Rejected("语音频道音质需为 12–128 kbps"));
        }
        let name = update.name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 64 {
            bail!(Rejected("频道名称需 1–64 个字符"));
        }
        if update.description.as_ref().is_some_and(|d| {
            d.len() > 4000 || d.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
        }) {
            bail!(Rejected("频道说明无效"));
        }
        self.call(move |c| {
            let tx = c.transaction()?;

            let id = update
                .id
                .clone()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            let (default_text, default_voice) = default_roles(&tx)?;
            let role_key = default_role_key(update.kind);
            let role_default = if update.kind == ChannelKind::Text {
                &default_text
            } else {
                &default_voice
            };
            let is_any_default =
                default_text.as_deref() == Some(&id) || default_voice.as_deref() == Some(&id);
            if update.id.is_some() {
                let (old_name,old_description,old_lifetime):(String,String,String)=tx.query_row("SELECT name,description,lifetime FROM channels WHERE id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.context(Rejected("频道不存在"))?;
                if let Some(rate) = update.audio_bitrate {
                    let previous:u32=tx.query_row("SELECT audio_bitrate FROM channels WHERE id=?1",[&id],|r|r.get(0))?;
                    if rate!=previous { permissions::require(&tx,&actor,EditAudio,Some(&id))?; }
                }
                if old_name!=name {permissions::require(&tx,&actor,EditName,Some(&id))?;}
                if update.description.as_ref().is_some_and(|d|d!=&old_description) {permissions::require(&tx,&actor,EditDescription,Some(&id))?;}
                if update.lifetime.as_str()!=old_lifetime {permissions::require(&tx,&actor,if update.lifetime==ChannelLifetime::Temporary {MakeTemporary}else{MakePermanent},Some(&id))?;}
                if hash.is_some() {permissions::require(&tx,&actor,EditPassword,Some(&id))?;}
            } else {permissions::require(&tx,&actor,if update.lifetime==ChannelLifetime::Temporary {CreateTemporary}else{CreatePermanent},None)?;}
            if update.make_default && role_default.as_deref() != Some(&id) {admin(&tx,&actor)?;}
            if (is_any_default || update.make_default)
                && update.lifetime != ChannelLifetime::Permanent
            {
                bail!(Rejected("默认频道必须永久保留"));
            }
            if update.after.as_ref().is_some_and(|after| after == &id) {
                bail!(Rejected("不能排列在自身后面"));
            }
            if let Some(after) = &update.after {
                let kind: Option<String> = tx
                    .query_row("SELECT kind FROM channels WHERE id=?1", [after], |r| {
                        r.get(0)
                    })
                    .optional()?;
                if kind.as_deref() != Some(update.kind.as_str()) {
                    bail!(Rejected("排列位置必须是同类频道"));
                }
            }
            if update.id.is_some() {
                check_channel_kind(&tx, &id, update.kind)?;
                if tx.execute(
                    "UPDATE channels SET name=?1,lifetime=?2,description=COALESCE(?4,description) WHERE id=?3",
                    params![name, update.lifetime.as_str(), id,update.description],
                )? != 1
                {
                    bail!(Rejected("频道不存在"));
                }
            } else {
                if tx.query_row("SELECT COUNT(*) FROM channels", [], |r| r.get::<_, u32>(0))? >= 32
                {
                    bail!(Rejected("最多 32 个频道"));
                }
                tx.execute(
                    "INSERT INTO channels(id,name,kind,lifetime,description) VALUES(?1,?2,?3,?4,?5)",
                    params![id, name, update.kind.as_str(), update.lifetime.as_str(),update.description.unwrap_or_default()],
                )?;
            }
            if let Some(rate) = update.audio_bitrate {
                tx.execute("UPDATE channels SET audio_bitrate=?1 WHERE id=?2",params![rate,id])?;
            }
            if update.id.is_none() {permissions::add_creator(&tx,&actor,&id)?;}
            if let Some(hash) = hash {
                tx.execute(
                    "UPDATE channels SET password_hash=?1 WHERE id=?2",
                    params![hash, id],
                )?;
            }
            if update.make_default {
                tx.execute(
                    "INSERT INTO config(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    params![role_key, &id],
                )?;
            }
            if update.id.is_some() {
                let previous:Option<String>=tx.query_row("SELECT id FROM channels WHERE kind=?1 AND position<(SELECT position FROM channels WHERE id=?2) ORDER BY position DESC,rowid DESC LIMIT 1",params![update.kind.as_str(),id],|r|r.get(0)).optional()?;
                if previous!=update.after {permissions::require(&tx,&actor,ReorderChannel,Some(&id))?;}
            }
            let mut ordered = tx
                .prepare(
                    "SELECT id FROM channels WHERE id!=?1 AND kind=?2 ORDER BY position,rowid",
                )?
                .query_map(params![id, update.kind.as_str()], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let index = update
                .after
                .as_ref()
                .and_then(|after| ordered.iter().position(|entry| entry == after))
                .map_or(0, |i| i + 1);
            ordered.insert(index, id.clone());
            for (position, entry) in ordered.into_iter().enumerate() {
                tx.execute(
                    "UPDATE channels SET position=?1 WHERE id=?2",
                    params![position as i64, entry],
                )?;
            }
            audit(&tx, actor.audit_name(), "configure_channel", &id)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    /// Remove empty temporary channels together with their history and message
    /// attachments. Channel files (`files` table) and legacy v16 attachments
    /// keep protecting a channel from automatic removal, matching the previous
    /// behavior for channel files. Returned attachment IDs still need object
    /// deletion by the caller (`ready=-1` is the durable recovery marker).
    pub(crate) async fn cleanup_channels(
        &self,
        channel: Option<String>,
    ) -> Result<CleanedChannels> {
        self.call(move |c| {
            let tx = c.transaction()?;
            let ids = tx.prepare("SELECT id FROM channels WHERE NOT EXISTS(SELECT 1 FROM config WHERE key IN ('default_text_channel','default_voice_channel') AND value=channels.id) AND lifetime='temporary' AND (?1 IS NULL OR id=?1) AND NOT EXISTS(SELECT 1 FROM files WHERE channel=channels.id) AND NOT EXISTS(SELECT 1 FROM attachments WHERE channel=channels.id AND legacy=1)")?.query_map(params![channel],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            let mut attachments = Vec::new();
            for id in &ids {
                let pending = tx
                    .prepare("SELECT id FROM attachments WHERE channel=?1 ORDER BY id")?
                    .query_map([id], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                attachments.extend(pending);
                tx.execute("UPDATE attachments SET ready=-1 WHERE channel=?1", [id])?;
                tx.execute("DELETE FROM messages WHERE channel=?1", [id])?;
                tx.execute("DELETE FROM folders WHERE channel=?1", [id])?;
                permissions::remove_channel(&tx, id)?;
                tx.execute("DELETE FROM channels WHERE id=?1", [id])?;
            }
            tx.commit()?;
            Ok(CleanedChannels { channels: ids, attachments })
        }).await
    }
    pub async fn delete_channel(
        &self,
        actor: AdminActor,
        id: String,
        occupants: Vec<String>,
    ) -> Result<Vec<String>> {
        self.call(move |c| {
            let tx = c.transaction()?;
            permissions::require(&tx, &actor, DeleteChannel, Some(&id))?;
            for uid in occupants {
                permissions::protect(&tx, &actor, &uid)?;
            }
            let (default_text, default_voice) = default_roles(&tx)?;
            if default_text.as_deref() == Some(&id) || default_voice.as_deref() == Some(&id) {
                bail!(Rejected("不能删除默认频道"));
            }
            if !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM channels WHERE id=?1)",
                [&id],
                |r| r.get::<_, bool>(0),
            )? {
                bail!(Rejected("频道不存在"));
            }
            // Channel files keep their existing protection. Chat attachments and
            // history are intentionally removed with an explicitly deleted channel.
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM files WHERE channel=?1)",
                [&id],
                |r| r.get::<_, bool>(0),
            )? {
                bail!(Rejected("频道中有频道文件，不能删除"));
            }
            let attachments = tx
                .prepare("SELECT id FROM attachments WHERE channel=?1 ORDER BY id")?
                .query_map([&id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let attachment_count = attachments.len();
            if attachment_count > 0 {
                tx.execute("UPDATE attachments SET ready=-1 WHERE channel=?1", [&id])?;
            }
            let messages = tx.execute("DELETE FROM messages WHERE channel=?1", [&id])?;
            permissions::remove_channel(&tx, &id)?;
            if tx.execute("DELETE FROM channels WHERE id=?1", [&id])? != 1 {
                bail!(Rejected("频道不存在"));
            }
            tx.execute("DELETE FROM folders WHERE channel=?1", [&id])?;
            audit(&tx, actor.audit_name(), "delete_channel", &id)?;
            audit(
                &tx,
                actor.audit_name(),
                "delete_channel_history",
                &format!("{id} messages={messages} attachments={attachment_count}"),
            )?;
            tx.commit()?;
            Ok(attachments)
        })
        .await
    }
    pub async fn identity(&self, uid: String) -> Result<Identity> {
        self.call(move |c| read(c, &uid)).await
    }
}
fn check_channel_kind(db: &Connection, id: &str, kind: ChannelKind) -> Result<()> {
    let existing: Option<String> = db
        .query_row("SELECT kind FROM channels WHERE id=?1", [id], |r| r.get(0))
        .optional()?;
    match existing.as_deref() {
        None => bail!(Rejected("频道不存在")),
        Some(existing) if existing != kind.as_str() => {
            bail!(Rejected("已创建的频道不能更改文字/语音用途"));
        }
        _ => Ok(()),
    }
}
fn file_root(path: &Path) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(".files");
    PathBuf::from(path)
}

/// Copy the TLS identity directory into a new backup. The private key keeps
/// 0600 permissions (and the directory 0700) on Unix; Windows relies on the
/// per-user profile directory instead of a force-changed ACL, as documented.
fn copy_tls_directory(source: &Path, output: &Path) -> Result<()> {
    std::fs::create_dir(output).context("无法创建备份 TLS 目录")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(output, std::fs::Permissions::from_mode(0o700))?;
    }
    for entry in std::fs::read_dir(source).context("无法读取 TLS 身份目录")? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if !kind.is_file() {
            bail!("TLS 身份目录包含不支持的条目，拒绝备份");
        }
        let name = entry.file_name();
        let target = output.join(&name);
        std::fs::copy(entry.path(), &target).context("复制 TLS 身份文件失败")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

fn privilege_digest(code: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(code.as_bytes()))
}
fn issue_privilege_code(c: &Connection) -> Result<String> {
    use base64::Engine;
    use rand::RngCore;
    let mut bytes = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let code = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    c.execute("INSERT INTO config VALUES('privilege_code_hash',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [privilege_digest(&code)])?;
    c.execute(
        "INSERT OR IGNORE INTO config VALUES('privilege_code_issued','1')",
        [],
    )?;
    audit(c, "cli", "issue_privilege_code", "server")?;
    Ok(code)
}
fn revoke_code(c: &Connection) -> Result<()> {
    c.execute("DELETE FROM config WHERE key='privilege_code_hash'", [])?;
    c.execute(
        "INSERT OR IGNORE INTO config VALUES('privilege_code_issued','1')",
        [],
    )?;
    Ok(())
}
fn read(c: &Connection, uid: &str) -> Result<Identity> {
    c.query_row(
        "SELECT admin,banned FROM identities WHERE uid=?1",
        [uid],
        |r| {
            Ok(Identity {
                uid: uid.into(),
                admin: r.get(0)?,
                banned: r.get(1)?,
            })
        },
    )
    .optional()?
    .context(Rejected("身份不存在"))
}
pub(crate) fn admin(c: &Connection, actor: &AdminActor) -> Result<()> {
    let AdminActor::Identity(uid) = actor else {
        return Ok(());
    };
    let i = read(c, uid)?;
    if !i.admin || i.banned {
        bail!(Rejected("需要管理员权限"));
    }
    Ok(())
}
pub(crate) fn audit(c: &Connection, actor: &str, action: &str, target: &str) -> Result<()> {
    c.execute(
        "INSERT INTO audit(actor,action,target) VALUES(?1,?2,?3)",
        params![actor, action, target],
    )?;
    Ok(())
}

// Hashing runs outside the hub and SQLite locks, under the caller's existing task limit.
pub(crate) async fn hash_channel_password(password: Option<String>) -> Result<Option<String>> {
    tokio::task::spawn_blocking(move || {
        password
            .map(|password| {
                if password.is_empty() || password.len() > 256 {
                    bail!(Rejected("频道密码需 1–256 字节；取消密码请使用清除操作"));
                }
                Argon2::default()
                    .hash_password(
                        password.as_bytes(),
                        &SaltString::generate(&mut rand::rngs::OsRng),
                    )
                    .map(|hash| hash.to_string())
                    .map_err(|e| anyhow::anyhow!(e.to_string()))
            })
            .transpose()
    })
    .await?
}
pub(crate) async fn verify_channel_password(hash: String, password: String) -> Result<()> {
    if password.len() > 256 {
        bail!(Rejected("频道密码不正确"));
    }
    tokio::task::spawn_blocking(move || {
        let hash =
            PasswordHash::new(&hash).map_err(|e| anyhow::anyhow!("频道密码配置无效：{e}"))?;
        match Argon2::default().verify_password(password.as_bytes(), &hash) {
            Ok(()) => Ok(()),
            Err(argon2::password_hash::Error::Password) => Err(Rejected("频道密码不正确").into()),
            Err(error) => Err(anyhow::anyhow!("频道密码配置无效：{error}")),
        }
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn cancelled_database_callers_keep_their_budget_until_sql_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("bounded.sqlite3")).unwrap();
        let (entered, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::sync_channel(1);
        let owner = store.clone();
        let blocker = tokio::spawn(async move {
            owner
                .call(move |_| {
                    let _ = entered.send(());
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(())
                })
                .await
        });
        ready.await.unwrap();
        // Poll once to submit each job behind the held database lock. Dropping
        // these caller futures must not free capacity while their SQL still runs.
        let mut pending = (0..63)
            .map(|_| Box::pin(store.call(|_| Ok(()))))
            .collect::<Vec<_>>();
        for work in &mut pending {
            assert!(futures::poll!(work.as_mut()).is_pending());
        }
        drop(pending);
        let rejected =
            tokio::time::timeout(Duration::from_millis(200), store.call(|_| Ok(()))).await;
        release.send(()).unwrap();
        blocker.await.unwrap().unwrap();
        assert!(matches!(rejected, Ok(Err(ref error)) if error.to_string() == "通信存储繁忙"));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !store.idle() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        store.call(|_| Ok(())).await.unwrap();
    }

    fn channel_update(
        id: Option<&str>,
        name: &str,
        kind: ChannelKind,
        lifetime: ChannelLifetime,
        make_default: bool,
    ) -> ChannelUpdate {
        ChannelUpdate {
            audio_bitrate: None,
            description: None,
            id: id.map(str::to_owned),
            name: name.to_owned(),
            kind,
            lifetime,
            after: None,
            password: crate::protocol::ChannelPasswordChange::Keep,
            make_default,
        }
    }

    #[tokio::test]
    async fn default_roles_are_protected_renameable_and_switch_by_kind() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("defaults.sqlite3")).unwrap();
        assert_eq!(
            store.default_text_channel().await.unwrap().as_deref(),
            Some("lobby-text")
        );
        assert_eq!(
            store.default_voice_channel().await.unwrap().as_deref(),
            Some("lobby-voice")
        );
        assert_eq!(store.default_channel().await.unwrap(), "lobby-voice");

        for id in ["lobby-text", "lobby-voice"] {
            let error = store
                .delete_channel(AdminActor::Local, id.into(), Vec::new())
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "不能删除默认频道");
        }

        // Both roles keep their defaults across rename.
        store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    Some("lobby-text"),
                    "文字大厅",
                    ChannelKind::Text,
                    ChannelLifetime::Permanent,
                    false,
                ),
                None,
            )
            .await
            .unwrap();
        store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    Some("lobby-voice"),
                    "语音大厅",
                    ChannelKind::Voice,
                    ChannelLifetime::Permanent,
                    false,
                ),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            store.default_text_channel().await.unwrap().as_deref(),
            Some("lobby-text")
        );
        assert_eq!(
            store.default_voice_channel().await.unwrap().as_deref(),
            Some("lobby-voice")
        );
        let renamed = store.channels().await.unwrap();
        assert_eq!(
            renamed
                .iter()
                .find(|channel| channel.id == "lobby-text")
                .unwrap()
                .name,
            "文字大厅"
        );
        assert_eq!(
            renamed
                .iter()
                .find(|channel| channel.id == "lobby-voice")
                .unwrap()
                .name,
            "语音大厅"
        );
        assert!(
            renamed
                .iter()
                .find(|channel| channel.id == "lobby-text")
                .unwrap()
                .is_default_text
        );
        assert!(
            renamed
                .iter()
                .find(|channel| channel.id == "lobby-voice")
                .unwrap()
                .is_default_voice
        );

        // A default channel can never become temporary.
        let error = store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    Some("lobby-text"),
                    "文字大厅",
                    ChannelKind::Text,
                    ChannelLifetime::Temporary,
                    false,
                ),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "默认频道必须永久保留");

        // Create one new channel per role, then try a temporary new default.
        store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    None,
                    "公告",
                    ChannelKind::Text,
                    ChannelLifetime::Permanent,
                    false,
                ),
                None,
            )
            .await
            .unwrap();
        store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    None,
                    "语音二",
                    ChannelKind::Voice,
                    ChannelLifetime::Permanent,
                    false,
                ),
                None,
            )
            .await
            .unwrap();
        let error = store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    None,
                    "临时默认",
                    ChannelKind::Text,
                    ChannelLifetime::Temporary,
                    true,
                ),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "默认频道必须永久保留");
        let channels = store.channels().await.unwrap();
        let announcement = channels
            .iter()
            .find(|channel| channel.name == "公告")
            .unwrap()
            .id
            .clone();
        let second_voice = channels
            .iter()
            .find(|channel| channel.name == "语音二")
            .unwrap()
            .id
            .clone();
        assert!(!channels.iter().any(|channel| channel.name == "临时默认"));

        // make_default is scoped by channel kind: the text default changes
        // without changing the voice default or the legacy admission target.
        store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    Some(&announcement),
                    "公告",
                    ChannelKind::Text,
                    ChannelLifetime::Permanent,
                    true,
                ),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            store.default_text_channel().await.unwrap().as_deref(),
            Some(announcement.as_str())
        );
        assert_eq!(
            store.default_voice_channel().await.unwrap().as_deref(),
            Some("lobby-voice")
        );
        assert_eq!(store.default_channel().await.unwrap(), "lobby-voice");

        // Switching the voice default moves the legacy target with it.
        store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    Some(&second_voice),
                    "语音二",
                    ChannelKind::Voice,
                    ChannelLifetime::Permanent,
                    true,
                ),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            store.default_voice_channel().await.unwrap().as_deref(),
            Some(second_voice.as_str())
        );
        assert_eq!(store.default_channel().await.unwrap(), second_voice);
        let channels = store.channels().await.unwrap();
        let announcement_row = channels
            .iter()
            .find(|channel| channel.id == announcement)
            .unwrap();
        let second_voice_row = channels
            .iter()
            .find(|channel| channel.id == second_voice)
            .unwrap();
        assert!(announcement_row.is_default_text && !announcement_row.is_default);
        assert!(second_voice_row.is_default_voice && second_voice_row.is_default);
        assert_eq!(
            channels.iter().filter(|channel| channel.is_default).count(),
            1
        );
        assert_eq!(
            channels
                .iter()
                .filter(|channel| channel.is_default_text)
                .count(),
            1
        );
        assert_eq!(
            channels
                .iter()
                .filter(|channel| channel.is_default_voice)
                .count(),
            1
        );
        assert!(
            !channels
                .iter()
                .find(|channel| channel.id == "lobby-text")
                .unwrap()
                .is_default_text
        );
        assert!(
            !channels
                .iter()
                .find(|channel| channel.id == "lobby-voice")
                .unwrap()
                .is_default_voice
        );

        // Former defaults become ordinary channels once replaced.
        store
            .delete_channel(AdminActor::Local, "lobby-text".into(), Vec::new())
            .await
            .unwrap();
        store
            .delete_channel(AdminActor::Local, "lobby-voice".into(), Vec::new())
            .await
            .unwrap();
        for id in [&announcement, &second_voice] {
            let error = store
                .delete_channel(AdminActor::Local, id.clone(), Vec::new())
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "不能删除默认频道");
        }
    }

    #[tokio::test]
    async fn channel_cap_stays_32_for_both_creation_paths() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("cap.sqlite3")).unwrap();
        assert_eq!(store.channels().await.unwrap().len(), 2);
        for index in 0..29 {
            store
                .channel(
                    AdminActor::Local,
                    None,
                    format!("legacy-{index}"),
                    Some(ChannelKind::Voice),
                )
                .await
                .unwrap();
        }
        assert_eq!(store.channels().await.unwrap().len(), 31);
        store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    None,
                    "configured-at-cap",
                    ChannelKind::Text,
                    ChannelLifetime::Permanent,
                    false,
                ),
                None,
            )
            .await
            .unwrap();
        assert_eq!(store.channels().await.unwrap().len(), 32);

        let legacy_error = store
            .channel(
                AdminActor::Local,
                None,
                "overflow-legacy".into(),
                Some(ChannelKind::Voice),
            )
            .await
            .unwrap_err();
        assert_eq!(legacy_error.to_string(), "最多 32 个频道");
        let configured_error = store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    None,
                    "overflow-configured",
                    ChannelKind::Voice,
                    ChannelLifetime::Permanent,
                    false,
                ),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(configured_error.to_string(), "最多 32 个频道");
        assert_eq!(store.channels().await.unwrap().len(), 32);

        let configured_id = store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|channel| channel.name == "configured-at-cap")
            .unwrap()
            .id;
        store
            .delete_channel(AdminActor::Local, configured_id, Vec::new())
            .await
            .unwrap();
        assert_eq!(store.channels().await.unwrap().len(), 31);
        store
            .channel(
                AdminActor::Local,
                None,
                "after-legacy".into(),
                Some(ChannelKind::Voice),
            )
            .await
            .unwrap();
        assert_eq!(store.channels().await.unwrap().len(), 32);

        let legacy_id = store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|channel| channel.name == "legacy-28")
            .unwrap()
            .id;
        store
            .delete_channel(AdminActor::Local, legacy_id, Vec::new())
            .await
            .unwrap();
        assert_eq!(store.channels().await.unwrap().len(), 31);
        store
            .configure_channel(
                AdminActor::Local,
                channel_update(
                    None,
                    "after-configured",
                    ChannelKind::Voice,
                    ChannelLifetime::Permanent,
                    false,
                ),
                None,
            )
            .await
            .unwrap();
        assert_eq!(store.channels().await.unwrap().len(), 32);
    }
}
