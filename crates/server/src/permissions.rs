//! Server-owned additive authorization. Group membership is keyed by persistent UID and channel ID.
use crate::{
    protocol::Permissions,
    store::{admin, audit, AdminActor, Rejected, Store},
};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ViewPermissions,
    EditServerName,
    EditWelcome,
    CreateTemporary,
    CreatePermanent,
    EditAllChannels,
    DeleteAllChannels,
    Kick,
    Ban,
    Unban,
    ViewChannel,
    Subscribe,
    JoinVoice,
    Speak,
    UsePriority,
    SetPriority,
    ReadMessages,
    Text,
    AttachFiles,
    ServerText,
    ListFiles,
    Upload,
    Download,
    RenameFiles,
    DeleteFiles,
    RemoveMember,
    EditName,
    EditDescription,
    EditAudio,
    EditPassword,
    MakeTemporary,
    MakePermanent,
    DeleteChannel,
    AssignChannelGroup,
    ReorderChannel,
}
use Capability::*;
pub const ALL: &[Capability] = &[
    ViewPermissions,
    EditServerName,
    EditWelcome,
    CreateTemporary,
    CreatePermanent,
    EditAllChannels,
    DeleteAllChannels,
    Kick,
    Ban,
    Unban,
    ViewChannel,
    Subscribe,
    JoinVoice,
    Speak,
    UsePriority,
    SetPriority,
    ReadMessages,
    Text,
    AttachFiles,
    ServerText,
    ListFiles,
    Upload,
    Download,
    RenameFiles,
    DeleteFiles,
    RemoveMember,
    EditName,
    EditDescription,
    EditAudio,
    EditPassword,
    MakeTemporary,
    MakePermanent,
    DeleteChannel,
    AssignChannelGroup,
    ReorderChannel,
];
impl Capability {
    pub fn channel_scoped(self) -> bool {
        !matches!(
            self,
            ViewPermissions
                | EditServerName
                | EditWelcome
                | CreateTemporary
                | CreatePermanent
                | EditAllChannels
                | DeleteAllChannels
                | Kick
                | Ban
                | Unban
                | ServerText
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    Server,
    Channel,
}
impl GroupKind {
    fn sql(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Channel => "channel",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct GroupInput {
    pub id: Option<String>,
    pub kind: GroupKind,
    pub name: String,
    pub capabilities: Vec<Capability>,
    pub assignable: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct PermissionGroup {
    pub id: String,
    pub kind: GroupKind,
    pub name: String,
    pub protected: bool,
    pub builtin: bool,
    pub capabilities: Vec<Capability>,
    pub assignable: Vec<String>,
    pub uses: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct GroupDefaults {
    pub server: String,
    pub channel: String,
    pub creator: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct PermissionConfig {
    pub groups: Vec<PermissionGroup>,
    pub defaults: GroupDefaults,
    pub editable: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct PermissionSource {
    pub id: String,
    pub name: String,
    pub capabilities: Vec<Capability>,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct ChannelAccess {
    pub channel: String,
    pub group: String,
    pub group_name: String,
    pub local: Vec<Capability>,
    pub capabilities: Vec<Capability>,
    pub assignable: Vec<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, TS)]
pub struct AccessState {
    pub admin: bool,
    pub server: Vec<Capability>,
    pub sources: Vec<PermissionSource>,
    pub channels: Vec<ChannelAccess>,
}
impl AccessState {
    pub fn can(&self, cap: Capability, channel: Option<&str>) -> bool {
        self.admin
            || match channel {
                None => self.server.contains(&cap),
                Some(id) => self.channels.iter().any(|c| {
                    c.channel == id
                        && c.capabilities.contains(&ViewChannel)
                        && c.capabilities.contains(&cap)
                }),
            }
    }
    pub fn permissions(&self, channel: &str) -> Permissions {
        Permissions {
            speak: self.can(Speak, Some(channel)),
            text: self.can(Text, Some(channel)),
            attach_files: self.can(AttachFiles, Some(channel)),
            upload: self.can(Upload, Some(channel)),
            download: self.can(Download, Some(channel)),
            delete_files: self.can(DeleteFiles, Some(channel)),
        }
    }
    pub fn public(mut self) -> Self {
        self.channels
            .retain(|c| c.capabilities.contains(&ViewChannel));
        self
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct GroupMember {
    pub default_group: String,
    pub access: Option<AccessState>,
    pub uid: String,
    pub channel: Option<String>,
    pub server_groups: Vec<String>,
    pub channel_group: Option<String>,
    pub options: Vec<PermissionGroup>,
}
const ADMIN: &str = "server-administrators";
const SERVER_GUEST: &str = "server-guests";
const CHANNEL_GUEST: &str = "channel-guests";
const BASIC: &[Capability] = &[ViewChannel, Subscribe, JoinVoice, ReadMessages, ListFiles];

/// v18 narrows the built-in default guest group to the voice/read baseline.
/// Only the exact historical default set (`BASIC + Download + Text`) is
/// changed; custom groups, other groups and administrators are untouched.
/// Returns whether a change was made. The caller runs this inside the v18
/// transaction, so a failure rolls back both the permission and audit write.
pub(crate) fn migrate_guest_defaults(db: &Connection) -> Result<bool> {
    let encoded: Option<String> = db
        .query_row(
            "SELECT capabilities FROM permission_groups WHERE id=?1",
            [SERVER_GUEST],
            |r| r.get(0),
        )
        .optional()?;
    let Some(encoded) = encoded else {
        return Ok(false);
    };
    // Unknown/retired capabilities or malformed JSON are "custom": leave them
    // exactly as stored instead of widening or losing data.
    let Ok(raw) = serde_json::from_str::<Vec<String>>(&encoded) else {
        return Ok(false);
    };
    const OLD_DEFAULT: [&str; 7] = [
        "view_channel",
        "subscribe",
        "join_voice",
        "read_messages",
        "list_files",
        "download",
        "text",
    ];
    let unique: BTreeSet<&str> = raw.iter().map(String::as_str).collect();
    if raw.len() != OLD_DEFAULT.len()
        || unique.len() != OLD_DEFAULT.len()
        || !unique.iter().all(|cap| OLD_DEFAULT.contains(cap))
    {
        return Ok(false);
    }
    let baseline = serde_json::to_string(&BASIC)?;
    if baseline == encoded {
        return Ok(false);
    }
    db.execute(
        "UPDATE permission_groups SET capabilities=?1 WHERE id=?2",
        params![baseline, SERVER_GUEST],
    )?;
    crate::store::audit(db, "migration", "guest_default_permissions", SERVER_GUEST)?;
    Ok(true)
}

pub(crate) fn migrate(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS permission_groups(
        id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('server','channel')),name TEXT NOT NULL,
        protected INTEGER NOT NULL DEFAULT 0,capabilities TEXT NOT NULL,assignable TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS server_group_members(uid TEXT NOT NULL REFERENCES identities(uid),group_id TEXT NOT NULL REFERENCES permission_groups(id),PRIMARY KEY(uid,group_id));
        CREATE TABLE IF NOT EXISTS channel_group_members(uid TEXT NOT NULL REFERENCES identities(uid),channel TEXT NOT NULL REFERENCES channels(id),group_id TEXT NOT NULL REFERENCES permission_groups(id),PRIMARY KEY(uid,channel));
        CREATE INDEX IF NOT EXISTS channel_group_scope ON channel_group_members(channel);")?;
    let mut creator = BASIC.to_vec();
    creator.extend([Speak, EditName, EditDescription, EditPassword]);
    // Historical seed groups stay minimal; existing group grants are never widened on upgrade.
    for (id, kind, name, protected, caps) in [
        (ADMIN, "server", "服务器管理员", true, ALL.to_vec()),
        ("server-members", "server", "普通成员", false, Vec::new()),
        (
            "channel-members",
            "channel",
            "频道成员",
            false,
            BASIC.to_vec(),
        ),
        ("channel-creators", "channel", "频道管理员", false, creator),
    ] {
        db.execute(
            "INSERT OR IGNORE INTO permission_groups VALUES(?1,?2,?3,?4,?5,'[]')",
            params![id, kind, name, protected, serde_json::to_string(&caps)?],
        )?;
    }
    db.execute(
        "INSERT OR IGNORE INTO config VALUES('permission_defaults',?1)",
        [serde_json::to_string(&GroupDefaults {
            server: "server-members".into(),
            channel: "channel-members".into(),
            creator: "channel-creators".into(),
        })?],
    )?;
    db.execute(
        "INSERT OR IGNORE INTO server_group_members SELECT uid,'server-members' FROM identities",
        [],
    )?;
    Ok(())
}
pub(crate) fn migrate_guests(db: &Connection) -> Result<()> {
    let mut d = defaults(db)?;
    // Pin the previous fallback before changing it: existing users retain their
    // per-channel grants, including explicit assignments, instead of being demoted.
    db.execute(
        "INSERT OR IGNORE INTO channel_group_members(uid,channel,group_id)
         SELECT identities.uid,channels.id,?1 FROM identities CROSS JOIN channels",
        [&d.channel],
    )?;
    let mut server = BASIC.to_vec();
    server.push(Download);
    for (id, kind, caps) in [
        (SERVER_GUEST, "server", server),
        (CHANNEL_GUEST, "channel", vec![Speak]),
    ] {
        db.execute(
            "INSERT OR IGNORE INTO permission_groups(id,kind,name,protected,capabilities,assignable) VALUES(?1,?2,'访客',0,?3,'[]')",
            params![id, kind, serde_json::to_string(&caps)?],
        )?;
    }
    d.server = SERVER_GUEST.into();
    d.channel = CHANNEL_GUEST.into();
    db.execute(
        "UPDATE config SET value=?1 WHERE key='permission_defaults'",
        [serde_json::to_string(&d)?],
    )?;
    Ok(())
}
pub(crate) fn migrate_attachment_permission(db: &Connection) -> Result<()> {
    let rows = db
        .prepare("SELECT id,capabilities FROM permission_groups ORDER BY id")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, encoded) in rows {
        // The protected admin group already projects ALL dynamically; never
        // rewrite its stored value. Preserve retired/unknown raw strings on
        // every other row and only append the new grants required by v16.
        if id == ADMIN {
            continue;
        }
        let mut capabilities: Vec<String> = serde_json::from_str(&encoded)?;
        let had_text = capabilities.iter().any(|cap| cap == "text");
        let mut changed = false;
        if id == SERVER_GUEST && !had_text {
            capabilities.push("text".into());
            changed = true;
        }
        // A group that could already send text could already attach files
        // before v16. Adding the new capability preserves that ability; groups
        // that did not have Text stay at the documented default (off).
        if had_text && !capabilities.iter().any(|cap| cap == "attach_files") {
            capabilities.push("attach_files".into());
            changed = true;
        }
        if changed {
            db.execute(
                "UPDATE permission_groups SET capabilities=?2 WHERE id=?1",
                params![id, serde_json::to_string(&capabilities)?],
            )?;
        }
    }
    Ok(())
}
fn builtin(id: &str) -> bool {
    matches!(id, ADMIN | SERVER_GUEST | CHANNEL_GUEST)
}
fn defaults(db: &Connection) -> Result<GroupDefaults> {
    Ok(serde_json::from_str(&db.query_row(
        "SELECT value FROM config WHERE key='permission_defaults'",
        [],
        |r| r.get::<_, String>(0),
    )?)?)
}
fn read_capabilities(json: &str) -> Result<Vec<Capability>> {
    // Old databases retain the retired grant for backup compatibility. It is
    // never exposed or executable; other unknown capabilities remain errors.
    serde_json::from_str::<Vec<String>>(json)?
        .into_iter()
        .filter(|cap| !matches!(cap.as_str(), "move_members" | "edit_capacity"))
        .map(|cap| serde_json::from_value(serde_json::Value::String(cap)).map_err(Into::into))
        .collect()
}
fn groups(db: &Connection) -> Result<Vec<PermissionGroup>> {
    let rows=db.prepare("SELECT id,kind,name,protected,capabilities,assignable FROM permission_groups ORDER BY protected DESC,kind,id IN ('server-guests','channel-guests'),name,id")?.query_map([],|r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,bool>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(id, kind, name, protected, caps, assignable)| {
            let kind = if kind == "server" {
                GroupKind::Server
            } else {
                GroupKind::Channel
            };
            let uses = if protected {
                db.query_row("SELECT COUNT(*) FROM identities WHERE admin=1", [], |r| {
                    r.get(0)
                })?
            } else {
                db.query_row(
                    if kind == GroupKind::Server {
                        "SELECT COUNT(*) FROM server_group_members WHERE group_id=?1"
                    } else {
                        "SELECT COUNT(*) FROM channel_group_members WHERE group_id=?1"
                    },
                    [&id],
                    |r| r.get(0),
                )?
            };
            // Protected administrator roles represent the complete current capability
            // set without widening any ordinary role's stored grants.
            let capabilities = if id == ADMIN {
                ALL.to_vec()
            } else {
                read_capabilities(&caps)?
            };
            Ok(PermissionGroup {
                builtin: builtin(&id),
                id,
                kind,
                name,
                protected,
                capabilities,
                assignable: serde_json::from_str(&assignable)?,
                uses,
            })
        })
        .collect()
}
fn group<'a>(all: &'a [PermissionGroup], id: &str, kind: GroupKind) -> Result<&'a PermissionGroup> {
    all.iter()
        .find(|g| g.id == id && g.kind == kind)
        .context(Rejected("组不存在或范围不符"))
}
fn validate_group_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.chars().count() > 48 || name.chars().any(char::is_control) {
        bail!(Rejected("组名称需 1–48 个可显示字符"));
    }
    Ok(())
}
fn identity_admin(db: &Connection, uid: &str) -> Result<bool> {
    db.query_row(
        "SELECT admin FROM identities WHERE uid=?1 AND banned=0",
        [uid],
        |r| r.get(0),
    )
    .optional()?
    .context(Rejected("身份不存在或不可用"))
}
fn server_ids(db: &Connection, uid: &str, is_admin: bool) -> Result<Vec<String>> {
    let mut ids = db
        .prepare("SELECT group_id FROM server_group_members WHERE uid=?1 ORDER BY group_id")?
        .query_map([uid], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    // Guest is a fallback, not an additive grant. This also gives old mixed
    // memberships the same effective permissions as newly saved memberships.
    if is_admin || ids.iter().any(|id| id != SERVER_GUEST) {
        ids.retain(|id| id != SERVER_GUEST);
    } else if ids.is_empty() {
        ids.push(SERVER_GUEST.into());
    }
    Ok(ids)
}
pub(crate) fn state(db: &Connection, uid: &str) -> Result<AccessState> {
    let is_admin = identity_admin(db, uid)?;
    let all = groups(db)?;
    let d = defaults(db)?;
    let mut sources = Vec::new();
    for id in server_ids(db, uid, is_admin)? {
        let g = group(&all, &id, GroupKind::Server)?;
        sources.push(PermissionSource {
            id: g.id.clone(),
            name: g.name.clone(),
            capabilities: g.capabilities.clone(),
        });
    }
    if is_admin {
        let g = group(&all, ADMIN, GroupKind::Server)?;
        sources.push(PermissionSource {
            id: g.id.clone(),
            name: g.name.clone(),
            capabilities: ALL.to_vec(),
        });
    }
    let server = if is_admin {
        ALL.to_vec()
    } else {
        sources
            .iter()
            .flat_map(|s| s.capabilities.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let mut channels = Vec::new();
    let ids = db
        .prepare("SELECT id FROM channels ORDER BY position,rowid")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for channel in ids {
        let id: Option<String> = db
            .query_row(
                "SELECT group_id FROM channel_group_members WHERE uid=?1 AND channel=?2",
                params![uid, channel],
                |r| r.get(0),
            )
            .optional()?;
        let g = group(
            &all,
            id.as_deref().unwrap_or(&d.channel),
            GroupKind::Channel,
        )?;
        let mut caps = server
            .iter()
            .copied()
            .chain(g.capabilities.iter().copied())
            .collect::<BTreeSet<_>>();
        if server.contains(&EditAllChannels) {
            caps.extend([
                EditName,
                EditDescription,
                EditAudio,
                EditPassword,
                MakeTemporary,
                MakePermanent,
                ReorderChannel,
            ]);
        }
        if server.contains(&DeleteAllChannels) {
            caps.insert(DeleteChannel);
        }
        channels.push(ChannelAccess {
            channel,
            group: g.id.clone(),
            group_name: g.name.clone(),
            local: g.capabilities.clone(),
            capabilities: caps.into_iter().collect(),
            assignable: g.assignable.clone(),
        });
    }
    Ok(AccessState {
        admin: is_admin,
        server,
        sources,
        channels,
    })
}
pub(crate) fn require(
    db: &Connection,
    actor: &AdminActor,
    cap: Capability,
    channel: Option<&str>,
) -> Result<()> {
    if let AdminActor::Identity(uid) = actor {
        if !state(db, uid)?.can(cap, channel) {
            bail!(Rejected("权限不足"));
        }
    }
    Ok(())
}
pub(crate) fn protect(db: &Connection, actor: &AdminActor, target: &str) -> Result<()> {
    let target_admin: bool = db
        .query_row("SELECT admin FROM identities WHERE uid=?1", [target], |r| {
            r.get(0)
        })
        .optional()?
        .context(Rejected("身份不存在"))?;
    if target_admin && matches!(actor,AdminActor::Identity(uid) if !state(db,uid)?.admin) {
        bail!(Rejected("不能操作服务器管理员"));
    }
    Ok(())
}
pub(crate) fn add_new_identity(db: &Connection, uid: &str) -> Result<()> {
    let d = defaults(db)?;
    db.execute(
        "INSERT INTO server_group_members VALUES(?1,?2)",
        params![uid, d.server],
    )?;
    Ok(())
}
pub(crate) fn add_creator(db: &Connection, actor: &AdminActor, channel: &str) -> Result<()> {
    if let AdminActor::Identity(uid) = actor {
        let d = defaults(db)?;
        db.execute(
            "INSERT INTO channel_group_members VALUES(?1,?2,?3)",
            params![uid, channel, d.creator],
        )?;
    }
    Ok(())
}
pub(crate) fn remove_channel(db: &Connection, channel: &str) -> Result<()> {
    db.execute(
        "DELETE FROM channel_group_members WHERE channel=?1",
        [channel],
    )?;
    Ok(())
}
impl Store {
    pub async fn authorize(
        &self,
        actor: AdminActor,
        cap: Capability,
        channel: Option<String>,
    ) -> Result<()> {
        self.call(move |db| require(db, &actor, cap, channel.as_deref()))
            .await
    }
    pub async fn check_priority(
        &self,
        actor: AdminActor,
        uid: String,
        channel: String,
        enabled: bool,
    ) -> Result<()> {
        self.call(move |db| {
            let own = actor.audit_name();
            if own == uid {
                require(db, &actor, UsePriority, Some(&channel))?;
            } else {
                require(db, &actor, SetPriority, Some(&channel))?;
                protect(db, &actor, &uid)?;
            }
            if enabled && !state(db, &uid)?.can(UsePriority, Some(&channel)) {
                bail!(Rejected("目标没有使用优先发言权限"));
            }
            audit(
                db,
                actor.audit_name(),
                "priority",
                &format!("{channel}:{uid}"),
            )?;
            Ok(())
        })
        .await
    }
    pub async fn check_remove_member(
        &self,
        actor: AdminActor,
        uid: String,
        source: &str,
        destination: &str,
    ) -> Result<()> {
        self.check_remove_member_to(actor, uid, source, Some(destination))
            .await
    }
    /// `RemoveMember` authorization with an optional destination. Legacy
    /// sessions always pass `Some(legacy_default)`; a v2 voice occupant that
    /// cannot enter the default voice is moved to the voice-less state, which
    /// no longer requires `JoinVoice` on a destination channel.
    pub async fn check_remove_member_to(
        &self,
        actor: AdminActor,
        uid: String,
        source: &str,
        destination: Option<&str>,
    ) -> Result<()> {
        let source = source.to_owned();
        let destination = destination.map(str::to_owned);
        self.call(move |db| {
            require(db, &actor, RemoveMember, Some(&source))?;
            if let Some(destination) = destination.as_deref() {
                require(db, &actor, JoinVoice, Some(destination))?;
            }
            protect(db, &actor, &uid)?;
            let destination = destination.as_deref().unwrap_or("");
            audit(
                db,
                actor.audit_name(),
                "remove_member",
                &format!("{source}:{destination}:{uid}"),
            )?;
            Ok(())
        })
        .await
    }
    pub async fn patch_server_info(
        &self,
        actor: AdminActor,
        name: Option<String>,
        welcome: Option<String>,
    ) -> Result<crate::protocol::ServerConfig> {
        self.call(move |db| {
            let tx = db.transaction()?;
            let mut config = crate::settings::read_config(&tx)?;
            if let Some(name) = name {
                require(&tx, &actor, EditServerName, None)?;
                config.name = name;
            }
            if let Some(welcome) = welcome {
                require(&tx, &actor, EditWelcome, None)?;
                config.welcome = welcome;
            }
            crate::settings::validate_config(&config)?;
            tx.execute(
                "INSERT INTO config VALUES('server_config',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [serde_json::to_string(&config)?],
            )?;
            audit(&tx, actor.audit_name(), "server_info", "server")?;
            tx.commit()?;
            Ok(config)
        }).await
    }

    pub async fn access(&self, uid: String) -> Result<AccessState> {
        self.call(move |db| state(db, &uid)).await
    }
    pub async fn permission_config(&self, actor: AdminActor) -> Result<PermissionConfig> {
        self.call(move |db| {
            require(db, &actor, ViewPermissions, None)?;
            let editable = matches!(&actor, AdminActor::Local)
                || matches!(&actor,AdminActor::Identity(uid) if state(db,uid)?.admin);
            Ok(PermissionConfig {
                groups: groups(db)?,
                defaults: defaults(db)?,
                editable,
            })
        })
        .await
    }
    pub async fn save_group(&self, actor: AdminActor, input: GroupInput) -> Result<()> {
        validate_group_name(&input.name)?;
        if input.capabilities.len() > ALL.len() || input.assignable.len() > 64 {
            bail!(Rejected("组配置无效"));
        }
        self.call(move |db| {
            let tx = db.transaction()?;
            admin(&tx, &actor)?;
            let all = groups(&tx)?;
            let id = input.id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            if let Some(old) = all.iter().find(|g| g.id == id) {
                if old.protected || old.kind != input.kind {
                    bail!(Rejected("不能修改受保护组或更改组范围"));
                }
            } else if input.id.is_some() || all.len() >= 64 {
                bail!(Rejected("组不存在或组数量达到上限"));
            }
            let caps = input.capabilities.into_iter().collect::<BTreeSet<_>>();
            if input.kind == GroupKind::Server && caps.contains(&AssignChannelGroup) {
                bail!(Rejected("分配频道组请在频道组中配置委派范围"));
            }
            if input.kind == GroupKind::Channel && caps.iter().any(|c| !c.channel_scoped()) {
                bail!(Rejected("频道组不能授予全服能力"));
            }
            if !input.assignable.is_empty()
                && (input.kind == GroupKind::Server || !caps.contains(&AssignChannelGroup)) {
                bail!(Rejected("只有可分配频道组的频道组才能配置委派列表"));
            }
            let mut allowed = BTreeSet::new();
            for target in input.assignable {
                let target = group(&all, &target, GroupKind::Channel)?;
                if target.id == id || target.capabilities.contains(&AssignChannelGroup) {
                    bail!(Rejected("不能委派自身组或再次授予委派权"));
                }
                allowed.insert(target.id.clone());
            }
            // Delegation is never delegable. Each actor's effective capability subset
            // is rechecked at assignment, including after a target group is edited.
            if caps.contains(&AssignChannelGroup) && all.iter().any(|g| g.assignable.contains(&id)) {
                bail!(Rejected("该修改超出已有委派范围，请先调整委派列表"));
            }
            tx.execute(
                "INSERT INTO permission_groups VALUES(?1,?2,?3,0,?4,?5) ON CONFLICT(id) DO UPDATE SET name=excluded.name,capabilities=excluded.capabilities,assignable=excluded.assignable",
                params![id, input.kind.sql(), input.name.trim(), serde_json::to_string(&caps)?, serde_json::to_string(&allowed)?],
            )?;
            audit(&tx, actor.audit_name(), "save_group", &id)?;
            tx.commit()?;
            Ok(())
        }).await
    }

    pub async fn rename_group(&self, actor: AdminActor, id: String, name: String) -> Result<()> {
        validate_group_name(&name)?;
        self.call(move |db| {
            let tx = db.transaction()?;
            admin(&tx, &actor)?;
            if !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM permission_groups WHERE id=?1)",
                [&id],
                |r| r.get::<_, bool>(0),
            )? {
                bail!(Rejected("组不存在"));
            }
            // Even the administrator group's label is editable by an administrator.
            // Never change protection, grants or memberships through this operation.
            tx.execute(
                "UPDATE permission_groups SET name=?2 WHERE id=?1",
                params![id, name.trim()],
            )?;
            audit(&tx, actor.audit_name(), "rename_group", &id)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn delete_group(&self, actor: AdminActor, id: String) -> Result<()> {
        self.call(move |db| {
            let tx = db.transaction()?;
            admin(&tx, &actor)?;
            let all = groups(&tx)?;
            let g = all
                .iter()
                .find(|g| g.id == id)
                .context(Rejected("组不存在"))?;
            let mut d = defaults(&tx)?;
            if g.builtin {
                bail!(Rejected("内置组不能删除"));
            }
            if g.protected { bail!(Rejected("受保护组不能删除")); }
            // Remove references atomically. Guest replaces missing server roles;
            // other ordinary roles and unrelated channel bindings remain intact.
            match g.kind {
                GroupKind::Server => {
                    tx.execute("INSERT OR IGNORE INTO server_group_members SELECT m.uid,?2 FROM server_group_members m JOIN identities i ON i.uid=m.uid WHERE m.group_id=?1 AND i.admin=0 AND NOT EXISTS(SELECT 1 FROM server_group_members other WHERE other.uid=m.uid AND other.group_id NOT IN (?1,?2))", params![id, SERVER_GUEST])?;
                    tx.execute("DELETE FROM server_group_members WHERE group_id=?1", [&id])?;
                    if d.server == id { d.server = SERVER_GUEST.into(); }
                }
                GroupKind::Channel => {
                    tx.execute("UPDATE channel_group_members SET group_id=?2 WHERE group_id=?1", params![id, CHANNEL_GUEST])?;
                    if d.channel == id { d.channel = CHANNEL_GUEST.into(); }
                    if d.creator == id { d.creator = CHANNEL_GUEST.into(); }
                }
            }
            tx.execute("UPDATE config SET value=?1 WHERE key='permission_defaults'", [serde_json::to_string(&d)?])?;
            for owner in all.iter().filter(|owner| owner.assignable.contains(&id)) {
                let remaining = owner.assignable.iter().filter(|target| **target != id).collect::<Vec<_>>();
                tx.execute("UPDATE permission_groups SET assignable=?2 WHERE id=?1", params![owner.id, serde_json::to_string(&remaining)?])?;
            }
            tx.execute("DELETE FROM permission_groups WHERE id=?1", [&id])?;
            audit(&tx, actor.audit_name(), "delete_group", &id)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn save_group_defaults(&self, actor: AdminActor, input: GroupDefaults) -> Result<()> {
        self.call(move |db| {
            let tx = db.transaction()?;
            admin(&tx, &actor)?;
            let all = groups(&tx)?;
            if group(&all, &input.server, GroupKind::Server)?.protected {
                bail!(Rejected("不能将管理员组设为普通用户默认组"));
            }
            group(&all, &input.channel, GroupKind::Channel)?;
            group(&all, &input.creator, GroupKind::Channel)?;
            tx.execute(
                "UPDATE config SET value=?1 WHERE key='permission_defaults'",
                [serde_json::to_string(&input)?],
            )?;
            audit(&tx, actor.audit_name(), "group_defaults", "server")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn assign_server_groups(
        &self,
        actor: AdminActor,
        uid: String,
        ids: Vec<String>,
    ) -> Result<()> {
        if ids.len() > 8 {
            bail!(Rejected("每个成员最多八个服务器组"));
        }
        self.call(move |db| {
            let tx = db.transaction()?;
            admin(&tx, &actor)?;
            let is_admin = identity_admin(&tx, &uid)?;
            let all = groups(&tx)?;
            let mut ids = ids.into_iter().collect::<BTreeSet<_>>();
            for id in &ids {
                if group(&all, id, GroupKind::Server)?.protected {
                    bail!(Rejected("请使用专用管理员任免操作"));
                }
            }
            if is_admin || ids.iter().any(|id| id != SERVER_GUEST) {
                ids.remove(SERVER_GUEST);
            } else if ids.is_empty() {
                ids.insert(SERVER_GUEST.into());
            }
            tx.execute("DELETE FROM server_group_members WHERE uid=?1", [&uid])?;
            for id in ids {
                tx.execute(
                    "INSERT INTO server_group_members VALUES(?1,?2)",
                    params![uid, id],
                )?;
            }
            audit(&tx, actor.audit_name(), "server_groups", &uid)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn assign_channel_group(
        &self,
        actor: AdminActor,
        uid: String,
        channel: String,
        id: Option<String>,
    ) -> Result<()> {
        self.call(move |db| {
            let tx = db.transaction()?;
            let all = groups(&tx)?;
            let d = defaults(&tx)?;
            let target = group(
                &all,
                id.as_deref().unwrap_or(&d.channel),
                GroupKind::Channel,
            )?;
            identity_admin(&tx, &uid)?;
            if !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM channels WHERE id=?1)",
                [&channel],
                |r| r.get::<_, bool>(0),
            )? {
                bail!(Rejected("频道不存在"));
            }
            if let AdminActor::Identity(own) = &actor {
                let access = state(&tx, own)?;
                if !access.admin {
                    protect(&tx, &actor, &uid)?;
                    if own == &uid || !access.can(AssignChannelGroup, Some(&channel)) {
                        bail!(Rejected("不能修改自己的组或缺少频道分组权"));
                    }
                    let scope = access
                        .channels
                        .iter()
                        .find(|c| c.channel == channel)
                        .context(Rejected("频道不可见"))?;
                    if !scope.assignable.contains(&target.id)
                        || target.capabilities.contains(&AssignChannelGroup)
                        || target
                            .capabilities
                            .iter()
                            .any(|c| !scope.capabilities.contains(c))
                    {
                        bail!(Rejected("目标组不在当前频道的委派范围内"));
                    }
                }
            }
            tx.execute(
                "DELETE FROM channel_group_members WHERE uid=?1 AND channel=?2",
                params![uid, channel],
            )?;
            if let Some(id) = id {
                tx.execute(
                    "INSERT INTO channel_group_members VALUES(?1,?2,?3)",
                    params![uid, channel, id],
                )?;
            }
            audit(
                &tx,
                actor.audit_name(),
                "channel_group",
                &format!("{channel}:{uid}"),
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn appoint_admin(&self, actor: AdminActor, uid: String, enabled: bool) -> Result<()> {
        self.call(move |db| {
            let tx = db.transaction()?;
            admin(&tx, &actor)?;
            let current = identity_admin(&tx, &uid)?;
            if current
                && !enabled
                && tx.query_row(
                    "SELECT COUNT(*) FROM identities WHERE admin=1 AND banned=0",
                    [],
                    |r| r.get::<_, u32>(0),
                )? <= 1
            {
                bail!(Rejected("不能撤销最后一个服务器管理员"));
            }
            tx.execute(
                "UPDATE identities SET admin=?1 WHERE uid=?2",
                params![enabled, uid],
            )?;
            if enabled {
                tx.execute("DELETE FROM server_group_members WHERE uid=?1 AND group_id=?2", params![uid, SERVER_GUEST])?;
            } else {
                tx.execute("INSERT INTO server_group_members SELECT ?1,?2 WHERE NOT EXISTS(SELECT 1 FROM server_group_members WHERE uid=?1)", params![uid, SERVER_GUEST])?;
            }
            audit(
                &tx,
                actor.audit_name(),
                if enabled {
                    "appoint_admin"
                } else {
                    "revoke_admin"
                },
                &uid,
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn group_member(
        &self,
        actor: AdminActor,
        uid: String,
        channel: Option<String>,
    ) -> Result<GroupMember> {
        self.call(move |db| {
            let all = groups(db)?;
            let own = match &actor {
                AdminActor::Identity(id) => state(db, id)?,
                AdminActor::Local => AccessState {
                    admin: true,
                    ..Default::default()
                },
            };
            identity_admin(db, &uid)?;
            if let Some(id) = &channel {
                if !db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM channels WHERE id=?1)",
                    [id],
                    |r| r.get::<_, bool>(0),
                )? {
                    bail!(Rejected("频道不存在"));
                }
            }
            let channel_group =
                channel
                    .as_ref()
                    .map(|id| {
                        db.query_row(
                "SELECT group_id FROM channel_group_members WHERE uid=?1 AND channel=?2",
                params![uid, id], |r| r.get(0),
            ).optional()
                    })
                    .transpose()?
                    .flatten();
            let default_group = defaults(db)?.channel;
            if own.admin {
                let access = state(db, &uid)?;
                return Ok(GroupMember {
                    default_group,
                    server_groups: server_ids(db, &uid, access.admin)?,
                    access: Some(access.public()),
                    uid,
                    channel,
                    channel_group,
                    options: all.into_iter().filter(|g| !g.protected).collect(),
                });
            }
            let id = channel
                .as_ref()
                .context(Rejected("只有管理员可管理服务器组"))?;
            require(db, &actor, AssignChannelGroup, Some(id))?;
            protect(db, &actor, &uid)?;
            let scope = own
                .channels
                .iter()
                .find(|c| &c.channel == id)
                .context(Rejected("频道不可见"))?;
            let options = all
                .into_iter()
                .filter(|g| {
                    g.kind == GroupKind::Channel
                        && scope.assignable.contains(&g.id)
                        && !g.capabilities.contains(&AssignChannelGroup)
                        && g.capabilities
                            .iter()
                            .all(|c| scope.capabilities.contains(c))
                })
                .collect();
            Ok(GroupMember {
                default_group,
                access: None,
                uid,
                channel,
                channel_group,
                server_groups: vec![],
                options,
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ChannelKind, ChannelLifetime, ChannelPasswordChange, ChannelUpdate};
    use crate::test_permissions::TestPermissions;
    use base64::{engine::general_purpose::STANDARD, Engine};
    struct Fixture {
        _temp: tempfile::TempDir,
        store: Store,
        admin: String,
        a: String,
        b: String,
    }
    async fn install_legacy_lobby(store: &Store) {
        store
            .call(|db| {
                db.execute_batch(
                    "INSERT OR IGNORE INTO channels(id,name,kind,lifetime,position) VALUES('lobby','大厅','voice','permanent',99);
                     INSERT OR REPLACE INTO config(key,value) VALUES('default_channel','lobby');
                     DELETE FROM config WHERE key IN ('default_text_channel','default_voice_channel');",
                )?;
                Ok(())
            })
            .await
            .unwrap();
    }
    async fn identity(store: &Store) -> String {
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        store
            .authenticate(
                STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()),
                String::new(),
            )
            .await
            .unwrap()
            .uid
    }
    impl Fixture {
        async fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let store = Store::open(&temp.path().join("server.db")).unwrap();
            // These regressions exercise the pre-guest configurable baseline;
            // dedicated guest tests below cover the new installation defaults.
            store
                .save_group_defaults(
                    AdminActor::Local,
                    GroupDefaults {
                        server: "server-members".into(),
                        channel: "channel-members".into(),
                        creator: "channel-creators".into(),
                    },
                )
                .await
                .unwrap();
            let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
            let admin = store
                .init_admin(STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()))
                .await
                .unwrap();
            let a = identity(&store).await;
            let b = identity(&store).await;
            Self {
                _temp: temp,
                store,
                admin,
                a,
                b,
            }
        }
        fn administrator(&self) -> AdminActor {
            AdminActor::Identity(self.admin.clone())
        }
        async fn group(
            &self,
            name: &str,
            kind: GroupKind,
            caps: Vec<Capability>,
            assignable: Vec<String>,
        ) -> String {
            self.store
                .save_group(
                    self.administrator(),
                    GroupInput {
                        id: None,
                        kind,
                        name: name.into(),
                        capabilities: caps,
                        assignable,
                    },
                )
                .await
                .unwrap();
            self.store
                .permission_config(self.administrator())
                .await
                .unwrap()
                .groups
                .into_iter()
                .find(|g| g.name == name && !g.protected)
                .unwrap()
                .id
        }
        async fn channel(&self, name: &str) -> String {
            self.store
                .channel(
                    self.administrator(),
                    None,
                    name.into(),
                    Some(ChannelKind::Voice),
                )
                .await
                .unwrap();
            self.store
                .channels()
                .await
                .unwrap()
                .into_iter()
                .find(|c| c.name == name)
                .unwrap()
                .id
        }
    }
    fn update(name: &str) -> ChannelUpdate {
        ChannelUpdate {
            audio_bitrate: None,
            id: None,
            name: name.into(),
            kind: ChannelKind::Voice,
            lifetime: ChannelLifetime::Permanent,
            after: None,
            password: ChannelPasswordChange::Keep,
            make_default: false,
            description: None,
        }
    }
    #[tokio::test]
    async fn channel_audio_is_scoped_validated_and_persisted() {
        let f = Fixture::new().await;
        let a = f.channel("audio-a").await;
        let b = f.channel("audio-b").await;
        let group = f
            .group(
                "audio-editor",
                GroupKind::Channel,
                vec![ViewChannel, EditAudio],
                vec![],
            )
            .await;
        f.store
            .assign_channel_group(f.administrator(), f.a.clone(), a.clone(), Some(group))
            .await
            .unwrap();
        let mut edit = update("audio-a");
        edit.id = Some(a.clone());
        edit.after = Some("lobby-voice".into());
        edit.audio_bitrate = Some(32000);
        f.store
            .configure_channel(AdminActor::Identity(f.a.clone()), edit, None)
            .await
            .unwrap();
        let mut denied = update("audio-b");
        denied.id = Some(b.clone());
        denied.after = Some(a.clone());
        denied.audio_bitrate = Some(64000);
        assert!(f
            .store
            .configure_channel(AdminActor::Identity(f.a.clone()), denied, None)
            .await
            .is_err());
        for rate in [0, 11999, 128001] {
            let mut invalid = update("audio-a");
            invalid.id = Some(a.clone());
            invalid.audio_bitrate = Some(rate);
            assert!(f
                .store
                .configure_channel(f.administrator(), invalid, None)
                .await
                .is_err());
        }
        let reopened = Store::open(&f._temp.path().join("server.db")).unwrap();
        let channels = reopened.channels().await.unwrap();
        assert_eq!(
            channels.iter().find(|c| c.id == a).unwrap().audio_bitrate,
            32000
        );
        assert_eq!(
            channels.iter().find(|c| c.id == b).unwrap().audio_bitrate,
            48000
        );
        // Exercise an actual v14 column layout, not only a changed version tag.
        let migration = f._temp.path().join("v14.db");
        let old = Store::open(&migration).unwrap();
        old.call(|db| {
            db.execute_batch(
                "ALTER TABLE channels DROP COLUMN audio_bitrate; PRAGMA user_version=14;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
        drop(old);
        let migrated = Store::open(&migration).unwrap();
        assert_eq!(migrated.channels().await.unwrap()[0].audio_bitrate, 48000);
    }
    #[tokio::test]
    async fn old_direct_grants_are_inert_and_group_revocation_is_authoritative() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("group-defaults.db")).unwrap();
        let existing = identity(&store).await;
        let old_grants = Permissions {
            speak: true,
            text: true,
            attach_files: false,
            upload: true,
            download: true,
            delete_files: true,
        };
        let old_uid = existing.clone();
        store.call(move |db| {
            db.execute("UPDATE identities SET speak=1,text=1,upload=1,download=1,delete_files=1 WHERE uid=?1", [&old_uid])?;
            // Recreate the pre-v16 guest row so v16 adds Text and v18 can
            // exercise its standard-default downgrade again.
            db.execute(
                "UPDATE permission_groups SET capabilities=?1 WHERE id='server-guests'",
                [r#"["view_channel","subscribe","join_voice","read_messages","list_files","download"]"#],
            )?;
            db.execute_batch("ALTER TABLE channels DROP COLUMN audio_bitrate")?;
            db.pragma_update(None, "user_version", 13)?;
            Ok(())
        }).await.unwrap();
        drop(store);
        let store = Store::open(&temp.path().join("group-defaults.db")).unwrap();
        let mut legacy = serde_json::to_value(crate::protocol::ServerConfig::default()).unwrap();
        legacy["defaults"] = serde_json::to_value(&old_grants).unwrap();
        let stored = serde_json::to_string(&legacy).unwrap();
        let expected_stored = stored.clone();
        store
            .call(move |db| {
                db.execute("INSERT INTO config VALUES('server_config',?1)", [stored])?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(serde_json::to_value(store.server_config().await.unwrap())
            .unwrap()
            .get("defaults")
            .is_none());
        let newcomer = identity(&store).await;
        let old_access = store.access(existing.clone()).await.unwrap();
        // Retired direct grants remain inert. The v18 guest baseline grants
        // voice/read/list access only, so Text/Download are no longer inherited.
        assert!(!old_access.can(Text, Some("lobby")));
        assert!(!old_access.can(Download, Some("lobby")));
        assert!(!old_access.can(Upload, Some("lobby")));
        assert!(!old_access.can(DeleteFiles, Some("lobby")));
        let access = store.access(newcomer.clone()).await.unwrap();
        assert!(access.can(Speak, Some("lobby")));
        assert!(access.can(ViewChannel, Some("lobby")));
        assert!(!access.can(Download, Some("lobby")) && !access.can(Text, Some("lobby")));
        assert!(!access.can(Upload, Some("lobby")) && !access.can(AttachFiles, Some("lobby")));
        assert!(access.sources.iter().all(|s| s.id != "direct"));
        store
            .save_group(
                AdminActor::Local,
                GroupInput {
                    id: Some(CHANNEL_GUEST.into()),
                    kind: GroupKind::Channel,
                    name: "A 访客".into(),
                    capabilities: vec![],
                    assignable: vec![],
                },
            )
            .await
            .unwrap();
        assert!(
            !store
                .access(newcomer)
                .await
                .unwrap()
                .can(Speak, Some("lobby")),
            "group revocation must not be masked by an initial direct grant"
        );
        assert!(
            !store
                .access(existing)
                .await
                .unwrap()
                .can(Speak, Some("lobby")),
            "old direct grants must not bypass group revocation"
        );
        let config = store.permission_config(AdminActor::Local).await.unwrap();
        assert_eq!(
            config
                .groups
                .iter()
                .rfind(|g| g.kind == GroupKind::Channel)
                .unwrap()
                .id,
            CHANNEL_GUEST
        );
        assert_eq!(
            config
                .groups
                .iter()
                .rfind(|g| g.kind == GroupKind::Server)
                .unwrap()
                .id,
            SERVER_GUEST
        );
        let mut caps = BASIC.to_vec();
        caps.push(Text);
        store
            .save_group(
                AdminActor::Local,
                GroupInput {
                    id: None,
                    kind: GroupKind::Server,
                    name: "新成员文字".into(),
                    capabilities: caps,
                    assignable: vec![],
                },
            )
            .await
            .unwrap();
        let id = store
            .permission_config(AdminActor::Local)
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|g| g.name == "新成员文字")
            .unwrap()
            .id;
        store
            .save_group_defaults(
                AdminActor::Local,
                GroupDefaults {
                    server: id,
                    ..config.defaults
                },
            )
            .await
            .unwrap();
        let custom = identity(&store).await;
        let access = store.access(custom).await.unwrap();
        assert!(access.can(Text, Some("lobby")));
        assert!(!access.can(Speak, Some("lobby")) && !access.can(Download, Some("lobby")));
        store
            .call(move |db| {
                assert_eq!(
                    db.query_row(
                        "SELECT value FROM config WHERE key='server_config'",
                        [],
                        |r| r.get::<_, String>(0)
                    )?,
                    expected_stored
                );
                Ok(())
            })
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn guest_is_exclusive_fallback_and_channel_groups_remain_single_scoped() {
        let f = Fixture::new().await;
        f.store
            .save_group_defaults(
                f.administrator(),
                GroupDefaults {
                    server: SERVER_GUEST.into(),
                    channel: CHANNEL_GUEST.into(),
                    creator: "channel-creators".into(),
                },
            )
            .await
            .unwrap();
        let a = f
            .group("A", GroupKind::Server, vec![ViewChannel, Text], vec![])
            .await;
        let b = f.group("B", GroupKind::Server, vec![Upload], vec![]).await;
        f.store
            .assign_server_groups(
                f.administrator(),
                f.a.clone(),
                vec![SERVER_GUEST.into(), a.clone(), b.clone()],
            )
            .await
            .unwrap();
        let access = f.store.access(f.a.clone()).await.unwrap();
        assert!(access.can(Text, Some("lobby-voice")) && access.can(Upload, Some("lobby-voice")));
        assert!(!access.can(Download, Some("lobby-voice")));
        assert!(!access.sources.iter().any(|s| s.id == SERVER_GUEST));
        // Existing mixed rows get the same effective grants without resetting data.
        let uid = f.a.clone();
        f.store
            .call(move |db| {
                db.execute(
                    "INSERT INTO server_group_members VALUES(?1,?2)",
                    params![uid, SERVER_GUEST],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let member = f
            .store
            .group_member(f.administrator(), f.a.clone(), None)
            .await
            .unwrap();
        assert_eq!(member.server_groups.len(), 2);
        assert!(!member.server_groups.contains(&SERVER_GUEST.into()));
        assert!(!f
            .store
            .access(f.a.clone())
            .await
            .unwrap()
            .can(Download, Some("lobby-voice")));
        let channel = f.channel("scoped").await;
        let moderator = f
            .group("moderator", GroupKind::Channel, vec![EditName], vec![])
            .await;
        f.store
            .assign_channel_group(
                f.administrator(),
                f.a.clone(),
                channel.clone(),
                Some(moderator),
            )
            .await
            .unwrap();
        let access = f.store.access(f.a.clone()).await.unwrap();
        assert!(access.can(EditName, Some(&channel)) && !access.can(Speak, Some(&channel)));
        assert!(
            !access.can(EditName, Some("lobby-voice")) && access.can(Speak, Some("lobby-voice"))
        );
        f.store
            .assign_channel_group(f.administrator(), f.a.clone(), channel.clone(), None)
            .await
            .unwrap();
        assert!(f
            .store
            .access(f.a.clone())
            .await
            .unwrap()
            .can(Speak, Some(&channel)));
        f.store
            .assign_server_groups(f.administrator(), f.a.clone(), vec![])
            .await
            .unwrap();
        let fallback = f.store.access(f.a.clone()).await.unwrap();
        assert!(
            fallback.can(ViewChannel, Some("lobby-voice"))
                && fallback.can(Speak, Some("lobby-voice"))
        );
        assert!(
            !fallback.can(Download, Some("lobby-voice"))
                && !fallback.can(Text, Some("lobby-voice")),
            "the v18 guest fallback is the voice/read baseline only"
        );
        f.store
            .appoint_admin(f.administrator(), f.a.clone(), true)
            .await
            .unwrap();
        let member = f
            .store
            .group_member(f.administrator(), f.a.clone(), None)
            .await
            .unwrap();
        assert!(member.access.unwrap().admin && member.server_groups.is_empty());
        f.store
            .appoint_admin(f.administrator(), f.a.clone(), false)
            .await
            .unwrap();
        assert_eq!(
            f.store
                .group_member(f.administrator(), f.a.clone(), None)
                .await
                .unwrap()
                .server_groups,
            vec![SERVER_GUEST]
        );
    }

    #[tokio::test]
    async fn deleting_referenced_groups_restores_guests_atomically_without_kicking_or_cross_channel_grants(
    ) {
        let f = Fixture::new().await;
        let server = f
            .group("remove server", GroupKind::Server, vec![Text], vec![])
            .await;
        let retained = f
            .group("keep server", GroupKind::Server, vec![Download], vec![])
            .await;
        let channel = f
            .group(
                "remove channel",
                GroupKind::Channel,
                vec![Speak, EditName],
                vec![],
            )
            .await;
        let delegate = f
            .group(
                "delegate",
                GroupKind::Channel,
                vec![AssignChannelGroup],
                vec![channel.clone()],
            )
            .await;
        let room = f.channel("A").await;
        f.store
            .assign_server_groups(
                f.administrator(),
                f.a.clone(),
                vec![server.clone(), retained.clone()],
            )
            .await
            .unwrap();
        f.store
            .assign_channel_group(
                f.administrator(),
                f.b.clone(),
                room.clone(),
                Some(channel.clone()),
            )
            .await
            .unwrap();
        f.store
            .save_group_defaults(
                f.administrator(),
                GroupDefaults {
                    server: server.clone(),
                    channel: channel.clone(),
                    creator: channel.clone(),
                },
            )
            .await
            .unwrap();
        assert!(f
            .store
            .delete_group(AdminActor::Identity(f.a.clone()), channel.clone())
            .await
            .is_err());
        f.store
            .delete_group(f.administrator(), channel.clone())
            .await
            .unwrap();
        f.store
            .delete_group(f.administrator(), server.clone())
            .await
            .unwrap();
        let config = f.store.permission_config(f.administrator()).await.unwrap();
        assert!(!config
            .groups
            .iter()
            .any(|g| g.id == channel || g.id == server));
        assert_eq!(config.defaults.server, SERVER_GUEST);
        assert_eq!(config.defaults.channel, CHANNEL_GUEST);
        assert_eq!(config.defaults.creator, CHANNEL_GUEST);
        assert!(config
            .groups
            .iter()
            .find(|g| g.id == delegate)
            .unwrap()
            .assignable
            .is_empty());
        let assigned = f
            .store
            .group_member(f.administrator(), f.b.clone(), Some(room.clone()))
            .await
            .unwrap();
        assert_eq!(assigned.channel_group.as_deref(), Some(CHANNEL_GUEST));
        assert!(!f
            .store
            .access(f.b.clone())
            .await
            .unwrap()
            .can(EditName, Some(&room)));
        let member = f
            .store
            .group_member(f.administrator(), f.a.clone(), None)
            .await
            .unwrap();
        assert!(
            !member.server_groups.contains(&SERVER_GUEST.into())
                && member.server_groups.contains(&retained)
        );
        for id in [SERVER_GUEST, CHANNEL_GUEST, ADMIN] {
            assert!(f
                .store
                .delete_group(f.administrator(), id.into())
                .await
                .is_err());
        }
        let reopened = Store::open(&f._temp.path().join("server.db")).unwrap();
        assert!(!reopened
            .permission_config(AdminActor::Local)
            .await
            .unwrap()
            .groups
            .iter()
            .any(|g| g.id == server || g.id == channel));
    }
    #[tokio::test]
    async fn guests_are_default_in_both_scopes_and_remain_undeletable_when_unused() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("guests.db");
        let store = Store::open(&path).unwrap();
        let uid = identity(&store).await;
        let config = store.permission_config(AdminActor::Local).await.unwrap();
        assert_eq!(config.defaults.server, SERVER_GUEST);
        assert_eq!(config.defaults.channel, CHANNEL_GUEST);
        let guest = group(&config.groups, CHANNEL_GUEST, GroupKind::Channel).unwrap();
        assert!(guest.builtin && !guest.protected);
        assert_eq!(guest.capabilities, vec![Speak]);
        let member = store
            .group_member(AdminActor::Local, uid.clone(), Some("lobby-voice".into()))
            .await
            .unwrap();
        assert_eq!(member.server_groups, vec![SERVER_GUEST]);
        assert_eq!(member.default_group, CHANNEL_GUEST);
        let access = store.access(uid.clone()).await.unwrap();
        for cap in ALL {
            let expected = BASIC.contains(cap) || matches!(cap, Speak);
            assert_eq!(access.can(*cap, Some("lobby-voice")), expected, "{cap:?}");
        }
        assert!(!access.admin);
        assert_eq!(access.channels[0].local, vec![Speak]);
        for id in [SERVER_GUEST, CHANNEL_GUEST] {
            assert!(store
                .delete_group(AdminActor::Identity(uid.clone()), id.into())
                .await
                .is_err());
        }
        // Neither a changed default nor removal of the last membership permits deletion.
        store
            .save_group_defaults(
                AdminActor::Local,
                GroupDefaults {
                    server: "server-members".into(),
                    channel: "channel-members".into(),
                    creator: "channel-creators".into(),
                },
            )
            .await
            .unwrap();
        store
            .assign_server_groups(AdminActor::Local, uid.clone(), vec![])
            .await
            .unwrap();
        for id in [SERVER_GUEST, CHANNEL_GUEST] {
            let error = store
                .delete_group(AdminActor::Local, id.into())
                .await
                .unwrap_err();
            assert!(error.to_string().contains("内置组不能删除"));
        }
        // Copies are ordinary groups: immutability of deletion is identity-based, not name-based.
        store
            .save_group(
                AdminActor::Local,
                GroupInput {
                    id: None,
                    kind: GroupKind::Channel,
                    name: "访客".into(),
                    capabilities: vec![Speak],
                    assignable: vec![],
                },
            )
            .await
            .unwrap();
        let copy = store
            .permission_config(AdminActor::Local)
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|g| g.name == "访客" && !g.builtin)
            .unwrap();
        store
            .delete_group(AdminActor::Local, copy.id)
            .await
            .unwrap();
        drop(store);
        let reopened = Store::open(&path).unwrap();
        let config = reopened.permission_config(AdminActor::Local).await.unwrap();
        assert_eq!(
            config.defaults.channel, "channel-members",
            "startup must retain later admin choices"
        );
        assert_eq!(config.groups.iter().filter(|g| g.builtin).count(), 3);
    }
    #[tokio::test]
    async fn v12_guest_migration_preserves_existing_channel_grants_and_identity_data() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("v12.db");
        let store = Store::open(&path).unwrap();
        install_legacy_lobby(&store).await;
        let uid = identity(&store).await;
        store
            .channel(
                AdminActor::Local,
                None,
                "A".into(),
                Some(ChannelKind::Voice),
            )
            .await
            .unwrap();
        drop(store);
        let db = Connection::open(&path).unwrap();
        db.execute(
            "UPDATE server_group_members SET group_id='server-members'",
            [],
        )
        .unwrap();
        db.execute(
            "DELETE FROM permission_groups WHERE id IN ('server-guests','channel-guests')",
            [],
        )
        .unwrap();
        let old_defaults = GroupDefaults {
            server: "server-members".into(),
            channel: "channel-members".into(),
            creator: "channel-creators".into(),
        };
        db.execute(
            "UPDATE config SET value=?1 WHERE key='permission_defaults'",
            [serde_json::to_string(&old_defaults).unwrap()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO channel_group_members VALUES(?1,'lobby','channel-creators')",
            [&uid],
        )
        .unwrap();
        db.execute("UPDATE identities SET speak=0,text=1 WHERE uid=?1", [&uid])
            .unwrap();
        let before = state(&db, &uid).unwrap();
        let public: String = db
            .query_row(
                "SELECT public_key FROM identities WHERE uid=?1",
                [&uid],
                |r| r.get(0),
            )
            .unwrap();
        db.execute_batch("ALTER TABLE channels DROP COLUMN audio_bitrate")
            .unwrap();
        db.pragma_update(None, "user_version", 12).unwrap();
        drop(db);
        let store = Store::open(&path).unwrap();
        let after = store.access(uid.clone()).await.unwrap();
        assert_eq!(before.server, after.server);
        for original in before.channels {
            let upgraded = after
                .channels
                .iter()
                .find(|c| c.channel == original.channel)
                .unwrap();
            assert_eq!(original.group, upgraded.group);
            assert_eq!(original.capabilities, upgraded.capabilities);
        }
        assert_eq!(store.identity(uid.clone()).await.unwrap().uid, uid);
        let newcomer = identity(&store).await;
        assert!(store
            .access(newcomer.clone())
            .await
            .unwrap()
            .channels
            .iter()
            .all(|c| c.group == CHANNEL_GUEST));
        assert_eq!(
            store
                .group_member(AdminActor::Local, newcomer, None)
                .await
                .unwrap()
                .server_groups,
            vec![SERVER_GUEST]
        );
        let before_reopen = store.access(uid.clone()).await.unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(
            serde_json::to_value(before_reopen).unwrap(),
            serde_json::to_value(store.access(uid.clone()).await.unwrap()).unwrap()
        );
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT public_key FROM identities WHERE uid=?1",
                [&uid],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            public
        );
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))
                .unwrap(),
            19
        );
    }
    #[tokio::test]
    async fn v15_attachment_migration_preserves_users_and_adds_text_attach_rules() {
        use std::collections::BTreeMap;
        fn caps_json(caps: &[&str]) -> String {
            serde_json::to_string(&caps.iter().map(|c| c.to_string()).collect::<Vec<_>>()).unwrap()
        }
        fn set_caps(db: &Connection, id: &str, caps: &str) {
            db.execute(
                "UPDATE permission_groups SET capabilities=?2 WHERE id=?1",
                params![id, caps],
            )
            .unwrap();
        }
        fn raw_groups(db: &Connection) -> BTreeMap<String, String> {
            db.prepare("SELECT id,capabilities FROM permission_groups ORDER BY id")
                .unwrap()
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .unwrap()
                .map(|row| row.unwrap())
                .collect()
        }
        fn rows(db: &Connection, sql: &str) -> Vec<String> {
            db.prepare(sql)
                .unwrap()
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .map(|row| row.unwrap())
                .collect()
        }
        fn matrix(access: &AccessState) -> Vec<bool> {
            ALL.iter()
                .map(|cap| access.can(*cap, Some("lobby")))
                .collect()
        }
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("v15-permissions.db");
        let store = Store::open(&path).unwrap();
        install_legacy_lobby(&store).await;
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let admin = store
            .init_admin(STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()))
            .await
            .unwrap();
        for (kind, name, capabilities) in [
            (
                GroupKind::Server,
                "legacy text",
                vec![ViewChannel, Text, Upload],
            ),
            (
                GroupKind::Channel,
                "legacy text channel",
                vec![ViewChannel, Text],
            ),
            (GroupKind::Server, "legacy files", vec![ViewChannel, Upload]),
        ] {
            store
                .save_group(
                    AdminActor::Local,
                    GroupInput {
                        id: None,
                        kind,
                        name: name.into(),
                        capabilities,
                        assignable: vec![],
                    },
                )
                .await
                .unwrap();
        }
        let config = store.permission_config(AdminActor::Local).await.unwrap();
        let find = |kind: GroupKind, name: &str| {
            config
                .groups
                .iter()
                .find(|g| g.kind == kind && g.name == name)
                .unwrap()
                .id
                .clone()
        };
        let legacy_text = find(GroupKind::Server, "legacy text");
        let legacy_text_channel = find(GroupKind::Channel, "legacy text channel");
        let legacy_files = find(GroupKind::Server, "legacy files");
        let guest = identity(&store).await;
        let server_text_user = identity(&store).await;
        store
            .assign_server_groups(
                AdminActor::Local,
                server_text_user.clone(),
                vec![legacy_text.clone()],
            )
            .await
            .unwrap();
        let channel_text_user = identity(&store).await;
        store
            .assign_server_groups(
                AdminActor::Local,
                channel_text_user.clone(),
                vec!["server-members".into()],
            )
            .await
            .unwrap();
        store
            .assign_channel_group(
                AdminActor::Local,
                channel_text_user.clone(),
                "lobby".into(),
                Some(legacy_text_channel.clone()),
            )
            .await
            .unwrap();
        let no_text_user = identity(&store).await;
        store
            .assign_server_groups(
                AdminActor::Local,
                no_text_user.clone(),
                vec!["server-members".into()],
            )
            .await
            .unwrap();
        let server_id = store.server_id().await.unwrap();
        drop(store);

        let db = Connection::open(&path).unwrap();
        let old_all: Vec<String> = ALL
            .iter()
            .filter(|cap| **cap != AttachFiles)
            .map(|cap| {
                serde_json::to_value(*cap)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        let admin_caps = serde_json::to_string(&old_all).unwrap();
        set_caps(&db, ADMIN, &admin_caps);
        set_caps(
            &db,
            SERVER_GUEST,
            &caps_json(&[
                "view_channel",
                "subscribe",
                "join_voice",
                "read_messages",
                "list_files",
                "download",
            ]),
        );
        set_caps(&db, CHANNEL_GUEST, &caps_json(&["speak"]));
        set_caps(&db, "server-members", "[]");
        set_caps(
            &db,
            "channel-members",
            &caps_json(&[
                "view_channel",
                "subscribe",
                "join_voice",
                "read_messages",
                "list_files",
            ]),
        );
        set_caps(
            &db,
            "channel-creators",
            &caps_json(&[
                "view_channel",
                "subscribe",
                "join_voice",
                "read_messages",
                "list_files",
                "speak",
                "edit_name",
                "edit_description",
                "edit_password",
            ]),
        );
        set_caps(
            &db,
            &legacy_text,
            &caps_json(&["view_channel", "text", "upload"]),
        );
        set_caps(
            &db,
            &legacy_text_channel,
            &caps_json(&["view_channel", "text", "move_members", "edit_capacity"]),
        );
        set_caps(&db, &legacy_files, &caps_json(&["view_channel", "upload"]));

        let users = [
            ("admin", admin.clone()),
            ("guest", guest.clone()),
            ("server_text_user", server_text_user.clone()),
            ("channel_text_user", channel_text_user.clone()),
            ("no_text_user", no_text_user.clone()),
        ];
        let before_states: Vec<(String, String, AccessState)> = users
            .iter()
            .map(|(name, uid)| ((*name).to_owned(), uid.clone(), state(&db, uid).unwrap()))
            .collect();
        let before_groups = raw_groups(&db);
        let identities_before = rows(
            &db,
            "SELECT uid||':'||public_key||':'||admin FROM identities ORDER BY uid",
        );
        let server_members_before = rows(
            &db,
            "SELECT uid||':'||group_id FROM server_group_members ORDER BY uid,group_id",
        );
        let channel_members_before = rows(
            &db,
            "SELECT uid||':'||channel||':'||group_id FROM channel_group_members ORDER BY uid,channel",
        );
        let channels_before = rows(
            &db,
            "SELECT id||':'||name||':'||kind||':'||lifetime FROM channels ORDER BY position,rowid",
        );
        let defaults_before = rows(
            &db,
            "SELECT value FROM config WHERE key='permission_defaults'",
        );
        db.pragma_update(None, "user_version", 15).unwrap();
        drop(db);

        let store = Store::open(&path).unwrap();
        assert_eq!(store.server_id().await.unwrap(), server_id);
        let after_raw = store.call(|db| Ok(raw_groups(db))).await.unwrap();
        let expected = |caps: &[&str]| caps_json(caps);
        assert_eq!(after_raw[ADMIN], before_groups[ADMIN]);
        assert_eq!(
            after_raw[&legacy_text],
            expected(&["view_channel", "text", "upload", "attach_files"])
        );
        assert_eq!(
            after_raw[&legacy_text_channel],
            expected(&[
                "view_channel",
                "text",
                "move_members",
                "edit_capacity",
                "attach_files"
            ])
        );
        assert_eq!(after_raw[&legacy_files], before_groups[&legacy_files]);
        assert_eq!(
            after_raw[SERVER_GUEST],
            expected(&[
                "view_channel",
                "subscribe",
                "join_voice",
                "read_messages",
                "list_files",
            ])
        );
        assert_eq!(after_raw[CHANNEL_GUEST], expected(&["speak"]));
        for unchanged in ["server-members", "channel-members", "channel-creators"] {
            assert_eq!(
                after_raw[unchanged], before_groups[unchanged],
                "{unchanged}"
            );
        }
        assert_eq!(
            store
                .call(|db| Ok(rows(
                    db,
                    "SELECT uid||':'||group_id FROM server_group_members ORDER BY uid,group_id"
                )))
                .await
                .unwrap(),
            server_members_before
        );
        assert_eq!(
            store
                .call(|db| Ok(rows(
                    db,
                    "SELECT uid||':'||channel||':'||group_id FROM channel_group_members ORDER BY uid,channel"
                )))
                .await
                .unwrap(),
            channel_members_before
        );
        assert_eq!(
            store
                .call(|db| Ok(rows(
                    db,
                    "SELECT uid||':'||public_key||':'||admin FROM identities ORDER BY uid"
                )))
                .await
                .unwrap(),
            identities_before
        );
        assert_eq!(
            store
                .call(|db| Ok(rows(
                    db,
                    "SELECT id||':'||name||':'||kind||':'||lifetime FROM channels ORDER BY position,rowid"
                )))
                .await
                .unwrap(),
            channels_before
        );
        assert_eq!(
            store
                .call(|db| Ok(rows(
                    db,
                    "SELECT value FROM config WHERE key='permission_defaults'"
                )))
                .await
                .unwrap(),
            defaults_before
        );
        assert_eq!(
            store
                .permission_config(AdminActor::Local)
                .await
                .unwrap()
                .defaults
                .server,
            SERVER_GUEST
        );

        let text_index = ALL.iter().position(|cap| *cap == Text).unwrap();
        let attach_index = ALL.iter().position(|cap| *cap == AttachFiles).unwrap();
        let download_index = ALL.iter().position(|cap| *cap == Download).unwrap();
        for (name, uid, before) in &before_states {
            let after = store.access(uid.clone()).await.unwrap();
            let before_vec = matrix(before);
            let after_vec = matrix(&after);
            let intentional_guest_loss =
                |index: usize| name == "guest" && (index == download_index || index == text_index);
            assert!(
                before_vec
                    .iter()
                    .zip(&after_vec)
                    .enumerate()
                    .all(|(index, (before, after))| !*before
                        || *after
                        || intentional_guest_loss(index)),
                "{name} lost a capability"
            );
            let mut wanted = before_vec.clone();
            match name.as_str() {
                "guest" => {
                    assert!(!before_vec[text_index] && !before_vec[attach_index]);
                    // v18 intentionally narrows the standard guest group to
                    // the voice/read baseline: Download and Text are removed.
                    wanted[download_index] = false;
                    wanted[text_index] = false;
                }
                "server_text_user" | "channel_text_user" => {
                    assert!(before_vec[text_index] && !before_vec[attach_index]);
                    wanted[attach_index] = true;
                }
                "no_text_user" => {
                    assert!(!before_vec[text_index] && !before_vec[attach_index]);
                }
                "admin" => assert!(before_vec.iter().all(|value| *value)),
                _ => unreachable!(),
            }
            assert_eq!(
                after_vec, wanted,
                "{name} effective capabilities changed unexpectedly"
            );
            let effective = after.permissions("lobby");
            assert_eq!(effective.attach_files, after_vec[attach_index], "{name}");
            assert_eq!(effective.text, after_vec[text_index], "{name}");
            if name == "guest" {
                assert!(!effective.text && !effective.attach_files && !effective.download);
            }
            if name == "no_text_user" {
                assert!(!effective.text && !effective.attach_files);
            }
            if matches!(name.as_str(), "server_text_user" | "channel_text_user") {
                assert!(effective.text && effective.attach_files);
            }
            if name == "admin" {
                assert!(after.admin);
                assert!(ALL.iter().all(|cap| after.can(*cap, Some("lobby"))));
            }
        }
        drop(store);
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))
                .unwrap(),
            19
        );
        assert_eq!(raw_groups(&db), after_raw);
        drop(db);
        let reopened = Store::open(&path).unwrap();
        assert_eq!(
            reopened.call(|db| Ok(raw_groups(db))).await.unwrap(),
            after_raw
        );
    }
    #[tokio::test]
    async fn v16_migration_preserves_attachment_ability_of_customized_server_guests() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("v15-custom-guests.db");
        let store = Store::open(&path).unwrap();
        drop(store);
        let db = Connection::open(&path).unwrap();
        let customized = "[\"view_channel\",\"subscribe\",\"join_voice\",\"read_messages\",\"list_files\",\"download\",\"text\"]";
        db.execute(
            "UPDATE permission_groups SET capabilities=?2 WHERE id=?1",
            params![SERVER_GUEST, customized],
        )
        .unwrap();
        db.pragma_update(None, "user_version", 15).unwrap();
        drop(db);
        let store = Store::open(&path).unwrap();
        let expected = "[\"view_channel\",\"subscribe\",\"join_voice\",\"read_messages\",\"list_files\",\"download\",\"text\",\"attach_files\"]";
        let caps: String = store
            .call(|db| {
                Ok(db.query_row(
                    "SELECT capabilities FROM permission_groups WHERE id=?1",
                    [SERVER_GUEST],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(caps, expected);
        let newcomer = identity(&store).await;
        let effective = store.access(newcomer).await.unwrap().permissions("lobby");
        assert!(effective.text && effective.attach_files);
    }
    #[tokio::test]
    async fn v16_migration_failure_rolls_back_all_permission_edits() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("v15-broken.db");
        let store = Store::open(&path).unwrap();
        drop(store);
        let old_guest = "[\"view_channel\",\"subscribe\",\"join_voice\",\"read_messages\",\"list_files\",\"download\"]";
        let db = Connection::open(&path).unwrap();
        db.execute(
            "UPDATE permission_groups SET capabilities=?2 WHERE id=?1",
            params![SERVER_GUEST, old_guest],
        )
        .unwrap();
        db.execute(
            "UPDATE permission_groups SET capabilities='not-json' WHERE id='server-members'",
            [],
        )
        .unwrap();
        db.pragma_update(None, "user_version", 15).unwrap();
        drop(db);
        // server-guests is ordered before the corrupt row and would have been
        // updated; the whole v16 transaction must roll back.
        assert!(Store::open(&path).is_err());
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))
                .unwrap(),
            15
        );
        let guest_caps: String = db
            .query_row(
                "SELECT capabilities FROM permission_groups WHERE id=?1",
                [SERVER_GUEST],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(guest_caps, old_guest);
        let broken: String = db
            .query_row(
                "SELECT capabilities FROM permission_groups WHERE id='server-members'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(broken, "not-json");
    }
    #[tokio::test]
    async fn channel_creator_scope_union_and_reused_names_do_not_create_an_owner_bypass() {
        let f = Fixture::new().await;
        let create = f
            .group("创建频道", GroupKind::Server, vec![CreatePermanent], vec![])
            .await;
        f.store
            .assign_server_groups(f.administrator(), f.a.clone(), vec![create])
            .await
            .unwrap();
        let before = f.store.channels().await.unwrap();
        f.store
            .configure_channel(AdminActor::Identity(f.a.clone()), update("A"), None)
            .await
            .unwrap();
        let a = f
            .store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|c| !before.iter().any(|b| b.id == c.id))
            .unwrap()
            .id;
        let b = f.channel("B").await;
        let access = f.store.access(f.a.clone()).await.unwrap();
        assert!(access.can(EditName, Some(&a)));
        assert!(!access.can(EditName, Some(&b)));
        let mut edit = update("A renamed");
        edit.id = Some(a.clone());
        f.store
            .configure_channel(AdminActor::Identity(f.a.clone()), edit, None)
            .await
            .unwrap();
        let mut forbidden = update("B changed");
        forbidden.id = Some(b.clone());
        assert!(f
            .store
            .configure_channel(AdminActor::Identity(f.a.clone()), forbidden, None)
            .await
            .is_err());
        f.store
            .assign_channel_group(f.administrator(), f.a.clone(), a.clone(), None)
            .await
            .unwrap();
        assert!(
            !f.store
                .access(f.a.clone())
                .await
                .unwrap()
                .can(EditName, Some(&a)),
            "creator is not an independent authorization path"
        );
        f.store
            .delete_channel(f.administrator(), a.clone(), vec![])
            .await
            .unwrap();
        let new_a = f.channel("A renamed").await;
        assert_ne!(a, new_a);
        assert!(!f
            .store
            .access(f.a)
            .await
            .unwrap()
            .can(EditName, Some(&new_a)));
    }
    #[tokio::test]
    async fn delegated_assignment_rejects_self_admin_cross_channel_and_missing_capabilities() {
        let f = Fixture::new().await;
        let a = f.channel("A").await;
        let b = f.channel("B").await;
        let mut allowed = BASIC.to_vec();
        allowed.push(EditName);
        let target = f
            .group("可分配组", GroupKind::Channel, allowed.clone(), vec![])
            .await;
        allowed.push(AssignChannelGroup);
        let delegator = f
            .group("委派组", GroupKind::Channel, allowed, vec![target.clone()])
            .await;
        f.store
            .assign_channel_group(
                f.administrator(),
                f.a.clone(),
                a.clone(),
                Some(delegator.clone()),
            )
            .await
            .unwrap();
        let actor = AdminActor::Identity(f.a.clone());
        f.store
            .assign_channel_group(actor.clone(), f.b.clone(), a.clone(), Some(target.clone()))
            .await
            .unwrap();
        for (uid, channel, id) in [
            (f.a.clone(), a.clone(), Some(target.clone())),
            (f.admin.clone(), a.clone(), Some(target.clone())),
            (f.b.clone(), b, Some(target.clone())),
            (f.b.clone(), a.clone(), Some(delegator)),
        ] {
            assert!(f
                .store
                .assign_channel_group(actor.clone(), uid, channel, id)
                .await
                .is_err());
        }
        assert!(f
            .store
            .assign_server_groups(actor.clone(), f.a.clone(), vec![ADMIN.into()])
            .await
            .is_err());
        assert!(f
            .store
            .appoint_admin(actor.clone(), f.a.clone(), true)
            .await
            .is_err());
        let moderation = f
            .group(
                "普通管理",
                GroupKind::Server,
                vec![Kick, Ban, RemoveMember, SetPriority],
                vec![],
            )
            .await;
        f.store
            .assign_server_groups(f.administrator(), f.a.clone(), vec![moderation])
            .await
            .unwrap();
        assert!(f.store.access(f.a.clone()).await.unwrap().can(Kick, None));
        assert!(f
            .store
            .check_priority(actor.clone(), f.admin.clone(), a.clone(), false)
            .await
            .is_err());
        assert!(f.store.kick(actor.clone(), f.admin.clone()).await.is_err());
        assert!(f
            .store
            .ban(actor.clone(), f.admin.clone(), true)
            .await
            .is_err());
        assert!(f
            .store
            .check_remove_member(actor.clone(), f.admin.clone(), &a, "lobby-voice")
            .await
            .is_err());
        f.store
            .save_group(
                f.administrator(),
                GroupInput {
                    id: Some(target.clone()),
                    kind: GroupKind::Channel,
                    name: "可分配组".into(),
                    capabilities: vec![ViewChannel, EditName, Text],
                    assignable: vec![],
                },
            )
            .await
            .unwrap();
        assert!(f
            .store
            .assign_channel_group(actor.clone(), f.b.clone(), a.clone(), Some(target.clone()))
            .await
            .is_err());
        let global = f
            .group("全服发消息", GroupKind::Server, vec![Text], vec![])
            .await;
        f.store
            .assign_server_groups(f.administrator(), f.a.clone(), vec![global])
            .await
            .unwrap();
        f.store
            .assign_channel_group(actor, f.b, a, Some(target))
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn protected_admin_is_explicit_and_last_admin_cannot_be_removed() {
        let f = Fixture::new().await;
        let false_admin = f
            .group(
                "服务器管理员",
                GroupKind::Server,
                vec![ViewPermissions],
                vec![],
            )
            .await;
        f.store
            .assign_server_groups(f.administrator(), f.a.clone(), vec![false_admin.clone()])
            .await
            .unwrap();
        assert!(!f.store.access(f.a.clone()).await.unwrap().admin);
        assert!(
            !f.store
                .permission_config(AdminActor::Identity(f.a.clone()))
                .await
                .unwrap()
                .editable
        );
        assert!(f
            .store
            .delete_group(f.administrator(), false_admin)
            .await
            .is_ok());
        assert!(f
            .store
            .delete_group(f.administrator(), "channel-members".into())
            .await
            .is_ok());
        assert!(f
            .store
            .appoint_admin(f.administrator(), f.admin.clone(), false)
            .await
            .is_err());
        f.store
            .appoint_admin(f.administrator(), f.a.clone(), true)
            .await
            .unwrap();
        f.store
            .assign_channel_group(f.administrator(), f.a.clone(), "lobby-voice".into(), None)
            .await
            .unwrap();
        let access = f.store.access(f.a.clone()).await.unwrap();
        assert!(ALL.iter().all(|cap| access.can(*cap, Some("lobby-voice"))));
        f.store
            .appoint_admin(f.administrator(), f.a.clone(), false)
            .await
            .unwrap();
        assert!(f
            .store
            .appoint_admin(AdminActor::Identity(f.a.clone()), f.b, true)
            .await
            .is_err());
    }
    #[tokio::test]
    async fn defaults_only_select_future_creators_and_legacy_denials_are_not_silently_granted() {
        let f = Fixture::new().await;
        f.store
            .set_group_rights(
                f.administrator(),
                f.a.clone(),
                Permissions {
                    speak: false,
                    ..Permissions::default()
                },
            )
            .await
            .unwrap();
        assert!(!f
            .store
            .access(f.a.clone())
            .await
            .unwrap()
            .can(Speak, Some("lobby-voice")));
        let d = f
            .store
            .permission_config(f.administrator())
            .await
            .unwrap()
            .defaults;
        let create = f
            .group("创建", GroupKind::Server, vec![CreatePermanent], vec![])
            .await;
        f.store
            .assign_server_groups(f.administrator(), f.a.clone(), vec![create])
            .await
            .unwrap();
        f.store
            .configure_channel(AdminActor::Identity(f.a.clone()), update("before"), None)
            .await
            .unwrap();
        let before = f
            .store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.name == "before")
            .unwrap()
            .id;
        f.store
            .save_group_defaults(
                f.administrator(),
                GroupDefaults {
                    creator: d.channel.clone(),
                    ..d
                },
            )
            .await
            .unwrap();
        f.store
            .configure_channel(AdminActor::Identity(f.a.clone()), update("after"), None)
            .await
            .unwrap();
        let after = f
            .store
            .channels()
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.name == "after")
            .unwrap()
            .id;
        let state = f.store.access(f.a).await.unwrap();
        assert!(state.can(EditName, Some(&before)));
        assert!(!state.can(EditName, Some(&after)));
    }
    #[tokio::test]
    async fn membership_validation_is_atomic_and_cannot_demote_admin() {
        let f = Fixture::new().await;
        for key in ["group", "admin", "uid"] {
            let mut input = serde_json::to_value(update("forged creator")).unwrap();
            input[key] = serde_json::json!("server-administrators");
            assert!(
                serde_json::from_value::<ChannelUpdate>(input).is_err(),
                "creator identity and group are derived by the Server"
            );
        }
        assert!(f
            .store
            .save_group(
                AdminActor::Identity(f.a.clone()),
                GroupInput {
                    id: None,
                    kind: GroupKind::Server,
                    name: "forged editor".into(),
                    capabilities: vec![CreatePermanent],
                    assignable: vec![]
                }
            )
            .await
            .is_err());
        assert!(f
            .store
            .save_group(
                f.administrator(),
                GroupInput {
                    id: None,
                    kind: GroupKind::Channel,
                    name: "global injection".into(),
                    capabilities: vec![CreatePermanent],
                    assignable: vec![]
                }
            )
            .await
            .is_err());

        let before = f.store.access(f.a.clone()).await.unwrap();
        assert!(f
            .store
            .assign_server_groups(f.administrator(), f.a.clone(), vec!["missing".into()])
            .await
            .is_err());
        let after = f.store.access(f.a.clone()).await.unwrap();
        assert_eq!(before.server, after.server);
        assert_eq!(
            before.sources.iter().map(|s| &s.id).collect::<Vec<_>>(),
            after.sources.iter().map(|s| &s.id).collect::<Vec<_>>()
        );
        f.store
            .assign_server_groups(f.administrator(), f.admin.clone(), vec![])
            .await
            .unwrap();
        assert!(f.store.access(f.admin.clone()).await.unwrap().admin);
        let text = f
            .group("text", GroupKind::Server, vec![ViewChannel, Text], vec![])
            .await;
        f.store
            .assign_server_groups(f.administrator(), f.a.clone(), vec![text])
            .await
            .unwrap();
        assert!(f
            .store
            .access(f.a)
            .await
            .unwrap()
            .can(Text, Some("lobby-voice")));
    }
    #[tokio::test]
    async fn renaming_changes_only_the_label_and_preserves_members_and_capabilities() {
        let f = Fixture::new().await;
        let id = f
            .group(
                "原频道组",
                GroupKind::Channel,
                vec![ViewChannel, JoinVoice, EditName],
                vec![],
            )
            .await;
        f.store
            .assign_channel_group(
                f.administrator(),
                f.a.clone(),
                "lobby-voice".into(),
                Some(id.clone()),
            )
            .await
            .unwrap();
        let before = f
            .store
            .permission_config(f.administrator())
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|g| g.id == id)
            .unwrap();
        assert!(f
            .store
            .rename_group(AdminActor::Identity(f.a.clone()), id.clone(), "越权".into())
            .await
            .is_err());
        f.store
            .rename_group(f.administrator(), ADMIN.into(), "改管理员".into())
            .await
            .unwrap();
        let admin_access = f.store.access(f.admin.clone()).await.unwrap();
        assert!(admin_access.admin);
        assert!(ALL
            .iter()
            .all(|cap| admin_access.can(*cap, Some("lobby-voice"))));
        assert!(admin_access
            .sources
            .iter()
            .any(|s| s.id == ADMIN && s.name == "改管理员"));
        assert!(f
            .store
            .rename_group(
                AdminActor::Identity(f.a.clone()),
                ADMIN.into(),
                "越权改名".into()
            )
            .await
            .is_err());
        assert!(f
            .store
            .rename_group(f.administrator(), id.clone(), "  ".into())
            .await
            .is_err());
        f.store
            .rename_group(f.administrator(), id.clone(), "新频道组".into())
            .await
            .unwrap();
        let after = f
            .store
            .permission_config(f.administrator())
            .await
            .unwrap()
            .groups
            .into_iter()
            .find(|g| g.id == id)
            .unwrap();
        assert_eq!(after.name, "新频道组");
        assert_eq!(before.capabilities, after.capabilities);
        assert_eq!(before.assignable, after.assignable);
        assert_eq!(before.uses, after.uses);
        assert_eq!(before.kind, after.kind);
        let access = f.store.access(f.a).await.unwrap();
        let channel = access
            .channels
            .iter()
            .find(|c| c.channel == "lobby-voice")
            .unwrap();
        assert_eq!(channel.group, id);
        assert_eq!(channel.group_name, "新频道组");
        assert!(access.can(EditName, Some("lobby-voice")));
        assert!(!access.admin);
    }
    #[tokio::test]
    async fn retired_move_permission_is_inert_without_rewriting_old_group_data() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("retired.db");
        let store = Store::open(&path).unwrap();
        drop(store);
        let db = Connection::open(&path).unwrap();
        let old = r#"["view_channel","move_members","edit_capacity","edit_name"]"#;
        db.execute(
            "UPDATE permission_groups SET capabilities=?1 WHERE id='channel-members'",
            [old],
        )
        .unwrap();
        drop(db);
        let store = Store::open(&path).unwrap();
        let config = store.permission_config(AdminActor::Local).await.unwrap();
        assert_eq!(
            group(&config.groups, "channel-members", GroupKind::Channel)
                .unwrap()
                .capabilities,
            vec![ViewChannel, EditName]
        );
        assert!(serde_json::from_str::<crate::protocol::ManagementCommand>(
            r#"{"type":"move","uid":"target","channel":"other"}"#
        )
        .is_err());
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT capabilities FROM permission_groups WHERE id='channel-members'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            old
        );
    }
}
