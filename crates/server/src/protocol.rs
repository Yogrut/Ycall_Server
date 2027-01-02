use crate::permissions::{AccessState, GroupDefaults, GroupInput, GroupMember, PermissionConfig};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
pub const VERSION: u32 = 1;
/// Channel-model capability advertised in `Challenge.channel_model` and
/// opted into through `Auth.channel_model`. `VERSION` stays 1 for legacy
/// clients; the channel model is negotiated separately.
pub const CHANNEL_MODEL_V2: u32 = 2;
// Compact effective flags in member snapshots, derived only from AccessState.
// This is a display/transport projection, never an independent source of authorization.
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq)]
pub struct Permissions {
    pub speak: bool,
    pub text: bool,
    #[serde(default)]
    pub attach_files: bool,
    #[serde(default)]
    pub upload: bool,
    #[serde(default)]
    pub download: bool,
    #[serde(default)]
    pub delete_files: bool,
}
impl Default for Permissions {
    fn default() -> Self {
        Self {
            speak: true,
            text: false,
            attach_files: false,
            upload: false,
            download: false,
            delete_files: false,
        }
    }
}
impl Permissions {
    /// No channel-scoped capabilities are projected for a v2 session without a
    /// voice location (there is no current voice channel to project from).
    pub fn none() -> Self {
        Self {
            speak: false,
            text: false,
            attach_files: false,
            upload: false,
            download: false,
            delete_files: false,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Text,
    #[default]
    Voice,
}
impl ChannelKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Voice => "voice",
        }
    }
}
pub fn default_audio_bitrate() -> u32 {
    48_000
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct Channel {
    #[serde(default = "default_audio_bitrate")]
    pub audio_bitrate: u32,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub kind: ChannelKind,
    #[serde(default)]
    pub lifetime: ChannelLifetime,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub password_required: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub is_default_text: bool,
    #[serde(default)]
    pub is_default_voice: bool,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChannelLifetime {
    Temporary,
    #[default]
    Permanent,
}
impl ChannelLifetime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Temporary => "temporary",
            Self::Permanent => "permanent",
        }
    }
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TextScope {
    #[default]
    Channel,
    Server,
}

#[derive(Debug, Deserialize, Serialize, TS)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelPasswordChange {
    Keep,
    Set { value: String },
    Clear,
}
#[derive(Debug, Deserialize, Serialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ChannelUpdate {
    #[serde(default)]
    #[ts(optional)]
    pub audio_bitrate: Option<u32>,
    #[serde(default)]
    #[ts(optional)]
    pub description: Option<String>,
    pub id: Option<String>,
    pub name: String,
    pub kind: ChannelKind,
    pub lifetime: ChannelLifetime,
    pub after: Option<String>,
    pub password: ChannelPasswordChange,
    #[serde(default)]
    pub make_default: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct Member {
    #[serde(default)]
    pub priority: bool,
    pub uid: String,
    pub nickname: String,
    /// Legacy sessions always carry their single current channel as a string.
    /// v2 sessions carry their voice channel, or `null` while they have no
    /// voice location. Legacy viewers never receive a `null` channel.
    #[serde(default)]
    #[ts(type = "string | null")]
    pub channel: Option<String>,
    pub slot: u16,
    pub admin: bool,
    pub permissions: Permissions,
    #[serde(default)]
    pub input_muted: bool,
    #[serde(default)]
    pub output_muted: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct Snapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub access: Option<AccessState>,
    #[serde(default)]
    pub server: Option<ServerInfo>,
    pub channels: Vec<Channel>,
    pub members: Vec<Member>,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ServerInfo {
    #[serde(default)]
    #[ts(optional = nullable)]
    pub icon: Option<String>,
    pub name: String,
    pub welcome: String,
    pub max_members: u16,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FloodLimits {
    pub commands_per_second: u32,
    pub connections_per_minute: u32,
}
impl Default for FloodLimits {
    fn default() -> Self {
        Self {
            commands_per_second: 100,
            connections_per_minute: 120,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default)]
    #[ts(optional = nullable)]
    pub icon: Option<String>,
    pub name: String,
    pub welcome: String,
    pub max_members: u16,
    pub flood: FloodLimits,
}
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            icon: None,
            name: "Ycall".into(),
            welcome: String::new(),
            max_members: 20,
            flood: FloodLimits::default(),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct ServerSettings {
    pub config: ServerConfig,
    pub limits: FileLimits,
    pub password_required: bool,
    #[serde(default)]
    pub chat: ChatSettings,
    #[serde(default)]
    pub hardening: HardeningSettings,
    #[serde(default)]
    pub usage: StorageUsage,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuotaSettings {
    /// Zero disables the total storage quota.
    #[ts(type = "number")]
    pub max_total_bytes: u64,
    /// Zero disables the disk free-space guard.
    #[ts(type = "number")]
    pub min_free_bytes: u64,
}
impl Default for QuotaSettings {
    fn default() -> Self {
        Self {
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            min_free_bytes: 512 * 1024 * 1024,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransferSettings {
    /// Zero disables the per-user simultaneous transfer limit.
    pub max_per_user: u32,
    /// Zero disables the absolute transfer duration limit.
    #[ts(type = "number")]
    pub max_duration_seconds: u64,
}
impl Default for TransferSettings {
    fn default() -> Self {
        Self {
            max_per_user: 2,
            max_duration_seconds: 30 * 60,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MessageRateSettings {
    pub burst: u32,
    pub per_second: u32,
}
impl Default for MessageRateSettings {
    fn default() -> Self {
        Self {
            burst: 5,
            per_second: 2,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HardeningSettings {
    pub quota: QuotaSettings,
    pub transfers: TransferSettings,
    pub message_rate: MessageRateSettings,
}
/// Read-only quota snapshot exposed to administrators in `ServerSettings`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, TS, PartialEq, Eq)]
pub struct StorageUsage {
    #[ts(type = "number")]
    pub used_bytes: u64,
    #[ts(type = "number")]
    pub reserved_bytes: u64,
    #[ts(type = "number")]
    pub channel_files_bytes: u64,
    #[ts(type = "number")]
    pub attachments_bytes: u64,
    #[ts(type = "number")]
    pub thumbnails_bytes: u64,
    #[ts(type = "number")]
    pub unreferenced_bytes: u64,
    #[ts(type = "number | null")]
    pub disk_free_bytes: Option<u64>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TextRetention {
    #[default]
    Keep,
    Days {
        days: u32,
    },
    RecentPerChannel {
        limit: u32,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChatSettings {
    #[ts(type = "number")]
    pub attachment_max_bytes: u64,
    pub text_retention: TextRetention,
    /// Zero means attachments are kept forever.
    pub attachment_retention_days: u32,
}
impl Default for ChatSettings {
    fn default() -> Self {
        Self {
            attachment_max_bytes: 25 * 1024 * 1024,
            text_retention: TextRetention::Keep,
            attachment_retention_days: 30,
        }
    }
}
#[derive(Debug, Deserialize, Serialize, TS)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Permissions {
        request: String,
    },
    GroupMember {
        request: String,
        uid: String,
        channel: Option<String>,
    },
    Auth {
        version: u32,
        audience: String,
        public_key: String,
        signature: String,
        nickname: String,
        password: String,
        #[serde(default)]
        channel_password: String,
        /// S2 reconnect intent: only a valid capability-gated Auth may take
        /// over an existing same-UID session. Ordinary logins omit it.
        #[serde(default)]
        reconnect: bool,
        /// Capability-gated channel-model opt-in. Omitted (or 0) keeps the
        /// legacy single-channel semantics; 2 selects the v2 session model.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "number | null", optional)]
        channel_model: Option<u32>,
    },
    ServerSettings {
        request: String,
    },
    Manage {
        request: String,
        command: ManagementCommand,
    },
    Bans {
        request: String,
        after: String,
    },
    ClaimPrivilege {
        request: String,
        code: String,
    },
    Join {
        request: String,
        channel: String,
        #[serde(default)]
        password: String,
    },
    Text {
        request: String,
        text: String,
        #[serde(default)]
        scope: TextScope,
        /// v2 channel-scope target text channel. Omitted by legacy clients;
        /// v2 channel-scope commands must supply it. Server-scope messages
        /// must not carry it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        channel: Option<String>,
    },
    ViewText {
        request: String,
        channel: String,
        #[serde(default)]
        password: String,
    },
    UnviewText {
        request: String,
    },
    Attachment {
        request: String,
        file: String,
        #[serde(default)]
        text: String,
        /// v2 explicit target text channel; must not be sent by legacy clients.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        channel: Option<String>,
    },
    History {
        request: String,
        #[serde(default)]
        scope: TextScope,
        #[serde(default)]
        before: Option<String>,
        #[serde(default)]
        limit: Option<u16>,
        /// v2 explicit target text channel for channel-scope history. Omitted
        /// by legacy clients and rejected for server scope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        channel: Option<String>,
    },
    VoiceStop {
        request: String,
    },
    LeaveVoice {
        request: String,
    },
    Voice {
        request: String,
    },
    Controls {
        request: String,
        send: bool,
        receive: bool,
    },
    PersonalMute {
        request: String,
        uids: Vec<String>,
    },
    Ping {
        request: String,
    },
}
impl Command {
    pub fn request(&self) -> &str {
        match self {
            Self::Auth { .. } => "",
            Self::Permissions { request }
            | Self::GroupMember { request, .. }
            | Self::ServerSettings { request }
            | Self::Manage { request, .. }
            | Self::Bans { request, .. }
            | Self::ClaimPrivilege { request, .. }
            | Self::Join { request, .. }
            | Self::Text { request, .. }
            | Self::ViewText { request, .. }
            | Self::UnviewText { request }
            | Self::Attachment { request, .. }
            | Self::History { request, .. }
            | Self::VoiceStop { request }
            | Self::LeaveVoice { request }
            | Self::Voice { request }
            | Self::Controls { request, .. }
            | Self::PersonalMute { request, .. }
            | Self::Ping { request } => request,
        }
    }
}
#[derive(Debug, Deserialize, Serialize, TS)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementCommand {
    SaveGroup {
        config: GroupInput,
    },
    RenameGroup {
        id: String,
        name: String,
    },
    DeleteGroup {
        id: String,
    },
    GroupDefaults {
        defaults: GroupDefaults,
    },
    ServerGroups {
        uid: String,
        groups: Vec<String>,
    },
    ChannelGroup {
        uid: String,
        channel: String,
        group: Option<String>,
    },
    Administrator {
        uid: String,
        enabled: bool,
    },
    RemoveMember {
        uid: String,
        channel: String,
        #[serde(default)]
        password: String,
    },
    Priority {
        uid: String,
        channel: String,
        enabled: bool,
    },
    ServerInfo {
        name: Option<String>,
        welcome: Option<String>,
    },
    ConfigureChannel {
        config: ChannelUpdate,
    },
    ServerSettings {
        config: ServerConfig,
        limits: FileLimits,
        password: Option<String>,
    },
    FileLimits {
        limits: FileLimits,
    },
    ChatSettings {
        settings: ChatSettings,
    },
    HardeningSettings {
        settings: HardeningSettings,
    },
    Channel {
        id: Option<String>,
        name: String,
        kind: Option<ChannelKind>,
    },
    DeleteChannel {
        id: String,
    },
    ChannelPassword {
        id: String,
        password: Option<String>,
    },
    Kick {
        uid: String,
        ban: bool,
    },
    Unban {
        uid: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileLimits {
    #[ts(type = "number")]
    pub max_bytes: u64,
    #[ts(type = "number")]
    pub upload_bps: u64,
    #[ts(type = "number")]
    pub download_bps: u64,
}
impl Default for FileLimits {
    fn default() -> Self {
        Self {
            max_bytes: 50_000_000,
            upload_bps: 0,
            download_bps: 0,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq)]
pub struct FileEntry {
    #[serde(default)]
    #[ts(type = "number | null", optional)]
    pub created: Option<i64>,
    pub id: String,
    pub name: String,
    #[ts(type = "number")]
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub kind: Option<AttachmentKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub thumbnail: Option<ThumbnailInfo>,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    Image,
    Video,
    #[default]
    File,
}
impl AttachmentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Video => "video",
            Self::File => "file",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
pub struct ThumbnailInfo {
    pub mime: String,
    pub width: u32,
    pub height: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq)]
pub struct HistoryMessage {
    #[ts(type = "number")]
    pub seq: i64,
    pub uid: String,
    pub nickname: String,
    pub text: String,
    #[ts(type = "number")]
    pub created_at: i64,
    #[serde(default)]
    pub attachment: Option<FileEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    // Authenticated system activity, separate from channel and user-authored text.
    Notice {
        message: String,
    },
    Permissions {
        request: String,
        config: PermissionConfig,
    },
    GroupMember {
        request: String,
        member: GroupMember,
    },
    Priority {
        voice: String,
        uid: String,
        enabled: bool,
    },
    Bans {
        request: String,
        uids: Vec<String>,
        next: Option<String>,
    },
    ServerSettings {
        request: String,
        settings: ServerSettings,
    },
    Challenge {
        version: u32,
        /// Server channel-model capability. Legacy servers omit this field and
        /// clients must not opt in or send v2-only fields/commands without it.
        #[serde(default)]
        channel_model: u32,
        server: String,
        nonce: String,
        password_required: bool,
        #[serde(default)]
        channel_password_required: bool,
        /// Advertises that this server supports `Auth.reconnect` takeover.
        #[serde(default)]
        reconnect: bool,
        /// Advertises durable message history and live message sequence fields.
        #[serde(default)]
        chat_history: bool,
    },
    Welcome {
        #[serde(default)]
        privilege_available: bool,
        uid: String,
        server: String,
        session: String,
        tracks: u16,
        snapshot: Snapshot,
    },
    Snapshot {
        snapshot: Snapshot,
    },
    Result {
        request: String,
        ok: bool,
        message: String,
    },
    Text {
        uid: String,
        nickname: String,
        channel: String,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "number", optional)]
        seq: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "number", optional)]
        created_at: Option<i64>,
    },
    ServerText {
        uid: String,
        nickname: String,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "number", optional)]
        seq: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "number", optional)]
        created_at: Option<i64>,
    },
    Attachment {
        uid: String,
        nickname: String,
        channel: String,
        file: FileEntry,
        #[serde(default)]
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "number", optional)]
        seq: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(type = "number", optional)]
        created_at: Option<i64>,
    },
    History {
        request: String,
        scope: TextScope,
        #[serde(default)]
        channel: Option<String>,
        messages: Vec<HistoryMessage>,
        #[serde(default)]
        next: Option<String>,
    },
    /// A v2 text view was cleared by the server (permission loss, password
    /// change, channel deletion, or another forced invalidation). Legacy
    /// sessions never receive this event.
    TextViewCleared {
        channel: String,
        reason: String,
    },
    FileDeleted {
        channel: String,
        file: String,
    },
    VoiceEndpoint {
        request: String,
        voice: String,
        protocol: u8,
        address: String,
        server_key: String,
        max_datagram: u16,
        max_opus: u16,
    },
    VoiceState {
        voice: String,
        state: String,
    },
    End {
        message: String,
    },
}
pub fn export(output: &std::path::Path) -> Result<(), ts_rs::ExportError> {
    let config = ts_rs::Config::default().with_out_dir(output);
    Command::export_all(&config)?;
    FileLimits::export_all(&config)?;
    FileEntry::export_all(&config)?;
    ChatSettings::export_all(&config)?;
    HardeningSettings::export_all(&config)?;
    StorageUsage::export_all(&config)?;
    Event::export_all(&config)
}
