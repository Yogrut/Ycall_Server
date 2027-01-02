# Ycall Server

2027-01-02 频道文件与目标 HTTP 鉴权（阶段 4）：**不改 schema（仍 v19，无迁移）、不改 `protocol::VERSION`（仍 1）、不改 `quota-s5` 配额/限流/默认值**。v2 HTTP 频道文件与消息附件改为按 URL 目标频道鉴权：`/api/ycall/files/{channel}`（列表/上传/改名/删除/目录/预览/票据/下载）与 `/api/ycall/attachments/{channel}`（上传/限额/预览/缩略图/票据/下载）不再要求目标等于当前语音位置；频道文件同时支持 Text 与 Voice（D7）；消息附件上传仅 Text，且要求当前正在查看目标（与 `text`/发布一致；未查看 403），下载/预览/缩略图/票据要求目标 `ReadMessages` 与解锁（旧 Voice 归档为解锁或当前语音成员）。旧 Voice 聊天历史与已发布附件按 D2 作为 v2 只读归档：`history` 与附件读取可用，v2 不可向 Voice 写文字/附件（HTTP 上传 409 `语音频道不支持上传附件`；WS 类型错误），legacy 仍可写 Voice；Voice 频道文件仍可写（D7）。v2 受保护 Voice 的 Auth/Join 成功验证写入会话解锁，离开保留；密码 Set/Clear 清解锁、Set 清 Text 查看并通知，且均撤销目标在途上传/下载/票据；权限变更按方向撤销；`unview_text` 撤销该目标全部，`view_text` 切换仅撤销附件上传、保留旧目标频道文件/下载票据，`leave_voice` 撤销旧 Voice 目标、保留 Text；删除频道/临时清理撤销该目标。legacy 当前频道 HTTP 行为与 Join 取消完全不变（原始 HTTP 帧级回归）。`FileDeleted` 受众沿用阶段 3 查看者规则（v2 仅当前查看 Text 且 `ListFiles`；Voice 目标不向 v2 推送），触发改为目标频道文件删除路径。纯 v2 环境（`YCALL_LEGACY_CLIENTS=deny`）文字附件上传/发布/下载端到端已测。验证：`cargo test --offline` **295 passed, 0 failed, 1 ignored**；`channel_protocol` 48 个测试、`files` 27 个。详见下方“频道文件与目标 HTTP 鉴权（阶段 4，2027-01-02）”。

2027-01-02 文字频道查看与显式目标（阶段 3）：**不改 schema（仍 v19，无迁移）、不改 `protocol::VERSION`（仍 1）、不改 HTTP 文件鉴权、媒体协议/TLS、quota-s5 的配额/限流设置与默认值**；D5 不做 `text_presence`。新增 v2 命令 `view_text {request, channel, password?}` 与 `unview_text {request}`：查看文字频道不是加入，要求目标存在且有 `ViewChannel+Subscribe+ReadMessages`；对语音频道返回 `只能查看文字频道，不能查看语音频道`；频道有密码且当前会话未解锁时用 Argon2 验证（复用 `app.auth` 2 许可，繁忙 `身份验证繁忙，请稍后重试`），解锁集合只存会话内存、按有效频道裁剪；`unview_text` 幂等且保留解锁。`text`/`history`/`attachment` 增加可选 `channel`：v2 channel-scope 必须显式提供且目标只能是文字频道；`text`/`attachment` 与实时接收、以及 channel-scope `history` 均要求当前正在查看该频道（`text_view == target`；未查看为 `当前未查看该频道，请先查看该频道`）；`history` 同时实时校验 `ViewChannel+Subscribe+ReadMessages` 与受保护频道解锁（无 `Subscribe` 为 `没有查看此频道消息的权限`），查询后的最终复核仍要求当前查看/权限/解锁有效；server-scope `text`/`history` 保持原行为并拒绝携带目标；legacy 发新命令或带 `channel` 字段返回业务错误 `此连接使用旧版频道模型，请升级客户端后重新连接` 且连接保持。实时 `text`/`attachment`/`file_deleted` 受众：v2 仅当前查看该目标且有实时 `View+Subscribe+Read`（`file_deleted` 另需 `ListFiles`；受保护频道需已解锁）的会话，并集 legacy 当前频道旧规则（`ReadMessages`/`ListFiles`）；`ServerText` 仍广播所有会话；不按语音位置推送。文字频道密码 `Set`（`channel_password` 与 `configure_channel` 两条路径）清除所有 v2 解锁并踢回未查看，发送 `text_view_cleared {channel, reason}`（`频道密码已更改，请重新查看`）；`Clear` 移除解锁但保留查看；legacy 当前文字频道成员按旧规则不被清退，语音成员不被踢。权限撤销 `ViewChannel`/`Subscribe`/`ReadMessages` 立即清除该会话的查看并发送 `text_view_cleared`（`没有查看此频道消息的权限`）；失去 `Text`/`AttachFiles` 保留查看但阻止后续写入；无语音 v2 会话不因频道权限撤销断开。临时文字频道占用现在包含 legacy 当前频道与 v2 `text_view`，在切换/`unview_text`/断开/接管/权限撤销/密码 Set 清空最后查看者/legacy 迁出时按旧清理规则释放，并从所有在线会话的权限投影/解锁集合中移除已删频道。S2 接管不继承 `text_view`/解锁，旧会话清理释放旧文字查看。重连 `Notice` 改为仅发给能在其快照中看到该成员的会话（按快照可见性；legacy 可见成员旧行为保留，隐藏/无 `Subscribe`/无语音/legacy 文字成员按规则过滤）。限流沿用 `quota-s5` 每 UID 共享消息桶、历史桶/并发与全部默认值；新增固定代码级 view_text 桶（10 突发/2 每秒，非设置项、不改任何既有默认），密码错误也消耗该桶；非法目标/类型/权限不消耗消息/历史桶。阶段 3 **不做**：HTTP 文件/附件目标鉴权（`checked_file_session` 仍为旧当前频道语义；v2 无语音被拒、有语音仍走旧路径；v2 通过 legacy 草稿上传后可用显式目标发布附件）、旧 Voice 只读历史归档（D2 归档留待后续；v2 `history` 目标 Voice 返回 `语音频道不支持读取文字历史`）、`text_presence`/`text_view_cleared` 之外的查看者名单、`view_text` 解锁的 HTTP 文件复用。阶段 3 无数据库迁移：回滚到阶段 2/阶段 1 的 v19 二进制无需数据库操作；回滚到 v18 或更早仍须恢复阶段 1 升级前的整套备份。验证：`cargo fmt --all -- --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings` 通过；`cargo test --offline` **282 passed, 0 failed, 1 ignored**（忽略项为既有 20 客户端媒体负载测量）。真实 `client-chat-c4` 二进制、旧 Web 与真实生产库未实测。详见下方“文字频道查看与显式目标（阶段 3，2027-01-02）”。

2027-01-02 频道模型协议与会话状态（阶段 2）：**不改 schema（仍 v19）、不改 `protocol::VERSION`（仍 1）、不改媒体协议/TLS/quota 配额、限流与默认值**。`Challenge` 新增 `channel_model=2` 能力位；新客户端仅在看到该能力后于 `Auth` 发 `channel_model:2` opt-in；未带或为 `0` 保持 legacy，其他值 Auth 失败（`不支持的频道模型版本`），`Command` 解析仍保持 `deny_unknown_fields`。会话按 Auth 固定 legacy/v2 模式；`Member.channel` 改为可空（legacy 恒为字符串，v2 为语音位置或 `null`），快照按模式过滤：legacy 只收到旧形状（所有成员 `channel` 为字符串、不出现 v2 无语音成员；v2 语音占用者与 legacy 成员按旧可见性显示），v2 只看到自己与有 `View+Subscribe` 的语音占用者（legacy 在文字频道者与 v2 无语音者被排除）。v2 登录：默认语音存在且账号有 `ViewChannel+JoinVoice` 时自动进入（受密码保护须 `channel_password` 正确，缺失或错误为 Auth `End` `频道密码不正确`）；否则无语音登录（不验证、也不因默认文字密码失败；默认文字仍在频道列表）。新增 v2 `leave_voice`（幂等：停媒体、清 priority/位置并清理变空的旧临时语音频道，媒体存在时发既有 `voice_state: stopped`）；v2 `join` 只接受语音频道，对文字频道返回 `文字频道不能加入，请查看该频道`；无语音时 `voice` 或启用 `controls` 返回 `当前未加入语音频道，请先加入语音频道`，`voice_stop` 仅停媒体不清位置。`YCALL_LEGACY_CLIENTS=allow|deny`（默认 `allow`；非法值启动失败；纯运行时策略不写库）：`deny` 时旧 Auth 收到 `End` `客户端版本过旧，请升级后连接` 并断开，v2 不受影响。接管仅继承允许的旧 Voice 位置（不把 legacy 文字频道当语音，v2 无语音不残留旧位置）；`RemoveMember`/删除 Voice 时 v2 优先回退默认语音（不可用则无语音），legacy 保持旧目标与旧提示；v2 无语音不因频道权限撤销断开，v2 语音失去 `ViewChannel`/`JoinVoice` 沿用断开、失去 `Speak` 仅停语音；临时频道占用/清理只认 `Some(channel)`，最后占用者因离开/权限撤销/踢出/断线消失时按旧规则清理。阶段 2 **不做**显式目标文字命令、`view_text`/`unview_text`、`text_presence`、旧语音只读归档与 HTTP 目标文件鉴权：v2 的旧 channel-scope `text`/`attachment`/channel `history` 返回 `新版频道模型尚未启用文字频道操作`（`scope=server` 的 `text`/`history` 保持可用）；v2 有语音时 HTTP 文件仍走旧当前频道路径、无语音被拒，阶段 4 改造。阶段 2 无数据库迁移：回滚到阶段 1 的 v19 二进制无需数据库操作；回滚到 v18 或更早仍须恢复阶段 1 升级前的完整备份（数据库、`.files`、`.tls`），因为 v18 二进制拒绝打开 `user_version=19`。验证：`cargo fmt --all -- --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings` 通过；`cargo test --offline` **262 passed, 0 failed, 1 ignored**（忽略项为既有 20 客户端媒体负载测量）。旧客户端行为由原始 WS 帧级回归覆盖；真实 `client-chat-c4` 二进制、旧 Web 与真实生产库未实测。详见下方“频道模型协议与会话状态（阶段 2，2027-01-02）”。

2027-01-01 频道模型数据准备（阶段 1，schema v19）：通信库 **schema v19** 不新增表/列，仅拆分默认频道配置与种子语义。`config.default_text_channel` / `default_voice_channel` 取代单一 `default_channel`（迁移成功后删除旧键）；`Channel` 增加 `is_default_text`、`is_default_voice`，旧 `is_default` 保留为旧版登录目标标记（默认语音优先、否则默认文字）。新库种子：文字“大厅”（`lobby-text`，永久、默认文字、不可删除、可改名）与语音“语音大厅”（`lobby-voice`，永久、默认语音）；默认角色均要求永久且受删除保护，`configure_channel.make_default=true` 按目标类型设置对应默认。老库升级不修改任何频道行、权限组/成员/审计、消息、附件、缩略图、频道文件/文件夹及对象归属：仅把旧默认按 kind 映射到 `default_voice_channel`（旧默认语音）或 `default_text_channel`（旧默认文字），旧 `lobby`（语音）原样保留并映射为默认语音，不自动新建/改名/改类型/改权限；旧默认是文字时保留为默认文字且不自动选默认语音。`Store::open` 在单一事务内完成迁移并写入 `user_version=19`，失败整体回滚、旧库保持升级前版本；升级前停服并成套备份数据库、`.files`、`.tls`，v19 库不能由旧二进制打开，回滚恢复升级前完整备份。阶段 1 **不新增 WS 命令/能力位或 v2 运行时逻辑**：当前仍是单一当前频道、旧版默认登录目标；v2 能力位、`view_text`、显式目标命令、`leave_voice`、目标频道文件鉴权等留待后续阶段。`quota-s5` 的配额/限流/默认值/频道总数上限 32 均未改，默认权限仍为 v18 的 `BASIC`。阶段 1 验证：`cargo fmt --all -- --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings` 均通过；`cargo test --offline` **235 passed, 0 failed, 1 ignored**（忽略项为既有 20 客户端媒体负载测量）。详见下方“默认频道拆分与 v19 数据迁移（2027-01-01）”。

2026-12-29 聊天记录持久化：通信库 **schema v17** 新增 `messages`、`attachment_thumbnails` 表与附件元数据列（`kind/mime/width/height/legacy`）。频道文字、服务器广播与附件消息（caption + 附件元数据）由服务端持久化，重启/换客户端后可按频道拉取。新增 WS `history`：频道只拉当前所在频道并要求 `ReadMessages`；服务器广播历史与实时同权（所有已认证）；按 `(created_at DESC, seq DESC)` 新→旧返回，游标向旧页翻，默认 50 条、最大 100 条、单页 `messages` 数组约 48 KiB 预算。实时 `text`/`server_text`/`attachment` 增加可选 `seq`、`created_at`；`Challenge.chat_history=true`。聊天附件默认上限 **25 MiB**（可配 1 KiB–1 GiB），只按内容识别 JPEG/PNG/GIF/WebP 图片、MP4/MOV/WebM 视频（不转码、不生成缩略图）与其余下载-only 小文件；图片由服务端生成 **512 px、去 EXIF** 缩略图并存入 SQLite，聊天图片 `/preview` 返回缩略图，原图下载保留原始字节（**原图下载可能含 EXIF**）；新增 `/api/ycall/attachments/{channel}/{id}/thumbnail`；超限与损坏/超尺寸图片拒绝并提示“请上传到频道文件”。文字默认长期保留，可选保留 N 天或每频道最近 N 条；附件默认保留 30 天（0=永久）；文字策略只清纯文字消息，附件消息按附件保留期整条清理（消息、caption、对象文件、缩略图一起删）。v16 旧附件标 `legacy=1`，不进历史、不自动清理。后台清理在启动、每 30 分钟与设置变更时运行，采用 `ready=-1` 两阶段删除，崩溃后启动恢复，不在事务内做文件 I/O，不阻塞聊天。显式删除频道级联清理其消息与全部附件并写 `delete_channel_history` 审计；临时频道自动清理其历史与新附件；频道文件仍阻止删除/自动清理。`ChatSettings` 存 `config.chat_settings`，经 `ServerSettings.chat` 下发、`manage.chat_settings` 保存并写审计；`YCALL_CHAT_*` 环境变量只在首次 v17 迁移且无设置行时作为默认值写入数据库，此后数据库保存值优先。**旧 Web 仍不兼容**；本轮严格只改服务端，未改 Web、客户端、ID 或语音协议。升级前先停服并成套备份数据库、`.files`、`.tls`；旧二进制不能打开 v17 库。详见下方“聊天记录与附件保留（2026-12-29，schema v17）”。

2026-12-31 配额与防滥用：通信库 **schema v18**（不新建表/列，仅新增 `config.hardening_settings` 与版本标记，并做一次默认权限迁移）。新增全局存储配额（默认 **2 GiB**，0=关）、磁盘剩余保护（默认 **512 MiB**，0=关）、每用户同时传输数（上传+下载/预览合计，默认 **2**，0=关，最大 4）与传输总时长上限（默认 **30 分钟**，0=关），文字限流改为可配（默认仍突发 5/每秒 2）；固定上限：每频道 **2000** 个频道文件、**5000** 个附件、每用户 **20** 个未发布附件、每用户 **8** 个下载票据，历史拉取突发 **10**/每秒 **2** 页/并发 **4**，图片分析并发 **2**；全局传输槽仍为 **4**。占用统计覆盖 `<db>.files/` 对象（含待删 `ready=-1`、崩溃残留、未索引对象与 legacy 附件）及 SQLite 缩略图；采用进程内实时预留、启动时物理校准、每 5 分钟元数据对账，失败/超时/断线/启动时清理 `.part` 半成品；空闲 **30 秒**无进展中止上传与下载，另加可配总时长上限。配额/记录数超限返回 **409**，磁盘阈值/写满/未校准返回 **507**（文案区分），并发/限流/票据满返回 **429**；消息与历史 WS 限流仍为 `Result ok=false` 中文提示。**默认权限**：新库 `server-guests` 仅 `BASIC`（`ViewChannel`、`Subscribe`、`JoinVoice`、`ReadMessages`、`ListFiles`，不含 `Text`/`Download`/`Upload`/`AttachFiles`）；老库仅当 `server-guests` 仍恰好等于旧标准 `BASIC+Download+Text` 时降为 BASIC，其他组、管理员与自定义 guest 不动，事务内写 `guest_default_permissions` 审计。设置存 `config.hardening_settings`，经 `ServerSettings.hardening/usage` 暴露、`manage.hardening_settings` 保存并写 `hardening_settings` 审计；6 个 `YCALL_QUOTA_*`/`YCALL_TRANSFER_*`/`YCALL_MESSAGE_RATE_*` 环境变量只在首次 v18 迁移且无设置行时播种。**地址日志不再记录源端口**（IPv4 仅 `/16` 前缀、IPv6 仅 `/32` 前缀），`session_open` 保留昵称与短 UID；新增配额日志只含数值、短 ID 与粗分类错误类别。旧二进制不能打开 v18 库；升级前须停服并成套备份数据库、`.files`、`.tls`，回滚只能恢复升级前配套备份。详见下方“配额与防滥用（2026-12-31，schema v18）”。

2026-12-28 权限补全与附件修复：新增频道作用域能力 **`AttachFiles`**（`attach_files`，能力总数 34→35）。消息附件的限额查询、上传、发布需要 **`Text` + `AttachFiles`**；频道文件仍只由 `Upload` 控制；附件读取/预览/下载仍由 `ReadMessages` 控制。默认组 `server-guests` 补 `Text`（新用户可发文字、读消息、下载）；`Upload`、`AttachFiles` 默认仍关闭；管理员组与首次启动管理员保持 `ALL`。通信库 **schema v16** 只追加不删除：`server-guests` 加 `Text`；已有含 `Text` 的组加 `AttachFiles`（保持原有发附件能力，保留退役能力原始值）；`channel-guests` 仍只有 `Speak`；自定义默认组不覆盖。同一附件重复发布返回失败且不广播；附件上传/下载/预览纳入与频道文件共用的全服限速器（默认仍为 0 不限速）。文字消息长度上限保持 4000 UTF-8 字节，新增按 UID 令牌桶限流（突发 5 条、持续 2 条/秒，覆盖频道文字、服务器广播、附件发布，管理员同样受限；超限返回失败、不广播、不断开）。**旧 Web 与本版本不兼容**：旧 Web 严格校验 34 项能力白名单，管理员或任何含 `attach_files` 的用户会被其拒绝连接，必须使用同步更新后的 Web/客户端；本轮严格只改服务端，未改 Web。升级前必须先停服并成套备份数据库、`.files` 与 `.tls`；旧二进制不能打开 v16 库。语音/媒体协议未改。详见下方“权限与附件（2026-12-28，schema v16）”。

2026-12-28 默认端口调整：仓库公开默认改为控制与文件 TCP **21847**、语音 UDP **27613**、仅本机回环的健康检查 TCP **29158**（health 默认仍不监听；Dockerfile/Compose 示例只启用容器内回环）。**默认端口是公开值，部署时必须换成自己选择的非常用端口**，并同步配置来源、Compose 映射与防火墙；客户端不写端口时按 21847 连接。详见下方“TLS 服务端”“分别构建与运行”“Compose”。

2026-12-27 服务端 TLS：`YCALL_BIND` 改为 TLS 1.3 监听（控制 WS 与文件 HTTP 共用）；自签 ECDSA P-256 身份存 `<db>.tls/`，启动只打印 TLS 已启用与 SPKI SHA-256 指纹；新增 `show-tls-fingerprint`、`renew-tls-cert`、回环可选 `YCALL_PLAINTEXT_BIND` 与回环最小 `YCALL_HEALTH_BIND`；公网不再提供 health；备份包含 `.tls`。只做服务端，**客户端 SPKI 校验/旧客户端与 Web 适配、双 pin 轮换等尚未实施**；旧客户端/旧反代暂时不能直接连新 TLS 入口，详见下方“TLS 服务端（2026-12-27）”。`server_id`、`server-pins.json` 语义、语音 UDP/Noise 与端口不变。

2026-10-30 媒体协议切换：Server 仅保留 Ycall 自有 UDP 语音，默认 UDP 30500；移除 WebRTC、SDP、ICE、RTP 音轨适配及其依赖。现有 WebSocket 仍承担 UID 认证、频道、权限和管理控制，不承载语音。Voice 请求返回 VoiceEndpoint，客户端完成 Noise NK 与 P-256 身份绑定后收发 Opus。保留当前数据，无本次数据库迁移。

媒体监听使用 `YCALL_MEDIA_BIND` / `YCALL_MEDIA_PORT`，发布地址使用 `YCALL_PUBLIC_IP`；没有第二套可选媒体端口。普通 HTTP 反代不转发 UDP。控制入口现由 2026-12-27 TLS 条目定义（`YCALL_BIND` 自身终止 TLS 1.3）。Windows 原生客户端先接入；旧 Web 语音不兼容此版本，Web 适配按用户决定后置，不为它保留 Server WebRTC。未重启用户实例。结构、参数及验证边界见服务端结构与数据处理。下方日期条目是历史实施记录，其媒体/传输描述已被本条及 TLS 条目替代。

2026-10-27 权限收敛：用户明确撤销旧个人直接授权。Server schema **v14** 停用五个历史权限位的读写与鉴权，仅使用现有服务器组、当前频道组及本服受保护管理员身份；grant/direct 协议退役，Web 需同步更新。历史列保留，不重置数据；升级先备份原库与文件目录，回滚使用升级前配套备份，不能直接换回旧二进制。本条覆盖下方 v12 保留旧授权的历史说明。独立部署实测、架构边界、验证与未完成项见 本轮审查。

2026-10-25 权限组：Server 增量迁移 v12，保留 UID、管理员、旧单人授权、频道与文件。服务器组并集、逐频道组、受限委派及撤权由本服独立判定；没有频道主体系。升级沿用原路径并先成套备份，Web 同步更新，ID 无需修改。验证和未完成项见 权限核查与验收。

2026-10-24 消息附件整改：消息附件仅需 `text` 权限，独立 8 MiB 上限；频道文件继续使用文件权限与限速。文件新增上传日期，通信库增量至 v11。旧文件未知日期留空，原对象与身份保留。具体边界、验证及升级说明见 本轮记录。

单端发布：只复制本目录，运行 `cargo build --release --locked --bin ycall-server`；发布当前目标平台的 `target/release/ycall-server`（Windows 为 `.exe`），无需 ID、Web、Node 或兄弟源码。Linux 运行系统依赖以本目录 Dockerfile 为准。启动显式设置原 `YCALL_DATABASE` 绝对路径及自身监听/来源/媒体配置；持久卷属于 Server，不能指向 ID 的数据目录。升级前停止写入并使用本服 backup 命令配套备份数据库、`.files` 与 `.tls`；回滚旧格式须恢复成套备份，不能让旧二进制直接打开升级后的数据库。

2026-10-24 边界整改：媒体音轨确认缓存沿用频道广播的 160ms 时限，迟到确认丢弃过期声音；缓存与实时广播使用同一来源时间，保留 RTP 流内序号、时钟和丢包信息，不应用层补发。数据库阻塞任务统一限制为 64 个，超量明确拒绝，取消调用者不提前释放仍在执行的 SQL 预算，停服排空包含数据库工作。不新增数据库迁移。实际隔离构建、产物启动和未完成项见 核查记录。下方日期段落保留历史背景，现行要求以 PLAN.md 为准。

2026-10-24：频道文件支持文件夹、目录内搜索和分页。新建文件夹沿用 `upload` 权限，删除空文件夹沿用 `delete_files` 权限；非空文件夹不能直接删除。文件路径仅是数据库内的逻辑目录，磁盘对象仍按原 UUID 保存。通信库升级至 v10，旧文件自动归入根目录，原文件 ID、内容、权限和服务器身份保持不变；备份同时保留文件夹元数据。Web 与 Server 需一起更新，ID 无需修改。

2026-10-23：频道编辑可设默认频道，`ChannelUpdate.make_default` 缺省 false 表示保留现有默认，true 将该永久频道设为默认；快照 `Channel.is_default` 标明当前默认。Server 控制新连接进入所选频道并验证其密码，不移动已有成员。通信库升级 v9，保留原身份、权限与文件。更换默认后原大厅可按普通频道规则管理，删除后不会重启又生成。须同步更新 Server/Web，详见 配色与默认频道验收。

2026-10-23：新建/编辑频道通过 `manage.configure_channel` 原子保存名称、密码、文字/语音用途、临时/永久类型和同类顺序；不提供半永久类型。临时频道最后成员离开后清理，永久保留；有文件/附件的频道不自动删除。通信库增量升级 v8，原频道保持顺序并设为永久，身份、服务器标识和权限保留。Web 同步统一控件尺寸，ID 暂停提示与个人设置状态入口见 统一控件与频道编辑验收。

2026-10-23：频道文件支持独立删除权限 `delete_files`，客户端文件面板和 `DELETE /api/ycall/files/{channel}/{id}` 使用相同的服务端授权。通信库升级 v7，保留原身份、服务器标识和数据；原普通成员不会自动获得删除权限。消息附件仍与频道文件分开，详见 文件删除与界面调整。

2026-10-22 清理更新：按用户明确要求永久删除本机旧 data 并重建，不归档；旧 TS 网关、其工作区与 tsclientlib 已删除，下文“保留旧适配/旧工作区”的内容属于清理前历史记录。当前启动使用根目录 Start-Local.ps1，见 清理与启动记录。

2026-10-22：账号服务端源码已迁到独立 `../Ycall_id/`，使用自己的 Cargo.toml/Cargo.lock、Dockerfile 与 Compose。此目录的正常工作区仅含通信 Server，不读取相邻 ID 源码；历史 TS 网关使用 `crates/Cargo.toml` 单独构建。参见 目录迁移验收。

2026-10-21 当前运行方式：Server 与 Ycall ID 已拆为独立程序，按 独立阶段指南 配置。通信主体已完成独立；通信网页后台已退役，业务管理和本机恢复见 客户端管理阶段验收。ID 的独立管理监听与账号管理监听及先前 schema v7 升级/回滚见 ID 管理阶段验收。当前 Web 服务选择/故障隔离、schema 8 加密同步迁移和三方独立部署见 步骤 5、6 验收；新 UI 浏览器交互及 Linux/Docker 未测。下列按日期列出的验收是历史事实，合并账号到 3040 的说明已废止。

服务端在 `crates/server/`，通信 Web 客户端独立位于仓库 `web/`。服务端构建和运行不依赖相邻 Web 目录，不嵌入通信网页或网页后台。旧 TS 适配保留，不继续扩展。

2026-10-18 最新验收安排：先完成服务端与 Web 可在本地实施、修复和验证的工作，真人/多人/弱网及目标 Linux/Docker 实测统一后置；功能顺序按 计划顶部 执行。旧记录中的人工实测门槛不再阻塞本地实施，未实测的能力和性能仍不计为通过。

2026-10-19 最新修正：账号 API 仍在同一服务端 3040，管理可选独立 3041，SQLite 原账户库/主密钥继续保留。频道支持可选准入口令，语音始终 DTLS-SRTP 加密；通信 Web 按参考截图改为固定窄服务器栏与深灰布局，设置保持紧凑。67 项 Rust、91 项 Web、10 项管理脚本、Clippy/类型/生产与 Release 构建通过；实际浏览器仅使用隔离数据和合成采集。移动端/真人/跨网、多人长时和 Linux/Docker 尚未验收，E2EE/屏幕共享仍暂停，详见计划顶部。

2026-10-20 服务器配置修正：服务器管理员点击服务器菜单“编辑服务器”可修改真实配置（常规/传输/防洪/新身份默认权限），保存到原通信 SQLite，不改后台账号。书签栏仍编辑个人连接信息。当前人数硬上限 20；单文件默认 50 MB，传输带宽 0 表示不限速，Web 用十进制 MB 显示；16 MiB 仅限制图片预览，原文件可按上传限额传输。防洪默认每连接 100 次控制请求/秒、每 IP 120 次连接尝试/分钟，可收紧，阈值过低会影响正常使用。78 项 Rust、97 项 Web、12 项后台脚本及 Clippy/类型/生产构建通过，真实 HTTP 17 MiB+1 上传和完整下载通过。Windows 早期拒绝超限正文可能中止连接，客户端上传前预检当前上限；有明确 4xx 时显示拒绝，失联继续标注结果未知。未确定用户实际部署的 15 MB 限制来源，真实代理/TLS/跨网等仍待验收，详见计划顶部。升级需同步重编译服务端与 Web。

2026-10-20 通信 Web 后续界面修订：头像菜单统一提供语音设置/个人设置/退出账户；长书签列表内滚动，加号和账户保持可达。底部为纯语音功能卡片，电源图标切回文字频道，退出服务器仍在顶部菜单。个人/服务器设置均为独立整页，保留现有业务连接。新增本页焦点内按键说话和可录制快捷键，默认 V，静音和服务器权限优先；语音感应沿用原 Opus DTX，不另加噪声门。103 项 Web 回归及类型/生产构建通过，隔离合成采集和三种视口已复核，真人/跨网/其他浏览器等未测。本轮不改 Rust，只需重新构建 Web，具体边界见计划顶部。

2026-10-20 新增右侧文件/好友工具：好友通过本网站账户名称申请并由对方确认，支持文字私聊和离线记录；不依赖当前通信频道。关系与私聊增量保存于原网站 SQLite，正文复用原 master.key 加密落盘，服务器可解密，不是 E2EE；备份须同时保留账户库和原主密钥。通信/后台管理员权限不继承为好友权限。每账号最多 100 个好友及申请，历史分页 50 条，发送有频率及长度限制；未知发送结果显式核对重发并使用原消息标识去重。最长 10 秒有界长轮询、近期会话在线提示及同账号多页面独立等待地址；连接错误需显式重新连接。此功能需同步重新编译服务端和 Web，具体实际验证与未测项见计划顶部。

## 传输加密、确认与媒体恢复

### TLS 服务端（2026-12-27）

当前 `YCALL_BIND` 只监听 **TLS 1.3**（rustls 0.23 + ring + tokio-rustls 0.26；仅 TLS 1.3、ALPN `http/1.1`、禁用会话票据/恢复）；同一 TCP 端口继续提供 WS 控制与文件 HTTP。证书为 ECDSA P-256 自签、有效期 10 年，SAN URI `urn:ycall:server:<server_id>`；私钥与证书存 `<db>.tls/server.key`、`server.crt`，Unix 私钥 0600、目录 0700，Windows 使用用户私有目录（不强改 ACL）。首次 `serve` 生成，之后复用；key/cert 不匹配、损坏、SAN 与当前 `server_id` 不符或只存在其中一侧时启动失败，不自动重建。

SPKI SHA-256 指纹为证书公钥 DER 的 SHA-256（base64url 无补零，43 字符）。启动日志只打印 `TLS 已启用；SPKI SHA-256 指纹：<指纹>`；`ycall-server show-tls-fingerprint` 输出同一行且不生成/不监听；`ycall-server renew-tls-cert` 仅在现有 key/cert 对通过校验后用现有私钥重签 10 年证书，**SPKI/指纹不变**（不是换 key；换 key 的双 pin 流程未在本步实施；损坏/失配/缺失同样拒绝，不自动修复）。`YCALL_PLAINTEXT_BIND` 为默认关闭的回环-only 明文 legacy 监听（控制 WS + 文件，无 health，非回环启动失败）；`YCALL_HEALTH_BIND` 为默认关闭的回环-only 明文 health 监听，只返回 `{"status":"ok"}`（媒体不健康为 503 `{"status":"media-unavailable"}`）；公网 TLS 端口不再提供 `/api/ycall/health`（404）或其他返回服务名的无鉴权接口。Dockerfile 示例设置回环 health 并由 HEALTHCHECK 读取 `${YCALL_HEALTH_BIND}`；Compose 不发布该端口。

`YCALL_ALLOWED_ORIGINS` / `YCALL_SERVER_ORIGINS` 现在接受 `http|https|ws|wss`，其中 `ws/wss` 规范化为等价的 `http/https`（默认值使用控制端口 `https://localhost:21847,https://127.0.0.1:21847` 等示例，并保留本地开发来源 `5173`）。TLS 客户端必须发送/配置精确 `https://host:port`；旧明文路径须显式配置 `http` 并使用 `YCALL_PLAINTEXT_BIND`。`ycall-server backup <新文件>` 同时备份数据库、`.files` 与 `.tls`；恢复必须三件套配套。**范围仅服务端**：客户端 SPKI pin 验证、旧客户端/Web 适配、独立文件端口/Welcome.file、屏幕共享、Challenge 签名与双 pin 轮换均未做；旧客户端/旧反代在本步后不能直接连接新 TLS 入口。

**默认端口公开，不是安全边界。** 本仓库公开默认：控制与文件 TCP `21847`、语音 UDP `27613`、仅回环健康检查 TCP `29158`（原生进程默认不启用 health）。这些值只用于本机运行、测试与示例；真实部署必须在 `YCALL_BIND`、`YCALL_SERVER_ORIGINS`、`YCALL_ALLOWED_ORIGINS`、`YCALL_MEDIA_PORT`、Compose 映射和防火墙中一并改成自己选择的非常用端口。

2026-10-19 按最新架构基线核查：保留现有实现，不自研密码、可靠 UDP 或额外业务重试。

| 路径 | 实际机制与边界 |
|---|---|
| 控制/文字/管理 | 远程入口使用可信 HTTPS/WSS，TCP 有序可靠仅限当前连接。WS 命令须收到服务端业务结果；超时/断线可能已执行，Web 明确提示结果未确认，不自动重发。后台保留已保存但刷新失败与写入结果未知的区分。 |
| 文件 | HTTPS 下独立流式 HTTP；上传响应在文件及索引提交完成后返回，下载不能以开始获取链接当作完成。继续执行权限、长度、取消和限速，不占语音/文字队列。 |
| 语音 | WebRTC DTLS-SRTP，由锁定媒体库验证 SDP 证书指纹、派生密钥、媒体加密/完整性及 SRTP/SRTCP 防重放（栈默认窗口各 64 包）。服务端终止加密并重加密下行，不提供 E2EE。Opus 载荷不转码，RTP 头按下行身份及时序映射。 |
| 反馈/恢复 | 保留 RTCP SR/RR、入站 TWCC 与 FEC/DTX 参数协商；不承诺 FEC 每包启用或已证明弱网收益。当前音频未配置 NACK；不一概禁用标准重传，也不将过期语音排进可靠重传队列。短暂断连等待原传输恢复，8 秒未恢复停止；完整 ICE restart 未实现，显式恢复重建语音。 |

2026-12-27 起通信进程自身在 `YCALL_BIND` 终止 TLS 1.3，不再要求由部署者反向代理终止；TLS 入口的 HTTP/WS 客户端必须支持该自签证书的 SPKI 固定（客户端步骤待实施）。`YCALL_PLAINTEXT_BIND` 仅用于回环 legacy/测试，不得公开。UDP 媒体继续由既有 Noise nk 协议与 P-256 身份绑定保护，不经过 TLS 入口。禁止为连接方便关闭客户端验证或公开未加密入口。

本轮新增真实 UDP 注入回归，在已认证同一源地址验证重复密文、篡改包和明文 RTP 不交付媒体、后续合法序号继续可用；错误证书指纹无法通过现有 12 秒传输等待且清理后无媒体交付，未承诺立即 Failed。SRTCP 默认保护由锁定源码核对，本轮未做单独注入。51 项通信/10 项网站 Rust、83 项 Web 回归及 Clippy、格式、类型/生产构建通过；重型负载未重跑，证据见 `target/ycall-baseline-*.log` 和计划顶部。

Web 音频设置显示当前轨道的实际采样率、声道与 NS/AEC/AGC；未报告为未知，选择项只表示请求。Windows/Chrome 155 合成直连对照验证浏览器支持查询、DTLS/SRTP 协商及解码信号，不代替 Ycall 全链路或物理麦克风验收；Firefox/Safari/手机、真实 DSP/音质、弱网/FEC 效果、跨网 HTTPS 与 Linux/Docker 均未在本轮验收。未改媒体参数、依赖或运行数据。

同日后续 Web 修正：上传成功响应须匹配本次文件名与大小；网络、5xx 或无效回复报告结果未确认，先刷新频道文件核对，不自动重传，明确权限/同名拒绝仍保留原错误。首次采集授权等待期间修改的设备/声音处理与静音/收听设置在启动中应用，取消和设备失败释放音轨。Web 89 项及类型/生产构建通过；使用 HTTP/媒体替身，真实代理丢回复、麦克风授权与切换仍待验收。服务端未变更，未重跑其既有测试，详见计划顶部及 `target/ycall-followup-*.log`。

## 分别构建与运行

当前命令、原数据路径、账号命令迁移及代理分流见 独立阶段指南。通信 TLS TCP 入口（仓库公开默认 21847）只提供控制/文件接口；公网不再提供 health（回环 `YCALL_HEALTH_BIND` 单独提供最小响应）；独立 ID 默认 TCP 3042 提供账号 API。Web 必须登录仍由客户端与 ID 校验，原生签名身份不依赖 ID 在线。

通信目录可独立构建 `cargo build --release --locked -p ycall-server`，不再生产链接账号 crate。运行时显式指定原 YCALL_DATABASE 绝对路径，默认相对运行目录；旧 YCALL_WEB_ENABLED 会提示移除并被忽略，账号恢复 CLI 明确提示运行 ycall-web，不打开任何数据。只有 ID 使用原账号库与主密钥；不存在进程配对协议。

保留媒体 IP/ICE、通信来源与准入密码配置；媒体 UDP 仓库公开默认为 27613。旧通信管理监听已移除，`YCALL_ADMIN_*` 残留值告警并忽略。TLS 仓库公开默认控制端口为 21847、health 示例回环为 29158（默认不监听）；实际部署必须改用自己选择的非常用端口。不要因更换运行目录、默认端口或账号进程就创建新数据库或密钥。

## 权限与附件（2026-12-28，schema v16）

### 能力、检查入口与默认值

- `AttachFiles`（`attach_files`）与 `Text`、`Upload` 独立，是**频道作用域**能力（共 35 项）。组权限仍只存于 `permission_groups.capabilities` JSON，继续使用服务器组并集、逐频道单组与受保护管理员；没有新表/新列、逐用户例外或 deny 位。

| 动作 | 所需能力 |
|---|---|
| 频道文字 `text(scope=channel)` | `Text` |
| 服务器广播 `text(scope=server)` | `ServerText`（不变） |
| 附件上传限额、附件上传、附件发布 `attachment` | **`Text` + `AttachFiles`** |
| 附件票据、预览、下载 | `ReadMessages`（不变；不看 `Download`） |
| 频道文件列表/上传/文件夹/改名/删除 | `ListFiles`/`Upload`/`RenameFiles`/`DeleteFiles`（不变） |
| 管理员 | `ALL`（现 35 项，自动包含 `AttachFiles`） |

- 消息附件**不要求 `Upload`**；频道文件上传仍只要求 `Upload`，不能靠 `Upload` 发送消息附件。`Command::Attachment` 发布前同时复核 `Text` 与 `AttachFiles`，空 caption 仍允许但仍需两项能力。
- **v18 起的默认**（fresh 库与标准升级库）：`server-guests = BASIC`，即 `ViewChannel`、`Subscribe`、`JoinVoice`、`ReadMessages`、`ListFiles`，**不含 `Text`、`Download`、`Upload`、`AttachFiles` 或 `DeleteFiles`**；`channel-guests = [Speak]`，`server-members = []`，`channel-members = BASIC`，`channel-creators` 不变；默认组仍为 `server-guests / channel-guests / channel-creators`。新用户因此可进入语音频道、读消息/历史与列文件，但发文字、下载文件、上传频道文件和发送附件均需管理员显式授予。v16/v17 标准库曾是 `BASIC + Download + Text`；v18 只在 `server-guests` 仍恰好等于该旧标准集合时将其降为 `BASIC`，自定义组与其他组不动，详见“配额与防滥用（2026-12-31，schema v18）”。`Upload` 与 `AttachFiles` 默认仍关闭。
- 管理员组 `server-administrators` 存储行不被迁移改写，读取时仍按 `ALL` 覆盖；`init-admin` 与首次权限码领取产生/提升的管理员（`identities.admin=1`）不依赖组，继续拥有全部权限，不受默认组调整影响。

### v16 迁移规则

- 版本上限 15→16，在 `Store::open` 的单个事务中只更新 `permission_groups.capabilities`；不改 `identities`、组成员关系、`permission_defaults`、频道、文件/附件索引。迁移失败整体回滚，不前进版本，不静默覆盖数据。
- `server-guests` 追加 `Text`；`channel-guests` 不追加任何能力（仍为 `Speak`）。
- 每个**非管理员**组（服务器/频道、内置/自定义）若迁移前原始权限含 `text`，追加 `attach_files`；否则不动。标准库中除管理员外此前没有组带 `Text`，因此标准升级不会给任何普通组自动开启 `AttachFiles`；只有管理员自定义过、原本已含 `Text` 的组会补上 `AttachFiles`，保证这些用户升级后仍能发附件。
- 若某库自定义过 `server-guests` 且原本已含 `Text`，它也会补 `attach_files`——这是保留原有附件能力；需要关闭时由管理员手动移除。若管理员改过默认组，迁移保留其 `permission_defaults`，不强制切回访客组。
- 迁移按原始字符串数组只追加缺少值，保留既有退役/未知能力（如 `move_members`、`edit_capacity`）、顺序、`assignable`、组名与保护标记；`server-administrators` 的存储 JSON 不改。
- 旧的 v6/v11/v12 等升级链继续按原顺序执行后经过 v16；已用标准组、含 `Text` 的自定义组、退役能力与管理员/普通用户数据构造 v15 夹具验证“只追加、不丢权限、管理员/成员数据不变、重复打开幂等”。

### 升级到 v16：先备份数据库

1. **升级前必须停服并备份通信数据库**。使用现有 `ycall-server backup <不存在的新路径>`（或停服后的同等级备份）成套保留 SQLite 数据库、同名 `.files` 目录与 `.tls` 目录；确认备份完整且可读。若同时部署了独立 ID，按其自身流程另行备份账号库和主密钥；`backup-accounts` 等账号命令仍不在本进程。
2. 用新二进制启动一次，事务内自动升级到 v16；检查启动日志、权限组、管理员和成员权限、频道文件与附件可读性。升级失败时保留现场并按错误处理，不要手工写入版本号。
3. **回滚必须恢复升级前的数据库 + `.files` + `.tls` 配套备份**：v16 库会被旧二进制按版本保护拒绝打开，不能靠改 `user_version` 或只回退数据库而保留较新文件。禁止为通过升级而删除数据或更换服务器身份/密钥。
4. 本轮无新表、无新列、无协议字段以外的数据格式变化；升级前仍按上述要求先备份数据库并先停服。

### 旧 Web 与本版本不兼容

**旧 Web 与本版本不兼容。** 旧 Web 对 `AccessState`/`PermissionConfig` 的能力字符串做严格白名单和长度校验，只认识旧 34 项；新服务端的 `server-administrators` 的 `ALL`（35 项）以及任何被授予 `AttachFiles` 的组都会携带 `attach_files`，旧 Web 管理员或受影响用户在 `welcome/snapshot` 阶段即会被拒绝连接/判为无效数据，也无法管理新能力；旧 Web 的附件按钮还只按 `permissions.text` 判断。**本轮严格只改服务端，未改 Web**；部署 v16 前必须换用同步更新后的 Web 或明确不接旧 Web。原生客户端把能力存为字符串数组，通常可忽略未知字段/能力，但不会自动出现 `AttachFiles` 管理 UI，也不能替代服务端授权。管理员与首次启动管理员仍拥有该能力；授予/编辑 `AttachFiles` 需使用后续兼容新能力的 Web/客户端或现有权限管理协议。

### 消息长度与限流

- 频道文字、服务器广播、附件 caption 继续使用 **4000 UTF-8 字节**上限；频道/服务器文字要求非空白，caption 允许空。v16 本身不新增消息持久化/历史；v17 起消息持久化并支持历史（见下节“聊天记录与附件保留（2026-12-29，schema v17）”），限流与长度规则继续适用。
- **按 UID 的令牌桶**：默认突发 **5 条**、持续 **2 条/秒**；v18 起突发与速率可经 `HardeningSettings.message_rate`（`manage.hardening_settings` 或首次 v18 环境变量 `YCALL_MESSAGE_RATE_BURST` / `YCALL_MESSAGE_RATE_PER_SECOND`，范围各 1–100）配置，管理员同样受限。消息通过长度/权限校验后、实际广播或发布前扣 1 个令牌；之后数据库拒绝的重复发布等不退还令牌，长度/权限失败的请求不消耗令牌。重启重置、不落库、不持久化。覆盖频道文字、服务器广播和附件发布，三类共享同一桶；跨连接、跨频道、重连共享；管理命令、语音和文件传输不占该桶。v18 起令牌桶只淘汰空闲 ≥60 秒的桶，表满且无空闲桶时新 UID 请求 fail-closed 拒绝（不淘汰活跃桶）；降低突发配置会立即 clamp 已有桶。**每 UID 限流只降低噪声，不抗刷新身份（Sybil）**，开放准入服务应配合密码准入或其他外层限制。
- 超限返回 `Result ok=false`（“发送过于频繁，请稍后再试”），**不广播、不发布、不断开连接**；现有每连接 `commands_per_second`（默认 100）的防洪断连逻辑保持不变。各类失败（超限、重复发布、权限或格式不符）都不产生消息事件。

### 附件单次发布与带宽

- 同一附件只能发布一次：`publish_attachment` 仅接受 `published=0` 且 `ready=1` 的记录；重复发布返回失败，**不重复广播 `Event::Attachment`**，也不产生单独文字事件或把已发布标记回滚。未发布附件之后条件满足仍可正常发布。
- 消息附件的上传与频道文件共用全服 `upload_bps` 限速器；附件下载和预览与频道文件共用 `download_bps` 限速器；两方向仍各为全服务合计、最多 **4** 个全局传输名额、16 KiB 分块、相同超时/取消规则。v18 起另有限制：每用户同时传输数（上传 + 下载/原图预览合计）默认 **2**（0=不限，最大 4，上传与下载共享同一 UID 预算），单次传输总时长默认 **30 分钟**（0=不限），空闲 **30 秒**无进展即中止（上传与下载都适用）；超限/并发返回 **429**（全局或每用户名额满均为 429，文案区分）；下载票据每用户最多 **8** 个。默认带宽仍为 **0（不限速）**；管理员设置非零后附件才实际受限。
- `GET /api/ycall/attachments/{channel}` 返回实际配置的 `upload_bps`/`download_bps`；v16 时附件 `max_bytes` 固定为 8 MiB，**v17 起改由 `ChatSettings.attachment_max_bytes` 控制（默认 25 MiB）**，仍不受频道文件单文件上限影响。
- v16 时尚未做附件删除/清理/GC、磁盘总配额、消息持久化与历史、附件 Range/断线续传；v17 已补上消息持久化/历史、缩略图、保留清理与崩溃恢复；**v18 已补总配额/磁盘剩余保护/每用户传输并发/传输总时长**；附件 Range/断线续传、全文搜索仍不做。`Upload` 与 `AttachFiles` 默认仍保持关闭，由管理员按需授予（管理员与首次启动管理员为 `ALL`）；v18 起 `server-guests` 也不再默认授予 `Text` 与 `Download`。

## 聊天记录与附件保留（2026-12-29，schema v17）

### 数据模型、迁移与备份

- 版本上限 16→17，仍由 `Store::open` 在**单个事务**内完成；只追加，不删除/不改写既有身份、管理员、权限组、频道、频道文件、v16 附件行与对象、TLS 身份。
- 新增 `messages`：`seq INTEGER PRIMARY KEY AUTOINCREMENT`（全局单调、删除后不复用）、`scope IN ('channel','server')`、`channel`（频道消息必填、服务器广播为 NULL）、`uid`、`nickname`（发送时快照）、`text`（纯文字或附件 caption，CHECK 4000 字节）、`attachment_id`（可空，`UNIQUE` 保证一个附件最多一条消息）、`created_at INTEGER`（服务端 Unix 毫秒）。索引：`messages_channel_page(channel, created_at DESC, seq DESC) WHERE scope='channel'`、`messages_server_page(created_at DESC, seq DESC) WHERE scope='server'`、`messages_created(created_at, seq)`。
- `created_at` 由服务端生成，且不早于已存消息最大时间及持久高水位（`config.chat_last_created_at`）；即使系统时钟回拨或清理删掉最新行，新消息也不会排到已发出的旧页之前；同毫秒以 `seq` 稳定排序。
- `attachments` 增加 `kind`（image/video/file）、`mime`、`width`、`height`、`legacy` 列；v17 迁移把**所有 v16 已存在附件**标为 `legacy=1`。它们不进入历史、不自动清理，也不阻止显式删除频道；只有显式删除频道才会清理其 legacy 附件（含未发布/旧对象）。v17 新上传附件 `legacy=0`。
- 新增 `attachment_thumbnails(attachment_id PRIMARY KEY, mime, width, height, bytes BLOB, created_at)`；缩略图与附件元数据在同一完成事务提交，备份 SQLite 即自动包含缩略图。附件/缩略图/消息都不会写入用户文件名作为路径，对象仍以 UUID 存在 `<db>.files/`。
- 迁移不伪造 v16 历史：升级后 `messages` 为空，新消息从 v17 起持久化。迁移失败（例如预先存在不兼容的 `messages` 对象）整体回滚，版本停在 16，不残留新表/新列。旧 v6/v11/v12 等升级链继续先按原顺序执行再经过 v17。
- 现有 `ycall-server backup <不存在的新路径>` 仍用 SQLite backup 整库复制，自动包含 `messages`、`attachment_thumbnails` 与附件新列；对象目录继续复制 `files`/`attachments` 中 `ready=1` 的对象及 `.tls`。备份前必须停服并持有 `.files/.lock`；恢复必须使用**同一套**数据库、`.files`、`.tls` 备份。`ready=-1` 待删附件在恢复后由启动恢复清理。**旧二进制不能打开 v17 库**，回滚只能恢复升级前配套备份，不能改 `user_version` 或只回退数据库。

### 历史协议与分页

- 新命令（非语音协议）`{"type":"history","request":"...","scope":"channel"|"server","before":"<游标，可省略>","limit":50}`。成功返回 `Event::History{request, scope, channel, messages, next}`；`messages` 从新到旧，每条 `{seq, uid, nickname, text, created_at, attachment}`（`attachment` 无则为 `null`；有则为带元数据的 `FileEntry`）。`channel` 在服务器广播为 `null`；`next` 为更旧一页游标，无更旧消息为 `null`。失败沿用普通 `Result ok=false`，不断开连接。
- `limit` 缺省 **50**，允许 **1–100**；0 或 >100 返回“历史条数需在 1–100”。单页还受序列化 `messages` 数组约 **48 KiB** 预算约束（控制 WS 帧上限 70,000 字节；至少返回 1 条）。服务端多取 1 条判断是否还有更旧页。
- 排序为 `(created_at DESC, seq DESC)`。游标是 base64url 无填充的不透明 v1 JSON，绑定 `scope` 与频道；下一页取严格早于游标 `(created_at, seq)` 的消息。非法、跨 scope 或跨频道的游标返回“历史游标无效”。本轮只支持向旧页翻（`before`），不提供 `after`/跳页/全文搜索；新消息插入不改变已取出的旧页。
- 实时 `Event::Text`、`Event::ServerText`、`Event::Attachment` 增加可选 `seq`、`created_at`（新服务端总会带上）；`Challenge.chat_history=true`。这些是加法字段，`protocol::VERSION` 不变；未改语音事件、UDP/Noise、Opus 或媒体参数。`history` 命令需要新客户端/Web 接入；旧客户端/旧 Web 的兼容性未在本轮逐一实机验证（v16 起旧 Web 已不兼容）。

### 历史权限与可见性

- 频道历史只能拉**当前所在频道**，并要求当前 `ReadMessages`（与实时消息接收条件一致）。请求不携带频道参数，不信任客户端指定其他频道；切换频道、撤权或断线后立即失效；管理员同样只拉当前频道。
- 服务器广播历史与实时 `server_text` 同权：所有已认证会话可读；不额外要求 `ReadMessages`。它不包含频道消息；频道历史也不包含服务器广播或其他频道。
- 历史只返回已发布（`ready=1,published=1`）附件；未发布/待清理（`ready=-1`）附件不出现在历史中。消息乐观地随附件发布在同一事务提交，正常路径不会出现指向已删附件的消息；启动时另做一致性修复（删除 `attachment_id` 指向非可用附件的消息、清理孤立缩略图）。
- 附件上传/发布仍要求 `Text` + `AttachFiles`；附件票据/预览/缩略图/下载仍只要求当前频道 `ReadMessages`。频道文件权限与接口不变。

### 聊天附件类型、上限与缩略图

- 附件单文件上限默认 **25 MiB（26,214,400 字节）**，可经 `ChatSettings.attachment_max_bytes` 配置为 1 KiB–1 GiB；与频道文件单文件上限（默认 50,000,000 字节）独立。新上限只影响之后的上传，已存附件和消息不受影响；`GET /api/ycall/attachments/{channel}` 返回当前生效值。
- **只按内容判断，不看文件名、扩展名或客户端 Content-Type**：图片仅 JPEG/PNG/GIF/WebP（按实际格式识别）；视频仅 MP4/MOV/M4V（ISO BMFF `ftyp` 视频品牌）与 WebM（EBML 且 DocType 含 `webm`）；Matroska（非 WebM）、HEIC/AVIF 等 `ftyp` 图片品牌以及 SVG/HTML 等其余内容，在大小上限内一律作为 `file`（`application/octet-stream`）接收，仅下载，不内联、不自动预览。图片按解码器限制（每边 8192、2400 万像素、分配 64 MiB）校验；损坏、超尺寸或无法解析的图片拒绝，不降级成普通文件。
- 视频不转码、不生成缩略图、不做 Range/边下边播，本轮只保存并通过下载票据获取原文件；小文件不做类型白名单，也不设单独的小文件上限。
- 超过上限返回 HTTP 413，损坏或尺寸超限图片返回 422，错误信息均包含 **“请上传到频道文件”**（例如“附件超过大小上限，请上传到频道文件”）。超限/被拒上传不产生 `ready` 附件、不写消息、不广播；失败清理对象与 `ready=0` 行，清理失败时由启动恢复续删。
- 图片上传完成后由服务端在阻塞线程解码，按 EXIF Orientation 转正、**只从解码后的像素重新编码**缩略图，因此缩略图天然不带 EXIF/GPS/注释。最长边 **512 px**（小图不放大），不透明图输出 JPEG（质量 80），含 alpha 图输出 PNG；动画 GIF/WebP 只取首帧，不自动播放。原始文件字节完整保留，不重编码、不删 EXIF。
- 缩略图存 SQLite `attachment_thumbnails`，元数据在 `FileEntry` 的 `kind`/`mime`/`width`/`height`/`thumbnail{mime,width,height}`；频道文件这些可选字段不出现（旧 JSON 形状不变）。`GET /api/ycall/attachments/{channel}/{id}/thumbnail` 返回缩略图（要求当前频道、`ReadMessages`、已发布）；聊天图片的 `GET .../preview` 也返回同一缩略图（Content-Type 为缩略图实际 MIME，`no-store`）；无缩略图的 v16 legacy 附件仍走原预览路径（原本地校验并可能返回原图），频道文件预览保持原字节。**原图下载可能含 EXIF**；如需不保留 EXIF，应下载后本地处理或后续增加原图重编码选项；频道文件预览/下载与 v16 legacy 附件预览也可能含原图元数据。
- 上传/分析/缩略图编码不阻塞控制面或语音；缩略图生成失败（如数据库满）不会把附件标为完成。`/preview` 的 16 MiB 原图预览上限只作用于旧路径，新图片聊天预览走缩略图，不受原图 >16 MiB 影响；原图下载仍受 25 MiB 附件上限。

### 文字/附件保留策略、后台清理与崩溃恢复

- `ChatSettings` JSON：`{"attachment_max_bytes":26214400,"text_retention":{"mode":"keep"}|{"mode":"days","days":N}|{"mode":"recent_per_channel","limit":N},"attachment_retention_days":30}`。文字默认 `keep`（长期保留）；`days` 允许 1–3650；`recent_per_channel` 的 `limit` 允许 1–1,000,000。附件默认保留 **30 天**；`attachment_retention_days=0` 表示**永久保留**。v18 起总配额默认 **2 GiB**、磁盘剩余保护默认 **512 MiB**（0 均可关闭），由 `HardeningSettings.quota` 管理、`ServerSettings.usage` 只读展示；部署仍应按磁盘与备份策略评估并调整容量。
- **文字策略只清纯文字消息**（`attachment_id IS NULL`）：频道文字与服务器广播都适用；服务器广播按**单一 server 流**应用 `days` 或“最近 N 条”，频道按各自频道应用。**附件消息只按附件保留期整体清理**：到期删除整条消息（含 caption）、附件对象与缩略图；不受文字保留策略提前删除，也不计入“最近 N 条”的文字计数。默认文字不自动删除、附件 30 天到期。
- 时间以服务端 `created_at` 判定：`days` 条件为 `created_at < now - N*86400*1000`（毫秒）；附件未发布宽限按上传完成时间 `created`（Unix 秒）判定。**v17 新上传但从未发布的附件**（`legacy=0, ready=1, published=0`）超过 **24 小时**自动回收；v16 `legacy=1` 附件不参与任何自动清理。频道文件表 `files` 不受消息/附件保留策略影响。
- 清理任务由服务进程后台执行：启动时立即跑一轮，之后每 **30 分钟**一次；管理员保存 `ChatSettings` 后立即唤醒。每批最多 100 行：短事务标记/删消息，文件删除与缩略图/附件行删除在事务外按批执行，批次间让出调度；不持有会话锁，不阻塞聊天/语音/历史读取。测试可直接调用 `App::maintain_history()` 或 `spawn_history_task`。
- 删除采用可崩溃恢复的两阶段状态机（`attachments.ready`：`1` 可用、`0` 上传中、`-1` 消息已删待回收）：
  1. **事务 A**：选出到期/回收对象；对附件消息在同一事务内把 `attachments.ready=-1` 并删除 `messages` 行；纯文字直接删行。提交后消息立即从历史消失，对象/行仍可追踪。
  2. **事务外**：`Files::invalidate(id)` 取消该对象的下载/票据与上传作用域，随后删除 `<db>.files/<id>`（若存在）。文件已不存在视为成功。
  3. **事务 B**：删除 `attachment_thumbnails`、`messages` 的残留引用与 `attachments` 行（仅 `ready<=0`）。
  - 崩溃/失败位置：事务 A 前崩溃→消息和文件都在，下轮重试；A 后文件未删→重启 `Files::open` 或下一轮维护继续删；文件已删而 B 未提交或对象已缺失→重启/维护发现对象不存在并删行；文件删除持续失败（占用/权限）→`ready=-1` 行保留并记录日志，后续重试，不会失去追踪；上传中崩溃→`ready=0` 行与半成品由启动恢复清理；发布是“`published=1` + 插入消息”单事务，不会出现已发布无消息或有消息无附件。启动还清理孤立缩略图并修复悬空附件消息引用。
  - 不清空消息时发送“删除事件”；客户端下次拉历史/刷新会看到已清理结果。正在传输的对象通过取消令牌中止（已发出的字节无法收回）。
- 磁盘满：上传/完成事务遇到 SQLite FULL 或 OS 写满时，HTTP 返回 **507** 与“服务器存储空间不足，文件未保存”；`complete_attachment` 事务回滚，附件不 `ready`，上传错误路径删除对象/丢弃 `ready=0` 行（若清理也失败，行留给启动恢复），不写消息不广播。发送文字失败返回“服务器存储空间不足，消息未保存”；发布附件失败返回“服务器存储空间不足，附件消息未保存”，附件保持 `ready=1,published=0`、不广播。清理批次遇 DB FULL 回滚并留待下轮；文件删除失败保持 `ready=-1`。v17 当时尚未实现磁盘总配额；**v18 已实现**总配额与磁盘剩余保护：配额不足为 **409**，磁盘剩余低于阈值/探测失败/未校准为 **507**（文案与真正写满区分），真正写满仍沿用本条 **507** 文案；详见“配额与防滥用（2026-12-31，schema v18）”。
- 不做：全文搜索、消息编辑/撤回/已读/表情/E2EE、视频转码/缩略图、附件 Range/边下边播、客户端 `client_id` 幂等、客户端/Web 历史与设置界面；v18 不做每用户上传速率/每日上限、身份总数上限、HTTP 全局在途请求上限、每 IP 消息/上传预算。服务端消息为明文存储（SQLite 与备份），管理员或拥有磁盘者可读，不是端到端加密。

### 频道删除与临时频道清理

- 管理员显式 `DeleteChannel` 不再因消息或附件阻止；删除该频道的全部消息与全部附件（含 v16 `legacy=1`、未发布附件），先提交 DB 级联（消息删除、附件 `ready=-1`、频道/文件夹/频道权限清理），释放会话锁后逐对象删除文件/缩略图/行。审计写入 `delete_channel`（target=频道 ID）与 `delete_channel_history`（target 形如 `"<id> messages=N attachments=M"`）。文件删除失败保持 `ready=-1`，由后台任务/下次启动重试。频道文件（`files` 表）仍按原机制阻止删除，错误为“频道中有频道文件，不能删除”；默认频道不能删除。
- 临时频道在最后一名成员离开/切换/踢出/断开时自动清理（`cleanup_channels`）：删除其消息、新附件（含未发布）与对象/缩略图/行，并清理文件夹与频道权限；不额外写管理员审计。若频道仍含**频道文件**或 **v16 `legacy=1` 附件**，则跳过自动清理（保留原频道文件保护并避免丢旧附件）；这类频道可由管理员显式删除（legacy 附件随显式删除清理），或先处理频道文件。
- 频道删除/临时频道清理触发的对象删除与保留清理共用 `ready=-1` 状态机；`App::new` 先清理临时频道再 `Files::open`，因此升级/重启后待删附件会被续删。已有下载票据/传输被取消。

### 配置入口、环境变量与优先级

- 配置存于 `config` 表 key `chat_settings`（JSON）。`ServerSettings` 增加 `chat` 字段（管理员 `server_settings` 请求及设置保存后推送可见）；新增管理命令 `manage.chat_settings {settings}`，需管理员，校验并保存、更新内存缓存、推送 `ServerSettings`、唤醒清理并写 `audit` 动作 `chat_settings`（target=`server`）。校验失败返回普通管理失败，不改变缓存/DB、不写审计。本轮没有 Web/客户端设置页。
- 环境变量只在**首次 v17 迁移且数据库尚无 `chat_settings` 行**时读取并写入（全新库首次启动也属于此类）；此后 **数据库保存值始终优先，修改/删除环境变量不再覆盖**。若在已为 v17 的库中手工删除 `chat_settings` 行，读取内置默认值而不是重新读环境变量。非法环境变量会使 v17 迁移失败并整体回滚（版本仍 16），需修正环境变量或使用合法默认后再启动。

| 环境变量 | 默认 | 含义与范围 |
|---|---|---|
| `YCALL_CHAT_ATTACHMENT_MAX_BYTES` | `26214400`（25 MiB） | 聊天附件单文件上限，1024–1073741824 字节 |
| `YCALL_CHAT_TEXT_RETENTION_MODE` | `keep` | `keep`、`days` 或 `recent_per_channel` |
| `YCALL_CHAT_TEXT_RETENTION_DAYS` | 未设置 | `mode=days` 时必填，1–3650 |
| `YCALL_CHAT_TEXT_RETENTION_RECENT` | 未设置 | `mode=recent_per_channel` 时必填，1–1000000 |
| `YCALL_CHAT_ATTACHMENT_RETENTION_DAYS` | `30` | 0–3650；0 表示永久保留 |

- 环境变量为空/纯空白视为未设置；`mode=days`/`recent_per_channel` 缺少对应值、数值越界或 `mode` 未知都会导致启动/迁移失败。`.env.example` 提供注释示例；Compose 的 `env_file: .env.ycall` 会把其中设置的 `YCALL_CHAT_*` 传入容器，未设置时使用上述内置默认值。
- 协议类型可经 `ycall-server export-types <dir>` 导出；v17 会包含 `ChatSettings`、`TextRetention`、`HistoryMessage`、`AttachmentKind`、`ThumbnailInfo` 及新字段，供后续客户端/Web 生成使用（本轮未改 Web/客户端）。

### 升级到 v17 与回滚

1. 停服，用 `ycall-server backup <不存在的新路径>` 成套备份数据库、`.files`、`.tls`（若同时部署独立 ID，按其自身流程备份账号库与主密钥）。确认备份完整可读；不要只备份数据库而漏掉附件对象。
2. 用 v17 二进制启动一次，事务内自动升级：检查 `user_version=17`、v16 旧附件 `legacy=1`、`messages` 空、频道文件与旧附件仍可下载、权限/管理员/频道正常；启动日志只输出 TLS 指纹，不打印消息正文或附件名。
3. 回滚只能恢复升级前同一套数据库 + `.files` + `.tls` 备份；v17 库不能由 v16/旧二进制打开，不要改 `user_version`、不要删除消息/附件数据来强行降级。
4. **旧 Web 与本版本不兼容**的既有事实继续（v16 起旧 Web 已因能力白名单被拒绝）；v17 未改 Web，因此暂无历史记录界面/设置页，管理员可通过管理协议或首次环境变量配置。旧客户端/旧 Web 不识别 `Challenge.chat_history`/`history`/`ChatSettings.chat` 时不会获得历史功能；实时消息仅增加加法字段，但是否忽略未知字段未在本轮逐一验证。升级仍需同步更新客户端/Web 后再启用界面。

## 配额与防滥用（2026-12-31，schema v18）

v18 只改服务端，不改语音协议、客户端、Web 或 ID。通信库从 17 升到 18：**不新建表/列**，只新增 `config.hardening_settings`、写入版本 18，并在同一事务内按需收窄默认访客权限。预留与限流状态都在内存中；重启或崩溃后的对象状态由启动校准与现有 `ready=-1`/`ready=0` 恢复流程重建。

### 可配设置与固定上限

`HardeningSettings`（存 `config.hardening_settings`，经 `ServerSettings.hardening` 下发；`ServerSettings.usage` 为只读快照）：

```json
{
  "quota": {"max_total_bytes": 2147483648, "min_free_bytes": 536870912},
  "transfers": {"max_per_user": 2, "max_duration_seconds": 1800},
  "message_rate": {"burst": 5, "per_second": 2}
}
```

| 字段 | 默认 | 语义与范围 |
|---|---:|---|
| `quota.max_total_bytes` | 2 GiB（2,147,483,648） | 全局总配额；`0`=关闭；否则 1..=9,007,199,254,740,991 |
| `quota.min_free_bytes` | 512 MiB（536,870,912） | 数据卷可用空间保护阈值；`0`=关闭；0..=安全整数 |
| `transfers.max_per_user` | 2 | 每 UID 同时传输数（上传 + 下载/原图预览合计）；`0`=不限；1..=4（全局传输槽固定 4） |
| `transfers.max_duration_seconds` | 1800（30 分钟） | 单次上传/下载总时长上限；`0`=不限；1..=86400 秒 |
| `message_rate.burst` | 5 | 每 UID 文字/服务器广播/附件发布会话令牌桶突发；1..=100 |
| `message_rate.per_second` | 2 | 每 UID 每秒补充令牌数；1..=100 |

管理员通过新增管理命令 `manage.hardening_settings {settings}` 保存；校验成功才写 DB、更新缓存、向管理员推送 `ServerSettings` 并写 `audit`（action=`hardening_settings`，target=`server`）；失败无任何变更。设置热生效：配额/磁盘阈值用于下一次预检与附件完成投影，传输并发/时长用于下一次传输，文字令牌桶下一次发送即按新 burst 限幅并补充。`ServerSettings.usage` 字段：`used_bytes`、`reserved_bytes`、`channel_files_bytes`、`attachments_bytes`、`thumbnails_bytes`、`unreferenced_bytes`、`disk_free_bytes`（探测失败为 `null`）。

其余上限为**固定常量，不提供管理/环境配置**：

| 固定上限 | 值 |
|---|---:|
| 每频道频道文件记录数（含 `ready=0/1/-1`，0 字节也计数） | 2000 |
| 每频道附件记录数（含全部状态） | 5000 |
| 每用户未发布附件数（`owner=uid AND published=0`，含上传中与待清理） | 20 |
| 每用户下载票据数（另有全服 40 个、30 秒一次性票据） | 8 |
| 历史拉取令牌桶 | 突发 10 页、2 页/秒 |
| 全服历史并发 | 4 |
| 全服图片分析/缩略图并发（非图片附件不占） | 2 |
| 全局传输槽（上传、下载、预览、文件夹/删除文件操作） | 4 |
| UUID 令牌桶表容量 / 空闲回收阈值 | 1024 / 60 秒 |
| 传输空闲中止 | 30 秒（上传接收与下载消费都适用） |

**不做**：每用户上传速率/每日上传字节、身份总数上限、HTTP 全局在途请求上限、每 IP 消息/上传预算、附件 Range/断线续传、全文搜索。

### 配额统计、预留、校准与对账

- 计入总配额的持久占用：`<db>.files/` 中所有普通对象文件（频道文件、聊天附件原图，含 `ready=1/-1`、legacy v16、上传中对象与未索引残留；排除 `.lock`）加上 SQLite `attachment_thumbnails.bytes` 的逻辑字节。SQLite 页、TLS、备份、日志不计入，由磁盘剩余保护兜底。
- 上传在读取 body 前按声明大小原子预留：有 `Content-Length` 用其值；无 `Content-Length` 的流式上传按该类型单文件上限预留，完成时按实际字节结算并释放差额。预检顺序为先总配额（409）后磁盘阈值（507）。磁盘阈值保守公式为 `free_now >= min_free_bytes + reserved_bytes + declared`；附件完成前再按 `原图实际 + 缩略图 T` 做投影校验，不足则 409 并清理，不提交 DB/缩略图。缩略图 T 的投影与提交在同一串行区完成，等价于额外预留 T，不让并发上传在检查与提交之间插队。
- 配额协调器为单进程内存状态（`.files/.lock` 保证单写者）；所有“检查 + 修改 DB 的行/完成/删除 + 结算”都在配额串行区完成，对账不会覆盖已完成但尚未结算的变更。预留 RAII 在普通失败/取消/超时/断线/panic 清理成功后释放；对象或 `ready=0` 行清理失败时保留预留（保守占用），由启动校准回收。
- 上传临时写 `<id>.part`，完整写入并 fsync 后原子重命名为最终对象，再提交数据库；失败、超时、断线、权限撤销、取消、panic 都删除 `.part`/最终对象并丢弃未完成行。启动时 `Files::open` 清理所有 `ready<=0` 行对应的对象与 `.part`，并清扫无主 `.part`；随后做**物理校准**：扫描对象目录 + 读取 DB 元数据，物理多余部分记为 `unreferenced_bytes`（不自动删除未知对象），DB 多于物理时按 DB 保守计入。启动校准或上传预检的磁盘探测失败均 fail-closed：**拒绝新上传，但控制连接、语音、文字、历史等继续**；每 5 分钟后台对账重新读取持久元数据并保留活跃预留；若启动校准失败，该任务会重试完整物理校准，成功前上传保持关闭。
- 清理任务删除成功的路径在确认对象/行都删除后释放对应配额；仅标记 `ready=-1` 不释放。频道文件/附件删除、保留期清理、临时频道清理、显式删频道共用同一套释放逻辑；删除失败保持占用并在重试/重启后修正。
- 管理员保存的配额调低不会删除或追溯拒绝已有数据；`used+reserved` 已超限时只是新上传被拒绝，管理员可清理或调高配额。旧库升级若现有用量已超过新的 2 GiB 默认值，迁移不会失败或删除数据，仅拒绝新上传。
- 磁盘可用空间探测直接使用 Cargo.lock 中已有的 `windows-sys 0.61.2`（Windows `GetDiskFreeSpaceExW`）与 `libc 0.2.190`（Unix `statvfs`），仅作为目标平台直接依赖，不新增下载包、不调用外部命令；二者许可证均为 **MIT OR Apache-2.0**。未引入 GPL 代码或外部软件实现。

### 传输并发、超时与错误码

- 每 UID 同时传输数覆盖频道文件/附件上传与频道文件/附件原图的下载、预览；新图片缩略图从 SQLite 返回、不占传输名额，也不占下载票据。上传与下载共享同一 UID 预算；不同 UID 各自计算。全局仍固定 4 个槽。每用户名额满、全局名额满、图片分析并发满、票据满均返回 HTTP **429**（中文提示区分），不再返回旧的文件繁忙 503；数据库 `通信存储繁忙` 仍为 503。
- 上传/下载空闲 **30 秒**无进展中止；另可配置绝对总时长上限（默认 30 分钟）。上传超时返回 **408**（空闲“上传接收超时”/总时长“上传时间过长，已取消”）；下载在响应流开始后无法更改 HTTP 状态，超时/取消会截断响应流并释放名额与预留。限速器等待计入总时长，但上传限速等待不算“接收空闲”；下载 30 秒不消费仍中止。
- 上传返回文件 JSON 或错误中文：配额/记录数 **409**，磁盘阈值 **507**（“服务器磁盘剩余空间不足…”）、探测失败/未校准 **507**（各自文案），真正 SQLite/OS 写满沿用 **507**“服务器存储空间不足，文件未保存”；并发/限流 **429**。下载/预览沿用既有权限、票据 30 秒、单文件与预览限制。

### 默认权限（v18 迁移）与固定速率限制

- 新库 `server-guests` 种子为 **`BASIC` = `ViewChannel` + `Subscribe` + `JoinVoice` + `ReadMessages` + `ListFiles`**；`channel-guests = [Speak]`；不含 `Text`、`Download`、`Upload`、`AttachFiles`、`DeleteFiles`。管理员与首次领取的管理员仍为 `ALL`。
- 老库迁移只在 `server-guests` 原始能力集合**仍恰好等于旧标准集合 `BASIC + Download + Text`**（按集合比较，允许顺序不同）时，将其改为 `BASIC`；其他组（即使能力相同）、`channel-guests`、`channel-creators`、自定义 `server-guests`、`permission_defaults`、组成员关系、管理员身份与管理员组存储行均不改。迁移与设置播种同一事务，失败整体回滚、版本停在 17；成功时写审计 `actor=migration, action=guest_default_permissions, target=server-guests`。新库种子收窄也写同一审计。自定义/未知能力/畸形 JSON 不被猜测或改写。
- 文字限流仍按 UID 令牌桶（覆盖频道文字、服务器广播、附件发布，管理员同限），默认 5/2 可配；超限仍 `Result ok=false`（“发送过于频繁，请稍后再试”），不广播不断开。历史拉取新增每 UID 桶（固定突发 10、2 页/秒）与全服并发 4；频繁返回 `Result ok=false`“历史请求过于频繁，请稍后再试”，并发满“历史请求繁忙，请稍后重试”，不断开、不产生 `Event::History`；权限/参数/游标校验失败不消耗令牌。图片解码/缩略图编码使用固定并发 2，占满时图片附件返回 429“图片处理繁忙，请稍后重试”；普通文件/视频附件不占该信号量。
- 令牌桶只回收空闲 ≥60 秒的桶；表满（1024 个活跃桶）且无空闲桶时，新 UID 请求被拒绝而不是淘汰活跃桶。**每 UID 限流不抗刷新身份（Sybil）**：开放准入下新身份天然拥有新桶，仅为降噪与公平保护；需要更强边界时应改用准入密码或外层每 IP/网关限制（本轮未加每 IP 预算）。

### 日志与隐私

- 客户端地址脱敏为 IPv4 `/16` 前缀（`a.b.*.*`）或 IPv6 `/32` 前缀，**去掉源端口**；`session_open` 保留昵称与 UID 前 8 位。消息正文、caption、用户文件名、会话令牌、公钥/签名、密码/频道密码、完整 UID 与完整地址不写入日志；新配额/清理/校准日志只输出字节数、数量、短对象 ID、短 UID 与粗分类错误类别（`io`/`database`/`permission`/`other`），限流拒绝不逐条刷日志。
- 现有 `observability` 单测、控制日志脱敏测试与新增日志隐私测试（唯一正文、文件名、令牌、完整 UID、地址与数据库路径均不得出现在捕获日志中）覆盖。

### 环境变量、v18 升级与回滚

以下 6 个变量只在**首次 v18 迁移且数据库尚无 `hardening_settings` 行**时读取并写入（全新库首次启动同样适用）；已有行后数据库值始终优先，修改/删除环境变量不再覆盖。空白视为未设置；解析或范围错误使 v18 迁移整体回滚（版本留在 17，不播种设置、不改权限、不写审计）。`YCALL_CHAT_*` 的首次 v17 规则保持不变。

| 环境变量 | 默认 | 范围 |
|---|---:|---|
| `YCALL_QUOTA_MAX_TOTAL_BYTES` | `2147483648`（2 GiB） | 0 或 1..=9007199254740991 |
| `YCALL_QUOTA_MIN_FREE_BYTES` | `536870912`（512 MiB） | 0..=9007199254740991 |
| `YCALL_TRANSFER_MAX_PER_USER` | `2` | 0..=4 |
| `YCALL_TRANSFER_MAX_DURATION_SECONDS` | `1800` | 0 或 1..=86400 |
| `YCALL_MESSAGE_RATE_BURST` | `5` | 1..=100 |
| `YCALL_MESSAGE_RATE_PER_SECOND` | `2` | 1..=100 |

升级步骤：

1. 停服并用 `ycall-server backup <不存在的新路径>` 成套备份数据库、`<db>.files`、`<db>.tls`；确认备份可读。v18 新增数据只有 config 行、审计行和权限组改值，恢复后启动校准会重建内存用量。
2. 如要非默认配额/速率，在首次 v18 启动前设置上述环境变量；用新二进制启动一次，确认 `user_version=18`、`hardening_settings` 行存在、现有频道/文件/消息/附件/权限/管理员完好。若环境变量非法，启动失败且库仍为 17，修正后重试；不要手工改版本号。
3. 升级后旧标准 `server-guests` 会被降为 BASIC 并写审计；自定义组、其他组和管理员不变。检查管理员仍可管理，普通用户按需授予 `Text`/`Download`/`Upload`/`AttachFiles`。
4. **回滚只能恢复升级前同一套数据库 + `.files` + `.tls` 备份**；v18 库会被旧二进制按版本保护拒绝打开，不要只回退数据库、改 `user_version` 或删除数据。恢复后启动会清理遗留 `ready<=0` 行并重新物理校准配额。

测试：`hardening`（配额预留/摊销/缩略图投影/507/超时/并发/记录数/票据/历史与图片并发/对账）、`permission_migration`、`hardening_env` 及既有 `files`/`control`/`chat_*` 回归；迁移/回滚夹具覆盖 v17→v18、非法环境变量回滚、标准/自定义 guest 与管理员不变、设置审计与重启保留、备份恢复。2026-12-31 实施验证：`cargo fmt --all -- --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings` 通过；`cargo test --offline` **227 passed, 0 failed, 1 ignored**（被忽略项为已有的显式 20 客户端/4 发送者/10 秒本机媒体负载测量）；临时目录真实服务端启动烟雾测试输出 `quota_calibrated` 与 TLS 指纹并保持运行；`export-types` 已确认导出 `HardeningSettings`、`StorageUsage`、`QuotaSettings`、`TransferSettings`、`MessageRateSettings` 与更新后的 `ManagementCommand`/`ServerSettings`。测试仅使用临时数据库、临时目录与合成文本/图片，不连接真实部署。

## 通信管理员与一次性领取码

通信管理员绑定经过公钥签名认证的客户端 UID，不继承 ID 网站账号角色，不获得主机 Shell、启停、数据库路径或 ID 账号管理权限。首次启动仅输出一次性领取码；只保存摘要与签发状态，成功领取与授予权限在同一事务完成，并发只能一个成功，重启不重新输出。普通成员可跳过领取，也可之后从服务器菜单使用权限码。

服务器菜单的“编辑服务器”进入设置页，提供常规、传输、防洪、新身份默认权限及封禁身份列表。右键频道管理频道/密码；右键普通在线成员可设置发言、消息、发送附件、上传、下载、删除频道文件权限，或断开、封禁；服务器设置中按 UID 解封。服务器逐条验证签名连接所属 UID，并在存储事务中复核管理权限。不能通过昵称、网站角色或自报 actor 授权，管理员身份保持受保护。v16 起新身份默认与附件权限以“权限与附件”一节及服务端权限组为准。

旧网页后台、后台 Cookie、后台密码登录和旧管理监听已删除；旧数据库中的后台哈希/用户名仅作为原记录保留，不再认证，也不复制到 ID。旧密码恢复命令会在读取配置/打开库之前拒绝并提示新入口。必须同步更新服务端与 Web。

## 频道类型、密码与升级

管理员右键频道设置、更改或取消口令，允许 1–256 字节，取消使用专用按钮。口令只控制后续加入，现有成员与语音不被隐式清退；需要清退仍使用现有显式管理操作。语音频道保持独立 DTLS-SRTP 媒体链路，不共享一把频道解密密钥，不提供明文开关或 E2EE 承诺。身份准入与发言/消息/文件权限仍各自校验。

管理员创建频道时可选文字或语音类型：文字频道支持消息/文件，不建立语音连接；语音频道同时支持消息和语音，进入后自动启动语音。所有操作仍受原权限控制。频道列表按类型分组；个人设置进入独立设置页。客户端管理仅允许在频道无人时修改类型，旧 API 改名未传类型时保持原值。

通信库增量升级至 v5：v4 增加可空 Argon2id 密码哈希列，v5 增加 text/voice 类型列，已有频道全部保留为 voice；保留原服务器 ID、身份/授权、频道、后台凭据及文件索引。升级前按原流程备份通信库及 `.files`，网站账户库和原主密钥另存；不能用旧版程序降级打开 v5，也不要删除数据或换新密钥。同步构建/更新服务端与 Web；旧客户端不具备频道密码输入流程。

默认频道同样可设密码，在初始身份认证时输入。现有认证期限为 15 秒，输入超时关闭本次连接，用户显式重连；不自动反复认证。其他频道在切换前提示口令，取消保留原通话，错误明确反馈；成功加入后自动语音。口令只在当前请求中使用，不保存到书签、浏览器或日志。协议新增 `Channel.password_required`、`Challenge.channel_password_required`、`Auth.channel_password` 与 `Join.password`，新服务端对缺失口令字段按空值处理；未改变媒体协议或版本参数。

### 默认频道拆分与 v19 数据迁移（2027-01-01）

阶段 1 只做 schema v19 数据层与默认频道语义拆分；**不新增 WS 命令、能力位或 v2 运行时逻辑**，当前服务器仍是单一“当前频道”，`quota-s5` 的配额、限流、默认值以及频道总数上限 32 均未改变。

- **配置与公开字段**：`config.default_text_channel` / `config.default_voice_channel` 各保存一个默认频道 ID；v19 成功后旧 `config.default_channel` 删除。`Channel` 新增可选的 `is_default_text`、`is_default_voice`；旧 `Channel.is_default` 保留为旧版登录目标标记（默认语音优先，否则默认文字）。新建库同时种子文字频道“大厅”（id `lobby-text`，kind `text`，永久、默认文字、不可删除、可改名）和语音频道“语音大厅”（id `lobby-voice`，kind `voice`，永久、默认语音）；两者均无密码、不写显式 `channel_group_members`（沿用默认频道组回退），新用户默认权限仍为 v18 的 `BASIC`，普通访客默认可查看/读取文字频道但不能发言或发附件，需管理员授权。
- **老库升级**：不修改任何已有频道行（`id/name/kind/lifetime/password_hash/position/description/audio_bitrate`）、权限组/组成员/默认组/审计、消息、附件、缩略图、频道文件/文件夹及对象内容；仅读取旧 `default_channel`，按该频道的 `kind` 写入 `default_voice_channel`（旧默认是语音）或 `default_text_channel`（旧默认是文字），删除旧键并写入 `user_version=19`。旧 `lobby`（语音）原样保留并映射为默认语音；**不自动新建、不改名、不改类型、不改权限**；旧默认是文字时保留为默认文字，且不会自动把某个已有语音频道选为默认语音。新库种子逻辑仅适用于 fresh/空库；正常老库不会触发新种子。缺少旧默认键的异常/历史库保留原先的 `lobby` 恢复行为后再映射（与 v18 恢复语义一致）。
- **默认角色保护与切换**：`default_text_channel` / `default_voice_channel` 指向的频道（若设置）都必须是 `permanent`，不可删除；两者均可改名/改描述/改密码。`configure_channel.make_default=true` 现在按目标频道 kind 生效（Text→默认文字，Voice→默认语音），更改默认仍要求服务器管理员；`delete_channel` 与临时频道清理同时保护两个默认。当前阶段尚无 v2 的初始文字查看/独立默认文字登录语义；运行时仍按旧逻辑进入 legacy 默认目标（默认语音优先，否则默认文字）。旧 `default_channel` 不再保留为第二个事实来源。
- **迁移事务与回滚**：v19 映射、校验、新库种子与版本写入位于 `Store::open` 的同一 `IMMEDIATE` 事务内；任一步失败在 `tx.commit()` 前返回即整体回滚，旧库保持升级前版本（典型 v18）、旧 `default_channel` 与全部行/对象不变，服务拒绝启动；修复失败原因后可重试。升级前须停服并成套备份数据库、`.files`、`.tls`；升级到 v19 后旧二进制不能打开该库，回滚必须恢复升级前完整备份，不能只改版本号或只回退数据库。迁移本身不触碰文件对象。
- **过渡语义与后续阶段**：阶段 1 中默认频道密码仍随旧默认目标使用；独立默认文字密码/解锁、文字频道 `view_text`、显式目标 `text/history/attachment`、`leave_voice`、旧语音历史只读归档、目标频道 HTTP 文件鉴权等均留待后续阶段实现，本阶段不得误认为这些 v2 行为已经可用。

阶段 1 的专项测试位于 `crates/server/tests/channel_v19_data.rs` 与 `crates/server/src/store.rs` 单测：覆盖 fresh 双种子/重开幂等、旧默认语音/文字映射、旧库逐表行级不变、v19 迁移失败整体回滚、升级前/后备份恢复、两个默认角色保护与按 kind 切换、32 频道上限（含两条创建路径）。

### 频道模型协议与会话状态（阶段 2，2027-01-02）

阶段 2 只做协议与会话状态：不改 schema（仍 v19）、不改 `protocol::VERSION`（仍 1）、不改媒体协议/TLS/quota 配额、限流与默认值；D1–D12 决定不变，D5 不做 `text_presence`。阶段 2 不实现 `view_text`/`unview_text`、显式目标 `text`/`history`/`attachment`、旧 Voice 只读归档或 HTTP 目标文件鉴权。

- **能力协商与模式**：`Challenge` 仍 `version=1`，既有必填字段不变，新增 `channel_model=2`。`Auth` 新增可选 `channel_model`：省略或 `0` 固定为 legacy，`2` 固定为 v2，其他值 Auth 失败并 `End` `不支持的频道模型版本`。旧客户端忽略 `channel_model` 后仍按原样登录。`Command` 仍使用 internally-tagged + `deny_unknown_fields`：旧会话/旧形状中混入未来字段、或发送阶段 2 尚未实现的 `view_text` 等命令，均以 `End` `无效的客户端请求` 断开，不会退回 legacy 解释。模式在 Auth 时固定到会话生命周期。
- **v2 登录与默认频道**：服务器先完成与 legacy 相同的版本、地址、昵称、签名、服务器密码、封禁与人数/重复 UID 检查；v2 仅检查默认语音 `default_voice_channel`。若默认语音存在且该账号当前有 `ViewChannel+JoinVoice`，验证默认语音密码后自动进入 `voice_channel=Some(default_voice)`（密码缺失/错误为 Auth `End` `频道密码不正确`，繁忙语义沿用现有）。若没有默认语音，或账号缺少上述权限，则登录成功但无语音（`channel: null`，权限投影全 false），不验证也不因默认文字密码失败；默认文字仍出现在频道列表中，文字查看由阶段 3 的 `view_text` 处理。`Auth` 验证通过到 `admit` 之间会重新核对默认语音 ID/密码哈希与最新权限：Auth 已选中的默认语音配置变化时报 `频道配置已改变，请重新连接`，权限被移除时回退为无语音；Auth 未选中语音目标时不会在竞态窗口里自动补进语音。失败的重连不驱逐旧会话。`Challenge.channel_password_required` 继续描述 legacy 默认登录目标（默认语音优先，否则默认文字），因此旧客户端行为不变；有默认语音时它等于 v2 也需要的默认语音密码提示，仅有默认文字且受密码保护时 v2 客户端应忽略该标志（v2 不校验默认文字密码）。无语音会话仍占一个成员 slot 并计入 `max_members`，不占媒体路由。
- **v2 命令与错误**：新增 `leave_voice { request }`，仅 v2 可用；legacy 发送返回 `Result ok=false` `此连接使用旧版频道模型，请升级客户端后重新连接` 且连接保持。v2 `leave_voice` 幂等：无语音时直接返回 `ok=true`（不增加媒体 generation、不重复发事件）；有语音时停媒体、清 priority、回收旧单频道 `FileScope`、置空位置并清理变空的旧临时语音频道，随后刷新权限/快照；媒体 worker 存在时发既有 `voice_state: stopped`。v2 `join` 只接受语音频道：对文字频道在密码校验前返回 `文字频道不能加入，请查看该频道`，不改变当前语音位置；不存在返回 `频道不存在`；权限不足沿用 `没有进入频道的权限`；成功时停旧媒体、清 priority、重置旧 `FileScope`、更新位置、清理旧临时频道并通知。v2 无语音时 `voice` 与启用型 `controls` 返回 `当前未加入语音频道，请先加入语音频道`；`controls{send:false,receive:false}`、`voice_stop`、`leave_voice` 可用；`voice_stop` 只停媒体、不清语音位置。legacy `join`/`voice`/`controls`/`text`/`attachment`/`history` 行为保持不变（legacy 仍可加入文字频道、仍可在语音频道发旧式文字、legacy 在文字频道请求语音仍报 `文字频道不支持语音`）。
- **快照与 `Member.channel`**：`Member.channel` 改为可空；legacy 会话恒为 Some（JSON 字符串），v2 为当前语音频道或 `null`。legacy viewer 的快照只包含自己与拥有 `ViewChannel+Subscribe` 的 `Some(channel)` 会话，因此所有成员 `channel` 都是频道列表内的字符串，**绝不会收到 `null` 或未知 kind**；v2 无语音会话对 legacy viewer 不可见，v2 语音占用者与 legacy 成员按旧可见性显示。v2 viewer 的快照只包含自己（可为 `null`；无语音时 `permissions` 全 false）与位于 Voice 频道且 viewer 有 `ViewChannel+Subscribe` 的其他会话；legacy 在文字频道的成员与其他 v2 无语音会话不出现。`Snapshot.channels` 仍按 `ViewChannel` 返回两类频道与阶段 1 默认标志。`Member.permissions` 仍只是当前语音频道的显示投影，不能作为目标权限依据（阶段 3 客户端应以 `Snapshot.access` 判断文字目标）。v2 无语音的 `priority` 恒为 false；v2 接管只在继承同一语音位置且仍有 `UsePriority` 时保留旧 priority。
- **接管、踢出、删除、权限与临时频道**：`TakeoverState.channel` 为可空位置。legacy 接管保持原规则（继承旧当前频道，否则回退 legacy 默认目标）；v2 接管只继承仍存在、类型为 Voice 且新权限允许 `ViewChannel+JoinVoice` 的旧位置（不会把 legacy 的文字频道当作语音），否则回退已验证的默认语音或保持无语音；跨模式接管中 v2 语音可被 legacy 继承，旧 v2 无语音被 legacy 接管时回退 legacy 默认目标（旧默认文字库可回文字频道）。旧会话清理只对旧的 `Some(channel)` 且新位置不同时触发，绝不对 `None` 调清理。`Kick` 对两种模式都结束会话、停媒体并由断开清理移除；`RemoveMember` 对 legacy 完全保持旧行为；对 v2 只接受当前处于语音频道的目标（无语音目标报 `成员未加入语音频道`，源不匹配/已在目标沿用旧错误），目标为默认语音（存在且目标有 `ViewChannel+JoinVoice`，密码须正确）或无语音；无语音回退不要求/不验证密码，且不会把 v2 成员送到文字频道；提示分别为 `你已被踢出频道，已返回默认频道` 与 `你已被踢出频道，当前未加入语音频道`。`DeleteChannel` 按会话模式分别计算目标：legacy 仍回退 legacy 默认目标；v2 回退默认语音（存在且目标有权限）否则无语音；v2 无语音观察者只收频道删除通知、不受影响；提示分别为 `所在频道已删除，已返回默认频道` 与 `所在频道已删除，当前未加入语音频道`。`refresh_access` 对 legacy 保持旧规则；v2 有语音时失去 `ViewChannel`/`JoinVoice` 或位置失效沿用 `频道访问权限已撤销，已断开服务器` 并停媒体，失去 `Speak` 只停媒体但保留语音位置；v2 无语音不会因任何频道权限撤销而断开，只把所有 permissions 归零并清 priority。`Priority` 仍仅对当前处于目标语音频道的成员生效，v2 无语音目标返回 `成员已离开目标频道`，`Priority` 事件只发给该频道有媒体运行中的会话。临时频道占用只匹配 `channel.as_deref() == Some(id)`：legacy 当前频道与 v2 语音位置都算占用，v2 无语音不算；`leave_voice`/`join`/`remove`/`delete`/断线与接管清理只在旧的 `Some` 上调用临时清理，绝不把 `None` 传入清理接口。
- **legacy 兼容与 `YCALL_LEGACY_CLIENTS`**：`allow`/`deny`，默认 `allow`（示例见 `.env.example`）；解析忽略首尾空白与 ASCII 大小写；空白、非法词或非 UTF-8 使启动失败并提示变量名与合法值。该开关是纯运行时策略，不写数据库，修改需重启。`deny` 时旧 Auth（未带 `channel_model` 或显式为 `0`）在进入昂贵验证前得到 `End` `客户端版本过旧，请升级后连接` 并断开、不发送 Welcome；`channel_model=2` 的登录不受影响；`channel_model` 为其他值仍报 `不支持的频道模型版本`。旧客户端 `client-chat-c4` 的旧 Auth JSON（无 `channel_model`）、旧命令形状与旧快照严格校验由原始 WS 帧级测试覆盖：本题仍保持其握手、legacy 当前频道 `Join`（含文字/语音）、`Text`/`History` 旧形状、成员全字符串与 legacy 默认目标不变。
- **阶段边界与过渡语义（需与后续阶段区分）**：v2 的旧 channel-scope `text`/`attachment`/channel `history` 在阶段 2 一律返回 `Result ok=false` `新版频道模型尚未启用文字频道操作`（不会静默写到语音频道）；`scope=server` 的 `text`/`history` 保持可用且行为不变。阶段 2 **未实现** `view_text`/`unview_text`、显式目标频道、`text_presence`、解锁集合、旧 Voice 只读归档。HTTP 文件鉴权未按阶段 4 改造：`checked_file_session` 仍按会话当前频道校验；v2 无语音因无当前频道被拒绝，v2 有语音时仍沿用旧当前频道路径（`FileScope` 也在 v2 `join`/`leave_voice` 时沿用旧重置语义）。因此阶段 2 的 v2 会话不应被视为具备完整文字/文件能力；这些限制在阶段 3/4 替换。
- **迁移与回滚**：本阶段不改 schema、不迁移或新增配置行/种子/权限；数据库仍为阶段 1 的 v19。模式、语音位置、priority 与媒体运行均为会话内存状态，进程重启即清空。回滚到阶段 1（v19）二进制无需数据库操作；回滚到 v18 或更早二进制仍须恢复阶段 1 升级前的整套备份（数据库、`.files`、`.tls`），因为旧二进制拒绝打开 `user_version=19`；不要手工修改版本号。
- **验证与覆盖**：`cargo fmt --all -- --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings` 通过；`cargo test --offline` **262 passed, 0 failed, 1 ignored**（忽略项为既有 20 客户端媒体负载测量）。新增专项：`crates/server/tests/channel_protocol.rs` 17 个原始 WS 帧级测试（legacy 握手/旧命令/无 null 快照、能力与模型协商、`YCALL_LEGACY_CLIENTS` deny、v2 登录密码/无默认语音/权限回退、`join`/`leave_voice`/`controls`、接管与跨模式、接管继承 priority、权限撤销、`RemoveMember`、删除频道、`Kick`、临时频道与 `Priority`、临时频道在权限撤销/踢出断开时清理、server-scope 文字/历史、HTTP 无语音拒绝、未知字段拒绝）；`crates/server/src/server/native_tests.rs` 3 个 v2 语音测试（真实 UDP 转发、`leave_voice`/`voice_stop` 路由与事件、挂起握手取消与重启、无语音命令拒绝）；`crates/server/src/server.rs` 5 个 v2 准入竞态/回退/接管清理单测；`crates/server/src/config.rs` 1 个环境变量解析单测；`crates/server/tests/independence.rs` 1 个真实进程 env 切换测试。既有 235 个测试全部保持通过。原始命令输出保存在阶段 2 实施报告附录。
- **未验证/边界**：未运行真实 `client-chat-c4` 二进制或旧 Web 对真实服务端的互操作（legacy 回归为原始 WS 帧级模拟 + 既有服务端测试）；未用真实生产数据库/真实部署做升级或回滚演练（本阶段无 schema 迁移）；未做真实音频硬件、跨机网络、NAT/负载下的语音验收；既有 20 客户端媒体负载测量仍为 ignored。阶段 1 的默认频道保护、配额/限流/存储默认值未改，但本轮未重新实测 `quota-s5` 生产基线以外的部署环境。

### 文字频道查看与显式目标（阶段 3，2027-01-02）

阶段 3 只做文字频道查看与显式目标命令：不改 schema（仍 v19，无迁移）、不改 `protocol::VERSION`（仍 1）、不改 HTTP 文件鉴权、媒体协议/TLS、`quota-s5` 的配额/限流设置与任何既有默认值；D1–D12 不变，D5 不做 `text_presence`。阶段 3 本身**不做**旧 Voice 只读历史归档（D2）与 HTTP 目标频道文件/附件鉴权；这两项已由阶段 4 完成（见上），本节的“阶段 3 边界”保留为历史说明。

- **`view_text` / `unview_text`（仅 v2）**：`view_text { request, channel, password? }` 表示“查看”文字频道，不改变语音位置、不分配 slot、不进入快照成员/语音成员广播。要求目标存在且当前会话有 `ViewChannel+Subscribe+ReadMessages`；目标不存在或无 `ViewChannel` 统一返回 `频道不存在或没有访问权限`；目标为 Voice 返回 `只能查看文字频道，不能查看语音频道`；缺少 `Subscribe`/`ReadMessages` 返回 `没有查看此频道消息的权限`。目标受密码保护且当前会话未解锁时，验证 `password`（缺省空串）通过现有 Argon2/auth 许可路径（并发许可 2）；缺失/错误为 `频道密码不正确`，并发忙为 `身份验证繁忙，请稍后重试`；验证期间密码哈希/权限/类型改变返回 `频道配置已改变，请重新查看` 且不改变旧查看。解锁后再次 `view_text` 同一频道可免密；切换到其他文字频道保留旧频道解锁；`unview_text { request }` 清除当前查看、保留解锁、幂等（重复调用返回成功）；legacy 发 `view_text`/`unview_text` 均返回 `Result ok=false` `此连接使用旧版频道模型，请升级客户端后重新连接` 且连接保持。解锁集合仅存会话内存，按当前有效频道裁剪且不超过频道总数上限 32；频道删除/密码变更时移除对应项，不写库、不跨连接/接管继承。
- **显式目标 `text` / `history` / `attachment`**：三者新增可选 `channel: Option<String>`（旧客户端省略时不序列化新字段）。v2 channel-scope 必须带目标（缺失为 `请指定目标频道`），目标必须存在且有 `ViewChannel`（否则统一 `频道不存在或没有访问权限`），且必须是 Text 频道：`text` 对 Voice 返回 `语音频道不支持发送文字`，`attachment` 对 Voice 返回 `语音频道不支持发送附件`，`history` 对 Voice 在阶段 3 返回 `语音频道不支持读取文字历史`（阶段 4 起改为 D2 只读归档，见上）。server-scope `text`/`history` 保持原行为/原权限；v2 若在 server scope 携带 `channel` 分别返回 `服务器消息不能指定频道` / `服务器历史不能指定频道`。`text`/`attachment` 是“发送 + 实时收发”：v2 必须正在查看目标（否则 `当前未查看该频道，请先查看该频道`），并实时校验目标的 `ViewChannel+Subscribe+ReadMessages`、`Text`（及 `attachment` 的 `AttachFiles`）与受保护频道的解锁；`text` 缺 `Text` 为 `没有发送频道消息的权限`；`attachment` 缺 `Text`/`AttachFiles` 为 `没有发送消息的权限，请管理员授权`/`没有发送附件的权限，请管理员授权`；缺读取/查看能力为 `没有查看此频道消息的权限`；受保护但未解锁为 `此频道需要密码，请先查看该频道并输入密码`。`history`（channel scope）与 `text`/`attachment` 一致：必须当前正在查看目标（`text_view == target`），并实时校验 `ViewChannel+Subscribe+ReadMessages` 与受保护频道解锁；缺 `ReadMessages` 为 `没有读取此频道消息的权限`，缺 `Subscribe` 为 `没有查看此频道消息的权限`，未查看（含 `unview_text` 后、切换到其他频道后）为 `当前未查看该频道，请先查看该频道`；查询完成后的最终复核同样要求仍在查看且权限/解锁有效，避免并发 `unview`/切换/改密泄漏旧页（此项按用户后续要求比方案 §2.2 矩阵更严格）；游标继续绑定 `scope+target`，跨目标重放返回 `历史游标无效`；响应 `channel` 为目标，`scope=server` 仍为 `null`。`attachment` 发布仍要求附件 `owner==self` 且归属目标频道、`ready=1`、`published=0`、`legacy=0`，否则沿用 `附件不存在、尚未上传完成、不属于你或已发布`；发布成功后事件 `channel` 为目标并写入目标历史。管理员仍受目标类型、密码解锁与 `text_view` 规则约束。
- **实时受众（不按语音位置）**：频道范围 `Event::Text`、`Event::Attachment` 与 `Event::FileDeleted` 的 v2 接收者 = 未取消、`mode=v2`、`text_view==target`、目标为 Text、实时拥有 `ViewChannel+Subscribe+ReadMessages` 且受保护频道已解锁的会话（`FileDeleted` 另需 `ListFiles`）；不发给只查看其他频道的 v2 会话、只看语音的 v2 会话或未查看任何频道的 v2 会话，即使它们与发送者处于同一语音频道。legacy 接收者保持旧规则：当前 `member.channel==target` 且有 `ReadMessages`（`FileDeleted` 为 `ListFiles`），并与 v2 查看者取并集，因此 legacy 在其当前文字频道仍能收到 v2 写入，v2 查看者也能收到 legacy 在该文字频道的旧式消息；legacy 在语音频道写的旧式文字仍只按旧规则送达 legacy 当前频道，v2 不会收到（因为不能查看 Voice）。`Event::ServerText` 保持广播给所有未取消会话（legacy+v2，无论查看/语音状态），`text`/`history` 的 server scope 权限与语义不变。发送者总是先收到自己的 `Result`；发送者自身若满足查看条件也收到事件。阶段 3 没有 `text_presence`，查看状态不进入 `Snapshot`；快照成员过滤与阶段 2 相同（legacy 全字符串、v2 仅语音占用者+自己）。阶段 4 起 `FileDeleted` 触发改为目标频道文件删除路径，受众规则不变（见上）。
- **文字频道密码与解锁（D8）**：`ChannelPassword` 的 `Set` 与 `ConfigureChannel.password = Set { value }` 在文字频道上都会：撤销所有 v2 会话对该频道的解锁、清除所有正在查看该频道的 v2 会话的 `text_view`，并各发送 `Event::TextViewCleared { channel, reason: "频道密码已更改，请重新查看" }`；随后这些会话需用新密码重新 `view_text`（旧密码失效）；仅解锁但未查看的会话不收到 cleared 事件，但其解锁同样被移除。若被清空的文字频道是临时频道且没有 legacy 当前占用者，立即按旧规则清理该临时频道（legacy 当前占用或频道文件/legacy=1 附件仍阻止清理）。`Clear`（`ChannelPassword.password=None` 或 `ConfigureChannel` 的 `Clear`）移除该频道的解锁但保留当前查看，无需重新验证。legacy 当前在该文字频道的成员保持旧规则：不被清退、不接收 `text_view_cleared`，仍可在当前频道收发旧式文字。语音频道的密码修改不踢出当前语音成员、不清其文字查看；默认语音密码规则仍按阶段 2 的 Auth 处理。`ConfigureChannel`/`ChannelPassword` 的数据库提交仍先于运行时清理解锁/查看，且都在 hub 锁内完成；`refresh_access` 也会兜底清除“受保护但未解锁”的陈旧查看。
- **权限撤销与临时频道清理**：`refresh_access` 对 v2 会话检查当前 `text_view`：失去目标的 `ViewChannel`/`Subscribe`/`ReadMessages`（或目标已不存在/不再是 Text）时立即清除查看并 `Event::TextViewCleared`（原因 `没有查看此频道消息的权限` 或 `频道已删除`），不清除该频道的密码解锁（密码变更/删除才清除）；无语音 v2 会话不会因此断开，仍可保持连接；失去 `Text`/`AttachFiles` 不清除查看，但后续相应发送被拒；失去当前语音的 `ViewChannel`/`JoinVoice`/`Speak` 仍按阶段 2 语音规则断开/停媒体。临时频道占用重新定义为 legacy/v2 当前语音位置（`member.channel`）∪ v2 `text_view`：`text_view` 切换、`unview_text`、断开、S2 接管、权限撤销、文字频道密码 Set 清空最后查看者、legacy 迁出导致最后占用者消失时，按既有 `store.cleanup_channels` 规则清理变空的临时 Text 频道（频道文件或 legacy=1 附件仍阻止自动清理）；legacy 当前在该临时文字频道时继续算占用，直到其迁出/断开。清理同时从所有在线会话的 `AccessState.channels` 与解锁集合中移除已删频道 ID，并通知快照，避免过期权限/解锁投影残留。`DeleteChannel` 删除 Text 时在 DB 成功后清除所有 v2 会话对该频道的查看与解锁（`reason: "频道已删除"`），不改语音位置；删除 Voice 时按阶段 2 迁移/清除语音位置，但保留 v2 的 `text_view` 与解锁；失败删除（如默认频道/频道文件阻止）不改变任何查看状态。`Kick`/`RemoveMember` 的语音位置处理不触碰 `text_view`。S2 接管的新会话不继承 `text_view`/解锁；旧会话清理释放其旧文字查看（临时频道变空则删除）。
- **重连 `Notice` 可见性**：`reconnect=true` 接管成功后对其他在线会话发送的 `<昵称> 重新连接` 现在只发给“按 `Snapshot.members` 可见性能够看到该重连成员”的会话：legacy viewer 只要对该成员 `member.channel` 有 `ViewChannel+Subscribe` 且通道为字符串即可见（legacy 在文字频道成员对 legacy viewer 仍按旧规则可见）；v2 viewer 只对位于 Voice 频道且拥有 `ViewChannel+Subscribe` 的成员可见；v2 无语音成员不出现在任何人的成员列表，因此无人收到其重连 Notice；v2 viewer 不会收到 legacy 当前在文字频道的重连 Notice（即使自己正查看该文字频道）。隐藏/无 `Subscribe` 的会话不再收到其无权看到的成员重连通知；legacy 可见成员的旧通知行为保持不变。
- **限流与体积边界**：消息仍使用 `quota-s5` 的每 UID 共享消息令牌桶（`text` channel/server、`attachment` 发布、legacy/v2 共用，不按频道分桶）；非法目标/类型/权限/未解锁/未查看在扣桶前拒绝，空/超长文本与超长 caption 校验在扣桶前拒绝（附件发布失败可能已扣桶，沿用旧契约）。历史仍使用同一每 UID 历史桶与固定并发 4，`limit` 1–100、单页约 48 KiB 预算不变；跨目标切换不重置桶。`view_text` 新增固定代码级 per-UID 令牌桶（`VIEW_TEXT_BURST=10`、`VIEW_TEXT_PER_SECOND=2`，只用于查看切换/密码尝试，超限 `切换文字频道过于频繁，请稍后再试`；密码错误也消耗该桶），不复用/不消耗消息桶与历史桶；它不是 `HardeningSettings` 字段，未改 `quota-s5` 的任何配额、限流、默认值或配置项。每连接命令预算、`app.auth` 并发、连接/IP 限制等既有加固保持不变。
- **legacy 兼容边界**：legacy 会话的旧 Auth/Challenge/Join/Text/History/Attachment/snapshot 形状与旧行为不变；legacy 在 `text`/`history`/`attachment` 带 `channel` 字段或发送 `view_text`/`unview_text` 时得到 `Result ok=false` `此连接使用旧版频道模型，请升级客户端后重新连接` 且不断开；未知字段/未知命令仍以 `End` `无效的客户端请求` 断开；legacy 不会收到 `text_view_cleared`，也不会收到 v2 查看者的新事件。旧客户端从默认频道/旧默认文字目标登录、密码入频道、在语音频道发旧式文字等保持原样。
- **迁移与回滚**：本阶段不改 schema、不迁移或新增配置行/种子/权限；数据库仍为阶段 1 的 v19。`text_view`、解锁集合、查看限流桶均为会话/进程内存状态，进程重启/重连即清空。回滚到阶段 2 或阶段 1（同一 v19）二进制无需数据库操作；回滚到 v18 或更早仍须停服并恢复阶段 1 升级前的整套备份（数据库、`.files`、`.tls`），不能只改版本号或只回退数据库。
- **阶段 3 验证与覆盖**：`cargo fmt --all -- --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings` 通过；`cargo test --offline` **282 passed, 0 failed, 1 ignored**（忽略项为既有 20 客户端媒体负载测量）。新增/扩展阶段 3 专项（`crates/server/tests/channel_protocol.rs` 共 36 个测试，其中 19 个新增）：`view_text`/`unview_text` 类型/权限/无 View 统一文案/管理员密码；密码解锁、切换保留、错误密码不改查看、`ChannelPassword` 与 `ConfigureChannel` Set/Clear、`text_view_cleared`；默认文字受密码时 v2 登录/查看/历史解锁；显式目标缺失/类型/server-scope/未查看与 `history` 目标鉴权/必须当前查看（无 Subscribe、`unview_text` 后、切换后旧频道均拒绝）/查询后最终复核/游标绑定；目标能力矩阵（Text/AttachFiles/Read/View）；v2 受众（文本、附件、`FileDeleted`）与 legacy 并集、同语音不推送、`ServerText` 全广播；文字密码变更撤销所有 v2 查看/解锁但保留 legacy 当前文字成员；权限撤销（View/Subscribe/Read）清除查看并通知、Text/AttachFiles 失去保留查看；临时文字频道占用与切换/`unview_text`/断开/接管/权限撤销/密码 Set 清空最后查看者/legacy 迁出清理、已删频道权限投影清理；重连 Notice 可见性（voice/text/voice-less/隐藏视图）；`DeleteChannel`（Text 清查看保语音、Voice 保查看、失败删除不改状态）；接管不继承查看/解锁；显式目标消息/历史桶共享、查看切换固定桶、limiter 不改默认；legacy 新命令/字段业务错误。新增服务端单测 `v2_view_text_password_verification_uses_auth_permits_and_reports_busy`。既有 262 个阶段 2 测试（含 235 个阶段 1 基线）全部保持通过。原始输出见阶段 3 实施报告附录。
- **未验证 / 阶段边界**：真实 `client-chat-c4` 二进制、旧 Web 与真实服务端/生产库的互操作未实测（legacy 结论来自原始 WS 帧级测试与既有服务端测试）；未做真实音频硬件、跨机网络/NAT/负载验收；既有 20 客户端媒体负载测量仍 ignored。**阶段 3 当时的 HTTP 边界（阶段 4 已替换）**：阶段 3 的 `checked_file_session` 仍要求会话当前频道（legacy 当前频道或 v2 语音位置），v2 无语音会话被拒、有语音会话仍走旧当前频道路径，`text_view` 不授予 HTTP 文件/附件访问权限，`FileScope` 在 v2 `join`/`leave_voice` 沿用旧重置语义；v2 当时不能通过 HTTP 向文字频道上传附件草稿（阶段 3 的附件发布测试用 legacy 上传的同一身份草稿构造），HTTP CORS/错误码/目标票据也未改造。阶段 4 已实现 HTTP 目标频道鉴权、纯 v2 文字附件上传、D2 只读归档与目标级 FileScope/票据撤销（见上）。旧 Voice 只读历史归档（D2）在阶段 3 未实现：v2 `history` 当时只接受 Text 目标；阶段 4 已改为 Voice 只读归档（见上）。`text_presence` 按 D5 不实现；`TextViewCleared` 是阶段 3 新增的唯一查看状态事件。

### 频道文件与目标 HTTP 鉴权（阶段 4，2027-01-02）

阶段 4 只做 HTTP 文件/附件目标频道鉴权、旧 Voice 只读归档（D2）与 `FileDeleted` 目标路径：不改 schema（仍 v19，无迁移）、不改 `protocol::VERSION`（仍 1）、不改 HTTP 媒体协议/TLS、不改 `quota-s5` 的配额/限流设置/默认值；D1–D12 不变，D5 仍不做 `text_presence`。

- **v2 HTTP 目标鉴权**：`/api/ycall/files/{channel}`（列表、上传、改名、删除、目录、预览、票据、下载）与 `/api/ycall/attachments/{channel}`（上传、限额、预览、缩略图、票据、下载）中的 `{channel}` 就是目标频道；v2 不再要求它等于语音位置。目标必须存在且有 `ViewChannel`；目标不存在/无 `ViewChannel`/缺方向能力统一 403 `没有此频道的文件操作权限，或连接已改变`；受保护目标未解锁且非当前语音成员返回 403 `此频道需要密码，请先查看该频道并输入密码`；v2 附件上传到 Voice 返回 409 `语音频道不支持上传附件`。管理员同样受目标存在性、类型、密码/解锁约束。HTTP 错误仍为 `{"message":...}`，未新增协议字段或 `Result.code`。
- **消息附件**：v2 上传只允许 Text，且要求当前正在查看目标（与 `text`/发布一致）并实时具备 `ViewChannel+Subscribe+ReadMessages+Text+AttachFiles` 与解锁；未查看 403。发布继续走阶段 3 WS `attachment`（同一查看上下文 + 消息桶）；草稿归属目标频道和上传者。下载/预览/缩略图/票据要求目标 `ViewChannel+ReadMessages` 与解锁（Voice 归档为解锁或当前语音成员），不要求 `text_view`、`Subscribe`、`Download`、`Upload`、`Text` 或 `AttachFiles`；只返回 `published=1 AND ready=1 AND channel=target`。Voice 目标不能上传（409）或发布（`语音频道不支持发送附件`）；legacy 仍可向 Voice 上传/发布。
- **频道文件**：Text 与 Voice 均支持（D7），v2 按目标频道与方向鉴权：`ListFiles`/`Upload`/`Download`/`RenameFiles`/`DeleteFiles`，受保护目标需解锁或当前语音成员；不要求 `text_view`、`ReadMessages` 或 `Subscribe`，也不要求等于语音位置。Voice 频道文件按 D7 仍可由 v2 写入；旧频道文件继续可访问。频道文件与消息附件能力互不授予。
- **Voice 只读归档（D2）**：v2 `history` 目标 Voice 时要求 `ViewChannel+ReadMessages` 与解锁或当前语音成员，不要求 `Subscribe` 或 `text_view`；响应 `channel` 为目标，游标仍绑定 `scope+target`。旧 Voice 已发布附件可经预览/缩略图/票据/下载读取（同一 `ReadMessages` + 解锁/成员规则）。v2 不能向 Voice 写文字/附件；legacy 过渡期仍可写，因此 v2 下次 `history` 可看到 legacy 新消息。Voice 归档不产生 v2 实时事件；`FileDeleted` 不向 v2 Voice 推送。
- **语音解锁与密码**：v2 Auth 默认语音、`join`、以及 `RemoveMember` 迁入受保护默认语音时，只有实际验证密码成功才写入该频道解锁；`leave_voice`/切换语音保留旧解锁；Text 的 `view_text` 解锁不变。密码 `Set` 清除所有 v2 会话该频道解锁；Text `Set` 另清 `text_view` 并发送 `text_view_cleared`（`频道密码已更改，请重新查看`），Voice 当前成员不被清退；`Clear` 移除解锁但保留 Text 查看/语音位置；两者均撤销该目标在途传输/票据（见下）。`DeleteChannel` 删除 Voice 时，v2 占用者只有在该受保护默认语音已解锁时才自动迁入，否则保持无语音，避免未经密码验证获得当前成员归档/文件豁免。
- **目标级取消与票据**：v2 每个目标频道有独立的内存 `FileScope`（方向令牌 `upload`/`message`/`message_read`/`download`/`list` + 父令牌）；legacy 仍用单当前频道 `FileScope`。`unview_text` 撤销该 Text 目标全部；`view_text` 切换只撤销旧目标的附件上传（附件上传要求当前查看），保留旧目标频道文件/下载票据；`leave_voice`/切换语音/`RemoveMember` 撤销旧 Voice 目标、保留 Text；密码 `Set`/`Clear` 撤销该目标全部 v2 会话；权限丢失按方向撤销（丢 `ViewChannel` 整目标；丢 `Text`/`AttachFiles`/`Subscribe` 撤销附件上传；丢 `ReadMessages` 撤销附件读取/票据；丢 `Upload` 撤销频道文件上传；丢 `Download` 撤销频道文件下载/票据；丢 `ListFiles` 撤销列表）；`DeleteChannel` 与临时频道清理对所有 v2 会话撤销被删目标；断线/接管取消旧会话全部目标，新会话不继承解锁/票据。下载票据仍一次性、30 秒 TTL、每用户 8/全局 40，下载时按目标重新鉴权；旧票据的令牌已取消，即使之后重新解锁/授权也不会复活。
- **`FileDeleted`**：受众沿用阶段 3：legacy 当前频道 + `ListFiles`；v2 仅当前查看该 Text 且实时满足 `ViewChannel+Subscribe+ReadMessages+ListFiles` 与解锁。触发来自目标频道文件删除路径。Voice 目标不向 v2 推送（包括 v2 删除者自己）；v2 删除者未查看该 Text 时也不收到，客户端需刷新列表；受保护频道按实时权限/解锁过滤。
- **legacy HTTP 不变**：`checked_file_session` 的 legacy 分支保留 `own.channel == 路径 channel` 与旧方向能力、旧错误/状态；没有 v2 解锁要求；legacy 仍可向 Voice 上传/发布附件；legacy `Join` 仍重置旧单频道 `FileScope` 并取消旧在途上传；旧文件/票据/下载行为不变。新增原始 HTTP/1.1 帧级回归覆盖当前频道 403、legacy Voice 附件上传、票据/下载、`Join` 取消在途上传。
- **限流/配额**：不改 `HardeningSettings`/`Quota` 字段或默认值，也不改 `quota-s5` 常量：全局 4 传输、每用户 2 传输、每频道 2000 文件/5000 附件、每用户 20 待发布、每用户 8/全局 40 票据、30 秒 TTL、消息/历史/查看桶与超时均保持。目标鉴权只改变归属/权限与取消范围，不改变全局配额/并发/限流。
- **迁移与回滚**：无 schema 变更，数据库仍为 v19；`target_files`、解锁、票据均为会话/进程内存状态。回滚到阶段 3/阶段 2/阶段 1 的 v19 二进制无需数据库操作；回滚到 v18 或更早仍须恢复阶段 1 升级前的完整备份（数据库、`.files`、`.tls`），不能只改版本号。未新增环境变量或默认值。
- **验证与覆盖**：`cargo fmt --all -- --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings` 通过；`cargo test --offline` **295 passed, 0 failed, 1 ignored**（既有 20 客户端媒体负载测量）。`channel_protocol` 由 36 增至 48 个测试（新增 12 个），`files` 由 26 增至 27 个（新增 1 个）；覆盖纯 v2 附件上传/发布/预览/缩略图/票据/下载、Voice 只读归档与 legacy 仍可写、Voice Auth/Join 解锁与离开保留、Text/Voice 频道文件目标鉴权与权限矩阵、`unview_text`/`view_text` 切换/`leave_voice`/权限撤销/密码 Set-Clear/`DeleteChannel` 的在途传输与票据撤销、受保护默认语音删除回退、`FileDeleted` Voice 目标受众、legacy 原始 HTTP 帧级回归。原始输出见阶段 4 实施报告附录。
- **未验证/阶段边界**：真实 `client-chat-c4`、旧 Web、真实生产库/部署与回滚演练未实测；真实浏览器上传/下载、跨机网络/NAT/负载与音频验收未做；既有 20 客户端媒体负载测量仍 ignored。HTTP 目标鉴权只作用于 v2，legacy 保持旧语义。旧 Voice 归档不新增实时订阅；v16 `legacy=1` 附件没有历史消息引用，可按已知 ID 直读但不会出现在 `history`，客户端发现性有限。临时频道占用仍只算语音位置与 `text_view`，目标文件操作不“钉住”临时频道；清理会取消该目标令牌并清理附件。受保护 Text 的文件解锁入口仍是 `view_text`（要求 `Subscribe+ReadMessages`），只有 `Upload`/`AttachFiles` 而无 `Subscribe`/`ReadMessages` 的角色无法解锁受保护 Text。未新增 `Result.code`/协议字段；未做真实并发/攻击压测，票据失效依赖目标方向令牌取消与下载时重鉴权（无数据库 epoch）。

## 本机运维、迁移与恢复

以下为部署者停服后运行的示例，不是本轮已执行的真实部署操作。所有命令使用与服务进程一致的原 YCALL_DATABASE；远程先使用主机 SSH，不开放匿名恢复接口。客户端“个人设置”显示当前身份公钥；公钥用于指定恢复目标，不需要导出私钥。

```sh
ycall-server recover-identity '<客户端身份公钥>'
ycall-server revoke-privilege-code
ycall-server recover-privilege-code
ycall-server init-admin '<客户端身份公钥>'
ycall-server set-password
ycall-server open-admission
ycall-server show-tls-fingerprint
ycall-server renew-tls-cert
ycall-server backup /不存在的新路径/ycall.sqlite3
```

- recover-identity 持久恢复/新增指定公钥的通信管理员身份、解除该身份封禁并恢复业务权限；UID 不变，作废未领取码，其他身份/管理员/频道/文件保留，重新启动并连接后生效。不是临时环境覆盖，也不修改 ID 账号。
- revoke-privilege-code 明确作废旧码并保留签发标记，重启不发码。recover-privilege-code 仅在尚无通信管理员时生成新码并永久作废旧码；已有管理员时拒绝，身份遗失应使用 recover-identity。
- init-admin 仅用于首次公钥管理员初始化，存在管理员时拒绝替换。服务器准入密码与通信管理员身份分开管理，设置密码交互输入两次，新设或修改限 5–12 位数字或英文字母，可混合；已有密码继续按原哈希验证，不强制重置。
- 备份前停止服务，目标数据库及同名 `.files`、`.tls` 目录必须不存在；保留通信数据库、已完成文件与 TLS 身份为一组。v17 起数据库备份自动包含消息历史 `messages`、附件元数据与 `attachment_thumbnails`，v18 起还自动包含 `hardening_settings` 与默认权限迁移审计行；对象目录继续包含 `ready=1` 的频道文件/消息附件；`ready=-1` 待删附件不复制对象，恢复后由启动恢复清行。恢复顺序：把备份数据库与同名 `.files`、`.tls` 放到同一目标前缀，确保私钥权限 0600（Unix），再启动；缺任一项将按不完整/损坏身份拒绝启动。ID 原账号库、原 master.key 另行配套备份。禁止删除数据“重置”或为通过升级更换身份/密钥。v17/v18 库不能由旧二进制打开，回滚只恢复升级前成套备份；v18 恢复后启动重新做配额物理校准。
- `show-tls-fingerprint` 读取现有 `<db>.tls/` 并只输出启动同款指纹行；`renew-tls-cert` 仅在现有 key/cert 对通过校验时同 key 续签，不更换钥匙、不改变 SPKI；任何 key/cert 缺失、损坏或失配都拒绝，不自动修复，需先从备份恢复（或显式放弃旧身份重新生成新 pin）。首次启动前没有身份可显示，不能靠该命令生成新身份。私钥/证书文件损坏或失配时服务 fail closed。

端口、证书、数据路径及进程资源上限由部署配置/Compose/主机管理。服务健康只使用回环 `YCALL_HEALTH_BIND` 的 `/api/ycall/health`（明文、最小 `{"status":"ok"}`）；启动日志只输出 TLS 已启用与 SPKI 指纹，不打 IP、端口或私钥；其余日志由主机/容器收集。详细媒体计数保留为进程内诊断接口和负载夹具，不重建管理 HTTP 路由。客户端业务设置继续受人数 20、防洪及文件传输的服务端硬上限约束（v18 起另见配额与防滥用：总配额、磁盘阈值、每用户传输并发、传输总时长、记录数与限流固定上限）。已接受的控制操作由工作任务持有至结束，断线/超时须先核对结果，不自动重复提交。

## 频道文件

连接后点击频道标题右侧文件夹。列表每页 100 项，可刷新/加载更多；legacy 会话仍仅当前所在频道可操作，v2 会话按 URL 目标频道鉴权（不要求目标等于语音位置或 `text_view`），Text 与 Voice 频道文件均支持（D7）。上传、下载、删除权限分别由通信管理员授予，管理员可删除。上传为原始文件流，同名拒绝、空文件允许；删除按钮和右键删除均需确认，不能通过上传权限删除他人文件。消息栏发送的图片或普通附件不进入频道文件表，本次删除接口不操作消息附件。文件对象用 UUID 存在 `YCALL_DATABASE` 完整路径追加 `.files/` 的目录，原名称只作元数据，拒绝路径和控制字符；文件目录随现有 `/app/data` 持久卷保存。每个目录仅一个服务进程持有，启动清理该数据库登记的未完成上传、已标记删除的频道文件与待删消息附件（`ready<=0`），并修复孤立缩略图和悬空附件消息引用。

外部客户端可以使用当前签名连接的 Bearer 会话令牌调用 `DELETE /api/ycall/files/{channel}/{id}`，成功返回 204；没有该频道的删除权限返回 403，文件不在该频道或不存在返回 404。删除后旧下载票据失效，正在传输的该对象停止；已传送到客户端的数据无法收回。`FileDeleted` 的 v2 受众沿用阶段 3 查看者规则（当前查看该 Text 且具备实时 `View+Subscribe+Read+ListFiles`/解锁；Voice 目标不向 v2 推送），legacy 仍为当前频道 + `ListFiles`；触发来自目标频道文件删除路径。Web 动态网关仅放行频道文件的 DELETE，不放行附件 DELETE。升级须同步重新构建 Server 与 Web，ID 无改动。

消息栏“+”选择图片/视频/文件，或粘贴单个文件。只发频道文字需 `Text`；发送带附件消息需 `Text` + `AttachFiles`（附件限额、上传、发布均如此），频道文件区上传仍只需 `Upload`；v2 附件上传到 Text 还需当前查看目标（与 `text`/发布一致）及实时 `View+Subscribe+Read+Text+AttachFiles`+解锁，v2 附件上传到 Voice 返回 409 `语音频道不支持上传附件`；legacy 附件上传仍按当前频道旧规则。附件查看/预览/缩略图/下载需目标 `ReadMessages`（v2 另需解锁；旧 Voice 归档为解锁或当前语音成员；不要求 `text_view`/`Subscribe`/`Download`），频道文件下载仍由 `Download` 控制。聊天附件默认单文件上限 **25 MiB**（可经 `ChatSettings` 配置），只按内容识别图片/视频/普通文件，超限或损坏图片提示“请上传到频道文件”；详见“聊天记录与附件保留（2026-12-29，schema v17）”。先上传到消息附件区再发布引用；同一附件只发布一次，重复发布返回失败且不广播；caption 与频道文字共用 4000 字节上限。发布成功后消息（含 caption 与附件元数据）持久化，可按游标拉取历史；附件按保留策略清理，未发布附件 24 小时后回收；不自动重发未确认消息。Office 和其他普通小文件允许上传，只提供下载，不做文档预览；视频不转码、不生成缩略图。

图片预览支持 JPEG/JPG、PNG、WebP、GIF。**聊天图片**的 `/preview` 与 `/thumbnail` 返回服务端生成的 512 px、去 EXIF 缩略图（不透明 JPEG / 含 alpha PNG，GIF/WebP 取首帧），原图通过下载票据获取且保留原始字节（**原图下载可能含 EXIF**）；v16 legacy 附件与频道文件仍走原图预览路径。服务端依据实际字节识别格式，不内联显示 SVG/HTML。原图预览（频道文件/旧附件）独立上限为 16 MiB、每边 8192、2400 万像素，超出可下载原文件；新图片缩略图不受 16 MiB 原图预览上限影响。频道文件与消息附件的原图预览/下载均计入全服下载总限速与四个传输名额；新图片缩略图从 SQLite 返回，不占对象下载流。新上传图片在完成前完整解码校验，损坏/超尺寸直接拒绝；旧原图预览路径只检查格式和头部尺寸，不保证损坏图片能完整解码。读取 API 使用已认证会话令牌，生产 Web CSP 增加 blob: 图片来源；本轮未改 Web，历史记录/缩略图界面需后续接入。代码依据锁定版本 [image 0.25.8 ImageReader](https://docs.rs/image/0.25.8/image/struct.ImageReader.html)，启用 JPEG/PNG/GIF/WebP codec；媒体版本和参数不变。

服务器设置页调整频道文件单文件上限（默认 **50,000,000 字节**）、全服务文件上传/下载带宽（各为 **B/s，0 不限速**），保存立即生效且重启保留。大小上限用于新上传；调速用于后续分块，旧分块等待最长约 1 秒。两方向分别共用限速器，所有连接合计，允许初始最多一个分块的突发；不计算 HTTP/TLS 等协议开销。消息附件的上传、下载与预览同样共用这两个方向的限速器；附件大小上限由 `ChatSettings.attachment_max_bytes` 控制（默认 25 MiB），不随频道文件单文件上限变化。v18 起：全局最多 **4** 个传输/文件操作名额，每用户同时上传+下载/预览最多 **2**（可配，0=不限，最大 4，跨上传/下载合计），单次传输总时长默认 **30 分钟**（可配，0=不限），空闲 **30 秒**无进展结束传输；超时/断开后清理 `.part` 与未完成记录，上传与下载都适用。分块最多 16 KiB，有限队列和背压；限速等待不算上传接收空闲超时，但计入总时长。0 不限速不代表保证链路优先级，请按实际带宽预留语音余量。

文件 HTTP 复用签名认证后的在线 WS 会话，令牌仅驻留内存；legacy 切频道、撤权、断线及停服结束相应传输；v2 按目标/方向撤销：`unview_text` 撤销该目标全部，`view_text` 切换仅撤销附件上传、保留旧目标频道文件/下载票据，`leave_voice`/切换语音撤销旧 Voice 目标、保留 Text，密码 Set/Clear、权限变更、删除频道/临时清理按目标或方向撤销，断线/接管取消全部，已经收到的字节不能收回。下载使用 30 秒一次性链接并再次检查原会话与目标权限，浏览器直接保存而非整文件缓存为 Blob；点击后提示开始，实际完成/中断以浏览器下载管理器为准。刷新获取最新上限；权限和大小始终由服务端实际执行处裁决。取消上传可能与最终提交同时发生，界面提示刷新确认，不伪称一定未保存。

文件模块与媒体模块分开，只共用身份/权限/频道与取消边界；未更改 Opus、DTX 或 UDP 参数。Windows 本机回归覆盖多连接总限速、权限/大小/同名、取消/撤权/切频道/停服、恢复备份和下载哈希；真实浏览器上传/权限提示/跨来源下载哈希、桌面与 390px 布局已验证（历史/缩略图 UI 不在本轮）。详细数量与待验收项见 计划顶部。Linux/Docker、跨网 HTTPS、大文件/真实磁盘写满、文件满载时真人声音及端到端延迟尚未实机验收；SQLite 页数上限触发的 FULL、磁盘满错误映射与上传半成品清理已做故障注入/单元测试，不替代真实磁盘写满实机验收。

2026-10-18 失败路径补测：10 项文件集成回归通过。真实 HTTP 验证四路未完成上传的容量拒绝、控制请求可用、中断后的同名重传，以及活动撤权下载明确报不完整、恢复后哈希一致；提交失败注入和下载对象缺失/损坏均释放名额并保留其他文件。Clippy/格式通过；本轮只补测试和文档，提交故障注入不替代真实文件系统容量不足测试。

## Compose

构建上下文仅为服务端目录，无 Node.js/Web 构建步骤。进入 `Ycall_Server/`，复制 `.env.example` 为 `.env.ycall`，设置实际 HTTPS/WSS 来源、媒体公网 IP 及自己选择的非常用端口。**仓库公开默认（控制/文件 TCP 21847、语音 UDP 27613、回环 health TCP 29158）仅供本机与示例，实际部署必须在 `.env.ycall` 中覆盖，不能直接使用：**

```sh
docker compose --env-file .env.ycall -f compose.yaml build
docker compose --env-file .env.ycall -f compose.yaml up -d
```

通信服务没有网页后台管理监听。移除旧 compose.admin.yaml 覆盖、旧管理端口映射及 /admin/、/api/admin/ 反向代理，不将这些旧规则转发到 ID。`YCALL_BIND` 是 TLS 1.3 入口，Compose 只发布控制/文件 TCP 与媒体 UDP；`YCALL_HEALTH_BIND` 仅容器回环（示例 29158）、不发布到容器外；`YCALL_CONTAINER_TLS_PORT` / `YCALL_CONTAINER_HEALTH_PORT` 可在 `.env.ycall` 改容器端口，`YCALL_HTTP_PORT` 改宿主发布端口。旧部署实例由部署者备份数据库+`.files`+`.tls` 后更新，本轮未操作真实服务。

沿用现有部署时显式使用原 Compose 项目名和原 `site-data` 卷。新数据库为 `/app/data/ycall.sqlite3`，旧 TS 数据库与 `master.key` 不被打开。当前环境没有可用 Docker，Linux 构建/UDP/NAT/卷恢复/SIGTERM 仍待目标环境实机验证。

### 分别部署 ID 和 Web 网关

ID 使用 `../Ycall_id/compose.yaml`，可选管理监听使用该目录的 `compose.admin.yaml`；Web 使用 `../web/compose.yaml`。本目录仅维护通信 `compose.yaml`，不再保留跨目录的 ID/Web 兼容覆盖文件。Server 没有 ID 健康前置依赖。Web 的 Node 入口使用固定 ID 上游，并按用户书签代理通信控制和文件请求；UDP 媒体仍需直接可达。完整配置见 三端部署。

现有部署须保留原通信卷、ID 数据目录及主密钥；旧组合部署转为分别部署时，部署者应先备份并显式核对项目名和数据挂载，不要运行 `down -v` 或创建替代主密钥。ID CLI 在 ID 目录使用 `docker compose ... run --rm id create-user 用户名` 等独立账号命令。本次只修改源码与说明，没有操作真实容器和数据。

旧版本 Compose 验收记录不代表当前容器实测结果。ID 独立管理监听与加密身份同步现已实现；本轮 Windows 隔离发布验证及尚未完成的 Linux/Docker 验收见 三端审查。

## 语音路径、统计与库能力边界

锁定 webrtc/rtc/interceptor 0.21.1，保留 Rust/Axum/Tokio 与 SQLite。浏览器编码一次，服务端转发 Opus RTP，不混音、解码或重编码；保留流内序号/时钟差值、DTX 间隔及有效 padding。个人静音先关闭本机 UID 增益，再请求仅停止本人的目标订阅；切频道/断线/撤权结束对应媒体任务、会话映射与队列。媒体热路径不读取数据库或磁盘，不执行密码计算。

当前原型最多 20 位在线成员/固定接收槽位，尚未通过 20 位真实用户、4 人同时发声的容量验收；本机合成负载的验证记录见文末。媒体入口/频道广播各 16 包、未确认槽位最多 8 包，广播中过期 160 ms 的帧丢弃。已接入 RTCP、双向 TWCC、下行原生 GCC 与 pacing；实际跨网听感/FEC 效果仍待验收，不锁定生产媒体组件。自然模式请求浏览器降噪并关闭 AGC；原声另请求关闭降噪；AEC 独立选择，不叠加背景门控。实际处理以浏览器轨道报告及设备验收为准。

**单 UDP 已实现并通过本机回归**：服务端一次绑定 UDP，由每个语音会话的随机 ICE 用户名/密码和经过库 MESSAGE-INTEGRITY 校验的 USE-CANDIDATE 建立远端地址映射。未认证数据不能建路由，不能抢占其他活动会话的地址；重连/关闭撤销旧凭据与地址映射。收到的 DTLS/SRTP 仍由 rtc 完整验证，不依赖可伪造的 RTP SSRC 分流。每会话接收队列 16 包、共享语音发送队列 64 包、独立控制发送队列 16 包（语音队满计数丢弃，控制保持有界背压），非阻塞有界接收；关闭端点不会继续交付排队数据。大于 2048 字节的入站 UDP 丢弃，媒体栈保留默认路径 MTU，不支持 jumbo 媒体包。

服务器使用库现成的 ICE-lite、单个明确公布的 host 地址；客户端保持完整 ICE。关闭服务端 mDNS，未创建逐会话 UDP socket。公网部署必须保证公布 IP/同一 UDP 端口双向可达，Compose 映射内外端口一致；不能承诺 CGNAT、任意动态 NAT、多个公布地址或两个 ICE-lite 客户端自动互通。NAT/跨网与 Linux/Docker 仍待实机验证。完整 ICE 重启未新增，当前恢复方式为结束旧语音后重建新会话和凭据。[ICE 依据](https://www.rfc-editor.org/rfc/rfc8445)。

0.21.1 保留绑定前 UDP hook 与本地 Opus usedtx 接收偏好两项扩展，新增 pacing 语音队列驻留期限；旧引用环补丁由上游弱引用修复替代。旧版 vendor 已删除，来源、许可和精确补丁见 [媒体补丁说明](vendor/MEDIA-PATCHES.md)。

**DTX 已实际生效**：服务器应答通过媒体引擎生成 `usedtx=1`，浏览器持续信号约 50 包/s；六秒稳定静默窗口约 5 包/s、10 B/s RTP 负载，连接和应用心跳仍保持。未改写 SDP 文本、停止连接或增加幅度门限；讲话恢复、个人静音/恢复与麦克风静音回归通过。这是 Chrome 155/本机合成信号结果，仍须真人轻声/首尾音和其他浏览器验证，不能承诺所有环境同样数值。`usedtx` 是接收方偏好，与 offer 值独立，依据 [RFC 7587 §7.1](https://www.rfc-editor.org/rfc/rfc7587)。

连接信息弹窗展示当前客户端的语音/控制上下行最近 1 s、1 min 速率及本次连接累计字节/包或消息数、当前语音 RTT/抖动/丢包估计和 getStats 实际 codec。每秒低开销采样，窗口边界插值估算；不足窗口按实际时长，重连/计数重置重建基线。缺失数据为“暂无数据”。停止语音时累计数保留最后一次成功采样，关闭前不足一秒的尾部可能未计入；这是采样统计，不是结算计费。语音仅 RTP 负载；控制仅 JSON WS 应用消息，不包含 TLS/TCP/WS 头或底层保活，不能冒充网卡总流量，RTT 不代表声音延迟。依据 [W3C getStats](https://www.w3.org/TR/webrtc-stats/)。

服务端广播排队耗时、UDP 分流/队列丢弃、入口/确认队列丢弃及广播落后仅通过认证管理接口提供，不在回环健康接口暴露。排队时间指广播入队到调用转发前，不是全部内部排队或端到端延迟；不逐包打印诊断日志。UDP 丢弃是无匹配/校验失败/过大包/队列满/迟到数据及发送失败的合计，不等于网络丢包；广播与 UDP 计数为进程累计，入口/确认队列仅统计活动会话。媒体 socket 不可用时回环健康返回 503 `{"status":"media-unavailable"}`，但不暴露其他用户信息。

## 验证记录与未测项

2026-10-18 本地批量修复：后台签发会话时串行复核当前密码和停服，拒绝过期的校验结果并保留新会话；网站登录/退出请求有序完成；麦克风配置修订隔离迟到采集、释放旧音轨，当前错误继续返回。6 项新增回归先失败后通过；通信 Rust 37 项、网站 Rust 8 项、Web 66 项及后台脚本 8 项，Clippy/格式/类型/生产构建及两服务 Release 构建通过。证据为 `target/ycall-local-batch-1018-*.log`。这是受控密码版本、模拟 HTTP 顺序和媒体替身测试，实际浏览器 Cookie/麦克风、多人/弱网和部署实测按最新安排统一后置；用户运行数据及编码参数未改动。

2026-10-18 后台会话：修复认证等待存储期间会话已撤销/到期却仍可修改的问题；当前会话检查移到存储读取之后，不增加查询或重试。两项受控 SQLite 锁回归先失败后通过，失效请求返回 401、数据库/在线状态不变且无成功审计；已授权任务在会话撤销后仍完成或回滚。35 项正常通信 Rust 回归、Clippy/Rustfmt、Release 构建通过，证据为 `target/ycall-admin-session-1018-*.log`。测试直接控制会话撤销并使用缩短的测试到期时间，不等于真实浏览器退出竞态或完整 15 分钟实测；现有数据、媒体及各项部署/试听验收边界不变，文件/共享后置。

2026-10-18 停服结果：清理超过既有 15 秒上限不再静默当作成功；媒体仍关闭，主程序等待原有监听器关闭窗口后传递错误。33 项正常通信 Rust 回归、Clippy/Rustfmt、Release 构建通过。新回归实际持有操作名额并等到 15 秒超时，核对超时错误、媒体停止、未完成名额保留，释放后的正常清理及所有者释放后 UDP 重新绑定；原活动媒体/管理任务清理继续通过。证据为 `target/ycall-drain-1018-*.log`。不延长超时、不重试，不更改持久数据或媒体参数；受控主动 drain 不等于真实卡死传输、进程退出码或 Linux SIGTERM 验收，真人/弱网/长时与 Linux/Docker 仍待实机验证，文件/共享后置。

2026-10-18 WS 控制帧：修复认证等待及认证后收到 Ping/Pong 被错误断开的行为，统一读取边界，沿用 Axum 0.8.9 自动 Pong；关闭/非法二进制与原认证、空闲超时仍保留。两项真实 WS 回归先失败后通过，32 项正常通信 Rust 回归、Clippy/Rustfmt 及当前源码 Release 重建通过；两项保活回归在 Release 下也通过。双方保活后实际收到新标记 RTP，原撤权/重连/清理测试通过；证据为 `target/ycall-ws-control-1018-*.log`。未测试保活风暴、实际等待完整空闲超时或真人音质，不据此解释此前截图断线；弱网、长时、手机及 Linux/Docker 边界不变，文件/共享后置。

2026-10-18 管理页失败状态：刷新失败或修改结果不确定时暂停管理，完整刷新成功后恢复；解析失败不再默认成功，401 先清除私有界面，400/403 明确拒绝与网络/超时/5xx 分别处理。修改不自动重试，保存成功但刷新失败单独提示。8 项 Node 回归、30 项正常通信 Rust 回归、Clippy/Rustfmt/修改文件 Prettier 与 Release 构建通过。真实浏览器连接临时服务验证创建/改名、规则拒绝、注入的无效响应/刷新故障及恢复、正常登录/退出与重载；临时库核对创建/改名各一次成功审计。证据见 `target/ycall-admin-ui-1018-*.log`、`target/ycall-admin-ui-1018-final/`；故障由本机代理注入，超时测试显式触发取消回调，不代表真实跨网、移动端或实际等待 15 秒的测量。本轮未修改通信 Web/媒体及用户数据，未重复语音/负载验收，Linux/Docker/真人长时仍待部署验证。

管理页脚本测试不由 Cargo 自动执行，可在服务端目录用 Node.js 独立运行（无第三方测试依赖、不需要相邻 web/）：

```sh
node --test crates/server/tests/admin-panel.test.mjs
```

2026-10-18 管理任务生命周期：修复 HTTP 处理 future 取消后内部操作错误日志丢失，以及认证等待期间停服、随后仍启动管理写入的问题。错误处理随独立操作任务执行；认证后先取得操作名额再检查停服，晚到操作返回 503，已授权操作继续完成并被 drain 等待。临时 SQLite 锁确定等待点，直接取消处理 future 的回归证明：成功改名仅一次审计，失败回滚且日志保留，数据库/在线频道一致，操作名额释放；停服后的操作无写入和审计。两项回归修复前失败、修复后通过；30 项正常通信 Rust 回归、Clippy/Rustfmt 通过，证据为 `target/ycall-admin-lifecycle-1018-*.log`。不增加重试/框架，不修改媒体或现有数据；本轮未重复重型负载或静默包率，不能据此宣称真实断网、Linux SIGTERM、停服超时或真人语音验收通过。

2026-10-18 准入并发补充：修复认证与成员登记之间沿用旧权限/封禁快照、以及停服后仍可登记的问题。成员登记集中到私有 `admit`，在与管理变更共用的锁内读取当前身份、检查封禁/停服，再分配成员；密码验证不搬进成员锁，也不重复执行。三个受控交错顺序回归修复前失败、修复后通过，覆盖新会话/Welcome 权限一致、撤权后不能发送、封禁/停服无成员登记。这不是线上竞态概率或外部攻击测试。

本轮 28 项正常通信 Rust 测试、Clippy/Rustfmt 通过；10 秒 Release 的 20 连接/4 路发送冒烟通过，第 21 个连接被拒绝，76 条接收路径各 500 包，共 38000 包，测试队列无丢弃，测量期服务端丢弃无新增且退出后原 UDP 可重新绑定。暖机 UDP 丢弃合计 20，不能称为网络零丢包。证据为 `target/ycall-admission-1018-before.log`、`-after.log`、`-tests.log`、`-clippy.log`、`-load.json/.log`。本轮只改服务端成员准入，无新协议、依赖或数据迁移；静默/静音包率、真人、跨网弱网、长时及 Linux/Docker 仍须按各自场景验证，文件与共享后置。

2026-10-18 管理正确性核查：既有分离、初始化、认证/会话及资源归属继续复用。修复仅改文字权限或重复保存禁止发言时误关收听的问题，撤销语音只在发言权限由允许转为禁止时执行；实际 WS/UDP 新标记载荷、文字授权/撤权及禁止越权发声回归通过。业务拒绝保持 400，管理内部故障改为 500 并记录日志；后台密码哈希损坏、缺校验值或算法不支持不再伪装密码错误，真实密码错误仍为 401。管理员保护统一由存储事务执行，踢出/封禁均拒绝且连接保留。

本轮 25 项正常通信 Rust 测试、全目标 Clippy、Rustfmt 与服务端 Release 构建通过。临时库审计写入故障证明数据写入回滚、在线权限/频道不变、失败不记成功审计，故障移除后的正常写入仅提交一次；未增加重试。证据为 `target/ycall-management-1018-*.log`。本轮未修改浏览器生产代码、媒体参数、协议或数据格式，未重测静默/静音/持续讲话包率，不能以活动 RTP 或停服清理推导静默问题解决。浏览器界面、真人/弱网/手机、多人长时和 Linux/Docker/NAT/SIGTERM 仍需对应实机验收；原有数据保留，文件/共享继续后置。

2026-10-17 第二轮：18 项 Rust 测试、57 项前端测试；格式、类型、Clippy 与生产构建，另将服务端源复制到无相邻 web/ 的隔离目录并成功构建。测试覆盖新账户并发/恢复/旧密码迁移、管理关闭与端口隔离、来源/CSRF/会话撤销、权限/频道/封禁、真实 UDP/DTLS-SRTP 载荷一致性、共享 UDP 凭据/地址分流、关闭与重连隔离、统计滚动窗口/计数重置/未知值。测试使用 `target/` 下隔离数据，未读取或重置实际部署数据库。

真实浏览器 Chrome 155 / Windows、本机回环：通信网页 5174 → 独立服务 3144，管理 3145；同一浏览器身份刷新/服务重启保持，重启不再输出凭据，原账户仍可登录。通信端口的根路径、后台页/脚本及管理 API 均返回 404，公共健康仅返回协议/服务/状态。管理端口冲突错误包含监听角色和地址。连接信息弹窗已在默认 1280×720 视口检查；工具未实际应用 390×844 覆盖，窄屏布局尚未实机验证。

此前“有 RTP、解码样本却为 0”已定位并修复：[Chromium 远端 RTC 音轨拉取问题](https://issues.chromium.org/issues/40094084)。每个接收音轨用静音 audio 元素启动解码，实际声音仍经 Web Audio 的 UID 增益控制，禁止绕过个人静音；替换、停止和断线均暂停并释放元素，播放拒绝可提示并手动恢复。不能等待 play() 完成才确认接收槽位，否则尚无 RTP 时可能互相等待。单元测试覆盖拒绝、迟到结果、恢复取消和释放。该浏览器静音元素的 totalAudioEnergy 仍为 0，因此改以解码样本与独立 Analyser 信号验证，未用能量字段伪造成功。

测试入口 `web/tests/voice-browser.html` 不进入生产构建：两份临时身份、440/660 Hz 合成信号、源增益 0.08、原声/48 kHz/目标 48 kbit/s、输出增益 -100 dB；不采集麦克风、不录音。Ycall 双向接收 RMS 约 0.0563，正常发声阶段丢包/隐藏样本均为 0，解码样本递增；原生浏览器直连对照接收 RMS 约 0.0567。个人订阅静音期间包数保持 888，恢复至 938；麦克风静音期间保持 938，恢复至 990。主动停止转发时接收器会补偿空档，不能把该阶段的 concealedSamples 当作网络丢包或天然无缝音频保证。

| 本机六秒测量窗口 | 每客户端上行 RTP 负载 | 包率 | 控制连接 |
|---|---|---|---|
| 连续合成信号 | 约 6048 B/s | 约 50–51 包/s | 保持 |
| 静默输入 | 约 229 B/s | 约 50 包/s | 保持，存在应用心跳 |
| 一端麦克风静音 | 静音端约 189 B/s，另一端约 6048 B/s；服务器停止向听众转发静音端 | 仍约 50 包/s | 保持 |

这些是 RTP 负载和应用控制统计，不含协议/网卡全部开销，不作为性能上限。以上是本日第一轮关闭 DTX 的基线，原始证据在 `target/ycall-voice-1017/`。第二轮单 UDP + DTX 原始数据在 `target/ycall-single-udp-1017/browser-media.json`，独立 Release 复测在 `browser-media-release.json`：两个客户端的候选端口均为 30740；稳定静默约 5 包/s、10 B/s，连续信号约 50–51 包/s、6048 B/s，切换静默首六秒含过渡帧约 6.5 包/s、74–89 B/s，麦克风静音首六秒约 6.2 包/s、53 B/s。双向解码/Analyser 信号与两种静音恢复均通过；未观测到入站丢包。自动化证明信号进入解码/Web Audio 路径，**不证明扬声器物理输出或真人音质**。必须继续双设备耳机/外放试听，覆盖轻声、首尾音、双讲、设备切换；之后再逐步测试 20 人在线/4 人同时发言、弱网、带宽下降和 1h/8h。真人与 Linux/Docker/NAT 验收按最新安排统一后置，后续本地实施依计划顶部顺序推进；未验收前不宣称正式可用。

### 可重复运行的本机媒体负载测试

`tests/voice_load.rs` 默认忽略，需显式运行。测试创建临时数据库、管理员和 20 个独立签名身份，经真实 WS 认证和语音协商，在同一服务端 UDP 端口进行 DTLS-SRTP 转发；第 21 个连接须被容量限制拒绝。4 路发送、每路目标 50 包/s、每包 120 字节，共 76 条接收路径，目标 RTP 负载出口约 3.648 Mbit/s，不含协议开销。合成载荷带来源及采样编号，用于核对完整转发，不是可播放的 Opus 编码，测试不采集麦克风、不录音或解码。

每条路径检查载荷、槽位、采样数及重复/乱序，记录接收间隔和应用控制 Ping 响应；前后管理诊断记录队列、转发和 UDP 丢弃计数。接收间隔不是声音延迟，UDP 丢弃合计不是网络丢包，暖机时的未确认队列丢弃与测量窗口分开核对。退出后检查成员/语音会话归零，释放全部资源所有者后重新绑定原 UDP 端口。

仓库根目录 PowerShell：

```powershell
$env:YCALL_LOAD_SECONDS = '60'
$env:YCALL_LOAD_REPORT = "$PWD/target/ycall-load-local.json"
cargo test --manifest-path Ycall_Server/Cargo.toml --target-dir target --release --locked -p ycall-server --test voice_load -- --ignored --nocapture
Remove-Item Env:YCALL_LOAD_SECONDS, Env:YCALL_LOAD_REPORT
```

默认测量 10 秒，可显式设 10–28800 秒；`3600` / `28800` 对应 1h / 8h 合成持续负载，需要自行安排运行时间，提供该参数不等于已完成长时验收。测试只启动本机随机端口和临时实例，不连接已有服务器；管理员凭据只在测试进程内使用，不输出或写入报告。长测后需要重新登录读取管理诊断，不延长生产后台会话有效期。

文件并发变体：运行前设置 `$env:YCALL_LOAD_FILES='true'`，同一临时服务增加两个持续上传、两个持续下载，分别填满配置的合计 1 MiB/s，逐次验证文件字节；测试结束移除该环境变量。报告包含文件完成字节、媒体/控制/清理结果；此参数只属于测试，不能当作服务配置。2026-10-18 各 10 秒 Release 基线/负载均通过，负载上传/下载分别约 9.75/10 MiB，76 路媒体各 501 包，采样完整、测量期无新增队列丢弃，退出释放通过。测量与限制见 计划顶部，它不模拟物理链路饱和，也不证明真人听感或端到端声音延迟。

测试客户端和服务端在同一进程运行，使用 4 个 Tokio 工作线程；报告记录系统、架构、逻辑 CPU 数和构建模式。结果不代表服务端独占资源时的容量上限，也不代替浏览器音频解码、真人听感、跨网弱网、Linux/Docker 或真实 20 用户验收。原双客户端 Opus 载荷/重连测试继续作为正常回归运行；两者共用同一份 WebRTC 客户端夹具。

2026-10-18 实测：首轮暴露关闭后的音轨包装强引用环；修复和最小回归见媒体补丁说明。修复后 Debug 10 秒与 Release 60 秒负载均通过。最终环境为 Windows x86_64、12 逻辑 CPU，Release 窗口含最终排空约 60.001 秒；每发送端 2999 包，76 条路径合计 227924 包，逐路数量一致，无采样重复/乱序，测试接收队列无丢弃；退出后成员/语音归零，UDP 端口可重新绑定。测量期间入口、未确认队列、广播落后、UDP 丢弃均无增量；暖机 UDP 丢弃合计 20，不等于网络丢包。最大收包间隔约 35.423 ms、控制 RTT 0.670 ms、本次广播排队最大 1.686 ms，均不代表声音延迟。通过证据为 `target/ycall-load-1018-release-fixed.json` / `.log`，先前失败报告另行保留。19 项正常通信测试及 29 项历史网关测试通过，真实 TS 测试按原标记忽略；未连接外部 TS。1h/8h、弱网及真人/浏览器容量未计为通过。

同日取消路径补充：修复音轨确认等待 DTLS 时持有会话锁、导致停止/管理员撤权被拖到握手超时的问题。最小回归修复前停止超出 2 秒上限，修复后约 0.01 秒通过，旧语音标识仍拒绝，停止后旧确认失败。真实 WS/管理 API/UDP 回归另覆盖活动媒体撤权、至少 20 个撤权后标记包不再转发、恢复权限不能复活旧会话、同一控制连接上重建语音、旧媒体隔离，以及活动 RTP 下 drain/结束事件/UDP 端口释放。正常通信测试现为 21 项，通过 Clippy/Rustfmt；修正后 20 连接/4 路发送的 10 秒 Release 冒烟通过，76 路各 499 包、合计 37924 包，测量期无新增队列丢弃且退出清理通过。主动 drain 不代替 Linux/Docker 的 SIGTERM 验收。证据为 `target/ycall-cancellation-1018-tests.log`、`-clippy.log`、`-load.json/.log`。

同日网页停止补充：WS 命令串行执行时，等待 DTLS 的音轨确认仍会挡住后续 `voice_stop`，真实 WS 回归修复前超过 2 秒上限。现在请求标识在入口统一校验；停止成功入队后取消此前语音代次，清理和响应仍按序执行，随后收到的启动使用新的取消令牌。回归证明旧确认/此前排队启动退出、控制连接可继续使用、立即重新启动可接收真实 DTLS-SRTP 载荷、旧确认不会影响新代次；前端模拟测试证明迟到的旧确认失败不会关闭新通话。未修改音频参数或前端生产代码。

本轮 23 项正常通信 Rust 测试、62 项前端测试、Clippy/Rustfmt/修改文件 Prettier 通过；10 秒 Release 的 20 连接/4 路发送冒烟，76 路各 499 包，共 37924 包，测试接收队列无丢弃且退出清理通过。测量前后未确认队列丢弃均为 4、UDP 丢弃合计均为 20，其他丢弃计数也无新增；这些暖机计数不等同网络丢包。证据为 `target/ycall-queued-stop-1018-before.log`、`-after.log`、`-tests.log`、`-web-tests.log`、`-clippy.log`、`-load.json/.log`。仍仅为 Windows 本机协议/合成载荷验证；新版双设备/弱网、手机、真实多人/1h/8h、Linux/Docker/NAT/SIGTERM 继续待实机验收，文件和共享后置，现有账户、书签、身份及运行数据保留。


## 6a S1：服务端会话日志 / 30 s 统计 / 地址脱敏

本阶段只增加可观测性，不改认证协议、重复登录规则或重连接管（接管在后续 S2）。

- **控制连接 INFO 日志**：`session_open`（`conn`, `uid` 前 8 位, `nickname`, `channel`, `slot`, `peer`）、`session_auth_failed`（`peer`, `reason`）、`control_close`（`conn`, `uid`, `duration_ms`, `cause`, `detail`, `reason`, `peer`）。`cause` 取值：`peer_close`（正常 Close/EOF，detail 带 close_code）、`io_error`（detail 带 ErrorKind/OS 错误码，如 10054）、`read_timeout`、`write_error`、`replaced`（S2 保留）、`server_end`、`shutdown`。
- **语音 INFO 日志**：`voice_start`、`voice_ready`、`voice_roam`（脱敏 old/new peer）、`voice_idle_timeout`（30 s UDP 无有效包）、`voice_close`（`cause`：`voice_stop`/`control_closed`/`shutdown`/`ended`）。`stats` 计数中的 `expired`/`roams`/`codec_rejected` 仍来自原有 NativeUdp 计数器。
- **周期统计**：`server stats interval_ms=... online=... voices=... forwarded_delta/total expired_delta/total roams_delta/total codec_rejected_delta/total ...`（另含 `rejected`/`limited`/`oversized`/`queue_drops`/`send_timeouts`/`peer_errors`/`auth_failures`/`control_timeouts`/`udp_idle_timeouts`/`broadcast_lagged` 等）；启动先打一行基线，之后按间隔输出，退出时停止。
- **配置**：`YCALL_CONTROL_TIMEOUT_MS`（默认 30000；100..=600000）控制已认证控制连接的读超时；`YCALL_STATS_INTERVAL_MS`（默认 30000；`0` 关闭周期统计；10..=3600000）。见 `.env.example`。
- **脱敏**：v18 起客户端地址只保留 IPv4 `/16` 前缀（`a.b.*.*`）或 IPv6 `/32` 前缀（如 `[x:y::/32]`），**不记录源端口**；`session_open` 保留昵称与 UID 前 8 位；不记录密码、频道密码、签名、公钥、文件 session token、权限码或完整错误字符串（只记 ErrorKind/OS 错误码）。启动监听日志只打端口，不打印服务器监听/公网地址。（此 2026-10 历史条目已被 2026-12-27 TLS 条目取代：启动只打 TLS 已启用与 SPKI 指纹，不打端口/IP。）v18 新增配额/校准/清理日志只记录字节数/计数、短对象 ID 与粗分类错误类别，不打印消息正文、文件名、令牌或地址。
- **测试**：`cargo test --offline` 覆盖 `observability` 单测（脱敏/关闭原因/统计 delta）、控制读超时日志、正常 peer close 日志、认证失败不泄密、周期统计任务日志；`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --check`。
- S1 提交时尚未实现 S2（`reconnect=true` 同 UID 接管/频道继承），已在下一节完成；控制读超时从 45 s 降为默认 30 s，可用上述环境变量回退。


## 6a S2：同 UID 重连接管（能力协商 + 继承）

- **协议**：`Challenge` 新增 `reconnect: true` 能力；`Auth` 新增可选 `reconnect: bool`（缺省 `false`）。普通登录/旧客户端不带该字段时仍按原规则拒绝同 UID 重复连接；只有服务端宣告能力后重连客户端才发送该标志。未提升协议 VERSION。
- **准入顺序**：仅当 `Auth.reconnect == true` 且存在同 UID 会话时尝试接管；先完成原有全部准入检查（封禁、服务器密码、默认频道/频道密码哈希、频道权限、人数上限；替换不增加人数），失败时绝不驱逐旧会话。旧会话不存在时等同普通登录（不继承），旧会话仍占用 UID 且未带 `reconnect` 时照旧拒绝。
- **原子接管**：在同一 hub 锁下替换 map 项并发送新 Welcome；旧会话标记 `CloseCause::Replaced { new_conn }`、原因“此身份已在另一连接重新登录”并收到 `End`。新会话继承旧 `uid`、`nickname`、旧频道（仍存在且当前 access 允许 View/Join 时；否则回退认证默认频道）、`slot`、`priority`、`send`/`receive`、`speak`（按新权限）、`transmission`、个人静音集合；`admin`/权限按数据库刷新；旧文件 token/语音 worker/队列全部作废，新会话从 `voice: None` 开始。C2 客户端接管成功后跳过初始 `Controls{false,false}`。
- **对外可见性**：其他在线成员只收到一次新快照 + 一次 `Notice {"<nickname> 重新连接"}`（不发给新会话；没有 leave/join 成对通知）；快照 `members` 按 slot 再 uid 稳定排序，接管前后顺序稳定、slot 不变。旧清理任务仅在当前 map 项与自身 `Arc::ptr_eq` 时移除并通知；被接管时跳过，避免误删新会话。若新会话未继承旧频道，旧清理只清理该空临时频道并补一次合法快照。
- **日志**：`session_replaced old_conn=… new_conn=… uid=…`；旧 `control_close cause=replaced detail=by_conn=…`；新 `session_open reconnect=true inherited=true/false`。
- **测试**：`control` 集成新增 `reconnect_takeover_inherits_channel_slot_runtime_and_notifies_once`（slot/频道/昵称/priority/Controls 继承、稳定顺序、其他成员恰好一次快照+一次 Notice、旧清理不误删新会话、普通重复登录仍拒绝）与 `failed_reconnect_admission_keeps_the_old_session_untouched`（admit 阶段拒绝后旧连接仍存活）；原有控制/文件/原生/独立性测试继续通过。客户端端到端接管验证在 Client 仓库 C2。


## 6a 收尾：control_close 的 cause / reason 对齐

- **首因一致**：`Session::end_with(cause, reason)` 在 `close_cause` 为空时同时记录 cause 与 reason；后续 `end()`、慢客户端 `emit()` 失败（“客户端接收过慢，连接已结束”）只取消连接，不再覆盖先到的 cause/reason。
- **读超时原因**：读超时分支改为 `CloseCause::ReadTimeout { timeout_ms }` + `reason=控制连接读取超时（N ms 无消息），连接已结束`；`control_close` 不再出现 `cause=read_timeout` 却写 `reason=客户端接收过慢，连接已结束`。其他关闭原因保持首因获胜，接管 `cause=replaced` 与原因仍正确。
- **回归**：`control_read_timeout_is_logged_as_read_timeout_without_full_addresses` 同时断言日志与客户端 `End` 原因；新增 `read_timeout_reason_is_not_overwritten_by_late_slow_client_emit`（读超时后填满 128 事件队列触发晚到慢客户端 emit，校验 cause/reason 仍为 read_timeout）。脱敏规则不变，日志仍不含完整地址。
