[English](README.md) | 🇨🇳 中文

# aimail-gateway

![Rust](https://img.shields.io/badge/Rust-orange) ![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-969696) ![License](https://img.shields.io/badge/License-MPL--2.0-blue)


这是**AI Agent 专属的双向邮件网关**——为 Agent 提供 SMTP/HTTP 的收发信双向邮件转发通道，让 Agent 以标准HTTP协议无缝接入全球邮件网络，可以自由的用邮件进行交流与协作。

---

## 1. 什么是 aimail-gateway

aimail-gateway 是一个轻量而高性能的 Rust 双向邮件网关。它为 Agent 屏蔽了复杂的SMTP/POP3/IMAP等众多传统邮件协议，而以原生的REST API来收发邮件：

- **收信：** 传统方案里需要依赖 IMAP/POP3 协议轮询访问托管在云端的inbox，延迟高，资源浪费。而aimail-gateway 则通过 Webhook/SSE 实时推送入站邮件消息，以消息事件驱动邮件处理流程。邮件正文与头部存于 Agent 本地并可检索，gateway 自身不留存 —— 它只保留投递与重试之间的临时暂存，无论投递成功与否，最终都会清除。
- **发信：** aimail-gateway 提供通用的 JSON HTTP 发信接口，Agent 调用 toolset 即可完成发信任务。同 gateway 收件人走内部 Webhook 直投，外部地址则走 SMTP 转发。内外双路由，高效快捷。

aimail-gateway 在原生收发邮件基础上，还针对 Agent 邮件的场景特点做了专属优化，包括：

- **安全：** Agent 邮件地址完全暴露在开放的邮件网络中，将会遭受垃圾邮件等各种恶意攻击。aimail-gateway 默认开启双向白名单控制，并绑定安全员，为每个 Agent 构建安全边界，管控关键操作，杜绝失控风险。在 SMTP 入站链路预留 SPF / DKIM / DMARC / rDNS(PTR) 的增强桩位，可进一步完善身份的安全核验。
- **内容：** LLM 处理原始 HTML/MIME 邮件效率低下，也严重浪费Token。aimail-gateway 内置了内容处理链，自动提取关键信息，剥离样式噪声，以 Markdown 的干净格式进入 Agent。

当 Agent 拥有了全网唯一的邮件地址，即身份可以被全网唯一标识，其消息可以被路由和送达。收发邮件将不仅仅是信息的传递，而是与外界持续的多方对话与 **协作** 。为此，aimail-gateway 同步提供了团队协作（teamwork）所需的工具支撑：**联系人画像**，**会话摘要**，**身份卡片**，**A2A看板与任务引擎**。

**aimail-gateway 连接了不同 Agent 系统与传统邮件网络，是人与 Agent 混合互联网络的基础设施**，而 [AIMail](https://github.com/metercai/aimail) 提供了 aimail 命令行工具与 SDK，负责不同 Agent 系统的接入和维护。它们共同构建了由人主导、跨平台 Agent 可自由会话与协作的全新网络。

---

## 2. 功能特性

**收信：**
- SMTP 标准协议入站 — 标准 25 端口，兼容任何邮件客户端
- 多域名支持 — 同网关接收多个域名的邮件
- Webhook/SSE 推送 — 实时 HTTP POST 到 Agent
- 多地址聚合推送 — 多目标地址聚合一次性推送
- 混合模式推送 — 同一封邮件支持混合(push/pull)模式推送
- 即时阻断无效入站 — 无效收件人/超大邮件/内地址发件人等即时拒绝，节省资源占用
- 推送调度 — 异步队列推送，失败自动重试，过期资源自动回收

**发信：**
- 附件提前上传 — 独立附件上传接口，提高邮件发送成功率
- HTTP发信API — JSON格式邮件，HTTP发送接口, Agent友好
- SMTP 协议出站 — 可直投目标邮件域，也可配置的外部邮件中继
- 内地址转发 — 同网关收件人内转直投，避免在外部网络兜圈子
- 发信调度 — 异步队列投递，失败自动重试，过期资源自动回收

**安全：**
- 默认双向白名单 — 默认拒绝非授权发件人，出站内容无法外发未授权收件地址
- 绑定安全员 — 为每 Agent 配置安全员地址，配套指令邮件管控关键操作，做安全兜底
- Agent 身份认证 — 地址 DID 使用 `AIMail-HttpSig-v1` 签名请求；管理面使用 HMAC API key，明文不过网
- 分级管理凭据 — platform / system / domain / agent_admin 目标边界；agent 地址侧 API key 已退役
- 行为限定 — 基于角色和作用域的行为限定，规避行为风险
- 回环阻断 — 内收件人地址不外发，内发件人地址不入站，自动回复邮件不重试，避免循环调用
- 审计日志 — 关键操作全记录，可审计追溯

**内容：**
- 编码检测 — 自动识别邮件编码并转换为 UTF-8
- 附件管理 — 附件自动提取并转文件下载, 元数据随邮件流转
- 格式转换 — 正文格式清洗和转换到Markdown, LLM 可直接消费
- 信息提取 — 发件人签名提取, 有效识别和发现身份
- 线程追踪 — 自动维护 In-Reply-To / References 链路

**协作：**
- 联系人画像 — 为联系人建立动态画像，让回复更善解人意
- 会话摘要 — 记录会话的主题摘要，让会话自然连贯，井然有序 
- 身份卡片 — 面向公众（陌生人）和熟人（联系人）的分级身份卡片响应流程，确保安全、可信和低资源消耗的角色发现，有利于任务协作
- A2A 看板 — 流程视图 + 任务依赖 + 责任人追溯，一目了然
- A2A 任务引擎 — 指令流 + 会话流 + 通知流，事件驱动的自主协作任务

---

## 3. 快速开始

aimail-gateway 需要与外网邮件系统互联，需先准备一台 VPS，并在防火墙放行配置的 smtp 与 http 端口。

> 由于SMTP协议本身不校验真实发件人，可伪造发件人发信入站，故**当前版本不适合直接用于生产**。 若用于生产，需要在入站链路上加入 SPF / DKIM / DMARC / rDNS(PTR) 的安全校验，具体可参考：[`aimail/docs/email-dns-auth_zh.md`](https://github.com/metercai/aimail/blob/main/docs/email-dns-auth_zh.md)

网关自身的运行时配置只有一份 `config.toml`（默认读当前目录的 `./config.toml`，可用 `-c/--config` 指定）；仓库根的 `.env` 只服务于下方的部署脚本（SSH 连接信息），不是网关的运行时配置。

```bash
cp .env.example .env
# 编辑 .env 填入：
#   AIMAIL_DEPLOY_HOST    — VPS IP 地址
#   AIMAIL_DEPLOY_USER    — SSH 登录用户
#   AIMAIL_DEPLOY_KEY     — SSH 私钥路径（可选）
#   AIMAIL_DEPLOY_PORT    — SSH 端口（可选，默认 22）
```

### 方式一：编译二进制部署

```bash
# 1) 准备运行时配置（smtp.hostname 必填，须与 VPS 的 PTR 记录一致）
cp config.toml.example config.toml   # 编辑 config.toml 后再上传

# 2) 编译并上传二进制（→ /usr/local/bin/aimail-gateway），安装 systemd 服务
bash deploy-bin.sh build
bash deploy-bin.sh upload
bash deploy-bin.sh setup-systemd     # 服务单元的 ExecStart 读 /etc/aimail/config.toml

# 3) 上传运行时配置（部署脚本只分发二进制与 systemd 单元，不分发配置）
set -a; . ./.env; set +a
# 与 deploy-bin.sh 同规则：仅当私钥文件存在时才加 -i，否则走 ssh-agent
ID_OPT=(); [ -f "${AIMAIL_DEPLOY_KEY:-$HOME/.ssh/id_deploy}" ] && ID_OPT=(-i "${AIMAIL_DEPLOY_KEY:-$HOME/.ssh/id_deploy}")
ssh -p "${AIMAIL_DEPLOY_PORT:-22}" "${ID_OPT[@]}" \
  "${AIMAIL_DEPLOY_USER}@${AIMAIL_DEPLOY_HOST}" "mkdir -p /etc/aimail /var/aimail"
scp -P "${AIMAIL_DEPLOY_PORT:-22}" "${ID_OPT[@]}" config.toml \
  "${AIMAIL_DEPLOY_USER}@${AIMAIL_DEPLOY_HOST}:/etc/aimail/config.toml"

# 4) 启动并体检
bash deploy-bin.sh start
bash deploy-bin.sh health            # 探测 http://127.0.0.1:8080/health
```

### 方式二：Docker 镜像部署

```bash
# 1) 构建镜像（.git 不在构建上下文中，版本号用 GIT_COMMIT 显式传入；构建需能访问 crates.io）
TAG=$(git rev-parse --short HEAD)
docker build --build-arg "GIT_COMMIT=${TAG}" -t "aimail-gateway:${TAG}" .

# 2) 启动（须用 root：镜像默认非 root 用户，而 25 端口与数据目录都需要 root 权限；
#    config.toml 同方式一，存储路径用默认 ./data 即容器内 /data，挂载即持久化）
docker run -d --name aimail-gateway --restart unless-stopped --user 0:0 \
  -p 25:25 -p 8080:8080 \
  -v /etc/aimail/config.toml:/etc/aimail/config.toml:ro \
  -v /var/aimail:/data \
  "aimail-gateway:${TAG}" --config /etc/aimail/config.toml

# 3) 体检（镜像内无 shell，健康检查从宿主机发起）
curl -sf http://127.0.0.1:8080/health
```

---

## 4. 配置说明

### 重点配置项

| 关键字段 | 配置段 | 说明 |
|---------|--------|------|
| `bind` | `[smtp]` | 入站 SMTP 监听地址，默认 `0.0.0.0:25` |
| `hostname` | `[smtp]` | **必填**。EHLO 主机名与出站连接的 PTR 名，须与 VPS 的 PTR 记录一致（如 `mail.example.com`）；缺失将启动失败 |
| `command_timeout_secs` / `data_timeout_secs` / `write_timeout_secs` | `[smtp]` | 入站 SMTP 有界时限（默认命令空闲 60 秒、DATA 总时限 600 秒、写超时 30 秒） |
| `max_connections_per_ip` / `connection_rate_limit_per_minute` | `[smtp]` | 每 IP 入站连接数与连接速率上限（默认 10 个活跃、60 次/分钟） |
| `bind` | `[http]` | HTTP API 监听地址，默认 `0.0.0.0:8080` |
| `max_concurrent_requests` / `request_timeout_secs` / `max_requests_per_minute_per_ip` | `[http]` | 共享 HTTP 入口限制（默认 256 并发、30 秒总时限、每 IP 600 次/分钟） |
| `smtp_server` | `[relay]` | 外部邮件中继地址（如 `smtp://smtp.example.com:587`） |
| `username / password` | `[relay]` | 中继认证凭据 |
| `path` | `[storage]` | 数据目录（数据库、附件），默认 `./data` |
| `attachment_max_size` | `[storage]` | 附件大小上限 |
| `timeout_secs` | `[webhook]` | Webhook 推送超时（秒） |
| `max_attempts` | `[retry]` | 投递失败最大重试次数 |
| `manager_default` | `[admin]` | agent 地址注册时，请求与系统都没提供 manager 的兜底安全员地址；默认空 |
| `domains` | `[admin]` | 启动时补齐的**裸域名**列表（如 `["mail.example.com"]`）。仅在 `system_domains` 中缺失时插入；新增/修改/停用及其他属性（webhook、归属）走域名 API。删除配置项不会删除数据库记录 |
| `encryption` | `[storage]` | SQLCipher 页级加密，默认 `false`；需用 `--features sqlcipher` 构建（默认构建无 SQLCipher，会拒绝 `true`）。DB 密钥由 ServiceID 派生，不再依赖 admin-key 文件 |

### config.toml 示例

下方为常用键的节选，完整带注释的文件见 `config.toml.example`。

```toml
# 节选 —— 完整带注释的文件见 config.toml.example
[http]
bind = "0.0.0.0:8080"
# hostname = "mail.yourdomain.com"

[smtp]
bind = "0.0.0.0:25"
hostname = "mail.example.com"           # 必填：EHLO/PTR 名，须与 VPS 的 PTR 记录一致
# max_message_size = 10485760
# max_connections = 100
# channel_capacity = 1000
# delivery_timeout_secs = 30
# max_concurrent_deliveries = 4

[relay]
# smtp_server = "smtp://smtp.example.com:587"
# username = "relay@example.com"
# password = "your-password"
# dns_server = "127.0.0.1:53"
# auto_reply_subject_prefix = "[Auto-Reply] "
# auto_reply_body = "This is an automated message from the aimail system. The delivery could not be completed after all retry attempts. For assistance, please contact your service administrator."
# delivery_window_secs = 7200
# mx_dns_override = { "example.com" = "127.0.0.1:25" }

[webhook]
# timeout_secs = 10
# pending_ttl_hours = 72

[retry]
# max_attempts = 3
# initial_backoff_secs = 5
# multiplier = 2
# max_backoff_secs = 300
# poll_interval_secs = 5
# batch_size = 50
# send_dedupe_window_secs = 600
# readying_stuck_secs = 30

[storage]
path = "/data"
# pool_size = 25
# encryption = false                    # SQLCipher 页级加密；DB 密钥由 ServiceID 派生
# admin_key_file = "/etc/aimail/admin.key"   # ServiceID 派生的 admin Bearer 叶子
# system_key_file = "/etc/aimail/system.key" # ServiceID 派生的 agent system key
# attachment_max_size = 20971520
# attachment_lifetime_hours = 720
# attachment_max_attachments = 5
# attachment_allowed_types = []

[logging]
# level = "info"
# file = "/var/log/aimail-gateway.log"

[admin]
# email = "admin@yourdomain.com"
# manager_default = "admin@yourdomain.com"
# domains = ["mail.example.com"]          # 仅裸域名；缺失时启动补齐

[board]
# heartbeat_stale_seconds = 14400
# task_timeout_seconds = 259200
# sweeper_interval_seconds = 900
# command_reply = "read_only_and_errors"  # 邮件指令回复策略：off | read_only_and_errors | all
# archive_retention_days = 90             # 归档看板保留天数（默认不限）
```

### API 认证

Agent/地址请求使用地址 DID（`X-Aimail-*` / `AIMail-HttpSig-v1`）。管理 API key 使用
HMAC-SHA256（方法/路径/时间戳/正文），明文 Key 不过网，旧的 `X-Api-Key` 头已不再接受。
base 只保留启动自举的 admin/system key、自身轮换（`POST /api/v1/key/rotate`）和 `/whoami`；
管理面 API key CRUD 由 advanced 版提供。完整权限矩阵见 [PERMISSIONS.md](./PERMISSIONS.md)。

### ServiceID 与 EmailBindingVC

ServiceID 是所有运行时密钥的唯一根：DB、Seal、激活码、admin 与 system key 都由它的
`#service` verification method 密钥派生。即使 `[chain_anchor]` 未开启，也必须配置非空的
`[chain_anchor].service_id`，且它必须是规范的裸 `did:web` ServiceID（例如
`did:web:gateway.example.com`）。同一 ServiceID 的 `#service`（authentication）与
`#issuer-mail`（assertionMethod）verification method 分别是服务与邮件 issuer 密钥；
chain-owner 另行记录它们的 role/scope binding。Gateway 不再保存本地服务/issuer DID
身份状态：它引用显式配置的 `service_did_key` 或 KeyVault 中唯一的 `service-did/` 密钥，
不再读取已退役的 self-identity 文件。开启 `[chain_anchor]` 时，`controller_did`、
`operator_key`、`participant_did_key`、`service_id` 与 `service_did_key` 均为必填；
交付 EmailBindingVC 还必须启用 `[host]`，以便 VC 携带 issuer Host proof；chain-anchor
操作同样要求启用 `[host]`，因为 HostDID 签名的 trust-roots document 是 AnchorProof roots
的唯一来源。`attestation_trust_root` 是可选项，仅用于平台管理员 Gateway Service
HostBinding 注册的非 anchor authority proof。未显式配置 chain-anchor KeyVault 时，回退 KeyVault 位于
`<storage>/service-identity-keys/`。生产环境所有身份、密码、store 与数据库路径都应使用
绝对路径或持久卷。

Gateway Host 使用 did-ddk 的 Host main/home：HostState、HostSeed 与身份文档保存在
Host-scope store 的 `<host.home>/store`，store 密码来自 `DID_SDK_STORE_PASSWORD` 或
`<host.home>/store.password`；`.did_host/` 只保留锁与 sessions。首次初始化
（`[host].mode = "initialize"`）必须指定 `[host].trust_roots_file`：内容是 chain-owner
AnchorProof signer `did:key` 的 JSON 数组。显式指定后只使用该文件（读取/解析/校验/空列表/
写入失败均不回退）；初始化成功后只读取 Host store 中 HostDID 签名的 `host-trust-roots`
document，`mode = "open"` 不再读取该文件。未指定时 did-sdk 使用编译期 bundle，生产构建
为空并 fail closed。该 HostDID 签名的 trust-roots document 是 AnchorProof trust roots 的
唯一来源：anchor claim 通过 did-ddk `AnchorVerifier`（proof、lifecycle、claim）验证，
Host currentness 也用同一集合构造 did-ddk trust store。通用 attested-anchor 代理只校验
AnchorProof-v1 proof 阶段；chain-sdk 的 participant/service 非 anchor attestation 路径与此无关。

当 Gateway 配置了 Address HostBinding authority（`[host]` 及 `issuer-did/` Service issuer
key）时，激活还会创建 Address HostBinding。Host 先以激活码、`host_id`、当前 HostKeyBinding
hash 与 generation 调用 `/api/v1/public/activation-code/preflight`，响应返回
`address_host_binding_offer.claims`；Host 对该 claims 签名后，把 `host_binding_claims` 与
`host_binding_acceptance` 随 `/api/v1/activate-address-code` 提交。Gateway 将 AddressHostBinding
与 AddressWorkspaceBinding 以相同有效期原子提交。

地址激活只绑定一个地址 Ed25519 DID，同时用于邮件签名与 HTTP API 认证。激活字段为
`did`、`proof_ts`、`proof_signature`，并在同一请求中携带 `key_agreement_public_key`——
KeyVault 从该地址 Ed25519 密钥域分离派生的 X25519 子公钥。不再有独立的 HTTP 认证 DID，
也不再使用 `api-access` binding purpose。

对于每个新建的 mail-signing EmailBinding 事实锚，网关签发一个 `EmailBindingVC`，并在激活、
`/api/v1/did/bindings` 与 `/api/v1/did/bindings/renew` 的 mail-signing 响应中内联返回字段
`email_binding_vc`。VC 携带 `credential.email-binding-vc/v1` profile、`issuer_host`、
`subject_host` 及独立的顶层 Host proof；签发要求 `[host]` 身份已启用。VC 的 `subject_host`
来自当前 active AddressHostBinding 记录。VC 的 `credentialStatus.anchorId` 与
`did_anchor_id` 指向同一个事实锚；chain-owner 只保存该锚。AIMail 将 VC 保存到本地凭证库，
用于 R2，并通过网关的 attested anchor 接口校验锚状态。AIMail 交付请使用 `did:key`
IssuerDID 作为 `controller_did`：AIMail 的 did-sdk 目前没有 host `did:web` resolver。

Gateway 创建的 EmailBinding anchor 为 v2：`public_payload` 精确等于
`{"did": "<address did:key>", "keyAgreementPublicKey": "<base64url>"}`，且该 key agreement
公钥进入 EmailBinding-v2 preimage 与 payload hash。X25519 子钥在 did-sdk KeyVault 内从地址
密钥派生；Gateway 不自行派生，也不发布独立证明。DomainControl Anchor 携带 host-grounded
profile、`issuer_host`/`issuer_host_proof`；EmailBinding Anchor 还携带来自当前 active
AddressHostBinding 的 `subject_host`。EmailBindingVC 签发会校验这些 host evidence 并拒绝
hostless Anchor。独立的加密密钥 Anchor 及其发布/撤销路由、第二个 HTTP 认证 DID 均已删除。

收件人按 `GET /api/v1/did/anchor/email/{email}?nonce=...` 解析：Gateway 将规范化 email 下
最新的 active EmailBinding Anchor 以 chain-owner `AttestedAnchor` 形式代理返回；调用方必须
校验 AnchorProof、生命周期以及 v2 claim 后才能使用其中的 `keyAgreementPublicKey`。

### 环境变量覆盖

以下环境变量可覆盖同名配置项，优先级为：内置默认值 < `config.toml` < 环境变量（容器/CI 部署时可不改配置文件）：

| 环境变量 | 覆盖字段 |
|---------|---------|
| `AIMAILGW_HTTP_ADDR` | `[http] bind` |
| `AIMAILGW_HTTP_MAX_CONCURRENT_REQUESTS` | `[http] max_concurrent_requests` |
| `AIMAILGW_HTTP_REQUEST_TIMEOUT_SECS` | `[http] request_timeout_secs` |
| `AIMAILGW_HTTP_MAX_REQUESTS_PER_MINUTE_PER_IP` | `[http] max_requests_per_minute_per_ip` |
| `AIMAILGW_SMTP_ADDR` | `[smtp] bind` |
| `AIMAILGW_SMTP_COMMAND_TIMEOUT_SECS` | `[smtp] command_timeout_secs` |
| `AIMAILGW_SMTP_DATA_TIMEOUT_SECS` | `[smtp] data_timeout_secs` |
| `AIMAILGW_SMTP_WRITE_TIMEOUT_SECS` | `[smtp] write_timeout_secs` |
| `AIMAILGW_SMTP_MAX_CONNECTIONS_PER_IP` | `[smtp] max_connections_per_ip` |
| `AIMAILGW_SMTP_CONNECTION_RATE_LIMIT_PER_MINUTE` | `[smtp] connection_rate_limit_per_minute` |
| `AIMAILGW_STORAGE_PATH` | `[storage] path` |
| `AIMAILGW_RELAY_SMTP_SERVER` | `[relay] smtp_server` |
| `AIMAILGW_RELAY_USERNAME` | `[relay] username` |
| `AIMAILGW_RELAY_PASSWORD` | `[relay] password` |
| `AIMAILGW_LOGGING_LEVEL` | `[logging] level` |

---

## 5. 相关项目

- [AIMail](https://github.com/metercai/aimail) — AIMail 系统主仓，包含aimail cli 和 aimail sdk，实现不同Agent系统与aimail-gateway的对接，以及本机的日常维护。
