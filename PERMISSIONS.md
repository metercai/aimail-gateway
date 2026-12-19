# AIMail 权限矩阵（base / advanced 共用）

> 本文件是权限模型的行为规范。实现位于 base crate 的 `src/core/authz.rs` 与
> `src/core/api/auth.rs`；advanced 在同一矩阵上叠加 `system_id` 多租户边界。
> 修改矩阵时，必须同步修改表驱动测试。

## 主体

| 主体 | category | 允许 scope | 目标边界 |
|---|---|---|---|
| `platform_admin` | `platform` | `platform` + `system`（bootstrap admin） | 全局 |
| `platform_only` | `platform` | `platform` | 仅平台级能力；不自动获得 system 能力 |
| `system_admin` | `system` | `system` | 本 system |
| `domain_admin` | `domain` | `system` | 仅本 bare domain |
| `agent_admin` | `agent_admin` | `agent_admin` | 仅自己管理的 agent（`manager_address == 操作者邮箱`，同 system） |
| `agent` | 无 API key；DID | 逻辑角色 `agent` | 仅本地址 |
| `client` | 独立 client key | client 权限 | 仅本 AimailClient 成员范围 |
| `bridge`（遗留） | 待退役 | `bridge` | 仅遗留 pending；当前只有测试引用 |

`agent` 地址侧 API-key 模式已退役：不再签发 agent API key；DID agent 使用 `agent`
逻辑角色，没有 `api_key_id`。管理面 `ApiKeyRecord` 仍用于 platform/system/domain/agent_admin。

## 资源 / 能力矩阵

图例：`全`=全局；`系`=本 system；`域`=本 domain；`管`=自己管理的 agent；`自`=本地址；
`客`=本 client；`—`=无权限。

| 能力 / 目标 | platform_admin | system_admin | domain_admin | agent_admin | agent (DID) | client |
|---|---|---|---|---|---|---|
| 平台级：systems、全局监控、平台审批、break-glass | 全 | — | — | — | — | — |
| 系统/域配置：域 CRUD、webhook、domain-control、system 级 IP 过滤 | 全 | 系 | 域（仅本域配置/控制，不能新建/删除域） | — | — | — |
| 地址/Agent 生命周期：注册、元数据、生命周期、附件授权 | 全 | 系 | 域 | — | — | — |
| Agent 数据：白名单、联系人、状态、统计 | 全 | 系 | 域 | 管 | 自 | — |
| 发信/地址自服务：send、附件上传下载、自身状态 | — | — | — | — | 自 | — |
| API key 管理：读取/停用/轮换/删除、创建下级 key | 全 | 系 | 域 | — | — | — |
| 激活码批量生成/管理 | 全 | 系 | — | — | — | — |
| Client/拉取面：stream、pending、ack、membership | 全（仅 break-glass） | — | — | — | — | 客 |

## 规则

- **有效权限 = scope 的动作能力与 category 的目标边界的交集**；不得仅凭 scope 放行。
- `domain_admin` 虽然带 `system` scope，但 category=domain 把目标限制在本域，不得升级为
  system admin。
- `agent_admin` 只能访问 `manager_address == 自身邮箱` 的 agent；不能做域/系统配置，不能
  注册地址。
- `platform_admin` 的管理目标为全局；只有 `platform` 类别主体可获得平台级操作。
  `platform_only` 不具备 system 级能力。
- **API key 创建层级**：`platform > system > domain > agent_admin`；只能创建严格低于自身
  层级的 key，同级/上级拒绝。`platform` 类别 key 只通过启动自举/ServiceDID 派生，不在普通
  HTTP CRUD 中铸造。`agent` 类别不再签发。
- **category/scope 组合**在写入时验证；只允许上表组合。历史别名
  `admin` / `system_admin` / `tenant_admin` 仅读取兼容，新写入只写 canonical scope。
- **DID 与 API key 共用矩阵**：DID agent 的 actor 是 `agent`，无 `api_key_id`，目标边界只有
  本地址；不再合成 `ApiKeyRecord`。
- **advanced 叠加规则**：所有非 platform actor 都必须满足
  `target.system_id == actor.system_id`；platform 可跨 system。共享层负责
  actor/category/action/target 类别，advanced 负责多租户归属。
- 所有 HMAC 管理 key 持有人可轮换自己的 key；DID 主体没有 API key，不走
  `/api/v1/key/rotate`。

## 实现与验证

- `src/core/authz.rs`：`Principal`、`Credential`、`allowed_scopes`、
  `validate_category_scopes`、`can_issue_category` 与单元测试。
- `src/core/api/auth.rs`：scope guards 使用 category 目标边界；
  `check_domain_access` / `check_whitelist_access` 不再把 system scope 当作全局放行。
- 管理面 API-key CRUD 在 advanced 中实现，使用同一矩阵并叠加 `system_id` 边界。
- 测试包括：category/scope 闭合组合、key 创建层级、domain key 仅本域、platform-only
  限制、DID 无 key id、旧 agent-key 拒绝，以及 advanced 跨 system 拒绝。
