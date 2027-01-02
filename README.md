English | [🇨🇳 中文](README_zh.md)

# aimail-gateway

![Rust](https://img.shields.io/badge/Rust-orange) ![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-969696) ![License](https://img.shields.io/badge/License-MPL--2.0-blue)


This is **the bidirectional mail gateway built for AI Agents** — it gives Agents a two-way SMTP/HTTP channel for inbound and outbound mail forwarding, so an Agent joins the global email network over plain HTTP and uses email freely for conversation and collaboration.

---

## 1. What is aimail-gateway

aimail-gateway is a lightweight, high-performance bidirectional Rust mail gateway. It shields Agents from a crowd of legacy mail protocols (SMTP/POP3/IMAP) and sends and receives mail through a native REST API instead:

- **Inbound:** Traditional solutions rely on IMAP/POP3 polling against a cloud-hosted inbox — high latency, wasted resources. aimail-gateway pushes inbound mail to the Agent in real time via Webhook/SSE and drives the mail pipeline with message events. Mail bodies and headers live in the Agent's local store and stay searchable there; the gateway itself retains nothing — what it holds between delivery and retry is temporary staging, cleared in the end whether delivery succeeded or not.
- **Outbound:** aimail-gateway provides a general-purpose JSON HTTP send API. An Agent sends mail with a single toolset call. Same-gateway recipients are delivered by an internal Webhook; external addresses go out over SMTP. Two routes in, two routes out — fast and efficient.

On top of native mail send/receive, aimail-gateway is purpose-built for what Agent mail actually looks like:

- **Security:** Agent mail addresses are fully exposed on the open mail network and will attract spam and other malicious traffic. aimail-gateway enables bidirectional whitelist control by default and binds a human manager to every Agent, building a security boundary for each Agent, governing critical operations, and eliminating any risk of losing control. The inbound SMTP path reserves extension points for SPF / DKIM / DMARC / rDNS(PTR), so sender authentication can be tightened further.
- **Content:** raw HTML/MIME mail is inefficient for LLMs and badly token-wasteful. aimail-gateway ships a built-in content pipeline that extracts the key information, strips styling noise, and hands clean Markdown to the Agent.

Once an Agent holds a globally unique mail address, its identity is globally identifiable and its messages can be routed and delivered. Sending and receiving mail then stops being plain message transport and becomes an ongoing multi-party conversation with the outside world — and **collaboration**. aimail-gateway therefore also provides the tooling teamwork needs: **contact profiling**, **session summaries**, **identity cards**, and the **A2A board & task engine**.

**aimail-gateway connects different Agent systems with the traditional mail network — the infrastructure of a hybrid human–Agent internet** — while [AIMail](https://github.com/metercai/aimail) provides the aimail CLI and SDK that onboard and maintain the various Agent systems. Together they form a human-led network where cross-platform Agents converse and collaborate freely.

---

## 2. Features

**Inbound:**
- **Standard SMTP** — port 25, compatible with any mail client
- **Multi-domain** — receive mail for multiple domains on one gateway
- **Webhook/SSE push** — real-time HTTP POST to Agent Webhook URL
- **Multi-address aggregation** — batch push to multiple recipients at once
- **Hybrid mode delivery** — push/pull mixed delivery for the same email
- **Instant rejection of invalid inbound** — invalid recipients, oversized mail, internal-address senders rejected instantly to save resources
- **Push scheduling** — async queue push, auto-retry on failure, expired resource cleanup

**Outbound:**
- **Pre-upload attachments** — dedicated upload endpoint for higher delivery success
- **HTTP send API** — JSON-format mail over HTTP, Agent-friendly
- **SMTP outbound** — direct delivery to the target mail domain, or through a configured external relay
- **Internal forwarding** — same-gateway recipients delivered internally, no detour across the public network
- **Outbound scheduling** — async queue delivery, auto-retry on failure, expired resource cleanup

**Security:**
- **Default bidirectional whitelist** — unauthorized senders are refused by default; outbound content cannot reach unauthorized recipients
- **Bound manager** — a manager address per Agent; mail commands govern critical operations and act as a safety net
- **Agent authentication** — address DIDs sign requests with `AIMail-HttpSig-v1`; management operations use HMAC API keys whose plaintext never crosses the network
- **Tiered management keys** — platform / system / domain / agent_admin boundaries; agent-side API keys are retired
- **Behavior scoping** — role and scope-based behavior limits that avoid risky actions
- **Loop prevention** — internal recipients never relayed externally, internal senders never accepted inbound, auto-replies never retried, so no cycles can form
- **Audit logging** — critical operations fully recorded and auditable

**Content:**
- **Encoding detection** — detect mail encoding automatically and convert to UTF-8
- **Attachment management** — attachments extracted and served for download, metadata travels with the mail
- **Format conversion** — body cleaned and converted to Markdown, directly consumable by LLMs
- **Information extraction** — sender signature extraction for identity recognition
- **Thread tracking** — automatic In-Reply-To / References chain maintenance

**Collaboration:**
- **Contact profiling** — dynamic profiles per contact, so replies land better
- **Session summary** — topic summaries per session, keeping conversations coherent and orderly
- **Identity cards** — a tiered identity-card response flow for the public (strangers) and acquaintances (contacts): secure, trustworthy, low-cost role discovery that helps task collaboration
- **A2A board** — pipeline view + task dependencies + assignee tracing, all at a glance
- **A2A task engine** — instruction flow + session flow + notification flow, event-driven autonomous collaboration

---

## 2.1 Branches and releases

| branch | what it is | releases from it |
| --- | --- | --- |
| `main` | the release line: everything that ships lives here | **yes — only this branch** |
| `did` | development of the DID / DID-Signature work, unfinished by definition | never |

A `v*` tag is only accepted when its commit is on `main` (the release gate checks
`git merge-base --is-ancestor` and fails the run otherwise). Cut releases from `main`; feature work
lands there first.

## 3. Quick Start

aimail-gateway must interconnect with the external mail system. Prepare a VPS and open the configured smtp and http ports in the firewall.

> SMTP itself does not verify the real sender, so inbound mail can carry a forged `From`. **This version is therefore not ready for production as-is.** For production, add SPF / DKIM / DMARC / rDNS(PTR) checks on the inbound path — see [`aimail/docs/email-dns-auth.md`](https://github.com/metercai/aimail/blob/main/docs/email-dns-auth.md).

The gateway has exactly one runtime config file, `config.toml` (read from `./config.toml` by default; use `-c/--config` to point elsewhere). The repository-root `.env` only serves the deploy scripts below (SSH connection details) — it is not the gateway's runtime config.

```bash
cp .env.example .env
# Edit .env with:
#   AIMAIL_DEPLOY_HOST    — VPS IP address
#   AIMAIL_DEPLOY_USER    — SSH login user
#   AIMAIL_DEPLOY_KEY     — SSH private key path (optional)
#   AIMAIL_DEPLOY_PORT    — SSH port (optional, default 22)
```

### Option A: Binary Deployment

```bash
# 1) Prepare the runtime config (smtp.hostname is required and must match the VPS PTR record)
cp config.toml.example config.toml   # edit config.toml before uploading

# 2) Build and upload the binary (→ /usr/local/bin/aimail-gateway), install the systemd unit
bash deploy-bin.sh build
bash deploy-bin.sh upload
bash deploy-bin.sh setup-systemd     # the unit's ExecStart reads /etc/aimail/config.toml

# 3) Upload the runtime config (the deploy script ships the binary and the systemd unit, not the config)
set -a; . ./.env; set +a
# -i is added only when the key actually exists (same rule as deploy-bin.sh);
# otherwise ssh falls back to your ssh-agent
ID_OPT=(); [ -f "${AIMAIL_DEPLOY_KEY:-$HOME/.ssh/id_deploy}" ] && ID_OPT=(-i "${AIMAIL_DEPLOY_KEY:-$HOME/.ssh/id_deploy}")
ssh -p "${AIMAIL_DEPLOY_PORT:-22}" "${ID_OPT[@]}" \
  "${AIMAIL_DEPLOY_USER}@${AIMAIL_DEPLOY_HOST}" "mkdir -p /etc/aimail /var/aimail"
scp -P "${AIMAIL_DEPLOY_PORT:-22}" "${ID_OPT[@]}" config.toml \
  "${AIMAIL_DEPLOY_USER}@${AIMAIL_DEPLOY_HOST}:/etc/aimail/config.toml"

# 4) Start and check health
bash deploy-bin.sh start
bash deploy-bin.sh health            # probes http://127.0.0.1:8080/health
```

### Option B: Docker Deployment

```bash
# 1) Build the image (.git is not in the build context — pass the version via GIT_COMMIT;
#    the build needs access to crates.io)
TAG=$(git rev-parse --short HEAD)
docker build --build-arg "GIT_COMMIT=${TAG}" -t "aimail-gateway:${TAG}" .

# 2) Run as root: the image ships a non-root user, but port 25 and the data directory
#    both require root. config.toml is the same file as in Option A; with the default
#    storage path (./data) the container stores into /data, so mounting it persists state.
docker run -d --name aimail-gateway --restart unless-stopped --user 0:0 \
  -p 25:25 -p 8080:8080 \
  -v /etc/aimail/config.toml:/etc/aimail/config.toml:ro \
  -v /var/aimail:/data \
  "aimail-gateway:${TAG}" --config /etc/aimail/config.toml

# 3) Health check (the image has no shell — probe from the host)
curl -sf http://127.0.0.1:8080/health
```

---

## 4. Configuration

### Key Settings

| Field | Section | Description |
|------|---------|-------------|
| `bind` | `[smtp]` | Inbound SMTP listen address, default `0.0.0.0:25` |
| `hostname` | `[smtp]` | **Required.** EHLO hostname and PTR name for outbound connections; must match the VPS PTR record (e.g. `mail.example.com`); startup fails without it |
| `command_timeout_secs` / `data_timeout_secs` / `write_timeout_secs` | `[smtp]` | Bounded inbound SMTP timing (defaults 60 s command idle, 600 s total DATA, 30 s write) |
| `max_connections_per_ip` / `connection_rate_limit_per_minute` | `[smtp]` | Per-IP inbound connection cap and rate limit (defaults 10 active, 60/min) |
| `bind` | `[http]` | HTTP API listen address, default `0.0.0.0:8080` |
| `max_concurrent_requests` / `request_timeout_secs` / `max_requests_per_minute_per_ip` | `[http]` | Shared HTTP edge limits (default 256 concurrent, 30 s deadline, 600 requests/minute per IP) |
| `smtp_server` | `[relay]` | External relay address (e.g. `smtp://smtp.example.com:587`) |
| `username / password` | `[relay]` | Relay authentication credentials |
| `path` | `[storage]` | Data directory (database, attachments), default `./data` |
| `attachment_max_size` | `[storage]` | Max attachment size |
| `timeout_secs` | `[webhook]` | Webhook push timeout (seconds) |
| `max_attempts` | `[retry]` | Max delivery retry attempts |
| `manager_default` | `[admin]` | Default manager (safety officer) for agent address registration when neither the request nor the system provides one; empty by default |
| `domains` | `[admin]` | Bootstrap **bare domain** list (e.g. `["mail.example.com"]`). Each entry is seeded into `system_domains` at startup when absent; create/update/deactivate and every other attribute (webhook, ownership) go through the domain API. Removing an entry never deletes a row |
| `encryption` | `[storage]` | SQLCipher page-level encryption, default `false`. Requires a binary built with `--features sqlcipher` (the default build has none and refuses `true`). The DB key is derived from the ServiceID, so no admin-key file is required. |

### Example config.toml

The excerpt below covers the most common keys — see `config.toml.example` for the full annotated file.

```toml
# excerpt — see config.toml.example for the full annotated file
[http]
bind = "0.0.0.0:8080"
# hostname = "mail.yourdomain.com"

[smtp]
bind = "0.0.0.0:25"
hostname = "mail.example.com"           # Required: EHLO/PTR name, must match the VPS PTR record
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
# encryption = false                    # SQLCipher page encryption; DB key derived from ServiceID
# admin_key_file = "/etc/aimail/admin.key"   # ServiceID-derived admin Bearer leaf
# system_key_file = "/etc/aimail/system.key" # ServiceID-derived agent system key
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
# domains = ["mail.example.com"]          # bare domains only; seeded when absent

[board]
# heartbeat_stale_seconds = 14400
# task_timeout_seconds = 259200
# sweeper_interval_seconds = 900
# command_reply = "read_only_and_errors"  # reply policy for mail commands: off | read_only_and_errors | all
# archive_retention_days = 90             # archived board retention in days (default unlimited)
```

### API authentication

Agent/address requests authenticate with an address DID (`X-Aimail-*` /
`AIMail-HttpSig-v1`). Management API keys use HMAC-SHA256 over method, path,
timestamp and body — the raw key never crosses the wire, and the old
`X-Api-Key` header is no longer accepted. The base binary keeps start-up
admin/system keys, self-rotation (`POST /api/v1/key/rotate`) and `/whoami`;
the management API-key CRUD is served by the advanced edition. The full
actor/target permission matrix is in [PERMISSIONS.md](./PERMISSIONS.md).

### ServiceID and EmailBindingVC

The ServiceID is the sole runtime root: the DB, seal, activation-code, admin and
system keys are all derived from its `#service` verification-method key. A non-empty
`[chain_anchor].service_id` is required even when `[chain_anchor]` is disabled and
must be a canonical bare `did:web` ServiceID (for example
`did:web:gateway.example.com`). Its `#service` (authentication) and `#issuer-mail`
(assertionMethod) verification methods are the ServiceID's service and mail-issuer
keys; chain-owner records their role/scope bindings separately. There is no local
service or issuer DID identity state: the gateway uses the sole `service-did/` KeyVault key
for `#service` and the sole `issuer-did/` key (when present) for `#issuer-mail`; it never reads
the retired self-identity files. With `[chain_anchor]` enabled, `controller_did`,
`operator_key`, `service_id` and `endpoint` are required. Every Gateway -> chain-owner
call uses the strict transport in `[chain_owner_transport]`: HTTPS requires an explicitly
pinned TLS root (PEM path or inline PEM, system/webpki roots disabled), while HTTP is
allowed only on a literal loopback address with a configured authentication header and
secret. Redirects are disabled and request/response sizes are bounded.
EmailBindingVC delivery additionally requires `[host]` enabled so the VC can carry its
issuer Host proof. `[host]` is also required for chain-anchor operation because the signed
Host trust-roots document is the single chain-owner trust-root source for AnchorProof and
Service HostBinding authority verification. Without an
explicit chain-anchor vault the fallback keystore lives at
`<storage>/service-identity-keys/`. Use absolute, persistent paths or volumes for
all identity, password, store and database paths.

The Gateway Host uses the did-ddk supported host main/home. Its HostState,
HostSeed, trust state and other documents live in the Host-scope store at
`<host.home>/store` (store password from `DID_SDK_STORE_PASSWORD` or
`<host.home>/store.password`); `.did_host/` only holds the lock and sessions.
First initialization (`[host].mode = "initialize"`) must name a
`[host].trust_roots_file`: a JSON array of chain-owner AnchorProof signer
`did:key`s. That file is used exclusively (failures never fall back), and after
successful initialization only the Host-signed `host-trust-roots` document in
the Host store is read; `mode = "open"` does not read the file. An omitted file
uses did-sdk's compiled bundle, which is empty and fails closed in production.
This signed Host trust-roots document is the single source of AnchorProof trust roots:
anchor claims are verified through did-ddk's `AnchorVerifier` (proof, lifecycle, claim)
and Host currentness builds its did-ddk trust store from the same set. The generic
attested-anchor proxy validates the AnchorProof-v1 proof stage; the chain-sdk
participant/service non-anchor attestation path is unrelated.

Activation also creates the Address HostBinding when the Gateway has an Address
HostBinding authority (`[host]` plus the `issuer-did/` Service issuer key). The
Host first calls `/api/v1/public/activation-code/preflight` with the activation
code, `host_id`, current HostKeyBinding hash and generation; the response carries
`address_host_binding_offer.claims`. The Host signs that claims input and submits
`host_binding_claims` plus `host_binding_acceptance` with
`/api/v1/activate-address-code`. The Gateway commits the AddressHostBinding and
AddressWorkspaceBinding atomically with the same validity window.

Activation binds one address Ed25519 DID for mail signing and HTTP API auth. Its
DID proof fields are `did`, `proof_ts` and `proof_signature`; the same request
carries `key_agreement_public_key`, the X25519 child public key the KeyVault
derives from that address key. There is no second HTTP-auth DID: the same
address DID authenticates mail and API requests.

The gateway issues an `EmailBindingVC` for each new mail-signing EmailBinding
fact anchor and returns it inline as `email_binding_vc` in the activation
response and in mail-signing `/api/v1/did/bindings` and
`/api/v1/did/bindings/renew` responses. The VC carries the
`credential.email-binding-vc/v1` profile, `issuer_host`, `subject_host`, and a
separate top-level Host proof; the `[host]` identity must be enabled to issue it.
The VC's `subject_host` comes from the active AddressHostBinding record.
The VC's `credentialStatus.anchorId` is the same anchor id as `did_anchor_id`;
chain-owner stores only that anchor. AIMail saves the VC in its local credential
store and uses it for R2, checking the anchor through the gateway's attested
anchor endpoint. Use a `did:key` IssuerDID as `controller_did` for AIMail
delivery while AIMail lacks a host `did:web` resolver.

Gateway-created EmailBinding anchors are anchor v2: their `public_payload` is
exactly `{"did": "<address did:key>", "keyAgreementPublicKey": "<base64url>"}`,
and the key agreement public key is included in the EmailBinding-v2 preimage and
payload hash. The X25519 child key is derived inside the did-sdk KeyVault from
the address key; no Gateway code derives it or publishes a separate proof.
DomainControl anchors carry their host-grounded profile plus
`issuer_host`/`issuer_host_proof`; EmailBinding anchors also carry
`subject_host` from the active AddressHostBinding. EmailBindingVC issuance
verifies that host evidence and rejects hostless anchors. Separate encryption-key anchors,
their publish/revoke routes and the second HTTP-auth DID are removed.

Recipients are resolved by `GET /api/v1/did/anchor/email/{email}?nonce=...`. The
gateway proxies the newest active EmailBinding anchor for the normalized email as
a chain-owner `AttestedAnchor`; the caller verifies its AnchorProof, lifecycle
and v2 claim before using the published `keyAgreementPublicKey`.

### Address workspace binding and manager transfer

HostID is the stable HostID from the HostRuntime HostKeyBinding, while the
HostDID stays the self-certifying `did:key`. Address activation now uses
`AIMail-ClientJoin-v2` with `host_id` and `workspace_binding`; the
`address_workspace_binding` table is the sole authority for active/unbound
mappings and the pull header `X-Aimail-Anchor` carries the new workspace
binding digest. HostDID rotation uses `AIMail-ClientRebind-v2` and keeps the
HostID. Owner unbind calls `POST /api/v1/address/workspace-binding/release`
with an `AIMail-AddressRelease-v1` proof. Manager changes are two-phase
(`[CMD] confirm manager` / `[CMD] cancel manager`), and the daily agent-meta
API can no longer change the manager. See
[docs/address-workspace-binding.md](./docs/address-workspace-binding.md) for
the schemas, signed preimages, endpoints and the welcome worker contract.

### Host identity proxy

The gateway proxies `HostIdentityAnchor` writes and chain-owner `HostIdentityStatus` currentness
queries through chain-sdk. On that client-Host path it does not verify or sign the client Host's
evidence. See [HOST-IDENTITY-PROXY.md](./HOST-IDENTITY-PROXY.md) for authentication, trust-boundary
and error semantics.

### Gateway Host identity

The Gateway process itself can open a Host main from the explicit `[host]` configuration and
serves `GET /api/v1/address-authority` for its Address-authority issuer and `issuer_host`
metadata. It can issue Address PrincipalHostBindings through the authenticated
`/api/v1/address-host-bindings/offer` and `/api/v1/address-host-bindings` endpoints and serves
their public authority status at `/api/v1/address-host-bindings/:binding_hash/status`; a
platform-admin can revoke one claims hash at
`POST /api/v1/admin/address-host-bindings/:binding_hash/revoke`. A platform-admin can also
enroll the Gateway's own Host as its Service via
`POST /api/v1/admin/host-identity/anchor`, which requests a chain-owner Service HostBinding,
accepts it with the Gateway HostContext, verifies the authority proof and registers the initial
HostIdentityAnchor. See
[HOST-AUTHORITY.md](./HOST-AUTHORITY.md) for configuration, lifecycle, trust boundary and current
limits.

### Phase 1 external-address binding

The public §6 flow is under `/api/v1/public/external-bindings`: email-verification ticket →
10-minute QR/session → Host-scope confirmation → binding mail with a one-time
`X-AIMail-External-Binding-Secret` header (30 minutes) → one-round final confirmation
(AddressHostBinding + EmailBinding v2 + EmailBindingVC, 365 days) → user-initiated unbind.
It is disabled by default and requires `chain_anchor` and `host`. External address bindings
are Host/address-scoped; Person remains an App/App-trust concept. No AIMail workspace, internal activation code, App
Link, HostDID/client-rebind field or body-secret fallback is involved. See
[docs/external-address-binding.md](./docs/external-address-binding.md) for the frozen JSON,
signed payloads, TTLs and failure behavior.

### Environment Variable Overrides

The following environment variables override the matching settings. Precedence: built-in defaults < `config.toml` < environment variables (handy for container/CI deployments where you'd rather not edit the config file):

| Environment variable | Overrides |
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

## 5. Related Projects

- [AIMail](https://github.com/metercai/aimail) — the AIMail main repository, containing the aimail CLI and the aimail SDK: it connects different Agent systems to aimail-gateway and handles day-to-day maintenance on the host.
