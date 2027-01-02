use std::path::PathBuf;

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

/// Full application configuration loaded via: Defaults → TOML → Env Override.
///
/// Environment variables use the prefix `AIMAILGW_`; the supported set is a
/// fixed list (see `apply_env_overrides`), e.g. `AIMAILGW_HTTP_ADDR` → `http.bind`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub smtp: SmtpConfig,
    #[serde(default, alias = "database")]
    pub storage: StorageConfig,
    #[serde(default)]
    pub webhook: WebhookConfig,
    #[serde(default)]
    pub retry: RetryConfig,
    #[serde(default)]
    pub relay: RelayConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub board: BoardConfig,
    /// M3.0b: chain-owner anchor source. Disabled keeps the M2 local-table fallback.
    #[serde(default)]
    pub chain_anchor: ChainAnchorConfig,
    /// M3.1: inbound DID result mode.
    #[serde(default)]
    pub did: DidConfig,
    /// M3 fresh-install policy.
    #[serde(default)]
    pub m3: M3Config,
    /// Gateway process Host identity (main or child session) used for Host proofs.
    #[serde(default)]
    pub host: HostIdentityConfig,
    /// Phase 1 external-address binding. Disabled by default.
    #[serde(default)]
    pub external_bindings: ExternalBindingsConfig,
    /// Strict chain-owner transport trust/authentication configuration.
    #[serde(default)]
    pub chain_owner_transport: ChainOwnerTransportConfig,
    /// Frozen 04 Host lifecycle / retirement fence configuration.
    #[serde(default)]
    pub host_lifecycle: HostLifecycleConfig,
    /// Frozen 04 Gateway address-authority configuration.
    #[serde(default)]
    pub gateway_address_authority: GatewayAddressAuthorityConfig,
}

/// How the Gateway Host main obtains its runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostMode {
    /// Open an already-initialized Host home. Missing/corrupt state fails closed.
    #[default]
    Open,
    /// Explicit one-time initialization of an empty Host home. Fails if state or a seed exists.
    Initialize,
}

/// `[host]` — Gateway process Host identity.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct HostIdentityConfig {
    /// Whether this process runs a Host main/context.
    pub enabled: bool,
    /// Explicit existing host home. Never auto-created or inferred.
    pub home: PathBuf,
    /// Explicit open/initialize mode.
    pub mode: HostMode,
    /// Require an active Address HostBinding (the address Principal's Host-grounded
    /// authorization) in addition to the workspace/membership gate at the send action entry.
    /// Development default is false; production should enable it.
    #[serde(default)]
    pub require_address_host_binding: bool,
    /// Dedicated JSON array of chain-owner AnchorProof trust-root signer `did:key`s
    /// for the Host's first initialization (`mode = "initialize"`). When set, did-sdk
    /// reads exactly this file and never falls back to its compiled bundle; a read,
    /// parse, validation, empty-list or write failure fails initialization. After a
    /// successful write only the signed `host-trust-roots` document in the Host store
    /// is used; `mode = "open"` never reads this file. When empty, did-sdk uses its
    /// compiled bundle (which fails closed when empty).
    #[serde(default)]
    pub trust_roots_file: PathBuf,
}

/// M3 fresh-install policy.
#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
#[serde(default)]
pub struct M3Config {
    /// Require chain-owner as the anchor authority; never read or write M2 local anchor rows.
    pub fresh_install: bool,
}

/// `[external_bindings]` — Phase 1 external-address binding policy.
///
/// The Gateway is the Service/authority for an external Address and binds it
/// to an App Host.
#[derive(Debug, Clone, serde::Deserialize, Default)]
#[serde(default)]
pub struct ExternalBindingsConfig {
    /// Expose the public external-binding flow.
    pub enabled: bool,
}

/// `[chain_owner_transport]` — strict transport for every Gateway -> chain-owner call.
///
/// HTTPS requires at least one explicitly pinned TLS root (file path or inline PEM), with
/// system/webpki roots disabled. HTTP is accepted only for a literal loopback address and
/// requires a non-empty authentication header/secret. Secret values are redacted from Debug.
#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct ChainOwnerTransportConfig {
    /// Path to a PEM file containing the pinned TLS root certificate or bundle.
    pub tls_root_pem_path: PathBuf,
    /// Inline PEM root certificate or bundle. May be used instead of, or in addition to, a file.
    pub tls_root_pem: String,
    /// Loopback authentication header name. Empty or `authorization` means Bearer auth;
    /// any other value is sent as a deployment header with the configured secret value.
    pub loopback_auth_header: String,
    /// Loopback authentication secret. Required for strict loopback HTTP endpoints.
    pub loopback_auth_secret: Option<SecretString>,
}

impl Default for ChainOwnerTransportConfig {
    fn default() -> Self {
        Self {
            tls_root_pem_path: PathBuf::new(),
            tls_root_pem: String::new(),
            loopback_auth_header: "authorization".into(),
            loopback_auth_secret: None,
        }
    }
}

impl std::fmt::Debug for ChainOwnerTransportConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChainOwnerTransportConfig")
            .field("tls_root_pem_path", &self.tls_root_pem_path)
            .field(
                "tls_root_pem",
                &if self.tls_root_pem.is_empty() {
                    ""
                } else {
                    "[REDACTED_PEM]"
                },
            )
            .field("loopback_auth_header", &self.loopback_auth_header)
            .field(
                "loopback_auth_secret",
                &self.loopback_auth_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Effective chain-owner base, preferring the Profile-specific override when configured.
pub fn effective_chain_owner_endpoint(config: &Config) -> &str {
    if config.host_lifecycle.chain_owner_endpoint.trim().is_empty() {
        config.chain_anchor.endpoint.as_str()
    } else {
        config.host_lifecycle.chain_owner_endpoint.as_str()
    }
}

/// Build the validated strict transport config from `[chain_owner_transport]`.
///
/// Secrets are never included in returned errors or logs. The PEM file read is bounded.
pub fn build_chain_owner_transport_config(
    config: &ChainOwnerTransportConfig,
    endpoint: &str,
    timeout_secs: u64,
) -> Result<chain_sdk::profile_host::ProfileHostTransportConfig, String> {
    use chain_sdk::profile_host::{ProfileHostLoopbackAuth, ProfileHostTransportConfig};
    use std::io::Read;

    const MAX_PEM_BYTES: usize = 1024 * 1024;
    let mut transport =
        ProfileHostTransportConfig::new(std::time::Duration::from_secs(timeout_secs));
    if !config.tls_root_pem_path.as_os_str().is_empty() {
        let file = std::fs::File::open(&config.tls_root_pem_path).map_err(|error| {
            format!("chain_owner_transport.tls_root_pem_path cannot be opened: {error}")
        })?;
        let mut pem = Vec::new();
        file.take((MAX_PEM_BYTES + 1) as u64)
            .read_to_end(&mut pem)
            .map_err(|error| {
                format!("chain_owner_transport.tls_root_pem_path read failed: {error}")
            })?;
        if pem.len() > MAX_PEM_BYTES {
            return Err(format!(
                "chain_owner_transport.tls_root_pem_path exceeds {MAX_PEM_BYTES} bytes"
            ));
        }
        if pem.is_empty() {
            return Err("chain_owner_transport.tls_root_pem_path is empty".to_string());
        }
        transport = transport.with_tls_root_pem(pem);
    }
    if !config.tls_root_pem.trim().is_empty() {
        if config.tls_root_pem.len() > MAX_PEM_BYTES {
            return Err(format!(
                "chain_owner_transport.tls_root_pem exceeds {MAX_PEM_BYTES} bytes"
            ));
        }
        transport = transport.with_tls_root_pem(config.tls_root_pem.as_bytes().to_vec());
    }
    if let Some(secret) = config.loopback_auth_secret.as_ref() {
        let secret_value = secret.expose_secret();
        if secret_value.trim().is_empty() {
            return Err("chain_owner_transport.loopback_auth_secret must not be empty".to_string());
        }
        let header = config.loopback_auth_header.trim();
        let auth = if header.is_empty() || header.eq_ignore_ascii_case("authorization") {
            ProfileHostLoopbackAuth::bearer(secret_value.to_string())
        } else {
            ProfileHostLoopbackAuth::deployment_header(header, secret_value.to_string())
        };
        transport = transport.with_loopback_auth(auth);
    }
    transport
        .validate_for_endpoint(endpoint)
        .map_err(|error| format!("chain_owner_transport: {error}"))?;
    Ok(transport)
}

/// `[host_lifecycle]` — Host-only chain-owner currentness, retirement fence and cleanup.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default)]
pub struct HostLifecycleConfig {
    /// Chain-owner base URL. When empty, `[chain_anchor].endpoint` is used.
    pub chain_owner_endpoint: String,
    /// Pinned chain-owner HostProof attestation signer DIDs. Empty fails Profile paths closed.
    pub chain_owner_attestation_signer_dids: Vec<String>,
    /// Bounded chain-owner request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Periodic poll interval in seconds (1..=60 required for Profile use).
    pub poll_interval_secs: u64,
    /// Long-lived stream lifecycle revalidation interval (1..=15 required).
    pub stream_revalidate_secs: u64,
    /// Cleanup rescan interval in seconds.
    pub cleanup_rescan_interval_secs: u64,
    /// Default GatewayAddressEvidence lifetime in seconds (1..=300).
    pub evidence_ttl_secs: u64,
    /// Gateway address-holder HostID for internal mailboxes. Empty means the configured
    /// Gateway process Host, when available.
    pub address_holder_host_id: String,
}

impl Default for HostLifecycleConfig {
    fn default() -> Self {
        Self {
            chain_owner_endpoint: String::new(),
            chain_owner_attestation_signer_dids: Vec::new(),
            request_timeout_secs: 10,
            poll_interval_secs: 15,
            stream_revalidate_secs: 15,
            cleanup_rescan_interval_secs: 60,
            evidence_ttl_secs: 120,
            address_holder_host_id: String::new(),
        }
    }
}

/// `[gateway_address_authority]` — Gateway ServiceIdentity issuer/AnchorProof trust roots.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default)]
pub struct GatewayAddressAuthorityConfig {
    /// Bare did:web Gateway ServiceID. Empty falls back to `[chain_anchor].service_id`.
    pub gateway_service_id: String,
    /// Exact ServiceIdentity issuer verification method. Empty means `<service_id>#issuer-mail`.
    pub issuer_verification_method: String,
    /// Exact configured non-empty issuer scope. Defaults to `mail`.
    pub issuer_scope: String,
    /// Separate pinned chain-owner AnchorProof roots. Never merged with HostProof roots.
    pub chain_owner_anchor_proof_roots: Vec<String>,
}

impl Default for GatewayAddressAuthorityConfig {
    fn default() -> Self {
        Self {
            gateway_service_id: String::new(),
            issuer_verification_method: String::new(),
            issuer_scope: "mail".into(),
            chain_owner_anchor_proof_roots: Vec::new(),
        }
    }
}

/// Inbound DID result mode (M3.1/M3.1b).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DidMode {
    /// Do not compute results; strip external results headers.
    Transparent,
    /// Address attribution only; integrity is delegated (M3.1).
    #[default]
    Verified,
    /// Address attribution plus integrity recomputation (M3.1b).
    Trusted,
}

/// How the envelope RCPT set is compared with the header To∪Cc set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RecipientBinding {
    /// No comparison (default; Bcc/forwarding safe).
    #[default]
    Off,
    /// Record `envelope_mismatch` but do not reject.
    Signal,
    /// Closed-domain operation may reject on mismatch.
    Strict,
}

/// `[did]` — inbound DID result policy.
#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
#[serde(default)]
pub struct DidConfig {
    /// Gateway mode.
    pub mode: DidMode,
    /// Reject on integrity failure only when attribution also passed; default off.
    pub reject_on_integrity_fail: bool,
    /// Envelope recipient binding policy.
    pub recipient_binding: RecipientBinding,
}

/// `[chain_anchor]` — chain-owner anchor client (M3.0b) and shared ServiceID
/// configuration.
///
/// When this section's identity is not configured, the gateway creates a local
/// KeyVault under the storage directory and uses its ServiceID `#service` key as
/// the runtime key root. The same ServiceID is the anchor's service context when
/// chain-owner anchoring is enabled.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default)]
pub struct ChainAnchorConfig {
    /// Enable chain-owner as the anchor authority.
    pub enabled: bool,
    /// chain-owner centralized endpoint.
    pub endpoint: String,
    /// Gateway Issuer participant id registered in chain-owner.
    pub participant_id: u32,
    /// Stable canonical bare did:web ServiceID used for service-scoped anchors.
    pub service_id: String,
    /// Gateway participant controller DID (the semantic anchor issuer). AIMail service
    /// participants use an IssuerDID (`did:key`) or a generic `did:web`.
    pub controller_did: String,
    /// KeyVault scheme (`file-keystore` / `memory-keystore`).
    pub key_vault_scheme: String,
    /// KeyVault directory.
    pub key_vault_path: PathBuf,
    /// Password environment variable.
    pub password_env: String,
    /// Password file.
    pub password_file: PathBuf,
    /// Allow POC password auto-generation.
    pub allow_auto_generate_password: bool,
    /// `chain-account/` operating key id.
    pub operator_key: String,
    /// chain-sdk did-ddk unified store root (also used by the issue-only EmailBindingVC did-sdk).
    pub vc_storage_path: PathBuf,
}

impl Default for ChainAnchorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://127.0.0.1:18080".into(),
            participant_id: 0,
            service_id: String::new(),
            controller_did: String::new(),
            key_vault_scheme: "file-keystore".into(),
            key_vault_path: PathBuf::from("./aimail-gateway-chain-keys"),
            password_env: "AIMAILGW_CHAIN_KEYSTORE_PASSWORD".into(),
            password_file: PathBuf::from("./aimail-gateway-chain-keyvault.password"),
            allow_auto_generate_password: true,
            operator_key: String::new(),
            vc_storage_path: PathBuf::from("./aimail-gateway-chain-vc"),
        }
    }
}

/// [api] — API request-authentication tuning (D9).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// Freshness window for the signed `X-Api-Timestamp`, in seconds (±window).
    /// Default 120 (was a hardcoded 300). Client and server clocks must agree
    /// within ±window — keep both NTP-synchronized, or every request 401s.
    pub signature_window_secs: u64,
    /// When true, verified signatures are remembered for the window and an
    /// exact re-send (same identity + timestamp + method + path) inside the
    /// window is rejected with 409 `replayed`. Default false — window-only
    /// checking (pre-D9 behaviour, tighter window).
    pub replay_protection: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            signature_window_secs: 120,
            replay_protection: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpConfig {
    /// Bind address for the HTTP API server (e.g. "127.0.0.1:3000").
    #[serde(default = "default_http_listen_addr")]
    pub bind: String,
    /// Public hostname for the HTTP API (used for display and logging).
    /// Used by api_endpoint_url() for display and logging.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Hard cap on CONCURRENT SSE streams. `0` = unlimited (not recommended).
    ///
    /// Peak defence: every stream owns its buffers (measured ~43 KB each at 4096 streams), so an
    /// unbounded count turns a reconnect storm into unbounded memory. Beyond the cap the gateway
    /// answers 503 `sse_capacity` and the client backs off (the SDKs already do).
    #[serde(default = "default_max_sse_connections")]
    pub max_sse_connections: usize,
    /// Byte budget for the pending snapshot ONE stream materialises when it (re)connects.
    /// `0` = count-only (20 rows whatever their size — the pre-2026-11-26 behaviour).
    ///
    /// At connect the gateway hands the client the queued mail first, so those bytes are live in
    /// RAM; with 20 rows of up to `smtp.max_message_size` that is unbounded per stream. Whatever
    /// does not fit stays pending and arrives on the next tick, so this is a pacing knob, never a
    /// delivery loss.
    #[serde(default = "default_connect_snapshot_bytes")]
    pub connect_snapshot_bytes: usize,
    /// H-12 global request concurrency cap (all routes, before auth body
    /// buffering).
    #[serde(default = "default_http_max_concurrent_requests")]
    pub max_concurrent_requests: usize,
    /// H-12 total request deadline, including auth-layer body buffering.
    #[serde(default = "default_http_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// H-12 per-IP request budget per fixed one-minute window.
    #[serde(default = "default_http_max_requests_per_minute_per_ip")]
    pub max_requests_per_minute_per_ip: u64,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            bind: default_http_listen_addr(),
            hostname: None,
            max_sse_connections: default_max_sse_connections(),
            connect_snapshot_bytes: default_connect_snapshot_bytes(),
            max_concurrent_requests: default_http_max_concurrent_requests(),
            request_timeout_secs: default_http_request_timeout_secs(),
            max_requests_per_minute_per_ip: default_http_max_requests_per_minute_per_ip(),
        }
    }
}

impl HttpConfig {
    /// Parse `addr` into (host, port).  If no port is specified, defaults to 80.
    ///
    /// Examples:
    ///   "0.0.0.0:8080" → ("0.0.0.0", 8080)
    ///   "0.0.0.0"      → ("0.0.0.0", 80)
    ///   "127.0.0.1"    → ("127.0.0.1", 80)
    pub fn parsed_bind(&self) -> (&str, u16) {
        if let Some((host, port_str)) = self.bind.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host, port);
            }
        }
        (&self.bind, 80)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SmtpConfig {
    #[serde(default = "default_smtp_listen_addr")]
    pub bind: String,
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,
    #[serde(default = "default_channel_capacity")]
    pub channel_capacity: usize,
    /// EHLO/HELO hostname for outbound connections and SMTP banner.
    /// Should match the PTR record (e.g. "aimail.token.tm") for deliverability.
    /// Default: system hostname (or "aimail-relay").
    #[serde(default)]
    pub hostname: Option<String>,
    /// Maximum concurrent SMTP connections. (default: 100)
    #[serde(default = "default_smtp_max_connections")]
    pub max_connections: usize,
    /// Hard cap on a single outbound SMTP delivery attempt, in seconds.
    /// Head-of-line protection: the scheduler is a single task, so one slow or
    /// unreachable MX must not be able to occupy the delivery path forever.
    /// (default: 30)
    #[serde(default = "default_delivery_timeout_secs")]
    pub delivery_timeout_secs: u64,
    /// Maximum number of outbound deliveries running concurrently. The
    /// scheduler awaits nothing long anymore (see `delivery_timeout_secs`),
    /// but a burst of slow targets would still serialise; this bounds how
    /// many run in parallel. (default: 4)
    #[serde(default = "default_max_concurrent_deliveries")]
    pub max_concurrent_deliveries: usize,
    /// Idle timeout, in seconds, while waiting for one inbound SMTP command
    /// line (H-09). Also bounds each DATA-phase read between lines; the total
    /// DATA deadline is governed by `data_timeout_secs`. (default: 60)
    #[serde(default = "default_smtp_command_timeout_secs")]
    pub command_timeout_secs: u64,
    /// Total wall-clock deadline, in seconds, for one inbound DATA phase
    /// (H-09). A slow-drip sender that keeps each line under the idle
    /// timeout is still cut off with 421 once this budget expires.
    /// (default: 600)
    #[serde(default = "default_smtp_data_timeout_secs")]
    pub data_timeout_secs: u64,
    /// Socket write timeout, in seconds, for inbound SMTP responses (H-09).
    /// Prevents a client that stops reading from blocking a server thread
    /// forever. (default: 30)
    #[serde(default = "default_smtp_write_timeout_secs")]
    pub write_timeout_secs: u64,
    /// Maximum simultaneous inbound SMTP connections from one peer IP
    /// (H-09). (default: 10)
    #[serde(default = "default_smtp_max_connections_per_ip")]
    pub max_connections_per_ip: usize,
    /// Maximum inbound SMTP connection attempts from one peer IP per
    /// 60-second window (H-09). (default: 60)
    #[serde(default = "default_smtp_connection_rate_limit_per_minute")]
    pub connection_rate_limit_per_minute: usize,
}

impl SmtpConfig {
    /// Parse `bind` into (host, port). If no port is specified, defaults to 25
    /// (the published SMTP protocol contract).
    ///
    /// Examples:
    ///   "127.0.0.1:12526" → ("127.0.0.1", 12526)
    ///   "127.0.0.1"       → ("127.0.0.1", 25)
    pub fn parsed_bind(&self) -> (&str, u16) {
        if let Some((host, port_str)) = self.bind.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host, port);
            }
        }
        (&self.bind, 25)
    }
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            bind: default_smtp_listen_addr(),
            max_message_size: default_max_message_size(),
            channel_capacity: default_channel_capacity(),
            hostname: None,
            max_connections: default_smtp_max_connections(),
            delivery_timeout_secs: default_delivery_timeout_secs(),
            max_concurrent_deliveries: default_max_concurrent_deliveries(),
            command_timeout_secs: default_smtp_command_timeout_secs(),
            data_timeout_secs: default_smtp_data_timeout_secs(),
            write_timeout_secs: default_smtp_write_timeout_secs(),
            max_connections_per_ip: default_smtp_max_connections_per_ip(),
            connection_rate_limit_per_minute: default_smtp_connection_rate_limit_per_minute(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageConfig {
    /// SQLite database file path.
    #[serde(default = "default_storage_dir")]
    pub path: PathBuf,
    #[serde(default = "default_db_pool_size")]
    pub pool_size: u32,
    #[serde(default = "default_encryption_enabled")]
    pub encryption: bool,
    /// Platform admin API-key file location (a ServiceID-derived Bearer leaf).
    ///
    /// In production point it **outside** the DB directory (e.g. `/etc/aimail/admin.key`, 0600 root): it is the administrative Bearer leaf
    /// (derived from the ServiceID, never a root); sharing the DB directory means any directory-level backup leaks that administrative credential.
    /// When unset, the historical location `<db_path>.admin_key` is kept (tests/CI only).
    #[serde(default)]
    pub admin_key_file: Option<PathBuf>,
    /// Agent-side integration key file (2026-09-26).
    ///
    /// Separate from `admin_key_file` by design: the bootstrap admin key stays on the gateway
    /// side (a ServiceID-derived Bearer leaf, not the deployment root), while this SYSTEM-scoped
    /// key is what an agent host uses to integrate
    /// (`aimail install -k`). Same hardening advice as the admin key: keep it out of the DB
    /// directory (0600). Unset ⇒ `<storage dir>/<bootstrap system id>.system.key`.
    #[serde(default)]
    pub system_key_file: Option<PathBuf>,
    #[serde(default = "default_attachment_max_size")]
    pub attachment_max_size: usize,
    #[serde(default = "default_attachment_lifetime_hours")]
    pub attachment_lifetime_hours: u32,
    #[serde(default)]
    pub attachment_allowed_types: Vec<String>,
    #[serde(default = "default_attachment_max_count")]
    pub attachment_max_attachments: usize,
}

fn default_encryption_enabled() -> bool {
    false
}

impl StorageConfig {
    pub fn db_path(&self) -> PathBuf {
        self.path.join("aimail.db")
    }

    pub fn attachments_dir(&self) -> PathBuf {
        self.path.join("attachments")
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: default_storage_dir(),
            pool_size: default_db_pool_size(),
            encryption: false,
            system_key_file: None,
            attachment_max_size: default_attachment_max_size(),
            attachment_lifetime_hours: default_attachment_lifetime_hours(),
            attachment_allowed_types: Vec::new(),
            attachment_max_attachments: default_attachment_max_count(),
            admin_key_file: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookConfig {
    /// HTTP request timeout per webhook call, in seconds.
    #[serde(default = "default_webhook_timeout")]
    pub timeout_secs: u64,

    /// Max age of pending deliveries before cleanup, in hours.
    /// Pull-mode deliveries older than this are deleted.
    /// Default: 72 (3 days).
    #[serde(default = "default_pending_ttl_hours")]
    pub pending_ttl_hours: u64,
    /// D3: allow webhook delivery to loopback / private / link-local / ULA /
    /// 0.0.0.0 targets. Default false (blind-SSRF defence); open it for a
    /// single-machine private deployment. Applies at BOTH registration and
    /// delivery time (a domain that rebinds to a private IP is still refused
    /// while this is false).
    #[serde(default)]
    pub allow_private_targets: bool,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            timeout_secs: default_webhook_timeout(),
            pending_ttl_hours: default_pending_ttl_hours(),
            allow_private_targets: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RetryConfig {
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_initial_backoff")]
    pub initial_backoff_secs: u64,
    #[serde(default = "default_multiplier")]
    pub multiplier: u64,
    #[serde(default = "default_max_backoff")]
    pub max_backoff_secs: u64,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_batch_size")]
    pub batch_size: i32,
    /// Gateway-level duplicate-send suppression window, in seconds.
    /// An identical (sender, to, cc, subject, body) send within this
    /// window is rejected with 409 — regardless of which client made the
    /// call. 0 disables dedup.
    #[serde(default = "default_send_dedupe_window")]
    pub send_dedupe_window_secs: u64,
    /// Seconds an email may sit in `readying` before Flow 0 treats it as a
    /// crash orphan (process died between insert and trigger claim, or the
    /// trigger was dropped by a full channel).
    ///
    /// The legitimate preparation window is ~50-100ms (attachment save loop
    /// for SMTP inbound; a few local DB ops for API paths), so the default
    /// of 30 is a 300x margin. Lowering it risks sweeping an in-flight SMTP
    /// attachment save (which would re-introduce the early-delivery race the
    /// state machine eliminates).
    ///
    /// The sweep (`sweep_stuck_readying`) then discriminates per record —
    /// there is no dead-letter queue:
    ///   A: attachments JSON present → payload complete → flipped back to
    ///      `ready` (the next tick delivers it);
    ///   B: JSON missing but attachment meta rows exist → the save loop was
    ///      interrupted mid-way → the email and its partial files are
    ///      discarded (never delivered with a broken attachment set);
    ///   C: no attachments and no meta rows → plain crash orphan → flipped
    ///      back to `ready`.
    #[serde(default = "default_readying_stuck_secs")]
    pub readying_stuck_secs: i64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: default_max_attempts(),
            initial_backoff_secs: default_initial_backoff(),
            multiplier: default_multiplier(),
            max_backoff_secs: default_max_backoff(),
            poll_interval_secs: default_poll_interval(),
            batch_size: default_batch_size(),
            send_dedupe_window_secs: default_send_dedupe_window(),
            readying_stuck_secs: default_readying_stuck_secs(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayConfig {
    pub smtp_server: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Custom DNS server address (host:port) for the shared DNS resolver.
    /// Takes precedence over system /etc/resolv.conf.
    /// Override precedence: mx_dns_override > dns_server > resolv.conf
    #[serde(default)]
    pub dns_server: Option<String>,
    #[serde(default = "default_auto_reply_subject_prefix")]
    pub auto_reply_subject_prefix: String,
    #[serde(default = "default_auto_reply_body")]
    pub auto_reply_body: Option<String>,
    /// NDR bounce correlation window (seconds). Emails stay in "delivered" status
    /// for this long before being finalized to "completed". Default: 7200s (2h).
    #[serde(default = "default_delivery_window")]
    pub delivery_window_secs: u64,
    /// MX DNS overrides for direct delivery mode (domain -> host:port).
    /// Only used when relay.smtp_server is empty (direct MX mode).
    #[serde(default)]
    pub mx_dns_override: Option<std::collections::HashMap<String, String>>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            smtp_server: None,
            username: None,
            password: None,
            dns_server: None,
            auto_reply_subject_prefix: default_auto_reply_subject_prefix(),
            auto_reply_body: default_auto_reply_body(),
            delivery_window_secs: default_delivery_window(),
            mx_dns_override: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub file: Option<PathBuf>,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            file: None,
        }
    }
}

/// Owner contact email exposed via the /health endpoint.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AdminConfig {
    /// Contact email address of the service owner/operator.
    #[serde(default)]
    pub email: Option<String>,
    /// Global default manager for agent address registration, read from the
    /// config file. Empty (default) = no config-level default; the server then
    /// falls back to the per-system default and, if still empty, registers the
    /// address without a manager row.
    #[serde(default)]
    pub manager_default: Option<String>,
    /// Bootstrap domain list — bare domain names only (e.g. "mail.example.com").
    /// Each entry is seeded into `system_domains` at startup when absent; the
    /// runtime domain API remains authoritative for create/update/deactivate,
    /// and every other domain attribute (webhook, ownership, …) is set through
    /// that API. Removing an entry here never deletes a DB row.
    #[serde(default)]
    pub domains: Vec<String>,
}

// ── Load: Defaults → TOML → Env Override ─────────────────────────────

/// Load configuration from a TOML file, then overlay `AIMAILGW_*` env vars.
///
/// Precedence (lowest → highest): struct defaults → TOML file → environment variables.
pub fn load(path: &str) -> Result<Config, crate::core::errors::AppError> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        crate::core::errors::AppError::Config(format!("failed to read config {}: {}", path, e))
    })?;

    let mut config: Config = toml::from_str(&content).map_err(|e| {
        crate::core::errors::AppError::Config(format!("failed to parse config {}: {}", path, e))
    })?;

    // Apply environment variable overrides (AIMAILGW_* prefix)
    apply_env_overrides(&mut config);

    // Runtime validation — fail fast on invalid config
    config.validate()?;

    Ok(config)
}

impl Config {
    /// Validate critical config values at startup. Returns errors for zero/invalid parameters.
    pub fn validate(&self) -> Result<(), crate::core::errors::AppError> {
        let mut errors: Vec<String> = Vec::new();

        if self.retry.max_attempts == 0 {
            errors.push(
                "retry.max_attempts must be > 0 (set to 0 → immediate exhaustion)".to_string(),
            );
        }
        if self.retry.initial_backoff_secs == 0 {
            errors.push("retry.initial_backoff_secs must be > 0".to_string());
        }
        if self.retry.multiplier == 0 {
            errors.push("retry.multiplier must be > 0".to_string());
        }
        if self.retry.batch_size <= 0 {
            errors.push("retry.batch_size must be > 0".to_string());
        }
        if self.retry.poll_interval_secs == 0 {
            errors.push("retry.poll_interval_secs must be > 0".to_string());
        }
        if self.webhook.timeout_secs == 0 {
            errors.push("webhook.timeout_secs must be > 0".to_string());
        }
        if self.smtp.delivery_timeout_secs == 0 {
            errors.push("smtp.delivery_timeout_secs must be > 0".to_string());
        }
        if self.smtp.max_concurrent_deliveries == 0 {
            errors.push("smtp.max_concurrent_deliveries must be > 0".to_string());
        }
        if self.webhook.pending_ttl_hours == 0 {
            errors.push("webhook.pending_ttl_hours must be > 0".to_string());
        }
        if self.storage.pool_size == 0 {
            errors.push("storage.pool_size must be > 0".to_string());
        }
        if self.m3.fresh_install && !self.chain_anchor.enabled {
            errors.push(
                "m3.fresh_install requires [chain_anchor] enabled (no M2 local anchor authority)"
                    .to_string(),
            );
        }
        if self.host.enabled && self.host.home.as_os_str().is_empty() {
            errors.push("host.home is required when [host].enabled = true".to_string());
        }
        if !self.chain_anchor.service_id.trim().is_empty() {
            if let Err(error) = chain_sdk::validate_service_id(self.chain_anchor.service_id.trim())
            {
                errors.push(format!(
                    "chain_anchor.service_id must be a canonical bare did:web ServiceID: {error}"
                ));
            }
        }
        if self.chain_anchor.enabled {
            for (field, value) in [
                ("controller_did", self.chain_anchor.controller_did.as_str()),
                ("operator_key", self.chain_anchor.operator_key.as_str()),
                ("service_id", self.chain_anchor.service_id.as_str()),
                ("endpoint", self.chain_anchor.endpoint.as_str()),
            ] {
                if value.trim().is_empty() {
                    errors.push(format!(
                        "chain_anchor.{field} is required when [chain_anchor].enabled = true"
                    ));
                }
            }
        }
        // Every chain-owner call runs through the strict transport. Validate configuration at
        // startup so missing pins/loopback auth cannot fall back to an unpinned client.
        if self.chain_anchor.enabled {
            if let Err(error) = build_chain_owner_transport_config(
                &self.chain_owner_transport,
                &self.chain_anchor.endpoint,
                self.host_lifecycle.request_timeout_secs,
            ) {
                errors.push(error);
            }
        }
        if self.smtp.max_connections == 0 {
            errors.push("smtp.max_connections must be > 0".to_string());
        }
        if self.smtp.command_timeout_secs == 0 {
            errors.push("smtp.command_timeout_secs must be > 0".to_string());
        }
        if self.smtp.data_timeout_secs == 0 {
            errors.push("smtp.data_timeout_secs must be > 0".to_string());
        }
        if self.smtp.write_timeout_secs == 0 {
            errors.push("smtp.write_timeout_secs must be > 0".to_string());
        }
        if self.smtp.max_connections_per_ip == 0 {
            errors.push("smtp.max_connections_per_ip must be > 0".to_string());
        }
        if self.smtp.connection_rate_limit_per_minute == 0 {
            errors.push("smtp.connection_rate_limit_per_minute must be > 0".to_string());
        }
        if self.smtp.channel_capacity == 0 {
            errors.push("smtp.channel_capacity must be > 0".to_string());
        }
        if self.relay.delivery_window_secs == 0 {
            errors.push("relay.delivery_window_secs must be > 0".to_string());
        }
        if self.api.signature_window_secs == 0 {
            errors.push("api.signature_window_secs must be > 0".to_string());
        }
        if self.http.max_concurrent_requests == 0 {
            errors.push("http.max_concurrent_requests must be > 0".to_string());
        }
        if self.http.request_timeout_secs == 0 {
            errors.push("http.request_timeout_secs must be > 0".to_string());
        }
        if self.http.max_requests_per_minute_per_ip == 0 {
            errors.push("http.max_requests_per_minute_per_ip must be > 0".to_string());
        }

        // ── Profile 04 lifecycle and authority bounds ────────────
        if self.host_lifecycle.request_timeout_secs == 0
            || self.host_lifecycle.request_timeout_secs > 300
        {
            errors.push("host_lifecycle.request_timeout_secs must be in 1..=300".to_string());
        }
        if self.host_lifecycle.poll_interval_secs == 0
            || self.host_lifecycle.poll_interval_secs > 60
        {
            errors.push("host_lifecycle.poll_interval_secs must be in 1..=60".to_string());
        }
        if self.host_lifecycle.stream_revalidate_secs == 0
            || self.host_lifecycle.stream_revalidate_secs > 15
        {
            errors.push("host_lifecycle.stream_revalidate_secs must be in 1..=15".to_string());
        }
        if self.host_lifecycle.cleanup_rescan_interval_secs < 5
            || self.host_lifecycle.cleanup_rescan_interval_secs > 300
        {
            errors
                .push("host_lifecycle.cleanup_rescan_interval_secs must be in 5..=300".to_string());
        }
        if self.host_lifecycle.evidence_ttl_secs == 0 || self.host_lifecycle.evidence_ttl_secs > 300
        {
            errors.push("host_lifecycle.evidence_ttl_secs must be in 1..=300".to_string());
        }
        if !self.host_lifecycle.address_holder_host_id.trim().is_empty()
            && !crate::core::client::valid_host_id(
                self.host_lifecycle.address_holder_host_id.trim(),
            )
        {
            errors.push("host_lifecycle.address_holder_host_id must be a valid HostID".to_string());
        }
        if !self
            .gateway_address_authority
            .gateway_service_id
            .trim()
            .is_empty()
        {
            if let Err(error) = chain_sdk::validate_service_id(
                self.gateway_address_authority.gateway_service_id.trim(),
            ) {
                errors.push(format!(
                    "gateway_address_authority.gateway_service_id must be a canonical bare did:web ServiceID: {error}"
                ));
            }
        }
        if self
            .gateway_address_authority
            .issuer_scope
            .trim()
            .is_empty()
        {
            errors.push("gateway_address_authority.issuer_scope must not be empty".to_string());
        }

        // ── Admin bootstrap domains ──────────────────────────────
        let mut seen_domains = std::collections::HashSet::new();
        for (i, raw) in self.admin.domains.iter().enumerate() {
            match crate::core::api::activation::normalize_bare_domain(raw) {
                Some(norm) => {
                    if !seen_domains.insert(norm.clone()) {
                        errors.push(format!("admin.domains[{i}] '{norm}' is duplicated"));
                    }
                }
                None => errors.push(format!(
                    "admin.domains[{i}] '{raw}' must be a bare domain (contains '.', no '@' or spaces)"
                )),
            }
        }

        // ── Required fields ──────────────────────────────────────
        if self.smtp.hostname.is_none() {
            errors.push(
                "smtp.hostname is required — set the EHLO/HELO hostname for mail delivery \
                 (e.g. smtp.hostname = \"mail.example.com\")"
                    .to_string(),
            );
        }

        if !errors.is_empty() {
            let msg = errors.join("\n  - ");
            return Err(crate::core::errors::AppError::Config(format!(
                "Invalid configuration:\n  - {}",
                msg
            )));
        }

        Ok(())
    }

    /// Fixed system auto-reply / system-mail sender identity:
    /// `noreply@{smtp.hostname}`.
    ///
    /// This is NOT a registered mailbox — it is the sender used for all
    /// system-generated mail (welcome, unregistered-addr notice, filtered
    /// notice, exhaustion auto-reply/notice, bounce notice). Fixed by
    /// design (not configurable): a stable, non-user sender that agents
    /// recognize as system mail and must not reply-loop on.
    ///
    /// `smtp.hostname` is a required field (enforced in `validate`), so the
    /// fallback to `noreply@aimail-relay` only exists for pre-validation
    /// test configs.
    pub fn system_sender(&self) -> String {
        let domain = self
            .smtp
            .hostname
            .as_deref()
            .filter(|h| !h.trim().is_empty())
            .unwrap_or("aimail-relay");
        format!("noreply@{}", domain)
    }
}

/// Apply `AIMAILGW_*` environment variable overrides to the config.
///
/// Mapping convention:
/// - `AIMAILGW_HTTP_ADDR` → `http.bind`
/// - `AIMAILGW_SMTP_ADDR` → `smtp.bind` (alias: listen_addr)
fn apply_env_overrides(config: &mut Config) {
    // ── Core external resources (bind address, upstream services) ──
    // HTTP
    if let Ok(v) = std::env::var("AIMAILGW_HTTP_ADDR") {
        if !v.is_empty() {
            config.http.bind = v;
        }
    }

    // SSE peak-defence knobs (also settable in `[http]`): an operator must be able to tighten
    // them at deploy time without editing the file.
    if let Ok(v) = std::env::var("AIMAILGW_MAX_SSE_CONNECTIONS") {
        if let Ok(n) = v.trim().parse::<usize>() {
            config.http.max_sse_connections = n;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_CONNECT_SNAPSHOT_BYTES") {
        if let Ok(n) = v.trim().parse::<usize>() {
            config.http.connect_snapshot_bytes = n;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_HTTP_MAX_CONCURRENT_REQUESTS") {
        if let Ok(n) = v.trim().parse::<usize>() {
            config.http.max_concurrent_requests = n;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_HTTP_REQUEST_TIMEOUT_SECS") {
        if let Ok(n) = v.trim().parse::<u64>() {
            config.http.request_timeout_secs = n;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_HTTP_MAX_REQUESTS_PER_MINUTE_PER_IP") {
        if let Ok(n) = v.trim().parse::<u64>() {
            config.http.max_requests_per_minute_per_ip = n;
        }
    }

    // SMTP
    if let Ok(v) = std::env::var("AIMAILGW_SMTP_ADDR") {
        if !v.is_empty() {
            config.smtp.bind = v;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_SMTP_COMMAND_TIMEOUT_SECS") {
        if let Ok(n) = v.trim().parse::<u64>() {
            config.smtp.command_timeout_secs = n;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_SMTP_DATA_TIMEOUT_SECS") {
        if let Ok(n) = v.trim().parse::<u64>() {
            config.smtp.data_timeout_secs = n;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_SMTP_WRITE_TIMEOUT_SECS") {
        if let Ok(n) = v.trim().parse::<u64>() {
            config.smtp.write_timeout_secs = n;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_SMTP_MAX_CONNECTIONS_PER_IP") {
        if let Ok(n) = v.trim().parse::<usize>() {
            config.smtp.max_connections_per_ip = n;
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_SMTP_CONNECTION_RATE_LIMIT_PER_MINUTE") {
        if let Ok(n) = v.trim().parse::<usize>() {
            config.smtp.connection_rate_limit_per_minute = n;
        }
    }

    // Database
    if let Ok(v) = std::env::var("AIMAILGW_STORAGE_PATH") {
        if !v.is_empty() {
            config.storage.path = PathBuf::from(v);
        }
    }

    // Relay (upstream SMTP)
    if let Ok(v) = std::env::var("AIMAILGW_RELAY_SMTP_SERVER") {
        if !v.is_empty() {
            config.relay.smtp_server = Some(v);
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_RELAY_USERNAME") {
        if !v.is_empty() {
            config.relay.username = Some(v);
        }
    }
    if let Ok(v) = std::env::var("AIMAILGW_RELAY_PASSWORD") {
        if !v.is_empty() {
            config.relay.password = Some(v);
        }
    }

    // Logging
    if let Ok(v) = std::env::var("AIMAILGW_LOGGING_LEVEL") {
        if !v.is_empty() {
            config.logging.level = v;
        }
    }
}

fn default_http_listen_addr() -> String {
    "0.0.0.0:8080".to_string()
}

fn default_smtp_listen_addr() -> String {
    "0.0.0.0:25".to_string()
}

fn default_storage_dir() -> PathBuf {
    PathBuf::from("./data")
}

fn default_db_pool_size() -> u32 {
    25
}

/// Default cap on concurrent SSE streams: sized for a 2 vCPU / 2 GB instance (~4096 × 43 KB).
fn default_max_sse_connections() -> usize {
    4096
}

/// Default per-stream connect snapshot budget: 32 KiB ≈ 2–3 ordinary mails.
fn default_connect_snapshot_bytes() -> usize {
    32 * 1024
}

fn default_http_max_concurrent_requests() -> usize {
    256
}

fn default_http_request_timeout_secs() -> u64 {
    30
}

fn default_http_max_requests_per_minute_per_ip() -> u64 {
    600
}

fn default_max_message_size() -> usize {
    10 * 1024 * 1024
}

/// Cap on concurrent outbound deliveries. See `SmtpConfig::max_concurrent_deliveries`.
fn default_max_concurrent_deliveries() -> usize {
    4
}

/// Hard timeout (seconds) for a single outbound SMTP delivery. See `SmtpConfig::delivery_timeout_secs`.
fn default_delivery_timeout_secs() -> u64 {
    30
}

fn default_webhook_timeout() -> u64 {
    10
}

fn default_pending_ttl_hours() -> u64 {
    72
}

fn default_max_attempts() -> u32 {
    3
}

fn default_initial_backoff() -> u64 {
    5
}

fn default_max_backoff() -> u64 {
    300
}

fn default_poll_interval() -> u64 {
    5
}

fn default_batch_size() -> i32 {
    50
}

fn default_send_dedupe_window() -> u64 {
    600
}

fn default_readying_stuck_secs() -> i64 {
    30
}

fn default_auto_reply_subject_prefix() -> String {
    "[Auto-Reply] ".to_string()
}

fn default_auto_reply_body() -> Option<String> {
    Some(
        "This is an automated message from the aimail system. \
         The delivery could not be completed after all retry attempts. \
         For assistance, please contact your service administrator."
            .to_string(),
    )
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_channel_capacity() -> usize {
    1000
}

fn default_multiplier() -> u64 {
    2
}

fn default_attachment_max_size() -> usize {
    20 * 1024 * 1024 // 20 MB
}

fn default_attachment_lifetime_hours() -> u32 {
    720
}

fn default_attachment_max_count() -> usize {
    5
}

fn default_smtp_max_connections() -> usize {
    100
}

fn default_smtp_command_timeout_secs() -> u64 {
    60
}

fn default_smtp_data_timeout_secs() -> u64 {
    600
}

fn default_smtp_write_timeout_secs() -> u64 {
    30
}

fn default_smtp_max_connections_per_ip() -> usize {
    10
}

fn default_smtp_connection_rate_limit_per_minute() -> usize {
    60
}

fn default_delivery_window() -> u64 {
    7200
}

#[derive(Debug, Clone, Deserialize)]
pub struct BoardConfig {
    #[serde(default = "default_heartbeat_stale")]
    pub heartbeat_stale_seconds: u64,
    #[serde(default = "default_task_timeout")]
    pub task_timeout_seconds: u64,
    #[serde(default = "default_sweeper_interval")]
    pub sweeper_interval_seconds: u64,
    pub archive_retention_days: Option<u64>,
    /// Command result reply (0+B): off | read_only_and_errors (default) | all
    #[serde(default = "default_command_reply")]
    pub command_reply: String,
    /// D8: lazy-migration window for legacy plaintext board tokens. While
    /// `true` (default), rows still stored as plaintext keep working and are
    /// re-written as `sha256(token + salt)` on first use. Flip to `false` to
    /// hard-reject any not-yet-migrated plaintext row (401, forcing re-invite).
    #[serde(default = "default_allow_plaintext_board_tokens")]
    pub allow_plaintext_board_tokens: bool,
}

impl Default for BoardConfig {
    fn default() -> Self {
        Self {
            heartbeat_stale_seconds: default_heartbeat_stale(),
            task_timeout_seconds: default_task_timeout(),
            sweeper_interval_seconds: default_sweeper_interval(),
            archive_retention_days: None,
            command_reply: default_command_reply(),
            allow_plaintext_board_tokens: default_allow_plaintext_board_tokens(),
        }
    }
}

fn default_allow_plaintext_board_tokens() -> bool {
    true
}

fn default_command_reply() -> String {
    "read_only_and_errors".to_string()
}

fn default_heartbeat_stale() -> u64 {
    14400
}
fn default_task_timeout() -> u64 {
    259200
}
fn default_sweeper_interval() -> u64 {
    900
}

#[cfg(test)]
mod smtp_delivery_timeout_tests {
    use super::*;

    /// Existing configs (without the new key) must still load and take the default 30s - a production config.toml is a long-lived hand-maintained file,
    /// and a new serde field missing its default would fail startup immediately.
    #[test]
    fn defaults_when_key_absent() {
        let s: SmtpConfig = toml::from_str("").expect("SmtpConfig must load from empty table");
        assert_eq!(s.delivery_timeout_secs, 30, "default must be 30s");
        assert_eq!(SmtpConfig::default().delivery_timeout_secs, 30);
    }

    #[test]
    fn h09_timeout_and_per_ip_defaults_are_positive() {
        let s: SmtpConfig = toml::from_str("").expect("load");
        assert_eq!(s.command_timeout_secs, 60);
        assert_eq!(s.data_timeout_secs, 600);
        assert_eq!(s.write_timeout_secs, 30);
        assert_eq!(s.max_connections_per_ip, 10);
        assert_eq!(s.connection_rate_limit_per_minute, 60);
        let d = SmtpConfig::default();
        assert_eq!(d.command_timeout_secs, 60);
        assert_eq!(d.data_timeout_secs, 600);
        assert_eq!(d.write_timeout_secs, 30);
        assert_eq!(d.max_connections_per_ip, 10);
        assert_eq!(d.connection_rate_limit_per_minute, 60);
    }

    #[test]
    fn h09_configurable() {
        let s: SmtpConfig = toml::from_str(
            "command_timeout_secs = 5\ndata_timeout_secs = 20\nwrite_timeout_secs = 7\nmax_connections_per_ip = 3\nconnection_rate_limit_per_minute = 9",
        )
        .expect("load");
        assert_eq!(s.command_timeout_secs, 5);
        assert_eq!(s.data_timeout_secs, 20);
        assert_eq!(s.write_timeout_secs, 7);
        assert_eq!(s.max_connections_per_ip, 3);
        assert_eq!(s.connection_rate_limit_per_minute, 9);
    }

    #[test]
    fn h09_zero_values_are_rejected_by_validation() {
        for (key, value) in [
            ("command_timeout_secs", 0),
            ("data_timeout_secs", 0),
            ("write_timeout_secs", 0),
            ("max_connections_per_ip", 0),
            ("connection_rate_limit_per_minute", 0),
        ] {
            let cfg: Config = toml::from_str(&format!(
                "[storage]\npath = \"/tmp/x.db\"\n[smtp]\nhostname = \"gw.example\"\n{key} = {value}\n"
            ))
            .expect("Config parse");
            let err = cfg.validate().expect_err("zero value must be rejected");
            let msg = format!("{err}");
            assert!(msg.contains(&format!("smtp.{key}")), "got {msg}");
        }
    }

    #[test]
    fn concurrency_defaults_to_4_and_is_configurable() {
        let s: SmtpConfig = toml::from_str("").expect("load");
        assert_eq!(s.max_concurrent_deliveries, 4);
        let s2: SmtpConfig = toml::from_str("max_concurrent_deliveries = 8").expect("load");
        assert_eq!(s2.max_concurrent_deliveries, 8);
    }

    #[test]
    fn zero_concurrency_is_rejected_by_validation() {
        let cfg: Config = toml::from_str(
            r#"
[storage]
path = "/tmp/x.db"
[smtp]
max_concurrent_deliveries = 0
"#,
        )
        .expect("Config parse");
        let err = cfg
            .validate()
            .expect_err("zero concurrency must be rejected");
        let msg = format!("{err}");
        assert!(msg.contains("smtp.max_concurrent_deliveries"), "got {msg}");
    }

    #[test]
    fn is_configurable() {
        let s: SmtpConfig = toml::from_str("delivery_timeout_secs = 7").expect("load");
        assert_eq!(s.delivery_timeout_secs, 7);
    }

    /// 0 = "no timeout" => must be rejected by validation (otherwise head-of-line blocking resurfaces).
    #[test]
    fn zero_is_rejected_by_validation() {
        let toml_src = r#"
[storage]
path = "/tmp/x.db"
[smtp]
delivery_timeout_secs = 0
"#;
        let cfg: Config = toml::from_str(toml_src).expect("Config parse");
        let err = cfg
            .validate()
            .expect_err("zero delivery timeout must be rejected");
        let msg = format!("{err}");
        assert!(msg.contains("smtp.delivery_timeout_secs"), "got {msg}");
    }

    #[test]
    fn smtp_parsed_bind_with_explicit_port() {
        let c = SmtpConfig {
            bind: "127.0.0.1:12526".to_string(),
            ..SmtpConfig::default()
        };
        assert_eq!(c.parsed_bind(), ("127.0.0.1", 12526));
    }

    #[test]
    fn smtp_parsed_bind_without_port_defaults_25() {
        let c = SmtpConfig {
            bind: "127.0.0.1".to_string(),
            ..SmtpConfig::default()
        };
        assert_eq!(c.parsed_bind(), ("127.0.0.1", 25));
    }

    #[test]
    fn smtp_parsed_bind_garbage_port_defaults_25() {
        // unparseable port part => port falls back to 25 (the host part keeps the original bind string, same shape as HttpConfig::parsed_bind).
        let c = SmtpConfig {
            bind: "0.0.0.0:abc".to_string(),
            ..SmtpConfig::default()
        };
        assert_eq!(c.parsed_bind().1, 25);
    }
    #[test]
    fn admin_domains_parse_and_validate() {
        let cfg: Config = toml::from_str(
            r#"
[storage]
path = "/tmp/x.db"
[smtp]
hostname = "test.local"
[admin]
domains = ["Mail-A.Example.COM", "mail-b.example.com"]
"#,
        )
        .expect("Config parse");
        cfg.validate().expect("two distinct domains are valid");
        assert_eq!(cfg.admin.domains.len(), 2);
    }

    #[test]
    fn admin_domains_reject_duplicate_and_non_bare() {
        let cfg: Config = toml::from_str(
            r#"
[storage]
path = "/tmp/x.db"
[smtp]
hostname = "test.local"
[admin]
domains = ["a.example.com", "A.EXAMPLE.COM"]
"#,
        )
        .expect("Config parse");
        let err = cfg.validate().expect_err("duplicate must fail");
        assert!(format!("{err}").contains("duplicated"));

        let cfg2: Config = toml::from_str(
            r#"
[storage]
path = "/tmp/x.db"
[smtp]
hostname = "test.local"
[admin]
domains = ["not-a-domain"]
"#,
        )
        .expect("Config parse");
        assert!(cfg2.validate().is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h12_http_edge_limits_default_and_validate() {
        let config = Config::default();
        assert_eq!(config.http.max_concurrent_requests, 256);
        assert_eq!(config.http.request_timeout_secs, 30);
        assert_eq!(config.http.max_requests_per_minute_per_ip, 600);

        let mut bad = config.clone();
        bad.http.max_concurrent_requests = 0;
        assert!(
            bad.validate().is_err(),
            "zero concurrency cap must fail closed"
        );
        let mut bad = config.clone();
        bad.http.request_timeout_secs = 0;
        assert!(
            bad.validate().is_err(),
            "zero request deadline must fail closed"
        );
        let mut bad = config.clone();
        bad.http.max_requests_per_minute_per_ip = 0;
        assert!(
            bad.validate().is_err(),
            "zero per-IP budget must fail closed"
        );
    }

    #[test]
    fn fresh_install_requires_chain_anchor() {
        let mut config = Config::default();
        config.smtp.hostname = Some("gw.example.com".into());
        config.m3.fresh_install = true;
        assert!(config.validate().is_err());
        config.chain_anchor.enabled = true;
        config.chain_anchor.endpoint = "http://127.0.0.1:18080".into();
        config.chain_anchor.controller_did = "did:key:test".into();
        config.chain_anchor.operator_key = "chain-account/test".into();
        config.chain_anchor.service_id = "did:web:gateway.example.com".into();
        // Enabled chain-anchor now requires the strict transport: authenticated loopback for
        // this HTTP endpoint, or pinned TLS roots for HTTPS.
        let missing_transport = config.validate().expect_err("strict transport is required");
        assert!(format!("{missing_transport}").contains("loopback"));
        config.chain_owner_transport.loopback_auth_secret =
            Some(SecretString::from("loopback-test-secret".to_string()));
        if let Err(error) = config.validate() {
            panic!("unexpected config error: {error}");
        }
    }

    const TEST_TLS_ROOT_PEM: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIDTDCCAjSgAwIBAgIUV5u91Pox6XaknQZVpgf4IK0qsv8wDQYJKoZIhvcNAQEL\n",
        "BQAwGzEZMBcGA1UEAwwQY2hhaW4tb3duZXIudGVzdDAeFw0yNzAxMDIwNDUyNDNa\n",
        "Fw0zNjEyMzAwNDUyNDNaMBsxGTAXBgNVBAMMEGNoYWluLW93bmVyLnRlc3QwggEi\n",
        "MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCrUOdinD0FUaFQjkNcDbxLLSTf\n",
        "/oscIUoIiB+vZYaekpaJe4wU4zDVlbMJp8DEV0CdqG9EJoBAzOIu7p3SVH4U+xMx\n",
        "jbM8zWijEPqCx8QjDOyoK22DrBUlTGM8IOUYIIgaju6yR3/PtreebzSp15hoBjoM\n",
        "z4ARPNQzoN1J7MzBhaoFd/v6lJiTmd/4MVvGfJDB8G6w2rahCwMd/pFMpZpn9tDU\n",
        "+QaJ9flBXqFKej5ONt0Pq2hm6AwhkDoRAEaa6X0vCSOf3T7k4dehvsS3gTogC3hW\n",
        "j6iRekDBNlhCX9yAFFXUnhl8o9XW5oR71lTzvuOabcPMiMfJ71V/KouJxW6/AgMB\n",
        "AAGjgYcwgYQwHQYDVR0OBBYEFKXaJbiLpH1LKnaQyxJ1b0xhfpJ3MB8GA1UdIwQY\n",
        "MBaAFKXaJbiLpH1LKnaQyxJ1b0xhfpJ3MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P\n",
        "AQH/BAQDAgEGMCEGA1UdEQQaMBiCEGNoYWluLW93bmVyLnRlc3SHBH8AAAEwDQYJ\n",
        "KoZIhvcNAQELBQADggEBAKfWnA7dYIHfTA4T6bvoJEo5JOEyvAp1Nu1C7EaYoNFk\n",
        "ou2TbtE5Nb8V83uJns8ppKdwbPQVzBt3pFjbr1sLYyzEGP/5XGNllJCB/vxPyqVf\n",
        "ftHFdsRObal9l4lcVnbabBhX7nkvI4XzwRG7XOhwxCle20mn8HtvHrbWhdfTt08I\n",
        "BMIFEHhgYSBfPeaTnSXoipYtJZGlSQTGuKr/Haeg6wfDTovexTH//W8SXD+U8fkG\n",
        "BinZUbkasXPsBtNnKUMtLw69gBIfseRDFCeSELA/KpWjnTUeVvCpesH7f0xOgLpm\n",
        "DKFuhQ2J+hqp70stbSADoy/VH21pSa3BS+3IorjPoKc=\n",
        "-----END CERTIFICATE-----\n",
    );

    #[test]
    fn chain_owner_transport_requires_pins_or_authenticated_loopback_and_redacts_secret() {
        let mut transport = ChainOwnerTransportConfig::default();
        let https_error =
            build_chain_owner_transport_config(&transport, "https://chain-owner.example", 5)
                .expect_err("HTTPS without pinned roots must fail closed");
        assert!(https_error.contains("pinned TLS root"));
        let loopback_error =
            build_chain_owner_transport_config(&transport, "http://127.0.0.1:18080", 5)
                .expect_err("unauthenticated loopback must fail closed");
        assert!(loopback_error.contains("loopback authentication"));

        transport.loopback_auth_header = "x-chain-owner-auth".into();
        transport.loopback_auth_secret =
            Some(SecretString::from("strict-loopback-secret".to_string()));
        let config = build_chain_owner_transport_config(&transport, "http://127.0.0.1:18080", 5)
            .expect("authenticated loopback is valid");
        let info = config
            .validate_for_endpoint("http://127.0.0.1:18080")
            .expect("validated loopback transport");
        assert_eq!(
            info.loopback_auth_header.as_deref(),
            Some("x-chain-owner-auth")
        );
        let debug = format!("{transport:?}");
        assert!(!debug.contains("strict-loopback-secret"));
        assert!(debug.contains("REDACTED"));

        transport.loopback_auth_header.clear();
        transport.loopback_auth_secret = None;
        transport.tls_root_pem = TEST_TLS_ROOT_PEM.to_string();
        let tls_config =
            build_chain_owner_transport_config(&transport, "https://chain-owner.example", 5)
                .expect("pinned HTTPS transport is valid");
        let tls_info = tls_config
            .validate_for_endpoint("https://chain-owner.example")
            .expect("validated HTTPS transport");
        assert_eq!(tls_info.pinned_tls_roots, 1);
        assert!(tls_info.loopback_auth_header.is_none());
        assert!(!format!("{tls_config:?}").contains("strict-loopback-secret"));
    }

    #[test]
    fn chain_owner_transport_parses_pem_path_and_redacts_loaded_secret() {
        let dir = std::env::temp_dir().join(format!(
            "aimail-chain-owner-transport-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("root.pem");
        std::fs::write(&path, TEST_TLS_ROOT_PEM).unwrap();
        let toml = format!(
            r#"
tls_root_pem_path = "{}"
loopback_auth_header = "x-owner-auth"
loopback_auth_secret = "toml-loopback-secret"
"#,
            path.display()
        );
        let parsed: ChainOwnerTransportConfig = toml::from_str(&toml).expect("parse transport");
        let config = build_chain_owner_transport_config(&parsed, "https://chain-owner.example", 5)
            .expect("path-pinned HTTPS transport");
        assert_eq!(
            config
                .validate_for_endpoint("https://chain-owner.example")
                .unwrap()
                .pinned_tls_roots,
            1
        );
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("toml-loopback-secret"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_identity_requires_home_and_parses_explicit_mode() {
        let mut config = Config::default();
        config.smtp.hostname = Some("gw.example.com".into());
        config.host.enabled = true;
        assert!(config.validate().is_err());
        config.host.home = PathBuf::from("/tmp/gateway-host-home");
        config.host.mode = HostMode::Initialize;
        config.validate().expect("host config with explicit home");

        let parsed: Config = toml::from_str(
            r#"
[host]
enabled = true
home = "/tmp/gateway-host-home"
mode = "open"
trust_roots_file = "/tmp/gateway-host-trust-roots.json"
"#,
        )
        .expect("parse [host]");
        assert!(parsed.host.enabled);
        assert_eq!(parsed.host.mode, HostMode::Open);
        assert_eq!(
            parsed.host.trust_roots_file,
            PathBuf::from("/tmp/gateway-host-trust-roots.json")
        );
    }
    #[test]
    fn profile_lifecycle_config_bounds_fail_closed() {
        let mut config = Config::default();
        config.smtp.hostname = Some("gw.example.com".into());
        config.validate().expect("Profile defaults are valid");

        config.host_lifecycle.poll_interval_secs = 0;
        config.host_lifecycle.stream_revalidate_secs = 16;
        config.host_lifecycle.cleanup_rescan_interval_secs = 1;
        config.host_lifecycle.evidence_ttl_secs = 301;
        config.host_lifecycle.address_holder_host_id = "host_bad".into();
        config.gateway_address_authority.gateway_service_id = "not-a-service-id".into();
        let error = config
            .validate()
            .expect_err("out-of-range Profile settings must fail");
        let text = error.to_string();
        for expected in [
            "poll_interval_secs",
            "stream_revalidate_secs",
            "cleanup_rescan_interval_secs",
            "evidence_ttl_secs",
            "address_holder_host_id",
            "gateway_service_id",
        ] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
    }
}
