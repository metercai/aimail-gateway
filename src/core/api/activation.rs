//! Activation code handlers (core).

use axum::{
    extract::{ConnectInfo, Extension, State},
    http::StatusCode,
    response::{Html, Json},
    routing::{get, post},
    Router,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// System activation codes expire after 7 days; address codes are a 24-hour
/// application window (same as advanced shared-domain defaults).
const ADDRESS_CODE_TTL_HOURS: i64 = 24;

use crate::core::api::auth::require_scope_any;
use crate::core::api::types::{ErrorResponse, HttpState};
use crate::core::storage::{ApiKeyParams, ApiKeyRecord};

/// Canonical activation prompt rendered into both base and advanced address
/// activation emails. Keep this the single source of truth: advanced imports
/// it instead of carrying a second copy of the wording.
pub fn address_activation_prompt(address: &str, gateway_url: &str, code: &str) -> String {
    format!(
        "Use `aimail_address` to activate and bind the dedicated AIMail mailbox {address} for this agent (gateway: {gateway_url}; activation code: {code}).\n\nIf the tool is not available, install it first. If `uname -s` can be executed in your shell:\n  curl -fsSL '{gateway_url}/api/v1/agent-setup/bootstrap?shell=sh' | sh\notherwise:\n  powershell -NoProfile -ExecutionPolicy Bypass -Command \"iwr -Uri '{gateway_url}/api/v1/agent-setup/bootstrap?shell=ps1' -UseBasicParsing | iex\"\n\nLoad the `agentmail-activation` skill and call `aimail_address` again with the same values. If it is still unavailable, stop and tell the user that the host needs one restart before this request is run again."
    )
}

/// Generate a random activation code in the shared `xxxx-...` format,
/// optionally with a scope prefix (e.g. `Some("addr-")`). This is the single
/// implementation used by base address/system codes and advanced codes.
pub fn generate_activation_code(prefix: Option<&str>) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let parts: Vec<String> = (0..6)
        .map(|_| format!("{:04x}", rng.gen_range(0..0x10000u32) as u16))
        .collect();
    let code = parts.join("-");
    match prefix {
        Some(p) if !p.is_empty() => format!("{p}{code}"),
        _ => code,
    }
}

/// Shared agent-name rule: 1-64 chars, [a-z0-9] start, only [a-z0-9_-], no
/// dots, `a2a`/`.a2a` reserved. Input is trimmed/lowercased.
pub fn valid_agentname(raw: &str) -> Option<String> {
    let n = raw.trim().to_lowercase();
    if n.is_empty() || n.len() > 64 {
        return None;
    }
    let mut chars = n.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return None,
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return None;
    }
    if n.contains('.') || n == "a2a" || n.contains(".a2a") {
        return None;
    }
    Some(n)
}

/// Generate agent key material shared by base and advanced activation paths.
/// The stored hash goes through `seal::store_hash`, matching every other key
/// creation path; verification accepts sealed and historical plaintext forms.
pub fn generate_key_material() -> (String, String, String) {
    use rand::Rng;
    let raw_bytes: [u8; 32] = rand::thread_rng().gen();
    let raw_key = hex::encode(raw_bytes);
    let stored_hash =
        crate::core::api::seal::store_hash(&crate::core::api::auth::sha256_hex(&raw_key));
    let prefix = raw_key[..8].to_string();
    (raw_key, stored_hash, prefix)
}

/// Activation-code category shared by base and advanced callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationCodeKind {
    SystemShared,
    SystemDedicated,
    Address,
}

impl ActivationCodeKind {
    /// Reply-to-email activation is only for system/product codes; address
    /// codes are activated by the agent binding path.
    pub fn allowed_for_email_reply(self) -> bool {
        matches!(self, Self::SystemShared | Self::SystemDedicated)
    }
}

/// Normalized activation target (pure data; the DB lookup stays in each
/// edition's service layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationTarget {
    SystemShared {
        system_id: String,
        identifier: String,
        domain: String,
    },
    SystemDedicated {
        system_id: String,
        domain: String,
    },
    Address {
        system_id: String,
        address: String,
    },
}

/// Normalize a bare domain: trim + lowercase, reject empty / whitespace / '@'
/// and require at least one dot. This is the single rule used by base config
/// seeding and advanced dedicated-domain handling.
pub fn normalize_bare_domain(raw: &str) -> Option<String> {
    let d = raw.trim().to_lowercase();
    if d.is_empty() || d.contains('@') || d.split_whitespace().count() != 1 || !d.contains('.') {
        return None;
    }
    Some(d)
}

pub fn valid_bare_domain(raw: &str) -> bool {
    normalize_bare_domain(raw).is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeExtractError {
    NoCode,
    Multiple,
}

/// Extract exactly one activation code from an email body. Codes are six
/// 4-hex groups with an optional lowercase prefix (e.g. `addr-...`, `sys-...`,
/// `pro-...`); quoted replies may repeat the same code, distinct codes are
/// rejected as ambiguous.
pub fn extract_activation_code(text: &str) -> Result<String, CodeExtractError> {
    let re = regex::Regex::new(r"(?i)\b(?:[a-z0-9]{2,16}-)?(?:[0-9a-f]{4}-){5}[0-9a-f]{4}\b")
        .expect("activation code regex");
    let mut found: Vec<String> = Vec::new();
    for m in re.find_iter(text) {
        let code = m.as_str().to_string();
        if !found.iter().any(|c| c.eq_ignore_ascii_case(&code)) {
            found.push(code);
        }
    }
    match found.len() {
        0 => Err(CodeExtractError::NoCode),
        1 => Ok(found.pop().unwrap()),
        _ => Err(CodeExtractError::Multiple),
    }
}

// ── Address activation helpers ──

/// Generate address activation codes. Writes into activation_codes table.
pub async fn generate_activation_codes(
    db: &crate::core::storage::Database,
    system_id: &str,
    domain: &str,
    email_address: Option<&str>,
    count: u32,
) -> crate::core::errors::AppResult<Vec<String>> {
    let email = email_address.unwrap_or("");
    let expires = {
        let future = chrono::Utc::now() + chrono::Duration::hours(ADDRESS_CODE_TTL_HOURS);
        Some(future.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
    };
    let mut codes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let code = random_code("addr");
        let hash = crate::core::api::auth::sha256_hex(&code);
        db.insert_activation_code(
            &hash,
            &code,
            "address",
            system_id,
            domain,
            email,
            expires.as_deref(),
        )
        .await?;
        codes.push(code);
    }
    Ok(codes)
}

/// Redeem an address activation code → creates an agent-scope API key.
///
/// The endpoint is unauthenticated (the code is the only credential), so
/// caller-supplied scopes are ignored and the bound address is enforced.
pub async fn activate_address_code(
    db: &crate::core::storage::Database,
    code: &str,
    email_address: &str,
    factory: &crate::core::factory::EnvFactory,
) -> crate::core::errors::AppResult<(String, i64)> {
    let hash = crate::core::api::auth::sha256_hex(code);
    let (system_id, bound_email) = db.lookup_activation_code(&hash).await?.ok_or_else(|| {
        crate::core::errors::AppError::ActivationCodeGone(
            "invalid or expired activation code".into(),
        )
    })?;
    // Codes generated for a specific address (register_address) are bound to it.
    // Batch codes (platform/system) carry an empty binding and accept any address.
    if !bound_email.is_empty() && !email_address.eq_ignore_ascii_case(&bound_email) {
        return Err(crate::core::errors::AppError::Forbidden(
            "activation code is bound to a different address".into(),
        ));
    }
    // Atomically claim the code (UPDATE ... WHERE claimed = 0) so concurrent
    // redemptions of the same code cannot both create keys.
    let claimed = db
        .claim_activation_code(&hash, email_address)
        .await
        .map_err(|e| crate::core::errors::AppError::Internal(format!("claim code: {e}")))?;
    if !claimed {
        return Err(crate::core::errors::AppError::ActivationCodeGone(
            "activation code already redeemed".into(),
        ));
    }

    // M3 is DID-only: address activation never issues an agent API key in any mode. The binding
    // still carries an empty `raw_key` for schema compatibility; management keys are provisioned
    // separately and are not agent credentials.
    let raw_key = String::new();
    let key_id = 0;

    db.ensure_agent_address_domain(&system_id, email_address)
        .await?;

    // V2 self-service: the applicant who requested the code becomes the
    // address's default manager (safety officer), with the advanced gateway's
    // exact activation semantics: first activation writes the applicant; an
    // existing non-empty manager is preserved (self-service change is not
    // valid); persona/signature are never touched. The whitelist entry uses
    // the EFFECTIVE manager (read back after the upsert) so the binding the
    // agent persists cannot diverge from what the gateway set.
    // Admin/batch codes carry no applicant → no-op (old behaviour preserved).
    if let Ok(Some(applicant)) = db.get_activation_code_applicant(&hash).await {
        if !applicant.eq_ignore_ascii_case(email_address) {
            let effective = db
                .set_domain_addr_meta_manager(email_address, &system_id, &applicant)
                .await
                .unwrap_or(None);
            if let Some(mgr) = effective {
                if let Err(e) = factory
                    .create_whitelist_entry(
                        email_address,
                        "all",
                        &mgr,
                        Some("Agent <-> Manager (auto-created)"),
                    )
                    .await
                {
                    tracing::warn!(
                        operation = "self_service_whitelist_failed",
                        email = %email_address,
                        error = %e,
                        "Failed to whitelist self-service applicant as manager"
                    );
                }
            }
        }
    }

    db.delete_activation_code(&hash).await?;
    Ok((raw_key, key_id))
}

// ── Rate limiter for public activation endpoint ──────────────────

static ACTIVATION_ATTEMPTS: std::sync::LazyLock<Mutex<HashMap<IpAddr, (u32, Instant)>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

const ACTIVATION_MAX_FAILURES: u32 = 10;
const ACTIVATION_BLOCK_SECS: u64 = 300;

fn check_activation_limit(ip: IpAddr) -> bool {
    let mut map = ACTIVATION_ATTEMPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // Prune entries whose block window has fully elapsed. Without this, an IP
    // that accumulates failures and later cools off would keep its stale
    // (count, since) entry forever (unbounded map growth).
    map.retain(|_, (_, since)| since.elapsed() < Duration::from_secs(ACTIVATION_BLOCK_SECS));
    if let Some((count, since)) = map.get(&ip) {
        if *count >= ACTIVATION_MAX_FAILURES
            && since.elapsed() < Duration::from_secs(ACTIVATION_BLOCK_SECS)
        {
            return false;
        }
    }
    true
}

fn record_activation_failure(ip: IpAddr) {
    let mut map = ACTIVATION_ATTEMPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry = map.entry(ip).or_insert((0, Instant::now()));
    entry.0 += 1;
}

fn clear_activation_limit(ip: IpAddr) {
    ACTIVATION_ATTEMPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&ip);
}

// ── Handlers ──────────────────────────────────────────────────────

/// D12: parse the `count` field of a batch-code request. `None` field ->
/// default 1; out of `[1, MAX_CODE_BATCH]` (or not fitting u32 on narrow
/// targets) -> `None` so the caller rejects with 400 instead of silently
/// narrowing.
const MAX_CODE_BATCH: u64 = 10_000;

fn parse_code_count(v: Option<&serde_json::Value>) -> Option<u32> {
    let c = v.and_then(|x| x.as_u64())?;
    // MAX_CODE_BATCH (10_000) is far below u32::MAX, so fitting the range
    // also guarantees the narrowing to u32 is lossless on any target.
    (1..=MAX_CODE_BATCH).contains(&c).then_some(c as u32)
}

pub async fn batch_generate_codes(
    State(state): State<HttpState>,
    Extension(api_key): Extension<ApiKeyRecord>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["platform", "system"])?;
    let code_type = body
        .get("code_type")
        .and_then(|v| v.as_str())
        .unwrap_or("address");
    if code_type != "address" {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Only code_type=address is supported".to_string(),
                detail: None,
            }),
        ));
    }
    let system_id = body.get("system_id").and_then(|v| v.as_str()).unwrap_or("");
    let domain = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
    let email = body.get("email_address").and_then(|v| v.as_str());
    // D12: `count` arrives as u64 (JSON number) and is narrowed to u32 —
    // validated in parse_code_count (no silent truncation, bounded batch).
    // Field absent keeps the original default of 1.
    let count = match body.get("count") {
        None => 1,
        Some(v) => match parse_code_count(Some(v)) {
            Some(c) => c,
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "count must be in [1, 10000]".to_string(),
                        detail: None,
                    }),
                ))
            }
        },
    };

    if let Some(email) = email {
        let record = state
            .factories
            .email
            .env_factory
            .lookup_domain_addr(email)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                )
            })?;
        match record {
            None => return Err((StatusCode::PRECONDITION_FAILED, Json(ErrorResponse {
                error: "Cannot generate activation code: email address not registered. Register first via POST /api/v1/admin/systems/{sid}/domains".to_string(),
                detail: None,
            }))),
            Some(ref r) if !r.is_active => return Err((StatusCode::PRECONDITION_FAILED, Json(ErrorResponse {
                error: "Cannot generate activation code: domain registration is inactive".to_string(),
                detail: None,
            }))),
            _ => {}
        }
    }

    let raw_codes = generate_activation_codes(
        &state.factories.email.env_factory.db,
        system_id,
        domain,
        email,
        count.clamp(1, 100),
    )
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to generate codes".to_string(),
                detail: Some(e.to_string()),
            }),
        )
    })?;
    Ok(Json(serde_json::json!({ "raw_codes": raw_codes })))
}

pub async fn activate_address_handler(
    State(state): State<HttpState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let ip = addr.ip();

    // Rate limit check
    if !check_activation_limit(ip) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: "Too many activation attempts. Please try again later.".to_string(),
                detail: None,
            }),
        ));
    }

    let code = body.get("code").and_then(|v| v.as_str()).unwrap_or("");
    let email = body
        .get("email_address")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let aimail_client_id = headers
        .get("x-aimail-client-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| {
            !v.is_empty()
                && v.len() <= 512
                && v.chars().all(|c| {
                    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':' || c == '.'
                })
        })
        .map(str::to_string);
    let Some(aimail_client_id) = aimail_client_id else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "X-Aimail-Client-Id is required".to_string(),
                detail: None,
            }),
        ));
    };
    let Some(aimail_client_id) = crate::core::client::canonical_client_id(&aimail_client_id) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "X-Aimail-Client-Id must be a client did:key".to_string(),
                detail: None,
            }),
        ));
    };
    // Read the code's system before activation consumes it. This is returned
    // as `system_id` (GatewaySystemId) even when the client did not send an
    // AimailClientId, so every activation path carries the ownership key.
    let aimail_client_sid = {
        let h = crate::core::api::auth::sha256_hex(code);
        state
            .factories
            .email
            .env_factory
            .db
            .lookup_activation_code(&h)
            .await
            .ok()
            .flatten()
            .map(|(sid, _)| sid)
    };
    let legacy_did_api = body
        .get("did_api")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let legacy_anchor_id = body
        .get("anchor_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let legacy_client_proof_signature = body
        .get("client_proof_signature")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let legacy_client_proof_ts = body
        .get("client_proof_ts")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let legacy_client_proof_nonce = body
        .get("client_proof_nonce")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let Some(legacy_system_id) = aimail_client_sid.as_deref() else {
        record_activation_failure(ip);
        return Err((
            StatusCode::GONE,
            Json(ErrorResponse {
                error: "invalid or expired activation code".to_string(),
                detail: None,
            }),
        ));
    };
    if legacy_client_proof_signature.is_empty()
        || legacy_client_proof_nonce.is_empty()
        || legacy_client_proof_ts == 0
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "client membership proof is required".to_string(),
                detail: None,
            }),
        ));
    }
    let legacy_now_secs = chrono::Utc::now().timestamp();
    if (legacy_now_secs - legacy_client_proof_ts).abs() > 300 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "client membership proof timestamp is outside the window".to_string(),
                detail: None,
            }),
        ));
    }
    let legacy_code_hash = crate::core::api::auth::sha256_hex(code);
    if !crate::core::client::verify_client_join_proof(
        legacy_system_id,
        &aimail_client_id,
        email,
        &legacy_did_api,
        &legacy_code_hash,
        &legacy_anchor_id,
        &legacy_client_proof_nonce,
        legacy_client_proof_ts,
        &legacy_client_proof_signature,
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "client membership proof does not verify".to_string(),
                detail: None,
            }),
        ));
    }
    let legacy_now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let legacy_consumed = state
        .factories
        .email
        .env_factory
        .db
        .consume_did_nonce(
            &aimail_client_id,
            &legacy_client_proof_nonce,
            legacy_now_ms,
            600_000,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
    if !legacy_consumed {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "replay_detected".to_string(),
                detail: Some("client membership nonce already used".to_string()),
            }),
        ));
    }
    let email_domain = email.rsplit('@').next().unwrap_or("");
    if !email_domain.is_empty() {
        // Domain-anchor lookup mirrors register_address: non-shared keys
        // resolve on the bare domain; shared-domain systems resolve on
        // their system anchor (system_name@email_domain) — same table,
        // same lookup, only the key differs.
        let code_hash = crate::core::api::auth::sha256_hex(code);
        let sys_id = state
            .factories
            .email
            .env_factory
            .db
            .lookup_activation_code(&code_hash)
            .await
            .ok()
            .flatten()
            .map(|(sid, _)| sid)
            .unwrap_or_default();
        let lookup_key = if sys_id.starts_with("shared-") {
            let sys_name = email
                .split('@')
                .next()
                .unwrap_or("")
                .rsplit('.')
                .next()
                .unwrap_or("");
            format!("{}@{}", sys_name, email_domain)
        } else {
            email_domain.to_string()
        };
        let has_domain = state
            .factories
            .email
            .env_factory
            .lookup_domain_addr(&lookup_key)
            .await
            .map(|r| r.is_some())
            .unwrap_or(false);
        if !has_domain {
            record_activation_failure(ip);
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "Domain not registered".to_string(),
                    detail: Some(format!(
                        "Domain '{}' has not been added. Register it first via POST /api/v1/admin/systems/{{sid}}/domains",
                        email_domain
                    )),
                }),
            ));
        }
    }

    let (raw_key, api_key_id) = activate_address_code(
        &state.factories.email.env_factory.db,
        code,
        email,
        &state.factories.email.env_factory,
    )
    .await
    .map_err(|e| {
        record_activation_failure(ip);
        let code = e.status(); // D4: variant → status (single exit)
        (
            code,
            Json(ErrorResponse {
                error: "Activation failed".to_string(),
                detail: Some(e.to_string()),
            }),
        )
    })?;

    clear_activation_limit(ip);

    if let Some(system_id) = aimail_client_sid.as_deref() {
        state
            .factories
            .email
            .env_factory
            .db
            .bind_aimail_client_address(&aimail_client_id, email, system_id)
            .await
            .map_err(|e| {
                tracing::warn!(
                    operation = "aimail_client_bind_failed",
                    aimail_client_id = %aimail_client_id,
                    %e,
                    "activation succeeded but AimailClientId ownership bind failed"
                )
            })
            .map(|_| {
                // Counterpart of the warn above: until now "did the address actually join the
                // AimailClientId?" could only be inferred from the api_keys table.
                tracing::info!(
                    operation = "aimail_client_bound",
                    aimail_client_id = %aimail_client_id,
                    email = %email,
                    system_id = %system_id,
                    "address bound to an AimailClientId"
                )
            })
            .ok();
    }

    let body = Json(serde_json::json!({
        "status": "activated", "raw_key": raw_key, "api_key_id": api_key_id, "email_address": email,
        "system_id": aimail_client_sid.as_deref().unwrap_or(""),
        "aimail_client_id": aimail_client_id,
    }));
    Ok((StatusCode::OK, body))
}

// ── Base standalone activation API (not mounted by advanced) ─────────
//
// These handlers are composed only by the base binary (`src/server.rs`).
// Advanced depends on the library and mounts its own activation routes, so
// there is no duplicate-route risk and no shared policy layer.

fn activation_error(
    status: StatusCode,
    error: &str,
    detail: Option<String>,
) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: error.to_string(),
            detail,
        }),
    )
}

fn is_expired(expires_at: Option<&str>) -> bool {
    let Some(raw) = expires_at else { return false };
    match chrono::DateTime::parse_from_rfc3339(raw) {
        Ok(t) => t.with_timezone(&chrono::Utc) <= chrono::Utc::now(),
        Err(_) => false,
    }
}

/// POST /api/v1/public/activation-code/preflight {code}
/// Returns code metadata WITHOUT consuming the code.
pub async fn preflight_activation_code_handler(
    State(state): State<HttpState>,
    Json(body): Json<serde_json::Value>,
) -> Json<serde_json::Value> {
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if code.is_empty() {
        return Json(serde_json::json!({"valid": false, "error": "code is required"}));
    }
    let hash = crate::core::api::auth::sha256_hex(code);
    let meta = state
        .factories
        .email
        .env_factory
        .db
        .lookup_activation_code_meta(&hash)
        .await
        .ok()
        .flatten();
    let Some((code_type, system_id, domain, email, claimed, expires_at, frozen)) = meta else {
        return Json(serde_json::json!({"valid": false, "error": "unknown activation code"}));
    };
    let expired = is_expired(expires_at.as_deref());
    let scope = if system_id.starts_with("shared-") || system_id.starts_with("shared_") {
        "shared"
    } else {
        "system"
    };
    Json(serde_json::json!({
        "valid": !claimed && !frozen && !expired,
        "code_type": code_type,
        "scope": scope,
        "system_id": system_id,
        "domain": domain,
        "system_name": "",
        "email_address": email,
        "claimed": claimed,
        "is_frozen": frozen,
        "expires_at": expires_at,
        "error": if claimed { "already claimed" } else if frozen { "frozen" } else if expired { "expired" } else { "" },
    }))
}

/// POST /api/v1/activate-system {code, system_name?, domain?, manager?}
/// Base is single-system: the code names the existing system/domain; activation
/// mints an agent-side system key for it. No product/quota layer.
pub async fn activate_system_handler(
    State(state): State<HttpState>,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if code.is_empty() {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "code is required",
            None,
        ));
    }
    let hash = crate::core::api::auth::sha256_hex(code);
    let meta = state
        .factories
        .email
        .env_factory
        .db
        .lookup_activation_code_meta(&hash)
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            )
        })?
        .ok_or_else(|| {
            activation_error(StatusCode::GONE, "invalid or expired activation code", None)
        })?;
    let (code_type, meta_sid, meta_domain, _email, claimed, expires_at, frozen) = meta;
    if code_type != "product" && code_type != "system" {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "this is not a system activation code",
            None,
        ));
    }
    if claimed || frozen || is_expired(expires_at.as_deref()) {
        return Err(activation_error(
            StatusCode::GONE,
            "activation code is not redeemable",
            None,
        ));
    }
    let req_domain = body
        .get("domain")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !meta_domain.is_empty() && !req_domain.is_empty() && meta_domain.to_lowercase() != req_domain
    {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "activation code is bound to a different domain",
            Some(meta_domain),
        ));
    }
    let domain = if !req_domain.is_empty() {
        req_domain
    } else {
        meta_domain.to_lowercase()
    };
    let sid = if meta_sid.is_empty() {
        "admin".to_string()
    } else {
        meta_sid
    };
    let manager = body
        .get("manager")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let claimed_ok = state
        .factories
        .email
        .env_factory
        .db
        .claim_activation_code(&hash, if manager.is_empty() { &sid } else { &manager })
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "claim failed",
                Some(e.to_string()),
            )
        })?;
    if !claimed_ok {
        return Err(activation_error(
            StatusCode::CONFLICT,
            "activation code already redeemed",
            None,
        ));
    }

    let (raw_key, key_hash, key_prefix) = generate_key_material();
    state
        .factories
        .email
        .env_factory
        .upsert_api_key(ApiKeyParams::new(
            &sid,
            "",
            &key_hash,
            &key_prefix,
            &["system".to_string()],
            None,
            "system",
        ))
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "key creation failed",
                Some(e.to_string()),
            )
        })?;

    let domains = state
        .factories
        .email
        .env_factory
        .list_domains_by_system(&sid)
        .await
        .map(|rows| {
            rows.into_iter()
                .map(|d| d.domain)
                .filter(|d| !d.contains('@'))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let domains = if domains.is_empty() && !domain.is_empty() {
        vec![domain.clone()]
    } else {
        domains
    };

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "success": true,
            "status": "activated",
            "raw_key": raw_key,
            "system_id": sid,
            "domain": domain,
            "domains": domains,
            "system_name": body.get("system_name").and_then(|v| v.as_str()).unwrap_or(""),
            "manager_address": manager,
            "kind": "new",
        })),
    ))
}

/// POST /api/v1/activate-address-code {code, email_address}
/// Same credential as /activate-address, but returns the system binding and
/// kind so a client can route/renew without a second lookup.
pub async fn activate_address_code_compat_handler(
    State(state): State<HttpState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let email = body
        .get("email_address")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    // Anchor identifier (2026-11-25): the client hashes its OWN binding anchor together with the
    // address (dsh: workspace path, pi: cwd, openclaw: agent workspace) and registers that opaque
    // token here. Every pull must present it again, so re-pointing a mailbox by editing local
    // config stops working — the gateway keeps the anchor the activation was made against.
    let anchor_id = body
        .get("anchor_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !anchor_id.is_empty()
        && (anchor_id.len() != 64 || !anchor_id.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "anchor_id must be a 64-char hex sha256",
            None,
        ));
    }
    if code.is_empty() || !email.contains('@') {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "code and email_address are required",
            None,
        ));
    }
    let client_claim = headers
        .get("x-aimail-client-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| {
            !v.is_empty()
                && v.len() <= 512
                && v.chars().all(|c| {
                    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':' || c == '.'
                })
        })
        .map(str::to_string);
    let Some(client_claim) = client_claim else {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "X-Aimail-Client-Id is required",
            None,
        ));
    };
    let Some(client_claim) = crate::core::client::canonical_client_id(&client_claim) else {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "X-Aimail-Client-Id must be a client did:key",
            None,
        ));
    };
    let client_proof_signature = body
        .get("client_proof_signature")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let client_proof_ts = body
        .get("client_proof_ts")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let client_proof_nonce = body
        .get("client_proof_nonce")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    // ── M2 DID issuance inputs ────────────────────────────────────────────────
    // A caller that brings a DID must prove it controls it, over a preimage that pins the code,
    // the address and a fresh timestamp. An invalid proof fails the whole bind (fail-closed): a
    // "bound but never signs" address is harder to diagnose than a failed activation.
    let did = body
        .get("did")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let proof_signature = body
        .get("proof_signature")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let proof_ts = body.get("proof_ts").and_then(|v| v.as_i64()).unwrap_or(0);
    let did_api = body
        .get("did_api")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let api_proof_signature = body
        .get("api_proof_signature")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let api_proof_ts = body
        .get("api_proof_ts")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let enc_pub_b64 = body
        .get("enc_pub_b64")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let enc_pub_proof = body
        .get("enc_pub_proof")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let enc_pub_ts = body.get("enc_pub_ts").and_then(|v| v.as_i64()).unwrap_or(0);
    if !did.is_empty() {
        if crate::core::did::did_key_pubkey(&did).is_none() {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did must be an Ed25519 did:key",
                None,
            ));
        }
        if proof_signature.is_empty() || proof_ts == 0 {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did binding requires proof_signature and proof_ts",
                None,
            ));
        }
        if (chrono::Utc::now().timestamp() - proof_ts).abs() > 300 {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did proof timestamp is outside the window",
                None,
            ));
        }
        if !crate::core::did::verify_bind_proof(code, &email, proof_ts, &did, &proof_signature) {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did proof signature does not verify",
                None,
            ));
        }
    }
    if !did_api.is_empty() {
        if did_api == did {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did_api must be a separate api-access DID",
                None,
            ));
        }
        if crate::core::did::did_key_pubkey(&did_api).is_none() {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did_api must be an Ed25519 did:key",
                None,
            ));
        }
        if api_proof_signature.is_empty() || api_proof_ts == 0 {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did_api binding requires api_proof_signature and api_proof_ts",
                None,
            ));
        }
        if (chrono::Utc::now().timestamp() - api_proof_ts).abs() > 300 {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did_api proof timestamp is outside the window",
                None,
            ));
        }
        if !crate::core::did::verify_bind_proof(
            code,
            &email,
            api_proof_ts,
            &did_api,
            &api_proof_signature,
        ) {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "did_api proof signature does not verify",
                None,
            ));
        }
    }
    if !enc_pub_b64.is_empty() {
        if crate::core::did::did_key_pubkey(&did).is_none() {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "enc_pub requires a mail-signing did",
                None,
            ));
        }
        let enc = aimail_protocol::mail::base64url_decode(&enc_pub_b64).ok_or_else(|| {
            activation_error(StatusCode::BAD_REQUEST, "invalid enc_pub_b64", None)
        })?;
        if enc.len() != 32 {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "enc_pub_b64 must be a 32-byte X25519 public key",
                None,
            ));
        }
        if enc_pub_proof.is_empty() || enc_pub_ts == 0 {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "enc_pub requires enc_pub_proof and enc_pub_ts",
                None,
            ));
        }
        if (chrono::Utc::now().timestamp() - enc_pub_ts).abs() > 300 {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "enc_pub proof timestamp is outside the window",
                None,
            ));
        }
        let signature =
            aimail_protocol::mail::base64url_decode(&enc_pub_proof).ok_or_else(|| {
                activation_error(
                    StatusCode::BAD_REQUEST,
                    "enc_pub_proof is not base64url",
                    None,
                )
            })?;
        let preimage = aimail_protocol::anchor::key_encryption_publish_preimage(
            &email,
            &enc_pub_b64,
            enc_pub_ts,
            &did,
        )
        .map_err(|error| {
            activation_error(
                StatusCode::BAD_REQUEST,
                "invalid enc_pub proof",
                Some(error.to_string()),
            )
        })?;
        if !chain_sdk::verify_did_key_signature(&did, &preimage, &signature) {
            return Err(activation_error(
                StatusCode::BAD_REQUEST,
                "enc_pub proof signature does not verify",
                None,
            ));
        }
    }
    let hash = crate::core::api::auth::sha256_hex(code);
    let meta = state
        .factories
        .email
        .env_factory
        .db
        .lookup_activation_code_meta(&hash)
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            )
        })?
        .ok_or_else(|| {
            activation_error(StatusCode::GONE, "invalid or expired activation code", None)
        })?;
    let (_code_type, sid, _domain, _bound, claimed, expires_at, frozen) = meta;
    if claimed || frozen || is_expired(expires_at.as_deref()) {
        return Err(activation_error(
            StatusCode::GONE,
            "activation code is not redeemable",
            None,
        ));
    }
    if !client_claim.is_empty() {
        let client_id = client_claim.as_str();
        {
            if client_proof_signature.is_empty()
                || client_proof_nonce.is_empty()
                || client_proof_ts == 0
            {
                return Err(activation_error(
                    StatusCode::BAD_REQUEST,
                    "client membership requires client_proof_signature, client_proof_nonce and client_proof_ts",
                    None,
                ));
            }
            if (chrono::Utc::now().timestamp() - client_proof_ts).abs() > 300 {
                return Err(activation_error(
                    StatusCode::BAD_REQUEST,
                    "client membership proof timestamp is outside the window",
                    None,
                ));
            }
            if client_proof_nonce.len() > 128 {
                return Err(activation_error(
                    StatusCode::BAD_REQUEST,
                    "client membership nonce is too long",
                    None,
                ));
            }
            let code_hash = crate::core::api::auth::sha256_hex(code);
            if !crate::core::client::verify_client_join_proof(
                &sid,
                client_id,
                &email,
                &did_api,
                &code_hash,
                &anchor_id,
                &client_proof_nonce,
                client_proof_ts,
                &client_proof_signature,
            ) {
                return Err(activation_error(
                    StatusCode::BAD_REQUEST,
                    "client membership proof does not verify",
                    None,
                ));
            }
            let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
            let consumed = state
                .factories
                .email
                .env_factory
                .db
                .consume_did_nonce(client_id, &client_proof_nonce, now_ms, 600_000)
                .await
                .map_err(|e| {
                    activation_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "database error",
                        Some(e.to_string()),
                    )
                })?;
            if !consumed {
                return Err(activation_error(
                    StatusCode::CONFLICT,
                    "replay_detected",
                    Some("client membership nonce already used".to_string()),
                ));
            }
        }
    }
    // A live agent key for the same address means this redemption rotates it.
    let already_active = state
        .factories
        .email
        .env_factory
        .db
        .get_api_key_by_email(&email)
        .await
        .ok()
        .flatten()
        .is_some();
    let (raw_key, _key_id) = activate_address_code(
        &state.factories.email.env_factory.db,
        code,
        &email,
        &state.factories.email.env_factory,
    )
    .await
    .map_err(|e| activation_error(e.status(), "activation failed", Some(e.to_string())))?;
    let aimail_client_id = headers
        .get("x-aimail-client-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| {
            !v.is_empty()
                && v.len() <= 512
                && v.chars().all(|c| {
                    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':' || c == '.'
                })
        })
        .map(str::to_string);
    if let Some(aimail_client_id) = aimail_client_id.as_deref() {
        state
            .factories
            .email
            .env_factory
            .db
            .bind_aimail_client_address(aimail_client_id, &email, &sid)
            .await
            .map_err(|e| {
                tracing::warn!(
                    operation = "aimail_client_bind_failed",
                    aimail_client_id = %aimail_client_id,
                    %e,
                    "activation succeeded but AimailClientId ownership bind failed"
                )
            })
            .map(|_| {
                tracing::info!(
                    operation = "aimail_client_bound",
                    aimail_client_id = %aimail_client_id,
                    email = %email,
                    system_id = %sid,
                    "address bound to an AimailClientId"
                )
            })
            .ok();
    }
    let manager_address = state
        .factories
        .email
        .env_factory
        .resolve_domain_addr_meta(&email)
        .await
        .ok()
        .flatten()
        .map(|r| r.manager_address)
        .unwrap_or_default();
    // ── M3.6 DomainControl write gate (fresh-install) ─────────────────────────
    let mut domain_control_anchor_id = String::new();
    let mut domain_control_txt_value = String::new();
    if state.config.m3.fresh_install && !did.is_empty() {
        let domain = email
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_ascii_lowercase())
            .unwrap_or_default();
        let Some(resolver) = state.domain_control_resolver.as_deref() else {
            return Err(activation_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "domain_control_resolver_unavailable",
                Some("M3 fresh install requires DNS TXT resolution".into()),
            ));
        };
        let source = state.anchor_client.as_deref();
        if let Err(error) = crate::core::domain_control::require_domain_control(
            &state.factories.email.env_factory.db,
            resolver,
            source,
            &domain,
        )
        .await
        {
            return Err(activation_error(
                StatusCode::FORBIDDEN,
                "domain_control_required",
                Some(error),
            ));
        }
        if let Ok(Some(row)) = state
            .factories
            .email
            .env_factory
            .db
            .get_domain_control(&domain)
            .await
        {
            domain_control_anchor_id = row.anchor_id;
            domain_control_txt_value = row.txt_value;
        }
    }

    // ── M2 DID registration (idempotent) ─────────────────────────────────────
    let mut did_anchor_id: Option<String> = None;
    let mut did_api_anchor_id: Option<String> = None;
    let mut key_encryption_anchor_id: Option<String> = None;
    let mut did_issuer: Option<String> = None;
    if !did.is_empty() {
        let Some(client) = state.anchor_client.as_ref() else {
            return Err(activation_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "anchor source unavailable",
                Some("M3 requires chain_anchor; the legacy local anchor table is gone".into()),
            ));
        };
        let issuer = client.participant_did().to_string();
        let db = &state.factories.email.env_factory.db;
        let existing = db.get_did_binding(&did, &email).await.map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            )
        })?;
        let anchor = match existing {
            Some(anchor) => anchor,
            None => {
                let preimage = crate::core::did::email_binding_preimage(&did, &email, &issuer)
                    .map_err(|error| {
                        activation_error(
                            StatusCode::BAD_REQUEST,
                            "the DID/email could not be canonicalized",
                            Some(error),
                        )
                    })?;
                let payload_hash = crate::core::did::payload_hash(&preimage);
                let now = chrono::Utc::now().timestamp();
                let valid_until = (now + 365 * 24 * 60 * 60).max(0) as u64;
                let anchor = client
                    .create_anchor(
                        chain_sdk::AnchorType::EmailBinding,
                        &payload_hash,
                        valid_until,
                        chain_sdk::AnchorCreateOptions {
                            subject: Some(chain_sdk::AnchorSubject::Email(email.clone())),
                            public_payload: None,
                            service_id: None,
                        },
                    )
                    .await
                    .map_err(|error| {
                        activation_error(
                            StatusCode::BAD_GATEWAY,
                            "chain-owner anchor creation failed",
                            Some(error.to_string()),
                        )
                    })?;
                db.insert_did_binding(&did, &email, "mail-signing", &anchor)
                    .await
                    .map_err(|e| {
                        activation_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "did binding registration failed",
                            Some(e.to_string()),
                        )
                    })?;
                // A concurrent redemption may have won; the unique key keeps one anchor.
                db.get_did_binding(&did, &email)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(anchor)
            }
        };
        did_anchor_id = Some(anchor);
        if !did_api.is_empty() {
            let existing_api = db.get_did_binding(&did_api, &email).await.map_err(|e| {
                activation_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database error",
                    Some(e.to_string()),
                )
            })?;
            let api_anchor = match existing_api {
                Some(anchor) => anchor,
                None => {
                    let preimage =
                        crate::core::did::email_binding_preimage(&did_api, &email, &issuer)
                            .map_err(|error| {
                                activation_error(
                                    StatusCode::BAD_REQUEST,
                                    "the api-access DID/email could not be canonicalized",
                                    Some(error),
                                )
                            })?;
                    let payload_hash = crate::core::did::payload_hash(&preimage);
                    let now = chrono::Utc::now().timestamp();
                    let valid_until = (now + 365 * 24 * 60 * 60).max(0) as u64;
                    let anchor = client
                        .create_anchor(
                            chain_sdk::AnchorType::EmailBinding,
                            &payload_hash,
                            valid_until,
                            chain_sdk::AnchorCreateOptions {
                                subject: Some(chain_sdk::AnchorSubject::Email(email.clone())),
                                public_payload: None,
                                service_id: None,
                            },
                        )
                        .await
                        .map_err(|error| {
                            activation_error(
                                StatusCode::BAD_GATEWAY,
                                "chain-owner api-access anchor creation failed",
                                Some(error.to_string()),
                            )
                        })?;
                    db.insert_did_binding(&did_api, &email, "api-access", &anchor)
                        .await
                        .map_err(|e| {
                            activation_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "api-access did binding registration failed",
                                Some(e.to_string()),
                            )
                        })?;
                    db.get_did_binding(&did_api, &email)
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or(anchor)
                }
            };
            did_api_anchor_id = Some(api_anchor);
        }
        if !enc_pub_b64.is_empty() {
            let Some(client) = &state.anchor_client else {
                return Err(activation_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "key_encryption_anchor_unavailable",
                    Some("KeyEncryption publication requires chain_anchor".into()),
                ));
            };
            let preimage = aimail_protocol::anchor::key_encryption_preimage(
                &did,
                &email,
                &issuer,
                &enc_pub_b64,
            )
            .map_err(|error| {
                activation_error(
                    StatusCode::BAD_REQUEST,
                    "invalid key encryption preimage",
                    Some(error.to_string()),
                )
            })?;
            let payload_hash = aimail_protocol::anchor::payload_hash(&preimage);
            let valid_until = (chrono::Utc::now().timestamp() + 365 * 24 * 60 * 60).max(0) as u64;
            let anchor = client
                .create_anchor(
                    chain_sdk::AnchorType::KeyEncryption,
                    &payload_hash,
                    valid_until,
                    chain_sdk::AnchorCreateOptions {
                        subject: Some(chain_sdk::AnchorSubject::Email(email.clone())),
                        public_payload: Some(
                            serde_json::json!({"enc_pub_b64": enc_pub_b64, "did": did}),
                        ),
                        service_id: None,
                    },
                )
                .await
                .map_err(|error| {
                    activation_error(
                        StatusCode::BAD_GATEWAY,
                        "key_encryption_anchor_failed",
                        Some(error.to_string()),
                    )
                })?;
            key_encryption_anchor_id = Some(anchor);
        }
        did_issuer = Some(issuer);
    }

    if !anchor_id.is_empty() {
        state
            .factories
            .email
            .env_factory
            .db
            .set_address_anchor(&email, &anchor_id)
            .await
            .map_err(|e| {
                activation_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database error",
                    Some(e.to_string()),
                )
            })?;
    }
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "success": true,
            "status": "activated",
            "raw_key": raw_key,
            "system_id": sid,
            "email_address": email,
            "kind": if already_active { "rotation" } else { "new" },
            "expires_at": expires_at,
            "aimail_client_id": aimail_client_id,
            "manager_address": manager_address,
            // Echo what the gateway now holds, so a client can confirm the registration instead of
            // assuming it (and so a re-anchor is observable in the response).
            "anchor_id": anchor_id,
            // M2: the DID side has its own names, deliberately not `anchor_id`.
            "did_anchor_id": did_anchor_id,
            "did_api_anchor_id": did_api_anchor_id,
            "key_encryption_anchor_id": key_encryption_anchor_id,
            "domain_control_anchor_id": domain_control_anchor_id,
            "domain_control_txt_value": domain_control_txt_value,
            "did_state": if did.is_empty() { "absent" } else { "bound" },
            "issuer_did": did_issuer,
        })),
    ))
}

// ── Public self-service apply (base pilot) ────────────────────────
//
// Verification codes live in the in-process verification map (email_verify
// module, ported from the advanced gateway). Mails go through the real
// outbound queue; the /apply webapp reads them back via the public outbox
// endpoint. Production delivery is SMTP — the readback endpoint is a pilot
// convenience and test fixtures read the SMTP spool directly.

fn random_code(prefix: &str) -> String {
    generate_activation_code(Some(&format!("{prefix}-")))
}

fn verification_email_body(code: &str) -> String {
    format!(
        "Hello,\n\nYour AIMail verification code is:\n\n  {code}\n\nIt expires in 10 minutes. If you did not request this mail, please ignore it.\n\nBest regards,\nAIMail Team\n"
    )
}

/// POST /api/v1/public/email-verify/send {name, email}
/// → {ok:true, retry_after:120} | 429 {error:"cooldown", retry_after}
///
/// Codes live in the in-process verification map (email_verify module,
/// ported from the advanced gateway); the mail itself goes through the real
/// outbound queue so delivery and retry semantics match production.
///
/// `name` is required and recorded with the code: verification is a
/// name+email+code triple match (reform §3.3).
pub async fn apply_email_verify_send(
    State(state): State<HttpState>,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let email = body
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !email.contains('@') || name.is_empty() {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "valid name and email are required",
            None,
        ));
    }
    let code = match crate::core::api::email_verify::issue(&email, &name) {
        Ok(c) => c,
        Err(retry_after) => {
            return Err(activation_error(
                StatusCode::TOO_MANY_REQUESTS,
                &format!("cooldown — retry in {retry_after}s"),
                Some("send cooldown not elapsed".into()),
            ));
        }
    };
    enqueue_apply_email(
        &state,
        &email,
        "AIMail verification code",
        &verification_email_body(&code),
    )
    .await?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "retry_after": crate::core::api::email_verify::SEND_COOLDOWN.as_secs(),
        })),
    ))
}

fn urlencoding(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '@' => c.to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

/// Queue an application email through the real outbound pipeline (the
/// advanced gateway's pattern): create_outbound + first-delivery trigger.
/// The public outbox endpoint reads these queued rows back by recipient.
async fn enqueue_apply_email(
    state: &HttpState,
    to_email: &str,
    subject: &str,
    body: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let from = state.config.system_sender();
    let recipients = serde_json::json!({ "to": [to_email], "cc": [] }).to_string();
    let id = format!("apply-{}", uuid::Uuid::new_v4());
    state
        .factories
        .email
        .create_outbound(
            &id,
            "admin",
            &from,
            &recipients,
            subject,
            body,
            None,
            None,
            None,
            state.config.retry.max_attempts as i32,
        )
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::BAD_GATEWAY,
                "failed to queue email",
                Some(e.to_string()),
            )
        })?;
    state.dispatch_first_delivery(&id);
    Ok(())
}

/// POST /api/v1/public/email-verify/check {name, email, code}
/// → {ok:true} | 404 {ok:false, reason:"no_code"}
/// | 403 {ok:false, reason:"bad_code", remaining:N}
///
/// Async frontend check: NEVER issues credentials — the full submit still
/// re-verifies server-side. Shared attempt budget with submit (in-process
/// verification map, ported from the advanced gateway). Requires the same
/// name+email+code triple as the submit path.
pub async fn apply_email_verify_check(
    State(_state): State<HttpState>,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let email = body
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if !email.contains('@') || name.is_empty() || code.is_empty() {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "name, email and code are required",
            None,
        ));
    }
    match crate::core::api::email_verify::verify(&email, &name, code) {
        Ok(()) => Ok((StatusCode::OK, Json(serde_json::json!({"ok": true})))),
        Err(crate::core::api::email_verify::VerifyError::NoCode) => Err(activation_error(
            StatusCode::NOT_FOUND,
            "no live verification code for this email; send a new one",
            None,
        )),
        Err(crate::core::api::email_verify::VerifyError::Attempts(remaining)) => {
            Err(activation_error(
                StatusCode::FORBIDDEN,
                "verification code mismatch",
                Some(format!("{remaining} attempt(s) left")),
            ))
        }
    }
}

/// GET /api/v1/public/outbox?email=... — readback of the real outbound queue
/// for a recipient (pilot convenience; production delivery is SMTP).
pub async fn apply_outbox(
    State(state): State<HttpState>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let email = q
        .get("email")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    if !email.contains('@') {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "email is required",
            None,
        ));
    }
    let mail = state
        .factories
        .email
        .env_factory
        .db
        .list_outbound_for_recipient(&email, 20)
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            )
        })?;
    let items: Vec<serde_json::Value> = mail
        .into_iter()
        .map(|(id, subject, body, created_at)| {
            serde_json::json!({
                "id": id, "subject": subject, "body": body, "created_at": created_at
            })
        })
        .collect();
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({"email": email, "messages": items})),
    ))
}

/// GET /api/v1/public/system/domains — current single system's bare domains.
pub async fn apply_system_domains(
    State(state): State<HttpState>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let rows = state
        .factories
        .email
        .env_factory
        .db
        .current_system_domains()
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            )
        })?;
    let domains: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(sid, domain)| {
            serde_json::json!({
                "system_id": sid, "domain": domain
            })
        })
        .collect();
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({"domains": domains})),
    ))
}

/// Server-side re-verification at submit time (advanced pattern): the
/// frontend check only unlocks the form; the full submit re-verifies the
/// code against the in-process verification map. One attempt budget per code
/// lifetime, shared between the two paths.
async fn require_email_verified(
    email: &str,
    name: &str,
    verify_code: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    match crate::core::api::email_verify::verify(email, name, verify_code) {
        Ok(()) => Ok(()),
        Err(crate::core::api::email_verify::VerifyError::NoCode) => Err(activation_error(
            StatusCode::FORBIDDEN,
            "email verification code not found or expired — send a new one",
            None,
        )),
        Err(crate::core::api::email_verify::VerifyError::Attempts(remaining)) => {
            Err(activation_error(
                StatusCode::FORBIDDEN,
                "wrong email verification code",
                Some(format!("{remaining} attempt(s) left")),
            ))
        }
    }
}

#[cfg(test)]
fn system_activation_email(name: &str, domain: &str, code: &str, gateway_url: &str) -> String {
    let greeting = if name.is_empty() {
        "Hello,".to_string()
    } else {
        format!("Hello {name},")
    };
    format!(
        "{greeting}\n\nAn AIMail system is ready for your agent:\n\n  system: {domain}\n\nPlease activate it within 7 days.\n\nCopy the message below into your agent's conversation and let the agent activate the system:\n\nActivate my AIMail system {domain} using the activation code {code}. AIMail gateway is at {gateway_url}. Follow the step-by-step instructions at https://raw.githubusercontent.com/metercai/aimail/main/docs/agent-self-setup.md\n\nThis code is sent only once - please keep this email.\nPlease do not reply to this email - it is sent automatically.\n\nBest regards,\nAIMail Team\n"
    )
}

fn address_activation_email(
    name: &str,
    address: &str,
    code: &str,
    _manager: &str,
    gateway_url: &str,
) -> String {
    let greeting = if name.is_empty() {
        "Hello,".to_string()
    } else {
        format!("Hello {name},")
    };
    let prompt = address_activation_prompt(address, gateway_url, code);
    format!(
        "{greeting}\n\nAn AIMail mailbox is ready for your agent:\n\n  address: {address}\n\nPlease activate it within 24 hours.\n\nIf your agent does not have aimail_address, install or enable the AIMail plugin through your host's normal plugin/extension mechanism (not the aimail install CLI).\n\nCopy the message below into your agent's conversation and let the agent bind the address:\n\n{prompt}\n\nThis code is sent only once - please keep this email.\nPlease do not reply to this email - it is sent automatically.\n\nBest regards,\nAIMail Team\n"
    )
}

/// POST /api/v1/public/apply-address {email, name, agentname, domain, email_verify_code}
pub async fn apply_address_public(
    State(state): State<HttpState>,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let email = body
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let email_verify_code = body
        .get("email_verify_code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let agentname = body
        .get("agentname")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let domain = body
        .get("domain")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !email.contains('@') || name.is_empty() || agentname.is_empty() || domain.is_empty() {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "name, email, agentname and domain are required",
            None,
        ));
    }
    let Some(agentname) = valid_agentname(&agentname) else {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "invalid agentname",
            None,
        ));
    };
    require_email_verified(&email, name, &email_verify_code).await?;
    let domains = state
        .factories
        .email
        .env_factory
        .db
        .current_system_domains()
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            )
        })?;
    let Some((sid, _)) = domains
        .into_iter()
        .find(|(_, d)| d.eq_ignore_ascii_case(&domain))
    else {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "domain is not offered by this gateway",
            None,
        ));
    };
    let address = format!("{}@{}", agentname, domain);
    let db = &state.factories.email.env_factory.db;
    let codes = crate::core::api::activation::generate_activation_codes(
        db,
        &sid,
        &domain,
        Some(&address),
        1,
    )
    .await
    .map_err(|e| {
        activation_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database error",
            Some(e.to_string()),
        )
    })?;
    let code = codes.into_iter().next().unwrap_or_default();
    // The applicant becomes the address's default manager (safety officer).
    // Record it on the code row (applicant_email, same column as the advanced
    // activation-code structure) so activation (activate_address_code) can
    // wire manager + whitelist the same way admin registration does.
    let code_hash = crate::core::api::auth::sha256_hex(&code);
    if let Err(e) = db.set_activation_code_applicant(&code_hash, &email).await {
        tracing::warn!(
            operation = "set_activation_code_applicant",
            error = %e,
            "Failed to record applicant as default manager on activation code"
        );
    }
    let gateway_url = crate::core::server::api_endpoint_url(&state.config);
    let body = address_activation_email(name, &address, &code, &email, &gateway_url);
    if let Err(e) = enqueue_apply_email(
        &state,
        &email,
        &format!("AIMail address activation code for {address}"),
        &body,
    )
    .await
    {
        db.delete_activation_code(&crate::core::api::auth::sha256_hex(&code))
            .await
            .ok();
        return Err(e);
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "created", "email": email, "system_id": sid, "domain": domain, "address": address, "activation_code": code,
            "outbox": format!("/api/v1/public/outbox?email={}", urlencoding(&email)),
        })),
    ))
}

/// GET /apply — pilot SPA (email verification + address claim).
pub async fn apply_page() -> Html<&'static str> {
    Html(APPLY_PAGE)
}

const APPLY_PAGE: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Claim Activation Code - AIMail</title>
<style>
:root{--bg:#0f1117;--card:#1a1d27;--border:#2d3143;--primary:#5b6af0;--primary-hover:#4a58d4;--text:#e4e6eb;--label:#8b8fa3}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,sans-serif}
main{max-width:440px;margin:56px auto;padding:0 16px}h1{font-size:20px;margin:0 0 8px}
p.lead{color:var(--label);font-size:13px;margin:0 0 20px}
section{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;margin:14px 0}
h2{font-size:14px;margin:0 0 12px}label{display:block;color:var(--label);font-size:13px;margin:10px 0 5px}
input,select{width:100%;padding:10px;background:#11141d;border:1px solid var(--border);border-radius:8px;color:var(--text);font-size:14px}
.row{display:flex;gap:8px}.row>*{flex:1}
button{padding:10px 14px;border:0;border-radius:8px;background:var(--primary);color:#fff;font-size:13px;cursor:pointer}
button:hover{background:var(--primary-hover)}button.secondary{background:#252938;color:var(--text)}
pre{background:#11141d;border:1px solid var(--border);border-radius:8px;padding:10px;white-space:pre-wrap;font-size:12px;color:var(--text)}
#msg{font-size:13px;color:#6ee7a8;margin-top:10px}#msg.err{color:#f28b82}.muted{color:var(--label);font-size:12px}
</style></head><body><main>
<h1>Claim Activation Code</h1>
<p class="lead">Verify your email, then claim an address activation code. Mails are delivered by the gateway; the outbox below shows what was queued for your address.</p>
<section><h2>1. Email verification</h2>
<label for="email">Email</label><input id="email" placeholder="you@example.com" autocomplete="email">
<label for="aname">Name</label><input id="aname" placeholder="Your name — must match the code request">
<div class="row"><button onclick="sendCode()">Send code</button><button class="secondary" onclick="checkCode()">Verify</button></div>
<label for="vcode">Verification code</label><input id="vcode" placeholder="6-digit code" inputmode="numeric">
<div id="msg"></div><button class="secondary" onclick="showOutbox()">Show outbox</button><pre id="inbox"></pre>
</section>
<section><h2>2. Claim address code</h2>
<div class="row"><label for="agentname">Agent name<input id="agentname" placeholder="alice"></label><label for="adomain">Domain<select id="adomain"></select></label></div>
<button onclick="applyAddress()">Claim address activation code</button></section>
<section><h2>Result</h2><pre id="out"></pre><p class="muted">Codes are single-use. Keep the email.</p></section>
</main>
<script>
const $=id=>document.getElementById(id);const msg=(t,e)=>{$('msg').textContent=t;$('msg').className=e?'err':''};
async function j(url,opt){const r=await fetch(url,opt);const t=await r.text();let v;try{v=JSON.parse(t)}catch{v={raw:t}}if(!r.ok)throw new Error(v.error||v.detail||t);return v}
async function loadDomains(){try{const v=await j('/api/v1/public/system/domains');for(const sel of ['adomain']){$(sel).innerHTML=v.domains.map(d=>`<option value="${d.domain}">${d.domain}</option>`).join('')}}catch(e){msg(e.message,1)}}
async function sendCode(){try{await j('/api/v1/public/email-verify/send',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:$('email').value,name:$('aname').value})});$('out').textContent='Verification code sent to your email.';showOutbox()}catch(e){msg(e.message,1)}}
async function checkCode(){try{await j('/api/v1/public/email-verify/check',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:$('email').value,name:$('aname').value,code:$('vcode').value})});msg('Email verified.',0)}catch(e){msg(e.message,1)}}
async function showOutbox(){try{const v=await j('/api/v1/public/outbox?email='+encodeURIComponent($('email').value));$('inbox').textContent=v.messages.map(m=>`#${m.id} ${m.subject}\n${m.body}`).join('\n---\n')}catch(e){$('inbox').textContent=e.message}}
async function applyAddress(){try{const v=await j('/api/v1/public/apply-address',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:$('email').value,name:$('aname').value,agentname:$('agentname').value,domain:$('adomain').value,email_verify_code:$('vcode').value})});$('out').textContent=JSON.stringify(v,null,2);showOutbox()}catch(e){msg(e.message,1)}}
loadDomains();
</script></body></html>"#;

/// Base-only activation router (composed by src/server.rs, never by advanced).
pub fn base_activation_router(state: HttpState) -> Router {
    Router::new()
        .route(
            "/api/v1/public/activation-code/preflight",
            post(preflight_activation_code_handler),
        )
        .route("/api/v1/activate-system", post(activate_system_handler))
        .route(
            "/api/v1/public/email-verify/send",
            post(apply_email_verify_send),
        )
        .route(
            "/api/v1/public/email-verify/check",
            post(apply_email_verify_check),
        )
        .route("/api/v1/public/outbox", get(apply_outbox))
        .route("/api/v1/public/system/domains", get(apply_system_domains))
        .route("/api/v1/public/apply-address", post(apply_address_public))
        .route("/apply", get(apply_page))
        .with_state(state)
}

// ── Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::strategy::BaseSystemStore;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_env_factory() -> (
        crate::core::storage::Database,
        crate::core::factory::EnvFactory,
    ) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aimailgw-act-test-{ts}"));
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::core::storage::Database::open(dir.join("aimail.db"), 4, None).unwrap();
        let factory = crate::core::factory::EnvFactory::new(
            std::sync::Arc::new(db.clone()),
            std::sync::Arc::new(BaseSystemStore),
        );
        (db, factory)
    }

    async fn insert_code(db: &crate::core::storage::Database, code: &str, email: &str) {
        let hash = crate::core::api::auth::sha256_hex(code);
        db.insert_activation_code(&hash, code, "address", "sys-test", "test.com", email, None)
            .await
            .unwrap();
    }

    // M3: address activation is DID-only and must not issue an agent API key.
    #[tokio::test]
    async fn activate_code_does_not_issue_agent_api_key() {
        let (db, factory) = temp_env_factory();
        insert_code(&db, "addr-test-0001", "alice@test.com").await;

        let (raw_key, key_id) =
            activate_address_code(&db, "addr-test-0001", "alice@test.com", &factory)
                .await
                .expect("activation must succeed");

        assert!(raw_key.is_empty());
        assert_eq!(key_id, 0);
        assert!(factory
            .db
            .get_api_key_by_email("alice@test.com")
            .await
            .unwrap()
            .is_none());
    }

    // P1-1: a code bound to one address cannot be activated for another.
    #[tokio::test]
    async fn activate_code_rejects_unbound_address() {
        let (db, factory) = temp_env_factory();
        insert_code(&db, "addr-test-0002", "alice@test.com").await;

        let err = activate_address_code(&db, "addr-test-0002", "bob@test.com", &factory)
            .await
            .expect_err("bound code must reject a different address");
        assert!(err.to_string().contains("bound to a different address"));

        // Case-insensitive match on the bound address still works, without minting a key.
        let (raw_key, _) = activate_address_code(&db, "addr-test-0002", "Alice@Test.COM", &factory)
            .await
            .expect("case-insensitive bound match must succeed");
        assert!(raw_key.is_empty());
        assert!(factory
            .db
            .get_api_key_by_email("Alice@Test.COM")
            .await
            .unwrap()
            .is_none());
    }

    // P1-1: batch codes (empty binding) remain usable with any address.
    #[tokio::test]
    async fn activate_code_empty_binding_accepts_any_address() {
        let (db, factory) = temp_env_factory();
        insert_code(&db, "addr-test-0003", "").await;

        let (raw_key, _) = activate_address_code(&db, "addr-test-0003", "carol@test.com", &factory)
            .await
            .expect("unbound batch code must accept any address");
        assert!(raw_key.is_empty());
        assert!(factory
            .db
            .get_api_key_by_email("carol@test.com")
            .await
            .unwrap()
            .is_none());
    }

    // P1-1: concurrent redemptions of one code must yield exactly one key —
    // the claim is an atomic UPDATE ... WHERE claimed = 0, so the loser
    // gets affected=0 (or a None lookup if it reads after the claim) and is
    // rejected instead of minting a second key. The exact loser message
    // depends on interleaving, so we assert the invariant, not the wording.
    #[tokio::test]
    async fn concurrent_activation_of_same_code_yields_single_key() {
        let (db, factory) = temp_env_factory();
        insert_code(&db, "addr-test-race", "race@test.com").await;

        let (r1, r2) = tokio::join!(
            activate_address_code(&db, "addr-test-race", "race@test.com", &factory),
            activate_address_code(&db, "addr-test-race", "race@test.com", &factory),
        );
        let ok_count = [r1.as_ref(), r2.as_ref()]
            .iter()
            .filter(|r| r.is_ok())
            .count();
        assert_eq!(ok_count, 1, "exactly one concurrent redemption may succeed");
        let loser = [r1, r2]
            .into_iter()
            .find_map(|r| r.err())
            .expect("one side must fail");
        let msg = loser.to_string();
        assert!(
            msg.contains("already redeemed") || msg.contains("invalid or expired"),
            "loser must be rejected, got: {msg}"
        );
        // M3 does not mint agent keys; the concurrency invariant is the single activation.
        assert!(db
            .get_api_key_by_email("race@test.com")
            .await
            .expect("key lookup")
            .is_none());
    }

    // ── D7: a panic while holding the lock must not brick the limiter ─────
    #[test]
    fn d7_poisoned_activation_lock_still_serves_requests() {
        use std::panic;
        let ip = "203.0.113.7".parse::<IpAddr>().unwrap();
        // Poison the lock: lock it and panic while holding it.
        let _ = panic::catch_unwind(|| {
            let _g = ACTIVATION_ATTEMPTS.lock().unwrap();
            panic!("inject");
        });
        assert!(ACTIVATION_ATTEMPTS.is_poisoned(), "setup: lock is poisoned");

        // The next normal check must still work (into_inner, not a panic
        // into 500s), and the limiter must behave as before.
        assert!(
            check_activation_limit(ip),
            "poisoned lock must not block normal traffic"
        );
        for _ in 0..ACTIVATION_MAX_FAILURES {
            record_activation_failure(ip);
        }
        assert!(
            !check_activation_limit(ip),
            "failure cap still enforced after poison"
        );
        clear_activation_limit(ip);
        assert!(check_activation_limit(ip), "clear works after poison");
    }
}

#[cfg(test)]
mod activation_status_tests {
    use crate::core::errors::{app_error_status, AppError};
    use axum::http::StatusCode;

    #[test]
    fn d4_double_spend_maps_to_gone() {
        // A second redeem of a consumed code must be 410, not 500 (v1.0.7
        // contract). D4: the *state* (error variant) decides the status —
        // no wording inspection.
        assert_eq!(
            app_error_status(&AppError::ActivationCodeGone(
                "activation code already redeemed".into()
            )),
            StatusCode::GONE
        );
        assert_eq!(
            app_error_status(&AppError::ActivationCodeGone(
                "activation code expired".into()
            )),
            StatusCode::GONE
        );
    }

    #[test]
    fn d4_activation_status_contract() {
        // Only the gone state is 410 — an unknown/internal failure must not
        // silently become 410 (the old string matcher's failure mode).
        assert_eq!(
            app_error_status(&AppError::Internal("claim code: boom".into())),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            app_error_status(&AppError::Forbidden(
                "activation code is bound to a different address".into()
            )),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn d12_code_count_parsing_rejects_out_of_range() {
        use super::parse_code_count;
        use serde_json::json;
        assert_eq!(
            parse_code_count(None),
            None,
            "absent field -> caller default"
        );
        assert_eq!(parse_code_count(Some(&json!(1))), Some(1));
        assert_eq!(parse_code_count(Some(&json!(10_000))), Some(10_000));
        assert_eq!(
            parse_code_count(Some(&json!(10_001))),
            None,
            "above batch cap"
        );
        assert_eq!(parse_code_count(Some(&json!(0))), None, "zero rejected");
        assert_eq!(
            parse_code_count(Some(&json!(u32::MAX as u64 + 1))),
            None,
            "does not fit u32 (defensive on narrow targets)"
        );
        // u32::MAX itself exceeds the batch cap, so it is rejected by the cap
        // (the u32-fit check is a belt-and-braces guard for narrow targets).
        assert_eq!(parse_code_count(Some(&json!(u32::MAX as u64))), None);
    }
    #[test]
    fn shared_code_extract_handles_quotes_and_ambiguity() {
        let one = "sys-1111-2222-3333-4444-5555-6666";
        let body = format!("my code is {one}\n\n> code: {one}");
        assert_eq!(super::extract_activation_code(&body), Ok(one.to_string()));
        assert_eq!(
            super::extract_activation_code("no code here"),
            Err(super::CodeExtractError::NoCode)
        );
        let two = format!("{one} addr-aaaa-bbbb-cccc-dddd-eeee-ffff");
        assert_eq!(
            super::extract_activation_code(&two),
            Err(super::CodeExtractError::Multiple)
        );
    }

    #[test]
    fn shared_bare_domain_normalization() {
        assert_eq!(
            super::normalize_bare_domain("  Mail.Example.COM "),
            Some("mail.example.com".to_string())
        );
        for bad in ["", "no-dot", "a@b.com", "two words.com"] {
            assert!(super::normalize_bare_domain(bad).is_none(), "{bad}");
        }
        assert!(super::ActivationCodeKind::SystemShared.allowed_for_email_reply());
        assert!(!super::ActivationCodeKind::Address.allowed_for_email_reply());
    }

    #[test]
    fn activation_code_format_is_unified() {
        use super::random_code;
        let re = regex::Regex::new(r"^(sys|addr)-([0-9a-f]{4}-){5}[0-9a-f]{4}$").unwrap();
        for prefix in ["sys", "addr"] {
            let code = random_code(prefix);
            assert!(re.is_match(&code), "bad code: {code}");
        }
    }

    #[test]
    fn email_templates_are_english_and_advanced_aligned() {
        let sys = super::system_activation_email(
            "Ada",
            "test.local",
            "sys-1111-2222-3333-4444-5555-6666",
            "http://gw",
        );
        assert!(sys.contains("within 7 days"));
        assert!(sys.contains("Activate my AIMail system test.local"));
        assert!(
            !sys.contains("dsh") && !sys.contains("renew") && !sys.contains("valid for the period")
        );
        let addr = super::address_activation_email(
            "Ada",
            "alice@test.local",
            "addr-1111-2222-3333-4444-5555-6666",
            "ada@example.com",
            "http://gw",
        );
        assert!(addr.contains("within 24 hours"));
        assert!(addr.contains(
            "Use `aimail_address` to activate and bind the dedicated AIMail mailbox alice@test.local for this agent"
        ));
        assert!(addr
            .contains("gateway: http://gw; activation code: addr-1111-2222-3333-4444-5555-6666"));
        // The prompt must NOT list per-host commands (it would grow with every new host): it points
        // the agent at the lookup endpoint, and the agent supplies its own host id there.
        assert!(
            addr.contains("/api/v1/agent-setup/bootstrap"),
            "the prompt hands the agent ONE host-free command: {addr}"
        );
        assert!(
            !addr.contains("setup/install"),
            "the prompt must not send the agent to a per-host recipe: {addr}"
        );
        assert!(
            addr.contains("`uname -s` can be executed"),
            "the agent must be told to PROBE its shell, not to guess the platform: {addr}"
        );
        assert!(
            addr.contains("bootstrap?shell=sh"),
            "the POSIX branch must ask the gateway for the sh variant explicitly: {addr}"
        );
        assert!(
            addr.contains("-UseBasicParsing"),
            "the Windows branch must use a form that works in PowerShell 5.1 too: {addr}"
        );
        assert!(
            !addr.contains('\\'),
            "escaped quotes must not leak into the prompt text: {addr}"
        );
        assert!(
            addr.contains("\"iwr -Uri") && addr.contains("-UseBasicParsing"),
            "the no-POSIX branch must carry a runnable PowerShell 5.1 command: {addr}"
        );
        assert!(
            addr.contains("needs one restart"),
            "the restart is the user's action and must be stated plainly: {addr}"
        );
        assert!(
            !addr.contains("hand the command"),
            "the prompt must not tell the agent to hand the command to another tool: {addr}"
        );
        assert!(!addr.contains("no reinstallation is needed"));
        assert!(!addr.contains("agent_aimail"));
        assert!(!addr.contains("My safety officer"));
        assert!(
            !addr.contains("dsh")
                && !addr.contains("renew")
                && !addr.contains("valid for the period")
        );
        let sys_noname = super::system_activation_email(
            "",
            "test.local",
            "sys-1111-2222-3333-4444-5555-6666",
            "http://gw",
        );
        assert!(sys_noname.starts_with("Hello,\n"));
        let addr_noname = super::address_activation_email(
            "",
            "alice@test.local",
            "addr-1111-2222-3333-4444-5555-6666",
            "ada@example.com",
            "http://gw",
        );
        assert!(addr_noname.starts_with("Hello,\n"));
        let verify = super::verification_email_body("123456");
        assert!(verify.contains("It expires in 10 minutes"));
        for text in [&sys, &addr, &verify] {
            assert!(
                !text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
                "CJK in email"
            );
            assert!(
                !text.contains("dsh")
                    && !text.contains("renew")
                    && !text.contains("valid for the period")
            );
        }
    }

    #[test]
    fn apply_page_is_english_and_dark() {
        let p = super::APPLY_PAGE;
        assert!(p.contains("lang=\"en\""));
        assert!(p.contains("#0f1117"));
        assert!(p.contains("#5b6af0"));
        assert!(
            !p.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
            "CJK in /apply"
        );
        assert!(!p.contains("apply-system"));
        assert!(!p.contains("Claim system"));
        assert!(!p.contains("sdomain"));
    }
}
