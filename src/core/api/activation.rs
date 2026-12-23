//! Activation code handlers (core).

use axum::{
    extract::State,
    http::StatusCode,
    response::{Html, Json},
    routing::{get, post},
    Router,
};

/// System activation codes expire after 7 days; address codes are a 24-hour
/// application window (same as advanced shared-domain defaults).
const ADDRESS_CODE_TTL_HOURS: i64 = 24;

use crate::core::api::address_host_binding::ADDRESS_HOST_BINDING_OFFER_MAX_AGE_SECS;
use crate::core::api::types::{ErrorResponse, HttpState};
use crate::core::storage::{
    workspace_binding_valid_until_epoch, PendingActivationAddressHostBinding,
};
use chain_sdk::did_sdk::host::{
    issue_principal_host_binding, HostBindingAuthoritySigner, HostBindingClaims, HostBindingError,
    HostBindingState, HostExecutionProof,
};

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

    // V2 self-service + address lifecycle: the applicant becomes the
    // address's default manager (first activation; an existing non-empty
    // manager is preserved) and the code's validity becomes the address
    // expiry. Signature/persona are never touched. The whitelist entry uses
    // the EFFECTIVE manager read back after the write.
    let applicant = db.get_activation_code_applicant(&hash).await?;
    let validity_days = db.get_activation_code_address_validity(&hash).await?;
    let address_expires_at = if validity_days > 0 {
        Some(
            (chrono::Utc::now() + chrono::Duration::days(validity_days))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        )
    } else {
        None
    };
    if applicant.is_some() || validity_days > 0 {
        let effective = db
            .apply_address_activation_meta(
                email_address,
                &system_id,
                applicant.as_deref(),
                address_expires_at.as_deref(),
            )
            .await?;
        if !effective.is_empty() {
            if let Err(e) = factory
                .create_whitelist_entry(
                    email_address,
                    "all",
                    &effective,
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

    db.delete_activation_code(&hash).await?;
    Ok((raw_key, key_id))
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

fn activation_host_binding_valid_until(
    address_expires_at: Option<&str>,
) -> Result<Option<u64>, String> {
    let Some(epoch) = workspace_binding_valid_until_epoch(address_expires_at)
        .map_err(|error| format!("resolve address validity: {error}"))?
    else {
        return Ok(None);
    };
    u64::try_from(epoch)
        .map(Some)
        .map_err(|_| "address validity is outside the supported range".to_string())
}

fn activation_host_binding_error(error: HostBindingError) -> (StatusCode, Json<ErrorResponse>) {
    let (status, code) = match &error {
        HostBindingError::SigningFailed(_) | HostBindingError::AuthorityRejected(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_signing_failed",
        ),
        HostBindingError::NotActive => (StatusCode::CONFLICT, "address_host_binding_not_active"),
        HostBindingError::InvalidField { .. }
        | HostBindingError::UnsupportedProfile(_)
        | HostBindingError::HostProofInvalid(_)
        | HostBindingError::IssuerHostMismatch
        | HostBindingError::HostIdMismatch => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
        ),
    };
    activation_error(status, code, Some(error.to_string()))
}

async fn activation_address_host_binding_offer(
    state: &HttpState,
    email: &str,
    host_id: &str,
    initial_host_key_binding_hash: &str,
    initial_hkb_generation: u64,
) -> Result<serde_json::Value, String> {
    let host_authority = state
        .factories
        .email
        .env_factory
        .host_authority()
        .ok_or_else(|| "Gateway Host authority is not configured".to_string())?;
    let issuer = host_authority
        .address_issuer_did()
        .ok_or_else(|| "Gateway Address-authority issuer is not configured".to_string())?
        .to_string();
    let address_meta = state
        .factories
        .email
        .env_factory
        .resolve_domain_addr_meta(email)
        .await
        .map_err(|error| format!("resolve address metadata: {error}"))?;
    let expires_at = address_meta
        .as_ref()
        .and_then(|record| record.expires_at.clone());
    let valid_until = activation_host_binding_valid_until(expires_at.as_deref())?;
    let valid_from = u64::try_from(chrono::Utc::now().timestamp())
        .map_err(|_| "current time is outside the supported range".to_string())?;
    let claims = HostBindingClaims {
        issuer,
        subject_kind: "address".into(),
        subject_id: email.to_string(),
        host_id: host_id.to_string(),
        role: None,
        scope: None,
        workspace: None,
        valid_from,
        valid_until,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: initial_host_key_binding_hash.to_string(),
        initial_hkb_generation,
        issuer_host: host_authority.host_ref(),
    };
    claims.validate().map_err(|error| error.to_string())?;
    Ok(serde_json::json!({ "claims": claims }))
}

async fn prepare_activation_address_host_binding(
    state: &HttpState,
    email: &str,
    host_id: &str,
    did_present: bool,
    address_expires_at: Option<&str>,
    body: &serde_json::Value,
) -> Result<Option<(PendingActivationAddressHostBinding, String)>, (StatusCode, Json<ErrorResponse>)>
{
    let host_authority = state.factories.email.env_factory.host_authority();
    let has_address_authority = host_authority
        .as_ref()
        .is_some_and(|authority| authority.address_issuer_did().is_some());
    if did_present && !has_address_authority {
        return Err(activation_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            Some("Gateway Address authority is required to issue a DID EmailBindingVC".into()),
        ));
    }
    let claims_value = body.get("host_binding_claims").cloned();
    let acceptance_value = body.get("host_binding_acceptance").cloned();
    if claims_value.is_some() != acceptance_value.is_some() {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "address_host_binding_required",
            Some(
                "host_binding_claims and host_binding_acceptance must be supplied together".into(),
            ),
        ));
    }
    if (did_present || has_address_authority) && claims_value.is_none() {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "address_host_binding_required",
            Some("activation requires AddressHostBinding claims and Host acceptance".into()),
        ));
    }
    let Some(claims_value) = claims_value else {
        return Ok(None);
    };
    let Some(authority) = host_authority else {
        return Err(activation_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            Some("Gateway Host authority is not configured".into()),
        ));
    };
    let Some(issuer_did) = authority.address_issuer_did() else {
        return Err(activation_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            Some("Gateway Address-authority issuer is not configured".into()),
        ));
    };
    let claims: HostBindingClaims = serde_json::from_value(claims_value).map_err(|error| {
        activation_error(
            StatusCode::BAD_REQUEST,
            "invalid_address_host_binding",
            Some(error.to_string()),
        )
    })?;
    let acceptance: HostExecutionProof =
        serde_json::from_value(acceptance_value.expect("both host binding fields are present"))
            .map_err(|error| {
                activation_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_address_host_binding",
                    Some(error.to_string()),
                )
            })?;
    claims.validate().map_err(activation_host_binding_error)?;
    let expected_valid_until =
        activation_host_binding_valid_until(address_expires_at).map_err(|error| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "address_host_binding_clock_error",
                Some(error),
            )
        })?;
    let now = u64::try_from(chrono::Utc::now().timestamp()).map_err(|_| {
        activation_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "address_host_binding_clock_error",
            Some("current time is outside the supported range".into()),
        )
    })?;
    if claims.issuer != issuer_did
        || claims.subject_kind != "address"
        || claims.subject_id != email
        || claims.host_id != host_id
        || claims.role.is_some()
        || claims.scope.is_some()
        || claims.workspace.is_some()
        || claims.binding_state != HostBindingState::Active
        || claims.issuer_host != authority.host_ref()
        || claims.valid_from > now
        || claims
            .valid_from
            .saturating_add(ADDRESS_HOST_BINDING_OFFER_MAX_AGE_SECS)
            < now
        || claims.valid_until != expected_valid_until
    {
        return Err(activation_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
            Some("HostBinding claims do not match the activation Address policy".into()),
        ));
    }
    let signer: &dyn HostBindingAuthoritySigner = authority.address_issuer().ok_or_else(|| {
        activation_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            Some("Gateway Address-authority issuer is not configured".into()),
        )
    })?;
    let binding =
        issue_principal_host_binding(authority.host_context(), signer, claims, acceptance)
            .await
            .map_err(activation_host_binding_error)?;
    let binding_hash = binding
        .binding_hash()
        .map_err(activation_host_binding_error)?;
    let claims_json = serde_json::to_string(&binding.claims).map_err(|error| {
        activation_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization_error",
            Some(error.to_string()),
        )
    })?;
    let valid_until = expected_valid_until
        .map(|value| {
            i64::try_from(value).map_err(|_| {
                activation_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "address_host_binding_clock_error",
                    Some("address validity is outside the supported range".into()),
                )
            })
        })
        .transpose()?;
    Ok(Some((
        PendingActivationAddressHostBinding {
            binding_hash: binding_hash.clone(),
            host_id: binding.claims.host_id.clone(),
            issuer_did: issuer_did.to_string(),
            claims_json,
            valid_until,
        },
        binding_hash,
    )))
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
    let valid = !claimed && !frozen && !expired;
    let mut response = serde_json::json!({
        "valid": valid,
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
    });
    if valid {
        let host_id = body
            .get("host_id")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let initial_host_key_binding_hash = body
            .get("initial_host_key_binding_hash")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let initial_hkb_generation = body
            .get("initial_hkb_generation")
            .and_then(|value| value.as_u64())
            .unwrap_or(0);
        let host_binding_requested = body.get("host_id").is_some()
            || body.get("initial_host_key_binding_hash").is_some()
            || body.get("initial_hkb_generation").is_some();
        if host_binding_requested {
            let email = email.trim().to_ascii_lowercase();
            match activation_address_host_binding_offer(
                &state,
                &email,
                &host_id,
                &initial_host_key_binding_hash,
                initial_hkb_generation,
            )
            .await
            {
                Ok(offer) => response["address_host_binding_offer"] = offer,
                Err(error) => response["address_host_binding_error"] = serde_json::json!(error),
            }
        }
    }
    Json(response)
}

/// POST /api/v1/activate-address-code — AIMail-ClientJoin-v2 address activation.
///
/// The only address activation entry point. The request proves the HostDID
/// controls the code, address, stable HostID and workspace binding; the
/// AddressWorkspaceBinding state machine is enforced atomically at commit time.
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
    if code.is_empty() || !email.contains('@') {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "code and email_address are required",
            None,
        ));
    }
    // v2: every activation names the stable HostID and the AddressWorkspaceBinding-v1
    // digest. The old anchor_id field / ClientJoin-v1 preimage are gone.
    let host_id = body
        .get("host_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !crate::core::client::valid_host_id(&host_id) {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "host_id must be host_ followed by 64 lowercase hex characters",
            None,
        ));
    }
    let workspace_binding = body
        .get("workspace_binding")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !crate::core::client::valid_workspace_binding(&workspace_binding) {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "workspace_binding must be a 64-char lowercase hex digest",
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
    let (_code_type, sid, _domain, bound, claimed, expires_at, frozen) = meta;
    if claimed || frozen || is_expired(expires_at.as_deref()) {
        return Err(activation_error(
            StatusCode::GONE,
            "activation code is not redeemable",
            None,
        ));
    }
    // Step 1: code ownership is part of the proof/binding contract — reject a code
    // bound to another address before any mapping precheck or consumption.
    if !bound.is_empty() && !email.eq_ignore_ascii_case(&bound) {
        return Err(activation_error(
            StatusCode::FORBIDDEN,
            "activation code is bound to a different address",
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
                &host_id,
                &email,
                &did_api,
                &code_hash,
                &workspace_binding,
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
    let address_meta = state
        .factories
        .email
        .env_factory
        .resolve_domain_addr_meta(&email)
        .await
        .ok()
        .flatten();
    let address_expires_at = address_meta.as_ref().and_then(|r| r.expires_at.clone());
    let host_binding = prepare_activation_address_host_binding(
        &state,
        &email,
        &host_id,
        !did.is_empty(),
        address_expires_at.as_deref(),
        &body,
    )
    .await?;
    let (pending_address_host_binding, address_host_binding_hash) = match host_binding {
        Some((pending, hash)) => (Some(pending), Some(hash)),
        None => (None, None),
    };
    let subject_host = pending_address_host_binding
        .as_ref()
        .map(|pending| pending.host_id.clone())
        .unwrap_or_else(|| host_id.clone());
    // Step 2: mapping precheck. An active mapping may only be renewed by the same
    // holder/digest; a conflicting activation is refused BEFORE the code is consumed.
    // The final commit re-checks the same conditions atomically.
    if let Some(existing) = state
        .factories
        .email
        .env_factory
        .db
        .get_address_workspace_binding(&email)
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            )
        })?
    {
        if existing.state == "active"
            && (existing.holder_host_id != host_id
                || existing.workspace_binding != workspace_binding)
        {
            return Err((
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "workspace_binding_conflict".to_string(),
                    detail: Some(
                        "an active workspace binding exists for a different HostID or workspace; \
                         the owner must release it before re-activation"
                            .to_string(),
                    ),
                }),
            ));
        }
    }
    let (raw_key, _key_id) = activate_address_code(
        &state.factories.email.env_factory.db,
        code,
        &email,
        &state.factories.email.env_factory,
    )
    .await
    .map_err(|e| activation_error(e.status(), "activation failed", Some(e.to_string())))?;
    let aimail_client_id = client_claim.clone();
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
    let mut email_binding_vc: Option<serde_json::Value> = None;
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
                            idempotency_key: None,
                            subject_host: Some(subject_host.clone()),
                            ..Default::default()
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
        if let Some(anchor_id) = did_anchor_id.as_deref() {
            if let Some(vc) = client
                .issue_email_binding_vc(&did, &email, anchor_id, &subject_host)
                .await
                .map_err(|error| {
                    activation_error(
                        StatusCode::BAD_GATEWAY,
                        "email_binding_vc_failed",
                        Some(error.to_string()),
                    )
                })?
            {
                email_binding_vc = Some(serde_json::to_value(vc).map_err(|error| {
                    activation_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "email_binding_vc_serialization_failed",
                        Some(error.to_string()),
                    )
                })?);
            }
        }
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
                                idempotency_key: None,
                                subject_host: Some(subject_host.clone()),
                                ..Default::default()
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
                        idempotency_key: None,
                        subject_host: Some(subject_host.clone()),
                        ..Default::default()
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

    let manager_address = address_meta
        .as_ref()
        .map(|r| r.manager_address.clone())
        .unwrap_or_default();
    let welcome_eligible = !manager_address.trim().is_empty()
        && address_meta.as_ref().is_some_and(|r| {
            r.agent_persona.trim().is_empty() || r.agent_signature.trim().is_empty()
        });

    // Step 5: only after the chain/VC work succeeded, atomically write the
    // AddressWorkspaceBinding transition and the membership row (stable host_id +
    // current HostDID). A late concurrent conflict must fail without leaving an
    // active binding or welcome.
    let database = &state.factories.email.env_factory.db;
    let committed = match pending_address_host_binding {
        Some(pending) => {
            database
                .commit_activation_address_binding(
                    &client_claim,
                    &email,
                    &sid,
                    &host_id,
                    &workspace_binding,
                    address_expires_at.as_deref(),
                    welcome_eligible,
                    pending,
                )
                .await
        }
        None => {
            database
                .commit_address_workspace_binding(
                    &client_claim,
                    &email,
                    &sid,
                    &host_id,
                    &workspace_binding,
                    address_expires_at.as_deref(),
                    welcome_eligible,
                )
                .await
        }
    };
    let (binding_record, transition, _previous_client) = committed.map_err(|e| match e {
        crate::core::errors::AppError::Conflict(code) if code == "address_host_binding_stale" => {
            activation_error(
                StatusCode::CONFLICT,
                "address_host_binding_stale",
                Some("the AddressHostBinding no longer matches the activation validity".into()),
            )
        }
        crate::core::errors::AppError::Conflict(_) => (
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "workspace_binding_conflict".to_string(),
                detail: Some(
                    "an active workspace binding exists for a different HostID or workspace"
                        .to_string(),
                ),
            }),
        ),
        other => activation_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database error",
            Some(other.to_string()),
        ),
    })?;
    tracing::info!(
        operation = "address_workspace_binding_committed",
        email = %email,
        host_id = %host_id,
        mapping_version = binding_record.mapping_version,
        transition = transition.as_str(),
        "AddressWorkspaceBinding committed"
    );
    if binding_record.welcome_state == "pending" {
        // Do not block the activation response on welcome delivery: the worker
        // picks this up immediately (periodic scan is the crash fallback).
        crate::core::api::welcome::notify_welcome_worker();
    }
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "success": true,
            "status": "activated",
            "raw_key": raw_key,
            "system_id": sid,
            "email_address": email,
            "kind": transition.as_str(),
            // `expires_at` is the address lease (per-address validity) —
            // the old advanced activation response and the SDK's binding
            // provenance both read it. The code TTL is separate.
            "expires_at": address_expires_at,
            "code_expires_at": expires_at,
            "aimail_client_id": aimail_client_id,
            "manager_address": manager_address,
            "host_id": host_id,
            "workspace_binding": workspace_binding,
            "mapping_version": binding_record.mapping_version,
            "binding_state": binding_record.state,
            "address_host_binding_hash": address_host_binding_hash,
            "subject_host": subject_host,
            // M2: the DID side has its own names (`did_anchor_id` is the chain-owner anchor).
            "did_anchor_id": did_anchor_id,
            "email_binding_vc": email_binding_vc,
            "did_api_anchor_id": did_api_anchor_id,
            "key_encryption_anchor_id": key_encryption_anchor_id,
            "domain_control_anchor_id": domain_control_anchor_id,
            "domain_control_txt_value": domain_control_txt_value,
            "did_state": if did.is_empty() { "absent" } else { "bound" },
            "issuer_did": did_issuer,
        })),
    ))
}

/// POST /api/v1/address/workspace-binding/release — authoritative owner release.
///
/// Authorized by the current HostDID signature (`AIMail-AddressRelease-v1`) plus the
/// existing `(address, HostDID, system, host_id)` membership. An active binding is
/// set to `unbound`; a pending welcome is cancelled. Already-unbound / missing rows
/// are an idempotent success. EmailBinding/VC and address keys are not touched.
pub async fn release_workspace_binding_handler(
    State(state): State<HttpState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    let email = body
        .get("email_address")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let host_id = body
        .get("host_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let workspace_binding = body
        .get("workspace_binding")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let nonce = body
        .get("client_release_nonce")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let release_ts = body
        .get("client_release_ts")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let signature = body
        .get("client_release_signature")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !email.contains('@')
        || !crate::core::client::valid_host_id(&host_id)
        || !crate::core::client::valid_workspace_binding(&workspace_binding)
    {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "valid email_address, host_id and workspace_binding are required",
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
    let Some(client_id) = crate::core::client::canonical_client_id(&client_claim) else {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "X-Aimail-Client-Id must be a client did:key",
            None,
        ));
    };
    if signature.is_empty() || nonce.is_empty() || release_ts == 0 {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "client_release_signature, client_release_nonce and client_release_ts are required",
            None,
        ));
    }
    if nonce.len() > 128 {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "client release nonce is too long",
            None,
        ));
    }
    if (chrono::Utc::now().timestamp() - release_ts).abs() > 300 {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "client release proof timestamp is outside the window",
            None,
        ));
    }
    let env = &state.factories.email.env_factory;
    let Some(address_record) = env.lookup_domain_addr(&email).await.map_err(|e| {
        activation_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database error",
            Some(e.to_string()),
        )
    })?
    else {
        return Err(activation_error(
            StatusCode::NOT_FOUND,
            "address_not_found",
            Some(format!("'{email}' is not registered on this gateway")),
        ));
    };
    let system_id = address_record.system_id.clone();
    if !crate::core::client::verify_address_release_proof(
        &system_id,
        &client_id,
        &host_id,
        &email,
        &workspace_binding,
        &nonce,
        release_ts,
        &signature,
    ) {
        return Err(activation_error(
            StatusCode::BAD_REQUEST,
            "client release proof does not verify",
            None,
        ));
    }
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let consumed = env
        .db
        .consume_did_nonce(
            &format!("{client_id}:address-release"),
            &nonce,
            now_ms,
            600_000,
        )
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
            Some("client release nonce already used".to_string()),
        ));
    }
    let membership_host = env
        .db
        .aimail_client_membership_host(&client_id, &email, &system_id)
        .await
        .map_err(|e| {
            activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            )
        })?;
    let Some(membership_host) = membership_host else {
        return Err(activation_error(
            StatusCode::FORBIDDEN,
            "membership_not_found",
            Some("no client membership for this address and system".to_string()),
        ));
    };
    if membership_host != host_id {
        return Err(activation_error(
            StatusCode::FORBIDDEN,
            "host_id_mismatch",
            Some("the membership host_id does not match the request".to_string()),
        ));
    }
    let outcome = env
        .db
        .release_address_workspace_binding(&client_id, &email, &host_id, &workspace_binding)
        .await
        .map_err(|e| match e {
            crate::core::errors::AppError::Conflict(_) => (
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "workspace_binding_conflict".to_string(),
                    detail: Some(
                        "the active workspace binding belongs to a different HostID or digest"
                            .to_string(),
                    ),
                }),
            ),
            other => activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(other.to_string()),
            ),
        })?;
    let (status, mapping_version, welcome_state) = match outcome {
        crate::core::storage::WorkspaceBindingRelease::Released {
            mapping_version,
            welcome_state,
        } => ("released", Some(mapping_version), Some(welcome_state)),
        crate::core::storage::WorkspaceBindingRelease::AlreadyUnbound { mapping_version } => {
            ("already_unbound", mapping_version, None)
        }
    };
    tracing::info!(
        operation = "address_workspace_binding_released",
        email = %email,
        host_id = %host_id,
        status = %status,
        mapping_version = ?mapping_version,
        "AddressWorkspaceBinding release processed"
    );
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "status": status,
            "email_address": email,
            "host_id": host_id,
            "workspace_binding": workspace_binding,
            "binding_state": "unbound",
            "mapping_version": mapping_version,
            "welcome_state": welcome_state,
        })),
    ))
}

// ── Public self-service apply (base pilot) ────────────────────────
//
// Verification codes live in the in-process verification map (email_verify
// module, ported from the advanced gateway). Mails go through the real
// outbound queue and are delivered over SMTP; the /apply webapp only tells the
// applicant that the code was sent to their email.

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

/// Queue an application email through the real outbound pipeline (the
/// advanced gateway's pattern): create_outbound + first-delivery trigger.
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
async fn require_application_identity(
    db: &crate::core::storage::Database,
    email: &str,
    name: &str,
    verify_code: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    use crate::core::api::email_verify::{verify_application_identity, IdentityError, VerifyError};
    match verify_application_identity(db, email, name, verify_code).await {
        Ok(()) => Ok(()),
        Err(IdentityError::Verify(VerifyError::NoCode)) => Err(activation_error(
            StatusCode::FORBIDDEN,
            "email verification code not found or expired — send a new one",
            None,
        )),
        Err(IdentityError::Verify(VerifyError::Attempts(remaining))) => Err(activation_error(
            StatusCode::FORBIDDEN,
            "wrong email verification code",
            Some(format!("{remaining} attempt(s) left")),
        )),
        Err(IdentityError::NameConflict) => Err(activation_error(
            StatusCode::CONFLICT,
            "This email is already bound to a different name",
            None,
        )),
        Err(IdentityError::Db(e)) => Err(activation_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database error",
            Some(e.to_string()),
        )),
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

/// Shared safety-officer gate for an address application. Base and Advanced
/// both call this; an existing address without a manager is an invariant
/// violation and must not be claimable by a self-service applicant.
#[derive(Debug)]
pub enum AddressManagerError {
    Missing,
    Mismatch,
    Db(crate::core::errors::AppError),
}

pub async fn check_existing_address_manager(
    env_factory: &crate::core::factory::EnvFactory,
    address: &str,
    applicant_email: &str,
) -> Result<(), AddressManagerError> {
    let address = address.trim().to_lowercase();
    let applicant_email = applicant_email.trim().to_lowercase();
    let by_domain = env_factory
        .lookup_domain_addr(&address)
        .await
        .map_err(AddressManagerError::Db)?
        .is_some();
    let meta = env_factory
        .db
        .get_domain_addr_meta(&address)
        .await
        .map_err(AddressManagerError::Db)?;
    if !by_domain && meta.is_none() {
        return Ok(());
    }
    let Some(meta) = meta else {
        return Err(AddressManagerError::Missing);
    };
    if meta.manager_address.trim().is_empty() {
        return Err(AddressManagerError::Missing);
    }
    if !meta.manager_address.eq_ignore_ascii_case(&applicant_email) {
        return Err(AddressManagerError::Mismatch);
    }
    Ok(())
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
    let db = &state.factories.email.env_factory.db;
    require_application_identity(db, &email, name, &email_verify_code).await?;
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
    // Safety officer gate: shared with Advanced. An existing address may
    // only be claimed/renewed by its current manager; a managerless existing
    // address is an invariant violation, not a free-for-all.
    match check_existing_address_manager(&state.factories.email.env_factory, &address, &email).await
    {
        Ok(()) => {}
        Err(AddressManagerError::Missing) => {
            return Err(activation_error(
                StatusCode::FORBIDDEN,
                "address manager is not configured",
                Some("existing address has no safety officer".to_string()),
            ))
        }
        Err(AddressManagerError::Mismatch) => {
            return Err(activation_error(
                StatusCode::FORBIDDEN,
                "address is managed by another applicant",
                None,
            ))
        }
        Err(AddressManagerError::Db(e)) => {
            return Err(activation_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error",
                Some(e.to_string()),
            ))
        }
    }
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
<p class="lead">Verify your email, then claim an address activation code. The code is sent to your email address.</p>
<section><h2>1. Email verification</h2>
<label for="email">Email</label><input id="email" placeholder="you@example.com" autocomplete="email">
<label for="aname">Name</label><input id="aname" placeholder="Your name — must match the code request">
<div class="row"><button onclick="sendCode()">Send code</button><button class="secondary" onclick="checkCode()">Verify</button></div>
<label for="vcode">Verification code</label><input id="vcode" placeholder="6-digit code" inputmode="numeric">
<div id="msg"></div>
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
async function sendCode(){try{await j('/api/v1/public/email-verify/send',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:$('email').value,name:$('aname').value})});$('out').textContent='Verification code sent to your email. Please check your inbox.'}catch(e){msg(e.message,1)}}
async function checkCode(){try{await j('/api/v1/public/email-verify/check',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:$('email').value,name:$('aname').value,code:$('vcode').value})});msg('Email verified.',0)}catch(e){msg(e.message,1)}}
async function applyAddress(){try{await j('/api/v1/public/apply-address',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:$('email').value,name:$('aname').value,agentname:$('agentname').value,domain:$('adomain').value,email_verify_code:$('vcode').value})});$('out').textContent='Activation code sent to your email. Please check your inbox.'}catch(e){msg(e.message,1)}}
loadDomains();
</script></body></html>"#;

/// Base-only activation router (composed by src/server.rs, never by advanced).
pub fn base_activation_router(state: HttpState) -> Router {
    Router::new()
        .route(
            "/api/v1/public/activation-code/preflight",
            post(preflight_activation_code_handler),
        )
        .route(
            "/api/v1/public/email-verify/send",
            post(apply_email_verify_send),
        )
        .route(
            "/api/v1/public/email-verify/check",
            post(apply_email_verify_check),
        )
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

    #[tokio::test]
    async fn c04_shared_safety_officer_gate_covers_new_missing_and_mismatch() {
        let (db, factory) = temp_env_factory();

        // New address: no meta row, allowed.
        assert!(
            check_existing_address_manager(&factory, "new@test.com", "applicant@example.com")
                .await
                .is_ok()
        );

        db.upsert_domain_addr_meta("agent@test.com", "sys-test", None, None, None)
            .await
            .unwrap();
        assert!(matches!(
            check_existing_address_manager(&factory, "agent@test.com", "applicant@example.com")
                .await,
            Err(AddressManagerError::Missing)
        ));

        db.upsert_domain_addr_meta(
            "agent2@test.com",
            "sys-test",
            Some("other@example.com"),
            None,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            check_existing_address_manager(&factory, "agent2@test.com", "applicant@example.com")
                .await,
            Err(AddressManagerError::Mismatch)
        ));
        assert!(
            check_existing_address_manager(&factory, "agent2@test.com", "other@example.com")
                .await
                .is_ok()
        );

        // An address row without domain_addr_meta is also an anomaly.
        db.insert_system_domain("sd-no-meta", "sys-test", "legacy@test.com", None, None)
            .await
            .unwrap();
        assert!(matches!(
            check_existing_address_manager(&factory, "legacy@test.com", "applicant@example.com")
                .await,
            Err(AddressManagerError::Missing)
        ));
    }

    #[tokio::test]
    async fn address_activation_records_expiry_from_code_validity() {
        let (db, factory) = temp_env_factory();
        insert_code(&db, "addr-validity", "alice@test.com").await;
        let hash = crate::core::api::auth::sha256_hex("addr-validity");
        db.set_activation_code_applicant(&hash, "manager@example.com")
            .await
            .unwrap();
        db.set_activation_code_address_validity(&hash, 3)
            .await
            .unwrap();
        activate_address_code(&db, "addr-validity", "alice@test.com", &factory)
            .await
            .expect("activation must succeed");

        let meta = db
            .get_domain_addr_meta("alice@test.com")
            .await
            .unwrap()
            .expect("applicant activation writes meta");
        assert_eq!(meta.manager_address, "manager@example.com");
        let expires = chrono::DateTime::parse_from_rfc3339(
            meta.expires_at.as_deref().expect("expiry must be written"),
        )
        .unwrap()
        .with_timezone(&chrono::Utc);
        let remaining = expires - chrono::Utc::now();
        assert!(remaining > chrono::Duration::days(2));
        assert!(remaining < chrono::Duration::days(4));
    }

    // ── v2 activation / owner release handler tests ────────────────────────

    async fn activation_http_state(
        tag: &str,
    ) -> (
        std::sync::Arc<crate::core::storage::Database>,
        crate::core::api::types::HttpState,
        tokio::sync::mpsc::Receiver<String>,
    ) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aimailgw-act-http-{tag}-{ts}"));
        std::fs::create_dir_all(&dir).unwrap();
        let db = std::sync::Arc::new(
            crate::core::storage::Database::open(dir.join("aimail.db"), 4, None).unwrap(),
        );
        let mut config = crate::core::config::Config::default();
        config.storage.path = dir.clone();
        let (trigger_tx, trigger_rx) = tokio::sync::mpsc::channel(8);
        let state = crate::core::api::types::HttpState {
            factories: crate::core::email::factory::MailFactories::new(
                db.clone(),
                &dir,
                std::sync::Arc::new(BaseSystemStore),
            ),
            metrics: std::sync::Arc::new(crate::core::api::monitor::Metrics::new()),
            config,
            trigger_tx,
            extensions: std::sync::Arc::new(crate::core::strategy::ExtensionProviders::base()),
            dns_resolver: None,
            domain_control_resolver: None,
            send_deduper: crate::core::api::dedup::SendDeduper::new(
                std::time::Duration::from_secs(60),
                64,
            ),
            delivery_slot: crate::core::api::types::SingleSlotLock::new(),
            sse_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(
                tokio::sync::Semaphore::MAX_PERMITS,
            )),
            anchor_client: None,
            health_extra: None,
        };
        (db, state, trigger_rx)
    }

    fn join_client(seed: [u8; 32]) -> (String, String, ed25519_dalek::SigningKey) {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let mut data = vec![0xed, 0x01];
        data.extend_from_slice(&public);
        let bare = format!("z{}", bs58::encode(data).into_string());
        (format!("did:key:{bare}"), bare, signing)
    }

    #[allow(clippy::too_many_arguments)]
    fn join_proof(
        signing: &ed25519_dalek::SigningKey,
        client_id: &str,
        host_id: &str,
        email: &str,
        code: &str,
        workspace_binding: &str,
        nonce: &str,
        ts: i64,
    ) -> String {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        let preimage = crate::core::client::client_join_preimage(
            "sys-test",
            client_id,
            host_id,
            email,
            "",
            &crate::core::api::auth::sha256_hex(code),
            workspace_binding,
            nonce,
            ts,
        )
        .unwrap();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing.sign(&preimage).to_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    async fn activate_v2(
        state: &crate::core::api::types::HttpState,
        code: &str,
        email: &str,
        host_id: &str,
        workspace_binding: &str,
        client_header: &str,
        signing: &ed25519_dalek::SigningKey,
        nonce: &str,
    ) -> Result<(StatusCode, serde_json::Value), (StatusCode, Json<ErrorResponse>)> {
        let ts = chrono::Utc::now().timestamp();
        let signature = join_proof(
            signing,
            client_header,
            host_id,
            email,
            code,
            workspace_binding,
            nonce,
            ts,
        );
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-aimail-client-id", client_header.parse().unwrap());
        let body = serde_json::json!({
            "code": code,
            "email_address": email,
            "host_id": host_id,
            "workspace_binding": workspace_binding,
            "client_proof_nonce": nonce,
            "client_proof_ts": ts,
            "client_proof_signature": signature,
        });
        super::activate_address_code_compat_handler(
            axum::extract::State(state.clone()),
            headers,
            Json(body),
        )
        .await
        .map(|(status, Json(value))| (status, value))
    }

    #[allow(clippy::too_many_arguments)]
    async fn release_v2(
        state: &crate::core::api::types::HttpState,
        email: &str,
        host_id: &str,
        workspace_binding: &str,
        client_header: &str,
        signing: &ed25519_dalek::SigningKey,
        nonce: &str,
    ) -> Result<(StatusCode, serde_json::Value), (StatusCode, Json<ErrorResponse>)> {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        let ts = chrono::Utc::now().timestamp();
        let preimage = crate::core::client::address_release_preimage(
            "sys-test",
            client_header,
            host_id,
            email,
            workspace_binding,
            nonce,
            ts,
        )
        .unwrap();
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(&preimage).to_bytes());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-aimail-client-id", client_header.parse().unwrap());
        let body = serde_json::json!({
            "email_address": email,
            "host_id": host_id,
            "workspace_binding": workspace_binding,
            "client_release_nonce": nonce,
            "client_release_ts": ts,
            "client_release_signature": signature,
        });
        super::release_workspace_binding_handler(
            axum::extract::State(state.clone()),
            headers,
            Json(body),
        )
        .await
        .map(|(status, Json(value))| (status, value))
    }

    #[tokio::test]
    async fn activation_v2_state_machine_conflict_and_mapping_versions() {
        let (db, state, _rx) = activation_http_state("v2-sm").await;
        let email = "alice@test.com";
        let host_id = "host_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        db.upsert_domain_addr_meta(email, "sys-test", Some("manager@example.com"), None, None)
            .await
            .unwrap();
        let (client_did, client_bare, signing) = join_client([0x41; 32]);

        // 1. First activation creates the mapping (welcome pending because manager exists).
        insert_code(&db, "addr-v2-0001", email).await;
        let (status, resp) = activate_v2(
            &state,
            "addr-v2-0001",
            email,
            host_id,
            &digest_a,
            &client_did,
            &signing,
            "nonce-1",
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["kind"], "new");
        assert_eq!(resp["host_id"], host_id);
        assert_eq!(resp["workspace_binding"], digest_a);
        assert_eq!(resp["mapping_version"], 1);
        assert_eq!(resp["binding_state"], "active");
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.state, "active");
        assert_eq!(row.mapping_version, 1);
        assert_eq!(row.holder_host_id, host_id);
        assert_eq!(row.welcome_state, "pending");
        assert_eq!(
            db.aimail_client_membership_host(&client_bare, email, "sys-test")
                .await
                .unwrap()
                .as_deref(),
            Some(host_id)
        );

        // 2. Same holder + digest: active renewal, mapping_version unchanged.
        insert_code(&db, "addr-v2-0002", email).await;
        let (status, resp) = activate_v2(
            &state,
            "addr-v2-0002",
            email,
            host_id,
            &digest_a,
            &client_did,
            &signing,
            "nonce-2",
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["kind"], "renewal");
        assert_eq!(resp["mapping_version"], 1);
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.welcome_state, "pending",
            "renewal must not re-arm welcome"
        );

        // 3. Active with a different digest: 409 and the code is not consumed.
        insert_code(&db, "addr-v2-0003", email).await;
        let (err_status, err_body) = activate_v2(
            &state,
            "addr-v2-0003",
            email,
            host_id,
            &digest_b,
            &client_did,
            &signing,
            "nonce-3",
        )
        .await
        .expect_err("active conflict must be refused");
        assert_eq!(err_status, StatusCode::CONFLICT);
        assert_eq!(err_body.0.error, "workspace_binding_conflict");
        let code_meta = db
            .lookup_activation_code_meta(&crate::core::api::auth::sha256_hex("addr-v2-0003"))
            .await
            .unwrap()
            .expect("conflicting code still exists");
        assert!(
            !code_meta.4,
            "conflict must not consume the activation code"
        );
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.workspace_binding, digest_a);
        assert_eq!(row.state, "active");

        // 4. Owner release -> unbound + pending welcome cancelled.
        let released = db
            .release_address_workspace_binding(&client_bare, email, host_id, &digest_a)
            .await
            .unwrap();
        match released {
            crate::core::storage::WorkspaceBindingRelease::Released {
                mapping_version,
                welcome_state,
            } => {
                assert_eq!(mapping_version, 1);
                assert_eq!(welcome_state, "cancelled");
            }
            other => panic!("expected released, got {other:?}"),
        }

        // 5. Unbound + same digest: restore, same mapping_version, welcome stays cancelled.
        insert_code(&db, "addr-v2-0004", email).await;
        let (status, resp) = activate_v2(
            &state,
            "addr-v2-0004",
            email,
            host_id,
            &digest_a,
            &client_did,
            &signing,
            "nonce-4",
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["kind"], "restored");
        assert_eq!(resp["mapping_version"], 1);
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.welcome_state, "cancelled");

        // 6. Release + different digest: remap with mapping_version+1.
        db.release_address_workspace_binding(&client_bare, email, host_id, &digest_a)
            .await
            .unwrap();
        insert_code(&db, "addr-v2-0005", email).await;
        let (status, resp) = activate_v2(
            &state,
            "addr-v2-0005",
            email,
            host_id,
            &digest_b,
            &client_did,
            &signing,
            "nonce-5",
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["kind"], "remapped");
        assert_eq!(resp["mapping_version"], 2);
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.mapping_version, 2);
        assert_eq!(row.workspace_binding, digest_b);
        assert_eq!(row.welcome_state, "cancelled");
    }

    #[tokio::test]
    async fn activation_v2_requires_host_id_and_workspace_binding() {
        let (db, state, _rx) = activation_http_state("v2-old").await;
        let email = "old@test.com";
        insert_code(&db, "addr-v2-old", email).await;
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "x-aimail-client-id",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
                .parse()
                .unwrap(),
        );
        let body = serde_json::json!({
            "code": "addr-v2-old",
            "email_address": email,
            "anchor_id": "a".repeat(64),
        });
        let err = super::activate_address_code_compat_handler(
            axum::extract::State(state),
            headers,
            Json(body),
        )
        .await
        .expect_err("old anchor-shaped activation must be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        let meta = db
            .lookup_activation_code_meta(&crate::core::api::auth::sha256_hex("addr-v2-old"))
            .await
            .unwrap()
            .unwrap();
        assert!(!meta.4, "invalid v2 request must not consume the code");
    }

    #[tokio::test]
    async fn release_v2_checks_membership_and_binding_and_is_idempotent() {
        let (db, state, _rx) = activation_http_state("release").await;
        let email = "rel@test.com";
        let host_id = "host_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let other_host = "host_ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let digest = "c".repeat(64);
        let (client_did, client_bare, signing) = join_client([0x51; 32]);
        db.insert_system_domain("d-rel", "sys-test", email, None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            &client_bare,
            email,
            "sys-test",
            host_id,
            &digest,
            None,
            true,
        )
        .await
        .unwrap();

        let (status, resp) = release_v2(
            &state,
            email,
            host_id,
            &digest,
            &client_did,
            &signing,
            "release-1",
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["status"], "released");
        assert_eq!(resp["binding_state"], "unbound");
        assert_eq!(resp["mapping_version"], 1);
        assert_eq!(resp["welcome_state"], "cancelled");
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.state, "unbound");
        assert!(row.unbound_at.is_some());
        // Membership is kept as history; release never deletes address keys or anchors.
        assert!(db
            .aimail_client_membership_host(&client_bare, email, "sys-test")
            .await
            .unwrap()
            .is_some());

        let (status, resp) = release_v2(
            &state,
            email,
            host_id,
            &digest,
            &client_did,
            &signing,
            "release-2",
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["status"], "already_unbound");
        assert_eq!(resp["mapping_version"], 1);

        // Re-activate then try to release with a different digest: 409, no modification.
        db.commit_address_workspace_binding(
            &client_bare,
            email,
            "sys-test",
            host_id,
            &digest,
            None,
            false,
        )
        .await
        .unwrap();
        let (status, resp) = release_v2(
            &state,
            email,
            host_id,
            &"d".repeat(64),
            &client_did,
            &signing,
            "release-3",
        )
        .await
        .expect_err("mismatched digest must be a conflict");
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(resp.0.error, "workspace_binding_conflict");
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.state, "active");

        // Wrong HostID in the request: 403 membership/host mismatch.
        let (status, resp) = release_v2(
            &state,
            email,
            other_host,
            &digest,
            &client_did,
            &signing,
            "release-4",
        )
        .await
        .expect_err("wrong HostID must be forbidden");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(resp.0.error, "host_id_mismatch");

        // Membership exists but there is no binding: idempotent already_unbound.
        let no_bind = "nobind@test.com";
        db.insert_system_domain("d-nobind", "sys-test", no_bind, None, None)
            .await
            .unwrap();
        db.bind_aimail_client_address(&client_bare, no_bind, "sys-test", host_id)
            .await
            .unwrap();
        let (status, resp) = release_v2(
            &state,
            no_bind,
            host_id,
            &digest,
            &client_did,
            &signing,
            "release-5",
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["status"], "already_unbound");
        assert!(resp["mapping_version"].is_null());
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
        assert!(!p.contains("outbox"));
        assert!(!p.contains("showOutbox"));
        assert!(p.contains("check your inbox"));
    }
}
