//! Phase 1 public external-address binding flow (§6 of the trust-system upgrade).
//!
//! The flow is complete in this module:
//!
//! 1. A public applicant verifies an external mailbox with the existing
//!    `/api/v1/public/email-verify/{send,check}` family and receives a one-time
//!    ticket from `check`.
//! 2. `POST /api/v1/public/external-bindings/applications` consumes that ticket
//!    and creates a 10-minute application/session with a one-time challenge and a
//!    Host-free QR payload.
//! 3. The App confirms the Person scope with a HostExecutionProof,
//!    PersonHostBinding and PersonIdentityCredential. Only after this succeeds
//!    does the Gateway queue the binding mail with its one-time header secret.
//! 4. The App final-confirms with the header secret, HostRef/HostKeyBinding and
//!    HostExecutionProof, an AddressHostBinding host-acceptance proof, the
//!    PersonHostBinding again, a mail-signing DID and an X25519 key-agreement
//!    public key plus the DID's possession proof. The Gateway issues
//!    AddressHostBinding + EmailBinding v2 + EmailBindingVC in one round.
//! 5. `POST /api/v1/public/external-bindings/unbind` requires the current Host's
//!    proof, the historical name and the exact binding hash, plus an explicit
//!    confirmation flag.
//!
//! Literal limits are frozen here and not client-negotiable:
//! application/session 10 minutes, binding-mail header secret 30 minutes,
//! EmailBinding/AddressHostBinding 365 days.
//!
//! No HostDID, no client-proof, no client-rebind, no AIMail workspace row, no
//! internal activation code, no App Link and no body-secret fallback are part of
//! this flow. Request structs use `deny_unknown_fields`, so legacy fields are
//! rejected rather than ignored.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chain_sdk::did_sdk::host::{
    issue_principal_host_binding, HostBindingAuthoritySigner, HostBindingClaims, HostBindingState,
    HostExecutionProof, HostKeyBinding, HostRef, HOST_BINDING_ACCEPT_PURPOSE,
};
use chain_sdk::{AnchorCreateOptions, AnchorSubject, AnchorType, ChainSdkError};
use chrono::Utc;
use did_sdk::host::HostRef as PersonHostRef;
use did_sdk::person::{
    PersonAssurance, PersonHostBinding, PersonIdentityCredential, PersonProviderPolicy,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::core::api::email_verify;
use crate::core::api::types::{ErrorResponse, HttpState};
use crate::core::errors::AppError;
use crate::core::host_authority::HostAuthority;
use crate::core::person_trust::{
    require_current_person_host, verify_person_identity, CurrentPersonHostRequest,
    PersonCurrentnessError, PersonTrustError,
};
use crate::core::storage::{
    ExternalAddressBindingCommit, ExternalBindingApplicationConfirm,
    ExternalBindingApplicationRecord,
};

type ApiError = (StatusCode, Json<ErrorResponse>);

pub mod address_migration;

/// Public external-binding application/session TTL: 10 minutes.
pub const EXTERNAL_BINDING_APPLICATION_TTL_SECS: u64 = 600;
/// Binding-mail header secret TTL: 30 minutes.
pub const EXTERNAL_BINDING_HEADER_SECRET_TTL_SECS: u64 = 1800;
/// EmailBinding / AddressHostBinding validity: 365 days.
pub const EXTERNAL_BINDING_TTL_SECS: u64 = 365 * 24 * 60 * 60;
/// Maximum age of a Host execution proof used for a state-changing request.
pub const EXTERNAL_BINDING_PROOF_MAX_AGE_SECS: u64 = 300;
/// Small future clock skew accepted for Host proof `issued_at`.
pub const EXTERNAL_BINDING_PROOF_MAX_FUTURE_SECS: u64 = 60;

/// Mail header carrying the one-time external-binding secret. The App reads this
/// header from the current mailbox; the body never carries a secret fallback.
pub const EXTERNAL_BINDING_SECRET_HEADER: &str = "X-AIMail-External-Binding-Secret";
/// QR profile for the App scanner (no HostID/PersonID/Address in the QR).
pub const EXTERNAL_BINDING_QR_PROFILE: &str = "aimail.external-binding-qr/v1";

/// HostExecutionProof purpose for the App Person-scope confirmation.
pub const EXTERNAL_APPLICATION_CONFIRM_PURPOSE: &str =
    "aimail.external-binding.application-confirm/v1";
/// HostExecutionProof purpose for the final one-round confirmation.
pub const EXTERNAL_FINALIZE_PURPOSE: &str = "aimail.external-binding.finalize/v1";
/// HostExecutionProof purpose for user-initiated unbind.
pub const EXTERNAL_UNBIND_PURPOSE: &str = "aimail.external-binding.unbind/v1";
/// First line of the mail-signing DID's key-agreement possession proof.
pub const EXTERNAL_KEY_AGREEMENT_PROOF_FIRST_LINE: &str = "AimailExternalBindingKeyAgreement-v1";

// ── Request/response types (frozen HTTP JSON) ────────────────────────────

/// `POST /api/v1/public/external-bindings/applications` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateExternalBindingApplicationRequest {
    /// External mailbox to bind. Normalized lowercase by the Gateway.
    pub email: String,
    /// Historical/display name bound to the application.
    pub name: String,
    /// `bind` or `renew`.
    pub operation: String,
    /// One-time ticket returned by `/api/v1/public/email-verify/check`.
    pub email_verify_ticket: String,
}

/// `POST /api/v1/public/external-bindings/applications/{application_id}/confirm` request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmExternalBindingApplicationRequest {
    /// One-time challenge from the QR payload.
    pub challenge: String,
    /// Person-scope Host confirmation over the canonical application payload.
    pub host_execution_proof: HostExecutionProof,
    /// PersonHostBinding for the current Host/Person (did-sdk typed validation).
    pub person_host_binding: PersonHostBinding,
    /// PersonIdentityCredential accepted by the Gateway Provider policy.
    pub person_identity_credential: PersonIdentityCredential,
}

/// `POST /api/v1/public/external-bindings/confirm` request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmExternalBindingRequest {
    /// Application/session id from the QR/application response.
    pub application_id: String,
    /// One-time secret read from the binding-mail header.
    pub secret: String,
    /// Exact Host/current HostKeyBinding reference.
    pub host_ref: HostRef,
    /// Full current HostKeyBinding (self-signed by the HostID key).
    pub host_key_binding: HostKeyBinding,
    /// Host proof over the final confirmation payload.
    pub host_execution_proof: HostExecutionProof,
    /// Host acceptance proof for the Gateway's AddressHostBinding claims offer.
    pub host_acceptance: HostExecutionProof,
    /// PersonHostBinding proof for the unique Host/Person.
    pub person_host_binding: PersonHostBinding,
    /// Candidate address mail-signing Ed25519 did:key.
    pub mail_signing_did: String,
    /// Canonical unpadded base64url X25519 public key.
    pub key_agreement_public_key: String,
    /// Base64url (unpadded) signature by `mail_signing_did` over the key-agreement payload.
    pub key_agreement_proof: String,
}

/// `POST /api/v1/public/external-bindings/unbind` request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnbindExternalBindingRequest {
    /// External mailbox (address identifier).
    pub email: String,
    /// Historical name recorded by the binding.
    pub name: String,
    /// Current AddressHostBinding claims hash.
    pub binding_hash: String,
    /// Current Host reference.
    pub host_ref: HostRef,
    /// Current HostKeyBinding.
    pub host_key_binding: HostKeyBinding,
    /// Host proof over the unbind payload.
    pub host_execution_proof: HostExecutionProof,
    /// Explicit second user confirmation. Background/e-mail/automatic tasks have no such actor.
    pub confirmed: bool,
}

/// Public view of the Gateway's Person Provider trust policy.
#[derive(Debug, Clone, Serialize)]
pub struct ExternalBindingProviderPolicyView {
    pub accepted_provider_ids: Vec<String>,
    pub minimum_assurance: String,
}

// ── Error helpers ────────────────────────────────────────────────────────

fn api_error(status: StatusCode, code: &str, detail: impl Into<String>) -> ApiError {
    (
        status,
        Json(ErrorResponse {
            error: code.to_string(),
            detail: Some(detail.into()),
        }),
    )
}

fn db_error(error: AppError) -> ApiError {
    match error {
        AppError::Conflict(code) => {
            let detail = code.clone();
            api_error(StatusCode::CONFLICT, &code, detail)
        }
        AppError::NotFound(code) => api_error(StatusCode::NOT_FOUND, &code, code.clone()),
        other => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "external_binding_storage_error",
            other.to_string(),
        ),
    }
}

fn map_person_trust_error(error: PersonTrustError) -> ApiError {
    match error {
        PersonTrustError::AnchorSourceUnavailable | PersonTrustError::DidSdkConfigUnavailable => {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "person_verification_unavailable",
                error.to_string(),
            )
        }
        PersonTrustError::Chain(error) => match error {
            ChainSdkError::ChainUnavailable(_) | ChainSdkError::NetworkError(_) => api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "person_provider_registry_unavailable",
                error.to_string(),
            ),
            ChainSdkError::AnchorNotFound(_) => api_error(
                StatusCode::FORBIDDEN,
                "person_identity_rejected",
                error.to_string(),
            ),
            other => api_error(
                StatusCode::BAD_GATEWAY,
                "person_identity_anchor_read_failed",
                other.to_string(),
            ),
        },
        PersonTrustError::ProviderPolicy(_)
        | PersonTrustError::ProviderNotFound
        | PersonTrustError::ProviderAmbiguous
        | PersonTrustError::Anchor(_)
        | PersonTrustError::AnchorVerification(_)
        | PersonTrustError::DidSdk(_)
        | PersonTrustError::Verification(_) => api_error(
            StatusCode::FORBIDDEN,
            "person_identity_rejected",
            error.to_string(),
        ),
        PersonTrustError::Wire(_) => api_error(
            StatusCode::BAD_GATEWAY,
            "person_identity_wire_invalid",
            error.to_string(),
        ),
    }
}

fn map_person_currentness_error(error: PersonCurrentnessError) -> ApiError {
    match error {
        PersonCurrentnessError::SourceUnavailable
        | PersonCurrentnessError::TrustRootsUnavailable => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "person_currentness_unavailable",
            error.to_string(),
        ),
        PersonCurrentnessError::Chain(ChainSdkError::ChainUnavailable(_))
        | PersonCurrentnessError::Chain(ChainSdkError::NetworkError(_)) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "person_currentness_unavailable",
            error.to_string(),
        ),
        PersonCurrentnessError::Chain(other) => api_error(
            StatusCode::BAD_GATEWAY,
            "person_currentness_failed",
            other.to_string(),
        ),
        PersonCurrentnessError::Rejected(_) => api_error(
            StatusCode::FORBIDDEN,
            "person_not_current",
            error.to_string(),
        ),
        PersonCurrentnessError::HostProof(_) => api_error(
            StatusCode::FORBIDDEN,
            "person_host_proof_rejected",
            error.to_string(),
        ),
        PersonCurrentnessError::Credential(_) => api_error(
            StatusCode::FORBIDDEN,
            "host_current_credential_rejected",
            error.to_string(),
        ),
    }
}

fn map_host_binding_error(error: chain_sdk::did_sdk::host::HostBindingError) -> ApiError {
    api_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_address_host_binding",
        error.to_string(),
    )
}

// ── Common validation helpers ────────────────────────────────────────────

fn ensure_enabled(state: &HttpState) -> Result<(), ApiError> {
    if state.config.external_bindings.enabled {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "external_bindings_disabled",
            "the Phase 1 external-address binding flow is disabled",
        ))
    }
}

fn anchor_source(
    state: &HttpState,
) -> Result<&Arc<dyn crate::core::anchor::AnchorSource>, ApiError> {
    state.anchor_client.as_ref().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "external binding requires a configured chain anchor source",
        )
    })
}

fn gateway_service_id(state: &HttpState) -> Result<String, ApiError> {
    let service_id = state
        .anchor_client
        .as_ref()
        .and_then(|client| client.service_id())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let configured = state.config.chain_anchor.service_id.trim();
            (!configured.is_empty()).then(|| configured.to_string())
        })
        .ok_or_else(|| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "gateway_service_id_unavailable",
                "the Gateway ServiceID is not configured",
            )
        })?;
    Ok(service_id)
}

fn person_policy(state: &HttpState) -> Result<PersonProviderPolicy, ApiError> {
    let config = &state.config.external_bindings;
    let minimum =
        PersonAssurance::new(config.minimum_assurance.trim().to_string()).map_err(|error| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "external_bindings_policy_invalid",
                format!("invalid [external_bindings].minimum_assurance: {error}"),
            )
        })?;
    PersonProviderPolicy::new(config.accepted_provider_ids.iter().cloned(), minimum).map_err(
        |error| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "external_bindings_policy_invalid",
                format!("invalid [external_bindings] Provider policy: {error}"),
            )
        },
    )
}

fn policy_view(state: &HttpState) -> ExternalBindingProviderPolicyView {
    ExternalBindingProviderPolicyView {
        accepted_provider_ids: state.config.external_bindings.accepted_provider_ids.clone(),
        minimum_assurance: state.config.external_bindings.minimum_assurance.clone(),
    }
}

fn address_authority(state: &HttpState) -> Result<Arc<HostAuthority>, ApiError> {
    let authority = state
        .factories
        .email
        .env_factory
        .host_authority()
        .ok_or_else(|| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "address_authority_unavailable",
                "Gateway Host identity is not configured",
            )
        })?;
    if authority.address_issuer().is_none() || authority.address_issuer_did().is_none() {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Service issuer has no Ed25519 issuer-did key for Address HostBindings",
        ));
    }
    Ok(authority)
}

fn normalize_email(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_ascii_lowercase();
    let invalid = || {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_email",
            "email must be one bare ASCII addr-spec",
        )
    };
    if email.is_empty()
        || email.len() > 254
        || email
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(invalid());
    }
    let mut parts = email.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if local.is_empty() || domain.is_empty() || parts.next().is_some() || !domain.contains('.') {
        return Err(invalid());
    }
    Ok(email)
}

fn normalize_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim().to_string();
    if name.is_empty()
        || name.len() > 256
        || name
            .chars()
            .any(|ch| ch.is_control() || ch == '\r' || ch == '\n')
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_name",
            "name must be 1..=256 single-line characters",
        ));
    }
    Ok(name)
}

fn normalize_operation(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bind" => Ok("bind"),
        "renew" => Ok("renew"),
        _ => Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_operation",
            "operation must be bind or renew",
        )),
    }
}

fn now_secs() -> u64 {
    u64::try_from(Utc::now().timestamp()).unwrap_or(0)
}

fn random_hex(bytes: usize) -> String {
    let mut value = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut value);
    hex::encode(value)
}

fn secret_hash(secret: &str) -> String {
    crate::core::api::auth::sha256_hex(secret.trim())
}

fn valid_binding_hash(value: &str) -> bool {
    value.strip_prefix("blake2b:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn host_proof_fresh(proof: &HostExecutionProof, now: u64) -> Result<(), ApiError> {
    if proof.issued_at > now.saturating_add(EXTERNAL_BINDING_PROOF_MAX_FUTURE_SECS)
        || now.saturating_sub(proof.issued_at) > EXTERNAL_BINDING_PROOF_MAX_AGE_SECS
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_execution_proof_stale",
            "HostExecutionProof issued_at is outside the accepted freshness window",
        ));
    }
    Ok(())
}

fn validate_host_key_binding(
    host_ref: &HostRef,
    host_key_binding: &HostKeyBinding,
    now: u64,
) -> Result<(), ApiError> {
    host_ref.validate().map_err(|error| {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_host_ref",
            error.to_string(),
        )
    })?;
    host_key_binding.verify_self().map_err(|error| {
        api_error(
            StatusCode::FORBIDDEN,
            "host_key_binding_invalid",
            error.to_string(),
        )
    })?;
    if host_key_binding.host_id != host_ref.host_id
        || host_key_binding.binding_hash() != host_ref.host_key_binding_hash
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_ref_mismatch",
            "host_ref does not match the supplied HostKeyBinding",
        ));
    }
    if !host_key_binding.is_valid_at(now) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_key_binding_expired",
            "HostKeyBinding is outside its validity window",
        ));
    }
    Ok(())
}

async fn address_is_gateway_hosted(state: &HttpState, email: &str) -> Result<bool, ApiError> {
    let db = &state.factories.email.env_factory.db;
    if db
        .get_domain_addr_meta(email)
        .await
        .map_err(db_error)?
        .is_some()
    {
        return Ok(true);
    }
    Ok(state
        .factories
        .email
        .env_factory
        .resolve_domain_from_address(email)
        .await
        .map_err(db_error)?
        .is_some())
}

// ── Canonical signed payloads ────────────────────────────────────────────

fn application_confirmation_payload(
    application: &ExternalBindingApplicationRecord,
    challenge: &str,
    host_id: &str,
    host_key_binding_hash: &str,
    person_id: &str,
    person_authority: &str,
) -> String {
    format!(
        "AimailExternalBindingApplication-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        application.application_id,
        challenge,
        application.email_address,
        application.name,
        application.operation,
        host_id,
        host_key_binding_hash,
        person_id,
        person_authority
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_payload(
    application_id: &str,
    secret: &str,
    email: &str,
    host_id: &str,
    host_key_binding_hash: &str,
    person_id: &str,
    person_authority: &str,
    mail_signing_did: &str,
    key_agreement_public_key: &str,
    address_host_binding_hash: &str,
) -> String {
    format!(
        "AimailExternalBindingFinalize-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        application_id,
        secret,
        email,
        host_id,
        host_key_binding_hash,
        person_id,
        person_authority,
        mail_signing_did,
        key_agreement_public_key,
        address_host_binding_hash
    )
}

#[allow(clippy::too_many_arguments)]
fn key_agreement_payload(
    application_id: &str,
    email: &str,
    host_id: &str,
    host_key_binding_hash: &str,
    person_id: &str,
    person_authority: &str,
    mail_signing_did: &str,
    key_agreement_public_key: &str,
) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        EXTERNAL_KEY_AGREEMENT_PROOF_FIRST_LINE,
        application_id,
        email,
        host_id,
        host_key_binding_hash,
        person_id,
        person_authority,
        mail_signing_did,
        key_agreement_public_key
    )
}

fn unbind_payload(
    email: &str,
    name: &str,
    binding_hash: &str,
    host_id: &str,
    host_key_binding_hash: &str,
) -> String {
    format!(
        "AimailExternalBindingUnbind-v1\n{}\n{}\n{}\n{}\n{}",
        email, name, binding_hash, host_id, host_key_binding_hash
    )
}

fn validate_claims_offer(
    claims: &HostBindingClaims,
    email: &str,
    host_ref: &HostRef,
    authority: &HostAuthority,
    now: u64,
) -> Result<(), ApiError> {
    claims.validate().map_err(map_host_binding_error)?;
    let issuer = authority.address_issuer_did().unwrap_or_default();
    if claims.issuer != issuer
        || claims.subject_kind != "address"
        || claims.subject_id != email
        || claims.host_id != host_ref.host_id
        || claims.initial_host_key_binding_hash != host_ref.host_key_binding_hash
        || claims.issuer_host != authority.host_ref()
        || claims.role.is_some()
        || claims.scope.is_some()
        || claims.workspace.is_some()
        || claims.binding_state != HostBindingState::Active
        || claims.valid_from > now
        || claims.valid_until != Some(claims.valid_from.saturating_add(EXTERNAL_BINDING_TTL_SECS))
        || claims.valid_until.is_none_or(|until| until <= now)
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
            "stored AddressHostBinding claims do not match the Gateway Address-authority policy",
        ));
    }
    Ok(())
}

fn verify_key_agreement_proof(
    mail_signing_did: &str,
    key_agreement_proof: &str,
    payload: &str,
) -> Result<(), ApiError> {
    use base64::Engine as _;
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(key_agreement_proof.trim())
        .map_err(|error| {
            api_error(
                StatusCode::BAD_REQUEST,
                "invalid_key_agreement_proof",
                error.to_string(),
            )
        })?;
    if signature.len() != 64 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_key_agreement_proof",
            "signature must be 64 bytes",
        ));
    }
    if chain_sdk::resolve_did_key(mail_signing_did).is_err() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_mail_signing_did",
            "mail_signing_did must be an Ed25519 did:key",
        ));
    }
    if !chain_sdk::verify_did_key_signature(mail_signing_did, payload.as_bytes(), &signature) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "key_agreement_proof_invalid",
            "key-agreement possession proof does not verify for mail_signing_did",
        ));
    }
    Ok(())
}

fn qr_value(
    state: &HttpState,
    application: &ExternalBindingApplicationRecord,
    challenge: &str,
) -> Result<serde_json::Value, ApiError> {
    Ok(serde_json::json!({
        "profile": EXTERNAL_BINDING_QR_PROFILE,
        "service_id": gateway_service_id(state)?,
        "application_id": application.application_id,
        "challenge": challenge,
        "scope": "person",
        "email": application.email_address,
        "name": application.name,
        "operation": application.operation,
    }))
}

fn effective_application_state(
    application: &ExternalBindingApplicationRecord,
    now: u64,
) -> &'static str {
    let now = now as i64;
    match application.state.as_str() {
        "pending_person_confirmation" if application.expires_at <= now => "expired",
        "awaiting_mail" | "mail_sent"
            if application
                .header_secret_expires_at
                .is_none_or(|until| until <= now) =>
        {
            "expired"
        }
        "pending_person_confirmation" => "pending_person_confirmation",
        "awaiting_mail" => "awaiting_mail",
        "mail_sent" => "mail_sent",
        "completed" => "completed",
        "failed" => "failed",
        _ => "failed",
    }
}

fn application_policy_json(state: &HttpState) -> serde_json::Value {
    serde_json::to_value(policy_view(state)).unwrap_or(serde_json::Value::Null)
}

// ── Public endpoint: create application ──────────────────────────────────

/// `POST /api/v1/public/external-bindings/applications`
pub async fn create_external_binding_application(
    State(state): State<HttpState>,
    Json(request): Json<CreateExternalBindingApplicationRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    ensure_enabled(&state)?;
    let _anchor = anchor_source(&state)?;
    let _service_id = gateway_service_id(&state)?;
    let _authority = address_authority(&state)?;
    let _policy = person_policy(&state)?;

    let email = normalize_email(&request.email)?;
    let name = normalize_name(&request.name)?;
    let operation = normalize_operation(&request.operation)?;
    if address_is_gateway_hosted(&state, &email).await? {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "address_is_gateway_hosted",
            "this address is hosted by this Gateway; use the internal address activation flow",
        ));
    }

    let db = &state.factories.email.env_factory.db;
    let now = now_secs();
    let existing_external = db
        .get_external_address_binding(&email)
        .await
        .map_err(db_error)?;
    let active_external = existing_external
        .as_ref()
        .filter(|binding| binding.state == "active" && binding.valid_until > now as i64);
    let active_host_binding = db
        .get_active_address_host_binding(&email, Utc::now())
        .await
        .map_err(db_error)?;
    match operation {
        "bind" => {
            if active_external.is_some() {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "address_already_bound",
                    "this external address already has an active Host/Person binding",
                ));
            }
            if active_host_binding.is_some() {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "address_has_active_host_binding",
                    "this address already has an active AddressHostBinding",
                ));
            }
        }
        "renew" => {
            let Some(bound) = active_external else {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "renew_requires_active_binding",
                    "renew requires an active external-address binding",
                ));
            };
            if bound.name != name {
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "renew_name_mismatch",
                    "renew name must match the historical name on the binding",
                ));
            }
            if active_host_binding
                .as_ref()
                .map(|record| record.binding_hash.as_str())
                != Some(bound.address_host_binding_hash.as_str())
            {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "renew_binding_stale",
                    "the active AddressHostBinding no longer matches the stored external binding",
                ));
            }
        }
        _ => unreachable!("operation was validated"),
    }

    // The ticket is the public proof of a successful name+email+code check. It is
    // single-use and consumed only after all cheap application prechecks passed.
    if !email_verify::consume_ticket(&request.email_verify_ticket, &email, &name) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "email_verification_ticket_invalid",
            "email_verify_ticket is missing, expired, already used or bound to another name/email",
        ));
    }

    let application_id = format!("extapp_{}", random_hex(16));
    let challenge = random_hex(32);
    let application = ExternalBindingApplicationRecord {
        application_id: application_id.clone(),
        email_address: email.clone(),
        name: name.clone(),
        operation: operation.to_string(),
        state: "pending_person_confirmation".into(),
        challenge: Some(challenge.clone()),
        created_at: now as i64,
        expires_at: now.saturating_add(EXTERNAL_BINDING_APPLICATION_TTL_SECS) as i64,
        person_confirmed_at: None,
        host_id: None,
        host_key_binding_hash: None,
        person_id: None,
        person_authority: None,
        person_host_binding_json: None,
        person_identity_credential_json: None,
        provider_id: None,
        header_secret_hash: None,
        header_secret_expires_at: None,
        address_host_binding_claims_json: None,
        mail_sent_at: None,
        completed_at: None,
        updated_at: now as i64,
    };
    db.insert_external_binding_application(application.clone())
        .await
        .map_err(db_error)?;
    let qr = qr_value(&state, &application, &challenge)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "created",
            "application_id": application_id,
            "email": email,
            "name": name,
            "operation": operation,
            "state": "pending_person_confirmation",
            "expires_at": application.expires_at,
            "challenge": challenge,
            "qr": qr,
            "person_provider_policy": application_policy_json(&state),
        })),
    ))
}

// ── Public endpoint: application status/QR ───────────────────────────────

/// `GET /api/v1/public/external-bindings/applications/{application_id}`
pub async fn get_external_binding_application(
    State(state): State<HttpState>,
    Path(application_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_enabled(&state)?;
    let _service_id = gateway_service_id(&state)?;
    let db = &state.factories.email.env_factory.db;
    let application = db
        .get_external_binding_application(&application_id)
        .await
        .map_err(db_error)?
        .ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "external_binding_application_not_found",
                "no external-binding application has this id",
            )
        })?;
    let now = now_secs();
    let effective_state = effective_application_state(&application, now);
    let mut response = serde_json::Map::new();
    response.insert(
        "application_id".into(),
        serde_json::json!(application.application_id),
    );
    response.insert("email".into(), serde_json::json!(application.email_address));
    response.insert("name".into(), serde_json::json!(application.name));
    response.insert("operation".into(), serde_json::json!(application.operation));
    response.insert("state".into(), serde_json::json!(effective_state));
    response.insert(
        "application_expires_at".into(),
        serde_json::json!(application.expires_at),
    );
    response.insert(
        "person_provider_policy".into(),
        application_policy_json(&state),
    );
    if let Some(until) = application.header_secret_expires_at {
        response.insert("header_secret_expires_at".into(), serde_json::json!(until));
    }
    if effective_state == "pending_person_confirmation" {
        if let Some(challenge) = application.challenge.as_deref() {
            response.insert("challenge".into(), serde_json::json!(challenge));
            response.insert(
                "expires_at".into(),
                serde_json::json!(application.expires_at),
            );
            response.insert("qr".into(), qr_value(&state, &application, challenge)?);
        }
    }
    if let Some(claims_json) = application.address_host_binding_claims_json.as_deref() {
        let claims: serde_json::Value =
            serde_json::from_str(claims_json).unwrap_or(serde_json::Value::Null);
        response.insert("address_host_binding_claims".into(), claims);
    }
    if application.state == "completed" {
        if let Some(binding) = db
            .get_external_address_binding(&application.email_address)
            .await
            .map_err(db_error)?
        {
            response.insert(
                "address_host_binding_hash".into(),
                serde_json::json!(binding.address_host_binding_hash),
            );
            response.insert("person_id".into(), serde_json::json!(binding.person_id));
            response.insert("host_id".into(), serde_json::json!(binding.host_id));
            response.insert("valid_until".into(), serde_json::json!(binding.valid_until));
        }
    }
    Ok(Json(serde_json::Value::Object(response)))
}

// ── Binding mail queue helper ────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn enqueue_binding_email(
    state: &HttpState,
    email: &str,
    name: &str,
    application_id: &str,
    operation: &str,
    secret: &str,
) -> Result<String, ApiError> {
    let from = state.config.system_sender();
    let recipients = serde_json::json!({"to": [email], "cc": []}).to_string();
    let headers = serde_json::json!({
        EXTERNAL_BINDING_SECRET_HEADER: secret,
    })
    .to_string();
    let greeting = if name.is_empty() {
        "Hello,".to_string()
    } else {
        format!("Hello {name},")
    };
    let gateway_url = crate::core::server::api_endpoint_url(&state.config);
    let body = format!(
        "{greeting}\n\nAIMail received a request to {operation} the external address {email}.\n\nOpen the Gateway application entry to continue:\n\n  {gateway_url}/api/v1/public/external-bindings/applications/{application_id}\n\nThe one-time secret is carried only by the {EXTERNAL_BINDING_SECRET_HEADER} header of this message. It expires in 30 minutes and is never included in this body. If you did not request this, ignore this message.\n\nBest regards,\nAIMail Team\n"
    );
    let id = format!("external-binding-{}", uuid::Uuid::new_v4());
    state
        .factories
        .email
        .create_outbound(
            &id,
            "admin",
            &from,
            &recipients,
            &format!("AIMail external address {operation} confirmation for {email}"),
            &body,
            None,
            None,
            Some(&headers),
            state.config.retry.max_attempts as i32,
        )
        .await
        .map_err(|error| {
            api_error(
                StatusCode::BAD_GATEWAY,
                "external_binding_mail_queue_failed",
                error.to_string(),
            )
        })?;
    state.dispatch_first_delivery(&id);
    Ok(id)
}

// ── Public endpoint: App Person-scope confirmation ───────────────────────

/// `POST /api/v1/public/external-bindings/applications/{application_id}/confirm`
pub async fn confirm_external_binding_application(
    State(state): State<HttpState>,
    Path(application_id): Path<String>,
    Json(request): Json<ConfirmExternalBindingApplicationRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_enabled(&state)?;
    let client = anchor_source(&state)?;
    let authority = address_authority(&state)?;
    let policy = person_policy(&state)?;
    let db = &state.factories.email.env_factory.db;
    let application = db
        .get_external_binding_application(&application_id)
        .await
        .map_err(db_error)?
        .ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "external_binding_application_not_found",
                "no external-binding application has this id",
            )
        })?;
    let now = now_secs();
    if application.state != "pending_person_confirmation" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "external_binding_application_not_pending",
            "this application is not awaiting App confirmation",
        ));
    }
    if application.expires_at <= now as i64 {
        return Err(api_error(
            StatusCode::GONE,
            "external_binding_application_expired",
            "the 10-minute external-binding application expired",
        ));
    }
    if application.challenge.as_deref() != Some(request.challenge.as_str()) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "external_binding_challenge_invalid",
            "challenge does not match the application",
        ));
    }
    if request.host_execution_proof.purpose != EXTERNAL_APPLICATION_CONFIRM_PURPOSE {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_execution_proof_purpose_invalid",
            "HostExecutionProof purpose must be the external application confirmation purpose",
        ));
    }
    host_proof_fresh(&request.host_execution_proof, now)?;
    let proof_host = request.host_execution_proof.host_ref();
    if request.person_host_binding.host_id() != proof_host.host_id
        || request.person_host_binding.host_key_binding_hash() != proof_host.host_key_binding_hash
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "person_host_binding_host_mismatch",
            "HostExecutionProof HostRef does not match the PersonHostBinding",
        ));
    }
    let payload = application_confirmation_payload(
        &application,
        &request.challenge,
        &proof_host.host_id,
        &proof_host.host_key_binding_hash,
        request.person_host_binding.person_id(),
        request.person_host_binding.person_authority(),
    );
    request
        .host_execution_proof
        .verify_payload(payload.as_bytes())
        .map_err(|error| {
            api_error(
                StatusCode::FORBIDDEN,
                "host_execution_proof_invalid",
                error.to_string(),
            )
        })?;

    let expected_host = PersonHostRef {
        host_id: proof_host.host_id.clone(),
        host_key_binding_hash: proof_host.host_key_binding_hash.clone(),
    };
    let verified = verify_person_identity(
        client.as_ref(),
        &policy,
        &request.person_identity_credential,
        &request.person_host_binding,
        Some(&expected_host),
        now,
    )
    .await
    .map_err(map_person_trust_error)?;
    let person_id = verified.person_id().as_str().to_string();
    let person_authority = verified.person_authority().to_string();
    if person_id != request.person_host_binding.person_id()
        || person_authority != request.person_host_binding.person_authority()
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "person_identity_mismatch",
            "verified Person identity does not match the PersonHostBinding",
        ));
    }

    let existing_external = db
        .get_external_address_binding(&application.email_address)
        .await
        .map_err(db_error)?;
    let active_external = existing_external
        .as_ref()
        .filter(|binding| binding.state == "active" && binding.valid_until > now as i64);
    let active_host_binding = db
        .get_active_address_host_binding(&application.email_address, Utc::now())
        .await
        .map_err(db_error)?;
    match application.operation.as_str() {
        "bind" => {
            if active_external.is_some() {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "address_already_bound",
                    "this external address already has an active Host/Person binding",
                ));
            }
            if active_host_binding.is_some() {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "address_has_active_host_binding",
                    "this address already has an active AddressHostBinding",
                ));
            }
        }
        "renew" => {
            let Some(bound) = active_external else {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "renew_requires_active_binding",
                    "renew requires an active external-address binding",
                ));
            };
            if bound.host_id != proof_host.host_id
                || bound.person_id != person_id
                || bound.person_authority != person_authority
                || bound.name != application.name
            {
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "renew_binding_mismatch",
                    "renew must be confirmed by the binding's current Host and Person",
                ));
            }
            if active_host_binding
                .as_ref()
                .map(|record| record.binding_hash.as_str())
                != Some(bound.address_host_binding_hash.as_str())
            {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "renew_binding_stale",
                    "the active AddressHostBinding no longer matches the stored external binding",
                ));
            }
        }
        _ => {
            return Err(api_error(
                StatusCode::CONFLICT,
                "external_binding_application_mismatch",
                "application operation is invalid",
            ))
        }
    }
    db.check_external_binding_ownership(
        &application.email_address,
        &proof_host.host_id,
        &person_id,
        now as i64,
    )
    .await
    .map_err(db_error)?;
    require_current_person_host(
        client.as_ref(),
        &CurrentPersonHostRequest {
            person_id: &person_id,
            expected_person_authority: Some(&person_authority),
            expected_hia_id: None,
            host_ref: &proof_host,
            host_key_binding: None,
            host_proof: &request.host_execution_proof,
            proof_purpose: EXTERNAL_APPLICATION_CONFIRM_PURPOSE,
            proof_payload: payload.as_bytes(),
            now,
        },
    )
    .await
    .map_err(map_person_currentness_error)?;

    let issuer = authority
        .address_issuer_did()
        .ok_or_else(|| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "address_authority_unavailable",
                "Gateway Service issuer is unavailable",
            )
        })?
        .to_string();
    let mut claims = HostBindingClaims {
        issuer,
        subject_kind: "address".into(),
        subject_id: application.email_address.clone(),
        host_id: proof_host.host_id.clone(),
        role: None,
        scope: None,
        workspace: None,
        valid_from: now,
        valid_until: Some(now.saturating_add(EXTERNAL_BINDING_TTL_SECS)),
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: proof_host.host_key_binding_hash.clone(),
        issuer_host: authority.host_ref(),
    };
    claims.validate().map_err(map_host_binding_error)?;
    // A binding hash is immutable and never revived. Repeated bind/renew within the
    // same second must still produce a distinct claim set, so choose the newest
    // unused valid_from second (validity remains exactly 365 days from it).
    let mut selected = false;
    for offset in 0..600u64 {
        claims.valid_from = now.saturating_sub(offset);
        claims.valid_until = Some(claims.valid_from.saturating_add(EXTERNAL_BINDING_TTL_SECS));
        let candidate_hash = claims.binding_hash().map_err(map_host_binding_error)?;
        if db
            .get_address_host_binding(&candidate_hash)
            .await
            .map_err(db_error)?
            .is_none()
        {
            selected = true;
            break;
        }
    }
    if !selected {
        return Err(api_error(
            StatusCode::CONFLICT,
            "address_host_binding_offer_exhausted",
            "could not allocate a fresh AddressHostBinding claims hash",
        ));
    }
    let claims_json = serde_json::to_string(&claims).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization_error",
            error.to_string(),
        )
    })?;
    validate_claims_offer(
        &claims,
        &application.email_address,
        &proof_host,
        &authority,
        now,
    )?;

    let secret = random_hex(32);
    let header_secret_expires_at =
        now.saturating_add(EXTERNAL_BINDING_HEADER_SECRET_TTL_SECS) as i64;
    let confirm = ExternalBindingApplicationConfirm {
        application_id: application.application_id.clone(),
        challenge: request.challenge.clone(),
        host_id: proof_host.host_id.clone(),
        host_key_binding_hash: proof_host.host_key_binding_hash.clone(),
        person_id: person_id.clone(),
        person_authority: person_authority.clone(),
        person_host_binding_json: serde_json::to_string(&request.person_host_binding).map_err(
            |error| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "serialization_error",
                    error.to_string(),
                )
            },
        )?,
        person_identity_credential_json: serde_json::to_string(&request.person_identity_credential)
            .map_err(|error| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "serialization_error",
                    error.to_string(),
                )
            })?,
        provider_id: verified.provider_id.clone(),
        header_secret_hash: secret_hash(&secret),
        header_secret_expires_at,
        address_host_binding_claims_json: claims_json.clone(),
        now: now as i64,
    };
    let confirmed = db
        .confirm_external_binding_application(confirm)
        .await
        .map_err(db_error)?;
    if !confirmed {
        return Err(api_error(
            StatusCode::CONFLICT,
            "external_binding_application_not_pending",
            "application challenge was already consumed, expired, or the application changed state",
        ));
    }

    if let Err(error) = enqueue_binding_email(
        &state,
        &application.email_address,
        &application.name,
        &application.application_id,
        &application.operation,
        &secret,
    )
    .await
    {
        let _ = db
            .mark_external_binding_application_failed(&application.application_id, now as i64)
            .await;
        return Err(error);
    }
    let marked = db
        .mark_external_binding_application_mail_sent(&application.application_id, now as i64)
        .await
        .map_err(db_error)?;
    if !marked {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "external_binding_application_state_error",
            "application left the awaiting-mail state before the mail was marked sent",
        ));
    }
    Ok(Json(serde_json::json!({
        "status": "mail_sent",
        "application_id": application.application_id,
        "email": application.email_address,
        "operation": application.operation,
        "state": "mail_sent",
        "person_provider_id": verified.provider_id,
        "host_id": proof_host.host_id,
        "person_id": person_id,
        "header_secret_expires_at": header_secret_expires_at,
        "address_host_binding_claims": claims,
        "next": "read the X-AIMail-External-Binding-Secret header from the bound mailbox and call POST /api/v1/public/external-bindings/confirm",
    })))
}

// ── Public endpoint: final one-round confirmation ────────────────────────

/// `POST /api/v1/public/external-bindings/confirm`
pub async fn confirm_external_binding(
    State(state): State<HttpState>,
    Json(request): Json<ConfirmExternalBindingRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_enabled(&state)?;
    let client = anchor_source(&state)?;
    let authority = address_authority(&state)?;
    let policy = person_policy(&state)?;
    let db = &state.factories.email.env_factory.db;
    let now = now_secs();
    let application = db
        .get_external_binding_application(&request.application_id)
        .await
        .map_err(db_error)?
        .ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "external_binding_application_not_found",
                "no external-binding application has this id",
            )
        })?;
    if application.state == "completed" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "external_binding_already_completed",
            "this external-binding application was already consumed",
        ));
    }
    if application.state != "mail_sent" {
        return Err(api_error(
            StatusCode::CONFLICT,
            "external_binding_application_not_mail_sent",
            "the application has not completed App confirmation and binding-mail dispatch",
        ));
    }
    if application
        .header_secret_expires_at
        .is_none_or(|until| until <= now as i64)
    {
        return Err(api_error(
            StatusCode::GONE,
            "external_binding_header_secret_expired",
            "the 30-minute binding-mail header secret expired",
        ));
    }
    if application.header_secret_hash.as_deref() != Some(secret_hash(&request.secret).as_str()) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "external_binding_secret_invalid",
            "the binding-mail header secret does not match this application",
        ));
    }
    let email = application.email_address.clone();
    let name = application.name.clone();
    let person_id = application.person_id.clone().ok_or_else(|| {
        api_error(
            StatusCode::CONFLICT,
            "external_binding_application_incomplete",
            "application has no confirmed Person",
        )
    })?;
    let person_authority = application.person_authority.clone().ok_or_else(|| {
        api_error(
            StatusCode::CONFLICT,
            "external_binding_application_incomplete",
            "application has no confirmed Person authority",
        )
    })?;
    let stored_host_id = application.host_id.clone().ok_or_else(|| {
        api_error(
            StatusCode::CONFLICT,
            "external_binding_application_incomplete",
            "application has no confirmed Host",
        )
    })?;
    let stored_host_key_hash = application.host_key_binding_hash.clone().ok_or_else(|| {
        api_error(
            StatusCode::CONFLICT,
            "external_binding_application_incomplete",
            "application has no confirmed HostKeyBinding pin",
        )
    })?;
    let stored_credential_json = application
        .person_identity_credential_json
        .as_deref()
        .ok_or_else(|| {
            api_error(
                StatusCode::CONFLICT,
                "external_binding_application_incomplete",
                "application has no confirmed PersonIdentityCredential",
            )
        })?;
    let stored_binding_json = application
        .person_host_binding_json
        .as_deref()
        .ok_or_else(|| {
            api_error(
                StatusCode::CONFLICT,
                "external_binding_application_incomplete",
                "application has no confirmed PersonHostBinding",
            )
        })?;
    let stored_claims_json = application
        .address_host_binding_claims_json
        .as_deref()
        .ok_or_else(|| {
            api_error(
                StatusCode::CONFLICT,
                "external_binding_application_incomplete",
                "application has no AddressHostBinding claims offer",
            )
        })?;
    if request.host_ref.host_id != stored_host_id
        || request.host_ref.host_key_binding_hash != stored_host_key_hash
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_ref_mismatch",
            "HostRef does not match the Host confirmed for this application",
        ));
    }
    validate_host_key_binding(&request.host_ref, &request.host_key_binding, now)?;
    if request.person_host_binding.person_id() != person_id
        || request.person_host_binding.person_authority() != person_authority
        || request.person_host_binding.host_id() != stored_host_id
        || request.person_host_binding.host_key_binding_hash() != stored_host_key_hash
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "person_host_binding_host_mismatch",
            "PersonHostBinding does not match the confirmed Person/Host",
        ));
    }
    if serde_json::to_string(&request.person_host_binding)
        .ok()
        .as_deref()
        != Some(stored_binding_json)
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "person_host_binding_changed",
            "PersonHostBinding differs from the one confirmed in the QR step",
        ));
    }
    let credential: PersonIdentityCredential = serde_json::from_str(stored_credential_json)
        .map_err(|error| {
            api_error(
                StatusCode::CONFLICT,
                "external_binding_application_incomplete",
                format!("stored PersonIdentityCredential is invalid: {error}"),
            )
        })?;
    let claims: HostBindingClaims = serde_json::from_str(stored_claims_json).map_err(|error| {
        api_error(
            StatusCode::CONFLICT,
            "external_binding_application_incomplete",
            format!("stored AddressHostBinding claims are invalid: {error}"),
        )
    })?;
    validate_claims_offer(&claims, &email, &request.host_ref, &authority, now)?;
    let claims_input = claims.signing_input().map_err(map_host_binding_error)?;
    let claims_binding_hash = claims.binding_hash().map_err(map_host_binding_error)?;

    if request.host_execution_proof.purpose != EXTERNAL_FINALIZE_PURPOSE {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_execution_proof_purpose_invalid",
            "HostExecutionProof purpose must be the external final-confirmation purpose",
        ));
    }
    host_proof_fresh(&request.host_execution_proof, now)?;
    if request.host_execution_proof.host_ref() != request.host_ref {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_ref_mismatch",
            "HostExecutionProof does not match HostRef",
        ));
    }
    let secret = request.secret.trim();
    let key_agreement_public_key = request.key_agreement_public_key.trim().to_string();
    chain_sdk::did_sdk::decode_key_agreement_public_key(&key_agreement_public_key).map_err(
        |error| {
            api_error(
                StatusCode::BAD_REQUEST,
                "invalid_key_agreement_public_key",
                error.to_string(),
            )
        },
    )?;
    if chain_sdk::resolve_did_key(&request.mail_signing_did).is_err() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_mail_signing_did",
            "mail_signing_did must be an Ed25519 did:key",
        ));
    }
    let finalize = finalize_payload(
        &application.application_id,
        secret,
        &email,
        &request.host_ref.host_id,
        &request.host_ref.host_key_binding_hash,
        &person_id,
        &person_authority,
        &request.mail_signing_did,
        &key_agreement_public_key,
        &claims_binding_hash,
    );
    request
        .host_execution_proof
        .verify(finalize.as_bytes(), &request.host_key_binding)
        .map_err(|error| {
            api_error(
                StatusCode::FORBIDDEN,
                "host_execution_proof_invalid",
                error.to_string(),
            )
        })?;
    if request.host_acceptance.purpose != HOST_BINDING_ACCEPT_PURPOSE
        || request.host_acceptance.host_id != request.host_ref.host_id
        || request.host_acceptance.host_key_binding_hash != request.host_ref.host_key_binding_hash
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_acceptance_invalid",
            "host_acceptance must accept the AddressHostBinding claims with the current HostKeyBinding",
        ));
    }
    request
        .host_acceptance
        .verify_payload(&claims_input)
        .map_err(|error| {
            api_error(
                StatusCode::FORBIDDEN,
                "host_acceptance_invalid",
                error.to_string(),
            )
        })?;
    let agreement_payload = key_agreement_payload(
        &application.application_id,
        &email,
        &request.host_ref.host_id,
        &request.host_ref.host_key_binding_hash,
        &person_id,
        &person_authority,
        &request.mail_signing_did,
        &key_agreement_public_key,
    );
    verify_key_agreement_proof(
        &request.mail_signing_did,
        &request.key_agreement_proof,
        &agreement_payload,
    )?;

    let expected_host = PersonHostRef {
        host_id: request.host_ref.host_id.clone(),
        host_key_binding_hash: request.host_ref.host_key_binding_hash.clone(),
    };
    let verified = verify_person_identity(
        client.as_ref(),
        &policy,
        &credential,
        &request.person_host_binding,
        Some(&expected_host),
        now,
    )
    .await
    .map_err(map_person_trust_error)?;
    if verified.person_id().as_str() != person_id
        || verified.person_authority() != person_authority
        || verified.host_id() != stored_host_id
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "person_identity_mismatch",
            "re-verified Person identity does not match the application",
        ));
    }
    require_current_person_host(
        client.as_ref(),
        &CurrentPersonHostRequest {
            person_id: &person_id,
            expected_person_authority: Some(&person_authority),
            expected_hia_id: None,
            host_ref: &request.host_ref,
            host_key_binding: Some(&request.host_key_binding),
            host_proof: &request.host_execution_proof,
            proof_purpose: EXTERNAL_FINALIZE_PURPOSE,
            proof_payload: finalize.as_bytes(),
            now,
        },
    )
    .await
    .map_err(map_person_currentness_error)?;

    let signer = authority.address_issuer().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Service issuer is unavailable",
        )
    })?;
    let signer: &dyn HostBindingAuthoritySigner = signer;
    let binding = issue_principal_host_binding(
        authority.host_context(),
        signer,
        claims.clone(),
        request.host_acceptance.clone(),
    )
    .await
    .map_err(map_host_binding_error)?;
    let binding_hash = binding.binding_hash().map_err(map_host_binding_error)?;
    let binding_claims_json = serde_json::to_string(&binding.claims).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization_error",
            error.to_string(),
        )
    })?;
    let binding_valid_until = binding.claims.valid_until.ok_or_else(|| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_address_host_binding",
            "AddressHostBinding claims must carry valid_until",
        )
    })?;

    let email_binding_valid_until = now.saturating_add(EXTERNAL_BINDING_TTL_SECS);
    let email_binding_issuer = client.participant_did().to_string();
    let preimage = crate::core::did::email_binding_preimage(
        &request.mail_signing_did,
        &email,
        &email_binding_issuer,
        &key_agreement_public_key,
    )
    .map_err(|error| {
        api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_email_binding",
            error,
        )
    })?;
    let payload_hash = crate::core::did::payload_hash(&preimage);
    let anchor_id = client
        .create_anchor(
            AnchorType::EmailBinding,
            &payload_hash,
            email_binding_valid_until,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Email(email.clone())),
                public_payload: Some(crate::core::did::email_binding_public_payload(
                    &request.mail_signing_did,
                    &key_agreement_public_key,
                )),
                service_id: None,
                idempotency_key: None,
                subject_host: Some(request.host_ref.host_id.clone()),
                ..Default::default()
            },
        )
        .await
        .map_err(|error| {
            api_error(
                StatusCode::BAD_GATEWAY,
                "email_binding_anchor_create_failed",
                error.to_string(),
            )
        })?;
    let email_binding_vc = match client
        .issue_email_binding_vc(
            &request.mail_signing_did,
            &email,
            &anchor_id,
            &request.host_ref.host_id,
        )
        .await
    {
        Ok(Some(vc)) => vc,
        Ok(None) => {
            let _ = revoke_email_binding_anchor(client.as_ref(), &anchor_id).await;
            return Err(api_error(
                StatusCode::BAD_GATEWAY,
                "email_binding_vc_unavailable",
                "the anchor source did not return an EmailBindingVC",
            ));
        }
        Err(error) => {
            let _ = revoke_email_binding_anchor(client.as_ref(), &anchor_id).await;
            return Err(api_error(
                StatusCode::BAD_GATEWAY,
                "email_binding_vc_failed",
                error.to_string(),
            ));
        }
    };
    let status_anchor = email_binding_vc
        .credential_status
        .as_ref()
        .and_then(|status| status.get("anchorId"))
        .and_then(serde_json::Value::as_str);
    if status_anchor != Some(anchor_id.as_str()) {
        let _ = revoke_email_binding_anchor(client.as_ref(), &anchor_id).await;
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "email_binding_vc_anchor_mismatch",
            "EmailBindingVC credentialStatus.anchorId must equal the new EmailBinding anchor",
        ));
    }
    let email_binding_vc_json = serde_json::to_string(&email_binding_vc).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization_error",
            error.to_string(),
        )
    })?;
    let previous_email_binding_anchor = if application.operation == "renew" {
        db.get_external_address_binding(&email)
            .await
            .map_err(db_error)?
            .map(|binding| binding.email_binding_anchor_id)
    } else {
        None
    };

    let commit = ExternalAddressBindingCommit {
        application_id: application.application_id.clone(),
        header_secret_hash: secret_hash(secret),
        email_address: email.clone(),
        name,
        person_id: person_id.clone(),
        person_authority: person_authority.clone(),
        provider_id: verified.provider_id.clone(),
        host_id: request.host_ref.host_id.clone(),
        host_key_binding_hash: request.host_ref.host_key_binding_hash.clone(),
        mail_signing_did: request.mail_signing_did.clone(),
        key_agreement_public_key: key_agreement_public_key.clone(),
        address_host_binding_hash: binding_hash.clone(),
        address_host_binding_claims_json: binding_claims_json,
        address_host_binding_valid_until: i64::try_from(binding_valid_until).map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "address_host_binding_clock_error",
                "valid_until is outside the supported range",
            )
        })?,
        email_binding_anchor_id: anchor_id.clone(),
        email_binding_vc_json: Some(email_binding_vc_json.clone()),
        valid_from: now as i64,
        valid_until: i64::try_from(email_binding_valid_until).map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "external_binding_clock_error",
                "valid_until is outside the supported range",
            )
        })?,
        now: now as i64,
        address_host_binding_issuer_did: binding.claims.issuer.clone(),
    };
    let record = match db.commit_external_address_binding(commit).await {
        Ok(record) => record,
        Err(error) => {
            // The chain anchor must not outlive a failed local commit.
            let _ = revoke_email_binding_anchor(client.as_ref(), &anchor_id).await;
            return Err(db_error(error));
        }
    };
    if let Some(previous_anchor) = previous_email_binding_anchor {
        if previous_anchor != anchor_id {
            // Renewal supersedes the previous EmailBinding anchor. The new binding
            // is already committed; a chain-side revoke failure is logged and the
            // previous anchor remains historical until expiry (never the primary).
            if let Err(error) = revoke_email_binding_anchor(client.as_ref(), &previous_anchor).await
            {
                tracing::warn!(
                    operation = "external_binding_renew_old_anchor_revoke_failed",
                    email = %record.email_address,
                    previous_anchor = %previous_anchor,
                    error = %error,
                    "renewed external binding committed but old EmailBinding anchor revoke failed"
                );
            }
        }
    }
    let binding_value = serde_json::to_value(&binding).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization_error",
            error.to_string(),
        )
    })?;
    let vc_value: serde_json::Value =
        serde_json::from_str(&email_binding_vc_json).map_err(|error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_error",
                error.to_string(),
            )
        })?;
    let status = if application.operation == "renew" {
        "renewed"
    } else {
        "bound"
    };
    Ok(Json(serde_json::json!({
        "status": status,
        "binding_kind": "external",
        "application_id": application.application_id,
        "email": record.email_address,
        "name": record.name,
        "host_id": record.host_id,
        "host_key_binding_hash": record.host_key_binding_hash,
        "person_id": record.person_id,
        "person_authority": record.person_authority,
        "provider_id": record.provider_id,
        "address_host_binding": binding_value,
        "address_host_binding_hash": record.address_host_binding_hash,
        "email_binding": {
            "anchor_id": anchor_id,
            "anchor_type": "EmailBinding",
            "mail_signing_did": record.mail_signing_did,
            "key_agreement_public_key": record.key_agreement_public_key,
            "valid_until": record.valid_until,
        },
        "email_binding_vc": vc_value,
        "valid_from": record.valid_from,
        "valid_until": record.valid_until,
    })))
}

async fn revoke_email_binding_anchor(
    client: &dyn crate::core::anchor::AnchorSource,
    anchor_id: &str,
) -> Result<(), ChainSdkError> {
    match client.revoke_anchor(anchor_id).await {
        Ok(()) => Ok(()),
        Err(ChainSdkError::AnchorRevoked(_)) | Err(ChainSdkError::AnchorNotFound(_)) => Ok(()),
        Err(error) => Err(error),
    }
}

// ── Public endpoint: user-initiated unbind ───────────────────────────────

/// `POST /api/v1/public/external-bindings/unbind`
pub async fn unbind_external_binding(
    State(state): State<HttpState>,
    Json(request): Json<UnbindExternalBindingRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_enabled(&state)?;
    let client = anchor_source(&state)?;
    let db = &state.factories.email.env_factory.db;
    let now = now_secs();
    if !request.confirmed {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "unbind_confirmation_required",
            "unbind requires the explicit second user confirmation",
        ));
    }
    let email = normalize_email(&request.email)?;
    let name = normalize_name(&request.name)?;
    if !valid_binding_hash(&request.binding_hash) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_binding_hash",
            "binding_hash must be blake2b: followed by 64 lowercase hex characters",
        ));
    }
    let bound = db
        .get_external_address_binding(&email)
        .await
        .map_err(db_error)?
        .ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "external_binding_not_found",
                "no external-address binding exists for this email",
            )
        })?;
    if bound.state != "active" || bound.valid_until <= now as i64 {
        return Err(api_error(
            StatusCode::CONFLICT,
            "external_binding_not_active",
            "the external-address binding is not active",
        ));
    }
    if bound.address_host_binding_hash != request.binding_hash
        || bound.host_id != request.host_ref.host_id
        || bound.host_key_binding_hash != request.host_ref.host_key_binding_hash
    {
        return Err(api_error(
            StatusCode::CONFLICT,
            "external_binding_stale",
            "unbind request does not match the current Host and binding hash",
        ));
    }
    if bound.name != name {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "unbind_name_mismatch",
            "name does not match the historical name recorded by the binding",
        ));
    }
    validate_host_key_binding(&request.host_ref, &request.host_key_binding, now)?;
    if request.host_execution_proof.purpose != EXTERNAL_UNBIND_PURPOSE {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_execution_proof_purpose_invalid",
            "HostExecutionProof purpose must be the external unbind purpose",
        ));
    }
    host_proof_fresh(&request.host_execution_proof, now)?;
    if request.host_execution_proof.host_ref() != request.host_ref {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_ref_mismatch",
            "HostExecutionProof does not match HostRef",
        ));
    }
    let payload = unbind_payload(
        &email,
        &name,
        &request.binding_hash,
        &request.host_ref.host_id,
        &request.host_ref.host_key_binding_hash,
    );
    request
        .host_execution_proof
        .verify(payload.as_bytes(), &request.host_key_binding)
        .map_err(|error| {
            api_error(
                StatusCode::FORBIDDEN,
                "host_execution_proof_invalid",
                error.to_string(),
            )
        })?;
    require_current_person_host(
        client.as_ref(),
        &CurrentPersonHostRequest {
            person_id: &bound.person_id,
            expected_person_authority: Some(&bound.person_authority),
            expected_hia_id: None,
            host_ref: &request.host_ref,
            host_key_binding: Some(&request.host_key_binding),
            host_proof: &request.host_execution_proof,
            proof_purpose: EXTERNAL_UNBIND_PURPOSE,
            proof_payload: payload.as_bytes(),
            now,
        },
    )
    .await
    .map_err(map_person_currentness_error)?;

    if let Err(error) =
        revoke_email_binding_anchor(client.as_ref(), &bound.email_binding_anchor_id).await
    {
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "email_binding_anchor_revoke_failed",
            error.to_string(),
        ));
    }
    let record = db
        .commit_external_address_unbind(
            &email,
            &request.binding_hash,
            &request.host_ref.host_id,
            &request.host_ref.host_key_binding_hash,
            now as i64,
        )
        .await
        .map_err(db_error)?;
    Ok(Json(serde_json::json!({
        "status": "unbound",
        "binding_kind": "external",
        "email": record.email_address,
        "host_id": record.host_id,
        "binding_hash": record.address_host_binding_hash,
        "email_binding_anchor_id": record.email_binding_anchor_id,
        "unbound_at": record.unbound_at,
    })))
}

#[cfg(all(test, feature = "test-host-provider"))]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    use async_trait::async_trait;
    use chain_sdk::did_sdk::host::{
        accept_principal_host_binding, HostBindingAuthorityProof, HOST_BINDING_ISSUE_PURPOSE,
        HOST_PRINCIPAL_BINDING_PROFILE,
    };
    use chain_sdk::did_sdk::person_control::{
        InitialRegistrationBody, PersonActiveHost, PersonControlState,
    };
    use chain_sdk::did_sdk::{AnchorProofRoots, AttestedAnchor, VerifiableCredential};
    use chain_sdk::{
        AnchorCreateOptions, AnchorRecord as ChainAnchorRecord, AnchorType, ChainSdkError,
        PersonProviderRecord, PersonProviderState,
    };
    use did_sdk::migration::{
        MigrationGrantAction, MigrationGrantSignerRole, MigrationNewHost, MigrationOldHost,
        PersonHostMigrationGrant,
    };
    use did_sdk::person::PersonIdentityCredentialIssueRequest;
    use did_sdk::{
        AnchorIntent, CredentialAnchorProvider, CredentialIssuer, DidSdk, DidSdkConfig,
        DidSdkError, PersonIdentityCredential, Signature,
    };
    use secrecy::SecretString;
    use tempfile::TempDir;

    use crate::base::strategy::BaseSystemStore;
    use crate::core::anchor::AnchorSource as _;
    use crate::core::api::dedup::SendDeduper;
    use crate::core::api::monitor::Metrics;
    use crate::core::api::types::{HttpState, SingleSlotLock};
    use crate::core::config::Config;
    use crate::core::email::factory::MailFactories;
    use crate::core::host_authority::test_support::{host_authority, host_context};
    use crate::core::strategy::ExtensionProviders;

    const PROVIDER_ID: &str = "phase1-simple";
    const PROVIDER_SEED: [u8; 32] = [0x44; 32];
    const PERSON_SEED: [u8; 32] = [0x55; 32];
    const ROOT_SEED: [u8; 32] = [0x62; 32];
    const RECOVERY_SEED: [u8; 32] = [0x99; 32];

    fn now() -> u64 {
        now_secs()
    }

    fn dir_fixture(tag: &str) -> std::path::PathBuf {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aimailgw-external-{tag}-{}-{ts}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn did_from_seed(seed: &[u8; 32]) -> String {
        did_sdk::crypto::encode_did_key(&did_sdk::crypto::ed25519::public_key_from_seed(seed))
    }

    fn person_control_state_for(
        person_id: &str,
        host: &chain_sdk::did_sdk::host::HostContext,
        person_authority: &str,
        recovery_authority: &str,
        hia_id: &str,
    ) -> PersonControlState {
        let body = InitialRegistrationBody {
            provider_id: PROVIDER_ID.into(),
            person_id: person_id.into(),
            canonical_nickname: "alice".into(),
            active_host: PersonActiveHost {
                host_id: host.host_id().to_string(),
                host_key_binding_hash: host.current_host_key_binding().binding_hash(),
                hia_id: hia_id.into(),
                person_authority: person_authority.into(),
            },
            recovery_authority: recovery_authority.into(),
        };
        PersonControlState::initial(&body).unwrap()
    }

    fn provider_record(provider_did: &str) -> PersonProviderRecord {
        PersonProviderRecord {
            provider_id: PROVIDER_ID.into(),
            display_name: "Phase 1 Simple Provider".into(),
            service_id: provider_did.to_string(),
            verification_method: format!("{provider_did}#key-1"),
            assurance: vec!["phase1-simple".into()],
            auth_endpoint: "https://provider.example/enroll".into(),
            auth_metadata: None,
            state: PersonProviderState::Active,
            is_default: true,
            revision: 1,
            valid_from: 1,
            valid_until: None,
            created_at: 1,
            updated_at: 1,
        }
    }

    struct FakeAnchorSource {
        participant: String,
        service_id: String,
        roots: AnchorProofRoots,
        anchors: Mutex<HashMap<String, ChainAnchorRecord>>,
        providers: Vec<PersonProviderRecord>,
        person_config: DidSdkConfig,
        gateway_host: Mutex<Option<chain_sdk::did_sdk::host::HostContext>>,
        person_control_states: Mutex<HashMap<String, PersonControlState>>,
    }

    impl FakeAnchorSource {
        fn new(dir: &std::path::Path, providers: Vec<PersonProviderRecord>) -> Self {
            let root_did = did_from_seed(&ROOT_SEED);
            Self {
                participant: did_from_seed(&[0x71; 32]),
                service_id: "did:web:gateway.test".into(),
                roots: AnchorProofRoots::from_dids([root_did]).unwrap(),
                anchors: Mutex::new(HashMap::new()),
                providers,
                gateway_host: Mutex::new(None),
                person_control_states: Mutex::new(HashMap::new()),
                person_config: DidSdkConfig {
                    store_root: dir.join("person-verifier-store"),
                    resolved_password: Some(SecretString::from("test".to_string())),
                    ..Default::default()
                },
            }
        }

        fn set_gateway_host(&self, host: chain_sdk::did_sdk::host::HostContext) {
            *self.gateway_host.lock().unwrap() = Some(host);
        }

        fn set_person_control_state(&self, lookup_person_id: &str, state: PersonControlState) {
            self.person_control_states
                .lock()
                .unwrap()
                .insert(lookup_person_id.to_string(), state);
        }

        fn clear_person_control_states(&self) {
            self.person_control_states.lock().unwrap().clear();
        }

        fn store_anchor(&self, record: ChainAnchorRecord) {
            self.anchors
                .lock()
                .unwrap()
                .insert(record.anchor_id.clone(), record);
        }
    }

    #[async_trait]
    impl crate::core::anchor::AnchorSource for FakeAnchorSource {
        fn participant_did(&self) -> &str {
            &self.participant
        }

        fn service_id(&self) -> Option<&str> {
            Some(&self.service_id)
        }

        fn anchor_proof_roots(&self) -> AnchorProofRoots {
            self.roots.clone()
        }

        fn person_did_sdk_config(&self) -> Option<DidSdkConfig> {
            Some(self.person_config.clone())
        }

        async fn person_providers_with_roots(
            &self,
            _roots: &AnchorProofRoots,
        ) -> Result<Vec<PersonProviderRecord>, ChainSdkError> {
            Ok(self.providers.clone())
        }

        async fn get_person_control_state(
            &self,
            person_id: &str,
            _nonce: &str,
        ) -> Result<PersonControlState, ChainSdkError> {
            self.person_control_states
                .lock()
                .unwrap()
                .get(person_id)
                .cloned()
                .ok_or_else(|| {
                    ChainSdkError::AttestationInvalid(
                        "test source has no current PersonControlState".into(),
                    )
                })
        }

        async fn create_anchor(
            &self,
            anchor_type: AnchorType,
            payload_hash: &str,
            valid_until: u64,
            mut options: AnchorCreateOptions,
        ) -> Result<String, ChainSdkError> {
            if anchor_type == AnchorType::EmailBinding {
                // Mirror ChainSdkAnchorClient::create_anchor's host-grounded
                // EmailBinding v2 evidence so tests exercise the same verifier
                // that runs against live chain-owner anchors.
                let host = self
                    .gateway_host
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("fixture gateway host");
                options.service_id = Some(self.service_id.clone());
                options.profile = Some("anchor.email-binding/v2".into());
                let claims = chain_sdk::did_sdk::AnchorHostEvidenceClaims {
                    anchor_type: anchor_type.clone(),
                    issuer_did: self.participant.clone(),
                    payload_hash: payload_hash.to_string(),
                    subject: options.subject.clone(),
                    subject_host: options.subject_host.clone(),
                    service_id: options.service_id.clone(),
                    delegated_by_did: None,
                    public_payload: options.public_payload.clone(),
                    issuer_host: host.host_ref(),
                };
                let input = claims.signing_input("anchor.email-binding/v2").unwrap();
                let proof = host
                    .sign_execution(
                        chain_sdk::did_sdk::ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
                        &input,
                    )
                    .unwrap();
                options.issuer_host = Some(host.host_ref());
                options.issuer_host_proof = Some(proof);
            }
            let id = format!(
                "anchor-external-{}",
                uuid::Uuid::new_v4().to_string().replace('-', "")
            );
            let record = ChainAnchorRecord {
                anchor_id: id.clone(),
                anchor_type,
                submitter_id: 1,
                issuer_did: self.participant.clone(),
                delegated_by_did: None,
                payload_hash: payload_hash.to_string(),
                revoked: false,
                created_at: now(),
                valid_until,
                subject: options.subject,
                public_payload: options.public_payload,
                service_id: options.service_id,
                profile: options.profile,
                issuer_host: options.issuer_host,
                issuer_host_proof: options.issuer_host_proof,
                subject_host: options.subject_host,
            };
            self.store_anchor(record);
            Ok(id)
        }

        async fn get_anchor(&self, anchor_id: &str) -> Result<ChainAnchorRecord, ChainSdkError> {
            self.anchors
                .lock()
                .unwrap()
                .get(anchor_id)
                .cloned()
                .ok_or_else(|| ChainSdkError::AnchorNotFound(anchor_id.to_string()))
        }

        async fn get_anchor_attested(
            &self,
            anchor_id: &str,
            nonce: &str,
        ) -> Result<AttestedAnchor, ChainSdkError> {
            let record = self.get_anchor(anchor_id).await?;
            let anchor_json = serde_json::to_string(&record).unwrap();
            let attested_at = now();
            let input =
                chain_sdk::did_sdk::anchor_proof_v1_signing_input(nonce, attested_at, &anchor_json);
            let signature = chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(&ROOT_SEED, &input);
            Ok(AttestedAnchor {
                anchor_json,
                proof: chain_sdk::AnchorProof {
                    version: 1,
                    nonce: nonce.to_string(),
                    attested_at,
                    signer: did_from_seed(&ROOT_SEED),
                    signature: hex::encode(signature),
                },
            })
        }

        async fn issue_email_binding_vc(
            &self,
            subject_did: &str,
            email: &str,
            anchor_id: &str,
            subject_host: &str,
        ) -> Result<Option<VerifiableCredential>, ChainSdkError> {
            Ok(Some(VerifiableCredential {
                context: vec!["https://www.w3.org/2018/credentials/v1".into()],
                id: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                types: vec!["VerifiableCredential".into(), "EmailBindingVC".into()],
                issuer: self.participant.clone(),
                issuance_date: "2026-01-01T00:00:00Z".into(),
                expiration_date: None,
                credential_subject: serde_json::json!({
                    "id": subject_did,
                    "did": subject_did,
                    "email": email,
                    "profile": "credential.email-binding-vc/v1",
                    "subject_host": subject_host,
                }),
                credential_status: Some(serde_json::json!({
                    "id": format!("chain:{anchor_id}"),
                    "type": "AnchorStatus",
                    "anchorId": anchor_id,
                })),
                proof: None,
                anchor_id: Some(anchor_id.to_string()),
                host_proof: None,
            }))
        }

        async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError> {
            let mut anchors = self.anchors.lock().unwrap();
            let record = anchors
                .get_mut(anchor_id)
                .ok_or_else(|| ChainSdkError::AnchorNotFound(anchor_id.to_string()))?;
            record.revoked = true;
            Ok(())
        }
    }

    struct SeedIssuer {
        did: String,
        seed: [u8; 32],
    }

    #[async_trait]
    impl CredentialIssuer for SeedIssuer {
        fn issuer_did(&self) -> &str {
            &self.did
        }

        async fn sign_credential(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError> {
            Ok(Signature(
                did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&self.seed, signing_input),
            ))
        }
    }

    struct TestAnchorProvider {
        source: Arc<FakeAnchorSource>,
        anchor_id: String,
        issuer_did: String,
    }

    #[async_trait]
    impl CredentialAnchorProvider for TestAnchorProvider {
        fn anchor_intent(&self) -> AnchorIntent {
            AnchorIntent {
                anchor_type: serde_json::json!({"kind": "IssuedVc"}),
                valid_until: now() + EXTERNAL_BINDING_TTL_SECS,
                subject: None,
                public_payload: None,
                service_id: None,
                idempotency_key: None,
            }
        }

        async fn create_anchor(
            &self,
            _intent: &AnchorIntent,
            payload_hash: &str,
        ) -> Result<String, DidSdkError> {
            self.source.store_anchor(ChainAnchorRecord {
                anchor_id: self.anchor_id.clone(),
                anchor_type: AnchorType::IssuedVc,
                submitter_id: 1,
                issuer_did: self.issuer_did.clone(),
                delegated_by_did: None,
                payload_hash: payload_hash.to_string(),
                revoked: false,
                created_at: now(),
                valid_until: now() + EXTERNAL_BINDING_TTL_SECS,
                subject: None,
                public_payload: None,
                service_id: None,
                profile: None,
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            });
            Ok(self.anchor_id.clone())
        }
    }

    struct Fixture {
        state: HttpState,
        dir: std::path::PathBuf,
        _gateway_host_dir: TempDir,
        _app_host_dir: TempDir,
        source: Arc<FakeAnchorSource>,
        app_host: chain_sdk::did_sdk::host::HostContext,
        person: did_sdk::Person,
        person_authority_seed: [u8; 32],
        credential: PersonIdentityCredential,
        person_host_binding: PersonHostBinding,
        _issuer_dir: TempDir,
        _issuer_sdk: Arc<DidSdk>,
    }

    async fn fixture(tag: &str) -> Fixture {
        let dir = dir_fixture(tag);
        let provider_did = did_from_seed(&PROVIDER_SEED);
        let source = Arc::new(FakeAnchorSource::new(
            &dir,
            vec![provider_record(&provider_did)],
        ));
        let (authority, gateway_host_dir) = host_authority().await;
        source.set_gateway_host(authority.host_context().clone());
        let (app_host, app_host_dir) = host_context().await;

        let issuer_dir = tempfile::tempdir().unwrap();
        let issuer_sdk = did_sdk::build_did_sdk_with_vault(
            &DidSdkConfig {
                store_root: issuer_dir.path().join("issuer-store"),
                resolved_password: Some(SecretString::from("test".to_string())),
                ..Default::default()
            },
            Arc::new(did_sdk::keyvault_core::MemoryKeystore::new()),
        )
        .unwrap();
        issuer_sdk.set_request_handler(Arc::new(did_sdk::AutoConfirmHandler));

        let person_authority = did_from_seed(&PERSON_SEED);
        let person = did_sdk::Person::with_new_id(&person_authority).unwrap();
        let anchor_id = "anchor-person-fixture".to_string();
        let credential = issuer_sdk
            .issue_person_identity_credential(
                Arc::new(SeedIssuer {
                    did: provider_did.clone(),
                    seed: PROVIDER_SEED,
                }),
                PersonIdentityCredentialIssueRequest {
                    person_id: person.person_id.clone(),
                    person_authority: person_authority.clone(),
                    host_id: app_host.host_id().to_string(),
                    assurance: PersonAssurance::phase1_simple(),
                    display_name: Some("Alice".into()),
                    recovery_authority: Some(did_from_seed(&RECOVERY_SEED)),
                    recovery_transition_digest: None,
                    expiration_date: None,
                },
                Arc::new(TestAnchorProvider {
                    source: source.clone(),
                    anchor_id,
                    issuer_did: provider_did,
                }),
            )
            .await
            .unwrap();

        let valid_from = now();
        let claims = HostBindingClaims {
            issuer: person_authority.clone(),
            subject_kind: "person".into(),
            subject_id: person.person_id.as_str().to_string(),
            host_id: app_host.host_id().to_string(),
            role: None,
            scope: None,
            workspace: None,
            valid_from,
            valid_until: Some(valid_from + EXTERNAL_BINDING_TTL_SECS),
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: app_host.current_host_key_binding().binding_hash(),
            issuer_host: app_host.host_ref(),
        };
        claims.validate().unwrap();
        let claims_input = claims.signing_input().unwrap();
        let host_acceptance = accept_principal_host_binding(&app_host, &claims).unwrap();
        let issuer_host_proof = app_host
            .sign_execution(HOST_BINDING_ISSUE_PURPOSE, &claims_input)
            .unwrap();
        let authority_signature =
            chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(&PERSON_SEED, &claims_input);
        let principal = chain_sdk::did_sdk::host::PrincipalHostBinding {
            profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
            claims,
            authority_proof: HostBindingAuthorityProof::did_key_ed25519(
                &person_authority,
                &hex::encode(authority_signature),
            ),
            issuer_host_proof,
            host_acceptance,
        };
        let person_host_binding: PersonHostBinding =
            serde_json::from_value(serde_json::to_value(&principal).unwrap()).unwrap();
        person_host_binding.verify_claims().await.unwrap();
        source.set_person_control_state(
            person.person_id.as_str(),
            person_control_state_for(
                person.person_id.as_str(),
                &app_host,
                &person_authority,
                &did_from_seed(&RECOVERY_SEED),
                "hia-app-host",
            ),
        );

        let mut config = Config::default();
        config.storage.path = dir.clone();
        config.external_bindings.enabled = true;
        config.external_bindings.accepted_provider_ids = vec![PROVIDER_ID.to_string()];
        config.external_bindings.minimum_assurance = "phase1-simple".into();
        let (trigger_tx, _trigger_rx) = tokio::sync::mpsc::channel(32);
        let db =
            Arc::new(crate::core::storage::Database::open(dir.join("aimail.db"), 4, None).unwrap());
        let mut factories = MailFactories::new(db, &dir, Arc::new(BaseSystemStore));
        factories = factories.with_host_authority(authority);
        let state = HttpState {
            factories,
            metrics: Arc::new(Metrics::new()),
            config,
            trigger_tx,
            extensions: Arc::new(ExtensionProviders::base()),
            dns_resolver: None,
            domain_control_resolver: None,
            send_deduper: SendDeduper::new(std::time::Duration::from_secs(60), 64),
            delivery_slot: SingleSlotLock::new(),
            sse_slots: Arc::new(tokio::sync::Semaphore::new(
                tokio::sync::Semaphore::MAX_PERMITS,
            )),
            anchor_client: Some(source.clone() as Arc<dyn crate::core::anchor::AnchorSource>),
            health_extra: None,
        };
        Fixture {
            state,
            dir,
            _gateway_host_dir: gateway_host_dir,
            _app_host_dir: app_host_dir,
            source,
            app_host,
            person,
            person_authority_seed: PERSON_SEED,
            credential,
            person_host_binding,
            _issuer_dir: issuer_dir,
            _issuer_sdk: issuer_sdk,
        }
    }

    fn mail_for(fx: &Fixture, email: &str) -> crate::core::email::storage::EmailRecord {
        // Blocks on the async list via the current runtime in tests.
        futures_executor::block_on(async {
            let mails = fx.state.factories.email.list(50).await.unwrap();
            mails
                .into_iter()
                .find(|mail| {
                    mail.recipients.contains(&format!("\"{email}\""))
                        || mail.recipients.contains(email)
                })
                .expect("binding mail must be queued")
        })
    }

    async fn issue_person_credential_for_host(
        issuer_sdk: &Arc<DidSdk>,
        source: &Arc<FakeAnchorSource>,
        host_id: &str,
        person: &did_sdk::Person,
        anchor_id: &str,
    ) -> PersonIdentityCredential {
        issuer_sdk
            .issue_person_identity_credential(
                Arc::new(SeedIssuer {
                    did: did_from_seed(&PROVIDER_SEED),
                    seed: PROVIDER_SEED,
                }),
                PersonIdentityCredentialIssueRequest {
                    person_id: person.person_id.clone(),
                    person_authority: person.person_authority.clone(),
                    host_id: host_id.to_string(),
                    assurance: PersonAssurance::phase1_simple(),
                    display_name: Some("Second Person".into()),
                    recovery_authority: None,
                    recovery_transition_digest: None,
                    expiration_date: None,
                },
                Arc::new(TestAnchorProvider {
                    source: source.clone(),
                    anchor_id: anchor_id.to_string(),
                    issuer_did: did_from_seed(&PROVIDER_SEED),
                }),
            )
            .await
            .unwrap()
    }

    async fn make_person_host_binding(
        host: &chain_sdk::did_sdk::host::HostContext,
        person: &did_sdk::Person,
        authority_seed: &[u8; 32],
    ) -> PersonHostBinding {
        let valid_from = now();
        let claims = HostBindingClaims {
            issuer: person.person_authority.clone(),
            subject_kind: "person".into(),
            subject_id: person.person_id.as_str().to_string(),
            host_id: host.host_id().to_string(),
            role: None,
            scope: None,
            workspace: None,
            valid_from,
            valid_until: Some(valid_from + EXTERNAL_BINDING_TTL_SECS),
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: host.current_host_key_binding().binding_hash(),
            issuer_host: host.host_ref(),
        };
        claims.validate().unwrap();
        let claims_input = claims.signing_input().unwrap();
        let host_acceptance = accept_principal_host_binding(host, &claims).unwrap();
        let issuer_host_proof = host
            .sign_execution(HOST_BINDING_ISSUE_PURPOSE, &claims_input)
            .unwrap();
        let authority_signature =
            chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(authority_seed, &claims_input);
        let principal = chain_sdk::did_sdk::host::PrincipalHostBinding {
            profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
            claims,
            authority_proof: HostBindingAuthorityProof::did_key_ed25519(
                &person.person_authority,
                &hex::encode(authority_signature),
            ),
            issuer_host_proof,
            host_acceptance,
        };
        let binding: PersonHostBinding =
            serde_json::from_value(serde_json::to_value(&principal).unwrap()).unwrap();
        binding.verify_claims().await.unwrap();
        binding
    }

    async fn open_application(
        fx: &Fixture,
        email: &str,
        name: &str,
        operation: &str,
    ) -> (String, String, serde_json::Value) {
        let ticket = email_verify::issue_ticket(email, name);
        let (status, Json(created)) = create_external_binding_application(
            State(fx.state.clone()),
            Json(CreateExternalBindingApplicationRequest {
                email: email.into(),
                name: name.into(),
                operation: operation.into(),
                email_verify_ticket: ticket,
            }),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        (
            created["application_id"].as_str().unwrap().to_string(),
            created["challenge"].as_str().unwrap().to_string(),
            created,
        )
    }

    async fn confirm_application_for(
        fx: &Fixture,
        app_id: &str,
        challenge: &str,
        host: &chain_sdk::did_sdk::host::HostContext,
        person_host_binding: &PersonHostBinding,
        credential: &PersonIdentityCredential,
    ) -> serde_json::Value {
        let app_row = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(app_id)
            .await
            .unwrap()
            .unwrap();
        let payload = application_confirmation_payload(
            &app_row,
            challenge,
            host.host_id(),
            &host.current_host_key_binding().binding_hash(),
            person_host_binding.person_id(),
            person_host_binding.person_authority(),
        );
        let proof = host
            .sign_execution(EXTERNAL_APPLICATION_CONFIRM_PURPOSE, payload.as_bytes())
            .unwrap();
        let Json(confirmed) = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.to_string()),
            Json(ConfirmExternalBindingApplicationRequest {
                challenge: challenge.to_string(),
                host_execution_proof: proof,
                person_host_binding: person_host_binding.clone(),
                person_identity_credential: credential.clone(),
            }),
        )
        .await
        .unwrap();
        confirmed
    }

    fn final_request_for(
        app_id: &str,
        secret: &str,
        host: &chain_sdk::did_sdk::host::HostContext,
        person_host_binding: &PersonHostBinding,
        claims: &HostBindingClaims,
    ) -> ConfirmExternalBindingRequest {
        let host_ref = host.host_ref();
        let host_key_binding = host.current_host_key_binding();
        let host_acceptance = accept_principal_host_binding(host, claims).unwrap();
        let mail_did_seed = [0x66u8; 32];
        let mail_signing_did = did_from_seed(&mail_did_seed);
        use base64::Engine as _;
        let key_agreement_public_key =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x77u8; 32]);
        let agreement = key_agreement_payload(
            app_id,
            claims.subject_id.as_str(),
            &host_ref.host_id,
            &host_ref.host_key_binding_hash,
            person_host_binding.person_id(),
            person_host_binding.person_authority(),
            &mail_signing_did,
            &key_agreement_public_key,
        );
        let agreement_signature = chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(
            &mail_did_seed,
            agreement.as_bytes(),
        );
        let key_agreement_proof =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(agreement_signature);
        let claims_hash = claims.binding_hash().unwrap();
        let finalize = finalize_payload(
            app_id,
            secret,
            &claims.subject_id,
            &host_ref.host_id,
            &host_ref.host_key_binding_hash,
            person_host_binding.person_id(),
            person_host_binding.person_authority(),
            &mail_signing_did,
            &key_agreement_public_key,
            &claims_hash,
        );
        let finalize_proof = host
            .sign_execution(EXTERNAL_FINALIZE_PURPOSE, finalize.as_bytes())
            .unwrap();
        ConfirmExternalBindingRequest {
            application_id: app_id.to_string(),
            secret: secret.to_string(),
            host_ref,
            host_key_binding,
            host_execution_proof: finalize_proof,
            host_acceptance,
            person_host_binding: person_host_binding.clone(),
            mail_signing_did,
            key_agreement_public_key,
            key_agreement_proof,
        }
    }

    fn mail_secret_for(fx: &Fixture, email: &str, application_id: &str) -> String {
        let mails = futures_executor::block_on(fx.state.factories.email.list(50)).unwrap();
        let mail = mails
            .into_iter()
            .find(|mail| mail.recipients.contains(email) && mail.body.contains(application_id))
            .expect("binding mail for the application must be queued");
        assert!(!mail.body.contains("secret:"));
        mail.headers_parsed()
            .get(EXTERNAL_BINDING_SECRET_HEADER)
            .and_then(serde_json::Value::as_str)
            .expect("binding mail header secret")
            .to_string()
    }

    async fn bind_external_full(
        fx: &Fixture,
        email: &str,
        name: &str,
        host: &chain_sdk::did_sdk::host::HostContext,
        person_host_binding: &PersonHostBinding,
        credential: &PersonIdentityCredential,
    ) -> serde_json::Value {
        let (app_id, challenge, _created) = open_application(fx, email, name, "bind").await;
        let confirmed = confirm_application_for(
            fx,
            &app_id,
            &challenge,
            host,
            person_host_binding,
            credential,
        )
        .await;
        let claims: HostBindingClaims =
            serde_json::from_value(confirmed["address_host_binding_claims"].clone()).unwrap();
        let secret = mail_secret_for(fx, email, &app_id);
        let request = final_request_for(&app_id, &secret, host, person_host_binding, &claims);
        let Json(bound) = confirm_external_binding(State(fx.state.clone()), Json(request))
            .await
            .unwrap();
        bound
    }

    fn unbind_request_for(
        fx: &Fixture,
        email: &str,
        name: &str,
        binding_hash: &str,
    ) -> UnbindExternalBindingRequest {
        let host_ref = fx.app_host.host_ref();
        let payload = unbind_payload(
            email,
            name,
            binding_hash,
            &host_ref.host_id,
            &host_ref.host_key_binding_hash,
        );
        let host_execution_proof = fx
            .app_host
            .sign_execution(EXTERNAL_UNBIND_PURPOSE, payload.as_bytes())
            .unwrap();
        UnbindExternalBindingRequest {
            email: email.into(),
            name: name.into(),
            binding_hash: binding_hash.into(),
            host_ref,
            host_key_binding: fx.app_host.current_host_key_binding(),
            host_execution_proof,
            confirmed: true,
        }
    }

    fn migration_grant_for(
        fx: &Fixture,
        new_host: &chain_sdk::did_sdk::host::HostContext,
        new_authority_seed: &[u8; 32],
        migration_id: &str,
        issued_at: u64,
        expires_at: u64,
        scope: std::collections::BTreeSet<MigrationGrantAction>,
    ) -> PersonHostMigrationGrant {
        let old_host = MigrationOldHost {
            host_id: fx.app_host.host_id().to_string(),
            host_key_binding_hash: fx.app_host.current_host_key_binding().binding_hash(),
            person_authority: did_from_seed(&fx.person_authority_seed),
            credential_anchor_refs: vec![fx.credential.anchor_id().to_string()],
        };
        let new_host = MigrationNewHost {
            host_id: new_host.host_id().to_string(),
            host_key_binding_hash: new_host.current_host_key_binding().binding_hash(),
            person_authority: did_from_seed(new_authority_seed),
            host_identity_anchor_id: format!("0x{}", "99".repeat(32)),
        };
        PersonHostMigrationGrant::new(
            migration_id,
            fx.person.person_id.clone(),
            old_host,
            new_host,
            format!("challenge-{migration_id}"),
            issued_at,
            expires_at,
            scope,
        )
        .unwrap()
    }

    fn sign_migration_grant(
        grant: &mut PersonHostMigrationGrant,
        fx: &Fixture,
        new_host: &chain_sdk::did_sdk::host::HostContext,
        recovery_seed: Option<&[u8; 32]>,
    ) {
        let signing_input = grant.signing_input().unwrap();
        if let Some(seed) = recovery_seed {
            grant
                .set_signature(
                    MigrationGrantSignerRole::RecoveryAuthority,
                    &chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(seed, &signing_input),
                )
                .unwrap();
        } else {
            grant
                .set_signature(
                    MigrationGrantSignerRole::OldPersonAuthority,
                    &chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(
                        &fx.person_authority_seed,
                        &signing_input,
                    ),
                )
                .unwrap();
        }
        let signature = new_host.sign_current(&signing_input).unwrap();
        grant
            .set_signature(MigrationGrantSignerRole::NewHostKey, &signature)
            .unwrap();
    }

    fn migration_request(
        grant: PersonHostMigrationGrant,
        old: &crate::core::storage::ExternalAddressBindingRecord,
        new_host_acceptance: Option<HostExecutionProof>,
        old_person_identity_credential: Option<PersonIdentityCredential>,
    ) -> address_migration::AddressMigrationReissueRequest {
        address_migration::AddressMigrationReissueRequest {
            grant,
            old_address_refs: address_migration::AddressMigrationOldAddressRefs {
                email: old.email_address.clone(),
                address_host_binding_hash: old.address_host_binding_hash.clone(),
                email_binding_anchor_id: old.email_binding_anchor_id.clone(),
            },
            old_person_identity_credential,
            new_host_acceptance,
        }
    }

    async fn perform_auto_migration(
        fx: &Fixture,
        old: &crate::core::storage::ExternalAddressBindingRecord,
        new_host: &chain_sdk::did_sdk::host::HostContext,
        new_authority_seed: &[u8; 32],
        migration_id: &str,
        use_recovery_authority: bool,
    ) -> serde_json::Value {
        let issued_at = now_secs();
        let mut grant = migration_grant_for(
            fx,
            new_host,
            new_authority_seed,
            migration_id,
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(
            &mut grant,
            fx,
            new_host,
            use_recovery_authority.then_some(&RECOVERY_SEED),
        );
        let credential = use_recovery_authority.then(|| fx.credential.clone());
        let first = migration_request(grant.clone(), old, None, credential.clone());
        let Json(offer) =
            address_migration::address_migration_reissue(State(fx.state.clone()), Json(first))
                .await
                .unwrap();
        assert_eq!(
            offer["status"], "pending_new_host_acceptance",
            "unexpected migration offer: {offer}"
        );
        fx.source.set_person_control_state(
            fx.person.person_id.as_str(),
            person_control_state_for(
                fx.person.person_id.as_str(),
                new_host,
                &did_from_seed(new_authority_seed),
                &did_from_seed(&RECOVERY_SEED),
                &format!("0x{}", "99".repeat(32)),
            ),
        );
        let claims: HostBindingClaims =
            serde_json::from_value(offer["address_host_binding_claims"].clone()).unwrap();
        let acceptance = accept_principal_host_binding(new_host, &claims).unwrap();
        let second = migration_request(grant, old, Some(acceptance), credential);
        let Json(result) =
            address_migration::address_migration_reissue(State(fx.state.clone()), Json(second))
                .await
                .unwrap();
        assert_eq!(result["status"], "reissued");
        result
    }

    #[tokio::test]
    async fn unique_host_person_and_same_person_multiple_addresses() {
        let fx = fixture("unique").await;
        let bound = bind_external_full(
            &fx,
            "alice@external.example",
            "Alice",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        assert_eq!(bound["status"], "bound");

        // Same Person + same Host may add another Address.
        let second = bind_external_full(
            &fx,
            "alice-second@external.example",
            "Alice",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        assert_eq!(second["status"], "bound");
        assert_eq!(second["person_id"], fx.person.person_id.as_str());

        // A second Person cannot use the Host that already has an active Person.
        let second_person_seed = [0x88u8; 32];
        let second_person =
            did_sdk::Person::with_new_id(did_from_seed(&second_person_seed)).unwrap();
        let second_credential = issue_person_credential_for_host(
            &fx._issuer_sdk,
            &fx.source,
            fx.app_host.host_id(),
            &second_person,
            "anchor-person-host-conflict",
        )
        .await;
        let second_binding =
            make_person_host_binding(&fx.app_host, &second_person, &second_person_seed).await;
        let (conflict_app, conflict_challenge, _) =
            open_application(&fx, "bob@external.example", "Bob", "bind").await;
        let conflict_row = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(&conflict_app)
            .await
            .unwrap()
            .unwrap();
        let payload = application_confirmation_payload(
            &conflict_row,
            &conflict_challenge,
            fx.app_host.host_id(),
            &fx.app_host.current_host_key_binding().binding_hash(),
            second_binding.person_id(),
            second_binding.person_authority(),
        );
        let conflict_proof = fx
            .app_host
            .sign_execution(EXTERNAL_APPLICATION_CONFIRM_PURPOSE, payload.as_bytes())
            .unwrap();
        let host_conflict = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(conflict_app),
            Json(ConfirmExternalBindingApplicationRequest {
                challenge: conflict_challenge,
                host_execution_proof: conflict_proof,
                person_host_binding: second_binding,
                person_identity_credential: second_credential,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(host_conflict.1.error, "host_already_has_active_person");

        // The same Person cannot move to a second Host without releasing/expiring.
        let (other_host, _other_host_dir) = host_context().await;
        let other_credential = issue_person_credential_for_host(
            &fx._issuer_sdk,
            &fx.source,
            other_host.host_id(),
            &fx.person,
            "anchor-person-person-conflict",
        )
        .await;
        let other_binding = make_person_host_binding(&other_host, &fx.person, &PERSON_SEED).await;
        let (person_app, person_challenge, _) =
            open_application(&fx, "carol@external.example", "Carol", "bind").await;
        let person_row = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(&person_app)
            .await
            .unwrap()
            .unwrap();
        let payload = application_confirmation_payload(
            &person_row,
            &person_challenge,
            other_host.host_id(),
            &other_host.current_host_key_binding().binding_hash(),
            other_binding.person_id(),
            other_binding.person_authority(),
        );
        let proof = other_host
            .sign_execution(EXTERNAL_APPLICATION_CONFIRM_PURPOSE, payload.as_bytes())
            .unwrap();
        let person_conflict = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(person_app),
            Json(ConfirmExternalBindingApplicationRequest {
                challenge: person_challenge,
                host_execution_proof: proof,
                person_host_binding: other_binding,
                person_identity_credential: other_credential,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(person_conflict.1.error, "person_already_has_active_host");
    }

    #[tokio::test]
    async fn renewal_is_current_host_only_and_replaces_binding_validity() {
        let fx = fixture("renew").await;
        let email = "renew@external.example";
        let name = "Renew Person";
        let first = bind_external_full(
            &fx,
            email,
            name,
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let old_hash = first["address_host_binding_hash"]
            .as_str()
            .unwrap()
            .to_string();
        let old_anchor = first["email_binding"]["anchor_id"]
            .as_str()
            .unwrap()
            .to_string();
        let old_valid_until = first["valid_until"].as_i64().unwrap();
        // Ensure the renewal's valid_from/valid_until is strictly newer.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        let (app_id, challenge, created) = open_application(&fx, email, name, "renew").await;
        assert_eq!(created["operation"], "renew");
        let confirmed = confirm_application_for(
            &fx,
            &app_id,
            &challenge,
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let claims: HostBindingClaims =
            serde_json::from_value(confirmed["address_host_binding_claims"].clone()).unwrap();
        assert_ne!(claims.binding_hash().unwrap(), old_hash);
        let secret = mail_secret_for(&fx, email, &app_id);
        let request = final_request_for(
            &app_id,
            &secret,
            &fx.app_host,
            &fx.person_host_binding,
            &claims,
        );
        let Json(renewed) = confirm_external_binding(State(fx.state.clone()), Json(request))
            .await
            .unwrap();
        assert_eq!(renewed["status"], "renewed");
        assert_eq!(renewed["email"], email);
        assert_eq!(renewed["host_id"], first["host_id"]);
        assert_eq!(renewed["person_id"], first["person_id"]);
        assert_eq!(renewed["person_authority"], first["person_authority"]);
        assert_ne!(renewed["address_host_binding_hash"], old_hash.as_str());
        assert_ne!(renewed["email_binding"]["anchor_id"], old_anchor.as_str());
        assert!(renewed["valid_until"].as_i64().unwrap() > old_valid_until);
        assert_eq!(
            fx.state
                .factories
                .email
                .env_factory
                .db
                .get_address_host_binding(&old_hash)
                .await
                .unwrap()
                .unwrap()
                .state,
            "revoked"
        );
        assert!(
            fx.source.get_anchor(&old_anchor).await.unwrap().revoked,
            "renewal revokes the previous EmailBinding anchor"
        );
    }

    #[tokio::test]
    async fn external_binding_full_flow_issues_all_three_artifacts_once() {
        let fx = fixture("full").await;
        let email = "alice@external.example";
        let name = "Alice External";
        let ticket = email_verify::issue_ticket(email, name);

        let (status, Json(created)) = create_external_binding_application(
            State(fx.state.clone()),
            Json(CreateExternalBindingApplicationRequest {
                email: email.into(),
                name: name.into(),
                operation: "bind".into(),
                email_verify_ticket: ticket,
            }),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["state"], "pending_person_confirmation");
        let app_id = created["application_id"].as_str().unwrap().to_string();
        let challenge = created["challenge"].as_str().unwrap().to_string();
        assert_eq!(created["qr"]["scope"], "person");
        assert!(created["qr"].get("host_id").is_none());
        assert!(created["qr"].get("person_id").is_none());
        assert!(created["qr"].get("address").is_none());
        assert!(created["qr"].get("secret").is_none());
        assert_eq!(
            created["person_provider_policy"]["accepted_provider_ids"][0],
            PROVIDER_ID
        );

        let app_row = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(&app_id)
            .await
            .unwrap()
            .unwrap();
        let confirm_payload = application_confirmation_payload(
            &app_row,
            &challenge,
            fx.app_host.host_id(),
            &fx.app_host.current_host_key_binding().binding_hash(),
            fx.person.person_id.as_str(),
            &fx.person.person_authority,
        );
        let app_proof = fx
            .app_host
            .sign_execution(
                EXTERNAL_APPLICATION_CONFIRM_PURPOSE,
                confirm_payload.as_bytes(),
            )
            .unwrap();
        let Json(confirmed) = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(ConfirmExternalBindingApplicationRequest {
                challenge: challenge.clone(),
                host_execution_proof: app_proof.clone(),
                person_host_binding: fx.person_host_binding.clone(),
                person_identity_credential: fx.credential.clone(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(confirmed["state"], "mail_sent");
        assert!(confirmed.get("secret").is_none());
        let claims: HostBindingClaims =
            serde_json::from_value(confirmed["address_host_binding_claims"].clone()).unwrap();

        let mail = mail_for(&fx, email);
        let headers = mail.headers_parsed();
        let secret = headers
            .get(EXTERNAL_BINDING_SECRET_HEADER)
            .and_then(serde_json::Value::as_str)
            .expect("binding mail must carry the one-time secret in the header")
            .to_string();
        assert_eq!(secret.len(), 64);
        assert!(
            !mail.body.contains(&secret),
            "the body must not contain a secret fallback"
        );

        let host_ref = fx.app_host.host_ref();
        let host_key_binding = fx.app_host.current_host_key_binding();
        let host_acceptance = accept_principal_host_binding(&fx.app_host, &claims).unwrap();
        let mail_did_seed = [0x66u8; 32];
        let mail_signing_did = did_from_seed(&mail_did_seed);
        use base64::Engine as _;
        let key_agreement_public_key =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x77u8; 32]);
        let agreement = key_agreement_payload(
            &app_id,
            email,
            &host_ref.host_id,
            &host_ref.host_key_binding_hash,
            fx.person.person_id.as_str(),
            &fx.person.person_authority,
            &mail_signing_did,
            &key_agreement_public_key,
        );
        let agreement_signature = chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(
            &mail_did_seed,
            agreement.as_bytes(),
        );
        let key_agreement_proof =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(agreement_signature);
        let claims_hash = claims.binding_hash().unwrap();
        let finalize = finalize_payload(
            &app_id,
            &secret,
            email,
            &host_ref.host_id,
            &host_ref.host_key_binding_hash,
            fx.person.person_id.as_str(),
            &fx.person.person_authority,
            &mail_signing_did,
            &key_agreement_public_key,
            &claims_hash,
        );
        let finalize_proof = fx
            .app_host
            .sign_execution(EXTERNAL_FINALIZE_PURPOSE, finalize.as_bytes())
            .unwrap();
        let final_request = ConfirmExternalBindingRequest {
            application_id: app_id.clone(),
            secret: secret.clone(),
            host_ref: host_ref.clone(),
            host_key_binding,
            host_execution_proof: finalize_proof,
            host_acceptance,
            person_host_binding: fx.person_host_binding.clone(),
            mail_signing_did: mail_signing_did.clone(),
            key_agreement_public_key: key_agreement_public_key.clone(),
            key_agreement_proof,
        };
        // A missing/incorrect header secret never falls back to a body value.
        let mut wrong_secret = final_request.clone();
        wrong_secret.secret = "0".repeat(64);
        let wrong_secret = confirm_external_binding(State(fx.state.clone()), Json(wrong_secret))
            .await
            .unwrap_err();
        assert_eq!(wrong_secret.1.error, "external_binding_secret_invalid");
        let Json(bound) = confirm_external_binding(State(fx.state.clone()), Json(final_request))
            .await
            .unwrap();
        assert_eq!(bound["status"], "bound");
        assert_eq!(bound["binding_kind"], "external");
        assert_eq!(bound["email"], email);
        assert_eq!(bound["host_id"], host_ref.host_id);
        assert_eq!(bound["person_id"], fx.person.person_id.as_str());
        assert_eq!(
            bound["address_host_binding"]["claims"]["subject_kind"],
            "address"
        );
        assert_eq!(
            bound["address_host_binding"]["claims"]["initial_host_key_binding_hash"],
            host_ref.host_key_binding_hash
        );
        assert_eq!(bound["email_binding"]["anchor_type"], "EmailBinding");
        assert_eq!(
            bound["email_binding_vc"]["credentialStatus"]["anchorId"],
            bound["email_binding"]["anchor_id"]
        );
        let binding_hash = bound["address_host_binding_hash"]
            .as_str()
            .unwrap()
            .to_string();
        let stored = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_active_address_host_binding(email, Utc::now())
            .await
            .unwrap()
            .expect("active AddressHostBinding");
        assert_eq!(stored.binding_hash, binding_hash);
        assert_eq!(stored.claims_json, serde_json::to_string(&claims).unwrap());
        assert_eq!(
            fx.state
                .factories
                .email
                .env_factory
                .db
                .get_external_address_binding(email)
                .await
                .unwrap()
                .unwrap()
                .state,
            "active"
        );
        // One-time final confirmation: a replay is refused before any new artifact.
        let replay = confirm_external_binding(
            State(fx.state.clone()),
            Json(ConfirmExternalBindingRequest {
                application_id: app_id.clone(),
                secret,
                host_ref: host_ref.clone(),
                host_key_binding: fx.app_host.current_host_key_binding(),
                host_execution_proof: fx
                    .app_host
                    .sign_execution(EXTERNAL_FINALIZE_PURPOSE, finalize.as_bytes())
                    .unwrap(),
                host_acceptance: accept_principal_host_binding(&fx.app_host, &claims).unwrap(),
                person_host_binding: fx.person_host_binding.clone(),
                mail_signing_did,
                key_agreement_public_key,
                key_agreement_proof: String::new(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(replay.1.error, "external_binding_already_completed");

        // Application challenge replay is refused as well.
        let replay_application = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id),
            Json(ConfirmExternalBindingApplicationRequest {
                challenge,
                host_execution_proof: app_proof,
                person_host_binding: fx.person_host_binding.clone(),
                person_identity_credential: fx.credential.clone(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            replay_application.1.error,
            "external_binding_application_not_pending"
        );

        // User-initiated unbind requires confirmation, name and the current Host proof.
        let wrong_confirm = unbind_external_binding(
            State(fx.state.clone()),
            Json(UnbindExternalBindingRequest {
                email: email.into(),
                name: name.into(),
                binding_hash: binding_hash.clone(),
                host_ref: host_ref.clone(),
                host_key_binding: fx.app_host.current_host_key_binding(),
                host_execution_proof: fx
                    .app_host
                    .sign_execution(
                        EXTERNAL_UNBIND_PURPOSE,
                        unbind_payload(
                            email,
                            name,
                            &binding_hash,
                            &host_ref.host_id,
                            &host_ref.host_key_binding_hash,
                        )
                        .as_bytes(),
                    )
                    .unwrap(),
                confirmed: false,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(wrong_confirm.1.error, "unbind_confirmation_required");
        let unbind_proof = fx
            .app_host
            .sign_execution(
                EXTERNAL_UNBIND_PURPOSE,
                unbind_payload(
                    email,
                    name,
                    &binding_hash,
                    &host_ref.host_id,
                    &host_ref.host_key_binding_hash,
                )
                .as_bytes(),
            )
            .unwrap();
        let Json(unbound) = unbind_external_binding(
            State(fx.state.clone()),
            Json(UnbindExternalBindingRequest {
                email: email.into(),
                name: name.into(),
                binding_hash: binding_hash.clone(),
                host_ref,
                host_key_binding: fx.app_host.current_host_key_binding(),
                host_execution_proof: unbind_proof,
                confirmed: true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(unbound["status"], "unbound");
        assert!(fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_active_address_host_binding(email, Utc::now())
            .await
            .unwrap()
            .is_none());
        assert!(fx.source.get_anchor_attested("x", "n").await.is_err());
        let _ = fx.person_authority_seed;
        let _ = fx.dir;
    }

    #[tokio::test]
    async fn external_binding_application_confirm_requires_current_pcs_host() {
        let fx = fixture("pcs-app-confirm").await;
        let email = "pcs-app-confirm@external.example";
        let (app_id, challenge, _) = open_application(&fx, email, "PCS App Confirm", "bind").await;
        let app_row = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(&app_id)
            .await
            .unwrap()
            .unwrap();

        // The old Host still has a valid Person credential, PersonHostBinding
        // and active old anchor. PCS now names a different Host for this Person,
        // so the old Host cannot confirm the high-risk write.
        let (new_host, _new_host_dir) = host_context().await;
        fx.source.set_person_control_state(
            fx.person.person_id.as_str(),
            person_control_state_for(
                fx.person.person_id.as_str(),
                &new_host,
                &fx.person.person_authority,
                &did_from_seed(&RECOVERY_SEED),
                "hia-new-host",
            ),
        );
        let rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::FORBIDDEN);
        assert_eq!(rejected.1.error, "person_not_current");
        let after = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(&app_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after.state, "pending_person_confirmation",
            "a rejected currentness check must not consume the application"
        );
    }

    #[tokio::test]
    async fn external_binding_final_and_unbind_require_current_pcs_host() {
        let fx = fixture("pcs-final-unbind").await;
        let first_email = "pcs-final-first@external.example";
        let first_name = "PCS Final First";
        let first = bind_external_full(
            &fx,
            first_email,
            first_name,
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        assert_eq!(first["status"], "bound");
        let first_hash = first["address_host_binding_hash"]
            .as_str()
            .unwrap()
            .to_string();

        let second_email = "pcs-final-second@external.example";
        let (app_id, challenge, _) =
            open_application(&fx, second_email, "PCS Final Second", "bind").await;
        let confirmed = confirm_application_for(
            &fx,
            &app_id,
            &challenge,
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let claims: HostBindingClaims =
            serde_json::from_value(confirmed["address_host_binding_claims"].clone()).unwrap();
        let secret = mail_secret_for(&fx, second_email, &app_id);

        // The HostKey proofs, Person credential, addresses and secrets are all
        // still valid; PCS now says another Host is current for this Person.
        let (new_host, _new_host_dir) = host_context().await;
        fx.source.set_person_control_state(
            fx.person.person_id.as_str(),
            person_control_state_for(
                fx.person.person_id.as_str(),
                &new_host,
                &fx.person.person_authority,
                &did_from_seed(&RECOVERY_SEED),
                "hia-new-host",
            ),
        );
        let final_request = final_request_for(
            &app_id,
            &secret,
            &fx.app_host,
            &fx.person_host_binding,
            &claims,
        );
        let final_error = confirm_external_binding(State(fx.state.clone()), Json(final_request))
            .await
            .unwrap_err();
        assert_eq!(final_error.0, StatusCode::FORBIDDEN);
        assert_eq!(final_error.1.error, "person_not_current");
        let db = &fx.state.factories.email.env_factory.db;
        assert!(db
            .get_external_address_binding(second_email)
            .await
            .unwrap()
            .is_none());

        let unbind_error = unbind_external_binding(
            State(fx.state.clone()),
            Json(unbind_request_for(
                &fx,
                first_email,
                first_name,
                &first_hash,
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(unbind_error.0, StatusCode::FORBIDDEN);
        assert_eq!(unbind_error.1.error, "person_not_current");
        assert_eq!(
            db.get_external_address_binding(first_email)
                .await
                .unwrap()
                .unwrap()
                .state,
            "active"
        );

        // Restoring PCS to the current Host makes both operations succeed.
        fx.source.set_person_control_state(
            fx.person.person_id.as_str(),
            person_control_state_for(
                fx.person.person_id.as_str(),
                &fx.app_host,
                &fx.person.person_authority,
                &did_from_seed(&RECOVERY_SEED),
                "hia-app-host",
            ),
        );
        let final_request = final_request_for(
            &app_id,
            &secret,
            &fx.app_host,
            &fx.person_host_binding,
            &claims,
        );
        let Json(bound) = confirm_external_binding(State(fx.state.clone()), Json(final_request))
            .await
            .unwrap();
        assert_eq!(bound["status"], "bound");
        let Json(unbound) = unbind_external_binding(
            State(fx.state.clone()),
            Json(unbind_request_for(
                &fx,
                first_email,
                first_name,
                &first_hash,
            )),
        )
        .await
        .unwrap();
        assert_eq!(unbound["status"], "unbound");
    }

    #[tokio::test]
    async fn external_binding_reads_do_not_require_person_currentness() {
        let fx = fixture("pcs-read").await;
        let (app_id, challenge, _) =
            open_application(&fx, "pcs-read@external.example", "PCS Read", "bind").await;
        fx.source.clear_person_control_states();
        let Json(view) =
            get_external_binding_application(State(fx.state.clone()), Path(app_id.clone()))
                .await
                .unwrap();
        assert_eq!(view["application_id"], app_id);
        assert_eq!(view["challenge"], challenge);
        assert_eq!(view["state"], "pending_person_confirmation");
    }

    fn confirmation_request(
        fx: &Fixture,
        app_row: &ExternalBindingApplicationRecord,
        challenge: &str,
    ) -> ConfirmExternalBindingApplicationRequest {
        let payload = application_confirmation_payload(
            app_row,
            challenge,
            fx.app_host.host_id(),
            &fx.app_host.current_host_key_binding().binding_hash(),
            fx.person.person_id.as_str(),
            &fx.person.person_authority,
        );
        ConfirmExternalBindingApplicationRequest {
            challenge: challenge.to_string(),
            host_execution_proof: fx
                .app_host
                .sign_execution(EXTERNAL_APPLICATION_CONFIRM_PURPOSE, payload.as_bytes())
                .unwrap(),
            person_host_binding: fx.person_host_binding.clone(),
            person_identity_credential: fx.credential.clone(),
        }
    }

    #[test]
    fn frozen_ttls_and_deny_unknown_legacy_request_fields() {
        assert_eq!(EXTERNAL_BINDING_APPLICATION_TTL_SECS, 600);
        assert_eq!(EXTERNAL_BINDING_HEADER_SECRET_TTL_SECS, 1800);
        assert_eq!(EXTERNAL_BINDING_TTL_SECS, 365 * 24 * 60 * 60);
        assert_eq!(
            EXTERNAL_BINDING_SECRET_HEADER,
            "X-AIMail-External-Binding-Secret"
        );

        let mut create = serde_json::to_value(CreateExternalBindingApplicationRequest {
            email: "alice@external.example".into(),
            name: "Alice".into(),
            operation: "bind".into(),
            email_verify_ticket: "ticket".into(),
        })
        .unwrap();
        assert!(
            serde_json::from_value::<CreateExternalBindingApplicationRequest>(create.clone())
                .is_ok()
        );
        for legacy in ["host_did", "client_proof", "active_client_id"] {
            let mut value = create.clone();
            value[legacy] = serde_json::json!("legacy");
            assert!(
                serde_json::from_value::<CreateExternalBindingApplicationRequest>(value).is_err(),
                "{legacy} must be rejected by deny_unknown_fields"
            );
        }
        // No creation request may carry an internal activation code.
        create["activation_code"] = serde_json::json!("legacy");
        assert!(serde_json::from_value::<CreateExternalBindingApplicationRequest>(create).is_err());

        let filter = serde_json::json!({"email": "a@b.example", "name": "A", "operation": "bind"});
        assert!(filter.get("activation_code").is_none());
    }

    #[tokio::test]
    async fn external_binding_negative_paths_are_fail_closed() {
        let mut fx = fixture("negative").await;
        let email = "negative@external.example";
        let name = "Negative Case";

        // One-time public email verification ticket.
        let ticket = email_verify::issue_ticket(email, name);
        let (_, Json(first)) = create_external_binding_application(
            State(fx.state.clone()),
            Json(CreateExternalBindingApplicationRequest {
                email: email.into(),
                name: name.into(),
                operation: "bind".into(),
                email_verify_ticket: ticket.clone(),
            }),
        )
        .await
        .unwrap();
        let replay = create_external_binding_application(
            State(fx.state.clone()),
            Json(CreateExternalBindingApplicationRequest {
                email: email.into(),
                name: name.into(),
                operation: "bind".into(),
                email_verify_ticket: ticket,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(replay.1.error, "email_verification_ticket_invalid");

        // Wrong QR challenge, wrong Host proof purpose, and wrong operation are closed.
        let app_id = first["application_id"].as_str().unwrap().to_string();
        let challenge = first["challenge"].as_str().unwrap().to_string();
        let app_row = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(&app_id)
            .await
            .unwrap()
            .unwrap();
        let mut wrong_challenge = confirmation_request(&fx, &app_row, &challenge);
        wrong_challenge.challenge = "not-the-challenge".into();
        let wrong_challenge = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(wrong_challenge),
        )
        .await
        .unwrap_err();
        assert_eq!(
            wrong_challenge.1.error,
            "external_binding_challenge_invalid"
        );
        let mut wrong_purpose = confirmation_request(&fx, &app_row, &challenge);
        wrong_purpose.host_execution_proof = fx
            .app_host
            .sign_execution("wrong.purpose", b"whatever")
            .unwrap();
        let wrong_purpose = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(wrong_purpose),
        )
        .await
        .unwrap_err();
        assert_eq!(
            wrong_purpose.1.error,
            "host_execution_proof_purpose_invalid"
        );

        let invalid_operation = create_external_binding_application(
            State(fx.state.clone()),
            Json(CreateExternalBindingApplicationRequest {
                email: "other@external.example".into(),
                name: "Other".into(),
                operation: "rebind".into(),
                email_verify_ticket: email_verify::issue_ticket("other@external.example", "Other"),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(invalid_operation.1.error, "invalid_operation");

        // Provider policy is a Service policy, not Registry availability.
        let ticket = email_verify::issue_ticket("policy@external.example", "Policy");
        let (_, Json(policy_app)) = create_external_binding_application(
            State(fx.state.clone()),
            Json(CreateExternalBindingApplicationRequest {
                email: "policy@external.example".into(),
                name: "Policy".into(),
                operation: "bind".into(),
                email_verify_ticket: ticket,
            }),
        )
        .await
        .unwrap();
        let policy_app_id = policy_app["application_id"].as_str().unwrap().to_string();
        let policy_row = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(&policy_app_id)
            .await
            .unwrap()
            .unwrap();
        fx.state.config.external_bindings.accepted_provider_ids =
            vec!["some-other-provider".into()];
        let policy_rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(policy_app_id),
            Json(confirmation_request(
                &fx,
                &policy_row,
                policy_app["challenge"].as_str().unwrap(),
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(policy_rejected.1.error, "person_identity_rejected");

        // Expired application rows are not usable even with an otherwise valid proof.
        fx.state.config.external_bindings.accepted_provider_ids = vec![PROVIDER_ID.into()];
        let expired_id = "extapp_expired_negative";
        let expired_challenge = "expired-challenge";
        let now = now();
        fx.state
            .factories
            .email
            .env_factory
            .db
            .insert_external_binding_application(ExternalBindingApplicationRecord {
                application_id: expired_id.into(),
                email_address: "expired@external.example".into(),
                name: "Expired".into(),
                operation: "bind".into(),
                state: "pending_person_confirmation".into(),
                challenge: Some(expired_challenge.into()),
                created_at: now as i64 - 601,
                expires_at: now as i64 - 1,
                person_confirmed_at: None,
                host_id: None,
                host_key_binding_hash: None,
                person_id: None,
                person_authority: None,
                person_host_binding_json: None,
                person_identity_credential_json: None,
                provider_id: None,
                header_secret_hash: None,
                header_secret_expires_at: None,
                address_host_binding_claims_json: None,
                mail_sent_at: None,
                completed_at: None,
                updated_at: now as i64 - 601,
            })
            .await
            .unwrap();
        let expired_row = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_binding_application(expired_id)
            .await
            .unwrap()
            .unwrap();
        let expired = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(expired_id.into()),
            Json(confirmation_request(&fx, &expired_row, expired_challenge)),
        )
        .await
        .unwrap_err();
        assert_eq!(expired.0, StatusCode::GONE);
        assert_eq!(expired.1.error, "external_binding_application_expired");

        // Unknown application ids remain 404 and never create state.
        let missing = get_external_binding_application(
            State(fx.state.clone()),
            Path("extapp_missing".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(missing.0, StatusCode::NOT_FOUND);
        let _ = fx.dir;
    }
    #[tokio::test]
    async fn address_migration_auto_reissue_revokes_old_and_preserves_anchor() {
        let fx = fixture("address-migration-auto").await;
        let email = "migrate@external.example";
        let initial = bind_external_full(
            &fx,
            email,
            "Migration User",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        assert_eq!(initial["status"], "bound");
        let db = &fx.state.factories.email.env_factory.db;
        let old = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        let (new_host, _new_host_dir) = host_context().await;
        let new_authority_seed = [0x9a; 32];
        let result = perform_auto_migration(
            &fx,
            &old,
            &new_host,
            &new_authority_seed,
            "address-migration-auto-1",
            false,
        )
        .await;
        assert_eq!(result["status"], "reissued");
        assert_eq!(
            result["policy_id"],
            address_migration::ADDRESS_MIGRATION_POLICY_ID
        );
        assert_eq!(
            result["policy_version"],
            address_migration::ADDRESS_MIGRATION_POLICY_VERSION
        );
        assert_eq!(result["email_binding_anchor_preserved"], true);
        assert_eq!(
            result["email_binding_anchor_id"],
            old.email_binding_anchor_id
        );
        assert_ne!(
            result["address_host_binding_hash"],
            old.address_host_binding_hash.as_str()
        );
        let new_hash = result["address_host_binding_hash"].as_str().unwrap();

        let row = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.host_id, new_host.host_id());
        assert_eq!(
            row.host_key_binding_hash,
            new_host.current_host_key_binding().binding_hash()
        );
        assert_eq!(row.person_id, old.person_id);
        assert_eq!(row.person_authority, did_from_seed(&new_authority_seed));
        assert_eq!(row.mail_signing_did, old.mail_signing_did);
        assert_eq!(row.key_agreement_public_key, old.key_agreement_public_key);
        assert_eq!(row.email_binding_anchor_id, old.email_binding_anchor_id);
        assert!(
            row.valid_until <= old.valid_until,
            "migration must never extend the old validity"
        );
        assert!(row.valid_until > now_secs() as i64);
        assert_eq!(row.address_host_binding_hash, new_hash);

        let old_binding = db
            .get_address_host_binding(&old.address_host_binding_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(old_binding.state, "revoked");
        let new_binding = db
            .get_address_host_binding(new_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(new_binding.state, "active");
        assert_eq!(new_binding.host_id, new_host.host_id());
        let active = db
            .get_active_address_host_binding(email, Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.binding_hash, new_hash);
        let anchor = fx
            .source
            .get_anchor(&old.email_binding_anchor_id)
            .await
            .unwrap();
        assert!(!anchor.revoked);
        assert_eq!(
            result["email_binding_vc"]["credentialSubject"]["subject_host"],
            new_host.host_id()
        );
        assert_eq!(
            result["email_binding_vc"]["credentialStatus"]["anchorId"],
            old.email_binding_anchor_id
        );

        // Idempotent retry: a fresh grant for the same migration/new Host returns
        // the stored result and does not create a second active binding.
        let issued_at = now_secs();
        let mut again = migration_grant_for(
            &fx,
            &new_host,
            &new_authority_seed,
            "address-migration-auto-1",
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(&mut again, &fx, &new_host, None);
        let retry = migration_request(again, &old, None, None);
        let Json(replayed) =
            address_migration::address_migration_reissue(State(fx.state.clone()), Json(retry))
                .await
                .unwrap();
        assert_eq!(replayed["status"], "reissued");
        assert_eq!(replayed["address_host_binding_hash"], new_hash);
        let active_again = db
            .get_active_address_host_binding(email, Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active_again.binding_hash, new_hash);
    }

    #[tokio::test]
    async fn address_migration_reissue_requires_current_pcs_for_new_host() {
        let fx = fixture("address-migration-pcs").await;
        let email = "migration-pcs@external.example";
        let _ = bind_external_full(
            &fx,
            email,
            "Migration PCS",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let db = &fx.state.factories.email.env_factory.db;
        let old = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        let (new_host, _new_host_dir) = host_context().await;
        let new_authority_seed = [0x9f; 32];
        let issued_at = now_secs();
        let mut grant = migration_grant_for(
            &fx,
            &new_host,
            &new_authority_seed,
            "address-migration-pcs-1",
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(&mut grant, &fx, &new_host, None);
        let Json(offer) = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(grant.clone(), &old, None, None)),
        )
        .await
        .unwrap();
        assert_eq!(offer["status"], "pending_new_host_acceptance");
        let claims: HostBindingClaims =
            serde_json::from_value(offer["address_host_binding_claims"].clone()).unwrap();
        let acceptance = accept_principal_host_binding(&new_host, &claims).unwrap();
        let expected_hia = format!("0x{}", "99".repeat(32));

        // PCS still names the old Host for this Person. The new Host's own
        // acceptance proof and the old Person credential are not currentness.
        let old_current = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(
                grant.clone(),
                &old,
                Some(acceptance.clone()),
                None,
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(old_current.0, StatusCode::FORBIDDEN);
        assert_eq!(old_current.1.error, "person_not_current");

        // PCS names the new Host but with a different HIA than the signed grant.
        fx.source.set_person_control_state(
            fx.person.person_id.as_str(),
            person_control_state_for(
                fx.person.person_id.as_str(),
                &new_host,
                &did_from_seed(&new_authority_seed),
                &did_from_seed(&RECOVERY_SEED),
                "hia-wrong",
            ),
        );
        let wrong_hia = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(
                grant.clone(),
                &old,
                Some(acceptance.clone()),
                None,
            )),
        )
        .await
        .unwrap_err();
        assert_eq!(wrong_hia.0, StatusCode::FORBIDDEN);
        assert_eq!(wrong_hia.1.error, "person_not_current");
        assert_eq!(
            db.get_external_address_binding(email)
                .await
                .unwrap()
                .unwrap()
                .host_id,
            old.host_id,
            "rejected reissues must not move the binding"
        );

        // The exact new Host/HIA/A1 then authorizes the reissue.
        fx.source.set_person_control_state(
            fx.person.person_id.as_str(),
            person_control_state_for(
                fx.person.person_id.as_str(),
                &new_host,
                &did_from_seed(&new_authority_seed),
                &did_from_seed(&RECOVERY_SEED),
                &expected_hia,
            ),
        );
        let Json(reissued) = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(grant, &old, Some(acceptance), None)),
        )
        .await
        .unwrap();
        assert_eq!(reissued["status"], "reissued");
        assert_eq!(reissued["new_host_id"], new_host.host_id());
    }

    #[tokio::test]
    async fn address_migration_recovery_authority_path_works_and_requires_credential() {
        let fx = fixture("address-migration-recovery").await;
        let email = "recover@external.example";
        let _ = bind_external_full(
            &fx,
            email,
            "Recovery User",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let db = &fx.state.factories.email.env_factory.db;
        let old = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        let (new_host, _new_host_dir) = host_context().await;
        let issued_at = now_secs();
        let mut missing_credential = migration_grant_for(
            &fx,
            &new_host,
            &[0x9b; 32],
            "address-migration-recovery-required",
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(
            &mut missing_credential,
            &fx,
            &new_host,
            Some(&RECOVERY_SEED),
        );
        let error = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(missing_credential, &old, None, None)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert_eq!(error.1.error, "migration_recovery_credential_required");

        let result = perform_auto_migration(
            &fx,
            &old,
            &new_host,
            &[0x9b; 32],
            "address-migration-recovery-1",
            true,
        )
        .await;
        assert_eq!(result["status"], "reissued");
        assert_eq!(result["new_host_id"], new_host.host_id());
    }

    #[tokio::test]
    async fn address_migration_invalid_old_binding_falls_back_to_needs_user() {
        let fx = fixture("address-migration-fallback").await;
        let email = "fallback@external.example";
        let _ = bind_external_full(
            &fx,
            email,
            "Fallback User",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let db = &fx.state.factories.email.env_factory.db;
        let old = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        db.revoke_address_host_binding(&old.address_host_binding_hash)
            .await
            .unwrap();
        let (new_host, _new_host_dir) = host_context().await;
        let issued_at = now_secs();
        let mut grant = migration_grant_for(
            &fx,
            &new_host,
            &[0x9c; 32],
            "address-migration-fallback-1",
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(&mut grant, &fx, &new_host, None);
        let Json(needs_user) = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(grant, &old, None, None)),
        )
        .await
        .unwrap();
        assert_eq!(needs_user["status"], "needs_user");
        assert_eq!(needs_user["fallback"], "external_binding");
        assert_eq!(
            needs_user["policy_id"],
            address_migration::ADDRESS_MIGRATION_POLICY_ID
        );
        assert_eq!(
            needs_user["policy_version"],
            address_migration::ADDRESS_MIGRATION_POLICY_VERSION
        );
        assert_eq!(needs_user["reason"], "old_address_host_binding_not_active");
        assert_eq!(
            db.get_external_address_binding(email)
                .await
                .unwrap()
                .unwrap()
                .host_id,
            old.host_id
        );
        assert_eq!(
            db.get_address_host_binding(&old.address_host_binding_hash)
                .await
                .unwrap()
                .unwrap()
                .state,
            "revoked"
        );
    }

    #[tokio::test]
    async fn address_migration_revoked_old_email_anchor_falls_back_to_needs_user() {
        let fx = fixture("address-migration-anchor-fallback").await;
        let email = "anchor-fallback@external.example";
        let _ = bind_external_full(
            &fx,
            email,
            "Anchor Fallback",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let db = &fx.state.factories.email.env_factory.db;
        let old = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        fx.source
            .revoke_anchor(&old.email_binding_anchor_id)
            .await
            .unwrap();
        let (new_host, _new_host_dir) = host_context().await;
        let issued_at = now_secs();
        let mut grant = migration_grant_for(
            &fx,
            &new_host,
            &[0x9c; 32],
            "address-migration-anchor-fallback-1",
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(&mut grant, &fx, &new_host, None);
        let Json(needs_user) = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(grant, &old, None, None)),
        )
        .await
        .unwrap();
        assert_eq!(needs_user["status"], "needs_user");
        assert_eq!(needs_user["reason"], "old_email_binding_anchor_not_active");
        assert_eq!(needs_user["fallback"], "external_binding");
        assert_eq!(
            db.get_external_address_binding(email)
                .await
                .unwrap()
                .unwrap()
                .host_id,
            old.host_id
        );
    }

    #[tokio::test]
    async fn address_migration_owner_collision_is_an_atomic_conflict() {
        let fx = fixture("address-migration-collision").await;
        let email = "collision-one@external.example";
        let _ = bind_external_full(
            &fx,
            email,
            "Collision One",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let _ = bind_external_full(
            &fx,
            "collision-two@external.example",
            "Collision Two",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let db = &fx.state.factories.email.env_factory.db;
        let old = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        let (new_host, _new_host_dir) = host_context().await;
        let issued_at = now_secs();
        let mut grant = migration_grant_for(
            &fx,
            &new_host,
            &[0x9d; 32],
            "address-migration-collision-1",
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(&mut grant, &fx, &new_host, None);
        let offer = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(grant.clone(), &old, None, None)),
        )
        .await
        .unwrap()
        .0;
        let claims: HostBindingClaims =
            serde_json::from_value(offer["address_host_binding_claims"].clone()).unwrap();
        let acceptance = accept_principal_host_binding(&new_host, &claims).unwrap();
        fx.source.set_person_control_state(
            fx.person.person_id.as_str(),
            person_control_state_for(
                fx.person.person_id.as_str(),
                &new_host,
                &did_from_seed(&[0x9d; 32]),
                &did_from_seed(&RECOVERY_SEED),
                &format!("0x{}", "99".repeat(32)),
            ),
        );
        let error = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(grant, &old, Some(acceptance), None)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, StatusCode::CONFLICT);
        assert_eq!(error.1.error, "person_already_has_active_address");
        let row = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.host_id, old.host_id);
        assert_eq!(row.address_host_binding_hash, old.address_host_binding_hash);
        assert_eq!(
            db.get_address_host_binding(&old.address_host_binding_hash)
                .await
                .unwrap()
                .unwrap()
                .state,
            "active"
        );
        assert!(db
            .get_address_migration_record("address-migration-collision-1", email)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn address_migration_rejects_invalid_expired_and_replayed_grants() {
        let fx = fixture("address-migration-grant-errors").await;
        let email = "grant-errors@external.example";
        let _ = bind_external_full(
            &fx,
            email,
            "Grant Errors",
            &fx.app_host,
            &fx.person_host_binding,
            &fx.credential,
        )
        .await;
        let db = &fx.state.factories.email.env_factory.db;
        let old = db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        let (new_host, _new_host_dir) = host_context().await;

        let issued_at = now_secs();
        let mut tampered = migration_grant_for(
            &fx,
            &new_host,
            &[0x9e; 32],
            "address-migration-tampered",
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(&mut tampered, &fx, &new_host, None);
        tampered.challenge = "tampered-after-signature".into();
        let invalid = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(tampered, &old, None, None)),
        )
        .await
        .unwrap_err();
        assert_eq!(invalid.0, StatusCode::FORBIDDEN);
        assert_eq!(invalid.1.error, "migration_grant_invalid");

        let expired_at = now_secs().saturating_sub(1);
        let mut expired = migration_grant_for(
            &fx,
            &new_host,
            &[0x9e; 32],
            "address-migration-expired",
            expired_at.saturating_sub(120),
            expired_at,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(&mut expired, &fx, &new_host, None);
        let gone = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(expired, &old, None, None)),
        )
        .await
        .unwrap_err();
        assert_eq!(gone.0, StatusCode::GONE);
        assert_eq!(gone.1.error, "migration_grant_expired");

        let mut wrong_scope = migration_grant_for(
            &fx,
            &new_host,
            &[0x9e; 32],
            "address-migration-scope",
            issued_at,
            issued_at + 600,
            [MigrationGrantAction::ProviderIdentityReissue]
                .into_iter()
                .collect(),
        );
        sign_migration_grant(&mut wrong_scope, &fx, &new_host, None);
        let scope = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(wrong_scope, &old, None, None)),
        )
        .await
        .unwrap_err();
        assert_eq!(scope.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(scope.1.error, "migration_scope_missing_address_reissue");

        let result = perform_auto_migration(
            &fx,
            &old,
            &new_host,
            &[0x9e; 32],
            "address-migration-replay",
            false,
        )
        .await;
        assert_eq!(result["status"], "reissued");
        let (other_host, _other_host_dir) = host_context().await;
        let mut replay = migration_grant_for(
            &fx,
            &other_host,
            &[0x9f; 32],
            "address-migration-replay",
            issued_at,
            issued_at + 600,
            MigrationGrantAction::all(),
        );
        sign_migration_grant(&mut replay, &fx, &other_host, None);
        let replayed = address_migration::address_migration_reissue(
            State(fx.state.clone()),
            Json(migration_request(replay, &old, None, None)),
        )
        .await
        .unwrap_err();
        assert_eq!(replayed.0, StatusCode::CONFLICT);
        assert_eq!(replayed.1.error, "address_migration_replay_conflict");
    }
}
