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
//! 3. The App confirms the Host scope with a HostExecutionProof and the
//!    self-signed HostKeyBinding. Only after this succeeds does the Gateway
//!    queue the binding mail with its one-time header secret.
//! 4. The App final-confirms with the header secret, HostRef/HostKeyBinding and
//!    HostExecutionProof, an AddressHostBinding host-acceptance proof, the
//!    mail-signing DID and an X25519 key-agreement public key plus the DID's
//!    possession proof. The Gateway issues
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
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::core::api::email_verify;
use crate::core::api::types::{ErrorResponse, HttpState};
use crate::core::errors::AppError;
use crate::core::host_authority::HostAuthority;
use crate::core::storage::{
    ExternalAddressBindingCommit, ExternalBindingApplicationConfirm,
    ExternalBindingApplicationRecord,
};

type ApiError = (StatusCode, Json<ErrorResponse>);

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
/// QR profile for the App scanner (no HostID/Address in the QR).
pub const EXTERNAL_BINDING_QR_PROFILE: &str = "aimail.external-binding-qr/v1";

/// HostExecutionProof purpose for the App Host-scope confirmation.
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
    /// Full current HostKeyBinding (self-signed by the HostID key).
    pub host_key_binding: HostKeyBinding,
    /// Host-scope confirmation proof over the canonical application payload.
    pub host_execution_proof: HostExecutionProof,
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

/// Validate the self-signed HostKeyBinding and the HostExecutionProof bound to it.
///
/// The proof must target the supplied HostRef, carry the operation purpose, be
/// fresh, and sign the exact canonical payload with the HostKeyBinding key.
fn validate_host_proof(
    host_ref: &HostRef,
    host_key_binding: &HostKeyBinding,
    host_execution_proof: &HostExecutionProof,
    purpose: &str,
    payload: &[u8],
    now: u64,
) -> Result<(), ApiError> {
    validate_host_key_binding(host_ref, host_key_binding, now)?;
    if host_execution_proof.purpose != purpose {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_execution_proof_purpose_invalid",
            "HostExecutionProof purpose does not match the external binding operation",
        ));
    }
    host_proof_fresh(host_execution_proof, now)?;
    if host_execution_proof.host_ref() != *host_ref {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_ref_mismatch",
            "HostExecutionProof does not match HostRef",
        ));
    }
    host_execution_proof
        .verify(payload, host_key_binding)
        .map_err(|error| {
            api_error(
                StatusCode::FORBIDDEN,
                "host_execution_proof_invalid",
                error.to_string(),
            )
        })?;
    Ok(())
}

/// Require the external Host's chain-owner HostIdentityStatus to be Active and
/// to name the exact request HostID/HostKeyBinding.
///
/// The read uses a fresh nonce and verifies the chain-owner attestation against
/// the Gateway's pinned AnchorProof trust roots. Missing trust roots, an
/// unavailable chain-owner or an unverifiable/mismatched status fails closed.
pub(crate) fn profile_api_error(error: crate::core::profile::types::ProfileError) -> ApiError {
    (
        error.status,
        Json(ErrorResponse {
            error: error.code,
            detail: error.detail,
        }),
    )
}

pub(crate) async fn ensure_external_authority_current(
    state: &HttpState,
    authority: &Arc<HostAuthority>,
) -> Result<Option<crate::core::profile::issuer::CurrentIssuer>, ApiError> {
    let Some(profile) = state.factories.email.env_factory.profile_runtime() else {
        if cfg!(test) {
            return Ok(None);
        }
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway_authority_registry_unavailable",
            "Profile runtime/pinned trust roots are not configured",
        ));
    };
    let current = profile
        .reconcile_gateway_issuer_rotation()
        .await
        .map_err(profile_api_error)?;
    if authority.address_issuer_did() != Some(current.key_did.as_str()) {
        return Err(api_error(
            StatusCode::CONFLICT,
            "authority_key_retired",
            "Address authority issuer is not the current registered Gateway service_issuer",
        ));
    }
    Ok(Some(current))
}

pub(crate) async fn consume_external_host_proof(
    state: &HttpState,
    host_id: &str,
    proof: &HostExecutionProof,
    purpose: &str,
) -> Result<(), ApiError> {
    let Some(profile) = state.factories.email.env_factory.profile_runtime() else {
        if cfg!(test) {
            return Ok(());
        }
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway_authority_registry_unavailable",
            "Profile runtime is not configured",
        ));
    };
    profile
        .consume_host_proof_nonce(host_id, &proof.nonce, purpose)
        .await
        .map_err(profile_api_error)
}

pub(crate) fn anchor_read_api_error(
    error: crate::core::profile::chain::ChainReadError,
) -> ApiError {
    match error {
        crate::core::profile::chain::ChainReadError::Invalid(message) => api_error(
            StatusCode::BAD_GATEWAY,
            "anchor_attestation_invalid",
            message,
        ),
        crate::core::profile::chain::ChainReadError::RootsUnavailable(message) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "chain_owner_anchor_proof_roots_unavailable",
            message,
        ),
        other => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_attestation_unavailable",
            other.to_string(),
        ),
    }
}

pub(crate) fn verify_issued_email_binding_vc(
    vc: &chain_sdk::did_sdk::VerifiableCredential,
    anchor_id: &str,
    email: &str,
    subject_host: &str,
    current: &crate::core::profile::issuer::CurrentIssuer,
) -> Result<(), ApiError> {
    let proof = vc.proof.as_ref().ok_or_else(|| {
        api_error(
            StatusCode::BAD_GATEWAY,
            "email_binding_vc_unavailable",
            "VC has no proof",
        )
    })?;
    let issuer_ok = vc.issuer == current.key_did
        || (vc.issuer == current.gateway_service_id
            && proof.verification_method == current.verification_method
            && vc.issuer.starts_with("did:web:"));
    if !issuer_ok {
        return Err(api_error(
            StatusCode::CONFLICT,
            "authority_key_retired",
            "EmailBindingVC issuer is not the current Gateway service_issuer",
        ));
    }
    let public = did_sdk::keyvault_core::crypto::decode_did_key_pubkey(&current.key_did).map_err(
        |error| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "gateway_issuer_unavailable",
                error.to_string(),
            )
        },
    )?;
    did_sdk::service_v2::verify_vc_issuer_signature(vc, &public).map_err(|error| {
        api_error(
            StatusCode::BAD_GATEWAY,
            "email_binding_vc_failed",
            error.to_string(),
        )
    })?;
    let subject = vc.credential_subject.as_object().ok_or_else(|| {
        api_error(
            StatusCode::BAD_GATEWAY,
            "email_binding_vc_unavailable",
            "VC credentialSubject is not an object",
        )
    })?;
    let anchor = vc
        .credential_status
        .as_ref()
        .and_then(|status| status.get("anchorId"))
        .and_then(serde_json::Value::as_str);
    if anchor != Some(anchor_id)
        || subject.get("email").and_then(serde_json::Value::as_str) != Some(email)
        || subject
            .get("subject_host")
            .and_then(serde_json::Value::as_str)
            != Some(subject_host)
        || subject.get("profile").and_then(serde_json::Value::as_str)
            != Some(chain_sdk::did_sdk::EMAIL_BINDING_VC_PROFILE)
    {
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "email_binding_vc_unavailable",
            "EmailBindingVC fields do not match the external binding",
        ));
    }
    Ok(())
}

async fn require_current_external_host_identity(
    state: &HttpState,
    host_ref: &HostRef,
    host_key_binding: &HostKeyBinding,
    now: u64,
) -> Result<(), ApiError> {
    if let Some(profile) = state.factories.email.env_factory.profile_runtime() {
        crate::core::profile::client_authority::ensure_host_current_for_hkb(
            &profile,
            &host_ref.host_id,
            &host_ref.host_key_binding_hash,
        )
        .await
        .map_err(profile_api_error)?;
        return Ok(());
    }
    if !cfg!(test) {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "host_lifecycle_unavailable",
            "Host lifecycle runtime/pinned trust roots are not configured",
        ));
    }
    // cfg(test)-only legacy fixture path. Production Profile hosts always use the runtime above.
    let client = anchor_source(state)?;
    let trust_roots = client.anchor_proof_roots();
    if trust_roots.is_empty() {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "chain_owner_trust_roots_unavailable",
            "the Gateway has no pinned chain-owner trust roots for Host currentness",
        ));
    }
    let nonce = crate::core::profile::fresh_nonce64();
    let attested = client
        .get_host_identity_status(&host_ref.host_id, &nonce)
        .await
        .map_err(|error| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "host_identity_currentness_unavailable",
                format!("chain-owner HostIdentityStatus read failed: {error}"),
            )
        })?;
    let status = chain_sdk::did_sdk::host::verify_current_active_host_identity(
        &attested,
        &nonce,
        &host_ref.host_id,
        &trust_roots,
        now,
    )
    .map_err(|error| {
        api_error(
            StatusCode::FORBIDDEN,
            "host_identity_not_current",
            error.to_string(),
        )
    })?;
    if status.host_id != host_ref.host_id
        || status.host_key_binding_hash != host_ref.host_key_binding_hash
        || !status.matches_binding(host_key_binding)
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_identity_not_current",
            "chain-owner Host identity current status does not match the request Host key",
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
) -> String {
    format!(
        "AimailExternalBindingApplication-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        application.application_id,
        challenge,
        application.email_address,
        application.name,
        application.operation,
        host_id,
        host_key_binding_hash
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_payload(
    application_id: &str,
    secret: &str,
    email: &str,
    host_id: &str,
    host_key_binding_hash: &str,
    mail_signing_did: &str,
    key_agreement_public_key: &str,
    address_host_binding_hash: &str,
) -> String {
    format!(
        "AimailExternalBindingFinalize-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        application_id,
        secret,
        email,
        host_id,
        host_key_binding_hash,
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
    mail_signing_did: &str,
    key_agreement_public_key: &str,
) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        EXTERNAL_KEY_AGREEMENT_PROOF_FIRST_LINE,
        application_id,
        email,
        host_id,
        host_key_binding_hash,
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
        "scope": "host",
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
        "pending_host_confirmation" if application.expires_at <= now => "expired",
        "awaiting_mail" | "mail_sent"
            if application
                .header_secret_expires_at
                .is_none_or(|until| until <= now) =>
        {
            "expired"
        }
        "pending_host_confirmation" => "pending_host_confirmation",
        "awaiting_mail" => "awaiting_mail",
        "mail_sent" => "mail_sent",
        "completed" => "completed",
        "failed" => "failed",
        _ => "failed",
    }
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
                    "this external address already has an active external Host binding",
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
                let old_binding = db
                    .get_address_host_binding(&bound.address_host_binding_hash)
                    .await
                    .map_err(db_error)?;
                let rotation_rebind = old_binding.as_ref().is_some_and(|record| {
                    record.host_id == bound.host_id
                        && record
                            .email_address
                            .eq_ignore_ascii_case(&bound.email_address)
                        && record.state == "revoked"
                });
                if !rotation_rebind {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "renew_binding_stale",
                        "the active AddressHostBinding no longer matches the stored external binding",
                    ));
                }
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
        state: "pending_host_confirmation".into(),
        challenge: Some(challenge.clone()),
        created_at: now as i64,
        expires_at: now.saturating_add(EXTERNAL_BINDING_APPLICATION_TTL_SECS) as i64,
        host_confirmed_at: None,
        host_id: None,
        host_key_binding_hash: None,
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
            "state": "pending_host_confirmation",
            "expires_at": application.expires_at,
            "challenge": challenge,
            "qr": qr,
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
    if let Some(until) = application.header_secret_expires_at {
        response.insert("header_secret_expires_at".into(), serde_json::json!(until));
    }
    if effective_state == "pending_host_confirmation" {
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
    owner_host_id: &str,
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
    let db = &state.factories.email.env_factory.db;
    db.set_email_owner_host(&id, owner_host_id, 1)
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

// ── Public endpoint: App Host-scope confirmation ─────────────────────────

/// `POST /api/v1/public/external-bindings/applications/{application_id}/confirm`
pub async fn confirm_external_binding_application(
    State(state): State<HttpState>,
    Path(application_id): Path<String>,
    Json(request): Json<ConfirmExternalBindingApplicationRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_enabled(&state)?;
    let authority = address_authority(&state)?;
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
    if application.state != "pending_host_confirmation" {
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
    let proof_host = request.host_execution_proof.host_ref();
    let payload = application_confirmation_payload(
        &application,
        &request.challenge,
        &proof_host.host_id,
        &proof_host.host_key_binding_hash,
    );
    validate_host_proof(
        &proof_host,
        &request.host_key_binding,
        &request.host_execution_proof,
        EXTERNAL_APPLICATION_CONFIRM_PURPOSE,
        payload.as_bytes(),
        now,
    )?;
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
                    "this external address already has an active external Host binding",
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
            if bound.host_id != proof_host.host_id || bound.name != application.name {
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "renew_binding_mismatch",
                    "renew must be confirmed by the binding's current Host",
                ));
            }
            if active_host_binding
                .as_ref()
                .map(|record| record.binding_hash.as_str())
                != Some(bound.address_host_binding_hash.as_str())
            {
                // Rotation-aware same-Host reissue: the old AddressHostBinding is retained as
                // historical/revoked, while the external address binding stays active.
                let old_binding = db
                    .get_address_host_binding(&bound.address_host_binding_hash)
                    .await
                    .map_err(db_error)?;
                let rotation_rebind = old_binding.as_ref().is_some_and(|record| {
                    record.host_id == proof_host.host_id
                        && record
                            .email_address
                            .eq_ignore_ascii_case(&application.email_address)
                        && record.state == "revoked"
                });
                if !rotation_rebind {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "renew_binding_stale",
                        "the active AddressHostBinding no longer matches the stored external binding",
                    ));
                }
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
    require_current_external_host_identity(&state, &proof_host, &request.host_key_binding, now)
        .await?;
    let _current_issuer = ensure_external_authority_current(&state, &authority).await?;
    consume_external_host_proof(
        &state,
        &proof_host.host_id,
        &request.host_execution_proof,
        EXTERNAL_APPLICATION_CONFIRM_PURPOSE,
    )
    .await?;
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
        &proof_host.host_id,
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
        "host_id": proof_host.host_id,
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
        &request.mail_signing_did,
        &key_agreement_public_key,
        &claims_binding_hash,
    );
    validate_host_proof(
        &request.host_ref,
        &request.host_key_binding,
        &request.host_execution_proof,
        EXTERNAL_FINALIZE_PURPOSE,
        finalize.as_bytes(),
        now,
    )?;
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
        &request.mail_signing_did,
        &key_agreement_public_key,
    );
    verify_key_agreement_proof(
        &request.mail_signing_did,
        &request.key_agreement_proof,
        &agreement_payload,
    )?;

    require_current_external_host_identity(
        &state,
        &request.host_ref,
        &request.host_key_binding,
        now,
    )
    .await?;
    let profile_runtime = state.factories.email.env_factory.profile_runtime();
    let current_issuer = ensure_external_authority_current(&state, &authority).await?;
    consume_external_host_proof(
        &state,
        &request.host_ref.host_id,
        &request.host_execution_proof,
        EXTERNAL_FINALIZE_PURPOSE,
    )
    .await?;
    consume_external_host_proof(
        &state,
        &request.host_ref.host_id,
        &request.host_acceptance,
        HOST_BINDING_ACCEPT_PURPOSE,
    )
    .await?;
    let runtime_signer = match (&profile_runtime, &current_issuer) {
        (Some(profile), Some(current)) => {
            Some(crate::core::profile::RuntimeHostBindingSigner::new(
                profile.clone(),
                current.key_did.clone(),
            ))
        }
        _ => None,
    };
    let legacy_signer = authority.address_issuer();
    let signer: &dyn HostBindingAuthoritySigner = if let Some(signer) = runtime_signer.as_ref() {
        signer
    } else {
        legacy_signer.ok_or_else(|| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "address_authority_unavailable",
                "Gateway Service issuer is unavailable",
            )
        })?
    };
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
    if let Some(current) = current_issuer.as_ref() {
        if email_binding_issuer != current.key_did
            && email_binding_issuer != current.gateway_service_id
        {
            return Err(api_error(
                StatusCode::CONFLICT,
                "authority_key_retired",
                "EmailBinding anchor/VC issuer is not the current Gateway service_issuer",
            ));
        }
    }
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
    if let (Some(profile), Some(current)) = (profile_runtime.as_ref(), current_issuer.as_ref()) {
        let anchor_nonce = crate::core::profile::fresh_nonce64();
        let record = profile
            .reader
            .anchor_attestation(&anchor_id, &anchor_nonce)
            .await
            .map_err(anchor_read_api_error)?;
        let now_anchor = chain_sdk::did_sdk::anchor::verify_anchor_active(&record, now);
        if record.anchor_id != anchor_id
            || record.anchor_type != AnchorType::EmailBinding
            || record.payload_hash != payload_hash
            || record.issuer_did != email_binding_issuer
            || record.subject_host.as_deref() != Some(request.host_ref.host_id.as_str())
            || record.service_id.as_deref() != Some(current.gateway_service_id.as_str())
            || now_anchor.is_err()
        {
            let _ = revoke_email_binding_anchor(client.as_ref(), &anchor_id).await;
            return Err(api_error(
                StatusCode::BAD_GATEWAY,
                "email_binding_anchor_invalid",
                "chain-owner signed EmailBinding anchor does not match the issued binding",
            ));
        }
    }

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
    if let Some(current) = current_issuer.as_ref() {
        if let Err(error) = verify_issued_email_binding_vc(
            &email_binding_vc,
            &anchor_id,
            &email,
            &request.host_ref.host_id,
            current,
        ) {
            let _ = revoke_email_binding_anchor(client.as_ref(), &anchor_id).await;
            return Err(error);
        }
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
    let payload = unbind_payload(
        &email,
        &name,
        &request.binding_hash,
        &request.host_ref.host_id,
        &request.host_ref.host_key_binding_hash,
    );
    validate_host_proof(
        &request.host_ref,
        &request.host_key_binding,
        &request.host_execution_proof,
        EXTERNAL_UNBIND_PURPOSE,
        payload.as_bytes(),
        now,
    )?;
    require_current_external_host_identity(
        &state,
        &request.host_ref,
        &request.host_key_binding,
        now,
    )
    .await?;
    consume_external_host_proof(
        &state,
        &request.host_ref.host_id,
        &request.host_execution_proof,
        EXTERNAL_UNBIND_PURPOSE,
    )
    .await?;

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
        accept_principal_host_binding, AttestedHostIdentityStatus, HostContext, HostIdentityStatus,
        HostIdentityStatusKind, HostIdentityStatusProof, HOST_IDENTITY_STATUS_PROFILE,
    };
    use chain_sdk::did_sdk::{AnchorProofRoots, AttestedAnchor, VerifiableCredential};
    use chain_sdk::{
        AnchorCreateOptions, AnchorRecord as ChainAnchorRecord, AnchorType, ChainSdkError,
    };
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

    const ROOT_SEED: [u8; 32] = [0x62; 32];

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
        chain_sdk::did_sdk::crypto::encode_did_key(
            &chain_sdk::did_sdk::crypto::ed25519::public_key_from_seed(seed),
        )
    }

    fn test_roots() -> AnchorProofRoots {
        AnchorProofRoots::from_dids([did_from_seed(&ROOT_SEED)]).unwrap()
    }

    fn host_identity_status(host: &HostContext) -> HostIdentityStatus {
        let hkb = host.current_host_key_binding();
        HostIdentityStatus {
            profile: HOST_IDENTITY_STATUS_PROFILE.into(),
            host_id: host.host_id().to_string(),
            host_key_binding_hash: hkb.binding_hash(),
            current_anchor_id: "anchor-external-host-current".into(),
            status: HostIdentityStatusKind::Active,
            issued_at: now().max(1),
            valid_until: None,
        }
    }

    fn assert_no_identity_scope_keys(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    let lower = key.to_ascii_lowercase();
                    assert!(
                        !lower.contains("person"),
                        "external-binding JSON must not expose a Person field: {key}"
                    );
                    assert!(
                        !lower.contains("provider"),
                        "external-binding JSON must not expose a provider field: {key}"
                    );
                    assert_no_identity_scope_keys(child);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    assert_no_identity_scope_keys(item);
                }
            }
            _ => {}
        }
    }

    struct FakeAnchorSource {
        participant: String,
        service_id: String,
        roots: Mutex<AnchorProofRoots>,
        anchors: Mutex<HashMap<String, ChainAnchorRecord>>,
        gateway_host: Mutex<Option<HostContext>>,
        host_identity_statuses: Mutex<HashMap<String, HostIdentityStatus>>,
        host_identity_unavailable: Mutex<bool>,
        host_identity_nonces: Mutex<Vec<String>>,
    }

    impl FakeAnchorSource {
        fn new() -> Self {
            Self {
                participant: did_from_seed(&[0x71; 32]),
                service_id: "did:web:gateway.test".into(),
                roots: Mutex::new(test_roots()),
                anchors: Mutex::new(HashMap::new()),
                gateway_host: Mutex::new(None),
                host_identity_statuses: Mutex::new(HashMap::new()),
                host_identity_unavailable: Mutex::new(false),
                host_identity_nonces: Mutex::new(Vec::new()),
            }
        }

        fn set_gateway_host(&self, host: HostContext) {
            *self.gateway_host.lock().unwrap() = Some(host);
        }

        fn set_host_identity_status(&self, host: &HostContext) {
            self.set_host_identity_status_value(host.host_id(), host_identity_status(host));
        }

        fn set_host_identity_status_value(&self, host_id: &str, status: HostIdentityStatus) {
            self.host_identity_statuses
                .lock()
                .unwrap()
                .insert(host_id.to_string(), status);
        }

        fn clear_host_identity_statuses(&self) {
            self.host_identity_statuses.lock().unwrap().clear();
        }

        fn set_host_identity_unavailable(&self, unavailable: bool) {
            *self.host_identity_unavailable.lock().unwrap() = unavailable;
        }

        fn set_trust_roots_empty(&self) {
            *self.roots.lock().unwrap() = AnchorProofRoots::new();
        }

        fn reset_trust_roots(&self) {
            *self.roots.lock().unwrap() = test_roots();
        }

        fn host_identity_nonces(&self) -> Vec<String> {
            self.host_identity_nonces.lock().unwrap().clone()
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
            self.roots.lock().unwrap().clone()
        }

        async fn get_host_identity_status(
            &self,
            host_id: &str,
            nonce: &str,
        ) -> Result<AttestedHostIdentityStatus, ChainSdkError> {
            if *self.host_identity_unavailable.lock().unwrap() {
                return Err(ChainSdkError::ChainUnavailable(
                    "test chain-owner HostIdentityStatus unavailable".into(),
                ));
            }
            let status = self
                .host_identity_statuses
                .lock()
                .unwrap()
                .get(host_id)
                .cloned()
                .ok_or_else(|| ChainSdkError::HostIdentityNotFound(host_id.to_string()))?;
            self.host_identity_nonces
                .lock()
                .unwrap()
                .push(nonce.to_string());
            let status_json = serde_json::to_string(&status).unwrap();
            let attested_at = now().max(1);
            let input = chain_sdk::did_sdk::keyvault_core::signing_input::host_identity_status_v1(
                nonce,
                attested_at,
                &status_json,
            );
            let signature = hex::encode(chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(
                &ROOT_SEED, &input,
            ));
            Ok(AttestedHostIdentityStatus {
                status_json,
                proof: HostIdentityStatusProof {
                    version: 1,
                    nonce: nonce.to_string(),
                    attested_at,
                    signer: did_from_seed(&ROOT_SEED),
                    signature,
                },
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

    struct Fixture {
        state: HttpState,
        _dir: std::path::PathBuf,
        _gateway_host_dir: TempDir,
        _app_host_dir: TempDir,
        source: Arc<FakeAnchorSource>,
        app_host: HostContext,
    }

    async fn fixture(tag: &str) -> Fixture {
        let dir = dir_fixture(tag);
        let source = Arc::new(FakeAnchorSource::new());
        let (authority, gateway_host_dir) = host_authority().await;
        source.set_gateway_host(authority.host_context().clone());
        let (app_host, app_host_dir) = host_context().await;
        source.set_host_identity_status(&app_host);

        let mut config = Config::default();
        config.storage.path = dir.clone();
        config.external_bindings.enabled = true;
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
            _dir: dir,
            _gateway_host_dir: gateway_host_dir,
            _app_host_dir: app_host_dir,
            source,
            app_host,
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
        );
        ConfirmExternalBindingApplicationRequest {
            challenge: challenge.to_string(),
            host_key_binding: fx.app_host.current_host_key_binding(),
            host_execution_proof: fx
                .app_host
                .sign_execution(EXTERNAL_APPLICATION_CONFIRM_PURPOSE, payload.as_bytes())
                .unwrap(),
        }
    }

    async fn confirm_application_for(
        fx: &Fixture,
        app_id: &str,
        challenge: &str,
        host: &HostContext,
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
        );
        let proof = host
            .sign_execution(EXTERNAL_APPLICATION_CONFIRM_PURPOSE, payload.as_bytes())
            .unwrap();
        let Json(confirmed) = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.to_string()),
            Json(ConfirmExternalBindingApplicationRequest {
                challenge: challenge.to_string(),
                host_key_binding: host.current_host_key_binding(),
                host_execution_proof: proof,
            }),
        )
        .await
        .unwrap();
        confirmed
    }

    fn final_request_for(
        app_id: &str,
        secret: &str,
        host: &HostContext,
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
        host: &HostContext,
    ) -> serde_json::Value {
        let (app_id, challenge, _created) = open_application(fx, email, name, "bind").await;
        let confirmed = confirm_application_for(fx, &app_id, &challenge, host).await;
        let claims: HostBindingClaims =
            serde_json::from_value(confirmed["address_host_binding_claims"].clone()).unwrap();
        let secret = mail_secret_for(fx, email, &app_id);
        let request = final_request_for(&app_id, &secret, host, &claims);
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

    #[test]
    fn frozen_ttls_and_host_only_payload_contract() {
        assert_eq!(EXTERNAL_BINDING_APPLICATION_TTL_SECS, 600);
        assert_eq!(EXTERNAL_BINDING_HEADER_SECRET_TTL_SECS, 1800);
        assert_eq!(EXTERNAL_BINDING_TTL_SECS, 365 * 24 * 60 * 60);
        assert_eq!(
            EXTERNAL_BINDING_SECRET_HEADER,
            "X-AIMail-External-Binding-Secret"
        );
        assert_eq!(
            EXTERNAL_APPLICATION_CONFIRM_PURPOSE,
            "aimail.external-binding.application-confirm/v1"
        );
        assert_eq!(
            EXTERNAL_FINALIZE_PURPOSE,
            "aimail.external-binding.finalize/v1"
        );
        assert_eq!(EXTERNAL_UNBIND_PURPOSE, "aimail.external-binding.unbind/v1");
        assert_eq!(
            EXTERNAL_KEY_AGREEMENT_PROOF_FIRST_LINE,
            "AimailExternalBindingKeyAgreement-v1"
        );

        let application = ExternalBindingApplicationRecord {
            application_id: "extapp_contract".into(),
            email_address: "alice@external.example".into(),
            name: "Alice".into(),
            operation: "bind".into(),
            state: "pending_host_confirmation".into(),
            challenge: Some("challenge".into()),
            created_at: 1,
            expires_at: 601,
            host_confirmed_at: None,
            host_id: None,
            host_key_binding_hash: None,
            header_secret_hash: None,
            header_secret_expires_at: None,
            address_host_binding_claims_json: None,
            mail_sent_at: None,
            completed_at: None,
            updated_at: 1,
        };
        assert_eq!(
            application_confirmation_payload(
                &application,
                "challenge",
                "did:key:host",
                "blake2b:hostkey"
            ),
            "AimailExternalBindingApplication-v1\nextapp_contract\nchallenge\nalice@external.example\nAlice\nbind\ndid:key:host\nblake2b:hostkey"
        );
        assert_eq!(
            finalize_payload(
                "extapp_contract",
                "secret",
                "alice@external.example",
                "did:key:host",
                "blake2b:hostkey",
                "did:key:mail",
                "keyagreement",
                "blake2b:claims"
            ),
            "AimailExternalBindingFinalize-v1\nextapp_contract\nsecret\nalice@external.example\ndid:key:host\nblake2b:hostkey\ndid:key:mail\nkeyagreement\nblake2b:claims"
        );
        assert_eq!(
            key_agreement_payload(
                "extapp_contract",
                "alice@external.example",
                "did:key:host",
                "blake2b:hostkey",
                "did:key:mail",
                "keyagreement"
            ),
            "AimailExternalBindingKeyAgreement-v1\nextapp_contract\nalice@external.example\ndid:key:host\nblake2b:hostkey\ndid:key:mail\nkeyagreement"
        );
    }

    #[test]
    fn frozen_ttls_and_deny_unknown_legacy_request_fields() {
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
    }

    #[tokio::test]
    async fn external_binding_request_contract_is_host_only_and_requires_proofs() {
        let fx = fixture("request-contract").await;
        let host_ref = serde_json::to_value(fx.app_host.host_ref()).unwrap();
        let hkb = serde_json::to_value(fx.app_host.current_host_key_binding()).unwrap();
        let app_proof = serde_json::to_value(
            fx.app_host
                .sign_execution(EXTERNAL_APPLICATION_CONFIRM_PURPOSE, b"request")
                .unwrap(),
        )
        .unwrap();
        let acceptance = serde_json::to_value(
            fx.app_host
                .sign_execution(HOST_BINDING_ACCEPT_PURPOSE, b"request")
                .unwrap(),
        )
        .unwrap();

        let application = serde_json::json!({
            "challenge": "challenge",
            "host_key_binding": hkb.clone(),
            "host_execution_proof": app_proof.clone(),
        });
        assert!(
            serde_json::from_value::<ConfirmExternalBindingApplicationRequest>(application.clone())
                .is_ok()
        );
        for missing in ["host_key_binding", "host_execution_proof"] {
            let mut value = application.clone();
            value.as_object_mut().unwrap().remove(missing);
            assert!(
                serde_json::from_value::<ConfirmExternalBindingApplicationRequest>(value).is_err(),
                "{missing} must be required for Host confirmation"
            );
        }
        for legacy in ["person_host_binding", "person_identity_credential"] {
            let mut value = application.clone();
            value[legacy] = serde_json::json!({});
            assert!(
                serde_json::from_value::<ConfirmExternalBindingApplicationRequest>(value).is_err(),
                "{legacy} must be rejected by deny_unknown_fields"
            );
        }

        let finalize = serde_json::json!({
            "application_id": "extapp_contract",
            "secret": "secret",
            "host_ref": host_ref.clone(),
            "host_key_binding": hkb.clone(),
            "host_execution_proof": app_proof.clone(),
            "host_acceptance": acceptance,
            "mail_signing_did": "did:key:mail",
            "key_agreement_public_key": "keyagreement",
            "key_agreement_proof": "proof",
        });
        assert!(serde_json::from_value::<ConfirmExternalBindingRequest>(finalize.clone()).is_ok());
        for missing in [
            "host_ref",
            "host_key_binding",
            "host_execution_proof",
            "host_acceptance",
        ] {
            let mut value = finalize.clone();
            value.as_object_mut().unwrap().remove(missing);
            assert!(
                serde_json::from_value::<ConfirmExternalBindingRequest>(value).is_err(),
                "{missing} must be required for final confirmation"
            );
        }
        let mut with_person = finalize.clone();
        with_person["person_host_binding"] = serde_json::json!({});
        assert!(serde_json::from_value::<ConfirmExternalBindingRequest>(with_person).is_err());

        let unbind = serde_json::json!({
            "email": "alice@external.example",
            "name": "Alice",
            "binding_hash": format!("blake2b:{}", "00".repeat(32)),
            "host_ref": host_ref,
            "host_key_binding": hkb,
            "host_execution_proof": app_proof,
            "confirmed": true,
        });
        assert!(serde_json::from_value::<UnbindExternalBindingRequest>(unbind.clone()).is_ok());
        let mut with_person = unbind;
        with_person["person_host_binding"] = serde_json::json!({});
        assert!(serde_json::from_value::<UnbindExternalBindingRequest>(with_person).is_err());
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
        assert_eq!(created["state"], "pending_host_confirmation");
        let app_id = created["application_id"].as_str().unwrap().to_string();
        let challenge = created["challenge"].as_str().unwrap().to_string();
        assert_eq!(created["qr"]["scope"], "host");
        assert!(created["qr"].get("host_id").is_none());
        assert!(created["qr"].get("person_id").is_none());
        assert!(created["qr"].get("address").is_none());
        assert!(created["qr"].get("secret").is_none());
        assert!(created.get("person_provider_policy").is_none());
        assert_no_identity_scope_keys(&created);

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
                host_key_binding: fx.app_host.current_host_key_binding(),
                host_execution_proof: app_proof,
            }),
        )
        .await
        .unwrap();
        assert_eq!(confirmed["state"], "mail_sent");
        assert_eq!(confirmed["host_id"], fx.app_host.host_id());
        assert!(confirmed.get("secret").is_none());
        assert_no_identity_scope_keys(&confirmed);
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
        let final_request = final_request_for(&app_id, &secret, &fx.app_host, &claims);
        // A missing/incorrect header secret never falls back to a body value.
        let mut wrong_secret = final_request_for(&app_id, &secret, &fx.app_host, &claims);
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
        assert!(bound.get("person_id").is_none());
        assert!(bound.get("person_authority").is_none());
        assert!(bound.get("provider_id").is_none());
        assert_no_identity_scope_keys(&bound);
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

        let Json(completed) =
            get_external_binding_application(State(fx.state.clone()), Path(app_id.clone()))
                .await
                .unwrap();
        assert_eq!(completed["state"], "completed");
        assert_eq!(completed["host_id"], host_ref.host_id);
        assert!(completed.get("person_id").is_none());
        assert_no_identity_scope_keys(&completed);

        // One-time final confirmation: a replay is refused before any new artifact.
        let replay_request = final_request_for(&app_id, &secret, &fx.app_host, &claims);
        let replay = confirm_external_binding(State(fx.state.clone()), Json(replay_request))
            .await
            .unwrap_err();
        assert_eq!(replay.1.error, "external_binding_already_completed");

        // Application challenge replay is refused as well.
        let replay_application = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap_err();
        assert_eq!(
            replay_application.1.error,
            "external_binding_application_not_pending"
        );

        // User-initiated unbind requires confirmation, name and the current Host proof.
        let mut wrong_confirm = unbind_request_for(&fx, email, name, &binding_hash);
        wrong_confirm.confirmed = false;
        let wrong_confirm = unbind_external_binding(State(fx.state.clone()), Json(wrong_confirm))
            .await
            .unwrap_err();
        assert_eq!(wrong_confirm.1.error, "unbind_confirmation_required");
        let Json(unbound) = unbind_external_binding(
            State(fx.state.clone()),
            Json(unbind_request_for(&fx, email, name, &binding_hash)),
        )
        .await
        .unwrap();
        assert_eq!(unbound["status"], "unbound");
        assert_no_identity_scope_keys(&unbound);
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
        let nonces = fx.source.host_identity_nonces();
        assert_eq!(nonces.len(), 3);
        assert!(nonces.iter().all(|nonce| {
            nonce.len() == 64
                && nonce
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }));
        assert_ne!(nonces[0], nonces[1]);
        assert_ne!(nonces[1], nonces[2]);
    }

    #[tokio::test]
    async fn same_host_can_bind_multiple_external_addresses() {
        let fx = fixture("multi-address").await;
        let first = bind_external_full(&fx, "alice@external.example", "Alice", &fx.app_host).await;
        let second =
            bind_external_full(&fx, "alice-second@external.example", "Alice", &fx.app_host).await;
        assert_eq!(first["status"], "bound");
        assert_eq!(second["status"], "bound");
        assert_eq!(first["host_id"], second["host_id"]);
        assert_no_identity_scope_keys(&first);
        assert_no_identity_scope_keys(&second);
    }

    #[tokio::test]
    async fn renewal_is_current_host_only_and_replaces_binding_validity() {
        let fx = fixture("renew").await;
        let email = "renew@external.example";
        let name = "Renew Host";
        let first = bind_external_full(&fx, email, name, &fx.app_host).await;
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
        let first_record = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .get_external_address_binding(email)
            .await
            .unwrap()
            .unwrap();
        let old_vc = first_record.email_binding_vc_json.clone();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        let (app_id, challenge, created) = open_application(&fx, email, name, "renew").await;
        assert_eq!(created["operation"], "renew");
        let confirmed = confirm_application_for(&fx, &app_id, &challenge, &fx.app_host).await;
        let claims: HostBindingClaims =
            serde_json::from_value(confirmed["address_host_binding_claims"].clone()).unwrap();
        assert_ne!(claims.binding_hash().unwrap(), old_hash);
        let secret = mail_secret_for(&fx, email, &app_id);
        let request = final_request_for(&app_id, &secret, &fx.app_host, &claims);
        let Json(renewed) = confirm_external_binding(State(fx.state.clone()), Json(request))
            .await
            .unwrap();
        assert_eq!(renewed["status"], "renewed");
        assert_eq!(renewed["email"], email);
        assert_eq!(renewed["host_id"], first["host_id"]);
        assert!(renewed.get("person_id").is_none());
        assert!(renewed.get("person_authority").is_none());
        assert!(renewed.get("provider_id").is_none());
        assert_no_identity_scope_keys(&renewed);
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
        // P2-7: renewal appends a new generation; it never overwrites the historical claim,
        // anchor id or VC bytes.
        let history: Vec<(i64, String, String, Option<String>)> = fx
            .state
            .factories
            .email
            .env_factory
            .db
            .call({
                let email = email.to_string();
                move |conn| {
                    let mut stmt = conn.prepare(
                        "SELECT version, state, email_binding_anchor_id, email_binding_vc_json
                         FROM external_address_bindings WHERE email_address=?1 ORDER BY version ASC",
                    )?;
                    let rows = stmt
                        .query_map(rusqlite::params![email], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(rows)
                }
            })
            .await
            .unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!((history[0].0, history[0].1.as_str()), (1, "revoked"));
        assert_eq!((history[1].0, history[1].1.as_str()), (2, "active"));
        assert_eq!(history[0].2, old_anchor);
        assert_eq!(history[0].3, old_vc);
        assert_ne!(history[1].2, old_anchor);
    }

    #[tokio::test]
    async fn external_binding_application_confirm_requires_current_host_hia() {
        let fx = fixture("hia-app").await;
        let email = "hia-app@external.example";
        let (app_id, challenge, _) = open_application(&fx, email, "HIA App Confirm", "bind").await;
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

        let mut mismatched = host_identity_status(&fx.app_host);
        mismatched.host_key_binding_hash = format!("blake2b:{}", "11".repeat(32));
        fx.source
            .set_host_identity_status_value(fx.app_host.host_id(), mismatched);
        let rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::FORBIDDEN);
        assert_eq!(rejected.1.error, "host_identity_not_current");

        let mut retired = host_identity_status(&fx.app_host);
        retired.status = HostIdentityStatusKind::Retired;
        fx.source
            .set_host_identity_status_value(fx.app_host.host_id(), retired);
        let rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::FORBIDDEN);
        assert_eq!(rejected.1.error, "host_identity_not_current");

        fx.source.set_host_identity_status(&fx.app_host);
        fx.source.set_host_identity_unavailable(true);
        let rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(rejected.1.error, "host_identity_currentness_unavailable");

        fx.source.set_host_identity_unavailable(false);
        fx.source.set_trust_roots_empty();
        let rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(rejected.1.error, "chain_owner_trust_roots_unavailable");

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
            after.state, "pending_host_confirmation",
            "a rejected Host currentness check must not consume the application"
        );

        fx.source.reset_trust_roots();
        let Json(confirmed) = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap();
        assert_eq!(confirmed["state"], "mail_sent");
    }

    #[tokio::test]
    async fn external_binding_final_and_unbind_require_current_host_hia() {
        let fx = fixture("hia-final-unbind").await;
        let first_email = "hia-final-first@external.example";
        let first_name = "HIA Final First";
        let first = bind_external_full(&fx, first_email, first_name, &fx.app_host).await;
        assert_eq!(first["status"], "bound");
        let first_hash = first["address_host_binding_hash"]
            .as_str()
            .unwrap()
            .to_string();

        let second_email = "hia-final-second@external.example";
        let (app_id, challenge, _) =
            open_application(&fx, second_email, "HIA Final Second", "bind").await;
        let confirmed = confirm_application_for(&fx, &app_id, &challenge, &fx.app_host).await;
        let claims: HostBindingClaims =
            serde_json::from_value(confirmed["address_host_binding_claims"].clone()).unwrap();
        let secret = mail_secret_for(&fx, second_email, &app_id);

        let mut mismatched = host_identity_status(&fx.app_host);
        mismatched.host_key_binding_hash = format!("blake2b:{}", "22".repeat(32));
        fx.source
            .set_host_identity_status_value(fx.app_host.host_id(), mismatched);
        let final_request = final_request_for(&app_id, &secret, &fx.app_host, &claims);
        let final_error = confirm_external_binding(State(fx.state.clone()), Json(final_request))
            .await
            .unwrap_err();
        assert_eq!(final_error.0, StatusCode::FORBIDDEN);
        assert_eq!(final_error.1.error, "host_identity_not_current");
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
        assert_eq!(unbind_error.1.error, "host_identity_not_current");

        let db = &fx.state.factories.email.env_factory.db;
        assert!(db
            .get_external_address_binding(second_email)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            db.get_external_address_binding(first_email)
                .await
                .unwrap()
                .unwrap()
                .state,
            "active"
        );

        fx.source.set_host_identity_status(&fx.app_host);
        fx.source.set_host_identity_unavailable(true);
        let final_request = final_request_for(&app_id, &secret, &fx.app_host, &claims);
        let final_error = confirm_external_binding(State(fx.state.clone()), Json(final_request))
            .await
            .unwrap_err();
        assert_eq!(final_error.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(final_error.1.error, "host_identity_currentness_unavailable");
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
        assert_eq!(unbind_error.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            unbind_error.1.error,
            "host_identity_currentness_unavailable"
        );
        assert!(db
            .get_external_address_binding(second_email)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            db.get_external_address_binding(first_email)
                .await
                .unwrap()
                .unwrap()
                .state,
            "active"
        );

        fx.source.set_host_identity_unavailable(false);
        let final_request = final_request_for(&app_id, &secret, &fx.app_host, &claims);
        let Json(bound) = confirm_external_binding(State(fx.state.clone()), Json(final_request))
            .await
            .unwrap();
        assert_eq!(bound["status"], "bound");
        assert_no_identity_scope_keys(&bound);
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
        assert_no_identity_scope_keys(&unbound);
    }

    #[tokio::test]
    async fn external_binding_confirm_application_rejects_invalid_or_mismatched_host_key_binding() {
        let fx = fixture("hkb-invalid").await;
        let email = "hkb-invalid@external.example";
        let (app_id, challenge, _) = open_application(&fx, email, "Invalid HKB", "bind").await;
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

        let mut invalid = confirmation_request(&fx, &app_row, &challenge);
        invalid.host_key_binding.signature = vec![0u8; 64];
        let rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(invalid),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::FORBIDDEN);
        assert_eq!(rejected.1.error, "host_key_binding_invalid");

        let (other_host, _other_host_dir) = host_context().await;
        fx.source.set_host_identity_status(&other_host);
        let mut mismatched = confirmation_request(&fx, &app_row, &challenge);
        mismatched.host_key_binding = other_host.current_host_key_binding();
        let rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(mismatched),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::FORBIDDEN);
        assert_eq!(rejected.1.error, "host_ref_mismatch");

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
        assert_eq!(after.state, "pending_host_confirmation");
        let Json(confirmed) = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap();
        assert_eq!(confirmed["state"], "mail_sent");
    }

    #[tokio::test]
    async fn external_binding_renew_requires_the_binding_host() {
        let fx = fixture("renew-host").await;
        let email = "renew-host@external.example";
        let name = "Renew Host";
        let bound = bind_external_full(&fx, email, name, &fx.app_host).await;
        assert_eq!(bound["status"], "bound");
        let (app_id, challenge, _) = open_application(&fx, email, name, "renew").await;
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
        let (other_host, _other_host_dir) = host_context().await;
        fx.source.set_host_identity_status(&other_host);
        let payload = application_confirmation_payload(
            &app_row,
            &challenge,
            other_host.host_id(),
            &other_host.current_host_key_binding().binding_hash(),
        );
        let proof = other_host
            .sign_execution(EXTERNAL_APPLICATION_CONFIRM_PURPOSE, payload.as_bytes())
            .unwrap();
        let rejected = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id.clone()),
            Json(ConfirmExternalBindingApplicationRequest {
                challenge: challenge.clone(),
                host_key_binding: other_host.current_host_key_binding(),
                host_execution_proof: proof,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.0, StatusCode::FORBIDDEN);
        assert_eq!(rejected.1.error, "renew_binding_mismatch");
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
        assert_eq!(after.state, "pending_host_confirmation");
        let Json(confirmed) = confirm_external_binding_application(
            State(fx.state.clone()),
            Path(app_id),
            Json(confirmation_request(&fx, &app_row, &challenge)),
        )
        .await
        .unwrap();
        assert_eq!(confirmed["state"], "mail_sent");
    }

    #[tokio::test]
    async fn external_binding_reads_do_not_require_host_currentness() {
        let fx = fixture("read-host").await;
        let (app_id, challenge, _) =
            open_application(&fx, "read@external.example", "Read", "bind").await;
        fx.source.clear_host_identity_statuses();
        fx.source.set_host_identity_unavailable(true);
        let Json(view) =
            get_external_binding_application(State(fx.state.clone()), Path(app_id.clone()))
                .await
                .unwrap();
        assert_eq!(view["application_id"], app_id);
        assert_eq!(view["challenge"], challenge);
        assert_eq!(view["state"], "pending_host_confirmation");
        assert_eq!(view["qr"]["scope"], "host");
        assert!(view.get("person_provider_policy").is_none());
        assert_no_identity_scope_keys(&view);
    }

    #[tokio::test]
    async fn external_binding_negative_paths_are_fail_closed() {
        let fx = fixture("negative").await;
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

        // Wrong QR challenge and wrong Host proof purpose are closed.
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

        // Expired application rows are not usable even with an otherwise valid proof.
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
                state: "pending_host_confirmation".into(),
                challenge: Some(expired_challenge.into()),
                created_at: now as i64 - 601,
                expires_at: now as i64 - 1,
                host_confirmed_at: None,
                host_id: None,
                host_key_binding_hash: None,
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
    }
}
