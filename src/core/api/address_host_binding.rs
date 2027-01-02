//! Address PrincipalHostBinding issuance from the Gateway Address authority.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chain_sdk::did_sdk::host::{
    issue_principal_host_binding, HostBindingAuthoritySigner, HostBindingClaims, HostBindingError,
    HostBindingState, HostExecutionProof, PrincipalHostBinding, HOST_BINDING_ACCEPT_PURPOSE,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::core::api::auth::require_scope_any;
use crate::core::api::types::{ErrorResponse, HttpState};
use crate::core::authz::Principal;
use crate::core::errors::AppError;
use crate::core::host_authority::HostAuthority;
use crate::core::storage::{
    workspace_binding_valid_until_epoch, AddressHostBindingRecord, AddressWorkspaceBindingRecord,
};

type ApiError = (StatusCode, Json<ErrorResponse>);

/// Verify that an active Address HostBinding is current for this Gateway Host:
/// its initial HKB hash/generation must match the local HostKeyBinding, and when a
/// chain anchor is configured its chain-owner HostIdentityStatus must be Active/current.
pub(crate) async fn verify_address_host_binding_current(
    state: &HttpState,
    record: &AddressHostBindingRecord,
) -> Result<(), ApiError> {
    let claims: HostBindingClaims = serde_json::from_str(&record.claims_json).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "address_host_binding_invalid".to_string(),
                detail: Some(error.to_string()),
            }),
        )
    })?;
    let Some(authority) = state.factories.email.env_factory.host_authority() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "host_authority_unavailable".to_string(),
                detail: Some("Gateway Host identity is not configured".to_string()),
            }),
        ));
    };
    let host = authority.host_context();
    let hkb = host.current_host_key_binding();
    if claims.host_id != hkb.host_id || claims.initial_host_key_binding_hash != hkb.binding_hash() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "address_host_binding_host_not_current".to_string(),
                detail: Some(
                    "Address HostBinding is not current for this Gateway Host key; re-enroll the address binding"
                        .to_string(),
                ),
            }),
        ));
    }
    if state.config.chain_anchor.enabled {
        let Some(client) = state.anchor_client.as_ref() else {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "anchor_source_unavailable".to_string(),
                    detail: Some(
                        "Address HostBinding Host currentness requires a chain anchor source"
                            .to_string(),
                    ),
                }),
            ));
        };
        let trust_roots = host.trust_roots().await.map_err(|error| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "chain_owner_trust_roots_unavailable".to_string(),
                    detail: Some(format!(
                        "read the Gateway Host signed trust-roots document: {error}"
                    )),
                }),
            )
        })?;
        let nonce = crate::core::profile::fresh_nonce64();
        let attested = client
            .get_host_identity_status(host.host_id(), &nonce)
            .await
            .map_err(|error| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrorResponse {
                        error: "host_identity_currentness_unavailable".to_string(),
                        detail: Some(error.to_string()),
                    }),
                )
            })?;
        let status = chain_sdk::did_sdk::host::verify_current_active_host_identity(
            &attested,
            &nonce,
            host.host_id(),
            &trust_roots,
            u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0),
        )
        .map_err(|error| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "host_identity_not_current".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        })?;
        if status.host_id != hkb.host_id || status.host_key_binding_hash != hkb.binding_hash() {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "host_identity_not_current".to_string(),
                    detail: Some(
                        "chain-owner Host identity current status does not match this Gateway Host key"
                            .to_string(),
                    ),
                }),
            ));
        }
    }
    Ok(())
}

/// Maximum accepted age of an Address HostBinding offer's `valid_from` at issuance.
pub(crate) const ADDRESS_HOST_BINDING_OFFER_MAX_AGE_SECS: u64 = 600;

/// Request for the authority's proposed Address HostBinding claims.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressHostBindingOfferRequest {
    /// Bound HostID; must match the active AddressWorkspaceBinding.
    pub host_id: String,
    /// Current HostKeyBinding hash to pin.
    pub initial_host_key_binding_hash: String,
}

/// Proposed Address HostBinding claims for the bound Host to accept and submit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressHostBindingOffer {
    /// Authority-constructed claims.
    pub claims: HostBindingClaims,
}

/// Request to issue an Address HostBinding after Host acceptance.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressHostBindingIssueRequest {
    /// Claims produced by the authority offer (or equivalent policy-compliant claims).
    pub claims: HostBindingClaims,
    /// Bound Host acceptance proof over the canonical claims input.
    pub host_acceptance: HostExecutionProof,
}

/// Current authority lifecycle state of an issued Address HostBinding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressHostBindingStatusKind {
    /// Authority considers the binding active and unexpired.
    Active,
    /// Authority revoked the binding.
    Revoked,
    /// Binding's validity window has elapsed.
    Expired,
}

/// Public authority status for an Address HostBinding claims hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressHostBindingStatus {
    /// Immutable canonical claims hash.
    pub binding_hash: String,
    /// Effective authority state.
    pub state: AddressHostBindingStatusKind,
    /// Optional Unix-seconds expiry from the signed claims.
    pub valid_until: Option<u64>,
    /// Revocation timestamp when revoked.
    pub revoked_at: Option<String>,
}

fn api_error(status: StatusCode, code: &str, detail: impl Into<String>) -> ApiError {
    (
        status,
        Json(ErrorResponse {
            error: code.to_string(),
            detail: Some(detail.into()),
        }),
    )
}

fn map_host_binding_error(error: HostBindingError) -> ApiError {
    use HostBindingError as E;
    let (status, code) = match &error {
        E::SigningFailed(_) | E::AuthorityRejected(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_signing_failed",
        ),
        E::InvalidField { .. }
        | E::UnsupportedProfile(_)
        | E::HostProofInvalid(_)
        | E::IssuerHostMismatch
        | E::HostIdMismatch => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
        ),
        E::NotActive => (StatusCode::CONFLICT, "address_host_binding_not_active"),
        E::IssuancePolicy(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
        ),
    };
    api_error(status, code, error.to_string())
}

fn map_storage_error(error: AppError) -> ApiError {
    match error {
        AppError::Conflict(code) => {
            let detail = code.clone();
            api_error(StatusCode::CONFLICT, &code, detail)
        }
        AppError::NotFound(code) => api_error(StatusCode::NOT_FOUND, &code, code.clone()),
        other => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "address_host_binding_storage_error",
            other.to_string(),
        ),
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
    if authority.address_issuer().is_none() {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Service issuer has no Ed25519 issuer-did key for Address HostBindings",
        ));
    }
    Ok(authority)
}

async fn active_address_binding(
    state: &HttpState,
    email: &str,
    now: DateTime<Utc>,
) -> Result<AddressWorkspaceBindingRecord, ApiError> {
    let binding = state
        .factories
        .email
        .env_factory
        .db
        .get_address_workspace_binding(email)
        .await
        .map_err(|error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                error.to_string(),
            )
        })?;
    match binding {
        Some(binding) if binding.is_active_at(now) => Ok(binding),
        _ => Err(api_error(
            StatusCode::FORBIDDEN,
            "address_host_binding_not_authorized",
            "the authenticated address has no active AddressWorkspaceBinding",
        )),
    }
}

fn binding_valid_until(binding: &AddressWorkspaceBindingRecord) -> Result<Option<u64>, ApiError> {
    workspace_binding_valid_until_epoch(binding.valid_until.as_deref())
        .map_err(|error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "address_workspace_binding_invalid",
                error.to_string(),
            )
        })?
        .map(|value| {
            u64::try_from(value).map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "address_workspace_binding_invalid",
                    "valid_until is outside the supported range",
                )
            })
        })
        .transpose()
}

fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

fn profile_api_error(error: crate::core::profile::types::ProfileError) -> ApiError {
    (
        error.status,
        Json(ErrorResponse {
            error: error.code,
            detail: error.detail,
        }),
    )
}

async fn reject_profile_owned_address(
    state: &HttpState,
    principal: &Principal,
    email: &str,
) -> Result<(), ApiError> {
    if principal.scheme == crate::core::authz::AuthScheme::HostSession {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "address_scope_internal_forbidden",
            "Profile Host/internal address must not get a Profile-owned AddressHostBinding",
        ));
    }
    if let Some(profile) = state.factories.email.env_factory.profile_runtime() {
        if let Some(owner) = profile
            .address_owner_host_id(email)
            .await
            .map_err(profile_api_error)?
        {
            if !owner.trim().is_empty() {
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "address_scope_internal_forbidden",
                    "Profile-owned internal addresses must not get a Profile-owned AddressHostBinding",
                ));
            }
        }
    }
    Ok(())
}

async fn ensure_authority_current(
    state: &HttpState,
    authority: &Arc<HostAuthority>,
) -> Result<Option<crate::core::profile::issuer::CurrentIssuer>, ApiError> {
    crate::core::api::external_bindings::ensure_external_authority_current(state, authority).await
}

/// `POST /api/v1/address-host-bindings/offer` — authenticated Address HostBinding claims offer.
///
/// The Gateway derives issuer, subject, HostRef, validity and lifecycle state from current
/// authority state. The Host must sign the returned claims with its current HostKeyBinding before
/// submitting them to the issue endpoint.
pub async fn offer_address_host_binding(
    State(state): State<HttpState>,
    principal: Principal,
    Json(request): Json<AddressHostBindingOfferRequest>,
) -> Result<Json<AddressHostBindingOffer>, ApiError> {
    let authority = address_authority(&state)?;
    let issuer = authority.address_issuer_did().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Service issuer is unavailable",
        )
    })?;
    reject_profile_owned_address(
        &state,
        &principal,
        &normalize_email(&principal.email_address),
    )
    .await?;
    let _current = ensure_authority_current(&state, &authority).await?;
    if !crate::core::client::valid_host_id(&request.host_id) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_host_id",
            "HostID must be host_ followed by 64 lowercase hex characters",
        ));
    }
    let email = normalize_email(&principal.email_address);
    let now = Utc::now();
    let binding = active_address_binding(&state, &email, now).await?;
    if binding.holder_host_id != request.host_id {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "address_host_binding_not_authorized",
            "the active AddressWorkspaceBinding belongs to another HostID",
        ));
    }
    let valid_until = binding_valid_until(&binding)?;
    let valid_from = u64::try_from(now.timestamp()).map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "address_host_binding_clock_error",
            "current time is outside the supported range",
        )
    })?;
    let claims = HostBindingClaims {
        issuer: issuer.to_string(),
        subject_kind: "address".into(),
        subject_id: email,
        host_id: request.host_id,
        role: None,
        scope: None,
        workspace: None,
        valid_from,
        valid_until,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: request.initial_host_key_binding_hash,
        issuer_host: authority.host_ref(),
    };
    claims.validate().map_err(map_host_binding_error)?;
    Ok(Json(AddressHostBindingOffer { claims }))
}

/// `POST /api/v1/address-host-bindings` — authenticated Address HostBinding issuance.
pub async fn issue_address_host_binding(
    State(state): State<HttpState>,
    principal: Principal,
    Json(request): Json<AddressHostBindingIssueRequest>,
) -> Result<Json<PrincipalHostBinding>, ApiError> {
    let authority = address_authority(&state)?;
    let issuer = authority.address_issuer_did().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Service issuer is unavailable",
        )
    })?;
    let email = normalize_email(&principal.email_address);
    reject_profile_owned_address(&state, &principal, &email).await?;
    let current = ensure_authority_current(&state, &authority).await?;
    let now = Utc::now();
    let address_binding = active_address_binding(&state, &email, now).await?;
    let claims = request.claims;
    claims.validate().map_err(map_host_binding_error)?;
    if claims.issuer != issuer
        || claims.subject_kind != "address"
        || claims.subject_id != email
        || claims.role.is_some()
        || claims.scope.is_some()
        || claims.workspace.is_some()
        || claims.binding_state != HostBindingState::Active
        || claims.issuer_host != authority.host_ref()
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
            "HostBinding claims do not match the Gateway Address-authority policy",
        ));
    }
    if claims.host_id != address_binding.holder_host_id {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "address_host_binding_not_authorized",
            "the active AddressWorkspaceBinding belongs to another HostID",
        ));
    }
    let now_secs = u64::try_from(now.timestamp()).map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "address_host_binding_clock_error",
            "current time is outside the supported range",
        )
    })?;
    if claims.valid_from > now_secs {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
            "HostBinding valid_from is in the future",
        ));
    }
    if claims
        .valid_from
        .saturating_add(ADDRESS_HOST_BINDING_OFFER_MAX_AGE_SECS)
        < now_secs
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
            format!(
                "HostBinding offer is older than {ADDRESS_HOST_BINDING_OFFER_MAX_AGE_SECS} seconds; request a new offer"
            ),
        ));
    }
    if claims.valid_until != binding_valid_until(&address_binding)? {
        return Err(api_error(
            StatusCode::CONFLICT,
            "address_host_binding_stale",
            "the AddressWorkspaceBinding validity changed; request a new Address HostBinding offer",
        ));
    }
    crate::core::api::external_bindings::consume_external_host_proof(
        &state,
        &request.host_acceptance.host_id,
        &request.host_acceptance,
        HOST_BINDING_ACCEPT_PURPOSE,
    )
    .await?;
    let profile_runtime = state.factories.email.env_factory.profile_runtime();
    let runtime_signer = match (&profile_runtime, &current) {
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
        claims,
        request.host_acceptance,
    )
    .await
    .map_err(map_host_binding_error)?;
    let binding_hash = binding.binding_hash().map_err(map_host_binding_error)?;
    let claims_json = serde_json::to_string(&binding.claims).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization_error",
            error.to_string(),
        )
    })?;
    let valid_until = binding
        .claims
        .valid_until
        .map(|value| {
            i64::try_from(value).map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "address_host_binding_clock_error",
                    "valid_until is outside the supported range",
                )
            })
        })
        .transpose()?;
    state
        .factories
        .email
        .env_factory
        .db
        .commit_address_host_binding(
            &binding_hash,
            &email,
            &binding.claims.host_id,
            &binding.claims.issuer,
            &claims_json,
            valid_until,
        )
        .await
        .map_err(map_storage_error)?;
    Ok(Json(binding))
}

fn valid_binding_hash(value: &str) -> bool {
    value.strip_prefix("blake2b:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn validate_binding_hash(binding_hash: &str) -> Result<(), ApiError> {
    if valid_binding_hash(binding_hash) {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_binding_hash",
            "binding hash must be blake2b: followed by 64 lowercase hex characters",
        ))
    }
}

fn address_host_binding_status(
    record: AddressHostBindingRecord,
) -> Result<AddressHostBindingStatus, ApiError> {
    let now = Utc::now().timestamp();
    let state = if record.state == "revoked" {
        AddressHostBindingStatusKind::Revoked
    } else if record
        .valid_until
        .is_some_and(|valid_until| valid_until <= now)
    {
        AddressHostBindingStatusKind::Expired
    } else {
        AddressHostBindingStatusKind::Active
    };
    let valid_until = record
        .valid_until
        .map(|value| {
            u64::try_from(value).map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "address_host_binding_storage_error",
                    "stored valid_until is outside the supported range",
                )
            })
        })
        .transpose()?;
    Ok(AddressHostBindingStatus {
        binding_hash: record.binding_hash,
        state,
        valid_until,
        revoked_at: record.revoked_at,
    })
}

/// `GET /api/v1/address-host-bindings/:binding_hash/status` — public authority status.
pub async fn get_address_host_binding_status(
    State(state): State<HttpState>,
    Path(binding_hash): Path<String>,
) -> Result<Json<AddressHostBindingStatus>, ApiError> {
    validate_binding_hash(&binding_hash)?;
    let record = state
        .factories
        .email
        .env_factory
        .db
        .get_address_host_binding(&binding_hash)
        .await
        .map_err(|error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                error.to_string(),
            )
        })?
        .ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "address_host_binding_not_found",
                "no issued Address HostBinding has this binding hash",
            )
        })?;
    Ok(Json(address_host_binding_status(record)?))
}

/// `POST /api/v1/admin/address-host-bindings/:binding_hash/revoke` — platform-admin revocation.
///
/// Revokes the authority record for the exact claims hash. The AddressWorkspaceBinding is not
/// released, and a later binding with a different claims hash can still be issued.
pub async fn revoke_address_host_binding_admin(
    State(state): State<HttpState>,
    principal: Principal,
    Path(binding_hash): Path<String>,
    body: Bytes,
) -> Result<Json<AddressHostBindingStatus>, ApiError> {
    require_scope_any(&principal, &["platform"])?;
    validate_binding_hash(&binding_hash)?;
    let profile = state.factories.email.env_factory.profile_runtime();
    let require_reason =
        profile.is_some() || crate::core::api::profile_guard::legacy_profile_route_closed();
    let reason = if body.is_empty() {
        None
    } else {
        let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "request body must be JSON",
            )
        })?;
        value
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|reason| !reason.is_empty())
            .map(ToString::to_string)
    };
    if require_reason && reason.is_none() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "reason is required for Profile Host provisioning revocations",
        ));
    }
    if reason.as_ref().is_some_and(|reason| reason.len() > 512) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "reason is too long",
        ));
    }
    let db = &state.factories.email.env_factory.db;
    let existing = db
        .get_address_host_binding(&binding_hash)
        .await
        .map_err(map_storage_error)?;
    let mut revoked_anchor: Option<String> = None;
    if let Some(record) = existing.as_ref() {
        if record.state != "revoked" {
            if let Ok(Some(external)) = db.get_external_address_binding(&record.email_address).await
            {
                if external.state == "active" && external.address_host_binding_hash == binding_hash
                {
                    if let Some(profile) = profile.as_ref() {
                        // Profile 04: revocation is only accepted after the chain-owner returns
                        // a signed attestation showing the anchor revoked or expired. A bare
                        // transport success is not a revocation proof.
                        profile
                            .revoke_anchor_confirmed(&external.email_binding_anchor_id)
                            .await
                            .map_err(|error| {
                                api_error(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "anchor_revoke_unavailable",
                                    format!(
                                        "EmailBinding anchor revocation was not confirmed: {}",
                                        error.detail.unwrap_or(error.code)
                                    ),
                                )
                            })?;
                    } else {
                        let client = state.anchor_client.as_ref().ok_or_else(|| {
                            api_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "anchor_revoke_unavailable",
                                "anchor source unavailable for EmailBinding anchor revocation",
                            )
                        })?;
                        match client
                            .revoke_anchor(&external.email_binding_anchor_id)
                            .await
                        {
                            Ok(())
                            | Err(chain_sdk::ChainSdkError::AnchorRevoked(_))
                            | Err(chain_sdk::ChainSdkError::AnchorExpired(_)) => {}
                            Err(error) => {
                                return Err(api_error(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "anchor_revoke_unavailable",
                                    format!(
                                        "EmailBinding anchor revocation was not confirmed: {error}"
                                    ),
                                ));
                            }
                        }
                    }
                    revoked_anchor = Some(external.email_binding_anchor_id.clone());
                    let anchor = external.email_binding_anchor_id.clone();
                    let now = chrono::Utc::now().timestamp();
                    let _ = db
                        .call_tx(move |tx| {
                            tx.execute(
                                "UPDATE email_binding_references
                                 SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                                     updated_at = ?2
                                 WHERE anchor_id = ?1",
                                rusqlite::params![anchor, now],
                            )?;
                            Ok(())
                        })
                        .await;
                }
            }
        }
    }
    let record = db
        .revoke_address_host_binding(&binding_hash)
        .await
        .map_err(map_storage_error)?;
    let audit_host = record.host_id.clone();
    let actor = principal
        .id
        .map(|id| format!("api-key:{id}"))
        .unwrap_or_else(|| principal.email_address.clone());
    let reason = reason.unwrap_or_default();
    let binding_id = binding_hash.clone();
    let now = chrono::Utc::now().timestamp();
    db.call_tx(move |tx| {
        crate::core::profile::host_lifecycle::audit_tx(
            tx,
            &audit_host,
            "admin_address_host_binding_revoke",
            "admin",
            &actor,
            Some(serde_json::json!({
                "binding_hash": binding_id,
                "reason": reason,
                "revoked_anchor": revoked_anchor,
            })),
            now,
        )?;
        Ok(())
    })
    .await
    .map_err(map_storage_error)?;
    Ok(Json(address_host_binding_status(record)?))
}
