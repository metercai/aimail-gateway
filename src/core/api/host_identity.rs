//! HostIdentityAnchor write/currentness proxies and Address-authority metadata.
//!
//! On the client-Host proxy path, the gateway is not the client Host's authority. It authenticates
//! that the caller's address is actively bound to the same HostID, forwards the Host-signed body
//! through chain-sdk, and never verifies or signs the Host proof, authority proof signatures or G8
//! envelope itself. Initial Address HostBindings known to this Gateway's Address-authority store
//! are checked for current active status before forwarding. The Address authority metadata
//! endpoint separately exposes the Gateway's own Host and issuer. Currentness reads are public
//! pass-throughs so a client can verify chain-owner's G8 proof locally.

use async_trait::async_trait;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chain_sdk::did_sdk::host::{
    accept_principal_host_binding, HostBindingAuthorityVerifier, HostBindingError, HostBindingState,
};
use chain_sdk::did_sdk::AnchorProofRoots;
use chain_sdk::{
    ChainSdkError, HostBindingClaims, HostIdentityAnchor, HostIdentityAnchorRegistration,
    PrincipalHostBinding,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;

use crate::core::api::auth::require_scope_any;
use crate::core::api::types::{ErrorResponse, HttpState};
use crate::core::authz::Principal;
use crate::core::host_authority::AddressAuthorityInfo;
use crate::core::storage::AddressWorkspaceBindingRecord;

fn api_error(
    status: StatusCode,
    code: &str,
    detail: impl Into<String>,
) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: code.to_string(),
            detail: Some(detail.into()),
        }),
    )
}

fn map_host_identity_error(chain_error: ChainSdkError) -> (StatusCode, Json<ErrorResponse>) {
    use ChainSdkError as E;
    let (status, code) = match &chain_error {
        E::HostIdentityNotFound(_) => (StatusCode::NOT_FOUND, "host_identity_not_found"),
        E::HostIdentityInvalid(_) => (StatusCode::UNPROCESSABLE_ENTITY, "host_identity_invalid"),
        E::HostIdentityConflict(_) => (StatusCode::CONFLICT, "host_identity_conflict"),
        E::HostIdentityAuthorityRejected(_) => {
            (StatusCode::FORBIDDEN, "host_identity_authority_rejected")
        }
        E::Unauthorized(_) => (StatusCode::FORBIDDEN, "host_identity_unauthorized"),
        E::InvalidArgument(_) => (StatusCode::BAD_REQUEST, "invalid_host_identity_request"),
        E::AnchorTypeNotRegistered(_) => (StatusCode::CONFLICT, "anchor_type_not_registered"),
        E::Unsupported(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "host_identity_proxy_unavailable",
        ),
        E::ChainUnavailable(_) | E::NetworkError(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "chain_unavailable")
        }
        E::AttestationInvalid(_) => (StatusCode::BAD_GATEWAY, "attestation_invalid"),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "host_identity_proxy_failed",
        ),
    };
    api_error(status, code, chain_error.to_string())
}

/// Whether the authenticated address principal's active binding belongs to the Anchor Host.
pub(crate) fn host_binding_authorizes_anchor(
    binding: Option<&AddressWorkspaceBindingRecord>,
    host_id: &str,
    now: DateTime<Utc>,
) -> bool {
    binding.is_some_and(|binding| {
        binding.is_active_at(now) && binding.holder_host_id.eq_ignore_ascii_case(host_id)
    })
}

async fn ensure_initial_address_host_bindings_active(
    state: &HttpState,
    anchor: &HostIdentityAnchor,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let now = Utc::now().timestamp();
    for binding in &anchor.claim.initial_authority_host_bindings {
        if binding.claims.subject_kind != "address" {
            continue;
        }
        let binding_hash = binding.binding_hash().map_err(|error| {
            api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_initial_host_binding",
                error.to_string(),
            )
        })?;
        let Some(record) = state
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
        else {
            // Not issued by this Gateway's Address authority; chain-owner and the
            // authority-specific verifier remain responsible for other authorities.
            continue;
        };
        if record.state != "active"
            || record
                .valid_until
                .is_some_and(|valid_until| valid_until <= now)
        {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "address_host_binding_not_active",
                "initial authority Address HostBinding is revoked or expired",
            ));
        }
    }
    Ok(())
}

/// `POST /api/v1/host-identity-anchors` — authenticated Host-to-chain-owner proxy.
pub async fn register_host_identity_anchor(
    State(state): State<HttpState>,
    principal: Principal,
    Json(anchor): Json<HostIdentityAnchor>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let host_id = anchor.claim.host_key_binding.host_id.as_str();
    crate::core::api::profile_guard::reject_profile_host_legacy_route(
        &state,
        host_id,
        "legacy_profile_host_route_retired",
    )
    .await?;
    if !crate::core::client::valid_host_id(host_id) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_host_id",
            "HostID must be host_ followed by 64 lowercase hex characters",
        ));
    }
    let binding = state
        .factories
        .email
        .env_factory
        .db
        .get_address_workspace_binding(&principal.email_address)
        .await
        .map_err(|db_error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                db_error.to_string(),
            )
        })?;
    if !host_binding_authorizes_anchor(binding.as_ref(), host_id, Utc::now()) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "host_identity_not_authorized",
            "the authenticated address has no active AddressWorkspaceBinding for this HostID",
        ));
    }
    ensure_initial_address_host_bindings_active(&state, &anchor).await?;
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "Host identity proxy requires a configured chain anchor source",
        ));
    };
    let registration = client
        .register_host_identity_anchor(&anchor)
        .await
        .map_err(map_host_identity_error)?;
    serde_json::to_value(&registration)
        .map(Json)
        .map_err(|serialize_error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_error",
                serialize_error.to_string(),
            )
        })
}

/// `GET /api/v1/hosts/:host_id/identity-status?nonce=...` — public currentness pass-through.
pub async fn get_host_identity_status(
    State(state): State<HttpState>,
    Path(host_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let nonce = query
        .get("nonce")
        .map(String::as_str)
        .filter(|nonce| !nonce.is_empty())
        .ok_or_else(|| {
            api_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "nonce is required",
            )
        })?;
    crate::core::api::profile_guard::reject_profile_host_legacy_route(
        &state,
        &host_id,
        "legacy_host_currentness_retired",
    )
    .await?;
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "Host currentness proxy requires a configured chain anchor source",
        ));
    };
    let attested = client
        .get_host_identity_status(&host_id, nonce)
        .await
        .map_err(map_host_identity_error)?;
    serde_json::to_value(&attested)
        .map(Json)
        .map_err(|serialize_error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_error",
                serialize_error.to_string(),
            )
        })
}

/// `GET /api/v1/address-authority` — public Address-authority metadata for Host clients.
///
/// This reports the Gateway's own issuer and Host reference used for Address
/// PrincipalHostBinding issuance. It does not issue a binding or expose Host hardware data.
pub async fn get_address_authority(
    State(state): State<HttpState>,
) -> Result<Json<AddressAuthorityInfo>, (StatusCode, Json<ErrorResponse>)> {
    let Some(authority) = state.factories.email.env_factory.host_authority() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Host identity is not configured",
        ));
    };
    let info = authority.address_authority_info().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Service issuer has no Ed25519 issuer-did key for Address HostBindings",
        )
    })?;
    // This endpoint is authority metadata, not a static local-key advertisement. It may only
    // expose an issuer that the chain-owner registry classifies as an active, correctly-roled
    // service issuer for this Gateway ServiceID. Without the runtime there is no such proof;
    // production fails closed rather than returning the unverified local issuer.
    match state.factories.email.env_factory.profile_runtime() {
        Some(profile) => {
            let current = profile.ensure_issuer_current().await.map_err(|error| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &error.code,
                    error
                        .detail
                        .unwrap_or_else(|| "Gateway issuer is not current".to_string()),
                )
            })?;
            if info.issuer != current.key_did {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authority_key_retired",
                    "configured Address-authority issuer is not the current Gateway service issuer",
                ));
            }
        }
        None => {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "gateway_authority_registry_unavailable",
                "Profile runtime/trust is unavailable; issuer metadata cannot be currentness-checked",
            ));
        }
    }
    Ok(Json(info))
}

const SERVICE_HOST_BINDING_OFFER_MAX_AGE_SECS: u64 = 600;
const SERVICE_HOST_BINDING_OFFER_FUTURE_SKEW_SECS: u64 = 300;

#[derive(Debug, Serialize)]
pub struct GatewayHostIdentityEnrollment {
    host_binding: PrincipalHostBinding,
    host_identity_anchor: HostIdentityAnchor,
    registration: HostIdentityAnchorRegistration,
}

struct ExpectedChainOwnerServiceAuthority {
    trust_roots: AnchorProofRoots,
}

#[async_trait]
impl HostBindingAuthorityVerifier for ExpectedChainOwnerServiceAuthority {
    async fn verify(
        &self,
        binding: &PrincipalHostBinding,
        claims_input: &[u8],
    ) -> Result<(), HostBindingError> {
        if !self.trust_roots.contains(&binding.claims.issuer) {
            return Err(HostBindingError::AuthorityRejected(
                "issuer is not a trusted chain-owner HostBinding authority".into(),
            ));
        }
        binding.verify_did_key_authority_signature(claims_input)
    }
}

fn map_gateway_host_binding_error(error: HostBindingError) -> (StatusCode, Json<ErrorResponse>) {
    api_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_host_binding",
        error.to_string(),
    )
}

fn validate_service_host_binding_offer(
    claims: &HostBindingClaims,
    trust_roots: &AnchorProofRoots,
    expected_service_id: &str,
    expected_host_id: &str,
    expected_initial_hash: &str,
    now: u64,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let invalid = |detail: &str| {
        api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_host_binding_offer",
            detail,
        )
    };
    if !trust_roots.contains(&claims.issuer) {
        return Err(invalid(
            "offer issuer is not a trusted chain-owner HostBinding authority",
        ));
    }
    if claims.subject_kind != "service" {
        return Err(invalid("offer subject_kind must be service"));
    }
    if claims.subject_id != expected_service_id {
        return Err(invalid(
            "offer subject_id does not match the Gateway ServiceID",
        ));
    }
    if claims.host_id != expected_host_id {
        return Err(invalid("offer host_id does not match this Gateway Host"));
    }
    if claims.initial_host_key_binding_hash != expected_initial_hash {
        return Err(invalid(
            "offer initial HostKeyBinding pin does not match the current Host key",
        ));
    }
    if claims.binding_state != HostBindingState::Active {
        return Err(invalid("offer binding_state must be active"));
    }
    if claims.role.is_some() || claims.scope.is_some() || claims.workspace.is_some() {
        return Err(invalid(
            "Service HostBinding offers must not carry role/scope/workspace constraints",
        ));
    }
    if claims.valid_until.is_some() {
        return Err(invalid(
            "Service HostBinding offers must not carry an expiry",
        ));
    }
    if claims.valid_from > now.saturating_add(SERVICE_HOST_BINDING_OFFER_FUTURE_SKEW_SECS)
        || now.saturating_sub(claims.valid_from) > SERVICE_HOST_BINDING_OFFER_MAX_AGE_SECS
    {
        return Err(invalid(
            "offer valid_from is outside the accepted offer window",
        ));
    }
    claims.validate().map_err(map_gateway_host_binding_error)?;
    Ok(())
}

/// `POST /api/v1/admin/host-identity/anchor` — enroll this Gateway Host as its Service.
///
/// Requests a chain-owner Service HostBinding for this Gateway's ServiceID, has the local
/// HostContext sign acceptance, verifies the authority binding, signs the initial
/// HostIdentityAnchor, and submits it through chain-sdk. This is a platform-admin bootstrap
/// operation; it does not replace client HostIdentityAnchor proxying.
pub async fn enroll_gateway_host_identity(
    State(state): State<HttpState>,
    principal: Principal,
) -> Result<(StatusCode, Json<GatewayHostIdentityEnrollment>), (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&principal, &["platform"])?;
    let Some(authority) = state.factories.email.env_factory.host_authority() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "host_authority_unavailable",
            "Gateway Host identity is not configured",
        ));
    };
    if !state.config.chain_anchor.enabled {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "chain_anchor_unavailable",
            "chain_anchor is not enabled",
        ));
    }
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "Gateway Host enrollment requires a configured chain anchor source",
        ));
    };
    let Some(service_id) = client.service_id() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "chain_anchor_service_unavailable",
            "Gateway ServiceID is not configured",
        ));
    };
    let host = authority.host_context();
    let trust_roots = host.trust_roots().await.map_err(|error| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "host_trust_roots_unavailable",
            format!("read the Gateway Host trust roots: {error}"),
        )
    })?;
    let hkb = host.current_host_key_binding();
    let claims = client
        .offer_service_host_binding(service_id, &hkb.host_id, &hkb.binding_hash())
        .await
        .map_err(map_host_identity_error)?;
    let now = Utc::now().timestamp().max(0) as u64;
    validate_service_host_binding_offer(
        &claims,
        &trust_roots,
        service_id,
        &hkb.host_id,
        &hkb.binding_hash(),
        now,
    )?;
    let host_acceptance =
        accept_principal_host_binding(host, &claims).map_err(map_gateway_host_binding_error)?;
    if host_acceptance.host_key_binding_hash != claims.initial_host_key_binding_hash {
        return Err(api_error(
            StatusCode::CONFLICT,
            "host_key_binding_changed",
            "HostKeyBinding changed between offer and acceptance; retry enrollment",
        ));
    }
    let binding = client
        .issue_service_host_binding(&claims, &host_acceptance)
        .await
        .map_err(map_host_identity_error)?;
    if binding.claims != claims || binding.host_acceptance != host_acceptance {
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "invalid_host_binding_authority_response",
            "chain-owner returned a HostBinding that does not match the accepted claims",
        ));
    }
    if !binding.host_acceptance_matches_initial_hkb() {
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "invalid_host_binding_authority_response",
            "HostBinding acceptance does not match the fixed initial HostKeyBinding",
        ));
    }
    let verifier = ExpectedChainOwnerServiceAuthority { trust_roots };
    binding.verify_claims(&verifier).await.map_err(|error| {
        api_error(
            StatusCode::BAD_GATEWAY,
            "invalid_host_binding_authority_response",
            error.to_string(),
        )
    })?;
    let anchor = host
        .sign_initial_host_identity_anchor(vec![binding.clone()])
        .map_err(|error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "host_identity_anchor_signing_failed",
                error.to_string(),
            )
        })?;
    let registration = client
        .register_host_identity_anchor(&anchor)
        .await
        .map_err(map_host_identity_error)?;
    Ok((
        StatusCode::CREATED,
        Json(GatewayHostIdentityEnrollment {
            host_binding: binding,
            host_identity_anchor: anchor,
            registration,
        }),
    ))
}
