//! M3.3b 1:N DID bindings: enroll a new DID, switch the primary, or soft-revoke one.
//!
//! All endpoints are address-scoped: the request auth proves the current address owner, and
//! `AIMailDidBinding-v1` proves possession of the newly enrolled DID. Anchor creation is
//! forwarded to chain-owner; the gateway never invents an EmailBinding authority.

use axum::{extract::State, http::StatusCode, Json};
use serde_json::Value;

use crate::core::api::address_host_binding::verify_address_host_binding_current;
use crate::core::api::types::{ErrorResponse, HttpState};

fn binding_error(
    status: StatusCode,
    code: &str,
    detail: &str,
) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: code.to_string(),
            detail: Some(detail.to_string()),
        }),
    )
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn scope_check(
    principal: &crate::core::authz::Principal,
    address: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    if principal.email_address.is_empty() || !principal.email_address.eq_ignore_ascii_case(address)
    {
        return Err(binding_error(
            StatusCode::FORBIDDEN,
            "address_scope_mismatch",
            "the authenticated address does not match the request address",
        ));
    }
    Ok(())
}

fn purpose_check(purpose: &str) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    if purpose != "mail-signing" {
        return Err(binding_error(
            StatusCode::BAD_REQUEST,
            "unsupported_binding_purpose",
            "purpose must be mail-signing; one address DID serves mail and HTTP auth",
        ));
    }
    Ok(())
}

fn key_agreement_from_body(body: &Value) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    let value = body
        .get("key_agreement_public_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if value.is_empty() {
        return Err(binding_error(
            StatusCode::BAD_REQUEST,
            "key_agreement_public_key_required",
            "key_agreement_public_key is required for EmailBinding anchor v2",
        ));
    }
    chain_sdk::did_sdk::decode_key_agreement_public_key(&value).map_err(|error| {
        binding_error(
            StatusCode::BAD_REQUEST,
            "invalid_key_agreement_public_key",
            &error.to_string(),
        )
    })?;
    Ok(value)
}

async fn require_binding_domain(
    state: &HttpState,
    address: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    if !state.config.m3.fresh_install {
        return Ok(());
    }
    let domain = address
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_ascii_lowercase())
        .unwrap_or_default();
    let Some(resolver) = state.domain_control_resolver.as_deref() else {
        return Err(binding_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "domain_control_resolver_unavailable",
            "M3 fresh install requires DNS TXT resolution",
        ));
    };
    crate::core::domain_control::require_domain_control(
        &state.factories.email.env_factory.db,
        resolver,
        state.anchor_client.as_deref(),
        &domain,
    )
    .await
    .map_err(|error| binding_error(StatusCode::FORBIDDEN, "domain_control_required", &error))
}

/// `POST /api/v1/did/bindings` — enroll a new DID for the authenticated address.
pub async fn enroll_did_binding(
    State(state): State<HttpState>,
    principal: crate::core::authz::Principal,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let did = body
        .get("did")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let address = body
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let purpose = body
        .get("purpose")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let proof = body
        .get("proof")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let ts = body.get("ts").and_then(Value::as_i64).unwrap_or(0);
    if did.is_empty() || address.is_empty() || proof.is_empty() || ts == 0 {
        return Err(binding_error(
            StatusCode::BAD_REQUEST,
            "binding_enrollment_required",
            "did, address, purpose, proof and ts are required",
        ));
    }
    purpose_check(&purpose)?;
    let key_agreement_public_key = key_agreement_from_body(&body)?;
    scope_check(&principal, &address)?;
    require_binding_domain(&state, &address).await?;
    if crate::core::did::did_key_pubkey(&did).is_none() {
        return Err(binding_error(
            StatusCode::BAD_REQUEST,
            "did_invalid",
            "did must be an Ed25519 did:key",
        ));
    }
    if now_unix().abs_diff(ts.unsigned_abs()) > 300 {
        return Err(binding_error(
            StatusCode::BAD_REQUEST,
            "proof_timestamp_out_of_window",
            "the binding proof timestamp is outside the window",
        ));
    }
    let preimage = aimail_protocol::anchor::did_binding_preimage(&address, &purpose, &did, ts)
        .map_err(|error| {
            binding_error(
                StatusCode::BAD_REQUEST,
                "invalid_binding_preimage",
                &error.to_string(),
            )
        })?;
    let signature = aimail_protocol::mail::base64url_decode(&proof).ok_or_else(|| {
        binding_error(
            StatusCode::BAD_REQUEST,
            "invalid_proof",
            "proof is not base64url",
        )
    })?;
    if !chain_sdk::verify_did_key_signature(&did, &preimage, &signature) {
        return Err(binding_error(
            StatusCode::UNAUTHORIZED,
            "binding_proof_invalid",
            "the new DID proof does not verify",
        ));
    }
    let db = &state.factories.email.env_factory.db;
    if db
        .get_did_binding(&did, &address)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
        .is_some()
    {
        return Err(binding_error(
            StatusCode::CONFLICT,
            "binding_exists",
            "this DID is already enrolled for the address",
        ));
    }
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(binding_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "M3 requires a chain_anchor source",
        ));
    };
    let Some(host_binding) = db
        .get_active_address_host_binding(&address, chrono::Utc::now())
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
    else {
        return Err(binding_error(
            StatusCode::CONFLICT,
            "address_host_binding_required",
            "host-grounded Address anchors require an active AddressHostBinding",
        ));
    };
    verify_address_host_binding_current(&state, &host_binding).await?;
    let subject_host = host_binding.host_id;
    let issuer = client.participant_did().to_string();
    let payload = aimail_protocol::anchor::email_binding_preimage(
        &did,
        &address,
        &issuer,
        &key_agreement_public_key,
    )
    .map_err(|error| {
        binding_error(
            StatusCode::BAD_REQUEST,
            "invalid_binding_preimage",
            &error.to_string(),
        )
    })?;
    let payload_hash = aimail_protocol::anchor::payload_hash(&payload);
    let valid_until = now_unix() + 365 * 24 * 60 * 60;
    let anchor_id = client
        .create_anchor(
            chain_sdk::AnchorType::EmailBinding,
            &payload_hash,
            valid_until,
            chain_sdk::AnchorCreateOptions {
                subject: Some(chain_sdk::AnchorSubject::Email(address.clone())),
                public_payload: Some(crate::core::did::email_binding_public_payload(
                    &did,
                    &key_agreement_public_key,
                )),
                service_id: None,
                idempotency_key: None,
                subject_host: Some(subject_host.clone()),
                ..Default::default()
            },
        )
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::BAD_GATEWAY,
                "binding_anchor_failed",
                &error.to_string(),
            )
        })?;
    db.insert_did_binding(&did, &address, &purpose, &anchor_id)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?;
    let bindings = db
        .list_did_bindings(&address, &purpose)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?;
    let primary = bindings
        .iter()
        .find(|binding| binding.did == did)
        .map(|binding| binding.is_primary)
        .unwrap_or(false);
    let email_binding_vc = client
        .issue_email_binding_vc(&did, &address, &anchor_id, &subject_host)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::BAD_GATEWAY,
                "email_binding_vc_failed",
                &error.to_string(),
            )
        })?
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "email_binding_vc_serialization_failed",
                &error.to_string(),
            )
        })?;
    Ok(Json(serde_json::json!({
        "did": did,
        "address": address,
        "purpose": purpose,
        "anchor_id": anchor_id,
        "is_primary": primary,
        "email_binding_vc": email_binding_vc,
    })))
}

/// `POST /api/v1/did/bindings/primary` — switch the primary binding for one purpose.
pub async fn set_primary_binding(
    State(state): State<HttpState>,
    principal: crate::core::authz::Principal,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let did = body
        .get("did")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let address = body
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let purpose = body
        .get("purpose")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if did.is_empty() || address.is_empty() || purpose.is_empty() {
        return Err(binding_error(
            StatusCode::BAD_REQUEST,
            "binding_primary_required",
            "did, address and purpose are required",
        ));
    }
    purpose_check(&purpose)?;
    scope_check(&principal, &address)?;
    let changed = state
        .factories
        .email
        .env_factory
        .db
        .set_primary_did_binding(&address, &purpose, &did)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?;
    if !changed {
        return Err(binding_error(
            StatusCode::NOT_FOUND,
            "binding_not_found",
            "no active binding for this DID",
        ));
    }
    Ok(Json(
        serde_json::json!({"did": did, "address": address, "purpose": purpose, "is_primary": true}),
    ))
}

/// `POST /api/v1/did/bindings/renew` — replace the EmailBinding anchor for one active binding.
pub async fn renew_binding(
    State(state): State<HttpState>,
    principal: crate::core::authz::Principal,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let did = body
        .get("did")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let address = body
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let purpose = body
        .get("purpose")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if did.is_empty() || address.is_empty() || purpose.is_empty() {
        return Err(binding_error(
            StatusCode::BAD_REQUEST,
            "binding_renew_required",
            "did, address and purpose are required",
        ));
    }
    purpose_check(&purpose)?;
    let key_agreement_public_key = key_agreement_from_body(&body)?;
    scope_check(&principal, &address)?;
    require_binding_domain(&state, &address).await?;
    let db = &state.factories.email.env_factory.db;
    let Some(existing) = db
        .list_did_bindings(&address, &purpose)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
        .into_iter()
        .find(|binding| binding.did == did && binding.active)
    else {
        return Err(binding_error(
            StatusCode::NOT_FOUND,
            "binding_not_found",
            "no active binding for this DID",
        ));
    };
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(binding_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "M3 requires a chain_anchor source",
        ));
    };
    let Some(host_binding) = db
        .get_active_address_host_binding(&address, chrono::Utc::now())
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
    else {
        return Err(binding_error(
            StatusCode::CONFLICT,
            "address_host_binding_required",
            "host-grounded Address anchors require an active AddressHostBinding",
        ));
    };
    verify_address_host_binding_current(&state, &host_binding).await?;
    let subject_host = host_binding.host_id;
    let issuer = client.participant_did().to_string();
    let payload = aimail_protocol::anchor::email_binding_preimage(
        &did,
        &address,
        &issuer,
        &key_agreement_public_key,
    )
    .map_err(|error| {
        binding_error(
            StatusCode::BAD_REQUEST,
            "invalid_binding_preimage",
            &error.to_string(),
        )
    })?;
    let valid_until = now_unix() + 365 * 24 * 60 * 60;
    let anchor_id = client
        .create_anchor(
            chain_sdk::AnchorType::EmailBinding,
            &aimail_protocol::anchor::payload_hash(&payload),
            valid_until,
            chain_sdk::AnchorCreateOptions {
                subject: Some(chain_sdk::AnchorSubject::Email(address.clone())),
                public_payload: Some(crate::core::did::email_binding_public_payload(
                    &did,
                    &key_agreement_public_key,
                )),
                service_id: None,
                idempotency_key: None,
                subject_host: Some(subject_host.clone()),
                ..Default::default()
            },
        )
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::BAD_GATEWAY,
                "binding_anchor_failed",
                &error.to_string(),
            )
        })?;
    // A renewal replaces the active fact anchor. Invalidate the previous anchor
    // before switching the DB row so an old VC cannot outlive the binding it
    // replaces (AIMail R2 accepts any matching valid VC).
    match client.revoke_anchor(&existing.anchor_id).await {
        Ok(()) => {}
        Err(chain_sdk::ChainSdkError::AnchorRevoked(_))
        | Err(chain_sdk::ChainSdkError::AnchorNotFound(_)) => {}
        Err(error) => {
            return Err(binding_error(
                StatusCode::BAD_GATEWAY,
                "binding_previous_anchor_revoke_failed",
                &error.to_string(),
            ));
        }
    }
    let updated = db
        .update_did_binding_anchor(&did, &address, &purpose, &anchor_id)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?;
    if !updated {
        return Err(binding_error(
            StatusCode::NOT_FOUND,
            "binding_not_found",
            "no active binding for this DID",
        ));
    }
    let email_binding_vc = client
        .issue_email_binding_vc(&did, &address, &anchor_id, &subject_host)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::BAD_GATEWAY,
                "email_binding_vc_failed",
                &error.to_string(),
            )
        })?
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "email_binding_vc_serialization_failed",
                &error.to_string(),
            )
        })?;
    Ok(Json(serde_json::json!({
        "did": did,
        "address": address,
        "purpose": purpose,
        "anchor_id": anchor_id,
        "previous_anchor_id": existing.anchor_id,
        "valid_until": valid_until,
        "email_binding_vc": email_binding_vc,
    })))
}

/// `POST /api/v1/did/bindings/revoke` — soft-revoke one binding (anchor history is retained).
pub async fn revoke_binding(
    State(state): State<HttpState>,
    principal: crate::core::authz::Principal,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let did = body
        .get("did")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let address = body
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let purpose = body
        .get("purpose")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if did.is_empty() || address.is_empty() || purpose.is_empty() {
        return Err(binding_error(
            StatusCode::BAD_REQUEST,
            "binding_revoke_required",
            "did, address and purpose are required",
        ));
    }
    purpose_check(&purpose)?;
    scope_check(&principal, &address)?;
    let db = &state.factories.email.env_factory.db;
    if let Some(client) = state.anchor_client.as_ref() {
        if let Some(binding) = db
            .list_did_bindings(&address, &purpose)
            .await
            .map_err(|error| {
                binding_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database_error",
                    &error.to_string(),
                )
            })?
            .into_iter()
            .find(|binding| binding.did == did && binding.active)
        {
            client
                .revoke_anchor(&binding.anchor_id)
                .await
                .map_err(|error| {
                    binding_error(
                        StatusCode::BAD_GATEWAY,
                        "binding_anchor_revoke_failed",
                        &error.to_string(),
                    )
                })?;
        }
    }
    let changed = state
        .factories
        .email
        .env_factory
        .db
        .revoke_did_binding(&did, &address, &purpose)
        .await
        .map_err(|error| {
            binding_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?;
    if !changed {
        return Err(binding_error(
            StatusCode::NOT_FOUND,
            "binding_not_found",
            "no active binding for this DID",
        ));
    }
    Ok(Json(
        serde_json::json!({"did": did, "address": address, "purpose": purpose, "revoked": true}),
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn only_the_single_address_did_purpose_is_accepted() {
        assert!(purpose_check("mail-signing").is_ok());
        assert_eq!(
            purpose_check("other-purpose").unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn key_agreement_public_key_is_required_and_canonical() {
        assert_eq!(
            key_agreement_from_body(&serde_json::json!({}))
                .unwrap_err()
                .1
                 .0
                .error,
            "key_agreement_public_key_required"
        );
        assert_eq!(
            key_agreement_from_body(&serde_json::json!({"key_agreement_public_key": "AAAA"}))
                .unwrap_err()
                .1
                 .0
                .error,
            "invalid_key_agreement_public_key"
        );
        let valid = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        assert_eq!(
            key_agreement_from_body(&serde_json::json!({"key_agreement_public_key": valid}))
                .unwrap(),
            valid
        );
    }
}
