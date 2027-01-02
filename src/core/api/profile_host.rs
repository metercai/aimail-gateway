//! Frozen 04 HOST/SESSION routes: ClientHostBinding, HostSession and GatewayAddressEvidence.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{FromRequest, OriginalUri, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chain_sdk::did_sdk::host::{HostBindingClaims, HostBindingState};
use chain_sdk::did_sdk::host_lifecycle::{HiaState, HostClaimState};
use chain_sdk::did_sdk::service_v2::{
    GatewayAddressEvidence, GatewayAddressKind, GatewayEmailBindingState,
    GatewayHostLifecycleObservation,
};
use chain_sdk::did_sdk::{AnchorSubject, AnchorType};
use rusqlite::{params, OptionalExtension};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::core::api::types::HttpState;
use crate::core::profile::chain::ChainReadError;
use crate::core::profile::client_authority::{ensure_host_current_for_hkb, HostProofAuth};
use crate::core::profile::types::*;
use crate::core::profile::{fresh_nonce64, ProfileRuntime};

pub struct ClosedJson<T>(pub T);

#[async_trait]
impl<S, T> FromRequest<S> for ClosedJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ProfileError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(_) => Err(ProfileError::from_code("invalid_request")),
        }
    }
}

fn runtime(state: &HttpState) -> Result<Arc<ProfileRuntime>, ProfileError> {
    state
        .factories
        .email
        .env_factory
        .profile_runtime()
        .ok_or_else(|| {
            ProfileError::from_code("gateway_authority_registry_unavailable")
                .with_detail("Profile runtime is not configured")
        })
}

fn value_without<T: serde::Serialize>(
    request: &T,
    excluded: &[&str],
) -> Result<Value, ProfileError> {
    let mut value = serde_json::to_value(request)
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
    if let Some(obj) = value.as_object_mut() {
        for field in excluded {
            obj.remove(*field);
        }
    }
    Ok(value)
}

async fn sign_current_payload(
    profile: &ProfileRuntime,
    payload: &[u8],
) -> Result<String, ProfileError> {
    let signature = profile
        .service_identity
        .sign_issuer(payload)
        .await
        .map_err(|e| {
            ProfileError::from_code("gateway_issuer_unavailable").with_detail(e.to_string())
        })?;
    Ok(hex::encode(signature))
}

fn canonical_json<T: serde::Serialize>(value: &T) -> Result<String, ProfileError> {
    let value = serde_json::to_value(value)
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
    Ok(did_sdk::keyvault_core::sd::canonical_json(&value))
}

fn host_proof_payload(
    request: &impl serde::Serialize,
    purpose: &str,
    excluded: &[&str],
) -> Result<Vec<u8>, ProfileError> {
    let value = value_without(request, excluded)?;
    signing_input(purpose, &value)
}

async fn verify_host_request(
    profile: &ProfileRuntime,
    hkb: &chain_sdk::did_sdk::host::HostKeyBinding,
    proof: &chain_sdk::did_sdk::host::HostExecutionProof,
    purpose: &str,
    payload: &[u8],
) -> Result<HostProofAuth, ProfileError> {
    let auth = profile.verify_host_proof(hkb, proof, purpose, payload)?;
    profile.require_not_fenced(&auth.host_id).await?;
    Ok(auth)
}

async fn post_check_issuer(
    profile: &ProfileRuntime,
    owner_host_id: &str,
    other_keys: &[&str],
) -> Result<crate::core::profile::issuer::CurrentIssuer, ProfileError> {
    let current = profile.ensure_issuer_current().await?;
    let mut hosts = vec![owner_host_id];
    hosts.extend_from_slice(other_keys);
    profile.ensure_issuer_distinct_from_host(&current.key_did, &hosts)?;
    Ok(current)
}

// ── ClientHostBinding ──────────────────────────────────────────────────────

pub async fn issue_client_host_binding(
    State(state): State<HttpState>,
    ClosedJson(req): ClosedJson<ClientHostBindingIssueRequest>,
) -> Result<(StatusCode, Json<ClientHostBinding>), ProfileError> {
    let profile = runtime(&state)?;
    if req.purpose != GATEWAY_CLIENT_PURPOSE {
        return Err(ProfileError::from_code("invalid_client_host_binding")
            .with_detail("purpose must equal aimail.gateway-internal-client/v1"));
    }
    validate_scopes(&req.scopes)?;
    if chain_sdk::resolve_did_key(&req.client_did).is_err() {
        return Err(ProfileError::from_code("invalid_client_host_binding")
            .with_detail("client_did must be an Ed25519 did:key"));
    }
    let payload = host_proof_payload(
        &req,
        CLIENT_HOST_BINDING_ISSUE_PURPOSE,
        &[
            "host_key_binding",
            "host_execution_proof",
            "client_key_proof",
        ],
    )?;
    let auth = verify_host_request(
        &profile,
        &req.host_key_binding,
        &req.host_execution_proof,
        CLIENT_HOST_BINDING_ISSUE_PURPOSE,
        &payload,
    )
    .await?;
    let lifecycle =
        ensure_host_current_for_hkb(&profile, &auth.host_id, &auth.host_key_binding_hash).await?;

    let client_distinct = req.client_did != auth.host_id;
    match (client_distinct, req.client_key_proof.as_deref()) {
        (false, Some(_)) => {
            return Err(ProfileError::from_code("invalid_client_host_binding")
                .with_detail("client_key_proof must be omitted when client_did == owner_host_id"));
        }
        (true, None) => {
            return Err(ProfileError::from_code("invalid_client_host_binding")
                .with_detail("client_key_proof is required for a distinct client DID"));
        }
        (true, Some(proof)) => {
            let client_proof_value = json!({
                "client_did": req.client_did,
                "owner_host_id": auth.host_id,
                "host_key_binding_hash": auth.host_key_binding_hash,
                "hia_id": lifecycle.hia_id,
                "purpose": req.purpose,
                "scopes": req.scopes,
                "valid_until": req.valid_until,
            });
            let input = signing_input(CLIENT_KEY_PROOF_DOMAIN, &client_proof_value)?;
            verify_did_key_signature(&req.client_did, &input, proof).map_err(|e| {
                ProfileError::from_code("invalid_client_host_binding").with_detail(e)
            })?;
        }
        (false, None) => {}
    }

    let now = crate::core::profile::chain::unix_now();
    if req.valid_until <= now {
        return Err(ProfileError::from_code("invalid_client_host_binding")
            .with_detail("valid_until must be in the future"));
    }
    if req.valid_until.saturating_sub(now) > CLIENT_BINDING_MAX_VALIDITY_SECS {
        return Err(ProfileError::from_code("invalid_client_host_binding")
            .with_detail("valid_until exceeds 365 days"));
    }
    profile.reconcile_gateway_issuer_rotation().await?;
    let current = post_check_issuer(&profile, &auth.host_id, &[&req.client_did]).await?;
    let nonce = fresh_nonce64();
    let mut binding = ClientHostBinding {
        profile: CLIENT_HOST_BINDING_PROFILE.into(),
        binding_id: String::new(),
        gateway_service_id: current.gateway_service_id.clone(),
        issuer: current.key_did.clone(),
        client_did: req.client_did.clone(),
        owner_host_id: auth.host_id.clone(),
        host_key_binding_hash: auth.host_key_binding_hash.clone(),
        hia_id: lifecycle.hia_id.clone(),
        purpose: req.purpose.clone(),
        scopes: req.scopes.clone(),
        nonce,
        issued_at: now,
        valid_from: now,
        valid_until: req.valid_until,
        state: "active".into(),
        signature: String::new(),
    };
    binding.binding_id = content_digest(CLIENT_HOST_BINDING_ID_DOMAIN, &binding.id_value()?)?;
    let input = signing_input(CLIENT_HOST_BINDING_PROFILE, &binding.unsigned_value()?)?;
    binding.signature = sign_current_payload(&profile, &input).await?;
    binding.verify_signature()?;
    let object_json = canonical_json(&binding)?;
    let scopes_json = serde_json::to_string(&binding.scopes)
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;

    let host_id = auth.host_id.clone();
    let _hkb = auth.host_key_binding_hash.clone();
    let proof_nonce = auth.proof.nonce.clone();
    let issued_at = now as i64;
    let valid_until = req.valid_until as i64;
    let client_did = req.client_did.clone();
    let binding_for_tx = binding.clone();
    let db = profile.db.clone();
    let now_i = now as i64;
    db.call_tx(move |tx| {
        check_fence_tx(tx, &host_id)?;
        tx.execute(
            "UPDATE client_host_bindings SET state = 'expired'
             WHERE client_did = ?1 AND state = 'active' AND valid_until <= ?2",
            params![client_did, now_i],
        )?;
        let active: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM client_host_bindings WHERE client_did = ?1 AND state = 'active'",
                params![client_did],
                |r| r.get(0),
            )
            .optional()?;
        if active.is_some() {
            return Err(crate::core::errors::AppError::Conflict(
                "client_host_binding_already_active".into(),
            ));
        }
        consume_host_nonce_tx(tx, &host_id, &proof_nonce, CLIENT_HOST_BINDING_ISSUE_PURPOSE, now_i)?;
        tx.execute(
            "INSERT INTO client_host_bindings
                (binding_id, profile, gateway_service_id, issuer, client_did, owner_host_id,
                 host_key_binding_hash, hia_id, purpose, scopes_json, nonce, issued_at,
                 valid_from, valid_until, state, object_json, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'active', ?15, ?16)",
            params![
                binding_for_tx.binding_id,
                binding_for_tx.profile,
                binding_for_tx.gateway_service_id,
                binding_for_tx.issuer,
                binding_for_tx.client_did,
                binding_for_tx.owner_host_id,
                binding_for_tx.host_key_binding_hash,
                binding_for_tx.hia_id,
                binding_for_tx.purpose,
                scopes_json,
                binding_for_tx.nonce,
                issued_at,
                issued_at,
                valid_until,
                object_json,
                binding_for_tx.signature
            ],
        )?;
        Ok(())
    })
    .await
    .map_err(map_issue_db_error)?;

    Ok((StatusCode::CREATED, Json(binding)))
}

pub async fn revoke_client_host_binding(
    State(state): State<HttpState>,
    Path(binding_id): Path<String>,
    ClosedJson(req): ClosedJson<ClientHostBindingRevokeRequest>,
) -> Result<Json<Value>, ProfileError> {
    let profile = runtime(&state)?;
    if binding_id.trim().is_empty() {
        return Err(ProfileError::from_code("invalid_request"));
    }
    let mut payload_value = json!({ "binding_id": binding_id });
    if let Some(reason) = &req.reason {
        payload_value["reason"] = json!(reason);
    }
    let payload = signing_input(CLIENT_HOST_BINDING_REVOKE_PURPOSE, &payload_value)?;
    let auth = verify_host_request(
        &profile,
        &req.host_key_binding,
        &req.host_execution_proof,
        CLIENT_HOST_BINDING_REVOKE_PURPOSE,
        &payload,
    )
    .await?;
    let binding = profile
        .load_client_binding(&binding_id)
        .await?
        .ok_or_else(|| ProfileError::from_code("client_host_binding_not_found"))?;
    if binding.owner_host_id != auth.host_id {
        return Err(ProfileError::from_code("host_owner_mismatch"));
    }
    let _lifecycle =
        ensure_host_current_for_hkb(&profile, &auth.host_id, &auth.host_key_binding_hash).await?;

    let host_id = auth.host_id.clone();
    let proof_nonce = auth.proof.nonce.clone();
    let reason = req.reason.clone();
    let now = crate::core::profile::chain::unix_now() as i64;
    let binding_id_resp = binding_id.clone();
    let binding_id_tx = binding_id.clone();
    let db = profile.db.clone();
    let revoked_at = db
        .call_tx(move |tx| {
            check_fence_tx(tx, &host_id)?;
            consume_host_nonce_tx(
                tx,
                &host_id,
                &proof_nonce,
                CLIENT_HOST_BINDING_REVOKE_PURPOSE,
                now,
            )?;
            tx.execute(
                "UPDATE client_host_bindings
                 SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                     revocation_reason = COALESCE(revocation_reason, ?3)
                 WHERE binding_id = ?1",
                params![
                    binding_id_tx,
                    now,
                    reason.unwrap_or_else(|| "host_key_revoke".into())
                ],
            )?;
            tx.execute(
                "UPDATE host_sessions
                 SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                     revocation_reason = COALESCE(revocation_reason, 'client_host_binding_revoked')
                 WHERE client_host_binding_id = ?1 AND state IN ('active','expired')",
                params![binding_id_tx, now],
            )?;
            let revoked_at: Option<i64> = tx.query_row(
                "SELECT revoked_at FROM client_host_bindings WHERE binding_id = ?1",
                params![binding_id_tx],
                |r| r.get(0),
            )?;
            Ok(revoked_at)
        })
        .await
        .map_err(|e| match e {
            crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
            other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
        })?;
    Ok(Json(json!({
        "binding_id": binding_id_resp,
        "state": "revoked",
        "revoked_at": revoked_at,
    })))
}

// ── HostSession ────────────────────────────────────────────────────────────

pub async fn issue_host_session(
    State(state): State<HttpState>,
    ClosedJson(req): ClosedJson<HostSessionIssueRequest>,
) -> Result<(StatusCode, Json<HostSession>), ProfileError> {
    let profile = runtime(&state)?;
    if let Some(ttl) = req.ttl_secs {
        validate_ttl(Some(ttl))?;
    }
    let ttl = validate_ttl(req.ttl_secs)?;
    let payload = host_proof_payload(
        &req,
        HOST_SESSION_ISSUE_PURPOSE,
        &["host_key_binding", "host_execution_proof"],
    )?;
    let auth = verify_host_request(
        &profile,
        &req.host_key_binding,
        &req.host_execution_proof,
        HOST_SESSION_ISSUE_PURPOSE,
        &payload,
    )
    .await?;
    if chain_sdk::resolve_did_key(&req.subject_did).is_err() {
        return Err(ProfileError::from_code("invalid_host_session")
            .with_detail("subject_did must be an Ed25519 did:key"));
    }
    let binding = profile
        .load_client_binding(&req.client_host_binding_id)
        .await?
        .ok_or_else(|| ProfileError::from_code("client_host_binding_not_found"))?;
    if binding.owner_host_id != auth.host_id {
        return Err(ProfileError::from_code("host_owner_mismatch"));
    }
    if binding.state == "revoked" {
        return Err(ProfileError::from_code("client_host_binding_revoked"));
    }
    if binding.state == "expired" {
        return Err(ProfileError::from_code("client_host_binding_revoked"));
    }
    let now = crate::core::profile::chain::unix_now();
    if binding.valid_until <= now as i64 {
        return Err(ProfileError::from_code("client_host_binding_revoked"));
    }
    validate_scope_subset(&req.scopes, &binding.scopes)?;
    let direct = req.subject_did == binding.client_did || req.subject_did == auth.host_id;
    if !direct {
        if !binding.scopes.iter().any(|s| s == "session.delegate") {
            return Err(ProfileError::from_code("host_session_scope_denied"));
        }
        if req.scopes.iter().any(|s| s == "session.delegate") {
            return Err(ProfileError::from_code("host_session_scope_denied"));
        }
    }
    let lifecycle =
        ensure_host_current_for_hkb(&profile, &auth.host_id, &auth.host_key_binding_hash).await?;
    if binding.host_key_binding_hash != lifecycle.host_key_binding_hash
        || binding.hia_id != lifecycle.hia_id
    {
        return Err(ProfileError::from_code("host_lifecycle_mismatch"));
    }
    // A fresh session must never be minted from a binding issued by a retired Gateway
    // authority. Reconcile first (revoking stale active rows), then verify both the binding's
    // issuer and its Gateway ServiceID against the freshly classified current authority.
    profile.reconcile_gateway_issuer_rotation().await?;
    let current = post_check_issuer(
        &profile,
        &auth.host_id,
        &[&binding.client_did, &req.subject_did],
    )
    .await?;
    if binding.issuer != current.key_did || binding.gateway_service_id != current.gateway_service_id
    {
        return Err(
            ProfileError::from_code("authority_key_retired").with_detail(
                "ClientHostBinding was issued by a different or retired Gateway authority",
            ),
        );
    }
    let nonce = fresh_nonce64();
    let mut session = HostSession {
        profile: HOST_SESSION_PROFILE.into(),
        session_id: String::new(),
        gateway_service_id: current.gateway_service_id.clone(),
        issuer: current.key_did.clone(),
        subject_did: req.subject_did.clone(),
        owner_host_id: auth.host_id.clone(),
        client_host_binding_id: binding.binding_id.clone(),
        host_key_binding_hash: binding.host_key_binding_hash.clone(),
        hia_id: binding.hia_id.clone(),
        scopes: req.scopes.clone(),
        parent_session_id: None,
        nonce,
        issued_at: now,
        expires_at: now + ttl,
        state: "active".into(),
        signature: String::new(),
    };
    session.session_id = content_digest(HOST_SESSION_ID_DOMAIN, &session.id_value()?)?;
    let input = signing_input(HOST_SESSION_PROFILE, &session.unsigned_value()?)?;
    session.signature = sign_current_payload(&profile, &input).await?;
    session.verify_signature()?;
    let still_current = profile.ensure_issuer_current().await?;
    if still_current.key_did != session.issuer
        || still_current.gateway_service_id != session.gateway_service_id
    {
        return Err(ProfileError::from_code("authority_key_retired"));
    }
    let object_json = canonical_json(&session)?;
    let scopes_json = serde_json::to_string(&session.scopes)
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;

    let host_id = auth.host_id.clone();
    let proof_nonce = auth.proof.nonce.clone();
    let binding_id = binding.binding_id.clone();
    let now_i = now as i64;
    let expires_i = session.expires_at as i64;
    let session_for_tx = session.clone();
    let db = profile.db.clone();
    db.call_tx(move |tx| {
        check_fence_tx(tx, &host_id)?;
        let active: Option<(String, i64, String, String, String, String)> = tx
            .query_row(
                "SELECT state, valid_until, host_key_binding_hash, hia_id, issuer,
                        gateway_service_id
                 FROM client_host_bindings WHERE binding_id = ?1",
                params![binding_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((state, valid_until, hkb, hia, issuer, gateway_service_id)) = active else {
            return Err(crate::core::errors::AppError::NotFound(
                "client_host_binding_not_found".into(),
            ));
        };
        if state != "active" || valid_until <= now_i {
            return Err(crate::core::errors::AppError::Conflict(
                "client_host_binding_revoked".into(),
            ));
        }
        if hkb != session_for_tx.host_key_binding_hash || hia != session_for_tx.hia_id {
            return Err(crate::core::errors::AppError::Conflict(
                "host_lifecycle_mismatch".into(),
            ));
        }
        if issuer != session_for_tx.issuer
            || gateway_service_id != session_for_tx.gateway_service_id
        {
            return Err(crate::core::errors::AppError::Conflict(
                "authority_key_retired".into(),
            ));
        }
        consume_host_nonce_tx(tx, &host_id, &proof_nonce, HOST_SESSION_ISSUE_PURPOSE, now_i)?;
        tx.execute(
            "INSERT INTO host_sessions
                (session_id, profile, gateway_service_id, issuer, subject_did, owner_host_id,
                 client_host_binding_id, host_key_binding_hash, hia_id, scopes_json,
                 parent_session_id, nonce, issued_at, expires_at, state, object_json, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12, ?13, 'active', ?14, ?15)",
            params![
                session_for_tx.session_id,
                session_for_tx.profile,
                session_for_tx.gateway_service_id,
                session_for_tx.issuer,
                session_for_tx.subject_did,
                session_for_tx.owner_host_id,
                session_for_tx.client_host_binding_id,
                session_for_tx.host_key_binding_hash,
                session_for_tx.hia_id,
                scopes_json,
                session_for_tx.nonce,
                now_i,
                expires_i,
                object_json,
                session_for_tx.signature
            ],
        )?;
        Ok(())
    })
    .await
    .map_err(|e| match e {
        crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
        crate::core::errors::AppError::NotFound(code) => ProfileError::from_code(code),
        other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
    })?;

    Ok((StatusCode::CREATED, Json(session)))
}

pub async fn refresh_host_session(
    State(state): State<HttpState>,
    Path(session_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<HostSession>), ProfileError> {
    let profile = runtime(&state)?;
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| uri.path().to_string());
    let principal = profile
        .authenticate_session_request(&headers, "POST", &path_and_query, &body)
        .await?;
    if principal.session_id != session_id {
        return Err(ProfileError::from_code("host_owner_mismatch"));
    }
    let req: HostSessionRefreshRequest = if body.is_empty() {
        HostSessionRefreshRequest {
            scopes: None,
            ttl_secs: None,
        }
    } else {
        serde_json::from_slice(&body).map_err(|_| ProfileError::from_code("invalid_request"))?
    };
    let new_scopes = match req.scopes {
        Some(scopes) => {
            validate_scope_subset(&scopes, &principal.scopes)?;
            scopes
        }
        None => principal.scopes.clone(),
    };
    let ttl = validate_ttl(req.ttl_secs)?;
    let now = crate::core::profile::chain::unix_now();
    let current = profile.ensure_issuer_current().await?;
    if principal.issuer != current.key_did {
        return Err(ProfileError::from_code("authority_key_retired"));
    }
    let mut session = HostSession {
        profile: HOST_SESSION_PROFILE.into(),
        session_id: String::new(),
        gateway_service_id: current.gateway_service_id.clone(),
        issuer: current.key_did.clone(),
        subject_did: principal.subject_did.clone(),
        owner_host_id: principal.owner_host_id.clone(),
        client_host_binding_id: principal.client_host_binding_id.clone(),
        host_key_binding_hash: principal.host_key_binding_hash.clone(),
        hia_id: principal.hia_id.clone(),
        scopes: new_scopes,
        parent_session_id: Some(session_id.clone()),
        nonce: fresh_nonce64(),
        issued_at: now,
        expires_at: now + ttl,
        state: "active".into(),
        signature: String::new(),
    };
    session.session_id = content_digest(HOST_SESSION_ID_DOMAIN, &session.id_value()?)?;
    let input = signing_input(HOST_SESSION_PROFILE, &session.unsigned_value()?)?;
    session.signature = sign_current_payload(&profile, &input).await?;
    session.verify_signature()?;
    let object_json = canonical_json(&session)?;
    let scopes_json = serde_json::to_string(&session.scopes)
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
    let owner = principal.owner_host_id.clone();
    let parent = session_id.clone();
    let now_i = now as i64;
    let expires_i = session.expires_at as i64;
    let session_for_tx = session.clone();
    let db = profile.db.clone();
    db.call_tx(move |tx| {
        check_fence_tx(tx, &owner)?;
        let state: Option<(String, i64)> = tx
            .query_row(
                "SELECT state, expires_at FROM host_sessions WHERE session_id = ?1",
                params![parent],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((state, expires)) = state else {
            return Err(crate::core::errors::AppError::NotFound("host_session_not_found".into()));
        };
        if state != "active" {
            return Err(crate::core::errors::AppError::Conflict("host_session_revoked".into()));
        }
        if expires <= now_i {
            return Err(crate::core::errors::AppError::Conflict("host_session_expired".into()));
        }
        tx.execute(
            "UPDATE host_sessions
             SET state = 'revoked', revoked_at = ?2, revocation_reason = 'refreshed'
             WHERE session_id = ?1 AND state = 'active'",
            params![parent, now_i],
        )?;
        tx.execute(
            "INSERT INTO host_sessions
                (session_id, profile, gateway_service_id, issuer, subject_did, owner_host_id,
                 client_host_binding_id, host_key_binding_hash, hia_id, scopes_json,
                 parent_session_id, nonce, issued_at, expires_at, state, object_json, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'active', ?15, ?16)",
            params![
                session_for_tx.session_id,
                session_for_tx.profile,
                session_for_tx.gateway_service_id,
                session_for_tx.issuer,
                session_for_tx.subject_did,
                session_for_tx.owner_host_id,
                session_for_tx.client_host_binding_id,
                session_for_tx.host_key_binding_hash,
                session_for_tx.hia_id,
                scopes_json,
                parent,
                session_for_tx.nonce,
                now_i,
                expires_i,
                object_json,
                session_for_tx.signature
            ],
        )?;
        Ok(())
    })
    .await
    .map_err(|e| match e {
        crate::core::errors::AppError::Conflict(code) => ProfileError {
            status: StatusCode::CONFLICT,
            code,
            detail: None,
        },
        crate::core::errors::AppError::NotFound(code) => ProfileError::from_code(code),
        other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
    })?;
    Ok((StatusCode::CREATED, Json(session)))
}

pub async fn revoke_host_session(
    State(state): State<HttpState>,
    Path(session_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ProfileError> {
    let profile = runtime(&state)?;
    let now = crate::core::profile::chain::unix_now() as i64;
    if headers.contains_key(crate::core::profile::client_authority::HOST_SESSION_HEADER) {
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| uri.path().to_string());
        let principal = profile
            .authenticate_session_request(&headers, "POST", &path_and_query, &body)
            .await?;
        if principal.session_id != session_id {
            return Err(ProfileError::from_code("host_owner_mismatch"));
        }
        if !body.is_empty() {
            return Err(ProfileError::from_code("invalid_request")
                .with_detail("SESSION self-revoke takes no body"));
        }
        let owner = principal.owner_host_id.clone();
        let db = profile.db.clone();
        let sid = session_id.clone();
        let revoked_at = db
            .call_tx(move |tx| {
                check_fence_tx(tx, &owner)?;
                tx.execute(
                    "UPDATE host_sessions
                     SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                         revocation_reason = COALESCE(revocation_reason, 'subject_revoke')
                     WHERE session_id = ?1 AND state IN ('active','expired')",
                    params![sid, now],
                )?;
                let revoked: Option<i64> = tx.query_row(
                    "SELECT revoked_at FROM host_sessions WHERE session_id = ?1",
                    params![sid],
                    |r| r.get(0),
                )?;
                Ok(revoked)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
        return Ok(Json(json!({
            "session_id": session_id,
            "state": "revoked",
            "revoked_at": revoked_at,
        })));
    }

    let req: HostSessionRevokeRequest =
        serde_json::from_slice(&body).map_err(|_| ProfileError::from_code("invalid_request"))?;
    let mut payload_value = json!({ "session_id": session_id });
    if let Some(reason) = &req.reason {
        payload_value["reason"] = json!(reason);
    }
    let payload = signing_input(HOST_SESSION_REVOKE_PURPOSE, &payload_value)?;
    let auth = verify_host_request(
        &profile,
        &req.host_key_binding,
        &req.host_execution_proof,
        HOST_SESSION_REVOKE_PURPOSE,
        &payload,
    )
    .await?;
    let session = profile
        .load_host_session(&session_id)
        .await?
        .ok_or_else(|| ProfileError::from_code("host_session_not_found"))?;
    if session.owner_host_id != auth.host_id {
        return Err(ProfileError::from_code("host_owner_mismatch"));
    }
    let _ =
        ensure_host_current_for_hkb(&profile, &auth.host_id, &auth.host_key_binding_hash).await?;
    let host_id = auth.host_id.clone();
    let nonce = auth.proof.nonce.clone();
    let reason = req.reason.clone();
    let session_id_resp = session_id.clone();
    let session_id_tx = session_id.clone();
    let db = profile.db.clone();
    let revoked_at = db
        .call_tx(move |tx| {
            check_fence_tx(tx, &host_id)?;
            consume_host_nonce_tx(tx, &host_id, &nonce, HOST_SESSION_REVOKE_PURPOSE, now)?;
            tx.execute(
                "UPDATE host_sessions
                 SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                     revocation_reason = COALESCE(revocation_reason, ?3)
                 WHERE session_id = ?1",
                params![
                    session_id_tx,
                    now,
                    reason.unwrap_or_else(|| "host_owner_revoke".into())
                ],
            )?;
            let revoked: Option<i64> = tx.query_row(
                "SELECT revoked_at FROM host_sessions WHERE session_id = ?1",
                params![session_id_tx],
                |r| r.get(0),
            )?;
            Ok(revoked)
        })
        .await
        .map_err(|e| match e {
            crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
            other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
        })?;
    Ok(Json(json!({
        "session_id": session_id_resp,
        "state": "revoked",
        "revoked_at": revoked_at,
    })))
}

// ── GatewayAddressEvidence ─────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct ExternalEvidenceRow {
    _email: String,
    owner_host_id: Option<String>,
    host_id: String,
    address_host_binding_hash: String,
    email_binding_anchor_id: String,
    email_binding_vc_json: Option<String>,
    valid_until: i64,
    state: String,
    mail_signing_did: String,
    key_agreement_public_key: String,
}

#[derive(Debug, Clone)]
struct ExternalAddressHostBindingRow {
    owner_host_id: Option<String>,
    email: String,
    host_id: String,
    claims_json: String,
    issuer_did: String,
    state: String,
    binding_kind: String,
    valid_until: Option<i64>,
}

pub async fn issue_address_evidence(
    State(state): State<HttpState>,
    ClosedJson(req): ClosedJson<GatewayAddressEvidenceRequest>,
) -> Result<Json<GatewayAddressEvidence>, ProfileError> {
    let profile = runtime(&state)?;
    let env_factory = &state.factories.email.env_factory;
    let address = req.address.trim().to_ascii_lowercase();
    if address != req.address || !address.contains('@') {
        return Err(ProfileError::from_code("invalid_request")
            .with_detail("address must be a canonical lowercase bare addr-spec"));
    }
    // Internal/Gateway-hosted addresses never produce evidence.
    let internal = env_factory
        .db
        .get_domain_addr_meta(&address)
        .await
        .map_err(ProfileError::from)?
        .is_some()
        || env_factory
            .resolve_domain_from_address(&address)
            .await
            .ok()
            .flatten()
            .is_some()
        || env_factory
            .db
            .get_aimail_client_address(&address)
            .await
            .map_err(ProfileError::from)?
            .is_some();
    if internal {
        return Err(ProfileError::from_code("address_not_external"));
    }
    if req.nonce.len() != 64
        || !req
            .nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(ProfileError::from_code("invalid_request"));
    }
    let mut payload_value = value_without(&req, &["host_key_binding", "host_execution_proof"])?;
    // Keep only the request fields documented in 04 §7.4.
    if let Some(obj) = payload_value.as_object_mut() {
        for key in ["host_key_binding", "host_execution_proof"] {
            obj.remove(key);
        }
    }
    let payload = signing_input(ADDRESS_EVIDENCE_PURPOSE, &payload_value)?;
    let auth = verify_host_request(
        &profile,
        &req.host_key_binding,
        &req.host_execution_proof,
        ADDRESS_EVIDENCE_PURPOSE,
        &payload,
    )
    .await?;
    let ext = load_external_evidence_row(&profile, &address).await?;
    let Some(ext) = ext else {
        return Err(ProfileError::from_code("address_binding_not_current"));
    };
    if ext.state != "active" {
        return Err(ProfileError::from_code("address_binding_not_current"));
    }
    if ext.owner_host_id.as_deref() != Some(auth.host_id.as_str()) || ext.host_id != auth.host_id {
        return Err(ProfileError::from_code("address_not_owned"));
    }
    if ext.address_host_binding_hash != req.address_host_binding_hash
        || ext.email_binding_anchor_id != req.email_binding_anchor_id
    {
        return Err(ProfileError::from_code("address_binding_not_current"));
    }
    let lifecycle =
        ensure_host_current_for_hkb(&profile, &auth.host_id, &auth.host_key_binding_hash).await?;
    let ahb = load_external_address_host_binding(&profile, &req.address_host_binding_hash)
        .await?
        .ok_or_else(|| ProfileError::from_code("address_binding_not_current"))?;
    if ahb.state != "active" || ahb.binding_kind != "external_address" {
        return Err(ProfileError::from_code("address_binding_not_current"));
    }
    if ahb.owner_host_id.as_deref() != Some(auth.host_id.as_str())
        || ahb.host_id != auth.host_id
        || ahb.email != address
    {
        return Err(ProfileError::from_code("address_not_owned"));
    }
    let claims: HostBindingClaims = serde_json::from_str(&ahb.claims_json)
        .map_err(|_| ProfileError::from_code("address_binding_not_current"))?;
    claims
        .validate()
        .map_err(|_| ProfileError::from_code("address_binding_not_current"))?;
    if claims.issuer != ahb.issuer_did
        || claims.subject_kind != "address"
        || claims.subject_id != address
        || claims.host_id != auth.host_id
        || claims.initial_host_key_binding_hash != lifecycle.host_key_binding_hash
        || claims.role.is_some()
        || claims.scope.is_some()
        || claims.workspace.is_some()
        || claims.binding_state != HostBindingState::Active
    {
        return Err(ProfileError::from_code("address_binding_not_current"));
    }
    let claims_hash = claims
        .binding_hash()
        .map_err(|_| ProfileError::from_code("address_binding_not_current"))?;
    if claims_hash != req.address_host_binding_hash {
        return Err(ProfileError::from_code("address_binding_not_current"));
    }
    if let Some(valid_until) = ahb.valid_until {
        if valid_until <= crate::core::profile::chain::unix_now() as i64 {
            return Err(ProfileError::from_code("address_binding_not_current"));
        }
    }
    profile.reconcile_gateway_issuer_rotation().await?;
    let current = post_check_issuer(&profile, &auth.host_id, &[]).await?;
    if claims.issuer != current.key_did {
        return Err(ProfileError::from_code("address_binding_not_current")
            .with_detail("AddressHostBinding issuer is not the current Gateway service_issuer"));
    }

    // EmailBinding anchor + VC currentness via the separate AnchorProof roots.
    let vc_json = ext
        .email_binding_vc_json
        .as_deref()
        .ok_or_else(|| ProfileError::from_code("email_binding_not_current"))?;
    let vc: chain_sdk::did_sdk::VerifiableCredential = serde_json::from_str(vc_json)
        .map_err(|_| ProfileError::from_code("email_binding_not_current"))?;
    let vc_hash = format!(
        "blake2b:{}",
        did_sdk::vc_hash(&vc).map_err(|_| ProfileError::from_code("email_binding_not_current"))?
    );
    if vc_hash != req.email_binding_vc_hash || vc_hash != format_vc_hash(&vc)? {
        return Err(ProfileError::from_code("email_binding_not_current"));
    }
    let vc_issuer = vc.issuer.clone();
    let proof = vc
        .proof
        .as_ref()
        .ok_or_else(|| ProfileError::from_code("email_binding_not_current"))?;
    let did_key_public = did_sdk::keyvault_core::crypto::decode_did_key_pubkey(&current.key_did)
        .map_err(|_| ProfileError::from_code("gateway_issuer_unavailable"))?;
    did_sdk::service_v2::verify_vc_issuer_signature(&vc, &did_key_public)
        .map_err(|_| ProfileError::from_code("email_binding_not_current"))?;
    let issuer_ok = vc_issuer == current.key_did
        || (vc_issuer == current.gateway_service_id
            && proof.verification_method == current.verification_method);
    if !issuer_ok {
        return Err(ProfileError::from_code("email_binding_not_current")
            .with_detail("EmailBindingVC issuer is not the current Gateway issuer"));
    }
    let subject = vc
        .credential_subject
        .as_object()
        .ok_or_else(|| ProfileError::from_code("email_binding_not_current"))?;
    let vc_anchor_id = vc
        .credential_status
        .as_ref()
        .and_then(|s| s.get("anchorId"))
        .and_then(Value::as_str);
    if vc_anchor_id != Some(ext.email_binding_anchor_id.as_str())
        || subject.get("email").and_then(Value::as_str) != Some(address.as_str())
        || subject.get("id").and_then(Value::as_str) != Some(ext.mail_signing_did.as_str())
        || subject.get("subject_host").and_then(Value::as_str) != Some(auth.host_id.as_str())
        || subject.get("profile").and_then(Value::as_str)
            != Some(chain_sdk::did_sdk::EMAIL_BINDING_VC_PROFILE)
    {
        return Err(ProfileError::from_code("email_binding_not_current"));
    }
    let anchor_nonce = fresh_nonce64();
    let anchor = profile
        .reader
        .anchor_attestation(&ext.email_binding_anchor_id, &anchor_nonce)
        .await
        .map_err(|e| match e {
            ChainReadError::Invalid(v) => {
                ProfileError::from_code("anchor_attestation_invalid").with_detail(v)
            }
            ChainReadError::RootsUnavailable(v) => {
                ProfileError::from_code("chain_owner_anchor_proof_roots_unavailable").with_detail(v)
            }
            other => ProfileError::from_code("anchor_attestation_unavailable")
                .with_detail(other.to_string()),
        })?;
    let now = crate::core::profile::chain::unix_now();
    if anchor.anchor_id != ext.email_binding_anchor_id
        || anchor.anchor_type != AnchorType::EmailBinding
        || anchor.revoked
        || (anchor.valid_until != 0 && now >= anchor.valid_until)
        || anchor.issuer_did != vc_issuer
        || anchor.subject_host.as_deref() != Some(auth.host_id.as_str())
        || anchor.service_id.as_deref() != Some(current.gateway_service_id.as_str())
    {
        return Err(ProfileError::from_code("email_binding_not_current"));
    }
    let expected_payload = crate::core::did::email_binding_preimage(
        &ext.mail_signing_did,
        &address,
        &anchor.issuer_did,
        &ext.key_agreement_public_key,
    )
    .map_err(|_| ProfileError::from_code("email_binding_not_current"))?;
    if anchor.payload_hash != crate::core::did::payload_hash(&expected_payload)
        || !matches!(anchor.subject, Some(AnchorSubject::Email(ref e)) if e.eq_ignore_ascii_case(&address))
    {
        return Err(ProfileError::from_code("email_binding_not_current"));
    }
    if anchor.valid_until == 0 || anchor.valid_until <= now {
        return Err(ProfileError::from_code("email_binding_not_current"));
    }
    if ext.valid_until as u64 != anchor.valid_until {
        return Err(ProfileError::from_code("email_binding_not_current"));
    }

    // Consume the HOST proof nonce in a fence-checking durable transaction and recheck the fence
    // before signing. If rotation races us the current-key check inside sign_current_payload's
    // caller (below) fails closed by comparing the returned issuer.
    profile
        .consume_host_proof_nonce(&auth.host_id, &auth.proof.nonce, ADDRESS_EVIDENCE_PURPOSE)
        .await?;
    let current = profile.ensure_issuer_current().await?;
    if current.key_did != claims.issuer {
        return Err(ProfileError::from_code("address_binding_not_current"));
    }
    let host_authority = profile
        .host_authority
        .as_ref()
        .ok_or_else(|| ProfileError::from_code("gateway_issuer_unavailable"))?;
    if claims.issuer_host != host_authority.host_ref() {
        return Err(ProfileError::from_code("address_binding_not_current"));
    }
    let issued_at = crate::core::profile::chain::unix_now();
    let expires_at = issued_at + profile.evidence_ttl_secs;
    let mut evidence = GatewayAddressEvidence {
        profile: "aimail.gateway-address-evidence/v1".into(),
        gateway_service_id: current.gateway_service_id.clone(),
        signer: current.key_did.clone(),
        address_kind: GatewayAddressKind::External,
        address: address.clone(),
        owner_host_id: auth.host_id.clone(),
        address_host_binding_claims: claims,
        address_host_binding_hash: req.address_host_binding_hash.clone(),
        email_binding_anchor_id: ext.email_binding_anchor_id.clone(),
        email_binding_vc_hash: vc_hash,
        email_binding_state: GatewayEmailBindingState::Active,
        email_binding_valid_until: anchor.valid_until,
        host_lifecycle: GatewayHostLifecycleObservation {
            host_id: auth.host_id.clone(),
            host_key_binding_hash: lifecycle.host_key_binding_hash.clone(),
            hia_id: lifecycle.hia_id.clone(),
            host_claim_state: HostClaimState::Active,
            hia_state: HiaState::Active,
            state_version: lifecycle.state_version,
            audit_id: lifecycle.audit_id,
        },
        nonce: req.nonce.clone(),
        issued_at,
        expires_at,
        signature: "00".repeat(64),
    };
    let input = evidence.signing_input().map_err(|e| {
        ProfileError::from_code("invalid_address_evidence").with_detail(e.to_string())
    })?;
    let signature = sign_current_payload(&profile, &input).await?;
    evidence.signature = signature;
    evidence.validate().map_err(|e| {
        ProfileError::from_code("invalid_address_evidence").with_detail(e.to_string())
    })?;
    Ok(Json(evidence))
}

fn format_vc_hash(vc: &chain_sdk::did_sdk::VerifiableCredential) -> Result<String, ProfileError> {
    Ok(format!(
        "blake2b:{}",
        did_sdk::vc_hash(vc).map_err(|_| ProfileError::from_code("email_binding_not_current"))?
    ))
}

async fn load_external_evidence_row(
    profile: &ProfileRuntime,
    address: &str,
) -> Result<Option<ExternalEvidenceRow>, ProfileError> {
    let address = address.to_string();
    profile
        .db
        .call(move |conn| {
            conn.query_row(
                "SELECT email_address, owner_host_id, host_id, address_host_binding_hash,
                        email_binding_anchor_id, email_binding_vc_json, valid_until, state,
                        mail_signing_did, key_agreement_public_key
                 FROM external_address_bindings WHERE lower(email_address) = lower(?1)
                 ORDER BY version DESC LIMIT 1",
                params![address],
                |r| {
                    Ok(ExternalEvidenceRow {
                        _email: r.get(0)?,
                        owner_host_id: r.get(1)?,
                        host_id: r.get(2)?,
                        address_host_binding_hash: r.get(3)?,
                        email_binding_anchor_id: r.get(4)?,
                        email_binding_vc_json: r.get(5)?,
                        valid_until: r.get(6)?,
                        state: r.get(7)?,
                        mail_signing_did: r.get(8)?,
                        key_agreement_public_key: r.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
}

async fn load_external_address_host_binding(
    profile: &ProfileRuntime,
    binding_hash: &str,
) -> Result<Option<ExternalAddressHostBindingRow>, ProfileError> {
    let hash = binding_hash.to_string();
    profile
        .db
        .call(move |conn| {
            conn.query_row(
                "SELECT owner_host_id, email_address, host_id, claims_json, issuer_did, state,
                        binding_kind, valid_until
                 FROM address_host_bindings WHERE binding_hash = ?1",
                params![hash],
                |r| {
                    Ok(ExternalAddressHostBindingRow {
                        owner_host_id: r.get(0)?,
                        email: r.get(1)?,
                        host_id: r.get(2)?,
                        claims_json: r.get(3)?,
                        issuer_did: r.get(4)?,
                        state: r.get(5)?,
                        binding_kind: r.get(6)?,
                        valid_until: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
}

// ── transaction helpers ────────────────────────────────────────────────────

fn check_fence_tx(
    tx: &rusqlite::Transaction<'_>,
    host_id: &str,
) -> crate::core::errors::AppResult<()> {
    let fenced: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM host_retirements WHERE host_id = ?1",
            params![host_id],
            |r| r.get(0),
        )
        .optional()?;
    if fenced.is_some() {
        return Err(crate::core::errors::AppError::Conflict(
            "host_retired".into(),
        ));
    }
    Ok(())
}

fn consume_host_nonce_tx(
    tx: &rusqlite::Transaction<'_>,
    host_id: &str,
    nonce: &str,
    purpose: &str,
    now: i64,
) -> crate::core::errors::AppResult<()> {
    tx.execute(
        "DELETE FROM host_proof_nonces WHERE expires_at <= ?1",
        params![now],
    )?;
    let existing: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM host_proof_nonces WHERE host_id = ?1 AND nonce = ?2",
            params![host_id, nonce],
            |r| r.get(0),
        )
        .optional()?;
    if existing.is_some() {
        return Err(crate::core::errors::AppError::Conflict(
            "host_proof_replayed".into(),
        ));
    }
    tx.execute(
        "INSERT INTO host_proof_nonces (host_id, nonce, purpose, expires_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![host_id, nonce, purpose, now + 900],
    )?;
    Ok(())
}

fn map_issue_db_error(error: crate::core::errors::AppError) -> ProfileError {
    match error {
        crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
        crate::core::errors::AppError::Database(rusqlite::Error::SqliteFailure(_, Some(msg)))
            if msg.contains("UNIQUE")
                || msg.contains("client_host_bindings.client_did")
                || msg.contains("one_active") =>
        {
            ProfileError::from_code("client_host_binding_already_active")
        }
        other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
    }
}
