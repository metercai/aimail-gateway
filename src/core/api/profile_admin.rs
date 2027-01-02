//! Frozen 04 ADMIN routes: retirement fence/cleanup, client binding/session admin and mailbox
//! provisioning/reset. Every write is platform-admin only and uses the local durable tables.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::core::api::types::HttpState;
use crate::core::authz::Principal;
use crate::core::profile::host_lifecycle::{audit_tx, FenceRecord};
use crate::core::profile::types::{ProfileError, CLIENT_BINDING_MAX_VALIDITY_SECS};
use crate::core::profile::ProfileRuntime;

fn require_platform(principal: &Principal) -> Result<(), ProfileError> {
    if !crate::core::api::auth::is_platform_admin_scope(principal) {
        return Err(ProfileError {
            status: StatusCode::FORBIDDEN,
            code: "platform_scope_required".into(),
            detail: Some("platform-admin scope is required".into()),
        });
    }
    Ok(())
}

fn actor(principal: &Principal) -> String {
    principal
        .id
        .map(|id| format!("api-key:{id}"))
        .unwrap_or_else(|| principal.email_address.clone())
}

async fn audit_admin_request(
    profile: &ProfileRuntime,
    host_id: &str,
    event: &str,
    principal: &Principal,
    reason: Option<&str>,
) -> Result<(), ProfileError> {
    let actor = actor(principal);
    let host = host_id.to_string();
    let event = event.to_string();
    let reason = reason.map(ToString::to_string);
    let now = crate::core::profile::chain::unix_now() as i64;
    profile
        .db
        .call_tx(move |tx| {
            audit_tx(
                tx,
                &host,
                &event,
                "admin",
                &actor,
                Some(json!({ "reason": reason })),
                now,
            )?;
            Ok(())
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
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

fn reason_required(raw: Option<&str>) -> Result<String, ProfileError> {
    let reason = raw.unwrap_or("").trim();
    if reason.is_empty() {
        return Err(ProfileError::from_code("invalid_request").with_detail("reason is required"));
    }
    if reason.len() > 512 {
        return Err(ProfileError::from_code("invalid_request").with_detail("reason is too long"));
    }
    Ok(reason.to_string())
}

fn valid_host_id(host_id: &str) -> bool {
    chain_sdk::resolve_did_key(host_id).is_ok()
}

fn validate_address(address: &str) -> Result<String, ProfileError> {
    let value = address.trim();
    if !value.contains('@') || value != value.to_ascii_lowercase() {
        return Err(ProfileError::from_code("invalid_request")
            .with_detail("address must be lowercase bare addr-spec"));
    }
    Ok(value.to_string())
}

fn deserialize_optional_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = Option::<T>::deserialize(deserializer)?;
    if value.is_none() {
        return Err(serde::de::Error::custom(
            "optional field must be omitted, not null",
        ));
    }
    Ok(value)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostPollRequest {
    #[serde(default, deserialize_with = "deserialize_optional_present")]
    host_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_present")]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionalReasonRequest {
    #[serde(default, deserialize_with = "deserialize_optional_present")]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationPushRequest {
    host_retirement_attestation: did_sdk::host_lifecycle::HostRetirementAttestation,
    #[serde(default, deserialize_with = "deserialize_optional_present")]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminRevokeRequest {
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MailboxProvisionRequest {
    owner_host_id: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MailboxResetRequest {
    reason: String,
    expected_generation: i64,
    #[serde(default, deserialize_with = "deserialize_optional_present")]
    new_owner_host_id: Option<String>,
}

fn parse_optional<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<Option<T>, ProfileError> {
    if body.is_empty() {
        return Ok(None);
    }
    let value: Value =
        serde_json::from_slice(body).map_err(|_| ProfileError::from_code("invalid_request"))?;
    if value.as_object().is_some_and(|o| o.is_empty()) {
        return Ok(None);
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(|_| ProfileError::from_code("invalid_request"))
}

async fn get_fence_json(profile: &ProfileRuntime, host_id: &str) -> Result<Value, ProfileError> {
    Ok(match profile.get_fence(host_id).await? {
        Some(fence) => fence_json(&fence),
        None => json!({ "host_id": host_id, "fenced": false }),
    })
}

fn fence_json(fence: &FenceRecord) -> Value {
    json!({
        "host_id": fence.host_id,
        "fenced": true,
        "retirement_id": fence.retirement_id,
        "retired_at": fence.retired_at,
        "hia_id": fence.hia_id,
        "hia_state": fence.hia_state,
        "attestation_state": fence.attestation_state,
        "attestation_json": fence.attestation_json,
        "retirement_state_version": fence.retirement_state_version,
        "retirement_audit_id": fence.retirement_audit_id,
        "fence_state_version": fence.fence_state_version,
        "fence_audit_id": fence.fence_audit_id,
        "host_key_binding_hash": fence.host_key_binding_hash,
        "first_fenced_at": fence.first_fenced_at,
        "updated_at": fence.updated_at,
    })
}

async fn cleanup_job_json(
    profile: &ProfileRuntime,
    host_id: &str,
) -> Result<Option<Value>, ProfileError> {
    let host_id = host_id.to_string();
    profile
        .db
        .call(move |conn| {
            let row: Option<Value> = conn
                .query_row(
                    "SELECT host_id, state, phase, attempts, next_attempt_at, lease_owner,
                            lease_expires_at, last_error_code, last_error_detail,
                            mailbox_reset_required, created_at, updated_at, completed_at
                     FROM host_cleanup_jobs WHERE host_id = ?1",
                    params![host_id],
                    |r| {
                        Ok(json!({
                            "host_id": r.get::<_, String>(0)?,
                            "state": r.get::<_, String>(1)?,
                            "phase": r.get::<_, String>(2)?,
                            "attempts": r.get::<_, i64>(3)?,
                            "next_attempt_at": r.get::<_, Option<i64>>(4)?,
                            "lease_owner": r.get::<_, Option<String>>(5)?,
                            "lease_expires_at": r.get::<_, Option<i64>>(6)?,
                            "last_error_code": r.get::<_, Option<String>>(7)?,
                            "last_error_detail": r.get::<_, Option<String>>(8)?,
                            "mailbox_reset_required": r.get::<_, i64>(9)? != 0,
                            "created_at": r.get::<_, i64>(10)?,
                            "updated_at": r.get::<_, i64>(11)?,
                            "completed_at": r.get::<_, Option<i64>>(12)?,
                        }))
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
}

pub async fn get_host_retirement(
    State(state): State<HttpState>,
    principal: Principal,
    Path(host_id): Path<String>,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    if !valid_host_id(&host_id) {
        return Err(ProfileError::from_code("invalid_request"));
    }
    let profile = runtime(&state)?;
    Ok(Json(get_fence_json(&profile, &host_id).await?))
}

pub async fn poll_host_retirements(
    State(state): State<HttpState>,
    principal: Principal,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ProfileError> {
    require_platform(&principal)?;
    let request: Option<HostPollRequest> = parse_optional(&body)?;
    let profile = runtime(&state)?;
    let host_scope = request.as_ref().and_then(|r| r.host_id.clone());
    let reason = request
        .as_ref()
        .and_then(|r| r.reason.as_deref())
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .map(ToString::to_string);
    if let Some(host_id) = host_scope {
        if !valid_host_id(&host_id) {
            return Err(ProfileError::from_code("invalid_request"));
        }
        audit_admin_request(
            &profile,
            &host_id,
            "admin_host_poll_requested",
            &principal,
            reason.as_deref(),
        )
        .await?;
        let runtime = profile.clone();
        let target = host_id.clone();
        tokio::spawn(async move {
            if let Err(error) = runtime.poll_host(&target).await {
                tracing::warn!(operation = "profile_admin_poll_failed", host_id = %target, error = %error);
            }
        });
        Ok((
            StatusCode::ACCEPTED,
            Json(json!({ "accepted": true, "scope": "host", "host_id": host_id })),
        ))
    } else {
        audit_admin_request(
            &profile,
            "*",
            "admin_host_poll_requested",
            &principal,
            reason.as_deref(),
        )
        .await?;
        let runtime = profile.clone();
        tokio::spawn(async move {
            if let Err(error) = runtime.poll_owned_hosts().await {
                tracing::warn!(operation = "profile_admin_poll_all_failed", error = %error);
            }
        });
        Ok((
            StatusCode::ACCEPTED,
            Json(json!({ "accepted": true, "scope": "owned_hosts" })),
        ))
    }
}

pub async fn push_host_retirement_attestation(
    State(state): State<HttpState>,
    principal: Principal,
    body: Bytes,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    let request: AttestationPushRequest =
        serde_json::from_slice(&body).map_err(|_| ProfileError::from_code("invalid_request"))?;
    let profile = runtime(&state)?;
    let leaf = request.host_retirement_attestation;
    let host_id = leaf.host_id.clone();
    let reason = request
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .map(ToString::to_string);
    let actor = actor(&principal);
    audit_admin_request(
        &profile,
        &host_id,
        "admin_host_retirement_attestation_push",
        &principal,
        reason.as_deref(),
    )
    .await?;
    let (applied, fence_state_version) = profile
        .apply_retirement_leaf_with_actor(&leaf, "admin", &actor, reason.as_deref())
        .await?;
    // Pull fresh lifecycle/attestation; a transient chain failure does not unwind the durable
    // fence push, but it leaves cleanup to the worker retry.
    if let Err(error) = profile.poll_host(&host_id).await {
        tracing::warn!(operation = "profile_attestation_push_poll_failed", host_id = %host_id, error = %error);
    }
    let cleanup = cleanup_job_json(&profile, &host_id).await?;
    let cleanup_state = cleanup
        .as_ref()
        .and_then(|v| v.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_string();
    let mut response = json!({
        "accepted": true,
        "applied": applied,
        "fence_state_version": fence_state_version,
        "cleanup_state": cleanup_state,
    });
    if !applied {
        response["reason"] = json!("already_applied_or_stale");
    }
    Ok(Json(response))
}

pub async fn get_host_cleanup(
    State(state): State<HttpState>,
    principal: Principal,
    Path(host_id): Path<String>,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    if !valid_host_id(&host_id) {
        return Err(ProfileError::from_code("invalid_request"));
    }
    let profile = runtime(&state)?;
    if profile.get_fence(&host_id).await?.is_none() {
        return Err(ProfileError::from_code("host_retirement_not_found"));
    }
    let job = cleanup_job_json(&profile, &host_id).await?;
    Ok(Json(job.unwrap_or_else(
        || json!({ "host_id": host_id, "state": "none" }),
    )))
}

pub async fn retry_host_cleanup(
    State(state): State<HttpState>,
    principal: Principal,
    Path(host_id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ProfileError> {
    require_platform(&principal)?;
    if !valid_host_id(&host_id) {
        return Err(ProfileError::from_code("invalid_request"));
    }
    let request: Option<OptionalReasonRequest> = parse_optional(&body)?;
    let reason = request.and_then(|r| r.reason);
    let profile = runtime(&state)?;
    if profile.get_fence(&host_id).await?.is_none() {
        return Err(ProfileError::from_code("host_retirement_not_found"));
    }
    let host = host_id.clone();
    let actor = actor(&principal);
    let now = crate::core::profile::chain::unix_now() as i64;
    let requeued = profile
        .db
        .call_tx(move |tx| {
            let state: Option<String> = tx
                .query_row(
                    "SELECT state FROM host_cleanup_jobs WHERE host_id = ?1",
                    params![host],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(state) = state else { return Ok(false) };
            if state == "blocked" {
                return Err(crate::core::errors::AppError::Conflict(
                    "host_cleanup_blocked".into(),
                ));
            }
            tx.execute(
                "UPDATE host_cleanup_jobs
                 SET state = 'pending', next_attempt_at = ?2, lease_owner = NULL,
                     lease_expires_at = NULL, updated_at = ?2
                 WHERE host_id = ?1",
                params![host, now],
            )?;
            audit_tx(
                tx,
                &host,
                "cleanup_retry_requested",
                "admin",
                &actor,
                Some(json!({ "reason": reason })),
                now,
            )?;
            Ok(true)
        })
        .await
        .map_err(|e| match e {
            crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
            other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
        })?;
    if requeued {
        let runtime = profile.clone();
        let target = host_id.clone();
        tokio::spawn(async move {
            let _ = runtime.poll_host(&target).await;
        });
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "accepted": true, "requeued": requeued })),
    ))
}

pub async fn rescan_host_cleanup(
    State(state): State<HttpState>,
    principal: Principal,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ProfileError> {
    require_platform(&principal)?;
    let request: Option<OptionalReasonRequest> = parse_optional(&body)?;
    let reason = request
        .as_ref()
        .and_then(|r| r.reason.as_deref())
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .map(ToString::to_string);
    let profile = runtime(&state)?;
    audit_admin_request(
        &profile,
        "*",
        "admin_cleanup_rescan_requested",
        &principal,
        reason.as_deref(),
    )
    .await?;
    let runtime = profile.clone();
    tokio::spawn(async move {
        if let Err(error) = runtime.poll_owned_hosts().await {
            tracing::warn!(operation = "profile_admin_rescan_poll_failed", error = %error);
        }
        if let Err(error) = runtime.rescan_cleanup_jobs().await {
            tracing::warn!(operation = "profile_admin_rescan_failed", error = %error);
        }
        for _ in 0..64 {
            match runtime.process_cleanup_jobs_once().await {
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "accepted": true, "rescan": true })),
    ))
}

// ── Admin client-binding / session status and revocation ───────────────────

async fn client_binding_status(
    profile: &ProfileRuntime,
    binding_id: &str,
) -> Result<Value, ProfileError> {
    let id = binding_id.to_string();
    profile
        .db
        .call(move |conn| {
            let row = conn
                .query_row(
                    "SELECT binding_id, state, owner_host_id, client_did, issuer, scopes_json,
                            issued_at, valid_from, valid_until, revoked_at, revocation_reason,
                            gateway_service_id, host_key_binding_hash, hia_id, purpose
                     FROM client_host_bindings WHERE binding_id = ?1",
                    params![id],
                    |r| {
                        let scopes: String = r.get(5)?;
                        Ok(json!({
                            "binding_id": r.get::<_, String>(0)?,
                            "state": r.get::<_, String>(1)?,
                            "owner_host_id": r.get::<_, String>(2)?,
                            "client_did": r.get::<_, String>(3)?,
                            "issuer": r.get::<_, String>(4)?,
                            "scopes": serde_json::from_str::<Value>(&scopes).unwrap_or(Value::Null),
                            "issued_at": r.get::<_, i64>(6)?,
                            "valid_from": r.get::<_, i64>(7)?,
                            "valid_until": r.get::<_, i64>(8)?,
                            "revoked_at": r.get::<_, Option<i64>>(9)?,
                            "revocation_reason": r.get::<_, Option<String>>(10)?,
                            "gateway_service_id": r.get::<_, String>(11)?,
                            "host_key_binding_hash": r.get::<_, String>(12)?,
                            "hia_id": r.get::<_, String>(13)?,
                            "purpose": r.get::<_, String>(14)?,
                        }))
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?
        .ok_or_else(|| ProfileError::from_code("client_host_binding_not_found"))
}

async fn host_session_status(
    profile: &ProfileRuntime,
    session_id: &str,
) -> Result<Value, ProfileError> {
    let id = session_id.to_string();
    profile
        .db
        .call(move |conn| {
            let row = conn
                .query_row(
                    "SELECT session_id, state, subject_did, owner_host_id, client_host_binding_id,
                            issuer, scopes_json, issued_at, expires_at, revoked_at,
                            revocation_reason, gateway_service_id, host_key_binding_hash, hia_id,
                            parent_session_id
                     FROM host_sessions WHERE session_id = ?1",
                    params![id],
                    |r| {
                        let scopes: String = r.get(6)?;
                        Ok(json!({
                            "session_id": r.get::<_, String>(0)?,
                            "state": r.get::<_, String>(1)?,
                            "subject_did": r.get::<_, String>(2)?,
                            "owner_host_id": r.get::<_, String>(3)?,
                            "client_host_binding_id": r.get::<_, String>(4)?,
                            "issuer": r.get::<_, String>(5)?,
                            "scopes": serde_json::from_str::<Value>(&scopes).unwrap_or(Value::Null),
                            "issued_at": r.get::<_, i64>(7)?,
                            "expires_at": r.get::<_, i64>(8)?,
                            "revoked_at": r.get::<_, Option<i64>>(9)?,
                            "revocation_reason": r.get::<_, Option<String>>(10)?,
                            "gateway_service_id": r.get::<_, String>(11)?,
                            "host_key_binding_hash": r.get::<_, String>(12)?,
                            "hia_id": r.get::<_, String>(13)?,
                            "parent_session_id": r.get::<_, Option<String>>(14)?,
                        }))
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?
        .ok_or_else(|| ProfileError::from_code("host_session_not_found"))
}

pub async fn get_admin_client_binding(
    State(state): State<HttpState>,
    principal: Principal,
    Path(binding_id): Path<String>,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    let profile = runtime(&state)?;
    Ok(Json(client_binding_status(&profile, &binding_id).await?))
}

pub async fn revoke_admin_client_binding(
    State(state): State<HttpState>,
    principal: Principal,
    Path(binding_id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    let request: AdminRevokeRequest =
        serde_json::from_slice(&body).map_err(|_| ProfileError::from_code("invalid_request"))?;
    let reason = reason_required(Some(&request.reason))?;
    let profile = runtime(&state)?;
    let binding = profile
        .load_client_binding(&binding_id)
        .await?
        .ok_or_else(|| ProfileError::from_code("client_host_binding_not_found"))?;
    let actor = actor(&principal);
    let now = crate::core::profile::chain::unix_now() as i64;
    let id = binding_id.clone();
    profile
        .db
        .call_tx(move |tx| {
            tx.execute(
                "UPDATE client_host_bindings
                 SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                     revocation_reason = COALESCE(revocation_reason, ?3)
                 WHERE binding_id = ?1",
                params![id, now, reason],
            )?;
            tx.execute(
                "UPDATE host_sessions
                 SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                     revocation_reason = COALESCE(revocation_reason, 'client_host_binding_revoked')
                 WHERE client_host_binding_id = ?1 AND state IN ('active','expired')",
                params![id, now],
            )?;
            audit_tx(
                tx,
                &binding.owner_host_id,
                "admin_client_host_binding_revoke",
                "admin",
                &actor,
                Some(json!({ "binding_id": binding.binding_id, "reason": reason })),
                now,
            )?;
            Ok(())
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
    let status = client_binding_status(&profile, &binding_id).await?;
    Ok(Json(status))
}

pub async fn get_admin_host_session(
    State(state): State<HttpState>,
    principal: Principal,
    Path(session_id): Path<String>,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    let profile = runtime(&state)?;
    Ok(Json(host_session_status(&profile, &session_id).await?))
}

pub async fn revoke_admin_host_session(
    State(state): State<HttpState>,
    principal: Principal,
    Path(session_id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    let request: AdminRevokeRequest =
        serde_json::from_slice(&body).map_err(|_| ProfileError::from_code("invalid_request"))?;
    let reason = reason_required(Some(&request.reason))?;
    let profile = runtime(&state)?;
    let session = profile
        .load_host_session(&session_id)
        .await?
        .ok_or_else(|| ProfileError::from_code("host_session_not_found"))?;
    let actor = actor(&principal);
    let now = crate::core::profile::chain::unix_now() as i64;
    let id = session_id.clone();
    profile
        .db
        .call_tx(move |tx| {
            tx.execute(
                "UPDATE host_sessions
                 SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                     revocation_reason = COALESCE(revocation_reason, ?3)
                 WHERE session_id = ?1",
                params![id, now, reason],
            )?;
            audit_tx(
                tx,
                &session.owner_host_id,
                "admin_host_session_revoke",
                "admin",
                &actor,
                Some(json!({ "session_id": session.session_id, "reason": reason })),
                now,
            )?;
            Ok(())
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
    Ok(Json(host_session_status(&profile, &session_id).await?))
}

// ── Mailbox status/provision/reset ────────────────────────────────────────

#[derive(Debug, Clone)]
struct MailboxRow {
    email_address: String,
    system_id: String,
    holder_host_id: String,
    owner_host_id: Option<String>,
    quarantine_owner_host_id: Option<String>,
    mailbox_generation: i64,
    mailbox_state: String,
    mailbox_reset_required: bool,
    workspace_binding: String,
    _valid_until: Option<String>,
}

impl MailboxRow {
    /// Effective retired/current owner used only for reset gating and cleanup-status display.
    /// It never makes a quarantined mailbox current-owned: owner_host_id remains NULL.
    fn reset_old_owner(&self) -> Option<&str> {
        self.owner_host_id
            .as_deref()
            .or(self.quarantine_owner_host_id.as_deref())
    }
}

async fn load_mailbox_row(
    profile: &ProfileRuntime,
    address: &str,
) -> Result<Option<MailboxRow>, ProfileError> {
    let address = address.to_string();
    profile
        .db
        .call(move |conn| {
            conn.query_row(
                "SELECT email_address, system_id, holder_host_id, owner_host_id,
                        mailbox_generation, mailbox_state, mailbox_reset_required,
                        workspace_binding, valid_until, quarantine_owner_host_id
                 FROM address_workspace_binding WHERE lower(email_address) = lower(?1)",
                params![address],
                |r| {
                    Ok(MailboxRow {
                        email_address: r.get(0)?,
                        system_id: r.get(1)?,
                        holder_host_id: r.get(2)?,
                        owner_host_id: r.get(3)?,
                        quarantine_owner_host_id: r.get(9)?,
                        mailbox_generation: r.get(4)?,
                        mailbox_state: r.get(5)?,
                        mailbox_reset_required: r.get::<_, i64>(6)? != 0,
                        workspace_binding: r.get(7)?,
                        _valid_until: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
}

async fn cleanup_state_for_owner(
    profile: &ProfileRuntime,
    owner: Option<&str>,
) -> Result<String, ProfileError> {
    let Some(owner) = owner else {
        return Ok("none".into());
    };
    let owner = owner.to_string();
    let state: Option<String> = profile
        .db
        .call(move |conn| {
            conn.query_row(
                "SELECT state FROM host_cleanup_jobs WHERE host_id = ?1",
                params![owner],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
        })
        .await
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
    Ok(state.unwrap_or_else(|| "none".into()))
}

fn mailbox_json(row: &MailboxRow, cleanup_state: &str) -> Value {
    json!({
        "address": row.email_address,
        "owner_host_id": row.owner_host_id,
        "quarantine_owner_host_id": row.quarantine_owner_host_id,
        "holder_host_id": row.holder_host_id,
        "mailbox_generation": row.mailbox_generation,
        "mailbox_state": row.mailbox_state,
        "reset_required": row.mailbox_reset_required,
        "cleanup_state": cleanup_state,
    })
}

pub async fn get_mailbox_status(
    State(state): State<HttpState>,
    principal: Principal,
    Path(address): Path<String>,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    let address = validate_address(&address)?;
    let profile = runtime(&state)?;
    let row = load_mailbox_row(&profile, &address)
        .await?
        .ok_or_else(|| ProfileError::from_code("address_not_found"))?;
    let cleanup = cleanup_state_for_owner(&profile, row.reset_old_owner()).await?;
    Ok(Json(mailbox_json(&row, &cleanup)))
}

fn gateway_held_workspace_digest(address: &str, holder: &str, generation: i64) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"aimail.gateway-held-workspace/v1\0");
    input.extend_from_slice(address.as_bytes());
    input.push(0);
    input.extend_from_slice(holder.as_bytes());
    input.push(0);
    input.extend_from_slice(generation.to_string().as_bytes());
    hex::encode(did_sdk::keyvault_core::crypto::blake2::blake2b256(&input))
}

pub async fn provision_mailbox(
    State(state): State<HttpState>,
    principal: Principal,
    Path(address): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ProfileError> {
    require_platform(&principal)?;
    let request: MailboxProvisionRequest =
        serde_json::from_slice(&body).map_err(|_| ProfileError::from_code("invalid_request"))?;
    let reason = reason_required(Some(&request.reason))?;
    let address = validate_address(&address)?;
    if !valid_host_id(&request.owner_host_id) {
        return Err(ProfileError::from_code("invalid_request"));
    }
    let profile = runtime(&state)?;
    let _lifecycle = profile.ensure_host_live(&request.owner_host_id).await?;
    let holder = profile.address_holder_host_id().to_string();
    if holder.is_empty() {
        return Err(ProfileError::from_code("gateway_issuer_unavailable")
            .with_detail("Gateway address-holder Host is not configured"));
    }
    let env_factory = &state.factories.email.env_factory;
    let existing = load_mailbox_row(&profile, &address).await?;
    let registered_system = env_factory
        .db
        .get_domain_addr_meta(&address)
        .await
        .map_err(ProfileError::from)?
        .map(|m| m.system_id);
    let system_id = if let Some(system) = registered_system {
        Some(system)
    } else if let Some(row) = &existing {
        Some(row.system_id.clone())
    } else {
        env_factory
            .resolve_domain_from_address(&address)
            .await
            .ok()
            .flatten()
            .map(|d| d.system_id)
    };
    let Some(system_id) = system_id else {
        return Err(ProfileError::from_code("address_not_found"));
    };
    let actor = actor(&principal);
    let owner = request.owner_host_id.clone();
    let now = crate::core::profile::chain::unix_now() as i64;
    let address_tx = address.clone();
    let holder_tx = holder.clone();
    let phase = existing.as_ref().map(|r| r.mailbox_generation).unwrap_or(1);
    let workspace = existing
        .as_ref()
        .map(|r| r.workspace_binding.clone())
        .unwrap_or_else(|| gateway_held_workspace_digest(&address, &holder, phase));
    profile
        .db
        .call_tx(move |tx| {
            let fenced: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM host_retirements WHERE host_id = ?1",
                    params![owner],
                    |r| r.get(0),
                )
                .optional()?;
            if fenced.is_some() {
                return Err(crate::core::errors::AppError::Conflict("host_retired".into()));
            }
            let existing_owner: Option<(Option<String>, String)> = tx
                .query_row(
                    "SELECT owner_host_id, holder_host_id FROM address_workspace_binding
                     WHERE lower(email_address) = lower(?1)",
                    params![address_tx],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((_, workspace_holder)) = existing_owner.as_ref() {
                if workspace_holder != &holder_tx {
                    return Err(crate::core::errors::AppError::Conflict(
                        "address_holder_mismatch".into(),
                    ));
                }
            }
            // The workspace row is the authority, but an orphaned membership row from a
            // partial earlier lifecycle must not be silently reassigned to a different owner or
            // holder. Same-holder ownerless rows may be adopted by provision; owner-bound rows
            // always require the reset flow.
            let membership: Option<(Option<String>, String)> = tx
                .query_row(
                    "SELECT owner_host_id, host_id FROM aimail_client_addresses
                     WHERE lower(address) = lower(?1)",
                    params![address_tx],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((Some(existing_owner), _)) = membership.as_ref() {
                let code = if existing_owner == &owner {
                    "mailbox_already_provisioned"
                } else {
                    "host_owner_mismatch"
                };
                return Err(crate::core::errors::AppError::Conflict(code.into()));
            }
            if let Some((None, membership_holder)) = membership.as_ref() {
                if membership_holder != &holder_tx {
                    return Err(crate::core::errors::AppError::Conflict(
                        "address_holder_mismatch".into(),
                    ));
                }
            }
            // Never make legacy ownerless PC rows visible to a newly provisioned owner. The
            // admin must explicitly seal/remove legacy state first; adoption is not implicit.
            let legacy_pc: i64 = tx.query_row(
                "SELECT
                    (SELECT COUNT(*) FROM agent_state WHERE lower(agent_addr)=lower(?1) AND owner_host_id IS NULL)
                  + (SELECT COUNT(*) FROM whitelists WHERE lower(domain_addr)=lower(?1) AND owner_host_id IS NULL)
                  + (SELECT COUNT(*) FROM attachment_permissions WHERE lower(user_email)=lower(?1) AND owner_host_id IS NULL)
                  + (SELECT COUNT(*) FROM attachments_meta WHERE lower(sender_email)=lower(?1) AND owner_host_id IS NULL)",
                params![address_tx],
                |r| r.get(0),
            )?;
            if legacy_pc > 0 {
                return Err(crate::core::errors::AppError::Conflict(
                    "legacy_ownerless_pc_data_present".into(),
                ));
            }
            match existing_owner {
                Some((Some(_), _)) => {
                    return Err(crate::core::errors::AppError::Conflict(
                        "mailbox_already_provisioned".into(),
                    ));
                }
                Some((None, _)) => {
                    let reset_required: i64 = tx.query_row(
                        "SELECT mailbox_reset_required FROM address_workspace_binding
                         WHERE lower(email_address) = lower(?1)",
                        params![address_tx],
                        |r| r.get(0),
                    )?;
                    if reset_required != 0 {
                        return Err(crate::core::errors::AppError::Conflict(
                            "mailbox_reset_required".into(),
                        ));
                    }
                    tx.execute(
                        "UPDATE address_workspace_binding
                         SET owner_host_id = ?2, quarantine_owner_host_id = NULL,
                             mailbox_state = 'active', mailbox_reset_required = 0,
                             updated_at = ?3
                         WHERE lower(email_address) = lower(?1)",
                        params![address_tx, owner, now],
                    )?;
                }
                None => {
                    tx.execute(
                        "INSERT INTO address_workspace_binding
                            (email_address, system_id, holder_host_id, workspace_binding,
                             mapping_version, state, valid_until, welcome_state, welcome_ready,
                             owner_host_id, mailbox_generation, mailbox_state,
                             mailbox_reset_required, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, 1, 'active', NULL, 'cancelled', 0, ?5, 1, 'active', 0, ?6, ?6)",
                        params![address_tx, system_id, holder_tx, workspace, owner, now],
                    )?;
                }
            }
            let generation: i64 = tx.query_row(
                "SELECT mailbox_generation FROM address_workspace_binding
                 WHERE lower(email_address) = lower(?1)",
                params![address_tx],
                |r| r.get(0),
            )?;
            tx.execute(
                "INSERT INTO aimail_client_addresses
                    (address, aimail_client_id, system_id, host_id, owner_host_id,
                     mailbox_generation, client_host_binding_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)
                 ON CONFLICT(address) DO UPDATE SET
                    aimail_client_id = excluded.aimail_client_id,
                    system_id = excluded.system_id,
                    host_id = excluded.host_id,
                    owner_host_id = excluded.owner_host_id,
                    mailbox_generation = excluded.mailbox_generation",
                params![
                    address_tx,
                    format!("profile-owner:{owner}"),
                    system_id,
                    holder_tx,
                    owner,
                    generation
                ],
            )?;
            audit_tx(
                tx,
                &owner,
                "mailbox_provisioned",
                "admin",
                &actor,
                Some(json!({ "address": address_tx, "reason": reason, "system_id": system_id })),
                now,
            )?;
            Ok(())
        })
        .await
        .map_err(|e| match e {
            crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
            other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
        })?;
    let row = load_mailbox_row(&profile, &address)
        .await?
        .ok_or_else(|| ProfileError::from_code("address_not_found"))?;
    let cleanup = cleanup_state_for_owner(&profile, row.reset_old_owner()).await?;
    Ok((StatusCode::CREATED, Json(mailbox_json(&row, &cleanup))))
}

pub async fn reset_mailbox(
    State(state): State<HttpState>,
    principal: Principal,
    Path(address): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ProfileError> {
    require_platform(&principal)?;
    let request: MailboxResetRequest =
        serde_json::from_slice(&body).map_err(|_| ProfileError::from_code("invalid_request"))?;
    let reason = reason_required(Some(&request.reason))?;
    let address = validate_address(&address)?;
    if request.expected_generation < 1 {
        return Err(ProfileError::from_code("invalid_mailbox_request"));
    }
    if let Some(new_owner) = &request.new_owner_host_id {
        if !valid_host_id(new_owner) {
            return Err(ProfileError::from_code("invalid_request"));
        }
    }
    let profile = runtime(&state)?;
    let row = load_mailbox_row(&profile, &address)
        .await?
        .ok_or_else(|| ProfileError::from_code("address_not_found"))?;
    if !row.mailbox_reset_required && row.mailbox_state != "quarantined" {
        return Err(ProfileError::from_code("mailbox_reset_not_required"));
    }
    if row.mailbox_generation != request.expected_generation {
        return Err(ProfileError::from_code("mailbox_generation_conflict"));
    }
    if let Some(old_owner) = row.reset_old_owner() {
        let state = cleanup_state_for_owner(&profile, Some(old_owner)).await?;
        if state != "completed" {
            return Err(ProfileError::from_code("mailbox_cleanup_incomplete"));
        }
    }
    if let Some(new_owner) = request.new_owner_host_id.as_deref() {
        profile.ensure_host_live(new_owner).await?;
    }
    let actor = actor(&principal);
    let now = crate::core::profile::chain::unix_now() as i64;
    let old_generation = row.mailbox_generation;
    let new_generation = old_generation + 1;
    let old_owner = row
        .owner_host_id
        .clone()
        .or_else(|| row.quarantine_owner_host_id.clone());
    let next_quarantine_owner = if request.new_owner_host_id.is_some() {
        None
    } else {
        old_owner.clone()
    };
    let new_owner = request.new_owner_host_id.clone();
    let system_id = row.system_id.clone();
    let holder = row.holder_host_id.clone();
    let address_tx = address.clone();
    profile
        .db
        .call_tx(move |tx| {
            let current: Option<(i64, i64, Option<String>, Option<String>)> = tx
                .query_row(
                    "SELECT mailbox_generation, mailbox_reset_required, owner_host_id,
                            quarantine_owner_host_id
                     FROM address_workspace_binding WHERE lower(email_address) = lower(?1)",
                    params![address_tx],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((generation, reset_required, owner_now, quarantine_owner_now)) = current
            else {
                return Err(crate::core::errors::AppError::NotFound(
                    "address_not_found".into(),
                ));
            };
            if generation != old_generation || reset_required == 0 {
                return Err(crate::core::errors::AppError::Conflict(
                    "mailbox_generation_conflict".into(),
                ));
            }
            // §4.2 quarantine clears current ownership; the old Host lives in the dedicated
            // pending-reset field. Compare the effective old owner, never treating the
            // quarantined marker as current ownership.
            let effective_old_now = owner_now.or(quarantine_owner_now);
            if effective_old_now != old_owner {
                return Err(crate::core::errors::AppError::Conflict(
                    "mailbox_generation_conflict".into(),
                ));
            }
            // Recheck the old Host's completed cleanup inside this transaction, not only in the
            // handler precheck, so a concurrent cleanup/retry cannot be bypassed.
            if let Some(old_owner) = old_owner.as_deref() {
                let cleanup_state: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT state, mailbox_reset_required FROM host_cleanup_jobs
                         WHERE host_id = ?1",
                        params![old_owner],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                match cleanup_state {
                    Some((state, _required)) if state == "completed" => {}
                    _ => {
                        return Err(crate::core::errors::AppError::Conflict(
                            "mailbox_cleanup_incomplete".into(),
                        ));
                    }
                }
            }
            if let Some(new_owner) = new_owner.as_deref() {
                let fenced: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM host_retirements WHERE host_id = ?1",
                        params![new_owner],
                        |r| r.get(0),
                    )
                    .optional()?;
                if fenced.is_some() {
                    return Err(crate::core::errors::AppError::Conflict(
                        "host_retired".into(),
                    ));
                }
            }
            // Seal the old generation's client-facing rows. Mailbox/attachments stay Gateway-owned.
            tx.execute(
                "DELETE FROM aimail_client_addresses WHERE lower(address) = lower(?1)",
                params![address_tx],
            )?;
            tx.execute(
                "DELETE FROM agent_state WHERE lower(agent_addr) = lower(?1)",
                params![address_tx],
            )?;
            tx.execute(
                "DELETE FROM whitelists WHERE lower(domain_addr) = lower(?1)",
                params![address_tx],
            )?;
            tx.execute(
                "DELETE FROM attachment_permissions WHERE lower(user_email) = lower(?1)",
                params![address_tx],
            )?;
            tx.execute(
                "UPDATE pending_deliveries
                 SET cancelled_at = COALESCE(cancelled_at, ?2),
                     cancel_reason = COALESCE(cancel_reason, 'mailbox_reset')
                 WHERE lower(email) = lower(?1) AND mailbox_generation = ?3",
                params![address_tx, now, old_generation],
            )?;
            tx.execute(
                "UPDATE emails
                 SET cancelled_at = COALESCE(cancelled_at, ?2),
                     cancel_reason = COALESCE(cancel_reason, 'mailbox_reset')
                 WHERE mailbox_generation = ?3 AND (lower(sender) = lower(?1)
                     OR lower(recipients) LIKE '%' || lower(?1) || '%')
                   AND (owner_host_id = ?4 OR ?4 IS NULL)",
                params![address_tx, now, old_generation, old_owner],
            )?;
            tx.execute(
                "DELETE FROM aimail_client_addresses WHERE lower(address) = lower(?1)",
                params![address_tx],
            )?;
            let new_state = if new_owner.is_some() {
                "active"
            } else {
                "quarantined"
            };
            let reset_required = if new_owner.is_some() { 0 } else { 1 };
            tx.execute(
                "UPDATE address_workspace_binding
                 SET owner_host_id = ?2, quarantine_owner_host_id = ?7,
                     mailbox_generation = ?3, mailbox_state = ?4,
                     mailbox_reset_required = ?5, welcome_state = 'cancelled',
                     welcome_ready = 0, updated_at = ?6
                 WHERE lower(email_address) = lower(?1)",
                params![
                    address_tx,
                    new_owner,
                    new_generation,
                    new_state,
                    reset_required,
                    now,
                    next_quarantine_owner
                ],
            )?;
            if let Some(new_owner) = new_owner.as_deref() {
                tx.execute(
                    "INSERT INTO aimail_client_addresses
                        (address, aimail_client_id, system_id, host_id, owner_host_id,
                         mailbox_generation, client_host_binding_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                    params![
                        address_tx,
                        format!("profile-owner:{new_owner}"),
                        system_id,
                        holder,
                        new_owner,
                        new_generation
                    ],
                )?;
            }
            tx.execute(
                "INSERT INTO mailbox_reset_events
                    (address, old_generation, new_generation, old_owner_host_id,
                     new_owner_host_id, actor, reason, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?7, ?8, ?6)",
                params![
                    address_tx,
                    old_generation,
                    new_generation,
                    old_owner,
                    new_owner,
                    now,
                    actor,
                    reason
                ],
            )?;
            if let Some(host_id) = new_owner.as_deref().or(old_owner.as_deref()) {
                audit_tx(
                    tx,
                    host_id,
                    "mailbox_reset",
                    "admin",
                    &actor,
                    Some(json!({
                        "address": address_tx,
                        "old_generation": old_generation,
                        "new_generation": new_generation,
                        "reason": reason,
                    })),
                    now,
                )?;
            }
            Ok(())
        })
        .await
        .map_err(|e| match e {
            crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
            crate::core::errors::AppError::NotFound(code) => ProfileError::from_code(code),
            other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
        })?;
    let row = load_mailbox_row(&profile, &address)
        .await?
        .ok_or_else(|| ProfileError::from_code("address_not_found"))?;
    let cleanup = cleanup_state_for_owner(&profile, row.reset_old_owner()).await?;
    Ok(Json(mailbox_json(&row, &cleanup)))
}

// Keep these helpers referenced so policy constants cannot silently drift from the 04 latency.
fn _evidence_ttl_bounds() -> u64 {
    CLIENT_BINDING_MAX_VALIDITY_SECS
}
