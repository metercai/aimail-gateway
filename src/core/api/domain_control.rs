//! DomainControl management API (M3.6): inspect the TXT instruction and re-run the fresh check.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde_json::Value;

use crate::core::api::auth::{require_domain_match, require_scope_any};
use crate::core::api::types::{ErrorResponse, HttpState};

fn domain_error(status: StatusCode, code: &str, detail: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: code.to_string(),
            detail: Some(detail.to_string()),
        }),
    )
}

/// `GET /api/v1/domain-control/:domain` — show the stored anchor/TXT instruction and state.
pub async fn get_domain_control(
    State(state): State<HttpState>,
    key: crate::core::authz::Principal,
    Path(domain): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&key, &["system", "platform"])?;
    let domain = domain.trim().to_ascii_lowercase();
    require_domain_match(&key, &format!("probe@{domain}"))?;
    let row = state
        .factories
        .email
        .env_factory
        .db
        .get_domain_control(&domain)
        .await
        .map_err(|error| {
            domain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
        .ok_or_else(|| {
            domain_error(
                StatusCode::NOT_FOUND,
                "domain_control_not_found",
                "no DomainControl anchor is recorded for this domain",
            )
        })?;
    let events = state
        .factories
        .email
        .env_factory
        .db
        .list_domain_control_events(&domain, 20)
        .await
        .unwrap_or_default();
    Ok(Json(serde_json::json!({
        "domain": row.domain,
        "anchor_id": row.anchor_id,
        "txt_name": row.txt_name,
        "txt_value": row.txt_value,
        "state": row.state,
        "verified_at": row.verified_at,
        "last_checked_at": row.last_checked_at,
        "last_error": row.last_error,
        "valid_until": row.valid_until,
        "events": events,
    })))
}

/// `POST /api/v1/domain-control/:domain/verify` — rerun the fresh TXT/anchor check.
pub async fn verify_domain_control(
    State(state): State<HttpState>,
    key: crate::core::authz::Principal,
    Path(domain): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&key, &["system", "platform"])?;
    let domain = domain.trim().to_ascii_lowercase();
    require_domain_match(&key, &format!("probe@{domain}"))?;
    let Some(resolver) = state.domain_control_resolver.as_deref() else {
        return Err(domain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "domain_control_resolver_unavailable",
            "DNS TXT resolution is not configured",
        ));
    };
    let source = state.anchor_client.as_deref();
    let result = crate::core::domain_control::require_domain_control(
        &state.factories.email.env_factory.db,
        resolver,
        source,
        &domain,
    )
    .await;
    let row = state
        .factories
        .email
        .env_factory
        .db
        .get_domain_control(&domain)
        .await
        .map_err(|error| {
            domain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
        .ok_or_else(|| {
            domain_error(
                StatusCode::NOT_FOUND,
                "domain_control_not_found",
                "no DomainControl anchor is recorded for this domain",
            )
        })?;
    if let Err(error) = result {
        return Err(domain_error(
            StatusCode::CONFLICT,
            "domain_control_not_verified",
            &error,
        ));
    }
    Ok(Json(serde_json::json!({
        "domain": row.domain,
        "anchor_id": row.anchor_id,
        "txt_name": row.txt_name,
        "txt_value": row.txt_value,
        "state": row.state,
        "verified_at": row.verified_at,
        "last_checked_at": row.last_checked_at,
    })))
}

/// `POST /api/v1/domain-control/:domain/reissue` — replace the DomainControl anchor.
pub async fn reissue_domain_control(
    State(state): State<HttpState>,
    key: crate::core::authz::Principal,
    Path(domain): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&key, &["system", "platform"])?;
    let domain = domain.trim().to_ascii_lowercase();
    require_domain_match(&key, &format!("probe@{domain}"))?;
    let db = &state.factories.email.env_factory.db;
    if db
        .get_domain_control(&domain)
        .await
        .map_err(|error| {
            domain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
        .is_none()
    {
        return Err(domain_error(
            StatusCode::NOT_FOUND,
            "domain_control_not_found",
            "no DomainControl anchor is recorded for this domain",
        ));
    }
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(domain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "M3 requires a chain_anchor source",
        ));
    };
    let issuer = client.participant_did().to_string();
    let payload =
        aimail_protocol::anchor::domain_control_preimage(&domain, &issuer).map_err(|error| {
            domain_error(
                StatusCode::BAD_REQUEST,
                "invalid_domain",
                &error.to_string(),
            )
        })?;
    let valid_until = (chrono::Utc::now().timestamp() + 365 * 24 * 60 * 60).max(0) as u64;
    let anchor_id = client
        .create_anchor(
            chain_sdk::AnchorType::DomainControl,
            &aimail_protocol::anchor::payload_hash(&payload),
            valid_until,
            chain_sdk::AnchorCreateOptions {
                subject: Some(chain_sdk::AnchorSubject::Domain(domain.clone())),
                public_payload: None,
                service_id: None,
                idempotency_key: None,
                ..Default::default()
            },
        )
        .await
        .map_err(|error| {
            domain_error(
                StatusCode::BAD_GATEWAY,
                "domain_control_anchor_failed",
                &error.to_string(),
            )
        })?;
    let txt_name = aimail_protocol::anchor::domain_control_txt_name(&domain);
    let txt_value = aimail_protocol::anchor::domain_control_txt_value(&anchor_id);
    db.upsert_domain_control(
        &domain,
        &anchor_id,
        &txt_name,
        &txt_value,
        Some(valid_until as i64),
    )
    .await
    .map_err(|error| {
        domain_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database_error",
            &error.to_string(),
        )
    })?;
    let _ = db
        .record_domain_control_event(&domain, "reissued", Some(&anchor_id), None)
        .await;
    Ok(Json(serde_json::json!({
        "domain": domain,
        "anchor_id": anchor_id,
        "txt_name": txt_name,
        "txt_value": txt_value,
        "valid_until": valid_until,
    })))
}

/// `POST /api/v1/domain-control/:domain/revoke` — revoke the current DomainControl anchor.
pub async fn revoke_domain_control(
    State(state): State<HttpState>,
    key: crate::core::authz::Principal,
    Path(domain): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&key, &["system", "platform"])?;
    let domain = domain.trim().to_ascii_lowercase();
    require_domain_match(&key, &format!("probe@{domain}"))?;
    let db = &state.factories.email.env_factory.db;
    let row = db
        .get_domain_control(&domain)
        .await
        .map_err(|error| {
            domain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
        .ok_or_else(|| {
            domain_error(
                StatusCode::NOT_FOUND,
                "domain_control_not_found",
                "no DomainControl anchor is recorded for this domain",
            )
        })?;
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(domain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "M3 requires a chain_anchor source",
        ));
    };
    client
        .revoke_anchor(&row.anchor_id)
        .await
        .map_err(|error| {
            domain_error(
                StatusCode::BAD_GATEWAY,
                "domain_control_revoke_failed",
                &error.to_string(),
            )
        })?;
    db.revoke_domain_control(&domain).await.map_err(|error| {
        domain_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database_error",
            &error.to_string(),
        )
    })?;
    let _ = db
        .record_domain_control_event(&domain, "revoked", Some(&row.anchor_id), None)
        .await;
    Ok(Json(serde_json::json!({
        "domain": domain,
        "anchor_id": row.anchor_id,
        "state": "revoked",
    })))
}

/// Public read of the local DomainControl anchor/TXT status. This is the same public TXT/anchor
/// data the DNS record points at; management actions still require authentication.
pub async fn get_domain_control_status(
    State(state): State<HttpState>,
    Path(domain): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let domain = domain.trim().to_ascii_lowercase();
    let row = state
        .factories
        .email
        .env_factory
        .db
        .get_domain_control(&domain)
        .await
        .map_err(|error| {
            domain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?
        .ok_or_else(|| {
            domain_error(
                StatusCode::NOT_FOUND,
                "domain_control_not_found",
                "no DomainControl anchor is recorded for this domain",
            )
        })?;
    Ok(Json(serde_json::json!({
        "domain": row.domain,
        "anchor_id": row.anchor_id,
        "txt_name": row.txt_name,
        "txt_value": row.txt_value,
        "state": row.state,
        "verified_at": row.verified_at,
        "last_checked_at": row.last_checked_at,
        "last_error": row.last_error,
        "valid_until": row.valid_until,
    })))
}
