//! Authenticated key identity endpoint.

use axum::{
    extract::State,
    http::header,
    response::{IntoResponse, Json, Response},
};

use crate::core::api::types::HttpState;
use crate::core::scope::Scope;

/// GET /api/v1/whoami — Return information about the authenticated API key.
pub async fn whoami(
    key: crate::core::authz::Principal,
    State(state): State<HttpState>,
    session: Option<
        axum::extract::Extension<crate::core::profile::client_authority::SessionPrincipal>,
    >,
) -> Response {
    if let Some(axum::extract::Extension(session)) = session {
        let Some(profile) = state.factories.email.env_factory.profile_runtime() else {
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error":"gateway_authority_registry_unavailable"})),
            )
                .into_response();
        };
        let memberships = match profile.owner_memberships(&session.owner_host_id).await {
            Ok(rows) => rows,
            Err(error) => return error.into_response(),
        };
        let memberships: Vec<serde_json::Value> = memberships
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "address": row.address,
                    "owner_host_id": row.owner_host_id,
                    "mailbox_generation": row.mailbox_generation,
                    "mailbox_state": row.mailbox_state,
                })
            })
            .collect();
        let body = Json(serde_json::json!({
            "session_id": session.session_id,
            "client_host_binding_id": session.client_host_binding_id,
            "subject_did": session.subject_did,
            "owner_host_id": session.owner_host_id,
            "client_did": session.client_did,
            "issuer": session.issuer,
            "host_key_binding_hash": session.host_key_binding_hash,
            "hia_id": session.hia_id,
            "scopes": session.scopes,
            "issued_at": session.issued_at,
            "expires_at": session.expires_at,
            "memberships": memberships,
        }));
        let mut resp = body.into_response();
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        return resp;
    }
    let scope_name = key
        .scopes
        .first()
        .and_then(|s| Scope::parse_db(s).map(|scope| scope.to_string()))
        .unwrap_or_else(|| "unknown".to_string());

    // Look up agent metadata from domain_addr_meta (keyed by email_address).
    let (manager_address, agent_signature, agent_persona) = if !key.email_address.is_empty() {
        match state
            .factories
            .email
            .env_factory
            .resolve_domain_addr_meta(&key.email_address)
            .await
        {
            Ok(Some(meta)) => (
                meta.manager_address,
                meta.agent_signature,
                meta.agent_persona,
            ),
            _ => (String::new(), String::new(), String::new()),
        }
    } else {
        (String::new(), String::new(), String::new())
    };

    let body = Json(serde_json::json!({
        "scope": scope_name,
        "system_id": key.system_id,
        "email": key.email_address,
        "key_prefix": key.key_prefix,
        "category": key.category,
        "manager_address": manager_address,
        "agent_signature": agent_signature,
        "agent_persona": agent_persona,
        "did_auth": true,
        "did_mode": format!("{:?}", state.config.did.mode).to_ascii_lowercase(),
        "sealed": true,
    }));
    let mut resp = body.into_response();
    // Authentication responses must never be cached — a cached 200 would
    // let the SPA bypass session validation after the key is revoked or
    // the database is rebuilt.
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}
