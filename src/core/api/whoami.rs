//! Authenticated key identity endpoint.

use axum::{
    extract::{Extension, State},
    http::header,
    response::{IntoResponse, Json, Response},
};

use crate::core::api::types::HttpState;
use crate::core::scope::Scope;
use crate::core::storage::ApiKeyRecord;

/// GET /api/v1/whoami — Return information about the authenticated API key.
pub async fn whoami(
    Extension(key): Extension<ApiKeyRecord>,
    State(state): State<HttpState>,
) -> Response {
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
