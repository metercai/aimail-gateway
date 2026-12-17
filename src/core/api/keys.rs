//! API key management CRUD handlers.

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    response::Json,
};
use tracing::info;
use uuid::Uuid;

use crate::core::api::auth::{
    is_agent_admin_scope, is_agent_scope, is_platform_admin_scope, is_system_admin_scope,
    require_agent_match, require_domain_match, require_scope_any, sha256_hex,
};
use crate::core::api::types::*;
use crate::core::scope::Scope;
use crate::core::storage::{ApiKeyParams, ApiKeyRecord};

/// POST /api/v1/api-keys — Create a new API key.
pub async fn create_api_key(
    state: State<HttpState>,
    api_key: Extension<ApiKeyRecord>,
    Json(req): Json<CreateApiKeyRequest>,
) -> Result<(StatusCode, Json<ApiKeyResponse>), (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["platform", "system", "agent_admin"])?;

    // ── Address admission check ──
    {
        let _system = match state
            .factories
            .email
            .env_factory
            .resolve_system(&req.system_id)
            .await
        {
            Ok(Some(t)) => t,
            Ok(None) => {
                return Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "System not found".to_string(),
                        detail: None,
                    }),
                ));
            }
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                ));
            }
        };
        // Delegate admission check to the AdmissionGate hook
        state
            .extensions
            .admission_gate
            .admit_address(&req.system_id)
            .await
            .map_err(|e| {
                (
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "quota_exceeded".to_string(),
                        detail: Some(e.to_string()),
                    }),
                )
            })?;
    }

    // ── Category / domain_addr validation ──
    match req.category.as_str() {
        "platform" => {
            if !req.email_address.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "invalid_category".to_string(),
                        detail: Some("platform category requires empty email_address".to_string()),
                    }),
                ));
            }
        }
        "system" => {
            if !req.email_address.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "invalid_category".to_string(),
                        detail: Some("system category requires empty email_address".to_string()),
                    }),
                ));
            }
        }
        "domain" => {
            if req.email_address.is_empty() || req.email_address.contains('@') {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "invalid_category".to_string(),
                        detail: Some("domain category requires bare domain (no '@)".to_string()),
                    }),
                ));
            }
        }
        "agent" => {
            if !req.email_address.contains('@') {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "invalid_category".to_string(),
                        detail: Some("agent category requires email address with '@)".to_string()),
                    }),
                ));
            }
        }
        "bridge" => { /* arbitrary domain_addr */ }
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_category".to_string(),
                    detail: Some(format!("unknown category: {}", req.category)),
                }),
            ));
        }
    }

    // ── Domain admin scope restriction ──
    // Domain-level admins (bare domain in email_address) may only create keys within their domain.
    // System-level (empty email) and platform admins pass through without restriction.
    require_domain_match(&api_key, &req.email_address)?;

    let raw_key = Uuid::new_v4().to_string().replace('-', "");
    let key_hash = crate::core::api::seal::store_hash(&sha256_hex(&raw_key));

    let scopes = if req.scopes.is_empty() {
        vec!["agent".to_string()]
    } else {
        req.scopes
    };

    // ── Hierarchical creation: PA(3) → SA(2) → Agent(1) ──
    let creator_is_pa = is_platform_admin_scope(&api_key);
    let creator_is_sa = is_system_admin_scope(&api_key);
    let creator_level = if creator_is_pa {
        3
    } else if creator_is_sa {
        2
    } else {
        1
    };

    // Tier must be computed from the resolved Scope: literal-string comparison misses aliases
    // ("system_admin" -> PlatformAdmin), letting a system admin mint a platform key.
    let parsed: Vec<Scope> = scopes
        .iter()
        .filter_map(|s| Scope::parse_db(s.trim()))
        .collect();
    // Note: do not reject strings that resolve to no Scope - scopes also carry functional markers (e.g. "send",
    // which the send path checks literally), and historical keys still use them. Tier comparison only honors the resolved ones, so
    // aliases ("system_admin" -> PlatformAdmin) can no longer bypass the tier.
    let target_level = if parsed.iter().any(|s| matches!(s, Scope::PlatformAdmin)) {
        3
    } else if parsed.iter().any(|s| matches!(s, Scope::SystemAdmin)) {
        2
    } else {
        1
    };

    // System-level key (email="") creating a domain-category key is a
    // de-escalation (narrowing scope from whole system to one domain).
    // Allow same-level creation for this specific case.
    let is_system_to_domain = api_key.email_address.is_empty()
        && req.category == "domain"
        && !req.email_address.is_empty()
        && !req.email_address.contains('@');

    if creator_level <= target_level && !is_system_to_domain {
        let role = if creator_is_pa {
            "platform"
        } else if creator_is_sa {
            "system"
        } else {
            "agent_admin"
        };
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Cannot create key at or above your privilege level".to_string(),
                detail: Some(format!(
                    "Your max scope is '{}' (level {}), cannot create scopes at level {} or above",
                    role, creator_level, target_level,
                )),
            }),
        ));
    }

    // ── Address-level keys must not have admin scopes ──
    // PlatformAdmin and SystemAdmin are system-level roles (email_address="") only.
    // Address-level keys (non-empty email) are restricted to agent/whitelist scopes.
    // EXCEPTION: domain-category keys (bare domain email) may carry system scope
    //   for domain-level administration.
    if !req.email_address.is_empty() && req.category != "domain" {
        let system_scopes: &[&str] = &["platform", "system"];
        for s in &scopes {
            if system_scopes.contains(&s.as_str()) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "Invalid scope for address-level key".to_string(),
                        detail: Some(format!(
                            "Scope '{}' is reserved for system-level keys (empty email_address). Address-level keys may only use 'agent' or 'whitelist'.",
                            s
                        )),
                    }),
                ));
            }
        }
    }

    // ── System scope check ──
    // Platform admin can create keys for any system.
    // System admins may only create keys within their own system
    // (AUDIT-1 P2-10: scope-based, not system_id-prefix-based).
    if !is_platform_admin_scope(&api_key) && api_key.system_id != req.system_id {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "forbidden".into(),
                detail: Some("Cannot create API keys for a different system".into()),
            }),
        ));
    }

    let key_prefix = &raw_key[..8];
    let expires_at = req.expires_at.as_deref();

    // ── system key: the '' identity slot is unique (UNIQUE(system_id, domain_addr)) => "create" while one exists is a rotation ──
    // domain_addr is the identity column; system keys have no address semantics (the "" slot has one row). The meaning of clicking "Generate Key" is
    // "give me a working new key", so an existing system key is rotated and the old key invalidated immediately, instead of a 500.
    if req.category == "system" {
        if let Ok(existing) = state
            .factories
            .email
            .env_factory
            .list_api_keys_by_system(&req.system_id, "system")
            .await
        {
            if let Some(row) = existing.into_iter().find(|k| k.email_address.is_empty()) {
                match state
                    .factories
                    .email
                    .env_factory
                    .rotate_api_key(row.id, &key_hash, key_prefix)
                    .await
                {
                    Ok(Some(record)) => {
                        info!(
                            operation = "api_key_rotated",
                            api_key_id = %record.id,
                            system_id = %req.system_id,
                            "system API key rotated on create (one system key per system)"
                        );
                        let mut response: ApiKeyResponse = record.into();
                        response.raw_key = Some(raw_key);
                        return Ok((StatusCode::CREATED, Json(response)));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(ErrorResponse {
                                error: "Database error".to_string(),
                                detail: Some(e.to_string()),
                            }),
                        ));
                    }
                }
            }
        }
    }

    // ── domain/agent: one key per (system, domain_addr) — rotate on re-create ──
    if req.category != "system" {
        if let Ok(existing) = state
            .factories
            .email
            .env_factory
            .list_api_keys_by_system(&req.system_id, &req.category)
            .await
        {
            if let Some(row) = existing
                .into_iter()
                .find(|k| k.email_address == req.email_address)
            {
                match state
                    .factories
                    .email
                    .env_factory
                    .rotate_api_key(row.id, &key_hash, key_prefix)
                    .await
                {
                    Ok(Some(record)) => {
                        let mut response: ApiKeyResponse = record.into();
                        response.raw_key = Some(raw_key);
                        return Ok((StatusCode::CREATED, Json(response)));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(ErrorResponse {
                                error: "Database error".to_string(),
                                detail: Some(e.to_string()),
                            }),
                        ));
                    }
                }
            }
        }
    }

    let record = match state
        .factories
        .email
        .env_factory
        .create_api_key(ApiKeyParams::new(
            &req.system_id,
            &req.email_address,
            &key_hash,
            key_prefix,
            &scopes,
            expires_at,
            &req.category,
        ))
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            ));
        }
    };

    info!(operation = "api_key_created", api_key_id = %record.id, system_id = %req.system_id, "API key created");

    let mut response: ApiKeyResponse = record.into();
    response.raw_key = Some(raw_key);
    Ok((StatusCode::CREATED, Json(response)))
}

/// GET /api/v1/api-keys — Lookup API key by email (or list with scope filter).
pub async fn list_api_keys(
    state: State<HttpState>,
    api_key: Extension<ApiKeyRecord>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Vec<ApiKeyResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let is_platform_admin = is_platform_admin_scope(&api_key);
    let is_system_admin = is_system_admin_scope(&api_key);
    let is_agent_admin = is_agent_admin_scope(&api_key);
    let is_agent = is_agent_scope(&api_key);

    let email_filter = params.get("email");

    let keys = if let Some(email) = email_filter {
        // Lookup by email — only agent/agent_admin/system_admin
        if !is_platform_admin && !is_system_admin && !is_agent_admin {
            // Agent: can only lookup self
            if is_agent && email != &api_key.email_address {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "Forbidden".to_string(),
                        detail: None,
                    }),
                ));
            }
        }
        match state
            .factories
            .email
            .env_factory
            .resolve_api_key_by_email(email)
            .await
        {
            // non-platform scopes may only query this system's keys: this branch used to go through global resolution,
            // letting agent_admin / system_admin read other tenants' key metadata across addresses.
            Ok(Some(k))
                if !is_platform_admin_scope(&api_key) && k.system_id != api_key.system_id =>
            {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "forbidden".to_string(),
                        detail: Some("cross-system key lookup denied".to_string()),
                    }),
                ))
            }
            Ok(Some(k)) => vec![k],
            Ok(None) => vec![],
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                ))
            }
        }
    } else if is_platform_admin {
        match state.factories.email.env_factory.list_api_keys().await {
            Ok(keys) => keys,
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                ))
            }
        }
    } else if is_system_admin || is_agent_admin {
        match state
            .factories
            .email
            .env_factory
            .list_api_keys_by_system(&api_key.system_id, "agent")
            .await
        {
            Ok(keys) => keys,
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                ))
            }
        }
    } else if is_agent {
        match state
            .factories
            .email
            .env_factory
            .resolve_api_key_by_id(api_key.id)
            .await
        {
            Ok(Some(k)) => vec![k],
            Ok(None) => vec![],
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                ))
            }
        }
    } else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient scope".to_string(),
                detail: None,
            }),
        ));
    };

    Ok(Json(keys.into_iter().map(|r| r.into()).collect()))
}

/// GET /api/v1/api-keys/:id — Retrieve a specific API key.
pub async fn get_api_key(
    state: State<HttpState>,
    api_key: Extension<ApiKeyRecord>,
    Path(id): Path<i64>,
) -> Result<Json<ApiKeyResponse>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["platform", "system", "agent_admin"])?;

    let record = match state
        .factories
        .email
        .env_factory
        .resolve_api_key_by_id(id)
        .await
    {
        Ok(Some(r)) => {
            let match_result = if is_agent_admin_scope(&api_key) {
                require_agent_match(&api_key, &r.email_address)
            } else {
                require_domain_match(&api_key, &r.email_address)
            };
            match_result?;
            r
        }
        Ok(None) => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "API key not found".to_string(),
                    detail: None,
                }),
            ));
        }
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            ));
        }
    };

    Ok(Json(record.into()))
}

/// PUT /api/v1/api-keys/:id — Update an API key (scopes, active, expiration, rotate).
pub async fn update_api_key(
    state: State<HttpState>,
    api_key: Extension<ApiKeyRecord>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateApiKeyRequest>,
) -> Result<Json<ApiKeyResponse>, (StatusCode, Json<ErrorResponse>)> {
    // ── Admin (PA/SA/AA): disable any accessible key, rotate own key ──
    if is_platform_admin_scope(&api_key)
        || is_system_admin_scope(&api_key)
        || is_agent_admin_scope(&api_key)
    {
        // Admin can rotate their own key
        if req.rotate.unwrap_or(false) && id == api_key.id {
            let raw_key = Uuid::new_v4().to_string().replace('-', "");
            let key_hash = crate::core::api::seal::store_hash(&sha256_hex(&raw_key));
            let new_prefix = &raw_key[..8];
            match state
                .factories
                .email
                .env_factory
                .rotate_api_key(id, &key_hash, new_prefix)
                .await
            {
                Ok(Some(record)) => {
                    info!(
                        operation = "api_key_rotated",
                        api_key_id = id,
                        "Admin rotated own key"
                    );
                    let mut response: ApiKeyResponse = record.into();
                    response.raw_key = Some(raw_key);
                    return Ok(Json(response));
                }
                Ok(None) => {
                    return Err((
                        StatusCode::NOT_FOUND,
                        Json(ErrorResponse {
                            error: "API key not found".to_string(),
                            detail: None,
                        }),
                    ));
                }
                Err(e) => {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Database error".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    ));
                }
            }
        }
        // Admin cannot modify scopes on anyone's key
        if req.scopes.is_some() {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Insufficient scope".to_string(),
                    detail: Some(
                        "Admin keys can only disable keys or rotate their own".to_string(),
                    ),
                }),
            ));
        }
        // Verify key exists
        let existing = match state
            .factories
            .email
            .env_factory
            .resolve_api_key_by_id(id)
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => {
                return Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "API key not found".to_string(),
                        detail: None,
                    }),
                ));
            }
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                ));
            }
        };
        // SA uses domain_match, AA uses agent_match (domain suffix), PA skips
        if !is_platform_admin_scope(&api_key) {
            let match_result = if is_agent_admin_scope(&api_key) {
                require_agent_match(&api_key, &existing.email_address)
            } else {
                require_domain_match(&api_key, &existing.email_address)
            };
            match_result?;
        }
        match state
            .factories
            .email
            .env_factory
            .update_api_key(id, None, req.is_active)
            .await
        {
            Ok(update_result) => match update_result {
                Some(record) => {
                    info!(
                        operation = "api_key_updated",
                        api_key_id = id,
                        "API key updated by admin"
                    );
                    Ok(Json(record.into()))
                }
                None => Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "API key not found".to_string(),
                        detail: None,
                    }),
                )),
            },
            Err(e) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )),
        }
    } else if is_agent_scope(&api_key) {
        // Agent can only rotate their own key
        if id != api_key.id {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Agent can only rotate their own key".to_string(),
                    detail: None,
                }),
            ));
        }
        if !req.rotate.unwrap_or(false) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Agent can only rotate their key, not update other fields".to_string(),
                    detail: None,
                }),
            ));
        }
        let raw_key = Uuid::new_v4().to_string().replace('-', "");
        let key_hash = crate::core::api::seal::store_hash(&sha256_hex(&raw_key));
        let new_prefix = &raw_key[..8];
        match state
            .factories
            .email
            .env_factory
            .rotate_api_key(id, &key_hash, new_prefix)
            .await
        {
            Ok(Some(record)) => {
                info!(
                    operation = "api_key_rotated",
                    api_key_id = id,
                    "API key rotated by agent"
                );
                let mut response: ApiKeyResponse = record.into();
                response.raw_key = Some(raw_key);
                Ok(Json(response))
            }
            Ok(None) => Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "API key not found".to_string(),
                    detail: None,
                }),
            )),
            Err(e) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )),
        }
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient scope".to_string(),
                detail: None,
            }),
        ))
    }
}

/// DELETE /api/v1/api-keys/:id — Delete an API key.
pub async fn delete_api_key(
    state: State<HttpState>,
    api_key: Extension<ApiKeyRecord>,
    Path(id): Path<i64>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["platform", "system", "agent_admin"])?;

    // Verify key exists and check domain match
    let existing = match state
        .factories
        .email
        .env_factory
        .resolve_api_key_by_id(id)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "API key not found".to_string(),
                    detail: None,
                }),
            ));
        }
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            ));
        }
    };

    let match_result = if is_agent_admin_scope(&api_key) {
        require_agent_match(&api_key, &existing.email_address)
    } else {
        require_domain_match(&api_key, &existing.email_address)
    };
    match_result?;

    match state.factories.email.env_factory.delete_api_key(id).await {
        Ok(()) => {
            // D2: once the last active agent key for this address is gone, drop
            // its AimailClientId ownership row so a deleted address cannot keep
            // receiving aggregate deliveries.
            match state
                .factories
                .email
                .env_factory
                .db
                .remove_aimail_client_address_if_unowned(
                    &existing.system_id,
                    &existing.email_address,
                )
                .await
            {
                Ok(true) => info!(
                    operation = "aimail_client_ownership_removed",
                    api_key_id = id,
                    address = %existing.email_address,
                    "AimailClientId ownership row removed after key deletion"
                ),
                Ok(false) => {}
                Err(e) => tracing::warn!(
                    operation = "aimail_client_ownership_cleanup_failed",
                    api_key_id = id,
                    %e,
                    "Failed to remove AimailClientId ownership row (non-fatal)"
                ),
            }
            info!(
                operation = "api_key_deleted",
                api_key_id = id,
                "API key deleted"
            );
            Ok(StatusCode::NO_CONTENT)
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Database error".to_string(),
                detail: Some(e.to_string()),
            }),
        )),
    }
}
