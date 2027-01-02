//! HTTP router construction and admin CRUD handlers.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::header::{CACHE_CONTROL, CONNECTION, CONTENT_TYPE},
    http::StatusCode,
    response::{Json, Response},
    routing::{delete, get, post, put},
    Router,
};
use serde::{Deserialize, Serialize};

use crate::core::errors::AppError;
use tracing::{info, warn};

use crate::core::api::address_host_binding::{
    get_address_host_binding_status, issue_address_host_binding, offer_address_host_binding,
    revoke_address_host_binding_admin,
};
use crate::core::api::auth::{
    auth_layer, check_whitelist_access, is_admin_scope, is_agent_admin_scope, is_agent_scope,
    is_platform_admin_scope, is_system_admin_scope, require_domain_match, require_scope_any,
    verify_platform_approval, ClientPrincipal, ClientRequestBytes,
};
use crate::core::api::bindings::{
    enroll_did_binding, renew_binding, revoke_binding, set_primary_binding,
};
use crate::core::api::domain_control::{
    get_domain_control, reissue_domain_control, revoke_domain_control, verify_domain_control,
};
use crate::core::api::files::{download_attachment, upload_attachment};
use crate::core::api::host_identity::{
    enroll_gateway_host_identity, get_address_authority, get_host_identity_status,
    register_host_identity_anchor,
};
use crate::core::api::monitor::health_check;
use crate::core::api::profile_admin::{
    get_admin_client_binding, get_admin_host_session, get_host_cleanup, get_host_retirement,
    get_mailbox_status, poll_host_retirements, provision_mailbox, push_host_retirement_attestation,
    rescan_host_cleanup, reset_mailbox, retry_host_cleanup, revoke_admin_client_binding,
    revoke_admin_host_session,
};
use crate::core::api::profile_host::{
    issue_address_evidence, issue_client_host_binding, issue_host_session, refresh_host_session,
    revoke_client_host_binding, revoke_host_session,
};
use crate::core::api::send::send_email;
use crate::core::api::types::*;
use crate::core::api::types::{SSE_HEARTBEAT_SECS, SSE_MAX_LIFE_SECS};
use crate::core::api::welcome::send_welcome;
use crate::core::api::whoami::whoami;
use crate::core::pending_notifier::{NotifyKey, PendingNotifier, WaitOutcome};
use crate::core::storage::{Database, DomainAddrMetaRecord};
use crate::core::strategy::RouterHook;
use futures_util::stream::unfold;

pub fn create_router(
    state: HttpState,
    router_hook: Arc<dyn RouterHook>,
    domain_handler: Option<axum::routing::MethodRouter<HttpState>>,
    list_domain_handler: Option<axum::routing::MethodRouter<HttpState>>,
    send_handler: Option<axum::routing::MethodRouter<HttpState>>,
    whitelist_handler: Option<axum::routing::MethodRouter<HttpState>>,
) -> Router {
    // Health check: no IP restriction — open access
    let health = Router::new()
        .route("/health", get(health_check))
        .with_state(state.clone());

    // API routes: auth layer
    let api_env_factory = state.factories.email.env_factory.clone();
    // Body cap tracks the configured attachment limit (P2-2): the auth layer
    // buffers the full body for signature hashing, so it must accept at least
    // as much as the upload handler will later accept.
    // D6: per-route body caps for the auth layer's streaming read — regular
    // JSON routes 1 MB; the upload endpoint gets the configured attachment
    // limit + 1 MB margin for MIME framing.
    let body_caps = crate::core::api::auth::BodyCaps {
        regular: crate::core::api::auth::REGULAR_API_BODY_CAP,
        attachment: state.config.storage.attachment_max_size as u64 + 1024 * 1024,
    };
    let api = Router::new()
        // API Key CRUD
        .route("/api/v1/key/rotate", post(rotate_own_key))
        // Outbound send
        .route(
            "/api/v1/send",
            send_handler.unwrap_or_else(|| post(send_email)),
        )
        .route("/api/v1/system/welcome", post(send_welcome))
        // Whoami
        .route("/api/v1/whoami", get(whoami))
        .route("/api/v1/did/bindings", post(enroll_did_binding))
        .route("/api/v1/domain-control/:domain", get(get_domain_control))
        .route(
            "/api/v1/domain-control/:domain/verify",
            post(verify_domain_control),
        )
        .route(
            "/api/v1/domain-control/:domain/reissue",
            post(reissue_domain_control),
        )
        .route(
            "/api/v1/domain-control/:domain/revoke",
            post(revoke_domain_control),
        )
        .route("/api/v1/did/bindings/primary", post(set_primary_binding))
        .route("/api/v1/did/bindings/renew", post(renew_binding))
        .route("/api/v1/did/bindings/revoke", post(revoke_binding))
        .route(
            "/api/v1/host-identity-anchors",
            post(register_host_identity_anchor),
        )
        .route(
            "/api/v1/address-host-bindings/offer",
            post(offer_address_host_binding),
        )
        .route(
            "/api/v1/address-host-bindings",
            post(issue_address_host_binding),
        )
        .route(
            "/api/v1/admin/address-host-bindings/:binding_hash/revoke",
            post(revoke_address_host_binding_admin),
        )
        .route(
            "/api/v1/admin/host-identity/anchor",
            post(enroll_gateway_host_identity),
        )
        // Attachments
        .route("/api/v1/upload", post(upload_attachment))
        .route("/api/v1/attachments/:id", get(download_attachment))
        // System CRUD via RouterHook
        // Admin: system domain CRUD
        .route(
            "/api/v1/admin/systems/:sid/domains",
            domain_handler.unwrap_or_else(|| post(create_system_domain)),
        )
        .route(
            "/api/v1/admin/systems/:sid/domains",
            list_domain_handler.unwrap_or_else(|| get(list_system_domains)),
        )
        .route(
            "/api/v1/admin/system-domains/:id",
            put(update_system_domain),
        )
        .route(
            "/api/v1/admin/system-domains/:id",
            delete(delete_system_domain),
        )
        // Admin: agent address registration (under existing bare domain)
        .route(
            "/api/v1/admin/systems/:sid/addresses",
            post(register_address),
        )
        // Admin: single-address read-only probe (existence + validity ONLY;
        // no list endpoint and no row content — see get_address_status)
        .route(
            "/api/v1/admin/systems/:sid/addresses/:addr",
            get(get_address_status),
        )
        // Admin: agent metadata (manager, signature, persona, webhook)
        .route("/api/v1/admin/agent-meta/:email", put(update_agent_meta))
        // Platform-only manager recovery (explicit break-glass; audited).
        .route(
            "/api/v1/platform/agent-meta/:email/manager-recover",
            post(recover_agent_manager),
        )
        // Admin: agent-scoped key-value state (profiles, summaries, message metadata)
        .route("/api/v1/agent-state/:key", get(get_agent_state))
        .route("/api/v1/agent-state/:key", put(put_agent_state))
        .route("/api/v1/agent-state/:key", delete(delete_agent_state))
        // Admin: contact profiles (semantic: atomic write + name index + search)
        .route("/api/v1/contacts/:address", put(put_contact_profile))
        .route("/api/v1/contacts/:address", get(get_contact_profile))
        .route("/api/v1/contacts", get(get_contacts_by_name))
        // Admin: whitelist CRUD
        .route(
            "/api/v1/whitelists",
            post(whitelist_handler.unwrap_or_else(|| post(create_whitelist))),
        )
        .route("/api/v1/whitelists", get(list_whitelists))
        .route("/api/v1/whitelists/check", get(check_whitelist))
        .route("/api/v1/whitelists/:id", put(update_whitelist))
        .route("/api/v1/whitelists/:id", delete(delete_whitelist))
        .route("/api/v1/whitelists", delete(delete_whitelist_by_params))
        .route("/api/v1/whitelists", put(update_whitelist_by_params))
        // Admin: pending deliveries (pull-mode for aimail-bridge)
        // Retired pull scopes (owner ruling 2026-11-26): one pull transport remains, the
        // AimailClientId aggregate below. These three stay ROUTED so an old client gets a precise
        // 410 instead of a 404 that looks like a typo. Webhook PUSH never used them and is
        // unaffected.
        .route(
            "/api/v1/admin/pending",
            post(retired_pull_scope).get(retired_pull_scope),
        )
        .route(
            "/api/v1/admin/pending/stream",
            get(retired_pull_scope).post(retired_pull_scope),
        )
        .route(
            "/api/v1/admin/pending/ack",
            post(retired_pull_scope).get(retired_pull_scope),
        )
        // AimailClientId aggregation (one client identity, many addresses)
        .route(
            "/api/v1/aimail-client/pending",
            post(list_aimail_client_pending),
        )
        .route(
            "/api/v1/aimail-client/pending/ack",
            post(ack_aimail_client_pending),
        )
        .route(
            "/api/v1/aimail-client/pending/stream",
            get(aimail_client_stream),
        )
        .route("/api/v1/aimail-client/rebind", post(rebind_aimail_client))
        .route(
            "/api/v1/admin/aimail-client/rebind",
            post(admin_rebind_aimail_client),
        )
        .route("/api/v1/aimail-client/leave", post(leave_aimail_client))
        .route(
            "/api/v1/admin/aimail-client/remove",
            post(admin_remove_aimail_client_member),
        )
        // Admin: probe inbound-endpoint reachability (CLI install webhook plan,
        // 2026-10-13: restored from v1.0; pure TCP classifier — the caller
        // interprets the error class, e.g. the agent probe treats
        // connection_refused as "path open, process not yet listening")
        .route("/api/v1/admin/probe-webhook", post(probe_webhook))
        // Admin: check if domain exists globally (integrate.sh domain uniqueness)
        .route("/api/v1/admin/domains/check", get(check_domain_exists))
        // Frozen 04 admin retirement/cleanup, client-binding/session and mailbox routes.
        .route(
            "/api/v1/admin/host-retirements/poll",
            post(poll_host_retirements),
        )
        .route(
            "/api/v1/admin/host-retirements/attestation",
            post(push_host_retirement_attestation),
        )
        .route(
            "/api/v1/admin/host-retirements/cleanup/rescan",
            post(rescan_host_cleanup),
        )
        .route(
            "/api/v1/admin/host-retirements/:host_id",
            get(get_host_retirement),
        )
        .route(
            "/api/v1/admin/host-retirements/:host_id/cleanup",
            get(get_host_cleanup),
        )
        .route(
            "/api/v1/admin/host-retirements/:host_id/cleanup/retry",
            post(retry_host_cleanup),
        )
        .route(
            "/api/v1/admin/client-host-bindings/:binding_id",
            get(get_admin_client_binding),
        )
        .route(
            "/api/v1/admin/client-host-bindings/:binding_id/revoke",
            post(revoke_admin_client_binding),
        )
        .route(
            "/api/v1/admin/host-sessions/:session_id",
            get(get_admin_host_session),
        )
        .route(
            "/api/v1/admin/host-sessions/:session_id/revoke",
            post(revoke_admin_host_session),
        )
        .route(
            "/api/v1/admin/internal-addresses/:address/mailbox",
            get(get_mailbox_status),
        )
        .route(
            "/api/v1/admin/internal-addresses/:address/provision",
            post(provision_mailbox),
        )
        .route(
            "/api/v1/admin/internal-addresses/:address/mailbox-reset",
            post(reset_mailbox),
        )
        .with_state(state.clone())
        .route_layer(axum::middleware::from_fn(move |req, next| {
            let ef = api_env_factory.clone();
            let caps = body_caps;
            async move { auth_layer(ef, req, next, caps).await }
        }));

    let base_router = Router::new()
        .merge(health)
        .merge(api)
        // M2: the anchor record is public trust data (no API key): a peer gateway must be able to
        // read it when a mail crosses gateways. The SDK still recomputes the binding preimage.
        .route(
            "/api/v1/did/anchor/:anchor_id",
            get(crate::core::api::did::get_did_anchor),
        )
        .route(
            "/api/v1/hosts/:host_id/identity-status",
            get(get_host_identity_status),
        )
        .route(
            "/api/v1/address-host-bindings/:binding_hash/status",
            get(get_address_host_binding_status),
        )
        // Phase 1 external-address binding: public page/App family. No API key:
        // the one-time email ticket, QR challenge, binding-mail header secret and
        // HostExecutionProof are the authorization evidence.
        .route(
            "/api/v1/public/external-bindings/applications",
            post(crate::core::api::external_bindings::create_external_binding_application),
        )
        .route(
            "/api/v1/public/external-bindings/applications/:application_id",
            get(crate::core::api::external_bindings::get_external_binding_application),
        )
        .route(
            "/api/v1/public/external-bindings/applications/:application_id/confirm",
            post(crate::core::api::external_bindings::confirm_external_binding_application),
        )
        .route(
            "/api/v1/public/external-bindings/confirm",
            post(crate::core::api::external_bindings::confirm_external_binding),
        )
        .route(
            "/api/v1/public/external-bindings/unbind",
            post(crate::core::api::external_bindings::unbind_external_binding),
        )
        .route("/api/v1/address-authority", get(get_address_authority))
        .route(
            "/api/v1/did/anchor/email/:email",
            get(crate::core::api::did::get_email_binding_anchor),
        )
        .route(
            "/api/v1/domain-control/:domain/status",
            get(crate::core::api::domain_control::get_domain_control_status),
        )
        // Activation: the only address activation path (v2, ClientJoin-v2). The
        // legacy `/activate-address` route and ClientJoin-v1 are gone.
        .route(
            "/api/v1/activate-address-code",
            post(crate::core::api::activation::activate_address_code_compat_handler),
        )
        // Owner release (HostDID-signed AIMail-AddressRelease-v1, no API key).
        .route(
            "/api/v1/address/workspace-binding/release",
            post(crate::core::api::activation::release_workspace_binding_handler),
        )
        // The self-adapting installer: ONE url per host, whatever the OS. Served as plain text so
        // `curl ... | sh` and `iwr ... | iex` work directly, no OS guessing by the agent.
        .route(
            "/api/v1/agent-setup/bootstrap",
            get(crate::core::api::agent_setup::agent_setup_bootstrap),
        )
        .route(
            "/api/v1/agent-setup",
            get(crate::core::api::agent_setup::agent_setup_index),
        )
        // Frozen 04 HOST/SESSION routes are mounted outside the legacy API-key middleware.
        .route(
            "/api/v1/client-host-bindings",
            post(issue_client_host_binding),
        )
        .route(
            "/api/v1/client-host-bindings/:binding_id/revoke",
            post(revoke_client_host_binding),
        )
        .route("/api/v1/host-sessions", post(issue_host_session))
        .route(
            "/api/v1/host-sessions/:session_id/refresh",
            post(refresh_host_session),
        )
        .route(
            "/api/v1/host-sessions/:session_id/revoke",
            post(revoke_host_session),
        )
        .route("/api/v1/address-evidence", post(issue_address_evidence))
        .with_state(state.clone());

    let router = router_hook.mount(base_router);
    // Auto-register a2a_board toolset API (available to all consumers)
    let board_routes = {
        // Board routes use Bearer token auth (board_members.board_token),
        // NOT API key auth. Each handler calls verify_board_token() internally.
        // Routes are intentionally outside the api auth_layer.
        Router::new()
            .route(
                "/api/v1/board/:board_id/task/:task_id",
                get(crate::board::handlers::handle_get_task),
            )
            .route(
                "/api/v1/board/:board_id/tasks",
                get(crate::board::handlers::handle_list_tasks),
            )
            .route(
                "/api/v1/board/:board_id/members",
                get(crate::board::handlers::handle_list_members),
            )
            .route(
                "/api/v1/board/:board_id/status",
                get(crate::board::handlers::handle_board_status),
            )
            .route(
                "/api/v1/board/:board_id/roles",
                get(crate::board::handlers::handle_list_roles),
            )
            .route(
                "/api/v1/board/:board_id/task/:task_id/heartbeat",
                post(crate::board::handlers::handle_post_heartbeat),
            )
            .with_state(state.clone())
    }; // end board_routes block
    let guard = crate::core::http_guard::HttpGuard::from_config(&state.config.http);
    router
        .merge(board_routes)
        .layer(axum::middleware::from_fn(
            crate::core::api::route_manifest::manifest_guard,
        ))
        .layer(axum::middleware::from_fn_with_state(
            guard,
            crate::core::http_guard::http_guard_middleware,
        ))
}

/// POST /api/v1/key/rotate — Rotate own API key (any scope).
async fn rotate_own_key(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    use crate::core::api::auth::sha256_hex;
    use uuid::Uuid;
    let raw_key = Uuid::new_v4().to_string().replace('-', "");
    let key_hash = crate::core::api::seal::store_hash(&sha256_hex(&raw_key));
    let new_prefix = &raw_key[..8];
    let Some(key_id) = api_key.id else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "forbidden".to_string(),
                detail: Some("DID principals have no API key to rotate".to_string()),
            }),
        ));
    };
    if let Some(profile) = crate::core::api::profile_guard::profile_runtime(&state) {
        if profile
            .api_key_owner_host_id(key_id)
            .await
            .map_err(crate::core::api::profile_guard::map_profile_error)?
            .is_some()
        {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "legacy_api_key_forbidden".to_string(),
                    detail: Some("Profile clients have no API keys".to_string()),
                }),
            ));
        }
    }
    match state
        .factories
        .email
        .env_factory
        .rotate_api_key(key_id, &key_hash, new_prefix)
        .await
    {
        Ok(Some(_record)) => Ok(Json(serde_json::json!({"raw_key": raw_key}))),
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
}

// ── System Domain CRUD ──

pub async fn create_system_domain(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(tid): Path<String>,
    Json(req): Json<CreateSystemDomainRequest>,
) -> Result<(StatusCode, Json<SystemDomainResponse>), (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["system"])?;

    // D2 write-side boundary: a `system`-scoped key manages only its own
    // system's resources; cross-system writes are refused before any DB
    // mutation. Platform admins are unrestricted (mirrors the read-side
    // exemption in list_system_domains / get_address_status).
    if !is_platform_admin_scope(&api_key) && api_key.system_id != tid {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "forbidden".into(),
                detail: Some(format!(
                    "Key system '{}' cannot manage system '{}'",
                    api_key.system_id, tid
                )),
            }),
        ));
    }

    // This endpoint is for bare domains only.
    if req.domain.contains('@') {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_domain".to_string(),
                detail: Some("Use POST /api/v1/admin/systems/{sid}/addresses to register agent email addresses".to_string()),
            }),
        ));
    }

    // Only enforce domain match for agent/scoped keys, not for system admins
    let is_admin_like = is_system_admin_scope(&api_key);
    if !is_admin_like {
        require_domain_match(&api_key, &req.domain)?;
    }
    // Verify system exists
    match state.factories.email.env_factory.resolve_system(&tid).await {
        Ok(Some(_)) => {
            // ── Domain admission check (only for bare domains) ──
            state
                .extensions
                .admission_gate
                .admit_domain(&tid)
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
    }

    match state
        .factories
        .email
        .env_factory
        .create_domain(
            &req.id,
            &tid,
            &req.domain,
            req.webhook_url.as_deref(),
            req.webhook_secret.as_deref(),
            req.manager_address.as_deref(),
        )
        .await
    {
        Ok(record) => {
            if let Some(client) = state.anchor_client.as_ref() {
                let issuer = client.participant_did().to_string();
                let payload =
                    aimail_protocol::anchor::domain_control_preimage(&req.domain, &issuer)
                        .map_err(|error| {
                            (
                                StatusCode::BAD_REQUEST,
                                Json(ErrorResponse {
                                    error: "invalid_domain".to_string(),
                                    detail: Some(error.to_string()),
                                }),
                            )
                        })?;
                let payload_hash = aimail_protocol::anchor::payload_hash(&payload);
                let valid_until =
                    (chrono::Utc::now().timestamp() + 365 * 24 * 60 * 60).max(0) as u64;
                let anchor_id = client
                    .create_anchor(
                        chain_sdk::AnchorType::DomainControl,
                        &payload_hash,
                        valid_until,
                        chain_sdk::AnchorCreateOptions {
                            subject: Some(chain_sdk::AnchorSubject::Domain(req.domain.clone())),
                            public_payload: None,
                            service_id: None,
                            idempotency_key: None,
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(|error| {
                        (
                            StatusCode::BAD_GATEWAY,
                            Json(ErrorResponse {
                                error: "domain_control_anchor_failed".to_string(),
                                detail: Some(error.to_string()),
                            }),
                        )
                    })?;
                let txt_name = aimail_protocol::anchor::domain_control_txt_name(&req.domain);
                let txt_value = aimail_protocol::anchor::domain_control_txt_value(&anchor_id);
                state
                    .factories
                    .email
                    .env_factory
                    .db
                    .upsert_domain_control(
                        &req.domain,
                        &anchor_id,
                        &txt_name,
                        &txt_value,
                        Some(valid_until as i64),
                    )
                    .await
                    .map_err(|error| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(ErrorResponse {
                                error: "database_error".to_string(),
                                detail: Some(error.to_string()),
                            }),
                        )
                    })?;
                let _ = state
                    .factories
                    .email
                    .env_factory
                    .db
                    .record_domain_control_event(&req.domain, "issued", Some(&anchor_id), None)
                    .await;
            }
            info!(
                operation = "domain_created",
                system_domain_id = %req.id,
                system_id = %tid,
                domain = %req.domain,
                "System domain created"
            );
            let resp: SystemDomainResponse = record.into();
            Ok((StatusCode::CREATED, Json(resp)))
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

// ── Agent Address Registration ──

#[derive(Debug, Deserialize)]
pub struct RegisterAddressQuery {
    #[serde(default)]
    pub generate_code: bool,
}

/// Resolve the manager an address registration actually writes.
///
/// Precedence (first non-empty wins, values trimmed):
///   1. explicit `manager_address` from the request body
///   2. per-system default (`systems.manager_address`, persisted at activation)
///   3. config-file default (`[admin] manager_default`, empty by default)
///
/// `None` means "no manager source at all" — the address is registered
/// without a manager row (never a `value=''` whitelist row).
fn resolve_effective_manager(
    explicit: Option<&str>,
    system_default: Option<&str>,
    config_default: Option<&str>,
) -> Option<String> {
    [explicit, system_default, config_default]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|m| !m.is_empty())
        .map(str::to_string)
}

/// POST /api/v1/admin/systems/:sid/addresses — Register an agent email address.
async fn register_address(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(tid): Path<String>,
    Query(query): Query<RegisterAddressQuery>,
    Json(req): Json<RegisterAddressRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["system", "agent_admin"])?;

    // Extract bare domain from the email address
    let bare_domain = req.email.rsplit('@').next().unwrap_or("");
    if bare_domain.is_empty() || !req.email.contains('@') {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_email".to_string(),
                detail: Some("email must be a valid agent@domain address".to_string()),
            }),
        ));
    }

    // Validate local-part characters (RFC 5321 atext minus '.',
    // which is reserved as persona/system-id separator).
    // Persona prefix is NOT present during registration — it is
    // added dynamically by the inbound SMTP receiver.
    //
    // Mode is determined by system_id prefix:
    //   shared-* → profile.system_name@domain (exactly 1 dot)
    //   other    → profile@domain (no dots)
    let local = req.email.rsplit('@').nth(1).unwrap_or("");
    if local.is_empty() || local.len() > 64 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_email".to_string(),
                detail: Some("local-part must be 1-64 characters".to_string()),
            }),
        ));
    }

    let dot_count = local.bytes().filter(|&b| b == b'.').count();

    if tid.starts_with("shared-") {
        // ── Shared domain: profile.system_name@domain ──
        if dot_count != 1 {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_email".to_string(),
                    detail: Some(
                        "shared-domain address must use profile.system_id@domain format"
                            .to_string(),
                    ),
                }),
            ));
        }
        let (profile, sys_id) = local.split_once('.').unwrap();
        if profile.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_email".into(),
                    detail: Some("profile segment must not be empty".into()),
                }),
            ));
        }
        if let Some(bad) = profile.bytes().find(|&b| !is_atext_no_dot(b)) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_email".into(),
                    detail: Some(format!(
                        "illegal char in profile: '{}' (0x{:02X})",
                        bad as char, bad
                    )),
                }),
            ));
        }
        // Validate system_id naming rules (same as activate_system.py SYSNAME_RE):
        // lowercase start, 3-8 chars, [a-z0-9_-] only, not "a2a" or ".a2a"
        if !sys_id
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase())
            || sys_id.len() < 3
            || sys_id.len() > 8
            || sys_id
                .bytes()
                .any(|b| !matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_email".into(),
                    detail: Some(
                        "system-id must be 3-8 chars, lowercase letter start, [a-z0-9_-] only"
                            .into(),
                    ),
                }),
            ));
        }
        if sys_id == "a2a" || sys_id.contains(".a2a") {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_email".into(),
                    detail: Some("'a2a' is a reserved system-id".into()),
                }),
            ));
        }
    } else {
        // ── Non-shared: no dots. ".a2a@" is reserved exclusively for
        // board addresses ({short}.a2a@{domain}) — registering any
        // address carrying that marker is rejected (same rationale as
        // the reserved 'a2a' system-id on shared domains).
        if local.ends_with(".a2a") {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_email".to_string(),
                    detail: Some("'.a2a@' is reserved for board addresses".to_string()),
                }),
            ));
        }
        if dot_count != 0 {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_email".to_string(),
                    detail: Some("non-shared address must not contain dots".to_string()),
                }),
            ));
        }
        if let Some(bad) = local.bytes().find(|&b| !is_atext_no_dot(b)) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_email".to_string(),
                    detail: Some(format!(
                        "illegal character '{}' in local-part (0x{:02X})",
                        bad as char, bad
                    )),
                }),
            ));
        }
    }

    // agent_admin scope: must match their domain
    if is_agent_admin_scope(&api_key) {
        require_domain_match(&api_key, bare_domain)?;
    }

    // Verify system exists
    let system = state
        .factories
        .email
        .env_factory
        .resolve_system(&tid)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
    if system.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "System not found".to_string(),
                detail: None,
            }),
        ));
    }

    // ── Existing address vs initial provisioning (D-09, plan §5.3) ──
    // Manager changes after provisioning go only through the two-phase
    // safety-officer transfer or the platform recovery entry. Registration may
    // set the initial manager for a NEW address, but must never rewrite an
    // existing address's manager/meta/whitelist.
    let env_factory = &state.factories.email.env_factory;
    let database_error = |e: crate::core::errors::AppError| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Database error".to_string(),
                detail: Some(e.to_string()),
            }),
        )
    };
    let existing_address = env_factory
        .lookup_domain_addr(&req.email)
        .await
        .map_err(database_error)?;
    let existing_binding = env_factory
        .db
        .get_address_workspace_binding(&req.email)
        .await
        .map_err(database_error)?;
    let existing_membership = env_factory
        .db
        .get_aimail_client_address(&req.email)
        .await
        .map_err(database_error)?;
    let existing_meta = env_factory
        .db
        .get_domain_addr_meta(&req.email)
        .await
        .map_err(database_error)?;
    // A DELETE of system_domains (and/or domain_addr_meta) must not make an
    // address that still has a binding or Host membership look brand-new to the
    // manager-two-phase invariant.
    let existing_system_ids: Vec<&str> = [
        existing_address.as_ref().map(|r| r.system_id.as_str()),
        existing_binding.as_ref().map(|r| r.system_id.as_str()),
        existing_membership.as_ref().map(|r| r.system_id.as_str()),
        existing_meta.as_ref().map(|r| r.system_id.as_str()),
    ]
    .into_iter()
    .flatten()
    .collect();
    if existing_system_ids.iter().any(|sid| *sid != tid) {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "already_exists".to_string(),
                detail: Some(format!(
                    "Domain '{}' already exists (owned by another system)",
                    req.email
                )),
            }),
        ));
    }
    let is_existing_address = !existing_system_ids.is_empty();
    let requested_manager = req
        .manager_address
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let effective_manager = if is_existing_address {
        let current_manager = existing_meta
            .as_ref()
            .map(|meta| meta.manager_address.as_str())
            .unwrap_or("");
        if let Some(requested) = requested_manager {
            if !requested.eq_ignore_ascii_case(current_manager) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "manager_address_not_writable".to_string(),
                        detail: Some(
                            "an existing address's manager can only be changed through the \
                             two-phase manager transfer flow or the platform recovery endpoint"
                                .to_string(),
                        ),
                    }),
                ));
            }
        }
        // Ignore per-system/config defaults on re-registration and do not write
        // domain_addr_meta from this endpoint.
        None
    } else {
        // Initial provisioning keeps the documented precedence:
        // explicit > per-system default > config-file default.
        resolve_effective_manager(
            req.manager_address.as_deref(),
            system.as_ref().map(|s| s.manager_address.as_str()),
            state.config.admin.manager_default.as_deref(),
        )
    };

    // Verify the domain anchor exists under this system.
    // Lookup key: non-shared → bare domain (e.g. "company.com");
    // shared → system anchor "system_name@bare_domain" (e.g.
    // "vfy@aimail.token.tm"), derived from the address's system_name
    // segment. Both modes resolve through the same table lookup and
    // the same system_id equality check below — only the key differs.
    let lookup_key = if tid.starts_with("shared-") {
        let sys_name = local.rsplit('.').next().unwrap_or("");
        format!("{}@{}", sys_name, bare_domain)
    } else {
        bare_domain.to_string()
    };
    let domain_record = state
        .factories
        .email
        .env_factory
        .lookup_domain_addr(&lookup_key)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?
        .ok_or_else(|| {
            let (err, detail) = if tid.starts_with("shared-") {
                (
                    "System anchor not found".to_string(),
                    Some(format!(
                        "System anchor '{}' not found — the shared-domain system must be activated to create it",
                        lookup_key
                    )),
                )
            } else {
                (
                    "Bare domain not found".to_string(),
                    Some(format!(
                        "Register domain '{}' first via POST /api/v1/admin/systems/{}/domains",
                        bare_domain, tid
                    )),
                )
            };
            (StatusCode::PRECONDITION_FAILED, Json(ErrorResponse { error: err, detail }))
        })?;

    if !domain_record.is_active {
        return Err((
            StatusCode::PRECONDITION_FAILED,
            Json(ErrorResponse {
                error: "Domain is inactive".to_string(),
                detail: None,
            }),
        ));
    }

    // The anchor must belong to the requesting system (same equality
    // check for both modes — the shared anchor is owned by its system).
    if domain_record.system_id != tid {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "forbidden".to_string(),
                detail: Some("Domain does not belong to this system".to_string()),
            }),
        ));
    }

    // ── Address admission check ──
    state
        .extensions
        .admission_gate
        .admit_address(&tid)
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

    // Create system_domains + domain_addr_meta for the agent email
    match state
        .factories
        .email
        .env_factory
        .create_domain(
            &req.id,
            &tid,
            &req.email,
            req.webhook_url.as_deref(),
            req.webhook_secret.as_deref(),
            effective_manager.as_deref(),
        )
        .await
    {
        Ok(record) => {
            info!(
                operation = "agent_address_registered",
                system_id = %tid,
                email = %req.email,
                domain = %bare_domain,
                "Agent address registered"
            );
            // Auto-create bidirectional whitelist: agent <-> manager. Uses
            // the EFFECTIVE manager (explicit or default) — a default manager
            // that is not whitelisted cannot receive from or reply to the
            // agent, which would break the closure the default promises.
            if let Some(manager) = effective_manager.as_deref() {
                if let Err(e) = state
                    .factories
                    .email
                    .env_factory
                    .create_whitelist_entry(
                        &req.email,
                        "all",
                        manager,
                        Some("Agent <-> Manager (auto-created)"),
                    )
                    .await
                {
                    warn!(operation = "auto_whitelist_failed", email = %req.email, error = %e);
                }
            }
            let resp: SystemDomainResponse = record.into();

            if query.generate_code {
                match crate::core::api::activation::generate_activation_codes(
                    &state.factories.email.env_factory.db,
                    &tid,
                    bare_domain,
                    Some(&req.email),
                    1,
                )
                .await
                {
                    Ok(codes) => {
                        if codes.is_empty() {
                            return Err((
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(ErrorResponse {
                                    error: "Backend returned empty code list".to_string(),
                                    detail: None,
                                }),
                            ));
                        }
                        let raw_code = codes.into_iter().next().unwrap_or_default();
                        Ok((
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "status": "created",
                                "domain": resp,
                                "activation_code": raw_code,
                            })),
                        ))
                    }
                    Err(e) => Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Failed to generate activation code".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    )),
                }
            } else {
                Ok((
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "status": "created",
                        "domain": resp,
                    })),
                ))
            }
        }
        Err(e) if matches!(&e, AppError::Conflict(_)) => {
            // A cross-system collision (or a racing same-system registration) never
            // touches the existing address's manager/meta/whitelist. The earlier
            // existence check normally returns this 409 before any side effect; this
            // arm keeps the race path side-effect-free too.
            Err((
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "already_exists".to_string(),
                    detail: Some(e.to_string()),
                }),
            ))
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

/// Fill the agent-meta fields (manager_address / agent_signature / agent_persona)
/// on a domain response from its `domain_addr_meta` row. Bare domains have no
/// meta row → fields stay empty.
fn apply_domain_meta(resp: &mut SystemDomainResponse, meta: Option<&DomainAddrMetaRecord>) {
    if let Some(m) = meta {
        resp.manager_address = m.manager_address.clone();
        resp.agent_signature = m.agent_signature.clone();
        resp.agent_persona = m.agent_persona.clone();
    }
}

/// GET /api/v1/admin/systems/:sid/domains — List domains for a system.
async fn list_system_domains(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(tid): Path<String>,
) -> Result<Json<Vec<SystemDomainResponse>>, (StatusCode, Json<ErrorResponse>)> {
    // Platform admin: unrestricted access to all systems
    if is_platform_admin_scope(&api_key) {
        // allowed
    } else {
        require_scope_any(&api_key, &["system"])?;
        // Guard: system-scoped key only sees own system's domains
        if api_key.system_id != tid {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Cross-system access denied".into(),
                    detail: Some(format!(
                        "Key system '{}' cannot list domains of system '{}'",
                        api_key.system_id, tid
                    )),
                }),
            ));
        }
    }
    match state
        .factories
        .email
        .env_factory
        .list_domains_by_system(&tid)
        .await
    {
        Ok(records) => {
            // Enrich address-type records with their per-agent meta so the
            // response carries manager_address / agent_signature / agent_persona
            // instead of empty strings.
            let metas = state
                .factories
                .email
                .env_factory
                .list_domain_addr_meta_by_system(&tid)
                .await
                .unwrap_or_default();
            let meta_by_addr: std::collections::HashMap<&str, &DomainAddrMetaRecord> = metas
                .iter()
                .map(|m| (m.email_address.as_str(), m))
                .collect();
            let resp = records
                .into_iter()
                .map(|r| {
                    let mut resp: SystemDomainResponse = r.clone().into();
                    if r.domain.contains('@') {
                        if let Some(m) = meta_by_addr.get(r.domain.as_str()) {
                            apply_domain_meta(&mut resp, Some(m));
                        }
                    }
                    resp
                })
                .collect();
            Ok(Json(resp))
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

/// GET /api/v1/admin/domains/check?domain=xxx — Check if a domain is registered in any system.
async fn check_domain_exists(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    axum::extract::Query(params): axum::extract::Query<HashMap<String, String>>,
) -> Result<Json<HashMap<String, bool>>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["platform", "system"])?;
    let domain = params.get("domain").map(|s| s.as_str()).unwrap_or("");
    if domain.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Missing 'domain' query parameter".to_string(),
                detail: None,
            }),
        ));
    }
    let exists = state
        .factories
        .email
        .env_factory
        .lookup_domain_addr(domain)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?
        .is_some();
    let mut result = HashMap::new();
    result.insert("exists".to_string(), exists);
    Ok(Json(result))
}

/// PUT /api/v1/admin/system-domains/:id — Update a system domain.
async fn update_system_domain(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(id): Path<String>,
    Json(req): Json<UpdateSystemDomainRequest>,
) -> Result<Json<SystemDomainResponse>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["system"])?;
    // Verify existence and domain ownership
    let existing_domain = match state.factories.email.env_factory.resolve_domain(&id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "System domain not found".to_string(),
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

    // D2 write-side boundary: a `system`-scoped key manages only its own
    // system's resources; cross-system writes are refused before any DB
    // mutation. Platform admins are unrestricted (mirrors the read-side
    // exemption in list_system_domains / get_address_status).
    if !is_platform_admin_scope(&api_key) && existing_domain.system_id != api_key.system_id {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "forbidden".into(),
                detail: Some(format!(
                    "Domain '{}' belongs to system '{}', not '{}'",
                    existing_domain.domain, existing_domain.system_id, api_key.system_id
                )),
            }),
        ));
    }

    // Domain ownership check — skipped for admin-scoped keys
    let is_admin_like = is_system_admin_scope(&api_key);
    if !is_admin_like {
        let req_domain = existing_domain
            .domain
            .rsplit('@')
            .next()
            .unwrap_or(&existing_domain.domain);
        require_domain_match(&api_key, req_domain)?;
    }

    match state
        .factories
        .email
        .env_factory
        .update_domain(
            &id,
            req.webhook_url.as_deref(),
            req.webhook_secret.as_deref(),
            req.is_active,
        )
        .await
    {
        Ok(update_result) => match update_result {
            Some(record) => {
                info!(operation = "domain_updated", system_domain_id = %id, "System domain updated");
                let mut resp: SystemDomainResponse = record.clone().into();
                // Enrich address-type records with their per-agent meta.
                if record.domain.contains('@') {
                    if let Ok(Some(meta)) = state
                        .factories
                        .email
                        .env_factory
                        .resolve_domain_addr_meta(&record.domain)
                        .await
                    {
                        apply_domain_meta(&mut resp, Some(&meta));
                    }
                }
                Ok(Json(resp))
            }
            None => Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "System domain not found".to_string(),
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
}

/// DELETE /api/v1/admin/system-domains/:id — Delete a system domain.
async fn delete_system_domain(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["system"])?;
    // Verify existence and domain ownership
    let existing_domain = match state.factories.email.env_factory.resolve_domain(&id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "System domain not found".to_string(),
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

    // D2 write-side boundary: a `system`-scoped key manages only its own
    // system's resources; cross-system writes are refused before any DB
    // mutation. Platform admins are unrestricted (mirrors the read-side
    // exemption in list_system_domains / get_address_status).
    if !is_platform_admin_scope(&api_key) && existing_domain.system_id != api_key.system_id {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "forbidden".into(),
                detail: Some(format!(
                    "Domain '{}' belongs to system '{}', not '{}'",
                    existing_domain.domain, existing_domain.system_id, api_key.system_id
                )),
            }),
        ));
    }

    let is_admin_like = is_system_admin_scope(&api_key);
    if !is_admin_like {
        let req_domain = existing_domain
            .domain
            .rsplit('@')
            .next()
            .unwrap_or(&existing_domain.domain);
        require_domain_match(&api_key, req_domain)?;
    }

    match state.factories.email.env_factory.delete_domain(&id).await {
        Ok(()) => {
            info!(operation = "domain_deleted", system_domain_id = %id, "System domain deleted");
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

// ── Single-address read-only probe ──

/// Response of `GET /api/v1/admin/systems/:sid/addresses/:addr`.
///
/// **Exactly two booleans — never a row.** The endpoint exists so a caller
/// (gate / quota pre-check) can ask "is this address there, and is it
/// usable?" without the gateway ever serializing a row: no `webhook_url`, no
/// `webhook_secret`, no manager/signature/persona, no id, no timestamps.
/// A list/enumeration endpoint over a system's addresses was explicitly
/// rejected by the owner for the same data-security reason.
///
/// `valid` = the `system_domains` row is active AND its
/// `domain_addr_meta.expires_at` (the M3 address-lifecycle lease) has not
/// passed. `exists` = a `system_domains` row whose `domain_addr` equals the
/// probe AND belongs to the probed system.
///
/// The struct having no other fields is load-bearing: the unit tests assert
/// the serialized object has exactly `{exists, valid}`, so a future field
/// cannot be added silently.
#[derive(Debug, Serialize)]
struct AddressStatusResponse {
    exists: bool,
    valid: bool,
}

impl AddressStatusResponse {
    /// The single non-disclosing answer. Used for "no such row", for a value
    /// that cannot be an address, and for every unauthorized agent-scope
    /// probe — identical bytes in all three cases, so the response is not an
    /// existence oracle.
    fn absent() -> Self {
        Self {
            exists: false,
            valid: false,
        }
    }
}

/// GET /api/v1/admin/systems/:sid/addresses/:addr — read-only existence +
/// validity probe for ONE address (`:addr` = the full email, URL-encoded).
///
/// Authorization reuses the existing scope predicates — no second auth model:
/// - `platform` → any system, any address (same rule as GET .../domains);
/// - `system` / `agent_admin` → only its own system; a foreign `:sid` is
///   `403` like the sibling handlers (a 403 confirms no row);
/// - `agent` → only its own address under its own system; any other probe
///   (another address, or another system) returns the neutral
///   `{false,false}`, byte-identical to a nonexistent address ⇒ no
///   existence leak. The DB is not even queried in that case;
/// - any other scope (`bridge`, …) → `403` via `require_scope_any`.
///
/// A value without `@` can never report `exists = true`: this endpoint
/// probes addresses, never the bare-domain rows that share the table.
async fn get_address_status(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path((tid, addr)): Path<(String, String)>,
) -> Result<Json<AddressStatusResponse>, (StatusCode, Json<ErrorResponse>)> {
    let addr = addr.trim().to_lowercase();

    if is_platform_admin_scope(&api_key) {
        // platform admin: unrestricted (mirrors GET /api/v1/admin/systems/:sid/domains)
    } else if is_system_admin_scope(&api_key) || is_agent_admin_scope(&api_key) {
        if api_key.system_id != tid {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Cross-system access denied".into(),
                    detail: Some(format!(
                        "Key system '{}' cannot read addresses of system '{}'",
                        api_key.system_id, tid
                    )),
                }),
            ));
        }
    } else if is_agent_scope(&api_key) {
        // Agent keys see their own address and nothing else — and only under
        // their own system. Anything else gets the neutral answer, with no DB
        // round trip and no distinguishable status code.
        let is_own = api_key.email_address.eq_ignore_ascii_case(&addr);
        if !is_own || api_key.system_id != tid {
            return Ok(Json(AddressStatusResponse::absent()));
        }
    } else {
        require_scope_any(&api_key, &["system", "agent_admin"])?;
    }

    // Domain-level rows live in the same table; they are not addresses.
    if !addr.contains('@') {
        return Ok(Json(AddressStatusResponse::absent()));
    }

    let record = state
        .factories
        .email
        .env_factory
        .lookup_domain_addr(&addr)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;

    // The row must belong to the probed system; a row of another system is
    // simply "not this system's address".
    let Some(record) = record.filter(|r| r.system_id == tid) else {
        return Ok(Json(AddressStatusResponse::absent()));
    };
    let meta = state
        .factories
        .email
        .env_factory
        .db
        .get_domain_addr_meta(&addr)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
    Ok(Json(AddressStatusResponse {
        exists: true,
        valid: record.is_active
            && !crate::core::api::auth::address_expiry_passed(
                meta.as_ref().and_then(|m| m.expires_at.as_deref()),
            ),
    }))
}

// ── Agent Meta (domain_addr_meta) ──

/// PUT /api/v1/admin/agent-meta/:email — Update agent metadata.
/// SystemAdmin and AgentAdmin only. Webhook config is managed via system-domains.
async fn update_agent_meta(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(email): Path<String>,
    Json(req): Json<UpdateAgentMetaRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["system"])?;

    let email = email.to_lowercase();
    let existing = state
        .factories
        .email
        .env_factory
        .resolve_domain_addr_meta(&email)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;

    let existing = existing.ok_or((StatusCode::NOT_FOUND, Json(ErrorResponse {
        error: "Agent not found".to_string(),
        detail: Some(format!("No metadata for agent '{}' — register the address first via POST /api/v1/admin/systems/{{sid}}/addresses", email)),
    })))?;

    // D2 write-side boundary: a `system`-scoped key manages only its own
    // system's resources; cross-system writes are refused before any DB
    // mutation. Platform admins are unrestricted (mirrors the read-side
    // exemption in list_system_domains / get_address_status).
    if !is_platform_admin_scope(&api_key) && existing.system_id != api_key.system_id {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "forbidden".into(),
                detail: Some(format!(
                    "Agent '{}' belongs to system '{}', not '{}'",
                    email, existing.system_id, api_key.system_id
                )),
            }),
        ));
    }

    // AA: must be the manager of this agent
    // D10: manager match is case-insensitive (stored value is normalized on write).
    if is_agent_admin_scope(&api_key)
        && !existing
            .manager_address
            .eq_ignore_ascii_case(&api_key.email_address)
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Not the manager of this agent".to_string(),
                detail: Some(format!(
                    "You ({}) are not the manager of '{}'",
                    api_key.email_address, email
                )),
            }),
        ));
    }

    // The manager/safety-officer field is NOT writable through this daily admin API.
    // Manager changes go through the two-phase mail flow; platform recovery uses the
    // dedicated `/platform/agent-meta/:email/manager-recover` entry. Echoing the current
    // value is tolerated so old clients that send the full record still work.
    if let Some(requested) = req.manager_address.as_deref() {
        if !requested
            .trim()
            .eq_ignore_ascii_case(&existing.manager_address)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "manager_address_not_writable".to_string(),
                    detail: Some(
                        "manager_address cannot be changed through the admin agent-meta API; use \
                         the manager transfer mail commands or the platform recovery endpoint"
                            .to_string(),
                    ),
                }),
            ));
        }
    }
    // Profile-only write: the manager column is never part of this UPDATE, so a
    // manager transfer that committed after our read cannot be rolled back.
    let signature = req
        .agent_signature
        .as_deref()
        .unwrap_or(&existing.agent_signature);
    let persona = req
        .agent_persona
        .as_deref()
        .unwrap_or(&existing.agent_persona);

    let updated = state
        .factories
        .email
        .env_factory
        .update_domain_addr_profile(&email, signature, persona)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Agent not found".to_string(),
                    detail: Some(format!("No metadata for agent '{email}'")),
                }),
            )
        })?;

    info!(operation = "agent_meta_updated", email = %email, "Agent metadata updated");

    Ok(Json(serde_json::json!({
        "email": updated.email_address,
        "manager_address": updated.manager_address,
        "agent_signature": updated.agent_signature,
        "agent_persona": updated.agent_persona,
    })))
}

/// POST /api/v1/platform/agent-meta/:email/manager-recover
///
/// Explicit platform-only recovery path. Requires the platform scope, a concrete
/// administrator identity (the authenticated key) and a non-empty reason. It
/// updates manager + whitelist transactionally, cancels any pending transfer and
/// writes a durable `manager_recoveries` audit row.
async fn recover_agent_manager(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(email): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    if !is_platform_admin_scope(&api_key) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "platform_scope_required".to_string(),
                detail: Some("manager recovery requires a platform API key".to_string()),
            }),
        ));
    }
    let email = email.trim().to_lowercase();
    let new_manager = body
        .get("manager_address")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("new_manager").and_then(|v| v.as_str()))
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !email.contains('@') || !new_manager.contains('@') || reason.is_empty() || reason.len() > 256
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "email, manager_address and a non-empty reason are required".to_string(),
                detail: Some("reason must be at most 256 characters".to_string()),
            }),
        ));
    }
    let actor = format!(
        "platform:{}",
        api_key
            .id
            .map(|id| id.to_string())
            .unwrap_or_else(|| api_key.email_address.clone())
    );
    let outcome = state
        .factories
        .email
        .env_factory
        .db
        .recover_address_manager(&email, &new_manager, &actor, &reason)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
    let Some(outcome) = outcome else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Agent not found".to_string(),
                detail: Some(format!("No metadata for agent '{email}'")),
            }),
        ));
    };
    tracing::warn!(
        operation = "manager_recovered",
        email = %email,
        old_manager = %outcome.old_manager,
        new_manager = %outcome.new_manager,
        actor = %actor,
        reason = %reason,
        "Address manager recovered by platform administrator"
    );
    Ok(Json(serde_json::json!({
        "status": "recovered",
        "email": email,
        "system_id": outcome.system_id,
        "old_manager": outcome.old_manager,
        "manager_address": outcome.new_manager,
        "actor": actor,
        "reason": reason,
    })))
}

// ── Whitelist CRUD ──

async fn list_whitelists_for(
    env_factory: &crate::core::factory::EnvFactory,
    api_key: &crate::core::authz::Principal,
    domain: &str,
) -> crate::core::errors::AppResult<Vec<crate::core::storage::WhitelistRecord>> {
    if api_key.owner_host_id.is_some() {
        env_factory
            .list_whitelist_entries_scoped(
                domain,
                api_key.owner_host_id.as_deref(),
                api_key.mailbox_generation,
            )
            .await
    } else {
        env_factory.list_whitelist_entries(domain).await
    }
}

async fn get_whitelist_for(
    env_factory: &crate::core::factory::EnvFactory,
    api_key: &crate::core::authz::Principal,
    id: i64,
) -> crate::core::errors::AppResult<Option<crate::core::storage::WhitelistRecord>> {
    if api_key.owner_host_id.is_some() {
        env_factory
            .get_whitelist_entry_by_id_scoped(
                id,
                api_key.owner_host_id.as_deref(),
                api_key.mailbox_generation,
            )
            .await
    } else {
        env_factory.get_whitelist_entry_by_id(id).await
    }
}

async fn update_whitelist_for(
    env_factory: &crate::core::factory::EnvFactory,
    api_key: &crate::core::authz::Principal,
    id: i64,
    is_active: Option<bool>,
    direction: Option<String>,
) -> crate::core::errors::AppResult<Option<crate::core::storage::WhitelistRecord>> {
    if api_key.owner_host_id.is_some() {
        env_factory
            .update_whitelist_entry_scoped(
                id,
                is_active,
                direction,
                api_key.owner_host_id.as_deref(),
                api_key.mailbox_generation,
            )
            .await
    } else {
        env_factory
            .update_whitelist_entry(id, is_active, direction)
            .await
    }
}

async fn delete_whitelist_for(
    env_factory: &crate::core::factory::EnvFactory,
    api_key: &crate::core::authz::Principal,
    id: i64,
) -> crate::core::errors::AppResult<()> {
    if api_key.owner_host_id.is_some() {
        let _ = env_factory
            .delete_whitelist_entry_scoped(
                id,
                api_key.owner_host_id.as_deref(),
                api_key.mailbox_generation,
            )
            .await?;
        Ok(())
    } else {
        env_factory.delete_whitelist_entry(id).await
    }
}

async fn check_whitelisted_for(
    env_factory: &crate::core::factory::EnvFactory,
    api_key: &crate::core::authz::Principal,
    domain_addr: &str,
    value: &str,
    direction: &str,
) -> crate::core::errors::AppResult<bool> {
    if api_key.owner_host_id.is_some() {
        env_factory
            .check_whitelisted_scoped(
                domain_addr,
                value,
                direction,
                api_key.owner_host_id.as_deref(),
                api_key.mailbox_generation,
            )
            .await
    } else {
        env_factory
            .check_whitelisted(domain_addr, value, direction)
            .await
    }
}

pub async fn create_whitelist(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Json(req): Json<CreateWhitelistRequest>,
) -> Result<(StatusCode, Json<WhitelistResponse>), (StatusCode, Json<ErrorResponse>)> {
    // ── Agent/AA scope: auto-set category='agent' and api_key_id
    if is_agent_scope(&api_key) || is_agent_admin_scope(&api_key) {
        if api_key.owner_host_id.is_some()
            && !req.domain_addr.eq_ignore_ascii_case(&api_key.email_address)
        {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "owner_address_mismatch".to_string(),
                    detail: Some(
                        "HostSession whitelist writes must target the resolved owner_address"
                            .to_string(),
                    ),
                }),
            ));
        }
        // AA: verify manager binding via domain_addr_meta
        let agent_key_id = if is_agent_admin_scope(&api_key) {
            let meta = state
                .factories
                .email
                .env_factory
                .resolve_domain_addr_meta(&req.domain_addr)
                .await
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Database error".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    )
                })?;
            let meta = meta.ok_or((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Agent not found".to_string(),
                    detail: Some(format!("No metadata for agent '{}'", req.domain_addr)),
                }),
            ))?;
            if meta.manager_address != api_key.email_address {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "Not the manager of this agent".to_string(),
                        detail: Some(format!(
                            "You ({}) are not the manager of '{}'",
                            api_key.email_address, req.domain_addr
                        )),
                    }),
                ));
            }
            // Find the agent's API key to bind the whitelist entry
            state
                .factories
                .email
                .env_factory
                .resolve_api_key_by_email(&req.domain_addr)
                .await
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Database error".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    )
                })?
                .map(|k| k.id)
        } else {
            check_whitelist_access(
                &api_key,
                &req.domain_addr,
                state
                    .factories
                    .email
                    .env_factory
                    .owning_system_of(&req.domain_addr)
                    .await
                    .as_deref(),
            )?;
            api_key.id
        };
        // Whitelist per-key limit is enforced by a request interceptor in builds
        // that install one (POST /api/v1/whitelists intercept).
        match state
            .factories
            .email
            .env_factory
            .create_whitelist_entry_full(
                &req.domain_addr,
                &req.direction,
                &req.value,
                "agent",
                agent_key_id,
                req.description.as_deref(),
                api_key.owner_host_id.as_deref(),
                api_key.mailbox_generation,
            )
            .await
        {
            Ok(record) => {
                info!(
                    operation = "whitelist_created",
                    agent_id = ?api_key.id,
                    value = %req.value,
                    "Agent whitelist entry created"
                );
                Ok((StatusCode::CREATED, Json(record.into())))
            }
            Err(e) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )),
        }
    } else if is_system_admin_scope(&api_key) {
        // SystemAdmin: can create DOMAIN-level whitelist entries only
        check_whitelist_access(
            &api_key,
            &req.domain_addr,
            state
                .factories
                .email
                .env_factory
                .owning_system_of(&req.domain_addr)
                .await
                .as_deref(),
        )?;
        match state
            .factories
            .email
            .env_factory
            .create_whitelist_entry(
                &req.domain_addr,
                &req.direction,
                &req.value,
                req.description.as_deref(),
            )
            .await
        {
            Ok(record) => {
                info!(
                    operation = "whitelist_created",
                    system_id = %api_key.system_id,
                    value = %req.value,
                    "Whitelist entry created"
                );
                Ok((StatusCode::CREATED, Json(record.into())))
            }
            Err(e) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )),
        }
    } else if is_platform_admin_scope(&api_key) {
        // PlatformAdmin: only allowed to toggle is_active via update, not create
        Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient scope".to_string(),
                detail: Some(
                    "PlatformAdmin can only view and toggle whitelist entries".to_string(),
                ),
            }),
        ))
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

/// GET /api/v1/whitelists — List all whitelist entries.
#[derive(Deserialize)]
struct ListWhitelistsQuery {
    domain: Option<String>,
}

async fn list_whitelists(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Query(query): Query<ListWhitelistsQuery>,
) -> Result<Json<Vec<WhitelistResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let domain = query.domain.as_deref().unwrap_or("");
    if is_agent_scope(&api_key) && !is_admin_scope(&api_key) {
        // Agent: only return category='agent' AND api_key_id=their own key id
        // NOTE: admin-scoped keys that also carry "agent" scope (system keys
        // get scopes=["system","agent"]) must NOT take this branch — admin
        // visibility is strictly wider (see is_admin_scope branch below).
        match list_whitelists_for(&state.factories.email.env_factory, &api_key, domain).await {
            Ok(records) => {
                let filtered: Vec<WhitelistResponse> = records
                    .into_iter()
                    .filter(|r| {
                        r.category == "agent"
                            && r.domain_addr.eq_ignore_ascii_case(&api_key.email_address)
                    })
                    .map(|r| r.into())
                    .collect();
                Ok(Json(filtered))
            }
            Err(e) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )),
        }
    } else if is_agent_admin_scope(&api_key)
        && !is_system_admin_scope(&api_key)
        && !is_platform_admin_scope(&api_key)
    {
        // AA: return category='agent' entries for agents they manage
        // Fetch all managed agent emails from domain_addr_meta, then filter whitelist
        let all = list_whitelists_for(&state.factories.email.env_factory, &api_key, domain)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                )
            })?;
        let mut managed: Vec<WhitelistResponse> = Vec::new();
        for entry in all {
            if entry.category != "agent" {
                continue;
            }
            if let Ok(Some(meta)) = state
                .factories
                .email
                .env_factory
                .resolve_domain_addr_meta(&entry.domain_addr)
                .await
            {
                if meta.manager_address == api_key.email_address {
                    managed.push(entry.into());
                }
            }
        }
        Ok(Json(managed))
    } else if is_admin_scope(&api_key) {
        match list_whitelists_for(&state.factories.email.env_factory, &api_key, domain).await {
            Ok(records) => Ok(Json(records.into_iter().map(|r| r.into()).collect())),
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

/// GET /api/v1/whitelists/check — Check if a value is whitelisted.
#[derive(Deserialize)]
struct CheckWhitelistQuery {
    domain_addr: String,
    value: String,
    #[serde(default = "default_whitelist_direction")]
    direction: String,
}

fn default_whitelist_direction() -> String {
    "all".to_string()
}

async fn check_whitelist(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Query(query): Query<CheckWhitelistQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let is_platform_admin = is_platform_admin_scope(&api_key);
    let is_system_admin = is_system_admin_scope(&api_key);
    let is_agent_admin = is_agent_admin_scope(&api_key);
    let is_agent = is_agent_scope(&api_key);
    if !is_platform_admin && !is_system_admin && !is_agent_admin && !is_agent {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient scope".to_string(),
                detail: Some(
                    "Whitelist check requires admin, system, agent_admin, or agent scope"
                        .to_string(),
                ),
            }),
        ));
    }
    // SystemAdmin: domain_addr must match their domain
    if is_system_admin {
        require_domain_match(&api_key, &query.domain_addr)?;
    }
    // AgentAdmin: verify manager binding via domain_addr_meta
    if is_agent_admin {
        let meta = state
            .factories
            .email
            .env_factory
            .resolve_domain_addr_meta(&query.domain_addr)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                )
            })?;
        let meta = meta.ok_or((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Agent not found".to_string(),
                detail: Some(format!("No metadata for agent '{}'", query.domain_addr)),
            }),
        ))?;
        if meta.manager_address != api_key.email_address {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Not the manager of this agent".to_string(),
                    detail: Some(format!(
                        "You ({}) are not the manager of '{}'",
                        api_key.email_address, query.domain_addr
                    )),
                }),
            ));
        }
    }
    // Agent: domain_addr must be their own email
    if is_agent && api_key.email_address != query.domain_addr {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "forbidden".to_string(),
                detail: Some(
                    "Agent can only check whitelist for their own email address".to_string(),
                ),
            }),
        ));
    }
    // System auto-mail sender is whitelisted by construction — agents must
    // never request adding it to their whitelist/contacts (it is the
    // gateway itself; config.system_sender() is the single Rust-side
    // source). Any direction: inbound auto mails are system deliveries,
    // outbound to noreply lands in the sink.
    if query.value.trim().to_lowercase() == state.config.system_sender().to_lowercase() {
        return Ok(Json(serde_json::json!({
            "whitelisted": true,
            "system_sender": true,
            "domain_addr": query.domain_addr,
            "value": query.value,
            "direction": query.direction,
        })));
    }
    // Proceed with check
    match check_whitelisted_for(
        &state.factories.email.env_factory,
        &api_key,
        &query.domain_addr,
        &query.value,
        &query.direction,
    )
    .await
    {
        Ok(whitelisted) => Ok(Json(serde_json::json!({
            "whitelisted": whitelisted,
            "domain_addr": query.domain_addr,
            "value": query.value,
            "direction": query.direction,
        }))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Database error".to_string(),
                detail: Some(e.to_string()),
            }),
        )),
    }
}

/// PUT /api/v1/whitelists/:id — Toggle a whitelist entry active/inactive.
async fn update_whitelist(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(id): Path<i64>,
    Json(req): Json<UpdateWhitelistRequest>,
) -> Result<Json<WhitelistResponse>, (StatusCode, Json<ErrorResponse>)> {
    if is_agent_scope(&api_key) || is_agent_admin_scope(&api_key) {
        // Agent/AA: can only update own entries (AA via manager binding)
        match get_whitelist_for(&state.factories.email.env_factory, &api_key, id).await {
            Ok(Some(entry)) => {
                // AA: verify manager binding via domain_addr_meta
                if is_agent_admin_scope(&api_key) {
                    let meta = state
                        .factories
                        .email
                        .env_factory
                        .resolve_domain_addr_meta(&entry.domain_addr)
                        .await
                        .map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(ErrorResponse {
                                    error: "Database error".to_string(),
                                    detail: Some(e.to_string()),
                                }),
                            )
                        })?;
                    let meta = meta.ok_or((
                        StatusCode::FORBIDDEN,
                        Json(ErrorResponse {
                            error: "Agent not found".to_string(),
                            detail: Some(format!("No metadata for agent '{}'", entry.domain_addr)),
                        }),
                    ))?;
                    if meta.manager_address != api_key.email_address {
                        return Err((
                            StatusCode::FORBIDDEN,
                            Json(ErrorResponse {
                                error: "Not the manager of this agent".to_string(),
                                detail: Some(format!(
                                    "You ({}) are not the manager of '{}'",
                                    api_key.email_address, entry.domain_addr
                                )),
                            }),
                        ));
                    }
                } else {
                    if !entry
                        .domain_addr
                        .eq_ignore_ascii_case(&api_key.email_address)
                    {
                        return Err((
                            StatusCode::NOT_FOUND,
                            Json(ErrorResponse {
                                error: "Whitelist entry not found".into(),
                                detail: None,
                            }),
                        ));
                    }
                }
                check_whitelist_access(
                    &api_key,
                    &entry.domain_addr,
                    state
                        .factories
                        .email
                        .env_factory
                        .owning_system_of(&entry.domain_addr)
                        .await
                        .as_deref(),
                )?;
            }
            Ok(None) => {
                return Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "Whitelist entry not found".into(),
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
    } else if is_system_admin_scope(&api_key) {
        // SystemAdmin: unrestricted access
    } else if is_platform_admin_scope(&api_key) {
        // PlatformAdmin: unrestricted access
    } else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient scope".into(),
                detail: None,
            }),
        ));
    }

    match update_whitelist_for(
        &state.factories.email.env_factory,
        &api_key,
        id,
        req.is_active,
        req.direction,
    )
    .await
    {
        Ok(update_result) => match update_result {
            Some(record) => {
                info!(
                    operation = "whitelist_updated",
                    whitelist_id = id,
                    "Whitelist entry updated"
                );
                Ok(Json(record.into()))
            }
            None => Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Whitelist entry not found".to_string(),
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
}

/// DELETE /api/v1/whitelists — Delete a whitelist entry by domain+value.
#[derive(Deserialize)]
struct DeleteWhitelistByParams {
    domain_addr: String,
    value: String,
}

async fn delete_whitelist_by_params(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Query(query): Query<DeleteWhitelistByParams>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    // ── Scope-tiered permission (same pattern as delete_whitelist by ID) ──
    if is_agent_scope(&api_key) || is_agent_admin_scope(&api_key) {
        // Agent/AA: can only delete own entries (AA via manager binding)
        // AA: verify manager binding first
        if is_agent_admin_scope(&api_key) {
            let meta = state
                .factories
                .email
                .env_factory
                .resolve_domain_addr_meta(&query.domain_addr)
                .await
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Database error".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    )
                })?;
            let meta = meta.ok_or((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Agent not found".to_string(),
                    detail: Some(format!("No metadata for agent '{}'", query.domain_addr)),
                }),
            ))?;
            if meta.manager_address != api_key.email_address {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "Not the manager of this agent".to_string(),
                        detail: Some(format!(
                            "You ({}) are not the manager of '{}'",
                            api_key.email_address, query.domain_addr
                        )),
                    }),
                ));
            }
        }
        let entries = list_whitelists_for(
            &state.factories.email.env_factory,
            &api_key,
            &query.domain_addr,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
        let found = entries.into_iter().find(|e| {
            e.value == query.value
                && (is_agent_admin_scope(&api_key)
                    || e.domain_addr.eq_ignore_ascii_case(&api_key.email_address))
        });
        match found {
            Some(entry) => {
                delete_whitelist_for(&state.factories.email.env_factory, &api_key, entry.id)
                    .await
                    .map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(ErrorResponse {
                                error: "Database error".to_string(),
                                detail: Some(e.to_string()),
                            }),
                        )
                    })?;
                Ok(StatusCode::NO_CONTENT)
            }
            None => Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Whitelist entry not found".to_string(),
                    detail: None,
                }),
            )),
        }
    } else if is_system_admin_scope(&api_key) || is_platform_admin_scope(&api_key) {
        // Admin: unrestricted access
        check_whitelist_access(
            &api_key,
            &query.domain_addr,
            state
                .factories
                .email
                .env_factory
                .owning_system_of(&query.domain_addr)
                .await
                .as_deref(),
        )?;
        let entries = list_whitelists_for(
            &state.factories.email.env_factory,
            &api_key,
            &query.domain_addr,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
        let found = entries.into_iter().find(|e| e.value == query.value);
        match found {
            Some(entry) => {
                // PA/SA cannot delete agent-category entries
                if entry.category == "agent" {
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(ErrorResponse {
                            error: "Admin cannot delete agent-category whitelist entries".into(),
                            detail: Some(
                                "Use the agent or agent_admin scope to manage agent whitelists"
                                    .into(),
                            ),
                        }),
                    ));
                }
                delete_whitelist_for(&state.factories.email.env_factory, &api_key, entry.id)
                    .await
                    .map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(ErrorResponse {
                                error: "Database error".to_string(),
                                detail: Some(e.to_string()),
                            }),
                        )
                    })?;
                Ok(StatusCode::NO_CONTENT)
            }
            None => Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Whitelist entry not found".to_string(),
                    detail: None,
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

/// PUT /api/v1/whitelists — Update a whitelist entry by domain+value.
#[derive(Deserialize)]
struct UpdateWhitelistByParams {
    domain_addr: String,
    value: String,
}

async fn update_whitelist_by_params(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Query(query): Query<UpdateWhitelistByParams>,
    Json(req): Json<UpdateWhitelistRequest>,
) -> Result<Json<WhitelistResponse>, (StatusCode, Json<ErrorResponse>)> {
    // ── Scope-tiered permission (same pattern as update_whitelist by ID) ──
    if is_agent_scope(&api_key) || is_agent_admin_scope(&api_key) {
        // Agent/AA: can only update own entries (AA via manager binding)
        // AA: verify manager binding first
        if is_agent_admin_scope(&api_key) {
            let meta = state
                .factories
                .email
                .env_factory
                .resolve_domain_addr_meta(&query.domain_addr)
                .await
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Database error".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    )
                })?;
            let meta = meta.ok_or((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Agent not found".to_string(),
                    detail: Some(format!("No metadata for agent '{}'", query.domain_addr)),
                }),
            ))?;
            if meta.manager_address != api_key.email_address {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "Not the manager of this agent".to_string(),
                        detail: Some(format!(
                            "You ({}) are not the manager of '{}'",
                            api_key.email_address, query.domain_addr
                        )),
                    }),
                ));
            }
        }
        let entries = list_whitelists_for(
            &state.factories.email.env_factory,
            &api_key,
            &query.domain_addr,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
        let found = entries.into_iter().find(|e| {
            e.value == query.value
                && (is_agent_admin_scope(&api_key)
                    || e.domain_addr.eq_ignore_ascii_case(&api_key.email_address))
        });
        match found {
            Some(entry) => {
                let result = update_whitelist_for(
                    &state.factories.email.env_factory,
                    &api_key,
                    entry.id,
                    req.is_active,
                    req.direction,
                )
                .await
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Database error".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    )
                })?;
                match result {
                    Some(record) => {
                        info!(
                            operation = "whitelist_updated",
                            whitelist_id = record.id,
                            "Whitelist entry updated"
                        );
                        Ok(Json(record.into()))
                    }
                    None => Err((
                        StatusCode::NOT_FOUND,
                        Json(ErrorResponse {
                            error: "Whitelist entry not found".to_string(),
                            detail: None,
                        }),
                    )),
                }
            }
            None => Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Whitelist entry not found".to_string(),
                    detail: None,
                }),
            )),
        }
    } else if is_system_admin_scope(&api_key) || is_platform_admin_scope(&api_key) {
        // Admin: unrestricted access
        check_whitelist_access(
            &api_key,
            &query.domain_addr,
            state
                .factories
                .email
                .env_factory
                .owning_system_of(&query.domain_addr)
                .await
                .as_deref(),
        )?;
        let entries = list_whitelists_for(
            &state.factories.email.env_factory,
            &api_key,
            &query.domain_addr,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
        let found = entries.into_iter().find(|e| e.value == query.value);
        match found {
            Some(entry) => {
                // PA/SA cannot update agent-category entries
                if entry.category == "agent" {
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(ErrorResponse {
                            error: "Admin cannot update agent-category whitelist entries".into(),
                            detail: Some(
                                "Use the agent or agent_admin scope to manage agent whitelists"
                                    .into(),
                            ),
                        }),
                    ));
                }
                let result = update_whitelist_for(
                    &state.factories.email.env_factory,
                    &api_key,
                    entry.id,
                    req.is_active,
                    req.direction,
                )
                .await
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Database error".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    )
                })?;
                match result {
                    Some(record) => {
                        info!(
                            operation = "whitelist_updated",
                            whitelist_id = record.id,
                            "Whitelist entry updated"
                        );
                        Ok(Json(record.into()))
                    }
                    None => Err((
                        StatusCode::NOT_FOUND,
                        Json(ErrorResponse {
                            error: "Whitelist entry not found".to_string(),
                            detail: None,
                        }),
                    )),
                }
            }
            None => Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Whitelist entry not found".to_string(),
                    detail: None,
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

/// DELETE /api/v1/whitelists/:id — Delete a whitelist entry by ID.
async fn delete_whitelist(
    state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Path(id): Path<i64>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    if is_agent_scope(&api_key) || is_agent_admin_scope(&api_key) {
        // Agent/AA: can only delete own entries (AA via manager binding)
        match get_whitelist_for(&state.factories.email.env_factory, &api_key, id).await {
            Ok(Some(entry)) => {
                // AA: verify manager binding via domain_addr_meta
                if is_agent_admin_scope(&api_key) {
                    let meta = state
                        .factories
                        .email
                        .env_factory
                        .resolve_domain_addr_meta(&entry.domain_addr)
                        .await
                        .map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(ErrorResponse {
                                    error: "Database error".to_string(),
                                    detail: Some(e.to_string()),
                                }),
                            )
                        })?;
                    let meta = meta.ok_or((
                        StatusCode::FORBIDDEN,
                        Json(ErrorResponse {
                            error: "Agent not found".to_string(),
                            detail: Some(format!("No metadata for agent '{}'", entry.domain_addr)),
                        }),
                    ))?;
                    if meta.manager_address != api_key.email_address {
                        return Err((
                            StatusCode::FORBIDDEN,
                            Json(ErrorResponse {
                                error: "Not the manager of this agent".to_string(),
                                detail: Some(format!(
                                    "You ({}) are not the manager of '{}'",
                                    api_key.email_address, entry.domain_addr
                                )),
                            }),
                        ));
                    }
                } else {
                    if !entry
                        .domain_addr
                        .eq_ignore_ascii_case(&api_key.email_address)
                    {
                        return Err((
                            StatusCode::NOT_FOUND,
                            Json(ErrorResponse {
                                error: "Whitelist entry not found".into(),
                                detail: None,
                            }),
                        ));
                    }
                }
                check_whitelist_access(
                    &api_key,
                    &entry.domain_addr,
                    state
                        .factories
                        .email
                        .env_factory
                        .owning_system_of(&entry.domain_addr)
                        .await
                        .as_deref(),
                )?;
            }
            Ok(None) => {
                return Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "Whitelist entry not found".into(),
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
    } else if is_system_admin_scope(&api_key) {
        // SystemAdmin: unrestricted access.
        let existing = get_whitelist_for(&state.factories.email.env_factory, &api_key, id)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                )
            })?;
        match existing {
            Some(ref entry) => check_whitelist_access(
                &api_key,
                &entry.domain_addr,
                state
                    .factories
                    .email
                    .env_factory
                    .owning_system_of(&entry.domain_addr)
                    .await
                    .as_deref(),
            )?,
            None => {
                return Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "Whitelist entry not found".into(),
                        detail: None,
                    }),
                ));
            }
        }
    } else if is_platform_admin_scope(&api_key) {
        // PlatformAdmin: unrestricted access
    } else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient scope".into(),
                detail: None,
            }),
        ));
    }

    // PA/SA cannot delete agent-category entries
    if is_platform_admin_scope(&api_key) || is_system_admin_scope(&api_key) {
        let entry = get_whitelist_for(&state.factories.email.env_factory, &api_key, id)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                )
            })?;
        let entry = entry.ok_or((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Whitelist entry not found".into(),
                detail: None,
            }),
        ))?;
        if entry.category == "agent" {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Admin cannot delete agent-category whitelist entries".into(),
                    detail: Some(
                        "Use the agent or agent_admin scope to manage agent whitelists".into(),
                    ),
                }),
            ));
        }
    }

    match delete_whitelist_for(&state.factories.email.env_factory, &api_key, id).await {
        Ok(()) => {
            info!(
                operation = "whitelist_deleted",
                whitelist_id = id,
                "Whitelist entry deleted"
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

// ── Agent State handlers ──────────────────────────────────────────

/// GET /api/v1/agent-state/:key
///
/// Requires agent scope. Agent address derived from api_key.email_address.
async fn get_agent_state(
    state: axum::extract::State<HttpState>,
    Path(key): Path<String>,
    api_key: crate::core::authz::Principal,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["agent", "agent_admin", "system", "platform"])?;
    let agent_addr = &api_key.email_address;
    if agent_addr.is_empty() {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse {
            error: "agent state requires a non-empty email_address — system-level keys must use an agent-scoped key for this endpoint".to_string(),
            detail: None,
        })));
    }
    match state
        .factories
        .email
        .env_factory
        .db
        .agent_state_get(
            agent_addr,
            &key,
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await
    {
        Ok(Some((k, v))) => Ok(Json(serde_json::json!({"key": k, "value": v}))),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "agent_state entry not found".to_string(),
                detail: None,
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "database error".to_string(),
                detail: Some(e.to_string()),
            }),
        )),
    }
}

/// PUT /api/v1/agent-state/:key
async fn put_agent_state(
    state: axum::extract::State<HttpState>,
    Path(key): Path<String>,
    api_key: crate::core::authz::Principal,
    Json(body): Json<AgentStatePutRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["agent", "agent_admin", "system", "platform"])?;
    let agent_addr = &api_key.email_address;
    if agent_addr.is_empty() {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse {
            error: "agent state requires a non-empty email_address — system-level keys must use an agent-scoped key for this endpoint".to_string(),
            detail: None,
        })));
    }
    match state
        .factories
        .email
        .env_factory
        .db
        .agent_state_put(
            agent_addr,
            &key,
            &body.value,
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await
    {
        Ok(()) => Ok(Json(serde_json::json!({"success": true}))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "database error".to_string(),
                detail: Some(e.to_string()),
            }),
        )),
    }
}

/// DELETE /api/v1/agent-state/:key
async fn delete_agent_state(
    state: axum::extract::State<HttpState>,
    Path(key): Path<String>,
    api_key: crate::core::authz::Principal,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["agent", "agent_admin", "system", "platform"])?;
    let agent_addr = &api_key.email_address;
    if agent_addr.is_empty() {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse {
            error: "agent state requires a non-empty email_address — system-level keys must use an agent-scoped key for this endpoint".to_string(),
            detail: None,
        })));
    }
    match state
        .factories
        .email
        .env_factory
        .db
        .agent_state_delete(
            agent_addr,
            &key,
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await
    {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "database error".to_string(),
                detail: Some(e.to_string()),
            }),
        )),
    }
}

// ── Contact Profile handlers ─────────────────────────────────────

/// PUT /api/v1/contacts/:address — atomic profile write + name index
async fn put_contact_profile(
    state: axum::extract::State<HttpState>,
    Path(address): Path<String>,
    api_key: crate::core::authz::Principal,
    Json(body): Json<ContactProfileRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["agent", "agent_admin", "system", "platform"])?;
    let agent_addr = &api_key.email_address;
    if agent_addr.is_empty() {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse {
            error: "contacts require a non-empty email_address — system-level keys must use an agent-scoped key for this endpoint".to_string(),
            detail: None,
        })));
    }
    let db = &state.factories.email.env_factory.db;

    // Extract new name
    let new_name: String = serde_json::from_str::<serde_json::Value>(&body.profile)
        .ok()
        .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(String::from))
        .unwrap_or_default();

    // Get old profile for merge + old name cleanup
    let old_value = db
        .agent_state_get(
            agent_addr,
            &format!("profile:{}", address),
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await
        .unwrap_or(None);
    let old_name: String = old_value
        .as_ref()
        .and_then(|(_, v)| {
            serde_json::from_str::<serde_json::Value>(v)
                .ok()
                .and_then(|j| j.get("name").and_then(|n| n.as_str()).map(String::from))
        })
        .unwrap_or_default();

    // Merge if old exists
    let final_profile = if let Some((_, old)) = &old_value {
        merge_profile_json(old, &body.profile)
    } else {
        body.profile.clone()
    };

    // Write profile
    if let Err(e) = db
        .agent_state_put(
            agent_addr,
            &format!("profile:{}", address),
            &final_profile,
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await
    {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "database error".to_string(),
                detail: Some(e.to_string()),
            }),
        ));
    }

    // Name index maintenance
    if !old_name.is_empty() && old_name.to_lowercase() != new_name.to_lowercase() {
        remove_from_name_index(
            db,
            agent_addr,
            &old_name,
            &address,
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await;
    }
    if !new_name.is_empty() {
        add_to_name_index(
            db,
            agent_addr,
            &new_name,
            &address,
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await;
    }

    Ok(Json(serde_json::json!({"success": true})))
}

/// GET /api/v1/contacts/:address — read contact profile by address
async fn get_contact_profile(
    state: axum::extract::State<HttpState>,
    Path(address): Path<String>,
    api_key: crate::core::authz::Principal,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["agent", "agent_admin", "system", "platform"])?;
    let agent_addr = &api_key.email_address;
    if agent_addr.is_empty() {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse {
            error: "contacts require a non-empty email_address — system-level keys must use an agent-scoped key for this endpoint".to_string(),
            detail: None,
        })));
    }
    let db = &state.factories.email.env_factory.db;
    // System auto-mail sender (configurable: noreply@{smtp.hostname} via
    // config.system_sender()) is a known entity by construction — not a
    // registered contact. Return it without a DB lookup so agent contact
    // checks never treat auto mails as unknown senders.
    if address.trim().to_lowercase() == state.config.system_sender().to_lowercase() {
        return Ok(Json(serde_json::json!({
            "address": address,
            "profile": {"type": "system", "auto_mail": true},
        })));
    }
    match db
        .agent_state_get(
            agent_addr,
            &format!("profile:{}", address),
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await
    {
        Ok(Some((_, value))) => Ok(Json(
            serde_json::json!({"address": address, "profile": value}),
        )),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "contact not found".to_string(),
                detail: None,
            }),
        )),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "database error".to_string(),
                detail: None,
            }),
        )),
    }
}

/// GET /api/v1/contacts?name=... — search contacts by name
///
/// GET /api/v1/contacts?addresses=a,b,c — batch profile lookup (preprocessor).
/// The FIRST address in the list is the inbound sender; the rest are
/// recipients. Returns:
///   {
///     "my_profile":         {address, profile} | null  — the calling agent's
///                                       approved persona (domain_addr_meta),
///     "sender_profile":     {address: profile}  — sender's stored profile,
///     "recipients_profile": {address: profile}  — recipients' stored profiles,
///     "results":            [{address, profile}]  — all found, in input order
///   }
/// Profiles are stored under base-address keys (`profile:{base}`);
/// persona-prefixed addresses resolve by stripping the prefix, with a
/// fallback to a literal full-address key. Returned addresses keep the
/// full (persona-prefixed) form the caller passed.
async fn get_contacts_by_name(
    state: axum::extract::State<HttpState>,
    Query(query): Query<ContactsByNameQuery>,
    api_key: crate::core::authz::Principal,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["agent", "agent_admin", "system", "platform"])?;
    let agent_addr = &api_key.email_address;
    if agent_addr.is_empty() {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse {
            error: "contacts require a non-empty email_address — system-level keys must use an agent-scoped key for this endpoint".to_string(),
            detail: None,
        })));
    }
    let db = &state.factories.email.env_factory.db;

    // ── Batch branch: profile lookup by address list ──
    if let Some(raw) = query
        .addresses
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut seen = std::collections::HashSet::new();
        let addresses: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .filter(|s| seen.insert(s.clone()))
            .collect();
        if addresses.len() > 50 {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "too many addresses (max 50)".to_string(),
                    detail: None,
                }),
            ));
        }

        // Self profile: the approved persona is the single source of truth.
        let my_profile: Option<serde_json::Value> = match db.get_domain_addr_meta(agent_addr).await
        {
            Ok(Some(meta)) if !meta.agent_persona.is_empty() => Some(serde_json::json!({
                "address": agent_addr,
                "profile": meta.agent_persona,
            })),
            _ => None,
        };

        let mut sender_profile = serde_json::Map::new();
        let mut recipients_profile = serde_json::Map::new();
        let mut results = Vec::new();
        for (i, addr) in addresses.iter().enumerate() {
            if let Some(profile) = fetch_contact_profile(
                db,
                agent_addr,
                addr,
                api_key.owner_host_id.as_deref(),
                api_key.mailbox_generation,
            )
            .await
            {
                if i == 0 {
                    sender_profile.insert(addr.clone(), serde_json::Value::String(profile.clone()));
                } else {
                    recipients_profile
                        .insert(addr.clone(), serde_json::Value::String(profile.clone()));
                }
                results.push(serde_json::json!({
                    "address": addr,
                    "profile": profile,
                }));
            }
        }

        return Ok(Json(serde_json::json!({
            "my_profile": my_profile,
            "sender_profile": sender_profile,
            "recipients_profile": recipients_profile,
            "results": results,
        })));
    }

    // ── Name search branch ──
    let name = match &query.name {
        Some(n) if !n.trim().is_empty() => n.trim().to_lowercase(),
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "either name or addresses query parameter is required".to_string(),
                    detail: None,
                }),
            ));
        }
    };

    let index_value = db
        .agent_state_get(
            agent_addr,
            &format!("name:{}", name),
            api_key.owner_host_id.as_deref(),
            api_key.mailbox_generation,
        )
        .await
        .unwrap_or(None);
    let results = if let Some((_, idx)) = index_value {
        let addresses: Vec<String> = serde_json::from_str::<serde_json::Value>(&idx)
            .ok()
            .and_then(|v| v.get("addresses").cloned())
            .and_then(|a| serde_json::from_value::<Vec<String>>(a).ok())
            .unwrap_or_default();
        let mut out = Vec::new();
        for addr in &addresses {
            if let Ok(Some((_, profile))) = db
                .agent_state_get(
                    agent_addr,
                    &format!("profile:{}", addr),
                    api_key.owner_host_id.as_deref(),
                    api_key.mailbox_generation,
                )
                .await
            {
                out.push(serde_json::json!({"address": addr, "profile": profile}));
            }
        }
        out
    } else {
        Vec::new()
    };

    Ok(Json(serde_json::json!({"results": results})))
}

/// Look up a stored contact profile for `addr` under the calling agent.
/// Tries the persona-stripped base address first, then the literal
/// full address (legacy entries stored with a persona prefix).
async fn fetch_contact_profile(
    db: &Database,
    agent_addr: &str,
    addr: &str,
    owner_host_id: Option<&str>,
    mailbox_generation: Option<i64>,
) -> Option<String> {
    let (base, _persona) = crate::core::email::utils::strip_persona(addr);
    if let Ok(Some((_, v))) = db
        .agent_state_get(
            agent_addr,
            &format!("profile:{}", base),
            owner_host_id,
            mailbox_generation,
        )
        .await
    {
        return Some(v);
    }
    if base != addr {
        if let Ok(Some((_, v))) = db
            .agent_state_get(
                agent_addr,
                &format!("profile:{}", addr),
                owner_host_id,
                mailbox_generation,
            )
            .await
        {
            return Some(v);
        }
    }
    None
}

// ── Name index helpers ────────────────────────────────────────────

async fn remove_from_name_index(
    db: &Database,
    agent_addr: &str,
    name: &str,
    address: &str,
    owner_host_id: Option<&str>,
    mailbox_generation: Option<i64>,
) {
    let key = format!("name:{}", name.to_lowercase());
    if let Ok(Some((_, idx))) = db
        .agent_state_get(agent_addr, &key, owner_host_id, mailbox_generation)
        .await
    {
        let mut addrs: Vec<String> = serde_json::from_str::<serde_json::Value>(&idx)
            .ok()
            .and_then(|v| v.get("addresses").cloned())
            .and_then(|a| serde_json::from_value::<Vec<String>>(a).ok())
            .unwrap_or_default();
        addrs.retain(|a| a != address);
        if addrs.is_empty() {
            let _ = db
                .agent_state_delete(agent_addr, &key, owner_host_id, mailbox_generation)
                .await;
        } else {
            let _ = db
                .agent_state_put(
                    agent_addr,
                    &key,
                    &serde_json::json!({"addresses": addrs}).to_string(),
                    owner_host_id,
                    mailbox_generation,
                )
                .await;
        }
    }
}

async fn add_to_name_index(
    db: &Database,
    agent_addr: &str,
    name: &str,
    address: &str,
    owner_host_id: Option<&str>,
    mailbox_generation: Option<i64>,
) {
    let key = format!("name:{}", name.to_lowercase());
    let mut addrs: Vec<String> = if let Ok(Some((_, idx))) = db
        .agent_state_get(agent_addr, &key, owner_host_id, mailbox_generation)
        .await
    {
        serde_json::from_str::<serde_json::Value>(&idx)
            .ok()
            .and_then(|v| v.get("addresses").cloned())
            .and_then(|a| serde_json::from_value::<Vec<String>>(a).ok())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if !addrs.contains(&address.to_string()) {
        addrs.push(address.to_string());
    }
    let _ = db
        .agent_state_put(
            agent_addr,
            &key,
            &serde_json::json!({"addresses": addrs}).to_string(),
            owner_host_id,
            mailbox_generation,
        )
        .await;
}

/// Simple JSON field-level merge: new keys overwrite, arrays are replaced.
fn merge_profile_json(old: &str, new: &str) -> String {
    let mut base: serde_json::Value =
        serde_json::from_str(old).unwrap_or(serde_json::Value::Object(Default::default()));
    let patch: serde_json::Value =
        serde_json::from_str(new).unwrap_or(serde_json::Value::Object(Default::default()));
    if let (serde_json::Value::Object(ref mut b), serde_json::Value::Object(p)) =
        (&mut base, &patch)
    {
        for (k, v) in p {
            b.insert(k.clone(), v.clone());
        }
    }
    base.to_string()
}

// ── Pending deliveries (pull-mode for aimail-bridge) ──

#[derive(Deserialize, Clone)]
struct PendingPollRequest {
    /// Max rows to hand out. The scope is fixed by the endpoint (one AimailClientId); the retired
    /// per-address/system variants were the only users of `emails` / `filter` / `timeout_ms`.
    limit: i64,
}
fn default_limit() -> i64 {
    20
}

#[derive(Deserialize)]
struct AckRequest {
    ids: Vec<i64>,
}

/// Group pending records into batches keyed by payload hash so identical
/// payloads share one body (mailing-list / broadcast responses stay small).
/// Single source of truth for the pull response shape — the POST handler
/// and the SSE `mail` event both use this, so their shapes cannot drift.
fn group_pending_batches(
    records: &[crate::core::storage::PendingDeliveryRecord],
) -> serde_json::Value {
    use std::collections::{hash_map::DefaultHasher, HashMap};
    use std::hash::{Hash, Hasher};
    let mut batches_map: HashMap<i64, Vec<(i64, String, String)>> = HashMap::new();
    let mut batch_order: Vec<(i64, String)> = Vec::new(); // (hash, body)
    for r in records {
        let mut hasher = DefaultHasher::new();
        r.payload.hash(&mut hasher);
        let h = hasher.finish() as i64;
        let entry = batches_map.entry(h).or_insert_with(|| {
            batch_order.push((
                h,
                serde_json::from_str::<serde_json::Value>(&r.payload)
                    .unwrap_or(serde_json::Value::Null)
                    .to_string(),
            ));
            Vec::new()
        });
        entry.push((r.id, r.email.clone(), r.headers.clone()));
    }

    let batches: Vec<serde_json::Value> = batch_order.iter().map(|(h, body)| {
        let deliveries: Vec<serde_json::Value> = batches_map[h].iter().map(|(id, email, headers)| {
            serde_json::json!({
                "id": id,
                "email": email,
                "headers": serde_json::from_str::<serde_json::Value>(headers).unwrap_or(serde_json::Value::Null),
            })
        }).collect();
        serde_json::json!({
            "body": serde_json::from_str::<serde_json::Value>(body).unwrap_or(serde_json::Value::Null),
            "deliveries": deliveries,
        })
    }).collect();

    serde_json::json!({ "batches": batches })
}

/// Stable synthetic slot id for an AimailClientId. The address key used to
/// authenticate the aggregate is only a representative; the single-slot lock
/// must be per (AimailClientId, Gateway), not per representative address key.
/// Negative ids cannot collide with sqlite api_keys row ids.
fn aimail_client_slot_id(aimail_client_id: &str) -> i64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    aimail_client_id.hash(&mut hasher);
    -((hasher.finish() & 0x7fff_ffff_ffff_ffff) as i64) - 1
}

/// Parse workspace-binding claims from `X-Aimail-Anchor: <email>;<64-hex>` headers.
///
/// The header name is retained as an anonymous digest carrier, but the value is the
/// AddressWorkspaceBinding-v1 digest. The gateway never learns the raw workspace path; it
/// compares the digest registered at activation with the one presented now. Multiple addresses
/// ride in multiple header values because one aggregate pull covers a whole AimailClientId.
pub(crate) fn parse_workspace_binding_claims(
    headers: &axum::http::HeaderMap,
) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for value in headers.get_all("x-aimail-anchor").iter() {
        let Ok(raw) = value.to_str() else { continue };
        for part in raw.split(',') {
            let mut it = part.splitn(2, ';');
            let email = it.next().unwrap_or("").trim().to_lowercase();
            let hash = it.next().unwrap_or("").trim().to_lowercase();
            if email.contains('@')
                && hash.len() == 64
                && hash.chars().all(|c| c.is_ascii_hexdigit())
            {
                out.insert(email, hash);
            }
        }
    }
    out
}

/// Pull gate: active memberships are authorized per address. An address with an active,
/// unexpired AddressWorkspaceBinding whose holder equals the membership host_id must present
/// its matching `X-Aimail-Anchor` claim. Unbound/expired or host-mismatched membership rows
/// are excluded from this pull's active group and do not block the other addresses.
///
/// A pull (with at least one active address) is accepted only when:
///
/// 1. the request carries `X-Aimail-Anchor` claims at all (`workspace_binding_required`);
/// 2. every active address's claim equals the digest recorded at activation
///    (`workspace_binding_mismatch`).
///
/// A successful claim-bearing pull/stream/ack also persists automatic-welcome readiness for
/// the matching active addresses.
async fn enforce_workspace_binding(
    db: &crate::core::storage::Database,
    aimail_client_id: &str,
    headers: &axum::http::HeaderMap,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let claimed = parse_workspace_binding_claims(headers);
    enforce_workspace_binding_claims(db, aimail_client_id, &claimed).await
}

/// The same gate, evaluated against a claim snapshot (used to keep long-lived SSE
/// streams honest after the membership/binding changes).
async fn enforce_workspace_binding_claims(
    db: &crate::core::storage::Database,
    aimail_client_id: &str,
    claimed: &std::collections::HashMap<String, String>,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let rows = db
        .aimail_client_address_witnesses_cached(aimail_client_id)
        .await
        .map_err(|e| {
            // Fail CLOSED, not open: if the witness cannot be read, the binding cannot be proven.
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(format!("cannot verify the workspace binding: {e}")),
                }),
            )
        })?;
    let now = chrono::Utc::now();
    // Only active bindings with a matching stable host_id form this pull's verifiable
    // group. Released/expired membership rows remain as history (owner release keeps
    // them) but must not lock the Host's other active addresses.
    let mut active_count = 0usize;
    let mut bad: Vec<String> = Vec::new();
    let mut ready: Vec<String> = Vec::new();
    let mut key = String::new();
    for row in rows.iter() {
        if !row.is_active_at(now) {
            continue;
        }
        active_count += 1;
        key.clear();
        key.push_str(&row.address);
        key.make_ascii_lowercase();
        let want = row.workspace_binding.as_deref().unwrap_or("");
        match claimed.get(&key) {
            Some(got) if got.eq_ignore_ascii_case(want) => ready.push(row.address.clone()),
            _ => bad.push(row.address.clone()),
        }
    }
    if active_count == 0 {
        // Nothing in this group is currently pullable; no claim is required.
        return Ok(());
    }
    if claimed.is_empty() {
        tracing::warn!(
            operation = "workspace_binding_refused",
            reason = "workspace_binding_required",
            aimail_client_id = %aimail_client_id,
            "aggregate pull without X-Aimail-Anchor"
        );
        return Err(workspace_binding_refusal(
            "workspace_binding_required",
            "this pull carries no X-Aimail-Anchor claim. Every aggregate pull MUST present \
             `email;<workspace_binding>` for each active address of the AimailClientId."
                .to_string(),
        ));
    }
    if bad.is_empty() {
        // A successful claim-bearing pull/stream/ack authorizes the automatic welcome
        // (first-pull fallback). Readiness is persisted; a failed mark is retried on
        // the next successful pull and never grants delivery itself.
        match db.mark_welcome_ready(&ready).await {
            Ok(marked) if marked > 0 => {
                // A first successful claim-bearing pull just released an automatic
                // welcome; wake the worker without blocking this pull response.
                crate::core::api::welcome::notify_welcome_worker();
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(
                operation = "welcome_ready_mark_failed",
                aimail_client_id = %aimail_client_id,
                error = %e,
                "successful pull could not persist welcome readiness"
            ),
        }
        return Ok(());
    }
    bad.sort();
    let foreign: Vec<String> = bad
        .iter()
        .map(|a| {
            let k = a.to_ascii_lowercase();
            format!(
                "{}<-{}",
                a,
                claimed.get(&k).map(|v| v.as_str()).unwrap_or("<none>")
            )
        })
        .collect();
    tracing::warn!(
        operation = "workspace_binding_refused",
        reason = "workspace_binding_mismatch",
        aimail_client_id = %aimail_client_id,
        mismatched = %foreign.join(","),
        "workspace binding claim does not match the binding registered at activation"
    );
    Err(workspace_binding_refusal(
        "workspace_binding_mismatch",
        format!(
            "the workspace binding registered at activation does not match this request for: {}. \
             The binding is fixed by activation — an owner release is required to move an address.",
            bad.join(", ")
        ),
    ))
}

/// One 403 shape for every workspace-binding refusal.
fn workspace_binding_refusal(error: &str, detail: String) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::FORBIDDEN,
        Json(ErrorResponse {
            error: error.to_string(),
            detail: Some(detail),
        }),
    )
}

async fn aimail_client_stream(
    state: axum::extract::State<HttpState>,
    client: Option<axum::extract::Extension<ClientPrincipal>>,
    session: Option<
        axum::extract::Extension<crate::core::profile::client_authority::SessionPrincipal>,
    >,
    headers: axum::http::HeaderMap,
    client_id: ClientId,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    if let Some(axum::extract::Extension(session)) = session {
        return sse_response_owner(state, session, client_id.0).await;
    }
    let axum::extract::Extension(principal) = client.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "client_identity_required".to_string(),
                detail: None,
            }),
        )
    })?;
    let aimail_client_id = principal.client_id;
    let db = &state.factories.email.env_factory.db;
    enforce_workspace_binding(db, &aimail_client_id, &headers).await?;
    let workspace_claims = parse_workspace_binding_claims(&headers);
    sse_response_scoped(
        state,
        std::time::Duration::from_secs(SSE_HEARTBEAT_SECS),
        std::time::Duration::from_secs(SSE_MAX_LIFE_SECS),
        client_id.0,
        aimail_client_id,
        Some(workspace_claims),
    )
    .await
}

async fn list_aimail_client_pending(
    state: axum::extract::State<HttpState>,
    client: Option<axum::extract::Extension<ClientPrincipal>>,
    session: Option<
        axum::extract::Extension<crate::core::profile::client_authority::SessionPrincipal>,
    >,
    headers: axum::http::HeaderMap,
    client_id: ClientId,
    Json(req): Json<PendingPollRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    if let Some(axum::extract::Extension(session)) = session {
        let db = &state.factories.email.env_factory.db;
        let slot_key = aimail_client_slot_id(&format!("owner:{}", session.owner_host_id));
        if !state.delivery_slot.try_acquire(
            slot_key,
            &session.session_id,
            std::time::Duration::from_secs(SLOT_POLL_LEASE_SECS),
        ) {
            return Err(occupied_error(
                "another client holds this owner mailbox; retry later".to_string(),
            ));
        }
        let records = db
            .list_pending_for_owner(&session.owner_host_id, req.limit)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                )
            })?;
        return Ok(Json(group_pending_batches(&records)));
    }
    let axum::extract::Extension(principal) = client.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "client_identity_required".to_string(),
                detail: None,
            }),
        )
    })?;
    let aimail_client_id = principal.client_id;
    let db = &state.factories.email.env_factory.db;
    enforce_workspace_binding(db, &aimail_client_id, &headers).await?;
    // One consumer per (AimailClientId, Gateway): the aggregate stream and the
    // aggregate long-poll share the same synthetic slot, so a second client
    // cannot double-deliver the same ASID mailbox.
    let slot_key = aimail_client_slot_id(&aimail_client_id);
    if !state.delivery_slot.try_acquire(
        slot_key,
        client_id_of(&client_id),
        std::time::Duration::from_secs(SLOT_POLL_LEASE_SECS),
    ) {
        return Err(occupied_error(
            "another client holds this AimailClientId; retry later".to_string(),
        ));
    }
    // NO SlotGuard here on purpose (L2 measured 2026-12-01, 附 C.1 C1.4/C1.5): the guard's Drop
    // releases the slot with zero grace the moment this handler returns, so the single slot was a
    // no-op for polls — two concurrent polls were both served, and a stranger could take the slot
    // right after the holder's own fallback poll. The poll lease is TIME-based instead: it lives
    // for SLOT_POLL_LEASE_SECS after the last poll of this client and every further poll of the
    // same client refreshes it (try_acquire never shortens an existing deadline, so a long stream
    // lease held by the same client is untouched). A poll-only host that dies therefore frees the
    // slot in SLOT_POLL_LEASE_SECS rather than never.
    let records = db
        .list_pending_for_aimail_client(&aimail_client_id, req.limit)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
    Ok(Json(group_pending_batches(&records)))
}

async fn ack_aimail_client_pending(
    state: axum::extract::State<HttpState>,
    client: Option<axum::extract::Extension<ClientPrincipal>>,
    session: Option<
        axum::extract::Extension<crate::core::profile::client_authority::SessionPrincipal>,
    >,
    headers: axum::http::HeaderMap,
    Json(req): Json<AckRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    if req.ids.len() > 500 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "too many ids".to_string(),
                detail: Some("max 500 ids per ACK".to_string()),
            }),
        ));
    }
    if let Some(axum::extract::Extension(session)) = session {
        let db = &state.factories.email.env_factory.db;
        let count = db
            .ack_pending_for_owner(&session.owner_host_id, &req.ids)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Database error".to_string(),
                        detail: Some(e.to_string()),
                    }),
                )
            })?;
        return Ok(Json(serde_json::json!({ "acked": count })));
    }
    let axum::extract::Extension(principal) = client.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "client_identity_required".to_string(),
                detail: None,
            }),
        )
    })?;
    let aimail_client_id = principal.client_id;
    let db = &state.factories.email.env_factory.db;
    enforce_workspace_binding(db, &aimail_client_id, &headers).await?;
    let count = db
        .ack_pending_for_aimail_client(&aimail_client_id, &req.ids)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
    // Audit: the ack is the event that proves delivery reached a host session, and it used to leave
    // no trace at all (the test fixtures had to poll pending_deliveries for it, which misses the
    // window when the ack lands in the same poll interval). requested vs acked are separate on
    // purpose: ids that were not yours are silently dropped by the storage layer.
    tracing::info!(
        operation = "pending_acked",
        aimail_client_id = %aimail_client_id,
        requested = req.ids.len(),
        acked = count,
        "AIMail Client pending acknowledged"
    );
    tracing::debug!(
        operation = "pending_acked_ids",
        aimail_client_id = %aimail_client_id,
        ids = ?req.ids,
        "ack ids"
    );
    Ok(Json(serde_json::json!({ "acked": count })))
}

#[derive(Deserialize, Clone)]
struct ClientRebindRequest {
    old_client_id: String,
    new_client_id: String,
    system_ids: Vec<String>,
    membership_hash: String,
    host_id: String,
    client_rebind_nonce: String,
    client_rebind_ts: u64,
    old_client_proof_signature: String,
    new_client_proof_signature: String,
}

/// POST /api/v1/aimail-client/rebind
///
/// Single-system clients authorize with old + new client key proofs. Multi-system clients also
/// require a platform-admin HMAC approval over the exact request bytes (D4).
async fn rebind_aimail_client(
    axum::extract::State(state): axum::extract::State<HttpState>,
    axum::extract::Extension(principal): axum::extract::Extension<ClientPrincipal>,
    axum::extract::Extension(ClientRequestBytes(body)): axum::extract::Extension<
        ClientRequestBytes,
    >,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    Json(req): Json<ClientRebindRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    if crate::core::api::profile_guard::profile_runtime(&state).is_some()
        || crate::core::api::profile_guard::legacy_profile_route_closed()
    {
        return Err((
            StatusCode::GONE,
            Json(ErrorResponse {
                error: "legacy_client_rebind_retired".to_string(),
                detail: Some("use ClientHostBinding revoke/issue with the same owner".to_string()),
            }),
        ));
    }
    let old = principal.client_id;
    if req.old_client_id.trim() != old {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "old_client_id must equal the authenticated client".to_string(),
                detail: None,
            }),
        ));
    }
    let Some(new) = crate::core::client::canonical_client_id(&req.new_client_id) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "new_client_id must be a different valid Ed25519 did:key".to_string(),
                detail: None,
            }),
        ));
    };
    if new == old {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "new_client_id must be a different valid Ed25519 did:key".to_string(),
                detail: None,
            }),
        ));
    }
    let host_id = req.host_id.trim().to_string();
    if !crate::core::client::valid_host_id(&host_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "host_id must be host_ followed by 64 lowercase hex characters".to_string(),
                detail: None,
            }),
        ));
    }
    let nonce = req.client_rebind_nonce.trim().to_string();
    if nonce.is_empty() || nonce.len() > 128 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "client_rebind_nonce is required".to_string(),
                detail: None,
            }),
        ));
    }
    let env = &state.factories.email.env_factory;
    if crate::core::api::auth::window_expired(
        req.client_rebind_ts,
        crate::core::api::auth::now_ms(),
        env.signature_window_ms(),
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "client rebind timestamp is outside the window".to_string(),
                detail: None,
            }),
        ));
    }
    let db = &env.db;
    let rows = db
        .list_aimail_client_addresses(&old)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        })?;
    if rows.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "old client has no members".to_string(),
                detail: None,
            }),
        ));
    }
    let membership = crate::core::client::membership_hash(&rows);
    if req.membership_hash.trim() != membership {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "membership_hash does not match the old client".to_string(),
                detail: None,
            }),
        ));
    }
    let mut systems: Vec<String> = rows
        .iter()
        .map(|(_, system_id)| system_id.trim().to_string())
        .collect();
    systems.sort();
    systems.dedup();
    let mut claimed: Vec<String> = req
        .system_ids
        .iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    claimed.sort();
    claimed.dedup();
    if claimed != systems {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "system_ids do not match the old client membership".to_string(),
                detail: None,
            }),
        ));
    }
    let actor =
        if systems.len() > 1 {
            let path = uri
                .path_and_query()
                .map(|value| value.as_str().to_string())
                .unwrap_or_else(|| uri.path().to_string());
            match verify_platform_approval(env, &headers, "POST", &path, &body).await {
                Ok(identity) => format!("platform:{identity}"),
                Err(code) => return Err((
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: code.to_string(),
                        detail: Some(
                            "multi-system Client Rebind requires platform-admin approval headers"
                                .to_string(),
                        ),
                    }),
                )),
            }
        } else {
            format!("client:{old}")
        };
    let preimage = crate::core::client::client_rebind_preimage(
        &systems,
        &membership,
        &host_id,
        &old,
        &new,
        &nonce,
        req.client_rebind_ts,
    );
    if !crate::core::client::verify_client_rebind_proof(
        &old,
        &preimage,
        req.old_client_proof_signature.trim(),
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "old client rebind proof does not verify".to_string(),
                detail: None,
            }),
        ));
    }
    if !crate::core::client::verify_client_rebind_proof(
        &new,
        &preimage,
        req.new_client_proof_signature.trim(),
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "new client rebind proof does not verify".to_string(),
                detail: None,
            }),
        ));
    }
    let consumed = db
        .consume_did_nonce(
            &format!("{old}:rebind"),
            &nonce,
            crate::core::api::auth::now_ms(),
            600_000,
        )
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        })?;
    if !consumed {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "replay_detected".to_string(),
                detail: Some("client rebind nonce already used".to_string()),
            }),
        ));
    }
    let moved = db
        .rebind_aimail_client_addresses(&old, &new, &systems, &membership, &actor, &host_id)
        .await
        .map_err(|error| match error {
            crate::core::errors::AppError::Conflict(message) => (
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: message,
                    detail: None,
                }),
            ),
            crate::core::errors::AppError::NotFound(message) => (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: message,
                    detail: None,
                }),
            ),
            other => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: other.to_string(),
                    detail: None,
                }),
            ),
        })?;
    tracing::info!(
        operation = "client_rebound",
        old_client_id = %old,
        new_client_id = %new,
        system_ids = %systems.join(","),
        members = moved,
        actor = %actor,
        "AIMail Client rebound"
    );
    Ok(Json(serde_json::json!({
        "status": "rebound",
        "old_client_id": old,
        "new_client_id": new,
        "system_ids": systems,
        "members": moved,
    })))
}

#[derive(Deserialize, Clone)]
struct AdminClientRebindRequest {
    old_client_id: String,
    new_client_id: String,
    system_ids: Vec<String>,
    membership_hash: String,
    host_id: String,
    client_rebind_nonce: String,
    client_rebind_ts: u64,
    new_client_proof_signature: String,
    reason: String,
}

/// Platform break-glass recovery when the old client key is lost.
///
/// The platform-admin API key (HMAC) is the approval; the old proof is deliberately absent, while
/// the new client still has to prove control of the new key. The audit actor records the admin id
/// and the supplied reason.
async fn admin_rebind_aimail_client(
    axum::extract::State(state): axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Json(req): Json<AdminClientRebindRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    if crate::core::api::profile_guard::profile_runtime(&state).is_some()
        || crate::core::api::profile_guard::legacy_profile_route_closed()
    {
        return Err((
            StatusCode::GONE,
            Json(ErrorResponse {
                error: "legacy_client_rebind_retired".to_string(),
                detail: Some("use ClientHostBinding revoke/issue with the same owner".to_string()),
            }),
        ));
    }
    if !is_platform_admin_scope(&api_key) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "platform_scope_required".to_string(),
                detail: Some("lost-key recovery requires a platform API key".to_string()),
            }),
        ));
    }
    let Some(old) = crate::core::client::canonical_client_id(&req.old_client_id) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "old_client_id and new_client_id must be different client did:keys"
                    .to_string(),
                detail: None,
            }),
        ));
    };
    let Some(new) = crate::core::client::canonical_client_id(&req.new_client_id) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "old_client_id and new_client_id must be different client did:keys"
                    .to_string(),
                detail: None,
            }),
        ));
    };
    if old == new {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "old_client_id and new_client_id must be different client did:keys"
                    .to_string(),
                detail: None,
            }),
        ));
    }
    let reason = req.reason.trim().to_string();
    if reason.is_empty() || reason.len() > 256 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "reason is required for administrator recovery".to_string(),
                detail: None,
            }),
        ));
    }
    let host_id = req.host_id.trim().to_string();
    if !crate::core::client::valid_host_id(&host_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "host_id must be host_ followed by 64 lowercase hex characters".to_string(),
                detail: None,
            }),
        ));
    }
    let nonce = req.client_rebind_nonce.trim().to_string();
    if nonce.is_empty() || nonce.len() > 128 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "client_rebind_nonce is required".to_string(),
                detail: None,
            }),
        ));
    }
    let env = &state.factories.email.env_factory;
    if crate::core::api::auth::window_expired(
        req.client_rebind_ts,
        crate::core::api::auth::now_ms(),
        env.signature_window_ms(),
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "client rebind timestamp is outside the window".to_string(),
                detail: None,
            }),
        ));
    }
    let db = &env.db;
    let rows = db
        .list_aimail_client_addresses(&old)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        })?;
    if rows.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "old client has no members".to_string(),
                detail: None,
            }),
        ));
    }
    let membership = crate::core::client::membership_hash(&rows);
    if req.membership_hash.trim() != membership {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "membership_hash does not match the old client".to_string(),
                detail: None,
            }),
        ));
    }
    let mut systems: Vec<String> = rows
        .iter()
        .map(|(_, system_id)| system_id.trim().to_string())
        .collect();
    systems.sort();
    systems.dedup();
    let mut claimed: Vec<String> = req
        .system_ids
        .iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    claimed.sort();
    claimed.dedup();
    if claimed != systems {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "system_ids do not match the old client membership".to_string(),
                detail: None,
            }),
        ));
    }
    let preimage = crate::core::client::client_rebind_preimage(
        &systems,
        &membership,
        &host_id,
        &old,
        &new,
        &nonce,
        req.client_rebind_ts,
    );
    if !crate::core::client::verify_client_rebind_proof(
        &new,
        &preimage,
        req.new_client_proof_signature.trim(),
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "new client rebind proof does not verify".to_string(),
                detail: None,
            }),
        ));
    }
    let consumed = db
        .consume_did_nonce(
            &format!("{old}:rebind"),
            &nonce,
            crate::core::api::auth::now_ms(),
            600_000,
        )
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        })?;
    if !consumed {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "replay_detected".to_string(),
                detail: Some("client rebind nonce already used".to_string()),
            }),
        ));
    }
    let actor = format!(
        "platform:{} reason={}",
        api_key
            .id
            .map(|id| id.to_string())
            .unwrap_or_else(|| api_key.email_address.clone()),
        reason
    );
    let moved = db
        .rebind_aimail_client_addresses(&old, &new, &systems, &membership, &actor, &host_id)
        .await
        .map_err(|error| match error {
            crate::core::errors::AppError::Conflict(message) => (
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: message,
                    detail: None,
                }),
            ),
            crate::core::errors::AppError::NotFound(message) => (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: message,
                    detail: None,
                }),
            ),
            other => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: other.to_string(),
                    detail: None,
                }),
            ),
        })?;
    tracing::warn!(
        operation = "client_admin_rebound",
        old_client_id = %old,
        new_client_id = %new,
        system_ids = %systems.join(","),
        members = moved,
        platform_key_id = ?api_key.id,
        reason = %reason,
        "AIMail Client forced rebind by platform administrator"
    );
    Ok(Json(serde_json::json!({
        "status": "rebound",
        "old_client_id": old,
        "new_client_id": new,
        "system_ids": systems,
        "members": moved,
        "actor": "platform_admin",
    })))
}

#[derive(Deserialize, Clone)]
struct ClientLeaveRequest {
    address: String,
    system_id: String,
}

/// Client-signed member removal. Does not delete address DIDs, anchors or API keys.
async fn leave_aimail_client(
    axum::extract::State(state): axum::extract::State<HttpState>,
    client: Option<axum::extract::Extension<ClientPrincipal>>,
    session: Option<
        axum::extract::Extension<crate::core::profile::client_authority::SessionPrincipal>,
    >,
    Json(req): Json<ClientLeaveRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let address = req.address.trim().to_lowercase();
    let system_id = req.system_id.trim().to_string();
    if let Some(axum::extract::Extension(session)) = session {
        if !address.contains('@') {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_request".to_string(),
                    detail: None,
                }),
            ));
        }
        let Some(profile) = state.factories.email.env_factory.profile_runtime() else {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "gateway_authority_registry_unavailable".to_string(),
                    detail: None,
                }),
            ));
        };
        let removed = profile
            .leave_owner_membership(&session.owner_host_id, &address)
            .await
            .map_err(|error| {
                (
                    error.status,
                    Json(ErrorResponse {
                        error: error.code,
                        detail: error.detail,
                    }),
                )
            })?;
        if !removed {
            return Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "member_not_found".to_string(),
                    detail: None,
                }),
            ));
        }
        return Ok(Json(serde_json::json!({
            "status": "left",
            "aimail_client_id": format!("profile-owner:{}", session.owner_host_id),
            "owner_host_id": session.owner_host_id,
            "address": address,
            "system_id": system_id,
        })));
    }
    let axum::extract::Extension(principal) = client.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "client_identity_required".to_string(),
                detail: None,
            }),
        )
    })?;
    if !address.contains('@') || system_id.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "address and system_id are required".to_string(),
                detail: None,
            }),
        ));
    }
    let removed = state
        .factories
        .email
        .env_factory
        .db
        .leave_aimail_client_member(
            &principal.client_id,
            &address,
            &system_id,
            &format!("client:{}", principal.client_id),
        )
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        })?;
    if !removed {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "member_not_found".to_string(),
                detail: None,
            }),
        ));
    }
    tracing::info!(
        operation = "client_member_left",
        aimail_client_id = %principal.client_id,
        address = %address,
        system_id = %system_id,
        "AIMail Client member left"
    );
    Ok(Json(serde_json::json!({
        "status": "left",
        "aimail_client_id": principal.client_id,
        "address": address,
        "system_id": system_id,
    })))
}

#[derive(Deserialize, Clone)]
struct AdminClientRemoveRequest {
    aimail_client_id: String,
    address: String,
    system_id: String,
    reason: String,
}

/// Platform-admin removal of one client member (no client key required).
async fn admin_remove_aimail_client_member(
    axum::extract::State(state): axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Json(req): Json<AdminClientRemoveRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    if !is_platform_admin_scope(&api_key) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "platform_scope_required".to_string(),
                detail: Some("member removal requires a platform API key".to_string()),
            }),
        ));
    }
    if let Some(profile) = crate::core::api::profile_guard::profile_runtime(&state) {
        if profile
            .address_owner_host_id(&req.address)
            .await
            .map_err(crate::core::api::profile_guard::map_profile_error)?
            .is_some()
        {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "owner_bound_requires_host_session".to_string(),
                    detail: Some("owner-bound membership requires HostSession leave or Host retirement cleanup".to_string()),
                }),
            ));
        }
    }
    let Some(client_id) = crate::core::client::canonical_client_id(&req.aimail_client_id) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "aimail_client_id, address, system_id and reason are required".to_string(),
                detail: None,
            }),
        ));
    };
    let address = req.address.trim().to_lowercase();
    let system_id = req.system_id.trim().to_string();
    let reason = req.reason.trim().to_string();
    if !address.contains('@') || system_id.is_empty() || reason.is_empty() || reason.len() > 256 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "aimail_client_id, address, system_id and reason are required".to_string(),
                detail: None,
            }),
        ));
    }
    let removed = state
        .factories
        .email
        .env_factory
        .db
        .leave_aimail_client_member(
            &client_id,
            &address,
            &system_id,
            &format!(
                "platform:{} reason={}",
                api_key
                    .id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| api_key.email_address.clone()),
                reason
            ),
        )
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        })?;
    if !removed {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "member_not_found".to_string(),
                detail: None,
            }),
        ));
    }
    tracing::warn!(
        operation = "client_member_admin_removed",
        aimail_client_id = %client_id,
        address = %address,
        system_id = %system_id,
        platform_key_id = ?api_key.id,
        reason = %reason,
        "AIMail Client member removed by platform administrator"
    );
    Ok(Json(serde_json::json!({
        "status": "removed",
        "aimail_client_id": client_id,
        "address": address,
        "system_id": system_id,
        "actor": "platform_admin",
    })))
}

// ── Probe Webhook ───────────────────────────────────────────────

// Probe network reachability to a host:port from the relay.
//
// 2026-10-13: restored from v1.0 (`7d766b5^`) for the CLI install webhook
// plan. This endpoint is a **pure TCP classifier** — it reports the outcome
// class (`connected` / `connection_refused` / `timeout` / `unreachable` /
// `loopback_not_allowed`) and it is the **caller** that interprets it
// against the plan:
// - agent-endpoint probe (GW → AIMAIL_AGENT_HOST): `connection_refused`
//   means the path is open but the agent process is not listening yet
//   (the agent starts after install) ⇒ treated as REACHABLE.
// - bridge-endpoint probe (GW → AIMAIL_BRIDGE_HOST): `connection_refused`
//   means the bridge process is down ⇒ treated as UNREACHABLE (degrade).
// Loopback targets are rejected by the endpoint itself so a remote GW can
// never "probe" its own machine.

// ── Pending delivery SSE stream (S2 primary transport) ───────
//
// `GET /api/v1/admin/pending/stream` — auth identical to the POST pull
// (same auth layer; a GET signs with an empty body, `auth.rs`). One
// long-lived event stream per client:
//
//   * connect-time query ⇒ `event: mail` (data == POST response shape,
//     built by the SAME `group_pending_batches` ⇒ shape parity by
//     construction, not by test);
//   * writer wake-ups and the heartbeat both re-query under the caller's
//     OWN scope filter and emit only rows with `id > watermark`
//     (at-least-once: a reconnect re-sends unacked rows; clients dedupe
//     by delivery id — same contract as long-pull);
//   * `: ping` heartbeat every `heartbeat` (contract:
//     `SSE_HEARTBEAT_SECS`; defensive — prod runs no proxy, ruling
//     2026-10-26, so it also doubles as the missed-notify safety net);
//   * the server closes the stream at `life` (contract:
//     `SSE_MAX_LIFE_SECS`); clients reconnect with backoff and fall back
//     to long-poll when the endpoint is absent (e.g. server rollback).
//
// The stream NEVER acks — acks stay on `POST /ack`.

struct SseStreamState {
    db: std::sync::Arc<crate::core::storage::Database>,
    nkey: NotifyKey,
    req: PendingPollRequest,
    /// Max delivery id already emitted on this connection. 0 = nothing yet.
    watermark: i64,
    /// Notifier gen the caller has already observed; wait for gen > this.
    since: u64,
    heartbeat: std::time::Duration,
    life: std::time::Duration,
    started: tokio::time::Instant,
    /// Rows already fetched but not yet emitted, in id order.
    ///
    /// A queue (not a single "first batch") because ONE frame is now bounded by BYTES: whatever
    /// does not fit is emitted by the following steps instead of being held in one giant frame.
    /// Total memory per stream stays within `snapshot_bytes`.
    queue: std::collections::VecDeque<crate::core::storage::PendingDeliveryRecord>,
    /// Byte budget for one frame (and for the fetch that fills the queue). 0 = count-only.
    snapshot_bytes: usize,
    /// Capacity permit (concurrent-stream cap). Held for the life of the stream; dropping it
    /// frees the slot even on an abrupt disconnect, because the stream future is dropped too.
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    /// When set, this stream is scoped to an AimailClientId (aggregate mode).
    aimail_client_id: Option<String>,
    /// The workspace-binding claims that authorized this connection. Long-lived
    /// streams re-check them before emitting; a membership/binding change (e.g. a
    /// newly activated address) closes the stream so the client must reconnect
    /// with the new claim before it can consume that address's welcome.
    workspace_claims: Option<std::collections::HashMap<String, String>>,
    /// Single-slot claim: released on drop (abrupt disconnect, zero grace)
    /// or explicitly on the max-life rotation (grace window).
    guard: SlotGuard,
}

type SseItem = Result<String, std::io::Error>;

/// `X-Aimail-Client` header: the client's stable process identity for the
/// single-slot mailbox lock. Absent/empty = legacy client (id "").
struct ClientId(String);

#[axum::async_trait]
impl<S> axum::extract::FromRequestParts<S> for ClientId
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    // Trait implementation (axum extractor) — the single call site is the
    // axum router dispatching `GET /api/v1/events` (D14: retained, not dead code).
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let id = parts
            .headers
            .get("X-Aimail-Client")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("")
            .to_string();
        Ok(Self(id))
    }
}

/// 409 "occupied": another client currently holds this key's mailbox slot
/// (stream or long-poll). Distinct from auth/scope errors so clients can
/// back off in place without degrading their transport.
fn occupied_error(detail: String) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::CONFLICT,
        Json(ErrorResponse {
            error: "occupied".to_string(),
            detail: Some(detail),
        }),
    )
}

/// The slot identity for a request: the client id, or "" for legacy
/// clients that send no `X-Aimail-Client` header.
fn client_id_of(cid: &ClientId) -> &str {
    &cid.0
}

/// Re-evaluate a long-lived stream's authorization snapshot. `None` claims (direct
/// handler tests / non-aggregate streams) skip the check.
async fn sse_workspace_claims_still_valid(st: &SseStreamState) -> bool {
    let Some(claims) = st.workspace_claims.as_ref() else {
        return true;
    };
    let Some(client_id) = st.aimail_client_id.as_deref() else {
        return true;
    };
    match enforce_workspace_binding_claims(&st.db, client_id, claims).await {
        Ok(()) => true,
        Err((_, Json(err))) => {
            tracing::info!(
                operation = "stream_closed",
                reason = "workspace_binding_changed",
                aimail_client_id = %client_id,
                error = %err.error,
                "long-lived pull stream closed after membership/binding change"
            );
            false
        }
    }
}

/// Take up to `budget` bytes of queued records (always at least one) for the NEXT frame.
///
/// Bytes, not rows: a single mail can be up to `smtp.max_message_size`, so "20 rows" is not a bound.
/// Keeping the batch together preserves `group_pending_batches` de-duplication (one body, N
/// deliveries) while keeping the frame — and the copy `format!` makes of it — inside the budget.
fn drain_frame_batch(
    queue: &mut std::collections::VecDeque<crate::core::storage::PendingDeliveryRecord>,
    budget: usize,
) -> Vec<crate::core::storage::PendingDeliveryRecord> {
    let mut out: Vec<crate::core::storage::PendingDeliveryRecord> = Vec::new();
    let mut used = 0usize;
    while let Some(rec) = queue.front() {
        let size = rec.payload.len() + rec.headers.len();
        if budget > 0 && !out.is_empty() && used + size > budget {
            break;
        }
        used += size;
        if let Some(rec) = queue.pop_front() {
            out.push(rec);
        }
    }
    out
}

/// Admission for one more concurrent stream.
///
/// The cap lives on the state ([`HttpState::sse_slots`]) so tests can size it; the permit is kept
/// in the stream state, which means an abrupt disconnect frees the slot when the future drops.
fn try_take_sse_slot(
    state: &HttpState,
) -> Result<tokio::sync::OwnedSemaphorePermit, (StatusCode, Json<ErrorResponse>)> {
    state.sse_slots.clone().try_acquire_owned().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "sse_capacity".to_string(),
                detail: Some(format!(
                    "{} concurrent streams are already open (http.max_sse_connections); \
                     retry with backoff",
                    state.config.http.max_sse_connections
                )),
            }),
        )
    })
}

fn sse_mail_frame(payload: &serde_json::Value) -> SseItem {
    Ok(format!("event: mail\ndata: {}\n\n", payload))
}

/// One unfold step. Returns the next frame (mail or ping) plus the
/// updated state, or `None` when the stream ends (max life).
async fn sse_stream_step(mut st: SseStreamState) -> Option<(SseItem, SseStreamState)> {
    let notifier = PendingNotifier::global();

    // Anything already queued (connect snapshot or a previous over-budget fetch) goes out first,
    // one BUDGETED frame at a time — never the whole queue in one allocation.
    if !st.queue.is_empty() {
        if !sse_workspace_claims_still_valid(&st).await {
            return None;
        }
        let batch = drain_frame_batch(&mut st.queue, st.snapshot_bytes);
        if !batch.is_empty() {
            st.watermark = batch.iter().map(|r| r.id).max().unwrap_or(st.watermark);
            return Some((sse_mail_frame(&group_pending_batches(&batch)), st));
        }
    }

    loop {
        if st.started.elapsed() >= st.life {
            // Max-life rotation: hand the slot back with the grace window
            // (same client re-acquires on reconnect; a stranger waits out
            // the grace). An abrupt disconnect instead drops the guard
            // with zero grace.
            st.guard.release_on_rotation();
            return None;
        }
        let aimail_client_id = st.aimail_client_id.clone().unwrap_or_default();
        // Event-driven first: ingest calls `notify_aimail_client` right after the pending row
        // commits, so new mail is pushed in ~one DB query instead of waiting out the heartbeat.
        // The heartbeat is the TIMEOUT: keep-alive, lost-notify fallback and the only clock when
        // nothing is happening (its timeout path does NOT query the store).
        let outcome = notifier.wait_since(&st.nkey, st.since, st.heartbeat).await;
        st.since = notifier.snapshot(&st.nkey);
        if matches!(outcome, WaitOutcome::Timeout) {
            return Some((Ok(": ping\n\n".to_string()), st));
        }
        match st
            .db
            .list_pending_for_aimail_client_budgeted(
                &aimail_client_id,
                st.req.limit,
                st.snapshot_bytes,
            )
            .await
        {
            Ok(records) => {
                for rec in records {
                    if rec.id > st.watermark {
                        st.queue.push_back(rec);
                    }
                }
                if !st.queue.is_empty() {
                    if !sse_workspace_claims_still_valid(&st).await {
                        return None;
                    }
                    let batch = drain_frame_batch(&mut st.queue, st.snapshot_bytes);
                    st.watermark = batch.iter().map(|r| r.id).max().unwrap_or(st.watermark);
                    return Some((sse_mail_frame(&group_pending_batches(&batch)), st));
                }
            }
            Err(_) => { /* next wake re-queries */ }
        }
        // Woke (or storage error) with nothing new: keep waiting.
    }
}

// ── Frozen 04 HostSession owner-scoped SSE stream ───────────────────────

struct ProfileSseStreamState {
    db: std::sync::Arc<crate::core::storage::Database>,
    profile: std::sync::Arc<crate::core::profile::ProfileRuntime>,
    session: crate::core::profile::client_authority::SessionPrincipal,
    nkey: NotifyKey,
    req: PendingPollRequest,
    watermark: i64,
    since: u64,
    heartbeat: std::time::Duration,
    life: std::time::Duration,
    started: tokio::time::Instant,
    queue: std::collections::VecDeque<crate::core::storage::PendingDeliveryRecord>,
    snapshot_bytes: usize,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    owner_memberships: Vec<(String, i64)>,
    guard: SlotGuard,
}

async fn profile_sse_authorized(st: &ProfileSseStreamState) -> bool {
    if st
        .profile
        .get_fence(&st.session.owner_host_id)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return false;
    }
    if st
        .profile
        .revalidate_session_principal(&st.session)
        .await
        .is_err()
    {
        return false;
    }
    let Ok(rows) = st
        .profile
        .owner_memberships(&st.session.owner_host_id)
        .await
    else {
        return false;
    };
    let current: Vec<(String, i64)> = rows
        .into_iter()
        .map(|m| (m.address, m.mailbox_generation))
        .collect();
    if current != st.owner_memberships {
        tracing::info!(
            operation = "stream_closed",
            reason = "owner_membership_changed",
            owner_host_id = %st.session.owner_host_id,
            "long-lived HostSession stream closed after membership/generation change"
        );
        return false;
    }
    true
}

async fn profile_sse_stream_step(
    mut st: ProfileSseStreamState,
) -> Option<(SseItem, ProfileSseStreamState)> {
    let notifier = PendingNotifier::global();
    if !st.queue.is_empty() {
        if !profile_sse_authorized(&st).await {
            return None;
        }
        let batch = drain_frame_batch(&mut st.queue, st.snapshot_bytes);
        if !batch.is_empty() {
            st.watermark = batch.iter().map(|r| r.id).max().unwrap_or(st.watermark);
            return Some((sse_mail_frame(&group_pending_batches(&batch)), st));
        }
    }
    loop {
        if st.started.elapsed() >= st.life {
            st.guard.release_on_rotation();
            return None;
        }
        let outcome = notifier.wait_since(&st.nkey, st.since, st.heartbeat).await;
        st.since = notifier.snapshot(&st.nkey);
        if matches!(outcome, WaitOutcome::Timeout) {
            if !profile_sse_authorized(&st).await {
                return None;
            }
            return Some((Ok(": ping\n\n".to_string()), st));
        }
        if let Ok(records) = st
            .db
            .list_pending_for_owner_budgeted(
                &st.session.owner_host_id,
                st.req.limit,
                st.snapshot_bytes,
            )
            .await
        {
            for rec in records {
                if rec.id > st.watermark {
                    st.queue.push_back(rec);
                }
            }
            if !st.queue.is_empty() {
                if !profile_sse_authorized(&st).await {
                    return None;
                }
                let batch = drain_frame_batch(&mut st.queue, st.snapshot_bytes);
                st.watermark = batch.iter().map(|r| r.id).max().unwrap_or(st.watermark);
                return Some((sse_mail_frame(&group_pending_batches(&batch)), st));
            }
        }
    }
}

fn profile_sse_error(
    error: crate::core::profile::types::ProfileError,
) -> (StatusCode, Json<ErrorResponse>) {
    (
        error.status,
        Json(ErrorResponse {
            error: error.code,
            detail: error.detail,
        }),
    )
}

async fn sse_response_owner(
    state: axum::extract::State<HttpState>,
    session: crate::core::profile::client_authority::SessionPrincipal,
    client_id: String,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let Some(profile) = state.factories.email.env_factory.profile_runtime() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "gateway_authority_registry_unavailable".to_string(),
                detail: Some("Profile runtime is not configured".to_string()),
            }),
        ));
    };
    let owner_host_id = session.owner_host_id.clone();
    let permit = try_take_sse_slot(&state)?;
    let slot_key = aimail_client_slot_id(&format!("owner:{owner_host_id}"));
    if !state.delivery_slot.try_acquire(
        slot_key,
        &session.session_id,
        std::time::Duration::from_secs(SLOT_STREAM_LEASE_SECS),
    ) {
        let holder = state
            .delivery_slot
            .holder_id(slot_key)
            .filter(|h| !h.is_empty())
            .map(|h| format!(" (client {h})"))
            .unwrap_or_default();
        return Err(occupied_error(format!(
            "another client holds this mailbox for this owner{holder}; retry later"
        )));
    }
    let db = &state.factories.email.env_factory.db;
    let notifier = PendingNotifier::global();
    let req = PendingPollRequest {
        limit: default_limit(),
    };
    let initial = db
        .list_pending_for_owner_budgeted(
            &owner_host_id,
            req.limit,
            state.config.http.connect_snapshot_bytes,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
    let owner_memberships = profile
        .owner_memberships(&owner_host_id)
        .await
        .map_err(profile_sse_error)?
        .into_iter()
        .map(|m| (m.address, m.mailbox_generation))
        .collect();
    let nkey = NotifyKey::OwnerHost(owner_host_id.clone());
    let since = notifier.snapshot(&nkey);
    let st = ProfileSseStreamState {
        db: db.clone(),
        profile,
        session,
        nkey,
        req,
        watermark: 0,
        since,
        heartbeat: std::time::Duration::from_secs(SSE_HEARTBEAT_SECS),
        life: std::time::Duration::from_secs(SSE_MAX_LIFE_SECS),
        started: tokio::time::Instant::now(),
        queue: initial.into_iter().collect(),
        snapshot_bytes: state.config.http.connect_snapshot_bytes,
        _permit: Some(permit),
        owner_memberships,
        guard: SlotGuard::new(state.delivery_slot.clone(), slot_key, &client_id),
    };
    tracing::info!(
        operation = "stream_opened",
        owner_host_id = %owner_host_id,
        session_id = %st.session.session_id,
        queued = st.queue.len(),
        "HostSession SSE stream opened"
    );
    let stream = unfold(st, |st| async move {
        let item = profile_sse_stream_step(st).await;
        match &item {
            Some((Ok(frame), _)) if frame.starts_with(": ping") => {
                tracing::debug!(operation = "stream_ping", "heartbeat");
            }
            Some((Ok(frame), _)) => {
                tracing::debug!(
                    operation = "stream_frame",
                    bytes = frame.len(),
                    "mail frame emitted"
                );
            }
            _ => {}
        }
        item
    });
    let resp = Response::builder()
        .header(CONTENT_TYPE, "text/event-stream")
        .header(CACHE_CONTROL, "no-cache")
        .header("X-Accel-Buffering", "no")
        .header(CONNECTION, "keep-alive")
        .body(Body::from_stream(stream));
    match resp {
        Ok(r) => Ok(r),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "stream build failed".to_string(),
                detail: None,
            }),
        )),
    }
}

/// Build the SSE response for the given caller. `heartbeat`/`life` are
/// parameters so tests can inject short periods; the public handler passes
/// the contract constants.
/// Retired pull scopes (owner ruling 2026-11-26): per-address and system/domain pull are gone;
/// the ONLY pull transport is the AimailClientId aggregate (`/api/v1/aimail-client/pending*`).
///
/// Kept as a route (not a 404) so an outdated client is told exactly what to do. Webhook PUSH is
/// untouched — it never went through these paths.
async fn retired_pull_scope() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::GONE,
        Json(ErrorResponse {
            error: "retired_pull_scope".to_string(),
            detail: Some(
                "the per-address / system-scope pull endpoints were retired: pull via \
                 POST /api/v1/aimail-client/pending (stream/ack siblings) with an agent-scope key \
                 plus X-Aimail-Client-Id and X-Aimail-Anchor. Webhook push is unaffected."
                    .to_string(),
            ),
        }),
    )
}

async fn sse_response_scoped(
    state: State<HttpState>,
    heartbeat: std::time::Duration,
    life: std::time::Duration,
    client_id: String,
    aimail_client_id: String,
    workspace_claims: Option<std::collections::HashMap<String, String>>,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    // Capacity FIRST: a reconnect storm must be refused cheaply (503) before it allocates the
    // slot, the snapshot or the stream state. The permit rides in the stream state, so an abrupt
    // disconnect releases it with the future.
    let permit = try_take_sse_slot(&state)?;
    // Single-slot claim BEFORE any work: the first connection wins; a
    // different client is 409 without building a stream. Same client
    // (reconnect / rotation) re-acquires and refreshes. Aggregate streams use
    // a synthetic ASID slot (the representative key is not the identity).
    let slot_key = aimail_client_slot_id(&aimail_client_id);
    if !state.delivery_slot.try_acquire(
        slot_key,
        client_id.as_str(),
        std::time::Duration::from_secs(SLOT_STREAM_LEASE_SECS),
    ) {
        // Diagnostics: name the HOLDER (whoever currently occupies the slot),
        // not this rejected requester.
        let holder = state
            .delivery_slot
            .holder_id(slot_key)
            .filter(|h| !h.is_empty())
            .map(|h| format!(" (client {h})"))
            .unwrap_or_default();
        return Err(occupied_error(format!(
            "another client holds the mailbox for this key{holder}; retry later"
        )));
    }
    let db = &state.factories.email.env_factory.db;
    let notifier = PendingNotifier::global();
    // No filter on the stream: the scope fork IS the range (§2.5).
    let req = PendingPollRequest {
        limit: default_limit(),
    };
    // Budgeted: the connect snapshot is the only place where "20 rows" can mean hundreds of MB
    // (20 x up to smtp.max_message_size). The rest stays pending and arrives on a later frame.
    let initial = db
        .list_pending_for_aimail_client_budgeted(
            &aimail_client_id,
            req.limit,
            state.config.http.connect_snapshot_bytes,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                    detail: Some(e.to_string()),
                }),
            )
        })?;
    // Aggregate streams wait on the AimailClient key (pushed on ingest), not on the representative
    // address' key: mail for a non-representative member would never wake it.
    let nkey = crate::core::pending_notifier::NotifyKey::AimailClient(aimail_client_id.clone());
    // Snapshot AFTER the connect query: rows already emitted cannot be
    // double-emitted by their own notify.
    let since = notifier.snapshot(&nkey);

    let st = SseStreamState {
        db: db.clone(),
        nkey,
        req,
        watermark: 0,
        since,
        heartbeat,
        life,
        started: tokio::time::Instant::now(),
        queue: initial.into_iter().collect(),
        snapshot_bytes: state.config.http.connect_snapshot_bytes,
        _permit: Some(permit),
        aimail_client_id: Some(aimail_client_id),
        workspace_claims,
        guard: SlotGuard::new(state.delivery_slot.clone(), slot_key, client_id.as_str()),
    };
    // Audit: "is the agent connected?" used to be answerable only from the SDK's stderr line, which
    // the host may swallow. Opened/closed is what the L2 arming stage needs; the batch size goes to
    // debug because it repeats on every wake.
    let initial_count = st.queue.len();
    tracing::info!(
        operation = "stream_opened",
        aimail_client_id = %st.aimail_client_id.clone().unwrap_or_default(),
        client = %client_id,
        queued = initial_count,
        heartbeat_s = heartbeat.as_secs(),
        life_s = life.as_secs(),
        "aggregate SSE stream opened"
    );
    let stream = unfold(st, |st| async move {
        let item = sse_stream_step(st).await;
        match &item {
            Some((Ok(frame), _)) => {
                if frame.starts_with(": ping") {
                    tracing::debug!(operation = "stream_ping", "heartbeat");
                } else {
                    tracing::debug!(
                        operation = "stream_frame",
                        bytes = frame.len(),
                        "mail frame emitted"
                    );
                }
            }
            Some((_, _)) => {}
            None => tracing::info!(
                operation = "stream_closed",
                reason = "max_life_or_rotation",
                "aggregate SSE stream closed"
            ),
        }
        item
    });
    let resp = Response::builder()
        .header(CONTENT_TYPE, "text/event-stream")
        .header(CACHE_CONTROL, "no-cache")
        // Defensive: disable proxy response buffering. Production runs no
        // reverse proxy (ruling 2026-10-26) — kept so a future proxy
        // cannot silently buffer the stream.
        .header("X-Accel-Buffering", "no")
        .header(CONNECTION, "keep-alive")
        .body(Body::from_stream(stream));
    match resp {
        Ok(r) => Ok(r),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "stream build failed".to_string(),
                detail: None,
            }),
        )),
    }
}

/// Run one probe and classify the outcome. Pure classifier (2026-10-13):
/// the caller interprets the `error` class against the plan (see
/// `probe_webhook`). Returns the JSON payload the endpoint returns.
pub(crate) async fn probe_reachability(addr: &str) -> serde_json::Value {
    // Reject loopback addresses — probe is meant for cross-machine connectivity
    if let Ok(sock_addr) = addr.parse::<std::net::SocketAddr>() {
        if sock_addr.ip().is_loopback() {
            return serde_json::json!({
                "reachable": false,
                "error": "loopback_not_allowed",
                "detail": "Probe does not accept loopback addresses (127.0.0.1/::1). Provide a routable IP.",
            });
        }
    }

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(addr),
    )
    .await;

    match result {
        Ok(Ok(_stream)) => serde_json::json!({
            "reachable": true,
            "error": "connected",
        }),
        Ok(Err(e)) => {
            let kind = e.kind();
            let error_str = if kind == std::io::ErrorKind::ConnectionRefused {
                "connection_refused"
            } else {
                "unreachable"
            };
            serde_json::json!({
                "reachable": false,
                "error": error_str,
                "detail": e.to_string(),
            })
        }
        Err(_elapsed) => serde_json::json!({
            "reachable": false,
            "error": "timeout",
            "detail": "dial tcp timeout after 5s",
        }),
    }
}

async fn probe_webhook(
    _state: axum::extract::State<HttpState>,
    api_key: crate::core::authz::Principal,
    Json(req): Json<ProbeWebhookRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["system"])?;
    Ok(Json(probe_reachability(&req.addr).await))
}

// ── Public config ─────────────────────────────────────────────────

// ── Email address validation ──────────────────────────────────────────

/// RFC 5321 `atext` characters excluding '.' (dot).
/// Dot is reserved as persona/system-id separator in AIMail addresses.
fn is_atext_no_dot(b: u8) -> bool {
    matches!(b,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'
        | b'!' | b'#' | b'$' | b'%' | b'&' | b'\''
        | b'*' | b'+' | b'-' | b'/' | b'=' | b'?'
        | b'^' | b'_' | b'`' | b'{' | b'|' | b'}' | b'~'
    )
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use super::*;

    pub(crate) const TEST_HOST: &str = "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP";

    // ─── P3-8: domain response meta enrichment ───

    fn domain_record(domain: &str) -> crate::core::storage::SystemDomainRecord {
        crate::core::storage::SystemDomainRecord {
            id: "d1".to_string(),
            system_id: "sys1".to_string(),
            domain: domain.to_string(),
            webhook_url: None,
            webhook_secret: None,
            is_active: true,
            created_at: "t".to_string(),
            updated_at: "t".to_string(),
        }
    }

    fn meta_record(email: &str, manager: &str) -> DomainAddrMetaRecord {
        DomainAddrMetaRecord {
            email_address: email.to_string(),
            system_id: "sys1".to_string(),
            manager_address: manager.to_string(),
            agent_signature: "sig".to_string(),
            agent_persona: "persona".to_string(),
            is_active: true,
            created_at: "t".to_string(),
            updated_at: "t".to_string(),
            expires_at: None,
        }
    }

    #[test]
    fn apply_domain_meta_fills_address_record() {
        // Address-type record with a meta row → fields filled.
        let mut resp: SystemDomainResponse = domain_record("agent@x.com").into();
        assert_eq!(resp.manager_address, "", "baseline must be empty");
        apply_domain_meta(&mut resp, Some(&meta_record("agent@x.com", "mgr@x.com")));
        assert_eq!(resp.manager_address, "mgr@x.com");
        assert_eq!(resp.agent_signature, "sig");
        assert_eq!(resp.agent_persona, "persona");
    }

    #[test]
    fn apply_domain_meta_leaves_bare_domain_empty() {
        // Bare domain has no meta row → fields stay empty.
        let mut resp: SystemDomainResponse = domain_record("x.com").into();
        apply_domain_meta(&mut resp, None);
        assert_eq!(resp.manager_address, "");
        assert_eq!(resp.agent_signature, "");
        assert_eq!(resp.agent_persona, "");
    }

    // ─── GET /api/v1/admin/systems/:sid/addresses/:addr (read-only probe) ───
    //
    // The endpoint answers with EXACTLY `{exists, valid}` and nothing else.
    // These tests drive the real router (auth layer + handler + DB), not a
    // copy of the logic, so they cover the whole request path.

    use crate::base::strategy::{BaseRouterHook, BaseSystemStore};
    use crate::core::api::auth::compute_api_signature;
    use crate::core::api::dedup::SendDeduper;
    use crate::core::api::monitor::Metrics;
    use crate::core::api::seal::store_hash;
    use crate::core::config::Config;
    use crate::core::email::factory::MailFactories;
    use crate::core::strategy::ExtensionProviders;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// The security stance, in one place: the probe body carries ONLY
    /// `{exists, valid}`. Adding any field (webhook/secret/manager/…) must
    /// break this assertion.
    fn assert_only_two_fields(body: &serde_json::Value) {
        let obj = body
            .as_object()
            .unwrap_or_else(|| panic!("probe response must be a JSON object, got {body}"));
        let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["exists", "valid"],
            "probe response must expose ONLY {{exists, valid}} — got {body}"
        );
    }

    /// DB + HTTP state + router over a throwaway DB directory.
    pub(crate) async fn probe_fixture(
        tag: &str,
    ) -> (
        Arc<Database>,
        HttpState,
        tokio::sync::mpsc::Receiver<String>,
        std::path::PathBuf,
    ) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aimailgw-http-probe-{tag}-{ts}"));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(Database::open(dir.join("aimail.db"), 4, None).unwrap());
        let mut config = Config::default();
        config.storage.path = dir.clone();
        let (trigger_tx, trigger_rx) = tokio::sync::mpsc::channel(8);
        let state = HttpState {
            factories: MailFactories::new(db.clone(), &dir, Arc::new(BaseSystemStore)),
            metrics: Arc::new(Metrics::new()),
            config,
            trigger_tx,
            extensions: Arc::new(ExtensionProviders::base()),
            dns_resolver: None,
            domain_control_resolver: None,
            send_deduper: SendDeduper::new(Duration::from_secs(60), 64),
            delivery_slot: SingleSlotLock::new(),
            sse_slots: Arc::new(tokio::sync::Semaphore::new(
                tokio::sync::Semaphore::MAX_PERMITS,
            )),
            anchor_client: None,
            health_extra: None,
        };
        (db, state, trigger_rx, dir)
    }

    // ── Peak shaving (2026-11-26): byte budget, budgeted frames, concurrent-stream cap ──

    // ── Retired scopes (2026-11-26) + the single remaining pull transport ──────────────────

    /// Drain up to `want` SSE frames (`event:` … `\n\n`) from a response body.
    async fn read_sse_events(
        body: axum::body::Body,
        want: usize,
        timeout: std::time::Duration,
    ) -> Vec<String> {
        use futures_util::StreamExt;
        let mut stream = body.into_data_stream();
        let mut out: Vec<String> = Vec::new();
        let mut buf = String::new();
        let deadline = tokio::time::Instant::now() + timeout;
        while out.len() < want {
            match tokio::time::timeout_at(deadline, stream.next()).await {
                Ok(Some(Ok(bytes))) => {
                    buf.push_str(&String::from_utf8_lossy(&bytes));
                    while let Some(idx) = buf.find("\n\n") {
                        let frame: String = buf.drain(..idx + 2).collect();
                        let frame = frame.trim_end().to_string();
                        if !frame.is_empty() {
                            out.push(frame);
                        }
                        if out.len() >= want {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        out
    }

    fn anchor_header(pairs: &[(&str, &str)]) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        for (email, hash) in pairs {
            h.append(
                "x-aimail-anchor",
                format!("{email};{hash}").parse().unwrap(),
            );
        }
        h
    }

    #[tokio::test]
    async fn retired_pull_scopes_answer_410_with_the_new_transport() {
        let (code, body) = super::retired_pull_scope().await;
        assert_eq!(code, axum::http::StatusCode::GONE);
        assert_eq!(body.0.error, "retired_pull_scope");
        assert!(
            body.0
                .detail
                .unwrap_or_default()
                .contains("/api/v1/aimail-client/pending"),
            "the refusal must point at the surviving transport"
        );
    }

    #[tokio::test]
    async fn aggregate_stream_serves_the_whole_group_and_takes_one_slot() {
        use axum::extract::State;
        let (db, state, _rx, dir) = probe_fixture("agg-stream").await;
        db.insert_system_domain("d1", "sys1", "a@x.com", None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "as-agg",
            "a@x.com",
            "sys1",
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        db.commit_address_workspace_binding(
            "as-agg",
            "b@x.com",
            "sys1",
            TEST_HOST,
            &"b".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        seed_key(&db, "sys1", "a@x.com", &["agent"], "aggkey-1").await;
        seed_pending(&db, "sys1", "a@x.com", "a@x.com", "hello-a").await;
        seed_pending(&db, "sys1", "b@x.com", "b@x.com", "hello-b").await;
        let resp = super::sse_response_scoped(
            State(state.clone()),
            Duration::from_secs(5),
            Duration::from_secs(10),
            "agg-1".to_string(),
            "as-agg".to_string(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "text/event-stream"
        );

        // A different client on the same AimailClientId is refused while the stream is HELD
        // (single consumer). Asked before consuming the body, because dropping the stream
        // releases the slot.
        let err = super::sse_response_scoped(
            State(state.clone()),
            Duration::from_secs(5),
            Duration::from_secs(10),
            "agg-stranger".to_string(),
            "as-agg".to_string(),
            None,
        )
        .await
        .expect_err("second consumer must be refused");
        assert_eq!(err.0, axum::http::StatusCode::CONFLICT);

        let events = read_sse_events(resp.into_body(), 1, Duration::from_secs(3)).await;
        assert_eq!(events.len(), 1, "expected the connect snapshot frame");
        let data = events[0]
            .trim_start_matches("event: mail\ndata: ")
            .to_string();
        let parsed: serde_json::Value = serde_json::from_str(&data).unwrap();
        assert_eq!(
            batch_delivery_emails(&parsed),
            vec!["a@x.com".to_string(), "b@x.com".to_string()],
            "one frame carries the whole group"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn aggregate_pending_and_ack_stay_inside_the_aimail_client() {
        use axum::extract::{Extension, State};
        let (db, state, _rx, dir) = probe_fixture("agg-pending").await;
        db.insert_system_domain("d1", "sys1", "a@x.com", None, None)
            .await
            .unwrap();
        for (asid, email) in [("as-agg", "a@x.com"), ("as-other", "z@x.com")] {
            db.commit_address_workspace_binding(
                asid,
                email,
                "sys1",
                TEST_HOST,
                &"a".repeat(64),
                None,
                false,
            )
            .await
            .unwrap();
        }
        seed_key(&db, "sys1", "a@x.com", &["agent"], "aggkey-2").await;
        seed_pending(&db, "sys1", "a@x.com", "a@x.com", "mine").await;
        seed_pending(&db, "sys1", "z@x.com", "z@x.com", "theirs").await;
        let mut headers = anchor_header(&[("a@x.com", &"a".repeat(64))]);
        headers.insert("x-aimail-client-id", "as-agg".parse().unwrap());
        let req = super::PendingPollRequest { limit: 20 };
        let listed = super::list_aimail_client_pending(
            State(state.clone()),
            Some(Extension(super::ClientPrincipal {
                client_id: "as-agg".to_string(),
            })),
            None,
            headers.clone(),
            super::ClientId("agg-p".to_string()),
            axum::Json(req),
        )
        .await
        .expect("aggregate pending");
        let body = listed.0;
        assert_eq!(batch_delivery_emails(&body), vec!["a@x.com".to_string()]);
        let ids: Vec<i64> = body["batches"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|b| b["deliveries"].as_array().unwrap().clone())
            .map(|d| d["id"].as_i64().unwrap())
            .collect();
        let _acked = super::ack_aimail_client_pending(
            State(state.clone()),
            Some(Extension(super::ClientPrincipal {
                client_id: "as-agg".to_string(),
            })),
            None,
            headers,
            axum::Json(super::AckRequest { ids }),
        )
        .await
        .expect("ack");
        assert!(db
            .list_pending_for_aimail_client("as-agg", 20)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.list_pending_for_aimail_client("as-other", 20)
                .await
                .unwrap()
                .len(),
            1,
            "another AimailClientId keeps its mail"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn multi_address_release_does_not_block_pull_or_ack_for_other_addresses() {
        use axum::extract::{Extension, State};
        let (db, state, _rx, dir) = probe_fixture("multi-release").await;
        db.insert_system_domain("d1", "sys1", "a@x.com", None, None)
            .await
            .unwrap();
        db.insert_system_domain("d2", "sys1", "b@x.com", None, None)
            .await
            .unwrap();
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        db.commit_address_workspace_binding(
            "as-multi", "a@x.com", "sys1", TEST_HOST, &digest_a, None, false,
        )
        .await
        .unwrap();
        db.commit_address_workspace_binding(
            "as-multi", "b@x.com", "sys1", TEST_HOST, &digest_b, None, false,
        )
        .await
        .unwrap();
        let _a_id = seed_pending(&db, "sys1", "a@x.com", "a@x.com", "hello-a").await;
        let b_id = seed_pending(&db, "sys1", "b@x.com", "b@x.com", "hello-b").await;
        db.release_address_workspace_binding("as-multi", "a@x.com", TEST_HOST, &digest_a)
            .await
            .unwrap();

        let headers = anchor_header(&[("b@x.com", digest_b.as_str())]);
        let listed = super::list_aimail_client_pending(
            State(state.clone()),
            Some(Extension(super::ClientPrincipal {
                client_id: "as-multi".to_string(),
            })),
            None,
            headers.clone(),
            super::ClientId("multi-p".to_string()),
            axum::Json(super::PendingPollRequest { limit: 20 }),
        )
        .await
        .expect("pull with only the remaining active claim must succeed");
        let body = listed.0;
        assert_eq!(
            batch_delivery_emails(&body),
            vec!["b@x.com".to_string()],
            "released address's pending must be filtered out"
        );
        let ids: Vec<i64> = body["batches"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|b| b["deliveries"].as_array().unwrap().clone())
            .map(|d| d["id"].as_i64().unwrap())
            .collect();
        assert_eq!(ids, vec![b_id]);

        let acked = super::ack_aimail_client_pending(
            State(state.clone()),
            Some(Extension(super::ClientPrincipal {
                client_id: "as-multi".to_string(),
            })),
            None,
            headers.clone(),
            axum::Json(super::AckRequest { ids }),
        )
        .await
        .expect("ack must succeed for the remaining active address");
        assert_eq!(acked.0["acked"], serde_json::json!(1));
        assert_eq!(
            db.list_pending_by_email("sys1", "a@x.com", 10)
                .await
                .unwrap()
                .len(),
            1,
            "the released address keeps its pending row, but it is not handed out"
        );
        super::enforce_workspace_binding(&db, "as-multi", &headers)
            .await
            .expect("SSE connect gate accepts the remaining active address");
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn aggregate_poll_keeps_the_slot_after_its_response() {
        // Regression for 附 C.1 C1.4/C1.5 (L2 measured 2026-12-01): the pending handler used to
        // drop a SlotGuard when it returned, releasing the slot with zero grace. Consequences were
        // measured against a published gateway: a stranger's SSE was accepted right after the
        // holder's own fallback poll, and two concurrent polls were both served the same delivery.
        use axum::extract::{Extension, State};
        let (db, state, _rx, dir) = probe_fixture("agg-poll-slot").await;
        db.insert_system_domain("d1", "sys1", "a@x.com", None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "as-agg",
            "a@x.com",
            "sys1",
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        seed_key(&db, "sys1", "a@x.com", &["agent"], "aggkey-slot").await;
        let mut headers = anchor_header(&[("a@x.com", &"a".repeat(64))]);
        headers.insert("x-aimail-client-id", "as-agg".parse().unwrap());

        let _ = super::list_aimail_client_pending(
            State(state.clone()),
            Some(Extension(super::ClientPrincipal {
                client_id: "as-agg".to_string(),
            })),
            None,
            headers.clone(),
            super::ClientId("poll-a".to_string()),
            axum::Json(super::PendingPollRequest { limit: 20 }),
        )
        .await
        .expect("the holder's first poll takes the slot");

        let err = super::list_aimail_client_pending(
            State(state.clone()),
            Some(Extension(super::ClientPrincipal {
                client_id: "as-agg".to_string(),
            })),
            None,
            headers.clone(),
            super::ClientId("poll-b".to_string()),
            axum::Json(super::PendingPollRequest { limit: 20 }),
        )
        .await
        .expect_err("a stranger must be refused while the poll lease is live (C1.5)");
        assert_eq!(err.0, axum::http::StatusCode::CONFLICT);

        let _ = super::list_aimail_client_pending(
            State(state.clone()),
            Some(Extension(super::ClientPrincipal {
                client_id: "as-agg".to_string(),
            })),
            None,
            headers,
            super::ClientId("poll-a".to_string()),
            axum::Json(super::PendingPollRequest { limit: 20 }),
        )
        .await
        .expect("the holder continues to poll (C1.3)");
        std::fs::remove_dir_all(dir).ok();
    }

    fn client_identity_for_test(seed: [u8; 32]) -> (String, ed25519_dalek::SigningKey) {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let mut data = vec![0xed, 0x01];
        data.extend_from_slice(&public);
        (format!("z{}", bs58::encode(data).into_string()), signing)
    }

    #[tokio::test]
    async fn client_rebind_moves_one_system_and_rejects_multi_without_platform_approval() {
        use axum::extract::{Extension, State};
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;

        let (db, state, _rx, dir) = probe_fixture("client-rebind").await;
        db.insert_system_domain("d1", "sys1", "a@x.com", None, None)
            .await
            .unwrap();
        let (old, old_signing) = client_identity_for_test([11u8; 32]);
        let (new, new_signing) = client_identity_for_test([12u8; 32]);
        db.bind_aimail_client_address(&old, "a@x.com", "sys1", TEST_HOST)
            .await
            .unwrap();
        let rows = db.list_aimail_client_addresses(&old).await.unwrap();
        let membership = crate::core::client::membership_hash(&rows);
        let systems = vec!["sys1".to_string()];
        let ts = crate::core::api::auth::now_ms();
        let nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
        let preimage = crate::core::client::client_rebind_preimage(
            &systems,
            &membership,
            TEST_HOST,
            &old,
            &new,
            &nonce,
            ts,
        );
        let sign = |key: &ed25519_dalek::SigningKey| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.sign(&preimage).to_bytes())
        };
        let request = super::ClientRebindRequest {
            old_client_id: old.clone(),
            new_client_id: new.clone(),
            system_ids: systems.clone(),
            membership_hash: membership.clone(),
            host_id: TEST_HOST.to_string(),
            client_rebind_nonce: nonce.clone(),
            client_rebind_ts: ts,
            old_client_proof_signature: sign(&old_signing),
            new_client_proof_signature: sign(&new_signing),
        };
        let result = super::rebind_aimail_client(
            State(state.clone()),
            Extension(super::ClientPrincipal {
                client_id: old.clone(),
            }),
            Extension(super::ClientRequestBytes(std::sync::Arc::new(Vec::new()))),
            axum::http::HeaderMap::new(),
            "/api/v1/aimail-client/rebind".parse().unwrap(),
            axum::Json(request.clone()),
        )
        .await
        .expect("single-system rebind");
        assert_eq!(result.0["status"], "rebound");
        assert!(db
            .list_aimail_client_addresses(&old)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.list_aimail_client_addresses(&new).await.unwrap().len(),
            1
        );

        // Two systems require platform approval; without the approval headers the handler refuses.
        let old2 = new.clone();
        let (new2, _) = client_identity_for_test([13u8; 32]);
        db.bind_aimail_client_address("sys2", "b@x.com", "sys2", TEST_HOST)
            .await
            .unwrap();
        db.bind_aimail_client_address(&old2, "b@x.com", "sys2", TEST_HOST)
            .await
            .unwrap();
        let rows2 = db.list_aimail_client_addresses(&new).await.unwrap();
        let membership2 = crate::core::client::membership_hash(&rows2);
        let systems2 = vec!["sys1".to_string(), "sys2".to_string()];
        let request2 = super::ClientRebindRequest {
            old_client_id: new.clone(),
            new_client_id: new2.clone(),
            system_ids: systems2,
            membership_hash: membership2,
            host_id: TEST_HOST.to_string(),
            client_rebind_nonce: aimail_protocol::httpsig::fresh_nonce().unwrap(),
            client_rebind_ts: crate::core::api::auth::now_ms(),
            old_client_proof_signature: String::new(),
            new_client_proof_signature: String::new(),
        };
        let err = super::rebind_aimail_client(
            State(state),
            Extension(super::ClientPrincipal {
                client_id: new.clone(),
            }),
            Extension(super::ClientRequestBytes(std::sync::Arc::new(Vec::new()))),
            axum::http::HeaderMap::new(),
            "/api/v1/aimail-client/rebind".parse().unwrap(),
            axum::Json(request2),
        )
        .await
        .expect_err("multi-system needs platform approval");
        assert_eq!(err.0, axum::http::StatusCode::FORBIDDEN);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn administrator_can_rebind_after_old_key_loss() {
        use axum::extract::State;
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;

        let (db, state, _rx, dir) = probe_fixture("admin-rebind").await;
        db.insert_system_domain("d1", "sys1", "a@x.com", None, None)
            .await
            .unwrap();
        let (old, _) = client_identity_for_test([21u8; 32]);
        let (new, new_signing) = client_identity_for_test([22u8; 32]);
        db.bind_aimail_client_address(&old, "a@x.com", "sys1", TEST_HOST)
            .await
            .unwrap();
        let rows = db.list_aimail_client_addresses(&old).await.unwrap();
        let membership = crate::core::client::membership_hash(&rows);
        let systems = vec!["sys1".to_string()];
        let ts = crate::core::api::auth::now_ms();
        let nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
        let preimage = crate::core::client::client_rebind_preimage(
            &systems,
            &membership,
            TEST_HOST,
            &old,
            &new,
            &nonce,
            ts,
        );
        let proof = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(new_signing.sign(&preimage).to_bytes());
        let platform_key = crate::core::storage::ApiKeyRecord {
            id: 42,
            system_id: "platform".to_string(),
            email_address: String::new(),
            key_hash: String::new(),
            key_prefix: "platform".to_string(),
            scopes: vec!["platform".to_string()],
            is_active: true,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            expires_at: None,
            last_used_at: None,
            category: "platform".to_string(),
            activation_code_hash: None,
            activation_expires_at: None,
            claimed_at: None,
        };
        let result = super::admin_rebind_aimail_client(
            State(state.clone()),
            crate::core::authz::Principal::from(platform_key),
            axum::Json(super::AdminClientRebindRequest {
                old_client_id: old.clone(),
                new_client_id: new.clone(),
                system_ids: systems,
                membership_hash: membership,
                host_id: TEST_HOST.to_string(),
                client_rebind_nonce: nonce,
                client_rebind_ts: ts,
                new_client_proof_signature: proof,
                reason: "old key lost; approved break-glass".to_string(),
            }),
        )
        .await
        .expect("admin recovery");
        assert_eq!(result.0["status"], "rebound");
        assert!(db
            .list_aimail_client_addresses(&old)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.list_aimail_client_addresses(&new).await.unwrap().len(),
            1
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn client_can_leave_a_member_without_deleting_address_state() {
        use axum::extract::{Extension, State};
        let (db, state, _rx, dir) = probe_fixture("client-leave").await;
        db.insert_system_domain("d1", "sys1", "a@x.com", None, None)
            .await
            .unwrap();
        let owner = "z6MkLeaveClient";
        db.bind_aimail_client_address(owner, "a@x.com", "sys1", TEST_HOST)
            .await
            .unwrap();
        let left = super::leave_aimail_client(
            State(state.clone()),
            Some(Extension(super::ClientPrincipal {
                client_id: owner.to_string(),
            })),
            None,
            axum::Json(super::ClientLeaveRequest {
                address: "a@x.com".to_string(),
                system_id: "sys1".to_string(),
            }),
        )
        .await
        .expect("leave");
        assert_eq!(left.0["status"], "left");
        assert!(db
            .list_aimail_client_addresses(owner)
            .await
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn aggregate_stream_is_woken_by_ingest_not_by_the_clock() {
        // The whole point of the AimailClient notify key: a stream sitting on a 30 s heartbeat must
        // hand the mail over as soon as ingest commits it, not on the next tick.
        use super::{sse_stream_step, SseStreamState};
        use crate::core::api::types::SlotGuard;
        use crate::core::pending_notifier::{NotifyKey, PendingNotifier};

        let (db, state, _rx, dir) = probe_fixture("sse-wake").await;
        db.commit_address_workspace_binding(
            "as-wake",
            "w@test.local",
            "shared_addr_1",
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        let notifier = PendingNotifier::global();
        let key = NotifyKey::AimailClient("as-wake".to_string());
        let since = notifier.snapshot(&key);

        let st = SseStreamState {
            db: db.clone(),
            nkey: key.clone(),
            req: super::PendingPollRequest { limit: 20 },
            watermark: 0,
            since,
            heartbeat: std::time::Duration::from_secs(30),
            life: std::time::Duration::from_secs(300),
            started: tokio::time::Instant::now(),
            queue: std::collections::VecDeque::new(),
            snapshot_bytes: 32 * 1024,
            _permit: None,
            aimail_client_id: Some("as-wake".to_string()),
            workspace_claims: None,
            guard: SlotGuard::new(state.delivery_slot.clone(), 1, "wake-test"),
        };

        let waiter = tokio::spawn(async move { sse_stream_step(st).await });
        // Ingest side: commit the row, then notify (the production order).
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        db.insert_pending_delivery(
            "shared_addr_1",
            "test.local",
            "w@test.local",
            "{}",
            "{\"body\":\"hi\"}",
        )
        .await
        .unwrap();
        notifier.notify_aimail_client("as-wake");

        let (item, _st) = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("must wake on notify, not after the 30 s heartbeat")
            .expect("step task")
            .expect("a frame");
        let frame = item.expect("frame is Ok");
        assert!(frame.contains("event: mail"), "got: {frame}");
        assert!(frame.contains("\"body\""), "got: {frame}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn frame_batch_is_bounded_by_bytes_and_takes_at_least_one() {
        use super::drain_frame_batch;
        use crate::core::storage::PendingDeliveryRecord;
        use std::collections::VecDeque;
        let rec = |id: i64| PendingDeliveryRecord {
            id,
            system_id: "s".into(),
            domain_addr: "d".into(),
            email: "a@test.local".into(),
            headers: "{}".into(),
            payload: "x".repeat(1000),
            status: "pending".into(),
            created_at: "t".into(),
        };
        let mut q: VecDeque<_> = (1..=5).map(rec).collect();

        // Two records (1002 B each) fit in 2500 B, the third does not.
        let batch = drain_frame_batch(&mut q, 2500);
        assert_eq!(batch.len(), 2, "the frame must stop at the byte budget");
        assert_eq!(q.len(), 3, "the rest stays queued for the next frame");

        // 0 = count-only (the historical behaviour).
        assert_eq!(drain_frame_batch(&mut q, 0).len(), 3);

        // A single mail larger than the budget still moves: progress over purity.
        let mut big: VecDeque<_> = (1..=2).map(rec).collect();
        assert_eq!(drain_frame_batch(&mut big, 1).len(), 1);
    }

    #[tokio::test]
    async fn a_stream_is_refused_with_503_once_the_cap_is_reached() {
        use super::try_take_sse_slot;
        let (_db, mut state, _rx, dir) = probe_fixture("sse-cap").await;
        state.sse_slots = Arc::new(tokio::sync::Semaphore::new(2));

        let held: Vec<_> = (0..2)
            .map(|_| try_take_sse_slot(&state).expect("within cap"))
            .collect();
        let err = try_take_sse_slot(&state).expect_err("over cap must be refused");
        assert_eq!(err.0, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.1.error, "sse_capacity");

        // Dropping a permit frees exactly one slot (the abrupt-disconnect path).
        drop(held);
        let _released = try_take_sse_slot(&state).expect("capacity is released with the permit");
        std::fs::remove_dir_all(dir).ok();
    }

    pub(crate) fn probe_router(state: &HttpState) -> Router {
        let hook: Arc<dyn RouterHook> = Arc::new(BaseRouterHook(state.clone()));
        create_router(state.clone(), hook, None, None, None, None)
    }

    /// The standalone base activation router is merged onto `create_router` by the server.
    /// `create_router` already owns `/api/v1/activate-address-code`; duplicating it makes the
    /// production binary panic at startup ("Overlapping method route"). Keep this composition test.
    #[tokio::test]
    async fn base_activation_router_merges_without_a_duplicate_route() {
        let (_db, state, _rx, dir) = probe_fixture("activation-merge").await;
        let hook: Arc<dyn RouterHook> = Arc::new(BaseRouterHook(state.clone()));
        let _router = create_router(state.clone(), hook, None, None, None, None)
            .merge(crate::core::api::activation::base_activation_router(state));
        std::fs::remove_dir_all(dir).ok();
    }

    /// Every public external-binding endpoint is mounted outside the API-key auth layer:
    /// with the feature disabled the request reaches the handler (503 disabled), not auth (401).
    #[tokio::test]
    async fn external_binding_public_routes_are_mounted_outside_api_auth() {
        let (_db, state, _rx, dir) = probe_fixture("external-routes").await;
        for (method, uri) in [
            ("POST", "/api/v1/public/external-bindings/applications"),
            (
                "GET",
                "/api/v1/public/external-bindings/applications/extapp_missing",
            ),
            (
                "POST",
                "/api/v1/public/external-bindings/applications/extapp_missing/confirm",
            ),
            ("POST", "/api/v1/public/external-bindings/confirm"),
            ("POST", "/api/v1/public/external-bindings/unbind"),
        ] {
            let mut request = axum::http::Request::builder().method(method).uri(uri);
            if method == "POST" {
                request = request.header("content-type", "application/json");
            }
            let response = tower::ServiceExt::oneshot(
                probe_router(&state),
                request.body(axum::body::Body::from("{}")).unwrap(),
            )
            .await
            .unwrap();
            // Invalid bodies are rejected by the JSON extractor (422) before the
            // disabled handler; valid GETs reach it (503). In both cases the route
            // is public and mounted - never 401 or 404.
            assert!(
                matches!(
                    response.status(),
                    StatusCode::SERVICE_UNAVAILABLE | StatusCode::UNPROCESSABLE_ENTITY
                ),
                "{method} {uri} must be mounted outside API-key auth, got {}",
                response.status()
            );
            if response.status() == StatusCode::SERVICE_UNAVAILABLE {
                let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(value["error"], "external_bindings_disabled");
            }
        }
        std::fs::remove_dir_all(dir).ok();
    }

    /// Insert a key whose raw material is known to the test, so it can sign.
    async fn seed_key(db: &Database, sid: &str, email: &str, scopes: &[&str], raw_key: &str) {
        let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        let category = if email.is_empty() { "system" } else { "agent" };
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            sid,
            email,
            &store_hash(&crate::core::api::auth::sha256_hex(raw_key)),
            &raw_key[..8],
            &scopes,
            None,
            category,
        ))
        .await
        .unwrap();
    }

    /// Full router round-trip with a DID-signed GET (the M3.5 agent path).
    async fn did_get(
        router: Router,
        did: &str,
        address: &str,
        path: &str,
    ) -> (StatusCode, serde_json::Value) {
        let seed = [0x5au8; 32];
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
        let parts = aimail_protocol::httpsig::HttpSigParts {
            method: "GET",
            path_and_query: path,
            timestamp_ms: timestamp,
            nonce: &nonce,
            body: b"",
            did,
            address,
        };
        let input = aimail_protocol::httpsig::signing_input(&parts);
        let signature = chain_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&seed, &input);
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(path)
            .header(aimail_protocol::httpsig::HEADER_DID, did)
            .header(aimail_protocol::httpsig::HEADER_ADDRESS, address)
            .header(
                aimail_protocol::httpsig::HEADER_TIMESTAMP,
                timestamp.to_string(),
            )
            .header(aimail_protocol::httpsig::HEADER_NONCE, &nonce)
            .header(
                aimail_protocol::httpsig::HEADER_SIGNATURE,
                aimail_protocol::mail::base64url_encode(&signature),
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = tower::ServiceExt::oneshot(router, req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    /// Full router round-trip with a v1 signature (the client signs the
    /// ENCODED path it sends).
    async fn signed_get(
        router: Router,
        raw_key: &str,
        identity: &str,
        path: &str,
    ) -> (StatusCode, serde_json::Value) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .to_string();
        let sig = compute_api_signature(
            &crate::core::api::auth::sha256_hex(raw_key),
            "GET",
            path,
            &ts,
            b"",
        );
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(path)
            .header("X-Api-Identity", identity)
            .header("X-Api-Timestamp", &ts)
            .header("X-Api-Signature", sig)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = tower::ServiceExt::oneshot(router, req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    /// Mutating twin of `signed_get`: v1 signature computed over the JSON body
    /// actually sent (the signature covers sha256(body)).
    async fn signed_put(
        router: Router,
        raw_key: &str,
        identity: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .to_string();
        let body_bytes = serde_json::to_vec(body).unwrap();
        let sig = compute_api_signature(
            &crate::core::api::auth::sha256_hex(raw_key),
            "PUT",
            path,
            &ts,
            &body_bytes,
        );
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(path)
            .header("Content-Type", "application/json")
            .header("X-Api-Identity", identity)
            .header("X-Api-Timestamp", &ts)
            .header("X-Api-Signature", sig)
            .body(axum::body::Body::from(body_bytes))
            .unwrap();
        let resp = tower::ServiceExt::oneshot(router, req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    /// POST round-trip with a v1 signature (same as signed_put, POST verb).
    pub(crate) async fn signed_post(
        router: Router,
        raw_key: &str,
        identity: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .to_string();
        let body_bytes = serde_json::to_vec(body).unwrap();
        let sig = compute_api_signature(
            &crate::core::api::auth::sha256_hex(raw_key),
            "POST",
            path,
            &ts,
            &body_bytes,
        );
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("Content-Type", "application/json")
            .header("X-Api-Identity", identity)
            .header("X-Api-Timestamp", &ts)
            .header("X-Api-Signature", sig)
            .body(axum::body::Body::from(body_bytes))
            .unwrap();
        let resp = tower::ServiceExt::oneshot(router, req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    /// DELETE round-trip with a v1 signature (empty body, same scheme).
    async fn signed_delete(
        router: Router,
        raw_key: &str,
        identity: &str,
        path: &str,
    ) -> (StatusCode, serde_json::Value) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .to_string();
        let sig = compute_api_signature(
            &crate::core::api::auth::sha256_hex(raw_key),
            "DELETE",
            path,
            &ts,
            b"",
        );
        let req = axum::http::Request::builder()
            .method("DELETE")
            .uri(path)
            .header("X-Api-Identity", identity)
            .header("X-Api-Timestamp", &ts)
            .header("X-Api-Signature", sig)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = tower::ServiceExt::oneshot(router, req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    // ─── D2 write-side boundary: system-scope keys cannot manage other systems ───

    /// A `system`-scoped key of sysA must NOT create a domain under sysB —
    /// 403, and no domain row for sysB is created (rejection precedes the DB
    /// insert).
    #[tokio::test]
    async fn d2_write_system_key_cannot_create_domain_of_other_system() {
        let (db, state, _rx, _dir) = probe_fixture("d2w-create-xsys").await;
        seed_key(&db, "sysA", "", &["system"], "d2wkeyC01").await;

        let (status, resp) = signed_post(
            probe_router(&state),
            "d2wkeyC01",
            "sysA",
            "/api/v1/admin/systems/sysB/domains",
            &serde_json::json!({"id": "dX", "domain": "xsys.example"}),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN, "body was {resp}");
        let row = db.get_system_domain("dX").await.unwrap();
        assert!(row.is_none(), "cross-system create must not persist a row");
    }

    /// Own-system create still succeeds (regression: the boundary must not
    /// break the legitimate path).
    #[tokio::test]
    async fn d2_write_system_key_still_creates_own_domain() {
        let (_db, state, _rx, _dir) = probe_fixture("d2w-create-own").await;
        seed_key(
            &state.factories.email.env_factory.db,
            "sysA",
            "",
            &["system"],
            "d2wkeyC02",
        )
        .await;

        let (status, resp) = signed_post(
            probe_router(&state),
            "d2wkeyC02",
            "sysA",
            "/api/v1/admin/systems/sysA/domains",
            &serde_json::json!({"id": "dOwn", "domain": "own.example"}),
        )
        .await;

        assert_eq!(status, StatusCode::CREATED, "body was {resp}");
        assert_eq!(resp["system_id"], serde_json::json!("sysA"));
    }

    /// A `system`-scoped key of sysA must NOT update a domain owned by sysB —
    /// 403, and the domain's webhook fields are untouched.
    #[tokio::test]
    async fn d2_write_system_key_cannot_update_domain_of_other_system() {
        let (db, state, _rx, _dir) = probe_fixture("d2w-update-xsys").await;
        db.insert_system_domain("dB1", "sysB", "b.example", None, None)
            .await
            .unwrap();
        seed_key(&db, "sysA", "", &["system"], "d2wkeyU01").await;

        let (status, resp) = signed_put(
            probe_router(&state),
            "d2wkeyU01",
            "sysA",
            "/api/v1/admin/system-domains/dB1",
            &serde_json::json!({"webhook_url": "https://attacker.example/hook"}),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN, "body was {resp}");
        let row = db.get_system_domain("dB1").await.unwrap().unwrap();
        assert_eq!(row.webhook_url, None, "cross-system update must not mutate");
    }

    /// A `system`-scoped key of sysA must NOT delete a domain owned by sysB —
    /// 403, and the row survives.
    #[tokio::test]
    async fn d2_write_system_key_cannot_delete_domain_of_other_system() {
        let (db, state, _rx, _dir) = probe_fixture("d2w-delete-xsys").await;
        db.insert_system_domain("dB2", "sysB", "b2.example", None, None)
            .await
            .unwrap();
        seed_key(&db, "sysA", "", &["system"], "d2wkeyD01").await;

        let (status, resp) = signed_delete(
            probe_router(&state),
            "d2wkeyD01",
            "sysA",
            "/api/v1/admin/system-domains/dB2",
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN, "body was {resp}");
        assert!(
            db.get_system_domain("dB2").await.unwrap().is_some(),
            "cross-system delete must not remove the row"
        );
    }

    /// A `system`-scoped key of sysA must NOT update the meta of an agent
    /// registered under sysB — 403, and the manager field is untouched.
    #[tokio::test]
    async fn d2_write_system_key_cannot_update_meta_of_other_system_agent() {
        let (db, state, _rx, _dir) = probe_fixture("d2w-meta-xsys").await;
        db.upsert_domain_addr_meta("b@x.com", "sysB", None, None, None)
            .await
            .unwrap();
        seed_key(&db, "sysA", "", &["system"], "d2wkeyM01").await;

        let (status, resp) = signed_put(
            probe_router(&state),
            "d2wkeyM01",
            "sysA",
            "/api/v1/admin/agent-meta/b@x.com",
            &serde_json::json!({"manager_address": "attacker@evil.example"}),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN, "body was {resp}");
        let meta = db.get_domain_addr_meta("b@x.com").await.unwrap().unwrap();
        assert_eq!(
            meta.manager_address, "",
            "cross-system meta update must not mutate"
        );
    }

    /// Regression (found via e2e, not unit): a **platform**-scoped key
    /// (the bootstrap admin key — `category=platform`, `scopes=[platform,system]`,
    /// `system_id` = the bootstrap id, which is NOT the tid it manages) must
    /// cross the write-side system boundary freely. The boundary mirrors the
    /// read side (list_system_domains / get_address_status): platform admins
    /// are exempt from the `system_id == tid` check; only a plain
    /// `system`-scoped key is confined to its own system. Without the
    /// platform exemption the e2e bootstrap admin key (system_id=system-XXXX)
    /// could not create a domain under tid=admin → silent 403 → cascade.
    #[tokio::test]
    async fn d2_write_platform_key_crosses_system_boundary() {
        let (db, state, _rx, _dir) = probe_fixture("d2w-platform").await;
        // bootstrap admin key: platform scope, system_id differs from tid.
        seed_key(&db, "system-b001", "", &["platform", "system"], "d2wkeyP01").await;

        // create
        let (status, resp) = signed_post(
            probe_router(&state),
            "d2wkeyP01",
            "system-b001",
            "/api/v1/admin/systems/admin/domains",
            &serde_json::json!({"id": "dP1", "domain": "plat.example"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "body was {resp}");
        assert_eq!(resp["system_id"], serde_json::json!("admin"));

        // update (cross-system target: domain under tid=admin, key system_id=system-b001)
        let (status, _resp) = signed_put(
            probe_router(&state),
            "d2wkeyP01",
            "system-b001",
            "/api/v1/admin/system-domains/dP1",
            &serde_json::json!({"webhook_url": "https://hooks.example.com/hook"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "platform update must not be 403");

        // delete
        let (status, _resp) = signed_delete(
            probe_router(&state),
            "d2wkeyP01",
            "system-b001",
            "/api/v1/admin/system-domains/dP1",
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "platform delete must not be 403"
        );
    }

    // ─── POST /api/v1/system/welcome — unified endpoint (agent + system) ───

    /// Agent-scope keys can no longer trigger a welcome for their own address; the
    /// Gateway worker sends first-activation welcomes internally. The scope gate is
    /// checked directly because HMAC agent keys cannot authenticate at all anymore.
    #[tokio::test]
    async fn welcome_agent_scope_is_rejected() {
        let (_db, state, _rx, _dir) = probe_fixture("welcome-agent").await;
        let principal = crate::core::authz::Principal {
            id: Some(1),
            system_id: "sys1".to_string(),
            email_address: "agent1@x.com".to_string(),
            key_prefix: "agentkey".to_string(),
            scopes: vec!["agent".to_string()],
            category: "agent".to_string(),
            scheme: crate::core::authz::AuthScheme::Hmac,
            owner_host_id: None,
            mailbox_generation: None,
        };
        let err = crate::core::api::welcome::send_welcome(
            axum::extract::State(state),
            principal,
            axum::Json(crate::core::api::welcome::WelcomeRequest {
                to: vec!["agent1@x.com".to_string()],
            }),
        )
        .await
        .expect_err("agent-scope welcome trigger must be rejected");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    /// System branch regression anchor: a system-scope key still welcomes
    /// the `to` it names in the body (original behavior, byte-identical).
    #[tokio::test]
    async fn welcome_system_branch_still_uses_body_to() {
        let (db, state, _rx, _dir) = probe_fixture("welcome-system").await;
        db.insert_system_domain("d1", "sys1", "agent2@x.com", None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "client-welcome",
            "agent2@x.com",
            "sys1",
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        seed_key(&db, "sys1", "", &["system"], "syskey0003").await;

        let (status, resp) = signed_post(
            probe_router(&state),
            "syskey0003",
            "sys1",
            "/api/v1/system/welcome",
            &serde_json::json!({"to": ["agent2@x.com"]}),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert!(resp["email_id"].as_str().is_some(), "body was {resp}");
    }

    /// Defect 1 (2026-10-25): a `system`-scoped key of system A must NOT
    /// welcome an active address of system B — 403, and **zero side
    /// effects**: no email record of any kind lands in the DB (rejection
    /// precedes `create_outbound`/`create_inbound`).
    #[tokio::test]
    async fn welcome_cross_system_system_key_rejected_with_no_side_effects() {
        let (db, state, _rx, _dir) = probe_fixture("welcome-xsys-system").await;
        db.insert_system_domain("dA", "sysA", "a@x.com", None, None)
            .await
            .unwrap();
        db.insert_system_domain("dB", "sysB", "b@x.com", None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "client-welcome",
            "b@x.com",
            "sysB",
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        seed_key(&db, "sysA", "", &["system"], "xsyskeyA01").await;

        let (status, resp) = signed_post(
            probe_router(&state),
            "xsyskeyA01",
            "sysA",
            "/api/v1/system/welcome",
            &serde_json::json!({"to": ["b@x.com"]}),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN, "body was {resp}");
        // Zero side effects: no record (inbound or outbound) for any system.
        let emails = db.list_emails(100).await.unwrap();
        assert!(
            emails.is_empty(),
            "cross-system welcome must create no records, got {} record(s)",
            emails.len()
        );
        let a = db.count_emails_by_system("sysA").await.unwrap();
        let b = db.count_emails_by_system("sysB").await.unwrap();
        assert_eq!(a, 0, "sysA must have no welcome record");
        assert_eq!(b, 0, "sysB must have no welcome record");
    }

    /// Defect 1 (2026-10-25): a `platform`-scoped key MAY welcome an active
    /// address of a different system (cross-system is a platform capability,
    /// unchanged behavior).
    #[tokio::test]
    async fn welcome_cross_system_platform_key_allowed() {
        let (db, state, _rx, _dir) = probe_fixture("welcome-xsys-platform").await;
        db.insert_system_domain("dA", "sysA", "a@x.com", None, None)
            .await
            .unwrap();
        db.insert_system_domain("dB", "sysB", "b@x.com", None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "client-welcome",
            "b@x.com",
            "sysB",
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        seed_key(&db, "sysA", "", &["platform"], "xsyskeyP01").await;

        let (status, resp) = signed_post(
            probe_router(&state),
            "xsyskeyP01",
            "sysA",
            "/api/v1/system/welcome",
            &serde_json::json!({"to": ["b@x.com"]}),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert!(resp["email_id"].as_str().is_some(), "body was {resp}");
    }

    /// State ①: an existing, active address ⇒ {true,true}, two fields only.
    #[tokio::test]
    async fn address_probe_existing_active_address_is_true_true() {
        let (db, state, _rx, _dir) = probe_fixture("exists").await;
        db.insert_system_domain("d1", "sys1", "alice@x.com", None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["system"], "syskey0001").await;

        let (status, body) = signed_get(
            probe_router(&state),
            "syskey0001",
            "sys1",
            "/api/v1/admin/systems/sys1/addresses/alice%40x.com",
        )
        .await;

        assert_eq!(status, StatusCode::OK, "body was {body}");
        assert_eq!(body, serde_json::json!({"exists": true, "valid": true}));
        assert_only_two_fields(&body);
    }

    /// State ②: a nonexistent address ⇒ {false,false} — and still nothing else.
    #[tokio::test]
    async fn address_probe_missing_address_is_false_false_with_no_extra_fields() {
        let (db, state, _rx, _dir) = probe_fixture("missing").await;
        seed_key(&db, "sys1", "", &["system"], "syskey0002").await;

        let (status, body) = signed_get(
            probe_router(&state),
            "syskey0002",
            "sys1",
            "/api/v1/admin/systems/sys1/addresses/nobody%40x.com",
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"exists": false, "valid": false}));
        assert_only_two_fields(&body);
    }

    /// An expired per-address lease makes `valid` false while `exists` stays
    /// true — the M3 replacement for agent-key expiry.
    #[tokio::test]
    async fn address_probe_expired_lease_is_valid_false() {
        let (db, state, _rx, _dir) = probe_fixture("expired-lease").await;
        db.insert_system_domain("d1", "sys1", "alice@x.com", None, None)
            .await
            .unwrap();
        let past = (chrono::Utc::now() - chrono::Duration::days(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        db.apply_address_activation_meta("alice@x.com", "sys1", None, Some(&past))
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["system"], "syskey-exp01").await;

        let (status, body) = signed_get(
            probe_router(&state),
            "syskey-exp01",
            "sys1",
            "/api/v1/admin/systems/sys1/addresses/alice%40x.com",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body was {body}");
        assert_eq!(body, serde_json::json!({"exists": true, "valid": false}));
        assert_only_two_fields(&body);
    }

    /// State ④: deactivating the row (the only liveness knob the table has)
    /// flips `valid` to false while `exists` stays true.
    #[tokio::test]
    async fn address_probe_deactivated_address_is_valid_false() {
        let (db, state, _rx, _dir) = probe_fixture("deactivated").await;
        db.insert_system_domain("d1", "sys1", "alice@x.com", None, None)
            .await
            .unwrap();
        db.update_system_domain("d1", None, None, Some(false))
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["system"], "syskey0003").await;

        let (status, body) = signed_get(
            probe_router(&state),
            "syskey0003",
            "sys1",
            "/api/v1/admin/systems/sys1/addresses/alice%40x.com",
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            serde_json::json!({"exists": true, "valid": false}),
            "is_active=0 must yield valid=false"
        );
        assert_only_two_fields(&body);
    }

    /// REGRESSION (the reported defect, end-to-end): the read path caches
    /// positive domain lookups for 30s, and `PUT` must evict. Pre-fix, a read
    /// that warmed the cache kept answering `{exists:true, valid:true}` after
    /// the domain was deactivated, flipping only when the TTL expired
    /// (measured t+30.1s).
    #[tokio::test]
    async fn address_probe_reflects_deactivation_immediately_after_put() {
        let (db, state, _rx, _dir) = probe_fixture("deactivate-then-probe").await;
        db.insert_system_domain("d1", "sys1", "alice@x.com", None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["system"], "syskey0004").await;
        let router = probe_router(&state);
        let probe_path = "/api/v1/admin/systems/sys1/addresses/alice%40x.com";

        // 1) First read WARMS the positive lookup cache — the precondition.
        let (status, body) = signed_get(router.clone(), "syskey0004", "sys1", probe_path).await;
        assert_eq!(status, StatusCode::OK, "body was {body}");
        assert_eq!(body, serde_json::json!({"exists": true, "valid": true}));
        assert!(
            db.domain_cache.read().unwrap().contains_key("alice@x.com"),
            "precondition: the probe must have populated the domain cache"
        );

        // 2) Deactivate through the real API (PUT /admin/system-domains/:id).
        let (put_status, put_body) = signed_put(
            router.clone(),
            "syskey0004",
            "sys1",
            "/api/v1/admin/system-domains/d1",
            &serde_json::json!({"is_active": false}),
        )
        .await;
        assert_eq!(put_status, StatusCode::OK, "PUT body was {put_body}");

        // 3) The very next read — no sleep — must already report invalid.
        let (status, body) = signed_get(router, "syskey0004", "sys1", probe_path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            serde_json::json!({"exists": true, "valid": false}),
            "stale cache: update_system_domain must invalidate the domain cache"
        );
        assert_only_two_fields(&body);
    }

    #[tokio::test]
    async fn agent_hmac_is_retired() {
        let (db, state, _rx, _dir) = probe_fixture("agent-hmac-retired").await;
        db.insert_system_domain("d1", "sys1", "alice@x.com", None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "alice@x.com", &["agent"], "agentkey0009").await;
        let (status, body) = signed_get(
            probe_router(&state),
            "agentkey0009",
            "alice@x.com",
            "/api/v1/whoami",
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "auth_scheme_retired");
    }

    /// State ③: an agent-scope key probing ANOTHER live address of the same
    /// system must be indistinguishable from probing a nonexistent one — same
    /// status, same bytes. (Its own address still answers truthfully.)
    #[tokio::test]
    async fn agent_scope_probe_of_another_address_leaks_nothing() {
        let (db, state, _rx, _dir) = probe_fixture("agent-scope").await;
        db.insert_system_domain("d1", "sys1", "alice@x.com", None, None)
            .await
            .unwrap();
        db.insert_system_domain("d2", "sys1", "bob@x.com", None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "alice@x.com", &["agent"], "agentkey0001").await;
        let seed = [0x5au8; 32];
        let public = chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let did = chain_sdk::keyvault_core::crypto::encode_did_key(&public);
        db.insert_did_binding(&did, "alice@x.com", "mail-signing", "anchor-agent")
            .await
            .unwrap();
        let router = probe_router(&state);

        // Own address: truthful.
        let (own_status, own) = did_get(
            router.clone(),
            &did,
            "alice@x.com",
            "/api/v1/admin/systems/sys1/addresses/alice%40x.com",
        )
        .await;
        assert_eq!(own_status, StatusCode::OK);
        assert_eq!(own, serde_json::json!({"exists": true, "valid": true}));

        // Someone else's LIVE address of the same system.
        let (other_status, other) = did_get(
            router.clone(),
            &did,
            "alice@x.com",
            "/api/v1/admin/systems/sys1/addresses/bob%40x.com",
        )
        .await;
        // A nonexistent address.
        let (none_status, none) = did_get(
            router.clone(),
            &did,
            "alice@x.com",
            "/api/v1/admin/systems/sys1/addresses/nobody%40x.com",
        )
        .await;

        assert_eq!(other, serde_json::json!({"exists": false, "valid": false}));
        assert_only_two_fields(&other);
        assert_eq!(other_status, none_status, "status must not discriminate");
        assert_eq!(
            other, none,
            "probing another agent's live address must be byte-identical to probing a missing one"
        );

        // Another system's sid, with its own address in the path.
        let (foreign_status, foreign) = did_get(
            router,
            &did,
            "alice@x.com",
            "/api/v1/admin/systems/sys2/addresses/alice%40x.com",
        )
        .await;
        assert_eq!(foreign_status, StatusCode::OK);
        assert_eq!(
            foreign,
            serde_json::json!({"exists": false, "valid": false})
        );
    }

    /// A system-scope key may not read a foreign system (403, like the sibling
    /// handlers — a 403 confirms no row).
    #[tokio::test]
    async fn system_scope_cross_system_probe_is_forbidden() {
        let (db, state, _rx, _dir) = probe_fixture("cross-system").await;
        db.insert_system_domain("d1", "sys2", "bob@x.com", None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["system"], "syskey0004").await;

        let (status, _body) = signed_get(
            probe_router(&state),
            "syskey0004",
            "sys1",
            "/api/v1/admin/systems/sys2/addresses/bob%40x.com",
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// A bridge-scope key has no business here: 403, never an answer.
    #[tokio::test]
    async fn bridge_scope_cannot_probe_addresses() {
        let (db, state, _rx, _dir) = probe_fixture("bridge-scope").await;
        db.insert_system_domain("d1", "sys1", "alice@x.com", None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["bridge"], "bridgekey01").await;

        let (status, _body) = signed_get(
            probe_router(&state),
            "bridgekey01",
            "sys1",
            "/api/v1/admin/systems/sys1/addresses/alice%40x.com",
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// A bare-domain value (domain-level row, same table) can never report
    /// `exists=true` through the ADDRESS probe.
    #[tokio::test]
    async fn probe_of_a_bare_domain_never_reports_exists() {
        let (db, state, _rx, _dir) = probe_fixture("bare-domain").await;
        db.insert_system_domain("d0", "sys1", "x.com", None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["system"], "syskey0005").await;

        let (status, body) = signed_get(
            probe_router(&state),
            "syskey0005",
            "sys1",
            "/api/v1/admin/systems/sys1/addresses/x.com",
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({"exists": false, "valid": false}));
        assert_only_two_fields(&body);
    }

    /// Structural guard independent of the router: the response type itself
    /// can only ever serialize two booleans.
    #[test]
    fn probe_response_type_serializes_to_exactly_exists_and_valid() {
        let hit = serde_json::to_value(AddressStatusResponse {
            exists: true,
            valid: false,
        })
        .unwrap();
        assert_only_two_fields(&hit);
        assert_eq!(hit, serde_json::json!({"exists": true, "valid": false}));

        let absent = serde_json::to_value(AddressStatusResponse::absent()).unwrap();
        assert_only_two_fields(&absent);
        assert_eq!(absent, serde_json::json!({"exists": false, "valid": false}));
    }

    // 2026-10-13: the restored probe-webhook endpoint must classify outcomes,
    // never decide reachability — interpretation belongs to the caller
    // (CLI install webhook plan).
    //
    // Note: the `connected` and `connection_refused` classes need a
    // non-loopback target to observe (the endpoint's loopback guard is the
    // very behavior pinned by the first test), so they are not exercised on
    // a 127.0.0.1 listener here. The `connected` branch is the v1.0
    // behavior, byte-for-byte.
    #[tokio::test]
    async fn probe_classifies_loopback_as_not_allowed() {
        let res = probe_reachability("127.0.0.1:9099").await;
        assert_eq!(res["reachable"], serde_json::json!(false));
        assert_eq!(res["error"], serde_json::json!("loopback_not_allowed"));
    }

    #[tokio::test]
    async fn probe_classifies_unroutable_target_as_timeout() {
        // 240.0.0.0/4 is IETF protocol assignment — no route, packets are
        // dropped, so the connect attempt runs to the 5s timeout.
        let res = probe_reachability("240.0.0.1:9").await;
        assert_eq!(res["reachable"], serde_json::json!(false));
        assert_eq!(res["error"], serde_json::json!("timeout"));
    }

    // ─── POST /api/v1/admin/pending — scope fork, long-pull hold, ack ───
    //
    // Baseline golden for the pull response shape (pre-existing for
    // system/bridge, NEW for agent scope). Agent keys must see ONLY their
    // own address; hold must wake on new mail; ack must stay inside the
    // caller's system / address.

    async fn seed_pending(db: &Database, sid: &str, addr: &str, email: &str, body: &str) -> i64 {
        db.insert_pending_delivery(
            sid,
            addr,
            email,
            r#"{"From":"from@x.com","Subject":"hi"}"#,
            &serde_json::json!({"body": body, "subject": "hi"}).to_string(),
        )
        .await
        .unwrap()
    }

    fn batch_delivery_emails(body: &serde_json::Value) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(batches) = body["batches"].as_array() {
            for b in batches {
                if let Some(dels) = b["deliveries"].as_array() {
                    for d in dels {
                        out.push(d["email"].as_str().unwrap_or("").to_string());
                    }
                }
            }
        }
        out.sort();
        out
    }

    // ─── effective manager resolution (registration defaults) ───
    //
    // Precedence: explicit > per-system default > config default. A whitespace
    // value counts as absent at every level, and "no source" stays None so the
    // registration writes no manager row (never a `value=''` whitelist row).

    #[test]
    fn effective_manager_explicit_wins_over_all_defaults() {
        assert_eq!(
            resolve_effective_manager(Some("explicit@x.com"), Some("sys@x.com"), Some("cfg@x.com")),
            Some("explicit@x.com".to_string())
        );
    }

    #[test]
    fn effective_manager_system_default_beats_config_default() {
        assert_eq!(
            resolve_effective_manager(None, Some("sys@x.com"), Some("cfg@x.com")),
            Some("sys@x.com".to_string())
        );
    }

    #[test]
    fn effective_manager_config_default_is_last_resort() {
        assert_eq!(
            resolve_effective_manager(None, None, Some("cfg@x.com")),
            Some("cfg@x.com".to_string())
        );
    }

    #[test]
    fn effective_manager_blank_values_are_absent() {
        assert_eq!(
            resolve_effective_manager(Some("   "), Some(""), Some("  \t")),
            None
        );
        assert_eq!(
            resolve_effective_manager(Some(""), None, Some("cfg@x.com")),
            Some("cfg@x.com".to_string())
        );
    }

    #[test]
    fn effective_manager_trims_surrounding_whitespace() {
        assert_eq!(
            resolve_effective_manager(Some("  mgr@x.com  "), None, None),
            Some("mgr@x.com".to_string())
        );
    }

    /// New-address provisioning still resolves the initial manager with the
    /// documented precedence (explicit > system default > config default) and
    /// creates the manager whitelist entry; no source leaves it managerless.
    #[tokio::test]
    async fn new_address_registration_sets_initial_manager_and_whitelist() {
        let (db, mut state, _rx, _dir) = probe_fixture("register-new").await;
        db.insert_system_domain("anchor", "sys1", "company.com", None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["system"], "regnew01").await;
        state.config.admin.manager_default = Some("cfg@x.com".to_string());
        let path = "/api/v1/admin/systems/sys1/addresses";

        // Explicit manager wins over the config default.
        let (status, resp) = signed_post(
            probe_router(&state),
            "regnew01",
            "sys1",
            path,
            &serde_json::json!({
                "id": "a1",
                "email": "explicit@company.com",
                "manager_address": "explicit-mgr@x.com"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "body was {resp}");
        let meta = db
            .get_domain_addr_meta("explicit@company.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.manager_address, "explicit-mgr@x.com");
        let wl = db
            .get_whitelist("sys1", "explicit@company.com", "explicit-mgr@x.com")
            .await
            .unwrap()
            .expect("new address manager whitelist");
        assert_eq!(wl.direction, "all");

        // Omitted manager falls back to the config default for a NEW address.
        let (status, resp) = signed_post(
            probe_router(&state),
            "regnew01",
            "sys1",
            path,
            &serde_json::json!({"id": "a2", "email": "defaulted@company.com"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "body was {resp}");
        let meta = db
            .get_domain_addr_meta("defaulted@company.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.manager_address, "cfg@x.com");
        assert!(db
            .get_whitelist("sys1", "defaulted@company.com", "cfg@x.com")
            .await
            .unwrap()
            .is_some());

        // With no manager source at all, a NEW address stays managerless.
        state.config.admin.manager_default = None;
        let (status, resp) = signed_post(
            probe_router(&state),
            "regnew01",
            "sys1",
            path,
            &serde_json::json!({"id": "a3", "email": "managerless@company.com"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "body was {resp}");
        let meta = db
            .get_domain_addr_meta("managerless@company.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.manager_address, "");
        assert!(db
            .list_whitelists("sys1")
            .await
            .unwrap()
            .iter()
            .all(|w| w.domain_addr != "managerless@company.com"));
    }

    /// D-09: re-registering an existing address in the same system cannot change
    /// the manager or whitelist and must not wipe signature/persona (defaults are
    /// ignored; an explicit differing manager is 400 manager_address_not_writable).
    #[tokio::test]
    async fn register_same_system_reregistration_cannot_change_manager_or_wipe_meta_or_whitelist() {
        let (db, mut state, _rx, _dir) = probe_fixture("reregister-same").await;
        let email = "agent@company.com";
        db.insert_system_domain("anchor", "sys1", "company.com", None, None)
            .await
            .unwrap();
        db.insert_system_domain("daddr", "sys1", email, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(
            email,
            "sys1",
            Some("old@x.com"),
            Some("sig-old"),
            Some("persona-old"),
        )
        .await
        .unwrap();
        db.insert_whitelist(
            "sys1",
            email,
            "all",
            "old@x.com",
            "system",
            None,
            Some("existing"),
        )
        .await
        .unwrap();
        seed_key(&db, "sys1", "", &["system"], "rerekey01").await;
        state.config.admin.manager_default = Some("cfgdefault@x.com".to_string());
        let path = "/api/v1/admin/systems/sys1/addresses";

        // Explicit changed manager is rejected without mutation.
        let (status, resp) = signed_post(
            probe_router(&state),
            "rerekey01",
            "sys1",
            path,
            &serde_json::json!({"id": "d2", "email": email, "manager_address": "new@x.com"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body was {resp}");
        assert_eq!(resp["error"], "manager_address_not_writable");
        let meta = db.get_domain_addr_meta(email).await.unwrap().unwrap();
        assert_eq!(meta.manager_address, "old@x.com");
        assert_eq!(meta.agent_signature, "sig-old");
        assert_eq!(meta.agent_persona, "persona-old");
        assert!(db
            .get_whitelist("sys1", email, "new@x.com")
            .await
            .unwrap()
            .is_none());

        // Omitted / blank manager: defaults are ignored, existing meta+whitelist preserved.
        for body in [
            serde_json::json!({"id": "d3", "email": email}),
            serde_json::json!({"id": "d3b", "email": email, "manager_address": ""}),
        ] {
            let (status, resp) =
                signed_post(probe_router(&state), "rerekey01", "sys1", path, &body).await;
            assert_eq!(status, StatusCode::CREATED, "body was {resp}");
            let meta = db.get_domain_addr_meta(email).await.unwrap().unwrap();
            assert_eq!(meta.manager_address, "old@x.com");
            assert_eq!(meta.agent_signature, "sig-old");
            assert_eq!(meta.agent_persona, "persona-old");
            assert!(db
                .get_whitelist("sys1", email, "old@x.com")
                .await
                .unwrap()
                .is_some());
            assert!(db
                .get_whitelist("sys1", email, "cfgdefault@x.com")
                .await
                .unwrap()
                .is_none());
        }
        // A request that echoes the current manager is accepted and still writes nothing.
        let (status, resp) = signed_post(
            probe_router(&state),
            "rerekey01",
            "sys1",
            path,
            &serde_json::json!({"id": "d4", "email": email, "manager_address": "OLD@x.com"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "body was {resp}");
        let meta = db.get_domain_addr_meta(email).await.unwrap().unwrap();
        assert_eq!(meta.manager_address, "old@x.com");
        assert_eq!(meta.agent_signature, "sig-old");
        assert_eq!(meta.agent_persona, "persona-old");
    }

    /// D-09: a cross-system collision is 409 already_exists with zero manager/meta/
    /// whitelist mutation (the old 409 arm used to sync the effective manager).
    #[tokio::test]
    async fn register_409_cross_system_collision_does_not_mutate_manager_meta_or_whitelist() {
        let (db, mut state, _rx, _dir) = probe_fixture("reg409").await;
        state.config.admin.manager_default = Some("cfgmgr@default.example".to_string());
        // Anchor (bare domain) owned by the REQUESTING system sysB …
        db.insert_system_domain("danchor", "sysB", "shared.example", None, None)
            .await
            .unwrap();
        // … but the address row (and its manager/meta/whitelist) belongs to sysA.
        db.insert_system_domain("daddr", "sysA", "agent@shared.example", None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(
            "agent@shared.example",
            "sysA",
            Some("mgra@x.com"),
            Some("sigA"),
            Some("personaA"),
        )
        .await
        .unwrap();
        db.insert_whitelist(
            "sysA",
            "agent@shared.example",
            "all",
            "mgra@x.com",
            "system",
            None,
            Some("existing"),
        )
        .await
        .unwrap();
        seed_key(&db, "sysB", "", &["system"], "r6key01x").await;
        let path = "/api/v1/admin/systems/sysB/addresses";

        for body in [
            serde_json::json!({"id": "r1", "email": "agent@shared.example"}),
            serde_json::json!({
                "id": "r2",
                "email": "agent@shared.example",
                "manager_address": "attacker@evil.example"
            }),
        ] {
            let (status, resp) =
                signed_post(probe_router(&state), "r6key01x", "sysB", path, &body).await;
            assert_eq!(status, StatusCode::CONFLICT, "body was {resp}");
            assert_eq!(resp["error"], "already_exists");
            let meta = db
                .get_domain_addr_meta("agent@shared.example")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(meta.system_id, "sysA");
            assert_eq!(meta.manager_address, "mgra@x.com");
            assert_eq!(meta.agent_signature, "sigA");
            assert_eq!(meta.agent_persona, "personaA");
            assert!(db
                .get_whitelist("sysA", "agent@shared.example", "mgra@x.com")
                .await
                .unwrap()
                .is_some());
            assert!(db
                .get_whitelist("sysA", "agent@shared.example", "cfgmgr@default.example")
                .await
                .unwrap()
                .is_none());
            assert!(db
                .get_whitelist("sysB", "agent@shared.example", "cfgmgr@default.example")
                .await
                .unwrap()
                .is_none());
            assert!(db
                .get_whitelist("sysB", "agent@shared.example", "attacker@evil.example")
                .await
                .unwrap()
                .is_none());
        }
    }

    #[tokio::test]
    async fn welcome_worker_delivers_first_activation_once_with_deterministic_records() {
        let (db, state, _rx, _dir) = probe_fixture("welcome-worker").await;
        let email = "w@x.com";
        db.insert_system_domain("d1", "sys1", email, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(email, "sys1", Some("mgr@ext.com"), None, None)
            .await
            .unwrap();
        let digest = "a".repeat(64);
        db.commit_address_workspace_binding(
            "client-w", email, "sys1", TEST_HOST, &digest, None, true,
        )
        .await
        .unwrap();
        assert_eq!(
            db.get_address_workspace_binding(email)
                .await
                .unwrap()
                .unwrap()
                .welcome_state,
            "pending"
        );

        // Approved first-pull fallback: no welcome before the client makes a successful
        // pull/stream/ack carrying this address's workspace-binding claim.
        assert_eq!(
            crate::core::api::welcome::process_pending_welcomes(&state).await,
            0,
            "activation alone must not deliver the automatic welcome"
        );
        assert!(db.list_emails(50).await.unwrap().is_empty());
        let _ = super::list_aimail_client_pending(
            axum::extract::State(state.clone()),
            Some(axum::extract::Extension(super::ClientPrincipal {
                client_id: "client-w".to_string(),
            })),
            None,
            anchor_header(&[(email, digest.as_str())]),
            super::ClientId("first-pull".to_string()),
            axum::Json(super::PendingPollRequest { limit: 20 }),
        )
        .await
        .expect("first claim-bearing pull");
        assert!(
            db.get_address_workspace_binding(email)
                .await
                .unwrap()
                .unwrap()
                .welcome_ready,
            "successful pull persists welcome readiness"
        );
        let delivered = crate::core::api::welcome::process_pending_welcomes(&state).await;
        assert_eq!(delivered, 1, "first successful pull releases the welcome");
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.welcome_state, "sent");
        let welcome_at = row.welcome_at.expect("welcome_at recorded on claim");
        let welcome_ids = |emails: &[crate::core::email::storage::EmailRecord]| {
            emails
                .iter()
                .filter(|m| m.subject.starts_with("Welcome to AIMail World"))
                .map(|m| m.id.clone())
                .collect::<std::collections::BTreeSet<_>>()
        };
        let emails = db.list_emails(50).await.unwrap();
        let ids = welcome_ids(&emails);
        assert_eq!(
            ids.len(),
            2,
            "one agent inbound record + one external-manager cc record"
        );

        // Simulate a crash after the welcome records were written but before the state
        // transition to sent: the retry must reuse the deterministic records.
        let email_owned = email.to_string();
        let welcome_at_owned = welcome_at.clone();
        db.call(move |conn| {
            conn.execute(
                "UPDATE address_workspace_binding
                 SET welcome_state = 'pending', welcome_at = ?2
                 WHERE email_address = ?1",
                rusqlite::params![email_owned, welcome_at_owned],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        let delivered_again = crate::core::api::welcome::process_pending_welcomes(&state).await;
        assert_eq!(delivered_again, 1);
        let emails_after = db.list_emails(50).await.unwrap();
        assert_eq!(
            ids,
            welcome_ids(&emails_after),
            "worker retry must not create duplicate welcome records"
        );
        assert_eq!(
            db.get_address_workspace_binding(email)
                .await
                .unwrap()
                .unwrap()
                .welcome_state,
            "sent"
        );
    }

    #[tokio::test]
    async fn welcome_worker_reclaims_a_stale_sending_lease_after_a_crash() {
        let (db, state, _rx, _dir) = probe_fixture("welcome-worker-reclaim").await;
        let email = "stuck@x.com";
        db.insert_system_domain("d1", "sys1", email, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(email, "sys1", Some("mgr@ext.com"), None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "client-stuck",
            email,
            "sys1",
            TEST_HOST,
            &"a".repeat(64),
            None,
            true,
        )
        .await
        .unwrap();
        db.mark_welcome_ready(&[email.to_string()]).await.unwrap();
        let claimed = db
            .claim_pending_welcome(email)
            .await
            .unwrap()
            .expect("simulated worker claim");
        let first_at = claimed.welcome_at.clone();
        assert_eq!(claimed.welcome_state, "sending");
        let email_owned = email.to_string();
        db.call(move |conn| {
            conn.execute(
                "UPDATE address_workspace_binding SET welcome_lease_until = ?2 WHERE email_address = ?1",
                rusqlite::params![email_owned, "2000-01-01T00:00:00.000Z"],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            crate::core::api::welcome::process_pending_welcomes(&state).await,
            1,
            "worker must reclaim the stale sending lease and deliver"
        );
        let row = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.welcome_state, "sent");
        assert_eq!(row.welcome_at, first_at);
        let emails = db.list_emails(50).await.unwrap();
        assert_eq!(
            emails
                .iter()
                .filter(|m| m.subject.starts_with("Welcome to AIMail World"))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn welcome_worker_does_not_send_after_release_or_without_manager() {
        let (db, state, _rx, _dir) = probe_fixture("welcome-worker-skip").await;
        let email = "released@x.com";
        db.insert_system_domain("d1", "sys1", email, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(email, "sys1", Some("mgr@ext.com"), None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "client-rel",
            email,
            "sys1",
            TEST_HOST,
            &"a".repeat(64),
            None,
            true,
        )
        .await
        .unwrap();
        db.release_address_workspace_binding("client-rel", email, TEST_HOST, &"a".repeat(64))
            .await
            .unwrap();
        assert_eq!(
            crate::core::api::welcome::process_pending_welcomes(&state).await,
            0,
            "a released address must not get the welcome"
        );
        assert!(db.list_emails(50).await.unwrap().is_empty());

        // A pending row whose manager disappeared is abandoned without sending.
        let email2 = "nomanager@x.com";
        db.insert_system_domain("d2", "sys1", email2, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(email2, "sys1", None, None, None)
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "client-nm",
            email2,
            "sys1",
            TEST_HOST,
            &"b".repeat(64),
            None,
            true,
        )
        .await
        .unwrap();
        db.mark_welcome_ready(&[email2.to_string()]).await.unwrap();
        assert_eq!(
            crate::core::api::welcome::process_pending_welcomes(&state).await,
            0
        );
        assert_eq!(
            db.get_address_workspace_binding(email2)
                .await
                .unwrap()
                .unwrap()
                .welcome_state,
            "none"
        );
        assert!(db.list_emails(50).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn admin_agent_meta_cannot_change_manager() {
        let (db, state, _rx, _dir) = probe_fixture("meta-manager").await;
        db.upsert_domain_addr_meta("agent@x.com", "sys1", Some("mgr@x.com"), None, None)
            .await
            .unwrap();
        seed_key(&db, "sys1", "", &["system"], "metakey01").await;

        let (status, resp) = signed_put(
            probe_router(&state),
            "metakey01",
            "sys1",
            "/api/v1/admin/agent-meta/agent@x.com",
            &serde_json::json!({
                "manager_address": "attacker@evil.example",
                "agent_signature": "new sig"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body was {resp}");
        assert_eq!(resp["error"], "manager_address_not_writable");
        let meta = db
            .get_domain_addr_meta("agent@x.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.manager_address, "mgr@x.com");
        assert_eq!(meta.agent_signature, "");

        // Echoing the unchanged manager while updating other fields still works.
        let (status, resp) = signed_put(
            probe_router(&state),
            "metakey01",
            "sys1",
            "/api/v1/admin/agent-meta/agent@x.com",
            &serde_json::json!({
                "manager_address": "mgr@x.com",
                "agent_signature": "sig-two"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        let meta = db
            .get_domain_addr_meta("agent@x.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.manager_address, "mgr@x.com");
        assert_eq!(meta.agent_signature, "sig-two");
    }

    #[tokio::test]
    async fn deleted_address_with_binding_cannot_get_manager_from_reregistration() {
        let (db, mut state, _rx, _dir) = probe_fixture("delete-register-same").await;
        let email = "agent@company.com";
        db.insert_system_domain("anchor", "sys1", "company.com", None, None)
            .await
            .unwrap();
        db.insert_system_domain("daddr", "sys1", email, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(
            email,
            "sys1",
            Some("old@x.com"),
            Some("sig-old"),
            Some("persona-old"),
        )
        .await
        .unwrap();
        db.commit_address_workspace_binding(
            "client-del",
            email,
            "sys1",
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        seed_key(&db, "sys1", "", &["system"], "delkey01").await;
        state.config.admin.manager_default = Some("cfg@x.com".to_string());
        let (status, _) = signed_delete(
            probe_router(&state),
            "delkey01",
            "sys1",
            "/api/v1/admin/system-domains/daddr",
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(db.get_domain_addr_meta(email).await.unwrap().is_none());
        assert!(db
            .get_system_domain_by_domain(email)
            .await
            .unwrap()
            .is_none());

        // Binding/membership still prove the address exists: explicit manager is rejected.
        let path = "/api/v1/admin/systems/sys1/addresses";
        let (status, resp) = signed_post(
            probe_router(&state),
            "delkey01",
            "sys1",
            path,
            &serde_json::json!({"id": "new-id", "email": email, "manager_address": "new@x.com"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body was {resp}");
        assert_eq!(resp["error"], "manager_address_not_writable");
        assert!(
            db.get_system_domain_by_domain(email)
                .await
                .unwrap()
                .is_none(),
            "rejected re-registration must not create a domain row"
        );

        // Omitted manager is allowed but does not inherit the config default.
        let (status, resp) = signed_post(
            probe_router(&state),
            "delkey01",
            "sys1",
            path,
            &serde_json::json!({"id": "new-id", "email": email}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "body was {resp}");
        let meta = db.get_domain_addr_meta(email).await.unwrap().unwrap();
        assert_eq!(meta.manager_address, "");
        assert!(meta.agent_signature.is_empty());
        assert!(meta.agent_persona.is_empty());
        assert!(db
            .get_whitelist("sys1", email, "cfg@x.com")
            .await
            .unwrap()
            .is_none());
        assert!(db
            .get_whitelist("sys1", email, "new@x.com")
            .await
            .unwrap()
            .is_none());
        // The existing binding and membership are untouched.
        let binding = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(binding.state, "active");
        let membership = db.get_aimail_client_address(email).await.unwrap().unwrap();
        assert_eq!(membership.host_id, TEST_HOST);
    }

    #[tokio::test]
    async fn deleted_address_binding_or_membership_still_conflicts_for_another_system() {
        let (db, state, _rx, _dir) = probe_fixture("delete-register-cross").await;
        let email = "agent@company.com";
        db.insert_system_domain("anchorB", "sysB", "company.com", None, None)
            .await
            .unwrap();
        db.insert_system_domain("daddr", "sysA", email, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(
            email,
            "sysA",
            Some("mgra@x.com"),
            Some("sigA"),
            Some("personaA"),
        )
        .await
        .unwrap();
        db.commit_address_workspace_binding(
            "client-a",
            email,
            "sysA",
            "did:key:z6MkhQ9TneXAmiZkCMegvp2ZNxAzbhnLFCjpTqCrvXxYRmJf",
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        seed_key(&db, "sysA", "", &["system"], "delkeyA1").await;
        seed_key(&db, "sysB", "", &["system"], "delkeyB1").await;
        let (status, _) = signed_delete(
            probe_router(&state),
            "delkeyA1",
            "sysA",
            "/api/v1/admin/system-domains/daddr",
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(db.get_domain_addr_meta(email).await.unwrap().is_none());

        let (status, resp) = signed_post(
            probe_router(&state),
            "delkeyB1",
            "sysB",
            "/api/v1/admin/systems/sysB/addresses",
            &serde_json::json!({"id": "b1", "email": email}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "body was {resp}");
        assert_eq!(resp["error"], "already_exists");
        assert!(db
            .get_system_domain_by_domain(email)
            .await
            .unwrap()
            .is_none());
        let binding = db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(binding.system_id, "sysA");
        let membership = db.get_aimail_client_address(email).await.unwrap().unwrap();
        assert_eq!(membership.system_id, "sysA");
    }

    #[tokio::test]
    async fn agent_meta_profile_update_does_not_write_a_stale_manager_snapshot() {
        let (db, state, _rx, _dir) = probe_fixture("meta-profile-manager").await;
        let email = "agent@x.com";
        db.insert_system_domain("d1", "sys1", email, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(
            email,
            "sys1",
            Some("old@x.com"),
            Some("sig"),
            Some("persona"),
        )
        .await
        .unwrap();
        // Simulate a manager transfer that committed after the profile writer read
        // its old snapshot.
        db.upsert_domain_addr_meta(
            email,
            "sys1",
            Some("new@x.com"),
            Some("sig"),
            Some("persona"),
        )
        .await
        .unwrap();
        let updated = db
            .update_domain_addr_profile(email, "sig2", "persona2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated.manager_address, "new@x.com");
        assert_eq!(updated.agent_signature, "sig2");
        assert_eq!(updated.agent_persona, "persona2");

        seed_key(&db, "sys1", "", &["system"], "metaprof01").await;
        let (status, resp) = signed_put(
            probe_router(&state),
            "metaprof01",
            "sys1",
            "/api/v1/admin/agent-meta/agent@x.com",
            &serde_json::json!({"agent_signature": "sig3"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["manager_address"], "new@x.com");
        let meta = db.get_domain_addr_meta(email).await.unwrap().unwrap();
        assert_eq!(meta.manager_address, "new@x.com");
        assert_eq!(meta.agent_signature, "sig3");
    }

    #[tokio::test]
    async fn platform_manager_recovery_updates_manager_whitelist_and_audits() {
        let (db, state, _rx, _dir) = probe_fixture("mgr-recover").await;
        let email = "agent@x.com";
        db.insert_system_domain("d1", "sys1", email, None, None)
            .await
            .unwrap();
        db.upsert_domain_addr_meta(
            email,
            "sys1",
            Some("old@x.com"),
            Some("sig"),
            Some("persona"),
        )
        .await
        .unwrap();
        db.insert_whitelist(
            "sys1",
            email,
            "all",
            "old@x.com",
            "system",
            None,
            Some("old whitelist"),
        )
        .await
        .unwrap();
        seed_key(&db, "sys1", "", &["system"], "sysrecover1").await;
        seed_key(&db, "platform-sys", "", &["platform"], "platrecover1").await;
        let path = format!("/api/v1/platform/agent-meta/{email}/manager-recover");
        let body = serde_json::json!({
            "manager_address": "new@x.com",
            "reason": "operator break-glass"
        });

        let (status, resp) =
            signed_post(probe_router(&state), "sysrecover1", "sys1", &path, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "body was {resp}");
        assert_eq!(
            db.get_domain_addr_meta(email)
                .await
                .unwrap()
                .unwrap()
                .manager_address,
            "old@x.com"
        );

        let (status, resp) = signed_post(
            probe_router(&state),
            "platrecover1",
            "platform-sys",
            &path,
            &body,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body was {resp}");
        assert_eq!(resp["status"], "recovered");
        assert_eq!(resp["old_manager"], "old@x.com");
        assert_eq!(resp["manager_address"], "new@x.com");
        let meta = db.get_domain_addr_meta(email).await.unwrap().unwrap();
        assert_eq!(meta.manager_address, "new@x.com");
        assert_eq!(meta.agent_signature, "sig");
        assert_eq!(meta.agent_persona, "persona");
        assert!(db
            .get_whitelist("sys1", email, "old@x.com")
            .await
            .unwrap()
            .is_none());
        assert!(db
            .get_whitelist("sys1", email, "new@x.com")
            .await
            .unwrap()
            .is_some());
        let audit_rows: i64 = db
            .call(|conn| {
                conn.query_row("SELECT COUNT(*) FROM manager_recoveries", [], |r| r.get(0))
                    .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(audit_rows, 1);
    }
    #[tokio::test]
    async fn legacy_activate_address_route_is_not_mounted() {
        let (_db, state, _rx, _dir) = probe_fixture("no-legacy-activate").await;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/activate-address")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let resp = tower::ServiceExt::oneshot(probe_router(&state), req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn legacy_address_migration_reissue_route_is_not_mounted() {
        let (_db, state, _rx, _dir) = probe_fixture("no-legacy-address-migration").await;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/public/external-bindings/address-migration-reissue")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let resp = tower::ServiceExt::oneshot(probe_router(&state), req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn long_lived_stream_closes_when_a_new_address_is_missing_from_its_claims() {
        use super::{sse_stream_step, SseStreamState};
        use crate::core::api::types::SlotGuard;
        use crate::core::pending_notifier::{NotifyKey, PendingNotifier};

        let (db, state, _rx, _dir) = probe_fixture("stream-new-binding").await;
        let client = "as-stream";
        let old_digest = "a".repeat(64);
        let new_digest = "b".repeat(64);
        db.commit_address_workspace_binding(
            client,
            "a@x.com",
            "sys1",
            TEST_HOST,
            &old_digest,
            None,
            false,
        )
        .await
        .unwrap();
        let mut old_claims = std::collections::HashMap::new();
        old_claims.insert("a@x.com".to_string(), old_digest.clone());

        // A new address joins the same pull group (first activation, pending welcome).
        db.commit_address_workspace_binding(
            client,
            "new@x.com",
            "sys1",
            TEST_HOST,
            &new_digest,
            None,
            true,
        )
        .await
        .unwrap();
        db.insert_pending_delivery(
            "sys1",
            "example.com",
            "new@x.com",
            "{}",
            "{\"body\":\"welcome\"}",
        )
        .await
        .unwrap();
        let records = db.list_pending_for_aimail_client(client, 20).await.unwrap();

        let notifier = PendingNotifier::global();
        let nkey = NotifyKey::AimailClient(client.to_string());
        let st = SseStreamState {
            db: db.clone(),
            nkey: nkey.clone(),
            req: super::PendingPollRequest { limit: 20 },
            watermark: 0,
            since: notifier.snapshot(&nkey),
            heartbeat: std::time::Duration::from_secs(30),
            life: std::time::Duration::from_secs(300),
            started: tokio::time::Instant::now(),
            queue: records.into_iter().collect(),
            snapshot_bytes: 32 * 1024,
            _permit: None,
            aimail_client_id: Some(client.to_string()),
            workspace_claims: Some(old_claims),
            guard: SlotGuard::new(state.delivery_slot.clone(), 2, "old-claims"),
        };
        assert!(
            !super::sse_workspace_claims_still_valid(&st).await,
            "the old claim snapshot no longer covers the new address"
        );
        assert!(
            sse_stream_step(st).await.is_none(),
            "the existing stream must close instead of delivering the welcome before the local binding is saved"
        );

        // Once the client reconnects with the new claim, the queued welcome is deliverable.
        let mut claims = std::collections::HashMap::new();
        claims.insert("a@x.com".to_string(), old_digest);
        claims.insert("new@x.com".to_string(), new_digest);
        let records = db.list_pending_for_aimail_client(client, 20).await.unwrap();
        let st = SseStreamState {
            db: db.clone(),
            nkey,
            req: super::PendingPollRequest { limit: 20 },
            watermark: 0,
            since: notifier.snapshot(&NotifyKey::AimailClient(client.to_string())),
            heartbeat: std::time::Duration::from_secs(30),
            life: std::time::Duration::from_secs(300),
            started: tokio::time::Instant::now(),
            queue: records.into_iter().collect(),
            snapshot_bytes: 32 * 1024,
            _permit: None,
            aimail_client_id: Some(client.to_string()),
            workspace_claims: Some(claims),
            guard: SlotGuard::new(state.delivery_slot.clone(), 3, "new-claims"),
        };
        let (item, _st) = sse_stream_step(st)
            .await
            .expect("with the new claim the welcome frame is emitted");
        assert!(item.expect("frame").contains("new@x.com"));
    }
}

#[cfg(test)]
mod workspace_binding_header_tests {
    use super::parse_workspace_binding_claims;
    use axum::http::{HeaderMap, HeaderValue};

    fn hash(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn parses_one_claim_per_header_value() {
        let mut h = HeaderMap::new();
        h.append(
            "x-aimail-anchor",
            HeaderValue::from_str(&format!("a@example.com;{}", hash('a'))).unwrap(),
        );
        h.append(
            "x-aimail-anchor",
            HeaderValue::from_str(&format!("B@Example.com;{}", hash('b'))).unwrap(),
        );
        let got = parse_workspace_binding_claims(&h);
        assert_eq!(got.get("a@example.com"), Some(&hash('a')));
        assert_eq!(
            got.get("b@example.com"),
            Some(&hash('b')),
            "address is normalized"
        );
    }

    #[test]
    fn parses_comma_separated_claims_in_one_value() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-aimail-anchor",
            HeaderValue::from_str(&format!(
                "a@example.com;{},b@example.com;{}",
                hash('a'),
                hash('b')
            ))
            .unwrap(),
        );
        let got = parse_workspace_binding_claims(&h);
        assert_eq!(got.len(), 2);
    }

    #[test]
    fn junk_is_ignored_not_trusted() {
        let mut h = HeaderMap::new();
        h.append("x-aimail-anchor", HeaderValue::from_static("nonsense"));
        h.append(
            "x-aimail-anchor",
            HeaderValue::from_static("a@example.com;short"),
        );
        h.append(
            "x-aimail-anchor",
            HeaderValue::from_static("not-an-address;"),
        ); // no hash
        assert!(parse_workspace_binding_claims(&h).is_empty());
    }
}

#[cfg(test)]
mod workspace_binding_enforcement_tests {
    //! The pull gate requires a claim, an active/unexpired AddressWorkspaceBinding whose holder
    //! equals the membership host_id, and a claim matching that binding's digest.
    use super::enforce_workspace_binding;
    use super::tests::{probe_fixture, probe_router, signed_post, TEST_HOST};
    use crate::core::api::seal::store_hash;
    use crate::core::storage::Database;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use chain_sdk::did_sdk::host::{
        HostBindingAuthorityProof, HostBindingClaims, HostBindingState, HostExecutionProof,
        HostRef, PrincipalHostBinding,
    };
    use std::sync::Arc;

    const HOST: &str = "did:key:z6MkwBPw6zorW3GwZCja1QizpA5fXoAPp2u3EF2DQdNfe1Hh";
    const VALID_DID_KEY: &str = "did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S";

    fn temp_db() -> Database {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("aimail-gw-enforce-{}-{}", std::process::id(), n));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Database::open(dir.join("test.db"), 1, None).expect("open db")
    }

    fn hash(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    fn test_initial_address_host_binding(email: &str) -> PrincipalHostBinding {
        let hash = format!("blake2b:{}", "1".repeat(64));
        let claims = HostBindingClaims {
            issuer: VALID_DID_KEY.into(),
            subject_kind: "address".into(),
            subject_id: email.into(),
            host_id: TEST_HOST.into(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 100,
            valid_until: None,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: hash.clone(),
            issuer_host: HostRef {
                host_id: TEST_HOST.into(),
                host_key_binding_hash: hash.clone(),
            },
        };
        let proof = HostExecutionProof {
            profile: "host.execution-proof/v2".into(),
            purpose: "host.principal-binding.issue".into(),
            payload_hash: hash.clone(),
            host_id: TEST_HOST.into(),
            host_key_binding_hash: hash,
            issued_at: 100,
            nonce: "0".repeat(64),
            signature: vec![0u8; 64],
        };
        PrincipalHostBinding {
            profile: "host.principal-binding/v2".into(),
            claims,
            authority_proof: HostBindingAuthorityProof {
                scheme: "test".into(),
                data: serde_json::json!({"allow": true}),
            },
            issuer_host_proof: proof.clone(),
            host_acceptance: proof,
        }
    }

    fn claims(pairs: &[(&str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (address, value) in pairs {
            h.append(
                "x-aimail-anchor",
                HeaderValue::from_str(&format!("{address};{value}")).unwrap(),
            );
        }
        h
    }

    async fn seed_active(db: &Database, address: &str, digest: &str) {
        db.commit_address_workspace_binding(
            "as-1",
            address,
            "shared_addr_1",
            HOST,
            digest,
            None,
            false,
        )
        .await
        .unwrap();
    }

    async fn seed(db: &Database) {
        seed_active(db, "a@example.com", &hash('a')).await;
    }

    #[tokio::test]
    async fn refuses_a_pull_that_carries_no_claim() {
        let db = temp_db();
        seed(&db).await;
        let err = enforce_workspace_binding(&db, "as-1", &HeaderMap::new())
            .await
            .expect_err("a claim-less pull must be refused");
        assert_eq!(err.1.error, "workspace_binding_required");
    }

    #[tokio::test]
    async fn inactive_memberships_are_excluded_from_the_active_claim_group() {
        let db = temp_db();
        seed(&db).await;
        // A second membership row without a binding is history/legacy, not an active
        // pull member; it must not block the active address's claim group.
        db.bind_aimail_client_address("as-1", "b@example.com", "shared_addr_1", HOST)
            .await
            .unwrap();
        enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('a'))]))
            .await
            .expect("inactive membership must not block the active address");
        // The active address still requires its claim.
        let err = enforce_workspace_binding(&db, "as-1", &HeaderMap::new())
            .await
            .expect_err("an active address still requires claims");
        assert_eq!(err.1.error, "workspace_binding_required");
    }

    #[tokio::test]
    async fn released_address_does_not_block_other_active_addresses_and_is_filtered_from_pending() {
        let db = temp_db();
        seed_active(&db, "a@example.com", &hash('a')).await;
        seed_active(&db, "b@example.com", &hash('b')).await;
        let pending_a = db
            .insert_pending_delivery(
                "shared_addr_1",
                "example.com",
                "a@example.com",
                "{}",
                "{\"body\":\"a\"}",
            )
            .await
            .unwrap();
        let _pending_b = db
            .insert_pending_delivery(
                "shared_addr_1",
                "example.com",
                "b@example.com",
                "{}",
                "{\"body\":\"b\"}",
            )
            .await
            .unwrap();
        db.release_address_workspace_binding("as-1", "b@example.com", HOST, &hash('b'))
            .await
            .unwrap();
        // Releasing b keeps its membership row but must not lock a's pull group.
        enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('a'))]))
            .await
            .expect("a released membership must not lock another active address");
        let pending = db.list_pending_for_aimail_client("as-1", 10).await.unwrap();
        assert_eq!(
            pending.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![pending_a],
            "pending rows for the released address must be filtered out"
        );
    }

    #[tokio::test]
    async fn host_mismatch_membership_is_excluded_and_its_pending_is_not_delivered() {
        let db = temp_db();
        seed(&db).await;
        db.insert_pending_delivery(
            "shared_addr_1",
            "example.com",
            "a@example.com",
            "{}",
            "{\"body\":\"a\"}",
        )
        .await
        .unwrap();
        // Re-bind the membership with a different stable HostID while the active binding
        // still belongs to HOST: the witness/host gate excludes the address.
        db.bind_aimail_client_address(
            "as-1",
            "a@example.com",
            "shared_addr_1",
            "did:key:z6MkpzDzXiYbJ5fQ4j5fayNxyd8KZ7cQPB5KoAsV4hgANd9e",
        )
        .await
        .unwrap();
        enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('a'))]))
            .await
            .expect("a host-mismatched membership is excluded, not a whole-group denial");
        assert!(db
            .list_pending_for_aimail_client("as-1", 10)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn refuses_a_claim_that_does_not_match_the_binding() {
        let db = temp_db();
        seed(&db).await;
        let err = enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('b'))]))
            .await
            .expect_err("a mismatched digest must be refused");
        assert_eq!(err.1.error, "workspace_binding_mismatch");
    }

    #[tokio::test]
    async fn refuses_when_one_address_of_the_group_is_missing_from_the_claims() {
        let db = temp_db();
        seed(&db).await;
        seed_active(&db, "b@example.com", &hash('b')).await;
        let err = enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('a'))]))
            .await
            .expect_err("a partial claim list must be refused");
        assert_eq!(err.1.error, "workspace_binding_mismatch");
        assert!(err
            .1
            .detail
            .clone()
            .unwrap_or_default()
            .contains("b@example.com"));
    }

    #[tokio::test]
    async fn a_released_and_remapped_address_is_refused_with_the_old_claim() {
        // Cache correctness at the enforcement level: the next call must see the new witness.
        let db = temp_db();
        seed(&db).await;
        enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('a'))]))
            .await
            .expect("the registered binding is accepted");

        db.release_address_workspace_binding("as-1", "a@example.com", HOST, &hash('a'))
            .await
            .unwrap();
        db.commit_address_workspace_binding(
            "as-1",
            "a@example.com",
            "shared_addr_1",
            HOST,
            &hash('b'),
            None,
            false,
        )
        .await
        .unwrap();
        let err = enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('a'))]))
            .await
            .expect_err("the stale claim must be refused right away");
        assert_eq!(err.1.error, "workspace_binding_mismatch");

        enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('b'))]))
            .await
            .expect("the new claim is accepted");
    }

    #[tokio::test]
    async fn accepts_a_pull_that_proves_every_binding() {
        let db = temp_db();
        seed(&db).await;
        seed_active(&db, "b@example.com", &hash('b')).await;
        enforce_workspace_binding(
            &db,
            "as-1",
            &claims(&[("a@example.com", hash('a')), ("b@example.com", hash('b'))]),
        )
        .await
        .expect("a fully proven pull is allowed");
    }

    #[tokio::test]
    async fn expired_binding_is_excluded_and_pending_filtered() {
        let db = temp_db();
        let past = (chrono::Utc::now() - chrono::Duration::days(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        db.commit_address_workspace_binding(
            "as-1",
            "a@example.com",
            "shared_addr_1",
            HOST,
            &hash('a'),
            Some(&past),
            false,
        )
        .await
        .unwrap();
        db.insert_pending_delivery(
            "shared_addr_1",
            "example.com",
            "a@example.com",
            "{}",
            "{\"body\":\"a\"}",
        )
        .await
        .unwrap();
        enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('a'))]))
            .await
            .expect("an expired binding is excluded from the active pull group");
        assert!(db
            .list_pending_for_aimail_client("as-1", 10)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn new_address_welcome_cannot_be_pulled_before_its_binding_claim_is_present() {
        let db = temp_db();
        seed(&db).await; // as-1 owns old@example.com with an active binding
        db.commit_address_workspace_binding(
            "as-1",
            "new@example.com",
            "shared_addr_1",
            HOST,
            &hash('b'),
            None,
            true,
        )
        .await
        .unwrap();
        let new_row = db
            .get_address_workspace_binding("new@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(new_row.welcome_state, "pending");
        assert!(
            !new_row.welcome_ready,
            "welcome stays unready until a claim-bearing pull includes the new address"
        );
        assert_eq!(
            db.list_pending_welcome_bindings(10).await.unwrap().len(),
            0,
            "worker cannot see the new welcome before its first pull"
        );
        // The client's existing pull still only presents the old address's claim: the
        // pull is refused, so the welcome cannot be consumed before the local binding
        // (and its claim) exists.
        let err = enforce_workspace_binding(&db, "as-1", &claims(&[("a@example.com", hash('a'))]))
            .await
            .expect_err("missing claim for the new address must refuse the pull");
        assert_eq!(err.1.error, "workspace_binding_mismatch");
        assert!(err
            .1
            .detail
            .clone()
            .unwrap_or_default()
            .contains("new@example.com"));
        enforce_workspace_binding(
            &db,
            "as-1",
            &claims(&[("a@example.com", hash('a')), ("new@example.com", hash('b'))]),
        )
        .await
        .expect("once the new claim is present the pull is allowed");
        let ready = db
            .get_address_workspace_binding("new@example.com")
            .await
            .unwrap()
            .unwrap();
        assert!(
            ready.welcome_ready,
            "the first successful pull marks it ready"
        );
        assert_eq!(
            db.list_pending_welcome_bindings(10).await.unwrap().len(),
            1,
            "the worker can now deliver the welcome"
        );
    }

    struct HostIdentityProxySource {
        registration: chain_sdk::HostIdentityAnchorRegistration,
        status: chain_sdk::AttestedHostIdentityStatus,
        seen_anchor: std::sync::Mutex<Option<chain_sdk::HostIdentityAnchor>>,
        seen_status: std::sync::Mutex<Option<(String, String)>>,
    }

    #[async_trait::async_trait]
    impl crate::core::anchor::AnchorSource for HostIdentityProxySource {
        fn participant_did(&self) -> &str {
            "did:key:test"
        }

        async fn create_anchor(
            &self,
            _anchor_type: chain_sdk::AnchorType,
            _payload_hash: &str,
            _valid_until: u64,
            _options: chain_sdk::AnchorCreateOptions,
        ) -> Result<String, chain_sdk::ChainSdkError> {
            Err(chain_sdk::ChainSdkError::Unsupported("test".into()))
        }

        async fn get_anchor(
            &self,
            _anchor_id: &str,
        ) -> Result<chain_sdk::AnchorRecord, chain_sdk::ChainSdkError> {
            Err(chain_sdk::ChainSdkError::Unsupported("test".into()))
        }

        async fn get_anchor_attested(
            &self,
            _anchor_id: &str,
            _nonce: &str,
        ) -> Result<chain_sdk::AttestedAnchor, chain_sdk::ChainSdkError> {
            Err(chain_sdk::ChainSdkError::Unsupported("test".into()))
        }

        async fn register_host_identity_anchor(
            &self,
            anchor: &chain_sdk::HostIdentityAnchor,
        ) -> Result<chain_sdk::HostIdentityAnchorRegistration, chain_sdk::ChainSdkError> {
            *self.seen_anchor.lock().unwrap() = Some(anchor.clone());
            Ok(self.registration.clone())
        }

        async fn get_host_identity_status(
            &self,
            host_id: &str,
            nonce: &str,
        ) -> Result<chain_sdk::AttestedHostIdentityStatus, chain_sdk::ChainSdkError> {
            *self.seen_status.lock().unwrap() = Some((host_id.to_string(), nonce.to_string()));
            Ok(self.status.clone())
        }
    }

    #[cfg(feature = "test-host-provider")]
    struct GatewayHostBindingEnrollmentSource {
        authority_host: chain_sdk::HostContext,
        authority_seed: [u8; 32],
        authority_issuer_did: String,
        service_id: String,
        registration: chain_sdk::HostIdentityAnchorRegistration,
        seen_anchor: std::sync::Mutex<Option<chain_sdk::HostIdentityAnchor>>,
    }

    #[cfg(feature = "test-host-provider")]
    #[async_trait::async_trait]
    impl crate::core::anchor::AnchorSource for GatewayHostBindingEnrollmentSource {
        fn participant_did(&self) -> &str {
            &self.authority_issuer_did
        }

        fn service_id(&self) -> Option<&str> {
            Some(&self.service_id)
        }

        async fn create_anchor(
            &self,
            _anchor_type: chain_sdk::AnchorType,
            _payload_hash: &str,
            _valid_until: u64,
            _options: chain_sdk::AnchorCreateOptions,
        ) -> Result<String, chain_sdk::ChainSdkError> {
            Err(chain_sdk::ChainSdkError::Unsupported("test".into()))
        }

        async fn get_anchor(
            &self,
            _anchor_id: &str,
        ) -> Result<chain_sdk::AnchorRecord, chain_sdk::ChainSdkError> {
            Err(chain_sdk::ChainSdkError::Unsupported("test".into()))
        }

        async fn get_anchor_attested(
            &self,
            _anchor_id: &str,
            _nonce: &str,
        ) -> Result<chain_sdk::AttestedAnchor, chain_sdk::ChainSdkError> {
            Err(chain_sdk::ChainSdkError::Unsupported("test".into()))
        }

        async fn offer_service_host_binding(
            &self,
            service_id: &str,
            host_id: &str,
            initial_host_key_binding_hash: &str,
        ) -> Result<HostBindingClaims, chain_sdk::ChainSdkError> {
            Ok(HostBindingClaims {
                issuer: self.authority_issuer_did.clone(),
                subject_kind: "service".into(),
                subject_id: service_id.to_string(),
                host_id: host_id.to_string(),
                role: None,
                scope: None,
                workspace: None,
                valid_from: chrono::Utc::now().timestamp().max(0) as u64,
                valid_until: None,
                binding_state: HostBindingState::Active,
                initial_host_key_binding_hash: initial_host_key_binding_hash.to_string(),
                issuer_host: self.authority_host.host_ref(),
            })
        }

        async fn issue_service_host_binding(
            &self,
            claims: &HostBindingClaims,
            host_acceptance: &HostExecutionProof,
        ) -> Result<PrincipalHostBinding, chain_sdk::ChainSdkError> {
            let claims_input = claims
                .signing_input()
                .map_err(|error| chain_sdk::ChainSdkError::InvalidArgument(error.to_string()))?;
            let issuer_host_proof = self
                .authority_host
                .sign_execution(
                    chain_sdk::did_sdk::host::HOST_BINDING_ISSUE_PURPOSE,
                    &claims_input,
                )
                .map_err(|error| chain_sdk::ChainSdkError::SigningFailed(error.to_string()))?;
            let signature = chain_sdk::keyvault_core::crypto::ed25519::sign_with_seed(
                &self.authority_seed,
                &claims_input,
            );
            Ok(PrincipalHostBinding {
                profile: chain_sdk::did_sdk::host::HOST_PRINCIPAL_BINDING_PROFILE.into(),
                claims: claims.clone(),
                authority_proof: HostBindingAuthorityProof::did_key_ed25519(
                    &claims.issuer,
                    &hex::encode(signature),
                ),
                issuer_host_proof,
                host_acceptance: host_acceptance.clone(),
            })
        }

        async fn register_host_identity_anchor(
            &self,
            anchor: &chain_sdk::HostIdentityAnchor,
        ) -> Result<chain_sdk::HostIdentityAnchorRegistration, chain_sdk::ChainSdkError> {
            *self.seen_anchor.lock().unwrap() = Some(anchor.clone());
            Ok(self.registration.clone())
        }
    }

    fn host_identity_anchor_body(host_id: &str) -> serde_json::Value {
        let nonce = "0".repeat(64);
        let hash = format!("blake2b:{}", "0".repeat(64));
        serde_json::json!({
            "claim": {
                "profile": "host.identity-anchor/v2",
                "host_key_binding": {
                    "profile": "host.key-binding/v2",
                    "host_id": host_id,
                    "issued_at": 100,
                    "valid_from": 100,
                    "valid_until": null,
                    "host_root_scheme": 1,
                    "host_fingerprint_provider": "test.provider",
                    "signature": []
                },
                "initial_authority_host_bindings": []
            },
            "host_proof": {
                "profile": "host.execution-proof/v2",
                "purpose": "host.identity-anchor",
                "payload_hash": hash,
                "host_id": host_id,
                "host_key_binding_hash": hash,
                "issued_at": 100,
                "nonce": nonce,
                "signature": []
            }
        })
    }

    fn attested_host_identity_status(
        host_id: &str,
        nonce: &str,
    ) -> chain_sdk::AttestedHostIdentityStatus {
        serde_json::from_value(serde_json::json!({
            "status_json": serde_json::json!({
                "profile": "host.identity-status/v2",
                "host_id": host_id,
                "host_key_binding_hash": "blake2b:test",
                "current_anchor_id": "anchor:host",
                "status": "active",
                "issued_at": 100,
                "valid_until": null
            }).to_string(),
            "proof": {
                "version": 1,
                "nonce": nonce,
                "attested_at": 100,
                "signer": "did:key:test",
                "signature": "00"
            }
        }))
        .unwrap()
    }

    fn host_identity_anchor_registration(
        anchor_id: &str,
        nonce: &str,
    ) -> chain_sdk::HostIdentityAnchorRegistration {
        serde_json::from_value(serde_json::json!({
            "anchor_id": anchor_id,
            "attested_anchor": {
                "anchor_json": "{}",
                "proof": {
                    "version": 1,
                    "nonce": nonce,
                    "attested_at": 100,
                    "signer": "did:key:test",
                    "signature": "00"
                }
            }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn host_identity_anchor_proxy_requires_address_host_binding() {
        let (db, mut state, _rx, dir) = probe_fixture("host-identity-proxy").await;
        let registration = host_identity_anchor_registration("anchor:host", "write-nonce");
        let source = Arc::new(HostIdentityProxySource {
            registration: registration.clone(),
            status: attested_host_identity_status(TEST_HOST, "unused"),
            seen_anchor: std::sync::Mutex::new(None),
            seen_status: std::sync::Mutex::new(None),
        });
        state.anchor_client = Some(source.clone());
        let router = probe_router(&state);
        let email = "host@x.test";
        let raw_key = "hostproxykey001";
        let system_id = "sys-host";
        let scopes = vec!["agent_admin".to_string()];
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            system_id,
            email,
            &store_hash(&crate::core::api::auth::sha256_hex(raw_key)),
            &raw_key[..8],
            &scopes,
            None,
            "agent_admin",
        ))
        .await
        .unwrap();
        db.commit_address_workspace_binding(
            "as-host",
            email,
            system_id,
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();

        let other_host = "did:key:z6MkpzDzXiYbJ5fQ4j5fayNxyd8KZ7cQPB5KoAsV4hgANd9e";
        let unauthorized = host_identity_anchor_body(other_host);
        let (status, body) = signed_post(
            router.clone(),
            raw_key,
            email,
            "/api/v1/host-identity-anchors",
            &unauthorized,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "host_identity_not_authorized");
        assert!(source.seen_anchor.lock().unwrap().is_none());

        let anchor = host_identity_anchor_body(TEST_HOST);
        let expected_anchor: chain_sdk::HostIdentityAnchor =
            serde_json::from_value(anchor.clone()).unwrap();
        let (status, body) = signed_post(
            router,
            raw_key,
            email,
            "/api/v1/host-identity-anchors",
            &anchor,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, serde_json::to_value(&registration).unwrap());
        let seen = source.seen_anchor.lock().unwrap().clone().unwrap();
        assert_eq!(seen, expected_anchor);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn host_identity_currentness_proxy_passes_through_attested_evidence() {
        let (_db, mut state, _rx, dir) = probe_fixture("host-identity-status").await;
        let nonce = "fresh-host-status";
        let expected = attested_host_identity_status(TEST_HOST, nonce);
        let source = Arc::new(HostIdentityProxySource {
            registration: host_identity_anchor_registration("anchor:host", "unused"),
            status: expected.clone(),
            seen_anchor: std::sync::Mutex::new(None),
            seen_status: std::sync::Mutex::new(None),
        });
        state.anchor_client = Some(source.clone());
        let uri = format!("/api/v1/hosts/{TEST_HOST}/identity-status?nonce={nonce}");
        let request = axum::http::Request::builder()
            .method("GET")
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(probe_router(&state), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, serde_json::to_value(&expected).unwrap());
        assert_eq!(
            source.seen_status.lock().unwrap().clone(),
            Some((TEST_HOST.to_string(), nonce.to_string()))
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn host_identity_anchor_proxy_rejects_revoked_initial_address_host_binding() {
        let (db, mut state, _rx, dir) = probe_fixture("host-identity-revoked-binding").await;
        let registration = host_identity_anchor_registration("anchor:host", "write-nonce");
        let source = Arc::new(HostIdentityProxySource {
            registration,
            status: attested_host_identity_status(TEST_HOST, "unused"),
            seen_anchor: std::sync::Mutex::new(None),
            seen_status: std::sync::Mutex::new(None),
        });
        state.anchor_client = Some(source.clone());
        let router = probe_router(&state);
        let email = "host@x.test";
        let raw_key = "hostbindingproxy001";
        let system_id = "sys-host-binding-proxy";
        let scopes = vec!["agent_admin".to_string()];
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            system_id,
            email,
            &store_hash(&crate::core::api::auth::sha256_hex(raw_key)),
            &raw_key[..8],
            &scopes,
            None,
            "agent_admin",
        ))
        .await
        .unwrap();
        db.commit_address_workspace_binding(
            "as-host-binding",
            email,
            system_id,
            TEST_HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();

        let binding = test_initial_address_host_binding(email);
        let issuer = binding.claims.issuer.clone();
        let binding_hash = binding.binding_hash().unwrap();
        let claims_json = serde_json::to_string(&binding.claims).unwrap();
        db.commit_address_host_binding(
            &binding_hash,
            email,
            TEST_HOST,
            &issuer,
            &claims_json,
            None,
        )
        .await
        .unwrap();
        let mut anchor = host_identity_anchor_body(TEST_HOST);
        anchor["claim"]["initial_authority_host_bindings"] = serde_json::json!([binding]);

        let (status, body) = signed_post(
            router.clone(),
            raw_key,
            email,
            "/api/v1/host-identity-anchors",
            &anchor,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(source.seen_anchor.lock().unwrap().is_some());
        source.seen_anchor.lock().unwrap().take();

        let replacement_hash = format!("blake2b:{}", "2".repeat(64));
        db.commit_address_host_binding(&replacement_hash, email, TEST_HOST, &issuer, "{}", None)
            .await
            .unwrap();
        let (status, body) = signed_post(
            router,
            raw_key,
            email,
            "/api/v1/host-identity-anchors",
            &anchor,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "address_host_binding_not_active");
        assert!(source.seen_anchor.lock().unwrap().is_none());
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn address_authority_info_is_unavailable_without_a_gateway_host() {
        let (_db, state, _rx, dir) = probe_fixture("address-authority-missing").await;
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/address-authority")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(probe_router(&state), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "address_authority_unavailable");
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(feature = "test-host-provider")]
    #[tokio::test]
    async fn address_authority_info_reports_the_gateway_host_and_issuer() {
        let (authority, _host_dir) =
            crate::core::host_authority::test_support::host_authority().await;
        let expected_issuer = authority
            .address_issuer_did()
            .expect("test issuer")
            .to_string();
        let expected_host = authority.host_ref();
        let (_db, mut state, _rx, dir) = probe_fixture("address-authority").await;
        let identity = authority.service_identity().expect("test service identity");
        let issuer = crate::core::profile::test_support::TestIssuer {
            identity: identity.clone(),
            service_id: identity.service_id.clone(),
            method: identity
                .issuer_verification_method
                .clone()
                .expect("test issuer method"),
            issuer_did: identity.issuer_did.clone().expect("test issuer did:key"),
        };
        let reader = crate::core::profile::test_support::FakeChainReader::new();
        crate::core::profile::test_support::install_current_issuer(&reader, &issuer);
        let runtime =
            crate::core::profile::test_support::runtime_with_fake((*_db).clone(), &issuer, reader);
        state.factories = state
            .factories
            .with_host_authority(authority)
            .with_profile_runtime(runtime);
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/address-authority")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(probe_router(&state), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["issuer"], expected_issuer);
        assert_eq!(
            body["issuer_host"],
            serde_json::to_value(&expected_host).unwrap()
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn address_host_binding_status_rejects_invalid_or_unknown_hashes() {
        let (_db, state, _rx, dir) = probe_fixture("address-host-binding-status").await;
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/address-host-bindings/not-a-hash/status")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(probe_router(&state), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "invalid_binding_hash");

        let hash = format!("blake2b:{}", "f".repeat(64));
        let request = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/api/v1/address-host-bindings/{hash}/status"))
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(probe_router(&state), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn admin_revoke_address_host_binding_requires_platform_scope() {
        let (db, state, _rx, dir) = probe_fixture("admin-host-binding-revoke").await;
        let router = probe_router(&state);
        let email = "adminbind@x.test";
        db.commit_address_workspace_binding(
            "as-admin",
            email,
            "sys-admin-binding",
            HOST,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        let hash = format!("blake2b:{}", "8".repeat(64));
        db.commit_address_host_binding(&hash, email, HOST, "did:key:test", "{}", None)
            .await
            .unwrap();
        let path = format!("/api/v1/admin/address-host-bindings/{hash}/revoke");

        let agent_key = "adminbindagent001";
        let agent_scopes = vec!["agent_admin".to_string()];
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "sys-admin-binding",
            email,
            &store_hash(&crate::core::api::auth::sha256_hex(agent_key)),
            &agent_key[..8],
            &agent_scopes,
            None,
            "agent_admin",
        ))
        .await
        .unwrap();
        let (status, _) = signed_post(
            router.clone(),
            agent_key,
            email,
            &path,
            &serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            db.get_address_host_binding(&hash)
                .await
                .unwrap()
                .unwrap()
                .state,
            "active"
        );

        let platform_key = "adminbindplatform001";
        let platform_scopes = vec!["platform".to_string()];
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "sys-platform",
            "",
            &store_hash(&crate::core::api::auth::sha256_hex(platform_key)),
            &platform_key[..8],
            &platform_scopes,
            None,
            "platform",
        ))
        .await
        .unwrap();
        let (status, body) = signed_post(
            router,
            platform_key,
            "sys-platform",
            &path,
            &serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["state"], "revoked");
        assert_eq!(
            db.get_address_host_binding(&hash)
                .await
                .unwrap()
                .unwrap()
                .state,
            "revoked"
        );
        assert!(db
            .get_address_workspace_binding(email)
            .await
            .unwrap()
            .unwrap()
            .is_active_at(chrono::Utc::now()));
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(feature = "test-host-provider")]
    #[tokio::test]
    async fn address_host_binding_offer_issue_and_status_follow_workspace_lifecycle() {
        use crate::core::api::address_host_binding::AddressHostBindingOffer;
        use chain_sdk::did_sdk::host::accept_principal_host_binding;

        let (authority, _gateway_host_dir) =
            crate::core::host_authority::test_support::host_authority().await;
        let (client, _client_host_dir) =
            crate::core::host_authority::test_support::host_context().await;
        let expected_issuer = authority
            .address_issuer_did()
            .expect("test issuer")
            .to_string();
        let expected_host = authority.host_ref();
        let (db, mut state, _rx, dir) = probe_fixture("address-host-binding-flow").await;
        state.factories = state.factories.with_host_authority(authority);
        let router = probe_router(&state);
        let email = "hostbinding@x.test";
        let raw_key = "hostbindingkey001";
        let system_id = "sys-host-binding";
        let scopes = vec!["agent_admin".to_string()];
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            system_id,
            email,
            &store_hash(&crate::core::api::auth::sha256_hex(raw_key)),
            &raw_key[..8],
            &scopes,
            None,
            "agent_admin",
        ))
        .await
        .unwrap();
        let client_host_id = client.host_id().to_string();
        db.commit_address_workspace_binding(
            "as-host-binding",
            email,
            system_id,
            &client_host_id,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();

        let offer_body = serde_json::json!({
            "host_id": &client_host_id,
            "initial_host_key_binding_hash": client.current_host_key_binding().binding_hash(),
        });
        let wrong_offer = serde_json::json!({
            "host_id": HOST,
            "initial_host_key_binding_hash": client.current_host_key_binding().binding_hash(),
        });
        let (status, body) = signed_post(
            router.clone(),
            raw_key,
            email,
            "/api/v1/address-host-bindings/offer",
            &wrong_offer,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "address_host_binding_not_authorized");

        let (status, offer_json) = signed_post(
            router.clone(),
            raw_key,
            email,
            "/api/v1/address-host-bindings/offer",
            &offer_body,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{offer_json}");
        let offer: AddressHostBindingOffer = serde_json::from_value(offer_json).unwrap();
        assert_eq!(offer.claims.issuer, expected_issuer);
        assert_eq!(offer.claims.issuer_host, expected_host);
        assert_eq!(offer.claims.subject_id, email);

        let acceptance = accept_principal_host_binding(&client, &offer.claims).unwrap();
        let issue_body = serde_json::json!({
            "claims": &offer.claims,
            "host_acceptance": &acceptance,
        });
        let (status, issued_json) = signed_post(
            router,
            raw_key,
            email,
            "/api/v1/address-host-bindings",
            &issue_body,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{issued_json}");
        let issued: chain_sdk::did_sdk::host::PrincipalHostBinding =
            serde_json::from_value(issued_json).unwrap();
        assert_eq!(issued.claims, offer.claims);
        let input = issued.claims.signing_input().unwrap();
        issued.verify_did_key_authority_signature(&input).unwrap();
        issued.issuer_host_proof.verify_payload(&input).unwrap();
        issued.host_acceptance.verify_payload(&input).unwrap();
        let binding_hash = issued.binding_hash().unwrap();

        let status_uri = format!("/api/v1/address-host-bindings/{binding_hash}/status");
        let request = axum::http::Request::builder()
            .method("GET")
            .uri(status_uri)
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(probe_router(&state), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["state"], "active");
        assert_eq!(body["binding_hash"], binding_hash);

        db.release_address_workspace_binding(
            "as-host-binding",
            email,
            &client_host_id,
            &"a".repeat(64),
        )
        .await
        .unwrap();
        let request = axum::http::Request::builder()
            .method("GET")
            .uri(format!(
                "/api/v1/address-host-bindings/{binding_hash}/status"
            ))
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(probe_router(&state), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["state"], "revoked");

        db.commit_address_workspace_binding(
            "as-host-binding",
            email,
            system_id,
            &client_host_id,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        let (status, body) = signed_post(
            probe_router(&state),
            raw_key,
            email,
            "/api/v1/address-host-bindings",
            &issue_body,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "address_host_binding_revoked");

        let new_validity = (chrono::Utc::now() + chrono::Duration::days(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        db.commit_address_workspace_binding(
            "as-host-binding",
            email,
            system_id,
            &client_host_id,
            &"a".repeat(64),
            Some(&new_validity),
            false,
        )
        .await
        .unwrap();
        let (status, body) = signed_post(
            probe_router(&state),
            raw_key,
            email,
            "/api/v1/address-host-bindings",
            &issue_body,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "address_host_binding_stale");
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(feature = "test-host-provider")]
    #[tokio::test]
    async fn gateway_host_enrollment_issues_service_binding_and_registers_anchor() {
        let (target_authority, target_dir) =
            crate::core::host_authority::test_support::host_authority().await;
        let target_host_id = target_authority.host_context().host_id().to_string();
        let (authority_host, authority_dir) =
            crate::core::host_authority::test_support::host_context().await;
        let authority_seed = [0x62; 32];
        let signing = chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(
            &authority_seed,
        );
        let authority_issuer_did =
            chain_sdk::keyvault_core::crypto::encode_did_key(&signing.verifying_key().to_bytes());
        let registration = host_identity_anchor_registration("anchor:gateway-host", "write-nonce");
        let source = Arc::new(GatewayHostBindingEnrollmentSource {
            authority_host,
            authority_seed,
            authority_issuer_did: authority_issuer_did.clone(),
            service_id: "did:web:gateway.example.com".into(),
            registration: registration.clone(),
            seen_anchor: std::sync::Mutex::new(None),
        });
        let (db, mut state, _rx, dir) = probe_fixture("gateway-host-enrollment").await;
        state.factories = state.factories.with_host_authority(target_authority);
        state.anchor_client = Some(source.clone());
        state.config.chain_anchor.enabled = true;
        state.config.chain_anchor.service_id = "did:web:gateway.example.com".into();

        let platform_key = "gatewayenrollplat001";
        let scopes = vec!["platform".to_string()];
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "sys-platform",
            "",
            &store_hash(&crate::core::api::auth::sha256_hex(platform_key)),
            &platform_key[..8],
            &scopes,
            None,
            "platform",
        ))
        .await
        .unwrap();
        let system_key = "gatewayenrollsystem01";
        let system_scopes = vec!["system".to_string()];
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "sys-system",
            "",
            &store_hash(&crate::core::api::auth::sha256_hex(system_key)),
            &system_key[..8],
            &system_scopes,
            None,
            "platform",
        ))
        .await
        .unwrap();
        let (status, _) = signed_post(
            probe_router(&state),
            system_key,
            "sys-system",
            "/api/v1/admin/host-identity/anchor",
            &serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, body) = signed_post(
            probe_router(&state),
            platform_key,
            "sys-platform",
            "/api/v1/admin/host-identity/anchor",
            &serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(
            body["registration"],
            serde_json::to_value(&registration).unwrap()
        );
        let anchor: chain_sdk::HostIdentityAnchor =
            serde_json::from_value(body["host_identity_anchor"].clone()).unwrap();
        assert_eq!(anchor.claim.host_key_binding.host_id, target_host_id);
        assert_eq!(anchor.claim.initial_authority_host_bindings.len(), 1);
        let binding = &anchor.claim.initial_authority_host_bindings[0];
        assert_eq!(binding.claims.subject_kind, "service");
        assert_eq!(binding.claims.subject_id, "did:web:gateway.example.com");
        assert!(binding.host_acceptance_matches_initial_hkb());
        assert_eq!(source.seen_anchor.lock().unwrap().clone().unwrap(), anchor);

        drop(state);
        std::fs::remove_dir_all(dir).ok();
        drop(target_dir);
        drop(authority_dir);
    }
    #[cfg(feature = "test-host-provider")]
    #[tokio::test]
    async fn address_host_binding_currentness_checks_the_gateway_host_key() {
        use crate::core::api::address_host_binding::verify_address_host_binding_current;
        let (db, mut state, _rx, _dir) = probe_fixture("address-hostbinding-currentness").await;
        let (authority, _authority_home) =
            crate::core::host_authority::test_support::host_authority().await;
        state.factories = state.factories.with_host_authority(authority.clone());
        let host = authority.host_context();
        let hkb = host.current_host_key_binding();
        let email = "current@x.test";
        let claims_json = serde_json::to_string(&HostBindingClaims {
            issuer: VALID_DID_KEY.into(),
            subject_kind: "address".into(),
            subject_id: email.into(),
            host_id: hkb.host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 100,
            valid_until: None,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: hkb.binding_hash(),
            issuer_host: HostRef {
                host_id: hkb.host_id.clone(),
                host_key_binding_hash: hkb.binding_hash(),
            },
        })
        .unwrap();
        db.commit_address_workspace_binding(
            "as-current",
            email,
            "sys-current",
            &hkb.host_id,
            &"a".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        db.commit_address_host_binding(
            &format!("blake2b:{}", "9".repeat(64)),
            email,
            &hkb.host_id,
            VALID_DID_KEY,
            &claims_json,
            None,
        )
        .await
        .unwrap();
        let record = db
            .get_active_address_host_binding(email, chrono::Utc::now())
            .await
            .unwrap()
            .unwrap();
        verify_address_host_binding_current(&state, &record)
            .await
            .unwrap();

        let mut stale = HostBindingClaims {
            issuer: VALID_DID_KEY.into(),
            subject_kind: "address".into(),
            subject_id: email.into(),
            host_id: hkb.host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 100,
            valid_until: None,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: format!("blake2b:{}", "f".repeat(64)),
            issuer_host: HostRef {
                host_id: hkb.host_id.clone(),
                host_key_binding_hash: hkb.binding_hash(),
            },
        };
        stale.initial_host_key_binding_hash = format!("blake2b:{}", "f".repeat(64));
        db.commit_address_host_binding(
            &format!("blake2b:{}", "a".repeat(64)),
            email,
            &hkb.host_id,
            VALID_DID_KEY,
            &serde_json::to_string(&stale).unwrap(),
            None,
        )
        .await
        .unwrap();
        let record = db
            .get_active_address_host_binding(email, chrono::Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert!(verify_address_host_binding_current(&state, &record)
            .await
            .is_err());
    }
    #[cfg(feature = "test-host-provider")]
    #[tokio::test]
    async fn address_host_binding_currentness_rejects_untrusted_chain_owner_status() {
        use crate::core::api::address_host_binding::verify_address_host_binding_current;
        let (db, mut state, _rx, _dir) = probe_fixture("address-hostbinding-chainowner").await;
        let (authority, _authority_home) =
            crate::core::host_authority::test_support::host_authority().await;
        state.factories = state.factories.with_host_authority(authority.clone());
        let host = authority.host_context();
        let hkb = host.current_host_key_binding();
        let email = "chainowner@x.test";
        let claims_json = serde_json::to_string(&HostBindingClaims {
            issuer: VALID_DID_KEY.into(),
            subject_kind: "address".into(),
            subject_id: email.into(),
            host_id: hkb.host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 100,
            valid_until: None,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: hkb.binding_hash(),
            issuer_host: HostRef {
                host_id: hkb.host_id.clone(),
                host_key_binding_hash: hkb.binding_hash(),
            },
        })
        .unwrap();
        db.commit_address_workspace_binding(
            "as-chainowner",
            email,
            "sys-chainowner",
            &hkb.host_id,
            &"b".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        db.commit_address_host_binding(
            &format!("blake2b:{}", "c".repeat(64)),
            email,
            &hkb.host_id,
            VALID_DID_KEY,
            &claims_json,
            None,
        )
        .await
        .unwrap();
        let record = db
            .get_active_address_host_binding(email, chrono::Utc::now())
            .await
            .unwrap()
            .unwrap();
        state.config.chain_anchor.enabled = true;
        let source = Arc::new(HostIdentityProxySource {
            registration: host_identity_anchor_registration("anchor:host", "write-nonce"),
            status: attested_host_identity_status(&hkb.host_id, "stub-nonce"),
            seen_anchor: std::sync::Mutex::new(None),
            seen_status: std::sync::Mutex::new(None),
        });
        state.anchor_client = Some(source);
        assert!(verify_address_host_binding_current(&state, &record)
            .await
            .is_err());
    }
    #[tokio::test]
    async fn address_host_bindings_survive_database_backup_restore() {
        let (db, state, _rx, dir) = probe_fixture("address-hostbinding-backup").await;
        let email = "backup@x.test";
        let host_id = "did:key:z6MkiYzaRWHNDFhHMPtedraaJCCAyfx7gPFmNqnWuaa3rWqK";
        db.commit_address_workspace_binding(
            "as-backup",
            email,
            "sys-backup",
            host_id,
            &"d".repeat(64),
            None,
            false,
        )
        .await
        .unwrap();
        db.commit_address_host_binding(
            &format!("blake2b:{}", "e".repeat(64)),
            email,
            host_id,
            VALID_DID_KEY,
            "{}",
            None,
        )
        .await
        .unwrap();
        let before = db
            .get_active_address_host_binding(email, chrono::Utc::now())
            .await
            .unwrap()
            .unwrap();
        drop(state);
        drop(db);
        let backup = dir.join("backup.db");
        std::fs::copy(dir.join("aimail.db"), &backup).unwrap();
        let restored = Database::open(&backup, 4, None).unwrap();
        let after = restored
            .get_active_address_host_binding(email, chrono::Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.binding_hash, before.binding_hash);
        assert_eq!(after.host_id, before.host_id);
        assert_eq!(after.email_address, before.email_address);
    }
    fn fill_manifest_pattern(pattern: &str) -> String {
        pattern
            .split('/')
            .map(|seg| {
                if seg.starts_with('{') && seg.ends_with('}') {
                    "x"
                } else {
                    seg
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    #[tokio::test]
    async fn every_manifest_path_is_mounted() {
        let (_db, state, _rx, dir) = probe_fixture("manifest-mounted").await;
        let router = probe_router(&state).merge(
            crate::core::api::activation::base_activation_router(state.clone()),
        );
        let mut paths = std::collections::BTreeSet::new();
        for spec in crate::core::api::route_manifest::ROUTES {
            paths.insert(spec.pattern);
        }
        for pattern in paths {
            let path = fill_manifest_pattern(pattern);
            let request = axum::http::Request::builder()
                .method("PATCH")
                .uri(&path)
                .body(axum::body::Body::empty())
                .unwrap();
            let response = tower::ServiceExt::oneshot(router.clone(), request)
                .await
                .unwrap();
            assert_ne!(
                response.status(),
                StatusCode::NOT_FOUND,
                "manifest path is not mounted: {pattern}"
            );
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn new_manifest_methods_are_mounted() {
        let (_db, state, _rx, dir) = probe_fixture("manifest-new-methods").await;
        let router = probe_router(&state);
        for spec in crate::core::api::route_manifest::ROUTES {
            let is_new = spec.pattern.contains("client-host-bindings")
                || spec.pattern.contains("host-sessions")
                || spec.pattern.contains("address-evidence")
                || spec.pattern.contains("host-retirements")
                || spec.pattern.contains("internal-addresses");
            if !is_new {
                continue;
            }
            let request = axum::http::Request::builder()
                .method(spec.method)
                .uri(fill_manifest_pattern(spec.pattern))
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .unwrap();
            let response = tower::ServiceExt::oneshot(router.clone(), request)
                .await
                .unwrap();
            assert!(
                response.status() != StatusCode::NOT_FOUND
                    && response.status() != StatusCode::METHOD_NOT_ALLOWED,
                "new frozen route is not mounted: {} {} ({})",
                spec.method,
                spec.pattern,
                response.status()
            );
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn every_frozen_manifest_method_is_mounted_on_the_actual_router() {
        let (_db, state, _rx, dir) = probe_fixture("manifest-exact-methods").await;
        // Mirror the production composition: create_router + activation merge + manifest guard.
        let router = probe_router(&state).merge(
            crate::core::api::activation::base_activation_router(state.clone()),
        );
        for spec in crate::core::api::route_manifest::ROUTES {
            let path = fill_manifest_pattern(spec.pattern);
            let request = axum::http::Request::builder()
                .method(spec.method)
                .uri(&path)
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .unwrap();
            let response = tower::ServiceExt::oneshot(router.clone(), request)
                .await
                .unwrap();
            let status = response.status();
            assert_ne!(
                status,
                StatusCode::METHOD_NOT_ALLOWED,
                "manifest method is not mounted on the actual router: {} {}",
                spec.method,
                spec.pattern
            );
            if status == StatusCode::NOT_FOUND {
                // A mounted handler may legitimately return 404 for the synthetic target.
                // Axum's unmounted-route fallback has an empty body, whereas every Gateway
                // handler error is the JSON ErrorResponse shape.
                let content_type = response
                    .headers()
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                assert!(
                    content_type.starts_with("application/json") && !bytes.is_empty(),
                    "manifest path is not mounted on the actual router: {} {} (framework 404)",
                    spec.method,
                    spec.pattern
                );
            }
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn unlisted_hook_route_is_default_denied_before_legacy_auth() {
        struct LeakHook;
        impl crate::core::strategy::RouterHook for LeakHook {
            fn mount(&self, router: axum::Router) -> axum::Router {
                router.route(
                    "/api/v1/unlisted-route-for-test",
                    axum::routing::get(|| async { "leak" }),
                )
            }
        }
        let (_db, state, _rx, dir) = probe_fixture("manifest-unlisted").await;
        let hook: Arc<dyn crate::core::strategy::RouterHook> = Arc::new(LeakHook);
        let router = super::create_router(state, hook, None, None, None, None);
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/unlisted-route-for-test")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(router, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn mailbox_reset_requires_completed_old_cleanup_and_records_old_owner() {
        let (db, mut state, _rx, dir) = probe_fixture("mailbox-reset-old-owner").await;
        let issuer = crate::core::profile::test_support::test_issuer().await;
        let reader = crate::core::profile::test_support::FakeChainReader::new();
        let runtime =
            crate::core::profile::test_support::runtime_with_fake((*db).clone(), &issuer, reader);
        state.factories = state.factories.with_profile_runtime(runtime.clone());
        let address = "oldowner-reset@x.test";
        let host = "did:key:z6MkhQ9TneXAmiZkCMegvp2ZNxAzbhnLFCjpTqCrvXxYRmJf";
        let now = crate::core::profile::chain::unix_now() as i64;
        db.call_tx(move |tx| {
            tx.execute(
                "INSERT INTO address_workspace_binding
                    (email_address, system_id, holder_host_id, workspace_binding, mapping_version,
                     state, valid_until, welcome_state, welcome_ready, owner_host_id,
                     quarantine_owner_host_id, mailbox_generation, mailbox_state,
                     mailbox_reset_required, created_at, updated_at)
                 VALUES (?1,'sys1','did:key:holder','00',1,'active',NULL,'cancelled',0,
                         NULL,?2,2,'quarantined',1,'now','now')",
                rusqlite::params![address, host],
            )?;
            tx.execute(
                "INSERT INTO aimail_client_addresses
                    (address, aimail_client_id, system_id, host_id, owner_host_id,
                     mailbox_generation, client_host_binding_id)
                 VALUES (?1,'old-owner-member','sys1','did:key:holder',?2,2,NULL)",
                rusqlite::params![address, host],
            )?;
            tx.execute(
                "INSERT INTO host_retirements
                    (host_id, retirement_id, retired_at, hia_id, hia_state, attestation_state,
                     fence_state_version, fence_audit_id, host_key_binding_hash,
                     first_fenced_at, updated_at)
                 VALUES (?1,'ret-old',1,'hia-old','retired','verified',1,1,'blake2b:h',1,1)",
                rusqlite::params![host],
            )?;
            tx.execute(
                "INSERT INTO host_cleanup_jobs
                    (host_id, state, phase, attempts, mailbox_reset_required, created_at,
                     updated_at, completed_at)
                 VALUES (?1,'blocked','mailbox_quarantine',1,1,?2,?2,NULL)",
                rusqlite::params![host, now],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        let principal = crate::core::authz::Principal {
            id: Some(77),
            system_id: "sys1".to_string(),
            email_address: String::new(),
            key_prefix: "platform".to_string(),
            scopes: vec!["platform".to_string()],
            category: "platform".to_string(),
            scheme: crate::core::authz::AuthScheme::Hmac,
            owner_host_id: None,
            mailbox_generation: None,
        };
        let make_body = || {
            axum::body::Bytes::from(
                serde_json::json!({
                    "reason": "old host cleanup verified",
                    "expected_generation": 2
                })
                .to_string(),
            )
        };
        let blocked = crate::core::api::profile_admin::reset_mailbox(
            axum::extract::State(state.clone()),
            principal.clone(),
            axum::extract::Path(address.to_string()),
            make_body(),
        )
        .await
        .expect_err("reset gate must reject incomplete old cleanup");
        assert_eq!(blocked.code, "mailbox_cleanup_incomplete");
        db.call_tx({
            let host = host.to_string();
            move |tx| {
                tx.execute(
                    "UPDATE host_cleanup_jobs
                     SET state='completed', phase='done', completed_at=?2
                     WHERE host_id=?1",
                    rusqlite::params![host, now],
                )?;
                Ok(())
            }
        })
        .await
        .unwrap();
        let result = crate::core::api::profile_admin::reset_mailbox(
            axum::extract::State(state.clone()),
            principal,
            axum::extract::Path(address.to_string()),
            make_body(),
        )
        .await
        .expect("completed old cleanup permits reset");
        assert_eq!(result.0["mailbox_generation"], 3);
        assert_eq!(result.0["owner_host_id"], serde_json::Value::Null);
        assert_eq!(result.0["quarantine_owner_host_id"], host);
        let (old_owner, new_owner, old_generation, new_generation): (
            Option<String>,
            Option<String>,
            i64,
            i64,
        ) = db
            .call({
                let address = address.to_string();
                move |conn| {
                    Ok(conn.query_row(
                        "SELECT old_owner_host_id, new_owner_host_id, old_generation, new_generation
                         FROM mailbox_reset_events WHERE address=?1 ORDER BY id DESC LIMIT 1",
                        rusqlite::params![address],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )?)
                }
            })
            .await
            .unwrap();
        assert_eq!(old_owner.as_deref(), Some(host));
        assert_eq!(new_owner, None);
        assert_eq!((old_generation, new_generation), (2, 3));
        let (stale_owner, pending_reset_owner): (Option<String>, Option<String>) = db
            .call({
                let address = address.to_string();
                move |conn| {
                    Ok(conn.query_row(
                        "SELECT owner_host_id, quarantine_owner_host_id
                         FROM address_workspace_binding WHERE email_address=?1",
                        rusqlite::params![address],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?)
                }
            })
            .await
            .unwrap();
        assert_eq!(stale_owner, None);
        assert_eq!(pending_reset_owner.as_deref(), Some(host));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn host_session_whitelist_write_must_target_the_resolved_owner_address() {
        let (_db, state, _rx, dir) = probe_fixture("whitelist-owner-address").await;
        let principal = crate::core::authz::Principal {
            id: None,
            system_id: "sys1".to_string(),
            email_address: "owner@x.test".to_string(),
            key_prefix: "session".to_string(),
            scopes: vec!["agent".to_string(), "whitelists.write".to_string()],
            category: "agent".to_string(),
            scheme: crate::core::authz::AuthScheme::HostSession,
            owner_host_id: Some("did:key:owner".to_string()),
            mailbox_generation: Some(1),
        };
        let error = super::create_whitelist(
            axum::extract::State(state),
            principal,
            axum::Json(crate::core::api::types::CreateWhitelistRequest {
                system_id: "sys1".to_string(),
                domain_addr: "other@x.test".to_string(),
                direction: "from".to_string(),
                value: "sender@y.test".to_string(),
                description: None,
            }),
        )
        .await
        .expect_err("cross-owner whitelist write must be refused");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert_eq!(error.1 .0.error, "owner_address_mismatch");
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn host_session_issue_rejects_client_binding_from_retired_authority() {
        let (_db, mut state, _rx, dir) = probe_fixture("session-retired-issuer").await;
        let issuer = crate::core::profile::test_support::test_issuer().await;
        let reader = crate::core::profile::test_support::FakeChainReader::new();
        crate::core::profile::test_support::install_current_issuer(&reader, &issuer);
        let runtime = crate::core::profile::test_support::runtime_with_fake(
            (*_db).clone(),
            &issuer,
            reader.clone(),
        );
        state.factories = state.factories.with_profile_runtime(runtime.clone());
        let seed = [0x5au8; 32];
        let host_hkb = crate::core::profile::test_support::hkb(&seed);
        let host = host_hkb.host_id.clone();
        let hkb_hash = host_hkb.binding_hash();
        let hia = crate::core::profile::test_support::hia_id();
        reader.set_lifecycle(crate::core::profile::test_support::active_lifecycle(
            &host, &hkb_hash, &hia,
        ));
        let now = crate::core::profile::chain::unix_now() as i64;
        let binding_id = "retired-authority-binding";
        state
            .factories
            .email
            .env_factory
            .db
            .call_tx({
                let host = host.clone();
                let hkb_hash = hkb_hash.clone();
                let hia = hia.clone();
                let service_id = issuer.service_id.clone();
                move |tx| {
                    tx.execute(
                        "INSERT INTO client_host_bindings
                            (binding_id, profile, gateway_service_id, issuer, client_did,
                             owner_host_id, host_key_binding_hash, hia_id, purpose, scopes_json,
                             nonce, issued_at, valid_from, valid_until, state, object_json,
                             signature)
                         VALUES (?1,'aimail.client-host-binding/v1',?2,'did:key:retiredissuer',
                                 ?3,?3,?4,?5,'aimail.gateway-internal-client/v1',
                                 '[\"mail.pull\"]','n',1,1,?6,'active','{}','00')",
                        rusqlite::params![binding_id, service_id, host, hkb_hash, hia, now + 3600],
                    )?;
                    Ok(())
                }
            })
            .await
            .unwrap();
        let dummy = crate::core::profile::test_support::host_proof(&seed, &host_hkb, "x", b"x");
        let mut request = crate::core::profile::types::HostSessionIssueRequest {
            client_host_binding_id: binding_id.to_string(),
            subject_did: host.clone(),
            scopes: vec!["mail.pull".to_string()],
            ttl_secs: None,
            host_key_binding: host_hkb.clone(),
            host_execution_proof: dummy,
        };
        let mut payload_value = serde_json::to_value(&request).unwrap();
        if let Some(object) = payload_value.as_object_mut() {
            object.remove("host_key_binding");
            object.remove("host_execution_proof");
        }
        let payload = crate::core::profile::types::signing_input(
            crate::core::profile::types::HOST_SESSION_ISSUE_PURPOSE,
            &payload_value,
        )
        .unwrap();
        request.host_execution_proof = crate::core::profile::test_support::host_proof(
            &seed,
            &host_hkb,
            crate::core::profile::types::HOST_SESSION_ISSUE_PURPOSE,
            &payload,
        );
        let error = crate::core::api::profile_host::issue_host_session(
            axum::extract::State(state),
            crate::core::api::profile_host::ClosedJson(request),
        )
        .await
        .expect_err("retired issuer binding must not mint a session");
        assert_eq!(error.code, "authority_key_retired");
        let binding_state: String = _db
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT state FROM client_host_bindings WHERE binding_id=?1",
                    rusqlite::params![binding_id],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(binding_state, "revoked");
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn admin_poll_and_rescan_audit_actual_operator_and_reason() {
        let (_db, mut state, _rx, dir) = probe_fixture("admin-poll-audit").await;
        let issuer = crate::core::profile::test_support::test_issuer().await;
        let reader = crate::core::profile::test_support::FakeChainReader::new();
        crate::core::profile::test_support::install_current_issuer(&reader, &issuer);
        let runtime =
            crate::core::profile::test_support::runtime_with_fake((*_db).clone(), &issuer, reader);
        state.factories = state.factories.with_profile_runtime(runtime.clone());
        let host = crate::core::profile::test_support::hkb(&[0x61u8; 32]).host_id;
        let principal = crate::core::authz::Principal {
            id: Some(88),
            system_id: String::new(),
            email_address: String::new(),
            key_prefix: "platform".to_string(),
            scopes: vec!["platform".to_string()],
            category: "platform".to_string(),
            scheme: crate::core::authz::AuthScheme::Hmac,
            owner_host_id: None,
            mailbox_generation: None,
        };
        let poll = crate::core::api::profile_admin::poll_host_retirements(
            axum::extract::State(state.clone()),
            principal.clone(),
            axum::body::Bytes::from(
                serde_json::json!({"host_id": host.clone(), "reason": "operator poll"}).to_string(),
            ),
        )
        .await
        .expect("poll request accepted");
        assert_eq!(poll.0, StatusCode::ACCEPTED);
        let rescan = crate::core::api::profile_admin::rescan_host_cleanup(
            axum::extract::State(state),
            principal,
            axum::body::Bytes::from(serde_json::json!({"reason": "operator rescan"}).to_string()),
        )
        .await
        .expect("rescan request accepted");
        assert_eq!(rescan.0, StatusCode::ACCEPTED);
        let rows: Vec<(String, String, String, String, String)> = _db
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT host_id, event, actor_kind, actor, detail_json
                     FROM host_retirement_audit
                     WHERE event IN ('admin_host_poll_requested','admin_cleanup_rescan_requested')
                     ORDER BY id ASC",
                )?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, host);
        assert_eq!(rows[0].1, "admin_host_poll_requested");
        assert_eq!(
            (rows[0].2.as_str(), rows[0].3.as_str()),
            ("admin", "api-key:88")
        );
        let detail: serde_json::Value = serde_json::from_str(&rows[0].4).unwrap();
        assert_eq!(detail["reason"], "operator poll");
        assert_eq!(rows[1].0, "*");
        assert_eq!(rows[1].1, "admin_cleanup_rescan_requested");
        assert_eq!(
            (rows[1].2.as_str(), rows[1].3.as_str()),
            ("admin", "api-key:88")
        );
        let detail: serde_json::Value = serde_json::from_str(&rows[1].4).unwrap();
        assert_eq!(detail["reason"], "operator rescan");
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(feature = "test-host-provider")]
    #[tokio::test]
    async fn address_authority_info_rejects_an_issuer_that_is_not_current() {
        let (authority, _host_dir) =
            crate::core::host_authority::test_support::host_authority().await;
        let identity = authority.service_identity().expect("test service identity");
        let issuer = crate::core::profile::test_support::TestIssuer {
            identity: identity.clone(),
            service_id: identity.service_id.clone(),
            method: identity
                .issuer_verification_method
                .clone()
                .expect("test issuer method"),
            issuer_did: identity.issuer_did.clone().expect("test issuer"),
        };
        // Deliberately do not install a current registry/issuer classification.
        let reader = crate::core::profile::test_support::FakeChainReader::new();
        let (_db, mut state, _rx, dir) = probe_fixture("address-authority-not-current").await;
        let runtime =
            crate::core::profile::test_support::runtime_with_fake((*_db).clone(), &issuer, reader);
        state.factories = state
            .factories
            .with_host_authority(authority)
            .with_profile_runtime(runtime);
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/address-authority")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(probe_router(&state), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_ne!(body["error"], "address_authority_unavailable");
        std::fs::remove_dir_all(dir).ok();
    }
}
