//! Authentication middleware and scope guard utilities.

use axum::{
    body::Body,
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Json, Response},
};
use futures_util::StreamExt;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::api::route_manifest::{pc_spec, PcTarget};
use crate::core::api::types::ErrorResponse;
use crate::core::authz::{Credential, Principal};
use crate::core::factory::EnvFactory;
use crate::core::profile::client_authority::HOST_SESSION_HEADER;
use crate::core::profile::types::ProfileError;
use crate::core::scope::Scope;
use crate::core::storage::ApiKeyRecord;

/// Authenticated AIMail Client identity for the client pull surface.
#[derive(Debug, Clone)]
pub struct ClientPrincipal {
    pub client_id: String,
}

/// Raw request body retained by the client middleware for route-level decisions that must
/// re-verify a platform admin signature over the exact bytes (multi-system Client Rebind).
#[derive(Debug, Clone)]
pub struct ClientRequestBytes(pub std::sync::Arc<Vec<u8>>);

// ── AuthLayer Middleware ──

/// D9: default freshness window for `X-Api-Timestamp` (±120 s). Configurable
/// via `[api] signature_window_secs`; client and server clocks must agree
/// within ±window (keep both NTP-synchronized, or every request 401s).
pub const DEFAULT_SIGNATURE_WINDOW_MS: u64 = 120_000;
/// D6: body cap for regular (JSON) API routes — 1 MB. The auth layer streams
/// the body (incremental SHA-256) and stops at the cap, so memory per request
/// is bounded by the route's cap instead of the previous fixed 30 MB whole-body
/// buffer.
pub const REGULAR_API_BODY_CAP: u64 = 1024 * 1024;

/// D6: per-route body caps for the auth layer's streaming read.
#[derive(Debug, Clone, Copy)]
pub struct BodyCaps {
    /// Regular JSON API routes (default 1 MB).
    pub regular: u64,
    /// Attachment upload endpoint (configured: attachment_max_size + 1 MB
    /// margin for MIME framing).
    pub attachment: u64,
}

impl BodyCaps {
    /// Cap for a request path: only the upload endpoint may exceed the
    /// regular cap (its multipart body carries the file bytes).
    pub fn for_path(&self, path: &str) -> u64 {
        if path.starts_with("/api/v1/upload") {
            self.attachment
        } else {
            self.regular
        }
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// D9: a signed timestamp is outside the freshness window when its
/// distance from now exceeds ±window_ms. Pure (testable without a factory).
pub(crate) fn window_expired(ts_ms: u64, now_ms: u64, window_ms: u64) -> bool {
    ts_ms.abs_diff(now_ms) > window_ms
}

fn unauthorized(err: &str) -> Response {
    let err_body = serde_json::to_string(&ErrorResponse {
        error: err.to_string(),
        detail: None,
    })
    .unwrap_or_default();
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("Content-Type", "application/json")
        .body(Body::from(err_body))
        .unwrap()
}

/// Address expiry written by activation (`domain_addr_meta.expires_at`).
/// Malformed values are treated as not expired, matching the activation-code
/// clock helper; writers always produce RFC3339 millis.
pub(crate) fn address_expiry_passed(expires_at: Option<&str>) -> bool {
    let Some(raw) = expires_at else {
        return false;
    };
    match chrono::DateTime::parse_from_rfc3339(raw) {
        Ok(t) => t.with_timezone(&chrono::Utc) <= chrono::Utc::now(),
        Err(_) => false,
    }
}

/// Canonical v1 API signature base string:
/// `METHOD\npath_and_query\ntimestamp\nsha256_hex(body)` (no trailing newline).
///
/// **Single implementation**: every request path (inline middleware and the pull
/// intercept) must call it; no re-implementations (on 2026-09-22 a second copy
/// missed one spot of a sealing refactor and the agent's own pull stopped working).
pub fn signature_base(method: &str, path: &str, timestamp: &str, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    let body_hash = hex::encode(hasher.finalize());
    format!("{method}\n{path}\n{timestamp}\n{body_hash}")
}

/// Compute the v1 API request signature (spec: docs/API-SIGNATURE-PROTOCOL.md).
///
/// `sig = hex(HMAC-SHA256(key = key_hash bytes, msg = signature_base bytes))`
///
/// `key_hash` is `sha256(raw_key)` — the value stored in `api_keys.key_hash`.
/// Clients derive it offline from the raw key, so the raw key never crosses
/// the wire.
pub fn compute_api_signature(
    key_hash: &str,
    method: &str,
    path: &str,
    timestamp: &str,
    body: &[u8],
) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key_hash.as_bytes()).expect("HMAC can take key of any size");
    mac.update(signature_base(method, path, timestamp, body).as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Request signature verification: **single implementation** (shared by the inline
/// middleware and the pull intercept; no re-implementations).
///
/// Iterate candidate records: stored material may be sealed (`v1:`) => first unseal it via `seal::signing_material` back to
/// `sha256(raw_key)`, then compare against `signature_base(...)` with a constant-time HMAC; on a hit return that record
/// (including scopes/category, for the caller's authorization decision). A failed unseal only skips that candidate => final 401 (fail closed).
pub fn verify_request_signature(
    candidates: &[crate::core::storage::ApiKeyRecord],
    method: &str,
    path: &str,
    timestamp: &str,
    body: &[u8],
    provided_sig: &[u8],
) -> Option<crate::core::storage::ApiKeyRecord> {
    let base = signature_base(method, path, timestamp, body);
    for rec in candidates.iter() {
        let material = match crate::core::api::seal::signing_material_env(&rec.key_hash) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(
                    operation = "sealed_credential_open_failed",
                    error = %e,
                    key_prefix = %rec.key_prefix,
                    "skipping candidate key"
                );
                continue;
            }
        };
        let mut mac = match Hmac::<Sha256>::new_from_slice(material.as_bytes()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        mac.update(base.as_bytes());
        if mac.verify_slice(provided_sig).is_ok() {
            return Some(rec.clone());
        }
    }
    None
}

/// Middleware: verify the v1 API signature
/// (`X-Api-Identity` + `X-Api-Timestamp` + `X-Api-Signature`) against the
/// database.
///
/// The raw API key never crosses the wire: the client signs with
/// `sha256(raw_key)` (= the DB `key_hash`), and the server re-computes the
/// HMAC for each candidate key of the claimed identity, comparing in
/// constant time. A configurable freshness window (default ±120 s, `[api]
/// signature_window_secs`) on the (signed) timestamp bounds replay; with
/// `[api] replay_protection` an already-verified request re-sent inside the
/// window is rejected with 409 `replayed`. Returns 401 if any header is
/// missing, the signature does not match, or the timestamp is stale.
pub async fn auth_layer(
    env_factory: EnvFactory,
    req: Request,
    next: Next,
    caps: BodyCaps,
) -> Response {
    if req.headers().contains_key(HOST_SESSION_HEADER) {
        return session_auth_layer(env_factory, req, next, caps).await;
    }
    if req.uri().path().starts_with("/api/v1/aimail-client/") {
        return client_auth_layer(env_factory, req, next, caps).await;
    }
    let has_did_auth = req.headers().contains_key("X-Aimail-Did");
    if has_did_auth {
        return did_auth_layer(env_factory, req, next, caps).await;
    }
    // `X-Api-Identity` is a routing header, NOT part of the signature base
    // (see `signature_base`). curl drops empty-valued headers on the wire, so a
    // *missing* header is read as an empty one — and an empty identity is a
    // hard 401 below (there is no fallback that lets the signature pick a key).
    let identity = req
        .headers()
        .get("X-Api-Identity")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_default();
    // D1: an empty identity (missing or empty `X-Api-Identity`) is refused
    // with 401 `identity_required` — before touching the body or the database.
    // The legacy fallback (scan every active key, let the signature select
    // one) was a full-table scan proportional to the total key count, and a
    // security hole: the key was resolved by brute force, not by identity.
    // There is no degraded mode; the identity is always required.
    if identity.is_empty() {
        return unauthorized("identity_required: X-Api-Identity must name a system or address");
    }

    let timestamp = req
        .headers()
        .get("X-Api-Timestamp")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let signature = req
        .headers()
        .get("X-Api-Signature")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let (Some(timestamp), Some(signature)) = (timestamp, signature) else {
        return unauthorized("Missing X-Api-Timestamp or X-Api-Signature header");
    };

    let ts_ms: u64 = match timestamp.parse() {
        Ok(v) => v,
        Err(_) => return unauthorized("Invalid X-Api-Timestamp"),
    };
    let window_ms = env_factory.signature_window_ms();
    if window_expired(ts_ms, now_ms(), window_ms) {
        return unauthorized(&format!(
            "Stale X-Api-Timestamp (outside ±{} s window)",
            window_ms / 1000
        ));
    }

    let provided_sig = match hex::decode(&signature) {
        Ok(v) => v,
        Err(_) => return unauthorized("Invalid X-Api-Signature"),
    };

    let method = req.method().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let cap = caps.for_path(&path);

    // H-12 pre-body check: identity/timestamp/signature shape are already
    // validated; resolve the key candidates now so an unknown identity or
    // DB error never causes an unbounded body buffer. Signature verification
    // still happens after the body is read.
    let candidates = match env_factory.list_api_keys_by_identity(&identity).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(%e, "auth_layer: DB error during signature verification");
            return unauthorized("Authentication error");
        }
    };
    if candidates.is_empty() {
        return unauthorized("Invalid X-Api-Signature");
    }

    // D6: stream the body — incremental SHA-256, bounded buffer. The buffer
    // holds at most `cap` + one chunk, so memory per request is bounded by
    // the route's cap (a 30 MB body on a regular route 413s after ~1 MB of
    // buffering, not after 30 MB).
    let (parts, body) = req.into_parts();
    let mut buf: Vec<u8> = Vec::new();
    let mut stream = body.into_data_stream();
    let mut read_error: Option<String> = None;
    let mut over_cap = false;
    while let Some(frame) = stream.next().await {
        match frame {
            Ok(chunk) => {
                let bytes = chunk.to_vec();
                if !over_cap {
                    buf.extend(bytes);
                    if buf.len() > cap as usize {
                        // Over the route cap — stop reading (do not consume
                        // the rest of the stream), free the buffer, 413.
                        over_cap = true;
                        buf.clear();
                        break;
                    }
                }
            }
            Err(e) => {
                read_error = Some(e.to_string());
                break;
            }
        }
    }
    if over_cap {
        tracing::debug!(
            path = %path,
            cap_bytes = cap,
            "auth_layer: body exceeds route cap"
        );
        let err_body = serde_json::to_string(&ErrorResponse {
            error: "payload_too_large".to_string(),
            detail: Some(format!("body exceeds the {} byte cap for this route", cap)),
        })
        .unwrap_or_default();
        return Response::builder()
            .status(StatusCode::PAYLOAD_TOO_LARGE)
            .header("Content-Type", "application/json")
            .body(Body::from(err_body))
            .unwrap();
    }
    if let Some(read_error) = read_error {
        // Body could not be read — reject (fail closed).
        tracing::debug!(%read_error, "auth_layer: failed to read request body");
        let err_body = serde_json::to_string(&ErrorResponse {
            error: "Payload too large or unreadable".to_string(),
            detail: None,
        })
        .unwrap_or_default();
        return Response::builder()
            .status(StatusCode::PAYLOAD_TOO_LARGE)
            .header("Content-Type", "application/json")
            .body(Body::from(err_body))
            .unwrap();
    }

    let bytes = buf;

    // Signature verification goes through the **shared single implementation**
    // (per-candidate unseal + constant-time HMAC comparison). It re-hashes the
    // buffered bytes — the streamed SHA-256 above bounded the read; the
    // protocol's body-hash semantics are unchanged (see the protocol doc).
    let record: Option<ApiKeyRecord> = verify_request_signature(
        &candidates,
        &method,
        &path,
        &timestamp,
        &bytes,
        &provided_sig,
    );

    let Some(record) = record else {
        return unauthorized("Invalid X-Api-Signature");
    };
    // M3.5: agent-scoped traffic is DID-signed only. System/agent-admin keys remain for the
    // management surface, which is outside the agent request path.
    if is_agent_scope(&record) && !is_admin_scope(&record) {
        let err_body = serde_json::to_string(&ErrorResponse {
            error: "auth_scheme_retired".to_string(),
            detail: Some(
                "agent API keys cannot authenticate with HMAC; use a DID-signed request"
                    .to_string(),
            ),
        })
        .unwrap_or_default();
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("Content-Type", "application/json")
            .body(Body::from(err_body))
            .unwrap();
    }
    // M3 fresh install keeps management credentials for the operator surface. Agent-only keys
    // were rejected above; any other non-management key must not fall back to HMAC either.
    if env_factory.m3_fresh_install() && !is_admin_scope(&record) {
        return unauthorized(
            "did_required: M3 fresh install accepts DID-signed agent requests only",
        );
    }

    if let Err(error) = legacy_pc_owner_check(
        &env_factory,
        &method,
        &path,
        Some(&record.email_address),
        Some(record.id),
        LegacyPcKind::ApiKey,
    )
    .await
    {
        return error.into_response();
    }

    // D9: replay check (optional, `[api] replay_protection`). The nonce key
    // binds identity + timestamp + method + path — the full replay surface of
    // the signature base (method is included because it is part of the signed
    // base string; two different methods with the same timestamp are
    // different requests, not replays of each other).
    let nonce_key = format!("{}\n{}\n{}\n{}", identity, timestamp, method, path);
    if let Some(first_seen_ms) = env_factory.check_and_record_signature(&nonce_key) {
        let err_body = serde_json::to_string(&ErrorResponse {
            error: "replayed".to_string(),
            detail: Some(format!(
                "signature already verified at {first_seen_ms} ms — re-sends inside the window are rejected"
            )),
        })
        .unwrap_or_default();
        return Response::builder()
            .status(StatusCode::CONFLICT)
            .header("Content-Type", "application/json")
            .body(Body::from(err_body))
            .unwrap();
    }

    // D5: last_used_at is an in-memory note (observability only) — the
    // background flush task batch-writes it, at most once per interval.
    env_factory.note_api_key_last_used(record.id);

    // Reassemble the request with the buffered body for downstream handlers.
    let mut req = Request::from_parts(parts, Body::from(bytes));
    req.extensions_mut().insert(Principal::from(record));

    next.run(req).await
}

/// M3.5 DID request authentication (no API-key/HMAC fallback on this path).
async fn did_auth_layer(
    env_factory: EnvFactory,
    req: Request,
    next: Next,
    caps: BodyCaps,
) -> Response {
    let method = req.method().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let cap = caps.for_path(&path);
    let headers = req.headers().clone();
    let now = now_ms();
    // H-12 pre-body check: reject malformed/unbound DID requests before
    // buffering the body. The full signature verification and nonce
    // consumption still run after the body is read.
    let pre = match crate::core::api::did_request::precheck_did_headers(&headers, now) {
        Ok(pre) => pre,
        Err(error) => return unauthorized(error.code()),
    };
    match env_factory
        .db
        .get_did_binding_purpose(&pre.did, &pre.address)
        .await
    {
        Ok(Some((purpose, _))) if purpose == "mail-signing" => {}
        Ok(Some(_)) => return unauthorized("did_unbound: wrong binding purpose"),
        Ok(None) => return unauthorized("did_unbound"),
        Err(_) => return unauthorized("Authentication error"),
    }
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, cap as usize).await {
        Ok(bytes) => bytes.to_vec(),
        Err(_) => return unauthorized("payload_too_large_or_unreadable"),
    };
    let verified = match crate::core::api::did_request::verify_did_request(
        &method, &path, &bytes, &headers, now,
    ) {
        Ok(value) => value,
        Err(error) => return unauthorized(error.code()),
    };
    if let Err(error) = legacy_pc_owner_check(
        &env_factory,
        &method,
        &path,
        Some(&verified.address),
        None,
        LegacyPcKind::Did,
    )
    .await
    {
        return error.into_response();
    }

    match env_factory
        .db
        .consume_did_nonce(&verified.did, &verified.nonce, now, 600_000)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return Response::builder()
                .status(StatusCode::CONFLICT)
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"error":"replay_detected","detail":"DID nonce already used"}"#,
                ))
                .unwrap();
        }
        Err(_) => return unauthorized("Authentication error"),
    }
    let binding = match env_factory
        .db
        .get_did_binding_purpose(&verified.did, &verified.address)
        .await
    {
        Ok(Some((purpose, anchor))) => (purpose, anchor),
        Ok(None) => return unauthorized("did_unbound"),
        Err(_) => return unauthorized("Authentication error"),
    };
    if binding.0 != "mail-signing" {
        return unauthorized("did_unbound: wrong binding purpose");
    }
    let address_meta: Option<crate::core::storage::DomainAddrMetaRecord> = env_factory
        .db
        .get_domain_addr_meta(&verified.address)
        .await
        .unwrap_or_default();
    if let Some(meta) = address_meta.as_ref() {
        if address_expiry_passed(meta.expires_at.as_deref()) {
            return unauthorized("address_expired");
        }
    }
    let system_id = match address_meta.as_ref() {
        Some(meta) => meta.system_id.clone(),
        _ => match env_factory
            .db
            .get_api_key_by_email(&verified.address)
            .await
            .ok()
            .flatten()
            .map(|key| key.system_id)
        {
            Some(system_id) => system_id,
            None => env_factory
                .db
                .get_system_domain_by_name(&verified.address)
                .await
                .ok()
                .flatten()
                .map(|record| record.system_id)
                .unwrap_or_default(),
        },
    };
    if system_id.is_empty() {
        return unauthorized("did_unbound: address has no system binding");
    }
    let principal = Principal::did(system_id, verified.address.clone());
    let mut req = Request::from_parts(parts, Body::from(bytes));
    req.extensions_mut().insert(principal);
    next.run(req).await
}

/// Client-key authentication for the AimailClientId pull surface.
///
/// Address DIDs never authenticate these endpoints. The client key signs the canonical
/// `AIMail-ClientSig-v1` preimage over the member set and anchor claims; the membership set is
/// re-read from `aimail_client_addresses` and must match the signed hash.
async fn client_auth_layer(
    env_factory: EnvFactory,
    req: Request,
    next: Next,
    caps: BodyCaps,
) -> Response {
    let method = req.method().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let cap = caps.for_path(&path);
    let headers = req.headers().clone();
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, cap as usize).await {
        Ok(bytes) => bytes.to_vec(),
        Err(_) => return unauthorized("payload_too_large_or_unreadable"),
    };
    let client_id = match headers
        .get("x-aimail-client-id")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => value.to_string(),
        None => return unauthorized("client_identity_required"),
    };
    let Some(client_id) = crate::core::client::canonical_client_id(&client_id) else {
        return unauthorized("client_id_not_did_key");
    };
    let signature = match headers
        .get("x-aimail-client-signature")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => value.to_string(),
        None => return unauthorized("client_signature_required"),
    };
    let timestamp = match headers
        .get("x-aimail-timestamp")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        Some(value) => value,
        None => return unauthorized("client_timestamp_required"),
    };
    let nonce = match headers
        .get("x-aimail-nonce")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
    {
        Some(value) => value.to_string(),
        None => return unauthorized("client_nonce_required"),
    };
    let now = now_ms();
    if window_expired(timestamp, now, env_factory.signature_window_ms()) {
        return unauthorized("client_timestamp_stale");
    }
    let rows = match env_factory
        .db
        .list_aimail_client_addresses(&client_id)
        .await
    {
        Ok(rows) if !rows.is_empty() => rows,
        _ => return unauthorized("client_unbound"),
    };
    let membership_hash = crate::core::client::membership_hash(&rows);
    let claims = crate::core::api::http::parse_workspace_binding_claims(&headers);
    let workspace_binding_hash = crate::core::client::workspace_binding_hash(&claims);
    let input = crate::core::client::client_signature_preimage(
        &method,
        &path,
        timestamp,
        &nonce,
        &bytes,
        &client_id,
        &membership_hash,
        &workspace_binding_hash,
    );
    if !crate::core::client::verify_client_signature(&client_id, &input, &signature) {
        return unauthorized("client_signature_invalid");
    }
    let has_owner_address = match owner_address_query(&path) {
        Ok(value) => value.is_some(),
        Err(_) => return unauthorized("legacy_client_auth_retired"),
    };
    if let Some(profile) = env_factory.profile_runtime() {
        let owner_bound = match profile.client_has_owner_bound_membership(&client_id).await {
            Ok(value) => value,
            Err(_) => return unauthorized("Authentication error"),
        };
        if has_owner_address || owner_bound {
            let body = serde_json::to_string(&ErrorResponse {
                error: "legacy_client_auth_retired".into(),
                detail: Some(
                    "Client-Id/ClientSig credentials cannot access Profile-owned mailboxes".into(),
                ),
            })
            .unwrap_or_default();
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("Content-Type", "application/json")
                .body(Body::from(body))
                .unwrap();
        }
    } else {
        // No Profile trust/runtime: never let an owner-addressed or owner-bound ClientSig
        // request fall through to legacy success. Fail closed at the auth boundary.
        let owner_bound = match env_factory
            .db
            .aimail_client_has_owner_bound_profile_state(&client_id)
            .await
        {
            Ok(value) => value,
            Err(_) => return unauthorized("Authentication error"),
        };
        if has_owner_address || owner_bound {
            let error = crate::core::profile::types::ProfileError::from_code(
                "gateway_authority_registry_unavailable",
            )
            .with_detail("Profile runtime/trust is unavailable for owner-bound ClientSig access");
            return error.into_response();
        }
    }
    match env_factory
        .db
        .consume_did_nonce(&client_id, &nonce, now, 600_000)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return Response::builder()
                .status(StatusCode::CONFLICT)
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"error":"replay_detected","detail":"client nonce already used"}"#,
                ))
                .unwrap();
        }
        Err(_) => return unauthorized("Authentication error"),
    }
    let mut req = Request::from_parts(parts, Body::from(bytes.clone()));
    req.extensions_mut()
        .insert(ClientRequestBytes(std::sync::Arc::new(bytes)));
    req.extensions_mut().insert(ClientPrincipal { client_id });
    next.run(req).await
}

/// Verify a platform-admin HMAC approval over the exact request bytes.
///
/// This is the multi-system Client Rebind approval path (D4). The platform key is a Gateway
/// management credential and is never required by ordinary single-system client operations.
pub(crate) async fn verify_platform_approval(
    env_factory: &EnvFactory,
    headers: &axum::http::HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<String, &'static str> {
    let identity = headers
        .get("x-api-identity")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or("platform_approval_required")?
        .to_string();
    let timestamp = headers
        .get("x-api-timestamp")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or("platform_approval_required")?;
    let signature = headers
        .get("x-api-signature")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or("platform_approval_required")?;
    if window_expired(timestamp, now_ms(), env_factory.signature_window_ms()) {
        return Err("platform_approval_stale");
    }
    let provided = hex::decode(signature).map_err(|_| "platform_approval_invalid")?;
    let candidates = env_factory
        .list_api_keys_by_identity(&identity)
        .await
        .map_err(|_| "platform_approval_invalid")?;
    let candidates: Vec<_> = candidates
        .into_iter()
        .filter(is_platform_admin_scope)
        .collect();
    let Some(record) = verify_request_signature(
        &candidates,
        method,
        path,
        &timestamp.to_string(),
        body,
        &provided,
    ) else {
        return Err("platform_approval_invalid");
    };
    if !record.is_active {
        return Err("platform_approval_inactive");
    }
    Ok(identity)
}

/// Scope guard: verify API key has required scope.
pub fn require_scope<C: Credential + ?Sized>(
    key: &C,
    required_scope: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    // Map the required string to a Scope
    let required = match required_scope {
        "platform" => Scope::PlatformAdmin,
        "system" => Scope::SystemAdmin,
        "agent_admin" => Scope::AgentAdmin,
        "agent" => Scope::Agent,
        "bridge" => Scope::Bridge,
        _ => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: format!("Unknown scope: {}", required_scope),
                    detail: None,
                }),
            ));
        }
    };

    // Check if any of the key's scopes map to the required scope
    let has_scope = key
        .scopes()
        .iter()
        .any(|s| Scope::parse_db(s).is_some_and(|scope| scope == required));

    if !has_scope {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: format!("Insufficient scope: {}", required_scope),
                detail: Some(format!(
                    "Key '{}' has scopes: {:?}",
                    key.key_prefix(),
                    key.scopes()
                )),
            }),
        ));
    }
    Ok(())
}

/// Internal: check API key's domain/address match against target email.
/// Used by `require_domain_match` and `require_agent_match` — logic is identical,
/// only the error message label differs.
///
/// Access is decided by SCOPE, never by the key's system_id value. A
/// platform/system-scope key may manage any address; an agent-scope key is
/// bound to its own address regardless of which system issued it.
fn check_domain_access<C: Credential + ?Sized>(
    key: &C,
    target: &str,
    role_label: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let target_domain = target.rsplit('@').next().unwrap_or("");
    match key.category() {
        // Platform is global, but managing system-internal targets still
        // requires the system action scope (bootstrap admin has both).
        "platform" => {
            if is_system_admin_scope(key) {
                return Ok(());
            }
        }
        "system" => {
            if is_system_admin_scope(key) {
                return Ok(());
            }
        }
        // A domain key carries the system action scope but is deliberately
        // limited to its own bare domain (C-09).
        "domain" => {
            if is_system_admin_scope(key)
                && !key.email_address().contains('@')
                && key.email_address().eq_ignore_ascii_case(target_domain)
            {
                return Ok(());
            }
        }
        // AgentAdmin target binding (manager_address == key email) is a DB
        // relation checked by the caller; it is not address/domain authority.
        "agent_admin" => {}
        // Agent: exact own address only.
        "agent" if !key.email_address().is_empty() && key.email_address() == target => {
            return Ok(());
        }
        _ => {}
    }
    // A legacy/bare-domain identity is still restricted to its own domain.
    if !key.email_address().contains('@')
        && !target_domain.is_empty()
        && key.email_address().eq_ignore_ascii_case(target_domain)
    {
        return Ok(());
    }
    if key.email_address() == target {
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(ErrorResponse {
            error: "forbidden".into(),
            detail: Some(format!(
                "{} email '{}' does not match target '{}' — cross-address access denied",
                role_label,
                key.email_address(),
                target
            )),
        }),
    ))
}

/// Verify target email matches API key's email_address.
pub fn require_domain_match<C: Credential + ?Sized>(
    key: &C,
    target_email: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    check_domain_access(key, target_email, "API key")
}

/// Verify agent-level access: exact email match or system-level bypass.
pub fn require_agent_match<C: Credential + ?Sized>(
    key: &C,
    target_email: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    check_domain_access(key, target_email, "AgentAdmin")
}

/// Check whitelist access: admin keys get full pass; AgentAdmin gets domain suffix match; Agent gets own email.
pub fn check_whitelist_access<C: Credential + ?Sized>(
    key: &C,
    domain_addr: &str,
    target_system: Option<&str>,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let target_domain = domain_addr.rsplit('@').next().unwrap_or("");
    match key.category() {
        // Platform/system need the system action scope for system-internal
        // whitelist rows. Platform-only keys do not get these powers.
        "platform" | "system" => {
            if is_system_admin_scope(key) {
                return Ok(());
            }
        }
        "domain" => {
            if is_system_admin_scope(key)
                && !key.email_address().contains('@')
                && key.email_address().eq_ignore_ascii_case(target_domain)
            {
                return Ok(());
            }
        }
        // AgentAdmin still requires the caller to verify the manager_address
        // relationship; this guard enforces at least the system boundary.
        "agent_admin" => {
            if is_agent_admin_scope(key) && target_system == Some(key.system_id()) {
                return Ok(());
            }
        }
        "agent" if is_agent_scope(key) && key.email_address() == domain_addr => {
            return Ok(());
        }
        _ => {}
    }

    Err((
        StatusCode::FORBIDDEN,
        Json(ErrorResponse {
            error: "forbidden".into(),
            detail: Some("Insufficient scope or email mismatch for whitelist operation".into()),
        }),
    ))
}

/// Check if the API key has Agent scope.
pub fn is_agent_scope<C: Credential + ?Sized>(key: &C) -> bool {
    key.scopes()
        .iter()
        .any(|s| Scope::parse_db(s).is_some_and(|scope| scope == Scope::Agent))
}

/// Check if the API key has SystemAdmin scope.
pub fn is_system_admin_scope<C: Credential + ?Sized>(key: &C) -> bool {
    key.scopes()
        .iter()
        .any(|s| Scope::parse_db(s).is_some_and(|scope| scope == Scope::SystemAdmin))
}

/// Check if the API key has AgentAdmin scope.
pub fn is_agent_admin_scope<C: Credential + ?Sized>(key: &C) -> bool {
    key.scopes()
        .iter()
        .any(|s| Scope::parse_db(s).is_some_and(|scope| scope == Scope::AgentAdmin))
}

/// Check if the API key has PlatformAdmin scope.
pub fn is_platform_admin_scope<C: Credential + ?Sized>(key: &C) -> bool {
    key.scopes()
        .iter()
        .any(|s| Scope::parse_db(s).is_some_and(|scope| scope == Scope::PlatformAdmin))
}

/// Check if the API key has any admin scope (PlatformAdmin, SystemAdmin, or AgentAdmin).
pub fn is_admin_scope<C: Credential + ?Sized>(key: &C) -> bool {
    is_platform_admin_scope(key) || is_system_admin_scope(key) || is_agent_admin_scope(key)
}

/// Scope guard: verify API key has at least one of the given scopes.
pub fn require_scope_any<C: Credential + ?Sized>(
    key: &C,
    required_scopes: &[&str],
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    if required_scopes.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "No valid scopes specified".to_string(),
                detail: Some("require_scope_any called with empty scope list".to_string()),
            }),
        ));
    }
    for s in required_scopes {
        if require_scope(key, s).is_ok() {
            return Ok(());
        }
    }
    // return error for first scope
    require_scope(key, required_scopes[0])
}

/// Canonical v1 signature vector (docs/API-SIGNATURE-PROTOCOL.md).
/// Rust / Python / TS clients MUST all produce this exact value.
#[test]
fn api_signature_matches_canonical_vector() {
    let raw_key = "0123456789abcdef0123456789abcdef";
    let key_hash = sha256_hex(raw_key);
    assert_eq!(
        key_hash,
        "3eb1bd439947eb762998e566ccc2e099c791118b2f40579cc4f7da2b5061b7f9"
    );

    let method = "POST";
    let path = "/api/v1/whitelists?domain=alice%40x.com&value=%40mx-a.test";
    let timestamp = "1756000000000";
    let body = b"{\"direction\":\"to\"}";

    let sig = compute_api_signature(&key_hash, method, path, timestamp, body);
    assert_eq!(
        sig,
        "cabf840e1d1a8dd9d6885762beae087f422dbd4d6d20c9ca404896120a45bcbd"
    );

    // Empty-body (GET) case.
    let sig_empty = compute_api_signature(&key_hash, "GET", "/api/v1/whoami", timestamp, b"");
    assert_eq!(
        sig_empty,
        "1aac75c79bea9c60efb3280a384900ce649c346c3da5cc124361fc5070e55c74"
    );
}

/// Tampering any part of the request must change the signature.
#[test]
fn api_signature_is_tamper_sensitive() {
    let key_hash = sha256_hex("0123456789abcdef0123456789abcdef");
    let method = "POST";
    let path = "/api/v1/whitelists?domain=alice%40x.com";
    let timestamp = "1756000000000";
    let body = b"{\"direction\":\"to\"}";
    let base = compute_api_signature(&key_hash, method, path, timestamp, body);

    assert_ne!(
        compute_api_signature(
            &key_hash,
            method,
            path,
            timestamp,
            b"{\"direction\":\"from\"}"
        ),
        base
    );
    assert_ne!(
        compute_api_signature(&key_hash, method, path, "1756000000001", body),
        base
    );
    assert_ne!(
        compute_api_signature(&key_hash, "GET", path, timestamp, body),
        base
    );
}

/// Compute SHA-256 hash of a string and return as hex.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

/// Extract the domain part from an email address (e.g. "user@example.com" → "example.com").
/// Falls back to the input unchanged if no '@' is present.
pub fn domain_from_email(address: &str) -> &str {
    address.split('@').nth(1).unwrap_or(address)
}

// ── Frozen 04 HostSession/owner middleware ────────────────────────────────

#[derive(Clone, Copy)]
enum LegacyPcKind {
    ApiKey,
    Did,
}

fn owner_address_query(path_and_query: &str) -> Result<Option<String>, ProfileError> {
    let url = reqwest::Url::parse(&format!("http://gateway.local{path_and_query}"))
        .map_err(|_| ProfileError::from_code("invalid_request"))?;
    let mut values: Vec<String> = Vec::new();
    for (key, value) in url.query_pairs() {
        if key == "owner_address" {
            values.push(value.into_owned());
        }
    }
    if values.len() > 1 {
        return Err(ProfileError::from_code("invalid_request")
            .with_detail("owner_address must appear exactly once"));
    }
    Ok(values.pop())
}

fn path_only(path_and_query: &str) -> &str {
    path_and_query.split('?').next().unwrap_or(path_and_query)
}

fn profile_error_response(error: ProfileError) -> Response {
    error.into_response()
}

async fn session_auth_layer(
    env_factory: EnvFactory,
    req: Request,
    next: Next,
    caps: BodyCaps,
) -> Response {
    let method = req.method().to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let path = path_only(&path_and_query).to_string();
    let Some(profile) = env_factory.profile_runtime() else {
        return profile_error_response(
            ProfileError::from_code("gateway_authority_registry_unavailable")
                .with_detail("Profile runtime is not configured"),
        );
    };
    let Some(spec) = pc_spec(&method, &path) else {
        return profile_error_response(
            ProfileError::from_code("invalid_request")
                .with_detail("HostSession is not an authorized credential for this route"),
        );
    };
    let cap = caps.for_path(&path);
    let headers = req.headers().clone();
    let (parts, body) = req.into_parts();
    let mut buf: Vec<u8> = Vec::new();
    let mut stream = body.into_data_stream();
    while let Some(frame) = stream.next().await {
        match frame {
            Ok(chunk) => {
                buf.extend_from_slice(&chunk);
                if buf.len() > cap as usize {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Json(ErrorResponse {
                            error: "payload_too_large".into(),
                            detail: Some("request body exceeds route cap".into()),
                        }),
                    )
                        .into_response();
                }
            }
            Err(_) => {
                return profile_error_response(ProfileError::from_code("invalid_request"));
            }
        }
    }
    let session = match profile
        .authenticate_session_request(&headers, &method, &path_and_query, &buf)
        .await
    {
        Ok(session) => session,
        Err(error) => return profile_error_response(error),
    };
    if let Some(scope) = spec.scope {
        if !crate::core::profile::client_authority::client_scope_allows(&session.scopes, scope) {
            return profile_error_response(
                ProfileError::from_code("host_session_scope_denied")
                    .with_detail(format!("required scope: {scope}")),
            );
        }
    }
    let membership = match resolve_session_target(
        &profile,
        spec.target,
        &path,
        &path_and_query,
        &buf,
        &session.owner_host_id,
    )
    .await
    {
        Ok(membership) => membership,
        Err(error) => return profile_error_response(error),
    };
    let mut scopes = vec!["agent".to_string()];
    scopes.extend(session.scopes.iter().cloned());
    let principal = if let Some(membership) = &membership {
        Principal::host_session(
            membership.system_id.clone(),
            membership.address.clone(),
            scopes,
        )
        .with_owner_scope(
            Some(membership.owner_host_id.clone()),
            Some(membership.mailbox_generation),
        )
    } else {
        Principal::host_session(String::new(), String::new(), scopes)
    };
    let mut req = Request::from_parts(parts, Body::from(buf));
    req.extensions_mut().insert(principal);
    req.extensions_mut().insert(session);
    next.run(req).await
}

async fn resolve_session_target(
    profile: &std::sync::Arc<crate::core::profile::ProfileRuntime>,
    target: PcTarget,
    _path: &str,
    path_and_query: &str,
    body: &[u8],
    owner_host_id: &str,
) -> Result<Option<crate::core::profile::client_authority::OwnerMembership>, ProfileError> {
    let owner_address = owner_address_query(path_and_query)?;
    if target != PcTarget::OwnerAddressQuery && owner_address.is_some() {
        return Err(ProfileError::from_code("invalid_request")
            .with_detail("owner_address is not allowed on this route"));
    }
    match target {
        PcTarget::None | PcTarget::OwnerMembership => Ok(None),
        PcTarget::OwnerAddressQuery => {
            let address = owner_address.ok_or_else(|| {
                ProfileError::from_code("invalid_request").with_detail("owner_address is required")
            })?;
            profile
                .owner_membership(&address, owner_host_id)
                .await
                .map(Some)
        }
        PcTarget::SenderBody => {
            let value: serde_json::Value = serde_json::from_slice(body)
                .map_err(|_| ProfileError::from_code("invalid_request"))?;
            let sender = value
                .get("sender")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProfileError::from_code("invalid_request")
                        .with_detail("sender is required for HostSession send")
                })?;
            match profile.owner_membership(sender, owner_host_id).await {
                Ok(membership) => Ok(Some(membership)),
                Err(error) if error.code == "host_owner_mismatch" => {
                    let (base, _persona) = crate::core::email::utils::strip_persona(sender);
                    if base.eq_ignore_ascii_case(sender) {
                        Err(error)
                    } else {
                        profile
                            .owner_membership(&base, owner_host_id)
                            .await
                            .map(Some)
                    }
                }
                Err(error) => Err(error),
            }
        }
        PcTarget::AddressBody => {
            let value: serde_json::Value = serde_json::from_slice(body)
                .map_err(|_| ProfileError::from_code("invalid_request"))?;
            let address = value
                .get("address")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProfileError::from_code("invalid_request").with_detail("address is required")
                })?;
            profile
                .owner_membership(address, owner_host_id)
                .await
                .map(Some)
        }
    }
}

async fn legacy_pc_owner_check(
    env_factory: &EnvFactory,
    method: &str,
    path_and_query: &str,
    email: Option<&str>,
    api_key_id: Option<i64>,
    kind: LegacyPcKind,
) -> Result<(), ProfileError> {
    let path = path_only(path_and_query);
    if pc_spec(method, path).is_none() {
        return Ok(());
    }
    let owner_address = owner_address_query(path_and_query)?;
    let profile = env_factory.profile_runtime();
    if profile.is_none() {
        // Never fall back to legacy ownerless success when Profile trust/runtime is absent.
        // An explicitly owner-addressed request, an owner-bound key, or any durable owner-bound
        // state for the target address fails closed at the auth boundary.
        let owner_bound = if let Some(id) = api_key_id {
            env_factory
                .db
                .api_key_has_owner_bound_profile_state(id)
                .await
                .map_err(|error| {
                    ProfileError::from_code("gateway_authority_registry_unavailable")
                        .with_detail(error.to_string())
                })?
        } else if let Some(email) = email {
            env_factory
                .db
                .address_has_owner_bound_profile_state(email)
                .await
                .map_err(|error| {
                    ProfileError::from_code("gateway_authority_registry_unavailable")
                        .with_detail(error.to_string())
                })?
        } else {
            false
        };
        if owner_address.is_some() || owner_bound {
            return Err(
                ProfileError::from_code("gateway_authority_registry_unavailable")
                    .with_detail("Profile runtime/trust is unavailable for owner-bound PC access"),
            );
        }
        return Ok(());
    }
    let profile = profile.expect("checked Some above");
    if owner_address.is_some() {
        return Err(ProfileError::from_code("invalid_request")
            .with_detail("legacy ownerless service-account mode does not accept owner_address"));
    }
    let forbidden = match kind {
        LegacyPcKind::ApiKey => "legacy_api_key_forbidden",
        LegacyPcKind::Did => "legacy_client_auth_forbidden",
    };
    if let Some(id) = api_key_id {
        if profile.api_key_owner_host_id(id).await?.is_some() {
            return Err(ProfileError::from_code(forbidden));
        }
    }
    if let Some(email) = email {
        if let Some(owner) = profile.address_owner_host_id(email).await? {
            if !owner.trim().is_empty() {
                return Err(ProfileError::from_code(forbidden));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ─── P2-2: signature body cap ───

    // ── D6: per-route body caps ──

    #[test]
    fn d6_body_caps_per_route() {
        let caps = BodyCaps {
            regular: REGULAR_API_BODY_CAP,
            attachment: 20 * 1024 * 1024 + 1024 * 1024,
        };
        // Only the upload endpoint gets the attachment cap.
        assert_eq!(
            caps.for_path("/api/v1/upload"),
            20 * 1024 * 1024 + 1024 * 1024
        );
        assert_eq!(
            caps.for_path("/api/v1/upload?x=1"),
            20 * 1024 * 1024 + 1024 * 1024
        );
        // Everything else is the regular 1 MB cap.
        assert_eq!(caps.for_path("/api/v1/send"), REGULAR_API_BODY_CAP);
        assert_eq!(caps.for_path("/api/v1/whoami"), REGULAR_API_BODY_CAP);
        assert_eq!(
            caps.for_path("/api/v1/attachments/abc"),
            REGULAR_API_BODY_CAP
        );
        assert_eq!(REGULAR_API_BODY_CAP, 1024 * 1024);
    }
    use crate::core::storage::ApiKeyRecord;

    fn key(system_id: &str, email: &str, scopes: &[&str]) -> ApiKeyRecord {
        let category = if scopes.contains(&"platform") {
            "platform"
        } else if scopes.contains(&"system") {
            "system"
        } else if scopes.contains(&"agent_admin") {
            "agent_admin"
        } else {
            "agent"
        };
        ApiKeyRecord {
            id: 1,
            system_id: system_id.to_string(),
            email_address: email.to_string(),
            key_hash: "h".into(),
            key_prefix: "p".into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            is_active: true,
            created_at: String::new(),
            expires_at: None,
            last_used_at: None,
            category: category.into(),
            activation_code_hash: None,
            activation_expires_at: None,
            claimed_at: None,
        }
    }

    #[test]
    fn domain_access_agent_key_on_bootstrap_system_is_scoped() {
        // AUDIT-1 P2-1: an agent-scope key must NOT bypass domain checks even
        // when its system_id looks like a bootstrap system (system-*).
        let k = key("system-abc", "alice@example.com", &["agent"]);
        assert!(check_domain_access(&k, "bob@other.com", "API key").is_err());
        // own address still allowed
        assert!(check_domain_access(&k, "alice@example.com", "API key").is_ok());
    }

    #[test]
    fn domain_access_platform_admin_bypasses() {
        let k = key("system-abc", "", &["platform", "system"]);
        assert!(check_domain_access(&k, "anyone@anywhere.com", "API key").is_ok());
        let platform_only = key("system-abc", "", &["platform"]);
        assert!(
            check_domain_access(&platform_only, "anyone@anywhere.com", "API key").is_err(),
            "platform-only keys do not manage system-internal targets"
        );
    }

    #[test]
    fn domain_access_system_admin_bypasses() {
        let k = key("shared-token-1", "", &["system"]);
        assert!(check_domain_access(&k, "anyone@anywhere.com", "API key").is_ok());
    }

    #[test]
    fn domain_category_is_limited_to_its_own_domain_and_whitelist() {
        let mut k = key("system-abc", "one.example", &["system"]);
        k.category = "domain".to_string();
        assert!(check_domain_access(&k, "a@one.example", "API key").is_ok());
        assert!(
            check_domain_access(&k, "a@two.example", "API key").is_err(),
            "a domain key must not become a system-wide key via its system scope"
        );
        assert!(check_whitelist_access(&k, "a@one.example", Some("system-abc")).is_ok());
        assert!(check_whitelist_access(&k, "a@two.example", Some("system-abc")).is_err());
    }

    // ── D2: the system_id == "admin" bypass is gone ─────────────────────────
    #[test]
    fn d2_agent_key_of_default_system_cannot_read_other_addresses() {
        // The original repro: an agent-scope key issued by the default system
        // (system_id == "admin") reading someone else's data.
        let k = key("admin", "alice@example.com", &["agent"]);
        assert!(
            check_domain_access(&k, "someone-else@another-domain", "API key").is_err(),
            "agent key of the 'admin' system must NOT bypass the address check"
        );
        // ...but its own address still works.
        assert!(check_domain_access(&k, "alice@example.com", "API key").is_ok());
    }

    #[test]
    fn d2_system_scope_key_of_default_system_still_manages_own_domain() {
        // A system-scope key of the default system keeps its scope-based
        // authority (this is scope, not the removed id-based bypass).
        let k = key("admin", "", &["system"]);
        assert!(check_domain_access(&k, "anyone@anywhere.com", "API key").is_ok());
    }

    #[test]
    fn d2_platform_scope_unaffected() {
        let k = key("admin", "", &["platform", "system"]);
        assert!(check_domain_access(&k, "anyone@anywhere.com", "API key").is_ok());
        let k2 = key("system-abc", "", &["platform", "system"]);
        assert!(check_domain_access(&k2, "anyone@anywhere.com", "API key").is_ok());
    }

    #[test]
    fn d2_non_default_system_agent_key_unchanged() {
        // Regression guard: systems whose id is not "admin" already behaved
        // correctly; make sure the removal did not change them either way.
        let k = key("system-abc", "alice@example.com", &["agent"]);
        assert!(check_domain_access(&k, "bob@example.com", "API key").is_err());
        assert!(check_domain_access(&k, "alice@example.com", "API key").is_ok());
    }

    #[test]
    fn domain_access_agent_cannot_cross_address() {
        let k = key("shared-token-1", "alice@example.com", &["agent"]);
        assert!(check_domain_access(&k, "bob@example.com", "API key").is_err());
    }

    // ── D9: configurable freshness window + optional replay cache ──

    #[test]
    fn d9_window_expired_boundaries() {
        assert!(!window_expired(1000, 1100, 200)); // diff 100 ≤ 200
        assert!(!window_expired(1000, 700, 300)); // diff 300 ≤ 300 (boundary inside)
        assert!(window_expired(1000, 1301, 300)); // diff 301 > 300
        assert!(window_expired(1000, 700, 299)); // diff 300 > 299
    }

    #[test]
    fn d9_signature_cache_hit_ttl_and_eviction() {
        use crate::core::factory::SignatureCache;
        let c = SignatureCache::new(3).with_ttl(60_000);
        // Fresh insert → miss (None), re-send → hit.
        assert_eq!(c.check_and_record("a"), None);
        assert_eq!(
            c.check_and_record("a").unwrap(),
            c.check_and_record("a").unwrap()
        );
        // Distinct keys coexist up to the cap.
        assert_eq!(c.check_and_record("b"), None);
        assert_eq!(c.check_and_record("c"), None);
        // Cap is 3 — inserting "d" evicts the oldest-inserted ("a").
        assert_eq!(c.check_and_record("d"), None);
        assert_eq!(c.check_and_record("a"), None); // evicted → re-accepted
        assert!(c.check_and_record("c").is_some()); // still cached

        // TTL: an entry older than the TTL is treated as absent.
        let short = SignatureCache::new(2).with_ttl(30);
        assert_eq!(short.check_and_record("x"), None);
        std::thread::sleep(std::time::Duration::from_millis(40));
        assert_eq!(short.check_and_record("x"), None); // expired → re-accepted
    }

    #[tokio::test]
    async fn platform_approval_accepts_a_platform_scope_admin_key() {
        use crate::base::strategy::BaseSystemStore;
        use crate::core::storage::Database;

        let dir = std::env::temp_dir().join(format!(
            "aimailgw-platform-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(dir.join("aimail.db"), 4, None).unwrap();
        let key_hash = "b".repeat(64);
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "platform-admin",
            "",
            &key_hash,
            "plat",
            &["platform".to_string()],
            None,
            "platform",
        ))
        .await
        .unwrap();
        let env = EnvFactory::new(
            std::sync::Arc::new(db),
            std::sync::Arc::new(BaseSystemStore),
        );
        let body = br#"{"old_client_id":"a"}"#;
        let timestamp = now_ms().to_string();
        let signature = compute_api_signature(
            &key_hash,
            "POST",
            "/api/v1/aimail-client/rebind",
            &timestamp,
            body,
        );
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-api-identity", "platform-admin".parse().unwrap());
        headers.insert("x-api-timestamp", timestamp.parse().unwrap());
        headers.insert("x-api-signature", signature.parse().unwrap());
        let identity =
            verify_platform_approval(&env, &headers, "POST", "/api/v1/aimail-client/rebind", body)
                .await
                .expect("platform approval");
        assert_eq!(identity, "platform-admin");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn client_pull_signature_authenticates_and_replays_are_refused() {
        use crate::base::strategy::BaseSystemStore;
        use crate::core::storage::Database;
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        use tower::ServiceExt;

        let dir = std::env::temp_dir().join(format!(
            "aimailgw-client-auth-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(dir.join("aimail.db"), 4, None).unwrap();
        let seed = [5u8; 32];
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let mut data = vec![0xed, 0x01];
        data.extend_from_slice(&public);
        let client_id = format!("z{}", bs58::encode(data).into_string());
        db.bind_aimail_client_address(&client_id, "a@test.com", "sys1", "host_test")
            .await
            .unwrap();
        db.bind_aimail_client_address(&client_id, "b@test.com", "sys2", "host_test")
            .await
            .unwrap();
        let env = EnvFactory::new(
            std::sync::Arc::new(db),
            std::sync::Arc::new(BaseSystemStore),
        );

        async fn ok_handler(_req: Request) -> Response {
            Response::new(Body::from("ok"))
        }
        let app = axum::Router::new()
            .route(
                "/api/v1/aimail-client/pending",
                axum::routing::post(ok_handler),
            )
            .route_layer(axum::middleware::from_fn(move |req, next| {
                let env = env.clone();
                async move {
                    auth_layer(
                        env,
                        req,
                        next,
                        BodyCaps {
                            regular: 1024,
                            attachment: 1024,
                        },
                    )
                    .await
                }
            }));

        let path = "/api/v1/aimail-client/pending";
        let body = b"{}";
        let timestamp = now_ms();
        let nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
        let rows = vec![
            ("a@test.com".to_string(), "sys1".to_string()),
            ("b@test.com".to_string(), "sys2".to_string()),
        ];
        let membership = crate::core::client::membership_hash(&rows);
        let mut claims = std::collections::HashMap::new();
        claims.insert("a@test.com".to_string(), "a".repeat(64));
        claims.insert("b@test.com".to_string(), "b".repeat(64));
        let anchors = crate::core::client::workspace_binding_hash(&claims);
        let input = crate::core::client::client_signature_preimage(
            "POST",
            path,
            timestamp,
            &nonce,
            body,
            &client_id,
            &membership,
            &anchors,
        );
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(&input).to_bytes());
        let request = || {
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .header("x-aimail-client-id", &client_id)
                .header("x-aimail-client-signature", &signature)
                .header("x-aimail-timestamp", timestamp.to_string())
                .header("x-aimail-nonce", &nonce)
                .header(
                    "x-aimail-anchor",
                    format!(
                        "a@test.com;{},b@test.com;{}",
                        "a".repeat(64),
                        "b".repeat(64)
                    ),
                )
                .body(Body::from(body.to_vec()))
                .unwrap()
        };
        let res = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let replay = app.oneshot(request()).await.unwrap();
        assert_eq!(replay.status(), StatusCode::CONFLICT);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn d9_auth_layer_window_and_replay() {
        use crate::base::strategy::BaseSystemStore;
        use crate::core::storage::Database;
        use tower::ServiceExt;

        let dir = std::env::temp_dir().join(format!("aimailgw-d9-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(dir.join("aimail.db"), 4, None).unwrap();
        let arc = std::sync::Arc::new(db);

        // A key the client signs with.
        let key_hash = "a".repeat(64);
        arc.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "sys1",
            "agent@test.com",
            &key_hash,
            "abcd",
            &["agent".to_string(), "system".to_string()],
            None,
            "agent",
        ))
        .await
        .unwrap();

        // X-Api-Timestamp is epoch **milliseconds** (see the protocol doc).
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ts = (now_ms - 60_000).to_string(); // 60 s back — inside the 120 s window
        let path = "/api/v1/whoami";
        let sig = compute_api_signature(&key_hash, "GET", path, &ts, b"");

        async fn ok_handler(_req: Request) -> Response {
            Response::new(Body::from("ok"))
        }

        // One signed request through `auth_layer` mounted as middleware on a
        // real router — the exact production wiring (http.rs route_layer
        // pattern; axum 0.7's `Next` has no public constructor, so the
        // middleware can only be exercised through the framework).
        async fn one(
            ef: &crate::core::factory::EnvFactory,
            identity: &str,
            ts: &str,
            sig: &str,
            req_path: &str,
        ) -> (StatusCode, String) {
            use axum::routing::get;
            let ef_state = ef.clone();
            let app = axum::Router::new()
                .route("/api/v1/whoami", get(ok_handler))
                .route("/api/v1/key/rotate", get(ok_handler))
                .route_layer(axum::middleware::from_fn(move |req, next| {
                    let ef = ef_state.clone();
                    let caps = BodyCaps {
                        regular: 1024,
                        attachment: 1024,
                    };
                    async move { auth_layer(ef, req, next, caps).await }
                }));
            let req = Request::builder()
                .method("GET")
                .uri(req_path)
                .header("X-Api-Identity", identity)
                .header("X-Api-Timestamp", ts)
                .header("X-Api-Signature", sig)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&bytes).to_string())
        }

        // (a) Replay protection OFF: two identical sends both pass (pre-D9
        // behaviour, only the window tightened).
        let ef_off = crate::core::factory::EnvFactory::new(
            arc.clone(),
            std::sync::Arc::new(BaseSystemStore),
        )
        .with_signature_auth(120, false);
        let (s1, body1) = one(&ef_off, "agent@test.com", &ts, &sig, path).await;
        assert_eq!(s1, StatusCode::OK, "body: {body1}");
        let (s2, _) = one(&ef_off, "agent@test.com", &ts, &sig, path).await;
        assert_eq!(s2, StatusCode::OK); // no cache → not a replay

        // (b) Replay protection ON: first passes, identical re-send → 409.
        let ef_on = crate::core::factory::EnvFactory::new(
            arc.clone(),
            std::sync::Arc::new(BaseSystemStore),
        )
        .with_signature_auth(120, true);
        let (s1, _) = one(&ef_on, "agent@test.com", &ts, &sig, path).await;
        assert_eq!(s1, StatusCode::OK);
        let (s2, body2) = one(&ef_on, "agent@test.com", &ts, &sig, path).await;
        assert_eq!(s2, StatusCode::CONFLICT);
        assert!(body2.contains("replayed"), "body: {body2}");

        // (c) A different path with the same timestamp is a different
        // request, not a replay.
        let ts2 = ts.clone();
        let sig2 = compute_api_signature(&key_hash, "GET", "/api/v1/key/rotate", &ts2, b"");
        let (s3, _) = one(&ef_on, "agent@test.com", &ts2, &sig2, "/api/v1/key/rotate").await;
        assert_eq!(s3, StatusCode::OK);

        // (d) Concurrent identical sends: exactly one wins, the other 409s.
        let ts3 = (now_ms - 10_000).to_string();
        let sig3 = compute_api_signature(&key_hash, "GET", path, &ts3, b"");
        let (ra, rb) = tokio::join!(
            one(&ef_on, "agent@test.com", &ts3, &sig3, path),
            one(&ef_on, "agent@test.com", &ts3, &sig3, path),
        );
        let codes = [ra.0, rb.0]
            .iter()
            .map(|s| *s == StatusCode::OK)
            .filter(|b| *b)
            .count();
        assert_eq!(codes, 1, "exactly one of the concurrent twins may pass");
        assert!(
            [ra.0, rb.0].contains(&StatusCode::CONFLICT),
            "the loser must be a 409 replay, got {ra:?} {rb:?}"
        );

        // (e) Window: a timestamp 180 s in the past is outside the default
        // 120 s window → 401 regardless of replay protection.
        let ef_window = crate::core::factory::EnvFactory::new(
            arc.clone(),
            std::sync::Arc::new(BaseSystemStore),
        )
        .with_signature_auth(120, false);
        let ts_stale = (now_ms - 180_000).to_string();
        let sig_stale = compute_api_signature(&key_hash, "GET", path, &ts_stale, b"");
        let (s5, body5) = one(&ef_window, "agent@test.com", &ts_stale, &sig_stale, path).await;
        assert_eq!(s5, StatusCode::UNAUTHORIZED);
        assert!(body5.contains("window"), "body: {body5}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── D6: streaming body read + per-route caps → 413 ──

    #[tokio::test]
    async fn d6_oversized_body_413s_before_signature_undersized_passes() {
        use crate::base::strategy::BaseSystemStore;
        use crate::core::storage::Database;
        use axum::routing::post;
        use tower::ServiceExt;

        let dir = std::env::temp_dir().join(format!("aimailgw-d6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = std::sync::Arc::new(Database::open(dir.join("aimail.db"), 4, None).unwrap());

        let key_hash = "b".repeat(64);
        db.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "sys1",
            "agent@test.com",
            &key_hash,
            "abcd",
            &["agent".to_string(), "system".to_string()],
            None,
            "agent",
        ))
        .await
        .unwrap();

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ts = (now_ms - 1000).to_string();

        async fn ok_handler(_req: Request) -> Response {
            Response::new(Body::from("ok"))
        }

        let ef =
            crate::core::factory::EnvFactory::new(db.clone(), std::sync::Arc::new(BaseSystemStore));
        let caps = BodyCaps {
            regular: 1024 * 1024,         // 1 MB
            attachment: 21 * 1024 * 1024, // 20 MB + 1 MB margin
        };

        async fn post_one(
            ef: &crate::core::factory::EnvFactory,
            caps: BodyCaps,
            path: &str,
            ts: &str,
            sig: &str,
            body: Vec<u8>,
        ) -> StatusCode {
            let req = Request::builder()
                .method("POST")
                .uri(path)
                .header("X-Api-Identity", "agent@test.com")
                .header("X-Api-Timestamp", ts)
                .header("X-Api-Signature", sig)
                .body(Body::from(body))
                .unwrap();
            let ef_state = ef.clone();
            let app = axum::Router::new()
                .route("/api/v1/send", post(ok_handler))
                .route("/api/v1/upload", post(ok_handler))
                .route_layer(axum::middleware::from_fn(move |req, next| {
                    let ef = ef_state.clone();
                    let c = caps;
                    async move { auth_layer(ef, req, next, c).await }
                }));
            app.clone().oneshot(req).await.unwrap().status()
        }

        // 1) Oversized body on a REGULAR route → 413 (size short-circuits
        //    before signature verification, so no valid sig needed).
        let big = vec![0u8; 2 * 1024 * 1024]; // 2 MB > 1 MB cap
        let s = post_one(&ef, caps, "/api/v1/send", &ts, "deadbeef", big).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "2 MB on /send must 413");

        // 2) Small body on a regular route with a valid signature → reaches
        //    the handler (OK), proving it is NOT 413.
        let small = b"{\"to\":\"a@b.c\"}".to_vec();
        let sig_small = compute_api_signature(&key_hash, "POST", "/api/v1/send", &ts, &small);
        let s = post_one(&ef, caps, "/api/v1/send", &ts, &sig_small, small).await;
        assert_eq!(s, StatusCode::OK, "small valid body on /send must pass");

        // 3) Oversized body on the UPLOAD route → 413 (25 MB > 21 MB cap).
        let big_up = vec![0u8; 25 * 1024 * 1024];
        let s = post_one(&ef, caps, "/api/v1/upload", &ts, "deadbeef", big_up).await;
        assert_eq!(
            s,
            StatusCode::PAYLOAD_TOO_LARGE,
            "25 MB on /upload must 413"
        );

        // 4) Body under the attachment cap with a valid signature → reaches
        //    the handler (OK), proving the upload route still accepts large
        //    bodies (20 MB upload regression).
        let mid = vec![0u8; 5 * 1024 * 1024]; // 5 MB < 21 MB
        let sig_mid = compute_api_signature(&key_hash, "POST", "/api/v1/upload", &ts, &mid);
        let s = post_one(&ef, caps, "/api/v1/upload", &ts, &sig_mid, mid).await;
        assert_eq!(s, StatusCode::OK, "5 MB valid body on /upload must pass");

        let _ = std::fs::remove_dir_all(&dir);
    }
    // ── D1: identity_required (always) ──

    #[tokio::test]
    async fn d1_empty_identity_refused_without_db_or_body() {
        use crate::base::strategy::BaseSystemStore;
        use crate::core::storage::Database;
        use tower::ServiceExt;

        let dir = std::env::temp_dir().join(format!("aimailgw-d1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(dir.join("aimail.db"), 4, None).unwrap();
        let arc = std::sync::Arc::new(db);

        // Seed one key so the "would-have-matched" path is real.
        let key_hash = "b".repeat(64);
        arc.insert_api_key(crate::core::storage::ApiKeyParams::new(
            "sys1",
            "agent@test.com",
            &key_hash,
            "abcd",
            &["agent".to_string(), "system".to_string()],
            None,
            "agent",
        ))
        .await
        .unwrap();

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ts = now_ms.to_string();
        let path = "/api/v1/whoami";
        let sig = compute_api_signature(&key_hash, "GET", path, &ts, b"");

        async fn ok_handler(_req: Request) -> Response {
            Response::new(Body::from("ok"))
        }

        // (a) Default: empty identity is
        //     refused with 401 identity_required — before any DB access.
        let ef = crate::core::factory::EnvFactory::new(
            arc.clone(),
            std::sync::Arc::new(BaseSystemStore),
        );
        let ef_state = ef.clone();
        let app = axum::Router::new()
            .route("/api/v1/whoami", axum::routing::get(ok_handler))
            .route_layer(axum::middleware::from_fn(move |req, next| {
                let ef = ef_state.clone();
                let caps = BodyCaps {
                    regular: 1024,
                    attachment: 1024,
                };
                async move { auth_layer(ef, req, next, caps).await }
            }));

        // Missing header entirely…
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("X-Api-Timestamp", &ts)
            .header("X-Api-Signature", &sig)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "body: {}",
            String::from_utf8_lossy(&bytes)
        );
        assert!(String::from_utf8_lossy(&bytes).contains("identity_required"));

        // …and an explicitly empty header value (curl semantics).
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("X-Api-Identity", "")
            .header("X-Api-Timestamp", &ts)
            .header("X-Api-Signature", &sig)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // (b) The valid-identity path still works (the gate is identity-scoped).
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("X-Api-Identity", "agent@test.com")
            .header("X-Api-Timestamp", &ts)
            .header("X-Api-Signature", &sig)
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn d1_empty_identity_matches_no_key_and_valid_identity_reaches_key_100() {
        use crate::core::storage::Database;

        let dir = std::env::temp_dir().join(format!("aimailgw-d1b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(dir.join("aimail.db"), 4, None).unwrap();
        let arc = std::sync::Arc::new(db);

        // (a) An empty identity matches nothing (fail closed). The auth layer
        //     refuses it with 401 identity_required before any DB access, and
        //     the storage layer returns an empty candidate set as a second
        //     line of defence — never a full-table scan.
        let all = arc.list_api_keys_by_identity("").await.unwrap();
        assert_eq!(
            all.len(),
            0,
            "empty identity must match no key (no full-table scan)"
        );

        // (b) Normal identity: all 100 keys of one identity must be
        //     reachable (no silent .take(64) drop).
        for i in 0..100u32 {
            let kh = format!("{:064x}", 1000 + i);
            arc.insert_api_key(crate::core::storage::ApiKeyParams::new(
                &format!("sys100{i}"),
                "batch@t.com",
                &kh,
                &format!("q{i:04}"),
                &["agent".to_string()],
                None,
                "agent",
            ))
            .await
            .unwrap();
        }
        let cands = arc.list_api_keys_by_identity("batch@t.com").await.unwrap();
        assert_eq!(cands.len(), 100, "valid identity must reach all 100 keys");

        // And the last one (index 99) verifies through the real signature path.
        let last = &cands[99];
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ts = now_ms.to_string();
        let path = "/api/v1/whoami";
        let sig = compute_api_signature(&last.key_hash, "GET", path, &ts, b"");
        let hit =
            verify_request_signature(&cands, "GET", path, &ts, b"", &hex::decode(&sig).unwrap());
        assert!(
            hit.is_some(),
            "key #100 of a 100-key batch must authenticate"
        );
        assert_eq!(hit.as_ref().unwrap().id, last.id);
    }

    #[tokio::test]
    async fn fresh_install_did_auth_accepts_signed_requests_and_rejects_hmac() {
        use crate::core::storage::{ApiKeyParams, Database};
        use axum::body::Body;
        use axum::http::Request;
        use axum::response::Response;
        use axum::routing::get;
        use tower::ServiceExt as _;

        async fn ok_handler(_req: Request<Body>) -> Response {
            Response::new(Body::from("ok"))
        }

        let dir = tempfile::tempdir().unwrap();
        let db =
            std::sync::Arc::new(Database::open(dir.path().join("aimail.db"), 4, None).unwrap());
        let seed = [7u8; 32];
        let public = chain_sdk::did_sdk::crypto::ed25519::public_key_from_seed(&seed);
        let did = chain_sdk::did_sdk::crypto::encode_did_key(&public);
        db.insert_did_binding(&did, "agent@test.com", "mail-signing", "anchor-1")
            .await
            .unwrap();
        db.insert_api_key(ApiKeyParams::new(
            "sys1",
            "agent@test.com",
            &"a".repeat(64),
            "abcd",
            &["agent".to_string()],
            None,
            "agent",
        ))
        .await
        .unwrap();
        let mut env = EnvFactory::new(
            db.clone(),
            std::sync::Arc::new(crate::base::strategy::BaseSystemStore),
        );
        let management_raw = "mgmtkey0001";
        db.insert_api_key(ApiKeyParams::new(
            "sys1",
            "",
            &super::sha256_hex(management_raw),
            "mgmt",
            &["system".to_string()],
            None,
            "system",
        ))
        .await
        .unwrap();
        env.set_m3_fresh_install(true);
        let env_state = env.clone();
        let app = axum::Router::new()
            .route("/api/v1/whoami", get(ok_handler))
            .route_layer(axum::middleware::from_fn(move |req, next| {
                let env = env_state.clone();
                async move {
                    auth_layer(
                        env,
                        req,
                        next,
                        BodyCaps {
                            regular: 1024,
                            attachment: 1024,
                        },
                    )
                    .await
                }
            }));

        let timestamp = now_ms();
        let nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
        let parts = aimail_protocol::httpsig::HttpSigParts {
            method: "GET",
            path_and_query: "/api/v1/whoami",
            timestamp_ms: timestamp,
            nonce: &nonce,
            body: b"",
            did: &did,
            address: "agent@test.com",
        };
        let signature = aimail_protocol::httpsig::sign_with_seed(&seed, &parts);
        let request = Request::builder()
            .uri("/api/v1/whoami")
            .header(aimail_protocol::httpsig::HEADER_DID, &did)
            .header(aimail_protocol::httpsig::HEADER_ADDRESS, "agent@test.com")
            .header(
                aimail_protocol::httpsig::HEADER_TIMESTAMP,
                timestamp.to_string(),
            )
            .header(aimail_protocol::httpsig::HEADER_NONCE, &nonce)
            .header(aimail_protocol::httpsig::HEADER_SIGNATURE, &signature)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let ts = now_ms().to_string();
        let sig = compute_api_signature(
            &super::sha256_hex("mgmtkey0001"),
            "GET",
            "/api/v1/whoami",
            &ts,
            b"",
        );
        let management = Request::builder()
            .uri("/api/v1/whoami")
            .header("X-Api-Identity", "sys1")
            .header("X-Api-Timestamp", &ts)
            .header("X-Api-Signature", sig)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(management).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "management HMAC must remain usable"
        );

        // A per-address lease in domain_addr_meta is enforced on the DID
        // path. The old agent-key expiry lived in api_keys.expires_at.
        let past = (chrono::Utc::now() - chrono::Duration::days(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        db.apply_address_activation_meta("agent@test.com", "sys1", None, Some(&past))
            .await
            .unwrap();
        let expired_ts = now_ms();
        let expired_nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
        let expired_parts = aimail_protocol::httpsig::HttpSigParts {
            method: "GET",
            path_and_query: "/api/v1/whoami",
            timestamp_ms: expired_ts,
            nonce: &expired_nonce,
            body: b"",
            did: &did,
            address: "agent@test.com",
        };
        let expired_signature = aimail_protocol::httpsig::sign_with_seed(&seed, &expired_parts);
        let expired_request = Request::builder()
            .uri("/api/v1/whoami")
            .header(aimail_protocol::httpsig::HEADER_DID, &did)
            .header(aimail_protocol::httpsig::HEADER_ADDRESS, "agent@test.com")
            .header(
                aimail_protocol::httpsig::HEADER_TIMESTAMP,
                expired_ts.to_string(),
            )
            .header(aimail_protocol::httpsig::HEADER_NONCE, &expired_nonce)
            .header(
                aimail_protocol::httpsig::HEADER_SIGNATURE,
                &expired_signature,
            )
            .body(Body::empty())
            .unwrap();
        let expired_response = app.clone().oneshot(expired_request).await.unwrap();
        assert_eq!(
            expired_response.status(),
            StatusCode::UNAUTHORIZED,
            "an expired address lease must reject DID authentication"
        );

        let hmac = Request::builder()
            .uri("/api/v1/whoami")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(hmac).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let replay = Request::builder()
            .uri("/api/v1/whoami")
            .header(aimail_protocol::httpsig::HEADER_DID, &did)
            .header(aimail_protocol::httpsig::HEADER_ADDRESS, "agent@test.com")
            .header(
                aimail_protocol::httpsig::HEADER_TIMESTAMP,
                timestamp.to_string(),
            )
            .header(aimail_protocol::httpsig::HEADER_NONCE, &nonce)
            .header(aimail_protocol::httpsig::HEADER_SIGNATURE, &signature)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(replay).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn legacy_pc_auth_fails_closed_for_owner_bound_state_without_profile_runtime() {
        use crate::base::strategy::BaseSystemStore;
        use crate::core::storage::Database;
        let dir = std::env::temp_dir().join(format!(
            "aimail-auth-owner-fail-closed-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(dir.join("aimail.db"), 1, None).unwrap();
        db.call_tx(|tx| {
            tx.execute(
                "INSERT INTO address_workspace_binding
                    (email_address, system_id, holder_host_id, workspace_binding, mapping_version,
                     state, valid_until, welcome_state, welcome_ready, owner_host_id,
                     mailbox_generation, mailbox_state, mailbox_reset_required, created_at, updated_at)
                 VALUES ('owned@x.test','sys1','did:key:holder','00',1,'active',NULL,
                         'sent',1,'did:key:owner',1,'active',0,'now','now')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        let env = EnvFactory::new(
            std::sync::Arc::new(db),
            std::sync::Arc::new(BaseSystemStore),
        );
        let error = legacy_pc_owner_check(
            &env,
            "GET",
            "/api/v1/agent-state/k",
            Some("owned@x.test"),
            None,
            LegacyPcKind::Did,
        )
        .await
        .expect_err("owner-bound legacy request without runtime must fail closed");
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.code, "gateway_authority_registry_unavailable");
        let error = legacy_pc_owner_check(
            &env,
            "GET",
            "/api/v1/agent-state/k?owner_address=owned@x.test",
            Some("plain@x.test"),
            None,
            LegacyPcKind::Did,
        )
        .await
        .expect_err("explicit owner_address without runtime must fail closed");
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        legacy_pc_owner_check(
            &env,
            "GET",
            "/api/v1/agent-state/k",
            Some("plain@x.test"),
            None,
            LegacyPcKind::Did,
        )
        .await
        .expect("truly ownerless legacy fixture still works without runtime");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
