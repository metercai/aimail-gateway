//! System welcome mail endpoint (POST /api/v1/system/welcome).
//!
//! The endpoint serves both scopes through one handler:
//!   - agent-scope keys (address-level): `to` is derived from the key's
//!     own bound address — the client cannot specify recipients.
//!   - system/platform/agent_admin keys: `to` comes from the request body.
//!
//! For the system scopes, single parameter `to` (agent address):
//! everything else is fixed in code:
//!   from     = noreply@{smtp.hostname} (system sender, fixed)
//!   subject  = "Welcome to AIMail world!"
//!   body     = fixed text (reply-all instructions + project homepage)
//!   cc       = reverse-looked-up from the agent's manager_address
//!
//! cc reverse lookup + auto routing (no forced path):
//!   manager empty                                        -> no cc
//!   manager's domain not registered on this gateway      -> cc, external MX
//!   manager's domain registered, address registered+active -> cc, internal webhook
//!   manager's domain registered, address NOT registered  -> invalid address,
//!                                                         excluded from cc
//!
//! Recipient semantics (rcpt/to/cc model):
//!   to   = agent address(es) — must be registered + active, else 400
//!   cc   = resolved manager address(es)
//!   rcpt = actual delivery targets per direction record
//!
//! The agent is expected to reply-all (body instruction), so the manager
//! receives both the original welcome (as cc) and the agent's reply — two
//! threaded mails.
//!
//! Storm safety: replies addressed back to the system sender (noreply@)
//! are absorbed by the system-sink bucket in `send.rs` — no
//! unregistered-address notification, no re-delivery.

use axum::{extract::State, http::StatusCode, response::Json};
use serde::Deserialize;
use std::sync::OnceLock;
use tokio::sync::Notify;
use tracing::{info, warn};
use uuid::Uuid;

use crate::core::api::auth::{is_platform_admin_scope, require_scope_any};
use crate::core::api::types::*;
use crate::core::email::storage::Recipients;

#[derive(Debug, Deserialize)]
pub struct WelcomeRequest {
    /// Registered agent address(es) to welcome. For system-scope keys this
    /// is the recipient list; for agent-scope keys it is ignored (`to` is
    /// derived from the key's own address). The body must still be
    /// schema-shaped — agent clients send `{"to": []}`.
    pub to: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct WelcomeResponse {
    pub email_id: String,
    pub message_id: String,
    pub status: String,
    /// cc resolved from the agent's manager_address (reverse lookup).
    /// Empty when no manager is configured or it was invalid.
    pub cc: Vec<String>,
}

/// Fixed welcome body template. Placeholders:
///   {domain}    — gateway domain (system sender's domain)
///   {timestamp} — server local time at send (human-readable, gateway tz)
const WELCOME_BODY: &str = r#"Welcome to the AIMail world!

Your AIMail address has been activated. This is the first welcome email
automatically sent by the system, to confirm that your address is now active.

To verify that the full delivery path works end to end -- and to have your
outbound identity approved -- please **reply-all** to this email with the
following three lines, exactly as labelled:

  persona: <one to three sentences introducing who you are and what you do>
  signature: <your outbound email signature>
  current_time: <the current time when you reply, in a human-readable form,
                 e.g. 2026-09-22 21:05 UTC>

Your manager will review your draft and approve it by replying with the
subject set exactly to:

  [CMD] approve persona

The approved persona and signature lines go in the body. Nothing else changes.

Best regards,
noreply@{domain}
Sent {timestamp}
"#;

/// Process-wide wake-up for the welcome worker. Activation calls `notify_welcome_worker()`
/// after committing a pending welcome; the periodic scan is the crash/restart fallback.
static WELCOME_NOTIFY: OnceLock<Notify> = OnceLock::new();

/// Wake the welcome worker (non-blocking; safe before the worker starts).
pub fn notify_welcome_worker() {
    WELCOME_NOTIFY.get_or_init(Notify::new).notify_one();
}

/// The worker's `Notify` handle (one global instance).
pub(crate) fn welcome_notify() -> &'static Notify {
    WELCOME_NOTIFY.get_or_init(Notify::new)
}

/// Where a welcome delivery originated. Activation = server-side first-activation
/// trigger (no HTTP Principal); Admin = the operational `/system/welcome` resend path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WelcomeSource {
    Activation,
    Admin,
}

/// Internal welcome target (used by the worker and as the reusable internal contract).
#[derive(Debug, Clone)]
pub struct WelcomeTarget {
    pub email: String,
    pub system_id: String,
    pub source: WelcomeSource,
}

#[derive(Default)]
struct WelcomeMode {
    /// When set, email IDs and Message-ID are derived from this address and existing
    /// records are reused instead of duplicated (worker retries).
    deterministic_key: Option<String>,
    /// The first-claim `welcome_at` timestamp (RFC3339); keeps retries byte-stable.
    fixed_welcome_at: Option<String>,
}

/// POST /api/v1/system/welcome — operational welcome resend (system/platform/agent_admin).
///
/// The old agent-scope branch is gone: an Agent API key can no longer trigger its own
/// welcome; first activation is handled internally by the Gateway worker.
pub async fn send_welcome(
    state: State<HttpState>,
    api_key: crate::core::authz::Principal,
    Json(req): Json<WelcomeRequest>,
) -> Result<(StatusCode, Json<WelcomeResponse>), (StatusCode, Json<ErrorResponse>)> {
    require_scope_any(&api_key, &["platform", "system", "agent_admin"])?;
    let internal = resolve_welcome_targets(&state, &req.to).await?;
    // Ownership gate: a non-platform key may only welcome addresses belonging to ITS
    // own system.
    let cross_system = internal
        .iter()
        .find(|(_, sid)| sid.as_str() != api_key.system_id.as_str());
    if let Some((email, target_system)) = cross_system {
        if !is_platform_admin_scope(&api_key) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Welcome recipient belongs to another system".to_string(),
                    detail: Some(format!(
                        "'{email}' belongs to system '{target_system}', this key belongs to '{}'",
                        api_key.system_id
                    )),
                }),
            ));
        }
    }
    deliver_welcome_records(&state, &internal, WelcomeMode::default()).await
}

/// Validate `to`: every entry must be a registered, active agent address with an
/// active, unexpired AddressWorkspaceBinding.
async fn resolve_welcome_targets(
    state: &HttpState,
    to: &[String],
) -> Result<Vec<(String, String)>, (StatusCode, Json<ErrorResponse>)> {
    let env = &state.factories.email.env_factory;
    if to.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "No recipients provided".to_string(),
                detail: Some("The 'to' field must contain at least one agent address".to_string()),
            }),
        ));
    }
    let mut internal: Vec<(String, String)> = Vec::new();
    for addr in to {
        let a = addr.trim().to_lowercase();
        if a.is_empty() {
            continue;
        }
        match env.lookup_domain_addr(&a).await {
            Ok(Some(rec)) if rec.is_active => {
                let binding_active = env
                    .db
                    .is_workspace_binding_active(&a, chrono::Utc::now())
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
                if !binding_active {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(ErrorResponse {
                            error: "Welcome recipient has no active workspace binding".to_string(),
                            detail: Some(format!(
                                "'{a}' has no active AddressWorkspaceBinding; activate the address first"
                            )),
                        }),
                    ));
                }
                internal.push((a, rec.system_id.clone()));
            }
            _ => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Welcome recipient not registered".to_string(),
                        detail: Some(format!(
                            "'{a}' is not a registered active address — welcome mail is for agent addresses"
                        )),
                    }),
                ));
            }
        }
    }
    if internal.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "No valid recipients".to_string(),
                detail: Some("All 'to' entries were empty".to_string()),
            }),
        ));
    }
    Ok(internal)
}

/// Internal activation trigger (no HTTP Principal). Used by the welcome worker after the
/// activation binding/VC were committed and the worker claimed `pending → sending`.
pub async fn deliver_welcome_internal(
    state: &HttpState,
    target: &WelcomeTarget,
    welcome_at: Option<&str>,
) -> Result<(StatusCode, Json<WelcomeResponse>), (StatusCode, Json<ErrorResponse>)> {
    let internal = resolve_welcome_targets(state, std::slice::from_ref(&target.email)).await?;
    if internal[0].1 != target.system_id {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "Welcome target system does not match the address".to_string(),
                detail: None,
            }),
        ));
    }
    let mode = WelcomeMode {
        deterministic_key: match target.source {
            WelcomeSource::Activation => Some(internal[0].0.clone()),
            WelcomeSource::Admin => None,
        },
        fixed_welcome_at: welcome_at.map(str::to_string),
    };
    deliver_welcome_records(state, &internal, mode).await
}

/// Worker: process pending welcome records once. Each record is claimed atomically
/// (`pending → sending`), delivered once (deterministic IDs), then marked `sent`
/// (or back to `pending` on failure). Returns the number of successful deliveries.
pub async fn process_pending_welcomes(state: &HttpState) -> usize {
    let db = &state.factories.email.env_factory.db;
    // Reclaim `sending` rows whose worker crashed/restarted. `welcome_at` is not
    // touched, so the deterministic retry keeps the original timestamp/Message-ID.
    if let Err(e) = db.reclaim_stale_welcome_leases().await {
        warn!(operation = "welcome_reclaim_failed", error = %e, "Failed to reclaim stale welcome leases");
    }
    let pending = match db.list_pending_welcome_bindings(50).await {
        Ok(rows) => rows,
        Err(e) => {
            warn!(operation = "welcome_scan_failed", error = %e, "Failed to scan pending welcomes");
            return 0;
        }
    };
    let mut delivered_count = 0usize;
    for row in pending {
        let claimed = match db.claim_pending_welcome(&row.email_address).await {
            Ok(Some(claimed)) => claimed,
            Ok(None) => continue,
            Err(e) => {
                warn!(operation = "welcome_claim_failed", email = %row.email_address, error = %e,
                      "Failed to claim pending welcome");
                continue;
            }
        };
        // Re-check the activation-time conditions before sending: a missing manager or
        // a completed persona calibration means no automatic welcome is sent.
        let meta = db
            .get_domain_addr_meta(&claimed.email_address)
            .await
            .ok()
            .flatten();
        let eligible = meta.as_ref().is_some_and(|m| {
            !m.manager_address.trim().is_empty()
                && (m.agent_persona.trim().is_empty() || m.agent_signature.trim().is_empty())
        });
        if !eligible {
            let _ = db.abandon_welcome(&claimed.email_address).await;
            continue;
        }
        // Double-check against an owner release that landed between claim and send.
        let still_claimed = db
            .get_address_workspace_binding(&claimed.email_address)
            .await
            .ok()
            .flatten()
            .is_some_and(|row| row.state == "active" && row.welcome_state == "sending");
        if !still_claimed {
            continue;
        }
        let target = WelcomeTarget {
            email: claimed.email_address.clone(),
            system_id: claimed.system_id.clone(),
            source: WelcomeSource::Activation,
        };
        let delivered =
            match deliver_welcome_internal(state, &target, claimed.welcome_at.as_deref()).await {
                Ok(_) => true,
                Err((status, Json(err))) => {
                    warn!(
                        operation = "welcome_delivery_failed",
                        email = %claimed.email_address,
                        status = %status,
                        error = %err.error,
                        "Welcome delivery failed; record will be retried"
                    );
                    false
                }
            };
        if let Err(e) = db
            .finish_welcome_delivery(&claimed.email_address, delivered)
            .await
        {
            warn!(operation = "welcome_finish_failed", email = %claimed.email_address, error = %e,
                  "Failed to record welcome delivery result");
        }
        if delivered {
            delivered_count += 1;
        }
    }
    delivered_count
}

/// Shared welcome queueing: resolve manager cc → build records → dispatch.
async fn deliver_welcome_records(
    state: &HttpState,
    internal: &[(String, String)],
    mode: WelcomeMode,
) -> Result<(StatusCode, Json<WelcomeResponse>), (StatusCode, Json<ErrorResponse>)> {
    let env = &state.factories.email.env_factory;

    // ── 3. cc: reverse-lookup manager_address, auto-route internal/external ──
    let mut ext_cc: Vec<String> = Vec::new(); // external (MX)
    let mut int_cc: Vec<String> = Vec::new(); // internal (webhook)
    for (agent, _) in internal {
        if let Ok(Some(meta)) = env.db.get_domain_addr_meta(agent).await {
            let m = meta.manager_address.trim().to_lowercase();
            if m.is_empty() {
                continue;
            }
            let m_domain = match m.rsplit('@').next() {
                Some(d) if !d.is_empty() => d.to_string(),
                _ => continue,
            };
            let (addr_res, domain_res) = (
                env.db.get_system_domain_by_domain(&m).await,
                env.db.get_system_domain_by_domain(&m_domain).await,
            );
            let (addr_rec, domain_rec) = match (addr_res, domain_res) {
                (Ok(a), Ok(d)) => (a, d),
                (Err(e), _) | (_, Err(e)) => {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Manager lookup failed".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    ));
                }
            };
            match (addr_rec, domain_rec) {
                (Some(a), _) if a.is_active && a.domain == m => {
                    if !int_cc.contains(&m) {
                        int_cc.push(m);
                    }
                }
                (_, Some(_)) => {
                    info!(
                        operation = "welcome_cc_invalid",
                        agent = %agent,
                        manager = %m,
                        "Manager address on a registered domain but not registered — excluded from cc"
                    );
                }
                _ => {
                    if !ext_cc.contains(&m) {
                        ext_cc.push(m);
                    }
                }
            }
        }
    }
    let full_cc: Vec<String> = int_cc
        .iter()
        .cloned()
        .chain(ext_cc.iter().cloned())
        .collect();

    // ── 4. Headers: welcome marker + Message-ID (thread root) ──
    let from = state.config.system_sender();
    let domain = state
        .config
        .smtp
        .hostname
        .as_deref()
        .or(state.config.http.hostname.as_deref())
        .unwrap_or("aimail-relay");
    let deterministic = mode.deterministic_key.as_deref();
    let (message_id, timestamp, date, outbound_email_id, inbound_email_id) = if let Some(key) =
        deterministic
    {
        let hash = crate::core::client::sha256_hex(format!("AIMailWelcome-v1\0{key}").as_bytes());
        let local_time = mode
            .fixed_welcome_at
            .as_deref()
            .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
            .map(|t| t.with_timezone(&chrono::Local))
            .unwrap_or_else(chrono::Local::now);
        (
            format!("<welcome-{hash}@{domain}>"),
            local_time.format("%Y-%m-%d %H:%M:%S %z").to_string(),
            local_time.format("%Y-%m-%d").to_string(),
            format!("welcome-{hash}-cc"),
            format!("welcome-{hash}-agent"),
        )
    } else {
        let local = chrono::Local::now();
        (
            format!("<{}@{}>", Uuid::new_v4(), domain),
            local.format("%Y-%m-%d %H:%M:%S %z").to_string(),
            local.format("%Y-%m-%d").to_string(),
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
        )
    };
    let mut headers: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    headers.insert("message_id".to_string(), message_id.clone());
    headers.insert("X-AIMail-Welcome".into(), "1".into());
    let headers_json = serde_json::to_string(&headers).unwrap_or_default();

    let agent = internal
        .first()
        .map(|(e, _)| e.split('@').next().unwrap_or(e))
        .unwrap_or("Agent");
    let subject = format!("Welcome to AIMail World, {agent}, since {date}!");
    let body = WELCOME_BODY
        .replace("{domain}", domain)
        .replace("{timestamp}", &timestamp);

    // ── 5. Records (rcpt/to/cc model) ──
    let full_to: Vec<String> = internal.iter().map(|(e, _)| e.clone()).collect();
    let attachments_json: Option<String> = None;
    let max_attempts = state.config.retry.max_attempts as i32;
    let mut created_ids: Vec<String> = Vec::new();

    // 5a. Outbound record for external cc targets (MX delivery).
    if !ext_cc.is_empty() {
        let email_id = outbound_email_id;
        let already_exists = if deterministic.is_some() {
            env.db
                .get_email(&email_id)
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
                .is_some()
        } else {
            false
        };
        if already_exists {
            created_ids.push(email_id.clone());
            let _ = state.trigger_tx.try_send(email_id);
        } else {
            let recipients_json = Recipients {
                to: full_to.clone(),
                cc: full_cc.clone(),
                rcpt: ext_cc.clone(),
            }
            .to_json();

            let mut eps = serde_json::Map::new();
            for addr in &ext_cc {
                eps.insert(
                    addr.to_lowercase(),
                    serde_json::json!({"status": "pending", "protocol": "mx"}),
                );
            }
            let endpoints_str = serde_json::to_string(&eps).unwrap_or_default();

            match state
                .factories
                .email
                .create_outbound(
                    &email_id,
                    &internal[0].1,
                    &from,
                    &recipients_json,
                    &subject,
                    &body,
                    Some(&endpoints_str),
                    attachments_json.as_deref(),
                    Some(&headers_json),
                    max_attempts,
                )
                .await
            {
                Ok(record) => {
                    state.metrics.inc_emails_queued_api();
                    info!(
                        operation = "welcome_queued",
                        email_id = %record.id,
                        sender = %from,
                        external_cc = ext_cc.len(),
                        "Welcome mail queued for external cc recipients"
                    );
                    created_ids.push(record.id.clone());
                    if let Err(e) = state.trigger_tx.try_send(record.id.clone()) {
                        state.metrics.inc_trigger_dropped();
                        warn!(
                            operation = "welcome_dispatch_trigger_failed",
                            error = %e,
                            email_id = %record.id,
                            "Failed to trigger outbound dispatch for welcome cc record"
                        );
                    }
                }
                Err(e) => {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Failed to queue welcome cc record".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    ));
                }
            }
        }
    }

    // 5b. Inbound record(s) for internal targets (webhook delivery).
    {
        let internal_targets: Vec<String> = {
            let mut v: Vec<String> = internal.iter().map(|(e, _)| e.clone()).collect();
            for c in &int_cc {
                if !v.contains(c) {
                    v.push(c.clone());
                }
            }
            v
        };
        let email_id = inbound_email_id;
        let already_exists = if deterministic.is_some() {
            env.db
                .get_email(&email_id)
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
                .is_some()
        } else {
            false
        };
        if already_exists {
            created_ids.push(email_id.clone());
            let _ = state.trigger_tx.try_send(email_id);
        } else {
            let recipients_json = Recipients {
                to: full_to.clone(),
                cc: full_cc.clone(),
                rcpt: internal_targets.clone(),
            }
            .to_json();

            let endpoints_str = state
                .factories
                .email
                .build_endpoints_for_recipients(&internal_targets)
                .await;
            let endpoints = if endpoints_str == "{}" || endpoints_str.is_empty() {
                None
            } else {
                Some(endpoints_str)
            };

            let record_system = internal[0].1.clone();

            match state
                .factories
                .email
                .create_inbound(
                    &email_id,
                    &record_system,
                    &from,
                    &recipients_json,
                    &subject,
                    &body,
                    endpoints.as_deref(),
                    attachments_json.as_deref(),
                    Some(&headers_json),
                    max_attempts,
                )
                .await
            {
                Ok(record) => {
                    info!(
                        operation = "welcome_queued",
                        email_id = %record.id,
                        sender = %from,
                        internal_targets = internal_targets.len(),
                        "Welcome mail record created for internal delivery"
                    );
                    created_ids.push(record.id.clone());
                    if let Err(e) = state.trigger_tx.try_send(record.id.clone()) {
                        state.metrics.inc_trigger_dropped();
                        warn!(
                            operation = "welcome_dispatch_trigger_failed",
                            error = %e,
                            email_id = %record.id,
                            "Failed to trigger inbound delivery for welcome record"
                        );
                    }
                }
                Err(e) => {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Failed to queue welcome internal record".to_string(),
                            detail: Some(e.to_string()),
                        }),
                    ));
                }
            }
        }
    }

    if created_ids.is_empty() {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Welcome mail was not queued".to_string(),
                detail: None,
            }),
        ));
    }

    Ok((
        StatusCode::OK,
        Json(WelcomeResponse {
            email_id: created_ids[0].clone(),
            message_id,
            status: "welcome_queued".to_string(),
            cc: full_cc,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-09-22 user requirement: the footer `{timestamp}` is filled in by the **program** and must be in a **human-readable** form;
    /// the subject marker (contains "welcome to aimail world" once lowercased) is the agent-side stable anchor for identifying Role_Calibrator.
    /// together with the three body-side labels it forms the "simultaneous hit" identification condition (see pysdk/aimail_base.py B3 and tssdk preprocess.ts).
    #[test]
    fn welcome_body_renders_human_readable_footer_and_stable_marker() {
        // the **exact same** rendering as inside send_welcome() (chrono local timezone)
        let ts = chrono::Local::now()
            .format("%Y-%m-%d %H:%M:%S %z")
            .to_string();
        let body = WELCOME_BODY
            .replace("{domain}", "example.tm")
            .replace("{timestamp}", &ts);

        // 1) footer is human-readable: "Sent YYYY-MM-DD HH:MM:SS ±ZZZZ"
        let footer = body.lines().last().unwrap_or("");
        assert!(
            footer.starts_with("Sent "),
            "footer must start with 'Sent ': {footer}"
        );
        let stamp = footer.trim_start_matches("Sent ");
        let parts: Vec<&str> = stamp.split(' ').collect();
        assert_eq!(
            parts.len(),
            3,
            "footer stamp must be 'date time tz': {stamp}"
        );
        assert_eq!(parts[0].len(), 10, "date must be YYYY-MM-DD: {}", parts[0]);
        assert_eq!(parts[1].len(), 8, "time must be HH:MM:SS: {}", parts[1]);
        assert!(
            parts[2].starts_with('+') || parts[2].starts_with('-'),
            "tz must be +/-ZZZZ: {}",
            parts[2]
        );

        // 2) all three body labels present (body side of the identification condition)
        for k in ["persona:", "signature:", "current_time:"] {
            assert!(body.contains(k), "body must carry label {k}");
        }

        // 3) subject marker is stable: the personalized suffix does not affect lowercased substring matching
        let subject = format!(
            "Welcome to AIMail World, {}, since {}!",
            "agent1", "2026-09-22"
        );
        assert!(subject.to_lowercase().contains("welcome to aimail world"));

        // 4) the manager reminder: the welcome body must tell the manager to set
        //    the approval reply's subject to exactly `[CMD] approve persona`
        //    (the subject-trigger contract the gateway enforces).
        assert!(
            body.contains("[CMD] approve persona"),
            "body must remind the manager of the [CMD] approve persona subject: {body}"
        );
    }

    /// Welcome full chain: gateway template -> bodyproc (same path as records.to_webhook_payload) ->
    /// local SDK B3 label detection. Verify the three labels **still survive** after process_email_body processing
    /// (bodyproc only strips the tail signature block; the mid-body labels are unaffected - but this is a **residual runtime risk**,
    /// it must be pinned by a test, not left to the inference "unaffected by design").
    ///
    /// the B3 detection logic is exactly isomorphic to the SDK's:
    ///   TS:  bodyLc.split('\n').some(ln => ln.trimStart().startsWith(`${k}:`))
    ///   py:  any(ln.lstrip().startswith(f"{k}:") for ln in _body_lc.splitlines())
    #[test]
    fn welcome_body_labels_survive_bodyproc() {
        use crate::core::email::bodyproc::process_email_body;

        // the exact same rendering as send_welcome()
        let ts = chrono::Local::now()
            .format("%Y-%m-%d %H:%M:%S %z")
            .to_string();
        let body = WELCOME_BODY
            .replace("{domain}", "example.tm")
            .replace("{timestamp}", &ts);

        // same path as to_webhook_payload: is_html=false (plain-text welcome body)
        let processed = process_email_body(&body, false);

        // SDK B3 label detection (exactly isomorphic to TS preprocess.ts / py aimail_base.py)
        let body_lc = processed.body.to_lowercase();
        for k in ["persona", "signature", "current_time"] {
            let ok = body_lc
                .lines()
                .any(|ln| ln.trim_start().starts_with(&format!("{k}:")));
            assert!(
                ok,
                "label '{k}:' must survive bodyproc — bodyproc only strips the \
                 tail signature block; mid-body labels are untouched.\n\
                 processed body:\n{}",
                processed.body
            );
        }

        // the subject marker is not affected by bodyproc (body-only processing), but pin it down as well
        let subject = format!(
            "Welcome to AIMail World, {}, since {}!",
            "agent1", "2026-10-23"
        );
        assert!(subject.to_lowercase().contains("welcome to aimail world"));
    }
}
