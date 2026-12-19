//! Outbound SMTP relay.

use std::sync::Arc;

use lettre::address::Address;
use lettre::address::Envelope;
use lettre::message::header::ContentType;
use lettre::message::{Mailbox, Message, MultiPart, SinglePart};
use lettre::AsyncTransport;
use lettre::Tokio1Executor;
use tracing::{error, info, warn};

use crate::core::config::RelayConfig;
use crate::core::email::factory::EmailFactory;
use crate::core::email::storage::EmailRecord;
use crate::core::email::utils::markdown_to_html;
use crate::core::errors::{AppError, AppResult};
use crate::core::smtp::mime::{build_with_attachments, parse_address};
use crate::core::smtp::mx_deliverer::MxDelivererImpl;
use crate::core::smtp::transport::{build_transport, SmtpTransportMode};
use crate::core::strategy::OutboundTransform;

// ── H-11: outbound recipient classification ──────────────────────

/// Classification of one outbound recipient, using the same rules as the send
/// API's internal/external split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecipientClass {
    /// Delivered internally (webhook / board / unregistered same-system
    /// address); must never appear in an SMTP envelope.
    Internal,
    /// Deliverable over SMTP/MX.
    External,
}

/// Normalize a domain for internal/external matching: trim, lowercase, drop
/// trailing dots, and convert an IDN to its ASCII (punycode) form via the URL
/// host parser (the same normalization the webhook target parser relies on).
pub(crate) fn normalize_domain_for_classification(domain: &str) -> String {
    let lowered = domain.trim().trim_end_matches('.').to_lowercase();
    if lowered.is_ascii() {
        return lowered;
    }
    reqwest::Url::parse(&format!("http://{lowered}/"))
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .map(|h| h.trim_end_matches('.').to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or(lowered)
}

/// Normalize a full email address for internal/external matching: trim,
/// lowercase, strip a trailing dot from the domain, and IDN→ASCII the domain.
pub(crate) fn normalize_address_for_classification(addr: &str) -> String {
    let trimmed = addr.trim().to_lowercase();
    match trimmed.rsplit_once('@') {
        Some((local, domain)) => {
            format!("{}@{}", local, normalize_domain_for_classification(domain))
        }
        None => normalize_domain_for_classification(&trimmed),
    }
}

fn raw_lower_without_trailing_dot(addr: &str) -> String {
    let lower = addr.trim().to_lowercase();
    match lower.rsplit_once('@') {
        Some((local, domain)) => format!("{}@{}", local, domain.trim_end_matches('.')),
        None => lower.trim_end_matches('.').to_string(),
    }
}

fn push_unique(out: &mut Vec<String>, value: String) {
    if !value.is_empty() && !out.iter().any(|v| v == &value) {
        out.push(value);
    }
}

/// Candidate lookup keys for an outbound recipient.
///
/// The send API strips a persona prefix before classifying (all addresses for
/// non-shared systems, only two-or-more-dot locals for shared systems) and
/// lowercases recipients on the way in. Records created before `rcpt` existed
/// (or with a stale `rcpt`) may still hold the un-stripped, mixed-case,
/// trailing-dot or IDN form, so we check every normalized representation and
/// the persona-stripped base form.
fn classification_address_candidates(addr: &str, system_id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let raw_lower = addr.trim().to_lowercase();
    let raw_no_dot = raw_lower_without_trailing_dot(addr);
    let normalized = normalize_address_for_classification(addr);

    push_unique(&mut out, normalized.clone());
    push_unique(&mut out, raw_lower.clone());
    push_unique(&mut out, raw_no_dot);

    // Persona-prefixed forms: mirror the send API's persona stripping rule.
    let shared_system = system_id.starts_with("shared-");
    for variant in [normalized, raw_lower] {
        if crate::board::addr::is_board_address(&variant) {
            continue;
        }
        let dots = variant
            .rsplit_once('@')
            .map(|(local, _)| local.matches('.').count())
            .unwrap_or(0);
        let should_strip = if shared_system { dots >= 2 } else { dots >= 1 };
        if !should_strip {
            continue;
        }
        let (base, persona) = crate::core::email::utils::strip_persona(&variant);
        if persona.is_empty() {
            continue;
        }
        push_unique(&mut out, normalize_address_for_classification(&base));
        push_unique(&mut out, raw_lower_without_trailing_dot(&base));
    }
    out
}

fn classification_domain_candidates(addresses: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for key in addresses {
        if let Some((_, domain)) = key.rsplit_once('@') {
            push_unique(&mut out, domain.to_string());
        }
    }
    out
}

/// H-11: classify an outbound recipient as internal (never put it in the SMTP
/// envelope) or external, using the same rules as the send API:
///
/// 1. board addresses (`*.a2a@`) are always internal;
/// 2. exact full-address match (normalized, plus persona-stripped base):
///    active and owned by `system_id` **or** by any `shared-*` system → internal;
/// 3. domain-level fallback: active bare domain owned by `system_id` →
///    internal (send API's "unregistered" bucket — auto-reply, not MX);
/// 4. otherwise external.
///
/// Database errors are propagated (fail closed: callers retry instead of
/// silently dropping or mis-classifying recipients).
pub(crate) async fn classify_outbound_recipient(
    env: &crate::core::factory::EnvFactory,
    recipient: &str,
    system_id: &str,
) -> AppResult<RecipientClass> {
    if crate::board::addr::is_board_address(recipient) {
        return Ok(RecipientClass::Internal);
    }

    let candidates = classification_address_candidates(recipient, system_id);
    for key in &candidates {
        match env.lookup_domain_addr(key).await {
            Ok(Some(record))
                if record.is_active
                    && (record.system_id == system_id
                        || record.system_id.starts_with("shared-")) =>
            {
                return Ok(RecipientClass::Internal);
            }
            Ok(_) => {}
            Err(e) => {
                warn!(
                    operation = "loopback_db_error",
                    recipient = %recipient,
                    key = %key,
                    error = %e,
                    "Database error during loopback lookup — failing closed"
                );
                return Err(e);
            }
        }
    }

    for key in classification_domain_candidates(&candidates) {
        match env.lookup_domain_addr(&key).await {
            Ok(Some(record)) if record.is_active && record.system_id == system_id => {
                return Ok(RecipientClass::Internal);
            }
            Ok(_) => {}
            Err(e) => {
                warn!(
                    operation = "loopback_db_error",
                    recipient = %recipient,
                    key = %key,
                    error = %e,
                    "Database error during loopback lookup — failing closed"
                );
                return Err(e);
            }
        }
    }

    Ok(RecipientClass::External)
}

// ── SmtpRelay ─────────────────────────────────────────────────────

/// Outbound SMTP relay — supports both upstream relay and direct MX modes.
pub struct SmtpRelay {
    transport: SmtpTransportMode,
    email_factory: Arc<EmailFactory>,
    outbound: Arc<dyn OutboundTransform>,
    /// Fixed system auto-reply sender (noreply@{gateway domain}). The system
    /// sender is never a deliverable mailbox — if it ever appears as a
    /// recipient (e.g. a reply-all to a welcome mail), it is excluded from
    /// SMTP envelope delivery unconditionally: when the gateway domain's MX
    /// points back at this gateway, envelope-delivering to it would bounce
    /// the mail straight back in (a storm vector).
    system_sender: String,
}

/// Resolve the effective sender address, preferring the persona-aware
/// address stored in headers["from"] over record.sender.
fn resolve_sender(record: &EmailRecord) -> AppResult<Address> {
    let headers = record.headers_parsed();
    if let Some(from_header) = headers.get("from").and_then(|v| v.as_str()) {
        if let Some(pos) = from_header.rfind('<') {
            let end = from_header.rfind('>').unwrap_or(from_header.len());
            let email = from_header[pos + 1..end].trim();
            if !email.is_empty() && email.contains('@') {
                return parse_address(email);
            }
        }
    }
    // record.sender may itself be display-name form — "Name <addr>" — e.g.
    // board init notifications use the board short id as display name.
    // lettre's Address::parse rejects that (Invalid email user), so extract
    // the inner address when present; a bare address parses as-is.
    let sender = record.sender.trim();
    if let Some(pos) = sender.rfind('<') {
        if let Some(end) = sender.rfind('>') {
            if pos + 1 < end {
                let email = sender[pos + 1..end].trim();
                if !email.is_empty() && email.contains('@') {
                    return parse_address(email);
                }
            }
        }
    }
    parse_address(sender)
}

impl SmtpRelay {
    /// Build an SMTP relay from config.
    ///
    /// When `relay.smtp_server` is set → relay mode (original, upstream SMTP).
    /// When `relay.smtp_server` is empty or None → direct MX delivery mode.
    pub fn from_config(
        config: &RelayConfig,
        email_factory: Arc<EmailFactory>,
        hostname: Option<&str>,
        outbound: Arc<dyn OutboundTransform>,
        dns_resolver: Option<Arc<hickory_resolver::TokioAsyncResolver>>,
    ) -> AppResult<Self> {
        let has_relay = config
            .smtp_server
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);

        let transport = if has_relay {
            SmtpTransportMode::Relay(build_transport(config, hostname)?)
        } else if let Some(resolver) = dns_resolver {
            let mx_overrides = config.mx_dns_override.clone().unwrap_or_default();
            SmtpTransportMode::DirectMx(Arc::new(MxDelivererImpl::new(resolver, mx_overrides)))
        } else {
            return Err(AppError::Config(
                "No relay config — set relay.smtp_server for SMTP relay delivery".into(),
            ));
        };

        Ok(SmtpRelay {
            transport,
            email_factory,
            outbound,
            system_sender: format!("noreply@{}", hostname.unwrap_or("aimail-relay")),
        })
    }

    /// Send an email — dispatches to relay or direct MX mode.
    pub async fn send_email(
        &self,
        record: &EmailRecord,
        attachment_data: Option<&[(String, String, Vec<u8>)]>,
    ) -> AppResult<()> {
        let html_body = if record.body.is_empty() {
            String::new()
        } else {
            markdown_to_html(&record.body)
        };
        let plain_body = record.body.clone();
        // Resolve sender with persona: prefer the full address from headers["from"]
        // (which preserves the persona prefix), fall back to record.sender.
        let from_addr = resolve_sender(record)?;

        let plain_part = SinglePart::builder()
            .header(ContentType::TEXT_PLAIN)
            .body(plain_body);
        let html_part = SinglePart::builder()
            .header(ContentType::TEXT_HTML)
            .body(html_body);
        let alt_part = MultiPart::alternative()
            .singlepart(plain_part)
            .singlepart(html_part);
        let email_body = match attachment_data {
            Some(att) if !att.is_empty() => build_with_attachments(alt_part, att),
            _ => alt_part,
        };
        let email_body = crate::core::smtp::mime::with_body_signed(email_body, record);

        let recipients = record.recipients_parsed();
        // Envelope (RCPT TO) = external recipients only — internal
        // recipients are delivered via webhook, never over SMTP.
        let external = self
            .filter_external_recipients(&recipients, &record.system_id)
            .await?;

        if external.is_empty() {
            info!(
                operation = "loopback_all",
                email_id = %record.id,
                "All recipients internal — no external delivery needed"
            );
            return Ok(());
        }

        // To/Cc headers = the full post-filter recipient list (external ∪
        // internal) so the final recipient sees every address, with the
        // to/cc slot distinction preserved.
        let header_to: Vec<Address> = recipients
            .to
            .iter()
            .filter_map(|r| parse_address(r).ok())
            .collect();
        let header_cc: Vec<Address> = recipients
            .cc
            .iter()
            .filter_map(|r| parse_address(r).ok())
            .collect();
        // If everything landed in Cc, the message still needs a To header —
        // fall back to the external set so the mail is well-formed.
        let header_to: Vec<Address> = if header_to.is_empty() {
            external.clone()
        } else {
            header_to
        };

        match &self.transport {
            SmtpTransportMode::Relay(transport) => {
                self.send_via_relay(
                    transport,
                    &from_addr,
                    &external,
                    &header_to,
                    &header_cc,
                    &email_body,
                    record,
                )
                .await
            }
            SmtpTransportMode::DirectMx(deliverer) => {
                deliverer
                    .deliver_via_mx(
                        &self.outbound,
                        &from_addr,
                        &external,
                        &header_to,
                        &header_cc,
                        &email_body,
                        record,
                        self.email_factory.as_ref(),
                    )
                    .await
            }
        }
    }

    /// Build display-name map from headers.to/cc ("Name <email>, ...").
    fn name_map_from_headers(
        headers: &serde_json::Value,
    ) -> std::collections::HashMap<String, String> {
        let mut map = std::collections::HashMap::new();
        for key in &["to", "cc"] {
            if let Some(val) = headers.get(key).and_then(|v| v.as_str()) {
                for part in val.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    if let Some(pos) = part.find('<') {
                        let name = part[..pos].trim().to_string();
                        let email = if let Some(end) = part.find('>') {
                            part[pos + 1..end].trim().to_lowercase()
                        } else {
                            continue;
                        };
                        if !name.is_empty() && !email.is_empty() {
                            map.insert(email, name);
                        }
                    }
                }
            }
        }
        map
    }

    /// Relay mode: all recipients via a single upstream SMTP.
    #[allow(clippy::too_many_arguments)] // explicit parameter list is deliberate: internal constructor/handler API
    async fn send_via_relay(
        &self,
        transport: &lettre::AsyncSmtpTransport<Tokio1Executor>,
        from_addr: &Address,
        envelope: &[Address],
        header_to: &[Address],
        header_cc: &[Address],
        email_body: &MultiPart,
        record: &EmailRecord,
    ) -> AppResult<()> {
        let subject = if record.subject.is_empty() {
            "(no subject)".to_string()
        } else {
            record.subject.clone()
        };
        let headers_val = record.headers_parsed();
        let name_map = Self::name_map_from_headers(&serde_json::Value::Object(headers_val.clone()));

        let from_name: Option<String> = headers_val
            .get("from")
            .and_then(|v| v.as_str())
            .and_then(|s| {
                if let Some(pos) = s.find('<') {
                    let n = s[..pos].trim().to_string();
                    if n.is_empty() {
                        None
                    } else {
                        Some(n)
                    }
                } else {
                    None
                }
            })
            .or_else(|| {
                // No From header (or no display name in it): fall back to a
                // "Name <addr>" form stored in record.sender, so display
                // names survive even when only the sender field carries it.
                let s = record.sender.trim();
                s.find('<').and_then(|pos| {
                    let n = s[..pos].trim().to_string();
                    if n.is_empty() {
                        None
                    } else {
                        Some(n)
                    }
                })
            });

        let mut builder = Message::builder()
            .from(Mailbox::new(from_name, from_addr.clone()))
            .subject(subject);
        for addr in header_to {
            let display = name_map.get(&addr.to_string().to_lowercase()).cloned();
            builder = builder.to(Mailbox::new(display, addr.clone()));
        }
        for addr in header_cc {
            let display = name_map.get(&addr.to_string().to_lowercase()).cloned();
            builder = builder.cc(Mailbox::new(display, addr.clone()));
        }
        if let Some(v) = headers_val
            .get("message_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            builder = builder.header(lettre::message::header::MessageId::from(v.to_string()));
        }
        if let Some(v) = headers_val
            .get("in_reply_to")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            builder = builder.header(lettre::message::header::InReplyTo::from(v.to_string()));
        }
        if let Some(v) = headers_val
            .get("references")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            builder = builder.header(lettre::message::header::References::from(v.to_string()));
        }
        // Reply-To (either casing): the activation mailbox lives here, so a
        // reply to an activation mail comes back to `activate@{hostname}` even
        // when the recipient answers instead of replying to all. An unparsable
        // value is dropped rather than failing the send.
        let reply_to = headers_val
            .get("reply-to")
            .or_else(|| headers_val.get("Reply-To"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        if let Some(mbox) = reply_to.and_then(crate::core::smtp::mime::parse_mailbox) {
            builder = builder.reply_to(mbox);
        }
        // ── Custom header passthrough (outbound-only whitelist) ──────────
        // X-AIMail-Agent / X-Agentmail-Agent / X-Board-Members / X-AIMail-AutoReply
        // are forwarded verbatim (same whitelist as mx_deliverer). All other
        // record headers are internal (webhook-only).
        for hname in crate::core::smtp::mx_deliverer::OUTBOUND_PASSTHROUGH_HEADERS {
            if let Some(v) = headers_val
                .get(*hname)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                builder = builder.header(crate::core::smtp::mime::PassthroughHeader {
                    name: hname.to_string(),
                    value: v.to_string(),
                });
            }
        }
        // Envelope (RCPT TO) carries external recipients only; the To/Cc
        // headers above carry the full post-filter list.
        let envelope_obj = Envelope::new(Some(from_addr.clone()), envelope.to_vec())
            .map_err(|e| AppError::Smtp(format!("failed to build envelope: {}", e)))?;
        let email = builder
            .envelope(envelope_obj.clone())
            .multipart(email_body.clone())
            .map_err(|e| AppError::Smtp(format!("failed to build MIME message: {}", e)))?;
        let raw = email.formatted();
        let raw_to_send = self
            .outbound
            .transform_or_passthrough(&raw, &record.id)
            .await;

        match transport.send_raw(&envelope_obj, &raw_to_send).await {
            Ok(response) => {
                info!(operation="smtp_delivery_success", email_id = %record.id, sender = %record.sender, subject = %record.subject, status_code = %response.code(), "SMTP delivery successful");
                Ok(())
            }
            Err(e) => {
                error!(operation="smtp_delivery_failed", email_id = %record.id, sender = %record.sender, subject = %record.subject, error = %e, "SMTP delivery failed");
                Err(AppError::Smtp(format!("SMTP send error: {}", e)))
            }
        }
    }

    /// Filter recipients through loopback prevention.
    async fn filter_external_recipients(
        &self,
        recipients: &crate::core::email::storage::Recipients,
        system_id: &str,
    ) -> AppResult<Vec<Address>> {
        let mut external = Vec::new();
        let mut seen = std::collections::HashSet::new();
        // H-11: the authoritative delivery set is `rcpt` when present, falling
        // back to to+cc for records written before `rcpt` existed. Never derive
        // the envelope classification from the bare domain alone.
        let system_sender = normalize_address_for_classification(&self.system_sender);
        for r in recipients.delivery() {
            let normalized = normalize_address_for_classification(r);
            if !seen.insert(normalized.clone()) {
                continue;
            }
            // System sender (noreply@{domain}) as a recipient is a sink,
            // never deliverable — exclude from the envelope unconditionally
            // (see `system_sender` field docs for the storm rationale).
            if normalized == system_sender {
                info!(operation="system_sender_sink", recipient = %r,
                      "System sender as recipient — excluded from SMTP envelope");
                continue;
            }
            // Board addresses are command-flow targets, always internal.
            if crate::board::addr::is_board_address(r) {
                info!(operation="loopback_skip", recipient = %r,
                      "Board address — excluded from SMTP envelope");
                continue;
            }
            // Full-address + domain + shared-system classification, same as
            // the send API, passing the record's owning system.
            match classify_outbound_recipient(&self.email_factory.env_factory, r, system_id).await?
            {
                RecipientClass::Internal => {
                    info!(operation="loopback_skip", recipient = %r,
                          "Loopback prevention: skipping internal recipient");
                    continue;
                }
                RecipientClass::External => {}
            }
            // Envelope address is the normalized full address (case-folded,
            // trailing dot removed, IDN punycoded); never the persona-stripped
            // base, which is only a classification key.
            let addr = match parse_address(&normalized) {
                Ok(a) => a,
                Err(_) => continue,
            };
            external.push(addr);
        }
        Ok(external)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::strategy::{BaseSystemStore, NoopOutboundTransform};
    use crate::core::email::factory::EmailFactory;
    use crate::core::email::storage::Recipients;
    use crate::core::storage::Database;

    /// Build a relay with an isolated temp DB. No SMTP connection is made;
    /// only `filter_external_recipients` is exercised.
    fn test_relay() -> SmtpRelay {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aimailgw-sender-h11-{}-{ts}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = std::sync::Arc::new(Database::open(dir.join("aimail.db"), 1, None).unwrap());
        let ef = std::sync::Arc::new(EmailFactory::new(
            db,
            dir.join("att"),
            std::sync::Arc::new(BaseSystemStore),
        ));
        let cfg = RelayConfig {
            smtp_server: Some("smtp://127.0.0.1:1".to_string()),
            ..Default::default()
        };
        SmtpRelay::from_config(
            &cfg,
            ef,
            Some("test"),
            std::sync::Arc::new(NoopOutboundTransform),
            None,
        )
        .unwrap()
    }

    async fn seed_domains(relay: &SmtpRelay) {
        let env = &relay.email_factory.env_factory;
        // Same-system full-address agent.
        env.create_domain("d-agent", "sys1", "agent@test.com", None, None, None)
            .await
            .unwrap();
        // Shared-system full address (persona/shared system).
        env.create_domain(
            "d-shared-persona",
            "shared-team",
            "persona@shared.test",
            None,
            None,
            None,
        )
        .await
        .unwrap();
        // Same-system bare domain => unregistered addresses are internal.
        env.create_domain("d-corp", "sys1", "corp.test", None, None, None)
            .await
            .unwrap();
        // IDN address stored in punycode.
        env.create_domain(
            "d-idn",
            "sys1",
            "user@xn--bcher-kva.example",
            None,
            None,
            None,
        )
        .await
        .unwrap();
        // Shared-system bare domain: the send API's domain fallback only treats
        // same-system domains as internal, so this must NOT mark every
        // `@shared.test` address internal by itself.
        env.create_domain(
            "d-shared-domain",
            "shared-team",
            "shared.test",
            None,
            None,
            None,
        )
        .await
        .unwrap();
    }

    fn recipients(to: &[&str], cc: &[&str], rcpt: &[&str]) -> Recipients {
        Recipients {
            to: to.iter().map(|s| s.to_string()).collect(),
            cc: cc.iter().map(|s| s.to_string()).collect(),
            rcpt: rcpt.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn envelope(ext: &[Address]) -> Vec<String> {
        ext.iter().map(|a| a.to_string().to_lowercase()).collect()
    }

    #[tokio::test]
    async fn h11_persona_and_shared_system_internal_addresses_are_not_enveloped() {
        let relay = test_relay();
        seed_domains(&relay).await;

        // Full-address registered agent, shared-system full address,
        // persona-prefixed form of the agent, and a same-system domain-level
        // (unregistered) address. No rcpt => to+cc is the delivery set.
        let r = recipients(
            &["agent@test.com", "support.agent@test.com"],
            &["persona@shared.test", "anyone@corp.test"],
            &[],
        );
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert!(
            ext.is_empty(),
            "all internal recipients must be filtered: {:?}",
            envelope(&ext)
        );

        // Shared-system sender: single-dot locals are profile.system names
        // (not persona prefixes) and the registered shared full address is
        // still internal; two-dot persona form strips to the full address.
        // A bare shared-system domain is same-system for this sender, so the
        // domain fallback also classifies it internal.
        let r = recipients(
            &[
                "persona@shared.test",
                "support.sys.persona@shared.test",
                "bob@shared.test",
            ],
            &[],
            &[],
        );
        let ext = relay
            .filter_external_recipients(&r, "shared-team")
            .await
            .unwrap();
        assert!(
            ext.is_empty(),
            "shared-system sender must classify full-address/domain matches internal: {:?}",
            envelope(&ext)
        );

        // The shared bare domain is NOT internal for a different (non-shared)
        // system: the send API's domain fallback requires same-system owner.
        let r = recipients(&["bob@shared.test"], &[], &[]);
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert_eq!(envelope(&ext), vec!["bob@shared.test"]);
    }

    #[tokio::test]
    async fn h11_rcpt_is_authoritative_when_present() {
        let relay = test_relay();
        seed_domains(&relay).await;

        // to/cc include internals, but rcpt is already external-only. The
        // envelope must be exactly rcpt; internals in headers are ignored.
        let r = recipients(
            &["agent@test.com", "ext@outside.example"],
            &["persona@shared.test"],
            &["ext@outside.example"],
        );
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert_eq!(envelope(&ext), vec!["ext@outside.example"]);

        // rcpt is still classified: an internal address in rcpt (bad / stale
        // data) must be dropped; a mixed rcpt yields only the external.
        let r = recipients(
            &[
                "agent@test.com",
                "ext@outside.example",
                "persona@shared.test",
            ],
            &[],
            &[
                "ext@outside.example",
                "agent@test.com",
                "persona@shared.test",
                "support.agent@test.com",
            ],
        );
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert_eq!(envelope(&ext), vec!["ext@outside.example"]);
    }

    #[tokio::test]
    async fn h11_rcpt_missing_falls_back_to_to_plus_cc() {
        let relay = test_relay();
        seed_domains(&relay).await;

        let r = recipients(
            &["agent@test.com", "ext1@outside.example"],
            &["persona@shared.test", "ext2@outside.example"],
            &[],
        );
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert_eq!(
            envelope(&ext),
            vec!["ext1@outside.example", "ext2@outside.example"]
        );
    }

    #[tokio::test]
    async fn h11_case_trailing_dot_and_idn_normalization() {
        let relay = test_relay();
        seed_domains(&relay).await;

        // Case + trailing dot on full address/domain, and IDN supplied in
        // Unicode while the registry stores punycode.
        let r = recipients(
            &["AGENT@TEST.COM.", "user@BÜCHER.EXAMPLE."],
            &["Persona@Shared.Test.", "USER@XN--BCHER-KVA.EXAMPLE"],
            &[],
        );
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert!(
            ext.is_empty(),
            "normalized internal addresses must be filtered: {:?}",
            envelope(&ext)
        );

        // External addresses are normalized in the envelope and deduped
        // case-insensitively (including trailing dot).
        let r = recipients(&["EXT@Outside.Example", "ext@outside.example."], &[], &[]);
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert_eq!(envelope(&ext), vec!["ext@outside.example"]);
    }

    #[tokio::test]
    async fn h11_mixed_internal_external_envelope_contains_only_external() {
        let relay = test_relay();
        seed_domains(&relay).await;

        let r = recipients(
            &["agent@test.com", "ext@outside.example"],
            &["persona@shared.test", "cc-ext@outside.example"],
            &[],
        );
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert_eq!(
            envelope(&ext),
            vec!["ext@outside.example", "cc-ext@outside.example"]
        );

        // System sink and board addresses never enter the envelope.
        let r = recipients(
            &["noreply@test", "board.a2a@test.com", "ext@outside.example"],
            &[],
            &[],
        );
        let ext = relay.filter_external_recipients(&r, "sys1").await.unwrap();
        assert_eq!(envelope(&ext), vec!["ext@outside.example"]);
    }
}
