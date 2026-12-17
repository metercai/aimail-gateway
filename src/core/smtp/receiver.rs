//! SMTP receiver — accepts inbound email via the mailin protocol.

use std::net::IpAddr;
use std::sync::Arc;
use tracing::{trace, warn};

use mailin::{Handler, Response};
use mailparse;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::core::api::monitor::Metrics;
use crate::core::config::Config;
use crate::core::email::factory::{AttachmentFactory, EmailFactory};
use crate::core::email::storage::Recipients;
use crate::core::email::utils::strip_persona;
use crate::core::errors::AppResult;

/// SMTP response helpers matching mailin 0.6 `Response::custom` API.
/// SMTP codes: 250=OK, 451=local-error/temp-fail, 550=perm-fail/rejected.
const OK: &str = "OK";

pub fn ok() -> Response {
    Response::custom(250, OK.to_string())
}

pub fn perm_fail(msg: &str) -> Response {
    Response::custom(550, msg.to_string())
}

pub fn temp_fail(msg: &str) -> Response {
    Response::custom(451, msg.to_string())
}

/// SMTP inbound handler: pure business logic, no transport security
/// checks, no rate limiting, no quotas, no TLS.
///
/// `ConnectionHandler` (impl `mailin::Handler`) is instantiated per connection
/// and borrows shared `Config` and a scheduler `trigger_tx`.
///
/// This type is the edition-independent business core. The `Handler` impl
/// below is the default inbound flow. A wrapping handler can reuse this
/// core verbatim while supplying its own connection-level security: it
/// overrides the individual `Handler` methods (helo / mail / data_end)
/// with its own pre-checks and delegates the business body back through
/// the public entry points and pending-session accessors.
/// `Clone` is derived so `spawn_smtp` can hand each accepted connection its
/// own copy (session state starts at defaults, equivalent to a fresh `new`).
#[derive(Clone)]
pub struct ConnectionHandler {
    config: Arc<Config>,
    email_factory: Arc<EmailFactory>,
    attachment_factory: Arc<AttachmentFactory>,
    trigger_tx: mpsc::Sender<String>,
    metrics: Arc<Metrics>,
    // ── per-SMTP-session state ────────────────────────────────────
    sender: Option<String>,
    recipients: Vec<String>,
    message_data: Vec<u8>,
    domain: Option<String>,
    system_id: Option<String>,
    persona: Option<String>,
    sender_whitelisted: bool,
}

impl ConnectionHandler {
    /// Create a new per-connection handler.
    /// No longer creates a dedicated runtime — uses the parent tokio runtime
    /// via `Handle::current().block_on()` to bridge sync→async.  The SMTP
    /// handler runs inside `spawn_blocking`, so the blocking thread pool
    /// thread is owned by the parent runtime and `Handle::current()` works.
    pub fn new(
        config: Arc<Config>,
        email_factory: Arc<EmailFactory>,
        attachment_factory: Arc<AttachmentFactory>,
        trigger_tx: mpsc::Sender<String>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            config,
            email_factory,
            attachment_factory,
            trigger_tx,
            metrics,
            sender: None,
            recipients: Vec::new(),
            message_data: Vec::new(),
            domain: None,
            system_id: None,
            persona: None,
            sender_whitelisted: true,
        }
    }

    /// Execute an async future from a synchronous context.
    ///
    /// Uses `Handle::current().block_on()` to bridge sync→async.  The caller
    /// (SMTP handler) runs inside `spawn_blocking`, which executes on the
    /// blocking thread pool — NOT on an async worker thread.  `block_on` on
    /// the current handle runs the future on this blocking thread without
    /// consuming a worker, so there is no deadlock risk on a multi-threaded
    /// runtime.
    fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        tokio::runtime::Handle::current().block_on(future)
    }

    /// Save attachment to disk; returns the storage-relative path.
    /// The `uuid` must match the attachment's metadata ID so the download
    /// handler can locate the file on disk by looking up attachments_meta.
    fn save_attachment(
        &self,
        data: &[u8],
        sender: &str,
        original_filename: &str,
        uuid: &str,
    ) -> AppResult<String> {
        let extension =
            crate::core::email::factory::AttachmentFactory::extension_for(original_filename);
        let full = self.attachment_factory.file_path(sender, uuid, extension);
        let relative = full.to_string_lossy().to_string();

        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }

        std::fs::write(&full, data)?;
        Ok(relative)
    }
}

// ── DSN / Bounce parsing ──────────────────────────────────────────────

/// Fields extracted from a DSN (Delivery Status Notification) MIME message.
struct BounceDsn {
    /// Original sender address (From header of the original email).
    original_from: String,
    /// Original recipient address (To header of the original email).
    original_to: String,
    /// Original subject line.
    original_subject: String,
    /// Original Message-ID.
    orig_message_id: String,
    /// DSN status code (e.g. "5.1.1", "4.4.7").
    dsn_status: String,
    /// DSN diagnostic code (e.g. "550 5.1.1 User unknown").
    dsn_diagnostic: String,
}

/// Recursively find a MIME sub-part by content type.
fn find_mime_part<'a>(
    part: &'a mailparse::ParsedMail<'a>,
    mime_type: &str,
) -> Option<&'a mailparse::ParsedMail<'a>> {
    if part.ctype.mimetype == mime_type {
        return Some(part);
    }
    for sub in &part.subparts {
        if let Some(found) = find_mime_part(sub, mime_type) {
            return Some(found);
        }
    }
    None
}

/// Extract a header value (case-insensitive).
fn get_header_value(part: &mailparse::ParsedMail, name: &str) -> String {
    part.headers
        .iter()
        .find(|h| h.get_key().eq_ignore_ascii_case(name))
        .map(|h| h.get_value())
        .unwrap_or_default()
}

/// Parse a raw bounce/NDR email to extract DSN fields.
/// Find the `application/vnd.aimail.body-signed` part and return its decoded bytes.
fn body_signed_part(part: &mailparse::ParsedMail<'_>) -> Option<Vec<u8>> {
    if part
        .ctype
        .mimetype
        .eq_ignore_ascii_case("application/vnd.aimail.body-signed")
    {
        return part.get_body_raw().ok();
    }
    for sub in &part.subparts {
        if let Some(bytes) = body_signed_part(sub) {
            return Some(bytes);
        }
    }
    None
}

fn parse_bounce_dsn(raw: &[u8]) -> Option<BounceDsn> {
    let parsed = mailparse::parse_mail(raw).ok()?;

    let dsn_part = find_mime_part(&parsed, "message/delivery-status")?;
    let dsn_body = String::from_utf8(dsn_part.get_body().ok()?.into_bytes()).ok()?;

    let mut dsn_status = String::new();
    let mut dsn_diagnostic = String::new();
    for line in dsn_body.lines() {
        if let Some(val) = line.strip_prefix("Status: ") {
            dsn_status = val.to_string();
        }
        if let Some(val) = line.strip_prefix("Diagnostic-Code: ") {
            dsn_diagnostic = val.to_string();
        }
    }

    // ── message/rfc822 (original email) ──
    let orig_part = find_mime_part(&parsed, "message/rfc822")?;
    // message/rfc822 *section headers* only carry things like Content-Type; the original mail's From/To/Subject/
    // Message-ID live in the **nested message** - reading orig_part.headers directly yields all-empty strings, so
    // verify_bounce can never match the outbound record and NDR notifications are unreachable (2026-09-22 unit-test proof:
    // a textbook RFC 3464 DSN parsed fine but orig_message_id == "").
    let orig_raw = orig_part.get_body_raw().ok()?;
    let orig = mailparse::parse_mail(&orig_raw).ok()?;

    Some(BounceDsn {
        original_from: get_header_value(&orig, "from"),
        original_to: get_header_value(&orig, "to"),
        original_subject: get_header_value(&orig, "subject"),
        orig_message_id: get_header_value(&orig, "message-id"),
        dsn_status,
        dsn_diagnostic,
    })
}

// ── Shared business core (inherent methods) ─────────────────────────────
// Business bodies shared by every handler implementation: the trait impls
// above and any extension handler delegate here.

impl ConnectionHandler {
    /// Shared MAIL FROM business body.
    ///
    /// `from` is the raw envelope sender (used for the anti-loop domain
    /// lookup). `effective_sender` is the sender stored on the session.
    /// This handler's own `mail` passes both through unchanged. A wrapping
    /// handler may pass a resolved or rewritten `effective_sender` after
    /// applying its own pre-`mail` checks before delegating here.
    pub fn mail_with_sender(
        &mut self,
        _ip: IpAddr,
        _domain: &str,
        from: &str,
        effective_sender: &str,
    ) -> Response {
        self.sender = Some(effective_sender.to_string());

        // Anti-loop detection — check if sender domain is registered
        let sender_domain = from.rsplit('@').next().unwrap_or(from);
        match self.block_on(
            self.email_factory
                .env_factory
                .lookup_domain_addr(sender_domain),
        ) {
            Ok(Some(_rec)) => {
                tracing::warn!(operation="inbound_anti_loop", from=%from,
                    "Internal sender address rejected on inbound path");
                perm_fail("Internal sender address rejected on inbound path")
            }
            Ok(None) => {
                // External sender → accept; system resolved in rcpt()
                ok()
            }
            Err(_) => temp_fail("Database error during domain lookup"),
        }
    }

    // ── Read-only accessors for a wrapping handler ───────────────────────
    // A wrapper that layers its own mid-pipeline checks on top of this core
    // inspects the in-flight message state (sender / raw bytes / system id)
    // before delegating the business body.

    /// Pending MAIL FROM sender (None before MAIL FROM).
    ///
    /// Public interface: consumed by an out-of-tree SMTP handler
    /// (post-DATA security + attachment accounting).
    pub fn pending_sender(&self) -> Option<&str> {
        self.sender.as_deref()
    }

    /// Raw message bytes accumulated during DATA (before `data_end`).
    ///
    /// Public interface: consumed by an out-of-tree SMTP handler.
    pub fn pending_data(&self) -> &[u8] {
        &self.message_data
    }

    /// Resolved system id(s) for the current recipients (None before RCPT).
    ///
    /// Public interface: consumed by an out-of-tree SMTP handler.
    pub fn pending_system_id(&self) -> Option<&str> {
        self.system_id.as_deref()
    }
}

// ── mailin::Handler implementation (cont.) ──────────────────────────────
// rcpt / data_start / data / data_end are trait methods; they live in a
// second impl block because the shared business core above sits between
// `mail` and the rest.

impl Handler for ConnectionHandler {
    fn helo(&mut self, _ip: IpAddr, _domain: &str) -> Response {
        // No EHLO/HELO domain validation in this build. A handler that needs
        // HELO policy checks implements them before delegating here.
        ok()
    }

    fn mail(&mut self, ip: IpAddr, domain: &str, from: &str) -> Response {
        self.mail_with_sender(ip, domain, from, from)
    }

    fn rcpt(&mut self, to: &str) -> Response {
        // ── A2A board address (command flow) ──────────────────────────
        // Board addresses (`{short}[.{sys}].a2a@{domain}`) are not system
        // domain entries — they are resolved against the board's own DB.
        // Existence is validated here (lazy: format checked at RCPT, board
        // record looked up so the owning system can be set for the shared
        // data phase). Non-members fall through to the deferred whitelist
        // check, same as regular recipients.
        if crate::board::addr::is_board_address(to) {
            return self.rcpt_board_addr(to);
        }

        // ── Resolve system / domain from recipient address ────────────
        // Try exact match first (shared domain: ql-biopharm.tow@aimail.token.tm
        // IS the domain record).  Fall back to persona-stripped base address
        // (non-shared domain: sales.bob@company.com → bob@company.com).
        let full_lower = to.to_lowercase();

        let (lookup_addr, persona) = match self.block_on(
            self.email_factory
                .env_factory
                .lookup_domain_addr(&full_lower),
        ) {
            Ok(Some(rec)) => {
                // Exact match — full address is the domain record.
                // Shared-domain system anchor (system_name@domain, 0-dot
                // local) is a system-level mailbox, not a deliverable
                // agent address — reject it at RCPT time.
                let local_part = full_lower.split('@').next().unwrap_or("");
                if rec.system_id.starts_with("shared-") && !local_part.contains('.') {
                    return perm_fail("Recipient does not exist");
                }
                // Registered addresses carry no persona of their own —
                // persona prefixes only appear on unregistered dynamic
                // forms resolved via the fallback path below.
                self.system_id = match self.system_id.take() {
                    None => Some(rec.system_id.clone()),
                    Some(prev) if prev == rec.system_id => Some(prev),
                    Some(prev) => Some(format!("{}|{}", prev, rec.system_id)),
                };
                self.domain = Some(rec.domain.clone());
                (full_lower, String::new())
            }
            Ok(None) => {
                // Exact match failed — try stripping persona prefix
                let (base_addr, p) = strip_persona(to);
                let base_lower = base_addr.to_lowercase();
                if base_lower != full_lower {
                    match self.block_on(
                        self.email_factory
                            .env_factory
                            .lookup_domain_addr(&base_lower),
                    ) {
                        Ok(Some(rec)) => {
                            // Same system-anchor guard on the fallback path:
                            // an unregistered shared-domain agent address
                            // (1-dot) strips down to the 0-dot anchor and
                            // must be rejected, not delivered to the system.
                            let local_part = base_lower.split('@').next().unwrap_or("");
                            if rec.system_id.starts_with("shared-") && !local_part.contains('.') {
                                return perm_fail("Recipient does not exist");
                            }
                            self.system_id = match self.system_id.take() {
                                None => Some(rec.system_id.clone()),
                                Some(prev) if prev == rec.system_id => Some(prev),
                                Some(prev) => Some(format!("{}|{}", prev, rec.system_id)),
                            };
                            self.domain = Some(rec.domain.clone());
                            (base_lower, p)
                        }
                        Ok(None) => return perm_fail("Recipient domain not found"),
                        Err(_) => return temp_fail("Database error during domain lookup"),
                    }
                } else {
                    return perm_fail("Recipient domain not found");
                }
            }
            Err(_) => return temp_fail("Database error during domain lookup"),
        };

        if !persona.is_empty() {
            self.persona = Some(persona);
        }

        // ── Whitelist check (inbound) ────────────────────────────────
        if let Some(ref sender) = self.sender {
            let allowed = self.block_on(self.email_factory.env_factory.check_whitelisted(
                &lookup_addr,
                sender,
                "from",
            ));
            match allowed {
                Ok(true) => {
                    self.sender_whitelisted = true;
                    self.metrics.inc_whitelist_matches();
                }
                Ok(false) => {
                    self.sender_whitelisted = false;
                    tracing::info!(
                        operation = "smtp_sender_not_whitelisted",
                        domain = %self.domain.as_deref().unwrap_or(""),
                        sender = %sender,
                        recipient = %lookup_addr,
                        "Sender not in recipient's from whitelist — deferred to data_end"
                    );
                    // Defer rejection to data_end() for stranger-command detection
                }
                Err(_) => return temp_fail("Whitelist check failed"),
            }
        }
        self.recipients.push(lookup_addr);
        ok()
    }

    fn data_start(
        &mut self,
        _domain: &str,
        _from: &str,
        _is8bit: bool,
        _to: &[String],
    ) -> Response {
        ok()
    }

    fn data(&mut self, data: &[u8]) -> Result<(), std::io::Error> {
        // 4. Enforce message size limit (checks total accumulated size)
        if self.message_data.len() + data.len() > self.config.smtp.max_message_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Message too large",
            ));
        }

        self.message_data.extend_from_slice(data);
        Ok(())
    }

    fn data_end(&mut self) -> Response {
        // Default flow: no mid-pipeline message checks and no per-system
        // attachment overrides — `process_data_end_post(None, None)` applies
        // the global config limits. A wrapping handler runs its own checks
        // first and passes explicit per-system limits.
        if let Err(r) = self.check_deferred_whitelist() {
            return r;
        }
        self.process_data_end_post(None, None)
    }
}

impl ConnectionHandler {
    /// Resolve an A2A board recipient address against the board's own DB.
    ///
    /// Board addresses are not registered in `system_domains` (the `a2a`
    /// local-part is reserved for boards — see the API-layer guard), so the
    /// regular domain lookup would reject them. Instead: parse the address
    /// (form check), then do a **substantive check** against the board
    /// registry — the in-memory cache of every board address this gateway
    /// actually has. Miss = 550 "does not exist". The only creation entry
    /// point is the Owner `[A2A] new` protocol (interceptor), which inserts
    /// into the registry; RCPT never creates boards.
    fn rcpt_board_addr(&mut self, to: &str) -> Response {
        use crate::board::addr::{resolve_board_recipient, BoardAddrError};

        // Shared substantive resolution (form + registry + owning system) —
        // identical rules to the HTTP send API.
        let storage_path = self.config.storage.path.clone();
        let env = &self.email_factory.env_factory;
        let resolved = match self.block_on(resolve_board_recipient(env, &storage_path, to)) {
            Ok(r) => r,
            Err(BoardAddrError::Invalid) => return perm_fail("Invalid board address"),
            Err(BoardAddrError::NotFound) => {
                return perm_fail("Recipient does not exist");
            }
            Err(BoardAddrError::NoSystem) => {
                return temp_fail("Board system not resolvable");
            }
        };

        tracing::debug!(
            operation = "rcpt_board_accepted",
            board_id = %resolved.board_id,
            short_id = %resolved.short_id,
            "RCPT accepted a2a board address (command flow, substantive check passed)"
        );

        self.system_id = Some(resolved.system_id);
        self.domain = Some(resolved.domain);

        // Inbound whitelist — board-member bypass is handled inside
        // check_whitelisted (board_whitelists lookup on either side).
        if let Some(ref sender) = self.sender {
            let allowed = self.block_on(
                self.email_factory
                    .env_factory
                    .check_whitelisted(to, sender, "from"),
            );
            match allowed {
                Ok(true) => {
                    self.sender_whitelisted = true;
                    self.metrics.inc_whitelist_matches();
                }
                Ok(false) => {
                    self.sender_whitelisted = false;
                    tracing::info!(
                        operation = "smtp_sender_not_whitelisted",
                        board_id = %resolved.board_id,
                        sender = %sender,
                        "Board sender not whitelisted — deferred to data_end"
                    );
                }
                Err(_) => return temp_fail("Whitelist check failed"),
            }
        }
        self.recipients.push(to.to_lowercase());
        ok()
    }
}

// ── Shared DATA-phase business body ─────────────────────────────────────
// Edition-independent. `att_count` / `att_size` are optional per-system
// attachment limits; `None` falls back to the global config limits. A
// wrapping handler computes these from its own policy store before
// delegating here.

impl ConnectionHandler {
    /// Deferred whitelist rejection check (does NOT consume session state).
    ///
    /// Senders not in any recipient's "from" whitelist were deferred from
    /// `rcpt()`. Allow stranger commands ([WHOAMI] etc.) through; reject
    /// everything else before wasting time on full MIME parse. Returns
    /// `Err(response)` to reject, or `Ok(())` to continue.
    ///
    /// Split out so a wrapping handler can interpose its own mid-pipeline
    /// checks *after* this rejection and *before* the business body —
    /// preserving the ordering in which unwhitelisted senders are rejected
    /// before any per-message processing.
    pub fn check_deferred_whitelist(&self) -> Result<(), Response> {
        if !self.sender_whitelisted {
            // an empty envelope (MAIL FROM:<>) is the only legal shape for bounces/DSN: it must be allowed through to the subsequent bounce handling
            // branch, otherwise a real bounce gets rejected with 550 and NDR notifications stay unreachable forever.
            // observed: category-23 B.2 printed "SMTP ERROR: (550, 'Sender not whitelisted')".
            // safety: it is only allowed into the bounce branch, which still needs verify_bounce to match a local outbound record
            // before generating a notification (unmatched ones are logged as bounce_unverified); it is never delivered to an agent inbox.
            // None (MAIL FROM not yet parsed) does not count as an empty envelope; the original strictness is kept.
            if matches!(self.sender.as_deref(), Some(s) if s.trim().is_empty()) {
                return Ok(());
            }
            let is_stranger_cmd = match mailparse::parse_headers(&self.message_data) {
                Ok((headers, _)) => {
                    let subject = headers
                        .iter()
                        .find(|h| h.get_key().eq_ignore_ascii_case("subject"))
                        .map(|h| h.get_value())
                        .unwrap_or_default();
                    crate::board::addr::is_stranger_command(&subject)
                }
                Err(_) => false,
            };
            if !is_stranger_cmd {
                return Err(perm_fail("Sender not whitelisted"));
            }
        }
        Ok(())
    }

    /// Shared DATA-phase business body: state extraction, bounce
    /// verification, MIME parse, attachment validation, recipient filtering,
    /// board learning, DB insert, attachment save, and scheduler trigger.
    ///
    /// Called AFTER `check_deferred_whitelist` and any earlier pipeline
    /// checks. `att_count` / `att_size` are optional per-system attachment
    /// limits; `None` falls back to the global config limits.
    pub fn process_data_end_post(
        &mut self,
        att_count: Option<usize>,
        att_size: Option<usize>,
    ) -> Response {
        let sender = match self.sender.take() {
            Some(s) => s,
            None => return temp_fail("No sender"),
        };
        let recipients = std::mem::take(&mut self.recipients);
        if recipients.is_empty() {
            return perm_fail("No recipients");
        }
        let system_id = match self.system_id.as_ref() {
            Some(t) => t.clone(),
            None => return temp_fail("No system"),
        };
        // Validate domain was captured during MAIL FROM
        if self.domain.is_none() {
            return temp_fail("No domain");
        }

        let raw_data = std::mem::take(&mut self.message_data);

        // ── Bounce / NDR pre-verification ─────────────────────────
        // MAIL FROM:<> with an internal RCPT TO → potential bounce.
        // Parse the DSN to verify legitimacy before storing anything.
        if sender.is_empty() && !recipients.is_empty() {
            let bounce_for = recipients[0].clone();
            match parse_bounce_dsn(&raw_data) {
                Some(dsn) => {
                    // Found DSN fields → candidate. Verify against our outbound records.
                    let matched_id = self.block_on(self.verify_bounce(&dsn));
                    if let Some(original_id) = matched_id {
                        // Generate a structured notification inbound email.
                        // We complete+delete the original delivered email and create
                        // a clean notification for the sender's webhook pipeline.
                        let notification_id = self.block_on(self.create_bounce_notification(
                            &dsn,
                            &system_id,
                            &bounce_for,
                            &original_id,
                        ));
                        if let Some(nid) = notification_id {
                            if let Err(e) = self.trigger_tx.try_send(nid.clone()) {
                                self.metrics.inc_trigger_dropped();
                                tracing::warn!(operation="trigger_channel_full", error = %e, mail_id = %nid, "Trigger channel full, notification dropped");
                            }
                        }
                        tracing::info!(
                            operation="bounce_verified",
                            bounce_recipient = %bounce_for,
                            original_message_id = %dsn.orig_message_id,
                            dsn_status = %dsn.dsn_status,
                            "Verified bounce processed — delivered notification for original email"
                        );
                    } else {
                        tracing::warn!(
                            operation="bounce_unverified",
                            bounce_recipient = %bounce_for,
                            "Unverified bounce (no matching delivered email within NDR window) — silently discarded"
                        );
                    }
                    // In both cases: do NOT store the raw bounce email.
                    return ok();
                }
                None => {
                    // MAIL FROM empty but not a valid DSN format → suspicious/spam.
                    // Silently discard to avoid backscatter amplification.
                    tracing::warn!(
                        operation="bounce_non_dsn",
                        bounce_recipient = %bounce_for,
                        "Bounce with empty MAIL FROM but non-DSN format — silently discarded"
                    );
                    return ok();
                }
            }
        }

        // ── Normal inbound processing (below) ─────────────────────
        // Only reaches here when sender is NOT empty (regular inbound email).

        // Parse MIME → (body, attachments, to_emails, cc_emails, in_reply_to, references, message_id, subject)
        let parsed = match mailparse::parse_mail(&raw_data) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(operation="mime_parse_error", error = %e, "Failed to parse MIME message");
                return temp_fail("MIME parse error");
            }
        };
        let (body, attachments, to_emails, cc_emails, in_reply_to, references, message_id, subject) =
            match EmailFactory::parse_mime_detailed_from_parsed(&parsed) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(operation="mime_parse_error", error = %e, "Failed to parse MIME message");
                    return temp_fail("MIME parse error");
                }
            };

        // ── M3.1/M3.1b: DID address attribution, trusted integrity, recipient binding ──
        // `transparent` skips DID results. Other failures (signature/not-verifiable/chain-unavailable)
        // are accepted with flags; only an anchor failure, trusted integrity failure with the
        // explicit switch, or a strict recipient-binding mismatch rejects.
        let binding = self.config.did.recipient_binding;
        let binding_mismatch =
            crate::core::did_auth::recipient_binding_mismatch(&recipients, &to_emails, &cc_emails);
        let mut results = None;
        if let Some(source) = self.email_factory.env_factory.anchor_source().cloned() {
            let did_header = parsed
                .headers
                .iter()
                .find(|header| header.get_key().eq_ignore_ascii_case("DID-Signature"))
                .map(|header| header.get_value())
                .filter(|value| !value.trim().is_empty());
            if let Some(did_header) = did_header {
                let payload = serde_json::json!({
                    "from": sender,
                    "did": {"signature": did_header},
                });
                let digests: Vec<aimail_protocol::mail::AttachmentDigest> = attachments
                    .iter()
                    .map(|(filename, _content_type, data, _content_id)| {
                        aimail_protocol::mail::AttachmentDigest::from_bytes(filename, data)
                    })
                    .collect();
                let evidence = crate::core::did_auth::IntegrityEvidence {
                    subject: &subject,
                    body: &body,
                    attachments: &digests,
                    to: &to_emails,
                    cc: &cc_emails,
                };
                results = self.block_on(crate::core::did_auth::evaluate_payload_with_evidence(
                    &payload,
                    source.as_ref(),
                    self.config.did.mode,
                    Some(&evidence),
                ));
            }
        }
        if binding_mismatch && binding != crate::core::config::RecipientBinding::Off {
            tracing::warn!(
                operation="envelope_mismatch",
                from = %sender,
                "Envelope RCPT set differs from the header To/Cc set"
            );
            if let Some(results) = results.as_mut() {
                results.push_str("; envelope=mismatch");
            }
            if binding == crate::core::config::RecipientBinding::Strict {
                return perm_fail("Envelope recipients do not match the message headers");
            }
        }
        if let Some(results) = results.as_ref() {
            let reject =
                crate::core::did_auth::reject_on_anchor_failure(results, self.config.did.mode)
                    || crate::core::did_auth::reject_on_integrity_failure(
                        results,
                        self.config.did.mode,
                        self.config.did.reject_on_integrity_fail,
                    );
            if reject {
                tracing::warn!(
                    operation="did_anchor_550",
                    from = %sender,
                    results = %results,
                    "Inbound DID check failed after attribution; rejecting 550"
                );
                return perm_fail("DID verification failed");
            }
        }

        // ── Attachment limit enforcement ───────────────────────────
        // Per-system limits (when provided) override the global config.
        if let Err(e) = EmailFactory::validate_attachments(
            &self.config.storage,
            &attachments,
            att_count,
            att_size,
        ) {
            return perm_fail(&e.to_string());
        }

        // ── Recipient filtering ────────────────────────────────────

        // Build an envelope-whitelist set from the RCPT TO addresses
        // that already passed the per-rcpt whitelist check.
        // These are base addresses (persona already stripped).
        let envelope_set: std::collections::HashSet<String> =
            recipients.iter().map(|s| s.to_lowercase()).collect();

        // Filter MIME To / CC headers against the envelope set.
        // MIME headers may contain persona-prefixed addresses or
        // "Name <email>" format — extract the bare email and strip
        // persona before comparing.
        // Preserve the original header order so downstream systems
        // see recipients in the positions the sender intended.
        fn extract_email_for_envelope(
            raw: &str,
            envelope: &std::collections::HashSet<String>,
        ) -> bool {
            // Extract the email part from "Name <email>" or bare "email"
            let email = if let Some(start) = raw.rfind('<') {
                if let Some(end) = raw.rfind('>') {
                    &raw[start + 1..end]
                } else {
                    raw
                }
            } else {
                raw
            }
            .trim()
            .to_lowercase();
            // Check exact match first, then try base address (strip persona)
            if envelope.contains(&email) {
                return true;
            }
            // Try base address: sales.inbound-test@agent.com → inbound-test@agent.com
            if let Some((_persona, rest)) = email.split_once('.') {
                if rest.contains('@') {
                    return envelope.contains(rest);
                }
            }
            false
        }

        /// Strip MIME display name: "Name <email>" → "email".
        fn strip_mime_display(raw: &str) -> String {
            if let Some(start) = raw.rfind('<') {
                if let Some(end) = raw.rfind('>') {
                    raw[start + 1..end].trim().to_string()
                } else {
                    raw.to_string()
                }
            } else {
                raw.to_string()
            }
        }

        let filtered_to: Vec<String> = to_emails
            .iter()
            .filter(|e| extract_email_for_envelope(e, &envelope_set))
            .map(|e| strip_mime_display(e))
            .collect();

        let filtered_cc: Vec<String> = cc_emails
            .iter()
            .filter(|e| extract_email_for_envelope(e, &envelope_set))
            .map(|e| strip_mime_display(e))
            .collect();

        if filtered_to.is_empty() && filtered_cc.is_empty() {
            return perm_fail("No recipients match between envelope and email headers");
        }

        tracing::debug!(
            operation="recipients_filtered",
            sender = %sender,
            email_to = ?filtered_to,
            email_cc = ?filtered_cc,
            envelope_count = recipients.len(),
            "RCPT TO filtering completed"
        );

        // Flatten for per-recipient operations (attachment perms, etc.)
        let filtered_recipients: Vec<String> = filtered_to
            .iter()
            .chain(filtered_cc.iter())
            .cloned()
            .collect();

        // ── Board group-whitelist learning (all delivery modes) ──────────
        // Notifications from a board address carry
        //   X-Board-Members: {board_email};{member_csv}
        // Recipient gateways verify From == header board address, then update
        // the local board-keyed group whitelist so members auto-pass SMTP /
        // HTTP whitelist checks (no per-member whitelist storm). Learnt here,
        // at receive time, so both push (webhook) and pull (pending) modes
        // build the list.
        if crate::board::addr::is_board_address(&sender) && subject.starts_with("[A2A]") {
            // S1 anchor: only learn from a well-formed board address.
            // parse_board_email validates the {short}[.{sys}].a2a@{domain}
            // layout — arbitrary forged ".a2a@" strings are rejected here,
            // so a random sender cannot inject a fresh board namespace.
            // (Cross-gateway first invite has no local record yet, so an
            // existence check would break the bootstrap. The format check
            // above is the injection anchor; a wrapping handler that runs
            // its own message authentication at data_end — which happens
            // before this — adds the authenticity gate.)
            if crate::board::models::parse_board_email(&sender).is_some() {
                let raw_text = String::from_utf8_lossy(&raw_data);
                let header_val = raw_text.lines().find_map(|l| {
                    l.trim()
                        .strip_prefix("X-Board-Members:")
                        .map(|v| v.trim().to_string())
                });
                if let Some(hval) = header_val {
                    let parts: Vec<&str> = hval.splitn(2, ';').collect();
                    if parts.len() == 2 && parts[0].trim().eq_ignore_ascii_case(&sender) {
                        let members: Vec<String> = parts[1]
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            // Accept only plausible email addresses — prevents
                            // junk members / whitelist bloat from a malformed
                            // header.
                            .filter(|s| s.contains('@') && !s.starts_with('@') && !s.ends_with('@'))
                            .collect();
                        if !members.is_empty() {
                            match self.block_on(
                                self.email_factory
                                    .env_factory
                                    .db
                                    .replace_board_members(parts[0].trim(), &members),
                            ) {
                                Ok(_) => tracing::info!(
                                    operation = "board_group_whitelist",
                                    board_email = parts[0].trim(),
                                    members = members.len(),
                                    "board group whitelist learnt from inbound notification"
                                ),
                                Err(e) => tracing::warn!(
                                    operation = "board_group_whitelist",
                                    error = %e,
                                    "failed to learn board group whitelist"
                                ),
                            }
                        }
                    } else {
                        tracing::warn!(
                            operation = "board_group_whitelist",
                            "member notification rejected: From != header board address"
                        );
                    }
                }
            } // end: parse_board_email(sender).is_some()
        }

        let mail_uuid = Uuid::new_v4().to_string();

        // ── Build JSON payloads for insert_email ───────────────────

        // Build recipients JSON: to/cc keep the post-filter MIME values (order
        // inherited from the sender-authored headers; may include board
        // addresses), while rcpt holds the actual webhook delivery targets
        // — board addresses are command-flow triggers handled by the A2A
        // interceptor, not final agent deliveries, so they are excluded.
        let rcpt: Vec<String> = filtered_recipients
            .iter()
            .filter(|a| !crate::board::addr::is_board_address(a))
            .cloned()
            .collect();
        let recipients_json = Recipients {
            to: filtered_to,
            cc: filtered_cc,
            rcpt,
        }
        .to_json();

        // Generate attachment UUIDs upfront so they can be included in both
        // the attachments JSON and the attachments_meta table.
        let attachment_uuids: Vec<String> = (0..attachments.len())
            .map(|_| Uuid::new_v4().to_string())
            .collect();

        // Build webhook endpoints: per-recipient → domain fallback
        let endpoints_json = self.block_on(
            self.email_factory
                .build_endpoints_for_recipients(&filtered_recipients),
        );
        // Build JSON with threading headers (Message-ID, In-Reply-To, References)
        let mut headers_map = serde_json::Map::new();
        if !message_id.is_empty() {
            headers_map.insert(
                "message_id".to_string(),
                serde_json::Value::String(message_id.clone()),
            );
        }
        if !in_reply_to.is_empty() {
            headers_map.insert(
                "in_reply_to".to_string(),
                serde_json::Value::String(in_reply_to.clone()),
            );
        }
        if !references.is_empty() {
            headers_map.insert(
                "references".to_string(),
                serde_json::Value::String(references.clone()),
            );
        }

        // M2.5: the external carrier is a MIME part, not a header (headers are for the
        // signature; the full signed body is too large and can contain arbitrary bytes).
        if let Some(bytes) = body_signed_part(&parsed) {
            use base64::Engine as _;
            headers_map.insert(
                "x-aimail-body-signed".to_string(),
                serde_json::Value::String(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
                ),
            );
        }

        // Preserve raw MIME To/Cc/From header values so the preprocessor
        // can extract display names (e.g. "Alice <alice@c.com>").
        // Reuse `parsed` from the MIME parse above — no redundant re-parse.
        for h in &parsed.headers {
            let key = h.get_key();
            if key.eq_ignore_ascii_case("to")
                || key.eq_ignore_ascii_case("cc")
                || key.eq_ignore_ascii_case("from")
                || key.eq_ignore_ascii_case("did-signature")
                || key.to_ascii_lowercase().starts_with("x-aimail-")
            {
                let val = h.get_value();
                if !val.is_empty() && !headers_map.contains_key(&key.to_lowercase()) {
                    headers_map.insert(key.to_lowercase(), serde_json::Value::String(val));
                }
            }
        }

        // Store persona extracted from RCPT TO address
        // (restored in webhook payload / outbound SMTP as needed)
        if let Some(ref persona) = self.persona {
            headers_map.insert(
                "_persona".to_string(),
                serde_json::Value::String(persona.clone()),
            );
        }
        // ── Stranger detection: inject X-Mail-* headers for universal commands ──
        let stranger_commands = crate::board::addr::STRANGER_COMMANDS;
        let subject_upper = subject.to_uppercase();
        for cmd in stranger_commands {
            if subject_upper.starts_with(cmd) {
                if !self.sender_whitelisted {
                    headers_map.insert(
                        "x-mail-stranger".to_string(),
                        serde_json::Value::String("true".to_string()),
                    );
                }
                let cmd_name = cmd
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_lowercase();
                headers_map.insert(
                    "x-mail-command".to_string(),
                    serde_json::Value::String(cmd_name),
                );
                break;
            }
        }

        // The trusted-integrity recomputation above used the received content, not the
        // store-backed payload. Keep that exact result for the webhook/pull path; recomputing there
        // without the content evidence would silently downgrade a trusted pass to delegated.
        if let Some(results) = results.as_ref() {
            headers_map.insert(
                "_did_auth_results".to_string(),
                serde_json::Value::String(results.clone()),
            );
        }
        let headers_json = serde_json::Value::Object(headers_map).to_string();

        // ── Insert email record ────────────────────────────────────
        // When recipients span multiple systems, attribute to the first one
        let primary_system = system_id.split('|').next().unwrap_or(&system_id);

        let mail_id = match self.block_on(self.email_factory.create_inbound(
            &mail_uuid,
            primary_system,
            &sender,
            &recipients_json,
            &subject,
            &body,
            Some(&endpoints_json),
            None, // attachments JSON updated after save loop below
            Some(&headers_json),
            self.config.retry.max_attempts as i32,
        )) {
            Ok(rec) => {
                self.metrics.inc_emails_received_smtp();
                tracing::info!(
                    operation="email_received",
                    email_id = %rec.id,
                    sender = %sender,
                    subject = %subject,
                    recipients = %recipients_json,
                    "Email received and stored via SMTP"
                );
                rec.id
            }
            Err(_) => return temp_fail("Database insert failed"),
        };

        // ── Save attachments + metadata + permission rows ──────────

        let mut saved_entries: Vec<serde_json::Value> = Vec::new();
        for ((filename, content_type, data, _content_id), attachment_uuid) in
            attachments.iter().zip(attachment_uuids.iter())
        {
            let _ = match self.save_attachment(data, &sender, filename, attachment_uuid) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(operation="attachment_save_failed", attachment_id = %attachment_uuid, filename = %filename, error = %e, "Failed to save attachment file");
                    continue;
                }
            };
            saved_entries.push(serde_json::json!({
                "attachment_id": attachment_uuid,
                "filename": filename,
                "content_type": content_type,
                "size": data.len()
            }));
            if let Err(e) = self.block_on(self.attachment_factory.create_meta(
                attachment_uuid,
                filename,
                Some(content_type),
                &sender,
                Some(std::slice::from_ref(&mail_id)),
            )) {
                tracing::warn!(operation="attachment_meta_failed", attachment_id = %attachment_uuid, error = %e, "Failed to create attachment metadata");
            }
            // Grant download permission to every confirmed recipient
            for user_email in &filtered_recipients {
                if let Err(e) = self.block_on(
                    self.attachment_factory
                        .create_permission(attachment_uuid, user_email),
                ) {
                    tracing::warn!(operation="attachment_perm_failed", attachment_id = %attachment_uuid, user = %user_email, error = %e, "Failed to create attachment permission");
                }
            }
        }

        // Update the email record with the actual saved attachments JSON
        if !saved_entries.is_empty() {
            let attachments_json =
                serde_json::to_string(&saved_entries).unwrap_or_else(|_| "[]".to_string());
            let _ = self.block_on(
                self.email_factory
                    .update_email_attachments(&mail_id, &attachments_json),
            );
        }

        // ── Trigger scheduler (wake-up signal) ────────────────────

        if let Err(e) = self.trigger_tx.try_send(mail_id.clone()) {
            self.metrics.inc_trigger_dropped();
            tracing::warn!(operation="trigger_channel_full", error = %e, mail_id = %mail_id, "Trigger channel full, notification dropped");
        }

        ok()
    }
}

// ── Bounce verification helpers (async, called via block_on) ─────────

impl ConnectionHandler {
    /// Verify a bounce is legitimate by finding the original outbound email.
    ///
    /// Checks:
    /// 1. An outbound email exists with matching sender address
    /// 2. Status is "delivered" (within NDR window)
    /// 3. Subject matches the original email's subject
    /// 4. Message-ID from the bounce matches the original email's stored headers
    /// 5. Last delivery was within the configured NDR window
    ///
    /// Returns the original email's ID if verified, None otherwise.
    async fn verify_bounce(&self, dsn: &BounceDsn) -> Option<String> {
        // 1. Find outbound emails by sender (the original From address)
        let matches = match self
            .email_factory
            .find_outbound_by_sender(&dsn.original_from, 10)
            .await
        {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(operation="bounce_db_error", error = %e, "Bounce verification: DB error searching outbound emails");
                return None;
            }
        };

        if matches.is_empty() {
            tracing::debug!(
                original_from = %dsn.original_from,
                "Bounce verification: no outbound emails found for this sender"
            );
            return None;
        }

        let window_secs = self.config.relay.delivery_window_secs;
        let cutoff = chrono::Utc::now() - chrono::Duration::seconds(window_secs as i64);

        // 2-5. Find one that matches all criteria
        for rec in &matches {
            if rec.status != "delivered" {
                continue;
            }
            // Time window check — last_sent_at must be within NDR window
            if let Ok(sent_at) = chrono::DateTime::parse_from_rfc3339(&rec.last_sent_at) {
                if sent_at < cutoff {
                    continue;
                }
            }
            // Subject match (trimmed, case-insensitive)
            let rec_subject = rec.subject.trim().to_lowercase();
            let dsn_subject = dsn.original_subject.trim().to_lowercase();
            if rec_subject != dsn_subject {
                continue;
            }
            // Message-ID match
            let rec_msg_id = rec.message_id_from_headers().unwrap_or_default();
            let dsn_msg_id = dsn.orig_message_id.trim();
            if rec_msg_id == dsn_msg_id {
                // All criteria met — this is a verified bounce
                tracing::info!(
                    operation="bounce_matched",
                    email_id = %rec.id,
                    original_from = %dsn.original_from,
                    dsn_status = %dsn.dsn_status,
                    "Bounce verified: matching delivered email found"
                );
                return Some(rec.id.clone());
            }
        }

        tracing::warn!(
            operation="bounce_no_match",
            original_from = %dsn.original_from,
            "Bounce verification: found outbound emails but none matched (status/subject/message-id/window)"
        );
        None
    }

    /// Generate a structured notification inbound email for a verified bounce.
    ///
    /// Returns the notification email ID if created successfully.
    async fn create_bounce_notification(
        &self,
        dsn: &BounceDsn,
        system_id: &str,
        bounce_recipient: &str,
        original_id: &str,
    ) -> Option<String> {
        let notif_id = format!("bn-{}", Uuid::new_v4());

        // System FROM address (fixed: noreply@{smtp.hostname})
        let auto_reply_from = self.config.system_sender();

        let body_prefix = self
            .config
            .relay
            .auto_reply_body
            .as_deref()
            .unwrap_or("Your message could not be delivered.");

        let notification_body = format!(
            "{}\n---\n\
             From: {}\n\
             To: {}\n\
             Subject: {}\n\
             Status: {}\n\
             Diagnostic: {}",
            body_prefix,
            dsn.original_from,
            dsn.original_to,
            dsn.original_subject,
            dsn.dsn_status,
            dsn.dsn_diagnostic,
        );

        // Build recipients JSON
        let recipients = Recipients {
            to: vec![bounce_recipient.to_string()],
            cc: vec![],
            rcpt: vec![bounce_recipient.to_string()],
        };
        let recipients_json = recipients.to_json();

        // Build endpoints (webhook URL for the bounce recipient's domain)
        let endpoints_json = self
            .email_factory
            .build_endpoints_for_recipients(&[bounce_recipient.to_string()])
            .await;

        // Build headers with Original-Message-ID for correlation
        let headers_json = serde_json::json!({
            "message_id": notif_id,
            "original_message_id": dsn.orig_message_id,
            "bounce_status": dsn.dsn_status,
            "bounce_diagnostic": dsn.dsn_diagnostic,
        })
        .to_string();

        // Store as inbound email (will be webhook-delivered to the domain)
        match self
            .email_factory
            .create_inbound(
                &notif_id,
                system_id,
                auto_reply_from.as_str(),
                &recipients_json,
                "Mail delivery failed",
                &notification_body,
                Some(&endpoints_json),
                None, // no attachments
                Some(&headers_json),
                self.config.retry.max_attempts as i32,
            )
            .await
        {
            Ok(rec) => {
                // Complete + delete the original delivered email (best-effort)
                let _ = self.email_factory.complete(original_id).await;
                let _ = self.email_factory.delete(original_id).await;
                // Trigger first delivery (born `readying`; tick never claims it).
                if let Err(e) = self.trigger_tx.try_send(rec.id.clone()) {
                    self.metrics.inc_trigger_dropped();
                    tracing::warn!(operation="bounce_trigger_dropped", error = %e, mail_id = %rec.id, "Bounce notification trigger dropped; readying sweep will pick it up");
                }
                Some(rec.id)
            }
            Err(e) => {
                tracing::warn!(operation="bounce_notification_failed", error = %e, "Failed to create bounce notification email");
                None
            }
        }
    }
}
/// Drive one inbound SMTP session with a pluggable handler.
///
/// Generic over `H: mailin::Handler`, so different implementations run through
/// the same transport loop; `ConnectionHandler` is the pure business-logic
/// implementation used by this build.
///
/// `handler` is built by the caller from its own dependencies.
pub fn handle_smtp_session_blocking<H: Handler>(
    mut stream: std::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    config: Arc<Config>,
    handler: H,
) {
    use std::io::{BufRead, BufReader, Write};

    let peer_ip = peer_addr.ip();
    let banner_hostname = config.smtp.hostname.as_deref().unwrap_or("aimail-relay");
    let session_builder = crate::SessionBuilder::new(banner_hostname);
    let mut session = session_builder.build(peer_ip, handler);

    let mut reader = BufReader::new(stream.try_clone().expect("failed to clone TcpStream"));
    // Use &mut stream directly instead of a long-lived `writer` borrow,
    // so we can take ownership of `stream` for TLS upgrade.

    // Send greeting
    let greeting = session.greeting();
    match greeting.buffer() {
        Ok(greeting_buf) => {
            if let Err(e) = stream.write_all(&greeting_buf) {
                trace!(?e, "Failed to write greeting");
                return;
            }
            if let Err(e) = stream.flush() {
                trace!(?e, "Failed to flush greeting");
                return;
            }
        }
        Err(e) => {
            warn!(%e, "Failed to build SMTP greeting");
            return;
        }
    }

    let mut line = String::new();
    let mut in_data_phase = false;
    let mut data_bytes_total: usize = 0;
    let max_msg_size = config.smtp.max_message_size;
    let mut declared_size: Option<u64> = None;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                // ── Pre-flight size check during DATA phase ──────────
                // Accumulate total bytes received so far and reject the
                // email immediately if it exceeds max_message_size.
                // This avoids buffering the entire oversized message
                // in memory and wastes no time on MIME parsing / DB
                // writes for a message that will be rejected anyway.
                if in_data_phase {
                    // Skip the dot-stuffing de-escaping for counting —
                    // receiving side just counts raw bytes.
                    data_bytes_total += line.len();
                    if data_bytes_total > max_msg_size {
                        tracing::warn!(
                            operation="oversized_email",
                            peer_addr = %peer_addr,
                            total_bytes = data_bytes_total,
                            max = max_msg_size,
                            "Rejecting oversized email during DATA phase"
                        );
                        let _ = write_response_blocking(
                            &mut stream,
                            &crate::Response::custom(
                                552,
                                format!("Message exceeds maximum size of {} bytes", max_msg_size),
                            ),
                        );
                        break;
                    }
                }

                // ── Mail FROM SIZE interception ─────────────────────────
                // Parse SIZE declaration from the raw SMTP line and store
                // locally.  Check it when DATA arrives so we can reject
                // oversized emails before any data transfer.
                if line.len() > 6 && line[..6].eq_ignore_ascii_case("MAIL FR") {
                    tracing::info!(
                        operation = "smtp_raw_mail_from",
                        line = %line.trim(),
                        "Raw MAIL FROM received"
                    );
                    declared_size = None; // reset on new MAIL FROM
                    if let Some(pos) = line.to_uppercase().find(" SIZE=") {
                        let rest = &line[pos + 6..];
                        let num_str: String =
                            rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if let Ok(s) = num_str.parse::<u64>() {
                            declared_size = Some(s);
                        }
                    }
                }

                // ── Early rejection via SIZE ──────────────────────────
                if !in_data_phase && declared_size.is_some() {
                    let trimmed = line.trim();
                    if trimmed.len() == 4 && trimmed.eq_ignore_ascii_case("data") {
                        if let Some(s) = declared_size.take() {
                            if s > max_msg_size as u64 {
                                tracing::info!(
                                    operation = "declared_size_exceeded",
                                    declared_size = s,
                                    max = max_msg_size,
                                    "Rejected oversized email before DATA phase"
                                );
                                let resp = crate::Response::custom(
                                    552,
                                    format!(
                                        "Message size {} exceeds maximum allowed {}",
                                        s, max_msg_size
                                    ),
                                );
                                let _ = write_response_blocking(&mut stream, &resp);
                                continue; // FSM stays in RCPT state; client should RSET/QUIT
                            }
                        }
                    }
                }

                let response = session.process(line.as_bytes());
                // ── Detect DATA phase end ─────────────────────────────
                if in_data_phase && response.code == 250 {
                    declared_size = None; // consumed
                }
                // mailin returns 354 to signal "Start mail input".
                if response.code == 354 {
                    in_data_phase = true;
                    data_bytes_total = 0;
                }
                match response.action {
                    crate::Action::Close => {
                        let _ = write_response_blocking(&mut stream, &response);
                        break;
                    }
                    crate::Action::Reply => {
                        if write_response_blocking(&mut stream, &response).is_err() {
                            break;
                        }
                    }
                    crate::Action::NoReply => {}
                    // Defensive: Action::UpgradeTls is unreachable here — this
                    // loop never enables STARTTLS, so mailin keeps
                    // TlsState::Unavailable and a client STARTTLS line gets a
                    // 503 from the FSM before this action can be produced.
                    // This arm only guarantees a clean disconnect (never a
                    // plaintext downgrade); a loop that performs TLS replaces
                    // it with the real handshake.
                    crate::Action::UpgradeTls => {
                        tracing::warn!(
                            operation = "smtp_tls_unexpected",
                            peer_addr = %peer_addr,
                            "Unexpected TLS upgrade request — disconnecting"
                        );
                        break;
                    }
                }
            }
            Err(e) => {
                warn!(%e, "Error reading SMTP line from {}", peer_addr);
                break;
            }
        }
    }
}
fn write_response_blocking(
    writer: &mut impl std::io::Write,
    response: &mailin::Response,
) -> Result<(), std::io::Error> {
    let buf = response.buffer()?;
    writer.write_all(&buf)?;
    writer.flush()
}

#[cfg(test)]
mod bounce_dsn_format_tests {
    use super::*;

    /// A textbook RFC 3464 bounce (real MTA shape).
    const DSN: &[u8] = concat!(
        "From: MAILER-DAEMON@mx.recipient.com\r\n",
        "To: admin@admin.relay\r\n",
        "Subject: Mail delivery failed\r\n",
        "Message-ID: <dsn-1@mx.recipient.com>\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/report; report-type=delivery-status; boundary=\"DSN-BOUND\"\r\n",
        "\r\n",
        "--DSN-BOUND\r\n",
        "Content-Type: text/plain; charset=us-ascii\r\n",
        "\r\n",
        "Your message could not be delivered.\r\n",
        "\r\n",
        "--DSN-BOUND\r\n",
        "Content-Type: message/delivery-status\r\n",
        "\r\n",
        "Reporting-MTA: dns; mx.recipient.com\r\n",
        "\r\n",
        "Final-Recipient: rfc822; recipient@test.aimail.tm\r\n",
        "Action: failed\r\n",
        "Status: 5.1.1\r\n",
        "Diagnostic-Code: smtp; 550 5.1.1 User unknown\r\n",
        "\r\n",
        "--DSN-BOUND\r\n",
        "Content-Type: message/rfc822\r\n",
        "\r\n",
        "From: admin@admin.relay\r\n",
        "To: recipient@test.aimail.tm\r\n",
        "Subject: MX Direct E2E Test\r\n",
        "Message-ID: <orig-1@admin.relay>\r\n",
        "\r\n",
        "Original body.\r\n",
        "--DSN-BOUND--\r\n",
    )
    .as_bytes();

    #[test]
    fn textbook_rfc3464_dsn_parses() {
        let dsn = parse_bounce_dsn(DSN).expect("RFC 3464 DSN must parse");
        assert_eq!(dsn.dsn_status, "5.1.1");
        assert!(dsn.dsn_diagnostic.contains("550"));
        assert_eq!(dsn.orig_message_id, "<orig-1@admin.relay>");
        assert_eq!(dsn.original_from, "admin@admin.relay");
        assert_eq!(dsn.original_subject, "MX Direct E2E Test");
    }

    #[test]
    fn body_signed_mime_part_is_extracted() {
        let raw = concat!(
            "Content-Type: multipart/mixed; boundary=\"B\"\r\n",
            "\r\n",
            "--B\r\n",
            "Content-Type: text/plain\r\n\r\n",
            "hello\r\n",
            "--B\r\n",
            "Content-Type: application/vnd.aimail.body-signed\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "aGVsbG8=\r\n",
            "--B--\r\n",
        );
        let parsed = mailparse::parse_mail(raw.as_bytes()).expect("mime");
        assert_eq!(body_signed_part(&parsed), Some(b"hello".to_vec()));
    }
}

#[cfg(test)]
mod trusted_tests {
    use super::*;
    use crate::base::strategy::BaseSystemStore;
    use crate::core::anchor::AnchorSource;
    use crate::core::config::{DidConfig, DidMode};
    use crate::core::email::factory::MailFactories;
    use aimail_protocol::anchor::{email_binding_preimage, payload_hash};
    use aimail_protocol::mail::{
        content_v1_hash, render_header, signing_preimage, ContentProjection, DidSignature,
        SigningObject,
    };
    use async_trait::async_trait;
    use chain_sdk::{AnchorRecord, AnchorType, AttestedAnchor, ChainSdkError};
    use std::sync::Arc;

    struct Source(AnchorRecord);

    #[async_trait]
    impl AnchorSource for Source {
        fn participant_did(&self) -> &str {
            "did:web:gw.example"
        }

        async fn create_anchor(
            &self,
            _anchor_type: AnchorType,
            _payload_hash: &str,
            _valid_until: u64,
            _options: chain_sdk::AnchorCreateOptions,
        ) -> Result<String, ChainSdkError> {
            Ok("anchor:test".into())
        }

        async fn get_anchor(&self, _anchor_id: &str) -> Result<AnchorRecord, ChainSdkError> {
            Ok(self.0.clone())
        }

        async fn get_anchor_attested(
            &self,
            _anchor_id: &str,
            _nonce: &str,
        ) -> Result<AttestedAnchor, ChainSdkError> {
            Err(ChainSdkError::InvalidArgument("unused".into()))
        }
    }

    fn signed_message(good_body: &str, actual_body: &str) -> (Vec<u8>, AnchorRecord) {
        use chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey;
        let seed = [7u8; 32];
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let did = chain_sdk::keyvault_core::crypto::encode_did_key(&public);
        let from = "alice@test.local";
        let to = "bob@test.local";
        let issuer = "did:web:gw.example";
        let binding = email_binding_preimage(&did, from, issuer).unwrap();
        let headers = format!("From: {from}\r\nTo: {to}\r\nSubject: hi\r\n");
        let rh = aimail_protocol::recipient_hash([to], std::iter::empty());
        let bh = content_v1_hash(&ContentProjection {
            subject: "hi",
            body: good_body,
            attachments: &[],
        })
        .unwrap();
        let mut header = DidSignature {
            v: 1,
            did: did.clone(),
            t: 1,
            s: String::new(),
            vc: "chain:anchor:test".into(),
            bh,
            rh,
            extra: Default::default(),
        };
        let preimage = signing_preimage(&SigningObject {
            did: &did,
            from,
            t: 1,
            vc: &header.vc,
            bh: &header.bh,
            rh: &header.rh,
        })
        .unwrap();
        header.s = aimail_protocol::mail::base64url_encode(
            &chain_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&seed, &preimage),
        );
        let did_header = render_header(&header).unwrap();
        let raw = format!(
            "{headers}{did_header}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{actual_body}"
        );
        let record = AnchorRecord {
            anchor_id: "anchor:test".into(),
            anchor_type: AnchorType::EmailBinding,
            submitter_id: 1,
            issuer_did: issuer.into(),
            delegated_by_did: None,
            payload_hash: payload_hash(&binding),
            revoked: false,
            created_at: 1,
            valid_until: 0,
            subject: None,
            public_payload: None,
            service_id: None,
        };
        (raw.into_bytes(), record)
    }

    fn handler(
        dir: &std::path::Path,
        record: AnchorRecord,
        reject: bool,
        raw: Vec<u8>,
    ) -> ConnectionHandler {
        use crate::core::api::monitor::Metrics;
        let db =
            Arc::new(crate::core::storage::Database::open(dir.join("aimail.db"), 4, None).unwrap());
        let factories = MailFactories::new(db, dir, Arc::new(BaseSystemStore))
            .with_anchor_client(Arc::new(Source(record)));
        let mut config = Config::default();
        config.storage.path = dir.to_path_buf();
        config.did = DidConfig {
            mode: DidMode::Trusted,
            reject_on_integrity_fail: reject,
            recipient_binding: Default::default(),
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mut handler = ConnectionHandler::new(
            Arc::new(config),
            factories.email,
            factories.attachment,
            tx,
            Arc::new(Metrics::new()),
        );
        handler.sender = Some("alice@test.local".into());
        handler.recipients = vec!["bob@test.local".into()];
        handler.domain = Some("test.local".into());
        handler.system_id = Some("sys-1".into());
        handler.message_data = raw;
        handler
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn smtp_receiver_trusted_passes_and_rejects_tampered_body() {
        let dir = std::env::temp_dir().join(format!(
            "aimailgw-receiver-trusted-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (raw, record) = signed_message("body", "body");
        let mut pass_handler = handler(&dir, record.clone(), false, raw);
        let pass =
            tokio::task::spawn_blocking(move || pass_handler.process_data_end_post(None, None))
                .await
                .unwrap();
        assert_eq!(pass.code, 250);

        let (raw, record) = signed_message("body", "tampered");
        let mut fail_handler = handler(&dir, record, true, raw);
        let fail =
            tokio::task::spawn_blocking(move || fail_handler.process_data_end_post(None, None))
                .await
                .unwrap();
        assert_eq!(fail.code, 550);
        let _ = std::fs::remove_dir_all(dir);
    }
}
