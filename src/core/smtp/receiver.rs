//! SMTP receiver — accepts inbound email via the mailin protocol.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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
    /// Envelope RCPTs in original order, normalized (lowercase, persona
    /// stripped) exactly as before C-08. Used for header filtering and
    /// exposed to wrapping handlers via `pending_recipients()`.
    recipients: Vec<String>,
    /// Per-RCPT inbound `from` whitelist results, positionally aligned with
    /// `recipients` (C-08). Replaces the old single `sender_whitelisted`
    /// bool that let the last RCPT overwrite earlier results.
    recipient_whitelist: Vec<bool>,
    message_data: Vec<u8>,
    domain: Option<String>,
    system_id: Option<String>,
    persona: Option<String>,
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
            recipient_whitelist: Vec::new(),
            message_data: Vec::new(),
            domain: None,
            system_id: None,
            persona: None,
        }
    }

    /// Clear all per-transaction SMTP state.
    ///
    /// mailin's FSM has no RSET callback and does not clear handler state;
    /// resetting at the start of every `MAIL FROM` (and after `data_end`)
    /// ensures a later transaction on the same connection can never inherit
    /// a previous sender/recipient/system/whitelist decision.
    fn reset_transaction(&mut self) {
        self.sender = None;
        self.recipients.clear();
        self.recipient_whitelist.clear();
        self.message_data.clear();
        self.domain = None;
        self.system_id = None;
        self.persona = None;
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

// ── MIME helpers ──────────────────────────────────────────────────────

/// Find the `application/vnd.aimail.body-signed` part and return its decoded
/// bytes. Traversal is iterative (H-08) — no recursion over attacker-controlled
/// MIME nesting.
fn body_signed_part(part: &mailparse::ParsedMail<'_>) -> Option<Vec<u8>> {
    crate::core::mime_guard::find_part_body(part, "application/vnd.aimail.body-signed")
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
        // Start a fresh transaction: mailin has no RSET callback and the
        // previous transaction's recipients/whitelist/system must not leak.
        self.reset_transaction();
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

    /// Envelope RCPT addresses accepted for the current transaction, in the
    /// order the client sent them (normalized as for delivery).
    ///
    /// Read-only accessor for wrapping handlers — e.g. the advanced-side
    /// bounce handler (H-06) must validate an empty-sender DSN against the
    /// original outbound sender RCPT.
    pub fn pending_recipients(&self) -> &[String] {
        &self.recipients
    }

    /// Per-RCPT inbound whitelist results, aligned with
    /// [`Self::pending_recipients`] (C-08).
    pub fn pending_recipient_whitelist(&self) -> &[bool] {
        &self.recipient_whitelist
    }

    /// Shared gateway configuration for wrapping handlers (advanced bounce
    /// processing needs system_sender/auto_reply_body/retry limits).
    pub fn config(&self) -> &Config {
        self.config.as_ref()
    }

    /// Shared email factory for wrapping handlers.
    pub fn email_factory(&self) -> &EmailFactory {
        self.email_factory.as_ref()
    }

    /// Wake the scheduler for a newly created mail record. Returns false when
    /// the trigger channel is full (the periodic sweep will recover it).
    pub fn trigger_dispatch(&self, mail_id: &str) -> bool {
        self.trigger_tx.try_send(mail_id.to_string()).is_ok()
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

        // ── Whitelist check (inbound), per RCPT (C-08) ───────────────
        // Record the result for THIS recipient; never overwrite earlier
        // recipients' results. Deferred rejection/whole-message decision
        // happens in check_deferred_whitelist().
        let whitelisted = match self.sender.as_deref() {
            Some(sender) => {
                let allowed = self.block_on(self.email_factory.env_factory.check_whitelisted(
                    &lookup_addr,
                    sender,
                    "from",
                ));
                match allowed {
                    Ok(true) => {
                        self.metrics.inc_whitelist_matches();
                        true
                    }
                    Ok(false) => {
                        tracing::info!(
                            operation = "smtp_sender_not_whitelisted",
                            domain = %self.domain.as_deref().unwrap_or(""),
                            sender = %sender,
                            recipient = %lookup_addr,
                            "Sender not in recipient's from whitelist — deferred to data_end"
                        );
                        // Defer rejection to data_end() for stranger-command detection
                        false
                    }
                    Err(_) => return temp_fail("Whitelist check failed"),
                }
            }
            None => false,
        };
        self.recipients.push(lookup_addr);
        self.recipient_whitelist.push(whitelisted);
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
        let response = match self.check_deferred_whitelist() {
            Ok(()) => self.process_data_end_post(None, None),
            Err(r) => r,
        };
        // mailin has no RSET callback: clear transaction state so the next
        // MAIL FROM on this connection starts clean (also clears a rejected
        // message's buffered data).
        self.reset_transaction();
        response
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
        // Result is stored per RCPT (C-08).
        let whitelisted = match self.sender.as_deref() {
            Some(sender) => {
                let allowed = self.block_on(
                    self.email_factory
                        .env_factory
                        .check_whitelisted(to, sender, "from"),
                );
                match allowed {
                    Ok(true) => {
                        self.metrics.inc_whitelist_matches();
                        true
                    }
                    Ok(false) => {
                        tracing::info!(
                            operation = "smtp_sender_not_whitelisted",
                            board_id = %resolved.board_id,
                            sender = %sender,
                            "Board sender not whitelisted — deferred to data_end"
                        );
                        false
                    }
                    Err(_) => return temp_fail("Whitelist check failed"),
                }
            }
            None => false,
        };
        self.recipients.push(to.to_lowercase());
        self.recipient_whitelist.push(whitelisted);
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
    /// C-08: authorization is per envelope RCPT. A message is delivered
    /// normally only when **every** RCPT is whitelisted for this sender.
    /// Any mixed result (some whitelisted, some not) rejects the entire
    /// message with 550 — never a partial delivery. Only when **all** RCPTs
    /// fail may a stranger command ([WHOAMI] etc.) proceed, and only into the
    /// command-only path (StrangerInterceptor/auto-reply, never normal
    /// delivery/webhooks). Returns `Err(response)` to reject, or `Ok(())` to
    /// continue.
    ///
    /// H-06: an empty envelope sender (MAIL FROM:<>) is rejected here in the
    /// base gateway. Advanced intercepts empty-sender bounces before this
    /// check and handles them with strict DSN validation.
    ///
    /// Split out so a wrapping handler can interpose its own mid-pipeline
    /// checks *after* this rejection and *before* the business body —
    /// preserving the ordering in which unwhitelisted senders are rejected
    /// before any per-message processing.
    pub fn check_deferred_whitelist(&self) -> Result<(), Response> {
        if matches!(self.sender.as_deref(), Some(s) if s.trim().is_empty()) {
            return Err(perm_fail("Empty sender not accepted"));
        }

        // Malformed/internal mismatch: fail closed rather than guessing.
        if self.recipient_whitelist.len() != self.recipients.len() {
            if self.recipients.is_empty() {
                return Ok(()); // process_data_end_post reports "No recipients"
            }
            return Err(perm_fail("Sender not whitelisted"));
        }
        let any_whitelisted = self.recipient_whitelist.iter().any(|w| *w);
        let all_whitelisted =
            !self.recipient_whitelist.is_empty() && self.recipient_whitelist.iter().all(|w| *w);
        if all_whitelisted {
            return Ok(());
        }
        if any_whitelisted {
            return Err(perm_fail("Sender not whitelisted for every recipient"));
        }
        // No recipients yet -> let process_data_end_post reject "No recipients".
        if self.recipient_whitelist.is_empty() {
            return Ok(());
        }
        // All RCPTs are not whitelisted: only a stranger command may continue.
        if self.subject_is_stranger_command() {
            Ok(())
        } else {
            Err(perm_fail("Sender not whitelisted"))
        }
    }

    /// Read the Subject header from the buffered message and test the
    /// stranger-command prefix. Header parsing is non-recursive.
    fn subject_is_stranger_command(&self) -> bool {
        match mailparse::parse_headers(&self.message_data) {
            Ok((headers, _)) => {
                let subject = headers
                    .iter()
                    .find(|h| h.get_key().eq_ignore_ascii_case("subject"))
                    .map(|h| h.get_value())
                    .unwrap_or_default();
                crate::board::addr::is_stranger_command(&subject)
            }
            Err(_) => false,
        }
    }

    /// Shared DATA-phase business body: state extraction, MIME pre-scan and
    /// parse, attachment validation, recipient filtering, board learning, DB
    /// insert, attachment save, and scheduler trigger.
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
        // H-06: base gateway rejects empty-sender transactions. Advanced
        // intercepts bounces before delegating to this business body.
        if sender.trim().is_empty() {
            return perm_fail("Empty sender not accepted");
        }
        let recipients = std::mem::take(&mut self.recipients);
        if recipients.is_empty() {
            return perm_fail("No recipients");
        }
        let whitelist = std::mem::take(&mut self.recipient_whitelist);
        if whitelist.len() != recipients.len() {
            return perm_fail("Sender not whitelisted");
        }
        let all_whitelisted = !whitelist.is_empty() && whitelist.iter().all(|w| *w);
        if !all_whitelisted {
            // Defense in depth: even if a caller skipped check_deferred_whitelist,
            // never deliver normally to any non-whitelisted RCPT.
            if whitelist.iter().any(|w| *w) {
                return perm_fail("Sender not whitelisted for every recipient");
            }
            if !self.subject_is_stranger_command() {
                return perm_fail("Sender not whitelisted");
            }
        }
        // Command-only path: all RCPTs are non-whitelisted and the subject is
        // a stranger command. Only StrangerInterceptor/auto-reply may consume
        // this record — it must never produce a webhook/pull delivery.
        let command_only = !all_whitelisted;
        let system_id = match self.system_id.as_ref() {
            Some(t) => t.clone(),
            None => return temp_fail("No system"),
        };
        // Validate domain was captured during MAIL FROM
        if self.domain.is_none() {
            return temp_fail("No domain");
        }

        let raw_data = std::mem::take(&mut self.message_data);

        // ── MIME structural pre-scan (H-08) ─────────────────────────
        // Reject overly deep / overly large MIME structures with 552 before
        // mailparse::parse_mail can recurse on attacker-controlled input.
        if let Err(e) = crate::core::mime_guard::precheck_mime(&raw_data) {
            tracing::warn!(
                operation = "mime_structure_rejected",
                sender = %sender,
                error = %e,
                "Rejected message during MIME structural pre-scan"
            );
            return Response::custom(552, format!("Message rejected: {e}"));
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
        // Command-only records (all RCPTs non-whitelisted, stranger command)
        // have no authorized delivery target: rcpt stays empty and only the
        // interceptor path may consume them.
        let rcpt: Vec<String> = if command_only {
            Vec::new()
        } else {
            filtered_recipients
                .iter()
                .filter(|a| !crate::board::addr::is_board_address(a))
                .cloned()
                .collect()
        };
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

        // Build webhook endpoints: per-recipient → domain fallback.
        //
        // C-08 command-only path: pre-mark every recipient endpoint as
        // already complete so neither the push loop nor the pull-mode
        // pre-scan produces a delivery for this record. StrangerInterceptor
        // still runs before endpoint handling and is the only consumer.
        let endpoints_json = if command_only {
            let mut map = serde_json::Map::new();
            for addr in &filtered_recipients {
                let completed = serde_json::json!({ "status": "success" });
                let lower = addr.to_lowercase();
                map.insert(lower.clone(), completed.clone());
                if lower != *addr {
                    // Keep the original-case key too: the pull-mode pre-scan
                    // looks endpoints up by the To/Cc address as stored.
                    map.insert(addr.clone(), completed);
                }
            }
            serde_json::Value::Object(map).to_string()
        } else {
            self.block_on(
                self.email_factory
                    .build_endpoints_for_recipients(&filtered_recipients),
            )
        };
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
                if command_only {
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

/// Maximum length of one inbound SMTP command/control line, including CRLF (H-09).
pub const MAX_COMMAND_LINE_BYTES: usize = 4096;

/// Result of one bounded SMTP line read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpLineRead {
    /// EOF before any bytes were read.
    Eof,
    /// One complete line (including its line terminator) was read.
    Line,
    /// The line exceeded the supplied limit. The caller must reply with an
    /// error and close the connection; no unbounded buffer was allocated.
    TooLong,
}

/// Read one line from a blocking SMTP stream with a hard byte bound (H-09).
///
/// Unlike `BufRead::read_line` into a `String`, this:
/// * never buffers more than `max_len` bytes,
/// * preserves raw bytes exactly (8BITMIME non-UTF-8 content must not be
///   decoded/lossily converted here),
/// * returns [`SmtpLineRead::TooLong`] as soon as the bound would be crossed,
///   without waiting for the rest of the line or the whole message.
pub fn read_smtp_line_bounded<R: std::io::BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
) -> std::io::Result<SmtpLineRead> {
    out.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if out.is_empty() {
                SmtpLineRead::Eof
            } else {
                SmtpLineRead::Line
            });
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let chunk_len = newline_pos.map(|p| p + 1).unwrap_or(available.len());
        if out.len().saturating_add(chunk_len) > max_len {
            // Consume this chunk so the stream does not spin; the caller
            // returns an error response and drops the connection.
            reader.consume(chunk_len);
            return Ok(SmtpLineRead::TooLong);
        }
        out.extend_from_slice(&available[..chunk_len]);
        reader.consume(chunk_len);
        if newline_pos.is_some() {
            return Ok(SmtpLineRead::Line);
        }
    }
}

/// Per-IP active-connection and connection-rate limiter for inbound SMTP
/// (H-09). `spawn_smtp` holds one `Arc<SmtpIpLimiter>` per listener; every
/// accepted connection acquires a permit that decrements the active count on
/// drop. Rate limiting uses a fixed 60-second window.
#[derive(Debug)]
pub struct SmtpIpLimiter {
    max_active_per_ip: usize,
    rate_limit_per_window: usize,
    window: Duration,
    state: Mutex<SmtpIpLimiterState>,
}

#[derive(Debug, Default)]
struct SmtpIpLimiterState {
    active: HashMap<IpAddr, usize>,
    recent: HashMap<IpAddr, VecDeque<Instant>>,
}

/// RAII permit returned by [`SmtpIpLimiter`]; dropping it releases the active
/// connection slot for that IP.
#[derive(Debug)]
pub struct SmtpIpPermit {
    limiter: Arc<SmtpIpLimiter>,
    ip: IpAddr,
}

impl SmtpIpLimiter {
    /// `max_connections_per_ip` / `connection_rate_limit_per_minute`
    /// (both must be > 0; config validation enforces that).
    pub fn new(max_connections_per_ip: usize, connection_rate_limit_per_minute: usize) -> Self {
        Self {
            max_active_per_ip: max_connections_per_ip,
            rate_limit_per_window: connection_rate_limit_per_minute,
            window: Duration::from_secs(60),
            state: Mutex::new(SmtpIpLimiterState::default()),
        }
    }

    /// Build from the `[smtp]` config.
    pub fn from_config(config: &Config) -> Self {
        Self::new(
            config.smtp.max_connections_per_ip,
            config.smtp.connection_rate_limit_per_minute,
        )
    }

    /// Try to admit one connection from `ip` at the current time.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<SmtpIpPermit> {
        self.try_acquire_at(ip, Instant::now())
    }

    /// Same as [`Self::try_acquire`] with an explicit timestamp (tests).
    pub fn try_acquire_at(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Option<SmtpIpPermit> {
        let mut state = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return None,
        };

        // Occasional full prune keeps the per-IP map bounded when many
        // distinct addresses connect.
        if state.recent.len() > 4096 {
            let window = self.window;
            state.recent.retain(|_, queue| {
                while let Some(front) = queue.front().copied() {
                    if now.saturating_duration_since(front) >= window {
                        queue.pop_front();
                    } else {
                        break;
                    }
                }
                !queue.is_empty()
            });
        }
        {
            let window = self.window;
            if let Some(queue) = state.recent.get_mut(&ip) {
                while let Some(front) = queue.front().copied() {
                    if now.saturating_duration_since(front) >= window {
                        queue.pop_front();
                    } else {
                        break;
                    }
                }
            }
        }
        if let Some(queue) = state.recent.get(&ip) {
            if queue.len() >= self.rate_limit_per_window {
                return None;
            }
        }
        let active = state.active.get(&ip).copied().unwrap_or(0);
        if active >= self.max_active_per_ip {
            return None;
        }
        state.recent.entry(ip).or_default().push_back(now);
        *state.active.entry(ip).or_insert(0) += 1;
        Some(SmtpIpPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for SmtpIpPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.limiter.state.lock() {
            let should_remove = match state.active.get(&self.ip).copied() {
                Some(1) | Some(0) => true,
                Some(n) => {
                    if let Some(count) = state.active.get_mut(&self.ip) {
                        *count = n - 1;
                    }
                    false
                }
                None => false,
            };
            if should_remove {
                state.active.remove(&self.ip);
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
    use std::io::{BufReader, Write};

    let peer_ip = peer_addr.ip();
    let banner_hostname = config.smtp.hostname.as_deref().unwrap_or("aimail-relay");
    let session_builder = crate::SessionBuilder::new(banner_hostname);
    let mut session = session_builder.build(peer_ip, handler);

    let mut reader = BufReader::new(stream.try_clone().expect("failed to clone TcpStream"));
    // Use &mut stream directly instead of a long-lived `writer` borrow,
    // so we can take ownership of `stream` for TLS upgrade.

    // H-09: bound writes so a client that stops reading cannot block a
    // session thread forever.
    let write_timeout = Duration::from_secs(config.smtp.write_timeout_secs.max(1));
    if let Err(e) = stream.set_write_timeout(Some(write_timeout)) {
        warn!(operation = "smtp_set_write_timeout_failed", %e, "Failed to set SMTP write timeout");
    }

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

    let command_timeout = Duration::from_secs(config.smtp.command_timeout_secs.max(1));
    let data_timeout = Duration::from_secs(config.smtp.data_timeout_secs.max(1));
    let max_msg_size = config.smtp.max_message_size;
    let mut line: Vec<u8> = Vec::new();
    let mut in_data_phase = false;
    let mut data_bytes_total: usize = 0;
    let mut data_deadline: Option<Instant> = None;
    let mut declared_size: Option<u64> = None;
    loop {
        // ── Per-read timeout (H-09) ───────────────────────────────
        // Command phase: per-command idle timeout. DATA phase: the smaller of
        // the per-line idle timeout and the remaining total DATA deadline, so
        // a slow-drip sender is still cut off at the total deadline.
        let now = Instant::now();
        let read_timeout = if in_data_phase {
            match data_deadline {
                Some(deadline) if deadline <= now => {
                    let _ = write_response_blocking(
                        &mut stream,
                        &crate::Response::custom(421, "Data timeout".to_string()),
                    );
                    break;
                }
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(now);
                    command_timeout.min(remaining).max(Duration::from_millis(1))
                }
                None => command_timeout,
            }
        } else {
            command_timeout
        };
        if let Err(e) = reader.get_ref().set_read_timeout(Some(read_timeout)) {
            warn!(operation = "smtp_set_read_timeout_failed", %e, "Failed to set SMTP read timeout");
            break;
        }

        let max_line = if in_data_phase {
            // Remaining message budget plus one byte so crossing the budget
            // is detected immediately, with a floor that still admits the
            // 3-byte "." terminator when the budget is exactly used.
            max_msg_size
                .saturating_sub(data_bytes_total)
                .saturating_add(1)
                .max(4)
        } else {
            MAX_COMMAND_LINE_BYTES
        };

        match read_smtp_line_bounded(&mut reader, &mut line, max_line) {
            Ok(SmtpLineRead::Eof) => break,
            Ok(SmtpLineRead::TooLong) => {
                if in_data_phase {
                    tracing::warn!(
                        operation = "oversized_email",
                        peer_addr = %peer_addr,
                        total_bytes = data_bytes_total,
                        max = max_msg_size,
                        "Rejecting oversized line during DATA phase"
                    );
                    let _ = write_response_blocking(
                        &mut stream,
                        &crate::Response::custom(
                            552,
                            format!("Message exceeds maximum size of {} bytes", max_msg_size),
                        ),
                    );
                } else {
                    let _ = write_response_blocking(
                        &mut stream,
                        &crate::Response::custom(500, "Command line too long".to_string()),
                    );
                }
                break;
            }
            Ok(SmtpLineRead::Line) => {
                // The DATA terminator does not count toward the message size.
                let is_data_terminator = in_data_phase && line.as_slice() == b".\r\n";

                // Accumulate total bytes as DATA is read; reject the moment
                // the budget would be exceeded (never buffer the whole mail).
                if in_data_phase && !is_data_terminator {
                    data_bytes_total = data_bytes_total.saturating_add(line.len());
                    if data_bytes_total > max_msg_size {
                        tracing::warn!(
                            operation = "oversized_email",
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
                // Only command lines (not DATA content) are inspected.
                if !in_data_phase && line.len() > 6 && line[..6].eq_ignore_ascii_case(b"MAIL FR") {
                    let cmd_text = String::from_utf8_lossy(&line);
                    tracing::info!(
                        operation = "smtp_raw_mail_from",
                        line = %cmd_text.trim(),
                        "Raw MAIL FROM received"
                    );
                    declared_size = None; // reset on new MAIL FROM
                    let upper = cmd_text.to_uppercase();
                    if let Some(pos) = upper.find(" SIZE=") {
                        let rest = &upper[pos + 6..];
                        let num_str: String =
                            rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if let Ok(s) = num_str.parse::<u64>() {
                            declared_size = Some(s);
                        }
                    }
                }

                // ── Early rejection via SIZE ──────────────────────────
                if !in_data_phase && declared_size.is_some() {
                    let cmd_text = String::from_utf8_lossy(&line);
                    let trimmed = cmd_text.trim();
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

                // Raw bytes go straight to the FSM — no String conversion,
                // so 8BITMIME non-UTF-8 content is preserved exactly (H-09).
                let response = session.process(&line);

                // ── DATA phase transitions ────────────────────────────
                // mailin returns 354 to signal "Start mail input".
                if response.code == 354 {
                    in_data_phase = true;
                    data_bytes_total = 0;
                    data_deadline = Some(Instant::now() + data_timeout);
                } else if in_data_phase && is_data_terminator {
                    // End of DATA (success or per-message rejection): reset
                    // DATA accounting so a later transaction starts clean.
                    in_data_phase = false;
                    data_deadline = None;
                    data_bytes_total = 0;
                    declared_size = None;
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
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) {
                    let _ = write_response_blocking(
                        &mut stream,
                        &crate::Response::custom(421, "Timeout".to_string()),
                    );
                } else {
                    warn!(%e, "Error reading SMTP line from {}", peer_addr);
                }
                break;
            }
        }
    }
}

pub fn write_response_blocking(
    writer: &mut impl std::io::Write,
    response: &mailin::Response,
) -> Result<(), std::io::Error> {
    let buf = response.buffer()?;
    writer.write_all(&buf)?;
    writer.flush()
}

#[cfg(test)]
mod smtp_hardening_tests {
    use super::*;
    use crate::base::strategy::BaseSystemStore;
    use crate::core::api::monitor::Metrics;
    use crate::core::email::factory::MailFactories;
    use crate::core::storage::Database;
    use mailin::{Handler, Response};
    use std::io::{BufRead, BufReader, Cursor, Write};
    use std::net::TcpStream;
    use std::path::PathBuf;

    struct TestSetup {
        dir: PathBuf,
        factories: MailFactories,
        config: Arc<Config>,
    }

    impl Drop for TestSetup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    async fn setup() -> TestSetup {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aimailgw-smtp-hardening-{}-{ts}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(Database::open(dir.join("aimail.db"), 4, None).unwrap());
        let factories = MailFactories::new(db, &dir, Arc::new(BaseSystemStore));
        let mut config = Config::default();
        config.storage.path = dir.clone();
        config.smtp.hostname = Some("test.local".into());
        TestSetup {
            dir,
            factories,
            config: Arc::new(config),
        }
    }

    async fn register_addr(setup: &TestSetup, addr: &str) {
        setup
            .factories
            .email
            .env_factory
            .create_domain(addr, "sys1", addr, None, None, None)
            .await
            .unwrap();
    }

    async fn whitelist_from(setup: &TestSetup, addr: &str, sender: &str) {
        setup
            .factories
            .email
            .env_factory
            .create_whitelist_entry(addr, "from", sender, None)
            .await
            .unwrap();
    }

    fn new_handler(setup: &TestSetup) -> ConnectionHandler {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        ConnectionHandler::new(
            setup.config.clone(),
            setup.factories.email.clone(),
            setup.factories.attachment.clone(),
            tx,
            Arc::new(Metrics::new()),
        )
    }

    fn simple_message(to: &str, subject: &str) -> Vec<u8> {
        format!(
            "From: alice@external.test\r\nTo: {to}\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n"
        )
        .into_bytes()
    }

    fn nested_multipart_message(depth: usize) -> Vec<u8> {
        let mut out = String::from(
            "From: alice@external.test\r\nTo: victim@test.local\r\nSubject: nested\r\n",
        );
        for i in 0..depth {
            out.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"B{i}\"\r\n\r\n--B{i}\r\n"
            ));
        }
        out.push_str("Content-Type: text/plain\r\n\r\nhello\r\n");
        for i in (0..depth).rev() {
            out.push_str(&format!("--B{i}--\r\n"));
        }
        out.into_bytes()
    }

    /// Drive mail/rcpt/data_end on a handler inside `spawn_blocking` (the
    /// handler bridges sync→async via `Handle::current().block_on`).
    async fn deliver(
        mut handler: ConnectionHandler,
        sender: &'static str,
        rcpts: Vec<&'static str>,
        raw: Vec<u8>,
    ) -> Response {
        tokio::task::spawn_blocking(move || {
            let ip: IpAddr = "127.0.0.1".parse().unwrap();
            let mail = handler.mail(ip, "helo.test", sender);
            assert_eq!(mail.code, 250, "MAIL FROM rejected: {mail:?}");
            for rcpt in rcpts {
                let r = handler.rcpt(rcpt);
                assert_eq!(r.code, 250, "RCPT {rcpt} rejected: {r:?}");
            }
            handler.message_data = raw;
            handler.data_end()
        })
        .await
        .unwrap()
    }

    async fn email_count(setup: &TestSetup) -> usize {
        setup
            .factories
            .email
            .env_factory
            .db
            .list_emails(10)
            .await
            .unwrap()
            .len()
    }

    // ── C-08 ─────────────────────────────────────────────────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c08_mixed_victim_false_anchor_true_rejects_whole_message() {
        let setup = setup().await;
        register_addr(&setup, "victim@test.local").await;
        register_addr(&setup, "anchor@test.local").await;
        // Sender is whitelisted for anchor only, NOT for victim.
        whitelist_from(&setup, "anchor@test.local", "alice@external.test").await;

        let resp = deliver(
            new_handler(&setup),
            "alice@external.test",
            vec!["victim@test.local", "anchor@test.local"],
            simple_message("victim@test.local", "Hello"),
        )
        .await;
        assert_eq!(
            resp.code, 550,
            "mixed victim/anchor must reject the entire message"
        );
        assert_eq!(
            email_count(&setup).await,
            0,
            "no record/endpoint may be created"
        );

        // Order must not matter: anchor first, victim last (the old
        // last-RCPT-wins bypass).
        let resp = deliver(
            new_handler(&setup),
            "alice@external.test",
            vec!["anchor@test.local", "victim@test.local"],
            simple_message("victim@test.local", "Hello"),
        )
        .await;
        assert_eq!(resp.code, 550);
        assert_eq!(email_count(&setup).await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c08_mixed_command_is_also_rejected() {
        let setup = setup().await;
        register_addr(&setup, "victim@test.local").await;
        register_addr(&setup, "anchor@test.local").await;
        whitelist_from(&setup, "anchor@test.local", "alice@external.test").await;

        let resp = deliver(
            new_handler(&setup),
            "alice@external.test",
            vec!["victim@test.local", "anchor@test.local"],
            simple_message("victim@test.local", "[WHOAMI]"),
        )
        .await;
        assert_eq!(
            resp.code, 550,
            "a stranger command mixed with a whitelisted RCPT must reject"
        );
        assert_eq!(email_count(&setup).await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c08_all_false_non_command_is_rejected() {
        let setup = setup().await;
        register_addr(&setup, "victim@test.local").await;

        let resp = deliver(
            new_handler(&setup),
            "alice@external.test",
            vec!["victim@test.local"],
            simple_message("victim@test.local", "Hello"),
        )
        .await;
        assert_eq!(resp.code, 550);
        assert_eq!(email_count(&setup).await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c08_all_false_stranger_command_only_runs_interceptor_path() {
        let setup = setup().await;
        register_addr(&setup, "victim@test.local").await;

        let resp = deliver(
            new_handler(&setup),
            "alice@external.test",
            vec!["victim@test.local"],
            simple_message("victim@test.local", "[WHOAMI]"),
        )
        .await;
        assert_eq!(resp.code, 250, "all-false stranger command is accepted");

        let emails = setup
            .factories
            .email
            .env_factory
            .db
            .list_emails(10)
            .await
            .unwrap();
        assert_eq!(emails.len(), 1);
        let record = &emails[0];
        let headers = record.headers_parsed();
        assert_eq!(
            headers.get("x-mail-stranger").and_then(|v| v.as_str()),
            Some("true")
        );
        assert_eq!(
            headers.get("x-mail-command").and_then(|v| v.as_str()),
            Some("whoami")
        );
        let recipients = record.recipients_parsed();
        assert!(
            recipients.rcpt.is_empty(),
            "command-only path must have no authorized delivery targets"
        );
        let endpoints = record.endpoints_parsed().expect("endpoints JSON");
        assert!(
            !endpoints.is_empty(),
            "endpoints should be pre-completed to block delivery"
        );
        assert!(
            endpoints.values().all(|ep| {
                ep.get("status").and_then(|s| s.as_str()) == Some("success")
                    && ep.get("url").is_none()
            }),
            "command-only endpoints must be pre-success and URL-less: {endpoints:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c08_all_true_normal_delivery_filters_headers_to_envelope() {
        let setup = setup().await;
        register_addr(&setup, "victim@test.local").await;
        register_addr(&setup, "anchor@test.local").await;
        register_addr(&setup, "other@test.local").await;
        whitelist_from(&setup, "victim@test.local", "alice@external.test").await;
        whitelist_from(&setup, "anchor@test.local", "alice@external.test").await;

        let raw = simple_message("victim@test.local, other@test.local", "Hello");
        // Put anchor in Cc (it is also an authorized envelope RCPT), and keep
        // an unenveloped "other@test.local" in To to verify filtering.
        let raw = String::from_utf8(raw)
            .unwrap()
            .replace("MIME-Version:", "Cc: anchor@test.local\r\nMIME-Version:")
            .into_bytes();
        let resp = deliver(
            new_handler(&setup),
            "alice@external.test",
            vec!["victim@test.local", "anchor@test.local"],
            raw,
        )
        .await;
        assert_eq!(resp.code, 250);

        let emails = setup
            .factories
            .email
            .env_factory
            .db
            .list_emails(10)
            .await
            .unwrap();
        assert_eq!(emails.len(), 1);
        let recipients = emails[0].recipients_parsed();
        assert_eq!(recipients.to, vec!["victim@test.local".to_string()]);
        assert_eq!(recipients.cc, vec!["anchor@test.local".to_string()]);
        assert_eq!(
            recipients.rcpt,
            vec![
                "victim@test.local".to_string(),
                "anchor@test.local".to_string()
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c08_pending_accessors_expose_ordered_per_rcpt_results() {
        let setup = setup().await;
        register_addr(&setup, "victim@test.local").await;
        register_addr(&setup, "anchor@test.local").await;
        whitelist_from(&setup, "anchor@test.local", "alice@external.test").await;

        let mut handler = new_handler(&setup);
        let snapshot = tokio::task::spawn_blocking(move || {
            let ip: IpAddr = "127.0.0.1".parse().unwrap();
            assert_eq!(
                handler.mail(ip, "helo.test", "alice@external.test").code,
                250
            );
            assert_eq!(handler.rcpt("victim@test.local").code, 250);
            assert_eq!(handler.rcpt("anchor@test.local").code, 250);
            (
                handler.pending_recipients().to_vec(),
                handler.pending_recipient_whitelist().to_vec(),
            )
        })
        .await
        .unwrap();
        assert_eq!(
            snapshot.0,
            vec![
                "victim@test.local".to_string(),
                "anchor@test.local".to_string()
            ]
        );
        assert_eq!(snapshot.1, vec![false, true]);
    }

    // ── H-06 ─────────────────────────────────────────────────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h06_mail_with_sender_keeps_empty_sender_session_state() {
        let setup = setup().await;
        let mut handler = new_handler(&setup);
        let state = tokio::task::spawn_blocking(move || {
            let ip: IpAddr = "127.0.0.1".parse().unwrap();
            let resp = handler.mail(ip, "helo.test", "");
            (resp.code, handler.pending_sender().map(str::to_string))
        })
        .await
        .unwrap();
        assert_eq!(
            state.0, 250,
            "MAIL FROM:<> must still be accepted into state"
        );
        assert_eq!(state.1.as_deref(), Some(""));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h06_data_end_rejects_empty_sender_without_storing() {
        let setup = setup().await;
        register_addr(&setup, "victim@test.local").await;
        whitelist_from(&setup, "victim@test.local", "alice@external.test").await;

        let resp = deliver(
            new_handler(&setup),
            "",
            vec!["victim@test.local"],
            simple_message("victim@test.local", "bounce-ish"),
        )
        .await;
        assert_eq!(
            resp.code, 550,
            "base must reject empty MAIL FROM at data_end"
        );
        assert_eq!(email_count(&setup).await, 0);

        // Defense in depth: direct business-body call also rejects.
        let mut handler = new_handler(&setup);
        handler.sender = Some(String::new());
        handler.recipients = vec!["victim@test.local".into()];
        handler.recipient_whitelist = vec![true];
        handler.domain = Some("test.local".into());
        handler.system_id = Some("sys1".into());
        handler.message_data = simple_message("victim@test.local", "bounce-ish");
        let resp = tokio::task::spawn_blocking(move || handler.process_data_end_post(None, None))
            .await
            .unwrap();
        assert_eq!(resp.code, 550);
        assert_eq!(email_count(&setup).await, 0);
    }

    // ── H-08 ─────────────────────────────────────────────────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h08_deep_mime_rejected_with_552_before_parse() {
        let setup = setup().await;
        register_addr(&setup, "victim@test.local").await;
        whitelist_from(&setup, "victim@test.local", "alice@external.test").await;

        let resp = deliver(
            new_handler(&setup),
            "alice@external.test",
            vec!["victim@test.local"],
            nested_multipart_message(64),
        )
        .await;
        assert_eq!(resp.code, 552, "deep MIME must be rejected permanently");
        assert_eq!(email_count(&setup).await, 0);
    }

    #[test]
    fn h08_body_signed_part_iterative_extraction() {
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

    // ── H-09 ─────────────────────────────────────────────────────────

    #[test]
    fn h09_bounded_line_reader_rejects_overlong_without_buffering() {
        let mut out = Vec::new();
        let long = format!("{}\r\n", "A".repeat(5000));
        let mut reader = BufReader::new(Cursor::new(long.into_bytes()));
        assert_eq!(
            read_smtp_line_bounded(&mut reader, &mut out, MAX_COMMAND_LINE_BYTES).unwrap(),
            SmtpLineRead::TooLong
        );
        assert!(
            out.len() <= MAX_COMMAND_LINE_BYTES,
            "buffer must stay bounded"
        );

        // Exactly 4096 bytes (including CRLF) is accepted.
        let at_limit = format!("{}\r\n", "A".repeat(4094));
        assert_eq!(at_limit.len(), MAX_COMMAND_LINE_BYTES);
        let mut reader = BufReader::new(Cursor::new(at_limit.into_bytes()));
        assert_eq!(
            read_smtp_line_bounded(&mut reader, &mut out, MAX_COMMAND_LINE_BYTES).unwrap(),
            SmtpLineRead::Line
        );
        assert_eq!(out.len(), MAX_COMMAND_LINE_BYTES);
    }

    #[test]
    fn h09_bounded_line_reader_preserves_raw_non_utf8_bytes() {
        let raw = b"Subject: \xFF\xFE\x80\r\n";
        let mut out = Vec::new();
        let mut reader = BufReader::new(Cursor::new(raw.to_vec()));
        assert_eq!(
            read_smtp_line_bounded(&mut reader, &mut out, MAX_COMMAND_LINE_BYTES).unwrap(),
            SmtpLineRead::Line
        );
        assert_eq!(out, raw);

        let mut reader = BufReader::new(Cursor::new(Vec::<u8>::new()));
        assert_eq!(
            read_smtp_line_bounded(&mut reader, &mut out, MAX_COMMAND_LINE_BYTES).unwrap(),
            SmtpLineRead::Eof
        );
    }

    #[test]
    fn h09_per_ip_active_limit_and_permit_release() {
        let limiter = Arc::new(SmtpIpLimiter::new(2, 100));
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        let now = Instant::now();
        let p1 = limiter.try_acquire_at(ip, now).expect("first");
        let p2 = limiter.try_acquire_at(ip, now).expect("second");
        assert!(
            limiter.try_acquire_at(ip, now).is_none(),
            "third active connection from the same IP must be refused"
        );
        assert!(
            limiter.try_acquire_at(other, now).is_some(),
            "limit is per-IP, not global"
        );
        drop(p1);
        assert!(
            limiter.try_acquire_at(ip, now).is_some(),
            "dropping a permit frees the active slot"
        );
        drop(p2);
    }

    #[test]
    fn h09_per_ip_rate_limit_window_expires() {
        let limiter = Arc::new(SmtpIpLimiter::new(100, 2));
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let t0 = Instant::now();
        let p1 = limiter.try_acquire_at(ip, t0).expect("first");
        let p2 = limiter.try_acquire_at(ip, t0).expect("second");
        assert!(
            limiter.try_acquire_at(ip, t0).is_none(),
            "third connection inside the window must be rate-limited"
        );
        assert!(
            limiter
                .try_acquire_at(ip, t0 + Duration::from_secs(61))
                .is_some(),
            "window expiry admits the IP again"
        );
        drop(p1);
        drop(p2);
    }

    // ── H-09 transport (raw bytes / bounded DATA) ─────────────────────

    #[derive(Clone)]
    struct CapturingHandler(Arc<Mutex<Vec<u8>>>);

    impl Handler for CapturingHandler {
        fn mail(&mut self, _ip: IpAddr, _domain: &str, _from: &str) -> Response {
            ok()
        }

        fn rcpt(&mut self, _to: &str) -> Response {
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

        fn data(&mut self, buf: &[u8]) -> std::io::Result<()> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(())
        }

        fn data_end(&mut self) -> Response {
            ok()
        }
    }

    fn start_test_smtp_server(
        handler: impl Handler + Send + 'static,
        config: Arc<Config>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (stream, peer) = listener.accept().unwrap();
            handle_smtp_session_blocking(stream, peer, config, handler);
        });
        (addr, handle)
    }

    fn read_response(reader: &mut BufReader<TcpStream>) -> String {
        let mut response = String::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                break;
            }
            response.push_str(&line);
            if line.as_bytes().get(3) == Some(&b' ') {
                break;
            }
        }
        response
    }

    #[test]
    fn h09_transport_preserves_non_utf8_8bitmime_body() {
        let config = Arc::new(Config::default());
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (addr, server) =
            start_test_smtp_server(CapturingHandler(Arc::clone(&captured)), config);

        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_response(&mut reader).starts_with("220"));

        writer.write_all(b"EHLO test.local\r\n").unwrap();
        assert!(read_response(&mut reader).contains("250"));
        writer
            .write_all(b"MAIL FROM:<alice@external.test>\r\n")
            .unwrap();
        assert!(read_response(&mut reader).starts_with("250"));
        writer
            .write_all(b"RCPT TO:<victim@test.local>\r\n")
            .unwrap();
        assert!(read_response(&mut reader).starts_with("250"));
        writer.write_all(b"DATA\r\n").unwrap();
        assert!(read_response(&mut reader).starts_with("354"));

        // Valid GBK/non-UTF-8 bytes in the body must pass through untouched.
        let body =
            b"Subject: 8bit\r\nContent-Type: text/plain; charset=gbk\r\n\r\n\xd6\xd0\xce\xc4 \xff\xfe\r\n";
        writer.write_all(body).unwrap();
        writer.write_all(b".\r\n").unwrap();
        assert!(read_response(&mut reader).starts_with("250"));
        writer.write_all(b"QUIT\r\n").unwrap();
        let _ = read_response(&mut reader);
        drop(writer);
        drop(reader);
        server.join().unwrap();
        assert_eq!(&*captured.lock().unwrap(), body);
    }

    #[test]
    fn h09_transport_rejects_overlong_command_line() {
        let config = Arc::new(Config::default());
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (addr, server) =
            start_test_smtp_server(CapturingHandler(Arc::clone(&captured)), config);

        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_response(&mut reader).starts_with("220"));
        writer.write_all(b"EHLO test.local\r\n").unwrap();
        assert!(read_response(&mut reader).contains("250"));
        let overlong = format!("{}{}", "A".repeat(5000), "\r\n");
        writer.write_all(overlong.as_bytes()).unwrap();
        let response = read_response(&mut reader);
        assert!(
            response.starts_with("500"),
            "overlong command line must be rejected: {response}"
        );
        drop(writer);
        drop(reader);
        server.join().unwrap();
    }

    #[test]
    fn h09_transport_command_idle_timeout_returns_421() {
        let mut config = Config::default();
        config.smtp.command_timeout_secs = 1;
        config.smtp.write_timeout_secs = 5;
        let config = Arc::new(config);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (addr, server) =
            start_test_smtp_server(CapturingHandler(Arc::clone(&captured)), config);

        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_response(&mut reader).starts_with("220"));
        // Send nothing after the greeting: the per-command idle timeout must
        // fire with 421 and close the session.
        let response = read_response(&mut reader);
        assert!(
            response.starts_with("421"),
            "idle command timeout must return 421: {response}"
        );
        drop(reader);
        server.join().unwrap();
    }

    #[test]
    fn h09_transport_total_data_deadline_returns_421() {
        let mut config = Config::default();
        // Total DATA deadline shorter than the per-command idle timeout.
        config.smtp.command_timeout_secs = 5;
        config.smtp.data_timeout_secs = 1;
        config.smtp.write_timeout_secs = 5;
        let config = Arc::new(config);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (addr, server) =
            start_test_smtp_server(CapturingHandler(Arc::clone(&captured)), config);

        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_response(&mut reader).starts_with("220"));
        writer.write_all(b"EHLO test.local\r\n").unwrap();
        assert!(read_response(&mut reader).contains("250"));
        writer
            .write_all(b"MAIL FROM:<alice@external.test>\r\n")
            .unwrap();
        assert!(read_response(&mut reader).starts_with("250"));
        writer
            .write_all(b"RCPT TO:<victim@test.local>\r\n")
            .unwrap();
        assert!(read_response(&mut reader).starts_with("250"));
        writer.write_all(b"DATA\r\n").unwrap();
        assert!(read_response(&mut reader).starts_with("354"));
        // Send one DATA line (under the idle timeout) and then stall: the
        // total DATA deadline must still fire with 421.
        writer.write_all(b"Subject: slow\r\n").unwrap();
        let response = read_response(&mut reader);
        assert!(
            response.starts_with("421"),
            "total DATA deadline must return 421: {response}"
        );
        drop(writer);
        drop(reader);
        server.join().unwrap();
    }

    #[test]
    fn h09_transport_rejects_oversized_data_immediately() {
        let mut config = Config::default();
        config.smtp.max_message_size = 100;
        let config = Arc::new(config);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (addr, server) =
            start_test_smtp_server(CapturingHandler(Arc::clone(&captured)), config);

        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_response(&mut reader).starts_with("220"));
        writer.write_all(b"EHLO test.local\r\n").unwrap();
        assert!(read_response(&mut reader).contains("250"));
        writer
            .write_all(b"MAIL FROM:<alice@external.test>\r\n")
            .unwrap();
        assert!(read_response(&mut reader).starts_with("250"));
        writer
            .write_all(b"RCPT TO:<victim@test.local>\r\n")
            .unwrap();
        assert!(read_response(&mut reader).starts_with("250"));
        writer.write_all(b"DATA\r\n").unwrap();
        assert!(read_response(&mut reader).starts_with("354"));
        // One oversized line (no terminator needed) must trigger 552 at once.
        let oversized = format!("{}\r\n", "B".repeat(500));
        writer.write_all(oversized.as_bytes()).unwrap();
        let response = read_response(&mut reader);
        assert!(
            response.starts_with("552"),
            "oversized DATA must be rejected with 552: {response}"
        );
        drop(writer);
        drop(reader);
        server.join().unwrap();
        assert!(
            captured.lock().unwrap().len() <= 100,
            "handler must never accumulate more than the budget"
        );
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

    const KEY_AGREEMENT: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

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
            nonce: &str,
        ) -> Result<AttestedAnchor, ChainSdkError> {
            Ok(crate::core::anchor::test_support::attested(&self.0, nonce))
        }

        fn anchor_proof_roots(&self) -> chain_sdk::did_sdk::AnchorProofRoots {
            crate::core::anchor::test_support::proof_roots()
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
        let binding = email_binding_preimage(&did, from, issuer, KEY_AGREEMENT).unwrap();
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
        let mut record = AnchorRecord {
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
            public_payload: Some(crate::core::did::email_binding_public_payload(
                &did,
                KEY_AGREEMENT,
            )),
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        };
        crate::core::anchor::test_support::ground_email_binding(&mut record, from);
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
        // C-08: direct business-body tests must supply the per-RCPT decision.
        handler.recipient_whitelist = vec![true];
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
