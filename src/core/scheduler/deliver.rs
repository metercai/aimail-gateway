use std::time::Duration;

use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::core::api::monitor::Metrics;
use crate::core::config::Config;
use crate::core::email::factory::{AttachmentFactory, EmailFactory};
use crate::core::email::storage::EmailRecord;
use crate::core::smtp::sender::SmtpRelay;

// ── Webhook URL resolution ─────────────────────────────────────────

/// Resolve the webhook URL for outbound delivery by sender address.
pub(crate) async fn resolve_webhook_url(
    email_factory: &EmailFactory,
    sender: &str,
) -> Option<String> {
    email_factory.env_factory.resolve_webhook_url(sender).await
}

// ── Delivery helpers ───────────────────────────────────────────────

/// Deliver email via SMTP relay. Returns None on success, Some(error) on failure.
pub(crate) async fn deliver_smtp(
    smtp_relay: &Option<SmtpRelay>,
    record: &EmailRecord,
    metrics: &Metrics,
    config: &Config,
    attachment_factory: &AttachmentFactory,
) -> Option<String> {
    let relay = match smtp_relay {
        Some(r) => r,
        None => {
            let msg = "SmtpRelay not configured".to_string();
            warn!(operation = "delivery_failed", email_id = %record.id, error = %msg, "SmtpRelay not configured");
            metrics.inc_relay_failed();
            return Some(msg);
        }
    };

    let attachment_data = load_attachment_data(record, attachment_factory).await;

    // hard timeout: a single delivery attempt occupies at most config.smtp.delivery_timeout_secs seconds. A timeout counts as "this attempt failed"
    // (retries are handed to the existing retry flow), so it no longer holds up subsequent deliveries (head-of-line blocking).
    let timeout_secs = config.smtp.delivery_timeout_secs;
    match tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        relay.send_email(record, attachment_data.as_deref()),
    )
    .await
    {
        Ok(Ok(())) => {
            metrics.inc_relay_sent();
            None
        }
        Ok(Err(e)) => {
            error!(operation = "delivery_retry", email_id = %record.id, error = %e, "SMTP delivery failed");
            metrics.inc_relay_failed();
            Some(format!("smtp error: {}", e))
        }
        Err(_elapsed) => {
            warn!(
                operation = "delivery_timeout",
                email_id = %record.id,
                timeout_secs,
                "SMTP delivery attempt timed out — releasing the delivery path"
            );
            metrics.inc_relay_failed();
            Some(format!("smtp timeout after {}s", timeout_secs))
        }
    }
}

/// Load attachment bytes for outbound SMTP from server-side metadata.
///
/// The record's attachments JSON only supplies ids. Filenames, MIME types,
/// sender directory and extension all come from `attachments_meta`; a
/// malformed/foreign/missing row is skipped, never resolved as a path.
pub(crate) async fn load_attachment_data(
    record: &EmailRecord,
    attachment_factory: &AttachmentFactory,
) -> Option<Vec<(String, String, Vec<u8>)>> {
    let attachment_ids = record.attachment_ids();
    if attachment_ids.is_empty() {
        return None;
    }

    let mut result: Vec<(String, String, Vec<u8>)> = Vec::new();
    for attachment_id in &attachment_ids {
        let meta = match attachment_factory.get_meta(attachment_id).await {
            Ok(Some(meta)) => meta,
            Ok(None) => {
                warn!(
                    operation = "attachment_load_failed",
                    email_id = %record.id,
                    attachment_id,
                    "attachment metadata missing"
                );
                continue;
            }
            Err(e) => {
                warn!(
                    operation = "attachment_load_failed",
                    email_id = %record.id,
                    attachment_id,
                    error = %e,
                    "attachment metadata lookup failed"
                );
                continue;
            }
        };
        if !meta.sender_email.eq_ignore_ascii_case(&record.sender) {
            warn!(
                operation = "attachment_load_rejected",
                email_id = %record.id,
                attachment_id,
                "attachment metadata sender does not match the record sender"
            );
            continue;
        }
        if Uuid::parse_str(&meta.id).is_err() {
            warn!(
                operation = "attachment_load_rejected",
                email_id = %record.id,
                attachment_id,
                "attachment metadata id is not a UUID"
            );
            continue;
        }

        // Derive the path exclusively from metadata.
        let ext = crate::core::email::factory::AttachmentFactory::extension_for(&meta.filename);
        let base_dir = attachment_factory.attachment_hash_dir(&meta.sender_email);
        let filepath = attachment_factory.file_path(&meta.sender_email, &meta.id, ext);
        if !filepath.starts_with(&base_dir) {
            warn!(
                operation = "attachment_load_rejected",
                email_id = %record.id,
                attachment_id,
                "attachment path escaped its sender directory"
            );
            continue;
        }
        let fp_display = filepath.clone();
        match tokio::task::spawn_blocking(move || std::fs::read(&filepath)).await {
            Ok(Ok(data)) => {
                result.push((
                    meta.filename,
                    meta.content_type
                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                    data,
                ));
            }
            Ok(Err(e)) => {
                warn!(
                    operation = "attachment_load_failed",
                    email_id = %record.id,
                    attachment_id,
                    path = %fp_display.display(),
                    error = %e,
                    "Failed to load attachment file for outbound SMTP"
                );
            }
            Err(e) => {
                warn!(
                    operation = "attachment_load_failed",
                    email_id = %record.id,
                    attachment_id,
                    error = %e,
                    "spawn_blocking panicked while reading attachment"
                );
            }
        }
    }

    if result.is_empty() {
        None
    } else {
        Some(result)
    }
}

/// Deliver email via webhook with DB-driven endpoint traversal.
/// Returns None if all endpoints succeed, Some(error) otherwise.
pub(crate) async fn deliver_webhook(
    email_factory: &EmailFactory,
    client: &reqwest::Client,
    config: &Config,
    record: &EmailRecord,
    metrics: &Metrics,
    trigger_tx: Option<&tokio::sync::mpsc::Sender<String>>,
) -> Option<String> {
    let all_succeeded = crate::core::api::webhook::process_email_webhook(
        &email_factory.env_factory,
        email_factory,
        config,
        client,
        record,
        Some(crate::core::api::outbound::AckCtx {
            cfg: config,
            email_factory,
            metrics: Some(metrics),
            trigger_tx,
        }),
        // the failure-confirmation context shares the same handles as the success path; recipient = record.sender
        Some(crate::core::api::outbound::FailedCommandAck {
            cfg: config,
            email_factory,
            metrics: Some(metrics),
            trigger_tx,
            sender: &record.sender,
            system_id: &record.system_id,
        }),
    )
    .await;
    if all_succeeded {
        metrics.inc_webhook_sent();
        None
    } else {
        metrics.inc_webhook_failed();
        Some("multi-endpoint webhook delivery incomplete".to_string())
    }
}

// ── Shared attachment cascade ──────────────────────────────────────

/// Cascade-delete one attachment: file, MIME copy, permissions, metadata, empty dirs.
///
/// This is the shared helper used by both `cleanup_completed_email` and
/// `process_expired_attachments` to avoid duplicated cleanup logic.
///
/// - When `perm_count == 0 && mail_count <= 1`: full cascade (no other references).
/// - Otherwise: shared attachment — only remove this `mail_id` reference.
#[allow(clippy::too_many_arguments)] // explicit parameter list is deliberate: internal constructor/handler API
pub(crate) async fn cascade_delete_attachment(
    attachment_factory: &AttachmentFactory,
    email_factory: &EmailFactory,
    attachment_id: &str,
    extension: &str,
    sender_email: &str,
    perm_count: i64,
    mail_count: i64,
    mail_id: &str,
) {
    if perm_count == 0 && mail_count <= 1 {
        // ── Full cascade: no other references ──

        // 1. Delete the attachment file from disk
        let full_path = attachment_factory.file_path(sender_email, attachment_id, extension);
        let full_path_for_log = full_path.clone();
        match tokio::task::spawn_blocking(move || std::fs::remove_file(&full_path)).await {
            Ok(Ok(())) => {
                debug!(attachment_id, path = %full_path_for_log.display(), "Deleted attachment file");
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(Err(e)) => {
                warn!(attachment_id, %e, "Failed to delete attachment file (non-fatal)");
            }
            Err(join_err) => {
                warn!(attachment_id, error = %join_err, "spawn_blocking panicked during file deletion (non-fatal)");
            }
        }

        // 2. Revoke download permissions
        if let Err(e) = attachment_factory.revoke_all(attachment_id).await {
            warn!(attachment_id, %e, "Failed to revoke permissions (non-fatal)");
        }

        // 3. Delete attachment metadata
        if let Err(e) = attachment_factory.delete_meta(attachment_id).await {
            warn!(attachment_id, %e, "Failed to delete metadata (non-fatal)");
        }

        // 4. Clean up the empty hash-prefix directory (there is no MIME
        //    copy in the repository: no writer ever created `mime/`).
        let hash_dir = email_factory.attachment_hash_dir(sender_email);
        let _ = tokio::task::spawn_blocking(move || {
            if std::fs::metadata(&hash_dir).is_ok() {
                let _ = std::fs::remove_dir(&hash_dir);
            }
        })
        .await;
    } else {
        // ── Shared attachment: only remove this mail_id reference ──
        info!(
            attachment_id,
            perm_count, mail_count, "Attachment shared — removing mail_id reference only"
        );
        if let Err(e) = attachment_factory
            .remove_mail_id(attachment_id, mail_id)
            .await
        {
            warn!(attachment_id, mail_id, %e,
                  "Failed to remove mail_id reference (non-fatal)");
        }
    }
}

// ── Post-completion cleanup ────────────────────────────────────────

/// Cascade-delete an email and all associated data after completion. Shared
/// attachments only lose this mail_id reference. Attachment files are deleted
/// only when metadata and both reference counts are readable and prove the
/// attachment is no longer referenced.
///
/// Public so callers that release resources reuse these deletion semantics
/// instead of re-implementing them.
pub async fn cleanup_completed_email(
    attachment_factory: &AttachmentFactory,
    email_factory: &EmailFactory,
    record: &EmailRecord,
) {
    // Parse attachment IDs from the record's JSON field
    let attachment_ids = record.attachment_ids();
    for attachment_id in &attachment_ids {
        let meta = match attachment_factory.get_meta(attachment_id).await {
            Ok(Some(meta)) => meta,
            Ok(None) => {
                warn!(
                    operation = "cleanup_attachment_skipped",
                    email_id = %record.id,
                    attachment_id,
                    "attachment metadata missing; not deleting"
                );
                continue;
            }
            Err(e) => {
                warn!(
                    operation = "cleanup_attachment_skipped",
                    email_id = %record.id,
                    attachment_id,
                    error = %e,
                    "attachment metadata lookup failed; not deleting"
                );
                continue;
            }
        };
        if !meta.sender_email.eq_ignore_ascii_case(&record.sender) {
            warn!(
                operation = "cleanup_attachment_skipped",
                email_id = %record.id,
                attachment_id,
                "attachment metadata sender mismatch; not deleting"
            );
            continue;
        }
        let extension = meta.file_extension().to_string();

        let perm_count = match attachment_factory.count_permissions(attachment_id).await {
            Ok(count) => count,
            Err(e) => {
                warn!(
                    operation = "cleanup_attachment_skipped",
                    email_id = %record.id,
                    attachment_id,
                    error = %e,
                    "permission count failed; not deleting"
                );
                continue;
            }
        };
        let mail_count = match attachment_factory.count_mail_ids(attachment_id).await {
            Ok(count) => count,
            Err(e) => {
                warn!(
                    operation = "cleanup_attachment_skipped",
                    email_id = %record.id,
                    attachment_id,
                    error = %e,
                    "mail reference count failed; not deleting"
                );
                continue;
            }
        };

        cascade_delete_attachment(
            attachment_factory,
            email_factory,
            attachment_id,
            &extension,
            &record.sender,
            perm_count,
            mail_count,
            &record.id,
        )
        .await;
    }

    // Delete the email record itself
    if let Err(e) = email_factory.delete(&record.id).await {
        error!(
            operation = "cleanup_failed",
            email_id = %record.id,
            error = %e,
            "Failed to delete email during cleanup"
        );
    } else {
        debug!(
            operation = "cleanup_completed",
            email_id = %record.id,
            "Email and associated attachments cleaned up (full cascade)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn temp_attachment_factory() -> (AttachmentFactory, std::path::PathBuf) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("aimail-deliver-test-{}-{ts}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db =
            Arc::new(crate::core::storage::Database::open(dir.join("aimail.db"), 1, None).unwrap());
        let factory = AttachmentFactory::new(db, dir.join("attachments"));
        (factory, dir)
    }

    fn record(sender: &str, attachment_id: &str) -> EmailRecord {
        EmailRecord {
            id: "mail-1".to_string(),
            status: "sending".to_string(),
            system_id: "sys".to_string(),
            direction: "outbound".to_string(),
            sender: sender.to_string(),
            recipients: "{}".to_string(),
            endpoints: None,
            subject: "s".to_string(),
            body: "b".to_string(),
            headers: None,
            attachments: Some(
                serde_json::json!([{
                    "attachment_id": attachment_id,
                    "filename": "../../etc/passwd",
                    "content_type": "text/html"
                }])
                .to_string(),
            ),
            send_count: 0,
            last_sent_at: String::new(),
            next_retry_at: None,
            max_attempts: 3,
            created_at: String::new(),
            sender_signature: None,
        }
    }

    #[tokio::test]
    async fn load_attachment_uses_metadata_not_request_fields() {
        let (factory, _dir) = temp_attachment_factory();
        let id = Uuid::new_v4().to_string();
        let path = factory.file_path("alice@example.com", &id, "txt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"hello").unwrap();
        factory
            .create_meta(
                &id,
                "real.txt",
                Some("text/plain"),
                "alice@example.com",
                None,
            )
            .await
            .unwrap();

        let loaded = load_attachment_data(&record("alice@example.com", &id), &factory)
            .await
            .expect("metadata-bound attachment loads");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0, "real.txt");
        assert_eq!(loaded[0].1, "text/plain");
        assert_eq!(loaded[0].2, b"hello");
    }

    #[tokio::test]
    async fn load_attachment_refuses_foreign_sender_metadata() {
        let (factory, _dir) = temp_attachment_factory();
        let id = Uuid::new_v4().to_string();
        let path = factory.file_path("bob@example.com", &id, "txt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"secret").unwrap();
        factory
            .create_meta(
                &id,
                "secret.txt",
                Some("text/plain"),
                "bob@example.com",
                None,
            )
            .await
            .unwrap();

        assert!(
            load_attachment_data(&record("alice@example.com", &id), &factory)
                .await
                .is_none(),
            "foreign attachment metadata must never be loaded"
        );
    }
}
