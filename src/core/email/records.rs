// Encapsulated accessors for EmailRecord and AttachmentMetaRecord JSON fields.

use crate::core::email::storage::{AttachmentMetaRecord, EmailRecord, Recipients};

// ═══════════════════════════════════════════════════════════════════════
//  EmailRecord helpers
// ═══════════════════════════════════════════════════════════════════════

impl EmailRecord {
    // ── Direction checks ─────────────────────────────────────────────

    // ── Status checks ────────────────────────────────────────────────

    // ── Recipients ───────────────────────────────────────────────────

    /// Parse `self.recipients` (JSON) into a typed `Recipients` struct.
    pub fn recipients_parsed(&self) -> Recipients {
        Recipients::from_json(&self.recipients)
    }

    // ── Headers ──────────────────────────────────────────────────────

    /// Parse `self.headers` (JSON object), returning the parsed map or empty.
    pub fn headers_parsed(&self) -> serde_json::Map<String, serde_json::Value> {
        self.headers
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default()
    }

    /// Extract the `delivery_type` from parsed headers (e.g. "smtp", "webhook").
    pub fn delivery_type_from_headers(&self) -> Option<String> {
        self.headers_parsed()
            .get("delivery_type")
            .and_then(|v| v.as_str())
            .map(String::from)
    }

    /// Extract the `message_id` from parsed headers.
    pub fn message_id_from_headers(&self) -> Option<String> {
        self.headers_parsed()
            .get("message_id")
            .and_then(|v| v.as_str())
            .map(String::from)
    }

    // ── Attachments ──────────────────────────────────────────────────

    /// Parse `self.attachments` (JSON) for webhook payloads.
    pub fn attachments_parsed(&self) -> Vec<serde_json::Value> {
        self.attachments
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default()
    }

    /// Extract raw attachment IDs from `self.attachments` JSON. Used for cleanup.
    pub fn attachment_ids(&self) -> Vec<String> {
        let json_str = match self.attachments.as_deref() {
            Some(s) => s,
            None => return Vec::new(),
        };
        // First try plain array of strings
        if let Ok(ids) = serde_json::from_str::<Vec<String>>(json_str) {
            return ids;
        }
        // Fall back: array of objects with "attachment_id" key
        let arr: Vec<serde_json::Value> = serde_json::from_str(json_str).unwrap_or_default();
        arr.iter()
            .filter_map(|v| v.get("attachment_id").and_then(|id| id.as_str()))
            .map(String::from)
            .collect()
    }

    // ── Endpoints ────────────────────────────────────────────────────

    /// Parse `self.endpoints` (JSON map of `{domain: {url, status}}`).
    pub fn endpoints_parsed(&self) -> Option<serde_json::Map<String, serde_json::Value>> {
        self.endpoints
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
    }

    // ── Timestamp ────────────────────────────────────────────────────

    // ── Sender helpers ───────────────────────────────────────────────

    /// Return the domain part of `self.sender` (everything after the last '@').
    pub fn sender_domain(&self) -> Option<&str> {
        self.sender.rsplit('@').next().filter(|d| !d.is_empty())
    }

    // ── Serialisation helpers ────────────────────────────────────────

    /// Build a complete JSON payload for webhook delivery.
    pub fn to_webhook_payload(
        &self,
        forwarder: &str,
        sender_signature_cache: Option<&str>,
    ) -> serde_json::Value {
        let recipients = self.recipients_parsed();

        let mut headers_map = self.headers_parsed();
        // External result headers are never trusted or forwarded; the gateway computes its own.
        headers_map.retain(|key, _| !key.eq_ignore_ascii_case("DID-Auth-Results"));
        let stored_did_results = headers_map
            .remove("_did_auth_results")
            .and_then(|value| value.as_str().map(str::to_string));
        let did_signature = headers_map
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("DID-Signature"))
            .and_then(|(_, value)| value.as_str())
            .map(str::to_string);
        let is_sealed = did_signature
            .as_deref()
            .and_then(|raw| aimail_protocol::mail::parse_header(raw).ok())
            .and_then(|header| header.extra.get("enc").cloned())
            .is_some_and(|enc| enc == "sealed-v1");

        // Sealed envelopes are opaque bytes: no bodyproc, no HTML conversion, no display preview.
        let (body, signature) = if is_sealed {
            (self.body.clone(), None)
        } else {
            tracing::debug!(operation="body_before_proc", id=%self.id, len=%self.body.len(), preview=%self.body.chars().take(80).collect::<String>());
            let is_html = self.body.trim_start().starts_with('<')
                || self.body.trim_start().starts_with("<!DOCTYPE")
                || self.body.trim_start().starts_with("<html");
            let processed = crate::core::email::bodyproc::process_email_body(&self.body, is_html);
            tracing::debug!(operation="body_after_proc", id=%self.id, len=%processed.body.len(), preview=%processed.body.chars().take(80).collect::<String>());
            match sender_signature_cache {
                None => {
                    // Only emit sender signature if confidence ≥ 0.65.
                    // Rule 4 (bare name, 0.40) is too noisy for machine use.
                    let sig = processed
                        .signature
                        .filter(|s| s.confidence >= 0.65)
                        .map(|s| s.raw);
                    (processed.body, sig)
                }
                Some("") => (self.body.clone(), None),
                Some(cached_sig) => (self.body.clone(), Some(cached_sig.to_string())),
            }
        };
        let sealed_enc = if is_sealed {
            Some(
                aimail_protocol::sealed::SealedEnvelope::parse(self.body.as_bytes())
                    .map(|envelope| {
                        serde_json::json!({
                            "v": envelope.v,
                            "alg": envelope.alg,
                            "level": envelope.level.as_str(),
                        })
                    })
                    .unwrap_or_else(|_| {
                        // A sealed signature with a non-envelope body is a downgrade/malformed
                        // message. Keep the marker so the SDK attempts to open it and reports the
                        // downgrade instead of silently treating plaintext as an ordinary body.
                        serde_json::json!({
                            "v": 1,
                            "alg": "unknown",
                            "level": "unknown",
                        })
                    }),
            )
        } else {
            None
        };

        let body_signed = headers_map
            .remove("x-aimail-body-signed")
            .and_then(|value| value.as_str().map(str::to_string))
            .and_then(|encoded| {
                use base64::Engine as _;
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(encoded)
                    .ok()
            })
            .and_then(|bytes| String::from_utf8(bytes).ok());
        let message_id = headers_map
            .get("message_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let references: Vec<String> = headers_map
            .get("references")
            .and_then(|v| v.as_str())
            .map(|r| r.split_whitespace().map(|s| s.to_string()).collect())
            .unwrap_or_default();

        let mut payload = serde_json::json!({
            "mail_id": self.id,
            "from": self.sender,
            "to": recipients.to,
            "cc": recipients.cc,
            "subject": self.subject,
            "body": body,
            "signature": signature,
            "headers": headers_map,
            "attachments": self.attachments_parsed(),
            "created_at": self.created_at,
            "forwarder": forwarder,
            "forward_at": chrono::Utc::now().to_rfc3339(),
        });

        if let Some(msg_id) = message_id {
            payload["message_id"] = serde_json::Value::String(msg_id);
        }
        if !references.is_empty() {
            payload["references"] = serde_json::Value::Array(
                references
                    .into_iter()
                    .map(serde_json::Value::String)
                    .collect(),
            );
        }

        if let Some(sig) = signature {
            payload["signature"] = serde_json::Value::String(sig);
        }
        if let Some(did_signature) = did_signature {
            let recipients = self.recipients_parsed();
            let attachments: Vec<serde_json::Value> = self
                .attachments_parsed()
                .iter()
                .map(|attachment| {
                    serde_json::json!({
                        "id": attachment
                            .get("attachment_id")
                            .or_else(|| attachment.get("id"))
                            .and_then(|value| value.as_str())
                            .unwrap_or(""),
                        "filename": attachment
                            .get("filename")
                            .and_then(|value| value.as_str())
                            .unwrap_or(""),
                    })
                })
                .collect();
            let mut did = serde_json::json!({
                "signature": did_signature,
                "body_signed": body_signed,
                "rcpt_to_raw": recipients.to,
                "rcpt_cc_raw": recipients.cc,
                "attachments": attachments,
                "gateway_time": created_at_unix(&self.created_at),
                "results": stored_did_results.unwrap_or_default(),
            });
            if let Some(enc) = sealed_enc {
                did["enc"] = enc;
            }
            payload["did"] = did;
        }
        payload
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  AttachmentMetaRecord helpers
// ═══════════════════════════════════════════════════════════════════════

impl AttachmentMetaRecord {
    /// Parse `self.mail_id` (JSON array) into a `Vec<String>`.
    pub fn mail_ids(&self) -> Vec<String> {
        self.mail_id.clone().unwrap_or_default()
    }

    /// Return the file extension for this attachment, defaulting to "bin".
    /// Delegates to the single derivation entry point so save/load/download/
    /// cleanup all agree on the on-disk extension.
    pub fn file_extension(&self) -> &str {
        crate::core::email::factory::AttachmentFactory::extension_for(&self.filename)
    }
}

/// SQLite's `datetime('now')` shape (UTC, no timezone suffix) into unix seconds.
fn created_at_unix(value: &str) -> Option<i64> {
    use chrono::TimeZone as _;
    // New rows are RFC 3339 (`…T…Z`); older rows are SQLite's `datetime('now')` shape.
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(value) {
        return Some(parsed.timestamp());
    }
    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|parsed| chrono::Utc.from_utc_datetime(&parsed).timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_with_headers(headers_json: &str) -> EmailRecord {
        EmailRecord {
            id: "e1".into(),
            status: "pending".into(),
            system_id: "s1".into(),
            direction: "inbound".into(),
            sender: "a@x.test".into(),
            recipients: r#"[["a@x.test", "in", ""]]"#.into(),
            endpoints: None,
            subject: "hi".into(),
            body: "hello".into(),
            headers: Some(headers_json.to_string()),
            attachments: None,
            send_count: 0,
            last_sent_at: "".into(),
            next_retry_at: None,
            max_attempts: 3,
            created_at: "2026-10-12T00:00:00Z".into(),
            sender_signature: None,
        }
    }

    /// Internal headers map is all-lowercase (inbound normalizes via
    /// to_lowercase; welcome/send write "message_id"). to_webhook_payload must
    /// surface that key at the top level so the SDK logs inbound + threads
    /// replies. A title-case "Message-ID" would be silently dropped — the L3
    /// welcome blind spot this guards against.
    #[test]
    fn webhook_payload_surfaces_lowercase_message_id() {
        let rec = record_with_headers(r#"{"message_id":"<abc@x.test>"}"#);
        let payload = rec.to_webhook_payload("relay@aimail-relay.local", None);
        assert_eq!(payload["message_id"].as_str(), Some("<abc@x.test>"));
    }

    #[test]
    fn stored_gateway_results_are_forwarded_and_the_internal_header_is_removed() {
        let rec = record_with_headers(
            r#"{"_did_auth_results":"result=verified; integrity=pass; integrity-source=gateway; address=verified","DID-Signature":"v=1; did=did:key:z6MkTest; sig=abc"}"#,
        );
        let payload = rec.to_webhook_payload("relay@aimail-relay.local", None);
        assert_eq!(
            payload["did"]["results"].as_str(),
            Some("result=verified; integrity=pass; integrity-source=gateway; address=verified")
        );
        assert!(
            payload["headers"].get("_did_auth_results").is_none(),
            "the internal carrier must not leak into the SDK payload"
        );
    }

    #[test]
    fn webhook_payload_carries_the_did_object_without_the_hidden_carrier() {
        use base64::Engine as _;
        let body_signed = "body\n\n-- \n-- A";
        let encoded =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body_signed.as_bytes());
        let headers = serde_json::json!({
            "DID-Signature": "DID-Signature: v=1; did=\"did:key:x\"; t=1; s=c2ln; bh=\"sha256:11\"; rh=\"sha256:22\"",
            "x-aimail-body-signed": encoded,
            "message_id": "<m@x.test>",
        });
        let rec = record_with_headers(&headers.to_string());
        let payload = rec.to_webhook_payload("relay@aimail-relay.local", None);
        assert_eq!(payload["did"]["signature"], headers["DID-Signature"]);
        assert_eq!(payload["did"]["body_signed"], body_signed);
        assert_eq!(payload["did"]["rcpt_to_raw"][0], "a@x.test");
        assert!(
            payload["headers"].get("x-aimail-body-signed").is_none(),
            "the carrier is internal, not a mail header"
        );
        assert!(
            payload["did"].get("bh").is_none() && payload["did"].get("rh").is_none(),
            "A2: the payload must not carry hashes"
        );
    }

    #[test]
    fn outbound_mime_contains_the_body_signed_part() {
        use base64::Engine as _;
        let bytes = b"body\n\n-- \n-- A";
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let rec = record_with_headers(
            &serde_json::json!({
                "x-aimail-body-signed": encoded,
            })
            .to_string(),
        );
        let body = lettre::message::MultiPart::mixed().singlepart(
            lettre::message::SinglePart::builder()
                .header(lettre::message::header::ContentType::TEXT_PLAIN)
                .body("hello".to_string()),
        );
        let wrapped = crate::core::smtp::mime::with_body_signed(body, &rec);
        let message = lettre::Message::builder()
            .from("a@x.test".parse().unwrap())
            .to("b@y.test".parse().unwrap())
            .multipart(wrapped)
            .unwrap();
        let raw = message.formatted();
        let parsed = mailparse::parse_mail(&raw).unwrap();
        fn find(part: &mailparse::ParsedMail<'_>) -> Option<Vec<u8>> {
            if part
                .ctype
                .mimetype
                .eq_ignore_ascii_case("application/vnd.aimail.body-signed")
            {
                return part.get_body_raw().ok();
            }
            part.subparts.iter().find_map(find)
        }
        assert_eq!(find(&parsed), Some(bytes.to_vec()));
    }

    #[test]
    fn sealed_envelope_is_kept_verbatim_and_carries_did_enc() {
        use aimail_protocol::mail::base64url_encode;
        use aimail_protocol::sealed::{SealedBody, SealedEnvelope, SealedSlot};
        use aimail_types::SecurityLevel;

        let envelope = SealedEnvelope {
            v: 1,
            alg: "x25519-xchacha20poly1305".into(),
            level: SecurityLevel::Restricted,
            slots: vec![SealedSlot {
                to: "a@x.test".into(),
                kid: "anchor-1".into(),
                epk: base64url_encode(&[1u8; 32]),
                n: base64url_encode(&[2u8; 24]),
                wk: base64url_encode(&[3u8; 80]),
            }],
            bodies: vec![SealedBody {
                to: "*".into(),
                n: base64url_encode(&[4u8; 24]),
                ct: base64url_encode(&[5u8; 16]),
            }],
            attachments: Vec::new(),
        };
        let body = envelope.canonical_json().unwrap();
        let mut rec = record_with_headers(
            &serde_json::json!({
                "DID-Signature": "DID-Signature: v=1; did=\"did:key:x\"; t=1; s=c2ln; bh=\"sha256:11\"; rh=\"sha256:22\"; enc=\"sealed-v1\"",
            })
            .to_string(),
        );
        rec.body = body.clone();
        let payload = rec.to_webhook_payload("relay@aimail-relay.local", None);
        assert_eq!(payload["body"], body, "sealed bytes must not be bodyproced");
        assert_eq!(payload["did"]["enc"]["v"], 1);
        assert_eq!(payload["did"]["enc"]["alg"], "x25519-xchacha20poly1305");
        assert_eq!(payload["did"]["enc"]["level"], "restricted");
        assert!(payload.get("signature").is_none() || payload["signature"].is_null());
    }
}
