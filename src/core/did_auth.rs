//! M3.1 address attribution and `DID-Auth-Results` generation.
//!
//! The gateway verifies the sender's DID signature, resolves the claimed anchor through chain-sdk,
//! and validates the EmailBinding type-level claim through did-sdk for the sender address. The result
//! string is advisory: the receiving SDK always performs its own selfcheck and never treats the
//! gateway's `integrity` as authoritative.

use aimail_protocol::mail::{
    anchor_id_from_vc, canonical_from, content_v1_hash, parse_header, signing_preimage,
    AttachmentDigest, ContentProjection, SigningObject,
};
use aimail_protocol::recipient_hash;
use aimail_protocol::sealed::{sealed_outer_content_v1, SealedEnvelope};
use chain_sdk::did_sdk::anchor_claim::{
    verify_anchor_type_claim, AnchorClaimContext, AnchorClaimError,
};
use chain_sdk::ChainSdkError;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::core::anchor::AnchorSource;
use crate::core::config::DidMode;

/// Content the gateway actually received, for M3.1b trusted recomputation.
pub struct IntegrityEvidence<'a> {
    /// Subject as received.
    pub subject: &'a str,
    /// Body as received (already MIME-decoded).
    pub body: &'a str,
    /// Attachment digests in received order.
    pub attachments: &'a [AttachmentDigest],
    /// Header To addresses.
    pub to: &'a [String],
    /// Header Cc addresses.
    pub cc: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AddressOutcome {
    Verified,
    Unknown(&'static str),
    Failed(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IntegrityOutcome {
    Delegated,
    Pass,
    Fail(&'static str),
}

/// Evaluate one webhook payload's DID address dimension.
///
/// Returns `None` when the record carries no DID signature or the mode is `transparent`.
pub async fn evaluate_payload(
    payload: &Value,
    source: &dyn AnchorSource,
    mode: DidMode,
) -> Option<String> {
    evaluate_payload_with_evidence(payload, source, mode, None).await
}

/// Evaluate address attribution and, in `trusted` mode with received content, integrity.
pub async fn evaluate_payload_with_evidence(
    payload: &Value,
    source: &dyn AnchorSource,
    mode: DidMode,
    evidence: Option<&IntegrityEvidence<'_>>,
) -> Option<String> {
    if mode == DidMode::Transparent {
        return None;
    }
    let did = payload.get("did")?;
    let raw = did.get("signature")?.as_str()?;
    let from = payload.get("from").and_then(Value::as_str)?;
    let from = match canonical_from(from) {
        Ok(value) => value,
        Err(_) => {
            return Some(compose(
                mode,
                AddressOutcome::Failed("not_verifiable"),
                IntegrityOutcome::Delegated,
                None,
            ))
        }
    };
    let signature = match parse_header(raw) {
        Ok(value) => value,
        Err(_) => {
            return Some(compose(
                mode,
                AddressOutcome::Failed("not_verifiable"),
                IntegrityOutcome::Delegated,
                None,
            ))
        }
    };
    let integrity = match mode {
        DidMode::Trusted => compute_integrity(&signature, evidence),
        _ => IntegrityOutcome::Delegated,
    };
    let integrity = if signature
        .extra
        .get("enc")
        .is_some_and(|enc| enc != "sealed-v1")
    {
        IntegrityOutcome::Fail("not_verifiable")
    } else {
        integrity
    };
    let object = SigningObject {
        did: &signature.did,
        from: &from,
        t: signature.t,
        vc: &signature.vc,
        bh: &signature.bh,
        rh: &signature.rh,
    };
    let preimage = match signing_preimage(&object) {
        Ok(value) => value,
        Err(_) => {
            return Some(compose(
                mode,
                AddressOutcome::Failed("not_verifiable"),
                integrity,
                None,
            ))
        }
    };
    let signature_bytes = match signature.signature_bytes() {
        Ok(value) => value,
        Err(_) => {
            return Some(compose(
                mode,
                AddressOutcome::Failed("signature_invalid"),
                integrity,
                None,
            ))
        }
    };
    if !chain_sdk::verify_did_key_signature(&signature.did, &preimage, &signature_bytes) {
        return Some(compose(
            mode,
            AddressOutcome::Failed("signature_invalid"),
            IntegrityOutcome::Fail("signature_invalid"),
            None,
        ));
    }

    let Some(anchor_id) = anchor_id_from_vc(&signature.vc) else {
        return Some(compose(
            mode,
            AddressOutcome::Failed("not_verifiable"),
            integrity,
            None,
        ));
    };
    let anchor = match source.get_anchor(anchor_id).await {
        Ok(anchor) => anchor,
        Err(ChainSdkError::AnchorNotFound(_)) => {
            return Some(compose(
                mode,
                AddressOutcome::Failed("anchor_not_found"),
                integrity,
                None,
            ));
        }
        Err(ChainSdkError::ChainUnavailable(_)) | Err(ChainSdkError::NetworkError(_)) => {
            return Some(compose(
                mode,
                AddressOutcome::Unknown("chain_unavailable"),
                integrity,
                None,
            ));
        }
        Err(_) => {
            return Some(compose(
                mode,
                AddressOutcome::Failed("not_verifiable"),
                integrity,
                None,
            ))
        }
    };
    if anchor.revoked {
        return Some(compose(
            mode,
            AddressOutcome::Failed("anchor_revoked"),
            integrity,
            None,
        ));
    }
    if anchor.valid_until != 0 && now_unix() > anchor.valid_until {
        return Some(compose(
            mode,
            AddressOutcome::Failed("anchor_expired"),
            integrity,
            None,
        ));
    }
    let key_agreement_public_key = anchor
        .public_payload
        .as_ref()
        .and_then(|payload| payload.get("keyAgreementPublicKey"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match verify_anchor_type_claim(
        &anchor,
        &AnchorClaimContext::EmailBinding {
            did: &signature.did,
            email: &from,
            key_agreement_public_key,
        },
    ) {
        Ok(()) => Some(compose(mode, AddressOutcome::Verified, integrity, None)),
        Err(AnchorClaimError::TypeMismatch { .. }) => Some(compose(
            mode,
            AddressOutcome::Failed("anchor_type_mismatch"),
            integrity,
            None,
        )),
        Err(AnchorClaimError::PayloadHashMismatch { .. }) => Some(compose(
            mode,
            AddressOutcome::Failed("anchor_hash_mismatch"),
            integrity,
            None,
        )),
        Err(_) => Some(compose(
            mode,
            AddressOutcome::Failed("not_verifiable"),
            integrity,
            None,
        )),
    }
}

fn normalize_addresses(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        match mailparse::addrparse(item) {
            Ok(list) => {
                for address in list.iter() {
                    match address {
                        mailparse::MailAddr::Single(single) => {
                            out.push(single.addr.trim().to_ascii_lowercase());
                        }
                        mailparse::MailAddr::Group(group) => {
                            for single in &group.addrs {
                                out.push(single.addr.trim().to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
            Err(_) => out.push(item.trim().to_ascii_lowercase()),
        }
    }
    out.retain(|address| !address.is_empty());
    out
}

fn compute_integrity(
    signature: &aimail_protocol::mail::DidSignature,
    evidence: Option<&IntegrityEvidence<'_>>,
) -> IntegrityOutcome {
    let Some(evidence) = evidence else {
        return IntegrityOutcome::Delegated;
    };
    let to = normalize_addresses(evidence.to);
    let cc = normalize_addresses(evidence.cc);
    let recipient = recipient_hash(to.iter().map(String::as_str), cc.iter().map(String::as_str));
    let sealed = signature.extra.get("enc").map(String::as_str) == Some("sealed-v1");
    if sealed {
        let envelope = match SealedEnvelope::parse(evidence.body.as_bytes()) {
            Ok(value) => value,
            Err(_) => {
                return IntegrityOutcome::Fail(if evidence.body.trim_start().starts_with('{') {
                    "not_verifiable"
                } else {
                    "downgrade"
                });
            }
        };
        let outer = match sealed_outer_content_v1(evidence.subject, evidence.body.as_bytes()) {
            Ok(bytes) => bytes,
            Err(_) => return IntegrityOutcome::Fail("not_verifiable"),
        };
        let expected = format!("sha256:{}", hex::encode(Sha256::digest(&outer)));
        if signature.bh != expected || signature.rh != recipient {
            return IntegrityOutcome::Fail(if signature.bh != expected {
                "body_hash_mismatch"
            } else {
                "rcpt_hash_mismatch"
            });
        }
        if envelope.attachments.len() != evidence.attachments.len() {
            return IntegrityOutcome::Fail("body_hash_mismatch");
        }
        for (row, digest) in envelope.attachments.iter().zip(evidence.attachments) {
            if row.name != digest.name || row.bundle_hash != digest.file_hash {
                return IntegrityOutcome::Fail("body_hash_mismatch");
            }
        }
        return IntegrityOutcome::Pass;
    }
    let projection = ContentProjection {
        subject: evidence.subject,
        body: evidence.body,
        attachments: evidence.attachments,
    };
    let body_hash = match content_v1_hash(&projection) {
        Ok(value) => value,
        Err(_) => return IntegrityOutcome::Fail("not_verifiable"),
    };
    if signature.bh != body_hash {
        return IntegrityOutcome::Fail("body_hash_mismatch");
    }
    if signature.rh != recipient {
        return IntegrityOutcome::Fail("rcpt_hash_mismatch");
    }
    IntegrityOutcome::Pass
}

fn compose(
    mode: DidMode,
    address: AddressOutcome,
    integrity: IntegrityOutcome,
    _reason: Option<&str>,
) -> String {
    let address_token = match &address {
        AddressOutcome::Verified => "verified",
        AddressOutcome::Unknown(_) => "unknown",
        AddressOutcome::Failed(_) => "failed",
    };
    let address_reason = match &address {
        AddressOutcome::Unknown(reason) | AddressOutcome::Failed(reason) => Some(*reason),
        AddressOutcome::Verified => None,
    };
    let integrity_token = match &integrity {
        IntegrityOutcome::Delegated => "delegated",
        IntegrityOutcome::Pass => "pass",
        IntegrityOutcome::Fail(_) => "fail",
    };
    let integrity_reason = match &integrity {
        IntegrityOutcome::Fail(reason) => Some(*reason),
        _ => None,
    };
    let (result, reason) = if mode == DidMode::Verified {
        let result = address_token;
        (result, address_reason)
    } else {
        match (&address, &integrity) {
            (AddressOutcome::Verified, IntegrityOutcome::Pass) => ("verified", None),
            (AddressOutcome::Verified, IntegrityOutcome::Delegated) => ("verified", None),
            (AddressOutcome::Verified, IntegrityOutcome::Fail(_)) => ("failed", integrity_reason),
            (AddressOutcome::Failed(_), _) => ("failed", address_reason),
            (AddressOutcome::Unknown(_), _) => ("unknown", address_reason),
        }
    };
    let mut text = format!("result={result}; integrity={integrity_token};");
    if mode == DidMode::Trusted {
        text.push_str(" integrity-source=gateway;");
    }
    text.push_str(&format!(" address={address_token}"));
    if let Some(reason) = reason.or(integrity_reason).or(address_reason) {
        text.push_str(&format!("; reason={reason}"));
    }
    text
}

/// Whether the envelope RCPT set differs from the header To∪Cc set (Bcc is intentionally absent).
#[must_use]
pub fn recipient_binding_mismatch(envelope_rcpt: &[String], to: &[String], cc: &[String]) -> bool {
    let normalize = |items: &[String]| -> std::collections::BTreeSet<String> {
        normalize_addresses(items).into_iter().collect()
    };
    let envelope = normalize(envelope_rcpt);
    let mut header = normalize(to);
    header.extend(normalize(cc));
    envelope != header
}

/// Whether a trusted integrity failure must be rejected (only when enabled and attribution passed).
#[must_use]
pub fn reject_on_integrity_failure(results: &str, mode: DidMode, enabled: bool) -> bool {
    enabled
        && mode == DidMode::Trusted
        && results.starts_with("result=failed;")
        && results.contains("; integrity=fail;")
        && results.contains("; address=verified")
}

/// The single 550 path: an anchor failure after signature/address attribution passed.
///
/// `chain_unavailable` and `not_verifiable` are not anchor failures and must not reject.
#[must_use]
pub fn reject_on_anchor_failure(results: &str, mode: DidMode) -> bool {
    if mode == DidMode::Transparent {
        return false;
    }
    results.starts_with("result=failed;")
        && results.contains("; address=failed")
        && [
            "reason=anchor_not_found",
            "reason=anchor_revoked",
            "reason=anchor_expired",
            "reason=anchor_type_mismatch",
            "reason=anchor_hash_mismatch",
        ]
        .iter()
        .any(|needle| results.contains(needle))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use aimail_protocol::anchor::{email_binding_preimage, payload_hash};
    use aimail_protocol::mail::{base64url_encode, render_header, DidSignature};
    use async_trait::async_trait;
    use chain_sdk::keyvault_core::crypto::{
        ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
    };
    use chain_sdk::{AnchorCreateOptions, AnchorType};

    const KEY_AGREEMENT: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

    struct Source(chain_sdk::AnchorRecord);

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
            _options: AnchorCreateOptions,
        ) -> Result<String, ChainSdkError> {
            Ok("anchor:test".into())
        }

        async fn get_anchor(
            &self,
            _anchor_id: &str,
        ) -> Result<chain_sdk::AnchorRecord, ChainSdkError> {
            Ok(self.0.clone())
        }

        async fn get_anchor_attested(
            &self,
            _anchor_id: &str,
            _nonce: &str,
        ) -> Result<chain_sdk::AttestedAnchor, ChainSdkError> {
            unimplemented!()
        }
    }

    fn signed_payload() -> (Value, Source) {
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let did = encode_did_key(&public);
        let from = "alice@example.com".to_string();
        let issuer = "did:web:gw.example".to_string();
        let binding = email_binding_preimage(&did, &from, &issuer, KEY_AGREEMENT).unwrap();
        let hash = payload_hash(&binding);
        let header = DidSignature {
            v: 1,
            did: did.clone(),
            t: 1,
            s: String::new(),
            vc: "chain:anchor:test".into(),
            bh: "sha256:00".into(),
            rh: "sha256:00".into(),
            extra: Default::default(),
        };
        // The evaluator only verifies the signature over the seven-line object and the
        // EmailBinding anchor; the body/recipient hashes are recomputed by the SDK.
        let preimage = signing_preimage(&SigningObject {
            did: &did,
            from: &from,
            t: 1,
            vc: &header.vc,
            bh: &header.bh,
            rh: &header.rh,
        })
        .unwrap();
        let signature = sign_with_seed(&seed, &preimage);
        let header = DidSignature {
            s: base64url_encode(&signature),
            ..header
        };
        let record = chain_sdk::AnchorRecord {
            anchor_id: "anchor:test".into(),
            anchor_type: AnchorType::EmailBinding,
            submitter_id: 1,
            issuer_did: issuer,
            delegated_by_did: None,
            payload_hash: hash,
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
        (
            serde_json::json!({
                "from": from,
                "did": {"signature": render_header(&header).unwrap()}
            }),
            Source(record),
        )
    }

    #[tokio::test]
    async fn verified_payload_produces_address_verified_and_delegated_integrity() {
        let (payload, source) = signed_payload();
        let results = evaluate_payload(&payload, &source, DidMode::Verified)
            .await
            .unwrap();
        assert_eq!(
            results,
            "result=verified; integrity=delegated; address=verified"
        );
    }

    #[tokio::test]
    async fn changed_from_breaks_the_signature() {
        let (mut payload, source) = signed_payload();
        payload["from"] = Value::String("mallory@example.com".into());
        let results = evaluate_payload(&payload, &source, DidMode::Verified)
            .await
            .unwrap();
        assert!(results.contains("result=failed"));
        assert!(results.contains("reason=signature_invalid"));
    }

    #[tokio::test]
    async fn changed_anchor_hash_is_reported() {
        let (payload, mut source) = signed_payload();
        source.0.payload_hash = "blake2b:aa".into();
        let results = evaluate_payload(&payload, &source, DidMode::Verified)
            .await
            .unwrap();
        assert!(results.contains("result=failed"));
        assert!(results.contains("reason=anchor_hash_mismatch"));
    }

    #[tokio::test]
    async fn trusted_sealed_outer_is_verified_without_decrypting() {
        use aimail_protocol::sealed::{seal_message, SealAttachmentInput, SealRecipient};

        let seed = [7u8; 32];
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let did = encode_did_key(&public);
        let from = "alice@example.com".to_string();
        let issuer = "did:web:gw.example".to_string();
        let sender = SealRecipient {
            address: from.clone(),
            public_key: chain_sdk::keyvault_core::crypto::x25519::public_key(&[1u8; 32]),
            kid: "anchor-alice".into(),
        };
        let recipient = SealRecipient {
            address: "bob@example.com".into(),
            public_key: chain_sdk::keyvault_core::crypto::x25519::public_key(&[2u8; 32]),
            kid: "anchor-bob".into(),
        };
        let to = vec!["bob@example.com".to_string()];
        let cc: Vec<String> = Vec::new();
        let sign = |preimage: &[u8]| Ok(sign_with_seed(&seed, preimage));
        let message = seal_message(&aimail_protocol::sealed::SealRequest {
            level: aimail_types::SecurityLevel::Restricted,
            from: &from,
            did: &did,
            vc: "chain:anchor:test",
            t: 1,
            to: &[recipient],
            cc: &[],
            sender: &sender,
            subject: "hi",
            body: "body",
            attachments: &[SealAttachmentInput {
                name: "q3.pdf".into(),
                plaintext: b"secret".to_vec(),
            }],
            sign: &sign,
        })
        .unwrap();
        let payload = serde_json::json!({
            "from": from,
            "did": {"signature": message.outer_signature_header}
        });
        let binding = email_binding_preimage(&did, &from, &issuer, KEY_AGREEMENT).unwrap();
        let record = chain_sdk::AnchorRecord {
            anchor_id: "anchor:test".into(),
            anchor_type: AnchorType::EmailBinding,
            submitter_id: 1,
            issuer_did: issuer,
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
        let source = Source(record);
        let envelope = String::from_utf8(message.envelope_bytes.clone()).unwrap();
        let digest = AttachmentDigest::from_bytes("q3.pdf", &message.bundles[0]);
        let evidence = IntegrityEvidence {
            subject: "hi",
            body: &envelope,
            attachments: std::slice::from_ref(&digest),
            to: &to,
            cc: &cc,
        };
        let results =
            evaluate_payload_with_evidence(&payload, &source, DidMode::Trusted, Some(&evidence))
                .await
                .unwrap();
        assert_eq!(
            results,
            "result=verified; integrity=pass; integrity-source=gateway; address=verified"
        );
        let tampered_envelope = format!("{envelope} ");
        let tampered = IntegrityEvidence {
            subject: "hi",
            body: &tampered_envelope,
            attachments: std::slice::from_ref(&digest),
            to: &to,
            cc: &cc,
        };
        let results =
            evaluate_payload_with_evidence(&payload, &source, DidMode::Trusted, Some(&tampered))
                .await
                .unwrap();
        assert!(results.contains("integrity=fail"), "{results}");
        let downgraded = IntegrityEvidence {
            subject: "hi",
            body: "plaintext instead of an envelope",
            attachments: &[digest],
            to: &to,
            cc: &cc,
        };
        let results =
            evaluate_payload_with_evidence(&payload, &source, DidMode::Trusted, Some(&downgraded))
                .await
                .unwrap();
        assert!(results.contains("reason=downgrade"), "{results}");
    }

    #[tokio::test]
    async fn trusted_plain_payload_is_verified_and_tampering_is_caught() {
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let did = encode_did_key(&public);
        let from = "alice@example.com".to_string();
        let issuer = "did:web:gw.example".to_string();
        let subject = "hi";
        let body = "body";
        let to = vec!["bob@example.com".to_string()];
        let cc: Vec<String> = Vec::new();
        let binding = email_binding_preimage(&did, &from, &issuer, KEY_AGREEMENT).unwrap();
        let rh = recipient_hash(to.iter().map(String::as_str), cc.iter().map(String::as_str));
        let bh = content_v1_hash(&ContentProjection {
            subject,
            body,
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
            from: &from,
            t: 1,
            vc: &header.vc,
            bh: &header.bh,
            rh: &header.rh,
        })
        .unwrap();
        header.s = base64url_encode(&sign_with_seed(&seed, &preimage));
        let payload = serde_json::json!({
            "from": from,
            "did": {"signature": render_header(&header).unwrap()}
        });
        let record = chain_sdk::AnchorRecord {
            anchor_id: "anchor:test".into(),
            anchor_type: AnchorType::EmailBinding,
            submitter_id: 1,
            issuer_did: issuer,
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
        let source = Source(record);
        let evidence = IntegrityEvidence {
            subject,
            body,
            attachments: &[],
            to: &to,
            cc: &cc,
        };
        assert!(evaluate_payload_with_evidence(
            &payload,
            &source,
            DidMode::Transparent,
            Some(&evidence),
        )
        .await
        .is_none());
        let results =
            evaluate_payload_with_evidence(&payload, &source, DidMode::Verified, Some(&evidence))
                .await
                .unwrap();
        assert_eq!(
            results,
            "result=verified; integrity=delegated; address=verified"
        );
        let results =
            evaluate_payload_with_evidence(&payload, &source, DidMode::Trusted, Some(&evidence))
                .await
                .unwrap();
        assert_eq!(
            results,
            "result=verified; integrity=pass; integrity-source=gateway; address=verified"
        );
        let tampered = IntegrityEvidence {
            subject,
            body: "tampered",
            attachments: &[],
            to: &to,
            cc: &cc,
        };
        let results =
            evaluate_payload_with_evidence(&payload, &source, DidMode::Trusted, Some(&tampered))
                .await
                .unwrap();
        assert_eq!(
            results,
            "result=failed; integrity=fail; integrity-source=gateway; address=verified; reason=body_hash_mismatch"
        );
        assert!(reject_on_integrity_failure(
            &results,
            DidMode::Trusted,
            true
        ));
        assert!(!reject_on_integrity_failure(
            &results,
            DidMode::Trusted,
            false
        ));
    }

    #[tokio::test]
    async fn trusted_without_content_is_delegated_and_says_so() {
        let (payload, source) = signed_payload();
        let results = evaluate_payload_with_evidence(&payload, &source, DidMode::Trusted, None)
            .await
            .unwrap();
        assert_eq!(
            results,
            "result=verified; integrity=delegated; integrity-source=gateway; address=verified"
        );
    }

    #[test]
    fn trusted_result_composition_and_rejection_switch() {
        let pass = compose(
            DidMode::Trusted,
            AddressOutcome::Verified,
            IntegrityOutcome::Pass,
            None,
        );
        assert_eq!(
            pass,
            "result=verified; integrity=pass; integrity-source=gateway; address=verified"
        );
        let fail = compose(
            DidMode::Trusted,
            AddressOutcome::Verified,
            IntegrityOutcome::Fail("body_hash_mismatch"),
            None,
        );
        assert_eq!(
            fail,
            "result=failed; integrity=fail; integrity-source=gateway; address=verified; reason=body_hash_mismatch"
        );
        assert!(reject_on_integrity_failure(&fail, DidMode::Trusted, true));
        assert!(!reject_on_integrity_failure(&fail, DidMode::Trusted, false));
        assert!(!reject_on_integrity_failure(&fail, DidMode::Verified, true));
        assert!(!reject_on_integrity_failure(
            "result=failed; integrity=fail; integrity-source=gateway; address=failed; reason=signature_invalid",
            DidMode::Trusted,
            true
        ));
    }

    #[test]
    fn recipient_binding_compares_envelope_to_header_sets() {
        let to = vec!["Alice <Alice@Example.com>".to_string()];
        let cc = vec!["bob@example.com".to_string()];
        assert!(!recipient_binding_mismatch(
            &["alice@example.com".into(), "bob@example.com".into()],
            &to,
            &cc
        ));
        assert!(recipient_binding_mismatch(
            &["alice@example.com".into()],
            &to,
            &cc
        ));
    }

    #[test]
    fn trusted_integrity_passes_plain_and_sealed_and_fails_tampering() {
        use aimail_protocol::sealed::{
            build_envelope, sealed_outer_content_v1, SealAttachmentInput, SealRecipient,
        };
        use sha2::{Digest as _, Sha256};

        let subject = "hi";
        let body = "body";
        let to = vec!["bob@example.com".to_string()];
        let cc: Vec<String> = Vec::new();
        let rh = recipient_hash(to.iter().map(String::as_str), cc.iter().map(String::as_str));
        let plain_bh = content_v1_hash(&ContentProjection {
            subject,
            body,
            attachments: &[],
        })
        .unwrap();
        let plain = aimail_protocol::mail::DidSignature {
            v: 1,
            did: "did:key:plain".into(),
            t: 1,
            s: String::new(),
            vc: "chain:anchor:test".into(),
            bh: plain_bh,
            rh: rh.clone(),
            extra: Default::default(),
        };
        let plain_evidence = IntegrityEvidence {
            subject,
            body,
            attachments: &[],
            to: &to,
            cc: &cc,
        };
        assert_eq!(
            compute_integrity(&plain, Some(&plain_evidence)),
            IntegrityOutcome::Pass
        );
        let tampered_evidence = IntegrityEvidence {
            subject,
            body: "tampered",
            attachments: &[],
            to: &to,
            cc: &cc,
        };
        assert_eq!(
            compute_integrity(&plain, Some(&tampered_evidence)),
            IntegrityOutcome::Fail("body_hash_mismatch")
        );

        let alice = SealRecipient {
            address: "alice@example.com".into(),
            public_key: chain_sdk::keyvault_core::crypto::x25519::public_key(&[1u8; 32]),
            kid: "anchor-a".into(),
        };
        let bob = SealRecipient {
            address: "bob@example.com".into(),
            public_key: chain_sdk::keyvault_core::crypto::x25519::public_key(&[2u8; 32]),
            kid: "anchor-b".into(),
        };
        let built = build_envelope(
            aimail_types::SecurityLevel::Restricted,
            &[alice, bob],
            b"inner",
            &[SealAttachmentInput {
                name: "q3.pdf".into(),
                plaintext: b"payload".to_vec(),
            }],
        )
        .unwrap();
        let envelope = built.envelope.canonical_json().unwrap();
        let digest =
            aimail_protocol::mail::AttachmentDigest::from_bytes("q3.pdf", &built.bundles[0]);
        let outer = sealed_outer_content_v1(subject, envelope.as_bytes()).unwrap();
        let sealed = aimail_protocol::mail::DidSignature {
            v: 1,
            did: "did:key:sealed".into(),
            t: 1,
            s: String::new(),
            vc: "chain:anchor:test".into(),
            bh: format!("sha256:{}", hex::encode(Sha256::digest(&outer))),
            rh,
            extra: std::collections::BTreeMap::from([("enc".to_string(), "sealed-v1".to_string())]),
        };
        let sealed_evidence = IntegrityEvidence {
            subject,
            body: &envelope,
            attachments: std::slice::from_ref(&digest),
            to: &to,
            cc: &cc,
        };
        assert_eq!(
            compute_integrity(&sealed, Some(&sealed_evidence)),
            IntegrityOutcome::Pass
        );
        let mut tampered = digest;
        tampered.file_hash = "sha256:00".into();
        let tampered_evidence = IntegrityEvidence {
            subject,
            body: &envelope,
            attachments: &[tampered],
            to: &to,
            cc: &cc,
        };
        assert_eq!(
            compute_integrity(&sealed, Some(&tampered_evidence)),
            IntegrityOutcome::Fail("body_hash_mismatch")
        );
    }

    #[test]
    fn only_anchor_failures_are_the_550_branch() {
        assert!(reject_on_anchor_failure(
            "result=failed; integrity=delegated; address=failed; reason=anchor_not_found",
            DidMode::Verified
        ));
        assert!(!reject_on_anchor_failure(
            "result=failed; integrity=delegated; address=failed; reason=signature_invalid",
            DidMode::Verified
        ));
        assert!(!reject_on_anchor_failure(
            "result=unknown; integrity=delegated; address=unknown; reason=chain_unavailable",
            DidMode::Verified
        ));
        assert!(!reject_on_anchor_failure(
            "result=failed; integrity=delegated; address=failed; reason=anchor_not_found",
            DidMode::Transparent
        ));
    }

    #[tokio::test]
    async fn transparent_mode_produces_no_results() {
        let (payload, source) = signed_payload();
        assert!(evaluate_payload(&payload, &source, DidMode::Transparent)
            .await
            .is_none());
    }
}
