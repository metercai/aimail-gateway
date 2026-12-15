//! M3.1 address attribution and `DID-Auth-Results` generation.
//!
//! The gateway verifies the sender's DID signature, resolves the claimed anchor through chain-sdk,
//! and compares the anchor payload with the `EmailBinding` preimage for the sender address. The
//! result string is advisory: the receiving SDK always performs its own selfcheck and never treats
//! the gateway's `integrity` as authoritative.

use aimail_protocol::anchor::{email_binding_preimage, payload_hash};
use aimail_protocol::mail::{
    SigningObject, anchor_id_from_vc, canonical_from, parse_header, signing_preimage,
};
use chain_sdk::ChainSdkError;
use serde_json::Value;

use crate::core::anchor::AnchorSource;
use crate::core::config::DidMode;

/// Evaluate one webhook payload's DID address dimension.
///
/// Returns `None` when the record carries no DID signature or the mode is `transparent`.
pub async fn evaluate_payload(
    payload: &Value,
    source: &dyn AnchorSource,
    mode: DidMode,
) -> Option<String> {
    if mode == DidMode::Transparent {
        return None;
    }
    let did = payload.get("did")?;
    let raw = did.get("signature")?.as_str()?;
    let from = payload.get("from").and_then(Value::as_str)?;
    let from = match canonical_from(from) {
        Ok(value) => value,
        Err(_) => return Some(failed("not_verifiable")),
    };
    let signature = match parse_header(raw) {
        Ok(value) => value,
        Err(_) => return Some(failed("not_verifiable")),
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
        Err(_) => return Some(failed("not_verifiable")),
    };
    let signature_bytes = match signature.signature_bytes() {
        Ok(value) => value,
        Err(_) => return Some(failed("signature_invalid")),
    };
    if !chain_sdk::verify_did_key_signature(&signature.did, &preimage, &signature_bytes) {
        return Some(failed("signature_invalid"));
    }

    let Some(anchor_id) = anchor_id_from_vc(&signature.vc) else {
        return Some(failed("not_verifiable"));
    };
    let anchor = match source.get_anchor(anchor_id).await {
        Ok(anchor) => anchor,
        Err(ChainSdkError::AnchorNotFound(_)) => return Some(failed("anchor_not_found")),
        Err(ChainSdkError::ChainUnavailable(_)) | Err(ChainSdkError::NetworkError(_)) => {
            return Some(format!(
                "result=unknown; integrity=delegated; address=unknown; reason=chain_unavailable"
            ));
        }
        Err(_) => return Some(failed("not_verifiable")),
    };
    if anchor.revoked {
        return Some(failed("anchor_revoked"));
    }
    if anchor.valid_until != 0 && now_unix() > anchor.valid_until {
        return Some(failed("anchor_expired"));
    }
    if anchor.anchor_type != chain_sdk::AnchorType::EmailBinding {
        return Some(failed("anchor_type_mismatch"));
    }
    let binding = match email_binding_preimage(&signature.did, &from, &anchor.issuer_did) {
        Ok(value) => value,
        Err(_) => return Some(failed("not_verifiable")),
    };
    if payload_hash(&binding) != anchor.payload_hash {
        return Some(failed("anchor_hash_mismatch"));
    }
    // M3.1 is address-only: the gateway has not recomputed the content hashes. `trusted` integrity
    // recomputation is M3.1b, so it must never be reported as `pass` here.
    Some(format!(
        "result=verified; integrity=delegated; address=verified"
    ))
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

fn failed(reason: &str) -> String {
    format!("result=failed; integrity=delegated; address=failed; reason={reason}")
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
    use async_trait::async_trait;
    use chain_sdk::keyvault_core::crypto::{
        ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
    };
    use chain_sdk::{AnchorCreateOptions, AnchorType};
    use aimail_protocol::mail::{DidSignature, base64url_encode, render_header};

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

        async fn get_anchor(&self, _anchor_id: &str) -> Result<chain_sdk::AnchorRecord, ChainSdkError> {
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
        let binding = email_binding_preimage(&did, &from, &issuer).unwrap();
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
            public_payload: None,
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
        assert!(evaluate_payload(&payload, &source, DidMode::Transparent).await.is_none());
    }
}
