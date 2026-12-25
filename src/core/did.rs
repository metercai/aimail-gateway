//! DID bytes for the bind proof, the EmailBinding preimage, and the `did:key` decoder.
//!
//! The gateway only owns the *issuer* side here: it verifies that the caller controls the DID it
//! is binding and hashes the four-line `EmailBinding` preimage. Anchors live in chain-owner; this
//! module never signs mail and never needs the agent's private key.

use base64::Engine as _;

/// The bind proof's first line. The SDK signs `code + email + ts + did`, so neither the code nor
/// the DID can be swapped into another request.
pub const BIND_PROOF_FIRST_LINE: &str = "AimailBind-v1";

/// Decode the Ed25519 public key out of a `did:key` (did-sdk/keyvault is the one decoder).
#[must_use]
pub fn did_key_pubkey(did: &str) -> Option<[u8; 32]> {
    chain_sdk::resolve_did_key(did)
        .ok()
        .map(|key| *key.as_bytes())
}

/// Verify `proof_signature` (base64url, no padding) over the bind preimage.
#[must_use]
pub fn verify_bind_proof(code: &str, email: &str, ts: i64, did: &str, proof_b64: &str) -> bool {
    let Some(public) = did_key_pubkey(did) else {
        return false;
    };
    let Ok(signature) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(proof_b64) else {
        return false;
    };
    let Ok(preimage) = aimail_protocol::mail::bind_proof_preimage(code, email, ts, did) else {
        return false;
    };
    chain_sdk::verify_ed25519(&chain_sdk::Ed25519PublicKey(public), &preimage, &signature)
}

/// `EmailBinding-v2` preimage, delegated to the one wire implementation.
///
/// The key-agreement public key is part of the signed claim (and therefore of the payload hash).
pub fn email_binding_preimage(
    did: &str,
    email: &str,
    issuer_did: &str,
    key_agreement_public_key: &str,
) -> Result<Vec<u8>, String> {
    aimail_protocol::anchor::email_binding_preimage(
        did,
        email,
        issuer_did,
        key_agreement_public_key,
    )
    .map_err(|error| error.to_string())
}

/// The `public_payload` every EmailBinding anchor v2 must carry.
#[must_use]
pub fn email_binding_public_payload(
    did: &str,
    key_agreement_public_key: &str,
) -> serde_json::Value {
    serde_json::json!({
        "did": did,
        "keyAgreementPublicKey": key_agreement_public_key,
    })
}

/// `blake2b:<64hex>` over the preimage, delegated to the one wire implementation.
#[must_use]
pub fn payload_hash(preimage: &[u8]) -> String {
    aimail_protocol::anchor::payload_hash(preimage)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

    use super::*;
    use ed25519_dalek::Signer as _;

    const SEED: [u8; 32] = [9u8; 32];

    fn did() -> String {
        let signing = ed25519_dalek::SigningKey::from_bytes(&SEED);
        let public = signing.verifying_key().to_bytes();
        let mut data = vec![0xed, 0x01];
        data.extend_from_slice(&public);
        format!("did:key:z{}", bs58::encode(data).into_string())
    }

    #[test]
    fn a_bind_proof_verifies_and_a_changed_field_does_not() {
        let did = did();
        let signing = ed25519_dalek::SigningKey::from_bytes(&SEED);
        let preimage =
            aimail_protocol::mail::bind_proof_preimage("code", "A@Test.Local", 100, &did).unwrap();
        let proof = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(&preimage).to_bytes());
        assert!(verify_bind_proof("code", "a@test.local", 100, &did, &proof));
        assert!(!verify_bind_proof(
            "other",
            "a@test.local",
            100,
            &did,
            &proof
        ));
        assert!(!verify_bind_proof(
            "code",
            "a@test.local",
            101,
            &did,
            &proof
        ));
    }

    #[test]
    fn the_email_binding_preimage_is_v2_and_hashes_with_blake2b() {
        let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        let bytes =
            email_binding_preimage("did:key:x", " Alice@Test.Local ", "did:web:gw", key).unwrap();
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            format!("EmailBinding-v2\ndid:key:x\nalice@test.local\ndid:web:gw\n{key}\n")
        );
        let hash = payload_hash(&bytes);
        assert!(hash.starts_with("blake2b:"));
        assert_eq!(hash.len(), "blake2b:".len() + 64);
    }
}
