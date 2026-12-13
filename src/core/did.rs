//! DID bytes for M2: the bind proof, the EmailBinding preimage, and the `did:key` decoder.
//!
//! The gateway only owns the *issuer* side here: it verifies that the caller controls the DID it
//! is binding, hashes the four-line `EmailBinding` preimage, and stores the anchor. It never signs
//! mail and never needs the agent's private key.

use base64::Engine as _;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest as _};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::Sha256;

/// The bind proof's first line. The SDK signs `code + email + ts + did`, so neither the code nor
/// the DID can be swapped into another request.
pub const BIND_PROOF_FIRST_LINE: &str = "AimailBind-v1";

type Blake2b256 = Blake2b<U32>;

/// Decode a `did:key:z…` Ed25519 public key.
#[must_use]
pub fn did_key_pubkey(did: &str) -> Option<[u8; 32]> {
    let encoded = did.strip_prefix("did:key:z")?;
    let bytes = bs58::decode(encoded).into_vec().ok()?;
    if bytes.len() != 34 || bytes[0] != 0xed || bytes[1] != 0x01 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes[2..]);
    Some(key)
}

/// The bytes the SDK signs when binding: four lines, every line terminated by `\n`.
#[must_use]
pub fn bind_proof_preimage(code: &str, email: &str, ts: i64, did: &str) -> Vec<u8> {
    format!(
        "{BIND_PROOF_FIRST_LINE}\n{code}\n{}\n{ts}\n{did}\n",
        email.trim().to_lowercase()
    )
    .into_bytes()
}

/// Verify `proof_signature` (base64url, no padding) over the bind preimage.
#[must_use]
pub fn verify_bind_proof(code: &str, email: &str, ts: i64, did: &str, proof_b64: &str) -> bool {
    let Some(public) = did_key_pubkey(did) else {
        return false;
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&public) else {
        return false;
    };
    let Ok(signature) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(proof_b64) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature) else {
        return false;
    };
    let preimage = bind_proof_preimage(code, email, ts, did);
    verifying.verify_strict(&preimage, &signature).is_ok()
}

/// `EmailBinding-v1\n{did}\n{email}\n{issuer_did}\n` (spec §4.2).
#[must_use]
pub fn email_binding_preimage(did: &str, email: &str, issuer_did: &str) -> Vec<u8> {
    format!(
        "EmailBinding-v1\n{did}\n{}\n{issuer_did}\n",
        email.trim().to_lowercase()
    )
    .into_bytes()
}

/// `blake2b:<64hex>` over the preimage (spec §4.7).
#[must_use]
pub fn payload_hash(preimage: &[u8]) -> String {
    let digest = Blake2b256::digest(preimage);
    format!("blake2b:{}", hex::encode(digest))
}

/// A 64-char hex anchor id. Random per issuance; the caller stores it before returning it.
#[must_use]
pub fn new_anchor_id() -> String {
    hex::encode(Sha256::digest(uuid::Uuid::new_v4().to_string().as_bytes()))
}

/// The issuer DID for this gateway: stable per host, and what the receiver rebuilds the preimage
/// with. The port is stripped so `gw:8080` and `gw` do not mint two issuers.
#[must_use]
pub fn issuer_did(host: &str) -> String {
    let host = host.trim();
    let bare = host.split(':').next().unwrap_or(host);
    let bare = if bare.is_empty() {
        "aimail-gateway"
    } else {
        bare
    };
    format!("did:web:{bare}")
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
        let preimage = bind_proof_preimage("code", "A@Test.Local", 100, &did);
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
    fn the_email_binding_preimage_is_four_lines_and_hashes_with_blake2b() {
        let bytes = email_binding_preimage("did:key:x", " Alice@Test.Local ", "did:web:gw");
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            "EmailBinding-v1\ndid:key:x\nalice@test.local\ndid:web:gw\n"
        );
        let hash = payload_hash(&bytes);
        assert!(hash.starts_with("blake2b:"));
        assert_eq!(hash.len(), "blake2b:".len() + 64);
    }

    #[test]
    fn the_issuer_strips_the_port_and_the_anchor_id_is_64_hex() {
        assert_eq!(issuer_did("gw.test:8080"), "did:web:gw.test");
        let anchor = new_anchor_id();
        assert_eq!(anchor.len(), 64);
        assert!(anchor.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
