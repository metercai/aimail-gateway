//! AIMail Client membership proofs.
//!
//! The client key is an Ed25519 `did:key`; the Gateway only verifies. The join preimage is shared
//! with the SDK wire implementation (same first line and field order).

use base64::Engine as _;
use sha2::{Digest, Sha256};

/// First line of the client membership join proof.
pub const CLIENT_JOIN_FIRST_LINE: &str = "AIMail-ClientJoin-v1";

/// Build the `AIMail-ClientJoin-v1` preimage. Every field is already a single line.
#[allow(clippy::too_many_arguments)]
pub fn client_join_preimage(
    system_id: &str,
    client_id: &str,
    email: &str,
    did_api: &str,
    code_hash: &str,
    anchor_id: &str,
    nonce: &str,
    timestamp: i64,
) -> Result<Vec<u8>, String> {
    for (field, value) in [
        ("system_id", system_id),
        ("client_id", client_id),
        ("email", email),
        ("did_api", did_api),
        ("code_hash", code_hash),
        ("anchor_id", anchor_id),
        ("nonce", nonce),
    ] {
        if value.contains('\n') || value.contains('\r') {
            return Err(format!("{field} must be a single line"));
        }
    }
    let client_id = client_id.strip_prefix("did:key:").unwrap_or(client_id);
    Ok(format!(
        "{CLIENT_JOIN_FIRST_LINE}\n{system_id}\n{client_id}\n{}\n{did_api}\n{code_hash}\n{anchor_id}\n{nonce}\n{timestamp}\n",
        email.trim().to_lowercase()
    )
    .into_bytes())
}

/// Verify a base64url client join signature over the canonical preimage.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_client_join_proof(
    system_id: &str,
    client_id: &str,
    email: &str,
    did_api: &str,
    code_hash: &str,
    anchor_id: &str,
    nonce: &str,
    timestamp: i64,
    proof_b64: &str,
) -> bool {
    let Some(bare) = canonical_client_id(client_id) else {
        return false;
    };
    let Some(did) = client_did(&bare) else {
        return false;
    };
    let Some(public) = crate::core::did::did_key_pubkey(&did) else {
        return false;
    };
    let Ok(signature) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(proof_b64) else {
        return false;
    };
    let Ok(preimage) = client_join_preimage(
        system_id, &bare, email, did_api, code_hash, anchor_id, nonce, timestamp,
    ) else {
        return false;
    };
    chain_sdk::verify_ed25519(&chain_sdk::Ed25519PublicKey(public), &preimage, &signature)
}

/// Canonical AimailClientId is the bare multibase Ed25519 did:key payload (`z6Mk...`);
/// `did:key:` is the default method and is omitted on the wire. Accept the fully qualified form
/// only as an input convenience, never as the stored identity.
#[must_use]
pub fn canonical_client_id(input: &str) -> Option<String> {
    let bare = input
        .trim()
        .strip_prefix("did:key:")
        .unwrap_or(input.trim());
    if !bare.starts_with("z6Mk") {
        return None;
    }
    crate::core::did::did_key_pubkey(&format!("did:key:{bare}"))?;
    Some(bare.to_string())
}

/// Expand the canonical client id to the full DID needed by signature/did:key verification.
#[must_use]
pub fn client_did(client_id: &str) -> Option<String> {
    canonical_client_id(client_id).map(|bare| format!("did:key:{bare}"))
}

/// Lowercase SHA-256 hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Canonical membership hash: sorted `address|system_id` lines (trailing newline when non-empty).
#[must_use]
pub fn membership_hash(rows: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = rows
        .iter()
        .map(|(address, system_id)| (address.trim().to_lowercase(), system_id.trim().to_string()))
        .filter(|(address, system_id)| !address.is_empty() && !system_id.is_empty())
        .collect();
    pairs.sort();
    if pairs.is_empty() {
        return sha256_hex(b"");
    }
    let lines: Vec<String> = pairs
        .iter()
        .map(|(address, system_id)| format!("{address}|{system_id}"))
        .collect();
    sha256_hex(format!("{}\n", lines.join("\n")).as_bytes())
}

/// Canonical anchor hash: sorted `address;anchor_id` lines (trailing newline when non-empty).
#[must_use]
pub fn anchor_hash(claims: &std::collections::HashMap<String, String>) -> String {
    let mut pairs: Vec<(String, String)> = claims
        .iter()
        .map(|(address, hash)| (address.trim().to_lowercase(), hash.trim().to_lowercase()))
        .collect();
    pairs.sort();
    if pairs.is_empty() {
        return sha256_hex(b"");
    }
    let lines: Vec<String> = pairs
        .iter()
        .map(|(address, hash)| format!("{address};{hash}"))
        .collect();
    sha256_hex(format!("{}\n", lines.join("\n")).as_bytes())
}

/// Canonical `AIMail-ClientSig-v1` preimage.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn client_signature_preimage(
    method: &str,
    path: &str,
    timestamp_ms: u64,
    nonce: &str,
    body: &[u8],
    client_id: &str,
    membership_hash: &str,
    anchor_hash: &str,
) -> Vec<u8> {
    let client_id = client_id.strip_prefix("did:key:").unwrap_or(client_id);
    format!(
        "AIMail-ClientSig-v1\n{}\n{path}\n{timestamp_ms}\n{nonce}\n{}\n{client_id}\n{membership_hash}\n{anchor_hash}\n",
        method.to_ascii_uppercase(),
        sha256_hex(body),
    )
    .into_bytes()
}

/// Verify a base64url client request signature over the canonical preimage.
#[must_use]
pub fn verify_client_signature(client_id: &str, input: &[u8], signature_b64: &str) -> bool {
    let Some(did) = client_did(client_id) else {
        return false;
    };
    let Some(public) = crate::core::did::did_key_pubkey(&did) else {
        return false;
    };
    let Ok(signature) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(signature_b64)
    else {
        return false;
    };
    chain_sdk::verify_ed25519(&chain_sdk::Ed25519PublicKey(public), input, &signature)
}

/// Canonical `AIMail-ClientRebind-v1` preimage.
#[must_use]
pub fn client_rebind_preimage(
    system_ids: &[String],
    membership_hash: &str,
    old_client_id: &str,
    new_client_id: &str,
    nonce: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut systems: Vec<String> = system_ids
        .iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    systems.sort();
    systems.dedup();
    let old_client_id = old_client_id
        .strip_prefix("did:key:")
        .unwrap_or(old_client_id);
    let new_client_id = new_client_id
        .strip_prefix("did:key:")
        .unwrap_or(new_client_id);
    format!(
        "AIMail-ClientRebind-v1\n{}\n{membership_hash}\n{old_client_id}\n{new_client_id}\n{nonce}\n{timestamp_ms}\n",
        systems.join(",")
    )
    .into_bytes()
}

/// Verify a client key signature over a rebind preimage.
#[must_use]
pub fn verify_client_rebind_proof(client_id: &str, input: &[u8], signature_b64: &str) -> bool {
    verify_client_signature(client_id, input, signature_b64)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

    use super::*;
    use ed25519_dalek::Signer as _;

    const SEED: [u8; 32] = [7u8; 32];

    fn did() -> String {
        let signing = ed25519_dalek::SigningKey::from_bytes(&SEED);
        let public = signing.verifying_key().to_bytes();
        let mut data = vec![0xed, 0x01];
        data.extend_from_slice(&public);
        format!("did:key:z{}", bs58::encode(data).into_string())
    }

    #[test]
    fn pull_membership_and_anchor_hashes_are_pinned() {
        let rows = vec![
            ("b@test.local".to_string(), "sys2".to_string()),
            ("a@test.local".to_string(), "sys1".to_string()),
        ];
        assert_eq!(
            membership_hash(&rows),
            "141b1ec9c33cf1a417827e3a97fe7204a5df9604f815723eab73db845b137d99"
        );
        let mut claims = std::collections::HashMap::new();
        claims.insert("a@test.local".to_string(), "a".repeat(64));
        assert_eq!(
            anchor_hash(&claims),
            "48901f70fb516863c450b34b848bd3d9261258d34b7056846371c95f9ff0d142"
        );
    }

    #[test]
    fn a_join_proof_binds_every_membership_field() {
        let client_id = did();
        let preimage = client_join_preimage(
            "system-1",
            &client_id,
            "Alice@Test.Local",
            "did:key:api",
            "codehash",
            "anchor",
            "nonce",
            100,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(preimage.clone()).unwrap(),
            format!("AIMail-ClientJoin-v1\nsystem-1\n{}\nalice@test.local\ndid:key:api\ncodehash\nanchor\nnonce\n100\n", client_id.strip_prefix("did:key:").unwrap_or(&client_id))
        );
        let signing = ed25519_dalek::SigningKey::from_bytes(&SEED);
        let proof = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(&preimage).to_bytes());
        assert!(verify_client_join_proof(
            "system-1",
            &client_id,
            "alice@test.local",
            "did:key:api",
            "codehash",
            "anchor",
            "nonce",
            100,
            &proof,
        ));
        assert!(!verify_client_join_proof(
            "system-2",
            &client_id,
            "alice@test.local",
            "did:key:api",
            "codehash",
            "anchor",
            "nonce",
            100,
            &proof,
        ));
    }
}
