//! AIMail Client membership proofs.
//!
//! The client key is an Ed25519 `did:key` (the HostDID); the Gateway only verifies. The join,
//! rebind and address-release preimages are shared with the SDK wire implementation (same first
//! line and field order).

use base64::Engine as _;
use sha2::{Digest, Sha256};

/// First line of the client membership join proof (v2).
pub const CLIENT_JOIN_FIRST_LINE: &str = "AIMail-ClientJoin-v2";

/// First line of the client HostDID rebind proof (v2).
pub const CLIENT_REBIND_FIRST_LINE: &str = "AIMail-ClientRebind-v2";

/// First line of the owner address-release proof.
pub const ADDRESS_RELEASE_FIRST_LINE: &str = "AIMail-AddressRelease-v1";

/// Reject any line-breaking value before it enters a signed preimage.
fn single_line(field: &str, value: &str) -> Result<(), String> {
    if value.contains('\n') || value.contains('\r') {
        return Err(format!("{field} must be a single line"));
    }
    Ok(())
}

/// A stable HostID is `host_` + 64 lowercase hex characters.
#[must_use]
pub fn valid_host_id(value: &str) -> bool {
    value.len() == 69
        && value.starts_with("host_")
        && value.as_bytes()[5..]
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A workspace binding is the 64-character lowercase hex `AddressWorkspaceBinding-v1` digest.
#[must_use]
pub fn valid_workspace_binding(value: &str) -> bool {
    value.len() == 64
        && value
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Build the `AIMail-ClientJoin-v2` preimage. Every field is already a single line.
#[allow(clippy::too_many_arguments)]
pub fn client_join_preimage(
    system_id: &str,
    client_id: &str,
    host_id: &str,
    email: &str,
    address_did: &str,
    code_hash: &str,
    workspace_binding: &str,
    nonce: &str,
    timestamp: i64,
) -> Result<Vec<u8>, String> {
    for (field, value) in [
        ("system_id", system_id),
        ("client_id", client_id),
        ("host_id", host_id),
        ("email", email),
        ("address_did", address_did),
        ("code_hash", code_hash),
        ("workspace_binding", workspace_binding),
        ("nonce", nonce),
    ] {
        single_line(field, value)?;
    }
    let client_id = client_id.strip_prefix("did:key:").unwrap_or(client_id);
    Ok(format!(
        "{CLIENT_JOIN_FIRST_LINE}\n{system_id}\n{client_id}\n{host_id}\n{}\n{address_did}\n{code_hash}\n{workspace_binding}\n{nonce}\n{timestamp}\n",
        email.trim().to_lowercase()
    )
    .into_bytes())
}

/// Verify a base64url client join signature over the canonical v2 preimage.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_client_join_proof(
    system_id: &str,
    client_id: &str,
    host_id: &str,
    email: &str,
    address_did: &str,
    code_hash: &str,
    workspace_binding: &str,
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
        system_id,
        &bare,
        host_id,
        email,
        address_did,
        code_hash,
        workspace_binding,
        nonce,
        timestamp,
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

/// Canonical workspace-binding claim hash: sorted `address;workspace_binding` lines.
///
/// The wire transport still carries these claims in `X-Aimail-Anchor` (kept as an anonymous
/// digest carrier), but the value is now the AddressWorkspaceBinding-v1 digest.
#[must_use]
pub fn workspace_binding_hash(claims: &std::collections::HashMap<String, String>) -> String {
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
    workspace_binding_hash: &str,
) -> Vec<u8> {
    let client_id = client_id.strip_prefix("did:key:").unwrap_or(client_id);
    format!(
        "AIMail-ClientSig-v1\n{}\n{path}\n{timestamp_ms}\n{nonce}\n{}\n{client_id}\n{membership_hash}\n{workspace_binding_hash}\n",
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

/// Canonical `AIMail-ClientRebind-v2` preimage. The stable HostID is part of the signed
/// material: rotating the HostDID must never be able to change which Host owns the membership.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn client_rebind_preimage(
    system_ids: &[String],
    membership_hash: &str,
    host_id: &str,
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
        "{CLIENT_REBIND_FIRST_LINE}\n{}\n{membership_hash}\n{host_id}\n{old_client_id}\n{new_client_id}\n{nonce}\n{timestamp_ms}\n",
        systems.join(",")
    )
    .into_bytes()
}

/// Verify a client key signature over a rebind preimage.
#[must_use]
pub fn verify_client_rebind_proof(client_id: &str, input: &[u8], signature_b64: &str) -> bool {
    verify_client_signature(client_id, input, signature_b64)
}

/// Canonical `AIMail-AddressRelease-v1` preimage.
#[allow(clippy::too_many_arguments)]
pub fn address_release_preimage(
    system_id: &str,
    client_id: &str,
    host_id: &str,
    email: &str,
    workspace_binding: &str,
    nonce: &str,
    timestamp: i64,
) -> Result<Vec<u8>, String> {
    for (field, value) in [
        ("system_id", system_id),
        ("client_id", client_id),
        ("host_id", host_id),
        ("email", email),
        ("workspace_binding", workspace_binding),
        ("nonce", nonce),
    ] {
        single_line(field, value)?;
    }
    let client_id = client_id.strip_prefix("did:key:").unwrap_or(client_id);
    Ok(format!(
        "{ADDRESS_RELEASE_FIRST_LINE}\n{system_id}\n{client_id}\n{host_id}\n{}\n{workspace_binding}\n{nonce}\n{timestamp}\n",
        email.trim().to_lowercase()
    )
    .into_bytes())
}

/// Verify a HostDID signature over the owner release preimage.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_address_release_proof(
    system_id: &str,
    client_id: &str,
    host_id: &str,
    email: &str,
    workspace_binding: &str,
    nonce: &str,
    timestamp: i64,
    proof_b64: &str,
) -> bool {
    let Ok(preimage) = address_release_preimage(
        system_id,
        client_id,
        host_id,
        email,
        workspace_binding,
        nonce,
        timestamp,
    ) else {
        return false;
    };
    verify_client_signature(client_id, &preimage, proof_b64)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

    use super::*;
    use ed25519_dalek::Signer as _;

    const SEED: [u8; 32] = [7u8; 32];
    const HOST_ID: &str = "host_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const BINDING: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn did() -> String {
        let signing = ed25519_dalek::SigningKey::from_bytes(&SEED);
        let public = signing.verifying_key().to_bytes();
        let mut data = vec![0xed, 0x01];
        data.extend_from_slice(&public);
        format!("did:key:z{}", bs58::encode(data).into_string())
    }

    fn sign(preimage: &[u8]) -> String {
        let signing = ed25519_dalek::SigningKey::from_bytes(&SEED);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing.sign(preimage).to_bytes())
    }

    #[test]
    fn pull_membership_and_workspace_binding_hashes_are_pinned() {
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
            workspace_binding_hash(&claims),
            "48901f70fb516863c450b34b848bd3d9261258d34b7056846371c95f9ff0d142"
        );
    }

    #[test]
    fn a_join_proof_binds_host_id_and_workspace_binding() {
        let client_id = did();
        let preimage = client_join_preimage(
            "system-1",
            &client_id,
            HOST_ID,
            "Alice@Test.Local",
            "did:key:api",
            "codehash",
            BINDING,
            "nonce",
            100,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(preimage.clone()).unwrap(),
            format!(
                "AIMail-ClientJoin-v2\nsystem-1\n{}\n{HOST_ID}\nalice@test.local\ndid:key:api\ncodehash\n{BINDING}\nnonce\n100\n",
                client_id.strip_prefix("did:key:").unwrap_or(&client_id)
            )
        );
        let proof = sign(&preimage);
        assert!(verify_client_join_proof(
            "system-1",
            &client_id,
            HOST_ID,
            "alice@test.local",
            "did:key:api",
            "codehash",
            BINDING,
            "nonce",
            100,
            &proof,
        ));
        // Changing any signed field breaks the proof.
        assert!(!verify_client_join_proof(
            "system-2",
            &client_id,
            HOST_ID,
            "alice@test.local",
            "did:key:api",
            "codehash",
            BINDING,
            "nonce",
            100,
            &proof,
        ));
        assert!(!verify_client_join_proof(
            "system-1",
            &client_id,
            HOST_ID,
            "alice@test.local",
            "did:key:api",
            "codehash",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "nonce",
            100,
            &proof,
        ));
        assert!(!verify_client_join_proof(
            "system-1",
            &client_id,
            "host_ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "alice@test.local",
            "did:key:api",
            "codehash",
            BINDING,
            "nonce",
            100,
            &proof,
        ));
    }

    #[test]
    fn rebind_preimage_is_v2_and_binds_host_id() {
        let systems = vec!["sys1".to_string(), "sys2".to_string()];
        let preimage = client_rebind_preimage(
            &systems,
            "membership",
            HOST_ID,
            "did:key:old",
            "did:key:new",
            "nonce",
            42,
        );
        assert_eq!(
            String::from_utf8(preimage).unwrap(),
            format!(
                "AIMail-ClientRebind-v2\nsys1,sys2\nmembership\n{HOST_ID}\nold\nnew\nnonce\n42\n"
            )
        );
    }

    #[test]
    fn address_release_proof_binds_every_field() {
        let client_id = did();
        let preimage = address_release_preimage(
            "system-1",
            &client_id,
            HOST_ID,
            "Alice@Test.Local",
            BINDING,
            "release-nonce",
            123,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(preimage.clone()).unwrap(),
            format!(
                "AIMail-AddressRelease-v1\nsystem-1\n{}\n{HOST_ID}\nalice@test.local\n{BINDING}\nrelease-nonce\n123\n",
                client_id.strip_prefix("did:key:").unwrap_or(&client_id)
            )
        );
        let proof = sign(&preimage);
        assert!(verify_address_release_proof(
            "system-1",
            &client_id,
            HOST_ID,
            "alice@test.local",
            BINDING,
            "release-nonce",
            123,
            &proof,
        ));
        assert!(!verify_address_release_proof(
            "system-1",
            &client_id,
            HOST_ID,
            "alice@test.local",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "release-nonce",
            123,
            &proof,
        ));
        assert!(!verify_address_release_proof(
            "system-1",
            &client_id,
            HOST_ID,
            "alice@test.local",
            BINDING,
            "release-nonce-2",
            123,
            &proof,
        ));
    }

    #[test]
    fn host_id_and_workspace_binding_formats_are_strict() {
        assert!(valid_host_id(HOST_ID));
        assert!(valid_workspace_binding(BINDING));
        assert!(!valid_host_id("host_ABC"));
        assert!(!valid_host_id(
            "HOST_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!valid_workspace_binding("A".repeat(64).as_str()));
        assert!(!valid_workspace_binding("a".repeat(63).as_str()));
    }
}
