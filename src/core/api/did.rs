//! Read-only anchor proxy (M2.5). The SDK decides everything; this endpoint only serves the
//! record the gateway anchored at issuance. No hashes are computed here.

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    Json,
};
use serde_json::Value;

/// Minimal public anchor projection: trust-chain and key-discovery fields only.
#[derive(serde::Deserialize)]
struct PublicKeyAnchor {
    anchor_id: String,
    anchor_type: chain_sdk::AnchorType,
    issuer_did: String,
    payload_hash: String,
    revoked: bool,
    created_at: u64,
    valid_until: u64,
    subject: Option<chain_sdk::AnchorSubject>,
    public_payload: Option<Value>,
}

use crate::core::api::types::{ErrorResponse, HttpState};
use crate::core::storage::ApiKeyRecord;

/// `GET /api/v1/did/anchor/:anchor_id` and `?nonce=...`.
///
/// M3.0b: when a chain-sdk anchor client is wired, the gateway is only a proxy. The plain read
/// returns the SDK's anchor-record shape; a `nonce` returns the chain-owner `AttestedAnchor` with
/// its proof untouched. Without a client the M2 local table remains for test/legacy wiring.
pub async fn get_did_anchor(
    State(state): State<HttpState>,
    Path(anchor_id): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let anchor_id = anchor_id.trim();
    let Some(client) = &state.anchor_client else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "anchor_source_unavailable".to_string(),
                detail: Some(
                    "M3 requires chain_anchor; the legacy local anchor table is gone".into(),
                ),
            }),
        ));
    };
    read_anchor(
        client.as_ref(),
        anchor_id,
        query.get("nonce").map(String::as_str),
    )
    .await
}

async fn read_anchor(
    source: &dyn crate::core::anchor::AnchorSource,
    anchor_id: &str,
    nonce: Option<&str>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    if let Some(nonce) = nonce {
        let attested = source
            .get_anchor_attested(anchor_id, nonce)
            .await
            .map_err(map_anchor_error)?;
        return serde_json::to_value(&attested).map(Json).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "serialization error".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        });
    }
    let record = source
        .get_anchor(anchor_id)
        .await
        .map_err(map_anchor_error)?;
    Ok(Json(serde_json::json!({
        "anchor_id": record.anchor_id,
        "anchor_type": record.anchor_type.as_str(),
        "issuer_did": record.issuer_did,
        "payload_hash": record.payload_hash,
        "revoked": record.revoked,
        "valid_until": if record.valid_until == 0 { Value::Null } else { Value::from(record.valid_until) },
    })))
}

fn map_anchor_error(error: chain_sdk::ChainSdkError) -> (StatusCode, Json<ErrorResponse>) {
    use chain_sdk::ChainSdkError as E;
    let (status, code) = match error {
        E::AnchorNotFound(_) => (StatusCode::NOT_FOUND, "anchor_not_found"),
        E::ChainUnavailable(_) | E::NetworkError(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "chain_unavailable")
        }
        E::AttestationInvalid(_) => (StatusCode::BAD_GATEWAY, "attestation_invalid"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "anchor_read_failed"),
    };
    (
        status,
        Json(ErrorResponse {
            error: code.to_string(),
            detail: Some(error.to_string()),
        }),
    )
}

/// `GET /api/v1/did/keys/:address?purpose=key-encryption` — list the address's KeyEncryption
/// anchors through the gateway's chain-sdk interface. The SDK still verifies the preimage and
/// `payload_hash`; this endpoint is not a trust authority.
pub async fn list_key_encryption_anchors(
    State(state): State<HttpState>,
    Path(address): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let address = address.trim().to_ascii_lowercase();
    let purpose = query
        .get("purpose")
        .map(String::as_str)
        .unwrap_or("key-encryption");
    if purpose != "key-encryption" {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "unsupported_purpose".into(),
                detail: Some("only key-encryption is supported".into()),
            }),
        ));
    }
    let Some(client) = state.anchor_client.as_ref() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "anchor_source_unavailable".into(),
                detail: Some("M3 requires chain_anchor".into()),
            }),
        ));
    };
    // Public discovery must not become a full enumeration of the anchor store. Production
    // gateways query chain-owner by subject; the injected anchor source is the test/offline path.
    let anchors = if state.config.chain_anchor.enabled
        && !state.config.chain_anchor.endpoint.trim().is_empty()
    {
        let url = format!(
            "{}/anchors",
            state.config.chain_anchor.endpoint.trim_end_matches('/')
        );
        let response = reqwest::Client::new()
            .get(url)
            .query(&[
                ("anchor_type", "KeyEncryption"),
                ("subject", address.as_str()),
            ])
            .send()
            .await
            .map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    Json(ErrorResponse {
                        error: "anchor_read_failed".to_string(),
                        detail: Some(error.to_string()),
                    }),
                )
            })?;
        if !response.status().is_success() {
            return Err((
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse {
                    error: "anchor_read_failed".to_string(),
                    detail: Some(format!("chain-owner status {}", response.status())),
                }),
            ));
        }
        response
            .json::<Vec<PublicKeyAnchor>>()
            .await
            .map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    Json(ErrorResponse {
                        error: "anchor_read_failed".to_string(),
                        detail: Some(error.to_string()),
                    }),
                )
            })?
    } else {
        client
            .list_anchors(Some(chain_sdk::AnchorType::KeyEncryption), None)
            .await
            .map_err(map_anchor_error)?
            .into_iter()
            .map(|anchor| PublicKeyAnchor {
                anchor_id: anchor.anchor_id,
                anchor_type: anchor.anchor_type,
                issuer_did: anchor.issuer_did,
                payload_hash: anchor.payload_hash,
                revoked: anchor.revoked,
                created_at: anchor.created_at,
                valid_until: anchor.valid_until,
                subject: anchor.subject,
                public_payload: anchor.public_payload,
            })
            .collect()
    };
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let matching: Vec<Value> = anchors
        .into_iter()
        .filter(|anchor| {
            matches!(
                anchor.subject.as_ref(),
                Some(chain_sdk::AnchorSubject::Email(email)) if email.eq_ignore_ascii_case(&address)
            )
        })
        // The public discovery surface returns only current, usable keys. Historical/revoked
        // anchors remain reachable by anchor id through the public by-id endpoint.
        .filter(|anchor| !anchor.revoked && (anchor.valid_until == 0 || anchor.valid_until > now))
        .map(|anchor| {
            let mut public_payload = serde_json::Map::new();
            if let Some(serde_json::Value::Object(payload)) = anchor.public_payload.as_ref() {
                for key in ["did", "enc_pub_b64"] {
                    if let Some(value) = payload.get(key) {
                        public_payload.insert(key.to_string(), value.clone());
                    }
                }
            }
            serde_json::json!({
                "anchor_id": anchor.anchor_id,
                "anchor_type": anchor.anchor_type,
                "issuer_did": anchor.issuer_did,
                "payload_hash": anchor.payload_hash,
                "revoked": anchor.revoked,
                "created_at": anchor.created_at,
                "valid_until": anchor.valid_until,
                "subject": anchor.subject,
                "public_payload": serde_json::Value::Object(public_payload),
            })
        })
        .collect();
    Ok(Json(
        serde_json::json!({ "address": address, "keys": matching }),
    ))
}

/// `POST /api/v1/did/key-encryption/revoke` — revoke one address-scoped KeyEncryption anchor.
pub async fn revoke_key_encryption(
    State(state): State<HttpState>,
    Extension(principal): Extension<ApiKeyRecord>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let anchor_id = body
        .get("anchor_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if anchor_id.is_empty() {
        return Err(publish_error(
            StatusCode::BAD_REQUEST,
            "anchor_id_required",
            "anchor_id is required",
        ));
    }
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(publish_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "M3 requires a chain_anchor source",
        ));
    };
    let anchor = client
        .get_anchor(&anchor_id)
        .await
        .map_err(map_anchor_error)?;
    if anchor.anchor_type != chain_sdk::AnchorType::KeyEncryption {
        return Err(publish_error(
            StatusCode::BAD_REQUEST,
            "anchor_type_mismatch",
            "this endpoint revokes KeyEncryption anchors only",
        ));
    }
    let subject_address = match anchor.subject.as_ref() {
        Some(chain_sdk::AnchorSubject::Email(address)) => address.to_ascii_lowercase(),
        _ => String::new(),
    };
    if principal.email_address.is_empty()
        || subject_address != principal.email_address.to_ascii_lowercase()
    {
        return Err(publish_error(
            StatusCode::FORBIDDEN,
            "address_scope_mismatch",
            "the authenticated address does not own this anchor",
        ));
    }
    client.revoke_anchor(&anchor_id).await.map_err(|error| {
        publish_error(
            StatusCode::BAD_GATEWAY,
            "key_encryption_revoke_failed",
            &error.to_string(),
        )
    })?;
    Ok(Json(serde_json::json!({
        "anchor_id": anchor_id,
        "revoked": true,
    })))
}

/// `POST /api/v1/did/key-encryption` — publish a KeyEncryption anchor for the authenticated
/// address. The request is authorized by the address-scoped auth layer; the body additionally
/// carries the primary mail-signing DID's proof over the publish preimage (Q5).
pub async fn publish_key_encryption(
    State(state): State<HttpState>,
    Extension(principal): Extension<ApiKeyRecord>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let did = body
        .get("did")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let address = body
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let enc_pub_b64 = body
        .get("enc_pub_b64")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let proof = body
        .get("proof")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let ts = body.get("ts").and_then(Value::as_i64).unwrap_or(0);
    let old_anchor_id = body
        .get("old_anchor_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if did.is_empty() || address.is_empty() || enc_pub_b64.is_empty() || proof.is_empty() || ts == 0
    {
        return Err(publish_error(
            StatusCode::BAD_REQUEST,
            "key_encryption_publish_required",
            "did, address, enc_pub_b64, proof and ts are required",
        ));
    }
    if principal.email_address.is_empty() || principal.email_address.to_lowercase() != address {
        return Err(publish_error(
            StatusCode::FORBIDDEN,
            "address_scope_mismatch",
            "the authenticated address does not match the request address",
        ));
    }
    let enc = aimail_protocol::mail::base64url_decode(&enc_pub_b64).ok_or_else(|| {
        publish_error(
            StatusCode::BAD_REQUEST,
            "invalid_enc_pub",
            "enc_pub_b64 is not base64url",
        )
    })?;
    if enc.len() != 32 {
        return Err(publish_error(
            StatusCode::BAD_REQUEST,
            "invalid_enc_pub",
            "an X25519 public key must be 32 bytes",
        ));
    }
    let now = now_unix();
    if now.abs_diff(ts.unsigned_abs()) > 300 {
        return Err(publish_error(
            StatusCode::BAD_REQUEST,
            "proof_timestamp_out_of_window",
            "the publish proof timestamp is outside the window",
        ));
    }
    let signature = aimail_protocol::mail::base64url_decode(&proof).ok_or_else(|| {
        publish_error(
            StatusCode::BAD_REQUEST,
            "invalid_proof",
            "proof is not base64url",
        )
    })?;
    let preimage =
        aimail_protocol::anchor::key_encryption_publish_preimage(&address, &enc_pub_b64, ts, &did)
            .map_err(|error| {
                publish_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_publish_preimage",
                    &error.to_string(),
                )
            })?;
    if !chain_sdk::verify_did_key_signature(&did, &preimage, &signature) {
        return Err(publish_error(
            StatusCode::UNAUTHORIZED,
            "key_encryption_proof_invalid",
            "the mail-signing DID proof does not verify",
        ));
    }
    let binding = state
        .factories
        .email
        .env_factory
        .db
        .get_did_binding_purpose(&did, &address)
        .await
        .map_err(|error| {
            publish_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                &error.to_string(),
            )
        })?;
    if binding.as_ref().map(|(purpose, _)| purpose.as_str()) != Some("mail-signing") {
        return Err(publish_error(
            StatusCode::UNAUTHORIZED,
            "key_encryption_did_unbound",
            "the signing DID is not the address's mail-signing binding",
        ));
    }
    let Some(client) = state.anchor_client.as_ref() else {
        return Err(publish_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "anchor_source_unavailable",
            "M3 requires a chain_anchor source",
        ));
    };
    let issuer = client.participant_did().to_string();
    let payload_hash = aimail_protocol::anchor::payload_hash(
        &aimail_protocol::anchor::key_encryption_preimage(&did, &address, &issuer, &enc_pub_b64)
            .map_err(|error| {
                publish_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_publish_preimage",
                    &error.to_string(),
                )
            })?,
    );
    let valid_until = now + 365 * 24 * 60 * 60;
    let anchor_id = client
        .create_anchor(
            chain_sdk::AnchorType::KeyEncryption,
            &payload_hash,
            valid_until,
            chain_sdk::AnchorCreateOptions {
                subject: Some(chain_sdk::AnchorSubject::Email(address.clone())),
                public_payload: Some(serde_json::json!({"enc_pub_b64": enc_pub_b64, "did": did})),
                service_id: None,
            },
        )
        .await
        .map_err(|error| {
            publish_error(
                StatusCode::BAD_GATEWAY,
                "key_encryption_anchor_failed",
                &error.to_string(),
            )
        })?;
    let revoked_anchor_id = if old_anchor_id.is_empty() {
        None
    } else {
        let old = client
            .get_anchor(&old_anchor_id)
            .await
            .map_err(map_anchor_error)?;
        if old.anchor_type != chain_sdk::AnchorType::KeyEncryption {
            return Err(publish_error(
                StatusCode::BAD_REQUEST,
                "anchor_type_mismatch",
                "old_anchor_id must reference a KeyEncryption anchor",
            ));
        }
        let old_address = match old.subject.as_ref() {
            Some(chain_sdk::AnchorSubject::Email(address)) => address.to_ascii_lowercase(),
            _ => String::new(),
        };
        if old_address != address {
            return Err(publish_error(
                StatusCode::BAD_REQUEST,
                "old_anchor_address_mismatch",
                "old_anchor_id does not belong to this address",
            ));
        }
        client
            .revoke_anchor(&old_anchor_id)
            .await
            .map_err(|error| {
                publish_error(
                    StatusCode::BAD_GATEWAY,
                    "key_encryption_revoke_failed",
                    &error.to_string(),
                )
            })?;
        Some(old_anchor_id)
    };
    Ok(Json(serde_json::json!({
        "anchor_id": anchor_id,
        "payload_hash": payload_hash,
        "issuer_did": issuer,
        "revoked_anchor_id": revoked_anchor_id,
    })))
}

fn publish_error(
    status: StatusCode,
    code: &str,
    detail: &str,
) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: code.to_string(),
            detail: Some(detail.to_string()),
        }),
    )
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
    use chain_sdk::{AnchorProof, AnchorRecord, AnchorType, AttestedAnchor, ChainSdkError};

    struct FakeSource;

    #[async_trait]
    impl crate::core::anchor::AnchorSource for FakeSource {
        fn participant_did(&self) -> &str {
            "did:web:gw.example"
        }

        async fn create_anchor(
            &self,
            _anchor_type: chain_sdk::AnchorType,
            _payload_hash: &str,
            _valid_until: u64,
            _options: chain_sdk::AnchorCreateOptions,
        ) -> Result<String, ChainSdkError> {
            Ok("anchor:fake".into())
        }

        async fn get_anchor(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError> {
            Ok(AnchorRecord {
                anchor_id: anchor_id.into(),
                anchor_type: AnchorType::KeyEncryption,
                submitter_id: 7,
                issuer_did: "did:web:gw.example".into(),
                delegated_by_did: None,
                payload_hash: "blake2b:aa".into(),
                revoked: false,
                created_at: 1,
                valid_until: 0,
                subject: None,
                public_payload: None,
                service_id: None,
            })
        }

        async fn get_anchor_attested(
            &self,
            anchor_id: &str,
            nonce: &str,
        ) -> Result<AttestedAnchor, ChainSdkError> {
            Ok(AttestedAnchor {
                anchor_json: format!("{{\"anchor_id\":\"{anchor_id}\"}}"),
                proof: AnchorProof {
                    version: 1,
                    nonce: nonce.into(),
                    attested_at: 1,
                    signer: "did:key:z6MkFake".into(),
                    signature: "00".into(),
                },
            })
        }
    }

    #[tokio::test]
    async fn proxy_scan_returns_the_record_shape_and_passes_attested_proof() {
        let record = read_anchor(&FakeSource, "a1", None).await.unwrap();
        assert_eq!(record["anchor_type"], "KeyEncryption");
        assert_eq!(record["valid_until"], Value::Null);
        let attested = read_anchor(&FakeSource, "a1", Some("bm9uY2U"))
            .await
            .unwrap();
        assert_eq!(attested["proof"]["nonce"], "bm9uY2U");
        assert_eq!(attested["anchor_json"], "{\"anchor_id\":\"a1\"}");
    }

    #[tokio::test]
    async fn anchor_not_found_maps_to_404_with_code() {
        struct Missing;
        #[async_trait]
        impl crate::core::anchor::AnchorSource for Missing {
            fn participant_did(&self) -> &str {
                "did:web:gw.example"
            }

            async fn create_anchor(
                &self,
                _anchor_type: chain_sdk::AnchorType,
                _payload_hash: &str,
                _valid_until: u64,
                _options: chain_sdk::AnchorCreateOptions,
            ) -> Result<String, ChainSdkError> {
                Ok("anchor:fake".into())
            }

            async fn get_anchor(&self, id: &str) -> Result<AnchorRecord, ChainSdkError> {
                Err(ChainSdkError::AnchorNotFound(id.into()))
            }
            async fn get_anchor_attested(
                &self,
                id: &str,
                _nonce: &str,
            ) -> Result<AttestedAnchor, ChainSdkError> {
                Err(ChainSdkError::AnchorNotFound(id.into()))
            }
        }
        let error = read_anchor(&Missing, "a1", None).await.unwrap_err();
        assert_eq!(error.0, StatusCode::NOT_FOUND);
        assert_eq!(error.1.error, "anchor_not_found");
    }
}
