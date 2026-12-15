//! Read-only anchor proxy (M2.5). The SDK decides everything; this endpoint only serves the
//! record the gateway anchored at issuance. No hashes are computed here.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde_json::Value;

use crate::core::api::types::{ErrorResponse, HttpState};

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
    if let Some(client) = &state.anchor_client {
        return read_anchor(client.as_ref(), anchor_id, query.get("nonce").map(String::as_str)).await;
    }
    if state.config.m3.fresh_install {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "anchor_source_unavailable".to_string(),
                detail: Some("M3 fresh install requires chain_anchor".into()),
            }),
        ));
    }

    let row = state
        .factories
        .email
        .env_factory
        .db
        .get_did_anchor(anchor_id)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "database error".to_string(),
                    detail: Some(error.to_string()),
                }),
            )
        })?;
    match row {
        Some(anchor) => Ok(Json(serde_json::json!({
            "anchor_id": anchor.anchor_id,
            "anchor_type": anchor.anchor_type,
            "issuer_did": anchor.issuer_did,
            "payload_hash": anchor.payload_hash,
            "revoked": anchor.revoked,
            "valid_until": anchor.valid_until,
        }))),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "anchor_not_found".to_string(),
                detail: None,
            }),
        )),
    }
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
        return serde_json::to_value(&attested)
            .map(Json)
            .map_err(|error| {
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
        let attested = read_anchor(&FakeSource, "a1", Some("bm9uY2U")).await.unwrap();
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
