//! Read-only anchor proxy. The SDK decides everything; this endpoint only serves the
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
    let Some(client) = &state.anchor_client else {
        return Err(anchor_source_unavailable());
    };
    read_anchor(
        client.as_ref(),
        anchor_id,
        query.get("nonce").map(String::as_str),
    )
    .await
}

fn anchor_source_unavailable() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorResponse {
            error: "anchor_source_unavailable".to_string(),
            detail: Some("M3 requires chain_anchor; the legacy local anchor table is gone".into()),
        }),
    )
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

/// `GET /api/v1/did/anchor/email/:email?nonce=...` — the active EmailBinding anchor v2 for
/// one address, returned as a chain-owner `AttestedAnchor`.
///
/// The caller verifies the AnchorProof, lifecycle, EmailBinding v2 claim and
/// `keyAgreementPublicKey` itself. This endpoint is a discovery proxy only; it returns the
/// newest live EmailBinding anchor for the normalized email subject.
pub async fn get_email_binding_anchor(
    State(state): State<HttpState>,
    Path(email): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let email = email.trim().to_ascii_lowercase();
    if email.is_empty() || email.contains('/') || email.chars().any(char::is_whitespace) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_email".to_string(),
                detail: Some("email must be one bare addr-spec".to_string()),
            }),
        ));
    }
    let nonce = query
        .get("nonce")
        .map(String::as_str)
        .map(str::trim)
        .filter(|nonce| !nonce.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "nonce_required".to_string(),
                    detail: Some("a fresh nonce is required for an attested anchor lookup".into()),
                }),
            )
        })?;
    let Some(client) = &state.anchor_client else {
        return Err(anchor_source_unavailable());
    };
    read_email_binding_anchor(client.as_ref(), &email, nonce)
        .await
        .map(Json)
}

async fn read_email_binding_anchor(
    client: &dyn crate::core::anchor::AnchorSource,
    email: &str,
    nonce: &str,
) -> Result<Value, (StatusCode, Json<ErrorResponse>)> {
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let summaries = client
        .list_anchors_by_subject(email, Some(chain_sdk::AnchorType::EmailBinding))
        .await
        .map_err(map_anchor_error)?;
    let mut candidates: Vec<_> = summaries
        .into_iter()
        .filter(|summary| {
            summary.anchor_type == chain_sdk::AnchorType::EmailBinding
                && !summary.revoked
                && (summary.valid_until == 0 || summary.valid_until > now)
                && matches!(
                    summary.subject.as_ref(),
                    Some(chain_sdk::AnchorSubject::Email(candidate))
                        if candidate.eq_ignore_ascii_case(email)
                )
        })
        .collect();
    candidates.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| right.anchor_id.cmp(&left.anchor_id))
    });
    let Some(candidate) = candidates.first() else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "email_binding_not_found".to_string(),
                detail: Some(format!("no active EmailBinding anchor for {email}")),
            }),
        ));
    };
    let attested = client
        .get_anchor_attested(&candidate.anchor_id, nonce)
        .await
        .map_err(map_anchor_error)?;
    serde_json::to_value(&attested).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "serialization error".to_string(),
                detail: Some(error.to_string()),
            }),
        )
    })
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
    use chain_sdk::{
        AnchorProof, AnchorRecord, AnchorSubject, AnchorSummary, AnchorType, AttestedAnchor,
        ChainSdkError,
    };

    struct FakeSource {
        records: Vec<AnchorRecord>,
    }

    fn record(anchor_id: &str, created_at: u64) -> AnchorRecord {
        AnchorRecord {
            anchor_id: anchor_id.into(),
            anchor_type: AnchorType::EmailBinding,
            submitter_id: 7,
            issuer_did: "did:web:gw.example".into(),
            delegated_by_did: None,
            payload_hash: "blake2b:aa".into(),
            revoked: false,
            created_at,
            valid_until: 0,
            subject: Some(AnchorSubject::Email("alice@example.com".into())),
            public_payload: Some(serde_json::json!({
                "did": "did:key:z6MkAlice",
                "keyAgreementPublicKey": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
            })),
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        }
    }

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
            self.records
                .iter()
                .find(|record| record.anchor_id == anchor_id)
                .cloned()
                .ok_or_else(|| ChainSdkError::AnchorNotFound(anchor_id.into()))
        }

        async fn get_anchor_attested(
            &self,
            anchor_id: &str,
            nonce: &str,
        ) -> Result<AttestedAnchor, ChainSdkError> {
            let record = self.get_anchor(anchor_id).await?;
            Ok(AttestedAnchor {
                anchor_json: serde_json::to_string(&record).unwrap(),
                proof: AnchorProof {
                    version: 1,
                    nonce: nonce.into(),
                    attested_at: 1,
                    signer: "did:key:z6MkFake".into(),
                    signature: "00".into(),
                },
            })
        }

        async fn list_anchors_by_subject(
            &self,
            subject: &str,
            anchor_type: Option<AnchorType>,
        ) -> Result<Vec<AnchorSummary>, ChainSdkError> {
            Ok(self
                .records
                .iter()
                .filter(|record| {
                    anchor_type
                        .as_ref()
                        .is_none_or(|kind| &record.anchor_type == kind)
                        && matches!(
                            record.subject.as_ref(),
                            Some(AnchorSubject::Email(email)) if email.eq_ignore_ascii_case(subject)
                        )
                })
                .map(|record| AnchorSummary {
                    anchor_id: record.anchor_id.clone(),
                    anchor_type: record.anchor_type.clone(),
                    issuer_did: record.issuer_did.clone(),
                    payload_hash: record.payload_hash.clone(),
                    revoked: record.revoked,
                    created_at: record.created_at,
                    valid_until: record.valid_until,
                    subject: record.subject.clone(),
                    public_payload: record.public_payload.clone(),
                })
                .collect())
        }
    }

    #[tokio::test]
    async fn proxy_scan_returns_the_record_shape_and_passes_attested_proof() {
        let source = FakeSource {
            records: vec![record("a1", 1)],
        };
        let plain = read_anchor(&source, "a1", None).await.unwrap();
        assert_eq!(plain["anchor_type"], "EmailBinding");
        assert_eq!(plain["valid_until"], Value::Null);
        let attested = read_anchor(&source, "a1", Some("bm9uY2U")).await.unwrap();
        assert_eq!(attested["proof"]["nonce"], "bm9uY2U");
        assert!(attested["anchor_json"].as_str().unwrap().contains("a1"));
    }

    #[tokio::test]
    async fn anchor_not_found_maps_to_404_with_code() {
        let source = FakeSource { records: vec![] };
        let error = read_anchor(&source, "a1", None).await.unwrap_err();
        assert_eq!(error.0, StatusCode::NOT_FOUND);
        assert_eq!(error.1.error, "anchor_not_found");
    }

    #[tokio::test]
    async fn email_lookup_returns_the_newest_active_anchor() {
        let mut other = record("old", 10);
        other.subject = Some(AnchorSubject::Email("other@example.com".into()));
        let source = FakeSource {
            records: vec![record("first", 10), other, record("newest", 20)],
        };
        let found = read_email_binding_anchor(&source, "alice@example.com", "bm9uY2U")
            .await
            .unwrap();
        assert_eq!(found["proof"]["nonce"], "bm9uY2U");
        assert!(found["anchor_json"].as_str().unwrap().contains("newest"));
    }

    #[tokio::test]
    async fn email_lookup_reports_missing_active_binding() {
        let source = FakeSource { records: vec![] };
        let error = read_email_binding_anchor(&source, "alice@example.com", "nm")
            .await
            .unwrap_err();
        assert_eq!(error.0, StatusCode::NOT_FOUND);
        assert_eq!(error.1.error, "email_binding_not_found");
    }
}
