//! Read-only anchor proxy (M2.5). The SDK decides everything; this endpoint only serves the
//! record the gateway anchored at issuance. No hashes are computed here.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde_json::Value;

use crate::core::api::types::{ErrorResponse, HttpState};

/// `GET /api/v1/did/anchor/:anchor_id`
pub async fn get_did_anchor(
    State(state): State<HttpState>,
    Path(anchor_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let row = state
        .factories
        .email
        .env_factory
        .db
        .get_did_anchor(anchor_id.trim())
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
