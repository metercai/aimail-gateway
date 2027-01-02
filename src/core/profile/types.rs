//! Frozen 04 Profile-scoped Gateway API types.
//!
//! The did-sdk/chain-sdk pins provide HostProof, HostLifecycleStatus, HostRetirementAttestation,
//! HostKeyBinding/HostExecutionProof, HostBindingClaims and GatewayAddressEvidence. The B3
//! ClientHostBinding/HostSession wire types are not present in those SDKs and are kept here as
//! closed Gateway-local types.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::core::api::types::ErrorResponse;
use chain_sdk::did_sdk::host::{HostExecutionProof, HostKeyBinding};

pub const CLIENT_HOST_BINDING_PROFILE: &str = "aimail.client-host-binding/v1";
pub const HOST_SESSION_PROFILE: &str = "aimail.host-session/v1";
pub const GATEWAY_CLIENT_PURPOSE: &str = "aimail.gateway-internal-client/v1";
pub const CLIENT_HOST_BINDING_ID_DOMAIN: &str = "aimail.client-host-binding.id/v1";
pub const HOST_SESSION_ID_DOMAIN: &str = "aimail.host-session.id/v1";
pub const CLIENT_KEY_PROOF_DOMAIN: &str = "aimail.client-host-binding.client-proof/v1";
pub const HOST_SESSION_REQUEST_DOMAIN: &str = "aimail.host-session.request/v1";
pub const CLIENT_HOST_BINDING_ISSUE_PURPOSE: &str = "aimail.client-host-binding.issue/v1";
pub const CLIENT_HOST_BINDING_REVOKE_PURPOSE: &str = "aimail.client-host-binding.revoke/v1";
pub const HOST_SESSION_ISSUE_PURPOSE: &str = "aimail.host-session.issue/v1";
pub const HOST_SESSION_REVOKE_PURPOSE: &str = "aimail.host-session.revoke/v1";
pub const ADDRESS_EVIDENCE_PURPOSE: &str = "aimail.address-evidence.issue/v1";
pub const HOST_SESSION_MAX_TTL_SECS: u64 = 600;
pub const HOST_SESSION_MIN_TTL_SECS: u64 = 60;
pub const HOST_SESSION_DEFAULT_TTL_SECS: u64 = 300;
pub const CLIENT_BINDING_MAX_VALIDITY_SECS: u64 = 365 * 24 * 60 * 60;
pub const SUBJECT_PROOF_MAX_SKEW_SECS: u64 = 120;
pub const SUBJECT_NONCE_RETENTION_SECS: u64 = 600;

pub const CLIENT_SCOPES: &[&str] = &[
    "mail.read",
    "mail.pull",
    "mail.ack",
    "mail.send",
    "membership.read",
    "membership.write",
    "did.manage",
    "session.delegate",
    "contacts.read",
    "contacts.write",
    "agent_state.read",
    "agent_state.write",
    "whitelists.read",
    "whitelists.write",
];

#[derive(Debug, Clone)]
pub struct ProfileError {
    pub status: StatusCode,
    pub code: String,
    pub detail: Option<String>,
}

impl ProfileError {
    pub fn new(status: StatusCode, code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            detail: Some(detail.into()),
        }
    }

    pub fn from_code(code: impl Into<String>) -> Self {
        let code = code.into();
        let (status, detail) = match code.as_str() {
            "invalid_request" | "invalid_mailbox_request" => (StatusCode::BAD_REQUEST, None),
            "host_proof_required"
            | "host_proof_invalid"
            | "host_proof_stale"
            | "host_session_required"
            | "host_session_invalid"
            | "host_session_expired"
            | "subject_proof_required"
            | "subject_proof_invalid"
            | "subject_proof_stale"
            | "legacy_client_auth_retired" => (StatusCode::UNAUTHORIZED, None),
            "host_not_current"
            | "host_owner_mismatch"
            | "host_session_scope_denied"
            | "host_session_revoked"
            | "client_host_binding_revoked"
            | "legacy_api_key_forbidden"
            | "legacy_client_auth_forbidden"
            | "address_not_owned"
            | "owner_bound_requires_host_session"
            | "address_scope_internal_forbidden"
            | "service_not_allowed" => (StatusCode::FORBIDDEN, None),
            "client_host_binding_not_found"
            | "host_session_not_found"
            | "address_not_found"
            | "host_retirement_not_found"
            | "host_claim_not_found" => (StatusCode::NOT_FOUND, None),
            "host_retirement_version_conflict"
            | "host_lifecycle_mismatch"
            | "host_proof_replayed"
            | "subject_proof_replayed"
            | "authority_key_retired"
            | "authority_key_role_conflict"
            | "service_not_current"
            | "client_host_binding_already_active"
            | "address_already_bound"
            | "address_has_active_host_binding"
            | "address_binding_not_current"
            | "email_binding_not_current"
            | "address_not_external"
            | "host_cleanup_blocked"
            | "retired_without_attestation_assets_present"
            | "mailbox_reset_required"
            | "mailbox_cleanup_incomplete"
            | "mailbox_generation_conflict"
            | "mailbox_reset_not_required"
            | "mailbox_already_provisioned"
            | "mailbox_generation_mismatch" => (StatusCode::CONFLICT, None),
            "host_retired"
            | "mailbox_quarantined"
            | "legacy_host_currentness_retired"
            | "legacy_profile_host_route_retired"
            | "legacy_internal_address_flow_retired"
            | "legacy_client_rebind_retired" => (StatusCode::GONE, None),
            "invalid_host_retirement_attestation"
            | "invalid_host_lifecycle"
            | "invalid_client_host_binding"
            | "invalid_host_session"
            | "invalid_address_evidence" => (StatusCode::UNPROCESSABLE_ENTITY, None),
            "host_lifecycle_proof_invalid" | "anchor_attestation_invalid" => {
                (StatusCode::BAD_GATEWAY, None)
            }
            "chain_owner_attestation_roots_unavailable"
            | "host_lifecycle_unavailable"
            | "gateway_authority_registry_unavailable"
            | "chain_owner_anchor_proof_roots_unavailable"
            | "anchor_attestation_unavailable"
            | "address_evidence_unavailable"
            | "anchor_revoke_unavailable"
            | "gateway_busy"
            | "gateway_issuer_unavailable" => (StatusCode::SERVICE_UNAVAILABLE, None),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, None),
        };
        Self {
            status,
            code,
            detail,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code)
    }
}

impl IntoResponse for ProfileError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorResponse {
                error: self.code,
                detail: self.detail,
            }),
        )
            .into_response()
    }
}

impl From<crate::core::errors::AppError> for ProfileError {
    fn from(error: crate::core::errors::AppError) -> Self {
        use crate::core::errors::AppError as E;
        let message = error.to_string();
        match error {
            E::Conflict(code) | E::NotFound(code) => {
                let mut err = ProfileError::from_code(code.clone());
                if err.code == "internal_error" {
                    // Preserve the existing stable service code when it is known.
                    err.code = code;
                    err.status = StatusCode::CONFLICT;
                }
                err.detail = Some(message);
                err
            }
            E::Forbidden(detail) => {
                ProfileError::from_code("host_owner_mismatch").with_detail(detail)
            }
            E::Config(detail) => {
                ProfileError::from_code("gateway_issuer_unavailable").with_detail(detail)
            }
            other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
        }
    }
}

/// Optional request field that must be omitted when absent; explicit JSON null is rejected.
fn deserialize_optional_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = Option::<T>::deserialize(deserializer)?;
    if value.is_none() {
        return Err(serde::de::Error::custom(
            "optional field must be omitted, not null",
        ));
    }
    Ok(value)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHostBindingIssueRequest {
    pub client_did: String,
    pub purpose: String,
    pub scopes: Vec<String>,
    pub valid_until: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_present"
    )]
    pub client_key_proof: Option<String>,
    pub host_key_binding: HostKeyBinding,
    pub host_execution_proof: HostExecutionProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHostBindingRevokeRequest {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_present"
    )]
    pub reason: Option<String>,
    pub host_key_binding: HostKeyBinding,
    pub host_execution_proof: HostExecutionProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSessionIssueRequest {
    pub client_host_binding_id: String,
    pub subject_did: String,
    pub scopes: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_present"
    )]
    pub ttl_secs: Option<u64>,
    pub host_key_binding: HostKeyBinding,
    pub host_execution_proof: HostExecutionProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSessionRefreshRequest {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_present"
    )]
    pub scopes: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_present"
    )]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSessionRevokeRequest {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_present"
    )]
    pub reason: Option<String>,
    pub host_key_binding: HostKeyBinding,
    pub host_execution_proof: HostExecutionProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayAddressEvidenceRequest {
    pub address: String,
    pub address_host_binding_hash: String,
    pub email_binding_anchor_id: String,
    pub email_binding_vc_hash: String,
    pub nonce: String,
    pub host_key_binding: HostKeyBinding,
    pub host_execution_proof: HostExecutionProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHostBinding {
    pub profile: String,
    pub binding_id: String,
    pub gateway_service_id: String,
    pub issuer: String,
    pub client_did: String,
    pub owner_host_id: String,
    pub host_key_binding_hash: String,
    pub hia_id: String,
    pub purpose: String,
    pub scopes: Vec<String>,
    pub nonce: String,
    pub issued_at: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub state: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSession {
    pub profile: String,
    pub session_id: String,
    pub gateway_service_id: String,
    pub issuer: String,
    pub subject_did: String,
    pub owner_host_id: String,
    pub client_host_binding_id: String,
    pub host_key_binding_hash: String,
    pub hia_id: String,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub state: String,
    pub signature: String,
}

impl ClientHostBinding {
    pub fn unsigned_value(&self) -> Result<Value, ProfileError> {
        let mut value = serde_json::to_value(self)
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
        if let Some(obj) = value.as_object_mut() {
            obj.remove("signature");
        }
        Ok(value)
    }

    pub fn id_value(&self) -> Result<Value, ProfileError> {
        let mut value = self.unsigned_value()?;
        if let Some(obj) = value.as_object_mut() {
            obj.remove("binding_id");
        }
        Ok(value)
    }

    pub fn verify_signature(&self) -> Result<(), ProfileError> {
        let input = signing_input(CLIENT_HOST_BINDING_PROFILE, &self.unsigned_value()?)?;
        verify_did_key_signature(&self.issuer, &input, &self.signature)
            .map_err(|e| ProfileError::from_code("invalid_client_host_binding").with_detail(e))
    }
}

impl HostSession {
    pub fn unsigned_value(&self) -> Result<Value, ProfileError> {
        let mut value = serde_json::to_value(self)
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
        if let Some(obj) = value.as_object_mut() {
            obj.remove("signature");
        }
        Ok(value)
    }

    pub fn id_value(&self) -> Result<Value, ProfileError> {
        let mut value = self.unsigned_value()?;
        if let Some(obj) = value.as_object_mut() {
            obj.remove("session_id");
        }
        Ok(value)
    }

    pub fn verify_signature(&self) -> Result<(), ProfileError> {
        let input = signing_input(HOST_SESSION_PROFILE, &self.unsigned_value()?)?;
        verify_did_key_signature(&self.issuer, &input, &self.signature)
            .map_err(|e| ProfileError::from_code("invalid_host_session").with_detail(e))
    }
}

pub fn signing_input(domain: &str, value: &Value) -> Result<Vec<u8>, ProfileError> {
    if domain.is_empty() || domain.contains('\0') || domain.contains('\n') {
        return Err(
            ProfileError::from_code("invalid_request").with_detail("invalid signing domain")
        );
    }
    let canonical = did_sdk::keyvault_core::sd::canonical_json(value);
    let mut bytes = Vec::with_capacity(domain.len() + 1 + canonical.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(canonical.as_bytes());
    Ok(bytes)
}

pub fn content_digest(domain: &str, value: &Value) -> Result<String, ProfileError> {
    let input = signing_input(domain, value)?;
    let digest = did_sdk::keyvault_core::crypto::blake2::blake2b256(&input);
    Ok(format!("blake2b:{}", hex::encode(digest)))
}

pub fn validate_hex(value: &str, len: usize, code: &str) -> Result<(), ProfileError> {
    if value.len() != len
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProfileError::from_code(code)
            .with_detail(format!("expected {len} lowercase hex characters")));
    }
    Ok(())
}

pub fn verify_did_key_signature(
    did: &str,
    input: &[u8],
    signature_hex: &str,
) -> Result<(), String> {
    validate_hex(signature_hex, 128, "invalid_request").map_err(|e| e.detail.unwrap_or(e.code))?;
    let signature = hex::decode(signature_hex).map_err(|e| e.to_string())?;
    if !chain_sdk::verify_did_key_signature(did, input, &signature) {
        return Err("signature does not verify".into());
    }
    Ok(())
}

pub fn validate_scopes(scopes: &[String]) -> Result<(), ProfileError> {
    if scopes.is_empty() {
        return Err(ProfileError::from_code("invalid_client_host_binding")
            .with_detail("scopes must be non-empty"));
    }
    let mut seen = std::collections::HashSet::new();
    for scope in scopes {
        if !CLIENT_SCOPES.contains(&scope.as_str()) {
            return Err(ProfileError::from_code("invalid_client_host_binding")
                .with_detail(format!("unknown scope: {scope}")));
        }
        if !seen.insert(scope.clone()) {
            return Err(ProfileError::from_code("invalid_client_host_binding")
                .with_detail(format!("duplicate scope: {scope}")));
        }
    }
    Ok(())
}

pub fn validate_scope_subset(scopes: &[String], binding: &[String]) -> Result<(), ProfileError> {
    if scopes.is_empty() {
        return Err(ProfileError::from_code("host_session_scope_denied")
            .with_detail("session scopes must be non-empty"));
    }
    let mut seen = std::collections::HashSet::new();
    for scope in scopes {
        if !seen.insert(scope.clone()) {
            return Err(ProfileError::from_code("invalid_host_session")
                .with_detail("duplicate session scope"));
        }
        if !binding.iter().any(|b| b == scope) {
            return Err(
                ProfileError::from_code("host_session_scope_denied").with_detail(format!(
                    "scope {scope} is not granted by the client binding"
                )),
            );
        }
    }
    Ok(())
}

pub fn validate_ttl(ttl: Option<u64>) -> Result<u64, ProfileError> {
    let ttl = ttl.unwrap_or(HOST_SESSION_DEFAULT_TTL_SECS);
    if !(HOST_SESSION_MIN_TTL_SECS..=HOST_SESSION_MAX_TTL_SECS).contains(&ttl) {
        return Err(ProfileError::from_code("invalid_host_session")
            .with_detail("ttl_secs must be in 60..=600"));
    }
    Ok(ttl)
}
