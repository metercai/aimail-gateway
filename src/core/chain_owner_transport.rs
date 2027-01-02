//! Strict HTTP transport for Gateway -> chain-owner calls.
//!
//! `ProfileHostClient` and this raw reader are both built from the same validated
//! `ProfileHostTransportConfig`: pinned TLS roots for HTTPS, authenticated literal loopback
//! HTTP, no system/webpki roots, redirects disabled, and bounded timeouts/bodies. Secrets are
//! only ever held inside the strict reqwest client's default headers and are never logged.

use std::sync::Arc;

use chain_sdk::keyvault_core::{KeyId, KeyVault};
use chain_sdk::profile_host::ProfileHostTransportConfig;
use chain_sdk::service_identity::{
    validate_service_role_scope, validate_verification_method, ServiceBindingVerification,
    ServiceIdentity as ChainServiceIdentity, ServiceIdentityRegistry, ServiceIdentityState,
    ServiceRole,
};
use chain_sdk::{
    AnchorCreateOptions, AnchorRecord, AnchorSummary, AnchorType, AttestedAnchor,
    AttestedHostIdentityStatus, AttestedService, AttestedServiceHostBinding, ChainSdkError,
    HostBindingClaims, HostExecutionProof, HostIdentityAnchor, HostIdentityAnchorRegistration,
    PrincipalHostBinding,
};
use reqwest::Url;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Hard bound for every JSON response read by the Gateway's custom chain-owner readers.
pub const MAX_CHAIN_OWNER_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub enum ChainOwnerHttpError {
    NotFound(String),
    Invalid(String),
    Unavailable(String),
}

impl std::fmt::Display for ChainOwnerHttpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(message) | Self::Invalid(message) | Self::Unavailable(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl std::error::Error for ChainOwnerHttpError {}

impl From<ChainOwnerHttpError> for ChainSdkError {
    fn from(error: ChainOwnerHttpError) -> Self {
        match error {
            ChainOwnerHttpError::NotFound(message) => ChainSdkError::AnchorNotFound(message),
            ChainOwnerHttpError::Invalid(message) => ChainSdkError::AttestationInvalid(message),
            ChainOwnerHttpError::Unavailable(message) => ChainSdkError::NetworkError(message),
        }
    }
}

/// Signer used for chain-owner write-request authentication v2. Only chain-account keys are
/// accepted by the SDK signing primitive; no secret material is ever logged here.
#[derive(Clone)]
struct ChainOwnerWriter {
    vault: Arc<dyn KeyVault>,
    chain_account: KeyId,
}

#[derive(Serialize)]
struct CreateAnchorBody<'a> {
    anchor_type: &'a AnchorType,
    payload_hash: &'a str,
    valid_until: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a chain_sdk::AnchorSubject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_payload: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotency_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_host: Option<&'a chain_sdk::HostRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_host_proof: Option<&'a HostExecutionProof>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_host: Option<&'a str>,
}

#[derive(Deserialize)]
struct CreateAnchorResponse {
    anchor_id: String,
}

#[derive(Deserialize)]
struct ServiceHostBindingOfferResponse {
    claims: HostBindingClaims,
}

#[derive(Deserialize)]
struct ServerErrorBody {
    code: String,
    #[serde(default)]
    message: String,
}

/// Raw chain-owner HTTP reader/client over one strict transport client. A writer signer is
/// installed by production anchor wiring; test readers that only fetch data leave it absent.
#[derive(Clone)]
pub struct ChainOwnerHttp {
    endpoint: String,
    http: reqwest::Client,
    writer: Option<ChainOwnerWriter>,
}

impl ChainOwnerHttp {
    pub fn new(
        endpoint: &str,
        transport: ProfileHostTransportConfig,
    ) -> Result<Self, ChainOwnerHttpError> {
        let endpoint = endpoint.trim().trim_end_matches('/').to_string();
        let http = transport
            .build_strict_reqwest_client(&endpoint)
            .map_err(|error| {
                ChainOwnerHttpError::Unavailable(format!("chain-owner transport: {error}"))
            })?;
        Ok(Self {
            endpoint,
            http,
            writer: None,
        })
    }

    /// Install the chain-account request signer used by the strict write transport.
    pub fn with_writer(
        mut self,
        vault: Arc<dyn KeyVault>,
        operator_key: &str,
    ) -> Result<Self, ChainOwnerHttpError> {
        let chain_account = KeyId(operator_key.to_string());
        if chain_account.namespace() != Some(chain_sdk::keyvault_core::KeyNamespace::ChainAccount) {
            return Err(ChainOwnerHttpError::Invalid(
                "chain-owner request signer must be a chain-account KeyId".into(),
            ));
        }
        self.writer = Some(ChainOwnerWriter {
            vault,
            chain_account,
        });
        Ok(self)
    }

    pub(crate) fn url(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Url, ChainOwnerHttpError> {
        let mut url = Url::parse(&self.endpoint).map_err(|error| {
            ChainOwnerHttpError::Unavailable(format!("invalid chain-owner URL: {error}"))
        })?;
        {
            let mut path = url.path_segments_mut().map_err(|()| {
                ChainOwnerHttpError::Invalid("chain-owner base cannot have path".into())
            })?;
            path.pop_if_empty();
            for segment in segments {
                path.push(segment);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (name, value) in query {
                pairs.append_pair(name, value);
            }
        }
        Ok(url)
    }

    /// Development/test-only raw client. Never available to production builds.
    #[cfg(test)]
    pub fn new_unchecked_for_test(
        endpoint: &str,
        timeout_secs: u64,
    ) -> Result<Self, ChainOwnerHttpError> {
        let endpoint = endpoint.trim().trim_end_matches('/').to_string();
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(timeout_secs.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| {
                ChainOwnerHttpError::Unavailable(format!("test chain-owner transport: {error}"))
            })?;
        Ok(Self {
            endpoint,
            http,
            writer: None,
        })
    }

    fn validate_nonce(nonce: &str) -> Result<(), ChainOwnerHttpError> {
        if nonce.trim().is_empty() || nonce.len() > 256 {
            return Err(ChainOwnerHttpError::Invalid(
                "chain-owner attestation nonce must be 1..=256 characters".into(),
            ));
        }
        Ok(())
    }

    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        url: Url,
        context: &str,
    ) -> Result<T, ChainOwnerHttpError> {
        let mut response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|error| ChainOwnerHttpError::Unavailable(format!("{context}: {error}")))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(ChainOwnerHttpError::NotFound(format!(
                "{context}: HTTP 404"
            )));
        }
        if !status.is_success() {
            return Err(ChainOwnerHttpError::Unavailable(format!(
                "{context}: HTTP {status}"
            )));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            ChainOwnerHttpError::Unavailable(format!("{context}: read body: {error}"))
        })? {
            if bytes.len().saturating_add(chunk.len()) > MAX_CHAIN_OWNER_BODY_BYTES {
                return Err(ChainOwnerHttpError::Invalid(format!(
                    "{context}: response body exceeds {MAX_CHAIN_OWNER_BODY_BYTES} bytes"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice::<T>(&bytes).map_err(|error| {
            ChainOwnerHttpError::Invalid(format!("{context}: malformed JSON: {error}"))
        })
    }

    async fn signed_post<T: Serialize>(
        &self,
        op: &str,
        segments: &[&str],
        body: &T,
    ) -> Result<reqwest::Response, ChainSdkError> {
        let writer = self.writer.as_ref().ok_or_else(|| {
            ChainSdkError::ConfigError(
                "strict chain-owner write transport has no request signer configured".into(),
            )
        })?;
        let url = self.url(segments, &[]).map_err(ChainSdkError::from)?;
        let path_and_query = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let canonical = chain_sdk::canonical_json(body)?;
        let timestamp = chain_sdk::request_auth::current_request_timestamp();
        let nonce = chain_sdk::request_auth::generate_request_nonce()?;
        let payload = chain_sdk::request_auth::request_signing_input(
            "POST",
            &path_and_query,
            op,
            timestamp,
            &nonce,
            &canonical,
        );
        let signature =
            chain_sdk::keys::sign_extrinsic(writer.vault.as_ref(), &writer.chain_account, &payload)
                .await?;
        self.http
            .post(url)
            .header(
                chain_sdk::request_auth::HEADER_VERSION,
                chain_sdk::request_auth::REQUEST_AUTH_VERSION,
            )
            .header(
                chain_sdk::request_auth::HEADER_TIMESTAMP,
                timestamp.to_string(),
            )
            .header(chain_sdk::request_auth::HEADER_NONCE, nonce)
            .header("x-chain-signer", &writer.chain_account.0)
            .header("x-chain-signature", hex::encode(&signature.0))
            .header("x-chain-op", op)
            .json(body)
            .send()
            .await
            .map_err(|error| ChainSdkError::NetworkError(format!("{op}: {error}")))
    }

    async fn parse_success<T: DeserializeOwned>(
        mut response: reqwest::Response,
        op: &str,
        anchor_id: Option<&str>,
    ) -> Result<T, ChainSdkError> {
        if !response.status().is_success() {
            return Err(Self::server_error(response, op, anchor_id).await);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| ChainSdkError::NetworkError(format!("{op}: read body: {error}")))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_CHAIN_OWNER_BODY_BYTES {
                return Err(ChainSdkError::NetworkError(format!(
                    "{op}: response body exceeds {MAX_CHAIN_OWNER_BODY_BYTES} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice::<T>(&body)
            .map_err(|error| ChainSdkError::NetworkError(format!("{op}: invalid JSON: {error}")))
    }

    async fn ensure_success(
        mut response: reqwest::Response,
        op: &str,
        anchor_id: Option<&str>,
    ) -> Result<(), ChainSdkError> {
        if response.status().is_success() {
            // Drain only a bounded success body; no need to retain it.
            let mut consumed = 0usize;
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|error| ChainSdkError::NetworkError(format!("{op}: read body: {error}")))?
            {
                consumed = consumed.saturating_add(chunk.len());
                if consumed > MAX_CHAIN_OWNER_BODY_BYTES {
                    return Err(ChainSdkError::NetworkError(format!(
                        "{op}: response body exceeds {MAX_CHAIN_OWNER_BODY_BYTES} bytes"
                    )));
                }
            }
            return Ok(());
        }
        Err(Self::server_error(response, op, anchor_id).await)
    }

    async fn server_error(
        mut response: reqwest::Response,
        op: &str,
        anchor_id: Option<&str>,
    ) -> ChainSdkError {
        const MAX_ERROR_BODY: usize = 16 * 1024;
        let status = response.status();
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            let remaining = MAX_ERROR_BODY.saturating_sub(body.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            body.extend_from_slice(&chunk[..take]);
            if body.len() >= MAX_ERROR_BODY {
                break;
            }
        }
        if let Ok(parsed) = serde_json::from_slice::<ServerErrorBody>(&body) {
            if let Some(error) = Self::map_server_code(&parsed, anchor_id) {
                return error;
            }
        }
        match status.as_u16() {
            401 | 403 => ChainSdkError::Unauthorized(format!("{op}: HTTP {status}")),
            409 => ChainSdkError::InvalidArgument(format!("{op}: conflict (HTTP {status})")),
            _ if status.is_server_error() => {
                ChainSdkError::ChainUnavailable(format!("{op}: HTTP {status}"))
            }
            _ => ChainSdkError::NetworkError(format!("{op}: HTTP {status}")),
        }
    }

    fn map_server_code(error: &ServerErrorBody, anchor_id: Option<&str>) -> Option<ChainSdkError> {
        let message = if error.message.is_empty() {
            error.code.clone()
        } else {
            error.message.clone()
        };
        let anchor = || {
            anchor_id
                .map(ToString::to_string)
                .unwrap_or_else(|| message.clone())
        };
        Some(match error.code.as_str() {
            "ANCHOR_NOT_FOUND" => ChainSdkError::AnchorNotFound(anchor()),
            "ANCHOR_PERMANENT" => ChainSdkError::AnchorPermanent(anchor()),
            "ANCHOR_REVOKED" => ChainSdkError::AnchorRevoked(anchor()),
            "PARTICIPANT_NOT_FOUND" => ChainSdkError::InvalidArgument(message),
            "PARTICIPANT_INACTIVE" => ChainSdkError::InvalidArgument(message),
            "UNAUTHORIZED"
            | "NOT_CHAIN_OWNER"
            | "INVALID_SIGNATURE"
            | "INVALID_DID_SIGNATURE"
            | "INVALID_OPERATOR_SIGNATURE"
            | "INVALID_DELEGATION_SIGNATURE"
            | "ISSUER_NOT_AUTHORIZED"
            | "DOMAIN_NOT_AUTHORIZED" => ChainSdkError::Unauthorized(message),
            "PARTICIPANT_ALREADY_EXISTS"
            | "DID_ALREADY_BOUND"
            | "OPERATOR_ALREADY_BOUND"
            | "CONFLICT"
            | "INVALID_ARGUMENT"
            | "ANCHOR_TYPE_UNSUPPORTED"
            | "ANCHOR_TYPE_NOT_REGISTERED"
            | "IDEMPOTENCY_KEY_CONFLICT"
            | "INVALID_IDEMPOTENCY_KEY" => ChainSdkError::InvalidArgument(message),
            "HOST_IDENTITY_NOT_FOUND" => ChainSdkError::HostIdentityNotFound(message),
            "INVALID_HOST_IDENTITY_ANCHOR" | "HOST_IDENTITY_KEY_NOT_ACTIVE" => {
                ChainSdkError::HostIdentityInvalid(message)
            }
            "HOST_IDENTITY_CONFLICT"
            | "HOST_IDENTITY_POINTER_CHANGED"
            | "HOST_IDENTITY_AUTHORITY_CHANGED" => ChainSdkError::HostIdentityConflict(message),
            "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE" => {
                ChainSdkError::HostIdentityAuthorityRejected(message)
            }
            "HOST_BINDING_NOT_FOUND" => ChainSdkError::HostIdentityNotFound(message),
            "INVALID_HOST_BINDING" | "HOST_BINDING_OFFER_STALE" => {
                ChainSdkError::HostIdentityInvalid(message)
            }
            "HOST_BINDING_REVOKED" | "HOST_BINDING_HASH_CONFLICT" => {
                ChainSdkError::HostIdentityConflict(message)
            }
            "SERVICE_NOT_FOUND" => ChainSdkError::ServiceIdentityNotFound(message),
            "SERVICE_NOT_ACTIVE" => ChainSdkError::InvalidArgument(message),
            "PERSON_PROVIDER_NOT_FOUND" => ChainSdkError::PersonProviderNotFound(message),
            "HOST_BINDING_AUTHORITY_DISABLED"
            | "SERVICE_HOST_BINDING_AUTHORITY_DISABLED"
            | "HOST_AUTHORITY_UNAVAILABLE"
            | "INTERNAL"
            | "UNAVAILABLE" => ChainSdkError::ChainUnavailable(message),
            _ => return None,
        })
    }

    pub async fn create_anchor_with_options(
        &self,
        anchor_type: &AnchorType,
        payload_hash: &str,
        valid_until: u64,
        options: &AnchorCreateOptions,
    ) -> Result<String, ChainSdkError> {
        let body = CreateAnchorBody {
            anchor_type,
            payload_hash,
            valid_until,
            subject: options.subject.as_ref(),
            public_payload: options.public_payload.as_ref(),
            service_id: options.service_id.as_deref(),
            idempotency_key: options.idempotency_key.as_deref(),
            profile: options.profile.as_deref(),
            issuer_host: options.issuer_host.as_ref(),
            issuer_host_proof: options.issuer_host_proof.as_ref(),
            subject_host: options.subject_host.as_deref(),
        };
        let idempotent = options.idempotency_key.is_some();
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let result = match self.signed_post("create_anchor", &["anchors"], &body).await {
                Ok(response) => {
                    Self::parse_success::<CreateAnchorResponse>(response, "create_anchor", None)
                        .await
                        .map(|created| created.anchor_id)
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(anchor_id) => return Ok(anchor_id),
                Err(error)
                    if idempotent
                        && attempt < 3
                        && matches!(
                            error,
                            ChainSdkError::NetworkError(_) | ChainSdkError::ChainUnavailable(_)
                        ) =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(100 * attempt as u64))
                        .await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError> {
        let response = self
            .signed_post(
                "revoke_anchor",
                &["anchors", anchor_id, "revoke"],
                &serde_json::json!({}),
            )
            .await?;
        Self::ensure_success(response, "revoke_anchor", Some(anchor_id)).await
    }

    pub async fn register_host_identity_anchor(
        &self,
        anchor: &HostIdentityAnchor,
    ) -> Result<HostIdentityAnchorRegistration, ChainSdkError> {
        let response = self
            .signed_post(
                "register_host_identity_anchor",
                &["host-identity-anchors"],
                anchor,
            )
            .await?;
        Self::parse_success(response, "register_host_identity_anchor", None).await
    }

    pub async fn offer_service_host_binding(
        &self,
        service_id: &str,
        host_id: &str,
        initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainSdkError> {
        let body = serde_json::json!({
            "service_id": service_id,
            "host_id": host_id,
            "initial_host_key_binding_hash": initial_host_key_binding_hash,
        });
        let response = self
            .signed_post(
                "offer_service_host_binding",
                &["service-host-bindings", "offer"],
                &body,
            )
            .await?;
        let parsed: ServiceHostBindingOfferResponse =
            Self::parse_success(response, "offer_service_host_binding", None).await?;
        Ok(parsed.claims)
    }

    pub async fn issue_service_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainSdkError> {
        let body = serde_json::json!({
            "claims": claims,
            "host_acceptance": host_acceptance,
        });
        let response = self
            .signed_post(
                "issue_service_host_binding",
                &["service-host-bindings"],
                &body,
            )
            .await?;
        Self::parse_success(response, "issue_service_host_binding", None).await
    }

    pub async fn attested_anchor(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainOwnerHttpError> {
        Self::validate_nonce(nonce)?;
        let url = self.url(&["anchors", anchor_id, "attested"], &[("nonce", nonce)])?;
        self.get_json(url, "anchor attestation").await
    }

    pub async fn anchor(&self, anchor_id: &str) -> Result<AnchorRecord, ChainOwnerHttpError> {
        let url = self.url(&["anchors", anchor_id], &[])?;
        self.get_json(url, "anchor read").await
    }

    pub async fn anchors_by_subject(
        &self,
        subject: &str,
        anchor_type: Option<AnchorType>,
    ) -> Result<Vec<AnchorSummary>, ChainOwnerHttpError> {
        let subject = subject.trim();
        if subject.is_empty() {
            return Err(ChainOwnerHttpError::Invalid(
                "subject is required for anchor listing".into(),
            ));
        }
        let type_filter = anchor_type
            .as_ref()
            .map(|anchor_type| anchor_type.as_str().to_string());
        let mut query = vec![("subject", subject)];
        if let Some(anchor_type) = type_filter.as_deref() {
            query.push(("anchor_type", anchor_type));
        }
        let url = self.url(&["anchors"], &query)?;
        let listed: Vec<AnchorSummary> = self.get_json(url, "anchor listing").await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        Ok(listed
            .into_iter()
            .filter(|entry| !entry.revoked && (entry.valid_until == 0 || entry.valid_until > now))
            .filter(|entry| {
                anchor_type
                    .as_ref()
                    .is_none_or(|expected| &entry.anchor_type == expected)
            })
            .filter(|entry| {
                entry.subject.as_ref().is_some_and(|value| match value {
                    chain_sdk::AnchorSubject::Email(email)
                    | chain_sdk::AnchorSubject::Domain(email)
                    | chain_sdk::AnchorSubject::Host(email) => email.eq_ignore_ascii_case(subject),
                })
            })
            .collect())
    }

    pub async fn host_identity_status(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<AttestedHostIdentityStatus, ChainOwnerHttpError> {
        Self::validate_nonce(nonce)?;
        let url = self.url(&["hosts", host_id, "identity-status"], &[("nonce", nonce)])?;
        self.get_json(url, "host identity status").await
    }
}

fn map_service_http_error(
    error: ChainOwnerHttpError,
    service_id: &str,
    context: &str,
) -> ChainSdkError {
    match error {
        ChainOwnerHttpError::NotFound(_) => {
            ChainSdkError::ServiceIdentityNotFound(service_id.to_string())
        }
        ChainOwnerHttpError::Invalid(message) => {
            ChainSdkError::AttestationInvalid(format!("{context}: {message}"))
        }
        ChainOwnerHttpError::Unavailable(message) => {
            ChainSdkError::NetworkError(format!("{context}: {message}"))
        }
    }
}

#[async_trait::async_trait]
impl ServiceIdentityRegistry for ChainOwnerHttp {
    async fn service_identity(
        &self,
        service_id: &str,
    ) -> Result<ChainServiceIdentity, ChainSdkError> {
        let url = self
            .url(&["services", service_id], &[])
            .map_err(|error| map_service_http_error(error, service_id, "service identity"))?;
        self.get_json(url, "service identity")
            .await
            .map_err(|error| map_service_http_error(error, service_id, "service identity"))
    }

    async fn service_identity_attested(
        &self,
        service_id: &str,
        nonce: &str,
    ) -> Result<AttestedService, ChainSdkError> {
        if service_id.trim().is_empty() {
            return Err(ChainSdkError::InvalidArgument(
                "service_id must not be empty".into(),
            ));
        }
        Self::validate_nonce(nonce).map_err(|error| {
            map_service_http_error(error, service_id, "service identity attested")
        })?;
        let url = self
            .url(&["services", service_id, "attested"], &[("nonce", nonce)])
            .map_err(|error| {
                map_service_http_error(error, service_id, "service identity attested")
            })?;
        self.get_json(url, "service identity attested")
            .await
            .map_err(|error| map_service_http_error(error, service_id, "service identity attested"))
    }

    async fn service_identity_for_verification(
        &self,
        service_id: &str,
    ) -> Result<ChainServiceIdentity, ChainSdkError> {
        let nonce = crate::core::profile::fresh_nonce64();
        let attested = self.service_identity_attested(service_id, &nonce).await?;
        serde_json::from_str(&attested.service_json)
            .map_err(|error| ChainSdkError::AttestationInvalid(format!("service_json: {error}")))
    }

    async fn service_host_binding_attested(
        &self,
        service_id: &str,
        host_id: &str,
        nonce: &str,
    ) -> Result<Option<AttestedServiceHostBinding>, ChainSdkError> {
        if service_id.trim().is_empty() || host_id.trim().is_empty() {
            return Err(ChainSdkError::InvalidArgument(
                "service_id and host_id must not be empty".into(),
            ));
        }
        Self::validate_nonce(nonce).map_err(|error| {
            map_service_http_error(error, service_id, "service host binding attested")
        })?;
        let url = self
            .url(
                &["services", service_id, "host-bindings", host_id, "attested"],
                &[("nonce", nonce)],
            )
            .map_err(|error| {
                map_service_http_error(error, service_id, "service host binding attested")
            })?;
        match self.get_json(url, "service host binding attested").await {
            Ok(attested) => Ok(Some(attested)),
            Err(ChainOwnerHttpError::NotFound(_)) => Ok(None),
            Err(error) => Err(map_service_http_error(
                error,
                service_id,
                "service host binding attested",
            )),
        }
    }

    async fn verify_delegation(
        &self,
        credential: &[u8],
        anchor_proof_roots: &chain_sdk::did_sdk::AnchorProofRoots,
    ) -> Result<ServiceBindingVerification, ChainSdkError> {
        let binding: chain_sdk::did_sdk::ServiceIdentityBinding =
            serde_json::from_slice(credential).map_err(|error| {
                ChainSdkError::ServiceIdentityBindingInvalid(format!("credential: {error}"))
            })?;
        binding.verify_proofs().map_err(|error| {
            ChainSdkError::ServiceIdentityBindingInvalid(format!("credential: {error}"))
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if !binding.is_active_at(now) {
            return Ok(ServiceBindingVerification {
                valid: false,
                reason: Some("credential is expired or not yet valid".into()),
            });
        }
        let claims = &binding.claims;
        let role = ServiceRole::parse(&claims.role).ok_or_else(|| {
            ChainSdkError::ServiceIdentityBindingInvalid(format!(
                "unsupported service role: {}",
                claims.role
            ))
        })?;
        validate_verification_method(&claims.service_id, &claims.verification_method)?;
        validate_service_role_scope(role, claims.scope.as_deref())?;
        if claims.authority_kind != "chain_account" {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "authority_kind must be chain_account".into(),
            ));
        }
        let nonce = crate::core::profile::fresh_nonce64();
        let attested = self
            .service_identity_attested(&claims.service_id, &nonce)
            .await?;
        if !anchor_proof_roots.contains(&attested.proof.signer) {
            return Err(ChainSdkError::AttestationInvalid(
                "service identity attestation signer is not a trusted Host root".into(),
            ));
        }
        let identity = chain_sdk::verify_attested_service(
            &attested,
            &claims.service_id,
            &nonce,
            &attested.proof.signer,
        )?;
        if identity.state != ServiceIdentityState::Active {
            return Ok(ServiceBindingVerification {
                valid: false,
                reason: Some("service is not active".into()),
            });
        }
        let Some(matching) = identity.find_active_role_binding(
            &claims.verification_method,
            role,
            claims.scope.as_deref(),
            now,
        ) else {
            return Ok(ServiceBindingVerification {
                valid: false,
                reason: Some("binding is not registered".into()),
            });
        };
        let valid = matching.authority == claims.authority
            && matching.epoch == claims.epoch
            && matching.valid_from == claims.valid_from
            && matching.valid_until == claims.valid_until;
        Ok(ServiceBindingVerification {
            valid,
            reason: if valid {
                None
            } else {
                Some("binding authority/epoch/validity mismatch".into())
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, MemoryKeystore};
    use chain_sdk::profile_host::ProfileHostLoopbackAuth;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn strict_loopback_writer_signs_requests_and_sends_configured_auth() {
        let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
        let key = vault
            .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let header_end;
            loop {
                let mut chunk = [0u8; 4096];
                let read = socket.read(&mut chunk).await.unwrap();
                assert!(read > 0, "client closed before complete request");
                request.extend_from_slice(&chunk[..read]);
                if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n")
                {
                    header_end = position + 4;
                    break;
                }
            }
            let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while request.len() < header_end + content_length {
                let mut chunk = [0u8; 4096];
                let read = socket.read(&mut chunk).await.unwrap();
                assert!(read > 0, "client closed before complete body");
                request.extend_from_slice(&chunk[..read]);
            }
            let response = r#"{"anchor_id":"strict-anchor"}"#;
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        response.len(),
                        response
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            headers
        });
        let transport = ProfileHostTransportConfig::new(std::time::Duration::from_secs(5))
            .with_loopback_auth(ProfileHostLoopbackAuth::bearer("strict-test-token"));
        let reader = ChainOwnerHttp::new(&format!("http://{address}"), transport)
            .unwrap()
            .with_writer(vault, &key.0)
            .unwrap();
        let anchor_id = reader
            .create_anchor_with_options(
                &AnchorType::EmailBinding,
                "payload-hash",
                123,
                &AnchorCreateOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(anchor_id, "strict-anchor");
        let headers = server.await.unwrap();
        let lower = headers.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer strict-test-token"));
        assert!(lower.contains("x-chain-op: create_anchor"));
        assert!(lower.contains(&format!("x-chain-signer: {}", key.0.to_ascii_lowercase())));
        let signature = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("x-chain-signature")
                    .then(|| value.trim().to_string())
            })
            .expect("signature header");
        assert_eq!(signature.len(), 128);
        assert!(signature.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
}
