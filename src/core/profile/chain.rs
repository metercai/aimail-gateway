//! Gateway-local chain-owner signed reads for the frozen 04 paths.
//!
//! HostLifecycleStatus/HostRetirementAttestation/AuthorityKeyBindingStatus use
//! chain-sdk `ProfileHostClient`. The existing ServiceIdentity and AnchorProof reads do not have
//! a no-redirect, fresh-64-hex-nonce wrapper at the pinned chain-sdk, so this module provides
//! one and verifies the returned signatures against their *separate* anchored roots.

use std::time::Duration;

use async_trait::async_trait;
use chain_sdk::did_sdk::anchor_verifier::{
    AnchorEvidence, AnchorProofRoots, AnchorProofV1Verifier, AnchorProofVerifier, Expectation,
};
use chain_sdk::did_sdk::host_lifecycle::{
    AuthorityKeyBindingStatus, HostLifecycleStatus, HostRetirementAttestation,
};
use chain_sdk::profile_host::ProfileHostClient;
use chain_sdk::{AnchorRecord, AttestedAnchor, AttestedService, ChainSdkError};
use reqwest::Url;
use serde::de::DeserializeOwned;

const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub enum ChainReadError {
    Unavailable(String),
    Invalid(String),
    NotFound(String),
    RootsUnavailable(String),
}

impl std::fmt::Display for ChainReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(v)
            | Self::Invalid(v)
            | Self::NotFound(v)
            | Self::RootsUnavailable(v) => {
                write!(f, "{v}")
            }
        }
    }
}

impl std::error::Error for ChainReadError {}

#[async_trait]
pub trait ProfileChainReader: Send + Sync {
    async fn host_lifecycle(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<HostLifecycleStatus, ChainReadError>;

    /// `Ok(None)` is the signed chain-owner no-attestation 404 for an active/reserved Host.
    async fn host_retirement_attestation(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<Option<HostRetirementAttestation>, ChainReadError>;

    async fn authority_key_binding_status(
        &self,
        key_did: &str,
        nonce: &str,
    ) -> Result<AuthorityKeyBindingStatus, ChainReadError>;

    async fn service_identity(
        &self,
        service_id: &str,
        nonce: &str,
    ) -> Result<chain_sdk::ServiceIdentity, ChainReadError>;

    /// Returns the proof-verified AnchorRecord. Lifecycle (revoked/expired/active), claim, type
    /// and payload-hash checks are done by the caller against the returned record.
    async fn anchor_attestation(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AnchorRecord, ChainReadError>;
}

/// Production reader over one chain-owner HTTP base. It never redirects or reads roots from a
/// response.
#[derive(Clone)]
pub struct RemoteChainReader {
    endpoint: String,
    host_roots: Vec<String>,
    anchor_roots: Vec<String>,
    host_client: ProfileHostClient,
    http: reqwest::Client,
}

impl RemoteChainReader {
    pub fn new(
        endpoint: &str,
        host_roots: &[String],
        anchor_roots: &[String],
        timeout_secs: u64,
    ) -> Result<Self, ChainReadError> {
        let endpoint = endpoint.trim().trim_end_matches('/').to_string();
        validate_endpoint(&endpoint)?;
        if host_roots.is_empty() {
            return Err(ChainReadError::RootsUnavailable(
                "chain_owner_attestation_signer_dids is empty".into(),
            ));
        }
        if anchor_roots.is_empty() {
            return Err(ChainReadError::RootsUnavailable(
                "chain_owner_anchor_proof_roots is empty".into(),
            ));
        }
        let host_client = ProfileHostClient::with_trust_roots(&endpoint, host_roots.to_vec())
            .map_err(|e| ChainReadError::Unavailable(e.to_string()))?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ChainReadError::Unavailable(e.to_string()))?;
        Ok(Self {
            endpoint,
            host_roots: host_roots.to_vec(),
            anchor_roots: anchor_roots.to_vec(),
            host_client,
            http,
        })
    }

    fn url_with_nonce(&self, segments: &[&str], nonce: &str) -> Result<Url, ChainReadError> {
        let mut url = Url::parse(&self.endpoint)
            .map_err(|e| ChainReadError::Unavailable(format!("invalid chain-owner URL: {e}")))?;
        {
            let mut path = url.path_segments_mut().map_err(|()| {
                ChainReadError::Unavailable("chain-owner base cannot have path".into())
            })?;
            path.pop_if_empty();
            for segment in segments {
                path.push(segment);
            }
        }
        url.query_pairs_mut().append_pair("nonce", nonce);
        Ok(url)
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        url: Url,
        context: &str,
    ) -> Result<T, ChainReadError> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| ChainReadError::Unavailable(format!("{context}: {e}")))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|e| ChainReadError::Unavailable(format!("{context}: read body: {e}")))?;
        if bytes.len() > MAX_RESPONSE_BODY_BYTES {
            return Err(ChainReadError::Invalid(format!(
                "{context}: response body exceeds {MAX_RESPONSE_BODY_BYTES} bytes"
            )));
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(ChainReadError::NotFound(format!("{context}: HTTP 404")));
        }
        if !status.is_success() {
            return Err(ChainReadError::Unavailable(format!(
                "{context}: HTTP {status}"
            )));
        }
        serde_json::from_slice::<T>(&bytes)
            .map_err(|e| ChainReadError::Invalid(format!("{context}: malformed JSON: {e}")))
    }

    fn map_profile_error(context: &str, error: ChainSdkError) -> ChainReadError {
        match error {
            ChainSdkError::ProfileHostRejected {
                status,
                code,
                message,
            } => {
                if status == 404 {
                    ChainReadError::NotFound(format!("{context}: 404 {code}: {message}"))
                } else if status == 409 && code == "CURRENTNESS_INVARIANT_VIOLATION" {
                    ChainReadError::Invalid(format!("{context}: 409 {code}: {message}"))
                } else {
                    ChainReadError::Unavailable(format!("{context}: {status} {code}: {message}"))
                }
            }
            ChainSdkError::InvalidArgument(message) => {
                ChainReadError::Invalid(format!("{context}: {message}"))
            }
            ChainSdkError::AttestationInvalid(message) => {
                ChainReadError::Invalid(format!("{context}: {message}"))
            }
            other => ChainReadError::Unavailable(format!("{context}: {other}")),
        }
    }
}

#[async_trait]
impl ProfileChainReader for RemoteChainReader {
    async fn host_lifecycle(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<HostLifecycleStatus, ChainReadError> {
        self.host_client
            .host_lifecycle_status(host_id, nonce)
            .await
            .map_err(|e| Self::map_profile_error("host lifecycle status", e))
    }

    async fn host_retirement_attestation(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<Option<HostRetirementAttestation>, ChainReadError> {
        match self
            .host_client
            .host_retirement_attestation(host_id, nonce)
            .await
        {
            Ok(attestation) => Ok(Some(attestation)),
            Err(ChainSdkError::ProfileHostRejected { status: 404, .. }) => Ok(None),
            Err(e) => Err(Self::map_profile_error("host retirement attestation", e)),
        }
    }

    async fn authority_key_binding_status(
        &self,
        key_did: &str,
        nonce: &str,
    ) -> Result<AuthorityKeyBindingStatus, ChainReadError> {
        self.host_client
            .authority_key_binding_status(key_did, nonce)
            .await
            .map_err(|e| Self::map_profile_error("authority key binding status", e))
    }

    async fn service_identity(
        &self,
        service_id: &str,
        nonce: &str,
    ) -> Result<chain_sdk::ServiceIdentity, ChainReadError> {
        if self.anchor_roots.is_empty() {
            return Err(ChainReadError::RootsUnavailable(
                "chain_owner_anchor_proof_roots is empty".into(),
            ));
        }
        let url = self.url_with_nonce(&["services", service_id, "attested"], nonce)?;
        let attested: AttestedService = self.get_json(url, "service identity attestation").await?;
        let mut last = None;
        for root in &self.anchor_roots {
            match chain_sdk::verify_attested_service(&attested, service_id, nonce, root) {
                Ok(identity) => {
                    validate_service_identity_shape(&attested.service_json)?;
                    return Ok(identity);
                }
                Err(error) => last = Some(error.to_string()),
            }
        }
        Err(ChainReadError::Invalid(format!(
            "service identity attestation did not verify against any pinned anchor-proof root{}",
            last.map(|e| format!(": {e}")).unwrap_or_default()
        )))
    }

    async fn anchor_attestation(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AnchorRecord, ChainReadError> {
        if self.anchor_roots.is_empty() {
            return Err(ChainReadError::RootsUnavailable(
                "chain_owner_anchor_proof_roots is empty".into(),
            ));
        }
        let roots = AnchorProofRoots::from_dids(self.anchor_roots.iter())
            .map_err(|e| ChainReadError::Invalid(format!("anchor roots: {e}")))?;
        let url = self.url_with_nonce(&["anchors", anchor_id, "attested"], nonce)?;
        let attested: AttestedAnchor = self.get_json(url, "anchor attestation").await?;
        let evidence = AnchorEvidence {
            anchor_json: attested.anchor_json.clone(),
            proof: attested.proof.clone(),
        };
        let record = AnchorProofV1Verifier
            .verify(&evidence, &Expectation::new(anchor_id, nonce), &roots)
            .map_err(|e| ChainReadError::Invalid(format!("anchor proof: {e}")))?;
        let now = unix_now();
        if now.abs_diff(attested.proof.attested_at) > 300 {
            return Err(ChainReadError::Invalid(
                "anchor proof attested_at is outside the 300-second window".into(),
            ));
        }
        Ok(record)
    }
}

/// Keep the host-root set visible to diagnostics/config checks without exposing transport internals.
impl RemoteChainReader {
    #[must_use]
    pub fn host_root_count(&self) -> usize {
        self.host_roots.len()
    }
}

fn validate_service_identity_shape(service_json: &str) -> Result<(), ChainReadError> {
    let value: serde_json::Value = serde_json::from_str(service_json)
        .map_err(|e| ChainReadError::Invalid(format!("service_json: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| ChainReadError::Invalid("service_json must be an object".into()))?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "service_id" | "service_name" | "service_kind" | "role_bindings" | "state"
        ) {
            return Err(ChainReadError::Invalid(format!(
                "service_json contains unknown field {key}"
            )));
        }
    }
    let bindings = obj
        .get("role_bindings")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| ChainReadError::Invalid("role_bindings must be an array".into()))?;
    for binding in bindings {
        let binding = binding
            .as_object()
            .ok_or_else(|| ChainReadError::Invalid("role_binding must be an object".into()))?;
        for key in binding.keys() {
            if !matches!(
                key.as_str(),
                "verification_method"
                    | "role"
                    | "scope"
                    | "state"
                    | "authority"
                    | "epoch"
                    | "valid_from"
                    | "valid_until"
            ) {
                return Err(ChainReadError::Invalid(format!(
                    "role_binding contains unknown field {key}"
                )));
            }
        }
        for required in [
            "verification_method",
            "role",
            "state",
            "authority",
            "epoch",
            "valid_from",
        ] {
            if !binding.contains_key(required) {
                return Err(ChainReadError::Invalid(format!(
                    "role_binding is missing {required}"
                )));
            }
        }
    }
    Ok(())
}

fn validate_endpoint(endpoint: &str) -> Result<(), ChainReadError> {
    let url = Url::parse(endpoint)
        .map_err(|e| ChainReadError::Unavailable(format!("invalid chain-owner endpoint: {e}")))?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ChainReadError::Unavailable(
            "chain-owner endpoint must not carry credentials, query or fragment".into(),
        ));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = url
                .host_str()
                .unwrap_or_default()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            {
                Ok(())
            } else {
                Err(ChainReadError::Unavailable(
                    "chain-owner endpoint must be https or loopback http".into(),
                ))
            }
        }
        _ => Err(ChainReadError::Unavailable(
            "chain-owner endpoint must be http(s)".into(),
        )),
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}
