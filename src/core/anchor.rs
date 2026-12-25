//! Gateway anchor source (M3.0b): chain-owner through chain-sdk.
//!
//! The gateway no longer owns an anchor authority. Reads are proxied through chain-sdk; G8 proofs
//! are passed through untouched and optionally verified against the configured trust root.

use std::sync::Arc;

use crate::core::binding_vc::EmailBindingVcIssuer;
use async_trait::async_trait;
use chain_sdk::did_sdk::{
    AnchorHostEvidenceClaims, DidSdkConfig, ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE,
    ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE, DOMAIN_CONTROL_PROFILE, EMAIL_BINDING_PROFILE,
};
use chain_sdk::{
    build_centralized_chain_sdk_with_vault, build_key_vault, verify_attested_anchor,
    AnchorCreateOptions, AnchorRecord, AnchorSummary, AnchorType, AttestedAnchor,
    AttestedHostIdentityStatus, ChainSdk, ChainSdkConfig, ChainSdkError, ChainSdkMode, DidConfig,
    HostBindingClaims, HostContext, HostExecutionProof, HostIdentityAnchor,
    HostIdentityAnchorRegistration, KeyVaultConfig, KeyVaultKeys, ParticipantConfig,
    PrincipalHostBinding, SdkRole, VerifiableCredential,
};

/// Anchor read source used by the gateway's `/api/v1/did/anchor/:id` entry point.
#[async_trait]
pub trait AnchorSource: Send + Sync {
    /// The gateway Issuer participant DID.
    fn participant_did(&self) -> &str;

    /// Optional stable ServiceID context.
    fn service_id(&self) -> Option<&str> {
        None
    }

    /// Optional ServiceID `#service` verification method.
    fn service_verification_method(&self) -> Option<&str> {
        None
    }

    /// Create a new anchor in chain-owner.
    async fn create_anchor(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
        options: AnchorCreateOptions,
    ) -> Result<String, ChainSdkError>;

    /// Read an anchor record.
    async fn get_anchor(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError>;

    /// Read an anchor with a chain-owner attestation bound to `nonce`.
    async fn get_anchor_attested(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError>;

    /// Revoke an anchor as the configured Issuer participant.
    async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError> {
        let _ = anchor_id;
        Err(ChainSdkError::InvalidArgument(
            "anchor source does not implement revoke".into(),
        ))
    }

    /// Public, subject-scoped anchor discovery (the chain-owner service requires a subject).
    async fn list_anchors_by_subject(
        &self,
        subject: &str,
        anchor_type: Option<AnchorType>,
    ) -> Result<Vec<AnchorSummary>, ChainSdkError> {
        let _ = (subject, anchor_type);
        Err(ChainSdkError::InvalidArgument(
            "anchor source does not implement subject-scoped listing".into(),
        ))
    }

    /// Proxy a Host-signed HostIdentityAnchor write to chain-owner.
    ///
    /// The gateway authenticates the caller separately; this method forwards the exact body.
    async fn register_host_identity_anchor(
        &self,
        anchor: &HostIdentityAnchor,
    ) -> Result<HostIdentityAnchorRegistration, ChainSdkError> {
        let _ = anchor;
        Err(ChainSdkError::Unsupported(
            "register_host_identity_anchor".into(),
        ))
    }

    /// Proxy a fresh chain-owner Host currentness status request.
    async fn get_host_identity_status(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<AttestedHostIdentityStatus, ChainSdkError> {
        let _ = (host_id, nonce);
        Err(ChainSdkError::Unsupported(
            "get_host_identity_status".into(),
        ))
    }

    /// Ask chain-owner for proposed Service HostBinding claims.
    async fn offer_service_host_binding(
        &self,
        _service_id: &str,
        _host_id: &str,
        _initial_host_key_binding_hash: &str,
        _initial_hkb_generation: u64,
    ) -> Result<HostBindingClaims, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "offer_service_host_binding".into(),
        ))
    }

    /// Submit Host-accepted Service HostBinding claims for authority signing.
    async fn issue_service_host_binding(
        &self,
        _claims: &HostBindingClaims,
        _host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "issue_service_host_binding".into(),
        ))
    }

    /// Issue the EmailBindingVC for a gateway-created EmailBinding fact anchor.
    ///
    /// The default keeps lightweight test/embedding anchor sources usable. The
    /// production chain-sdk source overrides it and returns the signed VC.
    async fn issue_email_binding_vc(
        &self,
        subject_did: &str,
        email: &str,
        anchor_id: &str,
        _subject_host: &str,
    ) -> Result<Option<VerifiableCredential>, ChainSdkError> {
        let _ = (subject_did, email, anchor_id);
        Ok(None)
    }
}

/// Build the gateway anchor client from `[chain_anchor]` and the resolved ServiceID method.
///
/// The node's runtime service verification method is passed in from `ServiceIdentity::load` so this
/// function never opens a second identity manager and never blocks on keystore I/O.
pub async fn from_config(
    config: &crate::core::config::ChainAnchorConfig,
    service_verification_method: Option<&str>,
    host_context: Option<&HostContext>,
) -> Result<Option<Arc<dyn AnchorSource>>, crate::core::errors::AppError> {
    if !config.enabled {
        return Ok(None);
    }
    if config.controller_did.trim().is_empty()
        || config.operator_key.trim().is_empty()
        || config.participant_did_key.trim().is_empty()
        || config.service_id.trim().is_empty()
        || config.service_did_key.trim().is_empty()
    {
        return Err(crate::core::errors::AppError::Config(
            "chain_anchor requires controller_did, operator_key, participant_did_key, service_id and service_did_key".into(),
        ));
    }
    chain_sdk::validate_service_id(&config.service_id).map_err(|error| {
        crate::core::errors::AppError::Config(format!(
            "chain_anchor.service_id must be a canonical bare did:web ServiceID: {error}"
        ))
    })?;
    let resolved_password = resolve_keystore_password(config)?;
    let key_vault = KeyVaultConfig {
        scheme: config.key_vault_scheme.clone(),
        path: config.key_vault_path.clone(),
        password_env: config.password_env.clone(),
        password_file: config.password_file.clone(),
        allow_auto_generate_password: config.allow_auto_generate_password,
        keys: KeyVaultKeys {
            operator: config.operator_key.clone(),
            participant_did: config.participant_did_key.clone(),
        },
    };
    let sdk_config = ChainSdkConfig {
        mode: ChainSdkMode::Centralized,
        role: SdkRole::Issuer,
        participant_id: config.participant_id,
        key_vault,
        participant: ParticipantConfig {
            controller_did: config.controller_did.clone(),
        },
        did: DidConfig {
            vc_storage_path: config.vc_storage_path.clone(),
        },
        centralized_endpoint: config.endpoint.clone(),
        attestation_trust_root: config.attestation_trust_root.clone(),
        resolved_password: resolved_password.clone(),
        ..Default::default()
    };
    let vault = build_key_vault(&sdk_config)
        .map_err(|error| crate::core::errors::AppError::Config(format!("chain_anchor: {error}")))?;
    let sdk = build_centralized_chain_sdk_with_vault(&sdk_config, vault.clone())
        .map_err(|error| crate::core::errors::AppError::Config(format!("chain_anchor: {error}")))?;
    let service_verification_method = service_verification_method
        .map(str::trim)
        .filter(|did| !did.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            crate::core::errors::AppError::Config(
                "chain_anchor requires the resolved ServiceID verification method from the runtime identity bootstrap"
                    .into(),
            )
        })?;
    sdk.preflight().await.map_err(|error| {
        crate::core::errors::AppError::Config(format!("chain_anchor preflight: {error}"))
    })?;
    if !config.controller_did.starts_with("did:key:") {
        tracing::warn!(
            operation = "email_binding_vc_issuer_did_web",
            controller_did = %config.controller_did,
            "EmailBindingVC delivery to AIMail currently requires a did:key issuer; \
             did:web issuer proofs need a host DID resolver"
        );
    }
    let did_sdk_config = DidSdkConfig {
        store_root: config.vc_storage_path.clone(),
        resolved_password: resolved_password.clone(),
        ..Default::default()
    };
    let vc_issuer = EmailBindingVcIssuer::new(
        sdk.clone(),
        config.service_id.clone(),
        did_sdk_config,
        host_context.cloned(),
    );
    Ok(Some(Arc::new(ChainSdkAnchorClient::new(
        sdk,
        config.attestation_trust_root.clone(),
        config.service_id.clone(),
        Some(service_verification_method),
        vc_issuer,
        host_context.cloned(),
    ))))
}

fn resolve_keystore_password(
    config: &crate::core::config::ChainAnchorConfig,
) -> Result<Option<secrecy::SecretString>, crate::core::errors::AppError> {
    if config.key_vault_scheme != "file-keystore" {
        return Ok(None);
    }
    if let Ok(password) = std::env::var(&config.password_env) {
        if !password.is_empty() {
            return Ok(Some(password.into()));
        }
    }
    use chain_sdk::keyvault_core::{resolve_password, PasswordSource};
    let source = if config.password_file.exists() {
        PasswordSource::File(config.password_file.clone())
    } else if config.allow_auto_generate_password {
        PasswordSource::AutoGenerate {
            target_file: config.password_file.clone(),
        }
    } else {
        return Err(crate::core::errors::AppError::Config(
            "chain_anchor keystore password unavailable".into(),
        ));
    };
    resolve_password(&source)
        .map(Some)
        .map_err(|error| crate::core::errors::AppError::Config(error.to_string()))
}

/// Chain-sdk backed anchor source.
pub struct ChainSdkAnchorClient {
    sdk: Arc<dyn ChainSdk>,
    trust_root: Option<String>,
    service_id: String,
    service_verification_method: Option<String>,
    vc_issuer: EmailBindingVcIssuer,
    host_context: Option<HostContext>,
}

fn anchor_host_profile(anchor_type: &AnchorType) -> Option<(&'static str, &'static str, bool)> {
    match anchor_type {
        AnchorType::EmailBinding => Some((
            EMAIL_BINDING_PROFILE,
            ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
            true,
        )),
        AnchorType::DomainControl => Some((
            DOMAIN_CONTROL_PROFILE,
            ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE,
            false,
        )),
        _ => None,
    }
}

impl ChainSdkAnchorClient {
    /// Build a source from a chain-sdk client. `trust_root` is the pinned attestation signer
    /// (`did:key`); when present, every attestation is verified before leaving the gateway.
    #[must_use]
    pub fn new(
        sdk: Arc<dyn ChainSdk>,
        trust_root: Option<String>,
        service_id: String,
        service_verification_method: Option<String>,
        vc_issuer: EmailBindingVcIssuer,
        host_context: Option<HostContext>,
    ) -> Self {
        Self {
            sdk,
            trust_root,
            service_id,
            service_verification_method,
            vc_issuer,
            host_context,
        }
    }

    /// Underlying chain-sdk client.
    #[must_use]
    pub fn sdk(&self) -> &Arc<dyn ChainSdk> {
        &self.sdk
    }
}

#[async_trait]
impl AnchorSource for ChainSdkAnchorClient {
    fn participant_did(&self) -> &str {
        self.sdk.participant_did()
    }

    fn service_id(&self) -> Option<&str> {
        (!self.service_id.trim().is_empty()).then_some(self.service_id.as_str())
    }

    fn service_verification_method(&self) -> Option<&str> {
        self.service_verification_method.as_deref()
    }

    async fn create_anchor(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
        mut options: AnchorCreateOptions,
    ) -> Result<String, ChainSdkError> {
        if options.service_id.is_none() && !self.service_id.trim().is_empty() {
            options.service_id = Some(self.service_id.clone());
        }
        if let Some((profile, purpose, requires_subject_host)) = anchor_host_profile(&anchor_type) {
            let Some(host) = self.host_context.as_ref() else {
                return Err(ChainSdkError::InvalidArgument(
                    "chain_anchor requires the Gateway Host identity for host-grounded anchors"
                        .into(),
                ));
            };
            if let Some(existing) = options.profile.as_deref() {
                if existing != profile {
                    return Err(ChainSdkError::InvalidArgument(format!(
                        "anchor profile {existing} does not match {profile} for this anchor type"
                    )));
                }
            }
            if requires_subject_host && options.subject_host.is_none() {
                return Err(ChainSdkError::InvalidArgument(
                    "host-grounded Address anchor requires subject_host".into(),
                ));
            }
            if !requires_subject_host && options.subject_host.is_some() {
                return Err(ChainSdkError::InvalidArgument(
                    "this host-grounded anchor profile forbids subject_host".into(),
                ));
            }
            options.profile = Some(profile.to_string());
            let claims = AnchorHostEvidenceClaims {
                anchor_type: anchor_type.clone(),
                issuer_did: self.sdk.participant_did().to_string(),
                payload_hash: payload_hash.to_string(),
                subject: options.subject.clone(),
                subject_host: options.subject_host.clone(),
                service_id: options.service_id.clone(),
                delegated_by_did: None,
                public_payload: options.public_payload.clone(),
                issuer_host: host.host_ref(),
            };
            let signing_input = claims
                .signing_input(profile)
                .map_err(|error| ChainSdkError::InvalidArgument(error.to_string()))?;
            let proof = host
                .sign_execution(purpose, &signing_input)
                .map_err(|error| ChainSdkError::SigningFailed(error.to_string()))?;
            options.issuer_host = Some(host.host_ref());
            options.issuer_host_proof = Some(proof);
        }
        self.sdk
            .create_anchor_with_options(anchor_type, payload_hash, valid_until, options)
            .await
    }

    async fn get_anchor(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError> {
        self.sdk.get_anchor(anchor_id).await
    }

    async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError> {
        self.sdk.revoke_anchor(anchor_id).await
    }

    async fn list_anchors_by_subject(
        &self,
        subject: &str,
        anchor_type: Option<AnchorType>,
    ) -> Result<Vec<AnchorSummary>, ChainSdkError> {
        self.sdk.list_anchors_by_subject(subject, anchor_type).await
    }

    async fn register_host_identity_anchor(
        &self,
        anchor: &HostIdentityAnchor,
    ) -> Result<HostIdentityAnchorRegistration, ChainSdkError> {
        self.sdk.register_host_identity_anchor(anchor).await
    }

    async fn get_host_identity_status(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<AttestedHostIdentityStatus, ChainSdkError> {
        self.sdk.get_host_identity_status(host_id, nonce).await
    }

    async fn offer_service_host_binding(
        &self,
        service_id: &str,
        host_id: &str,
        initial_host_key_binding_hash: &str,
        initial_hkb_generation: u64,
    ) -> Result<HostBindingClaims, ChainSdkError> {
        self.sdk
            .offer_service_host_binding(
                service_id,
                host_id,
                initial_host_key_binding_hash,
                initial_hkb_generation,
            )
            .await
    }

    async fn issue_service_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainSdkError> {
        self.sdk
            .issue_service_host_binding(claims, host_acceptance)
            .await
    }

    async fn issue_email_binding_vc(
        &self,
        subject_did: &str,
        email: &str,
        anchor_id: &str,
        subject_host: &str,
    ) -> Result<Option<VerifiableCredential>, ChainSdkError> {
        self.vc_issuer
            .issue(subject_did, email, anchor_id, subject_host)
            .await
            .map(Some)
    }

    async fn get_anchor_attested(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError> {
        let attested = self.sdk.get_anchor_attested(anchor_id, nonce).await?;
        if let Some(trust_root) = &self.trust_root {
            verify_attested_anchor(&attested, anchor_id, nonce, trust_root)?;
        }
        Ok(attested)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::ChainAnchorConfig;

    #[tokio::test]
    async fn disabled_config_returns_no_client() {
        let config = ChainAnchorConfig::default();
        assert!(from_config(&config, None, None).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn enabled_config_requires_identity_fields() {
        let config = ChainAnchorConfig {
            enabled: true,
            ..Default::default()
        };
        let error = from_config(&config, None, None)
            .await
            .err()
            .expect("config error");
        assert!(error.to_string().contains("controller_did"));
    }
}
