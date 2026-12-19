//! Gateway anchor source (M3.0b): chain-owner through chain-sdk.
//!
//! The gateway no longer owns an anchor authority. Reads are proxied through chain-sdk; G8 proofs
//! are passed through untouched and optionally verified against the configured trust root.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::keyvault_core::{KeyId, KeyNamespace, PublicKey};
use chain_sdk::{
    build_centralized_chain_sdk_with_vault, build_key_vault, verify_attested_anchor,
    AnchorCreateOptions, AnchorRecord, AnchorSummary, AnchorType, AttestedAnchor, ChainSdk,
    ChainSdkConfig, ChainSdkError, ChainSdkMode, DidConfig, KeyVaultConfig, KeyVaultKeys,
    ParticipantConfig, SdkRole,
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

    /// Optional ServiceDID context (instance identity).
    fn service_did(&self) -> Option<&str> {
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
}

/// Build the gateway anchor client from `[chain_anchor]`.
pub fn from_config(
    config: &crate::core::config::ChainAnchorConfig,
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
        resolved_password,
        ..Default::default()
    };
    let vault = build_key_vault(&sdk_config)
        .map_err(|error| crate::core::errors::AppError::Config(format!("chain_anchor: {error}")))?;
    let sdk = build_centralized_chain_sdk_with_vault(&sdk_config, vault.clone())
        .map_err(|error| crate::core::errors::AppError::Config(format!("chain_anchor: {error}")))?;
    let service_did = if config.service_did_key.trim().is_empty() {
        None
    } else {
        // The ServiceDID lifecycle/state is owned by `core::service_identity`
        // (LocalServiceIdentity). This anchor client only needs the public DID
        // of the configured active key; reading it from the same host KeyVault
        // avoids maintaining a second identity state store here.
        let key = KeyId(config.service_did_key.trim().to_string());
        if key.namespace() != Some(KeyNamespace::ServiceDid) {
            return Err(crate::core::errors::AppError::Config(format!(
                "service_did_key {} is not in the service-did namespace",
                config.service_did_key
            )));
        }
        let public = futures_executor::block_on(vault.public_key(&key)).map_err(|error| {
            crate::core::errors::AppError::Config(format!(
                "service_did_key {} could not be loaded: {error}",
                config.service_did_key
            ))
        })?;
        let PublicKey::Ed25519(bytes) = public else {
            return Err(crate::core::errors::AppError::Config(format!(
                "service_did_key {} must be an Ed25519 service-did key",
                config.service_did_key
            )));
        };
        Some(chain_sdk::keyvault_core::crypto::encode_did_key(&bytes))
    };
    Ok(Some(Arc::new(ChainSdkAnchorClient::new(
        sdk,
        config.attestation_trust_root.clone(),
        config.service_id.clone(),
        service_did,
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
    service_did: Option<String>,
}

impl ChainSdkAnchorClient {
    /// Build a source from a chain-sdk client. `trust_root` is the pinned attestation signer
    /// (`did:key`); when present, every attestation is verified before leaving the gateway.
    #[must_use]
    pub fn new(
        sdk: Arc<dyn ChainSdk>,
        trust_root: Option<String>,
        service_id: String,
        service_did: Option<String>,
    ) -> Self {
        Self {
            sdk,
            trust_root,
            service_id,
            service_did,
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

    fn service_did(&self) -> Option<&str> {
        self.service_did.as_deref()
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

    #[test]
    fn disabled_config_returns_no_client() {
        let config = ChainAnchorConfig::default();
        assert!(from_config(&config).unwrap().is_none());
    }

    #[test]
    fn enabled_config_requires_identity_fields() {
        let config = ChainAnchorConfig {
            enabled: true,
            ..Default::default()
        };
        let error = from_config(&config).err().expect("config error");
        assert!(error.to_string().contains("controller_did"));
    }
}
