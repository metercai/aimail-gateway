//! Gateway anchor source (M3.0b): chain-owner through chain-sdk.
//!
//! The gateway no longer owns an anchor authority. Reads are proxied through chain-sdk; G8 proofs
//! are passed through untouched and optionally verified against the configured trust root.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::{
    AnchorCreateOptions, AnchorRecord, AnchorType, AttestedAnchor, ChainSdk, ChainSdkConfig,
    ChainSdkError, ChainSdkMode, DidConfig, KeyVaultConfig, KeyVaultKeys, ParticipantConfig,
    SdkRole, build_centralized_chain_sdk, verify_attested_anchor,
};

/// Anchor read source used by the gateway's `/api/v1/did/anchor/:id` entry point.
#[async_trait]
pub trait AnchorSource: Send + Sync {
    /// The gateway Issuer participant DID.
    fn participant_did(&self) -> &str;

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

    /// List anchors by type/submitter; the recipient-key lookup filters by subject.
    async fn list_anchors(
        &self,
        anchor_type: Option<AnchorType>,
        submitter_id: Option<u32>,
    ) -> Result<Vec<AnchorRecord>, ChainSdkError> {
        let _ = (anchor_type, submitter_id);
        Err(ChainSdkError::InvalidArgument(
            "anchor source does not implement listing".into(),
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
    {
        return Err(crate::core::errors::AppError::Config(
            "chain_anchor requires controller_did, operator_key and participant_did_key".into(),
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
    let sdk = build_centralized_chain_sdk(&sdk_config)
        .map_err(|error| crate::core::errors::AppError::Config(format!("chain_anchor: {error}")))?;
    Ok(Some(Arc::new(ChainSdkAnchorClient::new(
        sdk,
        config.attestation_trust_root.clone(),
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
    use chain_sdk::keyvault_core::{PasswordSource, resolve_password};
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
}

impl ChainSdkAnchorClient {
    /// Build a source from a chain-sdk client. `trust_root` is the pinned attestation signer
    /// (`did:key`); when present, every attestation is verified before leaving the gateway.
    #[must_use]
    pub fn new(sdk: Arc<dyn ChainSdk>, trust_root: Option<String>) -> Self {
        Self { sdk, trust_root }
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

    async fn create_anchor(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
        options: AnchorCreateOptions,
    ) -> Result<String, ChainSdkError> {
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

    async fn list_anchors(
        &self,
        anchor_type: Option<AnchorType>,
        submitter_id: Option<u32>,
    ) -> Result<Vec<AnchorRecord>, ChainSdkError> {
        self.sdk.list_anchors(anchor_type, submitter_id).await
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
