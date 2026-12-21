//! ServiceDID bootstrap and runtime root-key derivation through chain-sdk.
//!
//! The base Gateway, Advanced Gateway and Advanced/standalone all embed the
//! base library. All three therefore share this one bootstrap: they load (or
//! create) a local ServiceDID, then derive the DB, Seal, Code, admin and system
//! keys from it. The product-specific `RootDomain` keeps their key domains
//! disjoint while leaving one canonical root implementation.
//!
//! An explicit `[chain_anchor]` identity is used when configured. Otherwise a
//! local KeyVault is created under the storage directory, so a base Gateway
//! without chain-owner still has one ServiceDID root (chain-owner connectivity
//! is not required to open the database).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chain_sdk::did_sdk::{
    FileSelfIdentityStateStore, MemorySelfIdentityStateStore, SelfIdentity, SelfIdentityState,
    SelfIdentityStateStore,
};
use chain_sdk::keyvault_core::{
    resolve_password, KeyAlgorithm, KeyId, KeyNamespace, KeyVault, PasswordSource, PublicKey,
};
use chain_sdk::{
    build_key_vault, ChainSdkConfig, KeyVaultConfig, KeyVaultKeys, LocalServiceIdentity, SdkRole,
};
use secrecy::SecretString;

use crate::core::config::{ChainAnchorConfig, Config};
use crate::core::errors::{AppError, AppResult};

/// Product key domain for the shared ServiceDID root implementation.
///
/// The derivation inputs are versioned, and the domain separates a base
/// Gateway's keys from an Advanced deployment's keys even if an operator
/// accidentally points both products at the same KeyVault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootDomain {
    Gateway,
    Advanced,
}

impl RootDomain {
    /// Context prefix for the versioned runtime key labels.
    pub const fn context_prefix(self) -> &'static str {
        match self {
            Self::Gateway => "AIMail:gateway",
            Self::Advanced => "AIMail:advanced",
        }
    }

    /// Local-fallback KeyVault password environment variable.
    pub const fn local_password_env(self) -> &'static str {
        match self {
            Self::Gateway => "AIMAILGW_SERVICE_KEYSTORE_PASSWORD",
            Self::Advanced => "AIMAILADV_SERVICE_KEYSTORE_PASSWORD",
        }
    }

    const fn generated_name(self) -> &'static str {
        match self {
            Self::Gateway => "gateway-service",
            Self::Advanced => "advanced-service",
        }
    }

    const fn state_file_prefix(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Advanced => "advanced",
        }
    }
}

/// The five runtime keys derived from one ServiceDID.
///
/// `admin_key`/`system_key` are API Bearer leaves. They are not roots for any
/// other key; the ServiceDID is the sole root.
#[derive(Clone, Debug)]
pub struct RuntimeRootKeys {
    /// SQLCipher DB key (hex), derived only when storage encryption is enabled by the caller.
    pub db_key_hex: String,
    /// AES-GCM key sealing stored API-key hashes.
    pub seal_key: [u8; 32],
    /// Activation-code AEAD key.
    pub code_key: [u8; 32],
    /// Gateway-side admin API Bearer (hex).
    pub admin_key: String,
    /// Agent-side system API Bearer (hex).
    pub system_key: String,
}

/// Runtime service identity plus the local KeyVault used to derive keys.
pub struct ServiceIdentity {
    /// Local KeyVault holding ServiceDID/IssuerDID/operator keys.
    pub vault: Arc<dyn KeyVault>,
    /// ServiceDID (`service-did/`) key id.
    pub service_key: KeyId,
    /// ServiceDID public DID (`did:key:...`).
    pub service_did: String,
    /// IssuerDID (`issuer-did/`) key id, when configured.
    pub issuer_key: Option<KeyId>,
    /// IssuerDID public DID, when configured.
    pub issuer_did: Option<String>,
    /// chain-account/ operator key id, when configured.
    pub operator_key: Option<KeyId>,
    /// chain-account/ operator SS58, when configured.
    pub operator_ss58: Option<String>,
    /// ServiceID context (platform/ServiceID), when configured.
    pub service_id: String,
    /// Product domain used for derived key labels and local fallback naming.
    pub domain: RootDomain,
}

impl ServiceIdentity {
    /// Load/initialize the ServiceDID (and optional IssuerDID/operator keys).
    pub async fn load(
        config: &Config,
        allow_generate_service_did: bool,
        domain: RootDomain,
    ) -> AppResult<Self> {
        let anchor = &config.chain_anchor;
        let (kv_config, data_dir) = key_vault_config(config, anchor, domain)?;
        let vault = load_key_vault(config, domain)?;
        let stable_service_id = anchor.service_id.trim();
        if stable_service_id.is_empty() {
            return Err(AppError::Config(
                "chain_anchor.service_id is required to open the managed ServiceDID self-identity; \
                 a stable ServiceID is required and there is no ID=DID fallback"
                    .into(),
            ));
        }

        let (service_state, issuer_state) = identity_state_stores(&kv_config, &data_dir, domain)?;
        let manager = LocalServiceIdentity::open(vault.clone(), service_state, issuer_state)
            .await
            .map_err(|error| {
                AppError::Config(format!(
                    "open ServiceDID state ({}): {error}",
                    data_dir.display()
                ))
            })?;

        let configured_key = anchor.service_did_key.trim();
        let service_identities = manager
            .list_service_dids()
            .await
            .map_err(|error| AppError::Config(format!("list ServiceDID identities: {error}")))?;

        let identity: SelfIdentity = if !configured_key.is_empty() {
            // Pre-check the explicit key before adoption, so a typo cannot
            // persist an unrelated identity before failing.
            let service_keys = vault
                .list_keys(Some(KeyNamespace::ServiceDid))
                .await
                .map_err(|error| {
                    AppError::Config(format!("inspect ServiceDID KeyVault: {error}"))
                })?;
            if !service_keys.iter().any(|key| key.0 == configured_key) {
                return Err(AppError::Config(format!(
                    "service_did_key {} is not present in the ServiceDID KeyVault ({}). \
                     Configure an existing key or initialize the service identity first",
                    configured_key,
                    data_dir.display()
                )));
            }
            let mut found = manager
                .find_active_service_did(configured_key)
                .await
                .map_err(|error| {
                    AppError::Config(format!("resolve configured ServiceDID: {error}"))
                })?;
            if found.is_none() {
                // Explicit adoption for pre-state-store installations. Never
                // generate when the operator configured an exact identity, and
                // never infer a stable ServiceID from the DID.
                manager
                    .adopt_service_did_key(
                        stable_service_id,
                        &KeyId(configured_key.to_string()),
                        Some(domain.generated_name()),
                    )
                    .await
                    .map_err(|error| {
                        AppError::Config(format!(
                            "adopt configured ServiceDID key under ServiceID {stable_service_id}: {error}"
                        ))
                    })?;
                found = manager
                    .find_active_service_did(configured_key)
                    .await
                    .map_err(|error| {
                        AppError::Config(format!("resolve configured ServiceDID: {error}"))
                    })?;
            }
            found.ok_or_else(|| {
                AppError::Config(format!(
                    "service_did_key {} is not an active managed ServiceDID in {}; \
                     refusing to generate a replacement",
                    configured_key,
                    data_dir.display()
                ))
            })?
        } else {
            let mut active = service_identities
                .iter()
                .filter(|identity| identity.state == SelfIdentityState::Active)
                .cloned();
            let first = active.next();
            if active.next().is_some() {
                return Err(AppError::Config(format!(
                    "multiple active ServiceDID identities exist in {}; \
                     configure [chain_anchor].service_did_key explicitly",
                    data_dir.display()
                )));
            }
            match first {
                Some(identity) => identity,
                None if !service_identities.is_empty() => {
                    return Err(AppError::Config(format!(
                        "ServiceDID identities exist in {}, but none is active; refusing to generate a replacement",
                        data_dir.display()
                    )));
                }
                None => {
                    let existing = vault
                        .list_keys(Some(KeyNamespace::ServiceDid))
                        .await
                        .map_err(|error| {
                            AppError::Config(format!("inspect ServiceDID KeyVault: {error}"))
                        })?;
                    if !existing.is_empty() {
                        // Key material exists without managed state. Reading it
                        // automatically would resurrect an old identity after a
                        // state loss; require explicit configuration/initialization.
                        return Err(AppError::Config(format!(
                            "ServiceDID key material exists in {}, but no managed ServiceDID state exists; \
                             configure [chain_anchor].service_did_key or initialize the identity explicitly",
                            data_dir.display()
                        )));
                    }
                    if !allow_generate_service_did {
                        return Err(AppError::Config(format!(
                            "no ServiceDID found in {} and generation is disabled; configure \
                             [chain_anchor].service_did_key or initialize the service identity first",
                            data_dir.display()
                        )));
                    }
                    manager
                        .generate_service_did(stable_service_id, Some(domain.generated_name()))
                        .await
                        .map_err(|error| {
                            AppError::Internal(format!("generate ServiceDID: {error}"))
                        })?
                }
            }
        };
        if identity.self_id != stable_service_id {
            return Err(AppError::Config(format!(
                "managed ServiceDID identity self_id {} does not match configured \
                 chain_anchor.service_id {stable_service_id}; refusing to start with a \
                 different stable service identity",
                identity.self_id
            )));
        }
        if identity.state != SelfIdentityState::Active {
            return Err(AppError::Config(format!(
                "ServiceDID {} is not active; refusing to use it as the runtime root",
                identity.key_id.0
            )));
        }
        let service_key = identity.key_id;
        let service_did = identity.active_did;

        // Advanced's license issuer must be the ServiceID's IssuerDID. A
        // generic participant-did/ key may still be used for anchor signing,
        // but it is not silently promoted to a LicenseIssuerDID.
        let (issuer_key, issuer_did) = if anchor
            .participant_did_key
            .trim()
            .starts_with("issuer-did/")
        {
            load_optional_ed25519_did(&vault, &anchor.participant_did_key, KeyNamespace::IssuerDid)
                .await?
        } else {
            (None, None)
        };
        let (operator_key, operator_ss58) = if anchor.operator_key.trim().is_empty() {
            (None, None)
        } else {
            let key = KeyId(anchor.operator_key.trim().to_string());
            if key.namespace() != Some(KeyNamespace::ChainAccount) {
                return Err(AppError::Config(format!(
                    "chain_anchor.operator_key {} must use the chain-account/ namespace",
                    anchor.operator_key
                )));
            }
            let public = vault.public_key(&key).await.map_err(|error| {
                AppError::Config(format!(
                    "load operator key {}: {error}",
                    anchor.operator_key
                ))
            })?;
            let PublicKey::Sr25519(bytes) = public else {
                return Err(AppError::Config(
                    "chain_anchor.operator_key must be an Sr25519 chain-account key".into(),
                ));
            };
            let ss58 = chain_sdk::keyvault_core::crypto::account_id_to_ss58(&bytes, 42);
            (Some(key), Some(ss58))
        };

        Ok(Self {
            vault,
            service_key,
            service_did,
            issuer_key,
            issuer_did,
            operator_key,
            operator_ss58,
            service_id: stable_service_id.to_string(),
            domain,
        })
    }

    /// Derive the 32-byte secret for a versioned context.
    pub async fn derive(&self, context: &[u8]) -> AppResult<[u8; 32]> {
        let secret = self
            .vault
            .derive_key(&self.service_key, KeyNamespace::ServiceDid, context, 32)
            .await
            .map_err(|error| {
                AppError::Config(format!(
                    "derive ServiceDID key for {}: {error}",
                    String::from_utf8_lossy(context)
                ))
            })?;
        secret.as_bytes().try_into().map_err(|_| {
            AppError::Internal(format!(
                "derive_key returned {} bytes, expected 32",
                secret.len()
            ))
        })
    }

    /// Derive the complete runtime key set from this ServiceDID.
    ///
    /// Contexts are intentionally versioned (`:v1`) and product-scoped. Do not
    /// change a label in place: an old database/credential belongs to the old
    /// context, and the release policy for this root is reinstall, not in-place
    /// migration.
    pub async fn derive_runtime_keys(&self) -> AppResult<RuntimeRootKeys> {
        let prefix = self.domain.context_prefix();
        let db_ctx = format!("{prefix}:db:v1");
        let seal_ctx = format!("{prefix}:seal:v1");
        let code_ctx = format!("{prefix}:code:v1");
        let admin_ctx = format!("{prefix}:admin:v1");
        let system_ctx = format!("{prefix}:system:v1");
        let db = self.derive(db_ctx.as_bytes()).await?;
        let seal = self.derive(seal_ctx.as_bytes()).await?;
        let code = self.derive(code_ctx.as_bytes()).await?;
        let admin = self.derive(admin_ctx.as_bytes()).await?;
        let system = self.derive(system_ctx.as_bytes()).await?;
        Ok(RuntimeRootKeys {
            db_key_hex: hex::encode(db),
            seal_key: seal,
            code_key: code,
            admin_key: hex::encode(admin),
            system_key: hex::encode(system),
        })
    }

    /// Sign a license body with the configured IssuerDID key.
    pub async fn sign_issuer(&self, payload: &[u8]) -> AppResult<Vec<u8>> {
        let key = self.issuer_key.as_ref().ok_or_else(|| {
            AppError::Config(
                "chain_anchor.participant_did_key must be an issuer-did/ key to sign licenses"
                    .into(),
            )
        })?;
        let signature = self
            .vault
            .sign_checked(key, payload, KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519)
            .await
            .map_err(|error| AppError::Internal(format!("sign license with IssuerDID: {error}")))?;
        Ok(signature.0)
    }
}

/// Build the KeyVault described by the shared `[chain_anchor]` identity
/// settings (or the local data-directory fallback).
pub fn load_key_vault(config: &Config, domain: RootDomain) -> AppResult<Arc<dyn KeyVault>> {
    let anchor = &config.chain_anchor;
    let (key_vault_config, _) = key_vault_config(config, anchor, domain)?;
    let resolved_password = resolve_optional_password(&key_vault_config)?;
    let sdk_config = ChainSdkConfig {
        role: SdkRole::Issuer,
        key_vault: key_vault_config,
        resolved_password,
        ..Default::default()
    };
    build_key_vault(&sdk_config)
        .map_err(|error| AppError::Config(format!("service identity KeyVault: {error}")))
}

async fn load_optional_ed25519_did(
    vault: &Arc<dyn KeyVault>,
    key_id: &str,
    namespace: KeyNamespace,
) -> AppResult<(Option<KeyId>, Option<String>)> {
    let trimmed = key_id.trim();
    if trimmed.is_empty() {
        return Ok((None, None));
    }
    let key = KeyId(trimmed.to_string());
    if key.namespace() != Some(namespace) {
        return Err(AppError::Config(format!(
            "key {trimmed} must use the {namespace:?} namespace"
        )));
    }
    let public = vault
        .public_key(&key)
        .await
        .map_err(|error| AppError::Config(format!("load key {trimmed}: {error}")))?;
    let PublicKey::Ed25519(bytes) = public else {
        return Err(AppError::Config(format!(
            "key {trimmed} must be an Ed25519 {namespace:?} key"
        )));
    };
    Ok((
        Some(key),
        Some(chain_sdk::keyvault_core::crypto::encode_did_key(&bytes)),
    ))
}

fn identity_state_stores(
    kv_config: &KeyVaultConfig,
    data_dir: &Path,
    domain: RootDomain,
) -> AppResult<(
    Arc<dyn SelfIdentityStateStore>,
    Arc<dyn SelfIdentityStateStore>,
)> {
    if kv_config.scheme == "memory-keystore" {
        return Ok((
            Arc::new(MemorySelfIdentityStateStore::new()),
            Arc::new(MemorySelfIdentityStateStore::new()),
        ));
    }
    std::fs::create_dir_all(data_dir).map_err(|error| {
        AppError::Config(format!(
            "create service identity state dir {}: {error}",
            data_dir.display()
        ))
    })?;
    let prefix = domain.state_file_prefix();
    Ok((
        Arc::new(FileSelfIdentityStateStore::new(
            data_dir.join(format!("{prefix}-service.self-identity.json")),
        )),
        Arc::new(FileSelfIdentityStateStore::new(
            data_dir.join(format!("{prefix}-issuer.self-identity.json")),
        )),
    ))
}

fn key_vault_config(
    config: &Config,
    anchor: &ChainAnchorConfig,
    domain: RootDomain,
) -> AppResult<(KeyVaultConfig, PathBuf)> {
    let default_path = PathBuf::from("./aimail-gateway-chain-keys");
    let use_anchor = anchor.enabled
        || !anchor.service_did_key.trim().is_empty()
        || !anchor.participant_did_key.trim().is_empty()
        || anchor.key_vault_scheme == "memory-keystore"
        || anchor.key_vault_path != default_path;

    let mut cfg = KeyVaultConfig::default();
    let data_dir = if use_anchor {
        cfg.scheme = anchor.key_vault_scheme.clone();
        cfg.path = anchor.key_vault_path.clone();
        cfg.password_env = anchor.password_env.clone();
        cfg.password_file = anchor.password_file.clone();
        cfg.allow_auto_generate_password = anchor.allow_auto_generate_password;
        cfg.keys = KeyVaultKeys {
            operator: if anchor.operator_key.trim().is_empty() {
                "chain-account/operator-1".into()
            } else {
                anchor.operator_key.clone()
            },
            participant_did: if anchor.participant_did_key.trim().is_empty() {
                "participant-did/issuer".into()
            } else {
                anchor.participant_did_key.clone()
            },
        };
        cfg.path.clone()
    } else {
        // Target mode for a standalone/Advanced deployment without an explicit
        // chain-anchor identity: one local identity per data directory.
        cfg.scheme = "file-keystore".into();
        cfg.path = config.storage.path.join("service-identity-keys");
        cfg.password_env = domain.local_password_env().into();
        cfg.password_file = config
            .storage
            .path
            .join("service-identity-keyvault.password");
        cfg.allow_auto_generate_password = true;
        cfg.keys = KeyVaultKeys {
            operator: "chain-account/operator-1".into(),
            participant_did: "participant-did/issuer".into(),
        };
        config.storage.path.clone()
    };
    Ok((cfg, data_dir))
}

fn resolve_optional_password(config: &KeyVaultConfig) -> AppResult<Option<SecretString>> {
    if config.scheme != "file-keystore" {
        return Ok(None);
    }
    if let Ok(password) = std::env::var(&config.password_env) {
        if !password.is_empty() {
            return Ok(Some(SecretString::from(password)));
        }
    }
    let source = if config.password_file.exists() {
        PasswordSource::File(config.password_file.clone())
    } else if config.allow_auto_generate_password {
        PasswordSource::AutoGenerate {
            target_file: config.password_file.clone(),
        }
    } else {
        return Err(AppError::Config(format!(
            "service identity KeyVault password unavailable: set {} or create {}",
            config.password_env,
            config.password_file.display()
        )));
    };
    resolve_password(&source)
        .map(Some)
        .map_err(|error| AppError::Config(format!("service identity KeyVault password: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_domains_have_distinct_key_labels() {
        assert_eq!(RootDomain::Gateway.context_prefix(), "AIMail:gateway");
        assert_eq!(RootDomain::Advanced.context_prefix(), "AIMail:advanced");
        assert_ne!(
            RootDomain::Gateway.context_prefix(),
            RootDomain::Advanced.context_prefix()
        );
        assert_ne!(
            RootDomain::Gateway.local_password_env(),
            RootDomain::Advanced.local_password_env()
        );
    }

    #[tokio::test]
    async fn runtime_keys_are_stable_and_domain_separated() {
        let mut config = Config::default();
        config.chain_anchor.key_vault_scheme = "memory-keystore".into();
        config.chain_anchor.service_id = "service:test".into();
        let gateway = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("gateway ServiceDID");
        let first = gateway.derive_runtime_keys().await.expect("runtime keys");
        let second = gateway
            .derive_runtime_keys()
            .await
            .expect("runtime keys again");
        assert_eq!(first.db_key_hex, second.db_key_hex);
        assert_eq!(first.seal_key, second.seal_key);
        assert_eq!(first.code_key, second.code_key);
        assert_eq!(first.admin_key, second.admin_key);
        assert_eq!(first.system_key, second.system_key);
        assert_eq!(first.db_key_hex.len(), 64);

        // The same ServiceDID under the Advanced domain must not collide.
        let advanced = ServiceIdentity {
            vault: gateway.vault.clone(),
            service_key: gateway.service_key.clone(),
            service_did: gateway.service_did.clone(),
            issuer_key: gateway.issuer_key.clone(),
            issuer_did: gateway.issuer_did.clone(),
            operator_key: gateway.operator_key.clone(),
            operator_ss58: gateway.operator_ss58.clone(),
            service_id: gateway.service_id.clone(),
            domain: RootDomain::Advanced,
        };
        let advanced_keys = advanced.derive_runtime_keys().await.expect("advanced keys");
        assert_ne!(first.db_key_hex, advanced_keys.db_key_hex);
        assert_ne!(first.seal_key, advanced_keys.seal_key);
        assert_ne!(first.admin_key, advanced_keys.admin_key);
    }

    fn file_config(root: &std::path::Path) -> Config {
        let mut config = Config::default();
        config.storage.path = root.to_path_buf();
        config.chain_anchor.service_id = "service:test".into();
        config
    }

    #[tokio::test]
    async fn file_state_persists_the_service_did_across_restart() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config = file_config(temp.path());
        let first = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("first ServiceDID");
        let first_key = first.service_key.clone();
        let first_did = first.service_did.clone();
        let first_keys = first
            .derive_runtime_keys()
            .await
            .expect("first runtime keys");
        let state_file = temp.path().join("gateway-service.self-identity.json");
        assert!(
            state_file.is_file(),
            "service identity state must be persisted"
        );

        let second = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("restart ServiceDID");
        assert_eq!(second.service_key.0, first_key.0);
        assert_eq!(second.service_did, first_did);
        let second_keys = second
            .derive_runtime_keys()
            .await
            .expect("second runtime keys");
        assert_eq!(first_keys.db_key_hex, second_keys.db_key_hex);
        assert_eq!(first_keys.seal_key, second_keys.seal_key);
        assert_eq!(first_keys.admin_key, second_keys.admin_key);
    }

    #[tokio::test]
    async fn lost_state_does_not_auto_adopt_or_replace_an_existing_service_key() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config = file_config(temp.path());
        let first = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("first ServiceDID");
        let key_id = first.service_key.0.clone();
        std::fs::remove_file(temp.path().join("gateway-service.self-identity.json"))
            .expect("remove service state");

        let error = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .err()
            .expect("state loss must fail closed");
        let message = error.to_string();
        assert!(
            message.contains("key material exists") || message.contains("no managed ServiceDID"),
            "unexpected error: {message}"
        );
        let vault = load_key_vault(&config, RootDomain::Gateway).expect("vault");
        let keys = vault
            .list_keys(Some(KeyNamespace::ServiceDid))
            .await
            .expect("list service keys");
        assert_eq!(keys.len(), 1, "no replacement identity may be generated");
        assert_eq!(keys[0].0, key_id);
    }

    #[tokio::test]
    async fn configured_service_did_key_is_explicitly_adopted() {
        let temp = tempfile::tempdir().expect("tempdir");
        let base = file_config(temp.path());
        let first = ServiceIdentity::load(&base, true, RootDomain::Gateway)
            .await
            .expect("first ServiceDID");
        let key_id = first.service_key.0.clone();
        let did = first.service_did.clone();

        let key_vault_path = temp.path().join("service-identity-keys");
        let password_file = temp.path().join("service-identity-keyvault.password");
        let mut explicit = Config::default();
        explicit.storage.path = temp.path().to_path_buf();
        explicit.chain_anchor.service_id = "service:test".into();
        explicit.chain_anchor.service_did_key = key_id.clone();
        explicit.chain_anchor.key_vault_path = key_vault_path.clone();
        explicit.chain_anchor.password_file = password_file;
        let adopted = ServiceIdentity::load(&explicit, true, RootDomain::Gateway)
            .await
            .expect("adopt configured ServiceDID");
        assert_eq!(adopted.service_key.0, key_id);
        assert_eq!(adopted.service_did, did);
        assert!(
            key_vault_path
                .join("gateway-service.self-identity.json")
                .is_file(),
            "adoption must persist the managed state"
        );
    }

    #[tokio::test]
    async fn empty_service_id_cannot_open_a_managed_service_did() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut config = file_config(temp.path());
        config.chain_anchor.service_id.clear();
        let error = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .err()
            .expect("empty ServiceID must be rejected");
        assert!(
            error.to_string().contains("service_id"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn configured_service_id_must_match_managed_self_id() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut config = file_config(temp.path());
        config.chain_anchor.key_vault_path = temp.path().join("service-identity-keys");
        config.chain_anchor.password_file = temp.path().join("service-identity-keyvault.password");
        let first = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("first ServiceDID");
        let key_id = first.service_key.0.clone();

        let mut other = config.clone();
        other.chain_anchor.service_id = "service:other".into();
        let error = ServiceIdentity::load(&other, true, RootDomain::Gateway)
            .await
            .err()
            .expect("a different configured ServiceID must fail");
        assert!(
            error.to_string().contains("does not match"),
            "unexpected error: {error}"
        );

        let mut explicit = config.clone();
        explicit.chain_anchor.service_id = "service:other".into();
        explicit.chain_anchor.key_vault_path = temp.path().join("service-identity-keys");
        explicit.chain_anchor.password_file =
            temp.path().join("service-identity-keyvault.password");
        explicit.chain_anchor.password_env = "AIMAILGW_CHAIN_KEYSTORE_PASSWORD".into();
        explicit.chain_anchor.service_did_key = key_id;
        let error = ServiceIdentity::load(&explicit, true, RootDomain::Gateway)
            .await
            .err()
            .expect("a configured key under another ServiceID must fail");
        assert!(
            error.to_string().contains("does not match"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn configured_missing_service_key_does_not_generate() {
        let temp = tempfile::tempdir().expect("tempdir");
        let key_vault_path = temp.path().join("keys");
        let mut explicit = Config::default();
        explicit.storage.path = temp.path().to_path_buf();
        explicit.chain_anchor.service_id = "service:test".into();
        explicit.chain_anchor.service_did_key = "service-did/missing".into();
        explicit.chain_anchor.key_vault_path = key_vault_path;
        explicit.chain_anchor.password_file = temp.path().join("password");
        let error = ServiceIdentity::load(&explicit, true, RootDomain::Gateway)
            .await
            .err()
            .expect("missing configured key must fail");
        assert!(
            error.to_string().contains("is not present"),
            "unexpected error: {error}"
        );
        let vault = load_key_vault(&explicit, RootDomain::Gateway).expect("vault");
        let keys = vault
            .list_keys(Some(KeyNamespace::ServiceDid))
            .await
            .expect("list service keys");
        assert!(keys.is_empty(), "no ServiceDID key may be generated");
    }
}
