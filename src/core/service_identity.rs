//! ServiceID bootstrap and runtime root-key derivation through chain-sdk.
//!
//! The base Gateway, Advanced Gateway and Advanced/standalone all embed the
//! base library. All three therefore share this one bootstrap: they load (or
//! create) a local ServiceID key, then derive the DB, Seal, Code, admin and
//! system keys from it. The product-specific `RootDomain` keeps their key
//! domains disjoint while leaving one canonical root implementation.
//!
//! A ServiceID is a canonical bare `did:web` DID. The service and issuer
//! verification methods are the `#service` (authentication) and
//! `#issuer-mail` (assertionMethod) DID URLs of that ServiceID; chain-owner
//! records their role/scope bindings separately. There is no local
//! service or issuer DID identity state: a configured or sole KeyVault key is
//! referenced directly.
//!
//! An explicit `[chain_anchor]` identity is used when configured. Otherwise a
//! local KeyVault is created under the storage directory, so a base Gateway
//! without chain-owner still has one ServiceID root (chain-owner connectivity
//! is not required to open the database).

use std::path::PathBuf;
use std::sync::Arc;

use chain_sdk::keyvault_core::{
    resolve_password, KeyAlgorithm, KeyId, KeyNamespace, KeyVault, PasswordSource, PublicKey,
};
use chain_sdk::{build_key_vault, ChainSdkConfig, KeyVaultConfig, KeyVaultKeys, SdkRole};
use secrecy::SecretString;

use crate::core::config::{ChainAnchorConfig, Config};
use crate::core::errors::{AppError, AppResult};

/// Product key domain for the shared ServiceID root implementation.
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
}

/// The five runtime keys derived from one ServiceID.
///
/// `admin_key`/`system_key` are API Bearer leaves. They are not roots for any
/// other key; the ServiceID is the sole root.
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

/// Runtime ServiceID plus the local KeyVault used to derive keys.
pub struct ServiceIdentity {
    /// Local KeyVault holding the ServiceID/issuer/operator keys.
    pub vault: Arc<dyn KeyVault>,
    /// ServiceID `#service` verification method key id.
    pub service_key: KeyId,
    /// Stable bare `did:web` ServiceID.
    pub service_id: String,
    /// `did:web:<id>#service` authentication verification method.
    pub service_verification_method: String,
    /// Issuer verification method (`#issuer-mail`), when an issuer key is configured.
    pub issuer_verification_method: Option<String>,
    /// Issuer key id (`issuer-did/`), when configured.
    pub issuer_key: Option<KeyId>,
    /// Issuer `did:key` authority derived from the issuer key, when configured.
    pub issuer_did: Option<String>,
    /// chain-account/ operator key id, when configured.
    pub operator_key: Option<KeyId>,
    /// chain-account/ operator SS58, when configured.
    pub operator_ss58: Option<String>,
    /// Product domain used for derived key labels and local fallback naming.
    pub domain: RootDomain,
}

impl ServiceIdentity {
    /// Load/initialize the ServiceID key (and optional issuer/operator keys).
    ///
    /// There is no local active/inactive ServiceID state and no state file. A configured
    /// `service_did_key` must already exist; without one the sole `service-did/` key is used and
    /// a new one is generated only when generation is allowed.
    pub async fn load(
        config: &Config,
        allow_generate_service_did: bool,
        domain: RootDomain,
    ) -> AppResult<Self> {
        let anchor = &config.chain_anchor;
        let vault = load_key_vault(config, domain)?;
        let stable_service_id = anchor.service_id.trim();
        if stable_service_id.is_empty() {
            return Err(AppError::Config(
                "chain_anchor.service_id is required; ServiceID is the stable did:web identifier"
                    .into(),
            ));
        }
        chain_sdk::validate_service_id(stable_service_id).map_err(|error| {
            AppError::Config(format!(
                "chain_anchor.service_id must be a canonical bare did:web ServiceID: {error}"
            ))
        })?;
        let service_key = load_service_key(
            &vault,
            anchor.service_did_key.trim(),
            allow_generate_service_did,
        )
        .await?;
        let service_verification_method = format!("{stable_service_id}#service");

        // Issuer verification method of the mail business scope. A generic participant-did/
        // key may still be used for chain-sdk writes, but it is not silently promoted to the
        // ServiceID issuer method.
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
        let issuer_verification_method = issuer_key
            .as_ref()
            .map(|_| format!("{stable_service_id}#issuer-mail"));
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
            service_id: stable_service_id.to_string(),
            service_verification_method,
            issuer_verification_method,
            issuer_key,
            issuer_did,
            operator_key,
            operator_ss58,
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
                    "derive ServiceID key for {}: {error}",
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

    /// Derive the complete runtime key set from this ServiceID.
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

    /// Sign a license body with the configured Issuer verification-method key.
    pub async fn sign_issuer(&self, payload: &[u8]) -> AppResult<Vec<u8>> {
        let key = self.issuer_key.as_ref().ok_or_else(|| {
            AppError::Config(
                "chain_anchor.participant_did_key must be an issuer-did/ key to sign with the \
                 ServiceID issuer verification method"
                    .into(),
            )
        })?;
        let signature = self
            .vault
            .sign_checked(key, payload, KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519)
            .await
            .map_err(|error| {
                AppError::Internal(format!("sign with ServiceID issuer method: {error}"))
            })?;
        Ok(signature.0)
    }
}

/// Use the configured ServiceID key, or the sole existing `service-did/` key.
async fn load_service_key(
    vault: &Arc<dyn KeyVault>,
    configured: &str,
    allow_generate: bool,
) -> AppResult<KeyId> {
    let key = if !configured.is_empty() {
        let key = KeyId(configured.to_string());
        if key.namespace() != Some(KeyNamespace::ServiceDid) {
            return Err(AppError::Config(format!(
                "service_did_key {configured} must use the service-did/ namespace"
            )));
        }
        match vault.public_key(&key).await {
            Ok(PublicKey::Ed25519(_)) => key,
            Ok(_) => {
                return Err(AppError::Config(format!(
                    "service_did_key {configured} must be an Ed25519 key"
                )))
            }
            Err(error) => {
                return Err(AppError::Config(format!(
                    "service_did_key {configured} is not present in the ServiceID KeyVault: {error}"
                )))
            }
        }
    } else {
        let keys = vault
            .list_keys(Some(KeyNamespace::ServiceDid))
            .await
            .map_err(|error| AppError::Config(format!("inspect ServiceID KeyVault: {error}")))?;
        match keys.len() {
            0 if !allow_generate => {
                return Err(AppError::Config(
                    "no ServiceID key found and generation is disabled; configure \
                     [chain_anchor].service_did_key or initialize the service key first"
                        .into(),
                ))
            }
            0 => vault
                .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
                .await
                .map_err(|error| AppError::Internal(format!("generate ServiceID key: {error}")))?,
            1 => keys.into_iter().next().expect("one key"),
            _ => {
                return Err(AppError::Config(
                    "multiple service-did/ keys exist; configure [chain_anchor].service_did_key \
                     explicitly"
                        .into(),
                ))
            }
        }
    };
    let public = vault
        .public_key(&key)
        .await
        .map_err(|error| AppError::Config(format!("load ServiceID key {}: {error}", key.0)))?;
    let PublicKey::Ed25519(_) = public else {
        return Err(AppError::Config(format!(
            "ServiceID key {} must be an Ed25519 key",
            key.0
        )));
    };
    Ok(key)
}

/// Build the KeyVault described by the shared `[chain_anchor]` identity
/// settings (or the local data-directory fallback).
pub fn load_key_vault(config: &Config, domain: RootDomain) -> AppResult<Arc<dyn KeyVault>> {
    let anchor = &config.chain_anchor;
    let key_vault_config = key_vault_config(config, anchor, domain);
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

fn key_vault_config(
    config: &Config,
    anchor: &ChainAnchorConfig,
    domain: RootDomain,
) -> KeyVaultConfig {
    let default_path = PathBuf::from("./aimail-gateway-chain-keys");
    let use_anchor = anchor.enabled
        || !anchor.service_did_key.trim().is_empty()
        || !anchor.participant_did_key.trim().is_empty()
        || anchor.key_vault_scheme == "memory-keystore"
        || anchor.key_vault_path != default_path;

    if use_anchor {
        KeyVaultConfig {
            scheme: anchor.key_vault_scheme.clone(),
            path: anchor.key_vault_path.clone(),
            password_env: anchor.password_env.clone(),
            password_file: anchor.password_file.clone(),
            allow_auto_generate_password: anchor.allow_auto_generate_password,
            keys: KeyVaultKeys {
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
            },
        }
    } else {
        // Target mode for a standalone/Advanced deployment without an explicit
        // chain-anchor identity: one local identity per data directory.
        KeyVaultConfig {
            scheme: "file-keystore".into(),
            path: config.storage.path.join("service-identity-keys"),
            password_env: domain.local_password_env().into(),
            password_file: config
                .storage
                .path
                .join("service-identity-keyvault.password"),
            allow_auto_generate_password: true,
            keys: KeyVaultKeys {
                operator: "chain-account/operator-1".into(),
                participant_did: "participant-did/issuer".into(),
            },
        }
    }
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

    const SERVICE_ID: &str = "did:web:gateway.test";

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
        config.chain_anchor.service_id = SERVICE_ID.into();
        let gateway = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("gateway ServiceID");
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

        // The same ServiceID under the Advanced domain must not collide.
        let advanced = ServiceIdentity {
            vault: gateway.vault.clone(),
            service_key: gateway.service_key.clone(),
            service_id: gateway.service_id.clone(),
            service_verification_method: gateway.service_verification_method.clone(),
            issuer_verification_method: gateway.issuer_verification_method.clone(),
            issuer_key: gateway.issuer_key.clone(),
            issuer_did: gateway.issuer_did.clone(),
            operator_key: gateway.operator_key.clone(),
            operator_ss58: gateway.operator_ss58.clone(),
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
        config.chain_anchor.service_id = SERVICE_ID.into();
        config
    }

    #[tokio::test]
    async fn file_key_persists_across_restart_without_identity_state() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config = file_config(temp.path());
        let first = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("first ServiceID");
        let first_key = first.service_key.clone();
        let first_keys = first
            .derive_runtime_keys()
            .await
            .expect("first runtime keys");
        assert!(
            !temp
                .path()
                .join("gateway-service.self-identity.json")
                .exists(),
            "legacy identity state file must not be written"
        );

        let second = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("restart ServiceID");
        assert_eq!(second.service_key.0, first_key.0);
        assert_eq!(
            second.service_verification_method,
            format!("{SERVICE_ID}#service")
        );
        let second_keys = second
            .derive_runtime_keys()
            .await
            .expect("second runtime keys");
        assert_eq!(first_keys.db_key_hex, second_keys.db_key_hex);
        assert_eq!(first_keys.seal_key, second_keys.seal_key);
        assert_eq!(first_keys.admin_key, second_keys.admin_key);
    }

    #[tokio::test]
    async fn configure_service_key_explicitly() {
        let temp = tempfile::tempdir().expect("tempdir");
        let base = file_config(temp.path());
        let first = ServiceIdentity::load(&base, true, RootDomain::Gateway)
            .await
            .expect("first ServiceID");
        let key_id = first.service_key.0.clone();

        let mut explicit = base.clone();
        explicit.chain_anchor.service_did_key = key_id.clone();
        explicit.chain_anchor.key_vault_path = temp.path().join("service-identity-keys");
        explicit.chain_anchor.password_file =
            temp.path().join("service-identity-keyvault.password");
        let second = ServiceIdentity::load(&explicit, true, RootDomain::Gateway)
            .await
            .expect("configured ServiceID key");
        assert_eq!(second.service_key.0, key_id);
    }

    #[tokio::test]
    async fn empty_service_id_cannot_open_a_service_identity() {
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
    async fn service_id_must_be_a_bare_did_web() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut config = file_config(temp.path());
        config.chain_anchor.service_id = "service:test".into();
        let error = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .err()
            .expect("non did:web ServiceID must be rejected");
        assert!(
            error.to_string().contains("did:web"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn multiple_service_keys_need_an_explicit_choice() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config = file_config(temp.path());
        let first = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("first ServiceID");
        first
            .vault
            .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
            .await
            .expect("second key");
        let error = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .err()
            .expect("ambiguity must fail closed");
        assert!(
            error.to_string().contains("service_did_key"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn configured_missing_service_key_does_not_generate() {
        let temp = tempfile::tempdir().expect("tempdir");
        let key_vault_path = temp.path().join("keys");
        let mut explicit = Config::default();
        explicit.storage.path = temp.path().to_path_buf();
        explicit.chain_anchor.service_id = SERVICE_ID.into();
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
        assert!(keys.is_empty(), "no ServiceID key may be generated");
    }

    #[tokio::test]
    async fn issuer_method_is_derived_from_the_issuer_key() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut config = file_config(temp.path());
        let identity = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("identity");
        let issuer_key = identity
            .vault
            .generate(KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519)
            .await
            .expect("issuer key");
        config.chain_anchor.participant_did_key = issuer_key.0.clone();
        config.chain_anchor.key_vault_path = temp.path().join("service-identity-keys");
        config.chain_anchor.password_file = temp.path().join("service-identity-keyvault.password");
        let identity = ServiceIdentity::load(&config, true, RootDomain::Gateway)
            .await
            .expect("identity with issuer");
        assert_eq!(identity.issuer_key, Some(issuer_key));
        assert_eq!(
            identity.issuer_verification_method.as_deref(),
            Some(format!("{SERVICE_ID}#issuer-mail").as_str())
        );
        assert!(identity
            .issuer_did
            .as_deref()
            .unwrap()
            .starts_with("did:key:"));
    }
}
