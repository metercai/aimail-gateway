//! Gateway process Host identity and Address-authority material.
//!
//! The Gateway's own Host main is distinct from the HostIdentityAnchor proxy: the proxy forwards
//! Host-signed evidence, while the Gateway's Address authority is prepared to sign
//! PrincipalHostBindings with its Service issuer key and its own HostContext. The Host main is
//! opened from an explicit host home; first boot requires the explicit
//! `[host].mode = "initialize"` mode.

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use chain_sdk::did_sdk::host::{HostBindingAuthoritySigner, HostRef};
use chain_sdk::did_sdk::{
    AnchorProofRoots, DidSdkConfig, DidSdkError, DidStore, StoreScope, TrustRootSource,
};
use chain_sdk::{
    HostContext, HostRuntime, ServiceDidWebResolver, ServiceIdentityRegistry, ServiceRole,
    ServiceSigner,
};
use serde::Serialize;

use crate::core::config::{HostIdentityConfig, HostMode};
use crate::core::errors::{AppError, AppResult};
use crate::core::service_identity::ServiceIdentity;

/// A Gateway Service issuer key usable as the Address HostBinding authority.
struct VerifiedServiceSigner {
    signer: ServiceSigner,
    registry: Arc<dyn ServiceIdentityRegistry>,
    resolver: Arc<dyn ServiceDidWebResolver>,
}

#[derive(Clone)]
pub struct AddressIssuerAuthority {
    service_identity: Arc<ServiceIdentity>,
    issuer_did: String,
    verified_signer: Arc<OnceLock<VerifiedServiceSigner>>,
}

impl AddressIssuerAuthority {
    /// Build the Address-authority signer when the ServiceIdentity has a usable Ed25519 issuer.
    ///
    /// The issuer must be a `did:key` because the current PrincipalHostBinding authority proof
    /// scheme is `did:key-ed25519-v1`.
    #[must_use]
    pub fn from_service_identity(service_identity: Arc<ServiceIdentity>) -> Option<Self> {
        service_identity.issuer_key.as_ref()?;
        let issuer_did = service_identity.issuer_did.as_deref()?.to_string();
        chain_sdk::resolve_did_key(&issuer_did).ok()?;
        Some(Self {
            service_identity,
            issuer_did,
            verified_signer: Arc::new(OnceLock::new()),
        })
    }

    /// Install the credential/role-bound ServiceSigner for the issuer-mail method.
    ///
    /// Production calls this once the chain-sdk anchor source and Host trust-roots document are
    /// available. From then on every authority signature validates the live registry role
    /// binding and did:web method inside `ServiceSigner::sign`.
    pub fn install_verified_service_signer(
        &self,
        registry: Arc<dyn ServiceIdentityRegistry>,
        resolver: Arc<dyn ServiceDidWebResolver>,
        trust_roots: AnchorProofRoots,
        host_ref: chain_sdk::HostRef,
    ) -> Result<(), AppError> {
        let (key_id, verification_method) = match (
            self.service_identity.issuer_key.as_ref(),
            self.service_identity.issuer_verification_method.as_ref(),
        ) {
            (Some(key_id), Some(verification_method)) => {
                (key_id.clone(), verification_method.clone())
            }
            _ => return Ok(()),
        };
        let authority = self.service_identity.operator_ss58.clone().ok_or_else(|| {
            AppError::Config(
                "ServiceSigner requires [chain_anchor].operator_key for authority binding".into(),
            )
        })?;
        let signer = ServiceSigner::new(
            self.service_identity.service_id.clone(),
            key_id,
            verification_method,
            ServiceRole::Issuer,
            Some("mail".into()),
        )
        .map_err(|error| AppError::Config(format!("ServiceSigner: {error}")))?
        .with_trust_roots(trust_roots)
        .with_expected_authority(authority)
        .with_min_epoch(1)
        .with_host_ref(host_ref);
        self.verified_signer
            .set(VerifiedServiceSigner {
                signer,
                registry,
                resolver,
            })
            .map_err(|_| AppError::Config("ServiceSigner already installed".into()))
    }

    /// Sign an arbitrary service payload through the installed verified ServiceSigner.
    ///
    /// The signer revalidates the active Service RoleBinding, live did:web method, trust
    /// roots and executing Host's active Service HostBinding before touching the KeyVault.
    pub async fn sign_verified_service_payload(
        &self,
        payload: &[u8],
    ) -> Result<Vec<u8>, DidSdkError> {
        let installed = self.verified_signer.get().ok_or_else(|| {
            DidSdkError::SigningFailed(
                "verified ServiceSigner is not installed; refusing raw Service payload signing"
                    .into(),
            )
        })?;
        let signature = installed
            .signer
            .sign(
                self.service_identity.vault.as_ref(),
                installed.registry.as_ref(),
                installed.resolver.as_ref(),
                payload,
            )
            .await
            .map_err(|error| DidSdkError::SigningFailed(error.to_string()))?;
        Ok(signature.0)
    }

    /// Stable ServiceID bound to this installed address-issuer authority.
    #[must_use]
    pub fn service_id(&self) -> &str {
        &self.service_identity.service_id
    }

    /// Gateway ServiceIdentity bound to this address-authority signer.
    #[must_use]
    pub fn service_identity(&self) -> Arc<ServiceIdentity> {
        self.service_identity.clone()
    }

    /// Issuer `did:key` used in HostBinding claims and the authority proof.
    #[must_use]
    pub fn issuer_did(&self) -> &str {
        &self.issuer_did
    }
}

#[async_trait]
impl HostBindingAuthoritySigner for AddressIssuerAuthority {
    fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    async fn sign_host_binding_claims(&self, claims_input: &[u8]) -> Result<Vec<u8>, DidSdkError> {
        if let Some(installed) = self.verified_signer.get() {
            let signature = installed
                .signer
                .sign(
                    self.service_identity.vault.as_ref(),
                    installed.registry.as_ref(),
                    installed.resolver.as_ref(),
                    claims_input,
                )
                .await
                .map_err(|error| DidSdkError::SigningFailed(error.to_string()))?;
            return Ok(signature.0);
        }
        #[cfg(test)]
        {
            return self
                .service_identity
                .sign_issuer(claims_input)
                .await
                .map_err(|error| DidSdkError::SigningFailed(error.to_string()));
        }
        #[cfg(not(test))]
        {
            Err(DidSdkError::SigningFailed(
                "verified ServiceSigner is not installed; refusing raw issuer signing".into(),
            ))
        }
    }
}

/// Address-authority metadata returned to Host clients before HostBinding issuance.
#[derive(Debug, Clone, Serialize)]
pub struct AddressAuthorityInfo {
    /// Gateway Service issuer `did:key`.
    pub issuer: String,
    /// Gateway Host executing the HostBinding issuance.
    pub issuer_host: HostRef,
}

/// Gateway process Host authority.
#[derive(Clone)]
pub struct HostAuthority {
    context: HostContext,
    address_issuer: Option<AddressIssuerAuthority>,
}

impl HostAuthority {
    /// Build a Host authority from an existing Host runtime and Service identity.
    #[must_use]
    pub fn new(context: HostContext, service_identity: Arc<ServiceIdentity>) -> Self {
        Self {
            address_issuer: AddressIssuerAuthority::from_service_identity(service_identity),
            context,
        }
    }

    /// Open or explicitly initialize the Gateway Host from `[host]` configuration.
    ///
    /// A missing/corrupt state store never triggers implicit Host creation. The first boot must
    /// explicitly select `mode = "initialize"`; subsequent boots must use `mode = "open"`.
    pub async fn from_config(
        config: &HostIdentityConfig,
        service_identity: Arc<ServiceIdentity>,
    ) -> AppResult<Option<Arc<Self>>> {
        if !config.enabled {
            return Ok(None);
        }
        if config.home.as_os_str().is_empty() {
            return Err(AppError::Config(
                "host.home is required when [host].enabled = true".into(),
            ));
        }
        let home = std::fs::canonicalize(&config.home).map_err(|error| {
            AppError::Config(format!(
                "canonicalize Gateway Host home {}: {error}",
                config.home.display()
            ))
        })?;
        let store_scope = StoreScope::for_host_home(&home)
            .map_err(|error| AppError::Config(format!("Gateway Host store scope: {error}")))?;
        let store_config = DidSdkConfig {
            store_root: home.join("store"),
            store_scope,
            password_file: home.join("store.password"),
            allow_auto_generate_password: true,
            ..Default::default()
        };
        let store: DidStore = store_config
            .open_store()
            .map_err(|error| AppError::Config(format!("Gateway Host store: {error}")))?;
        let runtime = match config.mode {
            HostMode::Open => HostRuntime::open_main_with_store(&home, &store)
                .await
                .map_err(|error| {
                    AppError::Config(format!(
                        "open Gateway Host identity at {}: {error}",
                        home.display()
                    ))
                })?,
            HostMode::Initialize => {
                let trust_roots = if config.trust_roots_file.as_os_str().is_empty() {
                    TrustRootSource::Compiled
                } else {
                    TrustRootSource::File(config.trust_roots_file.clone())
                };
                HostRuntime::initialize_main_with_store_and_trust_roots(&home, &store, trust_roots)
                    .await
                    .map_err(|error| {
                        AppError::Config(format!(
                            "initialize Gateway Host identity at {}: {error}",
                            home.display()
                        ))
                    })?
            }
        };
        Ok(Some(Arc::new(Self::new(
            runtime.context(),
            service_identity,
        ))))
    }

    /// Process Host signing context.
    #[must_use]
    pub fn host_context(&self) -> &HostContext {
        &self.context
    }

    /// Compact current Host reference of the Gateway Host.
    #[must_use]
    pub fn host_ref(&self) -> HostRef {
        self.context.host_ref()
    }

    /// Address HostBinding authority signer when the Service identity can issue it.
    #[must_use]
    pub fn address_issuer(&self) -> Option<&AddressIssuerAuthority> {
        self.address_issuer.as_ref()
    }

    /// Gateway ServiceIdentity, when the process has an address-authority configuration.
    #[must_use]
    pub fn service_identity(&self) -> Option<Arc<ServiceIdentity>> {
        self.address_issuer
            .as_ref()
            .map(|issuer| issuer.service_identity())
    }

    /// Install the chain-owner-validated ServiceSigner into this Gateway's address authority.
    pub fn install_verified_service_signer(
        &self,
        registry: Arc<dyn ServiceIdentityRegistry>,
        resolver: Arc<dyn ServiceDidWebResolver>,
        trust_roots: AnchorProofRoots,
    ) -> Result<(), AppError> {
        if let Some(issuer) = &self.address_issuer {
            issuer.install_verified_service_signer(
                registry,
                resolver,
                trust_roots,
                self.host_ref(),
            )?;
        }
        Ok(())
    }

    /// Stable ServiceID of the installed address-issuer ServiceSigner.
    #[must_use]
    pub fn service_id(&self) -> Option<&str> {
        self.address_issuer
            .as_ref()
            .map(|issuer| issuer.service_id())
    }

    /// Sign an Advanced HostLicense claims payload through the verified ServiceSigner.
    pub async fn sign_verified_service_payload(
        &self,
        payload: &[u8],
    ) -> Result<Vec<u8>, DidSdkError> {
        let issuer = self.address_issuer.as_ref().ok_or_else(|| {
            DidSdkError::SigningFailed(
                "ServiceID address-issuer ServiceSigner is not configured".into(),
            )
        })?;
        issuer.sign_verified_service_payload(payload).await
    }

    /// Issuer `did:key` for Address HostBindings, when available.
    #[must_use]
    pub fn address_issuer_did(&self) -> Option<&str> {
        self.address_issuer
            .as_ref()
            .map(AddressIssuerAuthority::issuer_did)
    }

    /// Public Address-authority metadata for Host clients.
    #[must_use]
    pub fn address_authority_info(&self) -> Option<AddressAuthorityInfo> {
        Some(AddressAuthorityInfo {
            issuer: self.address_issuer_did()?.to_string(),
            issuer_host: self.host_ref(),
        })
    }
}

#[cfg(all(test, feature = "test-host-provider"))]
pub(crate) mod test_support {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::core::service_identity::RootDomain;
    use chain_sdk::did_sdk::host::{HostFingerprintProvider, HostRuntime};
    use chain_sdk::keyvault_core::{
        KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
    };

    struct FixedProvider;

    impl HostFingerprintProvider for FixedProvider {
        fn provider_id(&self) -> &str {
            "test.provider"
        }

        fn read(&self) -> Result<String, DidSdkError> {
            Ok("test-fingerprint".into())
        }
    }

    async fn host_runtime() -> (HostRuntime, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("host");
        std::fs::create_dir_all(&home).unwrap();
        let store_config = DidSdkConfig {
            store_root: dir.path().join("store"),
            store_scope: StoreScope::for_host_home(&home).unwrap(),
            password_file: dir.path().join("store.password"),
            ..Default::default()
        };
        let store = store_config.open_store().unwrap();
        let trust_roots_file = dir.path().join("trust-roots.json");
        let root_public = chain_sdk::did_sdk::crypto::ed25519::public_key_from_seed(&[0x62; 32]);
        let root_did = chain_sdk::keyvault_core::crypto::encode_did_key(&root_public);
        std::fs::write(&trust_roots_file, serde_json::json!([root_did]).to_string()).unwrap();
        let runtime = HostRuntime::initialize_main_with_providers_and_trust_roots(
            &home,
            vec![Arc::new(FixedProvider)],
            &store,
            TrustRootSource::File(trust_roots_file),
        )
        .await
        .unwrap();
        (runtime, dir)
    }

    pub(crate) async fn host_context() -> (HostContext, tempfile::TempDir) {
        let (runtime, dir) = host_runtime().await;
        (runtime.context(), dir)
    }

    pub(crate) async fn host_authority() -> (Arc<HostAuthority>, tempfile::TempDir) {
        let (runtime, dir) = host_runtime().await;
        let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
        let service_key = vault
            .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
            .await
            .unwrap();
        let issuer_key = vault
            .generate(KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519)
            .await
            .unwrap();
        let issuer_public = match vault.public_key(&issuer_key).await.unwrap() {
            PublicKey::Ed25519(bytes) => bytes,
            PublicKey::Sr25519(_) => panic!("issuer key must be Ed25519"),
            PublicKey::X25519(_) => panic!("issuer key must be Ed25519"),
        };
        let issuer_did = chain_sdk::keyvault_core::crypto::encode_did_key(&issuer_public);
        let identity = Arc::new(ServiceIdentity {
            vault,
            service_key,
            service_id: "did:web:service.test".into(),
            service_verification_method: "did:web:service.test#service".into(),
            issuer_verification_method: Some("did:web:service.test#issuer-mail".into()),
            issuer_key: Some(issuer_key),
            issuer_did: Some(issuer_did),
            operator_key: None,
            operator_ss58: None,
            domain: RootDomain::Gateway,
        });
        let authority = HostAuthority::new(runtime.context(), identity);
        (Arc::new(authority), dir)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::core::service_identity::RootDomain;
    use chain_sdk::keyvault_core::{
        KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
    };

    async fn service_identity(with_issuer: bool) -> Arc<ServiceIdentity> {
        let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
        let service_key = vault
            .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
            .await
            .unwrap();
        let (issuer_key, issuer_did) = if with_issuer {
            let issuer_key = vault
                .generate(KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519)
                .await
                .unwrap();
            let issuer_public = match vault.public_key(&issuer_key).await.unwrap() {
                PublicKey::Ed25519(bytes) => bytes,
                PublicKey::Sr25519(_) => panic!("issuer key must be Ed25519"),
                PublicKey::X25519(_) => panic!("issuer key must be Ed25519"),
            };
            (
                Some(issuer_key),
                Some(chain_sdk::keyvault_core::crypto::encode_did_key(
                    &issuer_public,
                )),
            )
        } else {
            (None, None)
        };
        Arc::new(ServiceIdentity {
            vault,
            service_key,
            service_id: "did:web:service.test".into(),
            service_verification_method: "did:web:service.test#service".into(),
            issuer_verification_method: issuer_did
                .as_ref()
                .map(|_| "did:web:service.test#issuer-mail".to_string()),
            issuer_key,
            issuer_did,
            operator_key: None,
            operator_ss58: None,
            domain: RootDomain::Gateway,
        })
    }

    #[tokio::test]
    async fn address_issuer_requires_an_ed25519_did_key() {
        assert!(
            AddressIssuerAuthority::from_service_identity(service_identity(false).await).is_none()
        );
        let with_issuer =
            AddressIssuerAuthority::from_service_identity(service_identity(true).await)
                .expect("issuer authority");
        assert!(with_issuer.issuer_did().starts_with("did:key:"));

        let identity = service_identity(true).await;
        let web_identity = ServiceIdentity {
            vault: identity.vault.clone(),
            service_key: identity.service_key.clone(),
            service_id: identity.service_id.clone(),
            service_verification_method: identity.service_verification_method.clone(),
            issuer_verification_method: identity.issuer_verification_method.clone(),
            issuer_key: identity.issuer_key.clone(),
            issuer_did: Some("did:web:mail.example.com".into()),
            operator_key: identity.operator_key.clone(),
            operator_ss58: identity.operator_ss58.clone(),
            domain: identity.domain,
        };
        assert!(AddressIssuerAuthority::from_service_identity(Arc::new(web_identity)).is_none());
    }

    #[tokio::test]
    async fn address_issuer_signs_host_binding_claims() {
        let signer = AddressIssuerAuthority::from_service_identity(service_identity(true).await)
            .expect("issuer authority");
        let input = b"HostPrincipalBinding-v1\nclaims";
        let signature = signer.sign_host_binding_claims(input).await.unwrap();
        assert!(chain_sdk::verify_did_key_signature(
            signer.issuer_did(),
            input,
            &signature
        ));
    }

    #[tokio::test]
    async fn host_authority_config_is_opt_in_and_requires_an_explicit_home() {
        let identity = service_identity(true).await;
        let config = HostIdentityConfig::default();
        assert!(HostAuthority::from_config(&config, identity.clone())
            .await
            .unwrap()
            .is_none());
        let mut enabled = config;
        enabled.enabled = true;
        assert!(matches!(
            HostAuthority::from_config(&enabled, identity).await,
            Err(AppError::Config(_))
        ));
    }
}
