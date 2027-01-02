//! Gateway anchor source (M3.0b): chain-owner through chain-sdk.
//!
//! The gateway no longer owns an anchor authority. Reads are proxied through chain-sdk; anchor
//! evidence is verified locally with did-ddk's `AnchorVerifier` against the Gateway Host's signed
//! `host-trust-roots` document.

use std::sync::Arc;

use crate::core::binding_vc::EmailBindingVcIssuer;
use crate::core::chain_owner_transport::ChainOwnerHttp;
use async_trait::async_trait;
use chain_sdk::did_sdk::{
    AnchorClaimContext, AnchorError, AnchorEvidence, AnchorHostEvidenceClaims, AnchorProofRoots,
    AnchorProofV1Verifier, AnchorProofVerifier, AnchorVerifier, Expectation,
    ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE, ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
    DOMAIN_CONTROL_PROFILE, EMAIL_BINDING_PROFILE,
};
use chain_sdk::profile_host::ProfileHostTransportConfig;
use chain_sdk::{
    build_centralized_chain_sdk_with_vault, build_key_vault, AnchorCreateOptions, AnchorRecord,
    AnchorSummary, AnchorType, AttestedAnchor, AttestedHostIdentityStatus, ChainSdk,
    ChainSdkConfig, ChainSdkError, ChainSdkMode, DidConfig, HostBindingClaims, HostContext,
    HostExecutionProof, HostIdentityAnchor, HostIdentityAnchorRegistration, KeyVaultConfig,
    KeyVaultKeys, ParticipantConfig, PrincipalHostBinding, SdkRole, ServiceIdentityRegistry,
    VerifiableCredential,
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

    /// Read raw chain-owner anchor evidence bound to `nonce`.
    ///
    /// The evidence is untrusted until checked with did-ddk's `AnchorVerifier` against
    /// [`AnchorSource::anchor_proof_roots`]. The port intentionally verifies no claim itself:
    /// claim context and lifecycle checks belong to the verifying entry point.
    async fn get_anchor_attested(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError>;

    /// AnchorProof trust roots from the Gateway Host's signed host-trust-roots document.
    ///
    /// An empty set fails closed at Anchor verification time.
    fn anchor_proof_roots(&self) -> AnchorProofRoots {
        AnchorProofRoots::new()
    }

    /// Chain-owner ServiceIdentity registry for ServiceSigner, when this source can provide one.
    fn service_identity_registry(&self) -> Option<Arc<dyn ServiceIdentityRegistry>> {
        None
    }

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
/// function never opens a second identity manager and never blocks on keystore I/O. `host_context`
/// supplies the Gateway Host execution proofs and reads the signed `host-trust-roots` document,
/// which is the single AnchorProof trust-root source.
///
/// Test-only compatibility constructor: production wiring must use the strict transport variant.
#[cfg(test)]
pub async fn from_config(
    config: &crate::core::config::ChainAnchorConfig,
    service_verification_method: Option<&str>,
    host_context: Option<&HostContext>,
) -> Result<Option<Arc<dyn AnchorSource>>, crate::core::errors::AppError> {
    from_config_with_anchor_roots(config, service_verification_method, host_context, None).await
}

/// Build the anchor client with a separately pinned AnchorProof root set. This is the Profile
/// 04 path: the root set is configuration, never derived from the Host trust-roots document.
/// Test-only compatibility wrapper; production uses the strict transport variant below.
#[cfg(test)]
pub async fn from_config_with_anchor_roots(
    config: &crate::core::config::ChainAnchorConfig,
    service_verification_method: Option<&str>,
    host_context: Option<&HostContext>,
    explicit_anchor_proof_roots: Option<&[String]>,
) -> Result<Option<Arc<dyn AnchorSource>>, crate::core::errors::AppError> {
    from_config_with_anchor_roots_and_transport(
        config,
        service_verification_method,
        host_context,
        explicit_anchor_proof_roots,
        None,
    )
    .await
}

/// Production factory with the strict chain-owner transport used by the Profile runtime and all
/// Gateway-owned chain-owner reads. `None` is reserved for test/legacy constructors.
pub async fn from_config_with_anchor_roots_and_transport(
    config: &crate::core::config::ChainAnchorConfig,
    service_verification_method: Option<&str>,
    host_context: Option<&HostContext>,
    explicit_anchor_proof_roots: Option<&[String]>,
    chain_owner_transport: Option<ProfileHostTransportConfig>,
) -> Result<Option<Arc<dyn AnchorSource>>, crate::core::errors::AppError> {
    if !config.enabled {
        return Ok(None);
    }
    if config.controller_did.trim().is_empty()
        || config.operator_key.trim().is_empty()
        || config.service_id.trim().is_empty()
    {
        return Err(crate::core::errors::AppError::Config(
            "chain_anchor requires controller_did, operator_key and service_id".into(),
        ));
    }
    chain_sdk::validate_service_id(&config.service_id).map_err(|error| {
        crate::core::errors::AppError::Config(format!(
            "chain_anchor.service_id must be a canonical bare did:web ServiceID: {error}"
        ))
    })?;
    let resolved_password = resolve_keystore_password(config)?;
    let host_context = host_context.ok_or_else(|| {
        crate::core::errors::AppError::Config(
            "chain_anchor requires the Gateway Host context for the signed AnchorProof trust roots"
                .into(),
        )
    })?;
    let anchor_proof_roots = if let Some(roots) = explicit_anchor_proof_roots {
        if roots.is_empty() {
            return Err(crate::core::errors::AppError::Config(
                "chain_owner_anchor_proof_roots is empty".into(),
            ));
        }
        AnchorProofRoots::from_dids(roots.iter()).map_err(|error| {
            crate::core::errors::AppError::Config(format!(
                "chain_owner_anchor_proof_roots: {error}"
            ))
        })?
    } else {
        host_context.trust_roots().await.map_err(|error| {
            crate::core::errors::AppError::Config(format!(
                "read Gateway Host signed trust-roots document: {error}"
            ))
        })?
    };
    let key_vault = KeyVaultConfig {
        scheme: config.key_vault_scheme.clone(),
        path: config.key_vault_path.clone(),
        password_env: config.password_env.clone(),
        password_file: config.password_file.clone(),
        allow_auto_generate_password: config.allow_auto_generate_password,
        keys: KeyVaultKeys {
            operator: config.operator_key.clone(),
            participant_did: "participant-did/autoselect".into(),
        },
    };
    let mut sdk_config = ChainSdkConfig {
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
        capabilities: chain_sdk::Capabilities {
            // Gateway verifies anchor evidence with did-ddk AnchorVerifier against the Host
            // trust-roots document; it does not use chain-sdk's attested wallet reads.
            vc_wallet: false,
            ..Default::default()
        },
        resolved_password: resolved_password.clone(),
        ..Default::default()
    };
    let vault = build_key_vault(&sdk_config)
        .map_err(|error| crate::core::errors::AppError::Config(format!("chain_anchor: {error}")))?;
    let strict_reader = match chain_owner_transport {
        Some(transport) => {
            let reader = ChainOwnerHttp::new(&config.endpoint, transport).map_err(|error| {
                crate::core::errors::AppError::Config(format!(
                    "chain_anchor strict chain-owner transport: {error}"
                ))
            })?;
            let reader = reader
                .with_writer(vault.clone(), &config.operator_key)
                .map_err(|error| {
                    crate::core::errors::AppError::Config(format!(
                        "chain_anchor strict chain-owner request signer: {error}"
                    ))
                })?;
            Some(Arc::new(reader))
        }
        None => None,
    };
    let participant_key = select_participant_signing_key(&vault).await?;
    sdk_config.key_vault.keys.participant_did = participant_key;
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
    let issuance_did_sdk_config = did_sdk::DidSdkConfig {
        store_root: config.vc_storage_path.clone(),
        resolved_password: resolved_password.clone(),
        ..Default::default()
    };
    let vc_issuer = EmailBindingVcIssuer::new(
        sdk.clone(),
        config.service_id.clone(),
        issuance_did_sdk_config.clone(),
        anchor_proof_roots.clone(),
        strict_reader.clone(),
        Some(host_context.clone()),
    );
    let service_registry: Arc<dyn ServiceIdentityRegistry> = match strict_reader.as_ref() {
        Some(reader) => reader.clone(),
        None => sdk.clone(),
    };
    Ok(Some(Arc::new(ChainSdkAnchorClient::new(
        sdk,
        service_registry,
        anchor_proof_roots,
        config.service_id.clone(),
        Some(service_verification_method),
        vc_issuer,
        strict_reader,
        Some(host_context.clone()),
    ))))
}

/// Pick the ChainSdk request-signing key from the ServiceID KeyVault.
///
/// The old per-key config fields were retired with v8 ServiceSigner. Prefer the issuer method
/// key; fall back to the participant-method key when an issuer method is not configured.
async fn select_participant_signing_key(
    vault: &Arc<dyn chain_sdk::keyvault_core::KeyVault>,
) -> Result<String, crate::core::errors::AppError> {
    use chain_sdk::keyvault_core::KeyNamespace;
    for namespace in [KeyNamespace::IssuerDid, KeyNamespace::ParticipantDid] {
        let keys = vault.list_keys(Some(namespace)).await.map_err(|error| {
            crate::core::errors::AppError::Config(format!(
                "list {namespace:?} signing keys: {error}"
            ))
        })?;
        if let Some(key) = keys.into_iter().next() {
            return Ok(key.0);
        }
    }
    Err(crate::core::errors::AppError::Config(
        "chain_anchor needs an issuer-did/ or participant-did/ Ed25519 signing key in the ServiceID KeyVault".into(),
    ))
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
    service_registry: Arc<dyn ServiceIdentityRegistry>,
    anchor_proof_roots: AnchorProofRoots,
    service_id: String,
    service_verification_method: Option<String>,
    vc_issuer: EmailBindingVcIssuer,
    anchor_reader: Option<Arc<ChainOwnerHttp>>,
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
    /// Build a source from a chain-sdk client and the Host's signed AnchorProof trust roots.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sdk: Arc<dyn ChainSdk>,
        service_registry: Arc<dyn ServiceIdentityRegistry>,
        anchor_proof_roots: AnchorProofRoots,
        service_id: String,
        service_verification_method: Option<String>,
        vc_issuer: EmailBindingVcIssuer,
        anchor_reader: Option<Arc<ChainOwnerHttp>>,
        host_context: Option<HostContext>,
    ) -> Self {
        Self {
            sdk,
            service_registry,
            anchor_proof_roots,
            service_id,
            service_verification_method,
            vc_issuer,
            anchor_reader,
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

    fn anchor_proof_roots(&self) -> AnchorProofRoots {
        self.anchor_proof_roots.clone()
    }

    fn service_identity_registry(&self) -> Option<Arc<dyn ServiceIdentityRegistry>> {
        Some(self.service_registry.clone())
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
        match self.anchor_reader.as_ref() {
            Some(reader) => {
                reader
                    .create_anchor_with_options(&anchor_type, payload_hash, valid_until, &options)
                    .await
            }
            None => {
                self.sdk
                    .create_anchor_with_options(anchor_type, payload_hash, valid_until, options)
                    .await
            }
        }
    }

    async fn get_anchor(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError> {
        match self.anchor_reader.as_ref() {
            Some(reader) => reader.anchor(anchor_id).await.map_err(ChainSdkError::from),
            None => self.sdk.get_anchor(anchor_id).await,
        }
    }

    async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError> {
        match self.anchor_reader.as_ref() {
            Some(reader) => reader.revoke_anchor(anchor_id).await,
            None => self.sdk.revoke_anchor(anchor_id).await,
        }
    }

    async fn list_anchors_by_subject(
        &self,
        subject: &str,
        anchor_type: Option<AnchorType>,
    ) -> Result<Vec<AnchorSummary>, ChainSdkError> {
        match self.anchor_reader.as_ref() {
            Some(reader) => reader
                .anchors_by_subject(subject, anchor_type)
                .await
                .map_err(ChainSdkError::from),
            None => self.sdk.list_anchors_by_subject(subject, anchor_type).await,
        }
    }

    async fn register_host_identity_anchor(
        &self,
        anchor: &HostIdentityAnchor,
    ) -> Result<HostIdentityAnchorRegistration, ChainSdkError> {
        match self.anchor_reader.as_ref() {
            Some(reader) => reader.register_host_identity_anchor(anchor).await,
            None => self.sdk.register_host_identity_anchor(anchor).await,
        }
    }

    async fn get_host_identity_status(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<AttestedHostIdentityStatus, ChainSdkError> {
        match self.anchor_reader.as_ref() {
            Some(reader) => reader
                .host_identity_status(host_id, nonce)
                .await
                .map_err(ChainSdkError::from),
            None => self.sdk.get_host_identity_status(host_id, nonce).await,
        }
    }

    async fn offer_service_host_binding(
        &self,
        service_id: &str,
        host_id: &str,
        initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainSdkError> {
        match self.anchor_reader.as_ref() {
            Some(reader) => {
                reader
                    .offer_service_host_binding(service_id, host_id, initial_host_key_binding_hash)
                    .await
            }
            None => {
                self.sdk
                    .offer_service_host_binding(service_id, host_id, initial_host_key_binding_hash)
                    .await
            }
        }
    }

    async fn issue_service_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainSdkError> {
        match self.anchor_reader.as_ref() {
            Some(reader) => {
                reader
                    .issue_service_host_binding(claims, host_acceptance)
                    .await
            }
            None => {
                self.sdk
                    .issue_service_host_binding(claims, host_acceptance)
                    .await
            }
        }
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
        let attested = match self.anchor_reader.as_ref() {
            Some(reader) => reader
                .attested_anchor(anchor_id, nonce)
                .await
                .map_err(ChainSdkError::from)?,
            None => {
                self.sdk
                    .get_anchor_attested_evidence(anchor_id, nonce)
                    .await?
            }
        };
        // The generic evidence proxy has no claim context; validate the AnchorProof v1 proof
        // stage here and leave lifecycle/claim verification to the typed entry points.
        let evidence = AnchorEvidence {
            anchor_json: attested.anchor_json.clone(),
            proof: attested.proof.clone(),
        };
        AnchorProofV1Verifier
            .verify(
                &evidence,
                &Expectation::new(anchor_id, nonce),
                &self.anchor_proof_roots,
            )
            .map_err(|error| ChainSdkError::AttestationInvalid(error.to_string()))?;
        Ok(attested)
    }
}

/// Failure while verifying one anchor: evidence fetch, JSON decoding or did-ddk AnchorVerifier.
#[derive(Debug)]
pub enum AnchorVerifyError {
    /// Chain-owner evidence could not be fetched.
    Fetch(ChainSdkError),
    /// The evidence's exact signed `anchor_json` is not an AnchorRecord.
    InvalidEvidence(String),
    /// The record's anchor type is not the type required by the caller.
    TypeMismatch {
        /// Expected anchor type.
        expected: &'static str,
        /// Actual anchor type.
        actual: AnchorType,
    },
    /// Proof, lifecycle or claim verification failed.
    Verify(AnchorError),
}

impl std::fmt::Display for AnchorVerifyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fetch(error) => write!(formatter, "anchor evidence fetch failed: {error}"),
            Self::InvalidEvidence(error) => write!(formatter, "invalid anchor evidence: {error}"),
            Self::TypeMismatch { expected, actual } => {
                write!(
                    formatter,
                    "anchor type mismatch: expected {expected}, got {actual:?}"
                )
            }
            Self::Verify(error) => write!(formatter, "anchor verification failed: {error}"),
        }
    }
}

impl std::error::Error for AnchorVerifyError {}

/// Verify one anchor claim through did-ddk's `AnchorVerifier` in its fixed
/// proof -> lifecycle -> claim order.
///
/// Fetches a fresh chain-owner attestation with a local nonce and verifies it against this
/// source's Host trust-roots document.
pub async fn verify_anchor_claim(
    source: &dyn AnchorSource,
    anchor_id: &str,
    context: &AnchorClaimContext<'_>,
    now: u64,
) -> Result<AnchorRecord, AnchorVerifyError> {
    let nonce = crate::core::profile::fresh_nonce64();
    let attested = source
        .get_anchor_attested(anchor_id, &nonce)
        .await
        .map_err(AnchorVerifyError::Fetch)?;
    verify_anchor_evidence(
        &source.anchor_proof_roots(),
        anchor_id,
        &nonce,
        &attested,
        context,
        now,
    )
}

/// Verify already-fetched anchor evidence against `roots` and a claim context.
pub fn verify_anchor_evidence(
    roots: &AnchorProofRoots,
    anchor_id: &str,
    nonce: &str,
    attested: &AttestedAnchor,
    context: &AnchorClaimContext<'_>,
    now: u64,
) -> Result<AnchorRecord, AnchorVerifyError> {
    let evidence = AnchorEvidence {
        anchor_json: attested.anchor_json.clone(),
        proof: attested.proof.clone(),
    };
    AnchorVerifier::new(roots.clone())
        .verify(&evidence, &Expectation::new(anchor_id, nonce), context, now)
        .map(|verified| verified.record().clone())
        .map_err(AnchorVerifyError::Verify)
}

/// Verify an EmailBinding anchor v2 for `(did, email)` using the key agreement key from the
/// untrusted `public_payload` as the claim context input (the verifier checks that payload).
pub async fn verify_email_binding_anchor(
    source: &dyn AnchorSource,
    anchor_id: &str,
    did: &str,
    email: &str,
    now: u64,
) -> Result<AnchorRecord, AnchorVerifyError> {
    let nonce = crate::core::profile::fresh_nonce64();
    let attested = source
        .get_anchor_attested(anchor_id, &nonce)
        .await
        .map_err(AnchorVerifyError::Fetch)?;
    let record: AnchorRecord = serde_json::from_str(&attested.anchor_json)
        .map_err(|error| AnchorVerifyError::InvalidEvidence(format!("anchor_json: {error}")))?;
    if record.anchor_type != AnchorType::EmailBinding {
        return Err(AnchorVerifyError::TypeMismatch {
            expected: "EmailBinding",
            actual: record.anchor_type.clone(),
        });
    }
    let key_agreement_public_key = record
        .public_payload
        .as_ref()
        .and_then(|payload| payload.get("keyAgreementPublicKey"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let context = AnchorClaimContext::EmailBinding {
        did,
        email,
        key_agreement_public_key,
    };
    verify_anchor_evidence(
        &source.anchor_proof_roots(),
        anchor_id,
        &nonce,
        &attested,
        &context,
        now,
    )
}

#[cfg(test)]
pub(crate) mod test_support {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use chain_sdk::did_sdk::anchor_proof_v1_signing_input;
    use chain_sdk::did_sdk::host::{HostExecutionProof, HostRef, HOST_EXECUTION_PROOF_PROFILE};

    pub(crate) const TEST_HOST_ID: &str =
        "did:key:z6MksSnJzxEVDnVfZmoL7wWxpvk9PaMeSxrXkUq4oVb5sVNx";
    pub(crate) const ANCHOR_PROOF_SEED: [u8; 32] = [0x5a; 32];
    pub(crate) const HOST_SEED: [u8; 32] = [0x6b; 32];

    fn did_from_seed(seed: &[u8; 32]) -> String {
        let public = chain_sdk::did_sdk::crypto::ed25519::public_key_from_seed(seed);
        chain_sdk::did_sdk::crypto::encode_did_key(&public)
    }

    pub(crate) fn proof_root_did() -> String {
        did_from_seed(&ANCHOR_PROOF_SEED)
    }

    pub(crate) fn proof_roots() -> AnchorProofRoots {
        AnchorProofRoots::from_dids([proof_root_did()]).unwrap()
    }

    /// Produce AnchorProof-v1 evidence signed by the test Host trust root.
    pub(crate) fn attested(record: &AnchorRecord, nonce: &str) -> chain_sdk::AttestedAnchor {
        let anchor_json = serde_json::to_string(record).unwrap();
        let attested_at = 1_700_000_000u64;
        let input = anchor_proof_v1_signing_input(nonce, attested_at, &anchor_json);
        let signature =
            chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(&ANCHOR_PROOF_SEED, &input);
        chain_sdk::AttestedAnchor {
            anchor_json,
            proof: chain_sdk::AnchorProof {
                version: 1,
                nonce: nonce.to_string(),
                attested_at,
                signer: proof_root_did(),
                signature: hex::encode(signature),
            },
        }
    }

    /// Attach a valid issuer-Host execution proof and the exact profile to a test record.
    pub(crate) fn ground_record(record: &mut AnchorRecord, profile: &str, purpose: &str) {
        if profile == EMAIL_BINDING_PROFILE && record.subject_host.is_none() {
            record.subject_host = Some(TEST_HOST_ID.to_string());
        }
        record.profile = Some(profile.to_string());
        let host_ref = HostRef {
            host_id: did_from_seed(&HOST_SEED),
            host_key_binding_hash: format!("blake2b:{}", "0".repeat(64)),
        };
        record.issuer_host = Some(host_ref.clone());
        let claims = AnchorHostEvidenceClaims::from_record(record).unwrap();
        let input = claims.signing_input(profile).unwrap();
        let mut proof = HostExecutionProof {
            profile: HOST_EXECUTION_PROOF_PROFILE.into(),
            purpose: purpose.into(),
            payload_hash: aimail_protocol::anchor::payload_hash(&input),
            host_id: host_ref.host_id,
            host_key_binding_hash: host_ref.host_key_binding_hash,
            issued_at: 1,
            nonce: "0".repeat(64),
            signature: vec![0u8; 64],
        };
        proof.signature =
            chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(&HOST_SEED, &proof.signing_input());
        record.issuer_host_proof = Some(proof);
    }

    /// Add the EmailBinding anchor v2 subject and Host evidence to a test record.
    pub(crate) fn ground_email_binding(record: &mut AnchorRecord, email: &str) {
        record.subject = Some(chain_sdk::AnchorSubject::Email(email.to_string()));
        ground_record(
            record,
            EMAIL_BINDING_PROFILE,
            ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
        );
    }

    /// Add the DomainControl subject and Host evidence to a test record.
    pub(crate) fn ground_domain_control(record: &mut AnchorRecord, domain: &str) {
        record.subject = Some(chain_sdk::AnchorSubject::Domain(domain.to_string()));
        ground_record(
            record,
            DOMAIN_CONTROL_PROFILE,
            ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE,
        );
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
