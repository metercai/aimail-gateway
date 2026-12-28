//! Typed Phase 1 Person credential verification for the Gateway.
//!
//! The direct `did-sdk` dependency carries the `person` module (the branch commit
//! pinned in Cargo.lock). chain-sdk re-exports its own did-sdk wire types for
//! anchors and Host proofs; this module bridges the two by exact JSON wire
//! values. Verification is fail-closed:
//!
//! 1. AnchorProof + IssuedVc claim + lifecycle via did-sdk `AnchorVerifier`.
//! 2. Provider resolution from the chain-owner Person Provider Registry using a
//!    nonce-bound, trust-root-verified read; the Service policy (`accepted_provider_ids`
//!    and `minimum_assurance`) is then applied.
//! 3. did-sdk `verify_person_identity_chain`: VC proof/date, top-level anchor binding,
//!    anchor currentness, Provider issuer/assurance equality, PersonHostBinding proofs
//!    and Person/Host identity equality.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::ChainSdkError;
use did_sdk::host::HostRef as PersonHostRef;
use did_sdk::person::{
    PersonHostBinding, PersonIdentityCredential, PersonIdentityVerificationInput,
    PersonProviderIdentity, PersonProviderPolicy, VerifiedPersonIdentity,
};
use did_sdk::{DidSdkConfig, DidSdkError};

use crate::core::anchor::AnchorSource;

/// Failure of the typed Person authorization chain.
#[derive(Debug, thiserror::Error)]
pub enum PersonTrustError {
    /// The Gateway has no chain anchor source to read the credential anchor.
    #[error("Person credential verification requires a chain anchor source")]
    AnchorSourceUnavailable,
    /// The anchor source cannot supply a did-sdk configuration for verification.
    #[error("Person credential verification has no did-sdk configuration")]
    DidSdkConfigUnavailable,
    /// A chain-owner / chain-sdk read failed.
    #[error("Person credential chain read failed: {0}")]
    Chain(#[from] ChainSdkError),
    /// Anchor proof/lifecycle/claim verification failed.
    #[error("Person credential anchor verification failed: {0}")]
    Anchor(#[from] did_sdk::AnchorError),
    /// did-sdk verification failed.
    #[error("Person credential did-sdk verification failed: {0}")]
    DidSdk(#[from] DidSdkError),
    /// The Provider policy rejected the only matching registry Provider.
    #[error("Person Provider is not accepted by the Gateway policy: {0}")]
    ProviderPolicy(String),
    /// No active registry Provider matched the credential issuer and assurance.
    #[error("no active Person Provider matches issuer/assurance in the Provider Registry")]
    ProviderNotFound,
    /// More than one active Provider matched; fail closed.
    #[error("multiple active Person Providers match issuer/assurance; registry is ambiguous")]
    ProviderAmbiguous,
    /// The full did-sdk Person chain helper rejected the proof.
    #[error("Person identity chain verification failed: {0}")]
    Verification(#[from] did_sdk::PersonIdentityVerificationError),
    /// Exact wire JSON could not be bridged between the two did-sdk crates.
    #[error("Person verification wire bridge failed: {0}")]
    Wire(String),
}

struct DidWebResolverBridge(Arc<chain_sdk::ChainDidWebResolver>);

#[async_trait]
impl did_sdk::DidResolver for DidWebResolverBridge {
    async fn resolve_did(
        &self,
        did: &str,
    ) -> Result<Option<did_sdk::DidDocument>, did_sdk::DidSdkError> {
        if !did.starts_with("did:web:") {
            return Ok(None);
        }
        match chain_sdk::did_sdk::DidResolver::resolve_did(self.0.as_ref(), did).await {
            Ok(Some(document)) => {
                let value = serde_json::to_value(document)
                    .map_err(|error| DidSdkError::DidResolutionFailed(error.to_string()))?;
                serde_json::from_value(value)
                    .map(Some)
                    .map_err(|error| DidSdkError::DidResolutionFailed(error.to_string()))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(DidSdkError::DidResolutionFailed(error.to_string())),
        }
    }
}

/// Run the complete typed Person credential + PersonHostBinding chain.
pub async fn verify_person_identity(
    source: &dyn AnchorSource,
    policy: &PersonProviderPolicy,
    credential: &PersonIdentityCredential,
    host_binding: &PersonHostBinding,
    expected_host: Option<&PersonHostRef>,
    now: u64,
) -> Result<VerifiedPersonIdentity, PersonTrustError> {
    let config: DidSdkConfig = source
        .person_did_sdk_config()
        .ok_or(PersonTrustError::DidSdkConfigUnavailable)?;
    let chain_roots = source.anchor_proof_roots();
    let nonce = uuid::Uuid::new_v4().to_string();
    let anchor_id = credential.anchor_id();
    let attested = source.get_anchor_attested(anchor_id, &nonce).await?;

    // Bridge the exact wire values from chain-sdk's did-sdk to the direct one.
    let attested_value = serde_json::to_value(&attested)
        .map_err(|error| PersonTrustError::Wire(error.to_string()))?;
    let attested: did_sdk::AttestedAnchor = serde_json::from_value(attested_value)
        .map_err(|error| PersonTrustError::Wire(error.to_string()))?;
    let roots_value = serde_json::to_value(&chain_roots)
        .map_err(|error| PersonTrustError::Wire(error.to_string()))?;
    let roots: did_sdk::AnchorProofRoots = serde_json::from_value(roots_value)
        .map_err(|error| PersonTrustError::Wire(error.to_string()))?;

    let mut verifier = did_sdk::AnchorVerifier::new(roots);
    verifier
        .register_claim_verifier(Box::new(did_sdk::IssuedVcClaimVerifier))
        .map_err(|error| PersonTrustError::Wire(error.to_string()))?;
    let evidence = did_sdk::AnchorEvidence {
        anchor_json: attested.anchor_json.clone(),
        proof: attested.proof.clone(),
    };
    let context = did_sdk::AnchorClaimContext::IssuedVc {
        vc: credential.credential(),
    };
    let verified_anchor = verifier.verify(
        &evidence,
        &did_sdk::Expectation::new(anchor_id, &nonce),
        &context,
        now,
    )?;

    let claims = credential.claims();
    let issuer = credential.credential().issuer.as_str();
    let assurance = &claims.assurance;
    let records = source.person_providers_with_roots(&chain_roots).await?;
    let matches: Vec<_> = records
        .iter()
        .filter(|record| record.is_active_at(now))
        .filter(|record| {
            record
                .verification_method
                .split('#')
                .next()
                .is_some_and(|did| did == issuer)
        })
        .filter(|record| {
            record
                .assurance
                .iter()
                .any(|value| value == assurance.as_str())
        })
        .filter(|record| {
            policy
                .evaluate_provider(&record.provider_id, assurance)
                .is_ok()
        })
        .collect();
    let record = match matches.as_slice() {
        [] => {
            // Surface the most specific trust-policy failure when a registry
            // Provider matches issuer/assurance but the Service rejects it.
            let candidate = records.iter().find(|record| {
                record.is_active_at(now)
                    && record
                        .verification_method
                        .split('#')
                        .next()
                        .is_some_and(|did| did == issuer)
                    && record
                        .assurance
                        .iter()
                        .any(|value| value == assurance.as_str())
            });
            if let Some(candidate) = candidate {
                return Err(PersonTrustError::ProviderPolicy(
                    policy
                        .evaluate_provider(&candidate.provider_id, assurance)
                        .err()
                        .map(|error| error.to_string())
                        .unwrap_or_else(|| "Provider rejected".into()),
                ));
            }
            return Err(PersonTrustError::ProviderNotFound);
        }
        [record] => record,
        _ => return Err(PersonTrustError::ProviderAmbiguous),
    };
    let provider = PersonProviderIdentity::new(
        record.provider_id.clone(),
        issuer.to_string(),
        assurance.clone(),
    )
    .map_err(|error| PersonTrustError::ProviderPolicy(error.to_string()))?;

    let resolver = Arc::new(
        chain_sdk::ChainDidWebResolver::new()
            .map_err(|error| PersonTrustError::Wire(error.to_string()))?,
    );
    let sdk = did_sdk::build_did_sdk_with_vault_and_resolver(
        &config,
        Arc::new(did_sdk::keyvault_core::MemoryKeystore::new()),
        Arc::new(DidWebResolverBridge(resolver)),
    )?;
    let verified = sdk
        .verify_person_identity_chain(&PersonIdentityVerificationInput {
            credential,
            anchor: &verified_anchor,
            provider: &provider,
            policy,
            host_binding,
            expected_host,
            now,
        })
        .await?;
    Ok(verified)
}
