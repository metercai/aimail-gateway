//! Versioned issuer policy and shared issuance-v2 glue for EmailBindingVC.
//!
//! Track B introduces `did_sdk::issuance_v2` and a required issuer policy for
//! W3C credential profiles. EmailBindingVC has two profile-specific needs the
//! generic v2 signer does not yet expose:
//!
//! 1. the issuer signs the VC first and the separate Host execution proof is
//!    attached afterwards, which changes the final `vc_hash`; and
//! 2. an EmailBindingVC has no top-level `IssuedVc` anchor (it points at the
//!    preserved EmailBinding anchor through `credentialStatus`), so reissue
//!    must not require a new credential-anchor provider.
//!
//! The policy and shared v2 authorization types are used here. The receipt is
//! finalized in the gateway after Host proof attachment, using the final VC
//! hash (never a pre-proof hash). This module is the narrow profile-specific
//! companion to the did-sdk v2 core.

use std::sync::Arc;

use async_trait::async_trait;
use did_sdk::issuance_v2::{
    AuthorizedIssuance, IssuanceReceipt, IssuanceV2Error, IssuedCredentialRef,
    PredecessorCredentialRef, ReissueAuthorization, ReissueSuccessor, ReissueValidator,
};
use did_sdk::migration::{MigrationGrantAction, PersonHostMigrationGrant};
use did_sdk::{
    CredentialFormat, CredentialKind, IssuancePolicy, IssuancePolicyContext,
    IssuancePolicyDecision, IssuancePolicyError, IssuancePolicyRef, IssuancePolicyRegistry,
    IssuanceReason, EMAIL_BINDING_VC_PROFILE, EMAIL_BINDING_VC_TYPE,
};
use serde_json::Value;

/// Gateway issuer-local policy family for the EmailBindingVC profile.
pub const EMAIL_BINDING_ISSUANCE_POLICY_ID: &str = "aimail.gateway.email-binding-issuance-policy";
/// Immutable definition version of [`EmailBindingIssuancePolicy`].
pub const EMAIL_BINDING_ISSUANCE_POLICY_VERSION: u64 = 1;
/// Upper bound for fresh or reissued EmailBindingVC validity (365 days).
pub const EMAIL_BINDING_ISSUANCE_MAX_VALIDITY_SECS: u64 = 365 * 24 * 60 * 60;

/// `address-migration-policy@v1`-owned issuer policy for the EmailBinding profile.
#[derive(Debug, Clone)]
pub struct EmailBindingIssuancePolicy {
    expected_issuer: String,
    expected_issuer_host_id: String,
    expected_issuer_host_key_binding_hash: String,
    now_override: Option<u64>,
}

impl EmailBindingIssuancePolicy {
    /// Build the policy for one Gateway issuer identity.
    #[must_use]
    pub fn new(
        expected_issuer: impl Into<String>,
        expected_issuer_host_id: impl Into<String>,
        expected_issuer_host_key_binding_hash: impl Into<String>,
    ) -> Self {
        Self {
            expected_issuer: expected_issuer.into(),
            expected_issuer_host_id: expected_issuer_host_id.into(),
            expected_issuer_host_key_binding_hash: expected_issuer_host_key_binding_hash.into(),
            now_override: None,
        }
    }

    /// Deterministic clock for tests.
    #[cfg(test)]
    #[must_use]
    pub fn at(mut self, now: u64) -> Self {
        self.now_override = Some(now);
        self
    }
}

impl IssuancePolicy for EmailBindingIssuancePolicy {
    fn policy_id(&self) -> &str {
        EMAIL_BINDING_ISSUANCE_POLICY_ID
    }

    fn version(&self) -> u64 {
        EMAIL_BINDING_ISSUANCE_POLICY_VERSION
    }

    fn evaluate(&self, context: &IssuancePolicyContext) -> IssuancePolicyDecision {
        let deny = |reason: &str| IssuancePolicyDecision::deny(reason.to_string());
        if context.credential_kind != CredentialKind::Vc
            || context.credential_format != CredentialFormat::W3cVc
        {
            return deny("EmailBinding policy only permits W3C VC issuance");
        }
        if context.profile != EMAIL_BINDING_VC_PROFILE
            || context.credential_type != EMAIL_BINDING_VC_TYPE
        {
            return deny("EmailBinding policy only covers credential.email-binding-vc/v1");
        }
        if context.issuer != self.expected_issuer {
            return deny("issuer is not this Gateway's EmailBinding issuer");
        }
        let Some(claims) = context.claims.as_object() else {
            return deny("credentialSubject must be a JSON object");
        };
        let claim_str = |name: &str| {
            claims
                .get(name)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        };
        let Some(profile) = claim_str("profile") else {
            return deny("credentialSubject.profile is missing");
        };
        if profile != EMAIL_BINDING_VC_PROFILE {
            return deny("credentialSubject.profile does not match the policy profile");
        }
        let Some(holder) = claim_str("id") else {
            return deny("credentialSubject.id is missing");
        };
        if did_sdk::keyvault_core::crypto::decode_did_key_pubkey(holder).is_err() {
            return deny("credentialSubject.id must be an Ed25519 did:key");
        }
        let Some(email) = claim_str("email") else {
            return deny("credentialSubject.email is missing");
        };
        if email.contains(['\r', '\n'])
            || email.chars().any(char::is_whitespace)
            || email.matches('@').count() != 1
        {
            return deny("credentialSubject.email is not a canonical bare address");
        }
        let Some(subject_host) = claim_str("subject_host") else {
            return deny("credentialSubject.subject_host is missing");
        };
        if did_sdk::host::validate_host_id_shape(subject_host).is_err() {
            return deny("credentialSubject.subject_host is not a HostID");
        }
        let Some(issuer_host) = claims.get("issuer_host").and_then(Value::as_object) else {
            return deny("credentialSubject.issuer_host is missing");
        };
        if issuer_host.get("host_id").and_then(Value::as_str)
            != Some(self.expected_issuer_host_id.as_str())
            || issuer_host
                .get("host_key_binding_hash")
                .and_then(Value::as_str)
                != Some(self.expected_issuer_host_key_binding_hash.as_str())
        {
            return deny("credentialSubject.issuer_host is not this Gateway Host");
        }

        match context.issuance_reason {
            IssuanceReason::Fresh => {
                if context.predecessor.is_some()
                    || context.migration_id.is_some()
                    || context.authorization_digest.is_some()
                    || context.expected_new_host.is_some()
                {
                    return deny("Fresh EmailBinding issuance must not carry reissue metadata");
                }
            }
            IssuanceReason::HostMigrationReissue => {
                let Some(predecessor) = &context.predecessor else {
                    return deny("HostMigrationReissue requires a predecessor");
                };
                if predecessor.issuer != context.issuer {
                    return deny("predecessor issuer does not match the Gateway issuer");
                }
                let Some(expected_new_host) = &context.expected_new_host else {
                    return deny("HostMigrationReissue requires expected_new_host");
                };
                if expected_new_host.host_id != subject_host {
                    return deny("expected_new_host.host_id must equal subject_host");
                }
                if context.migration_id.is_none() || context.authorization_digest.is_none() {
                    return deny(
                        "HostMigrationReissue requires migration_id and authorization_digest",
                    );
                }
            }
            IssuanceReason::ClaimUpgrade | IssuanceReason::Renewal => {
                return deny("EmailBinding policy v1 only supports Fresh and HostMigrationReissue");
            }
            IssuanceReason::Ordinary => {
                return deny(
                    "legacy Ordinary issuance is not allowed for the EmailBinding profile",
                );
            }
        }

        let now = self.now_override.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default()
        });
        let Some(requested_valid_until) = context.requested_valid_until else {
            return deny("EmailBinding issuance requires an expiration");
        };
        if requested_valid_until <= now {
            return deny("requested_valid_until is not in the future");
        }
        IssuancePolicyDecision::allow_until(
            now.saturating_add(EMAIL_BINDING_ISSUANCE_MAX_VALIDITY_SECS),
        )
    }
}

/// Build the issuer-local policy registry for EmailBindingVC.
pub fn email_binding_issuance_registry(
    expected_issuer: &str,
    expected_issuer_host_id: &str,
    expected_issuer_host_key_binding_hash: &str,
    now_override: Option<u64>,
) -> Result<Arc<IssuancePolicyRegistry>, IssuancePolicyError> {
    let mut policy = EmailBindingIssuancePolicy::new(
        expected_issuer,
        expected_issuer_host_id,
        expected_issuer_host_key_binding_hash,
    );
    if now_override.is_some() {
        policy.now_override = now_override;
    }
    let mut registry = IssuancePolicyRegistry::new();
    registry.register(Arc::new(policy))?;
    registry.activate(
        EMAIL_BINDING_VC_PROFILE,
        IssuancePolicyRef::new(
            EMAIL_BINDING_ISSUANCE_POLICY_ID,
            EMAIL_BINDING_ISSUANCE_POLICY_VERSION,
        ),
    );
    Ok(Arc::new(registry))
}

/// Evidence a profile-specific validator needs to bind one migration grant to
/// the successor claims the Gateway already verified.
#[derive(Debug, Clone)]
pub struct EmailBindingReissueEvidence {
    /// Complete signed Host-migration grant.
    pub grant: PersonHostMigrationGrant,
    /// Old EmailBindingVC and EmailBinding anchor reference.
    pub predecessor: PredecessorCredentialRef,
    /// Exact successor claims built from the already-verified new Host data.
    pub successor: ReissueSuccessor,
}

/// EmailBinding profile validator for `ProfileReissueDispatcher::authorize_reissue`.
pub struct EmailBindingReissueValidator {
    evidence: EmailBindingReissueEvidence,
}

impl EmailBindingReissueValidator {
    /// Build a validator around the gateway-verified migration evidence.
    #[must_use]
    pub fn new(evidence: EmailBindingReissueEvidence) -> Self {
        Self { evidence }
    }
}

#[async_trait]
impl ReissueValidator for EmailBindingReissueValidator {
    type Evidence = ();

    fn profile(&self) -> &str {
        EMAIL_BINDING_VC_PROFILE
    }

    async fn validate(
        &self,
        request: &did_sdk::issuance_v2::IssuanceRequest,
        authorization: &ReissueAuthorization,
        _evidence: &Self::Evidence,
    ) -> Result<ReissueSuccessor, IssuanceV2Error> {
        let reject = |detail: &str| IssuanceV2Error::ReissueRejected(detail.to_string());
        if !self
            .evidence
            .grant
            .scope
            .contains(&MigrationGrantAction::AddressReissue)
        {
            return Err(reject(
                "migration grant scope does not include address_reissue",
            ));
        }
        let expected_authorization = ReissueAuthorization::from_host_migration_grant(
            self.evidence.predecessor.clone(),
            &self.evidence.grant,
        )?;
        if authorization != &expected_authorization {
            return Err(reject(
                "reissue authorization does not match the signed migration grant",
            ));
        }
        if request.origin.authorization() != Some(&expected_authorization) {
            return Err(reject(
                "issuance request does not carry the verified reissue authorization",
            ));
        }
        if request.profile != EMAIL_BINDING_VC_PROFILE
            || request.credential_type != EMAIL_BINDING_VC_TYPE
            || request.issuer != expected_authorization.predecessor.issuer
        {
            return Err(reject(
                "issuance request is not the EmailBindingVC reissue profile",
            ));
        }
        let successor = &self.evidence.successor;
        if successor.credential_type != EMAIL_BINDING_VC_TYPE
            || successor.claims.get("profile").and_then(Value::as_str)
                != Some(EMAIL_BINDING_VC_PROFILE)
        {
            return Err(IssuanceV2Error::InvalidSuccessor(
                "successor is not an EmailBindingVC".into(),
            ));
        }
        let expected_new_host = expected_authorization
            .expected_new_host
            .as_ref()
            .ok_or_else(|| reject("authorization is missing expected_new_host"))?;
        if successor.claims.get("subject_host").and_then(Value::as_str)
            != Some(expected_new_host.host_id.as_str())
        {
            return Err(reject(
                "successor subject_host does not match authorization.expected_new_host",
            ));
        }
        Ok(successor.clone())
    }
}

/// Build the audit receipt after the EmailBinding Host proof is attached.
///
/// This is the profile-specific finalizer for the did-sdk v2 receipt timing
/// gap: the generic `build_receipt` runs immediately after issuer signing and
/// therefore hashes a VC without `host_proof`. Here the final VC (including
/// Host proof) is hashed instead. The receipt is unsigned audit output and
/// records the policy reference, reason, predecessor and migration evidence
/// from the shared [`AuthorizedIssuance`] token.
pub fn finalize_email_binding_receipt(
    authorized: &AuthorizedIssuance,
    credential: &did_sdk::VerifiableCredential,
) -> Result<IssuanceReceipt, IssuanceV2Error> {
    let receipt_error = |detail: String| IssuanceV2Error::Receipt(detail);
    let request = authorized.request();
    if credential.issuer != request.issuer
        || credential.types.last().map(String::as_str) != Some(request.credential_type.as_str())
        || credential.credential_subject != request.claims
    {
        return Err(receipt_error(
            "final VC does not match the policy-authorized issuance".into(),
        ));
    }
    if credential.proof.is_none() || credential.host_proof.is_none() {
        return Err(receipt_error(
            "EmailBindingVC receipt requires the issuer proof and attached Host proof".into(),
        ));
    }
    if credential.anchor_id.is_some() {
        return Err(receipt_error(
            "EmailBindingVC must not carry a new top-level credential anchor".into(),
        ));
    }
    let vc_hash = did_sdk::vc_hash(credential)
        .map_err(|error| receipt_error(format!("final VC hash: {error}")))?;
    let effective_valid_until = credential
        .expiration_date
        .as_deref()
        .map(|value| {
            chrono::DateTime::parse_from_rfc3339(value)
                .map(|parsed| parsed.timestamp() as u64)
                .map_err(|error| receipt_error(format!("expirationDate: {error}")))
        })
        .transpose()?;
    let context = authorized.policy_context();
    Ok(IssuanceReceipt {
        profile: request.profile.clone(),
        policy_id: authorized.policy_ref().policy_id.clone(),
        policy_version: authorized.policy_ref().version,
        issuance_reason: context.issuance_reason(),
        predecessor: context.predecessor().cloned(),
        migration_id: context.migration_id().map(str::to_string),
        authorization_digest: context.grant_digest().map(str::to_string),
        expected_new_host: context.expected_new_host().cloned(),
        new_credential: IssuedCredentialRef {
            vc_hash,
            issuer: credential.issuer.clone(),
            credential_type: credential.types.last().cloned().unwrap_or_default(),
        },
        // EmailBindingVC keeps the host-independent EmailBinding anchor via
        // credentialStatus; this profile creates no new top-level anchor.
        new_anchor: None,
        effective_valid_until,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    const ISSUER: &str = "did:web:gateway.test";
    const ISSUER_HOST_ID: &str = "did:key:z6MkjM1NFzYCZUyopENt37ctqFEC1KA14gNVS9YyV3vGyLQW";
    const ISSUER_HOST_HKB: &str =
        "blake2b:1111111111111111111111111111111111111111111111111111111111111111";
    const HOLDER: &str = "did:key:z6Mkhdo5SWmTrAZiXuqN6Rgen6rkck9X45DHGzhmrr2WpmLH";
    const SUBJECT_HOST: &str = "did:key:z6Mkh6odaDqQU3EybwgbThZwuKA856ZBqSznaUB21hXJjfXn";

    fn claims(subject_host: &str) -> Value {
        json!({
            "id": HOLDER,
            "email": "alice@external.example",
            "profile": EMAIL_BINDING_VC_PROFILE,
            "issuer_host": {
                "host_id": ISSUER_HOST_ID,
                "host_key_binding_hash": ISSUER_HOST_HKB,
            },
            "subject_host": subject_host,
        })
    }

    fn context(reason: IssuanceReason, claims: Value) -> IssuancePolicyContext {
        let mut context = IssuancePolicyContext::new(
            ISSUER,
            EMAIL_BINDING_VC_PROFILE,
            EMAIL_BINDING_VC_TYPE,
            claims,
            Some(200),
            CredentialKind::Vc,
            CredentialFormat::W3cVc,
        );
        context.issuance_reason = reason;
        context
    }

    fn policy() -> EmailBindingIssuancePolicy {
        EmailBindingIssuancePolicy::new(ISSUER, ISSUER_HOST_ID, ISSUER_HOST_HKB).at(100)
    }

    #[test]
    fn policy_allows_fresh_with_cap_and_denies_legacy_ordinary() {
        let positive = policy().evaluate(&context(IssuanceReason::Fresh, claims(SUBJECT_HOST)));
        assert_eq!(
            positive,
            IssuancePolicyDecision::Allow {
                max_valid_until: Some(100 + EMAIL_BINDING_ISSUANCE_MAX_VALIDITY_SECS)
            }
        );
        let ordinary = policy().evaluate(&context(IssuanceReason::Ordinary, claims(SUBJECT_HOST)));
        assert!(matches!(ordinary, IssuancePolicyDecision::Deny { .. }));
    }

    #[test]
    fn policy_requires_complete_host_migration_context_and_new_host_match() {
        let valid = context(IssuanceReason::HostMigrationReissue, claims(SUBJECT_HOST));
        assert!(matches!(
            policy().evaluate(&valid),
            IssuancePolicyDecision::Deny { .. }
        ));

        let mut host_migration =
            context(IssuanceReason::HostMigrationReissue, claims(SUBJECT_HOST));
        host_migration.predecessor =
            Some(PredecessorCredentialRef::new("a".repeat(64), "anchor-old", ISSUER).unwrap());
        host_migration.migration_id = Some("migration-1".into());
        host_migration.authorization_digest = Some(format!("blake2b:{}", "b".repeat(64)));
        host_migration.expected_new_host = Some(did_sdk::host::HostRef {
            host_id: SUBJECT_HOST.into(),
            host_key_binding_hash: format!("blake2b:{}", "c".repeat(64)),
        });
        assert!(matches!(
            policy().evaluate(&host_migration),
            IssuancePolicyDecision::Allow { .. }
        ));

        host_migration.expected_new_host.as_mut().unwrap().host_id =
            "did:key:z6MknuKmtg6T5SrakoHT8x1ri6rht2rwk2dburBTnwEQaPFH".into();
        assert!(matches!(
            policy().evaluate(&host_migration),
            IssuancePolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn policy_denies_wrong_issuer_host_profile_and_expired_request() {
        let mut wrong_host = claims(SUBJECT_HOST);
        wrong_host["issuer_host"]["host_id"] = json!("did:key:z6MkWrong");
        assert!(matches!(
            policy().evaluate(&context(IssuanceReason::Fresh, wrong_host)),
            IssuancePolicyDecision::Deny { .. }
        ));

        let mut wrong_profile = claims(SUBJECT_HOST);
        wrong_profile["profile"] = json!("credential.other/v1");
        assert!(matches!(
            policy().evaluate(&context(IssuanceReason::Fresh, wrong_profile)),
            IssuancePolicyDecision::Deny { .. }
        ));

        let mut expired = context(IssuanceReason::Fresh, claims(SUBJECT_HOST));
        expired.requested_valid_until = Some(100);
        assert!(matches!(
            policy().evaluate(&expired),
            IssuancePolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn registry_resolves_required_email_binding_policy_and_fails_closed_for_other_profile() {
        let registry =
            email_binding_issuance_registry(ISSUER, ISSUER_HOST_ID, ISSUER_HOST_HKB, Some(100))
                .unwrap();
        let (reference, cap) = registry
            .check_required(&context(IssuanceReason::Fresh, claims(SUBJECT_HOST)))
            .unwrap();
        assert_eq!(reference.policy_id, EMAIL_BINDING_ISSUANCE_POLICY_ID);
        assert_eq!(reference.version, EMAIL_BINDING_ISSUANCE_POLICY_VERSION);
        assert_eq!(cap, Some(100 + EMAIL_BINDING_ISSUANCE_MAX_VALIDITY_SECS));

        let mut other = context(IssuanceReason::Fresh, claims(SUBJECT_HOST));
        other.profile = "credential.other/v1".into();
        assert!(registry.check_required(&other).is_err());
    }

    #[tokio::test]
    async fn fresh_authorization_uses_policy_context_and_receipt_hash_after_host_proof() {
        use did_sdk::issuance_v2::ProfileReissueDispatcher;

        let registry =
            email_binding_issuance_registry(ISSUER, ISSUER_HOST_ID, ISSUER_HOST_HKB, Some(100))
                .unwrap();
        let request = did_sdk::issuance_v2::IssuanceRequest::fresh(
            ISSUER,
            EMAIL_BINDING_VC_PROFILE,
            EMAIL_BINDING_VC_TYPE,
            claims(SUBJECT_HOST),
            Some(200),
        );
        let dispatcher = ProfileReissueDispatcher::new(registry);
        let authorized = dispatcher.authorize_fresh(request.clone()).unwrap();
        assert_eq!(
            authorized.policy_context().issuance_reason(),
            IssuanceReason::Fresh
        );
        assert_eq!(
            authorized.policy_ref().policy_id,
            EMAIL_BINDING_ISSUANCE_POLICY_ID
        );
        assert_eq!(
            authorized.policy_ref().version,
            EMAIL_BINDING_ISSUANCE_POLICY_VERSION
        );

        let mut vc: did_sdk::VerifiableCredential = serde_json::from_value(json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": "urn:uuid:email-binding-receipt-test",
            "type": ["VerifiableCredential", EMAIL_BINDING_VC_TYPE],
            "issuer": ISSUER,
            "issuanceDate": "1970-01-01T00:00:00Z",
            "expirationDate": "1970-01-01T00:03:20Z",
            "credentialSubject": claims(SUBJECT_HOST),
            "proof": {
                "type": "Ed25519Signature2020",
                "created": 100,
                "verificationMethod": format!("{ISSUER}#key-1"),
                "jws": "test"
            }
        }))
        .unwrap();
        let pre_host_proof_hash = did_sdk::vc_hash(&vc).unwrap();
        vc.host_proof = Some(did_sdk::host::HostExecutionProof {
            profile: "host.execution-proof/v2".into(),
            purpose: did_sdk::EMAIL_BINDING_VC_ISSUE_PURPOSE.into(),
            payload_hash: format!("blake2b:{}", "d".repeat(64)),
            host_id: ISSUER_HOST_ID.into(),
            host_key_binding_hash: ISSUER_HOST_HKB.into(),
            issued_at: 100,
            nonce: "test".into(),
            signature: vec![0u8; 64],
        });
        let final_hash = did_sdk::vc_hash(&vc).unwrap();
        assert_ne!(pre_host_proof_hash, final_hash);
        let receipt = finalize_email_binding_receipt(&authorized, &vc).unwrap();
        assert_eq!(receipt.new_credential.vc_hash, final_hash);
        assert_eq!(receipt.policy_id, EMAIL_BINDING_ISSUANCE_POLICY_ID);
        assert_eq!(
            receipt.policy_version,
            EMAIL_BINDING_ISSUANCE_POLICY_VERSION
        );
        assert_eq!(receipt.issuance_reason, IssuanceReason::Fresh);
        assert!(receipt.predecessor.is_none());
        assert!(receipt.new_anchor.is_none());
        assert_eq!(receipt.effective_valid_until, Some(200));
    }

    #[tokio::test]
    async fn reissue_authorization_records_predecessor_reason_and_receipt_context() {
        use did_sdk::issuance_v2::{ProfileReissueDispatcher, ReissueAuthorization};
        use did_sdk::migration::{MigrationNewHost, MigrationOldHost};

        let old_host_authority = "did:key:z6MknuKmtg6T5SrakoHT8x1ri6rht2rwk2dburBTnwEQaPFH";
        let new_authority = "did:key:z6Mkhdo5SWmTrAZiXuqN6Rgen6rkck9X45DHGzhmrr2WpmLH";
        let new_host = "did:key:z6MkvJhMHJzG24x4xoKuFP9zhej19dW2FiobBiMTcT254HV1";
        let person = did_sdk::Person::with_new_id(old_host_authority).unwrap();
        let grant = PersonHostMigrationGrant::new(
            "receipt-migration-1",
            person.person_id.clone(),
            MigrationOldHost {
                host_id: SUBJECT_HOST.into(),
                host_key_binding_hash: format!("blake2b:{}", "1".repeat(64)),
                person_authority: old_host_authority.into(),
                credential_anchor_refs: Vec::new(),
            },
            MigrationNewHost {
                host_id: new_host.into(),
                host_key_binding_hash: format!("blake2b:{}", "2".repeat(64)),
                person_authority: new_authority.into(),
                host_identity_anchor_id: "0x01".into(),
            },
            "receipt-challenge",
            100,
            200,
            MigrationGrantAction::all(),
        )
        .unwrap();
        let predecessor =
            PredecessorCredentialRef::new("a".repeat(64), "anchor-email-binding-old", ISSUER)
                .unwrap();
        let authorization =
            ReissueAuthorization::from_host_migration_grant(predecessor.clone(), &grant).unwrap();
        let successor_claims = claims(new_host);
        let mut successor =
            ReissueSuccessor::new(EMAIL_BINDING_VC_TYPE, successor_claims.clone(), Some(200));
        successor.credential_status = Some(json!({
            "id": "chain:anchor-email-binding-old",
            "type": "AnchorStatus",
            "anchorId": "anchor-email-binding-old"
        }));
        let credential_status = successor.credential_status.clone();
        let validator = EmailBindingReissueValidator::new(EmailBindingReissueEvidence {
            grant: grant.clone(),
            predecessor: predecessor.clone(),
            successor,
        });
        let registry =
            email_binding_issuance_registry(ISSUER, ISSUER_HOST_ID, ISSUER_HOST_HKB, Some(100))
                .unwrap();
        let request = did_sdk::issuance_v2::IssuanceRequest::reissue_intent(
            ISSUER,
            EMAIL_BINDING_VC_PROFILE,
            EMAIL_BINDING_VC_TYPE,
            authorization.clone(),
        )
        .unwrap();
        let dispatcher = ProfileReissueDispatcher::new(registry);
        let authorized = dispatcher
            .authorize_reissue(request, &validator, &())
            .await
            .unwrap();
        assert_eq!(
            authorized.policy_context().issuance_reason(),
            IssuanceReason::HostMigrationReissue
        );
        assert_eq!(
            authorized.policy_context().predecessor(),
            Some(&predecessor)
        );
        assert_eq!(
            authorized.policy_context().migration_id(),
            Some("receipt-migration-1")
        );
        let mut vc: did_sdk::VerifiableCredential = serde_json::from_value(json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": "urn:uuid:email-binding-reissue-receipt-test",
            "type": ["VerifiableCredential", EMAIL_BINDING_VC_TYPE],
            "issuer": ISSUER,
            "issuanceDate": "1970-01-01T00:00:00Z",
            "expirationDate": "1970-01-01T00:03:20Z",
            "credentialSubject": successor_claims,
            "credentialStatus": credential_status.unwrap(),
            "proof": {
                "type": "Ed25519Signature2020",
                "created": 100,
                "verificationMethod": format!("{ISSUER}#key-1"),
                "jws": "test"
            }
        }))
        .unwrap();
        vc.host_proof = Some(did_sdk::host::HostExecutionProof {
            profile: "host.execution-proof/v2".into(),
            purpose: did_sdk::EMAIL_BINDING_VC_ISSUE_PURPOSE.into(),
            payload_hash: format!("blake2b:{}", "e".repeat(64)),
            host_id: ISSUER_HOST_ID.into(),
            host_key_binding_hash: ISSUER_HOST_HKB.into(),
            issued_at: 100,
            nonce: "test".into(),
            signature: vec![0u8; 64],
        });
        let receipt = finalize_email_binding_receipt(&authorized, &vc).unwrap();
        assert_eq!(
            receipt.issuance_reason,
            IssuanceReason::HostMigrationReissue
        );
        assert_eq!(receipt.predecessor, Some(predecessor));
        assert_eq!(receipt.migration_id.as_deref(), Some("receipt-migration-1"));
        assert_eq!(
            receipt.authorization_digest,
            Some(authorization.authorization_digest)
        );
        assert_eq!(
            receipt.new_credential.vc_hash,
            did_sdk::vc_hash(&vc).unwrap()
        );
        assert!(receipt.new_anchor.is_none());
    }
}
