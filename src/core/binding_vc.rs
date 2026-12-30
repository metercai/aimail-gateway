//! EmailBindingVC issuance for the gateway host.
//!
//! The fact anchor is created and owned by chain-owner. did-sdk builds the
//! host-grounded W3C VC, its issuer proof and the separate issuer-Host proof; the
//! gateway only supplies the issuer key, Host context and narrow confirmation policy
//! for this operation. No VC body is stored in chain-owner or in the gateway.
//!
//! Issuance goes through did-sdk's unified issuance-v2 policy pipeline. A small
//! gateway-side receipt finalizer runs after the EmailBinding Host proof is
//! attached because the generic v2 receipt is built immediately after issuer
//! signing and would hash a VC without `host_proof`. Reissue also keeps the
//! existing host-independent EmailBinding anchor and therefore signs without a
//! new top-level anchor provider.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::did_sdk::anchor_claim::AnchorClaimContext;
use chain_sdk::did_sdk::host::HostContext;
use chain_sdk::did_sdk::{AnchorProofRoots, AnchorVerificationError, VerifiableCredential};
use chain_sdk::sd::rfc3339_utc;
use chain_sdk::{
    AnchorRecord, AnchorSubject, AnchorType, AssertionPurpose, ChainSdk, ChainSdkError,
};
use did_sdk::issuance_v2::{
    IssuanceReceipt, IssuanceRequest, IssuanceV2Error, PredecessorCredentialRef,
    ReissueAuthorization, ReissueSuccessor,
};
use did_sdk::migration::PersonHostMigrationGrant;
use did_sdk::server_request::{
    AuthorizationRequest, AuthorizationResponse, SignatureRequest, SignatureResponse,
    VcIssueRequest, VpRequest, VpResponse,
};
use did_sdk::{
    build_did_sdk_with_vault, CredentialIssuer as IssuanceCredentialIssuer,
    DidSdk as IssuanceDidSdk, DidSdkConfig as IssuanceDidSdkConfig,
    DidSdkError as IssuanceDidSdkError, RequestHandler as IssuanceRequestHandler,
    ServiceCredentialRequest, Signature as IssuanceSignature,
    VerifiableCredential as IssuanceVerifiableCredential, EMAIL_BINDING_VC_ISSUE_PURPOSE,
    EMAIL_BINDING_VC_PROFILE, EMAIL_BINDING_VC_TYPE,
};

use crate::core::email_binding_issuance::{
    email_binding_issuance_registry, finalize_email_binding_receipt, EmailBindingReissueEvidence,
    EmailBindingReissueValidator,
};

/// Public input for one EmailBindingVC migration reissue.
#[derive(Debug, Clone)]
pub struct EmailBindingMigrationRequest {
    /// Holder DID placed in credentialSubject.id.
    pub subject_did: String,
    /// Canonical external email address.
    pub email: String,
    /// Preserved host-independent EmailBinding anchor.
    pub anchor_id: String,
    /// Subject Host currently recorded on the anchor/old VC.
    pub old_subject_host: String,
    /// New Host bound by the successor EmailBindingVC.
    pub new_subject_host: String,
    /// Complete signed Host-migration grant.
    pub grant: PersonHostMigrationGrant,
    /// Full vc_hash of the predecessor EmailBindingVC.
    pub predecessor_vc_hash: String,
}

/// Result of one v2 EmailBindingVC migration reissue.
#[derive(Debug, Clone)]
pub struct EmailBindingMigrationIssuance {
    /// Successor EmailBindingVC (bridged to chain-sdk's did-sdk wire type for existing callers).
    pub credential: VerifiableCredential,
    /// Receipt finalized after `host_proof` attachment, using the final VC hash.
    pub receipt: IssuanceReceipt,
}

struct PreparedEmailBindingAnchor {
    normalized_email: String,
    expiration_date: Option<String>,
    credential_status: serde_json::Value,
    anchor_valid_until: u64,
    issuer_host_id: String,
    issuer_host_key_binding_hash: String,
}

/// Issues one EmailBindingVC whose `credentialStatus.anchorId` points at an
/// existing EmailBinding fact anchor.
pub struct EmailBindingVcIssuer {
    sdk: Arc<dyn ChainSdk>,
    issuer: String,
    issuer_verification_method: String,
    service_id: String,
    issuance_config: IssuanceDidSdkConfig,
    anchor_proof_roots: AnchorProofRoots,
    issuer_host: Option<HostContext>,
}

impl EmailBindingVcIssuer {
    /// Create an issuer bound to the gateway's chain-sdk actor.
    #[must_use]
    pub fn new(
        sdk: Arc<dyn ChainSdk>,
        service_id: String,
        issuance_config: IssuanceDidSdkConfig,
        anchor_proof_roots: AnchorProofRoots,
        issuer_host: Option<HostContext>,
    ) -> Self {
        let issuer = sdk.participant_did().to_string();
        let issuer_verification_method = if issuer.starts_with("did:web:") && issuer == service_id {
            format!("{issuer}#issuer-mail")
        } else {
            format!("{issuer}#key-1")
        };
        Self {
            sdk,
            issuer,
            issuer_verification_method,
            service_id,
            issuance_config,
            anchor_proof_roots,
            issuer_host,
        }
    }

    /// Build a signed EmailBindingVC for an already-created EmailBinding anchor.
    ///
    /// Fresh issuance uses did-sdk's unified issuance-v2 policy pipeline. The
    /// EmailBinding anchor provider passed to did-sdk is `None`, so no second
    /// (IssuedVc) anchor is created and the credential has no top-level
    /// `anchor_id`.
    pub async fn issue(
        &self,
        subject_did: &str,
        email: &str,
        anchor_id: &str,
        subject_host: &str,
    ) -> Result<VerifiableCredential, ChainSdkError> {
        let prepared = self
            .prepare_anchor(email, anchor_id, subject_did, subject_host, subject_host)
            .await?;
        let claims = email_binding_claims(&prepared, subject_did, subject_host);
        let did_sdk = self.build_issuance_sdk(&claims, anchor_id)?;
        let registry = self.policy_registry(&prepared)?;
        did_sdk.set_issuance_policy_registry(registry);
        let issuer = self.issuance_credential_issuer();
        let request = ServiceCredentialRequest {
            credential_type: EMAIL_BINDING_VC_TYPE.to_string(),
            credential_subject: claims,
            disclosable: Vec::new(),
            expiration_date: prepared.expiration_date.clone(),
            credential_status: Some(prepared.credential_status.clone()),
        };
        let result = did_sdk
            .issue_fresh_service_vc_v2(issuer, request, None)
            .await
            .map_err(map_issuance_did_error)?;
        let mut credential = result.issued.credential;
        let issuer_host = self.issuer_host_context()?;
        attach_email_binding_host_proof(&mut credential, issuer_host)?;
        self.verify_final_credential(&did_sdk, &credential).await?;
        bridge_issuance_credential(&credential)
    }

    /// Reissue an EmailBindingVC for a Host migration while preserving the
    /// host-independent EmailBinding anchor and the existing two-phase flow.
    ///
    /// Reissue is authorized by the shared did-sdk issuance-v2 dispatcher with
    /// `IssuanceReason::HostMigrationReissue` and the complete signed grant as
    /// authorization evidence. The predecessor anchor is not replaced.
    pub async fn issue_for_migration(
        &self,
        migration: &EmailBindingMigrationRequest,
    ) -> Result<EmailBindingMigrationIssuance, ChainSdkError> {
        let prepared = self
            .prepare_anchor(
                &migration.email,
                &migration.anchor_id,
                &migration.subject_did,
                &migration.old_subject_host,
                &migration.new_subject_host,
            )
            .await?;
        let claims = email_binding_claims(
            &prepared,
            &migration.subject_did,
            &migration.new_subject_host,
        );
        let did_sdk = self.build_issuance_sdk(&claims, &migration.anchor_id)?;
        let registry = self.policy_registry(&prepared)?;
        did_sdk.set_issuance_policy_registry(registry);

        let predecessor = PredecessorCredentialRef::new(
            migration.predecessor_vc_hash.clone(),
            migration.anchor_id.clone(),
            self.issuer.clone(),
        )
        .map_err(map_issuance_v2_error)?;
        let authorization =
            ReissueAuthorization::from_host_migration_grant(predecessor.clone(), &migration.grant)
                .map_err(map_issuance_v2_error)?;
        let issuance_request = IssuanceRequest::reissue_intent(
            self.issuer.clone(),
            EMAIL_BINDING_VC_PROFILE,
            EMAIL_BINDING_VC_TYPE,
            authorization,
        )
        .map_err(map_issuance_v2_error)?;
        let successor = ReissueSuccessor {
            credential_type: EMAIL_BINDING_VC_TYPE.to_string(),
            claims: claims.clone(),
            requested_valid_until: Some(prepared.anchor_valid_until),
            disclosable: Vec::new(),
            credential_status: Some(prepared.credential_status.clone()),
        };
        let validator = EmailBindingReissueValidator::new(EmailBindingReissueEvidence {
            grant: migration.grant.clone(),
            predecessor,
            successor,
        });
        let dispatcher = did_sdk
            .issuance_v2_dispatcher()
            .map_err(map_issuance_v2_error)?;
        let authorized = dispatcher
            .authorize_reissue(issuance_request, &validator, &())
            .await
            .map_err(map_issuance_v2_error)?;
        dispatcher
            .registry()
            .verify_active_ref(EMAIL_BINDING_VC_PROFILE, authorized.policy_ref())
            .map_err(|error| map_issuance_v2_error(IssuanceV2Error::Policy(error)))?;

        // EmailBindingVC keeps the host-independent EmailBinding anchor via
        // credentialStatus and creates no new credential anchor. The generic
        // issue_authorized_v2 currently rejects every reissue with anchor None
        // and cannot attach the profile's post-sign Host proof before building
        // its receipt. Sign the exact policy-authorized request through the
        // same did-sdk common issuance body, then attach Host proof and
        // finalize the receipt from the final VC hash.
        let effective_valid_until = did_sdk::effective_valid_until(
            authorized.request().requested_valid_until,
            authorized.max_valid_until(),
        );
        let mut service_request = authorized
            .request()
            .to_service_credential_request()
            .map_err(map_issuance_v2_error)?;
        service_request.expiration_date = effective_valid_until.map(rfc3339_utc);
        did_sdk.clear_issuance_policy_registry();
        let issued = did_sdk
            .issue_service_vc(self.issuance_credential_issuer(), service_request, None)
            .await
            .map_err(map_issuance_did_error)?;
        let mut credential = issued.credential;
        let issuer_host = self.issuer_host_context()?;
        attach_email_binding_host_proof(&mut credential, issuer_host)?;
        self.verify_final_credential(&did_sdk, &credential).await?;
        let receipt = finalize_email_binding_receipt(&authorized, &credential)
            .map_err(map_issuance_v2_error)?;
        Ok(EmailBindingMigrationIssuance {
            credential: bridge_issuance_credential(&credential)?,
            receipt,
        })
    }

    fn issuer_host_context(&self) -> Result<&HostContext, ChainSdkError> {
        self.issuer_host.as_ref().ok_or_else(|| {
            ChainSdkError::SigningFailed(
                "Gateway Host identity is not configured for EmailBindingVC host evidence".into(),
            )
        })
    }

    fn issuance_credential_issuer(&self) -> Arc<dyn IssuanceCredentialIssuer> {
        Arc::new(GatewayCredentialIssuer {
            sdk: self.sdk.clone(),
            issuer: self.issuer.clone(),
            verification_method: self.issuer_verification_method.clone(),
        })
    }

    fn build_issuance_sdk(
        &self,
        expected_claims: &serde_json::Value,
        anchor_id: &str,
    ) -> Result<Arc<IssuanceDidSdk>, ChainSdkError> {
        let did_sdk = build_did_sdk_with_vault(
            &self.issuance_config,
            Arc::new(did_sdk::keyvault_core::MemoryKeystore::new()),
        )
        .map_err(map_issuance_did_error)?;
        did_sdk.set_request_handler(Arc::new(ExpectedEmailBindingIssue {
            issuer: self.issuer.clone(),
            anchor_id: anchor_id.to_string(),
            credential_subject: expected_claims.clone(),
        }));
        Ok(did_sdk)
    }

    fn policy_registry(
        &self,
        prepared: &PreparedEmailBindingAnchor,
    ) -> Result<Arc<did_sdk::IssuancePolicyRegistry>, ChainSdkError> {
        email_binding_issuance_registry(
            &self.issuer,
            &prepared.issuer_host_id,
            &prepared.issuer_host_key_binding_hash,
            None,
        )
        .map_err(|error| {
            ChainSdkError::InvalidArgument(format!("EmailBinding issuance policy: {error}"))
        })
    }

    async fn prepare_anchor(
        &self,
        email: &str,
        anchor_id: &str,
        subject_did: &str,
        expected_anchor_subject_host: &str,
        _target_subject_host: &str,
    ) -> Result<PreparedEmailBindingAnchor, ChainSdkError> {
        let normalized_email = email.trim().to_ascii_lowercase();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        let nonce = uuid::Uuid::new_v4().to_string();
        let attested = self
            .sdk
            .get_anchor_attested_evidence(anchor_id, &nonce)
            .await?;
        let untrusted: AnchorRecord = serde_json::from_str(&attested.anchor_json)
            .map_err(|error| ChainSdkError::AttestationInvalid(format!("anchor_json: {error}")))?;
        if untrusted.anchor_type != AnchorType::EmailBinding {
            return Err(ChainSdkError::InvalidArgument(format!(
                "anchor {anchor_id} is not an EmailBinding anchor"
            )));
        }
        let key_agreement_public_key = untrusted
            .public_payload
            .as_ref()
            .and_then(|payload| payload.get("keyAgreementPublicKey"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                ChainSdkError::InvalidArgument(format!(
                    "anchor {anchor_id} carries no EmailBinding v2 keyAgreementPublicKey"
                ))
            })?;
        let context = AnchorClaimContext::EmailBinding {
            did: subject_did,
            email: &normalized_email,
            key_agreement_public_key,
        };
        let anchor = crate::core::anchor::verify_anchor_evidence(
            &self.anchor_proof_roots,
            anchor_id,
            &nonce,
            &attested,
            &context,
            now,
        )
        .map_err(|error| map_anchor_verify_error(anchor_id, error))?;
        if anchor.issuer_did != self.issuer {
            return Err(ChainSdkError::InvalidArgument(format!(
                "anchor {anchor_id} issuer {} does not match the gateway issuer {}",
                anchor.issuer_did, self.issuer
            )));
        }
        if !self.service_id.trim().is_empty()
            && anchor.service_id.as_deref() != Some(self.service_id.as_str())
        {
            return Err(ChainSdkError::InvalidArgument(format!(
                "anchor {anchor_id} service does not match {}",
                self.service_id
            )));
        }
        if !matches!(
            anchor.subject.as_ref(),
            Some(AnchorSubject::Email(anchor_email))
                if anchor_email.eq_ignore_ascii_case(&normalized_email)
        ) {
            return Err(ChainSdkError::InvalidArgument(format!(
                "anchor {anchor_id} subject does not match {normalized_email}"
            )));
        }
        if anchor.subject_host.as_deref() != Some(expected_anchor_subject_host) {
            return Err(ChainSdkError::InvalidArgument(format!(
                "anchor {anchor_id} subjectHost does not match the active AddressHostBinding"
            )));
        }
        let issuer_host = self.issuer_host_context()?;
        let host_ref = issuer_host.host_ref();
        Ok(PreparedEmailBindingAnchor {
            normalized_email,
            expiration_date: (anchor.valid_until != 0).then(|| rfc3339_utc(anchor.valid_until)),
            credential_status: serde_json::json!({
                "id": format!("chain:{anchor_id}"),
                "type": "AnchorStatus",
                "anchorId": anchor_id,
            }),
            anchor_valid_until: anchor.valid_until,
            issuer_host_id: host_ref.host_id,
            issuer_host_key_binding_hash: host_ref.host_key_binding_hash,
        })
    }

    async fn verify_final_credential(
        &self,
        did_sdk: &IssuanceDidSdk,
        credential: &IssuanceVerifiableCredential,
    ) -> Result<(), ChainSdkError> {
        if self.issuer.starts_with("did:key:") {
            let verification = did_sdk
                .verify_vc(credential)
                .await
                .map_err(map_issuance_did_error)?;
            if !verification.verified {
                return Err(ChainSdkError::SigningFailed(format!(
                    "issued EmailBindingVC self-verification failed: {:?}",
                    verification.reason
                )));
            }
        }
        Ok(())
    }
}

fn email_binding_claims(
    prepared: &PreparedEmailBindingAnchor,
    subject_did: &str,
    subject_host: &str,
) -> serde_json::Value {
    serde_json::json!({
        "id": subject_did,
        "email": prepared.normalized_email,
        "profile": EMAIL_BINDING_VC_PROFILE,
        "issuer_host": {
            "host_id": prepared.issuer_host_id,
            "host_key_binding_hash": prepared.issuer_host_key_binding_hash,
        },
        "subject_host": subject_host,
    })
}

/// Attach the separate issuer-Host proof after issuer signing.
///
/// did-sdk's unified issuance-v2 core has no EmailBinding post-sign hook. The
/// signing input is reconstructed from the public did-sdk helpers so the Host
/// proof is bound to the exact issuer-signed VC body, then verified through
/// did-sdk's host-evidence verifier. The final receipt is built only after this
/// mutation (see [`finalize_email_binding_receipt`]).
fn attach_email_binding_host_proof(
    credential: &mut IssuanceVerifiableCredential,
    issuer_host: &HostContext,
) -> Result<(), ChainSdkError> {
    let expected_issuer_host = serde_json::to_value(issuer_host.host_ref())
        .map_err(|error| ChainSdkError::InvalidArgument(error.to_string()))?;
    if credential.credential_subject.get("issuer_host") != Some(&expected_issuer_host) {
        return Err(ChainSdkError::SigningFailed(
            "EmailBindingVC issuer_host does not match the Gateway Host".into(),
        ));
    }
    let subject_did = credential
        .credential_subject
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(&credential.issuer);
    let credential_type = credential
        .types
        .last()
        .map(String::as_str)
        .ok_or_else(|| ChainSdkError::SigningFailed("EmailBindingVC has no type".into()))?;
    let without_proof =
        did_sdk::vc_hash_without_proof(credential).map_err(map_issuance_did_error)?;
    let signing_input = did_sdk::keyvault_core::signing_input::issued_vc_v1(
        &credential.issuer,
        subject_did,
        credential_type,
        &without_proof,
    );
    let chain_proof = issuer_host
        .sign_execution(EMAIL_BINDING_VC_ISSUE_PURPOSE, &signing_input)
        .map_err(|error| ChainSdkError::SigningFailed(error.to_string()))?;
    let proof_value = serde_json::to_value(chain_proof)
        .map_err(|error| ChainSdkError::InvalidArgument(error.to_string()))?;
    credential.host_proof =
        Some(serde_json::from_value(proof_value).map_err(|error| {
            ChainSdkError::InvalidArgument(format!("host proof bridge: {error}"))
        })?);
    did_sdk::verify_email_binding_vc_host_evidence(credential)
        .map_err(|error| ChainSdkError::SigningFailed(error.to_string()))?;
    Ok(())
}

fn bridge_issuance_credential(
    credential: &IssuanceVerifiableCredential,
) -> Result<VerifiableCredential, ChainSdkError> {
    let value = serde_json::to_value(credential)
        .map_err(|error| ChainSdkError::InvalidArgument(error.to_string()))?;
    serde_json::from_value(value)
        .map_err(|error| ChainSdkError::InvalidArgument(format!("VC wire bridge: {error}")))
}

fn map_issuance_v2_error(error: IssuanceV2Error) -> ChainSdkError {
    ChainSdkError::InvalidArgument(format!("EmailBinding issuance v2: {error}"))
}

fn map_issuance_did_error(error: IssuanceDidSdkError) -> ChainSdkError {
    match error {
        IssuanceDidSdkError::UserRejected => ChainSdkError::UserRejected,
        IssuanceDidSdkError::Timeout => ChainSdkError::Timeout,
        IssuanceDidSdkError::ConfirmationUnavailable => ChainSdkError::ConfirmationUnavailable,
        other => ChainSdkError::SigningFailed(other.to_string()),
    }
}

struct GatewayCredentialIssuer {
    sdk: Arc<dyn ChainSdk>,
    issuer: String,
    verification_method: String,
}

#[async_trait]
impl IssuanceCredentialIssuer for GatewayCredentialIssuer {
    fn issuer_did(&self) -> &str {
        &self.issuer
    }

    fn verification_method(&self) -> String {
        self.verification_method.clone()
    }

    async fn sign_credential(
        &self,
        signing_input: &[u8],
    ) -> Result<IssuanceSignature, IssuanceDidSdkError> {
        let signature = self
            .sdk
            .sign_participant_assertion(signing_input, AssertionPurpose::VcIssuance)
            .await
            .map_err(|error| IssuanceDidSdkError::SigningFailed(error.to_string()))?;
        Ok(IssuanceSignature(signature.0))
    }
}

struct ExpectedEmailBindingIssue {
    issuer: String,
    anchor_id: String,
    credential_subject: serde_json::Value,
}

impl ExpectedEmailBindingIssue {
    fn approve(&self, request: &VcIssueRequest<'_>) -> bool {
        let anchor_matches = request
            .credential_status
            .and_then(|status| status.get("anchorId"))
            .and_then(serde_json::Value::as_str)
            == Some(self.anchor_id.as_str());
        request.issuer == self.issuer
            && request
                .credential_types
                .iter()
                .any(|kind| kind == EMAIL_BINDING_VC_TYPE)
            && request.disclosures.is_empty()
            && request.anchor_intent.is_none()
            && request.anchor_payload_hash.is_none()
            && request.credential_subject == &self.credential_subject
            && anchor_matches
    }
}

#[async_trait]
impl IssuanceRequestHandler for ExpectedEmailBindingIssue {
    async fn on_challenge(
        &self,
        _request: &SignatureRequest<'_>,
    ) -> Result<SignatureResponse, IssuanceDidSdkError> {
        Ok(SignatureResponse {
            approved: false,
            reason: Some("gateway VC issuance context does not sign challenges".into()),
        })
    }

    async fn on_vp_request(
        &self,
        _request: &VpRequest<'_>,
    ) -> Result<VpResponse, IssuanceDidSdkError> {
        Ok(VpResponse {
            approved: false,
            reason: Some("gateway VC issuance context does not present VPs".into()),
        })
    }

    async fn on_authorization_request(
        &self,
        _request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationResponse, IssuanceDidSdkError> {
        Ok(AuthorizationResponse {
            approved: false,
            reason: Some("gateway VC issuance context does not sign authorizations".into()),
        })
    }

    async fn on_vc_issue(
        &self,
        request: &VcIssueRequest<'_>,
    ) -> Result<AuthorizationResponse, IssuanceDidSdkError> {
        let approved = self.approve(request);
        Ok(AuthorizationResponse {
            approved,
            reason: (!approved)
                .then(|| "VC issuance request does not match the gateway operation".into()),
        })
    }
}

fn map_anchor_verify_error(
    anchor_id: &str,
    error: crate::core::anchor::AnchorVerifyError,
) -> ChainSdkError {
    use crate::core::anchor::AnchorVerifyError;
    match error {
        AnchorVerifyError::Fetch(error) => error,
        AnchorVerifyError::Verify(chain_sdk::did_sdk::AnchorError::Lifecycle(
            AnchorVerificationError::AnchorRevoked(_),
        )) => ChainSdkError::AnchorRevoked(anchor_id.to_string()),
        AnchorVerifyError::Verify(chain_sdk::did_sdk::AnchorError::Lifecycle(
            AnchorVerificationError::AnchorExpired(_),
        )) => ChainSdkError::AnchorExpired(anchor_id.to_string()),
        other => ChainSdkError::InvalidArgument(format!(
            "anchor {anchor_id} EmailBinding claim is invalid: {other}"
        )),
    }
}
