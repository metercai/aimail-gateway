//! EmailBindingVC issuance for the gateway host.
//!
//! The fact anchor is created and owned by chain-owner. did-sdk builds the
//! host-grounded W3C VC, its issuer proof and the separate issuer-Host proof; the
//! gateway only supplies the issuer key, Host context and narrow confirmation policy
//! for this operation. No VC body is stored in chain-owner or in the gateway.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::did_sdk::anchor_claim::AnchorClaimContext;
use chain_sdk::did_sdk::host::{HostContext, HostRef};
use chain_sdk::did_sdk::server_request::{
    AuthorizationRequest, AuthorizationResponse, SignatureRequest, SignatureResponse,
    VcIssueRequest, VpRequest, VpResponse,
};
use chain_sdk::did_sdk::{
    build_did_sdk_with_vault, AnchorProofRoots, AnchorVerificationError, CredentialIssuer,
    DidSdkConfig, DidSdkError, EmailBindingVcIssueRequest, RequestHandler, Signature,
    VerifiableCredential, EMAIL_BINDING_VC_PROFILE,
};
use chain_sdk::keyvault_core::MemoryKeystore;
use chain_sdk::sd::rfc3339_utc;
use chain_sdk::{
    AnchorRecord, AnchorSubject, AnchorType, AssertionPurpose, ChainSdk, ChainSdkError,
};

/// Issues one EmailBindingVC whose `credentialStatus.anchorId` points at an
/// existing EmailBinding fact anchor.
pub struct EmailBindingVcIssuer {
    sdk: Arc<dyn ChainSdk>,
    issuer: String,
    issuer_verification_method: String,
    service_id: String,
    did_sdk_config: DidSdkConfig,
    anchor_proof_roots: AnchorProofRoots,
    issuer_host: Option<HostContext>,
}

impl EmailBindingVcIssuer {
    /// Create an issuer bound to the gateway's chain-sdk actor.
    #[must_use]
    pub fn new(
        sdk: Arc<dyn ChainSdk>,
        service_id: String,
        did_sdk_config: DidSdkConfig,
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
            did_sdk_config,
            anchor_proof_roots,
            issuer_host,
        }
    }

    /// Build a signed EmailBindingVC for an already-created EmailBinding anchor.
    ///
    /// The anchor is read through the attested verification path and checked
    /// before any credential is signed. The anchor provider passed to did-sdk
    /// is `None`, so no second (IssuedVc) anchor is created and the credential
    /// has no top-level `anchor_id`.
    pub async fn issue(
        &self,
        subject_did: &str,
        email: &str,
        anchor_id: &str,
        subject_host: &str,
    ) -> Result<VerifiableCredential, ChainSdkError> {
        self.issue_for_subject_hosts(subject_did, email, anchor_id, subject_host, subject_host)
            .await
    }

    /// Reissue an EmailBindingVC for a Host migration while preserving the
    /// host-independent EmailBinding anchor.
    ///
    /// The anchor record still carries the original `subject_host`; the
    /// migration policy permits moving the VC's host binding after the old
    /// AddressHostBinding is revoked. All other anchor checks (issuer, service,
    /// email, key agreement public key, lifecycle) stay identical to [`Self::issue`].
    pub async fn issue_for_migration(
        &self,
        subject_did: &str,
        email: &str,
        anchor_id: &str,
        old_subject_host: &str,
        new_subject_host: &str,
    ) -> Result<VerifiableCredential, ChainSdkError> {
        self.issue_for_subject_hosts(
            subject_did,
            email,
            anchor_id,
            old_subject_host,
            new_subject_host,
        )
        .await
    }

    async fn issue_for_subject_hosts(
        &self,
        subject_did: &str,
        email: &str,
        anchor_id: &str,
        expected_anchor_subject_host: &str,
        subject_host: &str,
    ) -> Result<VerifiableCredential, ChainSdkError> {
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

        let issuer_host = self.issuer_host.as_ref().ok_or_else(|| {
            ChainSdkError::SigningFailed(
                "Gateway Host identity is not configured for EmailBindingVC host evidence".into(),
            )
        })?;
        let expiration_date = (anchor.valid_until != 0).then(|| rfc3339_utc(anchor.valid_until));
        let credential_status = serde_json::json!({
            "id": format!("chain:{anchor_id}"),
            "type": "AnchorStatus",
            "anchorId": anchor_id,
        });
        let policy = ExpectedEmailBindingIssue {
            issuer: self.issuer.clone(),
            subject_did: subject_did.to_string(),
            email: normalized_email.clone(),
            anchor_id: anchor_id.to_string(),
            profile: EMAIL_BINDING_VC_PROFILE.into(),
            issuer_host: issuer_host.host_ref(),
            subject_host: subject_host.to_string(),
        };
        let sdk_config = self.did_sdk_config.clone();
        // The issuance-only did-sdk needs no local DIDs. MemoryKeystore avoids a
        // second open of the gateway's participant key file; signing is delegated
        // to the chain-sdk actor below.
        let did_sdk = build_did_sdk_with_vault(&sdk_config, Arc::new(MemoryKeystore::new()))
            .map_err(map_did_error)?;
        did_sdk.set_request_handler(Arc::new(policy));

        let issuer = Arc::new(GatewayCredentialIssuer {
            sdk: self.sdk.clone(),
            issuer: self.issuer.clone(),
            verification_method: self.issuer_verification_method.clone(),
        });
        let issued = did_sdk
            .issue_email_binding_vc(
                issuer_host,
                issuer,
                EmailBindingVcIssueRequest {
                    holder_did: subject_did.to_string(),
                    email: normalized_email.clone(),
                    subject_host: subject_host.to_string(),
                    expiration_date,
                    credential_status: Some(credential_status),
                },
                None,
            )
            .await
            .map_err(map_did_error)?;
        if self.issuer.starts_with("did:key:") {
            let verification = did_sdk
                .verify_vc(&issued.credential)
                .await
                .map_err(map_did_error)?;
            if !verification.verified {
                return Err(ChainSdkError::SigningFailed(format!(
                    "issued EmailBindingVC self-verification failed: {:?}",
                    verification.reason
                )));
            }
        }
        Ok(issued.credential)
    }
}

struct GatewayCredentialIssuer {
    sdk: Arc<dyn ChainSdk>,
    issuer: String,
    verification_method: String,
}

#[async_trait]
impl CredentialIssuer for GatewayCredentialIssuer {
    fn issuer_did(&self) -> &str {
        &self.issuer
    }

    fn verification_method(&self) -> String {
        self.verification_method.clone()
    }

    async fn sign_credential(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError> {
        let signature = self
            .sdk
            .sign_participant_assertion(signing_input, AssertionPurpose::VcIssuance)
            .await
            .map_err(|error| DidSdkError::SigningFailed(error.to_string()))?;
        Ok(Signature(signature.0))
    }
}

struct ExpectedEmailBindingIssue {
    issuer: String,
    subject_did: String,
    email: String,
    anchor_id: String,
    profile: String,
    issuer_host: HostRef,
    subject_host: String,
}

impl ExpectedEmailBindingIssue {
    fn approve(&self, request: &VcIssueRequest<'_>) -> bool {
        let subject = request.credential_subject;
        let anchor_matches = request
            .credential_status
            .and_then(|status| status.get("anchorId"))
            .and_then(serde_json::Value::as_str)
            == Some(self.anchor_id.as_str());
        request.issuer == self.issuer
            && request
                .credential_types
                .iter()
                .any(|kind| kind == "EmailBindingVC")
            && request.disclosures.is_empty()
            && request.anchor_intent.is_none()
            && request.anchor_payload_hash.is_none()
            && subject.get("id").and_then(serde_json::Value::as_str)
                == Some(self.subject_did.as_str())
            && subject
                .get("email")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|email| email.eq_ignore_ascii_case(&self.email))
            && subject.get("profile").and_then(serde_json::Value::as_str)
                == Some(self.profile.as_str())
            && subject
                .get("subject_host")
                .and_then(serde_json::Value::as_str)
                == Some(self.subject_host.as_str())
            && subject
                .get("issuer_host")
                .and_then(|value| serde_json::from_value::<HostRef>(value.clone()).ok())
                .as_ref()
                == Some(&self.issuer_host)
            && anchor_matches
    }
}

#[async_trait]
impl RequestHandler for ExpectedEmailBindingIssue {
    async fn on_challenge(
        &self,
        _request: &SignatureRequest<'_>,
    ) -> Result<SignatureResponse, DidSdkError> {
        Ok(SignatureResponse {
            approved: false,
            reason: Some("gateway VC issuance context does not sign challenges".into()),
        })
    }

    async fn on_vp_request(&self, _request: &VpRequest<'_>) -> Result<VpResponse, DidSdkError> {
        Ok(VpResponse {
            approved: false,
            reason: Some("gateway VC issuance context does not present VPs".into()),
        })
    }

    async fn on_authorization_request(
        &self,
        _request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        Ok(AuthorizationResponse {
            approved: false,
            reason: Some("gateway VC issuance context does not sign authorizations".into()),
        })
    }

    async fn on_vc_issue(
        &self,
        request: &VcIssueRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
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

fn map_did_error(error: DidSdkError) -> ChainSdkError {
    match error {
        DidSdkError::UserRejected => ChainSdkError::UserRejected,
        DidSdkError::Timeout => ChainSdkError::Timeout,
        DidSdkError::ConfirmationUnavailable => ChainSdkError::ConfirmationUnavailable,
        other => ChainSdkError::SigningFailed(other.to_string()),
    }
}
