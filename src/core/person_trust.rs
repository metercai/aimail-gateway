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
use chain_sdk::did_sdk::host::{HostExecutionProof, HostKeyBinding, HostRef};
use chain_sdk::did_sdk::person_control::{
    verify_attested_host_current_credential, AttestedHostCurrentCredential, HostCurrentCredential,
    PersonControlState,
};
use chain_sdk::did_sdk::AnchorProofRoots;
use chain_sdk::ChainSdkError;
use did_sdk::host::HostRef as PersonHostRef;
use did_sdk::person::{
    PersonHostBinding, PersonIdentityCredential, PersonIdentityVerificationInput,
    PersonProviderIdentity, PersonProviderPolicy, VerifiedPersonIdentity,
};
use did_sdk::{DidSdkConfig, DidSdkError};

use crate::core::anchor::AnchorSource;

/// Maximum age of a HostKey request proof accepted by a Person verifier.
pub const PERSON_HOST_PROOF_MAX_AGE_SECS: u64 = 300;
/// Small future clock skew accepted for a HostKey request proof.
pub const PERSON_HOST_PROOF_MAX_FUTURE_SECS: u64 = 60;

/// Failure of a Person currentness check.
///
/// High-risk checks read the current PersonControlState from chain-owner on
/// every request. Ordinary checks verify a chain-owner-issued
/// HostCurrentCredential locally and never query chain-owner.
#[derive(Debug, thiserror::Error)]
pub enum PersonCurrentnessError {
    /// No configured chain anchor source (and therefore no pinned chain-owner roots).
    #[error("Person currentness requires a configured chain anchor source")]
    SourceUnavailable,
    /// The source has no pinned chain-owner trust roots.
    #[error("Person currentness trust roots are not configured")]
    TrustRootsUnavailable,
    /// The chain-owner read failed or the attested response was rejected.
    #[error("Person currentness chain read failed: {0}")]
    Chain(#[from] ChainSdkError),
    /// The fresh state does not describe the expected Person/Host/authority.
    #[error("Person is not current for the requested Host: {0}")]
    Rejected(String),
    /// The request HostKey proof did not match the Host reference, purpose or payload.
    #[error("HostKey request proof rejected: {0}")]
    HostProof(String),
    /// The ordinary-operation HostCurrentCredential was missing, stale, forged or unmatched.
    #[error("Host current credential rejected: {0}")]
    Credential(String),
}

/// Read and verify a fresh chain-owner-attested PersonControlState.
///
/// The client is built only from the configured chain-owner endpoint and the
/// source's pinned AnchorProof trust roots. Callers cannot supply roots, and the
/// chain-sdk client verifies the attestation, nonce, freshness, Person identity
/// and state digest before returning.
pub(crate) async fn fetch_current_person_control_state(
    endpoint: &str,
    roots: &AnchorProofRoots,
    person_id: &str,
    nonce: &str,
) -> Result<PersonControlState, ChainSdkError> {
    let client = chain_sdk::person_control::PersonControlClient::with_trust_roots(
        endpoint,
        roots.iter().map(str::to_string),
    )?;
    client.get_person_control_state(person_id, nonce).await
}

/// One high-risk HostKey-signed Person request.
pub struct CurrentPersonHostRequest<'a> {
    /// Exact Person the operation is acting for.
    pub person_id: &'a str,
    /// Expected active Person authority (A0/A1), when the operation knows it.
    pub expected_person_authority: Option<&'a str>,
    /// Expected active HostIdentityAnchor, when the operation knows it.
    pub expected_hia_id: Option<&'a str>,
    /// Exact Host the request claims to be its current Host.
    pub host_ref: &'a HostRef,
    /// Full self-signed HostKeyBinding, when the request carries one.
    pub host_key_binding: Option<&'a HostKeyBinding>,
    /// HostKey execution proof carried by the request.
    pub host_proof: &'a HostExecutionProof,
    /// Purpose the proof must carry.
    pub proof_purpose: &'a str,
    /// Exact request bytes the proof must cover (including the challenge/operation digest).
    pub proof_payload: &'a [u8],
    /// Current time in Unix seconds.
    pub now: u64,
}

fn check_host_proof_fresh(
    proof: &HostExecutionProof,
    now: u64,
) -> Result<(), PersonCurrentnessError> {
    if proof.issued_at > now.saturating_add(PERSON_HOST_PROOF_MAX_FUTURE_SECS)
        || now.saturating_sub(proof.issued_at) > PERSON_HOST_PROOF_MAX_AGE_SECS
    {
        return Err(PersonCurrentnessError::HostProof(
            "HostExecutionProof issued_at is outside the accepted freshness window".into(),
        ));
    }
    Ok(())
}

/// Verify one high-risk Person operation against chain-owner's current PCS.
///
/// This path never accepts a cached credential, ACL, old anchor or HIA-only
/// currentness. It requires a fresh attested PersonControlState whose exact
/// active Host/HIA/HostKeyBinding/Person authority match the request HostKey
/// proof. Chain-owner unavailability, a wrong Person, a retired Host or a
/// mismatched epoch/state digest all fail closed.
pub async fn require_current_person_host(
    source: &dyn AnchorSource,
    request: &CurrentPersonHostRequest<'_>,
) -> Result<PersonControlState, PersonCurrentnessError> {
    request
        .host_ref
        .validate()
        .map_err(|error| PersonCurrentnessError::HostProof(error.to_string()))?;
    if let Some(binding) = request.host_key_binding {
        binding
            .verify_self()
            .map_err(|error| PersonCurrentnessError::HostProof(error.to_string()))?;
        if binding.host_id != request.host_ref.host_id
            || binding.binding_hash() != request.host_ref.host_key_binding_hash
        {
            return Err(PersonCurrentnessError::HostProof(
                "HostRef does not match the supplied HostKeyBinding".into(),
            ));
        }
        if !binding.is_valid_at(request.now) {
            return Err(PersonCurrentnessError::HostProof(
                "HostKeyBinding is outside its validity window".into(),
            ));
        }
    }
    if request.host_proof.host_ref() != *request.host_ref {
        return Err(PersonCurrentnessError::HostProof(
            "HostExecutionProof does not match HostRef".into(),
        ));
    }
    if request.host_proof.purpose != request.proof_purpose {
        return Err(PersonCurrentnessError::HostProof(
            "HostExecutionProof purpose does not match the operation".into(),
        ));
    }
    check_host_proof_fresh(request.host_proof, request.now)?;
    let proof_result = match request.host_key_binding {
        Some(binding) => request.host_proof.verify(request.proof_payload, binding),
        None => request.host_proof.verify_payload(request.proof_payload),
    };
    proof_result.map_err(|error| PersonCurrentnessError::HostProof(error.to_string()))?;

    let nonce = uuid::Uuid::new_v4().to_string();
    let state = source
        .get_person_control_state(request.person_id, &nonce)
        .await?;
    state.validate().map_err(|error| {
        PersonCurrentnessError::Rejected(format!("PersonControlState is invalid: {error}"))
    })?;
    if state.person_id != request.person_id {
        return Err(PersonCurrentnessError::Rejected(
            "PersonControlState is for a different Person".into(),
        ));
    }
    if state.active_host.host_id != request.host_ref.host_id
        || state.active_host.host_key_binding_hash != request.host_ref.host_key_binding_hash
    {
        return Err(PersonCurrentnessError::Rejected(
            "request Host is not this Person's active Host".into(),
        ));
    }
    if let Some(authority) = request.expected_person_authority {
        if state.active_host.person_authority != authority {
            return Err(PersonCurrentnessError::Rejected(
                "request Person authority does not match the active Host".into(),
            ));
        }
    }
    if let Some(hia_id) = request.expected_hia_id {
        if state.active_host.hia_id != hia_id {
            return Err(PersonCurrentnessError::Rejected(
                "request HostIdentityAnchor is not the active Host's HIA".into(),
            ));
        }
    }
    Ok(state)
}

/// One ordinary Person request carrying a short-lived current credential.
pub struct OrdinaryPersonRequest<'a> {
    /// Exact Person the operation is acting for.
    pub expected_person_id: &'a str,
    /// Chain-owner-attested HostCurrentCredential from the request.
    pub attested_credential: &'a AttestedHostCurrentCredential,
    /// HostKey execution proof carried by the SAME request.
    pub host_proof: &'a HostExecutionProof,
    /// Purpose the HostKey proof must carry.
    pub proof_purpose: &'a str,
    /// Exact request bytes the HostKey proof must cover.
    pub proof_payload: &'a [u8],
    /// Current time in Unix seconds.
    pub now: u64,
}

/// Verify an ordinary Person operation locally.
///
/// The chain-owner attestation and fixed TTL are checked against the pinned
/// roots, then the request's HostKey proof must match the credential's exact
/// Host and HostKeyBinding and cover the exact operation payload. A credential
/// without a matching HostKey proof never authorizes anything, and this
/// function never queries chain-owner. High-risk writes must use
/// [`require_current_person_host`] instead.
pub fn verify_ordinary_person_request(
    roots: &AnchorProofRoots,
    request: &OrdinaryPersonRequest<'_>,
) -> Result<HostCurrentCredential, PersonCurrentnessError> {
    if roots.is_empty() {
        return Err(PersonCurrentnessError::TrustRootsUnavailable);
    }
    let signer = request.attested_credential.proof.signer.as_str();
    if !roots.contains(signer) {
        return Err(PersonCurrentnessError::Credential(
            "credential attestation signer is not a pinned chain-owner root".into(),
        ));
    }
    let credential = verify_attested_host_current_credential(
        request.attested_credential,
        signer,
        request.expected_person_id,
        request.now,
    )
    .map_err(|error| PersonCurrentnessError::Credential(error.to_string()))?;
    check_host_proof_fresh(request.host_proof, request.now)
        .map_err(|error| PersonCurrentnessError::Credential(error.to_string()))?;
    credential
        .authorize_host_proof(
            request.host_proof,
            request.proof_payload,
            request.proof_purpose,
        )
        .map_err(|error| PersonCurrentnessError::Credential(error.to_string()))?;
    Ok(credential)
}

#[cfg(all(test, feature = "test-host-provider"))]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    use async_trait::async_trait;
    use chain_sdk::did_sdk::host::HostContext;
    use chain_sdk::did_sdk::person_control::{
        InitialRegistrationBody, PersonActiveHost, HOST_CURRENT_CREDENTIAL_ATTESTATION_DOMAIN,
        PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
    };
    use chain_sdk::AnchorProof;

    use super::*;
    use crate::core::host_authority::test_support::host_context;

    const ROOT_SEED: [u8; 32] = [0x62; 32];
    const UNTRUSTED_SEED: [u8; 32] = [0x77; 32];
    const PERSON_A: &str = "person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PERSON_B: &str = "person:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const PURPOSE: &str = "aimail.test.operation/v1";
    const PAYLOAD: &[u8] = b"exact-operation-payload";

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default()
    }

    fn did_from_seed(seed: &[u8; 32]) -> String {
        chain_sdk::did_sdk::crypto::encode_did_key(
            &chain_sdk::did_sdk::crypto::ed25519::public_key_from_seed(seed),
        )
    }

    fn pcs(
        person_id: &str,
        host: &HostContext,
        authority: &str,
        recovery: &str,
        hia_id: &str,
    ) -> PersonControlState {
        let body = InitialRegistrationBody {
            provider_id: "phase1-simple".into(),
            person_id: person_id.into(),
            canonical_nickname: "alice".into(),
            active_host: PersonActiveHost {
                host_id: host.host_id().to_string(),
                host_key_binding_hash: host.current_host_key_binding().binding_hash(),
                hia_id: hia_id.into(),
                person_authority: authority.into(),
            },
            recovery_authority: recovery.into(),
        };
        PersonControlState::initial(&body).unwrap()
    }

    struct TestSource {
        roots: AnchorProofRoots,
        states: Mutex<HashMap<String, PersonControlState>>,
        unavailable: bool,
    }

    impl TestSource {
        fn new(roots: AnchorProofRoots) -> Self {
            Self {
                roots,
                states: Mutex::new(HashMap::new()),
                unavailable: false,
            }
        }

        fn set(&self, lookup_person_id: &str, state: PersonControlState) {
            self.states
                .lock()
                .unwrap()
                .insert(lookup_person_id.to_string(), state);
        }
    }

    #[async_trait]
    impl AnchorSource for TestSource {
        fn participant_did(&self) -> &str {
            "did:web:gateway.test"
        }

        fn anchor_proof_roots(&self) -> AnchorProofRoots {
            self.roots.clone()
        }

        async fn create_anchor(
            &self,
            _anchor_type: chain_sdk::AnchorType,
            _payload_hash: &str,
            _valid_until: u64,
            _options: chain_sdk::AnchorCreateOptions,
        ) -> Result<String, ChainSdkError> {
            Err(ChainSdkError::Unsupported("create_anchor".into()))
        }

        async fn get_anchor(
            &self,
            _anchor_id: &str,
        ) -> Result<chain_sdk::AnchorRecord, ChainSdkError> {
            Err(ChainSdkError::Unsupported("get_anchor".into()))
        }

        async fn get_anchor_attested(
            &self,
            _anchor_id: &str,
            _nonce: &str,
        ) -> Result<chain_sdk::AttestedAnchor, ChainSdkError> {
            Err(ChainSdkError::Unsupported("get_anchor_attested".into()))
        }

        async fn get_person_control_state(
            &self,
            person_id: &str,
            _nonce: &str,
        ) -> Result<PersonControlState, ChainSdkError> {
            if self.unavailable {
                return Err(ChainSdkError::ChainUnavailable(
                    "test chain-owner is unavailable".into(),
                ));
            }
            self.states
                .lock()
                .unwrap()
                .get(person_id)
                .cloned()
                .ok_or_else(|| {
                    ChainSdkError::AttestationInvalid(
                        "test source has no current PersonControlState".into(),
                    )
                })
        }
    }

    fn attestation(
        domain: &str,
        record_json: &str,
        nonce: &str,
        attested_at: u64,
        seed: &[u8; 32],
    ) -> AnchorProof {
        let input = format!("{domain}\n{nonce}\n{attested_at}\n{record_json}");
        AnchorProof {
            version: 1,
            nonce: nonce.into(),
            attested_at,
            signer: did_from_seed(seed),
            signature: hex::encode(chain_sdk::did_sdk::crypto::ed25519::sign_with_seed(
                seed,
                input.as_bytes(),
            )),
        }
    }

    fn ordinary_credential(
        state: &PersonControlState,
        issued_at: u64,
        attestation_seed: &[u8; 32],
    ) -> AttestedHostCurrentCredential {
        let credential = HostCurrentCredential::issue(state, issued_at).unwrap();
        let credential_json = serde_json::to_string(&credential).unwrap();
        AttestedHostCurrentCredential {
            credential_json,
            proof: attestation(
                HOST_CURRENT_CREDENTIAL_ATTESTATION_DOMAIN,
                &serde_json::to_string(&credential).unwrap(),
                "credential-test-nonce",
                now(),
                attestation_seed,
            ),
        }
    }

    fn high_risk_request<'a>(
        person_id: &'a str,
        host_ref: &'a HostRef,
        binding: Option<&'a HostKeyBinding>,
        proof: &'a HostExecutionProof,
        expected_person_authority: Option<&'a str>,
        expected_hia_id: Option<&'a str>,
        now: u64,
    ) -> CurrentPersonHostRequest<'a> {
        CurrentPersonHostRequest {
            person_id,
            expected_person_authority,
            expected_hia_id,
            host_ref,
            host_key_binding: binding,
            host_proof: proof,
            proof_purpose: PURPOSE,
            proof_payload: PAYLOAD,
            now,
        }
    }

    #[tokio::test]
    async fn high_risk_accepts_current_host_and_rejects_retired_host_and_hia() {
        let (old_host, _old_dir) = host_context().await;
        let (new_host, _new_dir) = host_context().await;
        let roots = old_host.trust_roots().await.unwrap();
        let recovery = did_from_seed(&[0x91; 32]);
        let authority = did_from_seed(&[0x92; 32]);
        let source = TestSource::new(roots);
        source.set(
            PERSON_A,
            pcs(PERSON_A, &new_host, &authority, &recovery, "hia-new"),
        );
        let now = now();
        let proof = new_host.sign_execution(PURPOSE, PAYLOAD).unwrap();
        let host_ref = new_host.host_ref();
        let binding = new_host.current_host_key_binding();
        let accepted = require_current_person_host(
            &source,
            &CurrentPersonHostRequest {
                person_id: PERSON_A,
                expected_person_authority: Some(&authority),
                expected_hia_id: Some("hia-new"),
                host_ref: &host_ref,
                host_key_binding: Some(&binding),
                host_proof: &proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .await
        .unwrap();
        assert_eq!(accepted.active_host.host_id, new_host.host_id());

        let old_proof = old_host.sign_execution(PURPOSE, PAYLOAD).unwrap();
        let old_ref = old_host.host_ref();
        let old_binding = old_host.current_host_key_binding();
        let retired = require_current_person_host(
            &source,
            &CurrentPersonHostRequest {
                person_id: PERSON_A,
                expected_person_authority: Some(&authority),
                expected_hia_id: Some("hia-old"),
                host_ref: &old_ref,
                host_key_binding: Some(&old_binding),
                host_proof: &old_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(retired, PersonCurrentnessError::Rejected(_)));

        let wrong_hia = require_current_person_host(
            &source,
            &CurrentPersonHostRequest {
                person_id: PERSON_A,
                expected_person_authority: Some(&authority),
                expected_hia_id: Some("hia-old"),
                host_ref: &host_ref,
                host_key_binding: Some(&binding),
                host_proof: &proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(wrong_hia, PersonCurrentnessError::Rejected(_)));
    }

    #[tokio::test]
    async fn same_host_person_b_does_not_authorize_a() {
        let (a_host, _a_dir) = host_context().await;
        let (shared_host, _b_dir) = host_context().await;
        let roots = a_host.trust_roots().await.unwrap();
        let source = TestSource::new(roots);
        let a_authority = did_from_seed(&[0x93; 32]);
        let b_authority = did_from_seed(&[0x94; 32]);
        let recovery = did_from_seed(&[0x95; 32]);
        source.set(
            PERSON_A,
            pcs(PERSON_A, &a_host, &a_authority, &recovery, "hia-a"),
        );
        source.set(
            PERSON_B,
            pcs(PERSON_B, &shared_host, &b_authority, &recovery, "hia-b"),
        );
        let now = now();
        let b_proof = shared_host.sign_execution(PURPOSE, PAYLOAD).unwrap();
        let shared_ref = shared_host.host_ref();
        let shared_binding = shared_host.current_host_key_binding();
        let accepted_for_b = require_current_person_host(
            &source,
            &CurrentPersonHostRequest {
                person_id: PERSON_B,
                expected_person_authority: Some(&b_authority),
                expected_hia_id: Some("hia-b"),
                host_ref: &shared_ref,
                host_key_binding: Some(&shared_binding),
                host_proof: &b_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .await
        .unwrap();
        assert_eq!(accepted_for_b.active_host.host_id, shared_host.host_id());

        let rejected_for_a = require_current_person_host(
            &source,
            &CurrentPersonHostRequest {
                person_id: PERSON_A,
                expected_person_authority: Some(&a_authority),
                expected_hia_id: Some("hia-a"),
                host_ref: &shared_ref,
                host_key_binding: Some(&shared_binding),
                host_proof: &b_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            rejected_for_a,
            PersonCurrentnessError::Rejected(_)
        ));
    }

    #[tokio::test]
    async fn high_risk_rejects_wrong_person_epoch_digest_and_authority() {
        let (host, _dir) = host_context().await;
        let roots = host.trust_roots().await.unwrap();
        let authority = did_from_seed(&[0x96; 32]);
        let recovery = did_from_seed(&[0x97; 32]);
        let now = now();
        let proof = host.sign_execution(PURPOSE, PAYLOAD).unwrap();
        let host_ref = host.host_ref();
        let binding = host.current_host_key_binding();
        let source = TestSource::new(roots);

        let base = pcs(PERSON_A, &host, &authority, &recovery, "hia-a");
        source.set(PERSON_A, base.clone());
        let accepted = require_current_person_host(
            &source,
            &high_risk_request(
                PERSON_A,
                &host_ref,
                Some(&binding),
                &proof,
                Some(&authority),
                Some("hia-a"),
                now,
            ),
        )
        .await
        .unwrap();
        assert_eq!(accepted.person_id, PERSON_A);

        let mut wrong_epoch = base.clone();
        wrong_epoch.epoch = 2;
        source.set(PERSON_A, wrong_epoch);
        let epoch_error = require_current_person_host(
            &source,
            &high_risk_request(
                PERSON_A,
                &host_ref,
                Some(&binding),
                &proof,
                Some(&authority),
                Some("hia-a"),
                now,
            ),
        )
        .await
        .unwrap_err();
        assert!(matches!(epoch_error, PersonCurrentnessError::Rejected(_)));

        let mut wrong_digest = base.clone();
        wrong_digest.state_digest = format!("blake2b:{}", "00".repeat(32));
        source.set(PERSON_A, wrong_digest);
        let digest_error = require_current_person_host(
            &source,
            &high_risk_request(
                PERSON_A,
                &host_ref,
                Some(&binding),
                &proof,
                Some(&authority),
                Some("hia-a"),
                now,
            ),
        )
        .await
        .unwrap_err();
        assert!(matches!(digest_error, PersonCurrentnessError::Rejected(_)));

        let wrong_authority_source = TestSource::new(host.trust_roots().await.unwrap());
        wrong_authority_source.set(PERSON_A, base.clone());
        let other_authority = did_from_seed(&[0x98; 32]);
        let authority_error = require_current_person_host(
            &wrong_authority_source,
            &high_risk_request(
                PERSON_A,
                &host_ref,
                Some(&binding),
                &proof,
                Some(&other_authority),
                Some("hia-a"),
                now,
            ),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            authority_error,
            PersonCurrentnessError::Rejected(_)
        ));

        let wrong_person_source = TestSource::new(host.trust_roots().await.unwrap());
        wrong_person_source.set(
            PERSON_A,
            pcs(PERSON_B, &host, &authority, &recovery, "hia-a"),
        );
        let person_error = require_current_person_host(
            &wrong_person_source,
            &high_risk_request(
                PERSON_A,
                &host_ref,
                Some(&binding),
                &proof,
                Some(&authority),
                Some("hia-a"),
                now,
            ),
        )
        .await
        .unwrap_err();
        assert!(matches!(person_error, PersonCurrentnessError::Rejected(_)));
    }

    #[tokio::test]
    async fn high_risk_fails_closed_when_chain_owner_is_unavailable() {
        let (host, _dir) = host_context().await;
        let roots = host.trust_roots().await.unwrap();
        let authority = did_from_seed(&[0x99; 32]);
        let recovery = did_from_seed(&[0x9a; 32]);
        let state = pcs(PERSON_A, &host, &authority, &recovery, "hia-a");
        let mut source = TestSource::new(roots);
        source.set(PERSON_A, state.clone());
        source.unavailable = true;
        let proof = host.sign_execution(PURPOSE, PAYLOAD).unwrap();
        let host_ref = host.host_ref();
        let binding = host.current_host_key_binding();
        let error = require_current_person_host(
            &source,
            &CurrentPersonHostRequest {
                person_id: PERSON_A,
                expected_person_authority: Some(&authority),
                expected_hia_id: Some("hia-a"),
                host_ref: &host_ref,
                host_key_binding: Some(&binding),
                host_proof: &proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now: now(),
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(error, PersonCurrentnessError::Chain(_)));

        // A valid ordinary credential for the same Person is not an input to,
        // or a substitute for, the high-risk verifier.
        let ordinary = ordinary_credential(&state, now(), &ROOT_SEED);
        assert!(serde_json::to_string(&ordinary).is_ok());
    }

    #[tokio::test]
    async fn ordinary_credential_requires_exact_person_ttl_root_and_host_proof() {
        let (host, _dir) = host_context().await;
        let roots = host.trust_roots().await.unwrap();
        let authority = did_from_seed(&[0x9b; 32]);
        let recovery = did_from_seed(&[0x9c; 32]);
        let state = pcs(PERSON_A, &host, &authority, &recovery, "hia-a");
        let now = now();
        let host_proof = host.sign_execution(PURPOSE, PAYLOAD).unwrap();

        let attested = ordinary_credential(&state, now, &ROOT_SEED);
        let accepted = verify_ordinary_person_request(
            &roots,
            &OrdinaryPersonRequest {
                expected_person_id: PERSON_A,
                attested_credential: &attested,
                host_proof: &host_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .unwrap();
        assert_eq!(accepted.person_id, PERSON_A);
        assert_eq!(accepted.host_id, host.host_id());
        assert_eq!(accepted.host_epoch, 1);

        let missing = AttestedHostCurrentCredential {
            credential_json: String::new(),
            proof: attested.proof.clone(),
        };
        let missing_error = verify_ordinary_person_request(
            &roots,
            &OrdinaryPersonRequest {
                expected_person_id: PERSON_A,
                attested_credential: &missing,
                host_proof: &host_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .unwrap_err();
        assert!(matches!(
            missing_error,
            PersonCurrentnessError::Credential(_)
        ));

        let wrong_person = verify_ordinary_person_request(
            &roots,
            &OrdinaryPersonRequest {
                expected_person_id: PERSON_B,
                attested_credential: &attested,
                host_proof: &host_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .unwrap_err();
        assert!(matches!(
            wrong_person,
            PersonCurrentnessError::Credential(_)
        ));

        let stale = ordinary_credential(&state, now.saturating_sub(400), &ROOT_SEED);
        let stale_error = verify_ordinary_person_request(
            &roots,
            &OrdinaryPersonRequest {
                expected_person_id: PERSON_A,
                attested_credential: &stale,
                host_proof: &host_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .unwrap_err();
        assert!(matches!(stale_error, PersonCurrentnessError::Credential(_)));

        let other_roots = AnchorProofRoots::from_dids([did_from_seed(&UNTRUSTED_SEED)]).unwrap();
        let untrusted = verify_ordinary_person_request(
            &other_roots,
            &OrdinaryPersonRequest {
                expected_person_id: PERSON_A,
                attested_credential: &attested,
                host_proof: &host_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .unwrap_err();
        assert!(matches!(untrusted, PersonCurrentnessError::Credential(_)));

        let mut forged_value: serde_json::Value =
            serde_json::from_str(&attested.credential_json).unwrap();
        forged_value["host_epoch"] = serde_json::json!(99);
        let mut forged = attested.clone();
        forged.credential_json = serde_json::to_string(&forged_value).unwrap();
        let forged_error = verify_ordinary_person_request(
            &roots,
            &OrdinaryPersonRequest {
                expected_person_id: PERSON_A,
                attested_credential: &forged,
                host_proof: &host_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .unwrap_err();
        assert!(matches!(
            forged_error,
            PersonCurrentnessError::Credential(_)
        ));

        let (other_host, _other_dir) = host_context().await;
        let wrong_host_proof = other_host.sign_execution(PURPOSE, PAYLOAD).unwrap();
        let wrong_host = verify_ordinary_person_request(
            &roots,
            &OrdinaryPersonRequest {
                expected_person_id: PERSON_A,
                attested_credential: &attested,
                host_proof: &wrong_host_proof,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .unwrap_err();
        assert!(matches!(wrong_host, PersonCurrentnessError::Credential(_)));

        let mut credential_without_host_signature = host_proof.clone();
        credential_without_host_signature.signature = vec![0u8; 64];
        let no_host_key = verify_ordinary_person_request(
            &roots,
            &OrdinaryPersonRequest {
                expected_person_id: PERSON_A,
                attested_credential: &attested,
                host_proof: &credential_without_host_signature,
                proof_purpose: PURPOSE,
                proof_payload: PAYLOAD,
                now,
            },
        )
        .unwrap_err();
        assert!(matches!(no_host_key, PersonCurrentnessError::Credential(_)));
    }

    #[tokio::test]
    async fn pinned_chain_owner_roots_reject_an_untrusted_attestation() {
        use axum::extract::{Path, Query, State};
        use axum::routing::get;
        use axum::{Json, Router};
        use std::collections::HashMap as QueryMap;

        #[derive(Clone)]
        struct MockChainOwner {
            state: PersonControlState,
            signer_seed: [u8; 32],
        }

        async fn state_handler(
            State(mock): State<MockChainOwner>,
            Path(_person_id): Path<String>,
            Query(query): Query<QueryMap<String, String>>,
        ) -> Json<serde_json::Value> {
            let nonce = query.get("nonce").cloned().unwrap_or_default();
            let state_json = serde_json::to_string(&mock.state).unwrap();
            let proof = attestation(
                PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
                &state_json,
                &nonce,
                now(),
                &mock.signer_seed,
            );
            Json(serde_json::json!({
                "state_json": state_json,
                "proof": proof,
            }))
        }

        let (host, _dir) = host_context().await;
        let authority = did_from_seed(&[0x9d; 32]);
        let recovery = did_from_seed(&[0x9e; 32]);
        let state = pcs(PERSON_A, &host, &authority, &recovery, "hia-a");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/person-control-states/:person_id", get(state_handler))
            .with_state(MockChainOwner {
                state: state.clone(),
                signer_seed: ROOT_SEED,
            });
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let trusted_roots = AnchorProofRoots::from_dids([did_from_seed(&ROOT_SEED)]).unwrap();
        let fetched = fetch_current_person_control_state(
            &endpoint,
            &trusted_roots,
            PERSON_A,
            "request-nonce",
        )
        .await
        .unwrap();
        assert_eq!(fetched, state);

        let untrusted_roots =
            AnchorProofRoots::from_dids([did_from_seed(&UNTRUSTED_SEED)]).unwrap();
        let rejected = fetch_current_person_control_state(
            &endpoint,
            &untrusted_roots,
            PERSON_A,
            "request-nonce",
        )
        .await
        .unwrap_err();
        assert!(matches!(rejected, ChainSdkError::AttestationInvalid(_)));
        server.abort();
    }
}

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
    /// VC-to-anchor binding or anchor currentness verification failed.
    #[error("Person credential anchor binding failed: {0}")]
    AnchorVerification(#[from] did_sdk::AnchorVerificationError),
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

/// Evidence verified for a Person credential used by a Host migration grant.
///
/// This is deliberately narrower than [`VerifiedPersonIdentity`]: a lost-device
/// recovery grant has no current old-Host `PersonHostBinding` to verify. The
/// old credential anchor, its VC proof and Provider policy are still checked;
/// the caller must match the Person/Host/authority fields to the signed grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMigrationPersonCredential {
    /// Accepted Provider id.
    pub provider_id: String,
    /// Credential `person_id`.
    pub person_id: String,
    /// Credential `person_authority`.
    pub person_authority: String,
    /// Credential-bound Host.
    pub host_id: String,
    /// Provider-attested `recovery_authority`, when present.
    pub recovery_authority: Option<String>,
    /// Still-active IssuedVc anchor id.
    pub anchor_id: String,
}

/// Verify an old PersonIdentityCredential for the recovery-authority migration path.
///
/// Unlike the online path there is no old PersonHostBinding input: the grant is
/// authorized by the old Person authority or by the Provider-attested
/// `recovery_authority` claim. The caller still has to check that the returned
/// Person/Host/authority match the signed migration grant.
pub async fn verify_person_credential_for_migration(
    source: &dyn AnchorSource,
    policy: &PersonProviderPolicy,
    credential: &PersonIdentityCredential,
    now: u64,
) -> Result<VerifiedMigrationPersonCredential, PersonTrustError> {
    let config: DidSdkConfig = source
        .person_did_sdk_config()
        .ok_or(PersonTrustError::DidSdkConfigUnavailable)?;
    let chain_roots = source.anchor_proof_roots();
    let nonce = uuid::Uuid::new_v4().to_string();
    let anchor_id = credential.anchor_id();
    let attested = source.get_anchor_attested(anchor_id, &nonce).await?;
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
    did_sdk::verify_vc_anchor_binding(credential.credential(), verified_anchor.record())?;
    did_sdk::verify_anchor_active(verified_anchor.record(), now)?;

    let resolver = Arc::new(
        chain_sdk::ChainDidWebResolver::new()
            .map_err(|error| PersonTrustError::Wire(error.to_string()))?,
    );
    let sdk = did_sdk::build_did_sdk_with_vault_and_resolver(
        &config,
        Arc::new(did_sdk::keyvault_core::MemoryKeystore::new()),
        Arc::new(DidWebResolverBridge(resolver)),
    )?;
    let result = sdk.verify_vc(credential.credential()).await?;
    if !result.verified {
        return Err(PersonTrustError::DidSdk(
            did_sdk::DidSdkError::VcVerificationFailed(format!(
                "PersonIdentityCredential VC rejected: {result:?}"
            )),
        ));
    }

    let claims = credential.claims();
    let issuer = credential.credential().issuer.as_str();
    let assurance = claims.assurance.as_str();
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
        .filter(|record| record.assurance.iter().any(|value| value == assurance))
        .filter(|record| {
            policy
                .evaluate_provider(&record.provider_id, &claims.assurance)
                .is_ok()
        })
        .collect();
    let record = match matches.as_slice() {
        [] => {
            let candidate = records.iter().find(|record| {
                record.is_active_at(now)
                    && record
                        .verification_method
                        .split('#')
                        .next()
                        .is_some_and(|did| did == issuer)
                    && record.assurance.iter().any(|value| value == assurance)
            });
            if let Some(candidate) = candidate {
                return Err(PersonTrustError::ProviderPolicy(
                    policy
                        .evaluate_provider(&candidate.provider_id, &claims.assurance)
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
        claims.assurance.clone(),
    )
    .map_err(|error| PersonTrustError::ProviderPolicy(error.to_string()))?;
    if provider.assurance != claims.assurance {
        return Err(PersonTrustError::ProviderPolicy(
            "verified Provider assurance differs from credential".into(),
        ));
    }

    Ok(VerifiedMigrationPersonCredential {
        provider_id: record.provider_id.clone(),
        person_id: claims.person_id.as_str().to_string(),
        person_authority: claims.person_authority.clone(),
        host_id: claims.host_id.clone(),
        recovery_authority: claims.recovery_authority.clone(),
        anchor_id: anchor_id.to_string(),
    })
}
