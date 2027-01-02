//! Shared cfg(test) fixtures for frozen 04 Gateway tests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chain_sdk::did_sdk::host::{
    HostExecutionProof, HostKeyBinding, HOST_EXECUTION_PROOF_PROFILE, HOST_KEY_BINDING_PROFILE,
    HOST_ROOT_SCHEME,
};
use chain_sdk::did_sdk::host_lifecycle::{
    AuthorityKeyBinding, AuthorityKeyBindingStatus, AuthorityKeyBindingStatusKind,
    AuthorityKeyRole, AuthorityPrincipalKind, HiaState, HostClaimState, HostLifecycleStatus,
    HostRetirementAttestation,
};
use chain_sdk::service_identity::{
    ServiceIdentity as ChainServiceIdentity, ServiceIdentityState, ServiceKind, ServiceRole,
    ServiceRoleBinding, ServiceRoleBindingState,
};
use chain_sdk::AnchorRecord;
use did_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey};

use super::chain::{ChainReadError, ProfileChainReader};
use super::ProfileRuntime;
use crate::core::service_identity::{RootDomain, ServiceIdentity};

#[derive(Default)]
pub struct FakeState {
    pub lifecycles: HashMap<String, HostLifecycleStatus>,
    pub retirement: HashMap<String, HostRetirementAttestation>,
    pub authority: HashMap<String, AuthorityKeyBindingStatus>,
    pub service_identity: Option<ChainServiceIdentity>,
    pub anchors: HashMap<String, AnchorRecord>,
}

pub const HOST_ROOT_SEED: [u8; 32] = [0x66; 32];
pub const ANCHOR_ROOT_SEED: [u8; 32] = [0x67; 32];

#[derive(Clone, Default)]
pub struct FakeChainReader {
    pub state: Arc<Mutex<FakeState>>,
}

impl FakeChainReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_lifecycle(&self, status: HostLifecycleStatus) {
        self.state
            .lock()
            .unwrap()
            .lifecycles
            .insert(status.host_id.clone(), status);
    }

    pub fn set_retirement(&self, leaf: HostRetirementAttestation) {
        self.state
            .lock()
            .unwrap()
            .retirement
            .insert(leaf.host_id.clone(), leaf);
    }

    pub fn set_authority(&self, status: AuthorityKeyBindingStatus) {
        self.state
            .lock()
            .unwrap()
            .authority
            .insert(status.key_did.clone(), status);
    }

    pub fn set_service_identity(&self, identity: ChainServiceIdentity) {
        self.state.lock().unwrap().service_identity = Some(identity);
    }

    pub fn set_anchor(&self, record: AnchorRecord) {
        self.state
            .lock()
            .unwrap()
            .anchors
            .insert(record.anchor_id.clone(), record);
    }
}

#[async_trait]
impl ProfileChainReader for FakeChainReader {
    async fn host_lifecycle(
        &self,
        host_id: &str,
        _nonce: &str,
    ) -> Result<HostLifecycleStatus, ChainReadError> {
        self.state
            .lock()
            .unwrap()
            .lifecycles
            .get(host_id)
            .cloned()
            .ok_or_else(|| ChainReadError::NotFound("no fake lifecycle".into()))
    }

    async fn host_retirement_attestation(
        &self,
        host_id: &str,
        _nonce: &str,
    ) -> Result<Option<HostRetirementAttestation>, ChainReadError> {
        Ok(self.state.lock().unwrap().retirement.get(host_id).cloned())
    }

    async fn authority_key_binding_status(
        &self,
        key_did: &str,
        _nonce: &str,
    ) -> Result<AuthorityKeyBindingStatus, ChainReadError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .authority
            .get(key_did)
            .cloned()
            .unwrap_or(AuthorityKeyBindingStatus {
                key_did: key_did.to_string(),
                status: AuthorityKeyBindingStatusKind::Unbound,
                binding: None,
                state_version: 1,
                audit_id: 1,
            }))
    }

    async fn service_identity(
        &self,
        service_id: &str,
        _nonce: &str,
    ) -> Result<ChainServiceIdentity, ChainReadError> {
        let guard = self.state.lock().unwrap();
        match guard.service_identity.as_ref() {
            Some(identity) if identity.service_id == service_id => Ok(identity.clone()),
            _ => Err(ChainReadError::Unavailable(
                "no fake service identity".into(),
            )),
        }
    }

    async fn anchor_attestation(
        &self,
        anchor_id: &str,
        _nonce: &str,
    ) -> Result<AnchorRecord, ChainReadError> {
        self.state
            .lock()
            .unwrap()
            .anchors
            .get(anchor_id)
            .cloned()
            .ok_or_else(|| ChainReadError::Invalid("no fake anchor".into()))
    }
}

pub struct TestIssuer {
    pub identity: Arc<ServiceIdentity>,
    pub service_id: String,
    pub method: String,
    pub issuer_did: String,
}

pub async fn test_issuer() -> TestIssuer {
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let service_key = vault
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let issuer_key = vault
        .generate(KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let public = match vault.public_key(&issuer_key).await.unwrap() {
        PublicKey::Ed25519(bytes) => bytes,
        _ => panic!("issuer key must be ed25519"),
    };
    let issuer_did = did_sdk::keyvault_core::crypto::encode_did_key(&public);
    let service_id = "did:web:gateway.test".to_string();
    let method = format!("{service_id}#issuer-mail");
    let identity = Arc::new(ServiceIdentity {
        vault,
        service_key,
        service_id: service_id.clone(),
        service_verification_method: format!("{service_id}#service"),
        issuer_verification_method: Some(method.clone()),
        issuer_key: Some(issuer_key),
        issuer_did: Some(issuer_did.clone()),
        operator_key: None,
        operator_ss58: None,
        domain: RootDomain::Gateway,
    });
    TestIssuer {
        identity,
        service_id,
        method,
        issuer_did,
    }
}

pub fn chain_service_identity(
    service_id: &str,
    _method: &str,
    state: ServiceIdentityState,
    roles: Vec<ServiceRoleBinding>,
) -> ChainServiceIdentity {
    ChainServiceIdentity {
        service_id: service_id.to_string(),
        service_name: Some("Gateway test".into()),
        service_kind: ServiceKind::BaseGateway,
        role_bindings: roles,
        state,
    }
}

pub fn role_binding(
    method: &str,
    role: ServiceRole,
    scope: Option<&str>,
    state: ServiceRoleBindingState,
    valid_from: u64,
    valid_until: Option<u64>,
) -> ServiceRoleBinding {
    ServiceRoleBinding {
        verification_method: method.to_string(),
        role,
        scope: scope.map(str::to_string),
        state,
        authority: "5FakeAuthority".into(),
        epoch: 1,
        valid_from,
        valid_until,
    }
}

pub fn bound_authority(
    key_did: &str,
    _service_id: &str,
    method: &str,
    role: AuthorityKeyRole,
    principal_kind: AuthorityPrincipalKind,
    principal_id: &str,
    retired_at: Option<u64>,
) -> AuthorityKeyBindingStatus {
    AuthorityKeyBindingStatus {
        key_did: key_did.to_string(),
        status: AuthorityKeyBindingStatusKind::Bound,
        binding: Some(AuthorityKeyBinding {
            key_did: key_did.to_string(),
            role,
            principal_kind,
            principal_id: principal_id.to_string(),
            verification_method: Some(method.to_string()),
            bound_at: 1,
            retired_at,
        }),
        state_version: 1,
        audit_id: 1,
    }
}

pub fn active_lifecycle(host_id: &str, hkb_hash: &str, hia_id: &str) -> HostLifecycleStatus {
    HostLifecycleStatus {
        profile: "host.lifecycle-status/v1".into(),
        host_id: host_id.to_string(),
        host_key_binding_hash: hkb_hash.to_string(),
        hia_id: hia_id.to_string(),
        host_claim_state: HostClaimState::Active,
        hia_state: Some(HiaState::Active),
        retirement_id: None,
        state_version: 10,
        audit_id: 10,
    }
}

pub fn hia_id() -> String {
    format!("0x{}", "11".repeat(32))
}

pub fn hkb(seed: &[u8; 32]) -> HostKeyBinding {
    let mut binding = HostKeyBinding {
        profile: HOST_KEY_BINDING_PROFILE.into(),
        host_id: did_sdk::host::host_id_from_key_seed(seed),
        issued_at: 1,
        valid_from: Some(1),
        valid_until: None,
        host_root_scheme: HOST_ROOT_SCHEME,
        host_fingerprint_provider: "test.provider".into(),
        signature: Vec::new(),
    };
    binding.signature =
        did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(seed, &binding.signing_input());
    binding
}

pub fn host_proof(
    seed: &[u8; 32],
    signing_binding: &HostKeyBinding,
    purpose: &str,
    payload: &[u8],
) -> HostExecutionProof {
    let mut proof = HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.into(),
        purpose: purpose.to_string(),
        payload_hash: did_sdk::host::proof::payload_hash(payload),
        host_id: signing_binding.host_id.clone(),
        host_key_binding_hash: signing_binding.binding_hash(),
        issued_at: super::chain::unix_now(),
        nonce: super::fresh_nonce64(),
        signature: Vec::new(),
    };
    proof.signature =
        did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(seed, &proof.signing_input());
    proof
}

pub fn runtime_with_fake(
    db: crate::core::storage::Database,
    issuer: &TestIssuer,
    reader: FakeChainReader,
) -> Arc<ProfileRuntime> {
    ProfileRuntime::new(
        db,
        Arc::new(reader),
        issuer.identity.clone(),
        None,
        None,
        issuer.service_id.clone(),
        issuer.method.clone(),
        "mail".into(),
        vec![did_sdk::host::host_id_from_key_seed(&HOST_ROOT_SEED)],
        vec![did_sdk::host::host_id_from_key_seed(&ANCHOR_ROOT_SEED)],
        15,
        15,
        60,
        120,
        "did:key:testholder".into(),
    )
    .unwrap()
}

/// Install the current Gateway ServiceIdentity and its matching authority-key/service-role
/// records in the fake chain.
pub fn install_current_issuer(reader: &FakeChainReader, issuer: &TestIssuer) {
    reader.set_authority(bound_authority(
        &issuer.issuer_did,
        &issuer.service_id,
        &issuer.method,
        AuthorityKeyRole::ServiceIssuer,
        AuthorityPrincipalKind::Service,
        &issuer.service_id,
        None,
    ));
    reader.set_service_identity(chain_service_identity(
        &issuer.service_id,
        &issuer.method,
        ServiceIdentityState::Active,
        vec![role_binding(
            &issuer.method,
            ServiceRole::Issuer,
            Some("mail"),
            ServiceRoleBindingState::Active,
            0,
            None,
        )],
    ));
}
