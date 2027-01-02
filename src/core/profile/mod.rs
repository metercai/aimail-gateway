//! Frozen 04 Gateway Profile runtime.
//!
//! This module owns Host-only lifecycle/fence/cleanup, the Gateway address-authority issuer
//! currentness checks, and B3 client/session authority. It never reads PersonControlState,
//! PersonHostBinding, PCS currentness, Provider credentials or HostCurrentnessBundle.

pub mod chain;
pub mod cleanup;
pub mod client_authority;
pub mod host_lifecycle;
pub mod issuer;
pub mod types;

#[cfg(test)]
pub mod test_support;

use std::sync::Arc;

use rand::rngs::OsRng;
use rand::RngCore;

pub use chain::{ChainReadError, ProfileChainReader, RemoteChainReader};
pub use client_authority::{ensure_host_current_for_hkb, HostProofAuth, SessionPrincipal};
pub use types::*;

use crate::core::anchor::AnchorSource;
use crate::core::config::Config;
use crate::core::host_authority::HostAuthority;
use crate::core::service_identity::ServiceIdentity as GatewayServiceIdentity;
use crate::core::storage::Database;

/// True only in test builds. Production code never falls back to legacy Profile currentness or
/// owner-bound legacy auth when the Profile runtime is missing.
pub const LEGACY_PROFILE_TEST_FALLBACK: bool = cfg!(test);

pub struct ProfileRuntime {
    pub db: Database,
    pub reader: Arc<dyn ProfileChainReader>,
    pub service_identity: Arc<GatewayServiceIdentity>,
    pub host_authority: Option<Arc<HostAuthority>>,
    pub anchor_source: Option<Arc<dyn AnchorSource>>,
    pub gateway_service_id: String,
    pub configured_issuer_method: String,
    pub issuer_scope: String,
    pub host_roots: Vec<String>,
    pub anchor_roots: Vec<String>,
    pub host_poll_interval_secs: u64,
    pub stream_revalidate_secs: u64,
    pub cleanup_rescan_interval_secs: u64,
    pub evidence_ttl_secs: u64,
    pub address_holder_host_id: String,
    pub host_notify: Arc<tokio::sync::Notify>,
}

impl ProfileRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Database,
        reader: Arc<dyn ProfileChainReader>,
        service_identity: Arc<GatewayServiceIdentity>,
        host_authority: Option<Arc<HostAuthority>>,
        anchor_source: Option<Arc<dyn AnchorSource>>,
        gateway_service_id: String,
        configured_issuer_method: String,
        issuer_scope: String,
        host_roots: Vec<String>,
        anchor_roots: Vec<String>,
        host_poll_interval_secs: u64,
        stream_revalidate_secs: u64,
        cleanup_rescan_interval_secs: u64,
        evidence_ttl_secs: u64,
        address_holder_host_id: String,
    ) -> Result<Arc<Self>, String> {
        if host_roots.is_empty() {
            return Err("host_lifecycle.chain_owner_attestation_signer_dids is empty".into());
        }
        if anchor_roots.is_empty() {
            return Err("gateway_address_authority.chain_owner_anchor_proof_roots is empty".into());
        }
        if gateway_service_id.trim().is_empty() || issuer_scope.trim().is_empty() {
            return Err("Gateway ServiceID/issuer scope must be configured".into());
        }
        let holder = if address_holder_host_id.trim().is_empty() {
            host_authority
                .as_ref()
                .map(|h| h.host_ref().host_id)
                .unwrap_or_default()
        } else {
            address_holder_host_id
        };
        Ok(Arc::new(Self {
            db,
            reader,
            service_identity,
            host_authority,
            anchor_source,
            gateway_service_id,
            configured_issuer_method,
            issuer_scope,
            host_roots,
            anchor_roots,
            host_poll_interval_secs: host_poll_interval_secs.clamp(1, 60),
            stream_revalidate_secs: stream_revalidate_secs.clamp(1, 15),
            cleanup_rescan_interval_secs: cleanup_rescan_interval_secs.clamp(5, 300),
            evidence_ttl_secs: evidence_ttl_secs.clamp(1, 300),
            address_holder_host_id: holder,
            host_notify: Arc::new(tokio::sync::Notify::new()),
        }))
    }

    /// Construct the production runtime from explicit, non-derived trust configuration.
    pub fn from_config(
        config: &Config,
        db: Database,
        service_identity: Arc<GatewayServiceIdentity>,
        host_authority: Option<Arc<HostAuthority>>,
        anchor_source: Option<Arc<dyn AnchorSource>>,
    ) -> Result<Arc<Self>, String> {
        let lc = &config.host_lifecycle;
        let ga = &config.gateway_address_authority;
        let endpoint = if lc.chain_owner_endpoint.trim().is_empty() {
            config.chain_anchor.endpoint.clone()
        } else {
            lc.chain_owner_endpoint.clone()
        };
        let gateway_service_id = if ga.gateway_service_id.trim().is_empty() {
            config.chain_anchor.service_id.clone()
        } else {
            ga.gateway_service_id.clone()
        };
        let issuer_method = if ga.issuer_verification_method.trim().is_empty() {
            service_identity
                .issuer_verification_method
                .clone()
                .unwrap_or_default()
        } else {
            ga.issuer_verification_method.clone()
        };
        if service_identity.service_id != gateway_service_id {
            return Err(
                "gateway_service_id does not match the loaded Gateway ServiceIdentity".into(),
            );
        }
        if let Some(configured) = service_identity.issuer_verification_method.as_deref() {
            if configured != issuer_method {
                return Err(
                    "issuer verification method does not match the loaded ServiceIdentity".into(),
                );
            }
        }
        let transport = crate::core::config::build_chain_owner_transport_config(
            &config.chain_owner_transport,
            &endpoint,
            lc.request_timeout_secs,
        )?;
        let reader = RemoteChainReader::new_strict(
            &endpoint,
            &lc.chain_owner_attestation_signer_dids,
            &ga.chain_owner_anchor_proof_roots,
            transport,
        )
        .map_err(|e| e.to_string())?;
        Self::new(
            db,
            Arc::new(reader),
            service_identity,
            host_authority,
            anchor_source,
            gateway_service_id,
            issuer_method,
            ga.issuer_scope.trim().to_string(),
            lc.chain_owner_attestation_signer_dids.clone(),
            ga.chain_owner_anchor_proof_roots.clone(),
            lc.poll_interval_secs,
            lc.stream_revalidate_secs,
            lc.cleanup_rescan_interval_secs,
            lc.evidence_ttl_secs,
            lc.address_holder_host_id.clone(),
        )
    }

    pub fn address_holder_host_id(&self) -> &str {
        &self.address_holder_host_id
    }

    pub fn notify_host(&self) {
        self.host_notify.notify_waiters();
    }
}

/// HostBindingAuthoritySigner backed by the Gateway's own verified issuer currentness. Used for
/// fresh external AddressHostBinding authority proofs.
pub struct RuntimeHostBindingSigner {
    pub runtime: Arc<ProfileRuntime>,
    pub issuer_did: String,
}

impl RuntimeHostBindingSigner {
    pub fn new(runtime: Arc<ProfileRuntime>, issuer_did: impl Into<String>) -> Self {
        Self {
            runtime,
            issuer_did: issuer_did.into(),
        }
    }
}

#[async_trait::async_trait]
impl chain_sdk::did_sdk::host::HostBindingAuthoritySigner for RuntimeHostBindingSigner {
    fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    async fn sign_host_binding_claims(
        &self,
        claims_input: &[u8],
    ) -> Result<Vec<u8>, did_sdk::DidSdkError> {
        self.runtime
            .sign_host_binding_claims(claims_input)
            .await
            .map_err(|error| did_sdk::DidSdkError::SigningFailed(error.to_string()))
    }
}

pub fn fresh_nonce64() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use base64::Engine as _;
    use chain_sdk::did_sdk::host::HostKeyBinding;
    use chain_sdk::did_sdk::host_lifecycle::{HiaState, HostRetirementAttestation};
    use rusqlite::params;

    use crate::core::storage::Database;

    async fn temp_db(tag: &str) -> crate::core::storage::Database {
        let dir = std::env::temp_dir().join(format!(
            "wp4-profile-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        crate::core::storage::Database::open(dir.join("aimail.db"), 4, None).unwrap()
    }

    #[tokio::test]
    async fn lifecycle_reserved_and_revoked_hia_do_not_fence() {
        let db = temp_db("no-fence").await;
        let issuer = test_issuer().await;
        let reader = FakeChainReader::new();
        install_current_issuer(&reader, &issuer);
        let runtime = runtime_with_fake(db, &issuer, reader.clone());
        let host = hkb(&[9u8; 32]).host_id;
        let hkb_hash = hkb(&[9u8; 32]).binding_hash();

        let mut reserved = active_lifecycle(&host, &hkb_hash, &hia_id());
        reserved.host_claim_state = chain_sdk::did_sdk::host_lifecycle::HostClaimState::Reserved;
        reserved.hia_state = None;
        reader.set_lifecycle(reserved.clone());
        let err = runtime.ensure_host_live(&host).await.unwrap_err();
        assert_eq!(err.code, "host_not_current");
        assert!(runtime.get_fence(&host).await.unwrap().is_none());

        let mut revoked = active_lifecycle(&host, &hkb_hash, &hia_id());
        revoked.hia_state = Some(HiaState::Revoked);
        reader.set_lifecycle(revoked);
        let err = runtime.ensure_host_live(&host).await.unwrap_err();
        assert_eq!(err.code, "host_not_current");
        assert!(
            runtime.get_fence(&host).await.unwrap().is_none(),
            "generic HIA failure must never create a retirement fence"
        );
    }

    #[tokio::test]
    async fn retired_lifecycle_fences_and_denies_old_host() {
        let db = temp_db("fence").await;
        let issuer = test_issuer().await;
        let reader = FakeChainReader::new();
        install_current_issuer(&reader, &issuer);
        let runtime = runtime_with_fake(db, &issuer, reader.clone());
        let binding = hkb(&[10u8; 32]);
        let host = binding.host_id.clone();
        let mut retired = active_lifecycle(&host, &binding.binding_hash(), &hia_id());
        retired.host_claim_state = chain_sdk::did_sdk::host_lifecycle::HostClaimState::Retired;
        retired.retirement_id = Some(format!("blake2b:{}", "22".repeat(32)));
        retired.state_version = 12;
        reader.set_lifecycle(retired);
        assert_eq!(
            runtime.ensure_host_live(&host).await.unwrap_err().code,
            "host_retired"
        );
        let fence = runtime.get_fence(&host).await.unwrap().unwrap();
        assert_eq!(fence.attestation_state, "awaiting");
        assert_eq!(fence.fence_state_version, 12);
        assert_eq!(
            runtime.ensure_host_live(&host).await.unwrap_err().code,
            "host_retired"
        );
    }

    #[tokio::test]
    async fn issuer_currentness_classifies_duplicate_auth_only_and_role_conflict() {
        let db = temp_db("issuer").await;
        let issuer = test_issuer().await;
        let reader = FakeChainReader::new();
        install_current_issuer(&reader, &issuer);
        let runtime = runtime_with_fake(db, &issuer, reader.clone());
        runtime.ensure_issuer_current().await.unwrap();

        // Wrong role/principal on the registry key is a role conflict.
        reader.set_authority(bound_authority(
            &issuer.issuer_did,
            &issuer.service_id,
            &issuer.method,
            chain_sdk::did_sdk::host_lifecycle::AuthorityKeyRole::Host,
            chain_sdk::did_sdk::host_lifecycle::AuthorityPrincipalKind::Host,
            &issuer.issuer_did,
            None,
        ));
        assert_eq!(
            runtime.ensure_issuer_current().await.unwrap_err().code,
            "authority_key_role_conflict"
        );
        install_current_issuer(&reader, &issuer);

        // Two current active bindings at the exact method.
        reader.set_service_identity(chain_service_identity(
            &issuer.service_id,
            &issuer.method,
            chain_sdk::service_identity::ServiceIdentityState::Active,
            vec![
                role_binding(
                    &issuer.method,
                    chain_sdk::ServiceRole::Issuer,
                    Some("mail"),
                    chain_sdk::service_identity::ServiceRoleBindingState::Active,
                    0,
                    None,
                ),
                role_binding(
                    &issuer.method,
                    chain_sdk::ServiceRole::Service,
                    None,
                    chain_sdk::service_identity::ServiceRoleBindingState::Active,
                    0,
                    None,
                ),
            ],
        ));
        assert_eq!(
            runtime.ensure_issuer_current().await.unwrap_err().code,
            "service_not_current"
        );

        // Auth-only at the method, with no issuer history -> service_not_allowed.
        reader.set_service_identity(chain_service_identity(
            &issuer.service_id,
            &issuer.method,
            chain_sdk::service_identity::ServiceIdentityState::Active,
            vec![role_binding(
                &issuer.method,
                chain_sdk::ServiceRole::Service,
                None,
                chain_sdk::service_identity::ServiceRoleBindingState::Active,
                0,
                None,
            )],
        ));
        assert_eq!(
            runtime.ensure_issuer_current().await.unwrap_err().code,
            "service_not_allowed"
        );

        // Terminal issuer history, registry lifetime still not marked retired -> authority_key_retired.
        reader.set_service_identity(chain_service_identity(
            &issuer.service_id,
            &issuer.method,
            chain_sdk::service_identity::ServiceIdentityState::Active,
            vec![role_binding(
                &issuer.method,
                chain_sdk::ServiceRole::Issuer,
                Some("mail"),
                chain_sdk::service_identity::ServiceRoleBindingState::Revoked,
                0,
                None,
            )],
        ));
        assert_eq!(
            runtime.ensure_issuer_current().await.unwrap_err().code,
            "authority_key_retired"
        );
    }

    #[tokio::test]
    async fn issuer_rotation_keeps_external_binding_but_revokes_old_authority() {
        let db = temp_db("rotation").await;
        let issuer = test_issuer().await;
        let reader = FakeChainReader::new();
        install_current_issuer(&reader, &issuer);
        let runtime = runtime_with_fake(db.clone(), &issuer, reader.clone());
        let old_issuer = "did:key:oldissuer";
        let old_hash = format!("blake2b:{}", "33".repeat(32));
        let old_hash_read = old_hash.clone();
        db.call_tx(move |tx| {
            tx.execute(
                "INSERT INTO external_address_bindings
                    (binding_id, email_address, version, name, host_id, host_key_binding_hash,
                     mail_signing_did, key_agreement_public_key, address_host_binding_hash,
                     email_binding_anchor_id, valid_from, valid_until, state, created_at, updated_at,
                     owner_host_id)
                 VALUES ('extbinding:test', 'a@external.test', 1, 'n', 'did:key:host',
                         'blake2b:h', 'did:key:mail', 'key', ?1, 'anchor', 1, 9999999999,
                         'active', 1, 1, 'did:key:host')",
                rusqlite::params![old_hash],
            )?;
            tx.execute(
                "INSERT INTO address_host_bindings
                    (binding_hash, email_address, host_id, issuer_did, claims_json, valid_until,
                     state, created_at, updated_at, owner_host_id, binding_kind)
                 VALUES (?1,'a@external.test','did:key:host',?2,'{}',9999999999,'active','x','x',
                         'did:key:host','external_address')",
                rusqlite::params![old_hash, old_issuer],
            )?;
            tx.execute(
                "INSERT INTO client_host_bindings
                    (binding_id, profile, gateway_service_id, issuer, client_did, owner_host_id,
                     host_key_binding_hash, hia_id, purpose, scopes_json, nonce, issued_at,
                     valid_from, valid_until, state, object_json, signature)
                 VALUES ('old-binding','aimail.client-host-binding/v1',?1,?2,'did:key:c',
                         'did:key:h','blake2b:h','0x11','aimail.gateway-internal-client/v1',
                         '[\"mail.pull\"]','n',1,1,9999999999,'active','{}','00')",
                rusqlite::params![issuer.service_id, old_issuer],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        runtime.reconcile_gateway_issuer_rotation().await.unwrap();
        let old_hash_read2 = old_hash_read.clone();
        db.call(move |conn| {
            let ext_state: String = conn.query_row(
                "SELECT state FROM external_address_bindings WHERE email_address='a@external.test'",
                [],
                |r| r.get(0),
            )?;
            let ahb_state: String = conn.query_row(
                "SELECT state FROM address_host_bindings WHERE binding_hash=?1",
                rusqlite::params![old_hash_read2],
                |r| r.get(0),
            )?;
            let chb_state: String = conn.query_row(
                "SELECT state FROM client_host_bindings WHERE binding_id='old-binding'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(
                ext_state, "active",
                "rotation must not release external address"
            );
            assert_eq!(ahb_state, "revoked");
            assert_eq!(chb_state, "revoked");
            Ok(())
        })
        .await
        .unwrap();
    }
    async fn insert_session_authority(
        db: &crate::core::storage::Database,
        issuer: &TestIssuer,
        host_binding: &HostKeyBinding,
        host_seed: &[u8; 32],
        hia: &str,
        reader: &FakeChainReader,
    ) -> crate::core::profile::types::HostSession {
        let now = super::chain::unix_now();
        reader.set_lifecycle(active_lifecycle(
            &host_binding.host_id,
            &host_binding.binding_hash(),
            hia,
        ));
        let mut binding = crate::core::profile::types::ClientHostBinding {
            profile: crate::core::profile::types::CLIENT_HOST_BINDING_PROFILE.into(),
            binding_id: String::new(),
            gateway_service_id: issuer.service_id.clone(),
            issuer: issuer.issuer_did.clone(),
            client_did: host_binding.host_id.clone(),
            owner_host_id: host_binding.host_id.clone(),
            host_key_binding_hash: host_binding.binding_hash(),
            hia_id: hia.to_string(),
            purpose: crate::core::profile::types::GATEWAY_CLIENT_PURPOSE.into(),
            scopes: vec!["mail.pull".into(), "mail.ack".into()],
            nonce: super::fresh_nonce64(),
            issued_at: now,
            valid_from: now,
            valid_until: now + 3600,
            state: "active".into(),
            signature: String::new(),
        };
        binding.binding_id = crate::core::profile::types::content_digest(
            crate::core::profile::types::CLIENT_HOST_BINDING_ID_DOMAIN,
            &binding.id_value().unwrap(),
        )
        .unwrap();
        let input = crate::core::profile::types::signing_input(
            crate::core::profile::types::CLIENT_HOST_BINDING_PROFILE,
            &binding.unsigned_value().unwrap(),
        )
        .unwrap();
        binding.signature = hex::encode(issuer.identity.sign_issuer(&input).await.unwrap());

        let mut session = crate::core::profile::types::HostSession {
            profile: crate::core::profile::types::HOST_SESSION_PROFILE.into(),
            session_id: String::new(),
            gateway_service_id: issuer.service_id.clone(),
            issuer: issuer.issuer_did.clone(),
            subject_did: host_binding.host_id.clone(),
            owner_host_id: host_binding.host_id.clone(),
            client_host_binding_id: binding.binding_id.clone(),
            host_key_binding_hash: host_binding.binding_hash(),
            hia_id: hia.to_string(),
            scopes: vec!["mail.pull".into()],
            parent_session_id: None,
            nonce: super::fresh_nonce64(),
            issued_at: now,
            expires_at: now + 300,
            state: "active".into(),
            signature: String::new(),
        };
        session.session_id = crate::core::profile::types::content_digest(
            crate::core::profile::types::HOST_SESSION_ID_DOMAIN,
            &session.id_value().unwrap(),
        )
        .unwrap();
        let input = crate::core::profile::types::signing_input(
            crate::core::profile::types::HOST_SESSION_PROFILE,
            &session.unsigned_value().unwrap(),
        )
        .unwrap();
        session.signature = hex::encode(issuer.identity.sign_issuer(&input).await.unwrap());
        let object_json =
            did_sdk::keyvault_core::sd::canonical_json(&serde_json::to_value(&session).unwrap());
        let scopes_json = serde_json::to_string(&session.scopes).unwrap();
        let binding_object_json =
            did_sdk::keyvault_core::sd::canonical_json(&serde_json::to_value(&binding).unwrap());
        let binding_copy = binding.clone();
        let session_copy = session.clone();
        let now_i = now as i64;
        db.call_tx(move |tx| {
            tx.execute(
                "INSERT INTO client_host_bindings
                    (binding_id, profile, gateway_service_id, issuer, client_did, owner_host_id,
                     host_key_binding_hash, hia_id, purpose, scopes_json, nonce, issued_at,
                     valid_from, valid_until, state, object_json, signature)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'active', ?15, ?16)",
                params![
                    binding_copy.binding_id,
                    binding_copy.profile,
                    binding_copy.gateway_service_id,
                    binding_copy.issuer,
                    binding_copy.client_did,
                    binding_copy.owner_host_id,
                    binding_copy.host_key_binding_hash,
                    binding_copy.hia_id,
                    binding_copy.purpose,
                    scopes_json,
                    binding_copy.nonce,
                    now_i,
                    now_i,
                    now_i + 3600,
                    binding_object_json,
                    binding_copy.signature,
                ],
            )?;
            tx.execute(
                "INSERT INTO host_sessions
                    (session_id, profile, gateway_service_id, issuer, subject_did, owner_host_id,
                     client_host_binding_id, host_key_binding_hash, hia_id, scopes_json,
                     parent_session_id, nonce, issued_at, expires_at, state, object_json, signature)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12, ?13, 'active', ?14, ?15)",
                params![
                    session_copy.session_id,
                    session_copy.profile,
                    session_copy.gateway_service_id,
                    session_copy.issuer,
                    session_copy.subject_did,
                    session_copy.owner_host_id,
                    session_copy.client_host_binding_id,
                    session_copy.host_key_binding_hash,
                    session_copy.hia_id,
                    serde_json::to_string(&session_copy.scopes).unwrap(),
                    session_copy.nonce,
                    now_i,
                    now_i + 300,
                    object_json,
                    session_copy.signature,
                ],
            )?;
            Ok(())
        })
        .await
        .unwrap();

        let _ = host_seed;
        session
    }

    #[tokio::test]
    async fn host_session_auth_verifies_subject_proof_and_rejects_replay() {
        let db = temp_db("session-auth").await;
        let issuer = test_issuer().await;
        let reader = FakeChainReader::new();
        install_current_issuer(&reader, &issuer);
        let runtime = runtime_with_fake(db.clone(), &issuer, reader.clone());
        let host_seed = [0x44u8; 32];
        let binding = hkb(&host_seed);
        let hia = hia_id();
        // The session helper sets the active lifecycle itself.
        let session =
            insert_session_authority(&db, &issuer, &binding, &host_seed, &hia, &reader).await;
        let header_value = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            did_sdk::keyvault_core::sd::canonical_json(&serde_json::to_value(&session).unwrap()),
        );
        let timestamp = super::chain::unix_now();
        let nonce = super::fresh_nonce64();
        let body = b"{\"limit\":20}";
        let proof_value = serde_json::json!({
            "method": "POST",
            "path": "/api/v1/aimail-client/pending",
            "body_hash": did_sdk::host::proof::payload_hash(body),
            "session_id": session.session_id,
            "subject_did": session.subject_did,
            "timestamp": timestamp,
            "nonce": nonce,
        });
        let input = crate::core::profile::types::signing_input(
            crate::core::profile::types::HOST_SESSION_REQUEST_DOMAIN,
            &proof_value,
        )
        .unwrap();
        let signature = did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&host_seed, &input);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            crate::core::profile::client_authority::HOST_SESSION_HEADER,
            header_value.parse().unwrap(),
        );
        headers.insert(
            crate::core::profile::client_authority::SUBJECT_TIMESTAMP_HEADER,
            timestamp.to_string().parse().unwrap(),
        );
        headers.insert(
            crate::core::profile::client_authority::SUBJECT_NONCE_HEADER,
            nonce.parse().unwrap(),
        );
        headers.insert(
            crate::core::profile::client_authority::SUBJECT_SIGNATURE_HEADER,
            hex::encode(signature).parse().unwrap(),
        );
        let principal = runtime
            .authenticate_session_request(&headers, "POST", "/api/v1/aimail-client/pending", body)
            .await
            .unwrap();
        assert_eq!(principal.owner_host_id, binding.host_id);
        assert_eq!(principal.scopes, vec!["mail.pull".to_string()]);
        let replay = runtime
            .authenticate_session_request(&headers, "POST", "/api/v1/aimail-client/pending", body)
            .await
            .unwrap_err();
        assert_eq!(replay.code, "subject_proof_replayed");
    }

    #[tokio::test]
    async fn cleanup_quarantines_owned_mailbox_and_keeps_holder() {
        let db = temp_db("cleanup").await;
        let issuer = test_issuer().await;
        let reader = FakeChainReader::new();
        install_current_issuer(&reader, &issuer);
        let runtime = runtime_with_fake(db.clone(), &issuer, reader.clone());
        let binding = hkb(&[0x45u8; 32]);
        let host = binding.host_id.clone();
        let hkb_hash = binding.binding_hash();
        let hia = hia_id();
        let address = "quarantine@x.test";
        let holder = runtime.address_holder_host_id().to_string();
        let now = super::chain::unix_now() as i64;
        db.call_tx({
            let host = host.clone();
            let holder = holder.clone();
            let address = address.to_string();
            move |tx| {
                tx.execute(
                    "INSERT INTO address_workspace_binding
                        (email_address, system_id, holder_host_id, workspace_binding, mapping_version,
                         state, valid_until, welcome_state, welcome_ready, owner_host_id,
                         mailbox_generation, mailbox_state, mailbox_reset_required, created_at, updated_at)
                     VALUES (?1, 'sys1', ?2, ?3, 1, 'active', NULL, 'sent', 1, ?4, 2, 'active', 0, ?5, ?5)",
                    params![address, holder, "00".repeat(32), host, now],
                )?;
                tx.execute(
                    "INSERT INTO aimail_client_addresses
                        (address, aimail_client_id, system_id, host_id, owner_host_id,
                         mailbox_generation, client_host_binding_id)
                     VALUES (?1, 'profile-owner-test', 'sys1', ?2, ?3, 2, NULL)",
                    params![address, holder, host],
                )?;
                tx.execute(
                    "INSERT INTO pending_deliveries
                        (system_id, domain_addr, email, headers, payload, status, owner_host_id,
                         mailbox_generation, created_at)
                     VALUES ('sys1','x.test',?1,'{}','{}','pending',?2,2,'now')",
                    params![address, host],
                )?;
                Ok(())
            }
        })
        .await
        .unwrap();
        let mut retired = active_lifecycle(&host, &hkb_hash, &hia);
        retired.host_claim_state = chain_sdk::did_sdk::host_lifecycle::HostClaimState::Retired;
        retired.hia_state = Some(HiaState::Retired);
        retired.retirement_id = Some(format!("blake2b:{}", "44".repeat(32)));
        retired.state_version = 20;
        let leaf = HostRetirementAttestation {
            profile: "host.retirement-attestation/v1".into(),
            host_id: host.clone(),
            host_key_binding_hash: hkb_hash.clone(),
            hia_id: hia.clone(),
            retired_at: now as u64,
            retirement_id: retired.retirement_id.clone().unwrap(),
            state_version: 20,
            audit_id: 20,
            signer: did_sdk::host::host_id_from_key_seed(&HOST_ROOT_SEED),
            signature: String::new(),
        }
        .sign(&HOST_ROOT_SEED)
        .unwrap();
        reader.set_lifecycle(retired);
        reader.set_retirement(leaf.clone());
        runtime.apply_retirement_leaf(&leaf).await.unwrap();
        for _ in 0..8 {
            if runtime.process_cleanup_jobs_once().await.unwrap().is_none() {
                break;
            }
        }
        let expected_owner = host.clone();
        let job = runtime.db.call({
            let host = host.clone();
            move |conn| {
                let row: (String, String, i64) = conn.query_row(
                    "SELECT state, phase, mailbox_reset_required FROM host_cleanup_jobs WHERE host_id=?1",
                    params![host],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                Ok(row)
            }
        }).await.unwrap();
        assert_eq!(job.0, "completed");
        assert_eq!(job.1, "done");
        db.call(move |conn| {
            let (owner, quarantine_owner, holder_now, generation, state, reset): (
                Option<String>,
                Option<String>,
                String,
                i64,
                String,
                i64,
            ) = conn.query_row(
                "SELECT owner_host_id, quarantine_owner_host_id, holder_host_id,
                        mailbox_generation, mailbox_state, mailbox_reset_required
                 FROM address_workspace_binding WHERE email_address='quarantine@x.test'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )?;
            assert_eq!(owner, None, "04 §4.2 step 7 quarantine must clear current owner");
            assert_eq!(
                quarantine_owner.as_deref(),
                Some(expected_owner.as_str()),
                "old Host must be recoverable for the reset gate"
            );
            assert_eq!(holder_now, holder);
            assert_eq!(generation, 2);
            assert_eq!(state, "quarantined");
            assert_eq!(reset, 1);
            let memberships: i64 = conn.query_row(
                "SELECT COUNT(*) FROM aimail_client_addresses WHERE lower(address)='quarantine@x.test'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(memberships, 0);
            let pending: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pending_deliveries WHERE cancelled_at IS NULL",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(pending, 0);
            Ok(())
        }).await.unwrap();
    }

    #[tokio::test]
    async fn cleanup_rescan_reopens_completed_jobs_and_ledger_is_per_target() {
        let db = temp_db("rescan-ledger").await;
        let issuer = test_issuer().await;
        let reader = FakeChainReader::new();
        install_current_issuer(&reader, &issuer);
        let runtime = runtime_with_fake(db.clone(), &issuer, reader.clone());
        let binding = hkb(&[0x46u8; 32]);
        let host = binding.host_id.clone();
        let hkb_hash = binding.binding_hash();
        let hia = hia_id();
        let now = super::chain::unix_now() as i64;
        let mut retired = active_lifecycle(&host, &hkb_hash, &hia);
        retired.host_claim_state = chain_sdk::did_sdk::host_lifecycle::HostClaimState::Retired;
        retired.hia_state = Some(HiaState::Retired);
        retired.retirement_id = Some(format!("blake2b:{}", "47".repeat(32)));
        retired.state_version = 22;
        let leaf = HostRetirementAttestation {
            profile: "host.retirement-attestation/v1".into(),
            host_id: host.clone(),
            host_key_binding_hash: hkb_hash.clone(),
            hia_id: hia.clone(),
            retired_at: now as u64,
            retirement_id: retired.retirement_id.clone().unwrap(),
            state_version: 22,
            audit_id: 22,
            signer: did_sdk::host::host_id_from_key_seed(&HOST_ROOT_SEED),
            signature: String::new(),
        }
        .sign(&HOST_ROOT_SEED)
        .unwrap();
        reader.set_lifecycle(retired);
        reader.set_retirement(leaf.clone());
        runtime
            .apply_retirement_leaf_with_actor(&leaf, "admin", "api-key:9", Some("test"))
            .await
            .unwrap();
        let audit: (String, String, String) = db
            .call({
                let host = host.clone();
                move |conn| {
                    Ok(conn.query_row(
                        "SELECT actor_kind, actor, detail_json FROM host_retirement_audit
                         WHERE host_id=?1 AND event='attestation_verified'
                         ORDER BY id DESC LIMIT 1",
                        params![host],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )?)
                }
            })
            .await
            .unwrap();
        assert_eq!(audit.0, "admin");
        assert_eq!(audit.1, "api-key:9");
        let detail: serde_json::Value = serde_json::from_str(&audit.2).unwrap();
        assert_eq!(detail["reason"], "test");
        for _ in 0..16 {
            if runtime.process_cleanup_jobs_once().await.unwrap().is_none() {
                break;
            }
        }
        let job_state = |db: Database, host: String| async move {
            db.call(move |conn| {
                Ok(conn.query_row(
                    "SELECT state, phase FROM host_cleanup_jobs WHERE host_id=?1",
                    params![host],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )?)
            })
            .await
            .unwrap()
        };
        assert_eq!(
            job_state(db.clone(), host.clone()).await,
            ("completed".into(), "done".into())
        );
        // Leaf cleanup must not write phase-level pseudo-targets.
        let phase_actions: i64 = db
            .call({
                let host = host.clone();
                move |conn| {
                    Ok(conn.query_row(
                        "SELECT COUNT(*) FROM host_cleanup_actions
                         WHERE host_id=?1 AND kind IN ('external_anchors','external_applications',
                            'external_bindings','client_sessions','client_records',
                            'pending_deliveries','mailbox_quarantine')",
                        params![host],
                        |r| r.get(0),
                    )?)
                }
            })
            .await
            .unwrap();
        assert_eq!(phase_actions, 0);

        // Recreate three different owner-scoped tables after completion. Rescan must reopen at the
        // owning phase and create one pending action per target.
        db.call_tx({
            let host = host.clone();
            move |tx| {
                tx.execute(
                    "INSERT INTO agent_state
                        (agent_addr, state_key, state_value, owner_host_id, mailbox_generation)
                     VALUES ('late@x.test','k','v',?1,1)",
                    params![host],
                )?;
                tx.execute(
                    "INSERT INTO activation_codes
                        (code_hash, code_prefix, code_type, owner_host_id)
                     VALUES ('late-hash','late','address',?1)",
                    params![host],
                )?;
                tx.execute(
                    "INSERT INTO attachments_meta
                        (id, filename, sender_email, owner_host_id, mailbox_generation)
                     VALUES ('late-att','f','late@x.test',?1,1)",
                    params![host],
                )?;
                Ok(())
            }
        })
        .await
        .unwrap();
        runtime.rescan_cleanup_host(&host).await.unwrap();
        assert_eq!(
            job_state(db.clone(), host.clone()).await,
            ("pending".into(), "client_records".into())
        );
        let pending_actions: i64 = db
            .call({
                let host = host.clone();
                move |conn| {
                    Ok(conn.query_row(
                        "SELECT COUNT(*) FROM host_cleanup_actions
                         WHERE host_id=?1 AND state='pending' AND kind IN
                            ('agent_state','activation_code','attachments_meta')",
                        params![host],
                        |r| r.get(0),
                    )?)
                }
            })
            .await
            .unwrap();
        assert_eq!(pending_actions, 3);
        for _ in 0..16 {
            if runtime.process_cleanup_jobs_once().await.unwrap().is_none() {
                break;
            }
        }
        assert_eq!(
            job_state(db.clone(), host.clone()).await,
            ("completed".into(), "done".into())
        );
        let (remaining, done_actions): (i64, i64) = db
            .call({
                let host = host.clone();
                move |conn| {
                    Ok(conn.query_row(
                        "SELECT
                            (SELECT COUNT(*) FROM agent_state WHERE owner_host_id=?1)
                          + (SELECT COUNT(*) FROM activation_codes WHERE owner_host_id=?1 AND revoked_at IS NULL)
                          + (SELECT COUNT(*) FROM attachments_meta WHERE owner_host_id=?1),
                            (SELECT COUNT(*) FROM host_cleanup_actions
                             WHERE host_id=?1 AND state='done' AND kind IN
                                ('agent_state','activation_code','attachments_meta'))",
                        params![host],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?)
                }
            })
            .await
            .unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(done_actions, 3);
        // A rescan with no recreation leaves the completed job and its done actions untouched.
        runtime.rescan_cleanup_host(&host).await.unwrap();
        assert_eq!(
            job_state(db.clone(), host.clone()).await,
            ("completed".into(), "done".into())
        );
        // Recreating the same target is re-detected and its done action is requeued.
        db.call_tx({
            let host = host.clone();
            move |tx| {
                tx.execute(
                    "INSERT INTO agent_state
                        (agent_addr, state_key, state_value, owner_host_id, mailbox_generation)
                     VALUES ('late@x.test','k','again',?1,1)",
                    params![host],
                )?;
                Ok(())
            }
        })
        .await
        .unwrap();
        runtime.rescan_cleanup_host(&host).await.unwrap();
        let requeued: (String, i64) = db
            .call({
                let host = host.clone();
                move |conn| {
                    Ok(conn.query_row(
                        "SELECT state, attempts FROM host_cleanup_actions
                         WHERE host_id=?1 AND kind='agent_state' AND target='late@x.test|k'",
                        params![host],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?)
                }
            })
            .await
            .unwrap();
        assert_eq!(requeued.0, "pending");
        assert!(
            requeued.1 >= 2,
            "recreated target must requeue a done action"
        );
    }

    #[tokio::test]
    async fn profile_runtime_requires_strict_chain_owner_transport_configuration() {
        let db = temp_db("strict-transport-required").await;
        let issuer = test_issuer().await;
        let mut config = crate::core::config::Config::default();
        config.chain_anchor.enabled = true;
        config.chain_anchor.endpoint = "https://chain-owner.example".into();
        config.chain_anchor.service_id = issuer.service_id.clone();
        let error = match super::ProfileRuntime::from_config(
            &config,
            db,
            issuer.identity.clone(),
            None,
            None,
        ) {
            Ok(_) => panic!("Profile runtime must fail closed without a pinned transport"),
            Err(error) => error,
        };
        assert!(error.contains("chain_owner_transport") || error.contains("pinned TLS root"));
    }
}
