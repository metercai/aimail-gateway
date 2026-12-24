//! V4 probe: user did-sdk key → gateway chain-sdk anchor client → real chain-owner service.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use aimail_base::base::strategy::{BaseRouterHook, BaseSystemStore};
use aimail_base::core::anchor::from_config;
use aimail_base::core::api::auth::sha256_hex;
use aimail_base::core::api::dedup::SendDeduper;
use aimail_base::core::api::http::create_router;
use aimail_base::core::api::monitor::Metrics;
use aimail_base::core::api::types::{HttpState, SingleSlotLock};
use aimail_base::core::config::ChainAnchorConfig;
use aimail_base::core::config::Config;
use aimail_base::core::email::factory::MailFactories;
use aimail_base::core::host_authority::HostAuthority;
use aimail_base::core::service_identity::{RootDomain, ServiceIdentity as GatewayServiceIdentity};
use aimail_base::core::storage::Database;
use aimail_base::core::strategy::{ExtensionProviders, RouterHook};
use aimail_protocol::mail::bind_proof_preimage;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use centralized_chain_service::{router, AppState, GenesisParticipant, ServiceConfig};
use chain_sdk::did_sdk::host::{
    HostBindingClaims, HostFingerprintProvider, MemoryHostSeedStore, HOST_BINDING_ACCEPT_PURPOSE,
};
use chain_sdk::keyvault_core::crypto::ed25519_dalek::Signer as _;
use chain_sdk::keyvault_core::{FileKeystore, KeyAlgorithm, KeyNamespace, KeyVault, PublicKey};
use chain_sdk::{
    did_sdk::{
        build_did_sdk_with_vault,
        keyvault_core::{crypto::encode_did_key, MemoryKeystore},
        DidSdkConfig, SigningContext,
    },
    AnchorCreateOptions, AnchorSubject, AnchorType, BusinessType, ChainRole, HostContext,
    HostRuntime, ServiceDidBinding, ServiceDidRole, ServiceDidState, ServiceIdentity,
    ServiceIdentityState, ServiceKind,
};
use secrecy::SecretString;
use tower::ServiceExt as _;

fn ed_key(
    seed: [u8; 32],
) -> (
    chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey,
    String,
) {
    let signing = chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(&seed);
    let did = encode_did_key(&signing.verifying_key().to_bytes());
    (signing, did)
}

struct GatewayHostFixedProvider;

impl HostFingerprintProvider for GatewayHostFixedProvider {
    fn provider_id(&self) -> &str {
        "test.provider"
    }

    fn read(&self) -> Result<String, chain_sdk::did_sdk::DidSdkError> {
        Ok("gateway-v4-host-binding-test-fingerprint".into())
    }
}

async fn activation_host_binding_fields(
    app: &axum::Router,
    host: &HostContext,
    code: &str,
    host_id: &str,
) -> (serde_json::Value, serde_json::Value) {
    let current = host.current_host_key_binding();
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/public/activation-code/preflight")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "code": code,
                "host_id": host_id,
                "initial_host_key_binding_hash": current.binding_hash(),
                "initial_hkb_generation": current.generation,
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let preflight: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(preflight["valid"], true, "preflight rejected: {preflight}");
    let claims_value = preflight["address_host_binding_offer"]["claims"].clone();
    assert!(
        !claims_value.is_null(),
        "preflight did not return AddressHostBinding claims: {preflight}"
    );
    let claims: HostBindingClaims = serde_json::from_value(claims_value.clone()).unwrap();
    let proof = host
        .sign_execution(
            HOST_BINDING_ACCEPT_PURPOSE,
            &claims.signing_input().unwrap(),
        )
        .unwrap();
    (claims_value, serde_json::to_value(proof).unwrap())
}

async fn did_post(
    app: &axum::Router,
    sdk: &chain_sdk::did_sdk::DidSdk,
    did: &str,
    address: &str,
    path: &str,
    body: &str,
) -> axum::response::Response {
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
    let parts = aimail_protocol::httpsig::HttpSigParts {
        method: "POST",
        path_and_query: path,
        timestamp_ms,
        nonce: &nonce,
        body: body.as_bytes(),
        did,
        address,
    };
    let signature = sdk
        .sign_with_did(
            did,
            &aimail_protocol::httpsig::signing_input(&parts),
            SigningContext {
                purpose: "api-access".into(),
                payload_summary: "AIMail HTTP request".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header(aimail_protocol::httpsig::HEADER_DID, did)
        .header(aimail_protocol::httpsig::HEADER_ADDRESS, address)
        .header(
            aimail_protocol::httpsig::HEADER_TIMESTAMP,
            timestamp_ms.to_string(),
        )
        .header(aimail_protocol::httpsig::HEADER_NONCE, &nonce)
        .header(
            aimail_protocol::httpsig::HEADER_SIGNATURE,
            aimail_protocol::mail::base64url_encode(&signature.0),
        )
        .body(Body::from(body.to_string()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

struct StaticTxt(String);

#[async_trait::async_trait]
impl aimail_base::core::domain_control::TxtResolver for StaticTxt {
    async fn lookup(&self, _name: &str) -> Result<Vec<String>, String> {
        Ok(vec![self.0.clone()])
    }
}

// This smoke starts a real in-process chain-owner without the platform-authority/config
// needed to enroll the Gateway Host's HostIdentityAnchor, so the host-currentness gate now
// correctly rejects its DID binding. The full flow (Gateway Host HIA + chain-owner currentness)
// is covered by the L2 all-host validation; this smoke stays runnable with `--ignored` once the
// fixture enrolls the Gateway Host.
#[ignore = "requires Gateway Host HIA enrollment against the in-process chain-owner; covered by L2 all-host"]
#[tokio::test(flavor = "multi_thread")]
async fn sdk_key_to_gateway_client_to_real_chain_owner_smoke() {
    let dir = tempfile::tempdir().unwrap();
    let password = "chain-owner-v4-password";
    let password_file = dir.path().join("keyvault.password");
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&password_file)
            .unwrap();
        file.write_all(password.as_bytes()).unwrap();
    }
    #[cfg(not(unix))]
    std::fs::write(&password_file, password).unwrap();

    let keys_path = dir.path().join("gateway-keys");
    let keystore =
        FileKeystore::new(keys_path.clone(), SecretString::from(password.to_string())).unwrap();
    let operator = futures_executor::block_on(
        keystore.generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519),
    )
    .unwrap();
    let issuer_key = futures_executor::block_on(
        keystore.generate(KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519),
    )
    .unwrap();
    let public = futures_executor::block_on(keystore.public_key(&issuer_key)).unwrap();
    let PublicKey::Ed25519(public) = public else {
        panic!("expected ed25519");
    };
    let issuer_did = encode_did_key(&public);
    let service_did_key = futures_executor::block_on(
        keystore.generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519),
    )
    .unwrap();
    let service_public = futures_executor::block_on(keystore.public_key(&service_did_key)).unwrap();
    let PublicKey::Ed25519(service_public) = service_public else {
        panic!("expected ed25519");
    };
    let service_did = encode_did_key(&service_public);
    let operator_local = operator
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();

    // User-side did-sdk key (the sender identity).
    let did_config = DidSdkConfig {
        vc_storage_path: dir.path().join("user-vc"),
        resolved_password: Some(SecretString::from("vc-password".to_string())),
        ..Default::default()
    };
    let user_sdk = build_did_sdk_with_vault(&did_config, Arc::new(MemoryKeystore::new())).unwrap();
    user_sdk.set_request_handler(Arc::new(chain_sdk::did_sdk::AutoConfirmHandler));
    let user_did = user_sdk.generate_did_key().await.unwrap();
    user_sdk.set_active_did(&user_did).unwrap();

    // Real chain-owner service with the gateway as an authorized Issuer.
    let mut service = ServiceConfig::default();
    service.service.listen = "127.0.0.1:0".into();
    service.service.root_controller = "root-operator".into();
    service.storage.url = "sqlite://:memory:".into();
    service.genesis.root_controller = "root-operator".into();
    service.genesis.mode = "if-empty".into();
    service.genesis.participants = vec![
        GenesisParticipant {
            participant_id: 0,
            controller_did: "did:web:root.example.com".into(),
            operator: "root-operator".into(),
            chain_role: ChainRole::ChainOwner,
            business_types: vec![],
            authorized_domains: vec![],
            active: true,
        },
        GenesisParticipant {
            participant_id: 1,
            controller_did: issuer_did.clone(),
            operator: operator_local.clone(),
            chain_role: ChainRole::Issuer,
            business_types: vec![BusinessType::EmailGateway],
            authorized_domains: vec!["example.com".into()],
            active: true,
        },
    ];
    service.admin_token = Some("test-admin".into());
    service.attestation.seed_hex = "11".repeat(32);
    let state = AppState::new(service).unwrap();
    state
        .state
        .write()
        .await
        .anchor_types
        .insert(AnchorType::EmailBinding);
    state
        .state
        .write()
        .await
        .anchor_types
        .insert(AnchorType::KeyEncryption);
    state
        .state
        .write()
        .await
        .anchor_types
        .insert(AnchorType::DomainControl);
    state.state.write().await.service_identities.insert(
        "service:test".into(),
        ServiceIdentity {
            service_id: "service:test".into(),
            service_kind: ServiceKind::BaseGateway,
            service_dids: Vec::new(),
            issuer_did: Some(ServiceDidBinding {
                service_id: "service:test".into(),
                did: issuer_did.clone(),
                role: ServiceDidRole::Issuer,
                state: ServiceDidState::Active,
                authority: operator_local.clone(),
                epoch: 1,
                valid_from: 0,
                valid_until: None,
            }),
            state: ServiceIdentityState::Active,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum08::serve(listener, router(state)).await.unwrap();
    });

    let (_attestation_signing, trust_root) = ed_key([0x11; 32]);
    let gateway_config = ChainAnchorConfig {
        enabled: true,
        endpoint: format!("http://{address}"),
        participant_id: 1,
        service_id: "service:test".into(),
        controller_did: issuer_did.clone(),
        key_vault_scheme: "file-keystore".into(),
        key_vault_path: keys_path,
        password_env: "AIMAILGW_V4_TEST_UNSET".into(),
        password_file,
        allow_auto_generate_password: false,
        operator_key: operator.0.clone(),
        participant_did_key: issuer_key.0.clone(),
        service_did_key: service_did_key.0.clone(),
        vc_storage_path: dir.path().join("gateway-vc"),
        attestation_trust_root: Some(trust_root),
    };
    let host_home = dir.path().join("gateway-host");
    std::fs::create_dir_all(&host_home).unwrap();
    let host_runtime = HostRuntime::initialize_main_with_providers(
        &host_home,
        vec![Arc::new(GatewayHostFixedProvider)],
        Arc::new(MemoryHostSeedStore::new()),
    )
    .await
    .unwrap();
    let host_context = host_runtime.context();
    let host_id = host_context.host_id().to_string();
    let source = from_config(&gateway_config, Some(&service_did), Some(&host_context))
        .await
        .unwrap()
        .expect("gateway anchor client");
    assert_eq!(source.service_id(), Some("service:test"));
    assert!(source.service_did().is_some());
    let domain_control_valid_until =
        (chrono::Utc::now().timestamp() + 365 * 24 * 60 * 60).max(0) as u64;
    let domain_control_payload =
        aimail_protocol::anchor::domain_control_preimage("example.com", &issuer_did).unwrap();
    let domain_control_anchor = source
        .create_anchor(
            AnchorType::DomainControl,
            &aimail_protocol::anchor::payload_hash(&domain_control_payload),
            domain_control_valid_until,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Domain("example.com".into())),
                public_payload: None,
                service_id: None,
                idempotency_key: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let txt_name = aimail_protocol::anchor::domain_control_txt_name("example.com");
    let txt_value = aimail_protocol::anchor::domain_control_txt_value(&domain_control_anchor);

    let email = "alice@example.com";
    let binding =
        aimail_protocol::anchor::email_binding_preimage(&user_did, email, &issuer_did).unwrap();
    let payload_hash = aimail_protocol::anchor::payload_hash(&binding);
    let anchor_id = source
        .create_anchor(
            AnchorType::EmailBinding,
            &payload_hash,
            0,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Email(email.into())),
                public_payload: None,
                service_id: None,
                idempotency_key: None,
                subject_host: Some(host_id.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let record = source.get_anchor(&anchor_id).await.unwrap();
    assert_eq!(record.anchor_id, anchor_id);
    assert_eq!(record.issuer_did, issuer_did);
    assert_eq!(record.service_id.as_deref(), Some("service:test"));
    assert_eq!(record.payload_hash, payload_hash);
    assert_eq!(record.subject, Some(AnchorSubject::Email(email.into())));

    let attested = source
        .get_anchor_attested(&anchor_id, "bm9uY2U")
        .await
        .unwrap();
    assert_eq!(attested.proof.nonce, "bm9uY2U");
    assert_eq!(
        chain_sdk::verify_attested_anchor(
            &attested,
            &anchor_id,
            "bm9uY2U",
            &gateway_config.attestation_trust_root.clone().unwrap(),
        )
        .unwrap()
        .anchor_id,
        anchor_id
    );

    // The same client behind the public gateway anchor endpoint, with an empty M3 DB.
    let gateway_dir = dir.path().join("gateway");
    std::fs::create_dir_all(&gateway_dir).unwrap();
    let db = Arc::new(Database::open(gateway_dir.join("aimail.db"), 4, None).unwrap());
    db.upsert_domain_control(
        "example.com",
        &domain_control_anchor,
        &txt_name,
        &txt_value,
        Some(domain_control_valid_until as i64),
    )
    .await
    .unwrap();
    let (trigger_tx, _trigger_rx) = tokio::sync::mpsc::channel(8);
    let mut config = Config::default();
    config.storage.path = gateway_dir.clone();
    config.m3.fresh_install = true;
    // Exercise the production public-discovery path (subject-scoped chain-owner query), not the
    // injected test source branch.
    config.chain_anchor = gateway_config.clone();
    let identity_keystore = Arc::new(
        FileKeystore::new(
            gateway_config.key_vault_path.clone(),
            SecretString::from(password.to_string()),
        )
        .unwrap(),
    );
    let gateway_service_identity = Arc::new(GatewayServiceIdentity {
        vault: identity_keystore,
        service_key: service_did_key.clone(),
        service_did: service_did.clone(),
        issuer_key: Some(issuer_key.clone()),
        issuer_did: Some(issuer_did.clone()),
        operator_key: Some(operator.clone()),
        operator_ss58: Some(operator_local.clone()),
        service_id: "service:test".into(),
        domain: RootDomain::Gateway,
    });
    let host_authority = Arc::new(HostAuthority::new(
        host_context.clone(),
        gateway_service_identity,
    ));
    let factories = MailFactories::new(db.clone(), &gateway_dir, Arc::new(BaseSystemStore))
        .with_host_authority(host_authority);
    let state = HttpState {
        factories,
        metrics: Arc::new(Metrics::new()),
        config,
        trigger_tx,
        extensions: Arc::new(ExtensionProviders::base()),
        dns_resolver: None,
        domain_control_resolver: Some(Arc::new(StaticTxt(txt_value.clone()))),
        send_deduper: SendDeduper::new(std::time::Duration::from_secs(60), 64),
        delivery_slot: SingleSlotLock::new(),
        sse_slots: Arc::new(tokio::sync::Semaphore::new(
            tokio::sync::Semaphore::MAX_PERMITS,
        )),
        anchor_client: Some(source.clone()),
        health_extra: None,
    };
    let mut state = state;
    state.factories = state.factories.with_fresh_install(true);
    let hook: Arc<dyn RouterHook> = Arc::new(BaseRouterHook(state.clone()));
    let app = create_router(state.clone(), hook, None, None, None, None).merge(
        aimail_base::core::api::activation::base_activation_router(state.clone()),
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/did/anchor/{anchor_id}?nonce=bm9uY2U"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let http_attested: chain_sdk::AttestedAnchor = serde_json::from_slice(&body).unwrap();
    assert_eq!(http_attested.proof.nonce, "bm9uY2U");
    let sdk_attested: aimail_types::AttestedAnchor = serde_json::from_slice(&body).unwrap();
    let sdk_record = aimail_protocol::anchor::verify_attested_anchor(
        &sdk_attested,
        &anchor_id,
        "bm9uY2U",
        &gateway_config.attestation_trust_root.clone().unwrap(),
    )
    .unwrap();
    assert_eq!(sdk_record.anchor_id, anchor_id);
    assert_eq!(sdk_record.anchor_type, "EmailBinding");

    // Fresh HTTP activation: the DID proof is signed through did-sdk and the new anchor must
    db.insert_system_domain("d1", "sys-test", "example.com", None, None)
        .await
        .unwrap();
    let activation_code = "addr-v4-test-0001";
    db.insert_activation_code(
        &sha256_hex(activation_code),
        activation_code,
        "address",
        "sys-test",
        "example.com",
        email,
        None,
    )
    .await
    .unwrap();
    let activation_email = email;
    let workspace_binding = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let proof_ts = chrono::Utc::now().timestamp();
    let api_did = user_sdk.generate_did_key().await.unwrap();
    let proof_preimage =
        bind_proof_preimage(activation_code, activation_email, proof_ts, &user_did).unwrap();
    let proof_signature = user_sdk
        .sign_with_did(
            &user_did,
            &proof_preimage,
            SigningContext {
                purpose: "activation".into(),
                payload_summary: "AIMail bind proof".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let api_preimage =
        bind_proof_preimage(activation_code, activation_email, proof_ts, &api_did).unwrap();
    let api_signature = user_sdk
        .sign_with_did(
            &api_did,
            &api_preimage,
            SigningContext {
                purpose: "activation".into(),
                payload_summary: "AIMail bind proof".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let activation_enc_pub = aimail_protocol::mail::base64url_encode(&[0x33u8; 32]);
    let activation_enc_ts = chrono::Utc::now().timestamp();
    let activation_enc_preimage = aimail_protocol::anchor::key_encryption_publish_preimage(
        activation_email,
        &activation_enc_pub,
        activation_enc_ts,
        &user_did,
    )
    .unwrap();
    let activation_enc_signature = user_sdk
        .sign_with_did(
            &user_did,
            &activation_enc_preimage,
            SigningContext {
                purpose: "key-encryption-publish".into(),
                payload_summary: "AIMail KeyEncryption publish".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let (client_signing, client_id) = ed_key([0x42; 32]);
    let client_id = client_id.strip_prefix("did:key:").unwrap().to_string();
    let client_nonce = "v4-client-join-1";
    let client_preimage = aimail_base::core::client::client_join_preimage(
        "sys-test",
        &client_id,
        &host_id,
        activation_email,
        &api_did,
        &sha256_hex(activation_code),
        workspace_binding,
        client_nonce,
        proof_ts,
    )
    .unwrap();
    let client_proof =
        aimail_protocol::mail::base64url_encode(&client_signing.sign(&client_preimage).to_bytes());
    let (host_binding_claims, host_binding_acceptance) =
        activation_host_binding_fields(&app, &host_context, activation_code, &host_id).await;
    let mut activation_body = serde_json::json!({
        "code": activation_code,
        "email_address": activation_email,
        "host_id": host_id,
        "workspace_binding": workspace_binding,
        "did": user_did,
        "proof_signature": aimail_protocol::mail::base64url_encode(&proof_signature.0),
        "proof_ts": proof_ts,
        "did_api": api_did,
        "api_proof_signature": aimail_protocol::mail::base64url_encode(&api_signature.0),
        "api_proof_ts": proof_ts,
        "enc_pub_b64": activation_enc_pub,
        "enc_pub_proof": aimail_protocol::mail::base64url_encode(&activation_enc_signature.0),
        "enc_pub_ts": activation_enc_ts,
        "client_proof_signature": client_proof,
        "client_proof_ts": proof_ts,
        "client_proof_nonce": client_nonce,
    });
    activation_body["host_binding_claims"] = host_binding_claims;
    activation_body["host_binding_acceptance"] = host_binding_acceptance;
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/activate-address-code")
        .header("content-type", "application/json")
        .header("X-Aimail-Client-Id", &client_id)
        .body(Body::from(activation_body.to_string()))
        .unwrap();
    let activation_response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(activation_response.status(), StatusCode::OK);
    let activation_bytes = axum::body::to_bytes(activation_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let activation: serde_json::Value = serde_json::from_slice(&activation_bytes).unwrap();
    assert_eq!(activation["host_id"], host_id);
    assert_eq!(activation["subject_host"], host_id);
    assert_eq!(activation["workspace_binding"], workspace_binding);
    assert_eq!(activation["mapping_version"], 1);
    assert_eq!(activation["binding_state"], "active");
    let active_host_binding = db
        .get_active_address_host_binding(activation_email, chrono::Utc::now())
        .await
        .unwrap()
        .expect("activation must atomically persist an AddressHostBinding");
    assert_eq!(active_host_binding.host_id, host_id);
    assert_eq!(
        activation["address_host_binding_hash"].as_str(),
        Some(active_host_binding.binding_hash.as_str())
    );
    let binding_row = db
        .get_address_workspace_binding(activation_email)
        .await
        .unwrap()
        .expect("activation must persist AddressWorkspaceBinding");
    assert_eq!(binding_row.holder_host_id, host_id);
    assert_eq!(binding_row.workspace_binding, workspace_binding);
    assert_eq!(binding_row.mapping_version, 1);
    assert_eq!(binding_row.state, "active");
    assert_eq!(
        db.aimail_client_membership_host(&client_id, activation_email, "sys-test")
            .await
            .unwrap()
            .as_deref(),
        Some(host_id.as_str())
    );
    assert!(
        db.get_api_key_by_email(activation_email)
            .await
            .unwrap()
            .is_none(),
        "fresh install must not issue an agent API key"
    );
    // A valid one-time activation code is the address-transfer authorization: a second client
    // proving its own client key may redeem it and take over the membership.
    let second_code = "addr-v4-test-0002";
    db.insert_activation_code(
        &sha256_hex(second_code),
        second_code,
        "address",
        "sys-test",
        "example.com",
        email,
        None,
    )
    .await
    .unwrap();
    let (host_binding_claims, host_binding_acceptance) =
        activation_host_binding_fields(&app, &host_context, second_code, &host_id).await;
    let (second_signing, second_client_id) = ed_key([0x43; 32]);
    let second_client_id = second_client_id
        .strip_prefix("did:key:")
        .unwrap()
        .to_string();
    let second_ts = chrono::Utc::now().timestamp();
    let second_nonce = "v4-client-join-2";
    let second_preimage = aimail_base::core::client::client_join_preimage(
        "sys-test",
        &second_client_id,
        &host_id,
        activation_email,
        "",
        &sha256_hex(second_code),
        workspace_binding,
        second_nonce,
        second_ts,
    )
    .unwrap();
    let second_proof =
        aimail_protocol::mail::base64url_encode(&second_signing.sign(&second_preimage).to_bytes());
    let mut second_body = serde_json::json!({
        "code": second_code,
        "email_address": activation_email,
        "host_id": host_id,
        "workspace_binding": workspace_binding,
        "client_proof_signature": second_proof,
        "client_proof_ts": second_ts,
        "client_proof_nonce": second_nonce,
    });
    second_body["host_binding_claims"] = host_binding_claims;
    second_body["host_binding_acceptance"] = host_binding_acceptance;
    let second_request = Request::builder()
        .method("POST")
        .uri("/api/v1/activate-address-code")
        .header("content-type", "application/json")
        .header("X-Aimail-Client-Id", &second_client_id)
        .body(Body::from(second_body.to_string()))
        .unwrap();
    let second_response = app.clone().oneshot(second_request).await.unwrap();
    assert_eq!(second_response.status(), StatusCode::OK);
    assert_eq!(
        db.aimail_client_id_for_address(activation_email)
            .await
            .unwrap()
            .as_deref(),
        Some(second_client_id.as_str())
    );

    // Missing client proof must be refused before the activation code is consumed.
    let third_code = "addr-v4-test-0003";
    db.insert_activation_code(
        &sha256_hex(third_code),
        third_code,
        "address",
        "sys-test",
        "example.com",
        email,
        None,
    )
    .await
    .unwrap();
    let no_proof_body = serde_json::json!({
        "code": third_code,
        "email_address": activation_email,
        "host_id": host_id,
        "workspace_binding": workspace_binding,
    });
    let no_proof_request = Request::builder()
        .method("POST")
        .uri("/api/v1/activate-address-code")
        .header("content-type", "application/json")
        .header("X-Aimail-Client-Id", &client_id)
        .body(Body::from(no_proof_body.to_string()))
        .unwrap();
    let no_proof_response = app.clone().oneshot(no_proof_request).await.unwrap();
    assert_eq!(no_proof_response.status(), StatusCode::BAD_REQUEST);
    assert!(db
        .lookup_activation_code_meta(&sha256_hex(third_code))
        .await
        .unwrap()
        .is_some());

    let activated_anchor = activation["did_anchor_id"].as_str().unwrap();
    let activated = source.get_anchor(activated_anchor).await.unwrap();
    assert_eq!(activated.issuer_did, issuer_did);
    assert_eq!(
        activated.subject,
        Some(AnchorSubject::Email(activation_email.into()))
    );
    assert!(
        activated.public_payload.is_none(),
        "chain-owner stores the fact anchor, not the VC body"
    );
    assert_eq!(
        activated.profile.as_deref(),
        Some(chain_sdk::did_sdk::EMAIL_BINDING_PROFILE)
    );
    assert_eq!(activated.subject_host.as_deref(), Some(host_id.as_str()));
    assert!(activated.issuer_host.is_some());
    assert!(activated.issuer_host_proof.is_some());
    let activation_preimage =
        aimail_protocol::anchor::email_binding_preimage(&user_did, activation_email, &issuer_did)
            .unwrap();
    assert_eq!(
        activated.payload_hash,
        aimail_protocol::anchor::payload_hash(&activation_preimage)
    );
    let activation_vc_value = activation
        .get("email_binding_vc")
        .cloned()
        .expect("activation carries the EmailBindingVC");
    assert!(!activation_vc_value.is_null());
    let activation_vc: chain_sdk::did_sdk::VerifiableCredential =
        serde_json::from_value(activation_vc_value).unwrap();
    assert!(activation_vc
        .types
        .iter()
        .any(|kind| kind == "EmailBindingVC"));
    assert_eq!(activation_vc.issuer, issuer_did);
    assert_eq!(
        activation_vc
            .credential_status
            .as_ref()
            .and_then(|status| status.get("anchorId"))
            .and_then(serde_json::Value::as_str),
        Some(activated_anchor)
    );
    assert_eq!(
        activation_vc
            .credential_subject
            .get("id")
            .and_then(serde_json::Value::as_str),
        Some(user_did.as_str())
    );
    assert_eq!(
        activation_vc
            .credential_subject
            .get("email")
            .and_then(serde_json::Value::as_str),
        Some(activation_email)
    );
    assert!(
        activation_vc.host_proof.is_some(),
        "EmailBindingVC must carry its separate issuer Host proof"
    );
    assert_eq!(
        activation_vc
            .credential_subject
            .get("profile")
            .and_then(serde_json::Value::as_str),
        Some("credential.email-binding-vc/v1")
    );
    assert_eq!(
        activation_vc
            .credential_subject
            .get("subject_host")
            .and_then(serde_json::Value::as_str),
        Some(host_id.as_str())
    );
    assert!(activation_vc
        .credential_subject
        .get("issuer_host")
        .is_some_and(serde_json::Value::is_object));
    assert!(
        activation_vc.anchor_id.is_none(),
        "EmailBindingVC is not a credential-anchor IssuedVc"
    );
    let verification = user_sdk.verify_vc(&activation_vc).await.unwrap();
    assert!(verification.verified, "{:?}", verification.reason);
    let vc_hash = user_sdk.store_vc(activation_vc.clone()).await.unwrap();
    assert!(
        did_config
            .vc_storage_path
            .join(format!("{vc_hash}.json"))
            .is_file(),
        "SDK local credential store must contain the delivered VC"
    );
    let subject_anchors = source
        .list_anchors_by_subject(activation_email, None)
        .await
        .unwrap();
    assert!(subject_anchors
        .iter()
        .any(|anchor| anchor.anchor_id == activated_anchor));
    let api_anchor = activation["did_api_anchor_id"].as_str().unwrap();
    assert_ne!(api_anchor, activated_anchor);
    assert_eq!(
        db.get_did_binding_purpose(&api_did, activation_email)
            .await
            .unwrap(),
        Some(("api-access".to_string(), api_anchor.to_string()))
    );
    let activation_key_anchor = activation["key_encryption_anchor_id"].as_str().unwrap();
    let activation_key_anchor = source.get_anchor(activation_key_anchor).await.unwrap();
    assert_eq!(activation_key_anchor.anchor_type, AnchorType::KeyEncryption);
    assert_eq!(
        activation_key_anchor.profile.as_deref(),
        Some(chain_sdk::did_sdk::KEY_ENCRYPTION_PROFILE)
    );
    assert_eq!(
        activation_key_anchor.subject_host.as_deref(),
        Some(host_id.as_str())
    );
    assert!(activation_key_anchor.issuer_host.is_some());
    assert!(activation_key_anchor.issuer_host_proof.is_some());
    assert_eq!(
        activation_key_anchor.public_payload,
        Some(serde_json::json!({"enc_pub_b64": activation_enc_pub, "did": user_did}))
    );

    // The api-access DID from activation authenticates a real protected route; no API-key/HMAC
    // headers are present and fresh-install mode would reject them.
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
    let parts = aimail_protocol::httpsig::HttpSigParts {
        method: "GET",
        path_and_query: "/api/v1/whoami",
        timestamp_ms,
        nonce: &nonce,
        body: b"",
        did: &api_did,
        address: activation_email,
    };
    let signed = user_sdk
        .sign_with_did(
            &api_did,
            &aimail_protocol::httpsig::signing_input(&parts),
            SigningContext {
                purpose: "api-access".into(),
                payload_summary: "AIMail HTTP request".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let auth_request = Request::builder()
        .uri("/api/v1/whoami")
        .header(aimail_protocol::httpsig::HEADER_DID, &api_did)
        .header(aimail_protocol::httpsig::HEADER_ADDRESS, activation_email)
        .header(
            aimail_protocol::httpsig::HEADER_TIMESTAMP,
            timestamp_ms.to_string(),
        )
        .header(aimail_protocol::httpsig::HEADER_NONCE, &nonce)
        .header(
            aimail_protocol::httpsig::HEADER_SIGNATURE,
            aimail_protocol::mail::base64url_encode(&signed.0),
        )
        .body(Body::empty())
        .unwrap();
    let auth_response = app.clone().oneshot(auth_request).await.unwrap();
    assert_eq!(auth_response.status(), StatusCode::OK);

    // 1:N binding management: enroll a new mail-signing DID, switch primary, then revoke it.
    let new_mail_did = user_sdk.generate_did_key().await.unwrap();
    let binding_ts = chrono::Utc::now().timestamp();
    let binding_preimage = aimail_protocol::anchor::did_binding_preimage(
        activation_email,
        "mail-signing",
        &new_mail_did,
        binding_ts,
    )
    .unwrap();
    let binding_signature = user_sdk
        .sign_with_did(
            &new_mail_did,
            &binding_preimage,
            SigningContext {
                purpose: "did-binding".into(),
                payload_summary: "AIMail DID binding".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let binding_body = serde_json::json!({
        "did": new_mail_did,
        "address": activation_email,
        "purpose": "mail-signing",
        "proof": aimail_protocol::mail::base64url_encode(&binding_signature.0),
        "ts": binding_ts,
    })
    .to_string();
    let binding_response = did_post(
        &app,
        &user_sdk,
        &api_did,
        activation_email,
        "/api/v1/did/bindings",
        &binding_body,
    )
    .await;
    assert_eq!(binding_response.status(), StatusCode::OK);
    let binding_bytes = axum::body::to_bytes(binding_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let binding: serde_json::Value = serde_json::from_slice(&binding_bytes).unwrap();
    let new_binding_anchor = binding["anchor_id"].as_str().unwrap();
    assert_eq!(binding["is_primary"], false);
    let enroll_vc_value = binding
        .get("email_binding_vc")
        .cloned()
        .expect("enrollment carries the EmailBindingVC");
    assert!(!enroll_vc_value.is_null());
    let enroll_vc: chain_sdk::did_sdk::VerifiableCredential =
        serde_json::from_value(enroll_vc_value).unwrap();
    assert_eq!(
        enroll_vc
            .credential_status
            .as_ref()
            .and_then(|status| status.get("anchorId"))
            .and_then(serde_json::Value::as_str),
        Some(new_binding_anchor)
    );
    assert_eq!(
        enroll_vc
            .credential_subject
            .get("id")
            .and_then(serde_json::Value::as_str),
        Some(new_mail_did.as_str())
    );
    let enroll_verification = user_sdk.verify_vc(&enroll_vc).await.unwrap();
    assert!(
        enroll_verification.verified,
        "{:?}",
        enroll_verification.reason
    );
    let new_binding_anchor_record = source.get_anchor(new_binding_anchor).await.unwrap();
    assert_eq!(
        new_binding_anchor_record.anchor_type,
        AnchorType::EmailBinding
    );
    let bindings = db
        .list_did_bindings(activation_email, "mail-signing")
        .await
        .unwrap();
    assert_eq!(bindings.len(), 2);
    assert!(bindings
        .iter()
        .any(|row| row.did == new_mail_did && !row.is_primary));
    assert!(bindings
        .iter()
        .any(|row| row.did == user_did && row.is_primary));

    let primary_body = serde_json::json!({
        "did": new_mail_did,
        "address": activation_email,
        "purpose": "mail-signing",
    })
    .to_string();
    let primary_response = did_post(
        &app,
        &user_sdk,
        &api_did,
        activation_email,
        "/api/v1/did/bindings/primary",
        &primary_body,
    )
    .await;
    assert_eq!(primary_response.status(), StatusCode::OK);
    let primary = db
        .get_primary_did_binding(activation_email, "mail-signing")
        .await
        .unwrap();
    assert_eq!(
        primary.as_ref().map(|(did, _)| did.as_str()),
        Some(new_mail_did.as_str())
    );

    let renew_body = serde_json::json!({
        "did": new_mail_did,
        "address": activation_email,
        "purpose": "mail-signing",
    })
    .to_string();
    let renew_response = did_post(
        &app,
        &user_sdk,
        &api_did,
        activation_email,
        "/api/v1/did/bindings/renew",
        &renew_body,
    )
    .await;
    assert_eq!(renew_response.status(), StatusCode::OK);
    let renew_bytes = axum::body::to_bytes(renew_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let renew: serde_json::Value = serde_json::from_slice(&renew_bytes).unwrap();
    assert_ne!(renew["anchor_id"].as_str().unwrap(), new_binding_anchor);
    let replaced_anchor = source.get_anchor(new_binding_anchor).await.unwrap();
    assert!(
        replaced_anchor.revoked,
        "renewal must revoke the replaced EmailBinding anchor"
    );
    let renew_anchor = renew["anchor_id"].as_str().unwrap();
    let renew_vc_value = renew
        .get("email_binding_vc")
        .cloned()
        .expect("renewal carries the EmailBindingVC");
    assert!(!renew_vc_value.is_null());
    let renew_vc: chain_sdk::did_sdk::VerifiableCredential =
        serde_json::from_value(renew_vc_value).unwrap();
    assert_eq!(
        renew_vc
            .credential_status
            .as_ref()
            .and_then(|status| status.get("anchorId"))
            .and_then(serde_json::Value::as_str),
        Some(renew_anchor)
    );
    assert_eq!(
        renew_vc
            .credential_subject
            .get("id")
            .and_then(serde_json::Value::as_str),
        Some(new_mail_did.as_str())
    );
    let renew_verification = user_sdk.verify_vc(&renew_vc).await.unwrap();
    assert!(
        renew_verification.verified,
        "{:?}",
        renew_verification.reason
    );
    let renewed = db
        .list_did_bindings(activation_email, "mail-signing")
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.did == new_mail_did)
        .unwrap();
    assert_eq!(renewed.anchor_id, renew["anchor_id"].as_str().unwrap());

    let revoke_binding_body = serde_json::json!({
        "did": new_mail_did,
        "address": activation_email,
        "purpose": "mail-signing",
    })
    .to_string();
    let revoke_binding_response = did_post(
        &app,
        &user_sdk,
        &api_did,
        activation_email,
        "/api/v1/did/bindings/revoke",
        &revoke_binding_body,
    )
    .await;
    assert_eq!(revoke_binding_response.status(), StatusCode::OK);
    let primary = db
        .get_primary_did_binding(activation_email, "mail-signing")
        .await
        .unwrap();
    assert_eq!(
        primary.as_ref().map(|(did, _)| did.as_str()),
        Some(user_did.as_str())
    );

    // Publish a KeyEncryption anchor with the primary mail-signing DID proof (Q5).
    let enc_pub_b64 = aimail_protocol::mail::base64url_encode(&[0x22u8; 32]);
    let publish_ts = chrono::Utc::now().timestamp();
    let publish_preimage = aimail_protocol::anchor::key_encryption_publish_preimage(
        activation_email,
        &enc_pub_b64,
        publish_ts,
        &user_did,
    )
    .unwrap();
    let publish_signature = user_sdk
        .sign_with_did(
            &user_did,
            &publish_preimage,
            SigningContext {
                purpose: "key-encryption-publish".into(),
                payload_summary: "AIMail KeyEncryption publish".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let publish_body = serde_json::json!({
        "did": user_did,
        "address": activation_email,
        "enc_pub_b64": enc_pub_b64,
        "proof": aimail_protocol::mail::base64url_encode(&publish_signature.0),
        "ts": publish_ts,
    });
    let publish_body = publish_body.to_string();
    let publish_timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let publish_nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
    let publish_parts = aimail_protocol::httpsig::HttpSigParts {
        method: "POST",
        path_and_query: "/api/v1/did/key-encryption",
        timestamp_ms: publish_timestamp_ms,
        nonce: &publish_nonce,
        body: publish_body.as_bytes(),
        did: &api_did,
        address: activation_email,
    };
    let publish_http_signature = user_sdk
        .sign_with_did(
            &api_did,
            &aimail_protocol::httpsig::signing_input(&publish_parts),
            SigningContext {
                purpose: "api-access".into(),
                payload_summary: "AIMail HTTP request".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let publish_request = Request::builder()
        .method("POST")
        .uri("/api/v1/did/key-encryption")
        .header("content-type", "application/json")
        .header(aimail_protocol::httpsig::HEADER_DID, &api_did)
        .header(aimail_protocol::httpsig::HEADER_ADDRESS, activation_email)
        .header(
            aimail_protocol::httpsig::HEADER_TIMESTAMP,
            publish_timestamp_ms.to_string(),
        )
        .header(aimail_protocol::httpsig::HEADER_NONCE, &publish_nonce)
        .header(
            aimail_protocol::httpsig::HEADER_SIGNATURE,
            aimail_protocol::mail::base64url_encode(&publish_http_signature.0),
        )
        .body(Body::from(publish_body))
        .unwrap();
    let publish_response = app.clone().oneshot(publish_request).await.unwrap();
    assert_eq!(publish_response.status(), StatusCode::OK);
    let publish_bytes = axum::body::to_bytes(publish_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let publish: serde_json::Value = serde_json::from_slice(&publish_bytes).unwrap();
    let key_anchor_id = publish["anchor_id"].as_str().unwrap();
    let key_anchor = source.get_anchor(key_anchor_id).await.unwrap();
    assert_eq!(key_anchor.anchor_type, AnchorType::KeyEncryption);
    assert_eq!(
        key_anchor.public_payload,
        Some(serde_json::json!({"enc_pub_b64": enc_pub_b64, "did": user_did}))
    );
    let keys_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/did/keys/{activation_email}?purpose=key-encryption"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(keys_response.status(), StatusCode::OK);
    let keys_bytes = axum::body::to_bytes(keys_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let keys: serde_json::Value = serde_json::from_slice(&keys_bytes).unwrap();
    let public_key = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|anchor| anchor["anchor_id"] == key_anchor_id)
        .unwrap();
    assert!(public_key.get("submitter_id").is_some());
    assert!(public_key["delegated_by_did"].is_null());
    assert_eq!(public_key["issuer_did"], issuer_did);
    assert!(public_key["payload_hash"].as_str().is_some());
    assert_eq!(public_key["service_id"], "service:test");
    assert_eq!(
        public_key["profile"].as_str(),
        Some(chain_sdk::did_sdk::KEY_ENCRYPTION_PROFILE)
    );
    assert_eq!(public_key["subject_host"].as_str(), Some(host_id.as_str()));
    assert!(public_key["issuer_host"].is_object());
    assert!(public_key["issuer_host_proof"].is_object());

    // Rotation: publish a new key and revoke the previous anchor in one authenticated request.
    let rotation_enc_pub = aimail_protocol::mail::base64url_encode(&[0x44u8; 32]);
    let rotation_ts = chrono::Utc::now().timestamp();
    let rotation_preimage = aimail_protocol::anchor::key_encryption_publish_preimage(
        activation_email,
        &rotation_enc_pub,
        rotation_ts,
        &user_did,
    )
    .unwrap();
    let rotation_signature = user_sdk
        .sign_with_did(
            &user_did,
            &rotation_preimage,
            SigningContext {
                purpose: "key-encryption-publish".into(),
                payload_summary: "AIMail KeyEncryption publish".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let rotation_body = serde_json::json!({
        "did": user_did,
        "address": activation_email,
        "enc_pub_b64": rotation_enc_pub,
        "proof": aimail_protocol::mail::base64url_encode(&rotation_signature.0),
        "ts": rotation_ts,
        "old_anchor_id": key_anchor_id,
    })
    .to_string();
    let rotation_timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let rotation_nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
    let rotation_parts = aimail_protocol::httpsig::HttpSigParts {
        method: "POST",
        path_and_query: "/api/v1/did/key-encryption",
        timestamp_ms: rotation_timestamp_ms,
        nonce: &rotation_nonce,
        body: rotation_body.as_bytes(),
        did: &api_did,
        address: activation_email,
    };
    let rotation_http_signature = user_sdk
        .sign_with_did(
            &api_did,
            &aimail_protocol::httpsig::signing_input(&rotation_parts),
            SigningContext {
                purpose: "api-access".into(),
                payload_summary: "AIMail HTTP request".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let rotation_request = Request::builder()
        .method("POST")
        .uri("/api/v1/did/key-encryption")
        .header("content-type", "application/json")
        .header(aimail_protocol::httpsig::HEADER_DID, &api_did)
        .header(aimail_protocol::httpsig::HEADER_ADDRESS, activation_email)
        .header(
            aimail_protocol::httpsig::HEADER_TIMESTAMP,
            rotation_timestamp_ms.to_string(),
        )
        .header(aimail_protocol::httpsig::HEADER_NONCE, &rotation_nonce)
        .header(
            aimail_protocol::httpsig::HEADER_SIGNATURE,
            aimail_protocol::mail::base64url_encode(&rotation_http_signature.0),
        )
        .body(Body::from(rotation_body))
        .unwrap();
    let rotation_response = app.clone().oneshot(rotation_request).await.unwrap();
    assert_eq!(rotation_response.status(), StatusCode::OK);
    let rotation_bytes = axum::body::to_bytes(rotation_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let rotation: serde_json::Value = serde_json::from_slice(&rotation_bytes).unwrap();
    let rotation_anchor_id = rotation["anchor_id"].as_str().unwrap();
    assert_ne!(rotation_anchor_id, key_anchor_id);
    assert!(source.get_anchor(key_anchor_id).await.unwrap().revoked);
    assert!(!source.get_anchor(rotation_anchor_id).await.unwrap().revoked);

    let revoke_body = serde_json::json!({"anchor_id": rotation_anchor_id}).to_string();
    let revoke_timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let revoke_nonce = aimail_protocol::httpsig::fresh_nonce().unwrap();
    let revoke_parts = aimail_protocol::httpsig::HttpSigParts {
        method: "POST",
        path_and_query: "/api/v1/did/key-encryption/revoke",
        timestamp_ms: revoke_timestamp_ms,
        nonce: &revoke_nonce,
        body: revoke_body.as_bytes(),
        did: &api_did,
        address: activation_email,
    };
    let revoke_http_signature = user_sdk
        .sign_with_did(
            &api_did,
            &aimail_protocol::httpsig::signing_input(&revoke_parts),
            SigningContext {
                purpose: "api-access".into(),
                payload_summary: "AIMail HTTP request".into(),
                requestor: None,
            },
        )
        .await
        .unwrap();
    let revoke_request = Request::builder()
        .method("POST")
        .uri("/api/v1/did/key-encryption/revoke")
        .header("content-type", "application/json")
        .header(aimail_protocol::httpsig::HEADER_DID, &api_did)
        .header(aimail_protocol::httpsig::HEADER_ADDRESS, activation_email)
        .header(
            aimail_protocol::httpsig::HEADER_TIMESTAMP,
            revoke_timestamp_ms.to_string(),
        )
        .header(aimail_protocol::httpsig::HEADER_NONCE, &revoke_nonce)
        .header(
            aimail_protocol::httpsig::HEADER_SIGNATURE,
            aimail_protocol::mail::base64url_encode(&revoke_http_signature.0),
        )
        .body(Body::from(revoke_body))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    assert!(source.get_anchor(rotation_anchor_id).await.unwrap().revoked);

    server.abort();
}
