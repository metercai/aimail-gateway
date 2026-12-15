//! V4 probe: user did-sdk key → gateway chain-sdk anchor client → real chain-owner service.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use aimail_base::core::anchor::from_config;
use aimail_base::core::config::ChainAnchorConfig;
use aimail_base::base::strategy::{BaseRouterHook, BaseSystemStore};
use aimail_base::core::api::dedup::SendDeduper;
use aimail_base::core::api::auth::sha256_hex;
use aimail_base::core::api::http::create_router;
use aimail_base::core::api::monitor::Metrics;
use aimail_base::core::api::types::{HttpState, SingleSlotLock};
use aimail_base::core::config::Config;
use aimail_protocol::mail::bind_proof_preimage;
use aimail_base::core::email::factory::MailFactories;
use aimail_base::core::strategy::{ExtensionProviders, RouterHook};
use aimail_base::core::storage::Database;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use centralized_chain_service::{AppState, GenesisParticipant, ServiceConfig, router};
use chain_sdk::keyvault_core::{FileKeystore, KeyAlgorithm, KeyNamespace, KeyVault};
use chain_sdk::{
    AnchorCreateOptions, AnchorSubject, AnchorType, BusinessType, ChainRole,
    did_sdk::{
        DidSdkConfig, SigningContext, build_did_sdk_with_vault,
        keyvault_core::{MemoryKeystore, crypto::encode_did_key},
    },
};
use secrecy::SecretString;
use tower::ServiceExt as _;

fn ed_key(seed: [u8; 32]) -> (chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey, String) {
    let signing = chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(&seed);
    let did = encode_did_key(&signing.verifying_key().to_bytes());
    (signing, did)
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_key_to_gateway_client_to_real_chain_owner_smoke() {
    let dir = tempfile::tempdir().unwrap();
    let password = "chain-owner-v4-password";
    let password_file = dir.path().join("keyvault.password");
    std::fs::write(&password_file, password).unwrap();

    let keys_path = dir.path().join("gateway-keys");
    let keystore =
        FileKeystore::new(keys_path.clone(), SecretString::from(password.to_string())).unwrap();
    let operator = futures_executor::block_on(keystore.generate(
        KeyNamespace::ChainAccount,
        KeyAlgorithm::Sr25519,
    ))
    .unwrap();
    let participant_did = futures_executor::block_on(
        keystore.generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519),
    )
    .unwrap();
    let operator_local = operator.0.strip_prefix("chain-account/").unwrap().to_string();

    // User-side did-sdk key (the sender identity).
    let did_config = DidSdkConfig {
        vc_storage_path: dir.path().join("user-vc"),
        resolved_password: Some(SecretString::from("vc-password".to_string())),
        ..Default::default()
    };
    let user_sdk = build_did_sdk_with_vault(
        &did_config,
        Arc::new(MemoryKeystore::new()),
    )
    .unwrap();
    let user_did = user_sdk.generate_did_key().unwrap();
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
            controller_did: "did:web:gw.example.com".into(),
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
        controller_did: "did:web:gw.example.com".into(),
        key_vault_scheme: "file-keystore".into(),
        key_vault_path: keys_path,
        password_env: "AIMAILGW_V4_TEST_UNSET".into(),
        password_file,
        allow_auto_generate_password: false,
        operator_key: operator.0.clone(),
        participant_did_key: participant_did.0.clone(),
        vc_storage_path: dir.path().join("gateway-vc"),
        attestation_trust_root: Some(trust_root),
    };
    let source = from_config(&gateway_config)
        .unwrap()
        .expect("gateway anchor client");

    let email = "alice@example.com";
    let binding =
        aimail_protocol::anchor::email_binding_preimage(&user_did, email, "did:web:gw.example.com")
            .unwrap();
    let payload_hash = aimail_protocol::anchor::payload_hash(&binding);
    let anchor_id = source
        .create_anchor(
            AnchorType::EmailBinding,
            &payload_hash,
            0,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Email(email.into())),
                public_payload: None,
            },
        )
        .await
        .unwrap();
    let record = source.get_anchor(&anchor_id).await.unwrap();
    assert_eq!(record.anchor_id, anchor_id);
    assert_eq!(record.issuer_did, "did:web:gw.example.com");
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
    let db = Arc::new(
        Database::open(gateway_dir.join("aimail.db"), 4, None).unwrap(),
    );
    let (trigger_tx, _trigger_rx) = tokio::sync::mpsc::channel(8);
    let mut config = Config::default();
    config.storage.path = gateway_dir.clone();
    config.m3.fresh_install = true;
    let state = HttpState {
        factories: MailFactories::new(
            db.clone(),
            &gateway_dir,
            Arc::new(BaseSystemStore),
        ),
        metrics: Arc::new(Metrics::new()),
        config,
        trigger_tx,
        extensions: Arc::new(ExtensionProviders::base()),
        dns_resolver: None,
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
    let app = create_router(state.clone(), hook, None, None, None, None);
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
    assert!(db.get_did_anchor(&anchor_id).await.unwrap().is_none());

    // Fresh HTTP activation: the DID proof is signed through did-sdk and the new anchor must
    // land in chain-owner, not in the gateway's M2 did_anchors table.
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
    let proof_ts = chrono::Utc::now().timestamp();
    let api_did = user_sdk.generate_did_key().unwrap();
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
    let activation_body = serde_json::json!({
        "code": activation_code,
        "email_address": activation_email,
        "did": user_did,
        "proof_signature": aimail_protocol::mail::base64url_encode(&proof_signature.0),
        "proof_ts": proof_ts,
        "did_api": api_did,
        "api_proof_signature": aimail_protocol::mail::base64url_encode(&api_signature.0),
        "api_proof_ts": proof_ts,
    });
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/activate-address-code")
        .header("content-type", "application/json")
        .body(Body::from(activation_body.to_string()))
        .unwrap();
    let activation_response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(activation_response.status(), StatusCode::OK);
    let activation_bytes = axum::body::to_bytes(activation_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let activation: serde_json::Value = serde_json::from_slice(&activation_bytes).unwrap();
    let activated_anchor = activation["did_anchor_id"].as_str().unwrap();
    let activated = source.get_anchor(activated_anchor).await.unwrap();
    assert_eq!(activated.issuer_did, "did:web:gw.example.com");
    assert_eq!(activated.subject, Some(AnchorSubject::Email(activation_email.into())));
    assert!(db.get_did_anchor(activated_anchor).await.unwrap().is_none());
    let api_anchor = activation["did_api_anchor_id"].as_str().unwrap();
    assert_ne!(api_anchor, activated_anchor);
    assert_eq!(
        db.get_did_binding_purpose(&api_did, &activation_email)
            .await
            .unwrap(),
        Some(("api-access".to_string(), api_anchor.to_string()))
    );
    assert!(db.get_did_anchor(api_anchor).await.unwrap().is_none());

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
        .header(aimail_protocol::httpsig::HEADER_TIMESTAMP, timestamp_ms.to_string())
        .header(aimail_protocol::httpsig::HEADER_NONCE, &nonce)
        .header(
            aimail_protocol::httpsig::HEADER_SIGNATURE,
            aimail_protocol::mail::base64url_encode(&signed.0),
        )
        .body(Body::empty())
        .unwrap();
    let auth_response = app.clone().oneshot(auth_request).await.unwrap();
    assert_eq!(auth_response.status(), StatusCode::OK);

    server.abort();
}
