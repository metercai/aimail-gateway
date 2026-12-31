//! Gateway address-migration reissue (`address-migration-policy@v1`).
//!
//! The Gateway is the address authority, not the Person Provider. This module
//! accepts a did-sdk `PersonHostMigrationGrant` and automatically reissues only
//! the host-bound address artifacts while a still-valid old AddressHostBinding
//! and EmailBinding anchor exist. A lost/expired old binding falls back to the
//! ordinary external-binding challenge (never an implicit reissue).
//!
//! The flow is two-phase because the new Host has to accept the exact
//! AddressHostBinding claims with its HostKey:
//!   1. a verified request without `new_host_acceptance` returns
//!      `pending_new_host_acceptance` and the exact claims;
//!   2. the same request with the new Host's acceptance commits the revocation
//!      of the old AddressHostBinding, issues the new AddressHostBinding, and
//!      reissues the EmailBindingVC against the preserved anchor.
//!
//! The old Person authority signature and the Provider-attested
//! `recovery_authority` path are both verified by did-sdk; the Gateway never
//! self-signs the authorization and never treats the new Host as its own
//! authority.

use super::*;
use crate::core::anchor::{verify_email_binding_anchor, AnchorVerifyError};
use crate::core::binding_vc::EmailBindingMigrationRequest;
use crate::core::person_trust::verify_person_credential_for_migration;
use crate::core::storage::{
    AddressHostBindingRecord, ExternalAddressBindingRecord, ExternalAddressMigrationCommit,
    ExternalAddressMigrationRecord,
};
use did_sdk::migration::{MigrationGrantAction, MigrationGrantError, PersonHostMigrationGrant};

/// Versioned issuer-side migration policy id (reported in every result).
pub const ADDRESS_MIGRATION_POLICY_ID: &str = "address-migration-policy";
/// Version of the Gateway address-migration policy implemented here.
pub const ADDRESS_MIGRATION_POLICY_VERSION: u64 = 1;
/// Human-readable policy tag for logs/App audit.
pub const ADDRESS_MIGRATION_POLICY_LABEL: &str = "address-migration-policy@v1";
/// Public route implemented by [`address_migration_reissue`].
pub const ADDRESS_MIGRATION_REISSUE_PATH: &str =
    "/api/v1/public/external-bindings/address-migration-reissue";

/// A request to reissue one external address after a Host migration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressMigrationReissueRequest {
    /// did-sdk PersonHostMigrationGrant with at least `address_reissue` scope.
    pub grant: PersonHostMigrationGrant,
    /// The old address binding that is being migrated.
    pub old_address_refs: AddressMigrationOldAddressRefs,
    /// Old Provider-issued PersonIdentityCredential, required only for the
    /// Provider-attested recovery_authority signature path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_person_identity_credential: Option<did_sdk::person::PersonIdentityCredential>,
    /// New Host acceptance of the exact AddressHostBinding claims. Omit on the
    /// first call to receive the claims offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_host_acceptance: Option<HostExecutionProof>,
}

/// Old binding identifiers supplied by the caller and checked against the DB.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressMigrationOldAddressRefs {
    /// Canonical external email address.
    pub email: String,
    /// Current old AddressHostBinding hash.
    pub address_host_binding_hash: String,
    /// Active host-independent EmailBinding anchor id.
    pub email_binding_anchor_id: String,
}

/// Input facts evaluated by `address-migration-policy@v1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AddressMigrationEligibility {
    /// Old external binding row is active and unexpired.
    pub old_external_active: bool,
    /// Old AddressHostBinding is active, unexpired and claims-consistent.
    pub old_address_host_binding_active: bool,
    /// Old EmailBinding anchor is still active and consistent with the record.
    pub old_email_binding_anchor_active: bool,
    /// Old EmailBindingVC matches the anchor, old Host, email and signing DID.
    pub old_email_binding_vc_valid: bool,
    /// The old evidence still leaves a positive validity window.
    pub old_binding_has_remaining_validity: bool,
}

/// Decision of the versioned address-migration policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressMigrationPolicyDecision {
    /// All old evidence is valid; reissue without a new mail challenge.
    Auto,
    /// Fall back to the regular external-binding flow with this reason.
    NeedsUser {
        /// Stable machine-readable fallback reason.
        reason: &'static str,
    },
}

/// Evaluate `address-migration-policy@v1` from already-verified facts.
///
/// This is intentionally a pure function: the caller verifies the grant and
/// anchor cryptographically and binds the stored VC fields to that anchor,
/// then this policy records the versioned allow/deny decision. Future versions
/// can change the auto/needs_user split without changing the evidence checks.
#[must_use]
pub fn evaluate_address_migration_policy_v1(
    facts: &AddressMigrationEligibility,
) -> AddressMigrationPolicyDecision {
    if !facts.old_external_active {
        return AddressMigrationPolicyDecision::NeedsUser {
            reason: "old_external_binding_not_active",
        };
    }
    if !facts.old_address_host_binding_active {
        return AddressMigrationPolicyDecision::NeedsUser {
            reason: "old_address_host_binding_not_active",
        };
    }
    if !facts.old_email_binding_anchor_active {
        return AddressMigrationPolicyDecision::NeedsUser {
            reason: "old_email_binding_anchor_not_active",
        };
    }
    if !facts.old_email_binding_vc_valid {
        return AddressMigrationPolicyDecision::NeedsUser {
            reason: "old_email_binding_vc_invalid",
        };
    }
    if !facts.old_binding_has_remaining_validity {
        return AddressMigrationPolicyDecision::NeedsUser {
            reason: "old_binding_expired",
        };
    }
    AddressMigrationPolicyDecision::Auto
}

fn migration_grant_error(error: MigrationGrantError) -> ApiError {
    use MigrationGrantError::{
        Expired, InvalidField, InvalidSignature, MissingSignature, NotYetValid,
        RecoveryAuthorityMissing, UnsupportedProfile,
    };
    match error {
        Expired { .. } => api_error(
            StatusCode::GONE,
            "migration_grant_expired",
            error.to_string(),
        ),
        NotYetValid { .. } => api_error(
            StatusCode::FORBIDDEN,
            "migration_grant_not_yet_valid",
            error.to_string(),
        ),
        RecoveryAuthorityMissing => api_error(
            StatusCode::FORBIDDEN,
            "migration_recovery_authority_missing",
            error.to_string(),
        ),
        InvalidSignature(_) | MissingSignature(_) => api_error(
            StatusCode::FORBIDDEN,
            "migration_grant_invalid",
            error.to_string(),
        ),
        InvalidField { .. } | UnsupportedProfile(_) => api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_migration_grant",
            error.to_string(),
        ),
    }
}

fn needs_user_response(
    reason: &'static str,
    grant: &PersonHostMigrationGrant,
    email: &str,
) -> serde_json::Value {
    serde_json::json!({
        "status": "needs_user",
        "policy_id": ADDRESS_MIGRATION_POLICY_ID,
        "policy_version": ADDRESS_MIGRATION_POLICY_VERSION,
        "policy": ADDRESS_MIGRATION_POLICY_LABEL,
        "migration_id": grant.migration_id,
        "person_id": grant.person_id,
        "email": email,
        "fallback": "external_binding",
        "reason": reason,
        "next": "run the regular external-binding flow (email verification ticket, application, mail header secret, host acceptance)",
    })
}

fn validate_old_email_binding_vc(
    vc_json: Option<&str>,
    old: &ExternalAddressBindingRecord,
    anchor: &chain_sdk::AnchorRecord,
    authority: &HostAuthority,
) -> bool {
    let Some(vc_json) = vc_json else {
        return false;
    };
    let Ok(vc) = serde_json::from_str::<chain_sdk::did_sdk::VerifiableCredential>(vc_json) else {
        return false;
    };
    if !vc.types.iter().any(|kind| kind == "EmailBindingVC")
        || vc.types.last().map(String::as_str) != Some("EmailBindingVC")
        || vc.issuer != anchor.issuer_did
    {
        return false;
    }
    let Some(subject) = vc.credential_subject.as_object() else {
        return false;
    };
    let holder = subject
        .get("id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| subject.get("did").and_then(serde_json::Value::as_str));
    if holder != Some(old.mail_signing_did.as_str())
        || subject.get("email").and_then(serde_json::Value::as_str)
            != Some(old.email_address.as_str())
        || subject
            .get("subject_host")
            .and_then(serde_json::Value::as_str)
            != Some(old.host_id.as_str())
        || subject.get("profile").and_then(serde_json::Value::as_str)
            != Some("credential.email-binding-vc/v1")
    {
        return false;
    }
    if let Some(issuer_host) = subject.get("issuer_host") {
        let Ok(value) = serde_json::from_value::<HostRef>(issuer_host.clone()) else {
            return false;
        };
        if value != authority.host_ref() {
            return false;
        }
    }
    let anchor_status = vc
        .credential_status
        .as_ref()
        .and_then(|status| status.get("anchorId"))
        .and_then(serde_json::Value::as_str);
    anchor_status == Some(old.email_binding_anchor_id.as_str())
}

fn old_address_host_binding_matches(
    binding: &AddressHostBindingRecord,
    old: &ExternalAddressBindingRecord,
    authority: &HostAuthority,
    now: u64,
) -> bool {
    if binding.state != "active"
        || binding.email_address != old.email_address
        || binding.host_id != old.host_id
        || binding.binding_hash != old.address_host_binding_hash
        || binding.valid_until.is_none_or(|until| until <= now as i64)
    {
        return false;
    }
    let Ok(claims) = serde_json::from_str::<HostBindingClaims>(&binding.claims_json) else {
        return false;
    };
    let issuer_matches = authority
        .address_issuer_did()
        .is_some_and(|issuer| binding.issuer_did == issuer);
    issuer_matches
        && claims.validate().is_ok()
        && claims.issuer == binding.issuer_did
        && claims.subject_kind == "address"
        && claims.subject_id == old.email_address
        && claims.host_id == old.host_id
        && claims.initial_host_key_binding_hash == old.host_key_binding_hash
        && claims.issuer_host == authority.host_ref()
        && claims.valid_until == binding.valid_until.map(|until| until as u64)
        && claims.valid_until.is_some_and(|until| until > now)
        && claims.valid_from <= now
}

fn old_anchor_matches(
    anchor: &chain_sdk::AnchorRecord,
    old: &ExternalAddressBindingRecord,
    now: u64,
) -> bool {
    anchor.subject_host.as_deref() == Some(old.host_id.as_str())
        && anchor.valid_until > now
        && old.valid_until <= anchor.valid_until as i64
        && anchor
            .public_payload
            .as_ref()
            .and_then(|payload| payload.get("keyAgreementPublicKey"))
            .and_then(serde_json::Value::as_str)
            == Some(old.key_agreement_public_key.as_str())
        && anchor
            .subject
            .as_ref()
            .is_some_and(|subject| matches!(subject, AnchorSubject::Email(email) if email.eq_ignore_ascii_case(&old.email_address)))
}

fn new_binding_valid_until(
    old: &ExternalAddressBindingRecord,
    old_binding: &AddressHostBindingRecord,
    anchor: &chain_sdk::AnchorRecord,
) -> i64 {
    old.valid_until
        .min(old_binding.valid_until.unwrap_or(old.valid_until))
        .min(if anchor.valid_until == 0 {
            i64::MAX
        } else {
            anchor.valid_until as i64
        })
}

fn migration_claims(
    authority: &HostAuthority,
    grant: &PersonHostMigrationGrant,
    old: &ExternalAddressBindingRecord,
    valid_until: u64,
) -> Result<HostBindingClaims, ApiError> {
    let issuer = authority.address_issuer_did().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Service issuer is unavailable",
        )
    })?;
    let claims = HostBindingClaims {
        issuer: issuer.to_string(),
        subject_kind: "address".into(),
        subject_id: old.email_address.clone(),
        host_id: grant.new_host.host_id.clone(),
        role: None,
        scope: None,
        workspace: None,
        valid_from: grant.issued_at,
        valid_until: Some(valid_until),
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: grant.new_host.host_key_binding_hash.clone(),
        issuer_host: authority.host_ref(),
    };
    claims.validate().map_err(map_host_binding_error)?;
    if claims.issuer_host != authority.host_ref()
        || claims.subject_kind != "address"
        || claims.subject_id != old.email_address
        || claims.host_id != grant.new_host.host_id
        || claims.initial_host_key_binding_hash != grant.new_host.host_key_binding_hash
        || claims.valid_from > now_secs()
        || claims.valid_until.is_none_or(|until| until <= now_secs())
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_address_host_binding",
            "migration AddressHostBinding claims do not match the Gateway Address-authority policy",
        ));
    }
    Ok(claims)
}

async fn select_migration_claims(
    db: &crate::core::storage::Database,
    authority: &HostAuthority,
    grant: &PersonHostMigrationGrant,
    old: &ExternalAddressBindingRecord,
    valid_until: u64,
) -> Result<HostBindingClaims, ApiError> {
    for offset in 0..600u64 {
        let mut claims = migration_claims(authority, grant, old, valid_until)?;
        claims.valid_from = grant.issued_at.saturating_sub(offset);
        if claims.valid_from > now_secs() {
            continue;
        }
        let hash = claims.binding_hash().map_err(map_host_binding_error)?;
        if db
            .get_address_host_binding(&hash)
            .await
            .map_err(db_error)?
            .is_none()
        {
            return Ok(claims);
        }
    }
    Err(api_error(
        StatusCode::CONFLICT,
        "address_migration_binding_offer_exhausted",
        "could not allocate a fresh AddressHostBinding claims hash",
    ))
}

fn validate_old_address_host_binding_owner(
    old: &ExternalAddressBindingRecord,
    grant: &PersonHostMigrationGrant,
) -> Result<(), ApiError> {
    let person_id = grant.person_id.as_str();
    if old.person_id != person_id
        || old.person_authority != grant.old_host.person_authority
        || old.host_id != grant.old_host.host_id
        || old.host_key_binding_hash != grant.old_host.host_key_binding_hash
    {
        return Err(api_error(
            StatusCode::CONFLICT,
            "migration_old_host_mismatch",
            "old address binding does not belong to the grant's old Person/Host/authority",
        ));
    }
    Ok(())
}

/// `POST /api/v1/public/external-bindings/address-migration-reissue`
pub async fn address_migration_reissue(
    State(state): State<HttpState>,
    Json(request): Json<AddressMigrationReissueRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_enabled(&state)?;
    let client = anchor_source(&state)?;
    let authority = address_authority(&state)?;
    let policy = person_policy(&state)?;
    let db = &state.factories.email.env_factory.db;
    let now = now_secs();

    let grant = &request.grant;
    grant.validate_structure().map_err(migration_grant_error)?;
    if !grant.scope.contains(&MigrationGrantAction::AddressReissue) {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "migration_scope_missing_address_reissue",
            "PersonHostMigrationGrant.scope does not include address_reissue",
        ));
    }

    // The recovery_authority path is bound to a still-active Provider-signed
    // PersonIdentityCredential; the credential is never required for the
    // old-Person-authority online path.
    let recovery_authority = if grant.signatures.recovery_authority.is_some() {
        let credential = request
            .old_person_identity_credential
            .as_ref()
            .ok_or_else(|| {
                api_error(
                    StatusCode::FORBIDDEN,
                    "migration_recovery_credential_required",
                    "a recovery_authority grant must include the old PersonIdentityCredential",
                )
            })?;
        let verified =
            verify_person_credential_for_migration(client.as_ref(), &policy, credential, now)
                .await
                .map_err(map_person_trust_error)?;
        if verified.person_id != grant.person_id.as_str()
            || verified.person_authority != grant.old_host.person_authority
            || verified.host_id != grant.old_host.host_id
        {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "migration_recovery_credential_mismatch",
                "old PersonIdentityCredential does not match the grant's Person/old Host/authority",
            ));
        }
        let Some(recovery_authority) = verified.recovery_authority else {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "migration_recovery_authority_missing",
                "old PersonIdentityCredential has no Provider-attested recovery_authority claim",
            ));
        };
        Some(recovery_authority)
    } else {
        None
    };
    grant
        .verify_active(now, recovery_authority.as_deref())
        .map_err(migration_grant_error)?;

    let email = normalize_email(&request.old_address_refs.email)?;
    if !valid_binding_hash(&request.old_address_refs.address_host_binding_hash)
        || request
            .old_address_refs
            .email_binding_anchor_id
            .trim()
            .is_empty()
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_old_address_refs",
            "old address refs must carry an AddressHostBinding hash and EmailBinding anchor id",
        ));
    }
    let digest = grant
        .new_host_binding_digest()
        .map_err(migration_grant_error)?;

    // Idempotent retry: same migration_id + same address returns the stored
    // result only when the target new Host and old refs are identical.
    if let Some(existing) = db
        .get_address_migration_record(&grant.migration_id, &email)
        .await
        .map_err(db_error)?
    {
        let same = existing.grant_digest == digest
            && existing.person_id == grant.person_id.as_str()
            && existing.old_host_id == grant.old_host.host_id
            && existing.old_host_key_binding_hash == grant.old_host.host_key_binding_hash
            && existing.old_person_authority == grant.old_host.person_authority
            && existing.old_address_host_binding_hash
                == request.old_address_refs.address_host_binding_hash
            && existing.old_email_binding_anchor_id
                == request.old_address_refs.email_binding_anchor_id
            && existing.new_host_id == grant.new_host.host_id
            && existing.new_host_key_binding_hash == grant.new_host.host_key_binding_hash
            && existing.new_person_authority == grant.new_host.person_authority
            && existing.new_host_identity_anchor_id == grant.new_host.host_identity_anchor_id;
        if !same {
            return Err(api_error(
                StatusCode::CONFLICT,
                "address_migration_replay_conflict",
                "migration_id is already bound to a different address/new Host tuple",
            ));
        }
        let result: serde_json::Value =
            serde_json::from_str(&existing.result_json).map_err(|error| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "address_migration_result_corrupt",
                    error.to_string(),
                )
            })?;
        return Ok(Json(result));
    }

    let old_row = db
        .get_external_address_binding(&email)
        .await
        .map_err(db_error)?;
    let mut facts = AddressMigrationEligibility::default();
    let mut old_evidence: Option<(
        ExternalAddressBindingRecord,
        AddressHostBindingRecord,
        chain_sdk::AnchorRecord,
    )> = None;

    if let Some(old) = old_row.as_ref() {
        facts.old_external_active = old.state == "active" && old.valid_until > now as i64;
        if facts.old_external_active {
            if old.address_host_binding_hash != request.old_address_refs.address_host_binding_hash
                || old.email_binding_anchor_id != request.old_address_refs.email_binding_anchor_id
            {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "address_migration_old_address_refs_stale",
                    "old address refs do not match the current active address binding",
                ));
            }
            validate_old_address_host_binding_owner(old, grant)?;

            let old_binding = db
                .get_address_host_binding(&old.address_host_binding_hash)
                .await
                .map_err(db_error)?;
            if let Some(old_binding) = old_binding.as_ref() {
                facts.old_address_host_binding_active =
                    old_address_host_binding_matches(old_binding, old, &authority, now);
            }

            match verify_email_binding_anchor(
                client.as_ref(),
                &old.email_binding_anchor_id,
                &old.mail_signing_did,
                &email,
                now,
            )
            .await
            {
                Ok(anchor) => {
                    let anchor_consistent = anchor.issuer_did == client.participant_did()
                        && client.service_id().is_none_or(|service_id| {
                            anchor.service_id.as_deref() == Some(service_id)
                        })
                        && anchor.issuer_host.as_ref() == Some(&authority.host_ref())
                        && old_anchor_matches(&anchor, old, now);
                    facts.old_email_binding_anchor_active = anchor_consistent;
                    facts.old_email_binding_vc_valid = anchor_consistent
                        && validate_old_email_binding_vc(
                            old.email_binding_vc_json.as_deref(),
                            old,
                            &anchor,
                            &authority,
                        );
                    if let Some(old_binding) = old_binding {
                        let until = new_binding_valid_until(old, &old_binding, &anchor);
                        facts.old_binding_has_remaining_validity = until > now as i64;
                        old_evidence = Some((old.clone(), old_binding, anchor));
                    }
                }
                Err(error) => {
                    if matches!(
                        error,
                        AnchorVerifyError::Fetch(
                            ChainSdkError::ChainUnavailable(_) | ChainSdkError::NetworkError(_)
                        )
                    ) {
                        return Err(api_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "migration_old_anchor_unavailable",
                            error.to_string(),
                        ));
                    }
                    // Revoked/expired/invalid old anchor is a policy fallback,
                    // not an authorization failure.
                }
            }
        }
    }

    match evaluate_address_migration_policy_v1(&facts) {
        AddressMigrationPolicyDecision::Auto => {}
        AddressMigrationPolicyDecision::NeedsUser { reason } => {
            return Ok(Json(needs_user_response(reason, grant, &email)));
        }
    }
    let Some((old, old_binding, anchor)) = old_evidence else {
        return Ok(Json(needs_user_response(
            "old_binding_evidence_unavailable",
            grant,
            &email,
        )));
    };

    let valid_until_i64 = new_binding_valid_until(&old, &old_binding, &anchor);
    let valid_until = u64::try_from(valid_until_i64).map_err(|_| {
        api_error(
            StatusCode::CONFLICT,
            "old_binding_expired",
            "old binding validity cannot be represented",
        )
    })?;
    let claims = select_migration_claims(db, &authority, grant, &old, valid_until).await?;
    let claims_hash = claims.binding_hash().map_err(map_host_binding_error)?;
    let claims_input = claims.signing_input().map_err(map_host_binding_error)?;

    let Some(acceptance) = request.new_host_acceptance.as_ref() else {
        return Ok(Json(serde_json::json!({
            "status": "pending_new_host_acceptance",
            "policy_id": ADDRESS_MIGRATION_POLICY_ID,
            "policy_version": ADDRESS_MIGRATION_POLICY_VERSION,
            "policy": ADDRESS_MIGRATION_POLICY_LABEL,
            "migration_id": grant.migration_id,
            "person_id": grant.person_id,
            "email": email,
            "new_host_id": grant.new_host.host_id,
            "new_host_key_binding_hash": grant.new_host.host_key_binding_hash,
            "address_host_binding_claims": claims,
            "address_host_binding_hash": claims_hash,
            "next": "sign HostBindingClaims.signing_input() with the new Host key (host.principal-binding.accept) and retry with new_host_acceptance",
        })));
    };

    if acceptance.purpose != HOST_BINDING_ACCEPT_PURPOSE
        || acceptance.host_id != grant.new_host.host_id
        || acceptance.host_key_binding_hash != grant.new_host.host_key_binding_hash
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "migration_new_host_acceptance_invalid",
            "new_host_acceptance must be a HostExecutionProof from the new Host for this binding",
        ));
    }
    host_proof_fresh(acceptance, now)?;
    acceptance.verify_payload(&claims_input).map_err(|error| {
        api_error(
            StatusCode::FORBIDDEN,
            "migration_new_host_acceptance_invalid",
            error.to_string(),
        )
    })?;
    // This is the high-risk reissue write. The new Host acceptance is only an
    // input proof; the target Person's fresh chain-owner PCS decides whether
    // this exact Host/HIA/A1 is current. The offer phase above performs no write.
    let new_host_ref = HostRef {
        host_id: grant.new_host.host_id.clone(),
        host_key_binding_hash: grant.new_host.host_key_binding_hash.clone(),
    };
    require_current_person_host(
        client.as_ref(),
        &CurrentPersonHostRequest {
            person_id: grant.person_id.as_str(),
            expected_person_authority: Some(&grant.new_host.person_authority),
            expected_hia_id: Some(&grant.new_host.host_identity_anchor_id),
            host_ref: &new_host_ref,
            host_key_binding: None,
            host_proof: acceptance,
            proof_purpose: HOST_BINDING_ACCEPT_PURPOSE,
            proof_payload: &claims_input,
            now,
        },
    )
    .await
    .map_err(map_person_currentness_error)?;

    let signer = authority.address_issuer().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "address_authority_unavailable",
            "Gateway Service issuer is unavailable",
        )
    })?;
    let signer: &dyn HostBindingAuthoritySigner = signer;
    let binding = issue_principal_host_binding(
        authority.host_context(),
        signer,
        claims.clone(),
        acceptance.clone(),
    )
    .await
    .map_err(map_host_binding_error)?;
    let binding_hash = binding.binding_hash().map_err(map_host_binding_error)?;
    if binding_hash != claims_hash {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "address_migration_binding_hash_mismatch",
            "issued AddressHostBinding hash does not match the signed claims",
        ));
    }

    let predecessor_vc_json = old.email_binding_vc_json.as_deref().ok_or_else(|| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "old_email_binding_vc_missing",
            "active migration evidence has no stored EmailBindingVC",
        )
    })?;
    let predecessor_vc: did_sdk::VerifiableCredential = serde_json::from_str(predecessor_vc_json)
        .map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "old_email_binding_vc_invalid",
            error.to_string(),
        )
    })?;
    let predecessor_vc_hash = did_sdk::vc_hash(&predecessor_vc).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "old_email_binding_vc_hash_failed",
            error.to_string(),
        )
    })?;
    let migration_request = EmailBindingMigrationRequest {
        subject_did: old.mail_signing_did.clone(),
        email: email.clone(),
        anchor_id: old.email_binding_anchor_id.clone(),
        old_subject_host: old.host_id.clone(),
        new_subject_host: grant.new_host.host_id.clone(),
        grant: grant.clone(),
        predecessor_vc_hash,
    };
    let v2_issuance = client
        .issue_email_binding_vc_for_migration_v2(&migration_request)
        .await
        .map_err(|error| {
            api_error(
                StatusCode::BAD_GATEWAY,
                "email_binding_vc_failed",
                error.to_string(),
            )
        })?;
    let (new_vc, issuance_receipt) = if let Some(issued) = v2_issuance {
        (issued.credential, Some(issued.receipt))
    } else {
        // Lightweight test/embedded anchor sources do not implement v2 issuance.
        let Some(vc) = client
            .issue_email_binding_vc_for_migration(
                &old.mail_signing_did,
                &email,
                &old.email_binding_anchor_id,
                &old.host_id,
                &grant.new_host.host_id,
            )
            .await
            .map_err(|error| {
                api_error(
                    StatusCode::BAD_GATEWAY,
                    "email_binding_vc_failed",
                    error.to_string(),
                )
            })?
        else {
            return Err(api_error(
                StatusCode::BAD_GATEWAY,
                "email_binding_vc_unavailable",
                "the anchor source did not reissue an EmailBindingVC for the migration",
            ));
        };
        (vc, None)
    };
    if new_vc
        .credential_subject
        .get("subject_host")
        .and_then(serde_json::Value::as_str)
        != Some(grant.new_host.host_id.as_str())
        || new_vc
            .credential_status
            .as_ref()
            .and_then(|status| status.get("anchorId"))
            .and_then(serde_json::Value::as_str)
            != Some(old.email_binding_anchor_id.as_str())
    {
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "email_binding_vc_mismatch",
            "reissued EmailBindingVC does not bind the new Host to the preserved anchor",
        ));
    }
    let new_vc_json = serde_json::to_string(&new_vc).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization_error",
            error.to_string(),
        )
    })?;
    let result = serde_json::json!({
        "status": "reissued",
        "policy_id": ADDRESS_MIGRATION_POLICY_ID,
        "policy_version": ADDRESS_MIGRATION_POLICY_VERSION,
        "policy": ADDRESS_MIGRATION_POLICY_LABEL,
        "migration_id": grant.migration_id,
        "email": email,
        "person_id": grant.person_id,
        "old_host_id": old.host_id,
        "new_host_id": grant.new_host.host_id,
        "new_person_authority": grant.new_host.person_authority,
        "old_address_host_binding_hash": old.address_host_binding_hash,
        "old_address_host_binding_revoked": true,
        "address_host_binding": binding,
        "address_host_binding_hash": binding_hash,
        "email_binding_anchor_preserved": true,
        "email_binding_anchor_id": old.email_binding_anchor_id,
        "email_binding_vc": new_vc,
        "issuance_v2": issuance_receipt.as_ref().map(|receipt| serde_json::json!({
            "policy_id": receipt.policy_id,
            "policy_version": receipt.policy_version,
            "issuance_reason": receipt.issuance_reason,
            "predecessor": receipt.predecessor,
            "migration_id": receipt.migration_id,
            "authorization_digest": receipt.authorization_digest,
            "expected_new_host": receipt.expected_new_host,
            "new_credential": receipt.new_credential,
            "new_anchor": receipt.new_anchor,
            "effective_valid_until": receipt.effective_valid_until,
            "receipt": receipt,
        })),
        "valid_from": claims.valid_from,
        "valid_until": valid_until,
    });
    let result_json = serde_json::to_string(&result).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization_error",
            error.to_string(),
        )
    })?;
    let record = ExternalAddressMigrationRecord {
        migration_id: grant.migration_id.clone(),
        email_address: email.clone(),
        grant_digest: digest,
        person_id: grant.person_id.as_str().to_string(),
        old_host_id: old.host_id.clone(),
        old_host_key_binding_hash: old.host_key_binding_hash.clone(),
        old_person_authority: old.person_authority.clone(),
        old_address_host_binding_hash: old.address_host_binding_hash.clone(),
        old_email_binding_anchor_id: old.email_binding_anchor_id.clone(),
        new_host_id: grant.new_host.host_id.clone(),
        new_host_key_binding_hash: grant.new_host.host_key_binding_hash.clone(),
        new_person_authority: grant.new_host.person_authority.clone(),
        new_host_identity_anchor_id: grant.new_host.host_identity_anchor_id.clone(),
        policy_id: ADDRESS_MIGRATION_POLICY_ID.into(),
        policy_version: ADDRESS_MIGRATION_POLICY_VERSION as i64,
        new_address_host_binding_hash: binding_hash,
        address_host_binding_issuer_did: claims.issuer.clone(),
        result_json,
        created_at: now as i64,
    };
    db.commit_external_address_migration(ExternalAddressMigrationCommit {
        record,
        new_address_host_binding_claims_json: serde_json::to_string(&binding.claims).map_err(
            |error| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "serialization_error",
                    error.to_string(),
                )
            },
        )?,
        new_address_host_binding_valid_until: valid_until_i64,
        email_binding_vc_json: new_vc_json,
        valid_from: claims.valid_from as i64,
        valid_until: valid_until_i64,
        now: now as i64,
    })
    .await
    .map_err(db_error)?;

    Ok(Json(result))
}
