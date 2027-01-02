//! Frozen 04 §2–§3 Host lifecycle gate, durable fence and monotonic retirement observation.

use did_sdk::host_lifecycle::{
    HiaState, HostClaimState, HostLifecycleStatus, HostRetirementAttestation,
};
use rusqlite::{params, OptionalExtension};

use super::chain::ChainReadError;
use super::types::ProfileError;
use super::{fresh_nonce64, ProfileRuntime};

#[derive(Debug, Clone)]
pub struct FenceRecord {
    pub host_id: String,
    pub retirement_id: String,
    pub retired_at: Option<i64>,
    pub hia_id: String,
    pub hia_state: Option<String>,
    pub attestation_state: String,
    pub attestation_json: Option<String>,
    pub retirement_state_version: Option<i64>,
    pub retirement_audit_id: Option<i64>,
    pub fence_state_version: i64,
    pub fence_audit_id: i64,
    pub host_key_binding_hash: String,
    pub first_fenced_at: i64,
    pub updated_at: i64,
}

fn fence_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FenceRecord> {
    Ok(FenceRecord {
        host_id: row.get(0)?,
        retirement_id: row.get(1)?,
        retired_at: row.get(2)?,
        hia_id: row.get(3)?,
        hia_state: row.get(4)?,
        attestation_state: row.get(5)?,
        attestation_json: row.get(6)?,
        retirement_state_version: row.get(7)?,
        retirement_audit_id: row.get(8)?,
        fence_state_version: row.get(9)?,
        fence_audit_id: row.get(10)?,
        host_key_binding_hash: row.get(11)?,
        first_fenced_at: row.get(12)?,
        updated_at: row.get(13)?,
    })
}

const FENCE_COLUMNS: &str = "host_id, retirement_id, retired_at, hia_id, hia_state, \
    attestation_state, attestation_json, retirement_state_version, retirement_audit_id, \
    fence_state_version, fence_audit_id, host_key_binding_hash, first_fenced_at, updated_at";

fn hia_state_str(state: Option<HiaState>) -> Option<&'static str> {
    state.map(|s| match s {
        HiaState::Active => "active",
        HiaState::Retired => "retired",
        HiaState::Revoked => "revoked",
        HiaState::Expired => "expired",
    })
}

fn canonical_leaf(leaf: &HostRetirementAttestation) -> Result<String, ProfileError> {
    let value = serde_json::to_value(leaf)
        .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
    Ok(did_sdk::keyvault_core::sd::canonical_json(&value))
}

impl ProfileRuntime {
    pub async fn get_fence(&self, host_id: &str) -> Result<Option<FenceRecord>, ProfileError> {
        let host_id = host_id.to_string();
        self.db
            .call(move |conn| {
                conn.query_row(
                    &format!("SELECT {FENCE_COLUMNS} FROM host_retirements WHERE host_id = ?1"),
                    params![host_id],
                    fence_row,
                )
                .optional()
                .map_err(Into::into)
            })
            .await
            .map_err(|e| {
                let msg = e.to_string();
                ProfileError::from(e).with_detail(msg)
            })
    }

    /// Gate order step 3: a local fence denies immediately without a chain-owner call.
    pub async fn require_not_fenced(&self, host_id: &str) -> Result<(), ProfileError> {
        if self.get_fence(host_id).await?.is_some() {
            return Err(ProfileError::from_code("host_retired"));
        }
        Ok(())
    }

    /// Local fence + fresh lifecycle + frozen currentness matrix. Used by admin provisioning and
    /// owner-Host admin flows that do not carry a HostExecutionProof.
    pub async fn ensure_host_live(
        &self,
        host_id: &str,
    ) -> Result<HostLifecycleStatus, ProfileError> {
        self.require_not_fenced(host_id).await?;
        let lifecycle = self.fresh_lifecycle(host_id).await?;
        self.apply_lifecycle_gate(host_id, &lifecycle).await?;
        Ok(lifecycle)
    }

    /// Fresh signed HostLifecycleStatus. Every call creates a new 32-byte CSPRNG nonce.
    pub async fn fresh_lifecycle(
        &self,
        host_id: &str,
    ) -> Result<HostLifecycleStatus, ProfileError> {
        let nonce = fresh_nonce64();
        self.reader
            .host_lifecycle(host_id, &nonce)
            .await
            .map_err(|e| match e {
                ChainReadError::Unavailable(v) => {
                    ProfileError::from_code("host_lifecycle_unavailable").with_detail(v)
                }
                ChainReadError::Invalid(v) => {
                    ProfileError::from_code("host_lifecycle_proof_invalid").with_detail(v)
                }
                ChainReadError::NotFound(v) => {
                    ProfileError::from_code("host_claim_not_found").with_detail(v)
                }
                ChainReadError::RootsUnavailable(v) => {
                    ProfileError::from_code("chain_owner_attestation_roots_unavailable")
                        .with_detail(v)
                }
            })
    }

    /// Evaluate the frozen currentness matrix and persist a newly observed retirement fence before
    /// returning 410. Callers must already have checked the local fence and the local
    /// session/binding state.
    pub async fn apply_lifecycle_gate(
        &self,
        host_id: &str,
        lifecycle: &HostLifecycleStatus,
    ) -> Result<(), ProfileError> {
        if lifecycle.host_id != host_id {
            return Err(ProfileError::from_code("host_lifecycle_mismatch"));
        }
        match lifecycle.host_claim_state {
            HostClaimState::Reserved => Err(ProfileError::from_code("host_not_current")),
            HostClaimState::Active => match lifecycle.hia_state {
                Some(HiaState::Active) => Ok(()),
                Some(HiaState::Revoked | HiaState::Expired) => {
                    Err(ProfileError::from_code("host_not_current"))
                }
                Some(HiaState::Retired) | None => {
                    Err(ProfileError::from_code("host_lifecycle_mismatch"))
                }
            },
            HostClaimState::Retired => {
                self.observe_retired_lifecycle(host_id, lifecycle).await?;
                Err(ProfileError::from_code("host_retired"))
            }
        }
    }

    pub(crate) async fn observe_retired_lifecycle(
        &self,
        host_id: &str,
        lifecycle: &HostLifecycleStatus,
    ) -> Result<(), ProfileError> {
        let host_id = host_id.to_string();
        let lifecycle = lifecycle.clone();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                let existing: Option<FenceRecord> = tx
                    .query_row(
                        &format!(
                            "SELECT {FENCE_COLUMNS} FROM host_retirements WHERE host_id = ?1"
                        ),
                        params![host_id],
                        fence_row,
                    )
                    .optional()?;
                let retirement_id = lifecycle
                    .retirement_id
                    .clone()
                    .ok_or_else(|| crate::core::errors::AppError::Conflict("host_lifecycle_mismatch".into()))?;
                let hia_id = lifecycle.hia_id.clone();
                let hkb = lifecycle.host_key_binding_hash.clone();
                let hia_state = hia_state_str(lifecycle.hia_state);
                let ever_active = lifecycle.hia_state.is_some();
                let attestation_state = if ever_active { "awaiting" } else { "not_applicable" };
                if let Some(existing) = existing {
                    if existing.retirement_id != retirement_id
                        || existing.host_key_binding_hash != hkb
                        || existing.hia_id != hia_id
                    {
                        mark_blocked_tx(tx, &host_id, "host_retirement_version_conflict", now)?;
                        audit_tx(
                            tx,
                            &host_id,
                            "fence_invariant_violation",
                            "system",
                            "lifecycle",
                            Some(serde_json::json!({
                                "existing_retirement_id": existing.retirement_id,
                                "incoming_retirement_id": retirement_id,
                                "fence_state_version": existing.fence_state_version,
                                "incoming_state_version": lifecycle.state_version,
                            })),
                            now,
                        )?;
                        return Err(crate::core::errors::AppError::Conflict(
                            "host_retirement_version_conflict".into(),
                        ));
                    }
                    if (lifecycle.state_version as i64) < existing.fence_state_version {
                        return Ok(());
                    }
                    if existing.attestation_state == "verified" && !ever_active {
                        mark_blocked_tx(tx, &host_id, "host_retirement_version_conflict", now)?;
                        return Err(crate::core::errors::AppError::Conflict(
                            "host_retirement_version_conflict".into(),
                        ));
                    }
                    tx.execute(
                        "UPDATE host_retirements
                         SET retirement_id = ?2, hia_id = ?3, hia_state = COALESCE(?4, hia_state),
                             fence_state_version = MAX(fence_state_version, ?5),
                             fence_audit_id = CASE WHEN ?5 > fence_state_version THEN ?6 ELSE fence_audit_id END,
                             host_key_binding_hash = ?7, updated_at = ?8
                         WHERE host_id = ?1",
                        params![
                            host_id,
                            retirement_id,
                            lifecycle.hia_id,
                            hia_state,
                            lifecycle.state_version as i64,
                            lifecycle.audit_id as i64,
                            hkb,
                            now
                        ],
                    )?;
                    ensure_job_tx(tx, &host_id, now)?;
                    return Ok(());
                }
                tx.execute(
                    "INSERT INTO host_retirements
                        (host_id, retirement_id, retired_at, hia_id, hia_state, attestation_state,
                         attestation_json, retirement_state_version, retirement_audit_id,
                         fence_state_version, fence_audit_id, host_key_binding_hash,
                         first_fenced_at, updated_at)
                     VALUES (?1, ?2, NULL, ?3, ?4, ?5, NULL, NULL, NULL, ?6, ?7, ?8, ?9, ?9)",
                    params![
                        host_id,
                        retirement_id,
                        hia_id,
                        hia_state,
                        attestation_state,
                        lifecycle.state_version as i64,
                        lifecycle.audit_id as i64,
                        hkb,
                        now
                    ],
                )?;
                ensure_job_tx(tx, &host_id, now)?;
                audit_tx(
                    tx,
                    &host_id,
                    "fence_created",
                    "system",
                    "lifecycle",
                    Some(serde_json::json!({
                        "retirement_id": lifecycle.retirement_id,
                        "fence_state_version": lifecycle.state_version,
                        "attestation_state": attestation_state,
                    })),
                    now,
                )?;
                Ok(())
            })
            .await
            .map_err(map_db_tx_error)
    }

    /// Verify and monotonically apply a complete HostRetirementAttestation leaf. This is used by
    /// the optional signed admin trigger and by the background attestation pull. A pushed leaf is
    /// durable evidence, not a fresh lifecycle read.
    pub async fn apply_retirement_leaf(
        &self,
        leaf: &HostRetirementAttestation,
    ) -> Result<(bool, u64), ProfileError> {
        self.apply_retirement_leaf_with_actor(leaf, "system", "attestation", None)
            .await
    }

    /// Apply a verified retirement leaf while preserving the operator attribution of an admin
    /// push. Worker pulls use the default `system/attestation` attribution.
    pub async fn apply_retirement_leaf_with_actor(
        &self,
        leaf: &HostRetirementAttestation,
        actor_kind: &str,
        actor: &str,
        reason: Option<&str>,
    ) -> Result<(bool, u64), ProfileError> {
        leaf.validate().map_err(|e| {
            ProfileError::from_code("invalid_host_retirement_attestation")
                .with_detail(e.to_string())
        })?;
        leaf.verify_signature(&self.host_roots).map_err(|e| {
            ProfileError::from_code("invalid_host_retirement_attestation")
                .with_detail(e.to_string())
        })?;
        let canon = canonical_leaf(leaf)?;
        let leaf = leaf.clone();
        let now = super::chain::unix_now() as i64;
        let host_id = leaf.host_id.clone();
        let actor_kind = actor_kind.to_string();
        let actor = actor.to_string();
        let reason = reason.map(str::to_string);
        let applied = self
            .db
            .call_tx(move |tx| {
                let existing: Option<FenceRecord> = tx
                    .query_row(
                        &format!(
                            "SELECT {FENCE_COLUMNS} FROM host_retirements WHERE host_id = ?1"
                        ),
                        params![leaf.host_id],
                        fence_row,
                    )
                    .optional()?;
                let mut applied = true;
                if let Some(existing) = existing {
                    if existing.retirement_id != leaf.retirement_id
                        || existing.host_key_binding_hash != leaf.host_key_binding_hash
                        || existing.hia_id != leaf.hia_id
                    {
                        mark_blocked_tx(tx, &leaf.host_id, "host_retirement_version_conflict", now)?;
                        audit_tx(
                            tx,
                            &leaf.host_id,
                            "attestation_invariant_violation",
                            &actor_kind,
                            &actor,
                            Some(serde_json::json!({
                                "retirement_id": leaf.retirement_id,
                                "reason": reason,
                                "submitted_by_admin": actor_kind == "admin",
                            })),
                            now,
                        )?;
                        return Err(crate::core::errors::AppError::Conflict(
                            "host_retirement_version_conflict".into(),
                        ));
                    }
                    if existing.attestation_state == "verified" {
                        if existing.attestation_json.as_deref() != Some(canon.as_str()) {
                            mark_blocked_tx(tx, &leaf.host_id, "host_retirement_version_conflict", now)?;
                            return Err(crate::core::errors::AppError::Conflict(
                                "host_retirement_version_conflict".into(),
                            ));
                        }
                        applied = false;
                    } else if existing.attestation_state == "not_applicable" {
                        mark_blocked_tx(tx, &leaf.host_id, "host_retirement_version_conflict", now)?;
                        return Err(crate::core::errors::AppError::Conflict(
                            "host_retirement_version_conflict".into(),
                        ));
                    } else {
                        tx.execute(
                            "UPDATE host_retirements
                             SET retirement_state_version = ?2, retirement_audit_id = ?3,
                                 retired_at = ?4, attestation_state = 'verified',
                                 attestation_json = ?5,
                                 fence_state_version = MAX(fence_state_version, ?2),
                                 fence_audit_id = CASE WHEN ?2 > fence_state_version THEN ?3 ELSE fence_audit_id END,
                                 updated_at = ?6
                             WHERE host_id = ?1",
                            params![
                                leaf.host_id,
                                leaf.state_version as i64,
                                leaf.audit_id as i64,
                                leaf.retired_at as i64,
                                canon,
                                now
                            ],
                        )?;
                        audit_tx(
                            tx,
                            &leaf.host_id,
                            "attestation_verified",
                            &actor_kind,
                            &actor,
                            Some(serde_json::json!({
                                "retirement_id": leaf.retirement_id,
                                "reason": reason,
                            })),
                            now,
                        )?;
                    }
                    ensure_job_tx(tx, &leaf.host_id, now)?;
                } else {
                    tx.execute(
                        "INSERT INTO host_retirements
                            (host_id, retirement_id, retired_at, hia_id, hia_state, attestation_state,
                             attestation_json, retirement_state_version, retirement_audit_id,
                             fence_state_version, fence_audit_id, host_key_binding_hash,
                             first_fenced_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, NULL, 'verified', ?5, ?6, ?7, ?6, ?7, ?8, ?9, ?9)",
                        params![
                            leaf.host_id,
                            leaf.retirement_id,
                            leaf.retired_at as i64,
                            leaf.hia_id,
                            canon,
                            leaf.state_version as i64,
                            leaf.audit_id as i64,
                            leaf.host_key_binding_hash,
                            now
                        ],
                    )?;
                    ensure_job_tx(tx, &leaf.host_id, now)?;
                    audit_tx(
                        tx,
                        &leaf.host_id,
                        "attestation_verified",
                        &actor_kind,
                        &actor,
                        Some(serde_json::json!({
                            "retirement_id": leaf.retirement_id,
                            "reason": reason,
                        })),
                        now,
                    )?;
                }
                Ok(applied)
            })
            .await
            .map_err(map_db_tx_error)?;
        let fence = self
            .get_fence(&host_id)
            .await?
            .ok_or_else(|| ProfileError::from_code("host_retirement_not_found"))?;
        Ok((applied, fence.fence_state_version as u64))
    }

    /// Pull and cross-check the retirement leaf for one ever-Active fenced Host.
    pub async fn pull_and_apply_attestation(
        &self,
        host_id: &str,
    ) -> Result<Option<HostRetirementAttestation>, ProfileError> {
        let nonce = fresh_nonce64();
        let leaf = self
            .reader
            .host_retirement_attestation(host_id, &nonce)
            .await
            .map_err(|e| match e {
                ChainReadError::Unavailable(v) => {
                    ProfileError::from_code("host_lifecycle_unavailable").with_detail(v)
                }
                ChainReadError::Invalid(v) => {
                    ProfileError::from_code("host_lifecycle_proof_invalid").with_detail(v)
                }
                ChainReadError::NotFound(v) => {
                    ProfileError::from_code("host_lifecycle_unavailable").with_detail(v)
                }
                ChainReadError::RootsUnavailable(v) => {
                    ProfileError::from_code("chain_owner_attestation_roots_unavailable")
                        .with_detail(v)
                }
            })?;
        let Some(leaf) = leaf else {
            return Ok(None);
        };
        let lifecycle = self.fresh_lifecycle(host_id).await?;
        chain_sdk::profile_host::verify_retirement_attestation_against_lifecycle(&leaf, &lifecycle)
            .map_err(|e| {
                ProfileError::from_code("host_lifecycle_mismatch").with_detail(e.to_string())
            })?;
        self.apply_retirement_leaf(&leaf).await?;
        Ok(Some(leaf))
    }
}

fn ensure_job_tx(
    tx: &rusqlite::Transaction<'_>,
    host_id: &str,
    now: i64,
) -> crate::core::errors::AppResult<()> {
    tx.execute(
        "INSERT INTO host_cleanup_jobs
            (host_id, state, phase, attempts, next_attempt_at, mailbox_reset_required,
             created_at, updated_at)
         VALUES (?1, 'pending', 'external_anchors', 0, ?2, 0, ?3, ?3)
         ON CONFLICT(host_id) DO NOTHING",
        params![host_id, now, now],
    )?;
    Ok(())
}

pub(crate) fn mark_blocked_tx(
    tx: &rusqlite::Transaction<'_>,
    host_id: &str,
    code: &str,
    now: i64,
) -> crate::core::errors::AppResult<()> {
    tx.execute(
        "UPDATE host_cleanup_jobs
         SET state = 'blocked', last_error_code = ?2, updated_at = ?3
         WHERE host_id = ?1",
        params![host_id, code, now],
    )?;
    Ok(())
}

pub(crate) fn audit_tx(
    tx: &rusqlite::Transaction<'_>,
    host_id: &str,
    event: &str,
    actor_kind: &str,
    actor: &str,
    detail: Option<serde_json::Value>,
    now: i64,
) -> crate::core::errors::AppResult<()> {
    tx.execute(
        "INSERT INTO host_retirement_audit (host_id, event, actor_kind, actor, detail_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            host_id,
            event,
            actor_kind,
            actor,
            detail.map(|v| v.to_string()),
            now
        ],
    )?;
    Ok(())
}

fn map_db_tx_error(error: crate::core::errors::AppError) -> ProfileError {
    match error {
        crate::core::errors::AppError::Conflict(code)
        | crate::core::errors::AppError::NotFound(code) => ProfileError::from_code(code),
        other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
    }
}
