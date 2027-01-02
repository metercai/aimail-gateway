//! Frozen 04 §3–§4 background polling and durable retirement cleanup.

use chain_sdk::ChainSdkError;
use did_sdk::host_lifecycle::HostClaimState;
use rusqlite::{params, OptionalExtension};

use super::host_lifecycle::{audit_tx, mark_blocked_tx};
use super::types::ProfileError;
use super::{fresh_nonce64, ProfileRuntime};

const WORKER_ID: &str = "gateway-profile-cleanup";

#[derive(Debug, Clone)]
struct CleanupJob {
    _host_id: String,
    state: String,
    phase: String,
    attempts: i64,
    mailbox_reset_required: bool,
}

impl ProfileRuntime {
    /// All Hosts with Gateway-owned Profile assets (owner columns only, never holder columns).
    pub async fn owned_host_ids(&self) -> Result<Vec<String>, ProfileError> {
        self.db
            .call(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT host_id FROM host_retirements
                     UNION SELECT owner_host_id FROM address_workspace_binding WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM aimail_client_addresses WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM address_host_bindings WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM external_address_bindings WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM external_binding_applications WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM client_host_bindings WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM host_sessions WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM pending_deliveries WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM emails WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM did_bindings WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM email_binding_references WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM api_keys WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM activation_codes WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM whitelists WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM attachment_permissions WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM agent_state WHERE owner_host_id IS NOT NULL
                     UNION SELECT owner_host_id FROM attachments_meta WHERE owner_host_id IS NOT NULL
                     ORDER BY 1",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for row in rows {
                    let value = row?;
                    if !value.trim().is_empty() {
                        out.push(value);
                    }
                }
                Ok(out)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn get_cleanup_job(&self, host_id: &str) -> Result<Option<CleanupJob>, ProfileError> {
        let host_id = host_id.to_string();
        self.db
            .call(move |conn| {
                conn.query_row(
                    "SELECT host_id, state, phase, attempts, mailbox_reset_required
                     FROM host_cleanup_jobs WHERE host_id = ?1",
                    params![host_id],
                    |r| {
                        Ok(CleanupJob {
                            _host_id: r.get(0)?,
                            state: r.get(1)?,
                            phase: r.get(2)?,
                            attempts: r.get(3)?,
                            mailbox_reset_required: r.get::<_, i64>(4)? != 0,
                        })
                    },
                )
                .optional()
                .map_err(Into::into)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    pub async fn poll_host(&self, host_id: &str) -> Result<(), ProfileError> {
        let fence = self.get_fence(host_id).await?;
        let lifecycle = self.fresh_lifecycle(host_id).await?;
        if let Some(fence) = fence {
            if lifecycle.host_id != host_id {
                return Err(ProfileError::from_code("host_lifecycle_mismatch"));
            }
            match lifecycle.host_claim_state {
                HostClaimState::Retired => {
                    self.observe_retired_lifecycle(host_id, &lifecycle).await?;
                    let updated = self.get_fence(host_id).await?;
                    if updated
                        .as_ref()
                        .is_some_and(|f| f.attestation_state == "awaiting")
                    {
                        let _ = self.pull_and_apply_attestation(host_id).await?;
                    }
                    Ok(())
                }
                HostClaimState::Active | HostClaimState::Reserved => {
                    if lifecycle.state_version as i64 >= fence.fence_state_version {
                        self.block_cleanup_for_invariant(host_id, lifecycle.state_version as i64)
                            .await?;
                        return Err(ProfileError::from_code("host_retirement_version_conflict"));
                    }
                    Ok(())
                }
            }
        } else {
            // No fence: a retired lifecycle creates the fence and returns host_retired. Reserved /
            // independent HIA failures never create a fence.
            match self.apply_lifecycle_gate(host_id, &lifecycle).await {
                Ok(()) => Ok(()),
                Err(error) if error.code == "host_retired" => Ok(()),
                Err(error)
                    if error.code == "host_not_current"
                        || error.code == "host_lifecycle_mismatch" =>
                {
                    Ok(())
                }
                Err(error) => Err(error),
            }
        }
    }

    async fn block_cleanup_for_invariant(
        &self,
        host_id: &str,
        lifecycle_state_version: i64,
    ) -> Result<(), ProfileError> {
        let host_id = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                mark_blocked_tx(tx, &host_id, "host_retirement_version_conflict", now)?;
                audit_tx(
                    tx,
                    &host_id,
                    "fence_invariant_violation",
                    "worker",
                    WORKER_ID,
                    Some(serde_json::json!({ "lifecycle_state_version": lifecycle_state_version })),
                    now,
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    pub async fn poll_owned_hosts(&self) -> Result<(), ProfileError> {
        if let Err(error) = self.reconcile_gateway_issuer_rotation().await {
            tracing::warn!(operation = "profile_issuer_rotation_sweep_failed", error = %error);
        }
        for host_id in self.owned_host_ids().await? {
            if let Err(error) = self.poll_host(&host_id).await {
                tracing::warn!(
                    operation = "profile_host_poll_failed",
                    host_id = %host_id,
                    error = %error,
                    "Host lifecycle poll failed"
                );
            }
        }
        Ok(())
    }

    /// Claim and process one due cleanup job. Returns the HostID processed, if any.
    pub async fn process_cleanup_jobs_once(&self) -> Result<Option<String>, ProfileError> {
        let now = super::chain::unix_now() as i64;
        let claimed: Option<String> = self
            .db
            .call_tx(move |tx| {
                let host: Option<String> = tx
                    .query_row(
                        "SELECT host_id FROM host_cleanup_jobs
                         WHERE state IN ('pending','retry_wait','running')
                           AND (next_attempt_at IS NULL OR next_attempt_at <= ?1)
                           AND (lease_expires_at IS NULL OR lease_expires_at <= ?1)
                         ORDER BY created_at ASC LIMIT 1",
                        params![now],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(host) = host else { return Ok(None) };
                tx.execute(
                    "UPDATE host_cleanup_jobs
                     SET state = 'running', lease_owner = ?2, lease_expires_at = ?3,
                         attempts = attempts + 1, updated_at = ?1
                     WHERE host_id = ?4",
                    params![now, WORKER_ID, now + 60, host],
                )?;
                Ok(Some(host))
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
        let Some(host_id) = claimed else {
            return Ok(None);
        };
        let result = self.run_cleanup_job(&host_id).await;
        match result {
            Ok(()) => {
                // After-completion rescan: a target may have been recreated during the final
                // sweep's commit window. Reopen immediately at the owning phase.
                if self
                    .get_cleanup_job(&host_id)
                    .await?
                    .is_some_and(|job| job.state == "completed")
                {
                    self.rescan_cleanup_host(&host_id).await?;
                }
            }
            Err(error) => self.fail_cleanup_job(&host_id, &error).await?,
        }
        Ok(Some(host_id))
    }

    async fn run_cleanup_job(&self, host_id: &str) -> Result<(), ProfileError> {
        let Some(_fence) = self.get_fence(host_id).await? else {
            return Ok(());
        };
        // A fresh lifecycle is required before cleanup can release uniqueness or complete.
        self.poll_host(host_id).await?;
        let fence = self
            .get_fence(host_id)
            .await?
            .ok_or_else(|| ProfileError::from_code("host_retirement_not_found"))?;
        if fence.attestation_state == "awaiting" {
            match self.pull_and_apply_attestation(host_id).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(ProfileError::from_code("host_lifecycle_unavailable")
                        .with_detail("retirement attestation is not available yet"));
                }
                Err(error) if error.code == "host_lifecycle_unavailable" => return Err(error),
                Err(error) => return Err(error),
            }
        }
        let fence = self
            .get_fence(host_id)
            .await?
            .ok_or_else(|| ProfileError::from_code("host_retirement_not_found"))?;
        if fence.attestation_state == "not_applicable" {
            let assets = self.has_active_owner_assets(host_id).await?;
            if assets {
                let host_id_owned = host_id.to_string();
                let now = super::chain::unix_now() as i64;
                self.db
                    .call_tx(move |tx| {
                        mark_blocked_tx(
                            tx,
                            &host_id_owned,
                            "retired_without_attestation_assets_present",
                            now,
                        )?;
                        audit_tx(
                            tx,
                            &host_id_owned,
                            "retired_without_attestation_assets_present",
                            "worker",
                            WORKER_ID,
                            None,
                            now,
                        )?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| {
                        ProfileError::from_code("internal_error").with_detail(e.to_string())
                    })?;
                return Err(ProfileError::from_code("host_cleanup_blocked"));
            }
        }
        if fence.attestation_state != "verified" && fence.attestation_state != "not_applicable" {
            return Err(ProfileError::from_code("host_cleanup_blocked"));
        }

        loop {
            let Some(job) = self.get_cleanup_job(host_id).await? else {
                return Ok(());
            };
            if job.state == "completed" || job.state == "blocked" || job.state != "running" {
                return Ok(());
            }
            let phase = job.phase.clone();
            let targets = self.phase_targets(host_id, &phase).await?;
            self.action_pending(host_id, &phase, &targets).await?;
            let outcome = match phase.as_str() {
                "external_anchors" => self.cleanup_external_anchors(host_id).await,
                "external_applications" => self.cleanup_external_applications(host_id).await,
                "external_bindings" => self.cleanup_external_bindings(host_id).await,
                "client_sessions" => self.cleanup_client_sessions(host_id).await,
                "client_records" => self.cleanup_client_records(host_id).await,
                "pending_deliveries" => self.cleanup_pending_deliveries(host_id).await,
                "mailbox_quarantine" => self.cleanup_mailbox_quarantine(host_id).await,
                "final_sweep" => {
                    let active = self.active_cleanup_targets(host_id).await?;
                    if !active.is_empty() {
                        // A target recreated after its phase completed is re-detected here. Record
                        // failed/requeue actions and move the job back to the earliest owning phase.
                        let mut target_pairs = Vec::new();
                        for (phase, kind, target) in &active {
                            target_pairs.push((kind.clone(), target.clone()));
                            let _ = phase;
                        }
                        self.action_failed(
                            host_id,
                            "final_sweep",
                            &target_pairs,
                            "requeued_active_asset",
                        )
                        .await?;
                        self.requeue_to_earliest_phase(host_id, &active).await?;
                        return Ok(());
                    }
                    self.cleanup_final_sweep(host_id).await
                }
                "done" => return Ok(()),
                _ => Err(ProfileError::from_code("host_cleanup_blocked")),
            };
            match outcome {
                Ok(()) => {
                    self.action_done(host_id, &phase, &targets).await?;
                    if phase == "final_sweep" {
                        return Ok(());
                    }
                    let next = match phase.as_str() {
                        "external_anchors" => "external_applications",
                        "external_applications" => "external_bindings",
                        "external_bindings" => "client_sessions",
                        "client_sessions" => "client_records",
                        "client_records" => "pending_deliveries",
                        "pending_deliveries" => "mailbox_quarantine",
                        "mailbox_quarantine" => "final_sweep",
                        _ => return Err(ProfileError::from_code("host_cleanup_blocked")),
                    };
                    self.advance_phase(host_id, &phase, next).await?;
                }
                Err(error) => {
                    self.action_failed(host_id, &phase, &targets, &error.code)
                        .await?;
                    return Err(error);
                }
            }
        }
    }

    /// Active cleanup targets grouped by owning phase. Every Profile-owned table is represented;
    /// audit-only tables (reset events, transfer/leave/rebind, cleanup actions/audit) are not
    /// active assets. A quarantined mailbox leaf is only complete after reset.
    async fn active_cleanup_targets(
        &self,
        host_id: &str,
    ) -> Result<Vec<(String, String, String)>, ProfileError> {
        let host = host_id.to_string();
        self.db
            .call(move |conn| {
                let queries: &[(&str, &str, &str)] = &[
                    ("external_anchors", "anchor",
                     "SELECT anchor_id FROM (
                        SELECT anchor_id FROM email_binding_references WHERE owner_host_id=?1 AND state='active' AND binding_kind='external_address'
                        UNION SELECT anchor_id FROM did_bindings WHERE owner_host_id=?1 AND active=1 AND binding_kind='external_address'
                        UNION SELECT email_binding_anchor_id FROM external_address_bindings WHERE owner_host_id=?1 AND state IN ('active','unbound')
                      )"),
                    ("external_applications", "external_application",
                     "SELECT application_id FROM external_binding_applications WHERE owner_host_id=?1 AND state IN ('pending_host_confirmation','awaiting_mail','mail_sent')"),
                    ("external_bindings", "external_binding",
                     "SELECT binding_id FROM external_address_bindings WHERE owner_host_id=?1 AND state IN ('active','unbound')"),
                    ("external_bindings", "address_host_binding",
                     "SELECT binding_hash FROM address_host_bindings WHERE owner_host_id=?1 AND state='active'"),
                    ("external_bindings", "did_binding",
                     "SELECT did || '|' || address || '|' || purpose FROM did_bindings WHERE owner_host_id=?1 AND active=1 AND binding_kind='external_address'"),
                    ("client_sessions", "client_host_binding",
                     "SELECT binding_id FROM client_host_bindings WHERE owner_host_id=?1 AND state IN ('active','expired')"),
                    ("client_sessions", "host_session",
                     "SELECT session_id FROM host_sessions WHERE owner_host_id=?1 AND state IN ('active','expired')"),
                    ("client_records", "anchor",
                     "SELECT anchor_id FROM (
                        SELECT anchor_id FROM email_binding_references WHERE owner_host_id=?1 AND state='active' AND binding_kind='internal_client'
                        UNION SELECT anchor_id FROM did_bindings WHERE owner_host_id=?1 AND active=1 AND binding_kind='internal_client'
                      )"),
                    ("client_records", "address_membership",
                     "SELECT address FROM aimail_client_addresses WHERE owner_host_id=?1"),
                    ("client_records", "api_key",
                     "SELECT CAST(id AS TEXT) FROM api_keys WHERE owner_host_id=?1 AND is_active=1"),
                    ("client_records", "activation_code",
                     "SELECT CAST(id AS TEXT) FROM activation_codes WHERE owner_host_id=?1 AND revoked_at IS NULL"),
                    ("client_records", "whitelist",
                     "SELECT CAST(id AS TEXT) FROM whitelists WHERE owner_host_id=?1 AND is_active=1"),
                    ("client_records", "attachment_permission",
                     "SELECT CAST(id AS TEXT) FROM attachment_permissions WHERE owner_host_id=?1"),
                    ("client_records", "attachments_meta",
                     "SELECT id FROM attachments_meta WHERE owner_host_id=?1"),
                    ("client_records", "agent_state",
                     "SELECT agent_addr || '|' || state_key FROM agent_state WHERE owner_host_id=?1"),
                    ("pending_deliveries", "pending_delivery",
                     "SELECT CAST(id AS TEXT) FROM pending_deliveries WHERE owner_host_id=?1 AND status='pending' AND cancelled_at IS NULL"),
                    ("pending_deliveries", "email",
                     "SELECT id FROM emails WHERE owner_host_id=?1 AND status IN ('readying','ready','sending') AND cancelled_at IS NULL"),
                    ("mailbox_quarantine", "mailbox_leaf",
                     "SELECT email_address FROM address_workspace_binding WHERE owner_host_id=?1 AND NOT (mailbox_state='quarantined' AND mailbox_reset_required=1)"),
                ];
                let mut out = Vec::new();
                for (phase, kind, sql) in queries {
                    let mut stmt = conn.prepare(sql)?;
                    let rows = stmt.query_map(params![host], |r| r.get::<_, String>(0))?;
                    for row in rows {
                        let target = row?;
                        if !target.trim().is_empty() {
                            out.push(((*phase).to_string(), (*kind).to_string(), target));
                        }
                    }
                }
                Ok(out)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn phase_targets(
        &self,
        host_id: &str,
        phase: &str,
    ) -> Result<Vec<(String, String)>, ProfileError> {
        let all = self.active_cleanup_targets(host_id).await?;
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (p, kind, target) in all {
            if p == phase && seen.insert((kind.clone(), target.clone())) {
                out.push((kind, target));
            }
        }
        Ok(out)
    }

    async fn action_pending(
        &self,
        host_id: &str,
        phase: &str,
        targets: &[(String, String)],
    ) -> Result<(), ProfileError> {
        if targets.is_empty() {
            return Ok(());
        }
        let host = host_id.to_string();
        let phase = phase.to_string();
        let targets = targets.to_vec();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                for (kind, target) in targets {
                    let key = format!("{host}:{kind}:{target}");
                    tx.execute(
                        "INSERT INTO host_cleanup_actions
                            (action_key, host_id, kind, target, state, attempts, updated_at)
                         VALUES (?1, ?2, ?3, ?4, 'pending', 1, ?5)
                         ON CONFLICT(action_key) DO UPDATE SET
                            state='pending', last_error_code=NULL, updated_at=?5,
                            attempts=CASE WHEN host_cleanup_actions.state='done'
                                          THEN host_cleanup_actions.attempts + 1
                                          ELSE host_cleanup_actions.attempts END",
                        params![key, host, kind, target, now],
                    )?;
                }
                tx.execute(
                    "UPDATE host_cleanup_jobs SET updated_at=?2 WHERE host_id=?1 AND phase=?3",
                    params![host, now, phase],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn action_done(
        &self,
        host_id: &str,
        _phase: &str,
        targets: &[(String, String)],
    ) -> Result<(), ProfileError> {
        if targets.is_empty() {
            return Ok(());
        }
        let host = host_id.to_string();
        let targets = targets.to_vec();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                for (kind, target) in targets {
                    let key = format!("{host}:{kind}:{target}");
                    tx.execute(
                        "INSERT INTO host_cleanup_actions
                            (action_key, host_id, kind, target, state, attempts, last_error_code, updated_at)
                         VALUES (?1, ?2, ?3, ?4, 'done', 1, NULL, ?5)
                         ON CONFLICT(action_key) DO UPDATE SET
                            state='done', last_error_code=NULL, updated_at=?5,
                            attempts=CASE WHEN host_cleanup_actions.state='pending'
                                          THEN host_cleanup_actions.attempts + 1
                                          ELSE host_cleanup_actions.attempts END",
                        params![key, host, kind, target, now],
                    )?;
                }
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn action_failed(
        &self,
        host_id: &str,
        _phase: &str,
        targets: &[(String, String)],
        error_code: &str,
    ) -> Result<(), ProfileError> {
        if targets.is_empty() {
            return Ok(());
        }
        let host = host_id.to_string();
        let targets = targets.to_vec();
        let error_code = error_code.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                for (kind, target) in targets {
                    let key = format!("{host}:{kind}:{target}");
                    tx.execute(
                        "INSERT INTO host_cleanup_actions
                            (action_key, host_id, kind, target, state, attempts, last_error_code, updated_at)
                         VALUES (?1, ?2, ?3, ?4, 'failed', 1, ?5, ?6)
                         ON CONFLICT(action_key) DO UPDATE SET
                            state='failed', last_error_code=?5, updated_at=?6,
                            attempts=CASE WHEN host_cleanup_actions.state='pending'
                                          THEN host_cleanup_actions.attempts + 1
                                          ELSE host_cleanup_actions.attempts END",
                        params![key, host, kind, target, error_code, now],
                    )?;
                }
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn requeue_to_earliest_phase(
        &self,
        host_id: &str,
        targets: &[(String, String, String)],
    ) -> Result<(), ProfileError> {
        const ORDER: &[&str] = &[
            "external_anchors",
            "external_applications",
            "external_bindings",
            "client_sessions",
            "client_records",
            "pending_deliveries",
            "mailbox_quarantine",
        ];
        let phase = ORDER
            .iter()
            .find(|phase| targets.iter().any(|(p, _, _)| p == *phase))
            .copied()
            .unwrap_or("final_sweep")
            .to_string();
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "UPDATE host_cleanup_jobs
                     SET phase=?2, state='retry_wait', next_attempt_at=?3,
                         lease_owner=NULL, lease_expires_at=NULL, updated_at=?3,
                         completed_at=NULL, last_error_code='cleanup_requeued',
                         last_error_detail='active target recreated'
                     WHERE host_id=?1",
                    params![host, phase, now],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn advance_phase(&self, host_id: &str, from: &str, to: &str) -> Result<(), ProfileError> {
        let host_id = host_id.to_string();
        let from = from.to_string();
        let to = to.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "UPDATE host_cleanup_jobs
                     SET phase = ?3, state = 'running', next_attempt_at = NULL,
                         lease_owner = ?4, lease_expires_at = ?5, updated_at = ?6
                     WHERE host_id = ?1 AND phase = ?2",
                    params![host_id, from, to, WORKER_ID, now + 60, now],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn fail_cleanup_job(
        &self,
        host_id: &str,
        error: &ProfileError,
    ) -> Result<(), ProfileError> {
        let host_id = host_id.to_string();
        let code = error.code.clone();
        let detail = error.detail.clone();
        let now = super::chain::unix_now() as i64;
        let blocked = matches!(
            code.as_str(),
            "host_retirement_version_conflict"
                | "host_cleanup_blocked"
                | "retired_without_attestation_assets_present"
        );
        let job = self.get_cleanup_job(&host_id).await?;
        let attempts = job.as_ref().map(|j| j.attempts).unwrap_or(0).max(1);
        let backoff = (30i64.saturating_mul(1i64 << attempts.min(7))).min(3600);
        self.db
            .call_tx(move |tx| {
                let state = if blocked { "blocked" } else { "retry_wait" };
                tx.execute(
                    "UPDATE host_cleanup_jobs
                     SET state = ?2, last_error_code = ?3, last_error_detail = ?4,
                         next_attempt_at = ?5, lease_owner = NULL, lease_expires_at = NULL,
                         updated_at = ?6
                     WHERE host_id = ?1",
                    params![host_id, state, code, detail, now + backoff, now],
                )?;
                audit_tx(
                    tx,
                    &host_id,
                    "cleanup_retry",
                    "worker",
                    WORKER_ID,
                    Some(serde_json::json!({ "error": code })),
                    now,
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    pub(crate) async fn revoke_anchor_confirmed(
        &self,
        anchor_id: &str,
    ) -> Result<(), ProfileError> {
        let Some(source) = self.anchor_source.as_ref() else {
            return Err(ProfileError::from_code("anchor_revoke_unavailable")
                .with_detail("anchor source unavailable"));
        };
        match source.revoke_anchor(anchor_id).await {
            Ok(())
            | Err(ChainSdkError::AnchorRevoked(_))
            | Err(ChainSdkError::AnchorExpired(_)) => {}
            Err(error) => {
                return Err(ProfileError::from_code("anchor_revoke_unavailable")
                    .with_detail(error.to_string()));
            }
        }
        let nonce = fresh_nonce64();
        let record = self
            .reader
            .anchor_attestation(anchor_id, &nonce)
            .await
            .map_err(|e| {
                ProfileError::from_code("anchor_revoke_unavailable").with_detail(e.to_string())
            })?;
        let now = super::chain::unix_now();
        if record.revoked || (record.valid_until != 0 && now >= record.valid_until) {
            Ok(())
        } else {
            Err(ProfileError::from_code("anchor_revoke_unavailable")
                .with_detail("chain-owner did not confirm revocation or expiry"))
        }
    }

    async fn cleanup_external_anchors(&self, host_id: &str) -> Result<(), ProfileError> {
        let host_id_owned = host_id.to_string();
        let anchors: Vec<(String, String)> = self
            .db
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT anchor_id, binding_kind FROM email_binding_references
                     WHERE owner_host_id = ?1 AND state = 'active'
                     UNION
                     SELECT anchor_id, 'external_address' FROM did_bindings
                     WHERE owner_host_id = ?1 AND binding_kind = 'external_address' AND active = 1
                     UNION
                     SELECT email_binding_anchor_id, 'external_address' FROM external_address_bindings
                     WHERE owner_host_id = ?1 AND state = 'active'",
                )?;
                let rows = stmt.query_map(params![host_id_owned], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row?);
                }
                Ok(out)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
        for (anchor_id, _) in anchors {
            if anchor_id.trim().is_empty() {
                continue;
            }
            self.revoke_anchor_confirmed(&anchor_id).await?;
            let host = host_id.to_string();
            let anchor = anchor_id.clone();
            let now = super::chain::unix_now() as i64;
            self.db
                .call_tx(move |tx| {
                    tx.execute(
                        "UPDATE email_binding_references
                         SET state = 'revoked', revoked_at = ?3, updated_at = ?3
                         WHERE anchor_id = ?1 AND owner_host_id = ?2",
                        params![anchor, host, now],
                    )?;
                    Ok(())
                })
                .await
                .map_err(|e| {
                    ProfileError::from_code("internal_error").with_detail(e.to_string())
                })?;
        }
        Ok(())
    }

    async fn cleanup_external_applications(&self, host_id: &str) -> Result<(), ProfileError> {
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "UPDATE external_binding_applications
                     SET state = 'cancelled_host_retired', cancel_reason = 'host_retired',
                         challenge = NULL, header_secret_hash = NULL, header_secret_expires_at = NULL,
                         updated_at = ?2
                     WHERE owner_host_id = ?1 AND state IN ('pending_host_confirmation','awaiting_mail','mail_sent')",
                    params![host, now],
                )?;
                tx.execute(
                    "UPDATE emails SET cancelled_at = COALESCE(cancelled_at, ?2),
                         cancel_reason = COALESCE(cancel_reason, 'host_retired')
                     WHERE owner_host_id = ?1 AND direction = 'outbound'
                       AND status IN ('readying','ready')",
                    params![host, now],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn cleanup_external_bindings(&self, host_id: &str) -> Result<(), ProfileError> {
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "UPDATE external_address_bindings
                     SET state = 'revoked', revoked_at = ?2, revoked_reason = 'host_retired',
                         updated_at = ?2
                     WHERE owner_host_id = ?1 AND state IN ('active','unbound')",
                    params![host, now],
                )?;
                tx.execute(
                    "UPDATE address_host_bindings
                     SET state = 'revoked', revoked_at = datetime('now'), updated_at = datetime('now')
                     WHERE owner_host_id = ?1 AND state = 'active'",
                    params![host],
                )?;
                tx.execute(
                    "UPDATE did_bindings SET active = 0, is_primary = 0,
                         revoked_at = COALESCE(revoked_at, datetime('now'))
                     WHERE owner_host_id = ?1 AND binding_kind = 'external_address' AND active = 1",
                    params![host],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn cleanup_client_sessions(&self, host_id: &str) -> Result<(), ProfileError> {
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "UPDATE client_host_bindings
                     SET state = 'revoked', revoked_at = ?2,
                         revocation_reason = COALESCE(revocation_reason, 'host_retired')
                     WHERE owner_host_id = ?1 AND state IN ('active','expired')",
                    params![host, now],
                )?;
                tx.execute(
                    "UPDATE host_sessions
                     SET state = 'revoked', revoked_at = ?2,
                         revocation_reason = COALESCE(revocation_reason, 'host_retired')
                     WHERE owner_host_id = ?1 AND state IN ('active','expired')",
                    params![host, now],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn cleanup_client_records(&self, host_id: &str) -> Result<(), ProfileError> {
        let host_for_anchors = host_id.to_string();
        let anchors: Vec<String> = self
            .db
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT anchor_id FROM email_binding_references
                     WHERE owner_host_id = ?1 AND binding_kind = 'internal_client' AND state = 'active'
                     UNION
                     SELECT anchor_id FROM did_bindings
                     WHERE owner_host_id = ?1 AND binding_kind = 'internal_client' AND active = 1",
                )?;
                let rows = stmt.query_map(params![host_for_anchors], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row?);
                }
                Ok(out)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
        for anchor_id in anchors {
            if anchor_id.trim().is_empty() {
                continue;
            }
            self.revoke_anchor_confirmed(&anchor_id).await?;
        }
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute("DELETE FROM aimail_client_addresses WHERE owner_host_id = ?1", params![host])?;
                tx.execute(
                    "UPDATE api_keys SET is_active = 0, revoked_at = COALESCE(revoked_at, datetime('now'))
                     WHERE owner_host_id = ?1 AND is_active = 1",
                    params![host],
                )?;
                tx.execute(
                    "UPDATE did_bindings SET active = 0, is_primary = 0,
                         revoked_at = COALESCE(revoked_at, datetime('now'))
                     WHERE owner_host_id = ?1 AND binding_kind = 'internal_client' AND active = 1",
                    params![host],
                )?;
                tx.execute(
                    "UPDATE email_binding_references
                     SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2), updated_at = ?2
                     WHERE owner_host_id = ?1 AND binding_kind = 'internal_client' AND state = 'active'",
                    params![host, now],
                )?;
                tx.execute(
                    "UPDATE activation_codes SET revoked_at = COALESCE(revoked_at, ?2)
                     WHERE owner_host_id = ?1",
                    params![host, now],
                )?;
                tx.execute("UPDATE whitelists SET is_active = 0 WHERE owner_host_id = ?1", params![host])?;
                tx.execute("DELETE FROM attachment_permissions WHERE owner_host_id = ?1", params![host])?;
                tx.execute("DELETE FROM attachments_meta WHERE owner_host_id = ?1", params![host])?;
                tx.execute("DELETE FROM agent_state WHERE owner_host_id = ?1", params![host])?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn cleanup_pending_deliveries(&self, host_id: &str) -> Result<(), ProfileError> {
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "UPDATE pending_deliveries
                     SET cancelled_at = COALESCE(cancelled_at, ?2),
                         cancel_reason = COALESCE(cancel_reason, 'host_retired')
                     WHERE owner_host_id = ?1 AND status = 'pending'",
                    params![host, now],
                )?;
                tx.execute(
                    "UPDATE emails
                     SET cancelled_at = COALESCE(cancelled_at, ?2),
                         cancel_reason = COALESCE(cancel_reason, 'host_retired')
                     WHERE owner_host_id = ?1 AND status IN ('readying','ready','sending')",
                    params![host, now],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn cleanup_mailbox_quarantine(&self, host_id: &str) -> Result<(), ProfileError> {
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                let quarantined = tx.execute(
                    "UPDATE address_workspace_binding
                     SET quarantine_owner_host_id = COALESCE(quarantine_owner_host_id, owner_host_id),
                         owner_host_id = NULL, mailbox_state = 'quarantined',
                         mailbox_reset_required = 1, welcome_state = 'cancelled',
                         welcome_ready = 0, updated_at = ?2
                     WHERE owner_host_id = ?1",
                    params![host, now],
                )?;
                if quarantined > 0 {
                    tx.execute(
                        "UPDATE host_cleanup_jobs SET mailbox_reset_required = 1, updated_at = ?2
                         WHERE host_id = ?1",
                        params![host, now],
                    )?;
                }
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn cleanup_final_sweep(&self, host_id: &str) -> Result<(), ProfileError> {
        // §4.2 step 7: quarantine must have cleared owner_host_id while preserving the old Host
        // in quarantine_owner_host_id. Final sweep verifies both the cleared owner and the
        // pending-reset marker/flag rather than treating a retained owner as current.
        let host_for_leaf = host_id.to_string();
        let leaf: (i64, i64, i64) = self
            .db
            .call(move |conn| {
                conn.query_row(
                    "SELECT
                        (SELECT COUNT(*) FROM address_workspace_binding
                         WHERE owner_host_id = ?1),
                        (SELECT COUNT(*) FROM address_workspace_binding
                         WHERE quarantine_owner_host_id = ?1
                           AND NOT (owner_host_id IS NULL AND mailbox_state = 'quarantined'
                                    AND mailbox_reset_required = 1)),
                        (SELECT COUNT(*) FROM address_workspace_binding
                         WHERE quarantine_owner_host_id = ?1 AND owner_host_id IS NULL
                           AND mailbox_state = 'quarantined' AND mailbox_reset_required = 1)",
                    params![host_for_leaf],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(Into::into)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
        if leaf.0 > 0 {
            return Err(ProfileError::from_code("host_cleanup_blocked")
                .with_detail("final sweep finds a retained mailbox owner"));
        }
        if leaf.1 > 0 {
            return Err(ProfileError::from_code("host_cleanup_blocked")
                .with_detail("final sweep finds an invalid quarantine leaf"));
        }
        let job = self.get_cleanup_job(host_id).await?;
        if job.as_ref().is_some_and(|job| job.mailbox_reset_required) && leaf.2 == 0 {
            return Err(ProfileError::from_code("host_cleanup_blocked")
                .with_detail("final sweep expects a quarantined pending-reset mailbox"));
        }
        if self.has_active_owner_assets(host_id).await? {
            return Err(ProfileError::from_code("host_cleanup_blocked")
                .with_detail("final sweep still finds owner-scoped active assets"));
        }
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "UPDATE host_cleanup_jobs
                     SET state = 'completed', phase = 'done', completed_at = ?2,
                         next_attempt_at = NULL, lease_owner = NULL, lease_expires_at = NULL,
                         updated_at = ?2
                     WHERE host_id = ?1",
                    params![host, now],
                )?;
                audit_tx(
                    tx,
                    &host,
                    "cleanup_completed",
                    "worker",
                    WORKER_ID,
                    None,
                    now,
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    async fn has_active_owner_assets(&self, host_id: &str) -> Result<bool, ProfileError> {
        Ok(!self.active_cleanup_targets(host_id).await?.is_empty())
    }

    /// Scan every fenced Host and all durable owner tables/anchor references. Missing jobs are
    /// created; completed or blocked jobs with active targets are reopened at the earliest phase
    /// that owns a live target. Already-running work is never rewritten by a rescan.
    pub async fn rescan_cleanup_jobs(&self) -> Result<(), ProfileError> {
        for host_id in self.owned_host_ids().await? {
            if let Err(error) = self.rescan_cleanup_host(&host_id).await {
                tracing::warn!(
                    operation = "profile_cleanup_rescan_host_failed",
                    host_id = %host_id,
                    error = %error
                );
            }
        }
        Ok(())
    }

    pub async fn rescan_cleanup_host(&self, host_id: &str) -> Result<(), ProfileError> {
        let Some(fence) = self.get_fence(host_id).await? else {
            return Ok(());
        };
        let active = self.active_cleanup_targets(host_id).await?;
        let job = self.get_cleanup_job(host_id).await?;
        let earliest = earliest_phase(&active);
        let host = host_id.to_string();
        let now = super::chain::unix_now() as i64;
        match job {
            None => {
                self.db
                    .call_tx(move |tx| {
                        tx.execute(
                            "INSERT INTO host_cleanup_jobs
                                (host_id, state, phase, attempts, next_attempt_at,
                                 mailbox_reset_required, created_at, updated_at)
                             VALUES (?1, 'pending', ?2, 0, ?3, 0, ?3, ?3)
                             ON CONFLICT(host_id) DO NOTHING",
                            params![host, earliest, now],
                        )?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| {
                        ProfileError::from_code("internal_error").with_detail(e.to_string())
                    })?;
            }
            Some(job) if job.state == "completed" => {
                if active.is_empty() {
                    return Ok(());
                }
                let host = host_id.to_string();
                let phase = earliest.clone();
                self.db
                    .call_tx(move |tx| {
                        tx.execute(
                            "UPDATE host_cleanup_jobs
                             SET state='pending', phase=?2, attempts=0, completed_at=NULL,
                                 next_attempt_at=?3, lease_owner=NULL, lease_expires_at=NULL,
                                 last_error_code=NULL, last_error_detail=NULL, updated_at=?3
                             WHERE host_id=?1 AND state='completed'",
                            params![host, phase, now],
                        )?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| {
                        ProfileError::from_code("internal_error").with_detail(e.to_string())
                    })?;
            }
            Some(job) if job.state == "blocked" => {
                if active.is_empty() || fence.attestation_state != "verified" {
                    return Ok(());
                }
                let host = host_id.to_string();
                let phase = earliest.clone();
                self.db
                    .call_tx(move |tx| {
                        tx.execute(
                            "UPDATE host_cleanup_jobs
                             SET state='pending', phase=?2, attempts=0, completed_at=NULL,
                                 next_attempt_at=?3, lease_owner=NULL, lease_expires_at=NULL,
                                 last_error_code=NULL, last_error_detail=NULL, updated_at=?3
                             WHERE host_id=?1 AND state='blocked'",
                            params![host, phase, now],
                        )?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| {
                        ProfileError::from_code("internal_error").with_detail(e.to_string())
                    })?;
            }
            Some(_) => {}
        }
        // Reset/record pending per-target ledger entries for every currently active target.
        for phase in [
            "external_anchors",
            "external_applications",
            "external_bindings",
            "client_sessions",
            "client_records",
            "pending_deliveries",
            "mailbox_quarantine",
        ] {
            let targets = self.phase_targets(host_id, phase).await?;
            if !targets.is_empty() {
                self.action_pending(host_id, phase, &targets).await?;
            }
        }
        Ok(())
    }

    /// Background lifecycle poller and cleanup driver. Cancellation is cooperative.
    pub async fn run_background(
        self: std::sync::Arc<Self>,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        let interval = self.host_poll_interval_secs.max(1);
        let rescan_interval = self.cleanup_rescan_interval_secs.clamp(5, 300);
        let mut next_rescan = tokio::time::Instant::now();
        loop {
            if let Err(error) = self.poll_owned_hosts().await {
                tracing::warn!(operation = "profile_poll_tick_failed", error = %error);
            }
            if next_rescan <= tokio::time::Instant::now() {
                if let Err(error) = self.rescan_cleanup_jobs().await {
                    tracing::warn!(operation = "profile_cleanup_rescan_failed", error = %error);
                }
                next_rescan =
                    tokio::time::Instant::now() + std::time::Duration::from_secs(rescan_interval);
            }
            for _ in 0..32 {
                match self.process_cleanup_jobs_once().await {
                    Ok(Some(host_id)) => {
                        tracing::info!(operation = "profile_cleanup_tick", host_id = %host_id);
                    }
                    Ok(None) => break,
                    Err(error) => {
                        tracing::warn!(operation = "profile_cleanup_tick_failed", error = %error);
                        break;
                    }
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(interval)) => {}
            }
        }
    }
}

fn earliest_phase(targets: &[(String, String, String)]) -> String {
    const ORDER: &[&str] = &[
        "external_anchors",
        "external_applications",
        "external_bindings",
        "client_sessions",
        "client_records",
        "pending_deliveries",
        "mailbox_quarantine",
    ];
    ORDER
        .iter()
        .find(|phase| targets.iter().any(|(p, _, _)| p == *phase))
        .copied()
        .unwrap_or("external_anchors")
        .to_string()
}
