//! B3 ClientHostBinding/HostSession verification, subject proofs and owner membership lookups.

use base64::Engine as _;
use chain_sdk::did_sdk::host::{HostExecutionProof, HostKeyBinding};
use rusqlite::{params, OptionalExtension};
use serde_json::Value;

use super::types::*;
use super::ProfileRuntime;

pub const HOST_SESSION_HEADER: &str = "x-aimail-host-session";
pub const SUBJECT_TIMESTAMP_HEADER: &str = "x-aimail-subject-timestamp";
pub const SUBJECT_NONCE_HEADER: &str = "x-aimail-subject-nonce";
pub const SUBJECT_SIGNATURE_HEADER: &str = "x-aimail-subject-signature";

type OwnerMembershipRow = (
    String,
    String,
    i64,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<i64>,
    Option<String>,
);

#[derive(Debug, Clone)]
pub struct SessionPrincipal {
    pub session_id: String,
    pub subject_did: String,
    pub owner_host_id: String,
    pub client_host_binding_id: String,
    pub client_did: String,
    pub scopes: Vec<String>,
    pub issuer: String,
    pub host_key_binding_hash: String,
    pub hia_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct HostProofAuth {
    pub host_id: String,
    pub host_key_binding_hash: String,
    pub proof: HostExecutionProof,
}

#[derive(Debug, Clone)]
pub struct ClientBindingRow {
    pub binding_id: String,
    pub issuer: String,
    pub gateway_service_id: String,
    pub client_did: String,
    pub owner_host_id: String,
    pub host_key_binding_hash: String,
    pub hia_id: String,
    pub scopes: Vec<String>,
    pub issued_at: i64,
    pub valid_from: i64,
    pub valid_until: i64,
    pub state: String,
    pub object_json: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct HostSessionRow {
    pub session_id: String,
    pub issuer: String,
    pub subject_did: String,
    pub owner_host_id: String,
    pub client_host_binding_id: String,
    pub host_key_binding_hash: String,
    pub hia_id: String,
    pub scopes: Vec<String>,
    pub parent_session_id: Option<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub state: String,
    pub object_json: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct OwnerMembership {
    pub address: String,
    pub system_id: String,
    pub owner_host_id: String,
    pub mailbox_generation: i64,
    pub holder_host_id: String,
    pub mailbox_state: String,
    pub mailbox_reset_required: bool,
}

impl ProfileRuntime {
    pub async fn load_client_binding(
        &self,
        binding_id: &str,
    ) -> Result<Option<ClientBindingRow>, ProfileError> {
        let binding_id = binding_id.to_string();
        self.db
            .call(move |conn| {
                conn.query_row(
                    "SELECT binding_id, issuer, gateway_service_id, client_did, owner_host_id,
                            host_key_binding_hash, hia_id, scopes_json, issued_at, valid_from,
                            valid_until, state, object_json, signature
                     FROM client_host_bindings WHERE binding_id = ?1",
                    params![binding_id],
                    row_client_binding,
                )
                .optional()
                .map_err(Into::into)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    pub async fn load_host_session(
        &self,
        session_id: &str,
    ) -> Result<Option<HostSessionRow>, ProfileError> {
        let session_id = session_id.to_string();
        self.db
            .call(move |conn| {
                conn.query_row(
                    "SELECT session_id, issuer, subject_did, owner_host_id, client_host_binding_id,
                            host_key_binding_hash, hia_id, scopes_json, parent_session_id,
                            issued_at, expires_at, state, object_json, signature
                     FROM host_sessions WHERE session_id = ?1",
                    params![session_id],
                    row_host_session,
                )
                .optional()
                .map_err(Into::into)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    /// Look up an owner's current internal membership; owner-bound legacy or cross-owner targets
    /// are refused, as are quarantined/current-generation-mismatched rows.
    pub async fn owner_membership(
        &self,
        address: &str,
        owner_host_id: &str,
    ) -> Result<OwnerMembership, ProfileError> {
        let address = address.trim().to_ascii_lowercase();
        let owner = owner_host_id.to_string();
        let address_for_query = address.clone();
        let row = self
            .db
            .call(move |conn| {
                let row: Option<OwnerMembershipRow> = conn
                    .query_row(
                        "SELECT a.system_id, a.host_id, a.mailbox_generation,
                                b.owner_host_id, b.mailbox_generation, b.mailbox_state,
                                b.mailbox_reset_required, b.holder_host_id
                         FROM aimail_client_addresses a
                         LEFT JOIN address_workspace_binding b ON b.email_address = lower(a.address)
                         WHERE lower(a.address) = ?1",
                        params![address_for_query],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                                r.get(7)?,
                            ))
                        },
                    )
                    .optional()?;
                Ok(row)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?
            .ok_or_else(|| ProfileError::from_code("host_owner_mismatch"))?;
        let (
            system_id,
            holder,
            membership_generation,
            binding_owner,
            binding_generation,
            mailbox_state,
            reset_required,
            binding_holder,
        ) = row;
        if binding_owner.as_deref() != Some(owner.as_str()) {
            return Err(ProfileError::from_code("host_owner_mismatch"));
        }
        if reset_required.unwrap_or(0) != 0 {
            return Err(ProfileError::from_code("mailbox_quarantined"));
        }
        if mailbox_state.as_deref() != Some("active") {
            return Err(ProfileError::from_code("mailbox_quarantined"));
        }
        if binding_generation != Some(membership_generation) {
            return Err(ProfileError::from_code("mailbox_generation_mismatch"));
        }
        if binding_holder.as_deref() != Some(holder.as_str()) {
            return Err(ProfileError::from_code("host_owner_mismatch"));
        }
        Ok(OwnerMembership {
            address,
            system_id,
            owner_host_id: owner,
            mailbox_generation: membership_generation,
            holder_host_id: holder,
            mailbox_state: mailbox_state.unwrap_or_default(),
            mailbox_reset_required: reset_required.unwrap_or(0) != 0,
        })
    }

    pub async fn address_owner_host_id(
        &self,
        address: &str,
    ) -> Result<Option<String>, ProfileError> {
        let address = address.trim().to_ascii_lowercase();
        self.db
            .call(move |conn| {
                conn.query_row(
                    "SELECT owner_host_id FROM aimail_client_addresses WHERE lower(address) = ?1",
                    params![address],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()
                .map(|v| v.flatten())
                .map_err(Into::into)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    pub async fn api_key_owner_host_id(&self, id: i64) -> Result<Option<String>, ProfileError> {
        self.db
            .call(move |conn| {
                conn.query_row(
                    "SELECT owner_host_id FROM api_keys WHERE id = ?1",
                    params![id],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()
                .map(|v| v.flatten())
                .map_err(Into::into)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    pub async fn owner_memberships(
        &self,
        owner_host_id: &str,
    ) -> Result<Vec<OwnerMembership>, ProfileError> {
        let owner = owner_host_id.to_string();
        self.db
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT a.address, a.system_id, a.host_id, a.mailbox_generation,
                            b.owner_host_id, b.mailbox_generation, b.mailbox_state,
                            b.mailbox_reset_required, b.holder_host_id
                     FROM aimail_client_addresses a
                     JOIN address_workspace_binding b ON b.email_address = lower(a.address)
                     WHERE a.owner_host_id = ?1 AND b.owner_host_id = ?1
                       AND a.mailbox_generation = b.mailbox_generation
                       AND b.mailbox_state = 'active' AND b.mailbox_reset_required = 0
                       AND a.host_id = b.holder_host_id
                     ORDER BY a.address",
                )?;
                let rows = stmt.query_map(params![owner], |r| {
                    Ok(OwnerMembership {
                        address: r.get(0)?,
                        system_id: r.get(1)?,
                        owner_host_id: r.get::<_, String>(4)?,
                        mailbox_generation: r.get(3)?,
                        holder_host_id: r.get(8)?,
                        mailbox_state: r.get(6)?,
                        mailbox_reset_required: r.get::<_, i64>(7)? != 0,
                    })
                })?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row?);
                }
                Ok(out)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    pub async fn client_has_owner_bound_membership(
        &self,
        aimail_client_id: &str,
    ) -> Result<bool, ProfileError> {
        let client = aimail_client_id.to_string();
        self.db
            .call(move |conn| {
                let count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM aimail_client_addresses
                     WHERE aimail_client_id = ?1 AND owner_host_id IS NOT NULL",
                    params![client],
                    |r| r.get(0),
                )?;
                Ok(count > 0)
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))
    }

    /// Verify a HOST-mode HostExecutionProof against its supplied self-signed HKB. This does not
    /// trust local currentness and does not consume the nonce; callers must still perform the
    /// fence, local target checks and fresh HostLifecycle gate.
    pub fn verify_host_proof(
        &self,
        host_key_binding: &HostKeyBinding,
        proof: &HostExecutionProof,
        purpose: &str,
        payload: &[u8],
    ) -> Result<HostProofAuth, ProfileError> {
        let now = super::chain::unix_now();
        host_key_binding.verify_self().map_err(|e| {
            ProfileError::from_code("host_proof_invalid").with_detail(e.to_string())
        })?;
        if !host_key_binding.is_valid_at(now) {
            return Err(ProfileError::from_code("host_proof_invalid")
                .with_detail("HostKeyBinding is outside its validity window"));
        }
        if proof.purpose != purpose {
            return Err(ProfileError::from_code("host_proof_invalid")
                .with_detail("HostExecutionProof purpose mismatch"));
        }
        if now.abs_diff(proof.issued_at) > 300 {
            return Err(ProfileError::from_code("host_proof_stale"));
        }
        proof.verify(payload, host_key_binding).map_err(|e| {
            ProfileError::from_code("host_proof_invalid").with_detail(e.to_string())
        })?;
        Ok(HostProofAuth {
            host_id: host_key_binding.host_id.clone(),
            host_key_binding_hash: host_key_binding.binding_hash(),
            proof: proof.clone(),
        })
    }

    pub async fn consume_host_proof_nonce(
        &self,
        host_id: &str,
        nonce: &str,
        purpose: &str,
    ) -> Result<(), ProfileError> {
        let host_id = host_id.to_string();
        let nonce = nonce.to_string();
        let purpose = purpose.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                let fenced: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM host_retirements WHERE host_id = ?1",
                        params![host_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if fenced.is_some() {
                    return Err(crate::core::errors::AppError::Conflict(
                        "host_retired".into(),
                    ));
                }
                tx.execute(
                    "DELETE FROM host_proof_nonces WHERE expires_at <= ?1",
                    params![now],
                )?;
                let existing: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM host_proof_nonces WHERE host_id = ?1 AND nonce = ?2",
                        params![host_id, nonce],
                        |r| r.get(0),
                    )
                    .optional()?;
                if existing.is_some() {
                    return Err(crate::core::errors::AppError::Conflict(
                        "host_proof_replayed".into(),
                    ));
                }
                tx.execute(
                    "INSERT INTO host_proof_nonces (host_id, nonce, purpose, expires_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![host_id, nonce, purpose, now + 900],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| match e {
                crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
                other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
            })
    }

    async fn consume_subject_nonce(
        &self,
        subject_did: &str,
        nonce: &str,
    ) -> Result<(), ProfileError> {
        let subject = subject_did.to_string();
        let nonce = nonce.to_string();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "DELETE FROM host_session_nonces WHERE expires_at <= ?1",
                    params![now],
                )?;
                let existing: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM host_session_nonces WHERE subject_did = ?1 AND nonce = ?2",
                        params![subject, nonce],
                        |r| r.get(0),
                    )
                    .optional()?;
                if existing.is_some() {
                    return Err(crate::core::errors::AppError::Conflict(
                        "subject_proof_replayed".into(),
                    ));
                }
                tx.execute(
                    "INSERT INTO host_session_nonces (subject_did, nonce, expires_at)
                     VALUES (?1, ?2, ?3)",
                    params![subject, nonce, now + SUBJECT_NONCE_RETENTION_SECS as i64],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| match e {
                crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
                other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
            })
    }

    /// HostSession `leave`: remove only the owner membership row, never the mailbox/workspace
    /// owner, holder, generation or external address uniqueness.
    pub async fn leave_owner_membership(
        &self,
        owner_host_id: &str,
        address: &str,
    ) -> Result<bool, ProfileError> {
        let owner = owner_host_id.to_string();
        let address = address.trim().to_ascii_lowercase();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                let fenced: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM host_retirements WHERE host_id = ?1",
                    params![owner],
                    |r| r.get(0),
                )?;
                if fenced > 0 {
                    return Err(crate::core::errors::AppError::Conflict(
                        "host_retired".into(),
                    ));
                }
                let removed = tx.execute(
                    "DELETE FROM aimail_client_addresses
                     WHERE lower(address) = lower(?1) AND owner_host_id = ?2",
                    params![address, owner],
                )?;
                if removed > 0 {
                    tx.execute(
                        "INSERT INTO aimail_client_leaves
                            (aimail_client_id, address, system_id, actor, created_at)
                         VALUES (?1, ?2, ?3, ?4, datetime('now'))",
                        params![
                            format!("profile-owner:{owner}"),
                            address,
                            "",
                            format!("host-session:{owner}")
                        ],
                    )?;
                }
                let _ = now;
                Ok(removed > 0)
            })
            .await
            .map_err(|e| match e {
                crate::core::errors::AppError::Conflict(code) => ProfileError::from_code(code),
                other => ProfileError::from_code("internal_error").with_detail(other.to_string()),
            })
    }

    /// Lightweight per-frame stream revalidation: active session/binding, fence, fresh
    /// HostLifecycle and current Gateway issuer. It never re-consumes a subject nonce.
    pub async fn revalidate_session_principal(
        &self,
        principal: &SessionPrincipal,
    ) -> Result<(), ProfileError> {
        let now = super::chain::unix_now() as i64;
        let session = self
            .load_host_session(&principal.session_id)
            .await?
            .ok_or_else(|| ProfileError::from_code("host_session_not_found"))?;
        if session.state == "revoked" {
            return Err(ProfileError::from_code("host_session_revoked"));
        }
        if session.state == "expired" || session.expires_at <= now {
            return Err(ProfileError::from_code("host_session_expired"));
        }
        let binding = self
            .load_client_binding(&principal.client_host_binding_id)
            .await?
            .ok_or_else(|| ProfileError::from_code("client_host_binding_not_found"))?;
        if binding.state != "active" || binding.valid_until <= now {
            return Err(ProfileError::from_code("client_host_binding_revoked"));
        }
        if binding.owner_host_id != principal.owner_host_id
            || binding.host_key_binding_hash != principal.host_key_binding_hash
            || binding.hia_id != principal.hia_id
        {
            return Err(ProfileError::from_code("host_session_invalid"));
        }
        if self.get_fence(&principal.owner_host_id).await?.is_some() {
            return Err(ProfileError::from_code("host_retired"));
        }
        let lifecycle = self.fresh_lifecycle(&principal.owner_host_id).await?;
        self.apply_lifecycle_gate(&principal.owner_host_id, &lifecycle)
            .await?;
        if lifecycle.host_key_binding_hash != principal.host_key_binding_hash
            || lifecycle.hia_id != principal.hia_id
        {
            return Err(ProfileError::from_code("host_lifecycle_mismatch"));
        }
        let current = self.ensure_issuer_current().await?;
        if current.key_did != principal.issuer || current.key_did != binding.issuer {
            return Err(ProfileError::from_code("authority_key_retired"));
        }
        Ok(())
    }

    /// Authenticate a SESSION-mode request. It verifies the signed HostSession envelope, the
    /// stored row, the subject request proof, nonce replay, local fence, fresh HostLifecycle,
    /// binding state and Gateway issuer currentness. The caller still enforces route scope and
    /// owner-address/mailbox-generation membership.
    pub async fn authenticate_session_request(
        &self,
        headers: &axum::http::HeaderMap,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<SessionPrincipal, ProfileError> {
        let session_raw = single_header(headers, HOST_SESSION_HEADER)
            .ok_or_else(|| ProfileError::from_code("host_session_required"))?;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(session_raw.trim())
            .map_err(|_| ProfileError::from_code("host_session_invalid"))?;
        let value: Value = serde_json::from_slice(&decoded)
            .map_err(|_| ProfileError::from_code("host_session_invalid"))?;
        let canonical = did_sdk::keyvault_core::sd::canonical_json(&value);
        if canonical.as_bytes() != decoded.as_slice() {
            return Err(ProfileError::from_code("host_session_invalid")
                .with_detail("HostSession header is not canonical JSON"));
        }
        let session: HostSession = serde_json::from_value(value).map_err(|e| {
            ProfileError::from_code("host_session_invalid").with_detail(e.to_string())
        })?;
        if session.profile != HOST_SESSION_PROFILE || session.state != "active" {
            return Err(ProfileError::from_code("host_session_invalid"));
        }
        session.verify_signature().map_err(|e| {
            ProfileError::from_code("host_session_invalid")
                .with_detail(e.detail.unwrap_or_default())
        })?;

        let timestamp_raw = single_header(headers, SUBJECT_TIMESTAMP_HEADER)
            .ok_or_else(|| ProfileError::from_code("subject_proof_required"))?;
        let nonce = single_header(headers, SUBJECT_NONCE_HEADER)
            .ok_or_else(|| ProfileError::from_code("subject_proof_required"))?;
        let signature = single_header(headers, SUBJECT_SIGNATURE_HEADER)
            .ok_or_else(|| ProfileError::from_code("subject_proof_required"))?;
        let timestamp: u64 = timestamp_raw
            .trim()
            .parse()
            .map_err(|_| ProfileError::from_code("subject_proof_invalid"))?;
        validate_hex(nonce.trim(), 64, "subject_proof_invalid")?;
        validate_hex(signature.trim(), 128, "subject_proof_invalid")?;
        let now = super::chain::unix_now();
        if now.abs_diff(timestamp) > SUBJECT_PROOF_MAX_SKEW_SECS {
            return Err(ProfileError::from_code("subject_proof_stale"));
        }
        let proof_value = serde_json::json!({
            "method": method.to_ascii_uppercase(),
            "path": path_and_query,
            "body_hash": did_sdk::host::proof::payload_hash(body),
            "session_id": session.session_id,
            "subject_did": session.subject_did,
            "timestamp": timestamp,
            "nonce": nonce.trim(),
        });
        let input = signing_input(HOST_SESSION_REQUEST_DOMAIN, &proof_value)?;
        verify_did_key_signature(&session.subject_did, &input, signature.trim())
            .map_err(|e| ProfileError::from_code("subject_proof_invalid").with_detail(e))?;
        self.consume_subject_nonce(&session.subject_did, nonce.trim())
            .await?;

        let stored = self
            .load_host_session(&session.session_id)
            .await?
            .ok_or_else(|| ProfileError::from_code("host_session_not_found"))?;
        if stored.object_json != canonical
            || stored.session_id != session.session_id
            || stored.issuer != session.issuer
            || stored.subject_did != session.subject_did
            || stored.owner_host_id != session.owner_host_id
            || stored.client_host_binding_id != session.client_host_binding_id
            || stored.host_key_binding_hash != session.host_key_binding_hash
            || stored.hia_id != session.hia_id
        {
            return Err(ProfileError::from_code("host_session_invalid"));
        }
        if stored.state == "revoked" {
            return Err(ProfileError::from_code("host_session_revoked"));
        }
        if stored.state == "expired" || stored.expires_at <= now as i64 {
            return Err(ProfileError::from_code("host_session_expired"));
        }
        let binding = self
            .load_client_binding(&session.client_host_binding_id)
            .await?
            .ok_or_else(|| ProfileError::from_code("client_host_binding_not_found"))?;
        if binding.state == "revoked" {
            return Err(ProfileError::from_code("client_host_binding_revoked"));
        }
        if binding.state == "expired" || binding.valid_until <= now as i64 {
            return Err(ProfileError::from_code("client_host_binding_revoked"));
        }
        if binding.owner_host_id != session.owner_host_id
            || binding.host_key_binding_hash != session.host_key_binding_hash
            || binding.hia_id != session.hia_id
            || binding.issuer != session.issuer
        {
            return Err(ProfileError::from_code("host_session_invalid"));
        }
        let direct = session.subject_did == binding.client_did
            || session.subject_did == binding.owner_host_id;
        if !direct {
            if !binding.scopes.iter().any(|s| s == "session.delegate") {
                return Err(ProfileError::from_code("host_session_scope_denied"));
            }
            if session.scopes.iter().any(|s| s == "session.delegate") {
                return Err(ProfileError::from_code("host_session_scope_denied"));
            }
        }
        validate_scope_subset(&session.scopes, &binding.scopes)?;

        // Local fence before any chain read.
        if self.get_fence(&session.owner_host_id).await?.is_some() {
            return Err(ProfileError::from_code("host_retired"));
        }
        let lifecycle = self.fresh_lifecycle(&session.owner_host_id).await?;
        self.apply_lifecycle_gate(&session.owner_host_id, &lifecycle)
            .await?;
        if lifecycle.host_key_binding_hash != session.host_key_binding_hash
            || lifecycle.host_key_binding_hash != binding.host_key_binding_hash
            || lifecycle.hia_id != session.hia_id
            || lifecycle.hia_id != binding.hia_id
        {
            return Err(ProfileError::from_code("host_lifecycle_mismatch"));
        }
        // Fresh signature issuer currentness: old ClientHostBinding/HostSession objects signed by
        // a retired Gateway key are historical and never usable.
        let current = self.ensure_issuer_current().await?;
        if session.issuer != current.key_did
            || binding.issuer != current.key_did
            || session.gateway_service_id != current.gateway_service_id
        {
            return Err(ProfileError::from_code("authority_key_retired"));
        }
        Ok(SessionPrincipal {
            session_id: session.session_id,
            subject_did: session.subject_did,
            owner_host_id: session.owner_host_id,
            client_host_binding_id: session.client_host_binding_id,
            client_did: binding.client_did,
            scopes: session.scopes,
            issuer: session.issuer,
            host_key_binding_hash: session.host_key_binding_hash,
            hia_id: session.hia_id,
            issued_at: stored.issued_at,
            expires_at: stored.expires_at,
        })
    }
}

fn single_header<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

fn row_client_binding(row: &rusqlite::Row<'_>) -> rusqlite::Result<ClientBindingRow> {
    let scopes: String = row.get(7)?;
    Ok(ClientBindingRow {
        binding_id: row.get(0)?,
        issuer: row.get(1)?,
        gateway_service_id: row.get(2)?,
        client_did: row.get(3)?,
        owner_host_id: row.get(4)?,
        host_key_binding_hash: row.get(5)?,
        hia_id: row.get(6)?,
        scopes: serde_json::from_str(&scopes).unwrap_or_default(),
        issued_at: row.get(8)?,
        valid_from: row.get(9)?,
        valid_until: row.get(10)?,
        state: row.get(11)?,
        object_json: row.get(12)?,
        signature: row.get(13)?,
    })
}

fn row_host_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<HostSessionRow> {
    let scopes: String = row.get(7)?;
    Ok(HostSessionRow {
        session_id: row.get(0)?,
        issuer: row.get(1)?,
        subject_did: row.get(2)?,
        owner_host_id: row.get(3)?,
        client_host_binding_id: row.get(4)?,
        host_key_binding_hash: row.get(5)?,
        hia_id: row.get(6)?,
        scopes: serde_json::from_str(&scopes).unwrap_or_default(),
        parent_session_id: row.get(8)?,
        issued_at: row.get(9)?,
        expires_at: row.get(10)?,
        state: row.get(11)?,
        object_json: row.get(12)?,
        signature: row.get(13)?,
    })
}

pub async fn ensure_host_current_for_hkb(
    profile: &ProfileRuntime,
    host_id: &str,
    expected_hkb_hash: &str,
) -> Result<did_sdk::host_lifecycle::HostLifecycleStatus, ProfileError> {
    if profile.get_fence(host_id).await?.is_some() {
        return Err(ProfileError::from_code("host_retired"));
    }
    let lifecycle = profile.fresh_lifecycle(host_id).await?;
    profile.apply_lifecycle_gate(host_id, &lifecycle).await?;
    if lifecycle.host_key_binding_hash != expected_hkb_hash {
        return Err(ProfileError::from_code("host_lifecycle_mismatch"));
    }
    Ok(lifecycle)
}

pub fn client_scope_allows(scopes: &[String], required: &str) -> bool {
    scopes.iter().any(|s| s == required)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_session_profile_is_exact() {
        assert_eq!(HOST_SESSION_PROFILE, "aimail.host-session/v1");
        assert_eq!(CLIENT_HOST_BINDING_PROFILE, "aimail.client-host-binding/v1");
    }
}
