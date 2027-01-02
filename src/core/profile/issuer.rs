//! Frozen 04 §1.5 Gateway ServiceIdentity `service_issuer` currentness.

use chain_sdk::{ServiceIdentityState, ServiceRole, ServiceRoleBindingState};
use did_sdk::host_lifecycle::{
    AuthorityKeyBindingStatusKind, AuthorityKeyRole, AuthorityPrincipalKind,
};
use rusqlite::params;

use super::chain::ChainReadError;
use super::types::ProfileError;
use super::{fresh_nonce64, ProfileRuntime};

#[derive(Debug, Clone)]
pub struct CurrentIssuer {
    pub key_did: String,
    pub gateway_service_id: String,
    pub verification_method: String,
    pub scope: String,
}

impl ProfileRuntime {
    fn local_issuer(&self) -> Result<(String, String, String), ProfileError> {
        let issuer_did = self
            .service_identity
            .issuer_did
            .clone()
            .ok_or_else(|| ProfileError::from_code("gateway_issuer_unavailable"))?;
        let method = self
            .service_identity
            .issuer_verification_method
            .clone()
            .ok_or_else(|| ProfileError::from_code("gateway_issuer_unavailable"))?;
        if self.service_identity.service_id != self.gateway_service_id {
            return Err(
                ProfileError::from_code("authority_key_role_conflict").with_detail(
                    "configured Gateway ServiceID does not match the loaded ServiceIdentity",
                ),
            );
        }
        if !self.configured_issuer_method.is_empty() && self.configured_issuer_method != method {
            return Err(
                ProfileError::from_code("gateway_issuer_unavailable").with_detail(
                    "configured issuer verification method does not match ServiceIdentity",
                ),
            );
        }
        if self.issuer_scope.trim().is_empty() {
            return Err(ProfileError::from_code("gateway_issuer_unavailable")
                .with_detail("issuer scope must be configured non-empty"));
        }
        Ok((issuer_did, method, self.issuer_scope.clone()))
    }

    /// Verify the Gateway's own current registered issuer. This performs fresh signed chain-owner
    /// reads on every call; it never treats a pin or the local ServiceIdentity as authority.
    pub async fn ensure_issuer_current(&self) -> Result<CurrentIssuer, ProfileError> {
        let (issuer_did, method, scope) = self.local_issuer()?;
        let registry_nonce = fresh_nonce64();
        let status = self
            .reader
            .authority_key_binding_status(&issuer_did, &registry_nonce)
            .await
            .map_err(|e| {
                ProfileError::from_code("gateway_authority_registry_unavailable")
                    .with_detail(e.to_string())
            })?;
        if status.key_did != issuer_did {
            return Err(
                ProfileError::from_code("gateway_authority_registry_unavailable")
                    .with_detail("authority-key status names a different key"),
            );
        }
        let mut registry_current = false;
        match status.status {
            AuthorityKeyBindingStatusKind::Unbound => {}
            AuthorityKeyBindingStatusKind::Bound => {
                let binding = status.binding.ok_or_else(|| {
                    ProfileError::from_code("gateway_authority_registry_unavailable")
                        .with_detail("bound authority-key status has no binding")
                })?;
                if binding.role != AuthorityKeyRole::ServiceIssuer
                    || binding.principal_kind != AuthorityPrincipalKind::Service
                    || binding.principal_id != self.gateway_service_id
                {
                    return Err(ProfileError::from_code("authority_key_role_conflict"));
                }
                let exact_method = binding.verification_method.as_deref() == Some(method.as_str());
                registry_current = exact_method && binding.retired_at.is_none();
            }
        }

        let identity_nonce = fresh_nonce64();
        let identity = self
            .reader
            .service_identity(&self.gateway_service_id, &identity_nonce)
            .await
            .map_err(|e| {
                ProfileError::from_code("gateway_authority_registry_unavailable")
                    .with_detail(e.to_string())
            })?;
        if identity.service_id != self.gateway_service_id {
            return Err(ProfileError::from_code("authority_key_role_conflict"));
        }
        if identity.state != ServiceIdentityState::Active {
            return Err(ProfileError::from_code("authority_key_retired"));
        }

        let now = super::chain::unix_now();
        let at_method: Vec<_> = identity
            .role_bindings
            .iter()
            .filter(|binding| binding.verification_method == method)
            .collect();
        let active: Vec<_> = at_method
            .iter()
            .filter(|binding| {
                binding.state == ServiceRoleBindingState::Active && binding.is_valid_at(now)
            })
            .collect();
        if active.len() > 1 {
            return Err(ProfileError::from_code("service_not_current"));
        }
        if let Some(current) = active.first() {
            if current.role != ServiceRole::Issuer
                || current.scope.as_deref() != Some(scope.as_str())
            {
                return Err(ProfileError::from_code("service_not_allowed"));
            }
            if !registry_current {
                return Err(ProfileError::from_code("authority_key_retired"));
            }
            return Ok(CurrentIssuer {
                key_did: issuer_did,
                gateway_service_id: self.gateway_service_id.clone(),
                verification_method: method,
                scope,
            });
        }
        // No current active binding at the exact method. A terminal or time-lapsed issuer
        // lifetime is `authority_key_retired`; an auth-only/never-authorized method is
        // `service_not_allowed`.
        if at_method.iter().any(|binding| {
            binding.role == ServiceRole::Issuer
                && (binding.state != ServiceRoleBindingState::Active || !binding.is_valid_at(now))
        }) {
            return Err(ProfileError::from_code("authority_key_retired"));
        }
        Err(ProfileError::from_code("service_not_allowed"))
    }

    /// Reconcile durable objects signed by a previously active Gateway issuer. This is not Host
    /// retirement: external address bindings stay active and are never released to another Host;
    /// old AddressHostBindings and client authority become historical and must be reissued under
    /// the current issuer by the same Host.
    pub async fn reconcile_gateway_issuer_rotation(&self) -> Result<CurrentIssuer, ProfileError> {
        let current = self.ensure_issuer_current().await?;
        let key = current.key_did.clone();
        let now = super::chain::unix_now() as i64;
        self.db
            .call_tx(move |tx| {
                tx.execute(
                    "UPDATE client_host_bindings
                     SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                         revocation_reason = COALESCE(revocation_reason, 'gateway_issuer_rotated')
                     WHERE issuer <> ?1 AND state = 'active'",
                    params![key, now],
                )?;
                tx.execute(
                    "UPDATE host_sessions
                     SET state = 'revoked', revoked_at = COALESCE(revoked_at, ?2),
                         revocation_reason = COALESCE(revocation_reason, 'gateway_issuer_rotated')
                     WHERE issuer <> ?1 AND state = 'active'",
                    params![key, now],
                )?;
                tx.execute(
                    "UPDATE address_host_bindings
                     SET state = 'revoked', revoked_at = COALESCE(revoked_at, datetime('now')),
                         updated_at = datetime('now')
                     WHERE issuer_did <> ?1 AND state = 'active'",
                    params![key],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| ProfileError::from_code("internal_error").with_detail(e.to_string()))?;
        Ok(current)
    }

    /// Sign raw bytes after proving the local issuer is current. This intentionally bypasses
    /// chain-sdk ServiceSigner's base64url attestation nonce and active-only role lookup.
    pub async fn sign_as_issuer(
        &self,
        payload: &[u8],
    ) -> Result<(CurrentIssuer, String), ProfileError> {
        let current = self.ensure_issuer_current().await?;
        let signature = self
            .service_identity
            .sign_issuer(payload)
            .await
            .map_err(|e| {
                ProfileError::from_code("gateway_issuer_unavailable").with_detail(e.to_string())
            })?;
        Ok((current, hex::encode(signature)))
    }

    /// Sign an existing line-based HostBindingClaims authority proof payload.
    pub async fn sign_host_binding_claims(&self, payload: &[u8]) -> Result<Vec<u8>, ProfileError> {
        self.ensure_issuer_current().await?;
        self.service_identity
            .sign_issuer(payload)
            .await
            .map_err(|e| {
                ProfileError::from_code("gateway_issuer_unavailable").with_detail(e.to_string())
            })
    }

    /// Verify that a signer key is distinct from Host keys participating in this operation.
    pub fn ensure_issuer_distinct_from_host(
        &self,
        issuer: &str,
        host_ids: &[&str],
    ) -> Result<(), ProfileError> {
        if let Some(authority) = self.host_authority.as_ref() {
            if authority.host_ref().host_id == issuer {
                return Err(ProfileError::from_code("authority_key_role_conflict")
                    .with_detail("Gateway issuer equals the Gateway Host key"));
            }
        }
        if host_ids.contains(&issuer) {
            return Err(ProfileError::from_code("authority_key_role_conflict")
                .with_detail("Gateway issuer equals a HostKey it is asked to authenticate"));
        }
        Ok(())
    }
}

impl From<ChainReadError> for ProfileError {
    fn from(value: ChainReadError) -> Self {
        match value {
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
                ProfileError::from_code("chain_owner_attestation_roots_unavailable").with_detail(v)
            }
        }
    }
}
