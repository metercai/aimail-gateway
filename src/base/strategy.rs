// Default (no-op) strategy implementations.
// Every trait method is a safe passthrough.

use async_trait::async_trait;

use crate::core::errors::AppResult;

use std::sync::Arc;

use crate::core::strategy::{
    AdmissionGate, ExtensionProviders, OutboundTransform, RouterHook, SystemStore,
};

// ── OutboundTransform ──

pub struct NoopOutboundTransform;

#[async_trait]
impl OutboundTransform for NoopOutboundTransform {
    async fn transform(&self, _raw: &[u8], _email_id: &str) -> Option<Vec<u8>> {
        None
    }
}

// ── AdmissionGate ──

pub struct BaseAdmissionGate;

#[async_trait]
impl AdmissionGate for BaseAdmissionGate {
    async fn admit_address(&self, _system_id: &str) -> AppResult<()> {
        Ok(())
    }
    async fn admit_domain(&self, _system_id: &str) -> AppResult<()> {
        Ok(())
    }
    async fn admit_board(&self, _system_id: &str) -> AppResult<()> {
        Ok(())
    }
}

// ── SystemStore ──

pub struct BaseSystemStore;

#[async_trait]
impl SystemStore for BaseSystemStore {
    async fn resolve_system(
        &self,
        _id: &str,
    ) -> AppResult<Option<crate::core::storage::SystemRecord>> {
        Ok(Some(crate::core::storage::SystemRecord {
            id: _id.into(),
            admin_email: "Admin".into(),
            limits_config: None,
            is_active: true,
            created_at: String::new(),
            // No per-system default here; the server falls back to the
            // config-file default (AdminConfig.manager_default).
            manager_address: String::new(),
        }))
    }
}

// ── RouterHook ──

pub struct BaseRouterHook(pub crate::core::api::types::HttpState);

impl RouterHook for BaseRouterHook {
    fn mount(&self, router: axum::Router) -> axum::Router {
        // Base has no edition-specific routes after Plan A: API key CRUD lives
        // in Advanced and the legacy batch activation-code route was retired.
        router
    }
}

// ── Base ExtensionProviders ───────────────────────────────────────

impl ExtensionProviders {
    /// Create providers with Base (no-op) implementations.
    pub fn base() -> Self {
        Self {
            admission_gate: Arc::new(BaseAdmissionGate),
            outbound: Arc::new(NoopOutboundTransform),
        }
    }
}
