//! Shared request-auth principal types.
//!
//! Handlers used to receive `ApiKeyRecord` directly. DID requests therefore
//! had to synthesize a fake key row (`id = 0`), which leaked into ownership
//! checks. A `Principal` is now the handler-facing identity for both HMAC
//! management keys and DID agents; API-key rows remain only in the database
//! and the management CRUD surface.

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::response::Json;

use crate::core::api::types::ErrorResponse;
use crate::core::storage::ApiKeyRecord;

/// How the request authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    Hmac,
    Did,
    HostSession,
}

/// Handler-facing authenticated identity.
///
/// `id` is `None` for DID agents: there is no API-key row to pretend to be.
#[derive(Debug, Clone)]
pub struct Principal {
    pub id: Option<i64>,
    pub system_id: String,
    pub email_address: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub category: String,
    pub scheme: AuthScheme,
    /// Resolved Profile owner Host for a HostSession/PC request. `None` is the legacy
    /// ownerless service-account context and must only ever see ownerless rows.
    pub owner_host_id: Option<String>,
    /// Resolved mailbox generation pinned by the HostSession at request resolution time.
    pub mailbox_generation: Option<i64>,
}

impl From<ApiKeyRecord> for Principal {
    fn from(record: ApiKeyRecord) -> Self {
        Self {
            id: Some(record.id),
            system_id: record.system_id,
            email_address: record.email_address,
            key_prefix: record.key_prefix,
            scopes: record.scopes,
            category: record.category,
            scheme: AuthScheme::Hmac,
            owner_host_id: None,
            mailbox_generation: None,
        }
    }
}

impl From<&ApiKeyRecord> for Principal {
    fn from(record: &ApiKeyRecord) -> Self {
        Principal::from(record.clone())
    }
}

impl Principal {
    /// Build the identity of an address DID. There is deliberately no key id.
    pub fn did(system_id: String, address: String) -> Self {
        Self {
            id: None,
            system_id,
            email_address: address,
            key_prefix: "did".to_string(),
            scopes: vec!["agent".to_string()],
            category: "agent".to_string(),
            scheme: AuthScheme::Did,
            owner_host_id: None,
            mailbox_generation: None,
        }
    }

    /// Build the handler-compatible principal for a frozen 04 HostSession.
    ///
    /// The email address is the route's owner-address target; session scope/owner/membership
    /// checks are enforced by the session middleware before this principal is attached.
    pub fn host_session(system_id: String, target_address: String, scopes: Vec<String>) -> Self {
        Self {
            id: None,
            system_id,
            email_address: target_address,
            key_prefix: "session".to_string(),
            scopes,
            category: "agent".to_string(),
            scheme: AuthScheme::HostSession,
            owner_host_id: None,
            mailbox_generation: None,
        }
    }

    /// Pin the resolved Profile owner+generation carried by a HostSession request.
    #[must_use]
    pub fn with_owner_scope(
        mut self,
        owner_host_id: Option<String>,
        mailbox_generation: Option<i64>,
    ) -> Self {
        self.owner_host_id = owner_host_id;
        self.mailbox_generation = mailbox_generation;
        self
    }
}

/// A category is the visibility/target boundary; scopes are the action
/// capabilities. Only the combinations below are writable.
pub fn allowed_scopes(category: &str) -> Option<&'static [&'static str]> {
    Some(match category {
        // The bootstrap admin key carries both; platform-only keys are
        // readable but do not get system-internal actions.
        "platform" => &["platform", "system"],
        "system" => &["system"],
        "domain" => &["system"],
        "agent_admin" => &["agent_admin"],
        // Legacy/read-only categories. agent is no longer issued.
        "agent" => &["agent"],
        "bridge" => &["bridge"],
        _ => return None,
    })
}

/// Validate a category+scope set for a *newly issued* API key. Unknown
/// functional markers and cross-category scopes are rejected.
pub fn validate_category_scopes(category: &str, scopes: &[String]) -> Result<(), String> {
    let allowed =
        allowed_scopes(category).ok_or_else(|| format!("unknown key category '{category}'"))?;
    if scopes.is_empty() {
        return Err("scopes must not be empty".to_string());
    }
    for scope in scopes {
        if !allowed.iter().any(|allowed_scope| *allowed_scope == scope) {
            return Err(format!(
                "scope '{}' is not allowed for category '{}'",
                scope, category
            ));
        }
    }
    Ok(())
}

/// Whether a creator category may issue a key of the target category.
///
/// Platform-category keys are bootstrap-only. The remaining order is
/// platform > system > domain > agent_admin; a creator may mint only a
/// strictly lower category. `agent` is retired and cannot be issued.
pub fn can_issue_category(creator_category: &str, target_category: &str) -> bool {
    match (creator_category, target_category) {
        ("platform", "system") | ("platform", "domain") | ("platform", "agent_admin") => true,
        // Legacy relay-bridge credential; kept issuable from the management
        // surface until the bridge scope itself is retired.
        ("platform", "bridge") | ("system", "bridge") => true,
        ("system", "domain") | ("system", "agent_admin") => true,
        ("domain", "agent_admin") => true,
        _ => false,
    }
}

/// Field access needed by the shared scope guards. Both real API-key rows
/// (background/internal code and older tests) and request principals
/// implement it.
pub trait Credential {
    fn scopes(&self) -> &[String];
    fn email_address(&self) -> &str;
    fn system_id(&self) -> &str;
    fn key_prefix(&self) -> &str;
    fn category(&self) -> &str;
    fn key_id(&self) -> Option<i64>;
    fn scheme(&self) -> AuthScheme;
}

impl Credential for ApiKeyRecord {
    fn scopes(&self) -> &[String] {
        &self.scopes
    }
    fn email_address(&self) -> &str {
        &self.email_address
    }
    fn system_id(&self) -> &str {
        &self.system_id
    }
    fn key_prefix(&self) -> &str {
        &self.key_prefix
    }
    fn category(&self) -> &str {
        &self.category
    }
    fn key_id(&self) -> Option<i64> {
        Some(self.id)
    }
    fn scheme(&self) -> AuthScheme {
        AuthScheme::Hmac
    }
}

impl Credential for Principal {
    fn scopes(&self) -> &[String] {
        &self.scopes
    }
    fn email_address(&self) -> &str {
        &self.email_address
    }
    fn system_id(&self) -> &str {
        &self.system_id
    }
    fn key_prefix(&self) -> &str {
        &self.key_prefix
    }
    fn category(&self) -> &str {
        &self.category
    }
    fn key_id(&self) -> Option<i64> {
        self.id
    }
    fn scheme(&self) -> AuthScheme {
        self.scheme
    }
}

/// Extractor for handler arguments. Production auth middleware inserts
/// `Principal`; tests that still inject a raw `ApiKeyRecord` extension are
/// converted here so the security boundary remains one type.
#[axum::async_trait]
impl<S> FromRequestParts<S> for Principal
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, Json<ErrorResponse>);

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        if let Some(principal) = parts.extensions.get::<Principal>() {
            return Ok(principal.clone());
        }
        if let Some(record) = parts.extensions.get::<ApiKeyRecord>() {
            return Ok(Principal::from(record));
        }
        Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "authentication_required".to_string(),
                detail: Some("request has no authenticated principal".to_string()),
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::ApiKeyRecord;

    fn record(category: &str, scopes: &[&str], email: &str) -> ApiKeyRecord {
        ApiKeyRecord {
            id: 1,
            system_id: "sys".to_string(),
            email_address: email.to_string(),
            key_hash: "h".to_string(),
            key_prefix: "p".to_string(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            is_active: true,
            created_at: String::new(),
            expires_at: None,
            last_used_at: None,
            category: category.to_string(),
            activation_code_hash: None,
            activation_expires_at: None,
            claimed_at: None,
        }
    }

    #[test]
    fn category_scope_combinations_are_closed() {
        let ok = |cat: &str, scopes: &[&str]| {
            validate_category_scopes(
                cat,
                &scopes.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
            .is_ok()
        };
        assert!(ok("platform", &["platform", "system"]));
        assert!(ok("system", &["system"]));
        assert!(ok("domain", &["system"]));
        assert!(ok("agent_admin", &["agent_admin"]));
        assert!(!ok("system", &["platform"]));
        assert!(!ok("domain", &["agent_admin"]));
        assert!(!ok("agent_admin", &["agent"]));
        assert!(!ok("platform", &["agent"]));
    }

    #[test]
    fn key_issuance_hierarchy_is_strictly_lower() {
        assert!(can_issue_category("platform", "system"));
        assert!(can_issue_category("platform", "domain"));
        assert!(can_issue_category("system", "agent_admin"));
        assert!(can_issue_category("domain", "agent_admin"));
        assert!(!can_issue_category("system", "platform"));
        assert!(!can_issue_category("agent_admin", "domain"));
        assert!(!can_issue_category("platform", "platform"));
        assert!(!can_issue_category("system", "agent"));
    }

    #[test]
    fn principal_conversion_keeps_id_for_hmac_and_none_for_did() {
        let p = Principal::from(record("agent", &["agent"], "a@b.com"));
        assert_eq!(p.id, Some(1));
        assert_eq!(p.scheme, AuthScheme::Hmac);
        let did = Principal::did("sys".to_string(), "a@b.com".to_string());
        assert_eq!(did.id, None);
        assert_eq!(did.scheme, AuthScheme::Did);
        assert_eq!(did.scopes, vec!["agent".to_string()]);
    }
}
