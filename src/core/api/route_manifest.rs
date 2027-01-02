//! Frozen 04 §6.6 default-deny route manifest.
//!
//! This is the single classification table used by the manifest guard, the session-auth target
//! resolver and the inventory tests. Methods are exact; paths use the frozen `{param}` notation.

use axum::response::IntoResponse;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteClass {
    Pc,
    AdminSa,
    Public,
    Closed,
    Board,
    HostKey,
    Session,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcTarget {
    None,
    OwnerAddressQuery,
    SenderBody,
    AddressBody,
    OwnerMembership,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    None,
    Optional,
    Required,
}

#[derive(Debug, Clone, Copy)]
pub struct RouteSpec {
    pub method: &'static str,
    pub pattern: &'static str,
    pub class: RouteClass,
    pub scope: Option<&'static str>,
    pub target: PcTarget,
    pub session_mode: SessionMode,
    pub legacy_ownerless_allowed: bool,
}

const fn route(method: &'static str, pattern: &'static str, class: RouteClass) -> RouteSpec {
    RouteSpec {
        method,
        pattern,
        class,
        scope: None,
        target: PcTarget::None,
        session_mode: SessionMode::None,
        legacy_ownerless_allowed: false,
    }
}

const fn admin(method: &'static str, pattern: &'static str) -> RouteSpec {
    route(method, pattern, RouteClass::AdminSa)
}

const fn new_admin(method: &'static str, pattern: &'static str) -> RouteSpec {
    route(method, pattern, RouteClass::AdminSa)
}

const fn pc(
    method: &'static str,
    pattern: &'static str,
    scope: &'static str,
    target: PcTarget,
) -> RouteSpec {
    RouteSpec {
        method,
        pattern,
        class: RouteClass::Pc,
        scope: Some(scope),
        target,
        session_mode: SessionMode::Optional,
        legacy_ownerless_allowed: true,
    }
}

const fn host_route(method: &'static str, pattern: &'static str) -> RouteSpec {
    route(method, pattern, RouteClass::HostKey)
}

const fn session_route(
    method: &'static str,
    pattern: &'static str,
    mode: SessionMode,
) -> RouteSpec {
    RouteSpec {
        method,
        pattern,
        class: RouteClass::Session,
        scope: None,
        target: PcTarget::None,
        session_mode: mode,
        legacy_ownerless_allowed: false,
    }
}

/// 102 method+path routes (71 baseline paths / 83 routes + 19 new routes / 19 paths).
pub const ROUTES: &[RouteSpec] = &[
    // ── PC (25 method+path) ────────────────────────────────────────────
    pc("GET", "/api/v1/whoami", "membership.read", PcTarget::None),
    pc("POST", "/api/v1/send", "mail.send", PcTarget::SenderBody),
    pc(
        "POST",
        "/api/v1/upload",
        "mail.send",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "GET",
        "/api/v1/attachments/{id}",
        "mail.read",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "POST",
        "/api/v1/did/bindings",
        "did.manage",
        PcTarget::AddressBody,
    ),
    pc(
        "POST",
        "/api/v1/did/bindings/primary",
        "did.manage",
        PcTarget::AddressBody,
    ),
    pc(
        "POST",
        "/api/v1/did/bindings/renew",
        "did.manage",
        PcTarget::AddressBody,
    ),
    pc(
        "POST",
        "/api/v1/did/bindings/revoke",
        "did.manage",
        PcTarget::AddressBody,
    ),
    pc(
        "GET",
        "/api/v1/agent-state/{key}",
        "agent_state.read",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "PUT",
        "/api/v1/agent-state/{key}",
        "agent_state.write",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "DELETE",
        "/api/v1/agent-state/{key}",
        "agent_state.write",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "PUT",
        "/api/v1/contacts/{address}",
        "contacts.write",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "GET",
        "/api/v1/contacts/{address}",
        "contacts.read",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "GET",
        "/api/v1/contacts",
        "contacts.read",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "GET",
        "/api/v1/whitelists",
        "whitelists.read",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "POST",
        "/api/v1/whitelists",
        "whitelists.write",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "PUT",
        "/api/v1/whitelists",
        "whitelists.write",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "DELETE",
        "/api/v1/whitelists",
        "whitelists.write",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "GET",
        "/api/v1/whitelists/check",
        "whitelists.read",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "PUT",
        "/api/v1/whitelists/{id}",
        "whitelists.write",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "DELETE",
        "/api/v1/whitelists/{id}",
        "whitelists.write",
        PcTarget::OwnerAddressQuery,
    ),
    pc(
        "POST",
        "/api/v1/aimail-client/pending",
        "mail.pull",
        PcTarget::OwnerMembership,
    ),
    pc(
        "POST",
        "/api/v1/aimail-client/pending/ack",
        "mail.ack",
        PcTarget::OwnerMembership,
    ),
    pc(
        "GET",
        "/api/v1/aimail-client/pending/stream",
        "mail.pull",
        PcTarget::OwnerMembership,
    ),
    pc(
        "POST",
        "/api/v1/aimail-client/leave",
        "membership.write",
        PcTarget::AddressBody,
    ),
    // ── ADMIN/SA baseline (27 method+path) ─────────────────────────────
    admin("POST", "/api/v1/key/rotate"),
    admin("POST", "/api/v1/system/welcome"),
    admin("GET", "/api/v1/domain-control/{domain}"),
    admin("POST", "/api/v1/domain-control/{domain}/verify"),
    admin("POST", "/api/v1/domain-control/{domain}/reissue"),
    admin("POST", "/api/v1/domain-control/{domain}/revoke"),
    admin("POST", "/api/v1/address-host-bindings/offer"),
    admin("POST", "/api/v1/address-host-bindings"),
    admin(
        "POST",
        "/api/v1/admin/address-host-bindings/{binding_hash}/revoke",
    ),
    admin("POST", "/api/v1/admin/host-identity/anchor"),
    admin("POST", "/api/v1/admin/systems/{sid}/domains"),
    admin("GET", "/api/v1/admin/systems/{sid}/domains"),
    admin("PUT", "/api/v1/admin/system-domains/{id}"),
    admin("DELETE", "/api/v1/admin/system-domains/{id}"),
    admin("POST", "/api/v1/admin/systems/{sid}/addresses"),
    admin("GET", "/api/v1/admin/systems/{sid}/addresses/{addr}"),
    admin("PUT", "/api/v1/admin/agent-meta/{email}"),
    admin(
        "POST",
        "/api/v1/platform/agent-meta/{email}/manager-recover",
    ),
    admin("POST", "/api/v1/admin/probe-webhook"),
    admin("GET", "/api/v1/admin/domains/check"),
    admin("POST", "/api/v1/admin/aimail-client/remove"),
    admin("POST", "/api/v1/admin/pending"),
    admin("GET", "/api/v1/admin/pending"),
    admin("GET", "/api/v1/admin/pending/stream"),
    admin("POST", "/api/v1/admin/pending/stream"),
    admin("POST", "/api/v1/admin/pending/ack"),
    admin("GET", "/api/v1/admin/pending/ack"),
    // ── PUBLIC (19 method+path) ────────────────────────────────────────
    route("GET", "/health", RouteClass::Public),
    route("GET", "/apply", RouteClass::Public),
    route("GET", "/api/v1/agent-setup/bootstrap", RouteClass::Public),
    route("GET", "/api/v1/agent-setup", RouteClass::Public),
    route(
        "POST",
        "/api/v1/public/activation-code/preflight",
        RouteClass::Public,
    ),
    route(
        "POST",
        "/api/v1/public/email-verify/send",
        RouteClass::Public,
    ),
    route(
        "POST",
        "/api/v1/public/email-verify/check",
        RouteClass::Public,
    ),
    route("GET", "/api/v1/public/system/domains", RouteClass::Public),
    route("POST", "/api/v1/public/apply-address", RouteClass::Public),
    route(
        "POST",
        "/api/v1/public/external-bindings/applications",
        RouteClass::Public,
    ),
    route(
        "GET",
        "/api/v1/public/external-bindings/applications/{application_id}",
        RouteClass::Public,
    ),
    route(
        "POST",
        "/api/v1/public/external-bindings/applications/{application_id}/confirm",
        RouteClass::Public,
    ),
    route(
        "POST",
        "/api/v1/public/external-bindings/confirm",
        RouteClass::Public,
    ),
    route(
        "POST",
        "/api/v1/public/external-bindings/unbind",
        RouteClass::Public,
    ),
    route("GET", "/api/v1/address-authority", RouteClass::Public),
    route("GET", "/api/v1/did/anchor/{anchor_id}", RouteClass::Public),
    route(
        "GET",
        "/api/v1/did/anchor/email/{email}",
        RouteClass::Public,
    ),
    route(
        "GET",
        "/api/v1/domain-control/{domain}/status",
        RouteClass::Public,
    ),
    route(
        "GET",
        "/api/v1/address-host-bindings/{binding_hash}/status",
        RouteClass::Public,
    ),
    // ── CLOSED for Profile-owned/Profile Host (6) ──────────────────────
    route("POST", "/api/v1/activate-address-code", RouteClass::Closed),
    route(
        "POST",
        "/api/v1/address/workspace-binding/release",
        RouteClass::Closed,
    ),
    route("POST", "/api/v1/host-identity-anchors", RouteClass::Closed),
    route(
        "GET",
        "/api/v1/hosts/{host_id}/identity-status",
        RouteClass::Closed,
    ),
    route("POST", "/api/v1/aimail-client/rebind", RouteClass::Closed),
    route(
        "POST",
        "/api/v1/admin/aimail-client/rebind",
        RouteClass::Closed,
    ),
    // ── BOARD (6) ──────────────────────────────────────────────────────
    route(
        "GET",
        "/api/v1/board/{board_id}/task/{task_id}",
        RouteClass::Board,
    ),
    route("GET", "/api/v1/board/{board_id}/tasks", RouteClass::Board),
    route("GET", "/api/v1/board/{board_id}/members", RouteClass::Board),
    route("GET", "/api/v1/board/{board_id}/status", RouteClass::Board),
    route("GET", "/api/v1/board/{board_id}/roles", RouteClass::Board),
    route(
        "POST",
        "/api/v1/board/{board_id}/task/{task_id}/heartbeat",
        RouteClass::Board,
    ),
    // ── NEW Host/Session routes (6) ────────────────────────────────────
    host_route("POST", "/api/v1/client-host-bindings"),
    host_route("POST", "/api/v1/client-host-bindings/{binding_id}/revoke"),
    host_route("POST", "/api/v1/host-sessions"),
    session_route(
        "POST",
        "/api/v1/host-sessions/{session_id}/refresh",
        SessionMode::Required,
    ),
    session_route(
        "POST",
        "/api/v1/host-sessions/{session_id}/revoke",
        SessionMode::Optional,
    ),
    host_route("POST", "/api/v1/address-evidence"),
    // ── NEW ADMIN routes (13) ──────────────────────────────────────────
    new_admin("GET", "/api/v1/admin/host-retirements/{host_id}"),
    new_admin("POST", "/api/v1/admin/host-retirements/poll"),
    new_admin("POST", "/api/v1/admin/host-retirements/attestation"),
    new_admin("GET", "/api/v1/admin/host-retirements/{host_id}/cleanup"),
    new_admin(
        "POST",
        "/api/v1/admin/host-retirements/{host_id}/cleanup/retry",
    ),
    new_admin("POST", "/api/v1/admin/host-retirements/cleanup/rescan"),
    new_admin("GET", "/api/v1/admin/client-host-bindings/{binding_id}"),
    new_admin(
        "POST",
        "/api/v1/admin/client-host-bindings/{binding_id}/revoke",
    ),
    new_admin("GET", "/api/v1/admin/host-sessions/{session_id}"),
    new_admin("POST", "/api/v1/admin/host-sessions/{session_id}/revoke"),
    new_admin("GET", "/api/v1/admin/internal-addresses/{address}/mailbox"),
    new_admin(
        "POST",
        "/api/v1/admin/internal-addresses/{address}/provision",
    ),
    new_admin(
        "POST",
        "/api/v1/admin/internal-addresses/{address}/mailbox-reset",
    ),
];

/// Match an actual HTTP path against a frozen pattern.
pub fn pattern_matches(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    if pattern.len() != path.len() {
        return false;
    }
    pattern.iter().zip(path.iter()).all(|(want, got)| {
        (want.starts_with('{') && want.ends_with('}') && !got.is_empty()) || (*want == *got)
    })
}

pub fn match_route(method: &str, path: &str) -> Option<&'static RouteSpec> {
    ROUTES.iter().find(|spec| {
        spec.method.eq_ignore_ascii_case(method) && pattern_matches(spec.pattern, path)
    })
}

pub fn is_listed(method: &str, path: &str) -> bool {
    match_route(method, path).is_some()
}

/// Extract a single path parameter for a matched route.
pub fn path_param(pattern: &str, path: &str, name: &str) -> Option<String> {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    if pattern.len() != path.len() {
        return None;
    }
    for (want, got) in pattern.iter().zip(path.iter()) {
        if want.starts_with('{') && want.ends_with('}') && &want[1..want.len() - 1] == name {
            return Some((*got).to_string());
        }
    }
    None
}

/// PC route metadata for the session-auth middleware.
pub fn pc_spec(method: &str, path: &str) -> Option<&'static RouteSpec> {
    match_route(method, path).filter(|spec| spec.class == RouteClass::Pc)
}

/// Top-level default-deny layer. An accidentally mounted route outside the frozen manifest is
/// unreachable and never falls through to legacy API-key auth.
pub async fn manifest_guard(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    if !is_listed(&method, &path) {
        let path_known = ROUTES
            .iter()
            .any(|spec| pattern_matches(spec.pattern, &path));
        let status = if path_known {
            axum::http::StatusCode::METHOD_NOT_ALLOWED
        } else {
            axum::http::StatusCode::NOT_FOUND
        };
        return (
            status,
            axum::Json(crate::core::api::types::ErrorResponse {
                error: if path_known {
                    "method_not_allowed"
                } else {
                    "not_found"
                }
                .to_string(),
                detail: Some(
                    "route/method is not in the frozen Gateway route manifest".to_string(),
                ),
            }),
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn frozen_manifest_has_exactly_102_method_path_routes() {
        assert_eq!(ROUTES.len(), 102);
        let mut seen = HashSet::new();
        for spec in ROUTES {
            assert!(
                seen.insert((spec.method, spec.pattern)),
                "duplicate {:?}",
                spec
            );
        }
        let mut paths = HashSet::new();
        for spec in ROUTES {
            paths.insert(spec.pattern);
        }
        assert_eq!(paths.len(), 90);
    }

    #[test]
    fn unlisted_route_is_default_denied() {
        assert!(match_route("GET", "/api/v1/not-in-any-frozen-table").is_none());
        assert!(!is_listed("GET", "/api/v1/whoami/extra"));
    }
}
