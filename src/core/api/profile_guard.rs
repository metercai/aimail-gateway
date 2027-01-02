//! Small helpers used by legacy routes that must close for Profile hosts/records while remaining
//! available only to cfg(test) ownerless fixtures or non-Profile service hosts.

use axum::http::StatusCode;
use axum::Json;

use crate::core::api::types::{ErrorResponse, HttpState};
use crate::core::profile::types::ProfileError;

pub(crate) type ApiError = (StatusCode, Json<ErrorResponse>);

pub(crate) fn profile_runtime(
    state: &HttpState,
) -> Option<std::sync::Arc<crate::core::profile::ProfileRuntime>> {
    state.factories.email.env_factory.profile_runtime()
}

pub(crate) fn map_profile_error(error: ProfileError) -> ApiError {
    (
        error.status,
        Json(ErrorResponse {
            error: error.code,
            detail: error.detail,
        }),
    )
}

fn api_error(status: StatusCode, code: &str, detail: &str) -> ApiError {
    (
        status,
        Json(ErrorResponse {
            error: code.to_string(),
            detail: Some(detail.to_string()),
        }),
    )
}

/// True in production regardless of whether roots are configured; false only for cfg(test)
/// fixtures that intentionally exercise the pre-04 ownerless baseline.
pub(crate) fn legacy_profile_route_closed() -> bool {
    !cfg!(test)
}

/// Return the listed 410 for a Profile Host. A non-Profile service Host has no HostClaim and is
/// allowed to continue the legacy service-host proxy. Unavailable chain evidence fails closed.
pub(crate) async fn reject_profile_host_legacy_route(
    state: &HttpState,
    host_id: &str,
    code: &str,
) -> Result<(), ApiError> {
    let Some(profile) = profile_runtime(state) else {
        if cfg!(test) {
            return Ok(());
        }
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "host_lifecycle_unavailable",
            "Host lifecycle runtime/pinned trust roots are not configured",
        ));
    };
    if profile
        .get_fence(host_id)
        .await
        .map_err(map_profile_error)?
        .is_some()
    {
        return Err(api_error(
            StatusCode::GONE,
            code,
            "Profile Host is retired/fenced",
        ));
    }
    match profile.fresh_lifecycle(host_id).await {
        Ok(_) => Err(api_error(
            StatusCode::GONE,
            code,
            "Host has a HostClaim/Profile Host lifecycle; legacy route is closed",
        )),
        Err(error) if error.code == "host_claim_not_found" => Ok(()),
        Err(error) => Err(map_profile_error(error)),
    }
}
