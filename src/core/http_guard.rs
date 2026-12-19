//! H-12: shared HTTP edge guard.
//!
//! Runs before route handlers and before the auth layer's body buffering:
//! global concurrency, total request deadline, and a per-IP request budget.
//! The auth layer still owns body caps and credential verification.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::core::config::HttpConfig;

const RATE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
struct Window {
    started_at: Instant,
    count: u64,
}

/// Cloneable state installed as a router layer by `create_router`.
#[derive(Clone)]
pub struct HttpGuard {
    semaphore: Arc<Semaphore>,
    timeout: Duration,
    rate_limit_per_minute: u64,
    windows: Arc<Mutex<HashMap<IpAddr, Window>>>,
}

impl HttpGuard {
    pub fn from_config(config: &HttpConfig) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(config.max_concurrent_requests)),
            timeout: Duration::from_secs(config.request_timeout_secs),
            rate_limit_per_minute: config.max_requests_per_minute_per_ip,
            windows: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Fixed-window per-IP budget. Returns false when the caller must be
    /// rejected before any body is read.
    pub fn allow_ip(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if windows.len() > 4096 {
            windows.retain(|_, window| {
                now.saturating_duration_since(window.started_at) < RATE_WINDOW * 2
            });
        }
        let window = windows.entry(ip).or_insert(Window {
            started_at: now,
            count: 0,
        });
        if now.saturating_duration_since(window.started_at) >= RATE_WINDOW {
            window.started_at = now;
            window.count = 0;
        }
        if window.count >= self.rate_limit_per_minute {
            return false;
        }
        window.count += 1;
        true
    }
}

fn error(status: StatusCode, code: &str, detail: String) -> Response {
    let mut response = (
        status,
        Json(json!({
            "error": code,
            "detail": detail,
        })),
    )
        .into_response();
    if status == StatusCode::TOO_MANY_REQUESTS {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    response
}

/// Shared router middleware. It must be installed outermost so every route —
/// authenticated or public — goes through the same budget.
pub async fn http_guard_middleware(
    State(guard): State<HttpGuard>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        if !guard.allow_ip(addr.ip()) {
            return error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many requests from this address; retry later".to_string(),
            );
        }
    }

    let permit: OwnedSemaphorePermit = match guard.semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_busy",
                "request concurrency limit reached".to_string(),
            );
        }
    };

    let response = tokio::time::timeout(guard.timeout, next.run(req)).await;
    drop(permit);
    match response {
        Ok(response) => response,
        Err(_) => error(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "request exceeded the configured deadline".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(rate: u64) -> HttpGuard {
        HttpGuard {
            semaphore: Arc::new(Semaphore::new(10)),
            timeout: Duration::from_secs(1),
            rate_limit_per_minute: rate,
            windows: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[test]
    fn per_ip_window_stops_at_budget_and_releases_after_window() {
        let guard = guard(2);
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(guard.allow_ip(ip));
        assert!(guard.allow_ip(ip));
        assert!(!guard.allow_ip(ip));
        {
            let mut windows = guard.windows.lock().unwrap();
            let window = windows.get_mut(&ip).unwrap();
            window.started_at = Instant::now() - RATE_WINDOW - Duration::from_secs(1);
        }
        assert!(guard.allow_ip(ip), "a new minute reopens the budget");
    }

    #[test]
    fn different_ips_are_independent() {
        let guard = guard(1);
        assert!(guard.allow_ip("203.0.113.9".parse().unwrap()));
        assert!(!guard.allow_ip("203.0.113.9".parse().unwrap()));
        assert!(guard.allow_ip("203.0.113.10".parse().unwrap()));
    }
}
