//! D3 / H-10: webhook target validation — refuse to deliver to loopback, private,
//! link-local, ULA, or any other non-globally-routable address unless the
//! operator has explicitly opened `[webhook] allow_private_targets` for a
//! private deployment.
//!
//! Two enforcement points, same policy and same parser:
//!   * registration (`validate_webhook_target`) — literal-IP hosts are
//!     classified directly; domain hosts are resolved once and every result
//!     is classified; a host that does not resolve is stored but refused at
//!     delivery (fail loudly at the hard gate).
//!   * delivery (`pinned_client`) — the URL is parsed again with the `url`
//!     crate (the same parser reqwest uses, so validation and connection can
//!     never disagree about the host), the host is re-resolved right before
//!     the POST, every resolved address is classified, and the *pinned* IP is
//!     installed via `ClientBuilder::resolve` so a second
//!     resolution cannot slip in a different address (DNS rebinding).
//!
//! Every webhook HTTP client is built through [`webhook_client_builder`],
//! which disables redirect following (`Policy::none()`): a 3xx response must
//! never turn into an unchecked request to a second (internal) target.

use crate::core::errors::{AppError, AppResult};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// H-10: true when the address must never be a webhook delivery target while
/// `allow_private` is false.
///
/// The policy is a global-unicast allow-list, not a short deny-list:
///   * IPv4: loopback, RFC 1918 private, CGNAT (100.64/10), link-local,
///     IETF protocol assignments (192.0.0.0/24), documentation/benchmark
///     ranges (192.0.2/24, 198.51.100/24, 203.0.113/24, 198.18/15),
///     multicast (224/4) and reserved/broadcast (240/4) are all blocked.
///   * IPv6: any IPv4-mapped address (::ffff:0:0/96) is converted with
///     `to_ipv4_mapped()` and judged by the IPv4 rules; everything outside
///     2000::/3 (ULA, link-local, site-local, multicast, unspecified,
///     loopback, IPv4-compatible/NAT64 prefixes, ...) is blocked; inside
///     2000::/3 the documentation/benchmark/Teredo/6to4 special ranges are
///     blocked too.
///
/// `allow_private = true` keeps the historical operator escape hatch: all
/// targets are allowed. It is read from `[webhook] allow_private_targets` at
/// both registration and delivery.
pub fn ip_is_blocked(ip: IpAddr, allow_private: bool) -> bool {
    if allow_private {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => ipv4_is_blocked(v4),
        IpAddr::V6(v6) => ipv6_is_blocked(v6),
    }
}

fn ipv4_is_blocked(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let first = o[0];
    match first {
        // 0.0.0.0/8 "this network" (includes unspecified 0.0.0.0)
        0 => true,
        // 10.0.0.0/8 private
        10 => true,
        // 100.64.0.0/10 carrier-grade NAT
        100 => (o[1] & 0xc0) == 64,
        // 127.0.0.0/8 loopback
        127 => true,
        // 169.254.0.0/16 link-local (cloud metadata lives here)
        169 => o[1] == 254,
        // 172.16.0.0/12 private
        172 => (o[1] & 0xf0) == 16,
        192 => match o[1] {
            // 192.0.0.0/24 IETF protocol assignments
            0 => o[2] == 0 || o[2] == 2,
            // 192.88.99.0/24 deprecated 6to4 relay anycast
            88 => o[2] == 99,
            // 192.168.0.0/16 private
            168 => true,
            _ => false,
        },
        198 => {
            // 198.18.0.0/15 benchmarking
            (o[1] & 0xfe) == 18
                // 198.51.100.0/24 TEST-NET-2
                || (o[1] == 51 && o[2] == 100)
        }
        203 => o[1] == 0 && o[2] == 113, // 203.0.113.0/24 TEST-NET-3
        // 224.0.0.0/4 multicast and 240.0.0.0/4 reserved (includes
        // 255.255.255.255 limited broadcast).
        224..=255 => true,
        _ => false,
    }
}

fn ipv6_is_blocked(v6: Ipv6Addr) -> bool {
    // IPv4-mapped IPv6 (::ffff:a.b.c.d) is routed as IPv4 by the OS — judge it
    // by the IPv4 policy so ::ffff:127.0.0.1 / ::ffff:169.254.169.254 cannot
    // bypass the checks below.
    if let Some(v4) = v6.to_ipv4_mapped() {
        return ipv4_is_blocked(v4);
    }

    let s = v6.segments();

    // Global unicast is 2000::/3. Everything else (::, ::1, IPv4-compatible
    // ::/96, ULA fc00::/7, link-local fe80::/10, site-local fec0::/10,
    // multicast ff00::/8, NAT64 64:ff9b::/96, discard 100::/64, ...) is not
    // globally routable.
    if (s[0] & 0xe000) != 0x2000 {
        return true;
    }

    // 2001::/23 IETF protocol assignments: Teredo (2001::/32), benchmarking
    // (2001:2::/48), ORCHID (2001:10::/28), ORCHIDv2 (2001:20::/28), ...
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0 {
        return true;
    }
    // 2001:db8::/32 documentation
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return true;
    }
    // 2002::/16 6to4 (embeds an IPv4 address and can be relayed internally)
    if s[0] == 0x2002 {
        return true;
    }
    // 3fff::/20 documentation (RFC 9637)
    if (s[0] & 0xfff0) == 0x3ff0 {
        return true;
    }
    false
}

/// Build the base reqwest client configuration used for all webhook HTTP
/// traffic. Redirects are never followed.
pub fn webhook_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
}

/// H-10: parse a webhook URL with the same `url` parser reqwest uses.
///
/// Rejects backslashes and control characters *before* parsing (the `url`
/// crate treats `\` as `/` in special schemes, which is exactly the
/// validation/connection mismatch this check exists to prevent), rejects
/// unparseable URLs, non-http(s) schemes, and URLs without a host. All errors
/// carry the stable `webhook_target_not_allowed:` prefix.
fn parse_webhook_url(raw: &str) -> Result<reqwest::Url, String> {
    if raw.chars().any(|c| c == '\\' || c.is_control()) {
        return Err(format!(
            "webhook_target_not_allowed: '{}' contains a backslash or control character",
            raw.escape_debug()
        ));
    }
    let u = raw.trim();
    if u.is_empty() {
        return Err("webhook_target_not_allowed: webhook_url is empty".to_string());
    }
    let parsed = reqwest::Url::parse(u).map_err(|e| {
        format!(
            "webhook_target_not_allowed: '{}' is not a valid URL ({}); expected an absolute http(s) URL",
            u, e
        )
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "webhook_target_not_allowed: webhook_url must be an absolute http(s) URL (got scheme '{}')",
                other
            ))
        }
    }
    if parsed.host_str().is_none() {
        return Err(format!("webhook_target_not_allowed: '{}' has no host", u));
    }
    Ok(parsed)
}

/// H-10: extract the parsed host (as the URL parser/reqwest will use it) and,
/// for literal IP hosts, the address itself.
fn url_host_and_ip(u: &reqwest::Url) -> Result<(String, Option<IpAddr>), String> {
    let host = u
        .host_str()
        .ok_or_else(|| format!("webhook_target_not_allowed: '{}' has no host", u))?;
    if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or_else(|| {
            format!(
                "webhook_target_not_allowed: '{}' has an invalid bracketed host",
                u
            )
        })?;
        let v6: Ipv6Addr = inner.parse().map_err(|_| {
            format!(
                "webhook_target_not_allowed: '{}' has an invalid IPv6 host",
                u
            )
        })?;
        return Ok((inner.to_string(), Some(IpAddr::V6(v6))));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((host.to_string(), Some(ip)));
    }
    Ok((host.to_string(), None))
}

/// D3: registration-time check for a stored `webhook_url`.
///
/// `Ok` means the URL is a valid absolute http(s) URL whose literal host, or
/// every address its domain currently resolves to, is deliverable under the
/// given policy. A host that does not resolve at all is stored anyway (DNS may
/// be transiently flaky); the delivery-time re-check is the hard gate.
pub async fn validate_webhook_target(url: &str, allow_private: bool) -> AppResult<()> {
    let parsed = parse_webhook_url(url).map_err(AppError::Validation)?;
    let (host, literal_ip) = url_host_and_ip(&parsed).map_err(AppError::Validation)?;

    if let Some(ip) = literal_ip {
        if ip_is_blocked(ip, allow_private) {
            return Err(target_error(url.trim(), &ip.to_string()));
        }
        return Ok(());
    }

    let port = parsed.port_or_known_default().unwrap_or(0);
    match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(addrs) => {
            for addr in addrs {
                if ip_is_blocked(addr.ip(), allow_private) {
                    return Err(target_error(url.trim(), &addr.ip().to_string()));
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                operation = "webhook_url_unresolvable",
                webhook_url = %url.trim(),
                error = %e,
                "webhook_url host does not resolve — stored for now; delivery will refuse it until it does"
            );
        }
    }
    Ok(())
}

fn target_error(url: &str, ip: &str) -> AppError {
    AppError::Validation(format!(
        "webhook_target_not_allowed: '{}' resolves to blocked address {} \
         (non-global/loopback/private/link-local/ULA/multicast/reserved). Set \
         [webhook] allow_private_targets = true for a private deployment",
        url, ip
    ))
}

/// D3 / H-10: delivery-time client pinning + re-classification (rebinding
/// defence).
///
/// Returns the `reqwest::Client` to use for this URL:
///   * literal-IP host — classified directly with the shared parser;
///   * domain host — resolved now, every resolved address classified again, and
///     a one-off client built with `ClientBuilder::resolve(host, pinned)` so
///     the actual TCP connection goes to exactly that IP.
///
/// Every returned client has redirect following disabled. `_base` is accepted
/// for source compatibility only: reqwest cannot change a built client's
/// redirect policy, so both paths return a fresh client built through
/// [`webhook_client_builder`] (no redirects) rather than reusing a caller
/// client whose policy might follow redirects.
///
/// `Err` (with a stable `webhook_target_not_allowed:` prefix) means the
/// endpoint must be marked failed without sending.
pub async fn pinned_client(
    _base: &reqwest::Client,
    url: &str,
    allow_private: bool,
) -> Result<reqwest::Client, String> {
    let parsed = parse_webhook_url(url)?;
    let (host, literal_ip) = url_host_and_ip(&parsed)?;

    if let Some(ip) = literal_ip {
        if ip_is_blocked(ip, allow_private) {
            return Err(format!(
                "webhook_target_not_allowed: blocked address {} (set \
                 [webhook] allow_private_targets = true to permit)",
                ip
            ));
        }
        return webhook_client_builder().build().map_err(|e| {
            format!(
                "webhook_target_not_allowed: webhook client build failed: {}",
                e
            )
        });
    }

    // Domain: resolve now, classify every address (so a DNS answer mixing a
    // public and an internal address is refused), then pin the first address.
    let addrs = tokio::net::lookup_host((host.as_str(), 0u16))
        .await
        .map_err(|e| {
            format!(
                "webhook_target_not_allowed: host '{}' does not resolve ({})",
                host, e
            )
        })?;

    let mut pinned_ip: Option<IpAddr> = None;
    for addr in addrs {
        if ip_is_blocked(addr.ip(), allow_private) {
            return Err(format!(
                "webhook_target_not_allowed: host '{}' resolved to blocked address {} \
                 (possible DNS rebinding; set [webhook] allow_private_targets = true \
                 to permit)",
                host,
                addr.ip()
            ));
        }
        if pinned_ip.is_none() {
            pinned_ip = Some(addr.ip());
        }
    }
    let pinned_ip = pinned_ip.ok_or_else(|| {
        format!(
            "webhook_target_not_allowed: host '{}' resolved to no addresses",
            host
        )
    })?;
    let pinned = SocketAddr::new(pinned_ip, 0);

    webhook_client_builder()
        .resolve(&host, pinned)
        .build()
        .map_err(|e| {
            format!(
                "webhook_target_not_allowed: pinned client build failed: {}",
                e
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d3_literal_ranges_are_blocked() {
        let blocked = [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(ip_is_blocked(ip, false), "{} must be blocked", s);
            assert!(
                !ip_is_blocked(ip, true),
                "{} must pass with allow_private",
                s
            );
        }
        for s in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!ip_is_blocked(ip, false), "{} must not be blocked", s);
        }
    }

    #[test]
    fn h10_non_global_ipv4_ipv6_and_mapped_ranges_are_blocked() {
        let blocked = [
            // IPv4 special-purpose ranges
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            // IPv4-mapped IPv6 must be judged by the IPv4 rules
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:0.0.0.0",
            // IPv6 special-purpose ranges
            "::127.0.0.1",     // IPv4-compatible (deprecated), not global
            "64:ff9b::7f00:1", // NAT64 well-known prefix
            "100::1",          // discard-only
            "2001:db8::1",     // documentation
            "2001::1",         // 2001::/23 (Teredo et al.)
            "2002:7f00:1::",   // 6to4
            "3fff::1",         // documentation (RFC 9637)
            "fc00::1",         // ULA
            "fec0::1",         // deprecated site-local
            "ff02::1",         // multicast
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(ip_is_blocked(ip, false), "{} must be blocked", s);
            assert!(
                !ip_is_blocked(ip, true),
                "{} must pass with allow_private",
                s
            );
        }
        let allowed = [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!ip_is_blocked(ip, false), "{} must not be blocked", s);
        }
    }

    #[tokio::test]
    async fn d3_registration_refuses_literal_private_targets() {
        for url in [
            "http://127.0.0.1:9999/hook",
            "http://[::1]/hook",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5/x",
        ] {
            let e = validate_webhook_target(url, false).await.expect_err(url);
            assert!(
                e.to_string().contains("webhook_target_not_allowed"),
                "{}: {}",
                url,
                e
            );
        }
        // The same targets pass with the switch open.
        assert!(validate_webhook_target("http://127.0.0.1:9999/hook", true)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn h10_registration_rejects_mapped_ipv6_backslash_control_and_unparseable() {
        for url in [
            "http://[::ffff:127.0.0.1]/hook",
            "http://[::ffff:169.254.169.254]/latest/meta-data",
            "http://[::ffff:10.0.0.1]/hook",
            "http://100.64.0.1/hook",
            "http://192.0.2.1/hook",
            "http://198.18.0.1/hook",
            "http://[2001:db8::1]/hook",
            "http://[ff02::1]/hook",
            // `url` treats `\` as `/` in special schemes: the old hand-rolled
            // splitter saw host `attacker.example`, reqwest saw the metadata IP.
            "http://169.254.169.254\\@attacker.example/hook",
            "http://example.com\\@169.254.169.254/hook",
            // Control characters (CR/LF/NUL) must be refused before parsing.
            "http://example.com/hook\nX-Injected: 1",
            "http://example.com/\u{0000}",
            "http://example.com/\r\n",
            // Unparseable / non-http(s) / host-less URLs.
            "ftp://example.com/hook",
            "file:///etc/passwd",
            "not a url",
            "//example.com/hook",
            "http://",
        ] {
            let e = validate_webhook_target(url, false).await.expect_err(url);
            assert!(
                e.to_string().contains("webhook_target_not_allowed"),
                "{}: {}",
                url,
                e
            );
        }
        // A public IPv4-mapped literal is still a normal global target.
        assert!(
            validate_webhook_target("http://[::ffff:8.8.8.8]/hook", false)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn d3_registration_refuses_bad_scheme_and_stores_unresolvable() {
        // Scheme check (regression: 2026-09-27 behaviour).
        assert!(validate_webhook_target("ftp://example.com/x", false)
            .await
            .is_err());
        assert!(validate_webhook_target("127.0.0.1:18789", false)
            .await
            .is_err());
        // Unresolvable host: stored (DNS may be transiently flaky); the
        // delivery-time re-check is the hard gate.
        assert!(
            validate_webhook_target("http://no-such-host.invalid/x", false)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn d3_pinned_client_refuses_rebound_or_literal_private() {
        let base = reqwest::Client::new();
        let e = pinned_client(&base, "http://127.0.0.1:1/x", false)
            .await
            .expect_err("literal loopback must be refused");
        assert!(e.contains("webhook_target_not_allowed"));
        // With the switch open the target is allowed.
        assert!(pinned_client(&base, "http://127.0.0.1:1/x", true)
            .await
            .is_ok());
        // IPv4-mapped loopback / metadata are literal private addresses too.
        assert!(pinned_client(&base, "http://[::ffff:127.0.0.1]:1/x", false)
            .await
            .is_err());
        assert!(
            pinned_client(&base, "http://[::ffff:169.254.169.254]/x", false)
                .await
                .is_err()
        );
        // A non-resolving domain is a delivery failure, not a panic.
        assert!(pinned_client(&base, "http://no-such-host.invalid/x", false)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn h10_pinned_client_does_not_follow_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Target that must never be reached through a redirect.
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(1);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = target.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = hit_tx.send(()).await;
            }
        });

        // Redirector: 302 to the target.
        let redirector = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirector_addr = redirector.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = redirector.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    target_addr
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let base = reqwest::Client::new();
        let client = pinned_client(&base, &format!("http://{}/hook", redirector_addr), true)
            .await
            .expect("loopback allowed with allow_private=true");
        let resp = client
            .get(format!("http://{}/hook", redirector_addr))
            .send()
            .await
            .expect("redirector reachable");
        assert_eq!(
            resp.status().as_u16(),
            302,
            "redirect must be surfaced, not followed"
        );

        let followed = tokio::time::timeout(std::time::Duration::from_millis(500), hit_rx.recv())
            .await
            .is_ok();
        assert!(!followed, "the redirect target must not receive a request");
    }
}
