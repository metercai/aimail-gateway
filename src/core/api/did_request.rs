//! M3.5 gateway-side `AIMail-HttpSig-v1` verification primitives.
//!
//! This module verifies the five `X-Aimail-*` headers against the exact request target and body.
//! Binding/scope lookup and nonce consumption are wired by the auth layer; keeping them separate
//! makes the byte rule single-source and testable.

use axum::http::HeaderMap;

use aimail_protocol::httpsig::{
    verify_signature, HttpSigParts, HEADER_ADDRESS, HEADER_DID, HEADER_NONCE, HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
};

/// Freshness window for DID-signed requests (5 minutes).
pub const DID_SIGNATURE_WINDOW_MS: u64 = 300_000;

/// Verified DID request identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidRequest {
    /// Signing DID (`did:key`).
    pub did: String,
    /// Lower-case address represented by the request.
    pub address: String,
    /// Unix milliseconds supplied by the client.
    pub timestamp_ms: u64,
    /// Fresh nonce supplied by the client.
    pub nonce: String,
}

/// Header fields that can be checked before reading the body. This is only a
/// precheck; the signature over method/path/body is still verified by
/// [`verify_did_request`] after the body is available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidRequestHeaders {
    pub did: String,
    pub address: String,
    pub timestamp_ms: u64,
    pub nonce: String,
}

/// Why a DID request could not be authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DidRequestError {
    /// One of the five headers is absent or empty.
    MissingHeader(&'static str),
    /// Timestamp is not a number.
    BadTimestamp,
    /// Timestamp is outside the freshness window.
    TimestampOutOfWindow,
    /// DID signature does not verify.
    BadSignature,
}

impl DidRequestError {
    /// Stable error token for the API response.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingHeader(_) => "did_auth_missing_header",
            Self::BadTimestamp => "did_auth_bad_timestamp",
            Self::TimestampOutOfWindow => "did_auth_timestamp_out_of_window",
            Self::BadSignature => "did_auth_bad_signature",
        }
    }
}

impl std::fmt::Display for DidRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingHeader(name) => write!(f, "missing {name}"),
            Self::BadTimestamp => write!(f, "invalid {HEADER_TIMESTAMP}"),
            Self::TimestampOutOfWindow => write!(f, "{HEADER_TIMESTAMP} is outside the window"),
            Self::BadSignature => write!(f, "invalid {HEADER_SIGNATURE}"),
        }
    }
}

impl std::error::Error for DidRequestError {}

/// H-12 pre-body check: all five headers present/non-empty, timestamp parses
/// and is inside the signature window. No signature verification (that needs
/// the body).
pub fn precheck_did_headers(
    headers: &HeaderMap,
    now_ms: u64,
) -> Result<DidRequestHeaders, DidRequestError> {
    let did = header(headers, HEADER_DID)?;
    let address = header(headers, HEADER_ADDRESS)?;
    let timestamp = header(headers, HEADER_TIMESTAMP)?;
    let nonce = header(headers, HEADER_NONCE)?;
    let _signature = header(headers, HEADER_SIGNATURE)?;
    let timestamp_ms: u64 = timestamp
        .parse()
        .map_err(|_| DidRequestError::BadTimestamp)?;
    if timestamp_ms.abs_diff(now_ms) > DID_SIGNATURE_WINDOW_MS {
        return Err(DidRequestError::TimestampOutOfWindow);
    }
    Ok(DidRequestHeaders {
        did,
        address: address.to_ascii_lowercase(),
        timestamp_ms,
        nonce,
    })
}

/// Verify the five `X-Aimail-*` headers for one request.
pub fn verify_did_request(
    method: &str,
    path_and_query: &str,
    body: &[u8],
    headers: &HeaderMap,
    now_ms: u64,
) -> Result<DidRequest, DidRequestError> {
    let did = header(headers, HEADER_DID)?;
    let address = header(headers, HEADER_ADDRESS)?;
    let timestamp = header(headers, HEADER_TIMESTAMP)?;
    let nonce = header(headers, HEADER_NONCE)?;
    let signature = header(headers, HEADER_SIGNATURE)?;
    let timestamp_ms: u64 = timestamp
        .parse()
        .map_err(|_| DidRequestError::BadTimestamp)?;
    if timestamp_ms.abs_diff(now_ms) > DID_SIGNATURE_WINDOW_MS {
        return Err(DidRequestError::TimestampOutOfWindow);
    }
    let parts = HttpSigParts {
        method,
        path_and_query,
        timestamp_ms,
        nonce: &nonce,
        body,
        did: &did,
        address: &address,
    };
    if !verify_signature(&parts, &signature) {
        return Err(DidRequestError::BadSignature);
    }
    Ok(DidRequest {
        did,
        address: address.to_ascii_lowercase(),
        timestamp_ms,
        nonce,
    })
}

fn header(headers: &HeaderMap, name: &'static str) -> Result<String, DidRequestError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or(DidRequestError::MissingHeader(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aimail_protocol::httpsig::{fresh_nonce, sign_with_seed, signing_input};

    fn signed_request(seed: &[u8; 32], timestamp: u64) -> HeaderMap {
        let public = chain_sdk::did_sdk::crypto::ed25519::public_key_from_seed(seed);
        let did = chain_sdk::did_sdk::crypto::encode_did_key(&public);
        let nonce = fresh_nonce().unwrap();
        let parts = HttpSigParts {
            method: "GET",
            path_and_query: "/api/v1/whoami?x=1",
            timestamp_ms: timestamp,
            nonce: &nonce,
            body: b"",
            did: &did,
            address: "alice@example.com",
        };
        let signature = sign_with_seed(seed, &parts);
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_DID, did.parse().unwrap());
        headers.insert(HEADER_ADDRESS, "Alice@Example.com".parse().unwrap());
        headers.insert(HEADER_TIMESTAMP, timestamp.to_string().parse().unwrap());
        headers.insert(HEADER_NONCE, nonce.parse().unwrap());
        headers.insert(HEADER_SIGNATURE, signature.parse().unwrap());
        headers
    }

    #[test]
    fn verifies_signed_request_and_lowercases_address() {
        let seed = [3u8; 32];
        let now = 1_700_000_000_000u64;
        let request = verify_did_request(
            "GET",
            "/api/v1/whoami?x=1",
            b"",
            &signed_request(&seed, now),
            now,
        )
        .unwrap();
        assert_eq!(request.address, "alice@example.com");
        assert_eq!(request.timestamp_ms, now);
    }

    #[test]
    fn rejects_tampered_body_missing_header_and_stale_timestamp() {
        let seed = [3u8; 32];
        let now = 1_700_000_000_000u64;
        let headers = signed_request(&seed, now);
        assert_eq!(
            verify_did_request("GET", "/api/v1/whoami?x=1", b"changed", &headers, now),
            Err(DidRequestError::BadSignature)
        );
        assert_eq!(
            verify_did_request("GET", "/api/v1/whoami?x=1", b"", &HeaderMap::new(), now),
            Err(DidRequestError::MissingHeader(HEADER_DID))
        );
        assert_eq!(
            verify_did_request(
                "GET",
                "/api/v1/whoami?x=1",
                b"",
                &signed_request(&seed, now),
                now + DID_SIGNATURE_WINDOW_MS + 1
            ),
            Err(DidRequestError::TimestampOutOfWindow)
        );
    }

    #[test]
    fn signing_input_is_stable_for_the_verified_headers() {
        let seed = [3u8; 32];
        let now = 1_700_000_000_000u64;
        let headers = signed_request(&seed, now);
        let parts = HttpSigParts {
            method: "GET",
            path_and_query: "/api/v1/whoami?x=1",
            timestamp_ms: now,
            nonce: headers.get(HEADER_NONCE).unwrap().to_str().unwrap(),
            body: b"",
            did: headers.get(HEADER_DID).unwrap().to_str().unwrap(),
            address: headers.get(HEADER_ADDRESS).unwrap().to_str().unwrap(),
        };
        assert!(verify_signature(
            &parts,
            headers.get(HEADER_SIGNATURE).unwrap().to_str().unwrap()
        ));
        assert!(signing_input(&parts).starts_with(b"AIMail-HttpSig-v1\nGET\n"));
    }
}
