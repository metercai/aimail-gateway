//! M3.6 DomainControl DNS TXT verification.
//!
//! The authority is the DomainControl anchor in chain-owner; this module performs the fresh
//! `_email-verification.<domain>` TXT lookup, records the local check state, and validates the
//! anchor's type-level claim through did-sdk.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::did_sdk::{AnchorClaimContext, AnchorClaimError, AnchorError};
use hickory_resolver::{Name, TokioAsyncResolver};

use crate::core::anchor::AnchorSource;
use crate::core::storage::{Database, DomainControlRow};
use chain_sdk::{AnchorSubject, AnchorType};

/// Minimal TXT lookup port, injectable for tests.
#[async_trait]
pub trait TxtResolver: Send + Sync {
    /// Return all TXT record values for one DNS name.
    async fn lookup(&self, name: &str) -> Result<Vec<String>, String>;
}

/// Production resolver backed by hickory.
pub struct HickoryTxt(pub Arc<TokioAsyncResolver>);

#[async_trait]
impl TxtResolver for HickoryTxt {
    async fn lookup(&self, name: &str) -> Result<Vec<String>, String> {
        let name = Name::from_ascii(name).map_err(|error| error.to_string())?;
        let lookup = self
            .0
            .txt_lookup(name)
            .await
            .map_err(|error| error.to_string())?;
        Ok(lookup
            .into_iter()
            .map(|record| record.txt_data().concat())
            .filter_map(|bytes| String::from_utf8(bytes).ok())
            .collect())
    }
}

/// Whether any TXT record equals the expected `ev-anchor=chain:<id>` value.
#[must_use]
pub fn expected_txt_present(records: &[String], expected: &str) -> bool {
    records.iter().any(|record| record.trim() == expected)
}

/// Verify one domain's stored DomainControl TXT value and update the local state row.
pub async fn check_domain_control(
    db: &Database,
    resolver: &dyn TxtResolver,
    domain: &str,
) -> Result<bool, String> {
    let row = db
        .get_domain_control(domain)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "domain_control_anchor_missing".to_string())?;
    let (_records, ok) = resolve_domain_control_txt(db, resolver, &row).await?;
    Ok(ok)
}

/// Resolve the expected TXT records and update the local DomainControl state/audit trail.
async fn resolve_domain_control_txt(
    db: &Database,
    resolver: &dyn TxtResolver,
    row: &DomainControlRow,
) -> Result<(Vec<String>, bool), String> {
    let records = resolver.lookup(&row.txt_name).await;
    match records {
        Ok(records) => {
            let ok = expected_txt_present(&records, &row.txt_value);
            db.set_domain_control_state(
                &row.domain,
                ok,
                if ok { None } else { Some("txt_mismatch") },
            )
            .await
            .map_err(|error| error.to_string())?;
            let _ = db
                .record_domain_control_event(
                    &row.domain,
                    if ok { "verified" } else { "failed" },
                    Some(&row.anchor_id),
                    if ok { None } else { Some("txt_mismatch") },
                )
                .await;
            Ok((records, ok))
        }
        Err(error) => {
            db.set_domain_control_state(&row.domain, false, Some(&error))
                .await
                .map_err(|db_error| db_error.to_string())?;
            let _ = db
                .record_domain_control_event(
                    &row.domain,
                    "dns_error",
                    Some(&row.anchor_id),
                    Some(&error),
                )
                .await;
            Err(error)
        }
    }
}

/// Verify the TXT name/value for a domain without touching the database (used by write gates
/// that already loaded the state row).
pub async fn verify_domain_control_txt(
    resolver: &dyn TxtResolver,
    domain: &str,
    expected_value: &str,
) -> Result<bool, String> {
    let name = aimail_protocol::anchor::domain_control_txt_name(domain);
    let records = resolver.lookup(&name).await?;
    Ok(expected_txt_present(&records, expected_value))
}

/// M3.6 write gate: the domain must have a fresh matching TXT and a valid DomainControl anchor
/// in chain-owner before any new EmailBinding is written.
pub async fn require_domain_control(
    db: &Database,
    resolver: &dyn TxtResolver,
    source: Option<&dyn AnchorSource>,
    domain: &str,
) -> Result<(), String> {
    let row = db
        .get_domain_control(domain)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "domain_control_required".to_string())?;
    let (txt_records, ok) = resolve_domain_control_txt(db, resolver, &row).await?;
    if !ok {
        return Err("domain_control_txt_mismatch".to_string());
    }
    let source = source.ok_or_else(|| "domain_control_anchor_unavailable".to_string())?;
    let now = unix_now();
    let context = AnchorClaimContext::DomainControl {
        domain,
        txt_records: &txt_records,
    };
    let anchor = crate::core::anchor::verify_anchor_claim(source, &row.anchor_id, &context, now)
        .await
        .map_err(map_domain_control_verify_error)?;
    if anchor.anchor_type != AnchorType::DomainControl
        || anchor.issuer_did != source.participant_did()
    {
        return Err("domain_control_anchor_invalid".to_string());
    }
    let subject_ok = matches!(
        anchor.subject.as_ref(),
        Some(AnchorSubject::Domain(value)) if value.eq_ignore_ascii_case(domain)
    );
    if !subject_ok {
        return Err("domain_control_anchor_subject_mismatch".to_string());
    }
    Ok(())
}

fn map_domain_control_verify_error(error: crate::core::anchor::AnchorVerifyError) -> String {
    use crate::core::anchor::AnchorVerifyError as Error;
    match error {
        Error::Fetch(error) => format!("domain_control_anchor_lookup: {error}"),
        Error::TypeMismatch { .. } => "domain_control_anchor_invalid".to_string(),
        Error::Verify(AnchorError::Claim(AnchorClaimError::PayloadHashMismatch { .. })) => {
            "domain_control_anchor_hash_mismatch".to_string()
        }
        Error::Verify(AnchorError::Claim(AnchorClaimError::DomainControlTxtMissing))
        | Error::Verify(AnchorError::Claim(AnchorClaimError::DomainControlTxtMismatch {
            ..
        })) => "domain_control_txt_mismatch".to_string(),
        Error::Verify(AnchorError::Claim(AnchorClaimError::InvalidField {
            field: "subject",
            ..
        })) => "domain_control_anchor_subject_mismatch".to_string(),
        Error::Verify(error) => {
            // DomainControlClaimVerifier wraps hosted-claim failures in HostEvidence strings,
            // so the nested claim reason is preserved only in the rendered message.
            let rendered = error.to_string();
            if rendered.contains("anchor payload hash mismatch") {
                "domain_control_anchor_hash_mismatch".to_string()
            } else if rendered.contains("TXT") {
                "domain_control_txt_mismatch".to_string()
            } else if rendered.contains("anchor subject does not match") {
                "domain_control_anchor_subject_mismatch".to_string()
            } else {
                "domain_control_anchor_invalid".to_string()
            }
        }
        _ => "domain_control_anchor_invalid".to_string(),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(Vec<String>);

    #[async_trait]
    impl TxtResolver for Fake {
        async fn lookup(&self, _name: &str) -> Result<Vec<String>, String> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn expected_txt_matches_only_exact_value() {
        let records = vec!["other=1".to_string(), "ev-anchor=chain:abc".to_string()];
        assert!(expected_txt_present(&records, "ev-anchor=chain:abc"));
        assert!(!expected_txt_present(&records, "ev-anchor=chain:other"));
        assert!(expected_txt_present(
            &[" ev-anchor=chain:abc ".to_string()],
            "ev-anchor=chain:abc"
        ));
    }

    #[tokio::test]
    async fn check_domain_control_updates_state_and_audit_events() {
        let dir = std::env::temp_dir().join(format!(
            "aimailgw-domain-control-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(dir.join("aimail.db"), 4, None).unwrap();
        db.upsert_domain_control(
            "example.com",
            "anchor-domain",
            "_email-verification.example.com",
            "ev-anchor=chain:anchor-domain",
            None,
        )
        .await
        .unwrap();
        let ok = check_domain_control(
            &db,
            &Fake(vec!["ev-anchor=chain:anchor-domain".into()]),
            "example.com",
        )
        .await
        .unwrap();
        assert!(ok);
        let row = db.get_domain_control("example.com").await.unwrap().unwrap();
        assert_eq!(row.state, "verified");
        let events = db
            .list_domain_control_events("example.com", 10)
            .await
            .unwrap();
        assert_eq!(events[0].event, "verified");
        let ok = check_domain_control(
            &db,
            &Fake(vec!["ev-anchor=chain:other".into()]),
            "example.com",
        )
        .await
        .unwrap();
        assert!(!ok);
        let row = db.get_domain_control("example.com").await.unwrap().unwrap();
        assert_eq!(row.state, "failed");
        let events = db
            .list_domain_control_events("example.com", 10)
            .await
            .unwrap();
        assert_eq!(events[0].event, "failed");
        let _ = std::fs::remove_dir_all(dir);
    }

    struct StaticAnchorSource(chain_sdk::AnchorRecord);

    #[async_trait]
    impl AnchorSource for StaticAnchorSource {
        fn participant_did(&self) -> &str {
            "did:web:gw.example"
        }

        async fn create_anchor(
            &self,
            _anchor_type: chain_sdk::AnchorType,
            _payload_hash: &str,
            _valid_until: u64,
            _options: chain_sdk::AnchorCreateOptions,
        ) -> Result<String, chain_sdk::ChainSdkError> {
            Ok("anchor:new".into())
        }

        async fn get_anchor(
            &self,
            _anchor_id: &str,
        ) -> Result<chain_sdk::AnchorRecord, chain_sdk::ChainSdkError> {
            Ok(self.0.clone())
        }

        async fn get_anchor_attested(
            &self,
            _anchor_id: &str,
            nonce: &str,
        ) -> Result<chain_sdk::AttestedAnchor, chain_sdk::ChainSdkError> {
            Ok(crate::core::anchor::test_support::attested(&self.0, nonce))
        }

        fn anchor_proof_roots(&self) -> chain_sdk::did_sdk::AnchorProofRoots {
            crate::core::anchor::test_support::proof_roots()
        }
    }

    #[tokio::test]
    async fn require_domain_control_checks_txt_and_chain_anchor() {
        let dir = std::env::temp_dir().join(format!(
            "aimailgw-domain-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(dir.join("aimail.db"), 4, None).unwrap();
        let preimage =
            aimail_protocol::anchor::domain_control_preimage("example.com", "did:web:gw.example")
                .unwrap();
        let mut anchor = chain_sdk::AnchorRecord {
            anchor_id: "anchor-domain".into(),
            anchor_type: chain_sdk::AnchorType::DomainControl,
            submitter_id: 1,
            issuer_did: "did:web:gw.example".into(),
            delegated_by_did: None,
            payload_hash: aimail_protocol::anchor::payload_hash(&preimage),
            revoked: false,
            created_at: 1,
            valid_until: 0,
            subject: Some(chain_sdk::AnchorSubject::Domain("example.com".into())),
            public_payload: None,
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        };
        crate::core::anchor::test_support::ground_domain_control(&mut anchor, "example.com");
        let resolver = Fake(vec!["ev-anchor=chain:anchor-domain".into()]);
        db.upsert_domain_control(
            "example.com",
            "anchor-domain",
            "_email-verification.example.com",
            "ev-anchor=chain:anchor-domain",
            None,
        )
        .await
        .unwrap();
        let source = StaticAnchorSource(anchor.clone());
        require_domain_control(&db, &resolver, Some(&source), "example.com")
            .await
            .unwrap();
        let mut bad_hash = anchor.clone();
        bad_hash.payload_hash = "blake2b:aa".into();
        crate::core::anchor::test_support::ground_domain_control(&mut bad_hash, "example.com");
        let source = StaticAnchorSource(bad_hash);
        let error = require_domain_control(&db, &resolver, Some(&source), "example.com")
            .await
            .unwrap_err();
        assert_eq!(error, "domain_control_anchor_hash_mismatch");
        let mut bad = anchor;
        bad.revoked = true;
        let source = StaticAnchorSource(bad);
        let error = require_domain_control(&db, &resolver, Some(&source), "example.com")
            .await
            .unwrap_err();
        assert_eq!(error, "domain_control_anchor_invalid");
        let error = require_domain_control(&db, &resolver, None, "example.com")
            .await
            .unwrap_err();
        assert_eq!(error, "domain_control_anchor_unavailable");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn verify_txt_queries_the_expected_name() {
        let resolver = Fake(vec!["ev-anchor=chain:abc".to_string()]);
        assert!(
            verify_domain_control_txt(&resolver, "example.com", "ev-anchor=chain:abc")
                .await
                .unwrap()
        );
        assert!(
            !verify_domain_control_txt(&resolver, "example.com", "ev-anchor=chain:no")
                .await
                .unwrap()
        );
    }
}
