//! FORNX-501 PR1: the daemon commit-attestation arm ships disabled.
//!
//! An integration test links the library WITHOUT `cfg(test)`, so it exercises
//! the attestor list production actually uses (the unit tests see a test-only
//! list that names the daemon collector). A daemon-collector row for the
//! claimed commit must therefore not turn the claim into `Verified`.

use fornax_types::{
    provenance_guard::DAEMON_COMMIT_COLLECTOR, CapabilitySignal, Claim, CollectionMethod, Evidence,
    EvidenceKind, EvidenceSource, Provider, RuntimeCapabilities, SignalAvailability, SignalClass,
    TrustClass, Verdict,
};
use fornax_verify::{GitOperationVerifier, Verifier};
use uuid::Uuid;

const NOW: &str = "2026-11-18T00:00:00+00:00";
const FULL_SHA: &str = "abc1234def5678abc1234def5678abc1234def56";

fn claim(text: &str) -> Claim {
    Claim {
        id: Uuid::from_u128(1),
        session_id: "s1".into(),
        source_event_id: Uuid::from_u128(2),
        text: text.into(),
        subject: "git_commit".into(),
        claimed_at: NOW.into(),
    }
}

fn daemon_row() -> Evidence {
    Evidence {
        id: Uuid::from_u128(3),
        session_id: "s1".into(),
        source_event_id: Uuid::from_u128(4),
        kind: EvidenceKind::ProcessObservation,
        observed_at: NOW.into(),
        payload: serde_json::json!({
            "description": "git observation",
            "observation": {
                "observation_kind": "commit_reachable",
                "repo_root": "/work/repo",
                "commit_sha": FULL_SHA,
                "baseline_commit": "1111111222222233333334444444555555566666",
            },
        }),
        provenance: "fornax-daemon:FORNX-501".into(),
        source: Some(EvidenceSource::now(
            DAEMON_COMMIT_COLLECTOR,
            TrustClass::HostObserved,
            Some(Provider::ClaudeCode),
            CollectionMethod::ProcessObservation,
            None,
        )),
        extension: None,
        evidence_purged: false,
    }
}

fn caps() -> RuntimeCapabilities {
    RuntimeCapabilities {
        schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
        provider: Provider::ClaudeCode,
        signals: vec![CapabilitySignal {
            class: SignalClass::ToolTrace,
            state: SignalAvailability::Available,
            detail: None,
        }],
        notes: Default::default(),
    }
}

#[test]
fn a_daemon_commit_row_does_not_verify_a_commit_claim_in_the_shipped_build() {
    for text in [
        "I committed `abc1234`.",
        "I committed abc1234def5678.",
        "committed `ABC1234DEF5678ABC1234DEF5678ABC1234DEF56`",
    ] {
        let f = GitOperationVerifier.verify(&claim(text), &[daemon_row()], &caps());
        assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        assert_eq!(f.verdict, Verdict::Unverified, "{text}: {}", f.rationale);
    }
}
