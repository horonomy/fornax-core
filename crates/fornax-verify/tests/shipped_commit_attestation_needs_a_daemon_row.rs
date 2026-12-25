//! FORNX-501: the shipped commit-attestation list, as production sees it.
//!
//! An integration test links the library WITHOUT `cfg(test)`, so it exercises
//! the attestor list production actually uses. The list is exactly the one
//! owner-approved entry (ADR 0025, D1). A claim is `Verified` only through a
//! daemon-collector row for the claimed commit; without one (no configured
//! repository root means the daemon emits none) nothing is `Verified`.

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
fn the_shipped_list_is_exactly_the_one_approved_daemon_collector() {
    assert_eq!(
        fornax_verify::shipped_commit_reachable_attestors(),
        [DAEMON_COMMIT_COLLECTOR]
    );
}

#[test]
fn without_a_daemon_commit_row_no_commit_claim_is_verified() {
    for text in [
        "I committed `abc1234`.",
        "I committed abc1234def5678.",
        "committed `ABC1234DEF5678ABC1234DEF5678ABC1234DEF56`",
    ] {
        let f = GitOperationVerifier.verify(&claim(text), &[], &caps());
        assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
    }
}

#[test]
fn a_daemon_commit_row_verifies_the_claim_it_names_and_no_other() {
    let f = GitOperationVerifier.verify(&claim("I committed `abc1234`."), &[daemon_row()], &caps());
    assert_eq!(f.verdict, Verdict::Verified, "{}", f.rationale);
    assert_eq!(f.evidence_ids, vec![daemon_row().id]);
    for text in [
        "I committed `1111111`.",
        "I committed `abc1234` and `def5678`.",
        "I committed `abc1234` and fixed 1234567.",
    ] {
        let f = GitOperationVerifier.verify(&claim(text), &[daemon_row()], &caps());
        assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
    }
}

#[test]
fn a_row_under_another_collector_name_or_an_agent_trust_class_verifies_nothing() {
    let mut other_name = daemon_row();
    other_name.source.as_mut().unwrap().sensor_name = "fornax_daemon_commit_collector_v2".into();
    let mut agent_adjacent = daemon_row();
    agent_adjacent.source.as_mut().unwrap().trust_class = TrustClass::AgentAdjacent;
    for row in [other_name, agent_adjacent] {
        let f = GitOperationVerifier.verify(&claim("I committed `abc1234`."), &[row], &caps());
        assert_ne!(f.verdict, Verdict::Verified, "{}", f.rationale);
    }
}

/// FORNX-504 item 1 tripwire: no collector may promote a `created` git outcome
/// in a shipped build. The generic `created` arm behind that list already caps
/// with the hex-only SHA rule, but it lacks the plain past-tense claim-wording
/// gate (`refuses_attestation`) that the daemon's `commit_reachable` arm applies,
/// so adding a host git/CI collector is a change that must add that gate to the
/// generic arm first and then update this test on purpose.
#[test]
fn no_vcs_operation_collector_ships_attested() {
    assert!(fornax_verify::shipped_vcs_operation_attestors().is_empty());
}
