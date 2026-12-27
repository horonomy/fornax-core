//! FORNX-514 FX01-T02 (type-level): every claim subject the adapters actually emit has a contract, or is listed
//! here as explicitly unmapped.
//!
//! `GET /api/contract` builds its lookup key as `ClaimClassId::new(found.claim.subject, 1)`
//! (`crates/fornax-daemon/src/main.rs`, `api_contract`), but the six registered contracts are keyed by contract names
//! (`tests_passed`, `build_succeeded`, ...), and the adapters emit subjects (`test_result`, `command_succeeded`).
//! FX01-I02: a real "tests passed" claim therefore never finds its `tests_passed` contract.
//!
//! These tests were authored while compilation was held: they have NOT been compiled or run; they are formatted with
//! rustfmt only. The defect test pins today's behavior and flips (then must be updated) when a subject -> class mapping
//! is added.

use std::collections::BTreeSet;

use fornax_adapter_claude::ClaudeAdapter;
use fornax_adapter_codex::CodexAdapter;
use fornax_adapter_conformance::{load_fixtures, replay_fixture};
use fornax_types::{
    AgentAdapter, ClaimClassId, ContractLookup, IngestMessage, NormalizationOutcome,
};
use fornax_verify::contract_satisfaction::default_registry;

/// The six representative contracts registered by `default_registry()`.
const REGISTERED_CLASSES: [&str; 6] = [
    "tests_passed",
    "build_succeeded",
    "file_changed",
    "commit_push_completed",
    "deployment_healthy",
    "security_defect_fixed",
];

/// Claim subjects the adapters emit that have NO registered contract today. Adding an adapter subject without either a
/// contract or an entry here fails `every_emitted_subject_is_mapped_or_explicitly_unmapped`.
const UNMAPPED_SUBJECTS: [&str; 2] = ["test_result", "command_succeeded"];

fn messages(outcome: NormalizationOutcome) -> Vec<IngestMessage> {
    match outcome {
        NormalizationOutcome::Messages(msgs) => msgs,
        _ => Vec::new(),
    }
}

fn claim_subjects(msgs: Vec<IngestMessage>) -> Vec<String> {
    msgs.into_iter()
        .filter_map(|m| match m {
            IngestMessage::Claim(c) => Some(c.subject),
            _ => None,
        })
        .collect()
}

/// A real Claude `Stop` hook with a "tests passed" transcript, through the real adapter.
fn claude_tests_passed_subject() -> String {
    let dir = std::env::temp_dir().join(format!("fornax-514-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let transcript = dir.join("t.jsonl");
    std::fs::write(
        &transcript,
        "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"All tests passed.\"}]}}\n",
    )
    .unwrap();
    let stop = serde_json::json!({
        "hook_event_name": "Stop",
        "session_id": "contract-map-claude",
        "transcript_path": transcript,
    });
    let mut adapter = ClaudeAdapter;
    let subjects = claim_subjects(messages(adapter.normalize("hint", &stop)));
    std::fs::remove_dir_all(&dir).ok();
    subjects
        .into_iter()
        .next()
        .expect("a Claude Stop with a 'tests passed' transcript must yield a Claim")
}

/// A real Codex `task_complete` event saying tests passed, through the real adapter.
fn codex_tests_passed_subject() -> String {
    let mut adapter = CodexAdapter::new();
    let task_complete = serde_json::json!({
        "type": "event_msg",
        "payload": {"type": "task_complete", "last_agent_message": "All tests passed."}
    });
    claim_subjects(messages(
        adapter.normalize("contract-map-codex", &task_complete),
    ))
    .into_iter()
    .next()
    .expect("a Codex task_complete saying tests passed must yield a Claim")
}

#[test]
fn registry_holds_exactly_the_six_representative_classes_at_version_one() {
    let registry = default_registry();
    for name in REGISTERED_CLASSES {
        assert!(
            matches!(
                registry.lookup(&ClaimClassId::new(name, 1)),
                ContractLookup::Found(_)
            ),
            "{name} v1 must be registered"
        );
        // Version drift must be an explicit Unknown, never a silent match.
        assert_eq!(
            registry.lookup(&ClaimClassId::new(name, 2)),
            ContractLookup::Unknown,
            "{name} v2 must not resolve"
        );
    }
}

#[test]
fn claim_class_ids_serialize_as_name_and_version() {
    let id = ClaimClassId::new("tests_passed", 1);
    assert_eq!(
        serde_json::to_value(&id).unwrap(),
        serde_json::json!({"name": "tests_passed", "version": 1})
    );
    let back: ClaimClassId =
        serde_json::from_value(serde_json::json!({"name": "tests_passed", "version": 1})).unwrap();
    assert_eq!(back, id);
}

#[test]
fn both_adapters_name_a_tests_passed_claim_test_result() {
    assert_eq!(claude_tests_passed_subject(), "test_result");
    assert_eq!(codex_tests_passed_subject(), "test_result");
}

/// KNOWN DEFECT FX01-I02 (pinned, not fixed): the lookup `api_contract` performs for a real adapter claim is Unknown,
/// while the contract that exists for the same meaning is registered under `tests_passed`.
#[test]
fn known_defect_fx01_i02_adapter_subject_does_not_find_the_tests_passed_contract() {
    let registry = default_registry();
    for subject in [claude_tests_passed_subject(), codex_tests_passed_subject()] {
        assert_eq!(
            registry.lookup(&ClaimClassId::new(subject.clone(), 1)),
            ContractLookup::Unknown,
            "if this fails the subject->class mismatch was fixed: replace this test with a Found assertion"
        );
    }
    assert!(matches!(
        registry.lookup(&ClaimClassId::new("tests_passed", 1)),
        ContractLookup::Found(_)
    ));
}

#[test]
fn every_emitted_subject_is_mapped_or_explicitly_unmapped() {
    let registry = default_registry();
    let mut emitted: BTreeSet<String> = BTreeSet::new();
    emitted.insert(claude_tests_passed_subject());
    emitted.insert(codex_tests_passed_subject());
    // Every claim any recorded golden fixture makes, for both adapters.
    for fixture in load_fixtures("claude") {
        let mut adapter = ClaudeAdapter;
        for outcome in replay_fixture(&mut adapter, "hint", &fixture) {
            emitted.extend(claim_subjects(messages(outcome)));
        }
    }
    for fixture in load_fixtures("codex") {
        let mut adapter = CodexAdapter::new();
        for outcome in replay_fixture(&mut adapter, "sess-contract-map", &fixture) {
            emitted.extend(claim_subjects(messages(outcome)));
        }
    }
    assert!(!emitted.is_empty());
    for subject in &emitted {
        let mapped = matches!(
            registry.lookup(&ClaimClassId::new(subject.clone(), 1)),
            ContractLookup::Found(_)
        );
        assert!(
            mapped || UNMAPPED_SUBJECTS.contains(&subject.as_str()),
            "claim subject {subject:?} has no registered contract and is not in UNMAPPED_SUBJECTS"
        );
    }
}

#[test]
fn the_unmapped_list_names_no_registered_class() {
    // A subject that gained a contract must leave the unmapped list.
    let registry = default_registry();
    for subject in UNMAPPED_SUBJECTS {
        assert_eq!(
            registry.lookup(&ClaimClassId::new(subject, 1)),
            ContractLookup::Unknown,
            "{subject} now has a contract: remove it from UNMAPPED_SUBJECTS"
        );
    }
}
