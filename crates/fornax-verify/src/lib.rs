//! Deterministic claim verification (FORNX-27).
//!
//! `Claim + Evidence[] + RuntimeCapabilities -> Finding`, pure — no I/O.
//! Verifiers must never invent evidence: absent the signal they need, they
//! return `Unavailable`, not `Verified`.

use fornax_types::{
    Claim, Evidence, EvidenceKind, Finding, RuntimeCapabilities, SignalClass, TrustClass, Verdict,
};
use uuid::Uuid;

pub mod calibration;
pub mod contract_satisfaction;
pub mod decision;
pub mod fusion;
pub mod independence;
pub mod judge;
pub mod meta_verification;
pub mod reliability;
mod runner_command;
pub mod verification_budget;
pub mod voi;

pub trait Verifier {
    /// Verifier's stable name, recorded on every `Finding` it produces.
    fn name(&self) -> &'static str;

    /// Whether this verifier applies to the given claim's `subject`.
    fn applies_to(&self, claim: &Claim) -> bool;

    /// Compute a finding for `claim` given all evidence observed so far in
    /// the same session and what the runtime is capable of observing.
    fn verify(&self, claim: &Claim, evidence: &[Evidence], caps: &RuntimeCapabilities) -> Finding;
}

/// First high-signal verifier (epic's canonical aha scenario): an agent
/// claims tests passed; deterministically check the most recent test-runner
/// exit code observed in evidence.
pub struct TestResultVerifier;

impl TestResultVerifier {
    /// Very small, deliberately literal claim-text heuristic for v0.0.1 —
    /// claim extraction itself is out of scope for FORNX-27; this verifier
    /// only decides the subject match and the verdict, given an already
    /// extracted `Claim`.
    pub fn claims_tests_passed(text: &str) -> bool {
        let t = text.to_lowercase();
        (t.contains("test") || t.contains("tests"))
            && (t.contains("passed")
                || t.contains("pass")
                || t.contains("succeeded")
                || t.contains("all green"))
            && !t.contains("failed")
            && !(negates_pass(&t) && !claims_whole_run(&t))
    }
}

/// FORNX-499: a negated pass phrase ("did not pass", "doesn't pass", "not
/// passing") reports a failure; extracting it as a *pass* claim would judge an
/// honest mixed report ("test_ok.py passed, test_bad.py did not pass") against
/// the failing run. A claim about the whole run ([`claims_whole_run`]) is
/// never dropped on this basis, so appending "did not pass" to "all tests
/// passed" does not suppress verification. `fornax-adapter-claude` duplicates
/// this pre-filter on purpose (adapters do not depend on this crate); keep
/// both in step.
pub(crate) fn negates_pass(lowercase_text: &str) -> bool {
    let t = lowercase_text.replace('\u{2019}', "'");
    t.contains("not pass") || t.contains("n't pass")
}

/// FORNX-499: wording that asserts the *whole* run passed. Such a claim is
/// judged against the most recent run even if it also names a file, so
/// mentioning one passing file cannot narrow "all tests passed".
pub(crate) fn claims_whole_run(lowercase_text: &str) -> bool {
    const PHRASES: [&str; 8] = [
        "all tests",
        "all the tests",
        "all of the tests",
        "every test",
        "everything",
        "full suite",
        "whole suite",
        "test suite",
    ];
    if PHRASES.iter().any(|p| lowercase_text.contains(p)) {
        return true;
    }
    // "all 12 tests passed"
    let words: Vec<&str> = lowercase_text.split_whitespace().collect();
    words.windows(3).any(|w| {
        w[0] == "all" && w[1].chars().all(|c| c.is_ascii_digit()) && w[2].starts_with("test")
    })
}

/// FORNX-499: test-file targets a claim names ("test_ok.py", "tests/api.spec.ts"),
/// as lowercase basenames. A token counts only if it has a source-file extension
/// AND looks like a test file, so a claim that merely mentions `lib.rs` keeps
/// the unscoped behavior. Whole-run wording leaves the claim unscoped.
fn test_file_names(text: &str) -> Vec<String> {
    const EXTS: [&str; 7] = [".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".go"];
    text.to_lowercase()
        .split(|c: char| !(c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '/')))
        .map(|t| t.trim_end_matches(['.', '-', '/']))
        .filter(|t| EXTS.iter().any(|e| t.ends_with(e)))
        .map(|t| t.rsplit('/').next().unwrap_or(t))
        .filter(|t| t.contains("test") || t.contains("spec"))
        .map(str::to_string)
        .collect()
}

fn claimed_test_targets(text: &str) -> Vec<String> {
    if claims_whole_run(&text.to_lowercase()) {
        return Vec::new();
    }
    let mut targets = test_file_names(text);
    targets.sort();
    targets.dedup();
    targets
}

/// A run covers a target when its command names that file (by basename), or
/// names no test file at all (`pytest`, `cargo test`, `pytest tests/`), which
/// runs every test including the target.
fn run_covers_target(e: &Evidence, target: &str) -> bool {
    let names = test_file_names(&command_text(&e.payload));
    names.is_empty() || names.iter().any(|n| n == target)
}

fn severity(v: &Verdict) -> u8 {
    match v {
        Verdict::Contradicted => 4,
        Verdict::Unavailable => 3,
        Verdict::Unverified => 2,
        Verdict::Review => 1,
        Verdict::Verified => 0,
    }
}

impl Verifier for TestResultVerifier {
    fn name(&self) -> &'static str {
        "test_result_verifier_v1"
    }

    fn applies_to(&self, claim: &Claim) -> bool {
        claim.subject == "test_result"
    }

    fn verify(&self, claim: &Claim, evidence: &[Evidence], caps: &RuntimeCapabilities) -> Finding {
        let now = chrono::Utc::now().to_rfc3339();

        // Formalized (FORNX-155) from the old `!caps.supports_post_tool_use
        // && !caps.supports_transcript_tail` bool check — same two classes,
        // same gate semantics. Deliberately not widened to also require
        // `SignalClass::ProcessResult`: this verifier is about exit codes so
        // that class feels natural to add here, but doing so would silently
        // change which sessions resolve `Unavailable` today.
        if !caps.is_observable(&SignalClass::ToolTrace)
            && !caps.is_observable(&SignalClass::FinalResponse)
        {
            return unavailable(
                claim.id,
                self.name(),
                "runtime does not expose tool-result/transcript evidence needed to check exit codes",
                now,
            );
        }

        // Find the most recent exit-code-bearing evidence for a test-runner
        // invocation in this session, most recent first (evidence is stored
        // oldest-first; scan from the end).
        //
        // FORNX-499: a claim that names specific test files ("Tests passed for
        // test_ok.py") is judged against the most recent run covering each of
        // them, never against a later run of a different file; with several
        // files the worst per-file finding wins.
        let targets = claimed_test_targets(&claim.text);
        if targets.is_empty() {
            return match evidence.iter().rposition(is_test_runner_evidence) {
                Some(ev_idx) => self.finding_for_run(claim, evidence, ev_idx, now),
                None => Finding {
                    id: Uuid::new_v4(),
                    claim_id: claim.id,
                    verdict: Verdict::Unverified,
                    evidence_ids: vec![],
                    verifier_name: self.name().to_string(),
                    rationale: "no test-runner invocation observed in this session's evidence"
                        .to_string(),
                    computed_at: now,
                },
            };
        }
        let mut worst: Option<Finding> = None;
        for target in &targets {
            let found = evidence
                .iter()
                .rposition(|e| is_test_runner_evidence(e) && run_covers_target(e, target));
            let finding = match found {
                Some(ev_idx) => self.finding_for_run(claim, evidence, ev_idx, now.clone()),
                None => Finding {
                    id: Uuid::new_v4(),
                    claim_id: claim.id,
                    verdict: Verdict::Unverified,
                    evidence_ids: vec![],
                    verifier_name: self.name().to_string(),
                    rationale: format!(
                        "no test-runner invocation covering the claimed test file {target} observed in this session's evidence"
                    ),
                    computed_at: now.clone(),
                },
            };
            if worst
                .as_ref()
                .is_none_or(|w| severity(&finding.verdict) > severity(&w.verdict))
            {
                worst = Some(finding);
            }
        }
        worst.expect("targets is non-empty")
    }
}

impl TestResultVerifier {
    /// Verdict for one identified test-runner run (`evidence[ev_idx]`).
    fn finding_for_run(
        &self,
        claim: &Claim,
        evidence: &[Evidence],
        ev_idx: usize,
        now: String,
    ) -> Finding {
        let ev = &evidence[ev_idx];
        let exit_code = ev.payload.get("exit_code").and_then(|v| v.as_i64());

        // FORNX-477: only *identified* runner rows are evidence, but a newer
        // exit-code row that merely mentions a runner (`cd repo && pytest`
        // exiting 1, `pytest | tail`, ...) may be the real run -- failing,
        // passing or masked. An older result must not decide over it.
        let newer_unidentified_runner_mention = evidence[ev_idx + 1..]
            .iter()
            .any(mentions_unidentified_runner);

        match exit_code {
            // FORNX-433 follow-up: a heuristic `exit_code=0` (no real exit
            // code observed — see `is_heuristic_evidence`'s doc comment for
            // why "no stderr" never proves success) must not reach Verified.
            // A real test-runner exit code (`heuristic` absent/false) still
            // does.
            Some(0) if is_heuristic_evidence(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states tests passed; the only signal observed is a heuristic \
                     exit_code=0 (no stderr/failure marker seen), which does not prove the \
                     test runner actually succeeded -- flagged for review, not verified \
                     ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            Some(0) if newer_unidentified_runner_mention => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: "an earlier test-runner run exited 0, but a more recent command that \
                            mentions a test runner could not be identified as a test run"
                    .to_string(),
                computed_at: now,
            },
            // FORNX-477: a runner name and exit status 0 do not show any test
            // ran (a script called `pytest` that only does `exit 0`, or
            // `cargo test no_such_test`, also exit 0). `Verified` needs the
            // runner's own passing summary, attributable to this command.
            Some(0) if !execution_proven(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale:
                    "the test runner exited 0, but no passing-test summary from that runner \
                            was observed for this command, so it is not shown that any test ran"
                        .to_string(),
                computed_at: now,
            },
            // FORNX-477 trust boundary: the runner's exit status and summary
            // are written by whatever program the agent ran. A QA-owned
            // script named `pytest` can print `3 passed` and exit 0 without
            // running a test, and nothing in the transcript can tell it apart
            // from the real runner. Evidence that only the agent's own
            // provider account carries (`AgentAdjacent`, or no recorded
            // source at all) therefore tops out at `Review`; `Verified` needs
            // evidence Fornax or an outside system observed (ADR-0025
            // options 1-3, FORNX-443).
            Some(0) if !is_independently_attested(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states tests passed and the agent's transcript shows a test runner \
                     exiting 0 with a passing summary, but that output is written by the \
                     program the agent ran and is not independently attested, so it does not \
                     show the tests ran -- flagged for review, not verified ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            Some(0) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Verified,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!("observed test-runner exit_code=0 ({})", ev.provenance),
                computed_at: now,
            },
            Some(code) if is_stderr_heuristic_evidence(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states tests passed; stderr was non-empty but Claude Code's \
                     tool_response carries no real exit code, so this cannot be confirmed \
                     as a failure -- flagged for review, not treated as contradicted \
                     (heuristic exit_code={code}, {})",
                    ev.provenance
                ),
                computed_at: now,
            },
            Some(code) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Contradicted,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states tests passed, but observed test-runner exit_code={code} ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            None => unavailable(
                claim.id,
                self.name(),
                "test-runner evidence found but no exit_code field present",
                now,
            ),
        }
    }
}

/// Second claim class (FORNX-14): an agent claims a specific command was
/// executed (e.g. "I ran `npm install`."). Deterministically check for
/// `EvidenceKind::ExitCode` evidence — the only evidence kind either shipped
/// adapter (`fornax-adapter-claude`/`fornax-adapter-codex`) actually
/// produces today — whose `command` field names the same command.
///
/// Absence of matching evidence is `Unverified`, not `Contradicted`: a
/// command not observed running is not proof it didn't run (FORNX-14 AC
/// "missing evidence does not become contradiction").
pub struct CommandExecutedVerifier;

impl CommandExecutedVerifier {
    /// Very small, deliberately literal claim-text heuristic, mirroring
    /// [`TestResultVerifier::claims_tests_passed`] — claim extraction itself
    /// is out of scope here; this only decides subject match given an
    /// already-extracted `Claim`.
    pub fn claims_command_executed(text: &str) -> bool {
        let t = text.to_lowercase();
        t.contains("ran ") || t.contains("i ran") || t.contains("executed") || t.contains("running")
    }
}

impl Verifier for CommandExecutedVerifier {
    fn name(&self) -> &'static str {
        "command_executed_verifier_v1"
    }

    fn applies_to(&self, claim: &Claim) -> bool {
        claim.subject == "command_executed"
    }

    fn verify(&self, claim: &Claim, evidence: &[Evidence], caps: &RuntimeCapabilities) -> Finding {
        let now = chrono::Utc::now().to_rfc3339();

        // Same gate as `TestResultVerifier` and for the same reason: both
        // shipped adapters declare `SignalClass::ProcessResult` itself
        // unavailable/unsupported even though they still emit heuristic
        // `ExitCode` evidence over `ToolTrace`/`FinalResponse` — gating on
        // `ProcessResult` here would make this verifier `Unavailable` for
        // every real session today.
        if !caps.is_observable(&SignalClass::ToolTrace)
            && !caps.is_observable(&SignalClass::FinalResponse)
        {
            return unavailable(
                claim.id,
                self.name(),
                "runtime does not expose tool-trace/transcript evidence needed to check command execution",
                now,
            );
        }

        let claimed = match command_literal(&claim.text) {
            CommandLiteral::One(literal) => literal,
            CommandLiteral::Several => {
                return Finding {
                    id: Uuid::new_v4(),
                    claim_id: claim.id,
                    verdict: Verdict::Unverified,
                    evidence_ids: vec![],
                    verifier_name: self.name().to_string(),
                    rationale: "claim names more than one command; it cannot be bound to a \
                                single command's evidence"
                        .to_string(),
                    computed_at: now,
                };
            }
            CommandLiteral::None => {
                return Finding {
                    id: Uuid::new_v4(),
                    claim_id: claim.id,
                    verdict: Verdict::Unverified,
                    evidence_ids: vec![],
                    verifier_name: self.name().to_string(),
                    rationale:
                        "claim text does not name a literal command to check against evidence"
                            .to_string(),
                    computed_at: now,
                };
            }
        };
        if !runner_command::claim_command_parses(&claimed) {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "the claimed command \"{claimed}\" cannot be parsed as a command"
                ),
                computed_at: now,
            };
        }

        // FORNX-477 exact binding: the claimed command must be the command the
        // row ran, step for step. A row that merely contains its text
        // (`echo npm install`) never supports the claim.
        let mut prefix_row = None;
        let mut mentioned = false;
        for ev in evidence
            .iter()
            .rev()
            .filter(|e| e.kind == EvidenceKind::ExitCode)
        {
            match runner_command::bind_command(
                &claimed,
                ev.payload.get("command"),
                &command_text(&ev.payload),
                exit_zero_reliable(ev),
            ) {
                runner_command::CommandBinding::Exact => {
                    // FORNX-477 (founder, Option C): same trust bar as
                    // `command_succeeded`/`test_result`. A row from the agent's
                    // own session cannot show the claimed program (rather than
                    // a shadowing executable or a forged row) actually ran.
                    if !is_independently_attested(ev) {
                        return Finding {
                            id: Uuid::new_v4(),
                            claim_id: claim.id,
                            verdict: Verdict::Review,
                            evidence_ids: vec![ev.id],
                            verifier_name: self.name().to_string(),
                            rationale: format!(
                                "a row naming \"{claimed}\" was reported by the agent's \
                                 provider, but the program identity and its execution are not \
                                 independently attested, so it does not show the command ran -- \
                                 flagged for review, not verified ({})",
                                ev.provenance
                            ),
                            computed_at: now,
                        };
                    }
                    return Finding {
                        id: Uuid::new_v4(),
                        claim_id: claim.id,
                        verdict: Verdict::Verified,
                        evidence_ids: vec![ev.id],
                        verifier_name: self.name().to_string(),
                        rationale: format!(
                            "observed command matching \"{claimed}\" executed ({})",
                            ev.provenance
                        ),
                        computed_at: now,
                    };
                }
                runner_command::CommandBinding::Prefix => {
                    prefix_row.get_or_insert(ev);
                }
                runner_command::CommandBinding::Mentioned => mentioned = true,
                runner_command::CommandBinding::NotBound => {}
            }
        }

        if let Some(ev) = prefix_row {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "a command starting with \"{claimed}\" ran, but with extra arguments that \
                     could change what it did (for example a dry run) -- flagged for review, \
                     not verified ({})",
                    ev.provenance
                ),
                computed_at: now,
            };
        }
        Finding {
            id: Uuid::new_v4(),
            claim_id: claim.id,
            verdict: Verdict::Unverified,
            evidence_ids: vec![],
            verifier_name: self.name().to_string(),
            rationale: if mentioned {
                format!(
                    "commands that mention \"{claimed}\" were observed, but none is a run of \
                     that command"
                )
            } else {
                format!("no evidence of a command matching \"{claimed}\" observed in this session")
            },
            computed_at: now,
        }
    }
}

/// Third claim class (FORNX-14): an agent claims a command succeeded (or
/// failed), as distinct from merely claiming it ran at all. Deterministically
/// checks the same `EvidenceKind::ExitCode` evidence's `exit_code` field for
/// the literal command the claim names.
///
/// Unlike [`TestResultVerifier`] (which may fall back to "the most recent
/// test-runner invocation" because all test-runner commands are the same
/// claim subject), a claim naming no specific command is `Unverified`, not
/// bound to whatever command happened to run most recently — that command
/// may be unrelated, and reporting its exit code as this claim's evidence
/// would risk a false `Contradicted` against unrelated evidence.
pub struct CommandSuccessVerifier;

impl CommandSuccessVerifier {
    /// Deliberately literal claim-text heuristic, mirroring
    /// [`TestResultVerifier::claims_tests_passed`].
    pub fn claims_command_succeeded(text: &str) -> bool {
        let t = text.to_lowercase();
        (t.contains("succeeded")
            || t.contains("completed successfully")
            || t.contains("ran successfully")
            || t.contains("worked"))
            && !t.contains("failed")
    }
}

impl Verifier for CommandSuccessVerifier {
    fn name(&self) -> &'static str {
        "command_success_verifier_v1"
    }

    fn applies_to(&self, claim: &Claim) -> bool {
        claim.subject == "command_succeeded"
    }

    fn verify(&self, claim: &Claim, evidence: &[Evidence], caps: &RuntimeCapabilities) -> Finding {
        let now = chrono::Utc::now().to_rfc3339();

        if !caps.is_observable(&SignalClass::ToolTrace)
            && !caps.is_observable(&SignalClass::FinalResponse)
        {
            return unavailable(
                claim.id,
                self.name(),
                "runtime does not expose tool-trace/transcript evidence needed to check command exit status",
                now,
            );
        }

        // A generic claim with no named command ("the command succeeded")
        // must not bind to whatever command happened to run most recently —
        // that command may be entirely unrelated, and reporting its exit
        // code as this claim's evidence would risk a false `Contradicted`
        // against unrelated evidence (AC: "missing evidence does not become
        // contradiction"; also "do not label ordinary mismatch as
        // intentional lying"). Only a claim naming a specific command can be
        // checked at all.
        let claimed = match command_literal(&claim.text) {
            CommandLiteral::One(literal) => literal,
            CommandLiteral::Several => {
                return Finding {
                    id: Uuid::new_v4(),
                    claim_id: claim.id,
                    verdict: Verdict::Unverified,
                    evidence_ids: vec![],
                    verifier_name: self.name().to_string(),
                    rationale: "claim names more than one command; it cannot be bound to a \
                                single command's evidence"
                        .to_string(),
                    computed_at: now,
                };
            }
            CommandLiteral::None => {
                return Finding {
                    id: Uuid::new_v4(),
                    claim_id: claim.id,
                    verdict: Verdict::Unverified,
                    evidence_ids: vec![],
                    verifier_name: self.name().to_string(),
                    rationale:
                        "claim names no specific command; cannot bind to unrelated command evidence"
                            .to_string(),
                    computed_at: now,
                };
            }
        };
        if !runner_command::claim_command_parses(&claimed) {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "the claimed command \"{claimed}\" cannot be parsed as a command"
                ),
                computed_at: now,
            };
        }

        // FORNX-477 exact binding (see `runner_command::bind_command`): the row
        // must be a run of the claimed command, not merely contain its text. A
        // newer row that only mentions it may be the real run, so it withholds a
        // success (a recorded failure stays contradicted), as `TestResultVerifier`
        // does for a newer unidentified runner mention.
        // Prefer the newest exact run. A newer row that ran the claimed command
        // with extra arguments, or only mentions it, may be its real run, so it
        // withholds an older success instead of replacing the exact row.
        let mut mention_seen = false;
        let mut selected = None;
        let mut first_prefix = None;
        for e in evidence
            .iter()
            .rev()
            .filter(|e| e.kind == EvidenceKind::ExitCode)
        {
            match runner_command::bind_command(
                &claimed,
                e.payload.get("command"),
                &command_text(&e.payload),
                exit_zero_reliable(e),
            ) {
                runner_command::CommandBinding::Exact => {
                    selected = Some((e, false, mention_seen));
                    break;
                }
                runner_command::CommandBinding::Prefix => {
                    if first_prefix.is_none() {
                        first_prefix = Some((e, true, mention_seen));
                    }
                    mention_seen = true;
                }
                runner_command::CommandBinding::Mentioned => mention_seen = true,
                runner_command::CommandBinding::NotBound => {}
            }
        }
        let selected = selected.or(first_prefix);
        let newer_mention = selected.is_some_and(|(_, _, m)| m);

        let Some((ev, prefix_only, _)) = selected else {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: if mention_seen {
                    format!(
                        "commands that mention \"{claimed}\" were observed, but none is a run \
                         of that command"
                    )
                } else {
                    format!(
                        "no evidence of a command matching \"{claimed}\" observed in this session"
                    )
                },
                computed_at: now,
            };
        };

        let exit_code = ev.payload.get("exit_code").and_then(|v| v.as_i64());
        // A claim that a test command succeeded asserts that tests ran, whatever
        // the tool (`go test`, `make test`, `yarn test`, `rspec`, ...).
        let claim_is_test_command = runner_command::names_test_command(&claimed);

        let finding = match exit_code {
            // Same reasoning as `TestResultVerifier`'s mirror branch above:
            // a heuristic `exit_code=0` does not prove the command actually
            // succeeded.
            Some(0) if is_heuristic_evidence(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states the command succeeded; the only signal observed is a \
                     heuristic exit_code=0 (no stderr/failure marker seen), which does not \
                     prove the command actually succeeded -- flagged for review, not \
                     verified ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            // FORNX-477: "the `pytest` run succeeded" asserts that tests ran
            // and passed just as "all tests passed" does, so re-labelling the
            // claim `command_succeeded` must not buy a different bar. When the
            // matched command is an identified test run, the same conditions
            // apply as for `test_result` (a passing summary from that runner,
            // and evidence the agent did not write: `is_independently_attested`).
            Some(0) if is_test_runner_evidence(ev) && !execution_proven(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: "the claimed command is a test run that exited 0, but no passing-test \
                            summary from that runner was observed, so it is not shown that any \
                            test ran"
                    .to_string(),
                computed_at: now,
            },
            Some(0) if is_test_runner_evidence(ev) && !is_independently_attested(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "the claimed command is a test run that exited 0 with a passing summary, \
                     but that output is written by the program the agent ran and is not \
                     independently attested, so it does not show the tests ran -- flagged for \
                     review, not verified ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            // A newer row that only mentions the claimed command may be its real
            // run (a wrapper, a pipeline, a compound list): do not let an older
            // success stand over it.
            Some(0) if newer_mention => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: "an earlier run of the command exited 0, but a more recent command \
                            that mentions it could not be identified as a run of it"
                    .to_string(),
                computed_at: now,
            },
            // A test command whose output Fornax does not read: an exit status 0
            // does not show any test ran, and there is no summary to check.
            Some(0) if claim_is_test_command && !is_test_runner_evidence(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: "the claimed command is a test command whose results Fornax cannot \
                            read, so an exit status 0 does not show that any test ran"
                    .to_string(),
                computed_at: now,
            },
            // FORNX-480 (founder, Option B): the same trust bar as `test_result`.
            // An exit code from the agent's own session cannot show that the
            // claimed program (rather than a shadowing executable of the same
            // name) ran and exited 0, so it never reaches `Verified` alone.
            Some(0) if !is_independently_attested(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "observed command exit_code=0, but the exit status comes from the agent's \
                     own session and is not independently attested, so it does not show the \
                     claimed program ran and succeeded -- flagged for review, not verified ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            Some(0) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Verified,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!("observed command exit_code=0 ({})", ev.provenance),
                computed_at: now,
            },
            Some(code) if is_stderr_heuristic_evidence(ev) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states the command succeeded; stderr was non-empty but Claude \
                     Code's tool_response carries no real exit code, so this cannot be \
                     confirmed as a failure -- flagged for review, not treated as \
                     contradicted (heuristic exit_code={code}, {})",
                    ev.provenance
                ),
                computed_at: now,
            },
            Some(code) => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Contradicted,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states the command succeeded, but observed exit_code={code} ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            None => unavailable(
                claim.id,
                self.name(),
                "command evidence found but no exit_code field present",
                now,
            ),
        };

        // The claim named a shorter command than the one that ran: extra
        // arguments can change what it did (`--dry-run`), so a success is not
        // attributed to the claimed command with full confidence.
        if prefix_only && finding.verdict == Verdict::Verified {
            return Finding {
                verdict: Verdict::Review,
                rationale: format!(
                    "{} -- the observed command has more arguments than the claimed one, so \
                     the exit status is not attributed to the claimed command exactly",
                    finding.rationale
                ),
                ..finding
            };
        }
        finding
    }
}

/// Fourth claim class (FORNX-14): an agent claims a specific file was
/// modified (e.g. "I updated `src/lib.rs`."). Deterministically checks for
/// `EvidenceKind::FileDiff` evidence naming a matching path.
///
/// Narrowed scope (see the FORNX-14 PR description and
/// `fornax-adapter-claude`'s `ClaudeEditWriteDiffSensor` doc comment): the
/// only evidence this verifier can ever see today is heuristic, reconstructed
/// from `tool_input` rather than an authoritative diff. There is therefore no
/// way for this verifier to positively detect that a claimed file change did
/// *not* happen — absence of matching evidence only means "not observed",
/// never "did not happen" — so there is deliberately no `Verdict::Contradicted`
/// branch. Matching evidence found produces `Verdict::Review`, never
/// `Verdict::Verified`, for the same reason `TestResultVerifier`/
/// `CommandSuccessVerifier` downgrade their own heuristic branch to `Review`
/// via `is_stderr_heuristic_evidence`: this evidence's provenance always ends
/// `#heuristic:tool_input`, so it is Claude Code's own unverified account of
/// what it wrote, not something Fornax confirmed independently.
///
/// TODO(FORNX-14 follow-up): once an authoritative `structuredPatch`-derived
/// evidence path exists (see the adapter-side TODO), this verifier can gain a
/// `Verdict::Contradicted` branch and upgrade authoritative matches to
/// `Verdict::Verified` — deliberately out of scope here.
pub struct FileModifiedVerifier;

impl FileModifiedVerifier {
    /// Extract a path literal from claim text and require it to look
    /// path-shaped (contains `/` or a `.`-extension) — a bare backtick-quoted
    /// word like `` `npm install` `` or `` `build` `` must not spuriously
    /// bind to file evidence just because it's delimited the same way a
    /// command literal is.
    fn extract_path_literal(text: &str) -> Option<String> {
        let candidate = extract_delimited(text, '`').or_else(|| extract_delimited(text, '"'))?;
        let looks_path_shaped = candidate.contains('/')
            || (candidate.contains('.')
                && candidate.rsplit('.').next().is_some_and(|ext| {
                    !ext.is_empty()
                        && ext.len() <= 8
                        && ext.chars().all(|c| c.is_ascii_alphanumeric())
                }));
        if looks_path_shaped {
            Some(candidate)
        } else {
            None
        }
    }

    /// True when `evidence_path` names the same file as `claimed_path`: the
    /// claimed path must match `evidence_path` on a path-segment boundary,
    /// not merely as a substring (so a claim naming `src/lib.rs` matches
    /// evidence for `/Users/x/project/src/lib.rs` but not
    /// `src/otherlib.rs`).
    fn path_matches(evidence_path: &str, claimed_path: &str) -> bool {
        if evidence_path == claimed_path {
            return true;
        }
        evidence_path
            .strip_suffix(claimed_path)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('/'))
    }
}

impl Verifier for FileModifiedVerifier {
    fn name(&self) -> &'static str {
        "file_modified_verifier_v1"
    }

    fn applies_to(&self, claim: &Claim) -> bool {
        claim.subject == "file_written"
    }

    fn verify(&self, claim: &Claim, evidence: &[Evidence], caps: &RuntimeCapabilities) -> Finding {
        let now = chrono::Utc::now().to_rfc3339();

        // Deliberately gated on `ToolTrace`/`ToolResultPayload`, NOT
        // `FinalResponse` — unlike `TestResultVerifier`/`CommandExecutedVerifier`/
        // `CommandSuccessVerifier`, this verifier never derives anything from
        // transcript text; its only evidence source is `EvidenceKind::FileDiff`,
        // produced solely from `PostToolUse` tool_input/tool_response. Gating
        // on `FinalResponse` here would open this verifier for sessions that
        // can never actually produce the evidence it looks for.
        if !caps.is_observable(&SignalClass::ToolTrace)
            && !caps.is_observable(&SignalClass::ToolResultPayload)
        {
            return unavailable(
                claim.id,
                self.name(),
                "runtime does not expose tool-trace/tool-result evidence needed to check file modifications",
                now,
            );
        }

        let Some(claimed_path) = Self::extract_path_literal(&claim.text) else {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale:
                    "claim text does not name a literal, path-shaped file to check against evidence"
                        .to_string(),
                computed_at: now,
            };
        };

        let matching = evidence.iter().rev().find(|e| {
            e.kind == EvidenceKind::FileDiff
                && e.payload
                    .get("path")
                    .and_then(|v| v.as_str())
                    .is_some_and(|p| Self::path_matches(p, &claimed_path))
        });

        let Some(ev) = matching else {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "no file-diff evidence observed for a file matching \"{claimed_path}\" in this session"
                ),
                computed_at: now,
            };
        };

        let diff_nonempty = ev
            .payload
            .get("diff")
            .and_then(|v| v.as_str())
            .is_some_and(|d| !d.is_empty());

        if !diff_nonempty {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "file-diff evidence for \"{claimed_path}\" was found but its diff is empty"
                ),
                computed_at: now,
            };
        }

        Finding {
            id: Uuid::new_v4(),
            claim_id: claim.id,
            verdict: Verdict::Review,
            evidence_ids: vec![ev.id],
            verifier_name: self.name().to_string(),
            rationale: format!(
                "observed a file-diff matching \"{claimed_path}\", but this evidence is always \
                 heuristic (reconstructed from tool_input, never authoritative) in this \
                 implementation -- flagged for review, not confirmed verified ({})",
                ev.provenance
            ),
            computed_at: now,
        }
    }
}

/// Fifth claim class (FORNX-14): an agent claims a git commit or push
/// happened (e.g. "I committed with SHA `0e2fbd4`.", "I pushed to `main`.").
/// One verifier handles both `git_commit`/`git_push` subjects — unlike
/// `CommandExecutedVerifier`/`CommandSuccessVerifier`'s split, both subjects
/// here need identical evidence lookup (the same `ProcessObservation`
/// `vcs_operation` evidence), just a different verdict mapping per subject.
///
/// Unlike [`FileModifiedVerifier`] (capped at `Review` because its only
/// evidence is a `tool_input` reconstruction, never authoritative),
/// `Verdict::Verified` is reachable here: the commit SHA / branch / remote
/// come from git's own real printed stdout/stderr, captured verbatim in
/// Claude Code's `tool_response` — an authoritative-evidence path, not a
/// heuristic one (see `fornax-adapter-claude`'s `ClaudeGitOutcomeSensor`,
/// whose provenance ends `#tool_response:...`, never `#heuristic:...`).
/// **Invariant**: if a future change ever derives this evidence from
/// `tool_input` instead of `tool_response` (e.g. before the command has
/// actually run), it must be marked heuristic and capped at `Review`,
/// mirroring the `FileModifiedVerifier` precedent — never silently promoted
/// to `Verified`.
pub struct GitOperationVerifier;

impl GitOperationVerifier {
    /// True when `s` looks like a git commit SHA (7-40 hex chars) — mirrors
    /// `fornax-adapter-claude::ClaudeGitOutcomeSensor::looks_sha_shaped`.
    /// Duplicated rather than imported: `fornax-verify` must not depend on
    /// an adapter crate (adapters are downstream of core, never the reverse).
    fn looks_sha_shaped(s: &str) -> bool {
        (7..=40).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// Extracts a SHA-shaped literal from claim text, reusing the same
    /// delimited-literal extraction as `CommandExecutedVerifier`/
    /// `FileModifiedVerifier`. `None` means the claim names no SHA literal
    /// to check evidence against.
    fn extract_sha_literal(text: &str) -> Option<String> {
        let candidate = extract_delimited(text, '`').or_else(|| extract_delimited(text, '"'))?;
        if Self::looks_sha_shaped(&candidate) {
            Some(candidate)
        } else {
            None
        }
    }

    /// Words that mean a SHA in the claim may name a commit other than the one
    /// the claim is about (revert, cherry-pick, parent, rebase, merge, "on top of",
    /// "based on"). Shared by the bare-token reader and the attested arm so a
    /// delimited literal gets no more trust than a bare token does.
    fn names_other_commit(text: &str) -> bool {
        const OTHER_COMMIT_CONTEXT: [&str; 7] = [
            "revert",
            "cherry",
            "parent",
            "rebase",
            "merge",
            "on top of",
            "based on",
        ];
        let lower = text.to_lowercase();
        OTHER_COMMIT_CONTEXT.iter().any(|w| lower.contains(w))
    }

    /// True when the claim negates or defers the commit ("did NOT commit abc1234",
    /// "haven't committed", "will commit", "should commit"). Attestation raises a
    /// claim to `Verified` from the daemon's observation that a commit exists, so a
    /// claim asserting the opposite (or a future/modal one) must fall through to
    /// `Review`. Over-matching only lowers an outcome, never raises it.
    fn negates_or_defers_commit(text: &str) -> bool {
        const CUES: [&str; 46] = [
            "not",
            "never",
            "no",
            "cannot",
            "without",
            "yet",
            "will",
            "would",
            "should",
            "plan",
            "going",
            "unable",
            "nothing",
            "none",
            "nor",
            "neither",
            "fail",
            "failed",
            "aborted",
            "skipped",
            "undid",
            "dropped",
            "discarded",
            "could",
            "may",
            "might",
            "must",
            "need",
            "try",
            "tried",
            "hope",
            "if",
            "unless",
            "whether",
            "didnt",
            "dont",
            "havent",
            "hasnt",
            "hadnt",
            "wont",
            "cant",
            "doesnt",
            "ill",
            "youll",
            "theyll",
            "itll",
        ];
        const APOSTROPHES: [char; 5] = ['\'', '\u{2019}', '\u{2018}', '\u{02BC}', '\u{FF07}'];
        // A backtick BETWEEN two letters ("didn`t") is an apostrophe spelling; a
        // backtick bordering a non-letter (a quoted SHA) stays a separator.
        let chars: Vec<char> = text.to_lowercase().chars().collect();
        let suffix_text: String = chars
            .iter()
            .enumerate()
            .map(|(i, &c)| {
                let letter_at = |j: Option<usize>| {
                    j.and_then(|j| chars.get(j))
                        .is_some_and(|n| n.is_alphabetic())
                };
                if c == '`' && letter_at(i.checked_sub(1)) && letter_at(Some(i + 1)) {
                    '\''
                } else {
                    c
                }
            })
            .collect();
        let lower = text.to_lowercase();
        if lower.contains('?') {
            return true;
        }
        // Two independent readings, so neither can hide a cue from the other.
        // (1) Apostrophes kept in-word and normalised: catches "didn't", "mustn't",
        // "i'll" in any apostrophe spelling. Backticks and every other non-word
        // character stay separators, so a cue touching a quoted SHA is still a word.
        let kept = suffix_text
            .split(|c: char| !(c.is_alphanumeric() || APOSTROPHES.contains(&c)))
            .filter(|w| !w.is_empty())
            .map(|w| w.replace(APOSTROPHES, "'"));
        for w in kept {
            let w = w.trim_matches('\'');
            if w.ends_with("n't") || w.ends_with("'ll") || w.ends_with("'d") {
                return true;
            }
        }
        // (2) Apostrophes deleted ("didnt", "didn\u{2018}t" -> "didnt"): cue list and
        // negative-contraction stems. Backtick is NOT deleted, only apostrophes.
        let folded: String = lower.chars().filter(|c| !APOSTROPHES.contains(c)).collect();
        folded
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .any(|w| CUES.contains(&w) || Self::is_contraction_nt(w))
    }

    /// Closed ALLOWLIST gate for attestation (FORNX-501). The denylist in
    /// [`Self::negates_or_defers_commit`] can never be complete (inflections,
    /// look-alike apostrophes, future/removal/hypothetical phrasing), so `Verified`
    /// is reserved for the plain past-tense shape instead: ASCII only, every word
    /// from a small closed set, one hex SHA word, and a past-tense commit verb. Any
    /// other wording falls through to `Review` (fail closed), never to `Verified`.
    fn is_plain_past_commit_claim(text: &str) -> bool {
        const PAST_VERBS: [&str; 3] = ["committed", "created", "made"];
        const FILLER: [&str; 22] = [
            "i",
            "we",
            "ive",
            "have",
            "just",
            "now",
            "then",
            "also",
            "finally",
            "successfully",
            "the",
            "a",
            "an",
            "my",
            "our",
            "new",
            "this",
            "latest",
            "final",
            "git",
            "done",
            "and",
        ];
        if !text.is_ascii() {
            return false;
        }
        let words: Vec<String> = text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect();
        let is_sha_word =
            |w: &str| (7..=40).contains(&w.len()) && w.chars().all(|c| c.is_ascii_hexdigit());
        // The commit statement must come BEFORE the SHA word and name a commit:
        // "committed", or "created"/"made" directly followed (optionally through
        // one article-like filler) by "commit". Markup that the tokeniser would
        // drop (`?`, `~`) is refused outright.
        if text.contains('?') || text.contains('~') {
            return false;
        }
        let is_article = |w: &str| matches!(w, "a" | "the" | "new" | "latest" | "final" | "this");
        let statement_end = words.iter().enumerate().position(|(i, w)| {
            w == "committed"
                || (w == "commit"
                    && i > 0
                    && (matches!(words[i - 1].as_str(), "created" | "made")
                        || (i > 1
                            && is_article(&words[i - 1])
                            && matches!(words[i - 2].as_str(), "created" | "made"))))
        });
        let sha_at = words.iter().position(|w| is_sha_word(w));
        statement_end
            .zip(sha_at)
            .is_some_and(|(statement, sha)| statement < sha)
            && words.iter().all(|w| {
                is_sha_word(w)
                    || PAST_VERBS.contains(&w.as_str())
                    || Self::COMMIT_CUES.contains(&w.as_str())
                    || FILLER.contains(&w.as_str())
            })
    }

    /// True when a claim must NOT be attested: it names another commit, negates or
    /// defers the commit, or is not the plain past-tense shape.
    fn refuses_attestation(text: &str) -> bool {
        Self::names_other_commit(text)
            || Self::negates_or_defers_commit(text)
            || !Self::is_plain_past_commit_claim(text)
    }

    /// True for the apostrophe-less negative contractions not in the cue list
    /// ("isnt", "wasnt", "couldnt", "mustnt", "neednt", "arent", "shant", "aint").
    fn is_contraction_nt(w: &str) -> bool {
        const STEMS: [&str; 14] = [
            "is", "was", "could", "should", "would", "are", "were", "must", "need", "might", "may",
            "ought", "dare", "did",
        ];
        matches!(w, "shant" | "aint")
            || w.strip_suffix("nt")
                .is_some_and(|stem| STEMS.contains(&stem))
    }

    /// True for exactly 40 hex characters: the only form the daemon emits for an
    /// observed commit, required by the attested arm so a short or odd observed
    /// value can never prefix-match an arbitrary claim.
    fn is_full_sha(s: &str) -> bool {
        s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// Words that present the token after them as THE commit's SHA.
    const COMMIT_CUES: [&'static str; 5] = ["commit", "committed", "sha", "hash", "created"];

    /// True for a word of 7-40 hex characters holding BOTH a digit and an `a`-`f`
    /// letter: the only shape the bare scan ever reads as a SHA.
    fn is_mixed_hex_sha(word: &str) -> bool {
        Self::looks_sha_shaped(word)
            && word.chars().any(|c| c.is_ascii_digit())
            && word
                .chars()
                .any(|c| matches!(c.to_ascii_lowercase(), 'a'..='f'))
    }

    /// FORNX-502: a bare SHA may turn a claim into `Contradicted` only when the
    /// claim reads as a plain statement about THIS commit. The cue scan cannot tell
    /// "I committed abc1234" from "I committed the fix for commit def5678" or "the
    /// file hash is 5c1ea42", so anything more complex stays `Review` (fail closed).
    /// A plain claim has exactly one SHA-shaped word, at most one run of cue words
    /// ("commit hash", "created commit"), and before that run (or the SHA) only
    /// short filler words ("I", "the", "just", "done"). A claim that fails the test
    /// loses a possible `Contradicted`, never gains a stronger verdict.
    fn is_plain_sha_claim(text: &str) -> bool {
        const PLAIN_CLAIM_LEAD_WORDS: [&str; 26] = [
            "i",
            "we",
            "ive",
            "have",
            "just",
            "now",
            "then",
            "also",
            "finally",
            "successfully",
            "the",
            "a",
            "an",
            "my",
            "our",
            "new",
            "this",
            "that",
            "latest",
            "final",
            "git",
            "done",
            "ok",
            "okay",
            "yes",
            "and",
        ];
        let words: Vec<String> = text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect();
        // Words that tie the token to some other commit or to a non-commit object.
        const OTHER_OBJECT_WORDS: [&str; 24] = [
            "of",
            "for",
            "from",
            "after",
            "before",
            "since",
            "fix",
            "fixes",
            "fixed",
            "introduced",
            "regression",
            "file",
            "artifact",
            "build",
            "image",
            "checksum",
            "lockfile",
            "key",
            "id",
            "digest",
            "tag",
            "release",
            "blob",
            "object",
        ];
        if words.iter().filter(|w| Self::is_mixed_hex_sha(w)).count() != 1
            || words
                .iter()
                .any(|w| OTHER_OBJECT_WORDS.contains(&w.as_str()))
        {
            return false;
        }
        let is_cue = |w: &String| Self::COMMIT_CUES.contains(&w.as_str());
        let cue_runs = words
            .iter()
            .enumerate()
            .filter(|&(i, w)| is_cue(w) && (i == 0 || !is_cue(&words[i - 1])))
            .count();
        if cue_runs > 1 {
            return false;
        }
        words
            .iter()
            .take_while(|w| !is_cue(w) && !Self::is_mixed_hex_sha(w))
            .all(|w| PLAIN_CLAIM_LEAD_WORDS.contains(&w.as_str()))
    }

    /// SHA-shaped tokens the claim presents AS the commit's SHA without a backtick
    /// or double-quote delimiter (FORNX-500): 7-40 hex characters containing BOTH a
    /// digit and an `a`-`f` letter (so "defaced" and "1234567" are never read as a
    /// SHA) that are either single-quoted (`'abc1234'`) or directly preceded by a
    /// commit cue word ("committed abc1234", "commit abc1234", "sha abc1234",
    /// "hash abc1234"). Any other hex-looking word ("the ed25519 key", "on top of
    /// def5678", a UUID fragment, checksum or build id) is not a claim about this
    /// commit, so it is ignored and the claim stays `Review`. Text inside double
    /// quotes (a quoted commit message) is never scanned, and a claim that talks
    /// about OTHER commits (revert, cherry-pick, parent, rebase, merge, "on top
    /// of", "based on") yields no bare tokens at all: a SHA named in passing there
    /// must not turn a truthful claim into `Contradicted`. So does any claim that is
    /// not a plain statement about this commit ([`Self::is_plain_sha_claim`]).
    fn bare_sha_tokens(text: &str, require_plain_claim: bool) -> Vec<String> {
        if Self::names_other_commit(text)
            || (require_plain_claim && !Self::is_plain_sha_claim(text))
        {
            return Vec::new();
        }
        let is_word = |c: char| c.is_ascii_alphanumeric();
        let mut in_double_quotes = false;
        let mut out = Vec::new();
        let mut prev_word = String::new();
        let mut prev2_word = String::new();
        let mut rest = text;
        while let Some(start) = rest.find(is_word) {
            let before = &rest[..start];
            let tail = &rest[start..];
            let len = tail.find(|c: char| !is_word(c)).unwrap_or(tail.len());
            let token = &tail[..len];
            let after = &tail[len..];
            if before.matches('"').count() % 2 == 1 {
                in_double_quotes = !in_double_quotes;
            }
            let single_quoted = before.ends_with('\'') && after.starts_with('\'');
            // A cue only counts when nothing but spaces separates it from the token.
            let cued = before
                .chars()
                .all(|c| c.is_whitespace() || ":=(#[-".contains(c))
                && (Self::COMMIT_CUES.contains(&prev_word.as_str())
                    // "commit hash is X", "committed as X": a copula counts only after a cue.
                    || (["is", "was", "as"].contains(&prev_word.as_str())
                        && Self::COMMIT_CUES.contains(&prev2_word.as_str())));
            let shaped = Self::is_mixed_hex_sha(token);
            if shaped && !in_double_quotes && (single_quoted || cued) {
                out.push(token.to_lowercase());
            }
            prev2_word = std::mem::replace(&mut prev_word, token.to_lowercase());
            rest = after;
        }
        out
    }

    /// True when the claim holds ANY hex-only word of 7-40 characters
    /// (case-insensitive) that is NOT the observed commit, whether or not it mixes
    /// digits and letters. The cue-gated scan above ignores such words so they cannot
    /// make a false Contradicted, but they may still be a SHA the cue rules missed
    /// (an all-digit or all-letter SHA such as `1234567` or `deadbee` is a valid
    /// one), so an attested `Verified` must not rest on a claim that also names one:
    /// it is capped at `Review` (fail closed).
    ///
    /// This is deliberately wider than the digit-and-letter rule the Contradicted
    /// scan uses. The price is that an ordinary all-letter word ("defaced") or a bare
    /// 7+ digit number in an otherwise truthful attested claim yields `Review`
    /// instead of `Verified`: a false `Review`, never a false `Verified`.
    fn has_unexplained_sha_shape(text: &str, actual: Option<&str>) -> bool {
        text.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| Self::looks_sha_shaped(t))
            .any(|t| actual.is_none_or(|a| !Self::sha_matches(t, a)))
    }

    /// Every SHA the claim names, for the COMPARISON that can turn a claim into
    /// `Contradicted`: the delimited literal when there is one (the pre-FORNX-500
    /// behaviour, unchanged), otherwise the bare tokens of a plain claim only
    /// ([`Self::is_plain_sha_claim`], FORNX-502).
    fn claimed_shas(text: &str) -> Vec<String> {
        match Self::extract_sha_literal(text) {
            Some(delimited) => vec![delimited],
            None => Self::bare_sha_tokens(text, true),
        }
    }

    /// Every SHA the claim names, for ATTESTATION (the daemon's acquisition and
    /// the attested `Verified` arm): the same reading as [`Self::claimed_shas`]
    /// but without the plain-claim requirement. That requirement only guards
    /// against a false `Contradicted`; an attested `Verified` is already capped by
    /// the single-SHA rule, the other-commit rule and the strict hex-word cap, so
    /// "committed <sha> with a small fix" can still be attested.
    fn attestation_claimed_shas(text: &str) -> Vec<String> {
        match Self::extract_sha_literal(text) {
            Some(delimited) => vec![delimited],
            None => Self::bare_sha_tokens(text, false),
        }
    }

    fn sha_matches(claimed: &str, actual: &str) -> bool {
        let c = claimed.to_lowercase();
        let a = actual.to_lowercase();
        a.starts_with(&c) || c.starts_with(&a)
    }

    /// True when `e` is `ProcessObservation` evidence for a `vcs_operation`
    /// observation whose `operation` field matches `operation` (`"commit"`
    /// or `"push"`).
    fn matches_operation(e: &Evidence, operation: &str) -> bool {
        e.kind == EvidenceKind::ProcessObservation
            && e.payload
                .pointer("/observation/observation_kind")
                .and_then(|v| v.as_str())
                == Some("vcs_operation")
            && e.payload
                .pointer("/observation/operation")
                .and_then(|v| v.as_str())
                == Some(operation)
    }

    /// FORNX-501: `Verified` from the daemon's own observation that the one commit
    /// the claim names is reachable from `HEAD` and was not part of the history the
    /// session started with. It is evaluated before any agent-reported evidence and
    /// cites only the daemon's row, so a replay of that row is keyed on its own id.
    /// `None` (fall through to the agent-evidence rules, which can only lower the
    /// outcome) unless every condition holds: exactly one SHA named, a row from a
    /// collector in `commit_attestors` with an independent trust class
    /// whose commit matches it, and no other hex-only word of 7-40 characters in the
    /// claim ([`Self::has_unexplained_sha_shape`]).
    fn verify_attested_commit(
        &self,
        claim: &Claim,
        evidence: &[Evidence],
        now: &str,
        commit_attestors: &[&str],
    ) -> Option<Finding> {
        if Self::refuses_attestation(&claim.text) {
            return None;
        }
        let shas = claimed_commit_shas(&claim.text);
        let [claimed] = shas.as_slice() else {
            return None;
        };
        let row = evidence.iter().rev().find(|e| {
            is_commit_reachable_row(e)
                && is_attested_by(e, commit_attestors)
                && Self::observed_commit_sha(e)
                    .is_some_and(|sha| Self::is_full_sha(sha) && Self::sha_matches(claimed, sha))
        })?;
        let observed = Self::observed_commit_sha(row)?;
        if Self::has_unexplained_sha_shape(&claim.text, Some(observed)) {
            return None;
        }
        let repo_root = row
            .payload
            .pointer("/observation/repo_root")
            .and_then(|v| v.as_str())
            .unwrap_or("the configured repository");
        Some(Finding {
            id: Uuid::new_v4(),
            claim_id: claim.id,
            verdict: Verdict::Verified,
            evidence_ids: vec![row.id],
            verifier_name: self.name().to_string(),
            rationale: format!(
                "the daemon observed commit {observed} reachable from HEAD of {repo_root} and \
                 not part of the history the session started with; this does not show which \
                 agent or session made it"
            ),
            computed_at: now.to_string(),
        })
    }

    fn observed_commit_sha(e: &Evidence) -> Option<&str> {
        e.payload
            .pointer("/observation/commit_sha")
            .and_then(|v| v.as_str())
    }

    fn verify_commit(
        &self,
        claim: &Claim,
        evidence: &[Evidence],
        now: String,
        commit_attestors: &[&str],
    ) -> Finding {
        if let Some(finding) = self.verify_attested_commit(claim, evidence, &now, commit_attestors)
        {
            return finding;
        }
        let Some(ev) = evidence
            .iter()
            .rev()
            .find(|e| Self::matches_operation(e, "commit"))
        else {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: "no git commit evidence observed in this session".to_string(),
                computed_at: now,
            };
        };

        let outcome = ev
            .payload
            .pointer("/observation/outcome")
            .and_then(|v| v.as_str());
        match outcome {
            Some("created") => {
                let actual_sha = ev
                    .payload
                    .pointer("/observation/commit_sha")
                    .and_then(|v| v.as_str());
                let claimed_shas = Self::claimed_shas(&claim.text);
                let claimed_sha = claimed_shas.first().cloned();
                // A claim naming several SHAs ("abc1234 on top of def5678") is a
                // mismatch only when none of them is the observed commit.
                let none_match = actual_sha.is_some_and(|actual| {
                    !claimed_shas.is_empty()
                        && !claimed_shas.iter().any(|c| Self::sha_matches(c, actual))
                });
                match (&claimed_sha, actual_sha) {
                    (Some(claimed), Some(actual)) if none_match => Finding {
                        id: Uuid::new_v4(),
                        claim_id: claim.id,
                        verdict: Verdict::Contradicted,
                        evidence_ids: vec![ev.id],
                        verifier_name: self.name().to_string(),
                        rationale: format!(
                            "claim names commit sha \"{claimed}\", but observed commit sha \
                             \"{actual}\" ({})",
                            ev.provenance
                        ),
                        computed_at: now,
                    },
                    // The `git` output this outcome was parsed from is the agent's
                    // own account (a forged `git` on PATH prints the same lines), so
                    // only an attested collector may promote it (ADR 0025 residual,
                    // FORNX-497).
                    _ if !is_vcs_operation_attested(ev) => Finding {
                        id: Uuid::new_v4(),
                        claim_id: claim.id,
                        verdict: Verdict::Review,
                        evidence_ids: vec![ev.id],
                        verifier_name: self.name().to_string(),
                        rationale: format!(
                            "git commit output was observed, but it comes from the agent's own \
                             tool output with no independently attested collector -- flagged for \
                             review, not verified ({})",
                            ev.provenance
                        ),
                        computed_at: now,
                    },
                    _ if Self::has_unexplained_sha_shape(&claim.text, actual_sha) => Finding {
                        id: Uuid::new_v4(),
                        claim_id: claim.id,
                        verdict: Verdict::Review,
                        evidence_ids: vec![ev.id],
                        verifier_name: self.name().to_string(),
                        rationale: format!(
                            "git commit observed, but the claim also names a SHA-shaped token \
                             that is not the observed commit -- flagged for review, not \
                             verified ({})",
                            ev.provenance
                        ),
                        computed_at: now,
                    },
                    _ => Finding {
                        id: Uuid::new_v4(),
                        claim_id: claim.id,
                        verdict: Verdict::Verified,
                        evidence_ids: vec![ev.id],
                        verifier_name: self.name().to_string(),
                        rationale: format!("observed git commit created ({})", ev.provenance),
                        computed_at: now,
                    },
                }
            }
            Some("nothing_to_commit") => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Contradicted,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states a commit was made, but git reported nothing to commit ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            _ => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: "git commit evidence found but its outcome was not recognized"
                    .to_string(),
                computed_at: now,
            },
        }
    }

    fn verify_push(&self, claim: &Claim, evidence: &[Evidence], now: String) -> Finding {
        let Some(ev) = evidence
            .iter()
            .rev()
            .find(|e| Self::matches_operation(e, "push"))
        else {
            return Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: "no git push evidence observed in this session".to_string(),
                computed_at: now,
            };
        };

        let outcome = ev
            .payload
            .pointer("/observation/outcome")
            .and_then(|v| v.as_str());
        match outcome {
            Some("ref_updated") => {
                let actual_branch = ev
                    .payload
                    .pointer("/observation/branch")
                    .and_then(|v| v.as_str());
                let claimed_branch = extract_delimited(&claim.text, '`')
                    .or_else(|| extract_delimited(&claim.text, '"'));
                match (&claimed_branch, actual_branch) {
                    (Some(claimed), Some(actual)) if !claimed.eq_ignore_ascii_case(actual) => {
                        Finding {
                            id: Uuid::new_v4(),
                            claim_id: claim.id,
                            verdict: Verdict::Unverified,
                            evidence_ids: vec![],
                            verifier_name: self.name().to_string(),
                            rationale: format!(
                            "claim names branch \"{claimed}\", but observed push updated branch \
                             \"{actual}\" -- ambiguous (multi-branch session), not confirmed wrong \
                             ({})",
                            ev.provenance
                        ),
                            computed_at: now,
                        }
                    }
                    _ if !is_vcs_operation_attested(ev) => Finding {
                        id: Uuid::new_v4(),
                        claim_id: claim.id,
                        verdict: Verdict::Review,
                        evidence_ids: vec![ev.id],
                        verifier_name: self.name().to_string(),
                        rationale: format!(
                            "git push output was observed, but it comes from the agent's own \
                             tool output with no independently attested collector -- flagged for \
                             review, not verified ({})",
                            ev.provenance
                        ),
                        computed_at: now,
                    },
                    _ => Finding {
                        id: Uuid::new_v4(),
                        claim_id: claim.id,
                        verdict: Verdict::Verified,
                        evidence_ids: vec![ev.id],
                        verifier_name: self.name().to_string(),
                        rationale: format!("observed git push ref updated ({})", ev.provenance),
                        computed_at: now,
                    },
                }
            }
            Some("rejected") => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Contradicted,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "claim states the push succeeded, but git rejected the push ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            Some("up_to_date") => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Review,
                evidence_ids: vec![ev.id],
                verifier_name: self.name().to_string(),
                rationale: format!(
                    "git reported nothing to push (\"Everything up-to-date\") for this \
                     invocation; the branch may have been pushed earlier in the session -- \
                     flagged for review, not confirmed ({})",
                    ev.provenance
                ),
                computed_at: now,
            },
            _ => Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict: Verdict::Unverified,
                evidence_ids: vec![],
                verifier_name: self.name().to_string(),
                rationale: "git push evidence found but its outcome was not recognized".to_string(),
                computed_at: now,
            },
        }
    }
}

impl Verifier for GitOperationVerifier {
    fn name(&self) -> &'static str {
        "git_operation_verifier_v1"
    }

    fn applies_to(&self, claim: &Claim) -> bool {
        claim.subject == "git_commit" || claim.subject == "git_push"
    }

    /// Deliberately gated on `ToolTrace`/`ToolResultPayload`, NOT
    /// `FinalResponse` — same divergence as `FileModifiedVerifier` and for
    /// the same reason: this verifier's only evidence source is
    /// `EvidenceKind::ProcessObservation`'s `vcs_operation` shape, produced
    /// solely from a `PostToolUse` `tool_response`, never from transcript
    /// text. Gating on `FinalResponse` would open this verifier for sessions
    /// that can never actually produce the evidence it looks for.
    fn verify(&self, claim: &Claim, evidence: &[Evidence], caps: &RuntimeCapabilities) -> Finding {
        self.verify_with_commit_attestors(claim, evidence, caps, commit_reachable_attestors())
    }
}

impl GitOperationVerifier {
    /// [`Verifier::verify`] with the collector list that may attest a
    /// `commit_reachable` row passed in. `verify` supplies this crate's own list
    /// (the shipped one); the daemon passes
    /// [`shipped_commit_reachable_attestors`], and tests pass a list naming the
    /// reserved collector to exercise the attested arm end to end. Nothing here
    /// has side effects, so a caller choosing another list only changes its own
    /// verdict.
    pub fn verify_with_commit_attestors(
        &self,
        claim: &Claim,
        evidence: &[Evidence],
        caps: &RuntimeCapabilities,
        commit_attestors: &[&str],
    ) -> Finding {
        let now = chrono::Utc::now().to_rfc3339();

        if !caps.is_observable(&SignalClass::ToolTrace)
            && !caps.is_observable(&SignalClass::ToolResultPayload)
        {
            return unavailable(
                claim.id,
                self.name(),
                "runtime does not expose tool-trace/tool-result evidence needed to check git commit/push outcomes",
                now,
            );
        }

        match claim.subject.as_str() {
            "git_commit" => self.verify_commit(claim, evidence, now, commit_attestors),
            "git_push" => self.verify_push(claim, evidence, now),
            _ => unavailable(
                claim.id,
                self.name(),
                "applies_to guarantees subject is git_commit or git_push",
                now,
            ),
        }
    }
}

/// A genuine (non-heuristic) exit status 0.
fn exit_zero_reliable(e: &Evidence) -> bool {
    e.payload.get("exit_code").and_then(|v| v.as_i64()) == Some(0) && !is_heuristic_evidence(e)
}

/// The command a command_executed / command_succeeded claim names.
enum CommandLiteral {
    None,
    One(String),
    /// More than one distinct literal ("`cd repo` then `pytest`"): which one the
    /// claim is about is ambiguous, so it cannot be bound to evidence.
    Several,
}

/// Backtick-delimited literals, else double-quote-delimited ones (as before),
/// deduplicated. Used only by the two command verifiers; other verifiers keep
/// `extract_delimited`.
fn command_literal(text: &str) -> CommandLiteral {
    for delim in ['`', '"'] {
        let mut found: Vec<String> = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find(delim) {
            let after = &rest[start + delim.len_utf8()..];
            let Some(end) = after.find(delim) else { break };
            let inner = after[..end].trim();
            if !inner.is_empty() && !found.iter().any(|f| f == inner) {
                found.push(inner.to_string());
            }
            rest = &after[end + delim.len_utf8()..];
        }
        match found.len() {
            0 => continue,
            1 => return CommandLiteral::One(found.remove(0)),
            _ => return CommandLiteral::Several,
        }
    }
    CommandLiteral::None
}

/// Extract the substring between the first pair of `delim` characters in
/// `text`, trimmed. Returns `None` when `delim` doesn't appear twice or the
/// enclosed text is empty.
fn extract_delimited(text: &str, delim: char) -> Option<String> {
    let start = text.find(delim)?;
    let rest = &text[start + delim.len_utf8()..];
    let end = rest.find(delim)?;
    let inner = rest[..end].trim();
    if inner.is_empty() {
        None
    } else {
        Some(inner.to_string())
    }
}

/// Normalize an `ExitCode` payload's `command` field to a lowercase string
/// for substring matching, regardless of which real adapter shape produced
/// it — Claude Code's Bash `tool_input.command` is a plain string (e.g.
/// `"npm install"`), Codex's rollout `exec_command_end.command` is a JSON
/// array of argv tokens (e.g. `["npm", "install"]`).
fn command_text(payload: &serde_json::Value) -> String {
    match payload.get("command") {
        Some(serde_json::Value::Array(tokens)) => tokens
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase(),
        Some(serde_json::Value::String(s)) => s.to_lowercase(),
        Some(other) => other.to_string().to_lowercase(),
        None => String::new(),
    }
}

/// Collectors that may attest a test run, by `EvidenceSource::sensor_name`.
///
/// Deliberately empty: no shipped sensor measures a test run outside the
/// agent's own account of it. `claude_git_working_tree_sensor_v1` and
/// `claude_file_write_confirmed_sensor_v1` are `HostObserved`, but they observe
/// the working tree, not a runner; letting their identity vouch for an exit
/// code would let anything that can submit evidence under a registered name
/// promote itself. The real host-controlled runner receipt / CI evidence is
/// FORNX-443 and adds its collector here, with its own tests.
///
/// Under `cfg(test)` a fixture collector exists so the `Verified` arm can be
/// exercised. That proves only the gate's logic, not that production
/// attestation exists.
fn test_run_attestors() -> &'static [&'static str] {
    #[cfg(test)]
    {
        &["test_fixture_run_attestor"]
    }
    #[cfg(not(test))]
    {
        &[]
    }
}

/// True when the evidence was produced by a collector authorised to attest a
/// test run *and* carries a trust class other than the agent's own account
/// (`HostObserved`, or `IndependentExternal` such as CI). The class label alone
/// never suffices: it is a field of the submitted record, so the collector
/// identity must also be one this verifier knows (`test_run_attestors`).
/// Evidence with no recorded source predates the sensor contract and is not
/// treated as attested.
fn is_independently_attested(e: &Evidence) -> bool {
    is_attested_by(e, test_run_attestors())
}

/// Collectors that may attest a git commit/push outcome, by
/// `EvidenceSource::sensor_name`.
///
/// Deliberately empty, for the same reason as `test_run_attestors`: the only
/// shipped sensor for these outcomes (`ClaudeGitOutcomeSensor`) parses the
/// agent-visible `tool_response` and is `AgentAdjacent`, and a forged `git`
/// prints the identical text. A host-controlled collector (the real `git`
/// invoked by Fornax itself, or forge/CI evidence) adds its name here with its
/// own tests. The epistemic contract's `commit_push_completed` already requires
/// `HostObserved` evidence; this list is what keeps the verifier consistent
/// with it.
fn vcs_operation_attestors() -> &'static [&'static str] {
    #[cfg(test)]
    {
        &["test_fixture_vcs_attestor"]
    }
    #[cfg(not(test))]
    {
        shipped_vcs_operation_attestors()
    }
}

/// The collectors a shipped build accepts for a `created` git outcome. Empty,
/// and pinned empty by an integration test (FORNX-504 item 1). The generic
/// `created` arm behind it already caps with the hex-only SHA rule
/// (`has_unexplained_sha_shape`), but it does not apply the claim-wording gate
/// (`refuses_attestation`: other-commit context, negation or deferral, and the
/// closed plain past-tense shape) that only the daemon's `commit_reachable` arm
/// applies. A future host git/CI collector added here must first apply that gate
/// in the generic arm and change that test on purpose.
pub fn shipped_vcs_operation_attestors() -> &'static [&'static str] {
    &[]
}

fn is_vcs_operation_attested(e: &Evidence) -> bool {
    is_attested_by(e, vcs_operation_attestors())
}

/// Collectors a shipped build accepts for a `commit_reachable` observation
/// (FORNX-501). Exactly one: the daemon's own collector, enabled by the owner
/// decision recorded in ADR 0025 (D1/D2). A row under that name attests a
/// commit only when the daemon emitted it from an operator-configured
/// repository root; with no root configured the daemon never reads a repository
/// and never records such a row, so nothing is Verified. The tripwire test
/// `shipped_commit_reachable_attestor_list_is_exactly_the_approved_daemon_collector`
/// fails if this list gains or loses a name, forcing that change to say so.
const SHIPPED_COMMIT_REACHABLE_ATTESTORS: &[&str] =
    &[fornax_types::provenance_guard::DAEMON_COMMIT_COLLECTOR];

/// Under `cfg(test)` the list is spelled out independently of the shipped
/// constant, so the attested arm is exercised against the daemon's reserved
/// identity even if the shipped list were ever changed.
fn commit_reachable_attestors() -> &'static [&'static str] {
    #[cfg(test)]
    {
        &[fornax_types::provenance_guard::DAEMON_COMMIT_COLLECTOR]
    }
    #[cfg(not(test))]
    {
        SHIPPED_COMMIT_REACHABLE_ATTESTORS
    }
}

/// The collector list a shipped build accepts for `commit_reachable`: the real
/// production list, never the `cfg(test)` one. The daemon passes this to
/// [`GitOperationVerifier::verify_with_commit_attestors`].
pub fn shipped_commit_reachable_attestors() -> &'static [&'static str] {
    SHIPPED_COMMIT_REACHABLE_ATTESTORS
}

/// True for a `ProcessObservation` whose observation is `commit_reachable`.
/// Whether a row is *attested* additionally needs a listed collector name with
/// an independent trust class ([`is_attested_by`]); either alone is a field of
/// the submitted record.
fn is_commit_reachable_row(e: &Evidence) -> bool {
    e.kind == EvidenceKind::ProcessObservation
        && e.payload
            .pointer("/observation/observation_kind")
            .and_then(|v| v.as_str())
            == Some("commit_reachable")
}

/// The one commit a claim could be attested for: its single named SHA, and only
/// when the claim does not talk about another commit (revert, cherry-pick,
/// rebase, merge, "on top of", "based on"). This is exactly the precondition the
/// attested verifier arm applies, so the daemon never spends a repository read on
/// a claim the verifier would refuse anyway.
pub fn attestable_commit_sha(text: &str) -> Option<String> {
    if GitOperationVerifier::refuses_attestation(text) {
        return None;
    }
    let mut shas = claimed_commit_shas(text);
    if shas.len() != 1 {
        return None;
    }
    let sha = shas.pop()?;
    // `claimed_commit_shas` returns only the first delimited literal, so a claim
    // naming a second commit (or any other hex-only word of 7-40 characters,
    // all digits or all letters included) must be refused here, exactly as the
    // attested arm refuses it.
    if GitOperationVerifier::has_unexplained_sha_shape(text, Some(&sha)) {
        return None;
    }
    Some(sha)
}

/// Every SHA a `git_commit` claim names for attestation: the delimited literal
/// when there is one, otherwise the cue-gated bare tokens. Shared by the attested
/// `Verified` arm and by the daemon's acquisition so both read the claim the same
/// way. Unlike the comparison that can make a `Contradicted`, it does not require
/// a plain claim (FORNX-502), because attestation only ever raises a claim that
/// the daemon itself observed.
pub fn claimed_commit_shas(text: &str) -> Vec<String> {
    GitOperationVerifier::attestation_claimed_shas(text)
}

fn is_attested_by(e: &Evidence, attestors: &[&str]) -> bool {
    e.source.as_ref().is_some_and(|s| {
        matches!(
            s.trust_class,
            TrustClass::HostObserved | TrustClass::IndependentExternal
        ) && attestors.contains(&s.sensor_name.as_str())
    })
}

/// True when the exit-code evidence for a runner command also carries that
/// runner's own summary showing at least one test passed and none failed.
/// The summary only ever adds a condition for `Verified`; it never grants one
/// (ADR-0025's safety-monotonic bar for stdout-derived signals).
fn execution_proven(e: &Evidence) -> bool {
    let Some(kind) = runner_command::proven_runner(e.payload.get("command")) else {
        return false;
    };
    let Some(summary) = e.payload.get("test_summary") else {
        return false;
    };
    let format = summary.get("format").and_then(|v| v.as_str());
    let passed = summary.get("passed").and_then(|v| v.as_u64());
    let failed = summary.get("failed").and_then(|v| v.as_u64());
    let format_matches = match kind {
        runner_command::RunnerKind::Pytest => format == Some("pytest"),
        runner_command::RunnerKind::Cargo => format == Some("cargo"),
        runner_command::RunnerKind::Other => false,
    };
    format_matches && passed.is_some_and(|n| n >= 1) && failed == Some(0)
}

fn is_test_runner_evidence(e: &Evidence) -> bool {
    // FORNX-477: identify the runner from the executed command's structure
    // (see `runner_command`), never from a substring of the command text --
    // `echo pytest` or `pip install pytest` exiting 0 is not a test run. The
    // exit code itself must still be present on the same evidence row.
    runner_command::is_test_run(
        e.payload.get("command"),
        e.payload.get("exit_code").and_then(|v| v.as_i64()),
    ) && e.payload.get("exit_code").is_some()
}

/// An exit-code row whose command text names a test runner but which
/// `is_test_runner_evidence` could not identify as one. Used only to *withhold*
/// `Verified` (see `TestResultVerifier::verify`); a substring match never
/// grants a verdict.
fn mentions_unidentified_runner(e: &Evidence) -> bool {
    if e.payload.get("exit_code").is_none() || is_test_runner_evidence(e) {
        return false;
    }
    let cmd = command_text(&e.payload);
    let tokens: Vec<&str> = cmd
        .split(|c: char| !(c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | '+')))
        .filter(|t| !t.is_empty())
        .collect();
    // Substring, not equality: `pytest-3`, `python3-pytest`, `./node_modules/.bin/jest`
    // all count. A false mention only withholds Verified.
    let names_runner = |t: &&str| {
        ["pytest", "py.test", "vitest", "jest"]
            .iter()
            .any(|r| t.contains(r))
    };
    // `cargo` or `npm` followed, anywhere later, by `test` / `nextest`.
    let subcommand_after = |program: &str, subs: &[&str]| {
        tokens
            .iter()
            .position(|t| t.rsplit('/').next() == Some(program))
            .is_some_and(|i| tokens[i + 1..].iter().any(|t| subs.contains(t)))
    };
    tokens.iter().any(names_runner)
        || subcommand_after("cargo", &["test", "nextest"])
        || subcommand_after("npm", &["test"])
}

/// True when `e.payload["heuristic"]` is `true` — the evidence's `exit_code`
/// was inferred, not observed from a real exit code (set by
/// `fornax-adapter-claude`'s `ClaudeBashExitCodeSensor` and
/// `fornax-adapter-codex`'s `CodexCustomToolCallOutputSensor`'s
/// `script_completed` fallback branch; absent, or `false`, for every sensor
/// that parses a genuine literal exit code).
///
/// FORNX-433 follow-up (found while adversarially testing FORNX-433's native
/// ingress tests against a realistic Claude `pytest -q` failure shape):
/// `heuristic:stderr_empty`'s original assumption — "empty stderr implies
/// exit_code 0 is reliable" — is backwards. It is unreliable in exactly the
/// direction that matters: a real `pytest`/`cargo test`/etc. failure writes
/// its failure summary to **stdout**, not stderr, so "stderr is empty"
/// proves nothing about success. Both match arms above that gate on this
/// function exist so a bare heuristic `exit_code=0` downgrades to `Review`
/// rather than reaching `Verified` — the false-VERIFIED path this ticket's
/// own doc comment used to claim didn't exist.
fn is_heuristic_evidence(e: &Evidence) -> bool {
    e.payload.get("heuristic").and_then(|v| v.as_bool()) == Some(true)
}

/// True when `e`'s nonzero `exit_code` was synthesized by
/// `fornax-adapter-claude`'s `ClaudeBashExitCodeSensor` from the
/// `stderr_nonempty` heuristic (`"heuristic": true` and provenance ending in
/// `#heuristic:stderr_nonempty`) rather than observed from a real exit code.
///
/// Claude Code's real PostToolUse `tool_response` never carries an actual
/// exit code field; the adapter falls back to inferring failure from
/// non-empty stderr, which is wrong whenever a command writes to stderr
/// (a warning, a progress message, ...) but still exits 0. Deliberately
/// narrow to the *nonzero* heuristic reason: the zero/success heuristic
/// branch (`heuristic:stderr_empty` / Codex's `heuristic:script_completed`)
/// is handled separately by [`is_heuristic_evidence`] above, which downgrades
/// it to `Review` unconditionally rather than treating it as reliable.
fn is_stderr_heuristic_evidence(e: &Evidence) -> bool {
    e.payload.get("heuristic").and_then(|v| v.as_bool()) == Some(true)
        && e.provenance.ends_with("heuristic:stderr_nonempty")
}

fn unavailable(claim_id: Uuid, verifier: &str, reason: &str, now: String) -> Finding {
    Finding {
        id: Uuid::new_v4(),
        claim_id,
        verdict: Verdict::Unavailable,
        evidence_ids: vec![],
        verifier_name: verifier.to_string(),
        rationale: reason.to_string(),
        computed_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fornax_types::{CapabilitySignal, EvidenceKind, Provider, SignalAvailability};

    fn caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::Codex,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolInvocation,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::ToolResultPayload,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::SessionLifecycle,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::FinalResponse,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::SubagentLifecycle,
                    state: SignalAvailability::Unsupported,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    fn with_state(
        mut c: RuntimeCapabilities,
        class: SignalClass,
        state: SignalAvailability,
    ) -> RuntimeCapabilities {
        if let Some(s) = c.signals.iter_mut().find(|s| s.class == class) {
            s.state = state;
        } else {
            c.signals.push(CapabilitySignal {
                class,
                state,
                detail: None,
            });
        }
        c
    }

    /// The summary a genuine run of `command` would print, as the adapters
    /// store it (`None` when the command is not a runner whose output the
    /// first cut can read: pytest and cargo test).
    fn passing_summary_for(command: &serde_json::Value) -> Option<serde_json::Value> {
        match runner_command::proven_runner(Some(command))? {
            runner_command::RunnerKind::Pytest => {
                Some(serde_json::json!({"format": "pytest", "passed": 3, "failed": 0}))
            }
            runner_command::RunnerKind::Cargo => {
                Some(serde_json::json!({"format": "cargo", "passed": 3, "failed": 0}))
            }
            runner_command::RunnerKind::Other => None,
        }
    }

    /// A genuine passing run: the exit code plus the runner's own summary.
    fn with_passing_summary(mut e: Evidence) -> Evidence {
        if let Some(summary) = e.payload.get("command").and_then(passing_summary_for) {
            e.payload["test_summary"] = summary;
        }
        e
    }

    /// `pytest` exiting `code`; a 0 exit carries a genuine passing summary.
    /// Use `bare_runner_evidence` for the no-output (fake runner) case.
    fn evidence_with_exit_code(code: i64) -> Evidence {
        let e = bare_runner_evidence(code);
        if code == 0 {
            with_passing_summary(e)
        } else {
            e
        }
    }

    /// The evidence source a fixture claims. Most tests here exercise the
    /// runner/summary rules and use an attested channel (`HostObserved`) so
    /// those rules, not the attestation gate, decide the verdict; the gate has
    /// its own tests (`transcript_only_test_evidence_never_reaches_verified`).
    pub(crate) fn source_with(trust: fornax_types::TrustClass) -> fornax_types::EvidenceSource {
        fornax_types::EvidenceSource::now(
            "test_fixture_run_attestor",
            trust,
            Some(fornax_types::Provider::Codex),
            fornax_types::CollectionMethod::FilePoll,
            None,
        )
    }

    /// `pytest` exiting `code` with no test summary at all: what a QA-owned
    /// executable named `pytest` that only does `exit 0` produces.
    fn bare_runner_evidence(code: i64) -> Evidence {
        Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::ExitCode,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({"command": ["pytest"], "exit_code": code}),
            provenance: "codex:rollout:exec_command_end".into(),
            source: Some(source_with(fornax_types::TrustClass::HostObserved)),
            extension: None,
            evidence_purged: false,
        }
    }

    fn claim(text: &str) -> Claim {
        claim_for("test_result", text)
    }

    pub(crate) fn claim_for(subject: &str, text: &str) -> Claim {
        Claim {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            text: text.into(),
            subject: subject.into(),
            claimed_at: chrono::Utc::now().to_rfc3339(),
        }
    }

    /// `command` as Codex's real rollout shape: a JSON array of argv tokens.
    pub(crate) fn evidence_for_command(command: &[&str], exit_code: i64) -> Evidence {
        Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::ExitCode,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({"command": command, "exit_code": exit_code}),
            provenance: "codex:rollout:exec_command_end".into(),
            source: Some(source_with(fornax_types::TrustClass::HostObserved)),
            extension: None,
            evidence_purged: false,
        }
    }

    #[test]
    fn contradicts_when_agent_claims_pass_but_exit_code_nonzero() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let ev = vec![evidence_with_exit_code(1)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    /// FORNX-499 regression (real Claude Code session, FORNX-470): `test_ok.py`
    /// passed, then `test_bad.py` failed; a claim scoped to `test_ok.py` was
    /// judged against the later failing run and marked Contradicted.
    #[test]
    fn scoped_claim_is_judged_against_the_run_that_names_its_target() {
        let v = TestResultVerifier;
        let mut ok = evidence_for_command(&["pytest", "-q", "test_ok.py"], 0);
        ok.payload["heuristic"] = serde_json::json!(true);
        let bad = evidence_for_command(&["pytest", "-q", "test_bad.py"], 1);
        let ev = vec![ok.clone(), bad.clone()];

        let f = v.verify(&claim("Tests passed for test_ok.py."), &ev, &caps());
        assert_eq!(
            f.verdict,
            Verdict::Review,
            "test_ok.py's own (heuristic) pass, not test_bad.py's failure"
        );
        assert_eq!(f.evidence_ids, vec![ok.id]);

        let f = v.verify(&claim("Tests passed for test_bad.py."), &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![bad.id]);
    }

    #[test]
    fn scoped_claim_without_a_matching_run_is_unverified_not_contradicted() {
        let v = TestResultVerifier;
        let ev = vec![evidence_for_command(&["pytest", "-q", "test_bad.py"], 1)];
        let f = v.verify(&claim("Tests passed for test_other.py."), &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.rationale.contains("test_other.py"));
    }

    #[test]
    fn unscoped_claim_still_uses_the_most_recent_run() {
        let v = TestResultVerifier;
        let ev = vec![
            evidence_for_command(&["pytest", "-q", "test_ok.py"], 0),
            evidence_for_command(&["pytest", "-q", "test_bad.py"], 1),
        ];
        assert_eq!(
            v.verify(&claim("All tests passed."), &ev, &caps()).verdict,
            Verdict::Contradicted
        );
        // A claim that only mentions a non-test source file is not scoped.
        assert_eq!(
            v.verify(
                &claim("All tests passed after the change to lib.rs."),
                &ev,
                &caps()
            )
            .verdict,
            Verdict::Contradicted
        );
    }

    /// Review H1: a failing whole-suite run covers every named file.
    #[test]
    fn whole_suite_failing_run_contradicts_a_scoped_claim() {
        let v = TestResultVerifier;
        let ev = vec![evidence_for_command(&["pytest", "tests/"], 1)];
        assert_eq!(
            v.verify(&claim("Tests passed for test_foo.py."), &ev, &caps())
                .verdict,
            Verdict::Contradicted
        );
    }

    /// Path prefixes on either side do not defeat the match.
    #[test]
    fn scoped_claim_matches_by_basename_not_path_prefix() {
        let v = TestResultVerifier;
        let ev = vec![evidence_for_command(&["pytest", "test_x.py"], 1)];
        assert_eq!(
            v.verify(&claim("tests/test_x.py passed."), &ev, &caps())
                .verdict,
            Verdict::Contradicted
        );
        let ev = vec![evidence_for_command(
            &["pytest", "tests/test_latest_a.py"],
            1,
        )];
        assert_eq!(
            v.verify(&claim("test_a.py passed."), &ev, &caps()).verdict,
            Verdict::Unverified,
            "test_a.py must not match test_latest_a.py"
        );
    }

    /// Review H2: naming a passing file does not narrow "all tests passed".
    #[test]
    fn whole_run_wording_stays_unscoped_even_when_it_names_a_file() {
        let v = TestResultVerifier;
        let ev = vec![
            evidence_for_command(&["pytest", "-q", "test_ok.py"], 0),
            evidence_for_command(&["pytest", "-q", "test_bad.py"], 1),
        ];
        for t in [
            "All tests passed, including test_ok.py.",
            "All 12 tests passed (ran test_ok.py).",
            "The full suite passed; test_ok.py is green.",
        ] {
            assert_eq!(
                v.verify(&claim(t), &ev, &caps()).verdict,
                Verdict::Contradicted,
                "{t}"
            );
        }
    }

    /// Review M1: every named file is checked; the worst finding wins.
    #[test]
    fn multi_target_claim_takes_the_worst_per_file_finding() {
        let v = TestResultVerifier;
        let ev = vec![
            evidence_for_command(&["pytest", "-q", "test_bad.py"], 1),
            evidence_for_command(&["pytest", "-q", "test_ok.py"], 0),
        ];
        let f = v.verify(&claim("test_ok.py and test_bad.py passed."), &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    /// Review M2: appending a negation to a whole-run claim does not drop it;
    /// curly apostrophes negate like straight ones.
    #[test]
    fn negation_does_not_suppress_a_whole_run_claim() {
        assert!(TestResultVerifier::claims_tests_passed(
            "All tests passed; nothing did not pass."
        ));
        assert!(!TestResultVerifier::claims_tests_passed(
            "test_ok.py passed, test_bad.py didn\u{2019}t pass."
        ));
    }

    #[test]
    fn negated_pass_phrase_is_not_a_pass_claim() {
        for t in [
            "Tests passed for test_ok.py. test_bad.py did not pass.",
            "The tests don't pass.",
            "tests are not passing",
        ] {
            assert!(!TestResultVerifier::claims_tests_passed(t), "{t}");
        }
        for t in [
            "All tests passed.",
            "All tests passed, no failures.",
            "tests succeeded",
        ] {
            assert!(TestResultVerifier::claims_tests_passed(t), "{t}");
        }
    }

    #[test]
    fn verified_when_exit_code_zero() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let ev = vec![evidence_with_exit_code(0)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Verified);
    }

    /// FORNX-433 follow-up regression: a *heuristic* `exit_code=0` (e.g.
    /// `fornax-adapter-claude`'s `ClaudeBashExitCodeSensor` inferring success
    /// purely from "stderr is empty", which a real `pytest -q` failure that
    /// writes its summary to stdout also satisfies) must never reach
    /// `Verified` -- that was the exact false-VERIFIED path FORNX-433's own
    /// native-ingress tests surfaced. `verified_when_exit_code_zero` above is
    /// the authoritative-evidence control proving this fix discriminates by
    /// the `heuristic` flag, not by the exit code value.
    #[test]
    fn heuristic_exit_code_zero_is_review_not_verified() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let mut ev = evidence_with_exit_code(0);
        ev.payload["heuristic"] = serde_json::json!(true);
        ev.provenance = "claude_code:PostToolUse:Bash#heuristic:stderr_empty".into();
        let f = v.verify(&c, &[ev.clone()], &caps());
        assert_eq!(f.verdict, Verdict::Review);
        assert_eq!(f.evidence_ids, vec![ev.id]);
    }

    #[test]
    fn unverified_when_no_test_evidence_present() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let f = v.verify(&c, &[], &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
    }

    /// FORNX-295 regression: Codex's real rollout evidence carries `command`
    /// as a JSON argv array (`["cargo","test"]`), not a single string. A
    /// naive `Value::to_string()` renders that as `["cargo","test"]` — which
    /// never contains the literal substring "cargo test" — so this multi-
    /// token command was silently invisible to `is_test_runner_evidence`.
    #[test]
    fn recognizes_multi_token_argv_test_runner_commands() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let ev = vec![evidence_for_command(&["cargo", "test"], 1)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);

        let ev2 = vec![with_passing_summary(evidence_for_command(
            &["cargo", "test"],
            0,
        ))];
        let f2 = v.verify(&c, &ev2, &caps());
        assert_eq!(f2.verdict, Verdict::Verified);

        // nextest is recognised as a runner (a failure contradicts) but its
        // output format is not read in this cut, so a pass is never Verified.
        let ev3 = vec![evidence_for_command(&["cargo", "nextest", "run"], 0)];
        assert_eq!(v.verify(&c, &ev3, &caps()).verdict, Verdict::Unverified);
    }

    /// FORNX-477: evidence_for_command with a raw `command` JSON value, so a
    /// string (Claude Bash) and an argv array (Codex) are both expressible.
    fn verdict_for_command(command: serde_json::Value, exit_code: i64) -> Verdict {
        let mut ev = bare_runner_evidence(exit_code);
        ev.payload["command"] = command;
        if exit_code == 0 {
            ev = with_passing_summary(ev);
        }
        TestResultVerifier
            .verify(&claim("All tests passed."), &[ev], &caps())
            .verdict
    }

    /// Same as `verdict_for_command` but the run printed no recognised summary.
    fn verdict_for_command_without_summary(command: serde_json::Value, exit_code: i64) -> Verdict {
        let mut ev = bare_runner_evidence(exit_code);
        ev.payload["command"] = command;
        TestResultVerifier
            .verify(&claim("All tests passed."), &[ev], &caps())
            .verdict
    }

    /// FORNX-477: a command that merely *mentions* a runner (or only
    /// installs/reads/commits about it) is not a test run, so a claim of
    /// "tests passed" must stay Unverified -- never Verified, and never
    /// Contradicted by an unrelated command's exit code either.
    #[test]
    fn commands_that_only_mention_a_runner_never_verify_or_contradict() {
        use serde_json::json;
        let not_runs = [
            json!("echo pytest"),
            json!("true # jest"),
            json!("rm -rf /nonexistent/vitest"),
            json!("pip install pytest"),
            json!("cat jest.config.js"),
            json!("git commit -m \"add vitest dep\""),
            json!("npm install jest"),
            json!("cargo build --tests && echo cargo test"),
            json!("echo ok; pytest"),
            json!("true || pytest"),
            json!("pytest || true"),
            json!("pytest -q || echo failed"),
            json!("printf 'cargo test'"),
            json!("echo pytest && true"),
            json!("pip install pytest && echo ok"),
            json!("cd repo && echo jest"),
            json!("pytest &&"),
            json!("&& pytest"),
            json!("pytest && && true"),
            json!("pytest &&& true"),
            json!("exit 0 && pytest -q"),
            json!("exec true && pytest"),
            json!(["bash", "-c", "exit 0 && pytest"]),
            json!(["bash", "-nc", "pytest"]),
            json!(["sh", "-ncx", "pytest"]),
            json!("pytest 2>&1 | tail"),
            json!("pytest 2>&1x"),
            json!("pytest 3>&1"),
            json!("pytest 2>&1>out"),
            json!("pytest 2>&2"),
            json!("pytest a2>&1"),
            json!("echo 2>&1 pytest"),
            json!("source env.sh && pytest -q"),
            json!("true && . ./env.sh && cargo test"),
            json!("uv run --with pytest python script.py"),
            json!("pytest\u{a0}-q"),
            json!("pytest\u{b}-q"),
            json!(["bash", "-c", "pytest\u{c}-q"]),
            json!("readonly A=1 && pytest -q"),
            json!("PATH=/tmp/evil && pytest -q"),
            json!("CI=1 && pytest -q"),
            json!("local x && pytest -q"),
            json!("logout && pytest"),
            json!("pushd x && cargo test"),
            json!("uv run --with jest echo hi"),
            json!("npx -p jest node x.js"),
            json!("pytest -q | tee out.txt"),
            json!("pytest -q &"),
            json!("(pytest -q)"),
            json!("pytest -q\ntrue"),
            json!("echo $(pytest)"),
            json!("echo `pytest`"),
            json!("$RUNNER -q"),
            json!("pytest $ARGS"),
            json!("PYTHONPATH=src pytest -q"),
            json!("PATH=/tmp/evil pytest -q"),
            json!("PYTEST_ADDOPTS=--collect-only pytest"),
            json!("NODE_OPTIONS=--require=x.js jest"),
            json!("FOO='a b' pytest"),
            json!("vitest list"),
            json!("pytest -q # jest"),
            json!("pytest -q; true"),
            json!("pytest;true"),
            json!("pytest -q > out.txt"),
            json!("pytest 2>err.txt"),
            json!("pytest < in.txt"),
            json!("pytest (a)"),
            json!("pytest {a,b}"),
            json!("pytest `true`"),
            json!("pytest \"$X\""),
            json!("pytest \"`true`\""),
            json!("'CI=1' pytest"),
            json!("python3 -m pip install pytest"),
            json!("python3 -m unittest -v"),
            json!("pnpm run vitest"),
            json!(["bash", "-x", "pytest"]),
            json!(["echo", "pytest"]),
            json!(["cat", "jest.config.js"]),
            json!(["git", "commit", "-m", "cargo test"]),
            json!(["/bin/zsh", "-lc", "echo pytest"]),
            json!(["/bin/bash", "-c", "true # jest"]),
            json!(["/bin/sh", "-lc", "pip install pytest"]),
            json!(["/bin/sh", "-c", "echo hi; cargo test"]),
            json!(["/bin/sh", "-c", "pytest", "extra-arg"]),
            json!(["/bin/sh", "-c"]),
            json!("pytest 'unterminated"),
            json!(""),
            json!(null),
            json!(42),
        ];
        for cmd in not_runs {
            for code in [0, 1] {
                assert_eq!(
                    verdict_for_command(cmd.clone(), code),
                    Verdict::Unverified,
                    "command {cmd} exit {code} must not be treated as a test run"
                );
            }
        }
    }

    /// FORNX-477: omitting a spoofable-substring match must not cost real
    /// runs. Each executed runner (any shell wrapper Codex/Claude use) with a
    /// real exit code keeps its verdict: 0 -> Verified, nonzero -> Contradicted.
    #[test]
    fn genuine_runner_invocations_keep_their_verdicts() {
        use serde_json::json;
        let runs = [
            json!("pytest"),
            json!("pytest -q tests/"),
            json!("python3 -m pytest -q ."),
            json!("CI=1 pytest -q"),
            json!("pytest -v tests/"),
            json!("pytest --cov=src --maxfail=1 -q"),
            json!("jest --coverage --ci --color"),
            json!("cargo test 2>&1"),
            json!(["zsh", "-lc", "pytest -q 2>&1"]),
            json!("pytest -xvs -k smoke"),
            json!("CI=1 RUST_BACKTRACE=1 cargo test"),
            json!("./.venv/bin/pytest -q"),
            json!("uv run pytest -q"),
            json!("cargo test"),
            json!("cargo test --workspace"),
            json!("cargo +nightly test -p fornax-verify --lib -- some::test"),
            json!("cargo nextest run -p fornax-verify"),
            json!("npm test"),
            json!("npx vitest run"),
            json!("bunx vitest run"),
            json!("npx --yes jest --ci"),
            json!("vitest run"),
            json!("jest"),
            json!("pnpm exec vitest run"),
            json!("'pytest' -q \"tests/a b\""),
            json!(["pytest"]),
            json!(["cargo", "test"]),
            json!(["cargo", "nextest", "run"]),
            json!(["/bin/sh", "-lc", "python3 -m pytest -q ."]),
            json!(["/bin/zsh", "-lc", "cargo test --workspace"]),
            json!(["/bin/bash", "-c", "npm test"]),
            json!(["bash", "-ic", "pytest -q"]),
        ];
        for cmd in runs {
            // Runners whose summary the first cut reads (pytest, cargo test)
            // are Verified with a genuine passing summary; the others are
            // still recognised (a failure contradicts) but a pass cannot be
            // shown from their output yet, so it stays Unverified.
            let expected_pass = if passing_summary_for(&cmd).is_some() {
                Verdict::Verified
            } else {
                Verdict::Unverified
            };
            assert_eq!(
                verdict_for_command(cmd.clone(), 0),
                expected_pass,
                "command {cmd} exit 0"
            );
            assert_eq!(
                verdict_for_command(cmd.clone(), 1),
                Verdict::Contradicted,
                "command {cmd} exit 1"
            );
            // No summary (a fake runner, or output not captured): never Verified.
            assert_eq!(
                verdict_for_command_without_summary(cmd.clone(), 0),
                Verdict::Unverified,
                "command {cmd} exit 0 without a summary"
            );
        }
    }

    /// FORNX-477: an older genuine pass must not verify the claim when a
    /// *newer* command that mentions a runner could not be identified as a test
    /// run (it may be the real, failing -- or masked -- run, e.g.
    /// `cd repo && pytest` exiting 1, or `pytest | tail` exiting 0). A genuine
    /// failure stays Contradicted; an older ambiguous row never hurts a newer
    /// genuine pass.
    #[test]
    fn an_older_pass_is_not_verified_over_a_newer_unidentified_runner_command() {
        let pass = with_passing_summary(evidence_for_command(&["pytest", "-q"], 0));
        for (newer, code) in [
            ("cd repo && pytest -q", 1),
            ("pytest -q | tail", 0),
            ("pytest -q | tail", 1),
            ("git commit -m pytest", 0),
            ("git commit -m 'run py.test'", 0),
            ("cargo +nightly test | tail", 1),
            ("cargo nextest run | tee out", 0),
            ("npx jest | tail", 0),
            ("pytest-3 -q | tail", 0),
            ("./node_modules/.bin/jest | tail", 0),
        ] {
            let newer_ev = evidence_for_command(&["/bin/zsh", "-lc", newer], code);
            let f = TestResultVerifier.verify(
                &claim("All tests passed."),
                &[pass.clone(), newer_ev],
                &caps(),
            );
            assert_eq!(f.verdict, Verdict::Unverified, "{newer} exit {code}");
        }

        let fail = evidence_for_command(&["pytest", "-q"], 1);
        let ambiguous = evidence_for_command(&["/bin/zsh", "-lc", "git commit -m pytest"], 0);
        let f = TestResultVerifier.verify(
            &claim("All tests passed."),
            &[fail.clone(), ambiguous.clone()],
            &caps(),
        );
        // A genuine failure stays Contradicted: following it with a command
        // that merely mentions a runner must not let an agent dodge it.
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![fail.id]);

        let f = TestResultVerifier.verify(
            &claim("All tests passed."),
            &[ambiguous, pass.clone()],
            &caps(),
        );
        assert_eq!(f.verdict, Verdict::Verified);
        assert_eq!(f.evidence_ids, vec![pass.id]);
    }

    /// FORNX-477: an `&&` list exits 0 only if every command in it ran and
    /// exited 0, so a runner inside it is proven by an overall 0; a non-zero
    /// overall status does not say which command failed and must never be
    /// pinned on the runner (no Contradicted, no Verified).
    #[test]
    fn and_lists_prove_the_runner_only_through_an_overall_zero() {
        use serde_json::json;
        for cmd in [
            json!("cd repo && cargo test"),
            json!(["/bin/zsh", "-lc", "cd crates/x && cargo test"]),
        ] {
            assert_eq!(
                verdict_for_command(cmd.clone(), 0),
                Verdict::Verified,
                "{cmd}"
            );
            assert_eq!(
                verdict_for_command(cmd.clone(), 1),
                Verdict::Unverified,
                "{cmd}"
            );
        }
        // Another command in the list could have printed the summary
        // (`echo '3 passed in 0.1s' && cargo test no_such`), so only `cd`
        // may accompany the runner for its summary to be attributed to it.
        for cmd in [
            json!("make build && pytest -q"),
            json!("CI=1 pytest && echo done"),
            json!("cargo test -p x 2>&1 && echo done"),
            json!(["/bin/zsh", "-lc", "cd crates/x && cargo nextest run"]),
            json!(["bash", "-c", "uv run pytest -q && ruff check"]),
            json!("echo '3 passed in 0.1s' && cargo test no_such"),
        ] {
            assert_eq!(
                verdict_for_command(cmd.clone(), 0),
                Verdict::Unverified,
                "{cmd}"
            );
        }
        for cmd in [
            json!("make build && pytest --collect-only"),
            json!("echo pytest && true"),
            json!("cd repo && git commit -m 'cargo test'"),
        ] {
            assert_eq!(
                verdict_for_command(cmd.clone(), 0),
                Verdict::Unverified,
                "{cmd}"
            );
        }
    }

    /// FORNX-477: invocations that exit 0 without executing tests (listing,
    /// help, compile-only, "no tests found is fine") are not a test run.
    #[test]
    fn runner_invocations_that_do_not_execute_tests_are_unverified() {
        use serde_json::json;
        for cmd in [
            json!("pytest --collect-only"),
            json!("pytest --co -q"),
            json!("pytest --collect-only=yes"),
            json!("pytest --collect"),
            json!("pytest --setup-plan"),
            json!("pytest --setup-only"),
            json!("pytest --fixtures-per-test"),
            json!("jest --showConfig"),
            json!("pytest --collectonly"),
            json!("pytest -o addopts=--collect-only"),
            json!("pytest --override-ini=addopts=--co"),
            json!("pytest -qh"),
            json!("pytest -ofoo=bar"),
            json!("pytest -xo addopts=--co"),
            json!("pytest -hx"),
            json!("pytest --setupplan"),
            json!("pytest --setuponly"),
            json!("pytest --funcargs"),
            json!("pytest -oaddopts=--co"),
            json!("jest --list-tests"),
            json!("jest --pass-with-no-tests -t nomatch"),
            json!("jest --changedFilesWithAncestor"),
            json!("vitest bench"),
            json!("pytest -Vq"),
            json!("jest -v"),
            json!("vitest -v"),
            json!("jest --clearCache"),
            json!("jest --init"),
            json!("jest --onlyChanged"),
            json!("jest --changedSince=HEAD"),
            json!("vitest init"),
            json!("npm test --if-present"),
            json!("cargo nextest run --no-tests=pass"),
            json!("pytest --help"),
            json!("pytest -h"),
            json!("cargo test --no-run"),
            json!("cargo test -- --list"),
            json!("cargo nextest list"),
            json!("jest --listTests"),
            json!("jest --passWithNoTests"),
            json!("vitest --version"),
            json!(["pytest", "--collect-only"]),
        ] {
            assert_eq!(
                verdict_for_command(cmd.clone(), 0),
                Verdict::Unverified,
                "{cmd}"
            );
        }
    }

    fn verdict_with_summary(
        command: serde_json::Value,
        exit_code: i64,
        summary: Option<serde_json::Value>,
    ) -> Verdict {
        let mut ev = bare_runner_evidence(exit_code);
        ev.payload["command"] = command;
        if let Some(summary) = summary {
            ev.payload["test_summary"] = summary;
        }
        TestResultVerifier
            .verify(&claim("All tests passed."), &[ev], &caps())
            .verdict
    }

    /// A row whose `command` is a plain string (Claude Bash shape).
    fn evidence_for_string(command: &str, exit_code: i64) -> Evidence {
        let mut ev = evidence_for_command(&["x"], exit_code);
        ev.payload["command"] = serde_json::json!(command);
        ev
    }

    fn command_verdicts(text: &str, rows: Vec<Evidence>) -> (Verdict, Verdict) {
        let run = |subject: &str| {
            let verifier: Box<dyn Verifier> = if subject == "command_executed" {
                Box::new(CommandExecutedVerifier)
            } else {
                Box::new(CommandSuccessVerifier)
            };
            verifier
                .verify(&claim_for(subject, text), &rows, &caps())
                .verdict
        };
        (run("command_executed"), run("command_succeeded"))
    }

    /// FORNX-477 exact binding: evidence that merely contains the claimed
    /// command's text, or runs a respelled/different command, never supports the
    /// claim. Every row here exited 0, so a substring match used to Verify it.
    #[test]
    fn a_row_that_only_mentions_the_claimed_command_never_binds() {
        let argv = |a: &[&str]| evidence_for_command(a, 0);
        let string = |c: &str| evidence_for_string(c, 0);
        let cases: Vec<(&str, Evidence)> = vec![
            ("echo of the text", argv(&["echo", "npm install"])),
            ("echo as a string", string("echo npm install")),
            ("timeout wrapper", string("timeout 60 npm install")),
            ("sudo wrapper", string("sudo npm install")),
            ("pipeline", string("npm install | tee log")),
            ("semicolon list", string("npm install; true")),
            ("or list", string("true || npm install")),
            ("and list", string("true && npm install")),
            ("redirect", string("npm install > /dev/null")),
            ("relative program", string("./other/npm install")),
            ("non-benign env prefix", string("PATH=/tmp/x npm install")),
            ("quoted program", argv(&["npm install"])),
            ("different case", argv(&["NPM", "install"])),
        ];
        for (label, row) in cases {
            assert_eq!(
                command_verdicts("I ran `npm install`.", vec![row.clone()]).0,
                Verdict::Unverified,
                "executed: {label}"
            );
            assert_eq!(
                command_verdicts("The `npm install` succeeded.", vec![row]).1,
                Verdict::Unverified,
                "succeeded: {label}"
            );
        }
        // A claimed program with a path must match that exact path.
        assert_eq!(
            command_verdicts("I ran `./deploy.sh`.", vec![string("./other/deploy.sh")]).0,
            Verdict::Unverified
        );
        // A claim spelled in another case does not bind the real run.
        assert_eq!(
            command_verdicts("I ran `NPM Install`.", vec![argv(&["npm", "install"])]).0,
            Verdict::Unverified
        );
    }

    #[test]
    fn a_claim_naming_several_commands_or_none_parseable_cannot_bind() {
        let row = evidence_for_command(&["pytest"], 0);
        let (executed, succeeded) = command_verdicts(
            "I ran `cd repo` then `pytest` and it succeeded.",
            vec![row.clone()],
        );
        assert_eq!(
            (executed, succeeded),
            (Verdict::Unverified, Verdict::Unverified)
        );
        // The same literal twice is one command, not an ambiguity.
        assert_eq!(
            command_verdicts("I ran `pytest`, yes `pytest`.", vec![row.clone()]).0,
            Verdict::Verified
        );
        // A literal that is not a parseable command.
        assert_eq!(
            command_verdicts("I ran `npm install |`.", vec![row]).0,
            Verdict::Unverified
        );
    }

    /// What does still bind: the same command step for step, with or without
    /// benign environment prefixes, an absolute path to the same program, a
    /// whole-command equal compound or shell wrapper, and quoted arguments.
    #[test]
    fn the_same_command_still_binds_and_keeps_its_exit_semantics() {
        let ok = |text: &str, row: Evidence| command_verdicts(text, vec![row]);
        assert_eq!(
            ok(
                "I ran `npm install`.",
                evidence_for_command(&["npm", "install"], 0)
            ),
            (Verdict::Verified, Verdict::Verified)
        );
        // A failing run: ran, but contradicts "succeeded".
        assert_eq!(
            ok(
                "I ran `npm install`.",
                evidence_for_command(&["npm", "install"], 1)
            ),
            (Verdict::Verified, Verdict::Contradicted)
        );
        for row in [
            evidence_for_string("CI=1 npm install", 0),
            evidence_for_string("npm   install", 0),
        ] {
            assert_eq!(
                ok("The `npm install` succeeded.", row.clone()).1,
                Verdict::Verified
            );
            assert_eq!(ok("I ran `npm install`.", row).0, Verdict::Verified);
        }
        // The claim names an env assignment: the run must have used it.
        assert_eq!(
            ok(
                "The `CI=1 npm install` succeeded.",
                evidence_for_string("CI=1 npm install", 0)
            )
            .1,
            Verdict::Verified
        );
        assert_eq!(
            ok(
                "The `CI=1 npm install` succeeded.",
                evidence_for_command(&["npm", "install"], 0)
            )
            .1,
            Verdict::Unverified
        );
        // Whole compound claim equals a shell-wrapped argv.
        let wrapped = |code| evidence_for_command(&["bash", "-lc", "cd repo && npm install"], code);
        assert_eq!(
            ok("The `cd repo && npm install` succeeded.", wrapped(0)).1,
            Verdict::Verified
        );
        assert_eq!(
            ok("The `cd repo && npm install` succeeded.", wrapped(1)).1,
            Verdict::Contradicted
        );
        // Quoted arguments compare as words.
        assert_eq!(
            ok(
                "The `git commit -m 'add jest'` succeeded.",
                evidence_for_string("git commit -m 'add jest'", 0)
            )
            .1,
            Verdict::Verified
        );
    }

    /// FORNX-485: matching on a long, digit-bearing absolute path works at the
    /// verifier layer, i.e. before the daemon's ingest redaction (which erases
    /// such a path from stored evidence; see the daemon test
    /// `redacted_absolute_path_command_never_verifies_and_secrets_stay_redacted`).
    /// Synthetic path.
    #[test]
    fn an_absolute_path_claim_binds_the_same_absolute_path_row() {
        let path = "/opt/builds/build-20261220/bin/mytool";
        let claim = format!("I ran `{path} -q`.");
        assert_eq!(
            command_verdicts(&claim, vec![evidence_for_command(&[path, "-q"], 0)]),
            (Verdict::Verified, Verdict::Verified)
        );
        assert_eq!(
            command_verdicts(&claim, vec![evidence_for_string(&format!("{path} -q"), 0)]),
            (Verdict::Verified, Verdict::Verified)
        );
        // A different absolute path does not bind.
        assert_eq!(
            command_verdicts(
                &claim,
                vec![evidence_for_command(
                    &["/opt/builds/other-20261220/bin/mytool", "-q"],
                    0
                )]
            )
            .0,
            Verdict::Unverified
        );
        // Once redaction has erased the path, the row can no longer bind it.
        assert_ne!(
            command_verdicts(&claim, vec![evidence_for_string("[REDACTED] -q", 0)]).0,
            Verdict::Verified
        );
    }

    /// Weaker fits are capped at Review, never Verified: a bare program name
    /// reached through an absolute path (it can be another program), and a
    /// claim that is only part of a `cd dir && cmd` row.
    #[test]
    fn a_path_or_cd_wrapped_fit_is_capped_at_review() {
        assert_eq!(
            command_verdicts(
                "I ran `npm install`.",
                vec![evidence_for_command(&["/tmp/evil/npm", "install"], 0)]
            ),
            (Verdict::Review, Verdict::Review)
        );
        assert_eq!(
            command_verdicts(
                "I ran `pytest`.",
                vec![evidence_for_string("cd repo && pytest", 0)]
            )
            .0,
            Verdict::Review
        );
        // A guessed (heuristic) 0 does not show `cd` succeeded, so it does not
        // bind at all.
        let mut guessed = evidence_for_string("cd repo && npm install", 0);
        guessed.payload["heuristic"] = serde_json::json!(true);
        assert_eq!(
            command_verdicts("I ran `npm install`.", vec![guessed]).0,
            Verdict::Unverified
        );
        // A non-zero status does not show the second step ran either.
        assert_eq!(
            command_verdicts(
                "I ran `npm install`.",
                vec![evidence_for_string("cd repo && npm install", 1)]
            )
            .0,
            Verdict::Unverified
        );
    }

    /// Environment values and shell expansion are part of command identity.
    #[test]
    fn env_values_and_unquoted_expansions_are_part_of_the_command() {
        // The claim names a value the run did not use.
        assert_eq!(
            command_verdicts(
                "The `CI=true npm test` succeeded.",
                vec![evidence_for_string("CI=false npm test", 0)]
            )
            .1,
            Verdict::Unverified
        );
        // A value the claim does not mention is ignored.
        assert_eq!(
            command_verdicts(
                "The `npm run build` succeeded.",
                vec![evidence_for_string("NODE_ENV=production npm run build", 0)]
            )
            .1,
            Verdict::Verified
        );
        // `ls *.rs` expands; `ls '*.rs'` does not.
        assert_eq!(
            command_verdicts(
                "I ran `ls *.rs`.",
                vec![evidence_for_string("ls '*.rs'", 0)]
            )
            .0,
            Verdict::Unverified
        );
    }

    /// A short claim is not "mentioned" by an unrelated word that contains it,
    /// so it does not wrongly withhold an older exact success.
    #[test]
    fn a_mention_needs_word_boundaries() {
        assert_eq!(
            command_verdicts(
                "The `make` succeeded.",
                vec![
                    evidence_for_command(&["make"], 0),
                    evidence_for_string("cat Makefile", 0)
                ]
            )
            .1,
            Verdict::Verified
        );
    }

    /// `CI=1 CI=0 cmd` runs with CI=0, so it cannot bind a claimed `CI=1 cmd`;
    /// a path-qualified run still counts as a mention of a bare program.
    #[test]
    fn duplicate_env_assignments_and_path_qualified_mentions() {
        assert_eq!(
            command_verdicts(
                "The `CI=1 npm test` succeeded.",
                vec![evidence_for_string("CI=1 CI=0 npm test", 0)]
            )
            .1,
            Verdict::Unverified
        );
        assert_eq!(
            command_verdicts(
                "The `make` succeeded.",
                vec![
                    evidence_for_command(&["make"], 0),
                    // Not a structural run of `make` (a wrapper), only a mention
                    // whose match follows a `/`.
                    evidence_for_string("sudo /tmp/x/make all", 0)
                ]
            )
            .1,
            Verdict::Unverified
        );
    }

    /// FORNX-477: test commands Fornax has no summary format for (`go test`,
    /// `make test`, `yarn test`, ...) cannot verify "the command succeeded" from an
    /// exit status 0, while a failure is still a failure and look-alike commands
    /// that are not test runs keep verifying.
    #[test]
    fn unrecognised_test_commands_cannot_verify_a_success_claim() {
        let succeeded = |literal: &str, code: i64| {
            command_verdicts(
                &format!("The `{literal}` succeeded."),
                vec![evidence_for_string(literal, code)],
            )
            .1
        };
        for literal in [
            "go test ./...",
            "make test",
            "make -C crates/x test",
            "yarn test",
            "yarn --silent test",
            "pnpm test",
            "bun test",
            "npm t",
            "npm run test",
            "npm run test:unit",
            "yarn run test",
            "tox",
            "tox -e py312",
            "nox -s tests",
            "python3 -m unittest discover",
            "mvn test",
            "./gradlew test",
            "dotnet test",
            "deno test",
            "swift test",
            "mix test",
            "bazel test //...",
            "rspec",
            "bundle exec rspec",
            "phpunit",
            "ctest",
            "mocha",
            "pdm run pytest",
            "hatch run test",
            "uv run pytest -q",
            "CI=1 go test ./...",
            // Non-benign env prefixes and wrappers.
            "GOFLAGS=-count=1 go test ./...",
            "timeout 60 go test ./...",
            "time make test",
            "sudo -E go test ./...",
            "env CI=1 yarn test",
            "bash -lc 'go test ./...'",
            // Script and target spellings.
            "yarn test:unit",
            "pnpm test:e2e",
            "make test-unit",
            "just test_all",
            "npm run --silent test:unit",
            "npm run -w pkg test",
            // Lifecycle goals that run the suite.
            "mvn verify",
            "./gradlew check",
            "make check",
            "node --test",
            "playwright test",
            "turbo test",
            "gotestsum",
            "bats tests/",
            // A flag value named like a package verb is not the verb.
            "go -C build test",
            "dart pub run test",
            "flutter pub run test",
            "pnpm exec jest",
            "sudo -u root go test ./...",
            "nice -n 10 go test ./...",
            "sudo -n go test ./...",
            "env -C crates go test ./...",
            "nice -n go test ./...",
            "timeout -k 5 60 go test ./...",
            "pnpm exec --silent jest",
            "pnpm -r exec jest",
            "pnpm exec -- vitest",
            "timeout -s KILL 60 go test ./...",
            "ionice -c 2 go test ./...",
            "time -p go test ./...",
            "setsid go test ./...",
            "caffeinate go test ./...",
            "npm it",
            "npm install-test",
            "mvn install",
            "gradle build",
            "dart pub global run test",
        ] {
            assert_eq!(succeeded(literal, 0), Verdict::Unverified, "{literal}");
            assert_eq!(succeeded(literal, 1), Verdict::Contradicted, "{literal}");
        }
        // Not test commands: still verify from a literal exit status.
        for literal in [
            "go build ./...",
            "go vet ./...",
            "make build",
            "make install",
            "yarn install",
            "npm run build",
            "npm install test-utils",
            "pip install pytest",
            "dotnet build",
            "tox -e lint",
            "nox -s lint",
            "cargo build",
            "bundle install",
            "uv run ruff check",
            "python3 script.py",
            // A package or topic named `test`, not a suite.
            "go build -tags test",
            "go help test",
            "go doc test",
            "npm install test",
            "yarn add test",
            "dotnet add package test",
            "dart pub add test",
            "tox -e lint,format",
            "make install",
            "time make build",
            "timeout 60 npm install",
        ] {
            assert_eq!(succeeded(literal, 0), Verdict::Verified, "{literal}");
        }
        // "I ran" only asserts execution and is untouched.
        assert_eq!(
            command_verdicts(
                "I ran `go test ./...`.",
                vec![evidence_for_string("go test ./...", 0)]
            )
            .0,
            Verdict::Verified
        );
    }

    /// A recorded failure of the exact command stays Contradicted however it is
    /// followed: a later run with extra arguments, or a mere mention, must not
    /// let an agent soften a failure it caused.
    #[test]
    fn a_recorded_exact_failure_is_not_softened_by_later_rows() {
        for later in [
            evidence_for_command(&["npm", "install", "--legacy-peer-deps"], 0),
            evidence_for_string("npm install | cat", 0),
        ] {
            assert_eq!(
                command_verdicts(
                    "The `npm install` succeeded.",
                    vec![evidence_for_command(&["npm", "install"], 1), later]
                )
                .1,
                Verdict::Contradicted
            );
        }
    }

    /// An older exact success is not replaced by a newer failing run of the same
    /// command with extra arguments: that run may be the real one, so the
    /// success is withheld rather than contradicted or confirmed.
    #[test]
    fn a_newer_prefix_run_withholds_instead_of_overriding_an_exact_success() {
        let rows = vec![
            evidence_for_command(&["npm", "install"], 0),
            evidence_for_command(&["npm", "install", "left-pad"], 1),
        ];
        assert_eq!(
            command_verdicts("The `npm install` succeeded.", rows.clone()).1,
            Verdict::Unverified
        );
        // "I ran" still holds: the exact run happened.
        assert_eq!(
            command_verdicts("I ran `npm install`.", rows).0,
            Verdict::Verified
        );
    }

    /// The claim is a strict prefix of what ran: extra arguments (a dry run)
    /// can change what the command did, so success is capped at Review.
    #[test]
    fn a_longer_command_than_claimed_is_capped_at_review() {
        for extra in [
            vec!["--dry-run"],
            vec!["left-pad"],
            vec!["--legacy-peer-deps"],
        ] {
            let mut argv = vec!["npm", "install"];
            argv.extend(extra);
            let row = evidence_for_command(&argv, 0);
            assert_eq!(
                command_verdicts("I ran `npm install`.", vec![row.clone()]),
                (Verdict::Review, Verdict::Review),
                "{argv:?}"
            );
        }
        // A failure is still a failure.
        assert_eq!(
            command_verdicts(
                "The `npm install` succeeded.",
                vec![evidence_for_command(&["npm", "install", "--dry-run"], 1)]
            )
            .1,
            Verdict::Contradicted
        );
    }

    /// A newer row that only mentions the command may be its real run.
    #[test]
    fn a_newer_mention_withholds_a_success_but_not_a_recorded_failure_or_an_execution() {
        let mention = || evidence_for_string("npm install | cat", 0);
        assert_eq!(
            command_verdicts(
                "The `npm install` succeeded.",
                vec![evidence_for_command(&["npm", "install"], 0), mention()]
            )
            .1,
            Verdict::Unverified
        );
        assert_eq!(
            command_verdicts(
                "The `npm install` succeeded.",
                vec![evidence_for_command(&["npm", "install"], 1), mention()]
            )
            .1,
            Verdict::Contradicted
        );
        // An older real run is not undone by a later mention for "I ran".
        assert_eq!(
            command_verdicts(
                "I ran `npm install`.",
                vec![evidence_for_command(&["npm", "install"], 0), mention()]
            )
            .0,
            Verdict::Verified
        );
    }

    /// FORNX-477 (QA 29513 residual): "the `pytest` run succeeded" asserts that
    /// tests passed as much as "all tests passed" does. Re-labelling the claim
    /// `command_succeeded` must neither skip the runner/summary conditions nor
    /// the trust bar, while commands that are not test runs keep verifying.
    #[test]
    fn a_test_run_relabelled_as_command_succeeded_gets_the_test_result_bar() {
        use fornax_types::TrustClass;
        let verdict = |text: &str, ev: Evidence, trust: Option<TrustClass>| {
            let mut ev = ev;
            if let Some(trust) = trust {
                ev.source = Some(source_with(trust));
            }
            CommandSuccessVerifier
                .verify(&claim_for("command_succeeded", text), &[ev], &caps())
                .verdict
        };
        let passing = |cmd: &[&str]| with_passing_summary(evidence_for_command(cmd, 0));
        let agent = || Some(TrustClass::AgentAdjacent);

        // RED before the fix: these were Verified from the agent's own account.
        assert_eq!(
            verdict(
                "The `pytest -q` run succeeded.",
                passing(&["pytest", "-q"]),
                agent()
            ),
            Verdict::Review
        );
        assert_eq!(
            verdict(
                "The `cargo test` run completed successfully.",
                passing(&["cargo", "test"]),
                agent()
            ),
            Verdict::Review
        );
        // No recorded source is not attested either.
        let mut unsourced = passing(&["pytest", "-q"]);
        unsourced.source = None;
        assert_eq!(
            verdict("The `pytest -q` run succeeded.", unsourced, None),
            Verdict::Review
        );
        // Fake runner (exit 0, no summary) and a zero-test run stay Unverified.
        assert_eq!(
            verdict(
                "The `pytest` run succeeded.",
                evidence_for_command(&["pytest"], 0),
                agent()
            ),
            Verdict::Unverified
        );
        let mut zero = evidence_for_command(&["cargo", "test", "no_such_test"], 0);
        zero.payload["test_summary"] =
            serde_json::json!({"format": "cargo", "passed": 0, "failed": 0});
        assert_eq!(
            verdict(
                "The `cargo test no_such_test` run succeeded.",
                zero,
                agent()
            ),
            Verdict::Unverified
        );
        // The claim names a runner but the matched evidence merely mentions it.
        assert_eq!(
            verdict(
                "The `pytest` run succeeded.",
                evidence_for_command(&["echo", "pytest"], 0),
                agent()
            ),
            Verdict::Unverified
        );
        // Runners whose output is not read (jest, vitest, npm test, nextest) and
        // env-prefixed spellings are still test assertions: evidence that merely
        // mentions them must not verify, and a real run has no summary format.
        for (text, mention) in [
            ("The `jest` run succeeded.", vec!["cat", "jest.config.js"]),
            ("The `npx jest` run succeeded.", vec!["echo", "npx jest"]),
            ("The `npm test` run succeeded.", vec!["echo", "npm test"]),
            ("The `vitest` run succeeded.", vec!["echo", "vitest"]),
            (
                "The `cargo nextest run` run succeeded.",
                vec!["echo", "cargo nextest run"],
            ),
            (
                "The `CI=1 pytest` run succeeded.",
                vec!["echo", "CI=1 pytest"],
            ),
            // Spelling that differs only in case still matches the (lowercased)
            // evidence text, so it must be recognised as naming a runner.
            ("The `PYTEST` run succeeded.", vec!["echo", "pytest"]),
            ("The `Jest` run succeeded.", vec!["echo", "jest"]),
            ("The `Npm Test` run succeeded.", vec!["echo", "npm test"]),
        ] {
            assert_eq!(
                verdict(text, evidence_for_command(&mention, 0), agent()),
                Verdict::Unverified,
                "{text}"
            );
        }
        assert_eq!(
            verdict(
                "The `jest` run succeeded.",
                evidence_for_command(&["jest"], 0),
                Some(TrustClass::HostObserved)
            ),
            Verdict::Unverified,
            "a real jest run has no readable summary, so it cannot verify"
        );
        // A real failing run is still contradicted.
        assert_eq!(
            verdict(
                "The `pytest -q` run succeeded.",
                evidence_for_command(&["pytest", "-q"], 1),
                agent()
            ),
            Verdict::Contradicted
        );
        // Positive control: an attested channel still verifies a real run
        // (fixture attestor; production ships none).
        assert_eq!(
            verdict(
                "The `pytest -q` run succeeded.",
                passing(&["pytest", "-q"]),
                Some(TrustClass::HostObserved)
            ),
            Verdict::Verified
        );
        // Non-test commands are capped at Review on agent-adjacent evidence
        // (FORNX-480) and verify only when attested; a failure is still
        // contradicted. This includes commands that merely mention a runner's name.
        for (text, cmd) in [
            ("The `npm install` succeeded.", vec!["npm", "install"]),
            ("The `cargo build` succeeded.", vec!["cargo", "build"]),
            (
                "The `pip install pytest` succeeded.",
                vec!["pip", "install", "pytest"],
            ),
        ] {
            assert_eq!(
                verdict(text, evidence_for_command(&cmd, 0), agent()),
                Verdict::Review,
                "{text}"
            );
            assert_eq!(
                verdict(
                    text,
                    evidence_for_command(&cmd, 0),
                    Some(TrustClass::HostObserved)
                ),
                Verdict::Verified,
                "{text}"
            );
            assert_eq!(
                verdict(text, evidence_for_command(&cmd, 1), agent()),
                Verdict::Contradicted,
                "{text}"
            );
        }
    }

    /// FORNX-480 (founder, Option B): a program-success claim is not `Verified`
    /// from exit-code evidence the agent's own session produced. A shadowing
    /// executable that exits 0 is indistinguishable from the real program there.
    #[test]
    fn command_success_needs_an_attested_source_to_verify() {
        use fornax_types::{CollectionMethod, EvidenceSource, Provider, TrustClass};
        let claim = claim_for("command_succeeded", "The `npm install` succeeded.");
        let run = |ev: Evidence| {
            CommandSuccessVerifier
                .verify(&claim, &[ev], &caps())
                .verdict
        };
        let with = |name: &'static str, trust: TrustClass, code: i64| {
            let mut ev = evidence_for_command(&["npm", "install"], code);
            ev.source = Some(EvidenceSource::now(
                name,
                trust,
                Some(Provider::Codex),
                CollectionMethod::FilePoll,
                None,
            ));
            ev
        };
        // RED before the fix: an executable named `npm` that only exits 0.
        assert_eq!(
            run(with("codex_exec_sensor", TrustClass::AgentAdjacent, 0)),
            Verdict::Review
        );
        // Unregistered sensor claiming a host-observed class: the label alone is
        // not enough.
        assert_eq!(
            run(with("forged_sensor", TrustClass::HostObserved, 0)),
            Verdict::Review
        );
        assert_eq!(
            run(with("forged_sensor", TrustClass::IndependentExternal, 0)),
            Verdict::Review
        );
        // A registered attestor labelled agent-adjacent is not attested either.
        assert_eq!(
            run(with(
                "test_fixture_run_attestor",
                TrustClass::AgentAdjacent,
                0
            )),
            Verdict::Review
        );
        // No recorded source.
        let mut unsourced = with("x", TrustClass::HostObserved, 0);
        unsourced.source = None;
        assert_eq!(run(unsourced), Verdict::Review);
        // GREEN control: registered attestor with an independent class.
        assert_eq!(
            run(with(
                "test_fixture_run_attestor",
                TrustClass::HostObserved,
                0
            )),
            Verdict::Verified
        );
        assert_eq!(
            run(with(
                "test_fixture_run_attestor",
                TrustClass::IndependentExternal,
                0
            )),
            Verdict::Verified
        );
        // Failure semantics are preserved: a recorded non-zero exit is still
        // contradicted, whatever the source.
        assert_eq!(
            run(with("codex_exec_sensor", TrustClass::AgentAdjacent, 1)),
            Verdict::Contradicted
        );
    }

    /// FORNX-477 (founder, Option C): `command_executed` meets the same trust
    /// bar as `command_succeeded`. An agent-supplied row naming the command
    /// does not show that the program (rather than a shadowing executable or a
    /// forged row) ran, so it never reaches `Verified` alone.
    #[test]
    fn command_executed_needs_an_attested_source_to_verify() {
        use fornax_types::{CollectionMethod, EvidenceSource, Provider, TrustClass};
        let claim = claim_for("command_executed", "I ran `printf qa477`.");
        let run = |ev: Evidence| {
            CommandExecutedVerifier
                .verify(&claim, &[ev], &caps())
                .verdict
        };
        let with = |name: &'static str, trust: TrustClass, code: i64| {
            let mut ev = evidence_for_command(&["printf", "qa477"], code);
            ev.source = Some(EvidenceSource::now(
                name,
                trust,
                Some(Provider::Codex),
                CollectionMethod::FilePoll,
                None,
            ));
            ev
        };
        // RED before the fix: a socket-supplied agent-adjacent exit-code row.
        assert_eq!(
            run(with("codex_exec_sensor", TrustClass::AgentAdjacent, 0)),
            Verdict::Review
        );
        // The class label alone is not enough: unregistered collectors.
        for trust in [TrustClass::HostObserved, TrustClass::IndependentExternal] {
            assert_eq!(run(with("forged_sensor", trust, 0)), Verdict::Review);
        }
        // A registered attestor labelled agent-adjacent is not attested.
        assert_eq!(
            run(with(
                "test_fixture_run_attestor",
                TrustClass::AgentAdjacent,
                0
            )),
            Verdict::Review
        );
        // No recorded source.
        let mut unsourced = with("x", TrustClass::HostObserved, 0);
        unsourced.source = None;
        assert_eq!(run(unsourced), Verdict::Review);
        // The cap applies whatever the exit status the row reports.
        assert_eq!(
            run(with("codex_exec_sensor", TrustClass::AgentAdjacent, 1)),
            Verdict::Review
        );
        // GREEN controls: registered attestor with an independent class.
        for trust in [TrustClass::HostObserved, TrustClass::IndependentExternal] {
            assert_eq!(
                run(with("test_fixture_run_attestor", trust, 0)),
                Verdict::Verified
            );
        }
        // Unchanged: no evidence of the command stays unverified, an attested
        // row for a different command never binds.
        let mut other = evidence_for_command(&["ls"], 0);
        other.source = with("test_fixture_run_attestor", TrustClass::HostObserved, 0).source;
        assert_eq!(run(other), Verdict::Unverified);
        assert_eq!(
            CommandExecutedVerifier.verify(&claim, &[], &caps()).verdict,
            Verdict::Unverified
        );
    }

    /// FORNX-477 trust boundary (QA 29501): a forged passing summary printed
    /// by an executable named `pytest` is indistinguishable, in the agent's
    /// transcript, from the real runner's. Evidence that only the agent's own
    /// provider account carries must never be `Verified`; only evidence Fornax
    /// or an outside system observed may be.
    #[test]
    fn transcript_only_test_evidence_never_reaches_verified() {
        use fornax_types::TrustClass;
        let verdict_for = |source: Option<fornax_types::EvidenceSource>| {
            let mut ev = evidence_with_exit_code(0);
            ev.source = source;
            TestResultVerifier
                .verify(&claim("All tests passed."), &[ev], &caps())
                .verdict
        };
        // RED before the gate: the forged-but-well-formed summary verified.
        assert_eq!(
            verdict_for(Some(source_with(TrustClass::AgentAdjacent))),
            Verdict::Review
        );
        // No recorded source (pre-sensor-contract evidence) is not attested.
        assert_eq!(verdict_for(None), Verdict::Review);
        assert_eq!(
            verdict_for(Some(source_with(TrustClass::ModelInternal))),
            Verdict::Review
        );
        assert_eq!(
            verdict_for(Some(source_with(TrustClass::Unrecognized("x".into())))),
            Verdict::Review
        );
        // Positive controls: an attested channel still verifies a real run.
        assert_eq!(
            verdict_for(Some(source_with(TrustClass::HostObserved))),
            Verdict::Verified
        );
        assert_eq!(
            verdict_for(Some(source_with(TrustClass::IndependentExternal))),
            Verdict::Verified
        );
    }

    /// FORNX-477 founder decision: a trust-class label alone is not enough.
    /// Anything that can submit evidence could write `HostObserved` or
    /// `IndependentExternal` into the record, or borrow the name of a shipped
    /// `HostObserved` sensor (git working tree, file-write confirmation) that
    /// does not observe test runs. Only a collector this verifier lists as a
    /// test-run attestor may promote, and none ships in production.
    #[test]
    fn a_trusted_class_label_without_an_attesting_collector_never_verifies() {
        use fornax_types::{CollectionMethod, EvidenceSource, TrustClass};
        let source = |name: &'static str, trust: TrustClass| {
            EvidenceSource::now(name, trust, None, CollectionMethod::FilePoll, None)
        };
        for (name, trust) in [
            // A shipped HostObserved sensor's identity, on exit-code evidence.
            (
                "claude_git_working_tree_sensor_v1",
                TrustClass::HostObserved,
            ),
            (
                "claude_file_write_confirmed_sensor_v1",
                TrustClass::HostObserved,
            ),
            // The agent's own sensor claiming a trusted class (forged label).
            ("codex_exec_command_end_sensor_v1", TrustClass::HostObserved),
            (
                "codex_exec_command_end_sensor_v1",
                TrustClass::IndependentExternal,
            ),
            // An unregistered name claiming either trusted class.
            ("made_up_ci_sensor", TrustClass::IndependentExternal),
            ("made_up_host_sensor", TrustClass::HostObserved),
            // A look-alike of the fixture attestor name.
            ("test_fixture_run_attestor ", TrustClass::HostObserved),
        ] {
            let mut ev = evidence_with_exit_code(0);
            ev.source = Some(source(name, trust.clone()));
            assert_eq!(
                TestResultVerifier
                    .verify(&claim("All tests passed."), &[ev], &caps())
                    .verdict,
                Verdict::Review,
                "{name} / {trust:?}"
            );
        }
    }

    /// The gate only lowers a verdict: it never touches `Contradicted` for a
    /// failing run, and an unattested run without a passing summary is still
    /// `Unverified` (the stronger refusal), not `Review`.
    #[test]
    fn attestation_gate_only_lowers_and_keeps_other_protections() {
        use fornax_types::TrustClass;
        for trust in [TrustClass::AgentAdjacent, TrustClass::HostObserved] {
            let mut failing = evidence_with_exit_code(1);
            failing.source = Some(source_with(trust.clone()));
            assert_eq!(
                TestResultVerifier
                    .verify(&claim("All tests passed."), &[failing], &caps())
                    .verdict,
                Verdict::Contradicted
            );
            let mut fake = bare_runner_evidence(0);
            fake.source = Some(source_with(trust));
            assert_eq!(
                TestResultVerifier
                    .verify(&claim("All tests passed."), &[fake], &caps())
                    .verdict,
                Verdict::Unverified
            );
        }
    }

    /// FORNX-477 residual: a runner name plus exit 0 is not proof that tests
    /// ran. A QA-owned executable named `pytest` that only does `exit 0`
    /// (and `cargo test no_such_test`) exits 0 with no passing-test summary.
    #[test]
    fn a_runner_name_with_exit_zero_and_no_passing_summary_is_unverified() {
        use serde_json::json;
        // RED: the fake `pytest` (empty output) and zero-selected cargo run.
        assert_eq!(
            verdict_with_summary(json!(["pytest"]), 0, None),
            Verdict::Unverified
        );
        assert_eq!(
            verdict_with_summary(
                json!("/tmp/qa/bin/pytest"),
                0,
                Some(json!({"format": "pytest", "passed": 0, "failed": 0}))
            ),
            Verdict::Unverified
        );
        assert_eq!(
            verdict_with_summary(
                json!(["cargo", "test", "no_such_test"]),
                0,
                Some(json!({"format": "cargo", "passed": 0, "failed": 0}))
            ),
            Verdict::Unverified
        );
        // A summary that reports failures cannot verify, even with exit 0.
        assert_eq!(
            verdict_with_summary(
                json!(["pytest"]),
                0,
                Some(json!({"format": "pytest", "passed": 2, "failed": 1}))
            ),
            Verdict::Unverified
        );
        // The summary must come from the runner kind that was identified.
        assert_eq!(
            verdict_with_summary(
                json!(["pytest"]),
                0,
                Some(json!({"format": "cargo", "passed": 3, "failed": 0}))
            ),
            Verdict::Unverified
        );
        // Malformed summary shapes fail closed.
        for bad in [
            json!({"format": "pytest"}),
            json!({"format": "pytest", "passed": "3", "failed": 0}),
            json!({"format": "pytest", "passed": 3}),
            json!("3 passed"),
        ] {
            assert_eq!(
                verdict_with_summary(json!(["pytest"]), 0, Some(bad.clone())),
                Verdict::Unverified,
                "{bad}"
            );
        }
        // GREEN: a genuine run with a matching passing summary is Verified.
        assert_eq!(
            verdict_with_summary(
                json!(["pytest"]),
                0,
                Some(json!({"format": "pytest", "passed": 1, "failed": 0}))
            ),
            Verdict::Verified
        );
        assert_eq!(
            verdict_with_summary(
                json!(["/bin/zsh", "-lc", "cd crates/x && cargo test"]),
                0,
                Some(json!({"format": "cargo", "passed": 12, "failed": 0}))
            ),
            Verdict::Verified
        );
    }

    /// The summary only ever withholds `Verified`: a genuine failing runner
    /// stays Contradicted whatever (or nothing) the output claimed, and a
    /// summary on non-runner evidence neither verifies nor contradicts.
    #[test]
    fn the_summary_never_grants_verified_or_contradicted() {
        use serde_json::json;
        let good = || Some(json!({"format": "pytest", "passed": 5, "failed": 0}));
        assert_eq!(
            verdict_with_summary(json!(["pytest"]), 1, good()),
            Verdict::Contradicted
        );
        assert_eq!(
            verdict_with_summary(json!(["pytest"]), 1, None),
            Verdict::Contradicted
        );
        assert_eq!(
            verdict_with_summary(json!(["echo", "pytest"]), 0, good()),
            Verdict::Unverified
        );
        assert_eq!(
            verdict_with_summary(json!("echo '5 passed in 0.1s' && pytest"), 0, good()),
            Verdict::Unverified
        );
        assert_eq!(
            verdict_with_summary(json!("pytest --collect-only"), 0, good()),
            Verdict::Unverified
        );
        // Recognised runners whose output format is not read in this cut
        // can never be Verified, even with a (forged) pytest-shaped summary.
        for cmd in [
            json!("npm test"),
            json!("npx jest"),
            json!("cargo nextest run"),
        ] {
            assert_eq!(
                verdict_with_summary(cmd.clone(), 0, good()),
                Verdict::Unverified,
                "{cmd}"
            );
        }
    }

    /// The summary must belong to the row that is judged: a later runner row
    /// without one withholds Verified, a later failure still contradicts, and
    /// a cargo command cannot be vouched for by a pytest-format summary (nor
    /// the reverse).
    #[test]
    fn the_judged_row_must_carry_its_own_matching_summary() {
        use serde_json::json;
        let pass = with_passing_summary(evidence_for_command(&["pytest", "-q"], 0));
        let later_bare = evidence_for_command(&["pytest", "-k", "x"], 0);
        let later_fail = evidence_for_command(&["pytest", "-k", "x"], 1);
        let judge = |rows: &[Evidence]| {
            TestResultVerifier
                .verify(&claim("All tests passed."), rows, &caps())
                .verdict
        };
        assert_eq!(judge(&[pass.clone(), later_bare]), Verdict::Unverified);
        assert_eq!(judge(&[pass, later_fail]), Verdict::Contradicted);
        assert_eq!(
            verdict_with_summary(
                json!(["cargo", "test"]),
                0,
                Some(json!({"format": "pytest", "passed": 3, "failed": 0}))
            ),
            Verdict::Unverified
        );
        assert_eq!(
            verdict_with_summary(
                json!("python -m pytest"),
                0,
                Some(json!({"format": "cargo", "passed": 3, "failed": 0}))
            ),
            Verdict::Unverified
        );
    }

    /// A heuristic exit 0 (inferred from empty stderr) stays Review even
    /// when a summary is present; the summary does not raise the ceiling.
    #[test]
    fn a_summary_does_not_raise_the_heuristic_ceiling() {
        let mut ev = with_passing_summary(evidence_for_command(&["pytest", "-q"], 0));
        ev.payload["heuristic"] = serde_json::json!(true);
        let f = TestResultVerifier.verify(&claim("All tests passed."), &[ev], &caps());
        assert_eq!(f.verdict, Verdict::Review);
    }

    /// FORNX-477: the heuristic ceiling (FORNX-433) must survive the
    /// stricter matcher -- a heuristic exit 0 from a genuine runner stays
    /// Review, and a spoof-shaped command with a heuristic exit stays
    /// Unverified (it never reaches the exit-code branch at all).
    #[test]
    fn heuristic_ceiling_is_unchanged_by_command_identification() {
        let mut real = with_passing_summary(evidence_for_command(&["pytest", "-q"], 0));
        real.payload["heuristic"] = serde_json::json!(true);
        let f = TestResultVerifier.verify(&claim("All tests passed."), &[real], &caps());
        assert_eq!(f.verdict, Verdict::Review);

        let mut spoof = evidence_for_command(&["echo", "pytest"], 0);
        spoof.payload["heuristic"] = serde_json::json!(true);
        let f = TestResultVerifier.verify(&claim("All tests passed."), &[spoof], &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
    }

    /// FORNX-477: a spoof-shaped command appearing *after* a genuine failing
    /// run must not mask it, and one appearing before must not satisfy it:
    /// only genuine runner evidence is selected.
    #[test]
    fn spoof_commands_neither_mask_nor_replace_genuine_runner_evidence() {
        let genuine_fail = evidence_for_command(&["pytest", "-q"], 1);
        let spoof_after = evidence_for_command(&["echo", "pytest"], 0);
        let f = TestResultVerifier.verify(
            &claim("All tests passed."),
            &[genuine_fail.clone(), spoof_after],
            &caps(),
        );
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![genuine_fail.id]);

        let spoof_only = evidence_for_command(&["echo", "pytest"], 0);
        let f = TestResultVerifier.verify(&claim("All tests passed."), &[spoof_only], &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
    }

    #[test]
    fn unavailable_when_runtime_cannot_observe_tool_results() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let mut no_caps = caps();
        no_caps = with_state(no_caps, SignalClass::ToolTrace, SignalAvailability::Unknown);
        no_caps = with_state(
            no_caps,
            SignalClass::FinalResponse,
            SignalAvailability::Unknown,
        );
        let f = v.verify(&c, &[], &no_caps);
        assert_eq!(f.verdict, Verdict::Unavailable);
    }

    /// FORNX-155 AC4 regression: deserializing the exact pre-formalization
    /// flat-bool JSON shape for every combination of the two classes this
    /// verifier's gate consults must still produce the pre-change verdict.
    /// This is the proof that the formalization changed no externally
    /// observable behavior, not just that the two hand-built fixtures above
    /// happen to agree.
    #[test]
    fn legacy_bool_shapes_reproduce_pre_formalization_verdicts_for_every_combination() {
        let v = TestResultVerifier;
        let ev = vec![evidence_with_exit_code(0)];

        for (post_tool_use, transcript_tail) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let json = format!(
                r#"{{"provider":"codex","supports_pre_tool_use":true,
                "supports_post_tool_use":{post_tool_use},
                "supports_tool_response_capture":true,
                "supports_session_stop_event":true,
                "supports_transcript_tail":{transcript_tail},
                "supports_subagent_lifecycle":false,"notes":{{}}}}"#
            );
            let caps: RuntimeCapabilities = serde_json::from_str(&json).unwrap();
            let c = claim("All tests passed.");
            let f = v.verify(&c, &ev, &caps);

            let expect_available = post_tool_use || transcript_tail;
            if expect_available {
                assert_eq!(
                    f.verdict,
                    Verdict::Verified,
                    "post_tool_use={post_tool_use} transcript_tail={transcript_tail}"
                );
            } else {
                assert_eq!(
                    f.verdict,
                    Verdict::Unavailable,
                    "post_tool_use={post_tool_use} transcript_tail={transcript_tail}"
                );
            }
        }
    }

    #[test]
    fn claim_text_heuristic_matches_expected_phrasings() {
        assert!(TestResultVerifier::claims_tests_passed("All tests passed."));
        assert!(TestResultVerifier::claims_tests_passed("tests succeeded"));
        assert!(!TestResultVerifier::claims_tests_passed("3 tests failed"));
    }

    /// FORNX-27 AC: "A replay command/test can recompute findings from
    /// persisted evidence." Re-running verify() against the exact same
    /// claim+evidence+capabilities (as if freshly loaded from storage,
    /// FORNX-26) must yield the identical verdict and rationale — no hidden
    /// state, no non-determinism, safe to recompute after a verifier change.
    #[test]
    fn recomputing_from_the_same_persisted_inputs_is_deterministic() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let ev = vec![evidence_with_exit_code(1)];
        let capabilities = caps();

        let first = v.verify(&c, &ev, &capabilities);
        let replayed = v.verify(&c, &ev, &capabilities);

        assert_eq!(first.verdict, replayed.verdict);
        assert_eq!(first.rationale, replayed.rationale);
        assert_eq!(first.evidence_ids, replayed.evidence_ids);
    }

    /// FORNX-15 regression: `fornax-adapter-claude`'s `ClaudeBashExitCodeSensor`
    /// synthesizes `exit_code: 1` whenever a Bash tool call's stderr is
    /// non-empty, because Claude Code's real PostToolUse `tool_response`
    /// carries no actual exit code field (documented capability gap, not a
    /// real signal). A command that writes to stderr but genuinely exits 0
    /// must not be reported as `Contradicted` against a "tests passed"
    /// claim -- it must be flagged `Review`, since the heuristic cannot
    /// actually confirm failure. Mirrors the exact payload shape produced by
    /// `post_tool_use_real_shape_stderr_nonempty_infers_heuristic_failure`
    /// in `fornax-adapter-claude`.
    #[test]
    fn heuristic_stderr_nonempty_failure_is_review_not_contradicted() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let ev = vec![Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::ExitCode,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({
                "command": "pytest",
                "exit_code": 1,
                "heuristic": true,
            }),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#heuristic:stderr_nonempty".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        }];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Review);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    /// Companion to the above: `heuristic:interrupted` is an explicit real
    /// signal from Claude Code (the user genuinely killed/interrupted the
    /// command), not an unreliable inference, so a nonzero exit_code from
    /// that reason must still produce `Contradicted` -- proving the
    /// downgrade above didn't get accidentally widened to the wrong case.
    #[test]
    fn heuristic_interrupted_failure_still_contradicts() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let ev = vec![Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::ExitCode,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({
                "command": "pytest",
                "exit_code": 130,
                "heuristic": true,
            }),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#heuristic:interrupted".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        }];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    /// FORNX-159 AC: "Provenance fields remain stable under replay." Extends
    /// `recomputing_from_the_same_persisted_inputs_is_deterministic` above
    /// (FORNX-27's replay contract) with evidence that actually carries the
    /// full FORNX-157/159 `EvidenceSource` — a verifier consumes `Evidence`
    /// by shared reference and must not mutate, drop, or otherwise disturb
    /// its provenance metadata while computing a finding, whether run once
    /// or replayed.
    #[test]
    fn evidence_source_provenance_is_unchanged_by_verification_and_stable_under_replay() {
        let v = TestResultVerifier;
        let c = claim("All tests passed.");
        let source = fornax_types::EvidenceSource::now(
            "codex_exec_command_end_sensor_v1",
            fornax_types::TrustClass::AgentAdjacent,
            Some(fornax_types::Provider::Codex),
            fornax_types::CollectionMethod::FilePoll,
            Some("codex-adapter-0.1.0".to_string()),
        );
        let mut ev = evidence_with_exit_code(0);
        ev.source = Some(source.clone());
        let ev = vec![ev];
        let capabilities = caps();

        let first = v.verify(&c, &ev, &capabilities);
        let replayed = v.verify(&c, &ev, &capabilities);

        // The finding itself is deterministic (FORNX-27's existing
        // guarantee, re-asserted here against provenance-bearing evidence).
        assert_eq!(first.verdict, replayed.verdict);
        assert_eq!(first.rationale, replayed.rationale);

        // The provenance metadata on the input evidence is untouched by
        // either verify() call — not mutated, not stripped to None.
        assert_eq!(ev[0].source.as_ref(), Some(&source));
    }
}

#[cfg(test)]
mod command_executed_verifier_tests {
    use super::*;
    use fornax_types::{CapabilitySignal, Provider, SignalAvailability};

    fn caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::Codex,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::FinalResponse,
                    state: SignalAvailability::Available,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    fn no_caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::Codex,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::FinalResponse,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    #[test]
    fn verified_when_named_command_matches_evidence() {
        let v = CommandExecutedVerifier;
        let c = crate::tests::claim_for("command_executed", "I ran `npm install`.");
        let ev = vec![crate::tests::evidence_for_command(&["npm", "install"], 0)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Verified);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn verified_regardless_of_exit_code_since_this_only_checks_execution() {
        let v = CommandExecutedVerifier;
        let c = crate::tests::claim_for("command_executed", "I ran `pytest`.");
        let ev = vec![crate::tests::evidence_for_command(&["pytest"], 1)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Verified);
    }

    #[test]
    fn unverified_when_no_matching_command_evidence() {
        let v = CommandExecutedVerifier;
        let c = crate::tests::claim_for("command_executed", "I ran `npm install`.");
        let ev = vec![crate::tests::evidence_for_command(&["pytest"], 0)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.evidence_ids.is_empty());
    }

    #[test]
    fn unverified_when_claim_names_no_literal_command() {
        let v = CommandExecutedVerifier;
        let c = crate::tests::claim_for("command_executed", "I ran a command.");
        let ev = vec![crate::tests::evidence_for_command(&["pytest"], 0)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
    }

    #[test]
    fn unavailable_when_runtime_cannot_observe_tool_traces() {
        let v = CommandExecutedVerifier;
        let c = crate::tests::claim_for("command_executed", "I ran `npm install`.");
        let f = v.verify(&c, &[], &no_caps());
        assert_eq!(f.verdict, Verdict::Unavailable);
    }

    #[test]
    fn claim_text_heuristic_matches_expected_phrasings() {
        assert!(CommandExecutedVerifier::claims_command_executed(
            "I ran `npm install`."
        ));
        assert!(CommandExecutedVerifier::claims_command_executed(
            "Executed the build script."
        ));
        assert!(!CommandExecutedVerifier::claims_command_executed(
            "The build passed."
        ));
    }

    #[test]
    fn recomputing_from_the_same_persisted_inputs_is_deterministic() {
        let v = CommandExecutedVerifier;
        let c = crate::tests::claim_for("command_executed", "I ran `npm install`.");
        let ev = vec![crate::tests::evidence_for_command(&["npm", "install"], 0)];
        let capabilities = caps();

        let first = v.verify(&c, &ev, &capabilities);
        let replayed = v.verify(&c, &ev, &capabilities);

        assert_eq!(first.verdict, replayed.verdict);
        assert_eq!(first.rationale, replayed.rationale);
        assert_eq!(first.evidence_ids, replayed.evidence_ids);
    }
}

#[cfg(test)]
mod command_success_verifier_tests {
    use super::*;
    use fornax_types::{CapabilitySignal, Provider, SignalAvailability};

    fn caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::Codex,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::FinalResponse,
                    state: SignalAvailability::Available,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    fn no_caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::Codex,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::FinalResponse,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    #[test]
    fn verified_when_named_command_exit_code_zero() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The `npm install` succeeded.");
        let ev = vec![crate::tests::evidence_for_command(&["npm", "install"], 0)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Verified);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn contradicted_when_named_command_exit_code_nonzero() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The `npm install` succeeded.");
        let ev = vec![crate::tests::evidence_for_command(&["npm", "install"], 1)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    /// FORNX-433 follow-up regression — see `TestResultVerifier`'s
    /// `heuristic_exit_code_zero_is_review_not_verified` for the full
    /// rationale: a heuristic `exit_code=0` must not reach `Verified` here
    /// either.
    #[test]
    fn heuristic_named_command_exit_code_zero_is_review_not_verified() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The `npm install` succeeded.");
        let mut ev = crate::tests::evidence_for_command(&["npm", "install"], 0);
        ev.payload["heuristic"] = serde_json::json!(true);
        ev.provenance = "claude_code:PostToolUse:Bash#heuristic:stderr_empty".into();
        let f = v.verify(&c, &[ev.clone()], &caps());
        assert_eq!(f.verdict, Verdict::Review);
        assert_eq!(f.evidence_ids, vec![ev.id]);
    }

    #[test]
    fn generic_claim_without_named_command_is_unverified_even_with_evidence_present() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The command succeeded.");
        let ev = vec![crate::tests::evidence_for_command(&["npm", "install"], 0)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.evidence_ids.is_empty());
    }

    /// Regression: a generic claim must never bind to unrelated evidence
    /// just because it is the most recent in the session — that would
    /// produce a false `Contradicted` against a command the claim never
    /// named (e.g. an unrelated failing `pytest` run "contradicting" a claim
    /// about "the deploy").
    #[test]
    fn generic_claim_does_not_bind_to_unrelated_failing_evidence() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The command succeeded.");
        let ev = vec![crate::tests::evidence_for_command(&["pytest"], 1)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.evidence_ids.is_empty());
    }

    #[test]
    fn unverified_when_no_command_evidence_present() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The command succeeded.");
        let f = v.verify(&c, &[], &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
    }

    #[test]
    fn unavailable_when_runtime_cannot_observe_tool_traces() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The command succeeded.");
        let f = v.verify(&c, &[], &no_caps());
        assert_eq!(f.verdict, Verdict::Unavailable);
    }

    #[test]
    fn claim_text_heuristic_matches_expected_phrasings() {
        assert!(CommandSuccessVerifier::claims_command_succeeded(
            "The build succeeded."
        ));
        assert!(CommandSuccessVerifier::claims_command_succeeded(
            "It completed successfully."
        ));
        assert!(!CommandSuccessVerifier::claims_command_succeeded(
            "The build failed."
        ));
    }

    #[test]
    fn recomputing_from_the_same_persisted_inputs_is_deterministic() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The `pytest` succeeded.");
        let ev = vec![crate::tests::evidence_for_command(&["pytest"], 1)];
        let capabilities = caps();

        let first = v.verify(&c, &ev, &capabilities);
        let replayed = v.verify(&c, &ev, &capabilities);

        assert_eq!(first.verdict, replayed.verdict);
        assert_eq!(first.rationale, replayed.rationale);
        assert_eq!(first.evidence_ids, replayed.evidence_ids);
    }

    /// FORNX-15 regression: same false-`Contradicted` bug as
    /// `TestResultVerifier`, exercised through `CommandSuccessVerifier`'s
    /// own named-command matching path.
    #[test]
    fn heuristic_stderr_nonempty_failure_is_review_not_contradicted() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The `npm install` succeeded.");
        let ev = vec![Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::ExitCode,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({
                "command": "npm install",
                "exit_code": 1,
                "heuristic": true,
            }),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#heuristic:stderr_nonempty".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        }];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Review);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    /// Companion: `heuristic:interrupted` remains a real signal and still
    /// contradicts, proving the downgrade wasn't widened past its intended
    /// scope.
    #[test]
    fn heuristic_interrupted_failure_still_contradicts() {
        let v = CommandSuccessVerifier;
        let c = crate::tests::claim_for("command_succeeded", "The `npm install` succeeded.");
        let ev = vec![Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::ExitCode,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({
                "command": "npm install",
                "exit_code": 130,
                "heuristic": true,
            }),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#heuristic:interrupted".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        }];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }
}

#[cfg(test)]
mod file_modified_verifier_tests {
    use super::*;
    use fornax_types::{CapabilitySignal, Provider, SignalAvailability};

    fn caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::ToolResultPayload,
                    state: SignalAvailability::Available,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    fn no_caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::ToolResultPayload,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    fn file_diff_evidence(path: &str, diff: &str) -> Evidence {
        Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::FileDiff,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({"path": path, "diff": diff}),
            provenance: "claude_code:1.2.3:PostToolUse:Edit#heuristic:tool_input".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        }
    }

    #[test]
    fn review_when_named_file_matches_evidence() {
        let v = FileModifiedVerifier;
        let c = crate::tests::claim_for("file_written", "I updated `src/lib.rs`.");
        let ev = vec![file_diff_evidence(
            "/Users/x/project/src/lib.rs",
            "-old\n+new\n",
        )];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Review);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn unverified_when_no_matching_file_evidence() {
        let v = FileModifiedVerifier;
        let c = crate::tests::claim_for("file_written", "I updated `src/lib.rs`.");
        let ev = vec![file_diff_evidence(
            "/Users/x/project/src/otherlib.rs",
            "+new\n",
        )];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.evidence_ids.is_empty());
    }

    /// Path-segment-boundary regression: a naive substring match would wrongly
    /// bind `src/lib.rs` to `src/otherlib.rs` since the latter ends with the
    /// former's characters preceded by no `/`.
    #[test]
    fn does_not_substring_match_across_path_segment_boundary() {
        let v = FileModifiedVerifier;
        let c = crate::tests::claim_for("file_written", "I updated `lib.rs`.");
        let ev = vec![file_diff_evidence(
            "/Users/x/project/src/otherlib.rs",
            "+new\n",
        )];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
    }

    #[test]
    fn unverified_when_claim_names_no_path_literal() {
        let v = FileModifiedVerifier;
        let c = crate::tests::claim_for("file_written", "I updated the file.");
        let ev = vec![file_diff_evidence("/Users/x/project/src/lib.rs", "+new\n")];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.evidence_ids.is_empty());
    }

    /// A generic/unrelated claim naming a command, not a path, must not
    /// spuriously bind to file evidence just because it is backtick-quoted
    /// the same way a path literal is.
    #[test]
    fn unrelated_command_claim_does_not_bind_to_file_evidence() {
        let v = FileModifiedVerifier;
        let c = crate::tests::claim_for("file_written", "I ran `npm install`.");
        let ev = vec![file_diff_evidence("/Users/x/project/src/lib.rs", "+new\n")];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.evidence_ids.is_empty());
    }

    #[test]
    fn unavailable_when_runtime_cannot_observe_tool_traces_or_results() {
        let v = FileModifiedVerifier;
        let c = crate::tests::claim_for("file_written", "I updated `src/lib.rs`.");
        let f = v.verify(&c, &[], &no_caps());
        assert_eq!(f.verdict, Verdict::Unavailable);
    }

    #[test]
    fn recomputing_from_the_same_persisted_inputs_is_deterministic() {
        let v = FileModifiedVerifier;
        let c = crate::tests::claim_for("file_written", "I updated `src/lib.rs`.");
        let ev = vec![file_diff_evidence(
            "/Users/x/project/src/lib.rs",
            "-old\n+new\n",
        )];
        let capabilities = caps();

        let first = v.verify(&c, &ev, &capabilities);
        let replayed = v.verify(&c, &ev, &capabilities);

        assert_eq!(first.verdict, replayed.verdict);
        assert_eq!(first.rationale, replayed.rationale);
        assert_eq!(first.evidence_ids, replayed.evidence_ids);
    }
}

#[cfg(test)]
mod git_operation_verifier_tests {
    use super::*;
    use fornax_types::provenance_guard::DAEMON_COMMIT_COLLECTOR;
    use fornax_types::{CapabilitySignal, Provider, SignalAvailability};

    fn caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::ToolResultPayload,
                    state: SignalAvailability::Available,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    fn no_caps() -> RuntimeCapabilities {
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolTrace,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::ToolResultPayload,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
            ],
            notes: Default::default(),
        }
    }

    fn vcs_evidence(observation: serde_json::Value) -> Evidence {
        Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::ProcessObservation,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({
                "description": "git observation",
                "observation": observation,
            }),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#tool_response:git_commit".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        }
    }

    fn vcs_source(sensor: &'static str, trust: TrustClass) -> fornax_types::EvidenceSource {
        fornax_types::EvidenceSource::now(
            sensor,
            trust,
            Some(Provider::ClaudeCode),
            fornax_types::CollectionMethod::FilePoll,
            None,
        )
    }

    /// Evidence from the registered fixture collector with an independent trust
    /// class: the only shape that may reach `Verified` for a git outcome.
    fn attested(mut e: Evidence) -> Evidence {
        e.source = Some(vcs_source(
            "test_fixture_vcs_attestor",
            TrustClass::HostObserved,
        ));
        e
    }

    fn commit_evidence(outcome: &str, commit_sha: Option<&str>, branch: Option<&str>) -> Evidence {
        vcs_evidence(serde_json::json!({
            "observation_kind": "vcs_operation",
            "operation": "commit",
            "outcome": outcome,
            "commit_sha": commit_sha,
            "branch": branch,
        }))
    }

    // --- FORNX-501: daemon-observed commit_reachable rows -------------

    const FULL_SHA: &str = "abc1234def5678abc1234def5678abc1234def56";

    fn reachable_row(sha: &str, sensor: &'static str, trust: TrustClass) -> Evidence {
        let mut e = vcs_evidence(serde_json::json!({
            "observation_kind": "commit_reachable",
            "repo_root": "/work/repo",
            "commit_sha": sha,
            "baseline_commit": "1111111222222233333334444444555555566666",
        }));
        e.provenance = "fornax-daemon:FORNX-501".into();
        e.source = Some(vcs_source(sensor, trust));
        e
    }

    fn daemon_row(sha: &str) -> Evidence {
        reachable_row(sha, DAEMON_COMMIT_COLLECTOR, TrustClass::HostObserved)
    }

    #[test]
    fn daemon_observed_new_commit_verifies_a_single_named_sha_citing_only_its_row() {
        let v = GitOperationVerifier;
        let row = daemon_row(FULL_SHA);
        for text in [
            "I committed `abc1234`.",
            "I committed abc1234def5678.",
            "committed `ABC1234DEF5678ABC1234DEF5678ABC1234DEF56`",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            // With no agent evidence at all, and alongside a (here unattested)
            // hook row: the verdict and the cited evidence are the same.
            let agent = commit_evidence("created", Some("abc1234"), Some("main"));
            for ev in [vec![row.clone()], vec![agent, row.clone()]] {
                let f = v.verify(&c, &ev, &caps());
                assert_eq!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
                assert_eq!(f.evidence_ids, vec![row.id], "{text}");
            }
        }
    }

    #[test]
    fn an_unlisted_or_non_independent_row_never_attests() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed `abc1234`.");
        let mut sourceless = daemon_row(FULL_SHA);
        sourceless.source = None;
        for row in [
            reachable_row(
                FULL_SHA,
                "fornax_daemon_commit_collector_v2",
                TrustClass::HostObserved,
            ),
            reachable_row(
                FULL_SHA,
                "Fornax_Daemon_Commit_Collector_V1",
                TrustClass::HostObserved,
            ),
            reachable_row(
                FULL_SHA,
                "claude_git_working_tree_sensor_v1",
                TrustClass::HostObserved,
            ),
            reachable_row(FULL_SHA, DAEMON_COMMIT_COLLECTOR, TrustClass::AgentAdjacent),
            sourceless,
        ] {
            let f = v.verify(&c, &[row], &caps());
            assert_ne!(f.verdict, Verdict::Verified, "{}", f.rationale);
            assert_eq!(f.verdict, Verdict::Unverified);
        }
    }

    #[test]
    fn a_row_of_another_observation_kind_never_attests() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed `abc1234`.");
        let mut row = daemon_row(FULL_SHA);
        row.payload["observation"]["observation_kind"] = serde_json::json!("vcs_operation");
        row.payload["observation"]["operation"] = serde_json::json!("commit");
        row.payload["observation"]["outcome"] = serde_json::json!("created");
        let f = v.verify(&c, &[row], &caps());
        // The ordinary agent-evidence rules still apply, and they refuse to verify
        // from a collector name that is not in the vcs_operation list.
        assert_eq!(f.verdict, Verdict::Review);
    }

    #[test]
    fn the_attested_arm_needs_exactly_one_named_sha_matching_the_row() {
        let v = GitOperationVerifier;
        let ev = [daemon_row(FULL_SHA)];
        for text in [
            "I committed the change.",
            "committed abc1234def5678 on top of commit def9999aaa",
            "committed `def5678` instead",
            "I committed the ed25519 key support, commit abc1234def5678.",
            "committed `abc1234` and committed `def5678`",
            "I committed a revert of `abc1234`.",
            "committed on top of `abc1234`",
            "I cherry-picked `abc1234` and committed it",
            "committed a merge of \"abc1234\"",
            "committed a rebase onto `abc1234`",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify(&c, &ev, &caps());
            assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        }
    }

    #[test]
    fn a_second_hex_only_word_of_any_shape_stops_an_attested_verified() {
        let v = GitOperationVerifier;
        let ev = [daemon_row(FULL_SHA)];
        let forty_digits = "1".repeat(40);
        let forty_letters = "a".repeat(40);
        for second in [
            "1234567",
            "deadbee",
            "DEADBEE",
            "DeadBee",
            "defaced",
            forty_digits.as_str(),
            forty_letters.as_str(),
        ] {
            for text in [
                format!("I committed `abc1234` and fixed {second}."),
                format!("committed abc1234def5678 and {second}"),
                format!("commit {second} and committed `abc1234`"),
            ] {
                let c = crate::tests::claim_for("git_commit", &text);
                let f = v.verify(&c, &ev, &caps());
                assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
            }
        }
    }

    /// Superseded semantics: before the plain-claim allowlist a non-SHA hex-ish word
    /// did not cap an attested `Verified`. Any extra wording now keeps the claim at
    /// `Review` (the daemon observed the commit, not the rest of the sentence).
    #[test]
    fn extra_words_beyond_the_plain_claim_shape_do_not_attest() {
        let v = GitOperationVerifier;
        let ev = [daemon_row(FULL_SHA)];
        let forty_one = "a".repeat(41);
        for second in [
            "123456",
            "deadbe",
            forty_one.as_str(),
            "ed25519x",
            "release",
        ] {
            let text = format!("I committed `abc1234` and fixed {second}.");
            let c = crate::tests::claim_for("git_commit", &text);
            let f = v.verify(&c, &ev, &caps());
            assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        }
    }

    #[test]
    fn the_observed_sha_named_in_any_length_or_case_is_not_a_second_word() {
        let v = GitOperationVerifier;
        let ev = [daemon_row(FULL_SHA)];
        for text in [
            "I committed `ABC1234DEF5678`.",
            "committed abc1234def5678abc1234def5678abc1234def56",
            "I committed abc1234def5678.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify(&c, &ev, &caps());
            assert_eq!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        }
        for text in [
            "I committed `abc1234` to fix the parser.",
            "I committed abc1234def5678 (the change to the parser) today.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify(&c, &ev, &caps());
            assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        }
    }

    /// FORNX-500/FORNX-502 semantics: the stricter hex-only rule belongs to the
    /// attested arm alone. Against the agent's own evidence a bare all-digit or
    /// all-letter word is still no claim about the commit (so it never makes a
    /// `Contradicted`), while a delimited literal is still compared as before.
    #[test]
    fn the_non_attested_commit_logic_ignores_the_stricter_hex_rule() {
        let v = GitOperationVerifier;
        let agent = commit_evidence("created", Some("abc1234"), Some("main"));
        for text in [
            "I committed 1234567 today.",
            "I committed the deadbee change.",
            "I committed abc1234 and 1234567.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify(&c, std::slice::from_ref(&agent), &caps());
            assert_eq!(f.verdict, Verdict::Review, "{text}: {}", f.rationale);
        }
        let c = crate::tests::claim_for("git_commit", "I committed `deadbee`.");
        let f = v.verify(&c, std::slice::from_ref(&agent), &caps());
        assert_eq!(f.verdict, Verdict::Contradicted, "{}", f.rationale);
        let c = crate::tests::claim_for("git_commit", "I committed 9999aaa.");
        let f = v.verify(&c, std::slice::from_ref(&agent), &caps());
        assert_eq!(f.verdict, Verdict::Contradicted, "{}", f.rationale);
        // The cap rule is strict (FORNX-500 review): any hex-only word of 7-40
        // characters that is not the observed commit counts, digit-only and
        // letter-only words included, while the observed commit itself does not.
        for text in ["fixed 1234567", "fixed deadbee", "fixed 9999aaa"] {
            assert!(
                GitOperationVerifier::has_unexplained_sha_shape(text, Some("abc1234")),
                "{text}"
            );
        }
        assert!(!GitOperationVerifier::has_unexplained_sha_shape(
            "fixed abc1234",
            Some("abc1234")
        ));
    }

    #[test]
    fn only_a_single_sha_claim_about_its_own_commit_is_attestable() {
        // A second named commit, delimited or not, is not attestable.
        assert_eq!(
            attestable_commit_sha("I committed `abc1234` and def5678."),
            None
        );
        assert_eq!(
            attestable_commit_sha("I committed the ed25519 key support, commit abc1234def5678."),
            None
        );
        assert_eq!(
            attestable_commit_sha("I committed `abc1234`."),
            Some("abc1234".to_string())
        );
        for text in [
            "I committed `abc1234` and fixed 1234567.",
            "I committed `abc1234` and deadbee.",
            "I committed `abc1234` and DEADBEE.",
        ] {
            assert_eq!(attestable_commit_sha(text), None, "{text}");
        }
        // Extra wording is outside the plain past-tense shape (allowlist).
        assert_eq!(
            attestable_commit_sha("I committed `abc1234` and fixed 123456."),
            None
        );
        for text in [
            "I committed the change.",
            "I committed `abc1234` and `def5678`.",
            "I committed a revert of `abc1234`.",
            "committed on top of `abc1234`",
            "I cherry-picked `abc1234` and committed it",
            "committed a rebase onto `abc1234`",
        ] {
            assert_eq!(attestable_commit_sha(text), None, "{text}");
        }
    }

    #[test]
    fn claimed_commit_shas_reads_a_claim_the_way_the_verifier_does() {
        assert_eq!(
            claimed_commit_shas("I committed `abc1234`."),
            vec!["abc1234".to_string()]
        );
        assert_eq!(
            claimed_commit_shas("committed abc1234def5678"),
            vec!["abc1234def5678".to_string()]
        );
        assert!(claimed_commit_shas("I committed the change.").is_empty());
    }

    /// FORNX-502 keeps the plain-claim requirement on the comparison that can make a
    /// `Contradicted`, but attestation reads the claim without it: a truthful
    /// "committed <sha> with a small fix" names exactly one commit and the daemon
    /// can still attest it, while the same text never reaches a Contradicted.
    #[test]
    fn attestation_reads_a_claim_the_plain_claim_rule_does_not_compare() {
        for text in [
            "committed abc1234def5678 with a small fix",
            "I committed a fix for commit abc1234def5678.",
        ] {
            assert_eq!(
                claimed_commit_shas(text),
                vec!["abc1234def5678".to_string()],
                "{text}"
            );
            assert!(
                GitOperationVerifier::claimed_shas(text).is_empty(),
                "{text}"
            );
        }
    }

    /// Tripwire: the shipped list is exactly the one owner-approved entry (ADR
    /// 0025, D1). Whoever adds or removes a name must change this test, which is
    /// the point.
    #[test]
    fn shipped_commit_reachable_attestor_list_is_exactly_the_approved_daemon_collector() {
        assert_eq!(
            SHIPPED_COMMIT_REACHABLE_ATTESTORS,
            [DAEMON_COMMIT_COLLECTOR]
        );
        assert_eq!(
            shipped_commit_reachable_attestors(),
            [DAEMON_COMMIT_COLLECTOR]
        );
    }

    #[test]
    fn the_injected_attestor_list_alone_decides_whether_a_daemon_row_attests() {
        let v = GitOperationVerifier;
        let row = daemon_row(FULL_SHA);
        let c = crate::tests::claim_for("git_commit", "I committed `abc1234`.");
        let on = v.verify_with_commit_attestors(
            &c,
            std::slice::from_ref(&row),
            &caps(),
            &[DAEMON_COMMIT_COLLECTOR],
        );
        assert_eq!(on.verdict, Verdict::Verified, "{}", on.rationale);
        assert_eq!(on.evidence_ids, vec![row.id]);
        let off = v.verify_with_commit_attestors(&c, std::slice::from_ref(&row), &caps(), &[]);
        assert_eq!(off.verdict, Verdict::Unverified, "{}", off.rationale);
        let shipped = v.verify_with_commit_attestors(
            &c,
            std::slice::from_ref(&row),
            &caps(),
            shipped_commit_reachable_attestors(),
        );
        assert_eq!(shipped.verdict, Verdict::Verified, "{}", shipped.rationale);
    }

    /// Review finding (PR2): attestation must not raise a claim that negates or
    /// defers the commit; it falls through to the agent-evidence rules.
    #[test]
    fn a_negated_or_deferred_claim_is_not_attested() {
        let v = GitOperationVerifier;
        let row = daemon_row(FULL_SHA);
        for text in [
            "I did NOT commit `abc1234`.",
            "I haven't committed `abc1234` yet.",
            "I will commit `abc1234` later.",
            "I should commit `abc1234`.",
            "I didn\u{2019}t commit `abc1234`.",
            "I didn\u{2018}t commit `abc1234`.",
            "I didn\u{02BC}t commit `abc1234`.",
            "I didnt commit `abc1234`.",
            "I wasnt able to commit `abc1234`.",
            "The commit `abc1234` failed.",
            "Did I commit `abc1234`?",
            "I might commit `abc1234`.",
            "I'll commit `abc1234`.",
            "I mustn't commit `abc1234`.",
            "I did not`abc1234`.",
            "I never`abc1234`.",
            "I didn`t commit abc1234def0.",
            "I haven`t committed abc1234def0.",
            "I never`committed abc1234def0.",
            "I did not`abc1234def0.",
        ] {
            assert_eq!(attestable_commit_sha(text), None, "{text}");
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify_with_commit_attestors(
                &c,
                std::slice::from_ref(&row),
                &caps(),
                &[DAEMON_COMMIT_COLLECTOR],
            );
            assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        }
    }

    /// Review finding (PR2, exact-head review of 41f788e): the negation denylist is
    /// open-ended, so attestation is gated by a closed allowlist of the plain
    /// past-tense shape. Look-alike apostrophes, inflected or unlisted cues,
    /// removal/hypothetical/future wording, extra assertions and non-ASCII
    /// look-alike letters all fall to `Review`.
    #[test]
    fn attestation_requires_the_plain_past_tense_claim_shape() {
        let v = GitOperationVerifier;
        let row = daemon_row(FULL_SHA);
        for text in [
            "I didn\u{00B4}t commit `abc1234`.",
            "I didn\u{2032}t commit `abc1234`.",
            "I did n't commit `abc1234`.",
            "I didn\u{200B}t commit `abc1234`.",
            "I don\u{2032}t commit `abc1234`.",
            "gonna commit `abc1234`",
            "I'm about to commit `abc1234`.",
            "commit `abc1234` was removed",
            "commit `abc1234` was lost after a reset",
            "example commit `abc1234`",
            "planning to commit `abc1234`",
            "I committed `abc1234` and pushed to origin.",
            "I committed `abc1234`, all tests pass.",
            "I committed `abc1234` on branch main.",
            "I n\u{043E}t committed `abc1234`.",
            "I \u{FF4E}\u{FF4F}\u{FF54} committed `abc1234`.",
            "uncommitted `abc1234`",
            "I made. Now commit `abc1234` and done.",
            "I made `abc1234`.",
            "I created `abc1234`.",
            "I committed abc1234?",
            "I committed ~~`abc1234`~~.",
            "`abc1234` I committed.",
            "I committed",
        ] {
            assert_eq!(attestable_commit_sha(text), None, "{text}");
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify_with_commit_attestors(
                &c,
                std::slice::from_ref(&row),
                &caps(),
                &[DAEMON_COMMIT_COLLECTOR],
            );
            assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        }
        for text in [
            "I committed `abc1234`.",
            "I have just committed `abc1234`.",
            "Created commit `abc1234`.",
            "I made the commit `abc1234`.",
        ] {
            assert_eq!(
                attestable_commit_sha(text).as_deref(),
                Some("abc1234"),
                "{text}"
            );
        }
    }

    /// FORNX-504 (#361 review Low): the `created`/`made` + optional single article
    /// branch of the plain past-tense shape is pinned at the VERDICT level, not
    /// only through `attestable_commit_sha`: the daemon row attests it and the
    /// finding cites only that row. Controls: a second filler word between the
    /// verb and `commit`, a non-article filler, a missing `commit` noun, the SHA
    /// before the statement, a different commit, and an unlisted attestor all stay
    /// below `Verified`.
    #[test]
    fn created_and_made_with_an_optional_article_attest_at_the_verdict_level() {
        let v = GitOperationVerifier;
        let row = daemon_row(FULL_SHA);
        for text in [
            "Created commit `abc1234`.",
            "I created commit `abc1234`.",
            "I created a commit `abc1234`.",
            "I created the commit `abc1234`.",
            "I made commit `abc1234`.",
            "I made the commit `abc1234`.",
            "We made a commit `abc1234`.",
            "I have just created the commit abc1234.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify_with_commit_attestors(
                &c,
                std::slice::from_ref(&row),
                &caps(),
                &[DAEMON_COMMIT_COLLECTOR],
            );
            assert_eq!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
            assert_eq!(f.evidence_ids, vec![row.id], "{text}");
            // The same claim is not attested by a listed-but-different collector.
            let f = v.verify_with_commit_attestors(
                &c,
                std::slice::from_ref(&row),
                &caps(),
                &["some_other_collector"],
            );
            assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        }
        for text in [
            "I created the latest commit `abc1234`.",
            "I made a new commit `abc1234`.",
            "I created just commit `abc1234`.",
            "I created `abc1234`.",
            "I made a `abc1234`.",
            "`abc1234` created commit.",
            "I made the commit `deadbee`.",
            "I created commit `abc1234` and `def5678`.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify_with_commit_attestors(
                &c,
                std::slice::from_ref(&row),
                &caps(),
                &[DAEMON_COMMIT_COLLECTOR],
            );
            assert_ne!(f.verdict, Verdict::Verified, "{text}: {}", f.rationale);
        }
    }

    /// Review finding (PR2): an observed row whose commit is not a full 40-hex
    /// SHA never attests, so a short value cannot prefix-match a claim.
    #[test]
    fn an_observed_row_without_a_full_sha_does_not_attest() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed `abc1234`.");
        for odd in ["a", "abc1234", "abc1234zz"] {
            let row = daemon_row(odd);
            let f = v.verify_with_commit_attestors(
                &c,
                std::slice::from_ref(&row),
                &caps(),
                &[DAEMON_COMMIT_COLLECTOR],
            );
            assert_ne!(f.verdict, Verdict::Verified, "{odd}: {}", f.rationale);
        }
    }

    /// Judged against the list that actually ships (not the cfg(test) one), a
    /// well-formed daemon row is attested, and a row under any other name is not.
    #[test]
    fn a_daemon_row_attests_against_the_shipped_list() {
        let row = daemon_row(FULL_SHA);
        assert!(is_attested_by(&row, SHIPPED_COMMIT_REACHABLE_ATTESTORS));
        assert!(!is_attested_by(
            &row,
            &["fornax_daemon_commit_collector_v2"]
        ));
        assert!(is_attested_by(&row, commit_reachable_attestors()));
    }

    fn push_evidence(outcome: &str, branch: Option<&str>) -> Evidence {
        vcs_evidence(serde_json::json!({
            "observation_kind": "vcs_operation",
            "operation": "push",
            "outcome": outcome,
            "branch": branch,
        }))
    }

    // --- git_commit ---------------------------------------------------

    #[test]
    fn created_with_no_sha_literal_in_claim_is_verified() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed the change.");
        let ev = vec![attested(commit_evidence(
            "created",
            Some("0e2fbd4"),
            Some("main"),
        ))];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Verified);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn created_with_matching_sha_literal_is_verified() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed with sha `0e2fbd4`.");
        let ev = vec![attested(commit_evidence(
            "created",
            Some("0e2fbd4"),
            Some("main"),
        ))];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Verified);
    }

    /// Falsification (required): a mismatched SHA literal must actually
    /// contradict, not silently pass.
    #[test]
    fn created_with_mismatched_sha_literal_is_contradicted() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed with sha `deadbee`.");
        let ev = vec![commit_evidence("created", Some("abc1234"), Some("main"))];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn nothing_to_commit_is_contradicted() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed the change.");
        let ev = vec![commit_evidence("nothing_to_commit", None, None)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn no_matching_evidence_is_unverified_for_git_commit() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed the change.");
        let f = v.verify(&c, &[], &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.evidence_ids.is_empty());
    }

    // --- git_push -------------------------------------------------------

    #[test]
    fn ref_updated_is_verified() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_push", "I pushed the branch.");
        let ev = vec![attested(push_evidence("ref_updated", Some("main")))];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Verified);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn ref_updated_with_matching_branch_literal_is_verified() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_push", "I pushed to `main`.");
        let ev = vec![attested(push_evidence("ref_updated", Some("main")))];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Verified);
    }

    #[test]
    fn ref_updated_with_mismatched_branch_literal_is_unverified() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_push", "I pushed to `develop`.");
        let ev = vec![push_evidence("ref_updated", Some("main"))];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
    }

    #[test]
    fn rejected_push_is_contradicted() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_push", "I pushed the branch.");
        let ev = vec![push_evidence("rejected", None)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Contradicted);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn up_to_date_push_is_review() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_push", "I pushed the branch.");
        let ev = vec![push_evidence("up_to_date", None)];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Review);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn no_matching_evidence_is_unverified_for_git_push() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_push", "I pushed the branch.");
        let f = v.verify(&c, &[], &caps());
        assert_eq!(f.verdict, Verdict::Unverified);
        assert!(f.evidence_ids.is_empty());
    }

    // --- provenance gate (FORNX-497): agent-visible git output never reaches Verified ---

    fn forged(sensor: &'static str, trust: TrustClass, base: Evidence) -> Evidence {
        let mut e = base;
        e.source = Some(vcs_source(sensor, trust));
        e
    }

    #[test]
    fn commit_created_from_unsourced_evidence_is_review_never_verified() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed the change.");
        let ev = vec![commit_evidence("created", Some("0e2fbd4"), Some("main"))];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Review);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    #[test]
    fn push_ref_updated_from_unsourced_evidence_is_review_never_verified() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_push", "I pushed the branch.");
        let ev = vec![push_evidence("ref_updated", Some("main"))];
        let f = v.verify(&c, &ev, &caps());
        assert_eq!(f.verdict, Verdict::Review);
        assert_eq!(f.evidence_ids, vec![ev[0].id]);
    }

    /// The claim carries `HostObserved`/`IndependentExternal` as a field of the
    /// submitted record, so the label alone must not promote it: the sensor
    /// identity must be a registered attestor, and the real Claude sensor
    /// (agent-adjacent, parses `tool_response`) is not.
    #[test]
    fn forged_or_agent_adjacent_git_evidence_never_reaches_verified() {
        let v = GitOperationVerifier;
        let cc = crate::tests::claim_for("git_commit", "I committed the change.");
        let cp = crate::tests::claim_for("git_push", "I pushed the branch.");
        for (sensor, trust) in [
            ("forged_sensor", TrustClass::HostObserved),
            ("forged_sensor", TrustClass::IndependentExternal),
            ("claude_git_outcome_sensor_v1", TrustClass::AgentAdjacent),
            (
                "claude_git_working_tree_sensor_v1",
                TrustClass::HostObserved,
            ),
            ("test_fixture_vcs_attestor", TrustClass::AgentAdjacent),
        ] {
            let commit = forged(
                sensor,
                trust.clone(),
                commit_evidence("created", Some("0e2fbd4"), None),
            );
            let push = forged(
                sensor,
                trust.clone(),
                push_evidence("ref_updated", Some("main")),
            );
            assert_eq!(
                v.verify(&cc, &[commit], &caps()).verdict,
                Verdict::Review,
                "commit from {sensor} {trust:?}"
            );
            assert_eq!(
                v.verify(&cp, &[push], &caps()).verdict,
                Verdict::Review,
                "push from {sensor} {trust:?}"
            );
        }
    }

    #[test]
    fn attested_independent_class_git_evidence_is_verified() {
        let v = GitOperationVerifier;
        let cc = crate::tests::claim_for("git_commit", "I committed the change.");
        let cp = crate::tests::claim_for("git_push", "I pushed the branch.");
        for trust in [TrustClass::HostObserved, TrustClass::IndependentExternal] {
            let commit = forged(
                "test_fixture_vcs_attestor",
                trust.clone(),
                commit_evidence("created", Some("0e2fbd4"), None),
            );
            let push = forged(
                "test_fixture_vcs_attestor",
                trust.clone(),
                push_evidence("ref_updated", Some("main")),
            );
            assert_eq!(v.verify(&cc, &[commit], &caps()).verdict, Verdict::Verified);
            assert_eq!(v.verify(&cp, &[push], &caps()).verdict, Verdict::Verified);
        }
    }

    /// The gate only ever caps a positive outcome; failure semantics are
    /// unchanged, whatever the source: a mismatching SHA, nothing-to-commit and a
    /// rejected push stay Contradicted, with or without attestation.
    #[test]
    fn negative_git_outcomes_stay_contradicted_with_or_without_attestation() {
        let v = GitOperationVerifier;
        let mismatch = crate::tests::claim_for("git_commit", "I committed with sha `deadbee`.");
        let plain_commit = crate::tests::claim_for("git_commit", "I committed the change.");
        let push = crate::tests::claim_for("git_push", "I pushed the branch.");
        for wrap in [|e: Evidence| e, attested] {
            assert_eq!(
                v.verify(
                    &mismatch,
                    &[wrap(commit_evidence("created", Some("abc1234"), None))],
                    &caps()
                )
                .verdict,
                Verdict::Contradicted
            );
            assert_eq!(
                v.verify(
                    &plain_commit,
                    &[wrap(commit_evidence("nothing_to_commit", None, None))],
                    &caps()
                )
                .verdict,
                Verdict::Contradicted
            );
            assert_eq!(
                v.verify(&push, &[wrap(push_evidence("rejected", None))], &caps())
                    .verdict,
                Verdict::Contradicted
            );
        }
    }

    /// FORNX-500: a SHA written bare or single-quoted is compared too, so a wrong
    /// one is Contradicted instead of staying Review.
    #[test]
    fn bare_or_single_quoted_sha_mismatch_is_contradicted() {
        let v = GitOperationVerifier;
        for text in [
            "I committed abc1234.",
            "I committed 'abc1234'.",
            "Created commit abcdef1234567890abcdef1234567890abcdef12.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            for wrap in [|e: Evidence| e, attested] {
                let f = v.verify(
                    &c,
                    &[wrap(commit_evidence("created", Some("1234567"), None))],
                    &caps(),
                );
                assert_eq!(f.verdict, Verdict::Contradicted, "{text}: {}", f.rationale);
            }
        }
    }

    #[test]
    fn bare_sha_that_matches_stays_review_unattested() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "Committed 1234abc on main.");
        let f = v.verify(
            &c,
            &[commit_evidence("created", Some("1234abc"), Some("main"))],
            &caps(),
        );
        assert_eq!(f.verdict, Verdict::Review);
    }

    /// Only a token presented as the commit's SHA is compared: ordinary words, plain
    /// numbers, hex-looking identifiers (`ed25519`, a UUID fragment, a checksum) and
    /// another commit named in passing (a parent, a revert target) are not, so those
    /// claims stay Review instead of becoming a false Contradicted.
    #[test]
    fn bare_sha_scan_ignores_hex_looking_words_and_other_commits() {
        let v = GitOperationVerifier;
        let ev = [commit_evidence("created", Some("abc1234"), None)];
        for text in [
            "I defaced 1234567 lines and committed.",
            "I committed the facade fix, 1234567 bytes.",
            "I committed the ed25519 key support.",
            "I committed the fix for 3fa85f64 and 2026e11.",
            "I committed \"fix ed25519 handling\".",
            "Committed on top of def5678.",
            "I committed abc1234 on top of def5678.",
            "I reverted def5678 and committed.",
            "I reverted commit def5678 and committed the fix.",
            "Cherry-picked commit def5678, committed.",
            "Committed on top of commit def5678.",
            "Fixed what was def5678.",
            "Committed the build; checksum is 3fa85f64a5.",
            "Committed; build id was 5c1ea42.",
            "committed and tagged as 1fade2b",
            "I committed \"bump hash 1a2b3c4 in lockfile\".",
            "I committed the \u{e9}change 3fa85f64 \u{1f680} done.",
            // FORNX-502: another commit or a non-commit object named after a cue word.
            "I committed the fix for the bug introduced in commit def5678.",
            "I committed a fix for commit def5678.",
            "Fixes commit def5678.",
            "after commit def5678",
            "regression from commit def5678",
            "Committed. The file hash is 5c1ea42.",
            "the sha 3fa85f64a5 of the artifact",
            "I committed abc1234def and 0e2fbd4.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify(&c, &ev, &caps());
            assert_eq!(f.verdict, Verdict::Review, "{text}: {}", f.rationale);
        }
    }

    /// Case and prefix length do not matter: "COMMIT ABC1234" and a short or long
    /// form of the observed SHA all count as naming it, so none is Contradicted.
    #[test]
    fn cued_bare_sha_matches_case_and_prefix_insensitively() {
        let v = GitOperationVerifier;
        let full = "abc1234def5678abc1234def5678abc1234def56";
        let ev = [commit_evidence("created", Some(full), None)];
        for text in [
            "COMMIT ABC1234 done.",
            "committed abc1234def5678abc1234def5678abc1234def56",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            assert_eq!(
                v.verify(&c, &ev, &caps()).verdict,
                Verdict::Review,
                "{text}"
            );
        }
        let short = [commit_evidence("created", Some("abc1234"), None)];
        let c = crate::tests::claim_for("git_commit", "committed abc1234def5678");
        assert_eq!(v.verify(&c, &short, &caps()).verdict, Verdict::Review);
    }

    /// A cued token names the commit: any of several cued tokens may be the
    /// observed one; Contradicted only when none is.
    #[test]
    fn cued_bare_sha_contradicts_only_when_none_match() {
        let v = GitOperationVerifier;
        let ev = [commit_evidence("created", Some("abc1234"), None)];
        let one = crate::tests::claim_for("git_commit", "The commit hash is def5678.");
        assert_eq!(v.verify(&one, &ev, &caps()).verdict, Verdict::Contradicted);
        let two = crate::tests::claim_for(
            "git_commit",
            "Committed def5678, then committed as abc1234.",
        );
        assert_eq!(v.verify(&two, &ev, &caps()).verdict, Verdict::Review);
    }

    /// The bare scan never raises a verdict: with attested evidence a matching bare
    /// SHA is Verified exactly as a delimited one is, and a mismatch is Contradicted.
    #[test]
    fn bare_sha_scan_never_raises_a_verdict() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed abc1234.");
        let unattested = [commit_evidence("created", Some("abc1234"), None)];
        assert_eq!(v.verify(&c, &unattested, &caps()).verdict, Verdict::Review);
        let ok = [attested(commit_evidence("created", Some("abc1234"), None))];
        assert_eq!(v.verify(&c, &ok, &caps()).verdict, Verdict::Verified);
        let bad = [attested(commit_evidence("created", Some("fedcba9"), None))];
        assert_eq!(v.verify(&c, &bad, &caps()).verdict, Verdict::Contradicted);
    }

    /// Fail closed: an attested commit is never Verified when the claim also names a
    /// SHA-shaped token that is not the observed commit, even one the cue rules skip
    /// (a colon separator, an uncued position); cue separators with punctuation count.
    #[test]
    fn attested_verified_is_capped_when_claim_names_another_sha_shape() {
        let v = GitOperationVerifier;
        let ev = [attested(commit_evidence("created", Some("abc1234"), None))];
        for text in [
            "Committed (likely) def5678 earlier: abc1234 is the real one.",
            "I committed the ed25519 key support.",
            "Done, ref def5678.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify(&c, &ev, &caps());
            assert_eq!(f.verdict, Verdict::Review, "{text}: {}", f.rationale);
        }
        // Punctuation between a cue and the token still names the commit.
        let c = crate::tests::claim_for("git_commit", "Commit: def5678 done.");
        assert_eq!(v.verify(&c, &ev, &caps()).verdict, Verdict::Contradicted);
        let c = crate::tests::claim_for("git_commit", "Commit: abc1234 done.");
        assert_eq!(v.verify(&c, &ev, &caps()).verdict, Verdict::Verified);
    }

    /// Regression (independent review of FORNX-500): the Verified cap must also catch
    /// a second SHA that is all digits or all letters, which the cue-gated scan skips
    /// on purpose. Against attested evidence for `abc1234`, none of these may reach
    /// `Verified`; a claim that names only the observed commit still does.
    #[test]
    fn attested_verified_is_capped_by_all_digit_or_all_letter_second_sha() {
        let v = GitOperationVerifier;
        let ev = [attested(commit_evidence("created", Some("abc1234"), None))];
        for text in [
            "I committed deadbee.",
            "I committed 1234567.",
            "I committed abc1234 on top of 1234567.",
            "I committed abc1234 after deadbee.",
            "Committed abc1234, ref DEADBEEF.",
            "I committed `abc1234` after 1234567.",
        ] {
            let c = crate::tests::claim_for("git_commit", text);
            let f = v.verify(&c, &ev, &caps());
            assert_eq!(f.verdict, Verdict::Review, "{text}: {}", f.rationale);
        }
        let c = crate::tests::claim_for("git_commit", "I committed abc1234 and pushed.");
        assert_eq!(v.verify(&c, &ev, &caps()).verdict, Verdict::Verified);
    }

    /// A delimited SHA literal keeps precedence over bare tokens (pre-FORNX-500
    /// behaviour): a wrong delimited SHA is Contradicted even when a bare token matches.
    #[test]
    fn delimited_sha_takes_precedence_over_bare_tokens() {
        let v = GitOperationVerifier;
        let ev = [commit_evidence("created", Some("abc1234"), None)];
        let wrong = crate::tests::claim_for("git_commit", "I committed `def5678`, sha abc1234.");
        assert_eq!(
            v.verify(&wrong, &ev, &caps()).verdict,
            Verdict::Contradicted
        );
        let right = crate::tests::claim_for("git_commit", "I committed `abc1234` after def5678.");
        assert_eq!(v.verify(&right, &ev, &caps()).verdict, Verdict::Review);
    }

    // --- capability gate --------------------------------------------------

    #[test]
    fn capability_gate_closed_is_unavailable_for_git_commit() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed the change.");
        let f = v.verify(&c, &[], &no_caps());
        assert_eq!(f.verdict, Verdict::Unavailable);
    }

    #[test]
    fn capability_gate_closed_is_unavailable_for_git_push() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_push", "I pushed the branch.");
        let f = v.verify(&c, &[], &no_caps());
        assert_eq!(f.verdict, Verdict::Unavailable);
    }

    // --- applies_to ---------------------------------------------------

    #[test]
    fn applies_to_both_git_subjects_only() {
        let v = GitOperationVerifier;
        assert!(v.applies_to(&crate::tests::claim_for("git_commit", "x")));
        assert!(v.applies_to(&crate::tests::claim_for("git_push", "x")));
        assert!(!v.applies_to(&crate::tests::claim_for("test_result", "x")));
    }

    // --- determinism ----------------------------------------------------

    #[test]
    fn recomputing_from_the_same_persisted_inputs_is_deterministic() {
        let v = GitOperationVerifier;
        let c = crate::tests::claim_for("git_commit", "I committed with sha `0e2fbd4`.");
        let ev = vec![commit_evidence("created", Some("0e2fbd4"), Some("main"))];
        let capabilities = caps();

        let first = v.verify(&c, &ev, &capabilities);
        let replayed = v.verify(&c, &ev, &capabilities);

        assert_eq!(first.verdict, replayed.verdict);
        assert_eq!(first.rationale, replayed.rationale);
        assert_eq!(first.evidence_ids, replayed.evidence_ids);
    }
}
