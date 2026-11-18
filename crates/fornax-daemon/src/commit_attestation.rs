//! FORNX-501 PR2: the daemon's own attestation of a `git_commit` claim.
//!
//! The daemon, not the agent or a hook, reads the operator-configured
//! repository in-process (`gix`) and records a `commit_reachable` observation
//! under the reserved collector name when a claim names one commit that is
//! reachable from `HEAD` and new since the session announced itself. The
//! verifier turns that row into `Verified` only if a shipped attestor list
//! names the collector (`fornax_verify::shipped_commit_reachable_attestors`,
//! empty until the founder approves it).
//!
//! Off unless BOTH hold: at least one root is configured under
//! `[commit_attestation] roots` in `$FORNAX_HOME/config.toml` (empty by
//! default), and the attestor list is non-empty. With either missing every
//! method here is a no-op, so a build that ships the wiring but not the list
//! behaves exactly as before.
//!
//! State is in memory by design, so a restart can only lose attestations:
//! - `baselines`: per session and root, `HEAD` when the session's first
//!   `Capabilities` announcement arrived (first writer wins). No baseline, no
//!   attestation: the claim stays `Review`.
//! - `emitted`: `(session, full sha)` to the row the daemon emitted for it.
//!   A commit is attested once; a later claim about the same commit with a
//!   different anchor re-reads that row and the consumption replay guard
//!   downgrades it. `emitted` is also the allow-list the read path uses to
//!   strip reserved-name rows, so a row from an earlier process or one
//!   planted in the store is never trusted.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use fornax_acquire::{AcquisitionBudget, AcquisitionOutcome};
use fornax_types::{Claim, Evidence};
use uuid::Uuid;

/// `[commit_attestation]` table of `$FORNAX_HOME/config.toml`.
const CONFIG_FILE: &str = "config.toml";

#[derive(Default)]
struct Inner {
    /// session id to `(root, HEAD at the first announcement)`; `None` is a
    /// repository with no commits yet (every later commit is new).
    baselines: HashMap<String, Vec<(PathBuf, Option<String>)>>,
    /// `(session id, full sha)` to the emitted row's id.
    emitted: HashMap<(String, String), Uuid>,
}

pub(crate) struct CommitAttestation {
    roots: Vec<PathBuf>,
    attestors: &'static [&'static str],
    budget: AcquisitionBudget,
    inner: tokio::sync::Mutex<Inner>,
}

impl CommitAttestation {
    /// Never active: no roots, no attestors.
    pub(crate) fn disabled() -> Self {
        Self::new(Vec::new(), &[])
    }

    pub(crate) fn new(roots: Vec<PathBuf>, attestors: &'static [&'static str]) -> Self {
        Self {
            roots,
            attestors,
            budget: AcquisitionBudget::default(),
            inner: tokio::sync::Mutex::new(Inner::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_budget(mut self, budget: AcquisitionBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Reads the configured roots; a missing file or table is "no roots", a
    /// malformed one is an error the caller logs and treats as no roots.
    pub(crate) fn load(home: &Path, attestors: &'static [&'static str]) -> Result<Self, String> {
        let path = home.join(CONFIG_FILE);
        let contents = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::new(Vec::new(), attestors))
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self::new(parse_roots(&contents, &path)?, attestors))
    }

    /// The list handed to the git verifier.
    pub(crate) fn attestors(&self) -> &'static [&'static str] {
        self.attestors
    }

    pub(crate) fn is_active(&self) -> bool {
        !self.roots.is_empty() && !self.attestors.is_empty()
    }

    /// Record `HEAD` of every configured root as this session's baseline, once.
    /// A root that cannot be read exactly (not a plain checkout, unreadable
    /// `HEAD`) gets no baseline and is never attested for this session.
    pub(crate) async fn record_baseline(&self, session_id: &str) {
        if !self.is_active() {
            return;
        }
        let mut inner = self.inner.lock().await;
        if inner.baselines.contains_key(session_id) {
            return;
        }
        let mut recorded = Vec::new();
        for root in &self.roots {
            let probe_root = root.clone();
            match tokio::task::spawn_blocking(move || fornax_vcs::head_commit_exact(&probe_root))
                .await
            {
                Ok(Ok(head)) => recorded.push((root.clone(), head)),
                Ok(Err(e)) => tracing::warn!(
                    root = %root.display(),
                    error = %e,
                    "no commit baseline recorded for this root; its commits will not be attested"
                ),
                Err(e) => tracing::warn!(error = %e, "baseline read task failed"),
            }
        }
        inner.baselines.insert(session_id.to_string(), recorded);
    }

    /// Ids of the reserved-collector rows this process emitted for `session_id`:
    /// the only ones the verdict path may keep.
    pub(crate) async fn emitted_ids(&self, session_id: &str) -> HashSet<Uuid> {
        self.inner
            .lock()
            .await
            .emitted
            .iter()
            .filter(|((s, _), _)| s == session_id)
            .map(|(_, id)| *id)
            .collect()
    }

    /// If `claim` names exactly one commit that a configured root shows as new
    /// since the session's baseline, return the daemon's row for it (not yet
    /// persisted). `None` when inactive, when no single commit is named, when no
    /// baseline exists, when the commit was already attested (the existing row
    /// is re-read, so the replay guard keys on it), or when nothing resolves.
    pub(crate) async fn attest(&self, claim: &Claim) -> Option<Evidence> {
        if !self.is_active() || claim.subject != "git_commit" {
            return None;
        }
        let shas = fornax_verify::claimed_commit_shas(&claim.text);
        let [claimed] = shas.as_slice() else {
            return None;
        };
        let claimed = claimed.to_ascii_lowercase();
        let mut inner = self.inner.lock().await;
        let baselines = inner.baselines.get(&claim.session_id)?.clone();
        if inner
            .emitted
            .keys()
            .any(|(s, sha)| s == &claim.session_id && sha.starts_with(&claimed))
        {
            return None;
        }
        for (root, baseline) in baselines {
            let outcome = {
                let budget = self.budget;
                let (claimed, session, observed_at) = (
                    claimed.clone(),
                    claim.session_id.clone(),
                    chrono::Utc::now().to_rfc3339(),
                );
                let anchor = claim.source_event_id;
                tokio::task::spawn_blocking(move || {
                    fornax_acquire::probes::attest_claimed_commit_within(
                        budget,
                        root,
                        claimed,
                        baseline,
                        session,
                        anchor,
                        observed_at,
                    )
                })
                .await
            };
            match outcome {
                Ok(AcquisitionOutcome::Acquired(row)) => {
                    let sha = row
                        .payload
                        .pointer("/observation/commit_sha")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)?;
                    inner
                        .emitted
                        .insert((claim.session_id.clone(), sha), row.id);
                    return Some(*row);
                }
                Ok(AcquisitionOutcome::TimedOut { reason, .. }) => {
                    tracing::warn!(%reason, "commit attestation timed out; claim is not attested")
                }
                Ok(AcquisitionOutcome::Failed { reason }) => {
                    tracing::warn!(%reason, "commit attestation failed; claim is not attested")
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "commit attestation task failed"),
            }
        }
        None
    }
}

fn parse_roots(contents: &str, path: &Path) -> Result<Vec<PathBuf>, String> {
    let doc: toml_edit::DocumentMut = contents
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let Some(item) = doc.get("commit_attestation").and_then(|t| t.get("roots")) else {
        return Ok(Vec::new());
    };
    let array = item.as_array().ok_or_else(|| {
        format!(
            "{}: [commit_attestation].roots must be an array of path strings",
            path.display()
        )
    })?;
    array
        .iter()
        .map(|v| {
            v.as_str().map(PathBuf::from).ok_or_else(|| {
                format!(
                    "{}: [commit_attestation].roots must be an array of path strings",
                    path.display()
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{run_verifiers_and_persist_findings, AppState};
    use fornax_types::provenance_guard::{EvidenceOrigin, DAEMON_COMMIT_COLLECTOR};
    use fornax_types::{
        AgentEvent, CapabilitySignal, EventKind, Provider, RuntimeCapabilities, SignalAvailability,
        SignalClass,
    };
    use std::sync::Arc;
    use std::time::Duration;

    const ON: &[&str] = &[DAEMON_COMMIT_COLLECTOR];

    // ---- real repositories through gix (no git subprocess in this crate) ----

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(format!("fornax-daemon-commit-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn commit_on(
        repo: &gix::Repository,
        reference: &str,
        content: &[u8],
        parents: Vec<gix::ObjectId>,
    ) -> gix::ObjectId {
        let blob = repo.write_blob(content).unwrap().detach();
        let tree = gix::objs::Tree {
            entries: vec![gix::objs::tree::Entry {
                mode: gix::objs::tree::EntryKind::Blob.into(),
                filename: "f.txt".into(),
                oid: blob,
            }],
        };
        let tree_id = repo.write_object(&tree).unwrap().detach();
        repo.commit(
            reference,
            std::str::from_utf8(content).expect("utf8 message"),
            tree_id,
            parents,
        )
        .unwrap()
        .detach()
    }

    /// A repository whose `HEAD` is one commit `c0`.
    fn repo_with_head() -> (PathBuf, gix::Repository, gix::ObjectId) {
        let dir = scratch();
        gix::init(&dir).expect("gix::init");
        let config = dir.join(".git").join("config");
        let mut text = std::fs::read_to_string(&config).unwrap_or_default();
        text.push_str("\n[user]\n\tname = Fornax Test\n\temail = fornax-test@example.invalid\n");
        std::fs::write(&config, text).unwrap();
        let repo = gix::open(&dir).expect("reopen");
        let c0 = commit_on(&repo, "HEAD", b"c0", vec![]);
        (dir, repo, c0)
    }

    // ---- driving the real verdict path ----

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

    async fn state_with(att: CommitAttestation) -> AppState {
        let mut state = crate::tests::test_state().await;
        state.commit_attestation = Arc::new(att);
        state
    }

    /// One claim from its own event (its own anchor), verified through
    /// `run_verifiers_and_persist_findings`. Returns the verdict and the cited
    /// evidence ids.
    async fn say(state: &AppState, session: &str, text: &str) -> (String, Vec<Uuid>) {
        say_in_turn(state, session, text, Uuid::new_v4()).await
    }

    /// Like [`say`] but in the turn whose source event is `event_id` (created on
    /// first use), so a repeat shares the anchor and the replay guard stays out
    /// of the way.
    async fn say_in_turn(
        state: &AppState,
        session: &str,
        text: &str,
        event_id: Uuid,
    ) -> (String, Vec<Uuid>) {
        let _ = state
            .store
            .insert_event(&AgentEvent {
                id: event_id,
                session_id: session.into(),
                provider: Provider::ClaudeCode,
                kind: EventKind::PostToolUse,
                observed_at: "2026-01-01T00:00:00Z".into(),
                tool_name: None,
                tool_input: None,
                tool_response: None,
                raw: serde_json::json!({}),
            })
            .await;
        let claim = fornax_types::Claim {
            id: Uuid::new_v4(),
            session_id: session.into(),
            source_event_id: event_id,
            text: text.into(),
            subject: "git_commit".into(),
            claimed_at: "2026-01-01T00:00:00Z".into(),
        };
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        run_verifiers_and_persist_findings(state, &claim, &caps())
            .await
            .expect("verify");
        let row = state
            .store
            .findings_for_session(session)
            .await
            .unwrap()
            .into_iter()
            .find(|f| f.claim_id == claim.id.to_string())
            .expect("finding for claim");
        let ids: Vec<Uuid> = serde_json::from_str(&row.evidence_ids).unwrap();
        (row.verdict, ids)
    }

    async fn reserved_rows(state: &AppState, session: &str) -> Vec<Evidence> {
        state
            .store
            .evidence_for_session(session)
            .await
            .unwrap()
            .evidence
            .into_iter()
            .filter(|e| {
                e.source
                    .as_ref()
                    .is_some_and(|s| s.sensor_name == DAEMON_COMMIT_COLLECTOR)
            })
            .collect()
    }

    fn sha7(id: gix::ObjectId) -> String {
        id.to_string()[..7].to_string()
    }

    // ---- the controls ----

    #[tokio::test]
    async fn a_new_commit_is_verified_citing_only_the_daemons_row() {
        let (dir, repo, _c0) = repo_with_head();
        let state = state_with(CommitAttestation::new(vec![dir.clone()], ON)).await;
        state.commit_attestation.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![_c0]);

        let (verdict, cited) = say(&state, "s1", &format!("I committed `{}`.", sha7(c1))).await;

        assert_eq!(verdict, "verified");
        let rows = reserved_rows(&state, "s1").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(cited, vec![rows[0].id]);
        assert_eq!(
            state.store.evidence_origin(rows[0].id).await.unwrap(),
            EvidenceOrigin::DaemonAcquisition
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_second_claim_about_the_same_commit_from_another_turn_is_not_verified() {
        let (dir, repo, c0) = repo_with_head();
        let state = state_with(CommitAttestation::new(vec![dir.clone()], ON)).await;
        state.commit_attestation.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let text = format!("I committed `{}`.", sha7(c1));

        let (first, _) = say(&state, "s1", &text).await;
        let (second, _) = say(&state, "s1", &text).await;

        assert_eq!(first, "verified");
        assert_eq!(
            second, "review",
            "the replay guard must downgrade a reused row"
        );
        assert_eq!(
            reserved_rows(&state, "s1").await.len(),
            1,
            "a commit is attested once, not once per claim"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn commits_that_are_not_new_reachable_commits_are_never_verified() {
        let (dir, repo, c0) = repo_with_head();
        let before = commit_on(&repo, "HEAD", b"before", vec![c0]);
        let state = state_with(CommitAttestation::new(vec![dir.clone()], ON)).await;
        state.commit_attestation.record_baseline("s1").await;
        let side = commit_on(&repo, "refs/heads/side", b"side", vec![before]);
        let blob = repo.write_blob(b"just a blob").unwrap().detach();
        // An ambiguous prefix: a second object file whose id shares the real
        // commit's first 7 hex digits.
        let new = commit_on(&repo, "HEAD", b"new", vec![before]);
        let hex = new.to_string();
        let fake = format!("{}{}", &hex[2..7], "0".repeat(33));
        let fake = if fake == hex[2..] {
            format!("{}{}", &hex[2..7], "1".repeat(33))
        } else {
            fake
        };
        std::fs::write(
            dir.join(".git").join("objects").join(&hex[..2]).join(&fake),
            b"x",
        )
        .unwrap();

        for (what, claimed) in [
            ("baseline commit", sha7(c0)),
            ("older than the session", sha7(before)),
            ("side branch, not HEAD history", sha7(side)),
            ("unknown", "deadbee".to_string()),
            ("blob", sha7(blob)),
            ("ambiguous prefix", sha7(new)),
        ] {
            let (verdict, _) = say(&state, "s1", &format!("I committed `{claimed}`.")).await;
            assert_ne!(verdict, "verified", "{what}");
        }
        assert!(reserved_rows(&state, "s1").await.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_session_without_a_baseline_is_never_attested() {
        let (dir, repo, c0) = repo_with_head();
        let state = state_with(CommitAttestation::new(vec![dir.clone()], ON)).await;
        // No record_baseline: a restarted daemon, or a session that never announced.
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let (verdict, _) = say(&state, "s1", &format!("I committed `{}`.", sha7(c1))).await;
        assert_ne!(verdict, "verified");
        assert!(reserved_rows(&state, "s1").await.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn the_first_announcement_fixes_the_baseline() {
        let (dir, repo, c0) = repo_with_head();
        let att = CommitAttestation::new(vec![dir.clone()], ON);
        att.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        att.record_baseline("s1").await; // a later announcement must not move it
        let state = state_with(att).await;
        let (verdict, _) = say(&state, "s1", &format!("I committed `{}`.", sha7(c1))).await;
        assert_eq!(verdict, "verified");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn restart_forgets_every_row_the_previous_process_emitted() {
        let (dir, repo, c0) = repo_with_head();
        let state = state_with(CommitAttestation::new(vec![dir.clone()], ON)).await;
        state.commit_attestation.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let text = format!("I committed `{}`.", sha7(c1));
        let turn = Uuid::new_v4();
        assert_eq!(say_in_turn(&state, "s1", &text, turn).await.0, "verified");

        // New process over the same store: nothing in memory.
        let mut restarted = state.clone();
        restarted.commit_attestation = Arc::new(CommitAttestation::new(vec![dir.clone()], ON));
        assert_eq!(
            reserved_rows(&restarted, "s1").await.len(),
            1,
            "row is still stored"
        );
        let (verdict, _) = say_in_turn(&restarted, "s1", &text, turn).await;
        assert_ne!(
            verdict, "verified",
            "a stored row is not trusted after restart"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_planted_reserved_row_is_stripped_and_a_forged_ingest_row_is_quarantined() {
        let (dir, _repo, c0) = repo_with_head();
        let state = state_with(CommitAttestation::new(vec![dir.clone()], ON)).await;
        state.commit_attestation.record_baseline("s1").await;
        let text = format!("I committed `{}`.", sha7(c0));
        // The row a hostile or stale writer would need: right collector, trust
        // class and commit, but not emitted by this process.
        for origin in [EvidenceOrigin::DaemonAcquisition, EvidenceOrigin::UdsIngest] {
            let event_id = Uuid::new_v4();
            state
                .store
                .insert_event(&AgentEvent {
                    id: event_id,
                    session_id: "s1".into(),
                    provider: Provider::ClaudeCode,
                    kind: EventKind::PostToolUse,
                    observed_at: "2026-01-01T00:00:00Z".into(),
                    tool_name: None,
                    tool_input: None,
                    tool_response: None,
                    raw: serde_json::json!({}),
                })
                .await
                .unwrap();
            let mut row = fornax_acquire::probes::attest_claimed_commit(
                &dir,
                &sha7(c0),
                None,
                "s1",
                event_id,
                "2026-01-01T00:00:00Z",
            );
            let fornax_acquire::AcquisitionOutcome::Acquired(planted) = &mut row else {
                panic!("expected a row to plant, got {row:?}");
            };
            state
                .store
                .insert_evidence_with_origin(planted, origin)
                .await
                .unwrap();
            let (verdict, _) = say(&state, "s1", &text).await;
            assert_ne!(verdict, "verified", "{origin:?}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn the_path_is_inert_without_a_root_or_without_an_attestor_list() {
        let (dir, repo, c0) = repo_with_head();
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let text = format!("I committed `{}`.", sha7(c1));
        for att in [
            CommitAttestation::disabled(),
            CommitAttestation::new(vec![dir.clone()], &[]), // root, no list (the shipped state)
            CommitAttestation::new(Vec::new(), ON),         // list, no root
        ] {
            assert!(!att.is_active());
            let state = state_with(att).await;
            state.commit_attestation.record_baseline("s1").await;
            let (verdict, _) = say(&state, "s1", &text).await;
            assert_ne!(verdict, "verified");
            assert!(reserved_rows(&state, "s1").await.is_empty());
            assert!(state.commit_attestation.emitted_ids("s1").await.is_empty());
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn the_shipped_daemon_list_attests_nothing_even_with_a_root_configured() {
        let (dir, repo, c0) = repo_with_head();
        let state = state_with(CommitAttestation::new(
            vec![dir.clone()],
            fornax_verify::shipped_commit_reachable_attestors(),
        ))
        .await;
        assert!(fornax_verify::shipped_commit_reachable_attestors().is_empty());
        state.commit_attestation.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let (verdict, _) = say(&state, "s1", &format!("I committed `{}`.", sha7(c1))).await;
        assert_ne!(verdict, "verified");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn an_attestation_that_outlives_its_budget_is_not_attested() {
        let (dir, repo, c0) = repo_with_head();
        let att = CommitAttestation::new(vec![dir.clone()], ON)
            .with_budget(AcquisitionBudget::new(Duration::ZERO));
        att.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let state = state_with(att).await;
        let (verdict, _) = say(&state, "s1", &format!("I committed `{}`.", sha7(c1))).await;
        assert_ne!(
            verdict, "verified",
            "a timed-out walk must never fabricate a row"
        );
        assert!(state.commit_attestation.emitted_ids("s1").await.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn roots_come_from_the_commit_attestation_table_and_default_to_none() {
        let p = Path::new("config.toml");
        assert!(parse_roots("", p).unwrap().is_empty());
        assert!(parse_roots("[acquisition]\nallowed_roots = [\"/x\"]\n", p)
            .unwrap()
            .is_empty());
        assert_eq!(
            parse_roots("[commit_attestation]\nroots = [\"/a\", \"/b\"]\n", p).unwrap(),
            vec![PathBuf::from("/a"), PathBuf::from("/b")]
        );
        assert!(parse_roots("[commit_attestation]\nroots = \"/a\"\n", p).is_err());
        assert!(parse_roots("[commit_attestation]\nroots = [1]\n", p).is_err());
        assert!(parse_roots("not toml [", p).is_err());
        let missing = scratch();
        let att = CommitAttestation::load(&missing, ON).unwrap();
        assert!(!att.is_active());
        std::fs::remove_dir_all(&missing).ok();
    }
}
