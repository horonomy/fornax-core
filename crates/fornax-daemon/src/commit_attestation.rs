//! FORNX-501 PR2: the daemon's own attestation of a `git_commit` claim.
//!
//! The daemon, not the agent or a hook, reads the operator-configured
//! repository in-process (`gix`) and records a `commit_reachable` observation
//! under the reserved collector name when a claim names one commit that is
//! reachable from `HEAD` and new since the session announced itself. The
//! verifier turns that row into `Verified` only if the shipped attestor list
//! names the collector (`fornax_verify::shipped_commit_reachable_attestors`,
//! exactly the daemon collector, per the owner decision in ADR 0025).
//!
//! Off unless BOTH hold: at least one root is configured under
//! `[commit_attestation] roots` in `$FORNAX_HOME/config.toml` (empty by
//! default), and the attestor list is non-empty. With either missing every
//! method here returns before touching any lock, thread or repository, so a
//! daemon with no configured root never reads a repository or records a row.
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
//!
//! Bounds (a client chooses its session ids, so none of this may grow or spin
//! without limit): both maps are capped with oldest-first eviction, and an
//! evicted session simply has no baseline or no allow-listed row, which is
//! the fail-closed outcome; baseline creation is rate-limited; repository
//! reads run on at most [`MAX_CONCURRENT_PROBES`] blocking threads, a permit
//! being held until the thread really finishes (a read that outlives its
//! budget is abandoned by the caller but still counted); and at most one
//! baseline read or attestation runs per session at a time.
//!
//! Locking: one `std::sync::Mutex` held only for short, synchronous map
//! operations, never across an `.await` or a repository read.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fornax_acquire::{AcquisitionBudget, AcquisitionOutcome};
use fornax_types::{Claim, Evidence};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// `$FORNAX_HOME/config.toml`.
const CONFIG_FILE: &str = "config.toml";

/// Sessions whose baseline is remembered; the oldest is evicted past this.
const MAX_BASELINE_SESSIONS: usize = 512;
/// Emitted rows remembered (the strip allow-list); the oldest is evicted past this.
const MAX_EMITTED_ROWS: usize = 4096;
/// Sessions remembered as permanently non-attestable; the oldest is forgotten past this.
const MAX_DEAD_SESSIONS: usize = 4096;
/// New baselines allowed per [`BASELINE_WINDOW`].
const MAX_BASELINES_PER_WINDOW: usize = 30;
const BASELINE_WINDOW: Duration = Duration::from_secs(60);
/// Blocking repository reads in flight at once, across all sessions.
const MAX_CONCURRENT_PROBES: usize = 4;

/// What one claim attestation asks of the repository.
pub(crate) struct AttestRequest {
    pub(crate) root: PathBuf,
    pub(crate) claimed_prefix: String,
    pub(crate) baseline: Option<String>,
    pub(crate) session_id: String,
    pub(crate) source_event_id: Uuid,
    pub(crate) observed_at: String,
}

type AttestProbe = Arc<dyn Fn(AttestRequest) -> AcquisitionOutcome + Send + Sync>;
type HeadProbe = Arc<dyn Fn(&Path) -> Result<Option<String>, String> + Send + Sync>;

/// The two repository reads, replaceable in tests.
#[derive(Clone)]
struct Probes {
    attest: AttestProbe,
    head: HeadProbe,
}

impl Probes {
    fn real() -> Self {
        Self {
            attest: Arc::new(|r: AttestRequest| {
                fornax_acquire::probes::attest_claimed_commit(
                    &r.root,
                    &r.claimed_prefix,
                    r.baseline.as_deref(),
                    &r.session_id,
                    r.source_event_id,
                    &r.observed_at,
                )
            }),
            head: Arc::new(|root: &Path| {
                fornax_vcs::head_commit_exact(root).map_err(|e| e.to_string())
            }),
        }
    }
}

struct Limits {
    max_sessions: usize,
    max_emitted: usize,
    max_dead: usize,
    max_baselines_per_window: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sessions: MAX_BASELINE_SESSIONS,
            max_emitted: MAX_EMITTED_ROWS,
            max_dead: MAX_DEAD_SESSIONS,
            max_baselines_per_window: MAX_BASELINES_PER_WINDOW,
        }
    }
}

/// `(root, HEAD at the first announcement)` for each configured root.
type RootBaselines = Vec<(PathBuf, Option<String>)>;

#[derive(Default)]
struct Inner {
    /// Monotonic stamp for oldest-first eviction.
    clock: u64,
    /// session id to `(stamp, [(root, HEAD at the first announcement)])`; a
    /// `None` head is a repository with no commits yet (every later commit is new).
    baselines: HashMap<String, (u64, RootBaselines)>,
    /// `(session id, full sha)` to `(stamp, emitted row id)`.
    emitted: HashMap<(String, String), (u64, Uuid)>,
    /// Sessions that can never be attested again: one of their emitted rows was
    /// evicted, which would otherwise let the same commit be re-resolved and mint
    /// a second row, defeating the once-per-commit replay guard. Session id to the
    /// stamp it was added at. Capped; a forgotten entry only lets the session take
    /// a fresh, later baseline, against which everything that already exists is old.
    dead: HashMap<String, u64>,
    /// Sessions with a baseline read in flight / an attestation in flight.
    baselining: HashSet<String>,
    attesting: HashSet<String>,
    /// When recent baselines were started, for the rate limit.
    recent_baselines: VecDeque<Instant>,
}

impl Inner {
    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }
}

pub(crate) struct CommitAttestation {
    roots: Vec<PathBuf>,
    attestors: &'static [&'static str],
    budget: AcquisitionBudget,
    probes: Probes,
    limits: Limits,
    permits: Arc<Semaphore>,
    inner: Mutex<Inner>,
}

/// Removes a session's single-flight marker however the guarded section ends.
struct Flight<'a> {
    inner: &'a Mutex<Inner>,
    session: String,
    baseline: bool,
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut inner = lock(self.inner);
        if self.baseline {
            inner.baselining.remove(&self.session);
        } else {
            inner.attesting.remove(&self.session);
        }
    }
}

fn lock(m: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    // Nothing panics while holding it, but a poisoned map must not take the
    // verdict path down: the data is still a valid (if possibly stale) map.
    m.lock().unwrap_or_else(|e| e.into_inner())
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
            probes: Probes::real(),
            limits: Limits::default(),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES)),
            inner: Mutex::new(Inner::default()),
        }
    }

    #[cfg(test)]
    fn with_budget(mut self, budget: AcquisitionBudget) -> Self {
        self.budget = budget;
        self
    }

    #[cfg(test)]
    fn with_probes(mut self, probes: Probes) -> Self {
        self.probes = probes;
        self
    }

    #[cfg(test)]
    fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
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
        let mut att = Self::new(parse_roots(&contents, &path)?, attestors);
        att.limits = parse_limits(&contents, &path)?;
        Ok(att)
    }

    /// The list handed to the git verifier.
    pub(crate) fn attestors(&self) -> &'static [&'static str] {
        self.attestors
    }

    pub(crate) fn is_active(&self) -> bool {
        !self.roots.is_empty() && !self.attestors.is_empty()
    }

    /// Run one blocking repository read on a counted thread, waiting at most the
    /// budget. The permit travels into the thread and is released only when the
    /// read really ends, so abandoned reads still bound concurrency. `None` when
    /// no permit is free, on timeout, or if the thread failed.
    async fn bounded<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        let task = tokio::task::spawn_blocking(move || {
            let out = work();
            drop(permit);
            out
        });
        match tokio::time::timeout(self.budget.max_latency, task).await {
            Ok(Ok(out)) => Some(out),
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "commit attestation repository task failed");
                None
            }
            Err(_) => {
                tracing::warn!("commit attestation repository read exceeded its budget");
                None
            }
        }
    }

    /// Record `HEAD` of every configured root as this session's baseline, once.
    /// A root that cannot be read exactly (not a plain checkout, unreadable
    /// `HEAD`, over budget) gets no baseline and is never attested for this
    /// session. Rate-limited and single-flight per session.
    pub(crate) async fn record_baseline(&self, session_id: &str) {
        if !self.is_active() {
            return;
        }
        {
            let mut inner = lock(&self.inner);
            if inner.baselines.contains_key(session_id)
                || inner.baselining.contains(session_id)
                || inner.dead.contains_key(session_id)
            {
                return;
            }
            let now = Instant::now();
            while inner
                .recent_baselines
                .front()
                .is_some_and(|t| now.duration_since(*t) > BASELINE_WINDOW)
            {
                inner.recent_baselines.pop_front();
            }
            if inner.recent_baselines.len() >= self.limits.max_baselines_per_window {
                tracing::warn!(
                    "commit baseline rate limit reached; this session is not attestable"
                );
                return;
            }
            inner.recent_baselines.push_back(now);
            inner.baselining.insert(session_id.to_string());
        }
        let _flight = Flight {
            inner: &self.inner,
            session: session_id.to_string(),
            baseline: true,
        };
        let mut recorded = Vec::new();
        let mut incomplete = false;
        for root in &self.roots {
            let head = Arc::clone(&self.probes.head);
            let probe_root = root.clone();
            match self.bounded(move || head(&probe_root)).await {
                Some(Ok(head)) => recorded.push((root.clone(), head)),
                Some(Err(e)) => tracing::warn!(
                    root = %root.display(),
                    error = %e,
                    "no commit baseline recorded for this root; its commits will not be attested"
                ),
                // Timed out or no thread free: say nothing, so that a later
                // announcement can try again.
                None => incomplete = true,
            }
        }
        if incomplete {
            return;
        }
        let mut inner = lock(&self.inner);
        let stamp = inner.tick();
        // First writer wins even if two reads somehow raced.
        inner
            .baselines
            .entry(session_id.to_string())
            .or_insert((stamp, recorded));
        while inner.baselines.len() > self.limits.max_sessions {
            let oldest = inner
                .baselines
                .iter()
                .min_by_key(|(_, (stamp, _))| *stamp)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => inner.baselines.remove(&k),
                None => break,
            };
        }
    }

    /// The session ended: no further attestation for it. Emitted rows stay
    /// allow-listed (bounded by the cap) so a re-verification still reads them.
    pub(crate) fn end_session(&self, session_id: &str) {
        if !self.is_active() {
            return;
        }
        lock(&self.inner).baselines.remove(session_id);
    }

    /// Ids of the reserved-collector rows this process emitted for `session_id`:
    /// the only ones the verdict path may keep. Lock-free when inactive.
    pub(crate) fn emitted_ids(&self, session_id: &str) -> HashSet<Uuid> {
        if !self.is_active() {
            return HashSet::new();
        }
        lock(&self.inner)
            .emitted
            .iter()
            .filter(|((s, _), _)| s == session_id)
            .map(|(_, (_, id))| *id)
            .collect()
    }

    /// If `claim` names exactly one commit that a configured root shows as new
    /// since the session's baseline, return the daemon's row for it (not yet
    /// persisted). `None` when inactive, when no single commit is named, when no
    /// baseline exists, when the commit was already attested (the existing row
    /// is re-read, so the replay guard keys on it), when another attestation for
    /// this session is still running, or when nothing resolves.
    pub(crate) async fn attest(&self, claim: &Claim) -> Option<Evidence> {
        if !self.is_active() || claim.subject != "git_commit" {
            return None;
        }
        let claimed = fornax_verify::attestable_commit_sha(&claim.text)?.to_ascii_lowercase();
        let baselines = {
            let mut inner = lock(&self.inner);
            if inner.dead.contains_key(&claim.session_id) {
                return None;
            }
            let baselines = inner.baselines.get(&claim.session_id)?.1.clone();
            if inner
                .emitted
                .keys()
                .any(|(s, sha)| s == &claim.session_id && sha.starts_with(&claimed))
                || inner.attesting.contains(&claim.session_id)
            {
                return None;
            }
            inner.attesting.insert(claim.session_id.clone());
            baselines
        };
        let _flight = Flight {
            inner: &self.inner,
            session: claim.session_id.clone(),
            baseline: false,
        };
        for (root, baseline) in baselines {
            let probe = Arc::clone(&self.probes.attest);
            let request = AttestRequest {
                root,
                claimed_prefix: claimed.clone(),
                baseline,
                session_id: claim.session_id.clone(),
                source_event_id: claim.source_event_id,
                observed_at: chrono::Utc::now().to_rfc3339(),
            };
            match self.bounded(move || probe(request)).await {
                Some(AcquisitionOutcome::Acquired(row)) => {
                    let sha = row
                        .payload
                        .pointer("/observation/commit_sha")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)?;
                    let mut inner = lock(&self.inner);
                    let stamp = inner.tick();
                    let key = (claim.session_id.clone(), sha);
                    if inner.emitted.contains_key(&key) {
                        // An earlier row for this commit exists; keep one.
                        return None;
                    }
                    inner.emitted.insert(key, (stamp, row.id));
                    while inner.emitted.len() > self.limits.max_emitted {
                        let oldest = inner
                            .emitted
                            .iter()
                            .min_by_key(|(_, (stamp, _))| *stamp)
                            .map(|(k, _)| k.clone());
                        let Some(k) = oldest else { break };
                        inner.emitted.remove(&k);
                        // Forgetting a row would let the same commit be resolved
                        // again and given a fresh id, so the cross-turn replay
                        // guard could no longer see it. Close that door: this
                        // session never attests again.
                        let session = k.0;
                        inner.baselines.remove(&session);
                        let stamp = inner.tick();
                        inner.dead.insert(session, stamp);
                        while inner.dead.len() > self.limits.max_dead {
                            let oldest_dead = inner
                                .dead
                                .iter()
                                .min_by_key(|(_, stamp)| **stamp)
                                .map(|(k, _)| k.clone());
                            match oldest_dead {
                                Some(k) => inner.dead.remove(&k),
                                None => break,
                            };
                        }
                    }
                    return Some(*row);
                }
                Some(AcquisitionOutcome::Failed { reason }) => {
                    tracing::warn!(%reason, "commit attestation failed; claim is not attested")
                }
                Some(_) | None => {}
            }
        }
        None
    }
}

/// Optional `[commit_attestation] max_sessions` / `max_emitted`: TEST KNOBS that
/// let the end-to-end tests reach the eviction paths with a handful of commits.
/// Absent (the default) they are exactly the compiled-in caps; an invalid value
/// is an error, which the caller treats as "attestation off".
fn parse_limits(contents: &str, path: &Path) -> Result<Limits, String> {
    let doc: toml_edit::DocumentMut = contents
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut limits = Limits::default();
    let Some(table) = doc.get("commit_attestation") else {
        return Ok(limits);
    };
    for (key, slot) in [
        ("max_sessions", &mut limits.max_sessions),
        ("max_emitted", &mut limits.max_emitted),
    ] {
        if let Some(item) = table.get(key) {
            let requested = item
                .as_integer()
                .filter(|n| *n >= 1)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| {
                    format!(
                        "{}: [commit_attestation].{key} must be a positive integer",
                        path.display()
                    )
                })?;
            // A knob may only narrow the compiled-in cap, never widen it.
            *slot = requested.min(*slot);
        }
    }
    Ok(limits)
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

        use fornax_vcs::CommitResolution as R;
        let base = before.to_string();
        for (what, claimed, why) in [
            ("older than the session", sha7(c0), R::NotNewSinceBaseline),
            (
                "the baseline commit itself",
                sha7(before),
                R::NotNewSinceBaseline,
            ),
            (
                "side branch, not HEAD history",
                sha7(side),
                R::NotNewSinceBaseline,
            ),
            ("unknown", "deadbee".to_string(), R::NotFound),
            ("blob", sha7(blob), R::NotACommit),
            ("ambiguous prefix", sha7(new), R::Ambiguous),
        ] {
            // The reason is the intended one, not an accident of the fixture.
            assert_eq!(
                fornax_vcs::resolve_new_commit(&dir, &claimed, Some(&base)).unwrap(),
                why,
                "{what}"
            );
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
            CommitAttestation::new(vec![dir.clone()], &[]), // root, empty list
            CommitAttestation::new(Vec::new(), ON),         // list, no root
        ] {
            assert!(!att.is_active());
            let state = state_with(att).await;
            state.commit_attestation.record_baseline("s1").await;
            let (verdict, _) = say(&state, "s1", &text).await;
            assert_ne!(verdict, "verified");
            assert!(reserved_rows(&state, "s1").await.is_empty());
            assert!(state.commit_attestation.emitted_ids("s1").is_empty());
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn the_shipped_daemon_list_attests_a_new_commit_when_a_root_is_configured() {
        let (dir, repo, c0) = repo_with_head();
        let att = CommitAttestation::new(
            vec![dir.clone()],
            fornax_verify::shipped_commit_reachable_attestors(),
        );
        assert!(att.is_active());
        let state = state_with(att).await;
        assert_eq!(
            fornax_verify::shipped_commit_reachable_attestors(),
            [fornax_types::provenance_guard::DAEMON_COMMIT_COLLECTOR]
        );
        state.commit_attestation.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let (verdict, _) = say(&state, "s1", &format!("I committed `{}`.", sha7(c1))).await;
        assert_eq!(verdict, "verified");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn the_shipped_daemon_list_without_a_root_is_inert() {
        let (dir, repo, c0) = repo_with_head();
        let att = CommitAttestation::new(
            Vec::new(),
            fornax_verify::shipped_commit_reachable_attestors(),
        );
        assert!(!att.is_active());
        let state = state_with(att).await;
        state.commit_attestation.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let (verdict, _) = say(&state, "s1", &format!("I committed `{}`.", sha7(c1))).await;
        assert_ne!(verdict, "verified");
        assert!(reserved_rows(&state, "s1").await.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- bounds, single flight, deterministic timeouts ----

    fn bare_claim(session: &str, text: &str) -> Claim {
        Claim {
            id: Uuid::new_v4(),
            session_id: session.into(),
            source_event_id: Uuid::new_v4(),
            text: text.into(),
            subject: "git_commit".into(),
            claimed_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    fn fake_head() -> HeadProbe {
        Arc::new(|_| Ok(Some("1".repeat(40))))
    }

    fn baseline_sessions(att: &CommitAttestation) -> Vec<String> {
        let mut v: Vec<String> = lock(&att.inner).baselines.keys().cloned().collect();
        v.sort();
        v
    }

    /// A probe that blocks until the test releases it, counting its calls.
    fn blocking_probe() -> (
        Probes,
        std::sync::mpsc::Sender<()>,
        std::sync::mpsc::Receiver<()>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let started_tx = Mutex::new(started_tx);
        let probes = Probes {
            attest: Arc::new(move |_r: AttestRequest| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = started_tx.lock().unwrap().send(());
                let _ = release_rx.lock().unwrap().recv();
                AcquisitionOutcome::Unavailable {
                    reason: "released by the test".into(),
                }
            }),
            head: fake_head(),
        };
        (probes, release_tx, started_rx, calls)
    }

    async fn wait_for_permits(att: &CommitAttestation) {
        for _ in 0..200 {
            if att.permits.available_permits() == MAX_CONCURRENT_PROBES {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("a probe thread never released its permit");
    }

    #[tokio::test]
    async fn a_probe_that_outlives_its_budget_attests_nothing_and_keeps_its_permit_until_it_ends() {
        let (dir, repo, c0) = repo_with_head();
        let (probes, release, started, _calls) = blocking_probe();
        let att = CommitAttestation::new(vec![dir.clone()], ON)
            .with_budget(AcquisitionBudget::new(Duration::from_millis(50)))
            .with_probes(probes);
        att.record_baseline("s1").await;
        assert_eq!(baseline_sessions(&att), vec!["s1".to_string()]);
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);

        let row = att
            .attest(&bare_claim("s1", &format!("I committed `{}`.", sha7(c1))))
            .await;

        started
            .recv_timeout(Duration::from_secs(5))
            .expect("probe started");
        assert!(row.is_none(), "a timed-out read must never fabricate a row");
        assert!(att.emitted_ids("s1").is_empty());
        assert!(
            att.permits.available_permits() < MAX_CONCURRENT_PROBES,
            "the abandoned thread still counts against the concurrency bound"
        );
        release.send(()).unwrap();
        wait_for_permits(&att).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn repeated_claims_in_one_session_cannot_stack_repository_reads() {
        let (dir, repo, c0) = repo_with_head();
        let (probes, release, started, calls) = blocking_probe();
        let att = Arc::new(
            CommitAttestation::new(vec![dir.clone()], ON)
                .with_budget(AcquisitionBudget::new(Duration::from_secs(30)))
                .with_probes(probes),
        );
        att.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let c2 = commit_on(&repo, "HEAD", b"c2", vec![c1]);

        let first = {
            let att = Arc::clone(&att);
            let claim = bare_claim("s1", &format!("I committed `{}`.", sha7(c1)));
            tokio::spawn(async move { att.attest(&claim).await })
        };
        tokio::task::spawn_blocking(move || started.recv_timeout(Duration::from_secs(5)))
            .await
            .unwrap()
            .expect("first probe started");
        // Same session while the first read is in flight: refused, no second read.
        for _ in 0..3 {
            let again = att
                .attest(&bare_claim("s1", &format!("I committed `{}`.", sha7(c2))))
                .await;
            assert!(again.is_none());
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        release.send(()).unwrap();
        assert!(first.await.unwrap().is_none());
        wait_for_permits(&att).await;
        // The marker is gone: the session can be attested again afterwards.
        assert!(!lock(&att.inner).attesting.contains("s1"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn with_every_probe_permit_taken_no_baseline_is_stored_so_a_later_announcement_retries() {
        let (dir, repo, c0) = repo_with_head();
        let att = CommitAttestation::new(vec![dir.clone()], ON);
        let held = Arc::clone(&att.permits)
            .try_acquire_many_owned(MAX_CONCURRENT_PROBES as u32)
            .unwrap();
        att.record_baseline("s1").await;
        assert!(
            baseline_sessions(&att).is_empty(),
            "a read that could not run must not leave a baseline behind"
        );
        drop(held);
        att.record_baseline("s1").await;
        assert_eq!(baseline_sessions(&att), vec!["s1".to_string()]);
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        assert!(att
            .attest(&bare_claim("s1", &format!("I committed `{}`.", sha7(c1))))
            .await
            .is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_baseline_read_that_times_out_leaves_no_baseline() {
        let (dir, _repo, _c0) = repo_with_head();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let att = CommitAttestation::new(vec![dir.clone()], ON)
            .with_budget(AcquisitionBudget::new(Duration::from_millis(50)))
            .with_probes(Probes {
                attest: Probes::real().attest,
                head: Arc::new(move |_| {
                    let _ = release_rx.lock().unwrap().recv();
                    Ok(None)
                }),
            });
        att.record_baseline("s1").await;
        assert!(baseline_sessions(&att).is_empty());
        release_tx.send(()).unwrap();
        wait_for_permits(&att).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review finding (PR2): a baseline read that FAILED is not an empty repository.
    /// An unreadable HEAD must never make every later commit "new since baseline".
    #[tokio::test]
    async fn a_failed_baseline_read_is_not_an_empty_repository() {
        let (dir, repo, c0) = repo_with_head();
        let state = state_with(
            CommitAttestation::new(vec![dir.clone()], ON).with_probes(Probes {
                attest: Probes::real().attest,
                head: Arc::new(|_| Err("simulated unreadable HEAD".to_string())),
            }),
        )
        .await;
        state.commit_attestation.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let (verdict, _) = say(&state, "s1", &format!("I committed `{}`.", sha7(c1))).await;
        assert_ne!(verdict, "verified");
        assert!(reserved_rows(&state, "s1").await.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn an_evicted_emitted_row_closes_its_session_so_the_commit_cannot_be_attested_twice() {
        let (dir, repo, c0) = repo_with_head();
        let state = state_with(
            CommitAttestation::new(vec![dir.clone()], ON).with_limits(Limits {
                max_sessions: 8,
                max_emitted: 1,
                max_dead: 8,
                max_baselines_per_window: 100,
            }),
        )
        .await;
        state.commit_attestation.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let c2 = commit_on(&repo, "HEAD", b"c2", vec![c1]);
        let first = format!("I committed `{}`.", sha7(c1));

        assert_eq!(say(&state, "s1", &first).await.0, "verified");
        // A second commit's row pushes the first one out of the one-row allow-list.
        assert_eq!(
            say(&state, "s1", &format!("I committed `{}`.", sha7(c2)))
                .await
                .0,
            "verified"
        );
        assert_eq!(reserved_rows(&state, "s1").await.len(), 2);
        assert!(lock(&state.commit_attestation.inner)
            .dead
            .contains_key("s1"));

        // The first commit claimed again from another turn: no new row, not Verified.
        let (again, _) = say(&state, "s1", &first).await;
        assert_ne!(again, "verified");
        assert_eq!(
            reserved_rows(&state, "s1").await.len(),
            2,
            "no second row is minted for an already attested commit"
        );
        // And a fresh announcement cannot reopen the session.
        state.commit_attestation.record_baseline("s1").await;
        assert!(baseline_sessions(&state.commit_attestation).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn baselines_are_capped_with_oldest_first_eviction() {
        let att = CommitAttestation::new(vec![PathBuf::from("/unused")], ON)
            .with_probes(Probes {
                attest: Probes::real().attest,
                head: fake_head(),
            })
            .with_limits(Limits {
                max_sessions: 2,
                max_emitted: 8,
                max_dead: 8,
                max_baselines_per_window: 100,
            });
        for s in ["s1", "s2", "s3"] {
            att.record_baseline(s).await;
        }
        assert_eq!(
            baseline_sessions(&att),
            vec!["s2".to_string(), "s3".to_string()],
            "the oldest session is evicted and, having no baseline, is never attested"
        );
        let claim = bare_claim("s1", "I committed `abc1234`.");
        assert!(att.attest(&claim).await.is_none());
    }

    #[tokio::test]
    async fn baseline_creation_is_rate_limited() {
        let att = CommitAttestation::new(vec![PathBuf::from("/unused")], ON)
            .with_probes(Probes {
                attest: Probes::real().attest,
                head: fake_head(),
            })
            .with_limits(Limits {
                max_sessions: 100,
                max_emitted: 8,
                max_dead: 8,
                max_baselines_per_window: 2,
            });
        for s in ["s1", "s2", "s3", "s4"] {
            att.record_baseline(s).await;
        }
        assert_eq!(
            baseline_sessions(&att),
            vec!["s1".to_string(), "s2".to_string()],
            "past the window's allowance a session is simply not attestable"
        );
    }

    #[tokio::test]
    async fn the_emitted_allow_list_is_capped_and_an_evicted_row_is_dropped_from_it() {
        let (dir, repo, c0) = repo_with_head();
        let att = CommitAttestation::new(vec![dir.clone()], ON).with_limits(Limits {
            max_sessions: 8,
            max_emitted: 2,
            max_dead: 8,
            max_baselines_per_window: 100,
        });
        att.record_baseline("s1").await;
        let mut parent = c0;
        let mut rows = Vec::new();
        for n in 1..=3u8 {
            let c = commit_on(&repo, "HEAD", &[b'c', b'0' + n], vec![parent]);
            parent = c;
            let row = att
                .attest(&bare_claim("s1", &format!("I committed `{}`.", sha7(c))))
                .await
                .expect("a new commit yields a row");
            rows.push(row.id);
        }
        let kept = att.emitted_ids("s1");
        assert_eq!(kept.len(), 2);
        assert!(!kept.contains(&rows[0]), "oldest row evicted: fail closed");
        assert!(kept.contains(&rows[1]) && kept.contains(&rows[2]));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_claim_the_verifier_would_refuse_costs_no_repository_read() {
        let (dir, repo, c0) = repo_with_head();
        let (probes, _release, _started, calls) = blocking_probe();
        let att = CommitAttestation::new(vec![dir.clone()], ON).with_probes(probes);
        att.record_baseline("s1").await;
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        let c2 = commit_on(&repo, "HEAD", b"c2", vec![c1]);
        for text in [
            format!("I committed a revert of `{}`.", sha7(c1)),
            format!("I committed `{}` and `{}`.", sha7(c1), sha7(c2)),
            format!("I committed on top of `{}`.", sha7(c2)),
        ] {
            assert!(
                att.attest(&bare_claim("s1", &text)).await.is_none(),
                "{text}"
            );
        }
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no probe may run for a claim that cannot be attested"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn an_ended_session_is_no_longer_attested() {
        let (dir, repo, c0) = repo_with_head();
        let att = CommitAttestation::new(vec![dir.clone()], ON);
        att.record_baseline("s1").await;
        att.end_session("s1");
        let c1 = commit_on(&repo, "HEAD", b"c1", vec![c0]);
        assert!(att
            .attest(&bare_claim("s1", &format!("I committed `{}`.", sha7(c1))))
            .await
            .is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reading_the_allow_list_never_takes_the_lock_when_inactive() {
        let att = Arc::new(CommitAttestation::disabled());
        let holder = Arc::clone(&att);
        let _guard = lock(&holder.inner);
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = Arc::clone(&att);
        std::thread::spawn(move || {
            let _ = tx.send(reader.emitted_ids("s1").is_empty());
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    }

    #[test]
    fn the_cap_knobs_default_to_the_compiled_in_caps_and_reject_bad_values() {
        let p = Path::new("config.toml");
        let d = parse_limits("", p).unwrap();
        assert_eq!(d.max_sessions, MAX_BASELINE_SESSIONS);
        assert_eq!(d.max_emitted, MAX_EMITTED_ROWS);
        let d = parse_limits("[commit_attestation]\nroots = [\"/a\"]\n", p).unwrap();
        assert_eq!(d.max_sessions, MAX_BASELINE_SESSIONS);
        assert_eq!(d.max_emitted, MAX_EMITTED_ROWS);
        let k = parse_limits(
            "[commit_attestation]\nmax_sessions = 3\nmax_emitted = 5\n",
            p,
        )
        .unwrap();
        assert_eq!((k.max_sessions, k.max_emitted), (3, 5));
        // A knob can only narrow the caps.
        let wide = parse_limits(
            "[commit_attestation]\nmax_sessions = 99999999\nmax_emitted = 99999999\n",
            p,
        )
        .unwrap();
        assert_eq!(wide.max_sessions, MAX_BASELINE_SESSIONS);
        assert_eq!(wide.max_emitted, MAX_EMITTED_ROWS);
        for bad in ["0", "-1", "\"x\"", "1.5"] {
            let text = format!("[commit_attestation]\nmax_emitted = {bad}\n");
            assert!(parse_limits(&text, p).is_err(), "{bad}");
        }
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
