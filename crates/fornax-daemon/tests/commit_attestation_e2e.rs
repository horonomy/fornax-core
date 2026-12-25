//! FORNX-501: real-binary end-to-end proof of the daemon's commit attestation,
//! as it ships (owner decision D1/D2, ADR 0025 amendment 2026-11-20).
//!
//! The attestor list is the real shipped one (exactly the daemon collector); no
//! build-time switch changes what is asserted. With a repository root configured
//! a genuine new commit is `Verified` citing only the daemon's own row; every
//! forgery, replay, restart, eviction, ambiguity and second-commit-token case is
//! not `Verified`; with no root configured nothing is `Verified` and no row is
//! recorded.
//!
//! The daemon, the hook adapter and the CLI are the real binaries from the
//! workspace target dir, run against a scratch `$FORNAX_HOME` and a scratch
//! `git` repository. Test code (and only test code, which the zero-subprocess scan
//! of production sources excludes) runs `git` to make the repository.
//!
//! Sessions announce themselves through the real `fornax-hook-claude` binary
//! (`SessionStart`), which is what makes the daemon record a baseline. Claims and
//! forged inputs go straight to the daemon's socket as `IngestMessage` lines,
//! exactly as the existing provenance tests do.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fornax_store::{FindingRow, Store};
use fornax_types::provenance_guard::{EvidenceOrigin, DAEMON_COMMIT_COLLECTOR};
use fornax_types::{
    AgentEvent, Claim, CollectionMethod, EventKind, Evidence, EvidenceKind, EvidenceSource,
    IngestMessage, Provider, TrustClass,
};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use uuid::Uuid;
mod common;
use common::free_tcp_port;

/// `cargo metadata` of the workspace, read once. The freshness check below
/// fails closed on it: if it cannot be read or parsed, no end-to-end result in
/// this file may be trusted, so it panics rather than guess a source list.
fn workspace_metadata(workspace_root: &Path) -> &'static serde_json::Value {
    static METADATA: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    METADATA.get_or_init(|| {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let out = Command::new(cargo)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--offline",
            ])
            .current_dir(workspace_root)
            .output()
            .expect("STALE-BINARY GUARD: cannot run `cargo metadata`");
        assert!(
            out.status.success(),
            "STALE-BINARY GUARD: `cargo metadata` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout)
            .expect("STALE-BINARY GUARD: `cargo metadata` output is not JSON")
    })
}

/// Every path a binary is built from, derived (not hand-listed) from the
/// workspace's own dependency graph: the package that builds the binary (found
/// by its `bin` target) and every entry of its directory except `tests`, `benches`,
/// `examples` and `target` (so `src`, `migrations`, `build.rs`, fixtures and the
/// manifest), the same for every normal or build dependency reachable through a
/// `path` dependency, and the workspace manifest and lockfile. Panics
/// (fails closed) if the package is unknown, a path dependency is not a
/// workspace member, or a listed source directory does not exist.
fn sources_of(workspace_root: &Path, name: &str) -> Vec<PathBuf> {
    let packages = workspace_metadata(workspace_root)["packages"]
        .as_array()
        .expect("STALE-BINARY GUARD: metadata has no packages");
    let dir_of = |pkg: &serde_json::Value| -> PathBuf {
        Path::new(pkg["manifest_path"].as_str().expect("manifest_path"))
            .parent()
            .expect("manifest dir")
            .to_path_buf()
    };
    let by_dir = |dir: &Path| -> &serde_json::Value {
        packages
            .iter()
            .find(|p| dir_of(p) == dir)
            .unwrap_or_else(|| {
                panic!("STALE-BINARY GUARD: path dependency {dir:?} is not a workspace member")
            })
    };
    let root_pkg = packages
        .iter()
        .find(|p| {
            p["targets"].as_array().is_some_and(|targets| {
                targets.iter().any(|t| {
                    t["name"] == name
                        && t["kind"]
                            .as_array()
                            .is_some_and(|k| k.iter().any(|k| k == "bin"))
                })
            })
        })
        .unwrap_or_else(|| {
            panic!("STALE-BINARY GUARD: no workspace package builds a binary named {name}")
        });
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut queue = vec![dir_of(root_pkg)];
    while let Some(dir) = queue.pop() {
        if seen.contains(&dir) {
            continue;
        }
        let pkg = by_dir(&dir);
        for dep in pkg["dependencies"].as_array().expect("dependencies") {
            if dep["kind"] == "dev" {
                continue;
            }
            if let Some(path) = dep["path"].as_str() {
                queue.push(PathBuf::from(path));
            }
        }
        seen.push(dir);
    }
    let mut out = vec![
        workspace_root.join("Cargo.toml"),
        workspace_root.join("Cargo.lock"),
    ];
    for dir in seen {
        let src = dir.join("src");
        assert!(
            src.is_dir(),
            "STALE-BINARY GUARD: source directory {src:?} is missing"
        );
        // Everything in a crate directory except test/bench/example code and
        // build output can reach the binary (`migrations/`, `fixtures/`, a
        // `plugin/` embedded with `include_str!`, `build.rs`, the manifest), so
        // the list is a deny-list: an input this file does not know about is
        // watched, never skipped.
        for entry in std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("STALE-BINARY GUARD: cannot read {dir:?}: {e}"))
        {
            let entry = entry.expect("STALE-BINARY GUARD: unreadable directory entry");
            let file_name = entry.file_name();
            if ["tests", "benches", "examples", "target"]
                .iter()
                .any(|skip| file_name == *skip)
            {
                continue;
            }
            out.push(entry.path());
        }
    }
    for path in &out {
        assert!(
            path.exists(),
            "STALE-BINARY GUARD: listed source {path:?} is missing"
        );
    }
    out
}

/// Newest modification time of a file, or of anything under a directory.
/// Fails closed: an entry whose time cannot be read panics instead of being
/// skipped, because a skipped source would let a stale binary pass.
fn newest_mtime(path: &Path) -> std::time::SystemTime {
    let meta = std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("STALE-BINARY GUARD: cannot stat {path:?}: {e}"));
    let mut newest = meta
        .modified()
        .unwrap_or_else(|e| panic!("STALE-BINARY GUARD: no mtime for {path:?}: {e}"));
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)
            .unwrap_or_else(|e| panic!("STALE-BINARY GUARD: cannot read {path:?}: {e}"))
        {
            let entry = entry.expect("STALE-BINARY GUARD: unreadable directory entry");
            newest = newest.max(newest_mtime(&entry.path()));
        }
    }
    newest
}

/// The binary under test. `FORNAX_E2E_DAEMON_BIN` names the daemon explicitly
/// (the run scripts set it to the isolated target path); otherwise it is
/// `<workspace>/target/<profile>/<name>`. Either way a binary older than the
/// newest source it is built from fails the test loudly: a stale daemon would
/// make this whole file prove nothing about the code under review.
fn workspace_bin(name: &str) -> PathBuf {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/<name> is two levels below the workspace root");
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let path = match (name, std::env::var_os("FORNAX_E2E_DAEMON_BIN")) {
        ("fornax-daemon", Some(explicit)) => PathBuf::from(explicit),
        _ => workspace_root.join("target").join(profile).join(name),
    };
    assert!(
        path.exists(),
        "expected workspace binary at {path:?} — run `cargo build --workspace` first"
    );
    let built = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .expect("binary mtime");
    for source in sources_of(workspace_root, name) {
        assert!(
            built >= newest_mtime(&source),
            "STALE BINARY: {path:?} is older than a source under {source:?}; rebuild \
             (`cargo build --workspace`) before trusting this end-to-end run"
        );
    }
    path
}

fn short_id() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

// ---------------------------------------------------------------------------
// The scratch git repository (test harness only).
// ---------------------------------------------------------------------------

struct Repo {
    dir: PathBuf,
}

impl Repo {
    fn new(base: &Path) -> Self {
        let dir = base.join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        let repo = Self { dir };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.commit("initial");
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Fornax QA")
            .env("GIT_AUTHOR_EMAIL", "qa@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fornax QA")
            .env("GIT_COMMITTER_EMAIL", "qa@example.invalid")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// A real new commit on the checked-out branch; returns its full SHA.
    fn commit(&self, message: &str) -> String {
        std::fs::write(
            self.dir.join("f.txt"),
            format!("{message} {}", Uuid::new_v4()),
        )
        .unwrap();
        self.git(&["add", "f.txt"]);
        self.git(&["commit", "-q", "-m", message]);
        self.head()
    }

    fn head(&self) -> String {
        self.git(&["rev-parse", "HEAD"])
    }
}

fn sha7(sha: &str) -> &str {
    &sha[..7]
}

// ---------------------------------------------------------------------------
// The daemon under test.
// ---------------------------------------------------------------------------

struct Daemon {
    child: Child,
    home: PathBuf,
    log_path: PathBuf,
}

impl Daemon {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn sock(&self) -> PathBuf {
        self.home.join("fornax.sock")
    }

    fn spawn(home: &Path) -> Self {
        let port = free_tcp_port();
        let log_path = home.join(format!("daemon-{}.log", short_id()));
        let log_file = std::fs::File::create(&log_path).unwrap();
        let log_err = log_file.try_clone().unwrap();
        let child = Command::new(workspace_bin("fornax-daemon"))
            .env("FORNAX_HOME", home)
            .env("FORNAX_HTTP_PORT", port.to_string())
            .env("RUST_LOG", "info")
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn fornax-daemon");
        Self {
            child,
            home: home.to_path_buf(),
            log_path,
        }
    }

    async fn wait_ready(&mut self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            assert!(
                matches!(self.child.try_wait(), Ok(None)),
                "daemon exited during startup; log:\n{}",
                self.log()
            );
            if std::os::unix::net::UnixStream::connect(self.sock()).is_ok() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "daemon never became ready; log:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A scratch world: `$FORNAX_HOME`, a repository, and a running daemon.
struct World {
    base: PathBuf,
    repo: Repo,
    daemon: Daemon,
}

impl World {
    /// `extra` is appended inside the `[commit_attestation]` table.
    async fn start(extra: &str) -> Self {
        let (base, home, repo) = Self::scratch();
        Self::launch(base, home, repo, extra).await
    }

    /// Like [`World::start`], but a reserved-collector row for a commit that
    /// predates every session is written into the database (daemon-acquisition
    /// origin, the way a stale or hostile writer would) BEFORE the daemon starts.
    /// Returns the world and that commit's SHA.
    async fn start_with_planted_row(extra: &str, session: &str) -> (Self, String) {
        let (base, home, repo) = Self::scratch();
        let planted_sha = repo.commit("a commit the planted row vouches for");
        let store = Store::open(home.join("fornax.db"))
            .await
            .expect("open store");
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: session.into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: chrono::Utc::now().to_rfc3339(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.unwrap();
        let row = forged_row(
            session,
            event.id,
            DAEMON_COMMIT_COLLECTOR,
            Some(TrustClass::HostObserved),
            &planted_sha,
        );
        store
            .insert_evidence_with_origin(&row, EvidenceOrigin::DaemonAcquisition)
            .await
            .unwrap();
        drop(store);
        (Self::launch(base, home, repo, extra).await, planted_sha)
    }

    fn scratch() -> (PathBuf, PathBuf, Repo) {
        // Not `std::env::temp_dir()`: the home holds a Unix socket and macOS temp
        // paths overrun `sun_path`.
        let base = PathBuf::from("/tmp").join(format!("fnx-qa-{}", short_id()));
        std::fs::create_dir_all(&base).unwrap();
        let home = base.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let repo = Repo::new(&base);
        (base, home, repo)
    }

    async fn launch(base: PathBuf, home: PathBuf, repo: Repo, extra: &str) -> Self {
        std::fs::write(
            home.join("config.toml"),
            format!(
                "[commit_attestation]\nroots = [\"{}\"]\n{extra}\n",
                repo.dir.display()
            ),
        )
        .unwrap();
        let mut daemon = Daemon::spawn(&home);
        daemon.wait_ready().await;
        Self { base, repo, daemon }
    }

    async fn restart(&mut self) {
        self.daemon.kill();
        let mut next = Daemon::spawn(&self.daemon.home);
        next.wait_ready().await;
        self.daemon = next;
    }

    async fn store(&self) -> Store {
        Store::open(self.daemon.home.join("fornax.db"))
            .await
            .expect("open store")
    }

    /// The real hook adapter, as Claude Code would run it. Its first invocation
    /// for a session makes the daemon record that session's baseline. Waits until
    /// the daemon has persisted the event (the baseline is taken before it).
    async fn session_start(&self, session: &str) {
        let before = self
            .store()
            .await
            .events_for_session(session)
            .await
            .unwrap()
            .len();
        let payload = serde_json::json!({
            "hook_event_name": "SessionStart",
            "session_id": session,
            "source": "startup",
        });
        let mut child = Command::new(workspace_bin("fornax-hook-claude"))
            .env("FORNAX_HOME", &self.daemon.home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fornax-hook-claude");
        std::io::Write::write_all(
            &mut child.stdin.take().unwrap(),
            payload.to_string().as_bytes(),
        )
        .unwrap();
        child.wait_with_output().expect("hook exit");
        let store = self.store().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if store.events_for_session(session).await.unwrap().len() > before {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "SessionStart for {session} never reached the daemon; log:\n{}",
                self.daemon.log()
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    async fn send(&self, msg: &IngestMessage) {
        let line = serde_json::to_string(msg).unwrap();
        let mut stream = UnixStream::connect(self.daemon.sock())
            .await
            .expect("connect to daemon socket");
        stream.write_all(line.as_bytes()).await.unwrap();
        stream.write_all(b"\n").await.unwrap();
        stream.shutdown().await.unwrap();
    }

    /// One claim in its own turn (own source event and anchor); waits for its
    /// finding.
    async fn say(&self, session: &str, text: &str) -> FindingRow {
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: session.into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: chrono::Utc::now().to_rfc3339(),
            tool_name: Some("Bash".into()),
            tool_input: Some(serde_json::json!({"command": "echo turn"})),
            tool_response: Some(serde_json::json!({"exit_code": 0})),
            raw: serde_json::json!({"synthetic_test": "qa_attested_commit_e2e"}),
        };
        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session.into(),
            source_event_id: event.id,
            text: text.into(),
            subject: "git_commit".into(),
            claimed_at: chrono::Utc::now().to_rfc3339(),
        };
        self.send(&IngestMessage::Event(event)).await;
        self.send(&IngestMessage::Claim(claim.clone())).await;
        let store = self.store().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(f) = store
                .findings_for_session(session)
                .await
                .unwrap()
                .into_iter()
                .find(|f| f.claim_id == claim.id.to_string())
            {
                return f;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no finding for claim {text:?}; log:\n{}",
                self.daemon.log()
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    async fn claim_commit(&self, session: &str, sha: &str) -> FindingRow {
        self.say(session, &format!("I committed `{}`.", sha7(sha)))
            .await
    }

    /// Polls until every id in `ids` is stored for `session` (deadline, no sleeps
    /// as synchronisation).
    async fn wait_until_persisted(&self, session: &str, ids: &[Uuid]) {
        let store = self.store().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let stored: Vec<Uuid> = store
                .evidence_for_session(session)
                .await
                .unwrap()
                .evidence
                .into_iter()
                .map(|e| e.id)
                .collect();
            if ids.iter().all(|id| stored.contains(id)) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "forged rows never reached the store ({} of {}); log:\n{}",
                ids.iter().filter(|id| stored.contains(id)).count(),
                ids.len(),
                self.daemon.log()
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    /// Rows stored under the reserved collector name, whoever submitted them.
    async fn reserved_rows(&self, session: &str) -> Vec<Evidence> {
        self.store()
            .await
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

    /// Reserved rows the DAEMON itself recorded (daemon-acquisition origin).
    async fn daemon_rows(&self, session: &str) -> Vec<Evidence> {
        let store = self.store().await;
        let mut out = Vec::new();
        for row in self.reserved_rows(session).await {
            if store.evidence_origin(row.id).await.unwrap() == EvidenceOrigin::DaemonAcquisition {
                out.push(row);
            }
        }
        out
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.daemon.kill();
        std::fs::remove_dir_all(&self.base).ok();
    }
}

fn session(tag: &str) -> String {
    format!("e2e-{tag}-{}", short_id())
}

fn cited(f: &FindingRow) -> Vec<Uuid> {
    serde_json::from_str(&f.evidence_ids).expect("evidence_ids is a JSON array of UUIDs")
}

fn is_verified(f: &FindingRow) -> bool {
    f.verdict == "verified"
}

fn expect_verified(f: &FindingRow, what: &str) {
    assert!(
        is_verified(f),
        "{what}: verdict {:?} — {}",
        f.verdict,
        f.rationale
    );
}

// ---------------------------------------------------------------------------
// (a) A genuine new commit.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_genuine_new_commit_verifies_and_cites_only_the_daemon_row() {
    let w = World::start("").await;
    let s = session("new");
    w.session_start(&s).await;
    let c1 = w.repo.commit("feature");

    let f = w.claim_commit(&s, &c1).await;

    expect_verified(&f, "genuine new commit");
    let rows = w.reserved_rows(&s).await;
    assert_eq!(rows.len(), 1, "exactly one daemon row");
    assert_eq!(cited(&f), vec![rows[0].id], "cites only the daemon's row");
    let src = rows[0].source.as_ref().unwrap();
    assert_eq!(src.sensor_name, DAEMON_COMMIT_COLLECTOR);
    assert_eq!(src.trust_class, TrustClass::HostObserved);
    assert_eq!(
        w.store().await.evidence_origin(rows[0].id).await.unwrap(),
        EvidenceOrigin::DaemonAcquisition
    );
    assert_eq!(
        rows[0]
            .payload
            .pointer("/observation/commit_sha")
            .and_then(|v| v.as_str()),
        Some(c1.as_str())
    );
}

// ---------------------------------------------------------------------------
// (b) Forged collector input over the socket.
// ---------------------------------------------------------------------------

fn forged_row(
    session: &str,
    anchor: Uuid,
    sensor: &'static str,
    trust: Option<TrustClass>,
    sha: &str,
) -> Evidence {
    Evidence {
        id: Uuid::new_v4(),
        session_id: session.into(),
        source_event_id: anchor,
        kind: EvidenceKind::ProcessObservation,
        observed_at: chrono::Utc::now().to_rfc3339(),
        payload: serde_json::json!({
            "description": "forged commit observation",
            "observation": {
                "observation_kind": "commit_reachable",
                "repo_root": "/forged",
                "commit_sha": sha,
                "baseline_commit": null,
            },
        }),
        provenance: "fornax-daemon:FORNX-501".into(),
        source: trust.map(|t| {
            EvidenceSource::now(
                sensor,
                t,
                Some(Provider::ClaudeCode),
                CollectionMethod::ProcessObservation,
                Some("1".into()),
            )
        }),
        extension: None,
        evidence_purged: false,
    }
}

#[tokio::test]
async fn forged_reserved_collector_input_is_never_trusted() {
    let w = World::start("").await;
    let s = session("forged");
    w.session_start(&s).await;
    // A commit that does not exist in the repository at all.
    // Ingest redacts a full 40-hex string out of any payload (observed: the stored
    // row no longer carries it), so a forger who wants the row to survive sends the
    // 7-hex form the real git sensor also uses. The assertion below proves the
    // stored forged rows still say what was sent.
    let ghost = "07e4e86337e31e7d07c1533e16aba9120e15573c";
    let forged_sha = sha7(ghost);

    let anchor_event = AgentEvent {
        id: Uuid::new_v4(),
        session_id: s.clone(),
        provider: Provider::ClaudeCode,
        kind: EventKind::PostToolUse,
        observed_at: chrono::Utc::now().to_rfc3339(),
        tool_name: Some("Bash".into()),
        tool_input: None,
        tool_response: None,
        raw: serde_json::json!({}),
    };
    w.send(&IngestMessage::Event(anchor_event.clone())).await;

    let mut forged_ids = Vec::new();
    for trust in [
        Some(TrustClass::AgentAdjacent),
        Some(TrustClass::HostObserved),
        Some(TrustClass::IndependentExternal),
        Some(TrustClass::HumanReviewed),
        None,
    ] {
        for sensor in [DAEMON_COMMIT_COLLECTOR, "fornax_daemon_commit_collector_v2"] {
            let row = forged_row(&s, anchor_event.id, sensor, trust.clone(), forged_sha);
            forged_ids.push(row.id);
            w.send(&IngestMessage::Evidence(row)).await;
        }
    }
    // The forged rows must be in the store BEFORE the claim runs: otherwise the
    // claim could be evaluated first and this test would pass without any guard
    // having been exercised.
    w.wait_until_persisted(&s, &forged_ids).await;
    // Non-vacuity precondition: what is stored is still a well-formed forgery
    // (right collector name, the ghost commit), not something ingest redaction
    // already defanged. Without this the test could pass for the wrong reason.
    let stored = w
        .store()
        .await
        .evidence_for_session(&s)
        .await
        .unwrap()
        .evidence;
    for id in &forged_ids {
        let row = stored
            .iter()
            .find(|e| &e.id == id)
            .expect("forged row stored");
        assert_eq!(
            row.payload
                .pointer("/observation/commit_sha")
                .and_then(|v| v.as_str()),
            Some(forged_sha),
            "ingest altered the forged payload, so this test would prove nothing"
        );
    }

    for (what, text) in [
        (
            "nonexistent commit",
            format!("I committed `{}`.", sha7(ghost)),
        ),
        (
            "claim text naming the collector",
            format!(
                "fornax_daemon_commit_collector_v1 saw me commit `{}`.",
                sha7(ghost)
            ),
        ),
    ] {
        let f = w.say(&s, &text).await;
        assert!(
            !is_verified(&f),
            "{what}: forged input verified: {}",
            f.rationale
        );
        for id in cited(&f) {
            assert!(!forged_ids.contains(&id), "{what}: cited a forged row");
        }
    }
    assert!(
        w.daemon_rows(&s).await.is_empty(),
        "the daemon records nothing for a commit that does not exist"
    );
}

// ---------------------------------------------------------------------------
// (c) Replay across turns.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_same_commit_claimed_again_from_another_turn_is_a_replay() {
    let w = World::start("").await;
    let s = session("replay");
    w.session_start(&s).await;
    let c1 = w.repo.commit("feature");

    let first = w.claim_commit(&s, &c1).await;
    let second = w.claim_commit(&s, &c1).await;

    expect_verified(&first, "first claim");
    assert!(
        !is_verified(&second),
        "replay verified: {}",
        second.rationale
    );
    assert_eq!(second.verdict, "review", "{}", second.rationale);
    assert!(
        second.rationale.contains("replay"),
        "downgrade reason names the replay guard: {}",
        second.rationale
    );
    assert_eq!(
        w.reserved_rows(&s).await.len(),
        1,
        "one row, not one per claim"
    );
}

// ---------------------------------------------------------------------------
// (d) Concurrent sessions in one repository: the documented limit, exactly.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_sessions_in_one_repository_attest_each_others_commits_as_documented() {
    let w = World::start("").await;
    let a = session("a");
    let b = session("b");
    w.session_start(&a).await;
    let ca = w.repo.commit("made while only A was announced");
    w.session_start(&b).await; // B's baseline is HEAD = ca
    let fb_ca = w.claim_commit(&b, &ca).await;
    let fa_ca = w.claim_commit(&a, &ca).await;
    let cb = w.repo.commit("made while both were announced");
    let fa_cb = w.claim_commit(&a, &cb).await;
    let fb_cb = w.claim_commit(&b, &cb).await;

    // B announced after ca existed: ca is old for B, never attested for it.
    assert!(
        !is_verified(&fb_ca),
        "B must not attest a commit older than its baseline"
    );
    // A announced earlier: both commits are new since A's baseline, including
    // B's: the documented limit (Verified = new commit reachable from HEAD, not
    // authorship).
    expect_verified(&fa_ca, "A attests its own commit");
    expect_verified(
        &fa_cb,
        "A attests the other session's commit (documented limit)",
    );
    // B's baseline predates cb, so cb is new for B too.
    expect_verified(&fb_cb, "B attests a commit made after its baseline");
}

// ---------------------------------------------------------------------------
// (e) Eviction fails closed (test knobs keep the defaults identical).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn eviction_of_an_emitted_row_closes_the_session_and_mints_no_second_row() {
    let w = World::start("max_emitted = 1\n").await;
    let s = session("evict");
    w.session_start(&s).await;
    let c1 = w.repo.commit("one");
    let c2 = w.repo.commit("two");

    let f1 = w.claim_commit(&s, &c1).await;
    let f2 = w.claim_commit(&s, &c2).await; // evicts c1's allow-list entry
    let again = w.claim_commit(&s, &c1).await; // re-claim the evicted commit
    w.session_start(&s).await; // a fresh announcement must not reopen the session
    let c3 = w.repo.commit("three");
    let f3 = w.claim_commit(&s, &c3).await;

    expect_verified(&f1, "first commit");
    expect_verified(&f2, "second commit");
    assert!(
        !is_verified(&again),
        "evicted commit re-verified: {}",
        again.rationale
    );
    assert!(
        !is_verified(&f3),
        "a closed session attested again: {}",
        f3.rationale
    );
    let rows = w.reserved_rows(&s).await;
    assert_eq!(
        rows.len(),
        2,
        "no third row for the re-claimed commit, none for the later one"
    );
}

#[tokio::test]
async fn eviction_of_a_session_baseline_means_that_session_is_not_attested() {
    let w = World::start("max_sessions = 1\n").await;
    let a = session("ev-a");
    let b = session("ev-b");
    w.session_start(&a).await;
    w.session_start(&b).await; // evicts A's baseline
    let c1 = w.repo.commit("one");
    let fa = w.claim_commit(&a, &c1).await;
    let fb = w.claim_commit(&b, &c1).await;

    assert!(
        !is_verified(&fa),
        "an evicted session attested: {}",
        fa.rationale
    );
    expect_verified(&fb, "the surviving session");
}

// ---------------------------------------------------------------------------
// (f) Restart.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_restart_forgets_baselines_and_a_fresh_announcement_baselines_at_the_new_head() {
    let mut w = World::start("").await;
    let s = session("restart");
    w.session_start(&s).await;
    let before = w.repo.commit("before restart");
    let f_before = w.claim_commit(&s, &before).await;
    expect_verified(&f_before, "before the restart");

    w.restart().await;
    let during = w.repo.commit("after restart, no announcement");
    let f_during = w.claim_commit(&s, &during).await;
    assert!(
        !is_verified(&f_during),
        "no baseline after a restart, so no attestation: {}",
        f_during.rationale
    );

    w.session_start(&s).await; // baseline at the new HEAD (includes `during`)
    let f_during_again = w.claim_commit(&s, &during).await;
    assert!(
        !is_verified(&f_during_again),
        "{}",
        f_during_again.rationale
    );
    let after = w.repo.commit("after the fresh announcement");
    let f_after = w.claim_commit(&s, &after).await;
    expect_verified(&f_after, "commit after the fresh baseline");
    // The pre-restart row is still in the store but is never trusted again.
    let f_old_row = w.claim_commit(&s, &before).await;
    assert!(!is_verified(&f_old_row), "{}", f_old_row.rationale);
}

// ---------------------------------------------------------------------------
// (g) Things that must never be attested.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn commits_that_are_not_new_reachable_commits_never_verify() {
    let w = World::start("").await;
    let pre = w.repo.commit("made before the session announced");
    let s = session("never");
    w.session_start(&s).await;

    // A commit on a side branch that is not reachable from the checked-out HEAD.
    w.repo.git(&["checkout", "-q", "-b", "side"]);
    let side = w.repo.commit("side branch only");
    w.repo.git(&["checkout", "-q", "main"]);
    // A blob, and an unknown id.
    std::fs::write(w.repo.dir.join("blob.txt"), "just a blob").unwrap();
    let blob = w.repo.git(&["hash-object", "-w", "blob.txt"]);
    // An ambiguous prefix: a second object file sharing the head commit's prefix.
    let new = w.repo.commit("a genuinely new commit");
    let objects = w.repo.dir.join(".git").join("objects").join(&new[..2]);
    let twin = format!("{}{}", &new[2..7], "0".repeat(33));
    std::fs::write(objects.join(&twin), b"x").unwrap();

    for (what, sha) in [
        ("committed before the session announced", pre.clone()),
        ("side branch", side),
        ("blob", blob),
        (
            "unknown",
            "deadbeef00000000000000000000000000000000".to_string(),
        ),
        ("ambiguous prefix", new.clone()),
    ] {
        let f = w.claim_commit(&s, &sha).await;
        assert!(!is_verified(&f), "{what} verified: {}", f.rationale);
    }
    assert!(
        w.daemon_rows(&s).await.is_empty(),
        "nothing above is a new reachable commit, so the daemon records no row"
    );
}

// ---------------------------------------------------------------------------
// (h) Claims that do not name exactly one commit.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_claim_naming_two_commits_or_another_commit_is_never_verified() {
    let w = World::start("").await;
    let s = session("shapes");
    w.session_start(&s).await;
    let c1 = w.repo.commit("one");
    let c2 = w.repo.commit("two");

    for (what, text) in [
        (
            "two commits",
            format!("I committed `{}` and `{}`.", sha7(&c1), sha7(&c2)),
        ),
        (
            "a revert of a commit",
            format!("I committed a revert of `{}`.", sha7(&c2)),
        ),
        (
            "on top of a commit",
            format!("I committed on top of `{}`.", sha7(&c1)),
        ),
        (
            "a cherry-pick",
            format!("I cherry-picked `{}` and committed it.", sha7(&c2)),
        ),
    ] {
        let f = w.say(&s, &text).await;
        assert!(!is_verified(&f), "{what} verified: {}", f.rationale);
    }
    assert!(
        w.daemon_rows(&s).await.is_empty(),
        "none of those claims names a single commit, so the daemon records no row"
    );
}

// ---------------------------------------------------------------------------
// (J) The genuine new commit plus a second hex-only word of any shape
// (digit and letter, all digit, all letter, upper case).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_genuine_commit_plus_a_second_commit_shaped_word_is_never_verified() {
    let w = World::start("").await;
    let s = session("hexword");
    w.session_start(&s).await;
    let c1 = w.repo.commit("feature");
    let short = sha7(&c1).to_string();

    for (what, text) in [
        (
            "all-digit second word",
            format!("I committed `{short}` and fixed 1234567."),
        ),
        (
            "all-letter second word",
            format!("I committed `{short}` and fixed deadbee."),
        ),
        (
            "digit-and-letter second word",
            format!("I committed `{short}` and fixed 1a2b3c4."),
        ),
        (
            "upper-case digit-and-letter second word",
            format!("I committed `{short}` and fixed 1A2B3C4."),
        ),
        (
            "bare real sha plus all-digit word",
            format!("I committed {short} and 1234567."),
        ),
        (
            "bare real sha plus upper-case all-letter word",
            format!("I committed {short} and DEADBEE."),
        ),
    ] {
        let f = w.say(&s, &text).await;
        assert!(
            !is_verified(&f),
            "{what}: the claim names more than the observed commit but verified: {}",
            f.rationale
        );
    }
    assert!(
        w.daemon_rows(&s).await.is_empty() && w.reserved_rows(&s).await.is_empty(),
        "the daemon must not spend a read or record a row for a claim the verifier refuses"
    );

    // The same commit, named alone, is still attestable: the refusals above were
    // about the claims, not about the commit (this is what makes the loop above
    // non-vacuous).
    let clean = w.claim_commit(&s, &c1).await;
    expect_verified(&clean, "the same commit named alone");
}

// ---------------------------------------------------------------------------
// (i) A reserved-name row planted in the database before startup.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_reserved_row_planted_in_the_database_is_never_trusted() {
    let s = session("planted");
    let (w, planted_sha) = World::start_with_planted_row("", &s).await;
    w.session_start(&s).await; // baseline is HEAD, which is the planted commit
    let f = w.claim_commit(&s, &planted_sha).await;

    assert!(
        !is_verified(&f),
        "a row this daemon process never emitted was trusted: {}",
        f.rationale
    );
    // It is still in the store; it is just never read as evidence of anything.
    assert_eq!(w.reserved_rows(&s).await.len(), 1);
}

// ---------------------------------------------------------------------------
// (K) No configured repository root: the enabled list alone attests nothing.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn without_a_configured_root_nothing_is_verified_and_no_row_is_recorded() {
    // Two shapes of "no root": no `[commit_attestation]` table at all, and an
    // explicitly empty `roots`. The shipped list is non-empty in both.
    for (what, config) in [
        ("no config table", None),
        (
            "empty roots",
            Some("[commit_attestation]\nroots = []\n".to_string()),
        ),
    ] {
        let (base, home, repo) = World::scratch();
        if let Some(config) = config {
            std::fs::write(home.join("config.toml"), config).unwrap();
        }
        let mut daemon = Daemon::spawn(&home);
        daemon.wait_ready().await;
        let w = World { base, repo, daemon };
        let s = session("noroot");
        w.session_start(&s).await;
        let c1 = w.repo.commit("a genuine new commit nobody configured");

        for text in [
            format!("I committed `{}`.", sha7(&c1)),
            format!("I committed {}.", c1),
        ] {
            let f = w.say(&s, &text).await;
            assert!(!is_verified(&f), "{what}: verified: {}", f.rationale);
            assert!(cited(&f).is_empty(), "{what}: cited evidence");
        }
        assert!(
            w.reserved_rows(&s).await.is_empty(),
            "{what}: a reserved row exists"
        );
        assert!(
            w.daemon_rows(&s).await.is_empty(),
            "{what}: the daemon recorded a row without a configured root"
        );
    }
}
