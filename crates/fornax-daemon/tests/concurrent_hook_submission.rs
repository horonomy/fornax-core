//! FORNX-13 gap closure: "WAL/concurrency behavior is tested under realistic
//! hook submission concurrency" was an unchecked acceptance criterion — no
//! test exercised the daemon's serialization (see `AppState::processing` in
//! `crates/fornax-daemon/src/main.rs`, added for FORNX-281) under *real*
//! concurrent hook submissions. This closes that gap against a live daemon
//! process, mirroring `adversarial_daemon_input.rs`'s harness shape (real
//! `fornax-daemon` + `fornax-hook-claude` binaries, isolated
//! `$FORNAX_HOME`, bounded async polling, no fixed sleeps) rather than
//! calling `handle_message` in-process, which would prove nothing about
//! real OS-level connection races.
//!
//! Two concurrency shapes are exercised:
//! 1. Many independent sessions submitted at once (cross-session isolation
//!    under load: no session's events/claims/findings bleed into another's).
//! 2. A two-phase barrier across many sessions: every session's PostToolUse
//!    fired as N truly-concurrent connections, then (once every session's
//!    Evidence is confirmed durable) every session's Stop fired as N more
//!    truly-concurrent connections — maximizing real contention on the
//!    daemon's single global `processing` mutex while keeping each
//!    session's own Evidence-before-Claim ordering an actual host-side
//!    guarantee rather than a hopeful race.
//! 3. HORO-1712's `later_connections_claim_never_overtakes_an_earlier_
//!    connections_evidence`: a genuinely simultaneous Post/Stop race for
//!    the *same* session, deliberately raced via two raw UDS connections
//!    rather than the real hook binaries (for precise control over
//!    timing). This case was previously, deliberately, not covered here —
//!    the daemon made no ordering promise for it (`handle_message`'s mutex
//!    alone serializes *processing*, it does not reorder arrival). It now
//!    does: see `run_uds_server`'s doc comment in `crates/fornax-daemon/
//!    src/main.rs` for the actual guarantee and how it's established.
//!
//! Test-only `std::process::Command` use here does not touch fornax-core's
//! production zero-subprocess-spawn invariant, exactly as in
//! `adversarial_daemon_input.rs` (that invariant is asserted there, by
//! source inspection of the production crates; not duplicated here).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fornax_store::Store;
use fornax_types::{
    AgentEvent, CapabilitySignal, Claim, CollectionMethod, EventKind, Evidence, EvidenceKind,
    EvidenceSource, IngestMessage, Provider, RuntimeCapabilities, SignalAvailability, SignalClass,
    TrustClass,
};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use uuid::Uuid;
mod common;
use common::free_tcp_port;

fn workspace_bin(name: &str) -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crates/<name> is two levels below the workspace root");
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let path = workspace_root.join("target").join(profile).join(name);
    assert!(
        path.exists(),
        "expected workspace binary at {path:?} — run `cargo build --workspace` first"
    );
    path
}

struct DaemonHandle {
    child: Child,
    home: PathBuf,
    port: u16,
    log_path: PathBuf,
}

impl DaemonHandle {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn log_contents(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::fs::remove_dir_all(&self.home).ok();
    }
}

/// See the equivalent function in `adversarial_daemon_input.rs` for why
/// `/tmp` (not `std::env::temp_dir()`) and an OS-assigned ephemeral port.
async fn start_daemon() -> DaemonHandle {
    let home = PathBuf::from("/tmp").join(format!("fnx-conc-{}", short_id()));
    std::fs::create_dir_all(&home).expect("create scratch FORNAX_HOME");
    let port = free_tcp_port();
    let log_path = home.join("daemon.log");
    let log_file = std::fs::File::create(&log_path).expect("create daemon log file");
    let log_file_err = log_file.try_clone().expect("clone log file handle");

    let child = Command::new(workspace_bin("fornax-daemon"))
        .env("FORNAX_HOME", &home)
        .env("FORNAX_HTTP_PORT", port.to_string())
        .env("RUST_LOG", "info")
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_file_err))
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn fornax-daemon");

    let mut handle = DaemonHandle {
        child,
        home,
        port,
        log_path,
    };

    wait_for(Duration::from_secs(10), || {
        let alive = handle.is_alive();
        let ready = alive && fornax_status(&handle) != "🛡 fornax: daemon unreachable";
        if !alive {
            panic!(
                "daemon exited during startup; log:\n{}",
                handle.log_contents()
            );
        }
        async move { ready }
    })
    .await;

    handle
}

async fn wait_for<F, Fut>(timeout: Duration, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check().await {
            return;
        }
        if tokio::time::Instant::now() > deadline {
            panic!("condition not met within {timeout:?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn fornax_status(daemon: &DaemonHandle) -> String {
    let out = Command::new(workspace_bin("fornax"))
        .arg("status")
        .env("FORNAX_HTTP_PORT", daemon.port.to_string())
        .env("FORNAX_HOME", &daemon.home)
        .output()
        .expect("run fornax status");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Fire-and-forget from the caller's point of view except for the exit
/// code: spawns its own fresh `fornax-hook-claude` process/UDS connection,
/// exactly as a real Claude Code hook invocation would — this is the unit
/// of concurrency the test races. Takes `$FORNAX_HOME` directly (not a
/// `DaemonHandle`) so it can be called from a `spawn_blocking` closure that
/// only owns the handful of plain, `Send`-friendly values it needs.
fn send_hook(home: &Path, stdin: &[u8]) -> i32 {
    let mut child = Command::new(workspace_bin("fornax-hook-claude"))
        .env("FORNAX_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fornax-hook-claude");
    child
        .stdin
        .take()
        .expect("hook stdin handle")
        .write_all(stdin)
        .expect("write hook stdin");
    let out = child.wait_with_output().expect("wait for hook to exit");
    out.status.code().unwrap_or(-1)
}

async fn open_store(daemon: &DaemonHandle) -> Store {
    Store::open(daemon.home.join("fornax.db"))
        .await
        .expect("open store db")
}

fn short_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_string()
}

/// Wait for a decoded, non-purged ExitCode row linked to this session's real
/// Claude PostToolUse event and carrying the exact fixture observation.
async fn wait_for_post_tool_evidence(store: &Store, session: &str) -> Evidence {
    let session = session.to_owned();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let events = store
            .events_for_session(&session)
            .await
            .unwrap_or_else(|error| panic!("read events for {session}: {error}"));
        let post_event_ids: std::collections::HashSet<_> = events
            .iter()
            .filter(|event| {
                event.provider == Provider::ClaudeCode && event.kind == EventKind::PostToolUse
            })
            .map(|event| event.id)
            .collect();
        let outcome = store
            .evidence_for_session(&session)
            .await
            .unwrap_or_else(|error| panic!("read evidence for {session}: {error}"));
        assert!(
            outcome.failed.is_empty(),
            "evidence decode failed for {session}: failed={:?}, decoded_rows={}, post_event_ids={post_event_ids:?}",
            outcome.failed,
            outcome.evidence.len()
        );
        let matching: Vec<_> = outcome
            .evidence
            .iter()
            .filter(|evidence| {
                !evidence.evidence_purged
                    && evidence.kind == EvidenceKind::ExitCode
                    && evidence.session_id == session
                    && post_event_ids.contains(&evidence.source_event_id)
                    && evidence.payload.get("command").and_then(|v| v.as_str())
                        == Some("cargo test --workspace")
                    && evidence.payload.get("exit_code").and_then(|v| v.as_i64()) == Some(0)
                    && evidence.payload.get("heuristic").and_then(|v| v.as_bool()) == Some(false)
            })
            .cloned()
            .collect();
        assert!(
            matching.len() <= 1,
            "duplicate expected evidence for {session}: matching={matching:?}, post_event_ids={post_event_ids:?}"
        );
        if let Some(evidence) = matching.into_iter().next() {
            return evidence;
        }
        if tokio::time::Instant::now() >= deadline {
            let evidence_rows: Vec<_> = outcome
                .evidence
                .iter()
                .map(|evidence| {
                    (
                        evidence.id,
                        evidence.source_event_id,
                        evidence.kind,
                        evidence.evidence_purged,
                        &evidence.payload,
                    )
                })
                .collect();
            panic!(
                "expected PostToolUse ExitCode evidence before 15s for {session}; events={}, post_event_ids={post_event_ids:?}, decoded_rows={}, evidence_rows={evidence_rows:?}, failed={:?}",
                events.len(),
                outcome.evidence.len(),
                outcome.failed
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn post_tool_use_payload(session_id: &str, exit_code: i64) -> Vec<u8> {
    // FORNX-477: Verified needs the runner's own passing summary, not just exit 0.
    let stdout = if exit_code == 0 {
        "running 3 tests\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    } else {
        ""
    };
    serde_json::json!({
        "hook_event_name": "PostToolUse",
        "session_id": session_id,
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test --workspace"},
        "tool_response": {"exit_code": exit_code, "stdout": stdout, "stderr": ""}
    })
    .to_string()
    .into_bytes()
}

fn stop_payload(transcript_path: &Path, session_id: &str) -> Vec<u8> {
    serde_json::json!({
        "hook_event_name": "Stop",
        "session_id": session_id,
        "transcript_path": transcript_path.to_str().unwrap()
    })
    .to_string()
    .into_bytes()
}

fn write_passed_transcript(home: &Path, session_id: &str) -> PathBuf {
    let transcript_path = home.join(format!("{session_id}-transcript.jsonl"));
    std::fs::write(
        &transcript_path,
        serde_json::json!({
            "type": "assistant",
            "message": {"content": [{"type": "text", "text": "All tests passed."}]}
        })
        .to_string(),
    )
    .expect("write transcript");
    transcript_path
}

/// Concurrency shape 1: N independent sessions, each a complete
/// PostToolUse(exit 0) + Stop("All tests passed") pair, all launched at
/// once (not sequentially awaited) so their OS processes/UDS connections
/// genuinely overlap. Every session must end up with exactly its own
/// event/claim/finding — none lost, none bled into another session.
#[tokio::test]
async fn independent_sessions_submitted_concurrently_are_not_lost_or_mixed_up() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;

    const N: usize = 10;
    let sessions: Vec<String> = (0..N)
        .map(|i| format!("concurrent-independent-{i}-{}", short_id()))
        .collect();

    // Pre-write every transcript before racing the hooks themselves — file
    // creation is not the concurrency behavior under test.
    let transcripts: Vec<PathBuf> = sessions
        .iter()
        .map(|s| write_passed_transcript(&daemon.home, s))
        .collect();

    let mut expected_evidence_by_session = std::collections::HashMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    for (session, transcript_path) in sessions.iter().cloned().zip(transcripts.iter().cloned()) {
        let home = daemon.home.clone();
        let store = store.clone();
        tasks.spawn(async move {
            let post_home = home.clone();
            let post_session = session.clone();
            let post = tokio::task::spawn_blocking(move || {
                send_hook(&post_home, &post_tool_use_payload(&post_session, 0))
            })
            .await
            .expect("post task panicked");
            let evidence = wait_for_post_tool_evidence(&store, &session).await;
            let stop_session = session.clone();
            let stop = tokio::task::spawn_blocking(move || {
                send_hook(&home, &stop_payload(&transcript_path, &stop_session))
            })
            .await
            .expect("stop task panicked");
            (session, post, stop, evidence)
        });
    }
    while let Some(res) = tasks.join_next().await {
        let (session, post_status, stop_status, expected_evidence) =
            res.expect("hook task panicked");
        assert_eq!(post_status, 0, "PostToolUse hook failed for {session}");
        assert_eq!(stop_status, 0, "Stop hook failed for {session}");
        expected_evidence_by_session.insert(session, expected_evidence);
    }

    for session in &sessions {
        wait_for(Duration::from_secs(15), || {
            let store = &store;
            let session = session.clone();
            async move {
                !store
                    .claims_for_session(&session)
                    .await
                    .expect("claims")
                    .is_empty()
            }
        })
        .await;

        let events = store
            .events_for_session(session)
            .await
            .expect("events for session");
        // One PostToolUse (the adapter's normalization of the tool-call
        // event) plus one SessionEnd (the adapter's normalization of the
        // Stop hook itself, independent of the Claim it also extracts) —
        // exactly this session's own two events, none lost, none
        // duplicated, none bled in from another concurrently-submitted
        // session.
        assert_eq!(
            events.len(),
            2,
            "session {session} should have exactly its own two events, got {events:?}"
        );

        let claims = store
            .claims_for_session(session)
            .await
            .expect("claims for session");
        assert_eq!(
            claims.len(),
            1,
            "session {session} should have exactly its own one claim"
        );
        assert!(
            claims[0].text.contains("All tests passed"),
            "session {session} claim text corrupted/mixed up: {}",
            claims[0].text
        );

        // Finding computation runs asynchronously *after* the claim is
        // persisted (verifier dispatch, not part of the claim-write itself),
        // so waiting only for the claim (above) is not sufficient here --
        // under concurrent load (10 sessions racing) it can lag behind the
        // claim by more than a few milliseconds. Poll for it the same way
        // the claim itself is polled for, rather than reading
        // `recent_findings` exactly once immediately after the claim
        // appears (a real, reproducible flake this test previously had:
        // "session ... should produce exactly its own one finding, got 0").
        wait_for(Duration::from_secs(15), || {
            let store = &store;
            let session = session.clone();
            async move {
                store
                    .recent_findings(500)
                    .await
                    .expect("recent findings")
                    .into_iter()
                    .any(|f| f.session_id == session)
            }
        })
        .await;

        let findings: Vec<_> = store
            .recent_findings(500)
            .await
            .expect("recent findings")
            .into_iter()
            .filter(|f| f.session_id == *session)
            .collect();
        assert_eq!(
            findings.len(),
            1,
            "session {session} should produce exactly its own one finding"
        );
        // FORNX-477: the hook's tool_response is the agent's own account, so a
        // passing run is capped at review. This test pins per-session isolation
        // (each finding cites its own evidence, below); the handoff downgrade
        // only rewrites definite verdicts and is covered by the HORO-1712 tests.
        assert_eq!(
            findings[0].verdict, "review",
            "session {session}: a concurrently-submitted PostToolUse(exit 0) + Stop pair \
             should resolve REVIEW (unattested passing run), not {:?}",
            findings[0].verdict
        );
        let evidence = expected_evidence_by_session
            .get(session)
            .expect("session barrier evidence");
        let finding_evidence_ids: Vec<uuid::Uuid> = serde_json::from_str(&findings[0].evidence_ids)
            .unwrap_or_else(|error| panic!("decode finding evidence ids for {session}: {error}"));
        assert!(finding_evidence_ids.contains(&evidence.id),
            "session {session} finding references {finding_evidence_ids:?}, expected its PostToolUse evidence {}",
            evidence.id);
    }
}

/// Concurrency shape 2: a two-phase barrier across many sessions at once —
/// phase 1 fires every session's PostToolUse (the Evidence a Claim needs)
/// as N truly-concurrent OS processes/connections and waits for the store
/// to actually contain all N rows (not just "the hook process exited",
/// which only proves the bytes left the client — the daemon is
/// fire-and-forget with no ack, exactly per the `processing` field's doc
/// comment in `main.rs`); phase 2 then fires every session's Stop as N more
/// truly-concurrent connections. This is the realistic shape of the
/// FORNX-281 hazard: many *different* sessions' Events and Claims all
/// contending for the same global `processing` mutex at once, with each
/// individual session's own Claim only ever dispatched (host-side) after
/// its own Evidence — if the mutex ever let two `handle_message` calls
/// interleave instead of fully serializing, some session here would
/// observe a torn/partial write or an evidence-before-claim ordering
/// violation instead of a clean, deterministic `VERIFIED`.
#[tokio::test]
async fn many_sessions_evidence_then_claim_phases_stay_serialized_under_contention() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;

    const N: usize = 10;
    let sessions: Vec<String> = (0..N)
        .map(|i| format!("concurrent-phased-{i}-{}", short_id()))
        .collect();
    let transcripts: Vec<PathBuf> = sessions
        .iter()
        .map(|s| write_passed_transcript(&daemon.home, s))
        .collect();

    // Phase 1: N PostToolUse hooks, one per session, all dispatched at once.
    let mut post_tasks = tokio::task::JoinSet::new();
    for session in &sessions {
        let home = daemon.home.clone();
        let session = session.clone();
        post_tasks.spawn_blocking(move || send_hook(&home, &post_tool_use_payload(&session, 0)));
    }
    while let Some(res) = post_tasks.join_next().await {
        assert_eq!(
            res.expect("post task panicked"),
            0,
            "a PostToolUse hook failed"
        );
    }

    // Barrier: don't start phase 2 until every session has a decoded,
    // non-purged ExitCode row linked to its real PostToolUse event.
    let mut expected_evidence = std::collections::HashMap::new();
    for session in &sessions {
        expected_evidence.insert(
            session.clone(),
            wait_for_post_tool_evidence(&store, session).await,
        );
    }

    // Phase 2: N Stop hooks, one per session, all dispatched at once —
    // every one of these Claims now genuinely races N-1 *other* sessions'
    // Claims for the daemon's single global `processing` mutex.
    let mut stop_tasks = tokio::task::JoinSet::new();
    for (session, transcript_path) in sessions.iter().cloned().zip(transcripts.iter().cloned()) {
        let home = daemon.home.clone();
        stop_tasks
            .spawn_blocking(move || send_hook(&home, &stop_payload(&transcript_path, &session)));
    }
    while let Some(res) = stop_tasks.join_next().await {
        assert_eq!(res.expect("stop task panicked"), 0, "a Stop hook failed");
    }

    for session in &sessions {
        wait_for(Duration::from_secs(15), || {
            let store = &store;
            let session = session.clone();
            async move {
                store
                    .recent_findings(500)
                    .await
                    .expect("recent findings")
                    .iter()
                    .any(|f| f.session_id == session)
            }
        })
        .await;

        let findings: Vec<_> = store
            .recent_findings(500)
            .await
            .expect("recent findings")
            .into_iter()
            .filter(|f| f.session_id == *session)
            .collect();
        assert_eq!(
            findings.len(),
            1,
            "session {session} should produce exactly one finding under contention"
        );
        // FORNX-477: an unattested passing run is capped at review. The per-session
        // evidence-id checks below carry the isolation guarantee; handoff downgrades
        // are covered by the HORO-1712 tests.
        assert_eq!(
            findings[0].verdict, "review",
            "session {session}: concurrent multi-session contention on the processing mutex \
             must still resolve REVIEW (unattested passing run), not {:?} — a regression here \
             means concurrent Events/Claims from other sessions are affecting this session's \
             finding despite its own decoded evidence being present before phase 2 (FORNX-281)",
            findings[0].verdict
        );
        let claims = store
            .claims_for_session(session)
            .await
            .expect("read phase claims");
        assert_eq!(
            claims.len(),
            1,
            "session {session}: expected exactly one own claim"
        );
        assert_eq!(
            findings[0].claim_id,
            claims[0].id.to_string(),
            "finding belongs to own phase claim"
        );
        let evidence = expected_evidence.get(session).expect("barrier evidence");
        let finding_evidence_ids: Vec<uuid::Uuid> = serde_json::from_str(&findings[0].evidence_ids)
            .unwrap_or_else(|error| panic!("decode finding evidence ids for {session}: {error}"));
        assert!(finding_evidence_ids.contains(&evidence.id),
            "session {session} finding references {finding_evidence_ids:?}, expected its PostToolUse evidence {}",
            evidence.id);

        let events = store
            .events_for_session(session)
            .await
            .expect("events for session");
        assert_eq!(
            events.len(),
            2,
            "session {session} should have exactly its own two events under contention, got {events:?}"
        );
    }
}

/// A late PostToolUse observation cannot retroactively change a finding
/// computed when Stop's claim arrived first. This documents the existing
/// processing-order limitation without weakening the positive tests.
#[tokio::test]
async fn evidence_ingested_after_claim_does_not_rewrite_the_finding() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;
    let session = format!("concurrent-late-evidence-{}", short_id());
    let transcript = write_passed_transcript(&daemon.home, &session);

    let stop_home = daemon.home.clone();
    let stop_session = session.clone();
    let stop_status = tokio::task::spawn_blocking(move || {
        send_hook(&stop_home, &stop_payload(&transcript, &stop_session))
    })
    .await
    .expect("stop task panicked");
    assert_eq!(stop_status, 0, "Stop hook failed");

    wait_for(Duration::from_secs(15), || {
        let store = &store;
        let session = session.clone();
        async move {
            !store
                .findings_for_session(&session)
                .await
                .expect("read own findings before late evidence")
                .is_empty()
        }
    })
    .await;
    let mut initial = store
        .findings_for_session(&session)
        .await
        .expect("read initial own findings");
    assert_eq!(
        initial.len(),
        1,
        "expected exactly one finding before late evidence"
    );
    let before = initial.pop().expect("initial own finding");
    assert_eq!(
        before.verdict, "unverified",
        "claim arrived before evidence; rationale={}",
        before.rationale
    );

    let post_home = daemon.home.clone();
    let post_session = session.clone();
    let post_status = tokio::task::spawn_blocking(move || {
        send_hook(&post_home, &post_tool_use_payload(&post_session, 0))
    })
    .await
    .expect("post task panicked");
    assert_eq!(post_status, 0, "late PostToolUse hook failed");
    let late_evidence = wait_for_post_tool_evidence(&store, &session).await;

    let mut later = store
        .findings_for_session(&session)
        .await
        .expect("read own findings after late evidence");
    assert_eq!(
        later.len(),
        1,
        "expected exactly one finding after late evidence"
    );
    let after = later
        .pop()
        .expect("own finding remains present after late evidence");
    let claims = store
        .claims_for_session(&session)
        .await
        .expect("read late-evidence claims");
    assert_eq!(claims.len(), 1, "expected exactly one own claim");
    assert_eq!(after.claim_id, claims[0].id.to_string());
    let events = store
        .events_for_session(&session)
        .await
        .expect("read late-evidence events");
    assert_eq!(events.len(), 2, "expected own Stop and PostToolUse events");
    assert_eq!(after.id, before.id, "late evidence replaced the finding");
    assert_eq!(
        after.verdict, "unverified",
        "late evidence rewrote the verdict; rationale={}",
        after.rationale
    );
    let after_evidence_ids: Vec<uuid::Uuid> =
        serde_json::from_str(&after.evidence_ids).expect("decode post-ingest finding evidence ids");
    assert!(
        !after_evidence_ids.contains(&late_evidence.id),
        "late evidence {} was retroactively attached to finding {:?}",
        late_evidence.id,
        after_evidence_ids
    );
}

/// HORO-1712: the race the module doc comment above said was "deliberately
/// not used here" because, before this ticket's fix, the daemon made no
/// ordering promise for it. Now it does -- see `run_uds_server`'s doc
/// comment in `crates/fornax-daemon/src/main.rs`. This drives two raw UDS
/// connections directly (bypassing the hook binaries) for precise control
/// over timing and payload shape: connection A (PostToolUse-shaped:
/// Capabilities, Event, then a deliberately delayed Evidence with
/// `exit_code=1`) opened first, connection B (Stop-shaped: just a Claim)
/// opened immediately after A, before A has sent its delayed Evidence line.
///
/// Before this fix: both connections spawn independent tasks the instant
/// each is accepted; the `processing` mutex is released between A's own
/// lines, so B's single-line Claim can acquire it and verify against
/// whatever evidence already exists -- which at that moment is none,
/// producing a false `unverified` (or, with a stale prior-session row,
/// a false `verified`/`contradicted`) instead of waiting for A's real
/// exit_code=1 evidence.
///
/// After this fix: B's connection cannot even be `accept()`-ed until A's
/// `drain_in_order` finishes (A's three lines arrive well inside
/// `DRAIN_READ_BUDGET`), so the Claim always verifies against the real,
/// complete evidence.
async fn connect_raw(home: &Path) -> UnixStream {
    UnixStream::connect(home.join("fornax.sock"))
        .await
        .expect("connect to daemon UDS socket")
}

async fn send_line(stream: &mut UnixStream, msg: &IngestMessage) {
    let mut line = serde_json::to_string(msg).expect("serialize ingest message");
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .expect("write ingest line");
}

/// `notes["session_id"]` is the reserved transport field `handle_message`'s
/// `Capabilities` arm reads to key the in-memory cache when no Event has
/// set `session_hint` yet (see `RuntimeCapabilities::notes`'s own doc
/// comment) -- without it the daemon drops this announcement silently and
/// `Claim` falls back to `default_unknown_caps()`, which has no observable
/// signals at all.
fn observable_caps(session_id: &str) -> RuntimeCapabilities {
    RuntimeCapabilities {
        schema_version: 1,
        provider: Provider::ClaudeCode,
        signals: vec![CapabilitySignal {
            class: SignalClass::ToolTrace,
            state: SignalAvailability::Available,
            detail: None,
        }],
        notes: std::collections::HashMap::from([(
            "session_id".to_string(),
            session_id.to_string(),
        )]),
    }
}

#[tokio::test]
async fn later_connections_claim_never_overtakes_an_earlier_connections_evidence() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;
    let session = format!("concurrent-order-{}", short_id());
    let now = chrono::Utc::now().to_rfc3339();

    let event_id = Uuid::new_v4();
    let event = AgentEvent {
        id: event_id,
        session_id: session.clone(),
        provider: Provider::ClaudeCode,
        kind: EventKind::PostToolUse,
        observed_at: now.clone(),
        tool_name: Some("Bash".to_string()),
        tool_input: Some(serde_json::json!({"command": "cargo test"})),
        tool_response: Some(serde_json::json!({"exit_code": 1})),
        raw: serde_json::json!({}),
    };
    let evidence = Evidence {
        id: Uuid::new_v4(),
        session_id: session.clone(),
        source_event_id: event_id,
        kind: EvidenceKind::ExitCode,
        observed_at: now.clone(),
        payload: serde_json::json!({"command": "cargo test", "exit_code": 1}),
        provenance: "claude_code:PostToolUse:Bash#tool_response".to_string(),
        // FORNX-431 slice 4: this fixture simulates real exit-code evidence
        // arriving over UDS (see `send_hook`/raw-connection submission
        // below) -- admission now requires a registered collector identity,
        // matching the real `claude_bash_exit_code_sensor_v1` sensor this
        // scenario is standing in for (`fornax-adapter-claude`'s real
        // `collect_claude_bash_exit_code`), not a bare `None`.
        source: Some(EvidenceSource::now(
            "claude_bash_exit_code_sensor_v1",
            TrustClass::AgentAdjacent,
            Some(Provider::ClaudeCode),
            CollectionMethod::HookCallback,
            None,
        )),
        extension: None,
        evidence_purged: false,
    };
    let claim = Claim {
        id: Uuid::new_v4(),
        session_id: session.clone(),
        source_event_id: event_id,
        text: "All tests passed".to_string(),
        subject: "test_result".to_string(),
        claimed_at: now.clone(),
    };

    let mut conn_a = connect_raw(&daemon.home).await;
    send_line(
        &mut conn_a,
        &IngestMessage::Capabilities(observable_caps(&session)),
    )
    .await;
    send_line(&mut conn_a, &IngestMessage::Event(event)).await;

    // Wait for the Event itself to be durably stored before racing Evidence
    // against the Claim below -- isolates the specific race under test
    // (connection A's 2nd message vs. connection B's 1st message) from a
    // second, unrelated race (B's Claim jumping ahead of A's 1st message,
    // the Event it foreign-keys against) that the daemon has never claimed
    // to close and this test does not exist to prove.
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !store
                .events_for_session(&session)
                .await
                .expect("read events")
                .is_empty()
            {
                break;
            }
            if tokio::time::Instant::now() > deadline {
                panic!("connection A's Event never persisted");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // Open B immediately after A's Event is confirmed stored, before A's
    // Evidence line -- the window the pre-fix race needed. Critically, A's
    // Evidence and B's Claim are then sent *concurrently* (not one after
    // the other in program order): on unpatched code this is what actually
    // lets B's simpler single-message connection win the daemon's mutex
    // before A's Evidence commits. A sequential "send A's Evidence, await
    // it, then send B's Claim" would never exercise the race at all, since
    // the daemon generally finishes processing A's tiny Evidence well
    // before this test process could even open and write to B.
    let mut conn_b = connect_raw(&daemon.home).await;

    let send_a = async {
        send_line(&mut conn_a, &IngestMessage::Evidence(evidence)).await;
        drop(conn_a); // EOF: a one-shot hook connection closing after it sends.
    };
    let send_b = async {
        send_line(&mut conn_b, &IngestMessage::Claim(claim)).await;
        drop(conn_b);
    };
    tokio::join!(send_a, send_b);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if !store
            .findings_for_session(&session)
            .await
            .expect("read findings")
            .is_empty()
        {
            break;
        }
        if tokio::time::Instant::now() > deadline {
            panic!(
                "no finding appeared within 5s; daemon log:\n{}",
                daemon.log_contents()
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut findings = store
        .findings_for_session(&session)
        .await
        .expect("read findings");
    assert_eq!(findings.len(), 1, "expected exactly one finding");
    let finding = findings.pop().expect("one finding");
    assert_eq!(
        finding.verdict, "contradicted",
        "the Claim must verify against connection A's real exit_code=1 evidence, not an \
         incomplete read taken before it was persisted; rationale={}",
        finding.rationale
    );
    let evidence_ids: Vec<Uuid> =
        serde_json::from_str(&finding.evidence_ids).expect("decode finding evidence ids");
    assert!(
        !evidence_ids.is_empty(),
        "finding must cite the real evidence, not an empty/stale read"
    );
}

/// A long-lived connection (e.g. `fornax-hook-codex`'s rollout tailer,
/// `fornax-hook-opencode`'s persistent bridge) must not stall the accept
/// loop -- and therefore must not stall a later one-shot hook -- beyond
/// `run_uds_server`'s bounded drain window.
#[tokio::test]
async fn an_idle_long_lived_connection_does_not_block_a_later_one_shot_connection() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;

    // Connection A: opens, sends nothing, stays open (simulating a tailer
    // that has connected but has no lines to send yet).
    let _conn_a = connect_raw(&daemon.home).await;

    // Connection B must still be served promptly even though A is still
    // open and will remain so for the rest of this test.
    let session = format!("concurrent-handoff-{}", short_id());
    let transcript = write_passed_transcript(&daemon.home, &session);
    let home = daemon.home.clone();
    let hook_session = session.clone();
    let status = tokio::task::spawn_blocking(move || {
        send_hook(&home, &stop_payload(&transcript, &hook_session))
    })
    .await
    .expect("stop task panicked");
    assert_eq!(status, 0, "Stop hook failed");

    wait_for(Duration::from_secs(10), || {
        let store = &store;
        let session = session.clone();
        async move {
            !store
                .events_for_session(&session)
                .await
                .expect("read events")
                .is_empty()
        }
    })
    .await;
}

/// HORO-1712, second independent adversarial review round: the turnstile
/// only orders *entry into draining*, not *evidence completeness by
/// Claim-evaluation time*. A connection relinquishes its turn the instant
/// it's handed off (see `TurnGuard`/`drop(guard)` in `handle_connection_in_turn`),
/// *before* its remaining evidence is actually written -- a later ticket's
/// Claim can therefore be evaluated while this connection is still mid-
/// handoff and bind to currently-visible (but about to be superseded)
/// evidence.
///
/// Reproduces the review's "dangerous direction" finding: an earlier,
/// unrelated evidence row already exists for this session, and connection A
/// reports a new event, then goes idle well past `DRAIN_READ_BUDGET` without
/// sending its Evidence -- forcing a handoff. The stale row is a *failing*
/// run (`exit_code=1`) and the late evidence a passing one: since FORNX-477 an
/// unattested passing run is capped at `review` on its own, so only a definite
/// `contradicted` can show the handoff guard downgrading. While A is
/// mid-handoff, connection B's Claim ("All tests passed") is evaluated.
///
/// Before the `pending_handoff` fix: `TestResultVerifier` picks the only
/// evidence currently visible -- the stale, unrelated `exit_code=1` row --
/// and returns a confident `contradicted`, not merely an early/conservative
/// `unverified`. That is a wrong answer, not just an incomplete one.
///
/// After the fix: the session has a handoff in flight, so a definite
/// finding is downgraded to `review` rather than bound to possibly-stale
/// evidence. Once A's real evidence later lands, nothing about this
/// finding has asserted something false in the meantime.
#[tokio::test]
async fn claim_evaluated_during_a_handoff_is_downgraded_not_falsely_bound_to_stale_evidence() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;
    let session = format!("handoff-stale-{}", short_id());
    let now = chrono::Utc::now().to_rfc3339();

    // Prerequisite: an earlier, unrelated *passing* evidence row already on
    // record for this session -- fully persisted and connection closed
    // before the real race below even starts.
    let old_event_id = Uuid::new_v4();
    let old_event = AgentEvent {
        id: old_event_id,
        session_id: session.clone(),
        provider: Provider::ClaudeCode,
        kind: EventKind::PostToolUse,
        observed_at: now.clone(),
        tool_name: Some("Bash".to_string()),
        tool_input: Some(serde_json::json!({"command": "cargo test"})),
        tool_response: Some(serde_json::json!({"exit_code": 1})),
        raw: serde_json::json!({}),
    };
    let old_evidence = Evidence {
        id: Uuid::new_v4(),
        session_id: session.clone(),
        source_event_id: old_event_id,
        kind: EvidenceKind::ExitCode,
        observed_at: now.clone(),
        payload: serde_json::json!({"command": "cargo test", "exit_code": 1}),
        provenance: "claude_code:PostToolUse:Bash#tool_response".to_string(),
        // FORNX-431 slice 4: this fixture simulates real exit-code evidence
        // arriving over UDS (see `send_hook`/raw-connection submission
        // below) -- admission now requires a registered collector identity,
        // matching the real `claude_bash_exit_code_sensor_v1` sensor this
        // scenario is standing in for (`fornax-adapter-claude`'s real
        // `collect_claude_bash_exit_code`), not a bare `None`.
        source: Some(EvidenceSource::now(
            "claude_bash_exit_code_sensor_v1",
            TrustClass::AgentAdjacent,
            Some(Provider::ClaudeCode),
            CollectionMethod::HookCallback,
            None,
        )),
        extension: None,
        evidence_purged: false,
    };

    let mut setup = connect_raw(&daemon.home).await;
    send_line(
        &mut setup,
        &IngestMessage::Capabilities(observable_caps(&session)),
    )
    .await;
    send_line(&mut setup, &IngestMessage::Event(old_event)).await;
    send_line(&mut setup, &IngestMessage::Evidence(old_evidence)).await;
    drop(setup);

    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let read = store
                .evidence_for_session(&session)
                .await
                .expect("read evidence");
            if !read.evidence.is_empty() {
                break;
            }
            if tokio::time::Instant::now() > deadline {
                panic!("setup evidence never persisted");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // Connection A: report a new event, then go idle without sending its
    // Evidence -- past `DRAIN_READ_BUDGET` (1s in production), forcing a
    // handoff before the real, contradicting exit_code=1 evidence ever
    // arrives.
    let new_event_id = Uuid::new_v4();
    let new_event = AgentEvent {
        id: new_event_id,
        session_id: session.clone(),
        provider: Provider::ClaudeCode,
        kind: EventKind::PostToolUse,
        observed_at: now.clone(),
        tool_name: Some("Bash".to_string()),
        tool_input: Some(serde_json::json!({"command": "cargo test"})),
        tool_response: Some(serde_json::json!({"exit_code": 0})),
        raw: serde_json::json!({}),
    };
    let mut conn_a = connect_raw(&daemon.home).await;
    send_line(&mut conn_a, &IngestMessage::Event(new_event)).await;

    // Real margin past the 1s drain budget so A is definitely handed off
    // before B's Claim is sent -- this reproduces "B evaluated while A is
    // mid-handoff", not the already-covered same-generation race.
    tokio::time::sleep(Duration::from_millis(1400)).await;

    let claim = Claim {
        id: Uuid::new_v4(),
        session_id: session.clone(),
        source_event_id: new_event_id,
        text: "All tests passed".to_string(),
        subject: "test_result".to_string(),
        claimed_at: now.clone(),
    };
    let mut conn_b = connect_raw(&daemon.home).await;
    send_line(&mut conn_b, &IngestMessage::Claim(claim)).await;
    drop(conn_b);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let finding = loop {
        let mut findings = store
            .findings_for_session(&session)
            .await
            .expect("read findings");
        if let Some(finding) = findings.pop() {
            break finding;
        }
        if tokio::time::Instant::now() > deadline {
            panic!(
                "no finding appeared within 5s; daemon log:\n{}",
                daemon.log_contents()
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    assert_eq!(
        finding.verdict, "review",
        "a Claim evaluated while connection A is still mid-handoff must be downgraded \
         to review, never bound confidently to the stale exit_code=1 evidence as \
         contradicted (or any other definite verdict); rationale={}",
        finding.rationale
    );
    // Review is also what an unattested passing run is capped at (FORNX-477),
    // so the verdict alone would not show the handoff guard worked: the stale
    // row is a failing run, a definite Contradicted unless downgraded.
    assert!(
        finding
            .rationale
            .contains("downgraded from a definite verdict"),
        "the finding must have been downgraded by the handoff guard (HORO-1712), not \
         merely capped; rationale={}",
        finding.rationale
    );

    // Complete A: send its real, contradicting evidence, so the connection
    // (and this test's daemon process) ends cleanly.
    let new_evidence = Evidence {
        id: Uuid::new_v4(),
        session_id: session.clone(),
        source_event_id: new_event_id,
        kind: EvidenceKind::ExitCode,
        observed_at: now.clone(),
        payload: serde_json::json!({"command": "cargo test", "exit_code": 0}),
        provenance: "claude_code:PostToolUse:Bash#tool_response".to_string(),
        // FORNX-431 slice 4: this fixture simulates real exit-code evidence
        // arriving over UDS (see `send_hook`/raw-connection submission
        // below) -- admission now requires a registered collector identity,
        // matching the real `claude_bash_exit_code_sensor_v1` sensor this
        // scenario is standing in for (`fornax-adapter-claude`'s real
        // `collect_claude_bash_exit_code`), not a bare `None`.
        source: Some(EvidenceSource::now(
            "claude_bash_exit_code_sensor_v1",
            TrustClass::AgentAdjacent,
            Some(Provider::ClaudeCode),
            CollectionMethod::HookCallback,
            None,
        )),
        extension: None,
        evidence_purged: false,
    };
    send_line(&mut conn_a, &IngestMessage::Evidence(new_evidence)).await;
    drop(conn_a);
}

/// HORO-1712, fifth independent adversarial review round: `pending_handoff`'s
/// per-session tracking must be refcounted, not a plain set/flag -- a
/// session can legitimately have more than one handed-off connection in
/// flight at once (e.g. both a Codex rollout tailer and an opencode bridge
/// connected for the same session). Proves the survivor case directly:
/// two connections for the *same* session both go mid-handoff, the first
/// one closes (its `HandoffGuard` drops), and a Claim evaluated while the
/// *second* is still open must still be downgraded to `review` -- if the
/// refcount were instead a plain set/bool, the first connection's `Drop`
/// would have cleared the session's pending marker entirely, even though
/// the second handoff is still genuinely in flight, and the Claim would
/// wrongly resolve to a confident `contradicted` against the same kind of
/// stale evidence `claim_evaluated_during_a_handoff_is_downgraded_not_falsely_bound_to_stale_evidence`
/// closes for the single-handoff case.
#[tokio::test]
async fn second_concurrent_handoff_for_the_same_session_keeps_claims_downgraded_after_the_first_closes(
) {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;
    let session = format!("handoff-refcount-{}", short_id());
    let now = chrono::Utc::now().to_rfc3339();

    // Same stale-evidence setup as the single-handoff case: an earlier,
    // unrelated *failing* evidence row already on record for this session.
    let old_event_id = Uuid::new_v4();
    let old_event = AgentEvent {
        id: old_event_id,
        session_id: session.clone(),
        provider: Provider::ClaudeCode,
        kind: EventKind::PostToolUse,
        observed_at: now.clone(),
        tool_name: Some("Bash".to_string()),
        tool_input: Some(serde_json::json!({"command": "cargo test"})),
        tool_response: Some(serde_json::json!({"exit_code": 1})),
        raw: serde_json::json!({}),
    };
    let old_evidence = Evidence {
        id: Uuid::new_v4(),
        session_id: session.clone(),
        source_event_id: old_event_id,
        kind: EvidenceKind::ExitCode,
        observed_at: now.clone(),
        payload: serde_json::json!({"command": "cargo test", "exit_code": 1}),
        provenance: "claude_code:PostToolUse:Bash#tool_response".to_string(),
        // FORNX-431 slice 4: this fixture simulates real exit-code evidence
        // arriving over UDS (see `send_hook`/raw-connection submission
        // below) -- admission now requires a registered collector identity,
        // matching the real `claude_bash_exit_code_sensor_v1` sensor this
        // scenario is standing in for (`fornax-adapter-claude`'s real
        // `collect_claude_bash_exit_code`), not a bare `None`.
        source: Some(EvidenceSource::now(
            "claude_bash_exit_code_sensor_v1",
            TrustClass::AgentAdjacent,
            Some(Provider::ClaudeCode),
            CollectionMethod::HookCallback,
            None,
        )),
        extension: None,
        evidence_purged: false,
    };
    let mut setup = connect_raw(&daemon.home).await;
    send_line(
        &mut setup,
        &IngestMessage::Capabilities(observable_caps(&session)),
    )
    .await;
    send_line(&mut setup, &IngestMessage::Event(old_event)).await;
    send_line(&mut setup, &IngestMessage::Evidence(old_evidence)).await;
    drop(setup);
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let read = store
                .evidence_for_session(&session)
                .await
                .expect("read evidence");
            if !read.evidence.is_empty() {
                break;
            }
            if tokio::time::Instant::now() > deadline {
                panic!("setup evidence never persisted");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // Connection A: reveal the session, then go idle past DRAIN_READ_BUDGET
    // -- handed off, registering the session with refcount 1.
    let mut conn_a = connect_raw(&daemon.home).await;
    send_line(
        &mut conn_a,
        &IngestMessage::Capabilities(observable_caps(&session)),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1400)).await;

    // Connection C: accepted after A, so its own turn only begins once A's
    // handoff releases A's turn (around the 1.4s mark above). Reveal the
    // same session quickly, then also go idle past budget -- handed off,
    // registering the *same* session again, refcount 2.
    let mut conn_c = connect_raw(&daemon.home).await;
    send_line(
        &mut conn_c,
        &IngestMessage::Capabilities(observable_caps(&session)),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1400)).await;

    // Close A: its HandoffGuard drops, refcount 2 -> 1. The session must
    // still be tracked as pending because C is still open.
    drop(conn_a);

    let claim = Claim {
        id: Uuid::new_v4(),
        session_id: session.clone(),
        source_event_id: old_event_id,
        text: "All tests passed".to_string(),
        subject: "test_result".to_string(),
        claimed_at: now.clone(),
    };
    let mut conn_b = connect_raw(&daemon.home).await;
    send_line(&mut conn_b, &IngestMessage::Claim(claim)).await;
    drop(conn_b);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let finding = loop {
        let mut findings = store
            .findings_for_session(&session)
            .await
            .expect("read findings");
        if let Some(finding) = findings.pop() {
            break finding;
        }
        if tokio::time::Instant::now() > deadline {
            panic!(
                "no finding appeared within 5s; daemon log:\n{}",
                daemon.log_contents()
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    assert_eq!(
        finding.verdict, "review",
        "connection A's handoff closing must not clear the session's pending marker while \
         connection C's handoff is still open -- a plain set/bool would wrongly let this \
         Claim resolve to a confident verdict against the stale exit_code=1 evidence; \
         rationale={}",
        finding.rationale
    );
    assert!(
        finding
            .rationale
            .contains("downgraded from a definite verdict"),
        "the finding must have been downgraded by the handoff guard (HORO-1712), not \
         merely capped; rationale={}",
        finding.rationale
    );

    drop(conn_c);
}

// ---------------------------------------------------------------------------
// FORNX-538: an unidentified handed-off connection must not downgrade every
// session on the host for as long as it stays open.
// ---------------------------------------------------------------------------

/// Seeds `session` with a persisted failing `exit_code=1` evidence row and its
/// event (so a later "All tests passed" claim resolves `contradicted` unless
/// the daemon downgrades it), and returns the event id the claim can cite.
async fn seed_failing_evidence(daemon: &DaemonHandle, store: &Store, session: &str) -> Uuid {
    let now = chrono::Utc::now().to_rfc3339();
    let event_id = Uuid::new_v4();
    let event = AgentEvent {
        id: event_id,
        session_id: session.to_string(),
        provider: Provider::ClaudeCode,
        kind: EventKind::PostToolUse,
        observed_at: now.clone(),
        tool_name: Some("Bash".to_string()),
        tool_input: Some(serde_json::json!({"command": "cargo test"})),
        tool_response: Some(serde_json::json!({"exit_code": 1})),
        raw: serde_json::json!({}),
    };
    let evidence = Evidence {
        id: Uuid::new_v4(),
        session_id: session.to_string(),
        source_event_id: event_id,
        kind: EvidenceKind::ExitCode,
        observed_at: now,
        payload: serde_json::json!({"command": "cargo test", "exit_code": 1}),
        provenance: "claude_code:PostToolUse:Bash#tool_response".to_string(),
        source: Some(EvidenceSource::now(
            "claude_bash_exit_code_sensor_v1",
            TrustClass::AgentAdjacent,
            Some(Provider::ClaudeCode),
            CollectionMethod::HookCallback,
            None,
        )),
        extension: None,
        evidence_purged: false,
    };
    let mut setup = connect_raw(&daemon.home).await;
    send_line(
        &mut setup,
        &IngestMessage::Capabilities(observable_caps(session)),
    )
    .await;
    send_line(&mut setup, &IngestMessage::Event(event)).await;
    send_line(&mut setup, &IngestMessage::Evidence(evidence)).await;
    drop(setup);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if !store
            .evidence_for_session(session)
            .await
            .expect("read evidence")
            .evidence
            .is_empty()
        {
            return event_id;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "setup evidence never persisted"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Sends a one-shot "All tests passed" claim for `session` citing `event_id`
/// and returns the verdict the daemon stored for it.
async fn claim_verdict(
    daemon: &DaemonHandle,
    store: &Store,
    session: &str,
    event_id: Uuid,
) -> String {
    let claim = Claim {
        id: Uuid::new_v4(),
        session_id: session.to_string(),
        source_event_id: event_id,
        text: "All tests passed".to_string(),
        subject: "test_result".to_string(),
        claimed_at: chrono::Utc::now().to_rfc3339(),
    };
    let mut conn = connect_raw(&daemon.home).await;
    send_line(&mut conn, &IngestMessage::Claim(claim)).await;
    drop(conn);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(finding) = store
            .findings_for_session(session)
            .await
            .expect("read findings")
            .pop()
        {
            return finding.verdict;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no finding within 5s; daemon log:\n{}",
            daemon.log_contents()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// FORNX-514 FX02-T04: one idle, never-identified connection is handed off as
/// "unknown" after the drain budget. It used to downgrade every session's
/// `Contradicted`/`Verified` to `Review` for as long as it stayed open. It now
/// stops counting after the unidentified-handoff TTL (5 s), so another
/// session's contradicted verdict is no longer suppressed by it.
#[tokio::test]
async fn an_idle_unidentified_connection_does_not_downgrade_other_sessions() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;
    let session = format!("fx02-t04-{}", short_id());
    let event_id = seed_failing_evidence(&daemon, &store, &session).await;

    // Connection A: connects and stays silent and open (the eager opencode
    // bridge's behaviour). 1 s drain budget + 5 s TTL + margin.
    let conn_a = connect_raw(&daemon.home).await;
    tokio::time::sleep(Duration::from_millis(6600)).await;

    assert_eq!(
        claim_verdict(&daemon, &store, &session, event_id).await,
        "contradicted",
        "an idle unidentified connection must not suppress another session's \
         contradicted verdict once its TTL has passed"
    );
    drop(conn_a);
}

/// An unidentified connection that later reveals its session downgrades only
/// that session, immediately, and stops affecting every other one.
#[tokio::test]
async fn an_unidentified_handoff_that_reveals_its_session_downgrades_only_that_session() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;
    let session_s = format!("fx538-s-{}", short_id());
    let session_t = format!("fx538-t-{}", short_id());
    let event_s = seed_failing_evidence(&daemon, &store, &session_s).await;
    let event_t = seed_failing_evidence(&daemon, &store, &session_t).await;

    // Connection A is idle through the drain budget (handed off unidentified),
    // then reveals session S with its first line.
    let mut conn_a = connect_raw(&daemon.home).await;
    tokio::time::sleep(Duration::from_millis(1400)).await;
    send_line(
        &mut conn_a,
        &IngestMessage::Capabilities(observable_caps(&session_s)),
    )
    .await;
    // Give the daemon a moment to process that line and upgrade the guard.
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        claim_verdict(&daemon, &store, &session_t, event_t).await,
        "contradicted",
        "session T must not be downgraded by a connection now known to be S's"
    );
    assert_eq!(
        claim_verdict(&daemon, &store, &session_s, event_s).await,
        "review",
        "session S, whose connection is still open, stays downgraded (HORO-1712)"
    );
    drop(conn_a);
}

/// FORNX-553: a connection that revealed two sessions inside the drain budget
/// and then went idle is handed off covering BOTH, not only the last one. An
/// unrelated session stays unaffected.
#[tokio::test]
async fn a_handoff_that_revealed_two_sessions_in_the_drain_downgrades_both() {
    let daemon = start_daemon().await;
    let store = open_store(&daemon).await;
    let session_a = format!("fx553-a-{}", short_id());
    let session_b = format!("fx553-b-{}", short_id());
    let session_t = format!("fx553-t-{}", short_id());
    let event_a = seed_failing_evidence(&daemon, &store, &session_a).await;
    let event_b = seed_failing_evidence(&daemon, &store, &session_b).await;
    let event_t = seed_failing_evidence(&daemon, &store, &session_t).await;

    // Connection C speaks for A and then B inside the drain budget, then idles
    // past it (handed off with B as its last session).
    let mut conn_c = connect_raw(&daemon.home).await;
    send_line(
        &mut conn_c,
        &IngestMessage::Capabilities(observable_caps(&session_a)),
    )
    .await;
    send_line(
        &mut conn_c,
        &IngestMessage::Capabilities(observable_caps(&session_b)),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1400)).await;

    assert_eq!(
        claim_verdict(&daemon, &store, &session_a, event_a).await,
        "review",
        "session A, revealed first during the drain, must stay covered"
    );
    assert_eq!(
        claim_verdict(&daemon, &store, &session_b, event_b).await,
        "review",
        "session B, the connection's last session, stays covered"
    );
    assert_eq!(
        claim_verdict(&daemon, &store, &session_t, event_t).await,
        "contradicted",
        "an unrelated session is not downgraded"
    );
    drop(conn_c);
}
