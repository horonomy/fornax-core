//! Local-sync capacity/soak harness (FORNX-211, first slice; FORNX-262 accounting).
//!
//! Measures the SLI FORNX-210 §1 defines: event-arrival to durable-commit
//! latency against `fornax-store`, end to end through a real `fornax-daemon`
//! process over its real UDS ingest path — not `handle_message` called
//! in-process, which would prove nothing about the real OS-level path.
//!
//! Always targets an isolated `$FORNAX_HOME` (own socket, own sqlite file).
//! Never point `--fornax-home` at a real user daemon's home — this harness
//! sends synthetic events and will corrupt a real session history if it does.
//!
//! Scope: local-sync leg only. Ingest/processing/SaaS load paths (Cloud Run,
//! Pub/Sub) need their own harness against deployed infra and are explicitly
//! out of scope here (see FORNX-210's §2-4).
//!
//! Accounting (FORNX-262). Every submitted event id is tracked to one outcome:
//! - `committed_within_budget`: seen durable inside `--commit-timeout-ms`;
//! - `late_committed`: not seen inside the budget, but durable by the end of
//!   the `--grace-ms` window or by the final store reconciliation;
//! - `lost`: submitted, accepted by the socket, and absent from the store at the
//!   final reconciliation (after the grace window);
//! - `refused_at_connect`: the connect was refused or failed, so the event was lost
//!   BEFORE the daemon could admit it (the daemon never saw it);
//! - `write_failed`: connected, but the write failed or timed out;
//! - `submit_errors` = `refused_at_connect` + `write_failed`. Only events the daemon
//!   accepted can be `late` or `lost`; `--client retry` uses the hooks' own bounded retry.
//!
//! `budget_events_lost_or_late` keeps its original meaning (every event that
//! missed the budget, whatever happened afterwards) so no threshold is
//! weakened; the new fields say *which* kind of miss it was. Reconciliation
//! compares event identities, not row counts.
//!
//! Polling reads one id through the primary key (`--poll-mode by-id`, the
//! default). The previous harness re-read and deserialised every event of the
//! session every 5 ms (`--poll-mode full-scan`, kept only so the two modes can
//! be compared on the same machine): its cost grew with the run, so long soaks
//! measured the harness as much as the daemon.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::Parser;
use fornax_store::Store;
use fornax_types::{AgentEvent, EventKind, IngestMessage, Provider};
use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(about = "Fornax local-sync capacity/soak harness (FORNX-211)")]
struct Args {
    /// Isolated $FORNAX_HOME of an already-running fornax-daemon test instance.
    /// Must not be a real user's daemon home.
    #[arg(long)]
    fornax_home: PathBuf,

    /// Load profile.
    #[arg(long, value_enum, default_value = "steady")]
    profile: Profile,

    /// Number of synthetic events to submit.
    #[arg(long, default_value_t = 500)]
    count: usize,

    /// For burst profile: events submitted concurrently per burst.
    #[arg(long, default_value_t = 50, value_parser = parse_positive)]
    burst_size: usize,

    /// Max time to wait for a single event's durable commit before counting
    /// it as a budget event (late or lost) rather than a within-budget latency.
    #[arg(long, default_value_t = 2000)]
    commit_timeout_ms: u64,

    /// After the last submission, keep looking for budget-missing events this
    /// long before the final reconciliation classifies the rest as lost.
    #[arg(long, default_value_t = 30_000)]
    grace_ms: u64,

    /// How the harness checks that an event is durable.
    #[arg(long, value_enum, default_value = "by-id")]
    poll_mode: PollMode,

    /// Milliseconds between two checks of the same event.
    #[arg(long, default_value_t = 5)]
    poll_interval_ms: u64,

    /// Events per degradation window in the result (steady/soak) .
    #[arg(long, default_value_t = 1000)]
    window: usize,

    /// How each synthetic event is sent. `plain` is one bare connect and write (what the hooks did
    /// before FORNX-509); `retry` uses the hooks' own client (`fornax_types::ingest_client`): bounded
    /// retry of a refused connect, hard deadline.
    #[arg(long, value_enum, default_value = "plain")]
    client: ClientMode,

    /// Optional JSONL ledger: one line per submitted event id with its outcome.
    #[arg(long)]
    ledger: Option<PathBuf>,

    /// Where to write the JSON result.
    #[arg(long)]
    out: PathBuf,
}

/// A burst of zero would never make progress.
fn parse_positive(raw: &str) -> Result<usize, String> {
    match raw.parse::<usize>() {
        Ok(n) if n >= 1 => Ok(n),
        _ => Err(format!("{raw:?} is not a whole number of at least 1")),
    }
}

#[derive(clap::ValueEnum, Clone, Debug)]
enum Profile {
    /// One event submitted at a time, waited for commit before the next.
    Steady,
    /// `burst_size` events submitted concurrently, repeated until `count`.
    Burst,
    /// Like steady, but intended for a long `count`/duration to catch
    /// leaks — same mechanics, different caller-chosen scale.
    Soak,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum ClientMode {
    Plain,
    Retry,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum PollMode {
    /// Primary-key lookup of the one event id (constant cost).
    ById,
    /// Legacy: read every event of the session and scan it (cost grows with the run).
    FullScan,
}

#[derive(Serialize, Clone, Debug)]
struct Window {
    first_event_index: usize,
    events: usize,
    p50_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    wal_bytes: u64,
}

#[derive(Serialize)]
struct RunResult {
    profile: String,
    poll_mode: String,
    requested_count: usize,
    submitted: usize,
    /// Events durable inside the budget (kept for result-file compatibility).
    committed: usize,
    committed_within_budget: usize,
    late_committed: usize,
    lost: usize,
    /// Events that never reached the daemon (the connect was refused or failed). Lost BEFORE admission.
    refused_at_connect: usize,
    /// Events whose connection succeeded but whose write failed or timed out.
    write_failed: usize,
    /// refused_at_connect + write_failed (kept for result-file compatibility).
    submit_errors: usize,
    /// Total connect attempts made by the client (equals submitted + failures in plain mode).
    client_attempts_total: u64,
    /// Events that needed more than one connect attempt (retry mode).
    client_retried_events: usize,
    client_mode: String,
    /// Set when the final reconciliation against the store could not be completed; the counters
    /// that depend on it (late, lost) are then unreliable and `unresolved_misses` holds the budget misses.
    reconciliation_error: Option<String>,
    unresolved_misses: usize,
    /// late + lost + submit errors: every event that missed the budget.
    budget_events_lost_or_late: usize,
    persisted_in_session: usize,
    unexpected_persisted: usize,
    duplicate_ids: usize,
    /// Largest latency among late events that a grace-window check observed.
    late_max_ms: f64,
    /// Late events first seen only at the final reconciliation (latency >= timeout + grace, not in late_max_ms).
    late_found_only_at_reconciliation: usize,
    /// Failed reads of the store by the harness itself (a broken reader, not a daemon loss).
    read_errors: u64,
    /// Wall time up to the last submission/commit check; throughput uses this, not the grace wait.
    submission_wall_clock_ms: u128,
    p50_ms: f64,
    p90_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    throughput_events_per_sec: f64,
    wall_clock_ms: u128,
    db_bytes_before: u64,
    db_bytes_after: u64,
    wal_bytes_after: u64,
    wal_bytes_max_sampled: u64,
    windows: Vec<Window>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    /// Missed the budget; the optional latency is when a later check found it.
    Late(Option<f64>),
    Lost,
}

fn sock_path(home: &Path) -> PathBuf {
    home.join("fornax.sock")
}

fn db_path(home: &Path) -> PathBuf {
    home.join("fornax.db")
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn synthetic_event(session_id: &str) -> AgentEvent {
    AgentEvent {
        id: Uuid::new_v4(),
        session_id: session_id.to_string(),
        provider: Provider::ClaudeCode,
        kind: EventKind::PostToolUse,
        observed_at: chrono::Utc::now().to_rfc3339(),
        tool_name: Some("fornx211-synthetic-tool".to_string()),
        tool_input: Some(serde_json::json!({"synthetic": true})),
        tool_response: Some(serde_json::json!({"ok": true})),
        raw: serde_json::json!({
            "synthetic_harness": "fornax-load-harness",
            "ticket": "FORNX-211",
        }),
    }
}

/// Why an event never became a daemon-admitted event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubmitFail {
    /// The connect was refused or failed: lost before the daemon could admit it.
    Refused,
    /// Connected, then the write failed or timed out.
    WriteFailed,
}

/// Submits one event over a fresh UDS connection (matching real hook
/// behavior: one connection per invocation, not a shared long-lived pipe).
/// Returns the number of connect attempts and, on failure, why.
async fn submit_event(
    home: &Path,
    event: &AgentEvent,
    client: ClientMode,
) -> (u32, Result<(), SubmitFail>) {
    let msg = IngestMessage::Event(event.clone());
    let Ok(mut line) = serde_json::to_string(&msg) else {
        return (0, Err(SubmitFail::WriteFailed));
    };
    line.push('\n');
    match client {
        ClientMode::Plain => {
            let mut stream = match UnixStream::connect(sock_path(home)).await {
                Ok(s) => s,
                Err(_) => return (1, Err(SubmitFail::Refused)),
            };
            let wrote = stream.write_all(line.as_bytes()).await;
            // The line is already with the daemon once write_all succeeds; a failing half-close
            // after that is not a lost event, so it must not be counted as write_failed.
            let _ = stream.shutdown().await;
            (1, wrote.map_err(|_| SubmitFail::WriteFailed))
        }
        ClientMode::Retry => {
            use fornax_types::ingest_client::{retry_delays, send_with, SendResult};
            let home = home.to_path_buf();
            let seed = u64::from(Uuid::new_v4().as_u128() as u32) | 1;
            let outcome = tokio::task::spawn_blocking(move || {
                send_with(
                    &home,
                    line.as_bytes(),
                    |p| fornax_types::ingest_client::connect_bounded(p, Duration::from_secs(2)),
                    &retry_delays(seed),
                )
            })
            .await;
            match outcome {
                Ok(o) => (
                    o.attempts,
                    match o.result {
                        SendResult::Delivered => Ok(()),
                        SendResult::NoDaemon | SendResult::DroppedRefused => {
                            Err(SubmitFail::Refused)
                        }
                        SendResult::DroppedWriteTimeout | SendResult::DroppedWriteError => {
                            Err(SubmitFail::WriteFailed)
                        }
                    },
                ),
                Err(_) => (0, Err(SubmitFail::WriteFailed)),
            }
        }
    }
}

/// How the harness looks for a committed event. Cloneable: a pool handle.
#[derive(Clone)]
struct Reader {
    pool: SqlitePool,
    store: Option<std::sync::Arc<Store>>,
    mode: PollMode,
    session_id: String,
    /// Reads that failed (not "row absent"): a broken reader must not pass for a lossy daemon.
    read_errors: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Reader {
    /// `connections` is sized by the caller to the number of concurrent pollers so that
    /// waiting for a pooled connection never lands in the measured commit latency.
    async fn open(
        home: &Path,
        mode: PollMode,
        session_id: &str,
        connections: u32,
    ) -> anyhow::Result<Self> {
        let opts = SqliteConnectOptions::new()
            .filename(db_path(home))
            .read_only(true)
            .create_if_missing(false)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(connections.clamp(4, 256))
            .acquire_timeout(Duration::from_secs(60))
            .connect_with(opts)
            .await?;
        let store = if mode == PollMode::FullScan {
            Some(std::sync::Arc::new(Store::open(db_path(home)).await?))
        } else {
            None
        };
        Ok(Self {
            pool,
            store,
            mode,
            session_id: session_id.to_string(),
            read_errors: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
    }

    /// Open every pooled connection before the clock starts, so that the first burst does not
    /// pay for connection setup inside its measured latency.
    async fn warm_up(&self, connections: u32) {
        let n = connections.clamp(4, 256) as usize;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(n));
        let mut handles = Vec::with_capacity(n);
        for _ in 0..n {
            let pool = self.pool.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(mut conn) = pool.acquire().await {
                    let _ = sqlx::query("SELECT 1").execute(&mut *conn).await;
                    barrier.wait().await;
                } else {
                    barrier.wait().await;
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }

    /// Is the event durable right now? A read error is "not yet", never "yes".
    async fn is_durable(&self, id: Uuid) -> bool {
        match self.mode {
            PollMode::ById => {
                match sqlx::query_scalar::<_, i64>("SELECT 1 FROM agent_events WHERE id = ?1")
                    .bind(id.to_string())
                    .fetch_optional(&self.pool)
                    .await
                {
                    Ok(row) => row.is_some(),
                    Err(_) => {
                        self.read_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        false
                    }
                }
            }
            PollMode::FullScan => match &self.store {
                Some(store) => match store.events_for_session(&self.session_id).await {
                    Ok(events) => events.iter().any(|e| e.id == id),
                    Err(_) => {
                        self.read_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        false
                    }
                },
                None => false,
            },
        }
    }

    /// Ids persisted for this session, plus how many ids occur more than once.
    async fn persisted_ids(&self) -> anyhow::Result<(HashSet<Uuid>, usize)> {
        let rows: Vec<String> =
            sqlx::query_scalar("SELECT id FROM agent_events WHERE session_id = ?1")
                .bind(&self.session_id)
                .fetch_all(&self.pool)
                .await?;
        let mut seen = HashSet::with_capacity(rows.len());
        let mut dup = 0usize;
        for raw in rows {
            if let Ok(id) = Uuid::parse_str(&raw) {
                if !seen.insert(id) {
                    dup += 1;
                }
            }
        }
        Ok((seen, dup))
    }
}

/// Polls until `event_id` is durable or `timeout` elapses. `Some(latency)` on
/// success; `None` is a budget event, never a sample dropped from the math.
async fn wait_for_commit(
    reader: &Reader,
    event_id: Uuid,
    submitted_at: Instant,
    timeout: Duration,
    interval: Duration,
) -> Option<Duration> {
    let deadline = Instant::now() + timeout;
    loop {
        if reader.is_durable(event_id).await {
            return Some(submitted_at.elapsed());
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(interval).await;
    }
}

/// An event that missed its budget, still being tracked.
struct Pending {
    id: Uuid,
    t0: Instant,
}

/// What happened to one synthetic event.
enum RunOne {
    Within(f64),
    Miss(Pending),
    Failed(SubmitFail),
}

/// Submits one event and waits for it. A budget miss comes back as the
/// pending handle so it can be tracked through the grace window.
async fn run_one(
    home: &Path,
    reader: &Reader,
    event: AgentEvent,
    timeout: Duration,
    interval: Duration,
    client: ClientMode,
) -> (Uuid, RunOne, u32) {
    let id = event.id;
    let t0 = Instant::now();
    let (attempts, sent) = submit_event(home, &event, client).await;
    if let Err(fail) = sent {
        return (id, RunOne::Failed(fail), attempts);
    }
    match wait_for_commit(reader, id, t0, timeout, interval).await {
        Some(latency) => (id, RunOne::Within(latency.as_secs_f64() * 1000.0), attempts),
        None => (id, RunOne::Miss(Pending { id, t0 }), attempts),
    }
}

/// Final classification of events that missed their budget.
///
/// `persisted` is the store's final view of the session. `found_in_grace`
/// holds latencies of budget misses a later check found.
fn resolve_misses(
    misses: &[Pending],
    found_in_grace: &HashMap<Uuid, f64>,
    persisted: &HashSet<Uuid>,
) -> Vec<(Uuid, Outcome)> {
    misses
        .iter()
        .map(|m| {
            let outcome = match found_in_grace.get(&m.id) {
                Some(ms) => Outcome::Late(Some(*ms)),
                None if persisted.contains(&m.id) => Outcome::Late(None),
                None => Outcome::Lost,
            };
            (m.id, outcome)
        })
        .collect()
}

fn percentile(sorted_ms: &[f64], p: f64) -> f64 {
    if sorted_ms.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted_ms.len() as f64 - 1.0)).round() as usize;
    sorted_ms[idx.min(sorted_ms.len() - 1)]
}

fn window_stats(first_event_index: usize, latencies: &[f64], wal_bytes: u64) -> Window {
    let mut sorted = latencies.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    Window {
        first_event_index,
        events: latencies.len(),
        p50_ms: percentile(&sorted, 50.0),
        p99_ms: percentile(&sorted, 99.0),
        max_ms: sorted.last().copied().unwrap_or(0.0),
        wal_bytes,
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    anyhow::ensure!(
        sock_path(&args.fornax_home).exists(),
        "no UDS socket at {:?} — start an isolated fornax-daemon with this FORNAX_HOME first",
        args.fornax_home
    );

    let session_id = format!("fornx211-harness-{}", Uuid::new_v4().simple());
    // Fail before a long run, not after it: the output and ledger directories must exist.
    for path in std::iter::once(&args.out).chain(args.ledger.iter()) {
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        anyhow::ensure!(dir.is_dir(), "output directory {:?} does not exist", dir);
    }
    let pollers = match args.profile {
        Profile::Burst => args.burst_size as u32,
        _ => 4,
    };
    let reader = Reader::open(&args.fornax_home, args.poll_mode, &session_id, pollers).await?;
    reader.warm_up(pollers).await;
    let db_bytes_before = file_len(&db_path(&args.fornax_home));
    let wal_path = args.fornax_home.join("fornax.db-wal");

    let timeout = Duration::from_millis(args.commit_timeout_ms);
    let interval = Duration::from_millis(args.poll_interval_ms.max(1));
    let wall_start = Instant::now();

    let mut submitted_ids: Vec<Uuid> = Vec::with_capacity(args.count);
    let mut within: Vec<(Uuid, f64)> = Vec::with_capacity(args.count);
    let mut misses: Vec<Pending> = Vec::new();
    let mut submit_error_ids: Vec<(Uuid, SubmitFail)> = Vec::new();
    let mut client_attempts_total: u64 = 0;
    let mut client_retried_events: usize = 0;
    let mut windows: Vec<Window> = Vec::new();
    let mut wal_max = 0u64;

    match args.profile {
        Profile::Steady | Profile::Soak => {
            let mut win: Vec<f64> = Vec::new();
            let mut win_first = 0usize;
            for i in 0..args.count {
                let event = synthetic_event(&session_id);
                let (id, res, attempts) = run_one(
                    &args.fornax_home,
                    &reader,
                    event,
                    timeout,
                    interval,
                    args.client,
                )
                .await;
                client_attempts_total += u64::from(attempts);
                if attempts > 1 {
                    client_retried_events += 1;
                }
                match res {
                    RunOne::Within(ms) => {
                        submitted_ids.push(id);
                        within.push((id, ms));
                        win.push(ms);
                    }
                    RunOne::Miss(p) => {
                        submitted_ids.push(id);
                        misses.push(p);
                    }
                    RunOne::Failed(why) => submit_error_ids.push((id, why)),
                }
                if (i + 1) % args.window.max(1) == 0 {
                    let wal = file_len(&wal_path);
                    wal_max = wal_max.max(wal);
                    windows.push(window_stats(win_first, &win, wal));
                    win.clear();
                    win_first = i + 1;
                }
            }
            if !win.is_empty() {
                let wal = file_len(&wal_path);
                wal_max = wal_max.max(wal);
                windows.push(window_stats(win_first, &win, wal));
            }
        }
        Profile::Burst => {
            let mut remaining = args.count;
            let mut index = 0usize;
            while remaining > 0 {
                let this_burst = remaining.min(args.burst_size);
                remaining -= this_burst;
                let mut handles = Vec::with_capacity(this_burst);
                for _ in 0..this_burst {
                    let event = synthetic_event(&session_id);
                    let home = args.fornax_home.clone();
                    let reader = reader.clone();
                    let client = args.client;
                    handles.push(tokio::spawn(async move {
                        run_one(&home, &reader, event, timeout, interval, client).await
                    }));
                }
                let mut win: Vec<f64> = Vec::new();
                for h in handles {
                    let (id, res, attempts) = h.await.expect("harness submit task panicked");
                    client_attempts_total += u64::from(attempts);
                    if attempts > 1 {
                        client_retried_events += 1;
                    }
                    match res {
                        RunOne::Within(ms) => {
                            submitted_ids.push(id);
                            within.push((id, ms));
                            win.push(ms);
                        }
                        RunOne::Miss(p) => {
                            submitted_ids.push(id);
                            misses.push(p);
                        }
                        RunOne::Failed(why) => submit_error_ids.push((id, why)),
                    }
                }
                let wal = file_len(&wal_path);
                wal_max = wal_max.max(wal);
                windows.push(window_stats(index, &win, wal));
                index += this_burst;
            }
        }
    }

    let submission_wall_clock_ms = wall_start.elapsed().as_millis();

    // Grace window: keep looking for budget misses; they are late, not lost, if found.
    let mut found_in_grace: HashMap<Uuid, f64> = HashMap::new();
    let grace_deadline = Instant::now() + Duration::from_millis(args.grace_ms);
    'grace: while !misses.is_empty() && Instant::now() < grace_deadline {
        for m in &misses {
            if Instant::now() >= grace_deadline {
                break 'grace;
            }
            if !found_in_grace.contains_key(&m.id) && reader.is_durable(m.id).await {
                found_in_grace.insert(m.id, m.t0.elapsed().as_secs_f64() * 1000.0);
            }
        }
        if found_in_grace.len() == misses.len() {
            break;
        }
        let remaining = grace_deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(remaining.min(Duration::from_millis(250))).await;
    }

    // Final reconciliation by identity, not by count.
    let mut reconciled = reader.persisted_ids().await;
    for _ in 0..2 {
        if reconciled.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        reconciled = reader.persisted_ids().await;
    }
    let (persisted, duplicate_ids, reconciliation_error) = match reconciled {
        Ok((persisted, duplicates)) => (persisted, duplicates, None),
        // Keep the run's data: an empty persisted set would call every miss lost, so the misses
        // are reported as unresolved instead and the run exits non-zero.
        Err(e) => (HashSet::new(), 0, Some(e.to_string())),
    };
    let submitted_set: HashSet<Uuid> = submitted_ids.iter().copied().collect();
    let unexpected_persisted = persisted.difference(&submitted_set).count();
    let resolved = if reconciliation_error.is_some() {
        Vec::new()
    } else {
        resolve_misses(&misses, &found_in_grace, &persisted)
    };
    let unresolved_misses = if reconciliation_error.is_some() {
        misses.len()
    } else {
        0
    };
    let late_committed = resolved
        .iter()
        .filter(|(_, o)| matches!(o, Outcome::Late(_)))
        .count();
    let lost = resolved.iter().filter(|(_, o)| *o == Outcome::Lost).count();
    let late_max_ms = resolved
        .iter()
        .filter_map(|(_, o)| {
            if let Outcome::Late(Some(ms)) = o {
                Some(*ms)
            } else {
                None
            }
        })
        .fold(0.0_f64, f64::max);
    let late_found_only_at_reconciliation = resolved
        .iter()
        .filter(|(_, o)| matches!(o, Outcome::Late(None)))
        .count();
    let refused_at_connect = submit_error_ids
        .iter()
        .filter(|(_, why)| *why == SubmitFail::Refused)
        .count();
    let write_failed = submit_error_ids.len() - refused_at_connect;
    let submit_errors = submit_error_ids.len();

    let wall_clock_ms = wall_start.elapsed().as_millis();
    let mut latencies_ms: Vec<f64> = within.iter().map(|(_, ms)| *ms).collect();
    latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let wal_after = file_len(&wal_path);
    let result = RunResult {
        profile: format!("{:?}", args.profile).to_lowercase(),
        poll_mode: match args.poll_mode {
            PollMode::ById => "by-id",
            PollMode::FullScan => "full-scan",
        }
        .to_string(),
        requested_count: args.count,
        submitted: submitted_ids.len(),
        committed: within.len(),
        committed_within_budget: within.len(),
        late_committed,
        lost,
        refused_at_connect,
        write_failed,
        submit_errors,
        client_attempts_total,
        client_retried_events,
        client_mode: match args.client {
            ClientMode::Plain => "plain",
            ClientMode::Retry => "retry",
        }
        .to_string(),
        reconciliation_error: reconciliation_error.clone(),
        unresolved_misses,
        budget_events_lost_or_late: late_committed + lost + submit_errors + unresolved_misses,
        persisted_in_session: persisted.len(),
        unexpected_persisted,
        duplicate_ids,
        late_max_ms,
        late_found_only_at_reconciliation,
        read_errors: reader
            .read_errors
            .load(std::sync::atomic::Ordering::Relaxed),
        submission_wall_clock_ms,
        p50_ms: percentile(&latencies_ms, 50.0),
        p90_ms: percentile(&latencies_ms, 90.0),
        p99_ms: percentile(&latencies_ms, 99.0),
        max_ms: latencies_ms.last().copied().unwrap_or(0.0),
        throughput_events_per_sec: if submission_wall_clock_ms > 0 {
            (submitted_ids.len() as f64) / (submission_wall_clock_ms as f64 / 1000.0)
        } else {
            0.0
        },
        wall_clock_ms,
        db_bytes_before,
        db_bytes_after: file_len(&db_path(&args.fornax_home)),
        wal_bytes_after: wal_after,
        wal_bytes_max_sampled: wal_max.max(wal_after),
        windows,
    };

    std::fs::write(&args.out, serde_json::to_string_pretty(&result)?)?;
    println!("{}", serde_json::to_string_pretty(&result)?);

    if let Some(path) = &args.ledger {
        use std::io::Write;
        let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
        for (id, ms) in &within {
            writeln!(
                f,
                "{}",
                serde_json::json!({"id": id, "outcome": "within_budget", "latency_ms": ms})
            )?;
        }
        for (id, o) in &resolved {
            let (name, ms) = match o {
                Outcome::Late(ms) => ("late", *ms),
                Outcome::Lost => ("lost", None),
            };
            writeln!(
                f,
                "{}",
                serde_json::json!({"id": id, "outcome": name, "latency_ms": ms})
            )?;
        }
        for (id, why) in &submit_error_ids {
            let outcome = match why {
                SubmitFail::Refused => "refused_at_connect",
                SubmitFail::WriteFailed => "write_failed",
            };
            writeln!(f, "{}", serde_json::json!({"id": id, "outcome": outcome}))?;
        }
        if reconciliation_error.is_some() {
            for m in &misses {
                writeln!(
                    f,
                    "{}",
                    serde_json::json!({"id": m.id, "outcome": "unresolved_miss"})
                )?;
            }
        }
        f.flush()?;
    }
    // Integrity failures are not budget arithmetic: a persisted-but-unsent event, a duplicate, an
    // event the daemon accepted but never stored, or an unfinished reconciliation each get their
    // own exit code so a wrapper cannot read "exit 0" as a clean run. Pre-admission refusals are
    // reported in the result and in `budget_events_lost_or_late`, not here.
    if lost > 0 || unexpected_persisted > 0 || duplicate_ids > 0 || reconciliation_error.is_some() {
        eprintln!(
            "INTEGRITY FAILURE: lost={lost} unexpected_persisted={unexpected_persisted} duplicate_ids={duplicate_ids} reconciliation_error={reconciliation_error:?}"
        );
        std::process::exit(3);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        // Short on purpose: a Unix socket path must stay under SUN_LEN (104 on macOS).
        let p = std::env::temp_dir().join(format!(
            "fx-{}-{}",
            &tag[..tag.len().min(6)],
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn event_in(session: &str) -> AgentEvent {
        synthetic_event(session)
    }

    #[test]
    fn misses_are_classified_late_lost_by_identity() {
        let late_seen = Uuid::new_v4();
        let late_final = Uuid::new_v4();
        let gone = Uuid::new_v4();
        let misses = vec![
            Pending {
                id: late_seen,
                t0: Instant::now(),
            },
            Pending {
                id: late_final,
                t0: Instant::now(),
            },
            Pending {
                id: gone,
                t0: Instant::now(),
            },
        ];
        let mut grace = HashMap::new();
        grace.insert(late_seen, 2500.0);
        let persisted: HashSet<Uuid> = [late_seen, late_final].into_iter().collect();
        let out: HashMap<Uuid, Outcome> = resolve_misses(&misses, &grace, &persisted)
            .into_iter()
            .collect();
        assert_eq!(out[&late_seen], Outcome::Late(Some(2500.0)));
        assert_eq!(out[&late_final], Outcome::Late(None));
        assert_eq!(out[&gone], Outcome::Lost);
    }

    #[test]
    fn a_missing_id_is_lost_even_when_the_row_count_matches() {
        // Another id persisted in its place: counts agree (1 == 1), identities do not.
        let submitted = Uuid::new_v4();
        let stranger = Uuid::new_v4();
        let misses = vec![Pending {
            id: submitted,
            t0: Instant::now(),
        }];
        let persisted: HashSet<Uuid> = [stranger].into_iter().collect();
        let out = resolve_misses(&misses, &HashMap::new(), &persisted);
        assert_eq!(out[0].1, Outcome::Lost);
    }

    #[test]
    fn windows_report_per_window_percentiles() {
        let w = window_stats(2000, &[1.0, 2.0, 3.0, 100.0], 4096);
        assert_eq!(
            (w.first_event_index, w.events, w.wal_bytes),
            (2000, 4, 4096)
        );
        assert_eq!(w.max_ms, 100.0);
    }

    /// A late commit and a never-committed event are told apart against a real store.
    #[tokio::test]
    async fn late_commit_and_lost_event_are_reported_separately() {
        let home = temp_home("late-lost");
        let store = std::sync::Arc::new(Store::open(db_path(&home)).await.unwrap());
        let session = "fornx262-test-session";
        let reader = Reader::open(&home, PollMode::ById, session, 4)
            .await
            .unwrap();

        let on_time = event_in(session);
        let late = event_in(session);
        let never = event_in(session);

        store.insert_event(&on_time).await.unwrap();
        let late_clone = late.clone();
        let late_store = store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            late_store.insert_event(&late_clone).await.unwrap();
        });

        let t0 = Instant::now();
        let budget = Duration::from_millis(100);
        let tick = Duration::from_millis(5);
        assert!(wait_for_commit(&reader, on_time.id, t0, budget, tick)
            .await
            .is_some());
        assert!(
            wait_for_commit(&reader, late.id, t0, budget, tick)
                .await
                .is_none(),
            "late event misses the budget"
        );
        assert!(wait_for_commit(&reader, never.id, t0, budget, tick)
            .await
            .is_none());

        // Grace: the late one shows up, the other never does.
        let grace = Instant::now() + Duration::from_secs(3);
        let mut found = HashMap::new();
        while Instant::now() < grace && !found.contains_key(&late.id) {
            if reader.is_durable(late.id).await {
                found.insert(late.id, t0.elapsed().as_secs_f64() * 1000.0);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!reader.is_durable(never.id).await);

        let (persisted, dups) = reader.persisted_ids().await.unwrap();
        assert_eq!(dups, 0);
        let misses = vec![Pending { id: late.id, t0 }, Pending { id: never.id, t0 }];
        let out: HashMap<Uuid, Outcome> = resolve_misses(&misses, &found, &persisted)
            .into_iter()
            .collect();
        assert!(matches!(out[&late.id], Outcome::Late(Some(ms)) if ms >= 400.0));
        assert_eq!(out[&never.id], Outcome::Lost);
        std::fs::remove_dir_all(&home).ok();
    }

    #[tokio::test]
    async fn by_id_and_full_scan_modes_agree_on_durability() {
        let home = temp_home("modes");
        let store = Store::open(db_path(&home)).await.unwrap();
        let session = "fornx262-modes";
        let ev = event_in(session);
        store.insert_event(&ev).await.unwrap();
        let by_id = Reader::open(&home, PollMode::ById, session, 4)
            .await
            .unwrap();
        let scan = Reader::open(&home, PollMode::FullScan, session, 4)
            .await
            .unwrap();
        assert!(by_id.is_durable(ev.id).await && scan.is_durable(ev.id).await);
        let missing = Uuid::new_v4();
        assert!(!by_id.is_durable(missing).await && !scan.is_durable(missing).await);
        std::fs::remove_dir_all(&home).ok();
    }

    /// A reader that cannot read must say so; it never reports an event durable.
    #[tokio::test]
    async fn read_failures_are_counted_and_never_mean_committed() {
        let home = temp_home("read-errors");
        let store = Store::open(db_path(&home)).await.unwrap();
        let session = "fornx262-read-errors";
        let ev = event_in(session);
        store.insert_event(&ev).await.unwrap();
        let reader = Reader::open(&home, PollMode::ById, session, 4)
            .await
            .unwrap();
        assert!(reader.is_durable(ev.id).await);
        assert_eq!(
            reader
                .read_errors
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        // Break the read path from a writable connection: the table disappears.
        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(db_path(&home)))
            .await
            .unwrap();
        sqlx::query("ALTER TABLE agent_events RENAME TO agent_events_gone")
            .execute(&writer)
            .await
            .unwrap();
        assert!(
            !reader.is_durable(ev.id).await,
            "a failed read is never 'committed'"
        );
        assert!(
            reader
                .read_errors
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_zero_burst_size_is_rejected_instead_of_looping_forever() {
        let parsed = <Args as clap::Parser>::try_parse_from([
            "fornax-load-harness",
            "--fornax-home",
            "/tmp/x",
            "--out",
            "/tmp/x/out.json",
            "--burst-size",
            "0",
        ]);
        assert!(parsed.is_err());
    }

    #[tokio::test]
    async fn full_scan_read_failures_are_counted_too() {
        let home = temp_home("fullscan-errors");
        let store = Store::open(db_path(&home)).await.unwrap();
        let session = "fornx509-fullscan";
        store.insert_event(&event_in(session)).await.unwrap();
        let reader = Reader::open(&home, PollMode::FullScan, session, 4)
            .await
            .unwrap();
        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(db_path(&home)))
            .await
            .unwrap();
        sqlx::query("ALTER TABLE agent_events RENAME TO agent_events_gone")
            .execute(&writer)
            .await
            .unwrap();
        assert!(!reader.is_durable(Uuid::new_v4()).await);
        assert!(
            reader
                .read_errors
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );
        std::fs::remove_dir_all(&home).ok();
    }

    #[tokio::test]
    async fn a_missing_socket_is_refused_at_connect_not_a_write_failure() {
        let home = temp_home("no-socket");
        let event = synthetic_event("fornx509-refused");
        for client in [ClientMode::Plain, ClientMode::Retry] {
            let (attempts, result) = submit_event(&home, &event, client).await;
            assert_eq!(result, Err(SubmitFail::Refused), "{client:?}");
            assert_eq!(attempts, 1, "{client:?}: no daemon must not be retried");
        }
        std::fs::remove_dir_all(&home).ok();
    }

    #[tokio::test]
    async fn a_delivered_event_reports_one_attempt_in_both_client_modes() {
        let home = temp_home("delivered");
        let listener = tokio::net::UnixListener::bind(sock_path(&home)).unwrap();
        let accept = tokio::spawn(async move {
            // Drain two connections so both writes complete.
            for _ in 0..2 {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut sink = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut conn, &mut sink)
                    .await
                    .unwrap();
            }
        });
        let event = synthetic_event("fornx509-delivered");
        for client in [ClientMode::Plain, ClientMode::Retry] {
            let (attempts, result) = submit_event(&home, &event, client).await;
            assert_eq!((attempts, result), (1, Ok(())), "{client:?}");
        }
        accept.await.unwrap();
        std::fs::remove_dir_all(&home).ok();
    }
}
