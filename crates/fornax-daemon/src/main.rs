//! Fornax local daemon (FORNX-25). One process: UDS event intake, immutable
//! storage, deterministic verification, and a localhost HTTP surface for the
//! status line, detail command, and dashboard (FORNX-30/31/32). No cloud
//! dependency on the critical path (D2, ADR 0001).

use axum::extract::{Query, Request, State};
use axum::http::HeaderValue;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use fornax_experiment_runner::GlobalExperimentPolicy;
use fornax_store::policy_cache::RevocationIngestOutcome;
use fornax_types::provenance_guard;
use fornax_types::provenance_guard::EvidenceOrigin;
use fornax_types::redact::{redact_json, redact_text};
use fornax_types::{
    compute_posture, home_identity, verify_bundle, verify_revocation_list, ActivationOutcome,
    ActivationRejection, BoundRevision, CacheSlotKind, IngestMessage, PolicyCacheState,
    PolicyContent, PolicyDiagnostic, RuntimeCapabilities, SensorDisableConfig,
    TrustedVerificationKeys,
};
use fornax_verify::fusion::{graph_or_projection, BaselineFusionPolicy, FusionInput, FusionPolicy};
use fornax_verify::{
    CommandExecutedVerifier, CommandSuccessVerifier, FileModifiedVerifier, GitOperationVerifier,
    TestResultVerifier, Verifier,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, RwLock, Semaphore};
use tokio::time::timeout;

mod audit_checkpoint_submit;
mod codex_watch;
mod commit_attestation;
mod policy_poll;
mod retention_sweep;
mod upload_schedule;

fn fornax_home() -> PathBuf {
    std::env::var("FORNAX_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| dirs_home().join(".fornax"))
}

fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

/// Single-instance guard (FORNX-12): a stale socket file left behind by an
/// unclean shutdown must not be confused with a second `fornaxd` already
/// live. Probe the existing path with a real connection attempt — a live
/// listener accepts it, a stale file refuses it — instead of unconditionally
/// deleting the path and silently stealing the socket out from under a
/// running daemon.
async fn ensure_single_instance(sock_path: &PathBuf) -> anyhow::Result<()> {
    if sock_path.exists() {
        match UnixStream::connect(sock_path).await {
            Ok(_) => {
                let home_dir = sock_path
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                anyhow::bail!(
                    "fornaxd is already running: another daemon is live on {} — \
                     stop it first (e.g. `kill $(cat {home_dir}/fornaxd.pid)`) before starting a new one",
                    sock_path.display()
                );
            }
            Err(_) => {
                // Nothing is listening: a stale file from a previous unclean
                // shutdown (crash, kill -9, power loss). Safe to reclaim.
                tracing::warn!(
                    path = %sock_path.display(),
                    "removing stale socket file from a previous unclean shutdown"
                );
                std::fs::remove_file(sock_path)?;
            }
        }
    }
    Ok(())
}

/// Resolves to `()` once SIGTERM or SIGINT/Ctrl-C is received, for use with
/// `axum::serve(..).with_graceful_shutdown(..)` (FORNX-12: no signal handling
/// existed before this — the process could only be killed uncleanly).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received Ctrl-C, shutting down"),
        _ = terminate => tracing::info!("received SIGTERM, shutting down"),
    }
}

/// FORNX-509: ingest-health counters, one process lifetime (they reset on
/// restart; `since` says when). They separate what the daemon admitted from
/// the pressure signals that explain events a client never got to deliver.
#[derive(Debug)]
struct IngestCounters {
    since: String,
    connections_accepted: AtomicU64,
    events_inserted: AtomicU64,
    events_duplicate: AtomicU64,
    /// Ingest lines the daemon admitted but could not store as an event (malformed or failed
    /// processing); a quarantine write that itself fails is still counted. Counts every message
    /// type, so submitted events <= inserted + duplicate + this + (lines lost on connections
    /// counted in `connection_errors`); the bound is exact only once ingest is idle.
    lines_quarantined: AtomicU64,
    /// Connections that ended in an error (read failure, invalid UTF-8, reset): lines still
    /// buffered on them were never parsed, so they are in no other counter.
    connection_errors: AtomicU64,
    accept_errors: AtomicU64,
    max_consecutive_accept_errors: AtomicU64,
    inflight_saturations: AtomicU64,
}

impl IngestCounters {
    fn new() -> Self {
        Self {
            since: chrono::Utc::now().to_rfc3339(),
            connections_accepted: AtomicU64::new(0),
            events_inserted: AtomicU64::new(0),
            events_duplicate: AtomicU64::new(0),
            lines_quarantined: AtomicU64::new(0),
            connection_errors: AtomicU64::new(0),
            accept_errors: AtomicU64::new(0),
            max_consecutive_accept_errors: AtomicU64::new(0),
            inflight_saturations: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> serde_json::Value {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        serde_json::json!({
            "since": self.since,
            "connections_accepted": get(&self.connections_accepted),
            "events_inserted": get(&self.events_inserted),
            "events_duplicate": get(&self.events_duplicate),
            "lines_quarantined": get(&self.lines_quarantined),
            "connection_errors": get(&self.connection_errors),
            "accept_errors": get(&self.accept_errors),
            "max_consecutive_accept_errors": get(&self.max_consecutive_accept_errors),
            "inflight_saturations": get(&self.inflight_saturations),
            "inflight_cap": MAX_INFLIGHT_CONNECTIONS,
        })
    }
}

#[derive(Clone)]
struct AppState {
    store: fornax_store::Store,
    /// Per-session capabilities, announced once by the adapter. Also
    /// persisted to `store` (FORNX-62, `capabilities_for_session`) for
    /// `export-spool`/replay — kept here in-memory too so FORNX-53/55's
    /// live-session verdict computation never pays a DB round trip on the
    /// claim-verification hot path.
    caps: Arc<Mutex<HashMap<String, RuntimeCapabilities>>>,
    /// FORNX-281/HORO-1712: mutual exclusion only — never two `handle_message`
    /// calls run concurrently. This alone does **not** guarantee arrival
    /// order: each hook invocation is a fresh UDS connection handled by its
    /// own spawned task, with no ack from the daemon back to the hook, and
    /// a task only calls `.lock()` after it finishes reading+parsing its own
    /// line. A later-accepted connection with a smaller/faster-to-parse
    /// payload (e.g. Stop's Claim) could therefore still reach `.lock()`
    /// before an earlier-accepted connection with a larger payload (e.g.
    /// PostToolUse's Evidence, still being read/redacted) — exactly the race
    /// `next_turn`/`turn_advanced` below exist to close. See
    /// `run_uds_server`'s doc comment for the actual ordering guarantee.
    /// Held for the full duration of `handle_message`.
    processing: Arc<Mutex<()>>,
    /// HORO-1712: the turn ticket a connection must hold before its lines
    /// may enter `handle_message` — this, not `processing` above,
    /// establishes true connection-accept order. `run_uds_server` hands out
    /// tickets `0, 1, 2, ...` as it accepts, matching the real accept
    /// sequence exactly; a connection's own task waits here for its ticket
    /// without ever making the accept loop itself wait, so a slow or
    /// deliberately-trickling connection can only ever delay the
    /// *processing turn* of connections after it, never the daemon's
    /// ability to keep *accepting* new ones (that would be a trivial
    /// accept-starvation DoS — a security review of this fix's first draft
    /// caught exactly that: it awaited the drain inside the accept loop).
    next_turn: Arc<AtomicU64>,
    /// Woken every time `next_turn` advances, so every connection
    /// currently waiting for its ticket re-checks rather than polling.
    turn_advanced: Arc<Notify>,
    /// Ticket dispenser: `fetch_add`ed once per accepted connection, in
    /// the accept loop itself, so ticket order equals accept order
    /// exactly. Distinct from `next_turn` above, which instead tracks
    /// *whose turn is currently being served* and only advances once a
    /// ticket's processing turn actually finishes.
    next_ticket: Arc<AtomicU64>,
    /// HORO-1712: caps how many accepted connections may be simultaneously
    /// open (waiting for their turn, draining, or handed off) at once.
    /// Without this, accept volume exceeding processing rate grows the
    /// turnstile queue -- and each queued connection's held-open fd --
    /// without bound, eventually exhausting the process's file-descriptor
    /// limit and taking the whole listener down. `run_uds_server` acquires
    /// a permit *before* calling `accept()`, so once at capacity the excess
    /// connections queue in the OS's own listen backlog rather than as
    /// open, unconsumed fds in this process.
    inflight: Arc<Semaphore>,
    /// FORNX-509: ingest-health counters for this process lifetime.
    ingest: Arc<IngestCounters>,
    /// HORO-1712 (post-review fix): session ids -- plus an `unknown` count
    /// for a handed-off connection whose session id isn't known yet --
    /// with an outstanding handed-off connection that has not yet made its
    /// *first post-handoff* line resolution (a line, or EOF). The turnstile
    /// only orders *entry into draining*, not *evidence completeness by
    /// Claim-evaluation time*: a connection relinquishes its turn the
    /// instant it's handed off to `continue_connection`, before its
    /// remaining evidence is actually written, so a later ticket's Claim
    /// can run while this connection's write is still in flight and bind
    /// to stale same-session evidence -- an independent adversarial review
    /// proved this produces an incorrect (not just conservative) verdict:
    /// a false `Verified` against a stale exit_code row while the real,
    /// contradicting exit_code is still in transit. `run_verifiers_and_persist_findings`
    /// checks this set/counter and downgrades a `Verified`/`Contradicted`
    /// verdict to `Review` whenever this session (or an unknown one) has a
    /// handoff in flight, rather than binding confidently to
    /// currently-visible evidence that might not yet be complete.
    pending_handoff: Arc<std::sync::Mutex<PendingHandoff>>,
    /// FORNX-339: this daemon's `$FORNAX_HOME` identity, sent as a response
    /// header on every HTTP reply so a client can prove it's talking to the
    /// daemon serving its own home rather than a different one that won the
    /// race for the shared default port — see [`fornax_types::home_identity`].
    home_id: Arc<str>,
    /// FORNX-119: never `None` if `resolve_trust_store` found and parsed a
    /// trust store at startup; static configuration, never re-read at
    /// runtime (trust roots do not rotate mid-process).
    trust: Arc<Option<TrustedVerificationKeys>>,
    /// FORNX-119: the daemon's live view of the local policy cache. Loaded
    /// once at startup (`Store::load_policy_cache`, before `axum::serve`)
    /// and refreshed after every successful `submit_policy_bundle` call
    /// from the UDS ingest path -- never abandoned on a policy failure
    /// (ADR-0001 D2).
    policy: Arc<RwLock<PolicyCacheSnapshot>>,
    /// FORNX-345: the real side-effect grant boundary `/api/evidence-plan`
    /// gates acquisition candidates against -- loaded once at startup from
    /// `$FORNAX_HOME/config.toml` (`GlobalExperimentPolicy::load`), same as
    /// `trust`/`policy` above. Static for the process lifetime: side-effect
    /// grants do not rotate mid-process any more than trust roots do.
    experiment_policy: Arc<GlobalExperimentPolicy>,
    /// FORNX-345: which sensors are administratively disabled -- loaded once
    /// at startup (`SensorDisableConfig::load`), fed into
    /// `fornax_verify::voi::AcquisitionPolicy::disabled_sensors`.
    sensor_disable: Arc<SensorDisableConfig>,
    /// FORNX-346: the operator-approved set of real directories
    /// `/api/acquire-evidence` may ever read a target from -- loaded once at
    /// startup (`AcquisitionRoots::load`), empty (deny-all) by default. See
    /// `fornax_acquire::containment`'s module docs.
    acquisition_roots: Arc<fornax_acquire::AcquisitionRoots>,
    /// FORNX-501: the daemon's own `git_commit` attestation. Inert unless a
    /// root is configured and the shipped attestor list names the reserved
    /// collector -- see `commit_attestation`'s module docs.
    commit_attestation: Arc<commit_attestation::CommitAttestation>,
}

/// FORNX-311: the background policy poll task's most recent attempt.
/// In-memory only -- no persistence, no migration -- mirroring
/// `LastPolicyRejection`'s own precedent exactly.
#[derive(Clone)]
struct LastPolicyPoll {
    attempted_at: DateTime<Utc>,
    /// One of: "ok" | "disabled" | "unreachable" | "auth_failed" |
    /// "http_error" | "too_large" | "malformed" | "panicked".
    outcome: &'static str,
    /// Never contains the credential value or any URL query string.
    detail: String,
    bundles_received: usize,
    consecutive_failures: u32,
    next_attempt_at: DateTime<Utc>,
}

/// In-memory snapshot `GET /api/policy` reads. See
/// `docs/adr/0008-local-policy-cache-and-activation.md`.
#[derive(Clone)]
struct PolicyCacheSnapshot {
    state: PolicyCacheState,
    #[allow(dead_code)]
    // surfaced via `state`'s own generations; kept for future enforcement wiring.
    usable: Vec<BoundRevision>,
    loaded_slot: Option<CacheSlotKind>,
    diagnostics: Vec<PolicyDiagnostic>,
    /// In-memory only -- no persistence, no migration needed for it.
    last_rejection: Option<LastPolicyRejection>,
    /// FORNX-311: in-memory only -- no persistence, no migration needed.
    last_poll: Option<LastPolicyPoll>,
}

impl PolicyCacheSnapshot {
    fn empty() -> Self {
        Self {
            state: PolicyCacheState {
                schema_version: fornax_types::POLICY_CACHE_SCHEMA_VERSION,
                active: None,
                pending: None,
                last_known_good: None,
                high_water: std::collections::BTreeMap::new(),
                ever_configured: false,
                revocations: fornax_types::RevocationSet::default(),
            },
            usable: Vec::new(),
            loaded_slot: None,
            diagnostics: Vec::new(),
            last_rejection: None,
            last_poll: None,
        }
    }
}

#[derive(Clone)]
struct LastPolicyRejection {
    payload_digest: Option<String>,
    code: &'static str,
    message: String,
    remediation: String,
    at: DateTime<Utc>,
}

/// Short, stable snake_case label for one [`ActivationRejection`] variant --
/// surfaced on `GET /api/policy`'s `last_rejection.code`.
fn activation_rejection_code(r: &ActivationRejection) -> &'static str {
    match r {
        ActivationRejection::NotVerified(_) => "not_verified",
        ActivationRejection::SequenceNotAdvanced { .. } => "sequence_not_advanced",
        ActivationRejection::SequenceReused { .. } => "sequence_reused",
        ActivationRejection::IssuerMismatchForLineage { .. } => "issuer_mismatch_for_lineage",
        ActivationRejection::BindingsUnusable(_) => "bindings_unusable",
        ActivationRejection::Persistence { .. } => "persistence",
        ActivationRejection::Revoked { .. } => "revoked",
    }
}

fn remediation_for_rejection(r: &ActivationRejection) -> &'static str {
    match r {
        ActivationRejection::NotVerified(_) => {
            "re-export a bundle signed by a currently-trusted key, in-window and correctly formed"
        }
        ActivationRejection::SequenceNotAdvanced { .. }
        | ActivationRejection::SequenceReused { .. } => {
            "publish a new bundle with a sequence number strictly greater than the last one seen \
             for this issuer/policy_id"
        }
        ActivationRejection::IssuerMismatchForLineage { .. } => {
            "publish this policy_id's next revision from the same issuer that first claimed it, \
             or publish under a new policy_id"
        }
        ActivationRejection::BindingsUnusable(_) => {
            "remove pinned_fields from any binding targeted at TargetLevel::LocalUser"
        }
        ActivationRejection::Persistence { .. } => {
            "retry the import; if it persists, check disk space"
        }
        ActivationRejection::Revoked { .. } => {
            "this artifact must never be re-trusted; publish a fresh, unrevoked bundle instead"
        }
    }
}

/// Response header carrying [`AppState::home_id`] — checked by
/// `fornax-cli`'s `verify_daemon_identity` before trusting any response
/// body (FORNX-339).
const HOME_IDENTITY_HEADER: &str = "x-fornax-home-id";

/// Axum middleware: stamp every HTTP response with this daemon's home
/// identity, unconditionally — including error responses, so a client never
/// has a code path that skips the check.
async fn stamp_home_identity(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&state.home_id) {
        response.headers_mut().insert(HOME_IDENTITY_HEADER, value);
    }
    response
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let home = fornax_home();
    std::fs::create_dir_all(&home)?;
    let db_path = home.join("fornax.db");
    let sock_path = home.join("fornax.sock");
    let pid_path = home.join("fornaxd.pid");
    ensure_single_instance(&sock_path).await?;
    // Written so an operator (or the single-instance guard's own error
    // message) can find this process's PID to stop it, e.g.
    // `kill $(cat "$FORNAX_HOME/fornaxd.pid")` (FORNX-12). There is no CLI
    // wrapper for this — a `fornax daemon stop` subcommand would need to
    // shell out to `kill`, which the zero-subprocess-spawn invariant
    // (asserted by `subprocess_surface_is_still_zero_in_production_code`)
    // forbids in production code. Best effort: a daemon that can't write
    // its own pid file still runs, it just can't be stopped this way.
    if let Err(e) = std::fs::write(&pid_path, std::process::id().to_string()) {
        tracing::warn!(error = %e, "failed to write pid file");
    }

    let store = fornax_store::Store::open(&db_path).await?;

    // FORNX-119: never abort startup on a policy failure (ADR-0001 D2).
    // Absent/malformed trust store or cache -> log and continue with a
    // degraded (possibly empty) policy snapshot.
    let (trusted, trust_diagnostics) = fornax_types::resolve_trust_store(&home);
    for d in &trust_diagnostics {
        tracing::warn!(code = ?d.code, message = %d.message, "policy trust store diagnostic");
    }
    let policy_snapshot = match store.load_policy_cache(trusted.as_ref(), Utc::now()).await {
        Ok(load) => {
            for d in &load.diagnostics {
                tracing::warn!(code = ?d.code, message = %d.message, "policy cache diagnostic");
            }
            PolicyCacheSnapshot {
                state: load.state,
                usable: load.usable,
                loaded_slot: load.loaded_slot,
                diagnostics: load.diagnostics,
                last_rejection: None,
                last_poll: None,
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to load policy cache; continuing with an empty one");
            PolicyCacheSnapshot::empty()
        }
    };

    // FORNX-345: never abort startup on a malformed experiment-policy or
    // sensor-disable config (same ADR-0001 D2 discipline as the trust
    // store/policy cache above) -- log and continue with the empty/default
    // config, which denies every side effect and disables nothing.
    let experiment_policy = match GlobalExperimentPolicy::load(&home) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "failed to load experiment policy; denying all side effects");
            GlobalExperimentPolicy::new(std::iter::empty())
        }
    };
    let sensor_disable = match SensorDisableConfig::load(&home) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "failed to load sensor disable config; treating no sensors as disabled");
            SensorDisableConfig::empty()
        }
    };
    // FORNX-346: same discipline -- a malformed [acquisition] table never
    // aborts startup, it degrades to the empty (deny-all) default.
    let acquisition_roots = match fornax_acquire::AcquisitionRoots::load(&home) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "failed to load acquisition roots; denying every acquisition target");
            fornax_acquire::AcquisitionRoots::default()
        }
    };

    // FORNX-501: same discipline -- a malformed [commit_attestation] table never
    // aborts startup, it degrades to "no roots" (attestation off).
    let commit_attestation = match commit_attestation::CommitAttestation::load(
        &home,
        fornax_verify::shipped_commit_reachable_attestors(),
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "failed to load commit attestation roots; attestation off");
            commit_attestation::CommitAttestation::disabled()
        }
    };

    let state = AppState {
        store,
        caps: Arc::new(Mutex::new(HashMap::new())),
        processing: Arc::new(Mutex::new(())),
        next_turn: Arc::new(AtomicU64::new(0)),
        turn_advanced: Arc::new(Notify::new()),
        next_ticket: Arc::new(AtomicU64::new(0)),
        inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_CONNECTIONS)),
        ingest: Arc::new(IngestCounters::new()),
        pending_handoff: Arc::new(std::sync::Mutex::new(PendingHandoff::default())),
        home_id: Arc::from(home_identity(&home).as_str()),
        trust: Arc::new(trusted),
        policy: Arc::new(RwLock::new(policy_snapshot)),
        experiment_policy: Arc::new(experiment_policy),
        sensor_disable: Arc::new(sensor_disable),
        acquisition_roots: Arc::new(acquisition_roots),
        commit_attestation: Arc::new(commit_attestation),
    };

    let uds_sock_path = sock_path.clone();
    let uds_state = state.clone();
    let uds_task = tokio::spawn(async move {
        if let Err(e) = run_uds_server(&uds_sock_path, uds_state).await {
            tracing::error!(error = %e, "UDS server exited");
        }
    });

    // FORNX-311: background policy bundle poll transport, alongside the UDS
    // ingest task. Disabled by default (no FORNAX_POLICY_POLL_URL) -- see
    // `policy_poll::resolve_poll_config`.
    let poll_task = policy_poll::spawn(state.clone(), home.clone());

    // FORNX-317: background audit checkpoint submission transport, best-
    // effort and never load-bearing for the local critical path (ADR-0001
    // D2). Disabled by default (no FORNAX_AUDIT_CHECKPOINT_URL / cloud sync
    // not enabled) -- see `audit_checkpoint_submit::resolve_submit_config`.
    let checkpoint_task = audit_checkpoint_submit::spawn(state.clone(), home.clone());

    // FORNX-319: background retention sweep, alongside the UDS ingest and
    // policy poll tasks. Always enabled (unlike policy polling, which
    // requires opt-in configuration) — see `retention_sweep`'s module docs
    // for why it deliberately does not hold `AppState::processing`.
    let retention_sweep_task = retention_sweep::spawn(state.clone(), db_path.clone());

    // FORNX-464: automatic monthly metadata upload. Inert (a no-op tick)
    // unless a live personal-profile consent exists; see `upload_schedule`.
    let upload_schedule_task = upload_schedule::spawn(state.clone(), home.clone());

    // FORNX-468: opt-in Codex rollout capture. Inert unless
    // `$FORNAX_HOME/codex-watch.json` exists; see `codex_watch`.
    let codex_watch_task = codex_watch::spawn(state.clone(), home.clone());

    let app = Router::new()
        .route("/api/status", get(api_status))
        .route("/api/findings/recent", get(api_findings_recent))
        .route("/api/capabilities", get(api_capabilities))
        .route("/api/evidence-graph", get(api_evidence_graph))
        .route("/api/fusion", get(api_fusion))
        .route("/api/decision", get(api_decision))
        .route("/api/contract", get(api_contract))
        .route("/api/judge", get(api_judge))
        .route("/api/evidence-plan", get(api_evidence_plan))
        .route("/api/acquire-evidence", post(api_acquire_evidence))
        .route("/api/reverify", post(api_reverify))
        .route("/api/reliability", get(api_reliability))
        .route("/api/calibration", get(api_calibration))
        .route("/api/policy", get(api_policy))
        .route("/dashboard", get(dashboard))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            stamp_home_identity,
        ))
        .with_state(state);

    let port: u16 = std::env::var("FORNAX_HTTP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4317);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!(port, "fornax localhost dashboard listening");
    // FORNX-262: the ingest listener is the daemon's reason to exist. If it
    // ends (a bind failure such as an over-long socket path, or any fatal
    // listener error) the HTTP side must not keep running as if healthy:
    // hooks would silently lose every event. Exit non-zero so a supervisor
    // restarts the daemon and the failure is visible.
    let mut uds_task = uds_task;
    let ingest_ended = {
        let serve = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal());
        tokio::select! {
            served = serve => { served?; false }
            _ = &mut uds_task => true,
        }
    };

    // FORNX-12: on a clean shutdown (SIGTERM/Ctrl-C), stop accepting new UDS
    // connections and reclaim both filesystem artifacts so the next start
    // doesn't have to distinguish "stale from a clean stop" from "stale from
    // a crash" — there's nothing left to distinguish.
    uds_task.abort();
    poll_task.abort();
    checkpoint_task.abort();
    retention_sweep_task.abort();
    upload_schedule_task.abort();
    codex_watch_task.abort();
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_file(&pid_path);
    if ingest_ended {
        anyhow::bail!("UDS ingest server exited; stopping so a supervisor can restart the daemon");
    }
    tracing::info!("fornaxd stopped");
    Ok(())
}

/// A fire-and-forget hook connection almost always closes (EOF) well within
/// this window — Claude Code waits for one hook process to exit before
/// firing the next lifecycle event (FORNX-281's connect-order-is-causal-order
/// precondition: see `run_uds_server`'s doc comment), so by the time a
/// second connection is even accepted the first has typically already sent
/// its one line and disconnected. A connection still open after this much
/// *idle* read-wait time is treated as long-lived (e.g. `fornax-hook-codex`'s
/// rollout tailer, `fornax-hook-opencode`'s persistent bridge — both keep
/// one connection open for their whole process lifetime) and handed off to
/// run alongside later connections rather than blocking the accept loop.
const DRAIN_IDLE: Duration = Duration::from_millis(250);
/// Total time this connection may spend *waiting on reads* during the
/// in-order drain phase before being hung off, regardless of how many short
/// idle gaps it has (a slow writer trickling many small lines could
/// otherwise never trip `DRAIN_IDLE` on any single read and stall the
/// accept loop indefinitely). Time spent inside `handle_message` itself
/// does not count against this budget — a large one-shot payload that is
/// slow to *process* must never be handed off mid-message.
const DRAIN_READ_BUDGET: Duration = Duration::from_secs(1);
/// Maximum number of UDS ingest connections that may be simultaneously
/// open (queued on the turnstile, draining, or handed off) at once. Bounds
/// the process's own file-descriptor usage under load that exceeds
/// processing rate — the per-connection resource that was previously
/// unbounded. One Claude Code/Codex/opencode session opens only a handful
/// of connections at a time, so this is sized generously above any
/// realistic legitimate burst while still bounding worst case.
const MAX_INFLIGHT_CONNECTIONS: usize = 256;

type IngestLines = tokio::io::Lines<BufReader<UnixStream>>;

/// Outcome of draining a connection's immediately-available lines in true
/// accept order, before the next connection is accepted.
enum Drain {
    /// The connection sent everything it had and closed within budget.
    Eof,
    /// Still open after [`DRAIN_IDLE`]/[`DRAIN_READ_BUDGET`] — a long-lived
    /// connection, handed off to continue independently. Carries the last
    /// session a line revealed and every distinct session revealed during the
    /// drain, in order (FORNX-553).
    Handoff(IngestLines, Option<String>, Vec<String>),
}

/// Accepts connections as fast as the OS can hand them over — **never**
/// waiting on any connection's own processing — while still guaranteeing
/// each one's lines enter `handle_message` in true connection-accept order.
/// This is the actual ordering guarantee `AppState::processing`'s mutex
/// alone does not provide: that mutex only prevents two `handle_message`
/// calls from running concurrently, it does not make an earlier-accepted
/// connection's messages process before a later-accepted connection's.
///
/// Ordering is established by a ticket turnstile
/// (`AppState::{next_turn,turn_advanced}`), not by blocking `accept()`:
/// each accepted connection is handed the next sequential ticket and
/// immediately spawned — the accept loop itself never awaits a spawned
/// task, so a slow, hung, or deliberately-trickling connection can only
/// ever delay the *processing turn* of connections accepted after it,
/// never the daemon's ability to keep accepting new ones. An earlier draft
/// of this fix awaited each connection's drain directly inside the accept
/// loop, which — a security review caught — let any single slow connection
/// throttle the whole daemon's accept rate to one per
/// `DRAIN_READ_BUDGET`: a trivial accept-starvation denial of service. The
/// turnstile closes that: `accept()` is unconditional and immediate, full
/// stop.
///
/// Connection-accept order equals causal (host-side) order here because
/// every installed Claude Code hook entry is a synchronous `"command"`
/// (never `"async": true`) — Claude Code waits for one hook process to
/// exit before firing the next lifecycle event, so (for example)
/// PostToolUse's connection is always accepted before Stop's. A hand-edited
/// `async: true` hook entry would break this precondition; not something
/// this daemon can detect or defend against, so not attempted here.
///
/// A connection that doesn't close within [`DRAIN_IDLE`]/[`DRAIN_READ_BUDGET`]
/// of actually holding its turn (a long-lived adapter bridge, not a
/// one-shot hook) relinquishes its turn via [`Drain::Handoff`] and
/// continues independently via [`continue_connection`], so it can never
/// hold up the connections queued behind it beyond that bounded window
/// either.
///
/// Before calling `accept()` at all, this loop acquires a permit from
/// `AppState::inflight`, capped at [`MAX_INFLIGHT_CONNECTIONS`]. Without
/// this, accept volume exceeding processing rate would grow the turnstile
/// queue -- and each queued connection's held-open fd -- without bound,
/// eventually exhausting the process's file-descriptor limit and taking
/// the whole listener down; a security review of an earlier draft (no cap
/// at all) caught exactly this. Acquiring the permit *before* `accept()`
/// means excess connections past the cap queue in the OS's own listen
/// backlog rather than as open, unconsumed fds here.
///
/// A handed-off long-lived connection (the Codex/opencode persistent
/// bridges) holds its permit for the rest of its process's lifetime, by
/// design -- one real session opens only a handful of these, so
/// `MAX_INFLIGHT_CONNECTIONS` comfortably covers legitimate concurrent
/// sessions. A client that leaks connections without ever closing them
/// (crashes holding the socket open, etc.) could still, over a long
/// enough uptime, walk the count toward the cap and make this loop block
/// on `acquire_owned` indefinitely -- a second security review flagged
/// that this degraded-but-bounded state previously had zero visibility.
/// This is accepted, bounded backpressure, not a new defect in itself
/// (the alternative is the unbounded fd growth the cap exists to
/// prevent), but it must be observable: log once, loudly, the moment
/// acquisition is not immediate, so an operator can tell starvation is
/// forming before the daemon looks simply unresponsive.
async fn run_uds_server(sock_path: &PathBuf, state: AppState) -> anyhow::Result<()> {
    let listener = UnixListener::bind(sock_path)?;
    tracing::info!(path = %sock_path.display(), "UDS ingest listening");
    let listener = &listener;
    accept_loop(
        move || async move { listener.accept().await.map(|(stream, _addr)| stream) },
        state,
        AcceptPolicy::DEFAULT,
    )
    .await
}

/// How the accept loop treats failed `accept()` calls (FORNX-509).
#[derive(Clone, Copy)]
struct AcceptPolicy {
    /// Consecutive failures after which ingest is declared dead.
    max_consecutive: u32,
    backoff: Duration,
    /// Descriptor exhaustion (`EMFILE`/`ENFILE`) is a resource condition that
    /// clears when connections close, and a flood of local connections can
    /// cause it: exiting on it would turn that flood into daemon restarts.
    /// It backs off exponentially up to `exhaustion_backoff_cap` and only ends
    /// ingest after this many consecutive failures.
    max_consecutive_exhaustion: u32,
    exhaustion_backoff_cap: Duration,
}

impl AcceptPolicy {
    /// Other errors: 50 failures at 100 ms is about 5 s. Descriptor
    /// exhaustion: 120 failures backing off to 5 s is about 10 minutes.
    const DEFAULT: Self = Self {
        max_consecutive: 50,
        backoff: Duration::from_millis(100),
        max_consecutive_exhaustion: 120,
        exhaustion_backoff_cap: Duration::from_secs(5),
    };
}

/// `EMFILE` (24), `ENFILE` (23) and `ENOMEM` (12) have the same numbers on Linux and macOS; `ENOBUFS` does not.
fn is_fd_exhaustion(e: &std::io::Error) -> bool {
    // 12 is ENOMEM (same on Linux and macOS): memory exhaustion clears like descriptor exhaustion.
    // ENOBUFS (socket buffer exhaustion) has a different number per OS.
    #[cfg(target_os = "macos")]
    const ENOBUFS: i32 = 55;
    #[cfg(not(target_os = "macos"))]
    const ENOBUFS: i32 = 105;
    matches!(e.raw_os_error(), Some(12) | Some(23) | Some(24)) || e.raw_os_error() == Some(ENOBUFS)
}

/// Minimum spacing between "max inflight connections" WARN lines. A burst that
/// saturates the cap can hit the accept loop thousands of times per second.
const SATURATION_WARN_INTERVAL: Duration = Duration::from_secs(5);

/// Rate limiter for a repetitive WARN: the first event is emitted at once;
/// later events inside `interval` are only counted, and the next event after
/// the window is emitted together with that count so nothing is lost silently.
/// The clock is passed in so tests need no sleeping.
struct RateLimitedWarn {
    interval: Duration,
    last_emit: Option<std::time::Instant>,
    suppressed: u64,
}

impl RateLimitedWarn {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_emit: None,
            suppressed: 0,
        }
    }

    /// Records one event at `now`. Returns `Some(suppressed_since_last_emit)`
    /// when the caller should log, `None` when it should stay quiet.
    fn observe(&mut self, now: std::time::Instant) -> Option<u64> {
        match self.last_emit {
            Some(last) if now.saturating_duration_since(last) < self.interval => {
                self.suppressed += 1;
                None
            }
            _ => {
                self.last_emit = Some(now);
                Some(std::mem::take(&mut self.suppressed))
            }
        }
    }
}

/// The accept loop, with `accept` injected so a test can fail it on demand.
///
/// A failed accept (fd exhaustion, an aborted connection) is retried after a
/// back-off; a success resets the streak. A streak of
/// `policy.max_consecutive` failures is not transient: the loop returns an
/// error, `main` then stops the daemon non-zero and a supervisor restarts it,
/// instead of leaving HTTP up with ingest dead.
async fn accept_loop<F, Fut>(
    mut accept: F,
    state: AppState,
    policy: AcceptPolicy,
) -> anyhow::Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<UnixStream>>,
{
    let mut consecutive: u32 = 0;
    let mut streak_is_exhaustion = false;
    let mut saturation_warn = RateLimitedWarn::new(SATURATION_WARN_INTERVAL);
    loop {
        let inflight = state.inflight.clone();
        let permit = match inflight.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                state
                    .ingest
                    .inflight_saturations
                    .fetch_add(1, Ordering::Relaxed);
                // Every saturation is still counted above; only the log line
                // is rate-limited, so a sustained burst is one WARN per window
                // (carrying the suppressed count), not one per accept.
                if let Some(suppressed) = saturation_warn.observe(std::time::Instant::now()) {
                    tracing::warn!(
                        cap = MAX_INFLIGHT_CONNECTIONS,
                        suppressed_since_last_warn = suppressed,
                        "UDS ingest at max inflight connections; accept is now blocked until one closes"
                    );
                }
                inflight
                    .acquire_owned()
                    .await
                    .expect("AppState::inflight is never closed for the process lifetime")
            }
        };
        let stream = match accept().await {
            Ok(stream) => {
                consecutive = 0;
                state
                    .ingest
                    .connections_accepted
                    .fetch_add(1, Ordering::Relaxed);
                stream
            }
            Err(e) => {
                // A streak is a run of the SAME kind of failure: 119 descriptor-exhaustion errors then
                // one ordinary error starts a fresh ordinary streak instead of tripping its lower limit.
                let exhausted_now = is_fd_exhaustion(&e);
                if exhausted_now != streak_is_exhaustion {
                    consecutive = 0;
                    streak_is_exhaustion = exhausted_now;
                }
                consecutive += 1;
                state.ingest.accept_errors.fetch_add(1, Ordering::Relaxed);
                state
                    .ingest
                    .max_consecutive_accept_errors
                    .fetch_max(u64::from(consecutive), Ordering::Relaxed);
                drop(permit);
                let exhausted = is_fd_exhaustion(&e);
                let limit = if exhausted {
                    policy.max_consecutive_exhaustion
                } else {
                    policy.max_consecutive
                };
                if consecutive >= limit {
                    anyhow::bail!(
                        "UDS accept failed {consecutive} consecutive times, last error: {e}"
                    );
                }
                tracing::warn!(error = %e, consecutive, exhausted, "UDS accept failed; retrying");
                let wait = if exhausted {
                    let doublings = consecutive.saturating_sub(1).min(16);
                    policy
                        .backoff
                        .saturating_mul(1u32 << doublings)
                        .min(policy.exhaustion_backoff_cap)
                } else {
                    policy.backoff
                };
                tokio::time::sleep(wait).await;
                continue;
            }
        };
        // Ticket order equals accept order exactly: the accept loop is
        // single-threaded (one `accept()` in flight at a time), so handing
        // out ticket N to the Nth accepted connection, in this same loop,
        // right after `accept()` returns, cannot race with any other
        // ticket assignment.
        let ticket = state.next_ticket.fetch_add(1, Ordering::SeqCst);
        let state = state.clone();
        tokio::spawn(async move {
            // Held until this connection's task ends (any outcome,
            // including panic -- `OwnedSemaphorePermit::drop` always
            // releases it), so the permit genuinely bounds concurrently
            // open connections, not just connections currently in the
            // accept loop.
            let _permit = permit;
            let counters = state.ingest.clone();
            if let Err(e) = handle_connection_in_turn(stream, state, ticket).await {
                counters.connection_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, "ingest connection ended with error");
            }
        });
        // Deliberately not awaited: accepting the next connection must
        // never wait on this one's turn, drain, or processing.
    }
}

/// Waits for `ticket`'s turn (see `AppState::next_turn`'s doc comment),
/// then drains the connection in-order, relinquishing the turn either once
/// it hits EOF or once it proves itself long-lived and is handed off to
/// [`continue_connection`] — a handed-off connection runs with the same
/// mutual-exclusion-only contract `AppState::processing` always provided,
/// never blocking any later connection's turn.
///
/// The turn is released via [`TurnGuard`]'s `Drop`, not a manual call in
/// each match arm: an earlier draft called `advance_turn` explicitly in
/// every `Ok`/`Err` branch but had nothing covering a panic inside
/// `drain_in_order` itself (e.g. a malformed line reaching deep enough to
/// panic in `process_line`) -- a security review caught that such a panic,
/// caught at the `tokio::spawn` task boundary with nothing ever calling
/// `advance_turn` for that ticket, would stall every connection queued
/// behind it, permanently. A `Drop` impl runs during unwind the same as on
/// a normal return, so it cannot be skipped that way.
async fn handle_connection_in_turn(
    stream: UnixStream,
    state: AppState,
    ticket: u64,
) -> anyhow::Result<()> {
    wait_for_turn(&state, ticket).await;
    let guard = TurnGuard::new(&state);
    let outcome = drain_in_order(stream, state.clone()).await;
    // HORO-1712 (second post-review fix): register the handoff *before*
    // relinquishing the turn, not after -- a second independent adversarial
    // review caught that registering afterward left a real TOCTOU window:
    // `drop(guard)` lets a later ticket's Claim proceed immediately, but
    // `register_pending_handoff`'s own `.await` to acquire the lock had not
    // necessarily completed yet, so a Claim racing in during exactly that
    // scheduling gap would see no pending handoff at all and could still
    // bind to stale evidence -- the identical bug the pending-handoff
    // tracking exists to close, just narrowed to one `.await` instead of
    // the whole drain budget. Registering first closes it: the marker is
    // visible before the turn is released, full stop.
    let handoff_guard = match &outcome {
        Ok(Drain::Handoff(_, session_hint, drained)) => {
            Some(HandoffGuard::register(&state, session_hint, drained))
        }
        _ => None,
    };
    // Relinquish the turn *before* continuing independently (the `Handoff`
    // case): a long-lived connection must never hold up every connection
    // accepted after it just because it is still open.
    drop(guard);
    match outcome {
        Ok(Drain::Eof) => Ok(()),
        Ok(Drain::Handoff(lines, session_hint, _)) => {
            continue_connection(
                lines,
                session_hint,
                state,
                handoff_guard.expect("registered above whenever outcome is Handoff"),
            )
            .await
        }
        Err(e) => Err(e),
    }
}

/// Blocks until `AppState::next_turn` reaches `ticket`. Creates the
/// `Notified` future *before* checking the condition (tokio's documented
/// safe pattern for `Notify`) so a `notify_waiters` call that lands between
/// the check and the await can never be missed.
async fn wait_for_turn(state: &AppState, ticket: u64) {
    loop {
        let notified = state.turn_advanced.notified();
        if state.next_turn.load(Ordering::SeqCst) == ticket {
            return;
        }
        notified.await;
    }
}

/// Advances the turnstile by one and wakes every connection currently
/// waiting for its turn, so the one whose ticket now matches can proceed.
/// Runs exactly once per ticket, on `Drop`, regardless of whether the
/// holder returned normally, returned an error, or panicked -- see
/// `handle_connection_in_turn`'s doc comment for why a manual call at each
/// return site was not enough.
struct TurnGuard {
    next_turn: Arc<AtomicU64>,
    turn_advanced: Arc<Notify>,
}

impl TurnGuard {
    fn new(state: &AppState) -> Self {
        Self {
            next_turn: state.next_turn.clone(),
            turn_advanced: state.turn_advanced.clone(),
        }
    }
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        self.next_turn.fetch_add(1, Ordering::SeqCst);
        self.turn_advanced.notify_waiters();
    }
}

/// Backing state for `AppState::pending_handoff` -- see its doc comment.
/// Guarded by a synchronous `std::sync::Mutex`, not `tokio::sync::Mutex`,
/// specifically so [`HandoffGuard`]'s `Drop` impl can clear it
/// unconditionally, including mid-panic-unwind -- an async mutex cannot be
/// locked from `Drop`.
#[derive(Default)]
struct PendingHandoff {
    /// Refcounted, not a `HashSet` -- a session can legitimately have more
    /// than one handed-off connection in flight at once (e.g. both a Codex
    /// rollout tailer and an opencode bridge connected for the same
    /// session). A plain set was a real fail-open bug caught by a third
    /// independent adversarial review: with a set, the *first* of two
    /// concurrent handoffs for the same session to `Drop` would remove the
    /// session entirely, even though the second handoff was still
    /// genuinely in flight -- silently reopening the stale-evidence race
    /// for the survivor. The count only reaches zero (and the entry is
    /// removed) once every holder for that session has dropped.
    sessions: HashMap<String, usize>,
    /// In-flight handoffs whose session id isn't known yet (no line was
    /// processed during the drain phase before the budget expired), keyed by
    /// a per-guard id. Scoped globally, not per-session, because there's no
    /// session id to scope it to yet -- while any entry is live, every Claim
    /// is conservatively downgraded, since the unidentified handoff could
    /// belong to any session.
    ///
    /// FORNX-538: an entry is live only for a bounded time. `Some(deadline)`
    /// counts until `deadline` (expiry is checked lazily, never reaped by a
    /// task); `None` means a line from this connection is being processed
    /// right now and the entry does not expire. The deadline restarts after
    /// each line, and the entry moves to `sessions` as soon as a line reveals
    /// its session, so one idle unidentified connection no longer downgrades
    /// every session on the host for as long as it stays open.
    unknown: HashMap<u64, Option<std::time::Instant>>,
    next_unknown_id: u64,
}

/// How long an unidentified handed-off connection keeps downgrading claims
/// without having sent a line. Every producer connects only once it holds a
/// payload (the Claude hook reads stdin first and gives up after 2 s; Codex
/// connects after `session_meta`; the opencode bridge connects lazily), so
/// this only needs to cover the gap between bytes arriving and being read:
/// 5x [`DRAIN_READ_BUDGET`]. It is counted from the handoff, which follows the
/// 1 s drain, so about 6 s of silence from connect is tolerated, and a line
/// still being received (no newline yet) does not pause it. A future adapter that connects early and stays
/// silent for longer than this reopens the HORO-1712 stale-evidence window
/// for its own claims, so it must not.
const UNIDENTIFIED_HANDOFF_TTL: Duration = Duration::from_secs(5);

impl PendingHandoff {
    fn register_unknown(&mut self, now: std::time::Instant) -> u64 {
        let id = self.next_unknown_id;
        self.next_unknown_id += 1;
        self.unknown
            .insert(id, Some(now + UNIDENTIFIED_HANDOFF_TTL));
        id
    }

    /// A line from unidentified connection `id` is being processed: it does
    /// not expire while that lasts.
    fn begin_line(&mut self, id: u64) {
        if let Some(entry) = self.unknown.get_mut(&id) {
            *entry = None;
        }
    }

    /// The line was processed. If it revealed the session, the connection
    /// moves to that session's refcount under this one lock (no gap in
    /// which it counts nowhere); otherwise its idle clock restarts.
    /// Returns the session the entry was upgraded to, if any.
    fn end_line(
        &mut self,
        id: u64,
        session_hint: &Option<String>,
        now: std::time::Instant,
    ) -> Option<String> {
        match session_hint {
            Some(sid) => {
                if self.unknown.remove(&id).is_some() {
                    *self.sessions.entry(sid.clone()).or_insert(0) += 1;
                    return Some(sid.clone());
                }
                None
            }
            None => {
                if let Some(entry) = self.unknown.get_mut(&id) {
                    *entry = Some(now + UNIDENTIFIED_HANDOFF_TTL);
                }
                None
            }
        }
    }

    /// Drops one holder of `sid`; the entry goes away with its last holder.
    fn release_session(&mut self, sid: &str) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) =
            self.sessions.entry(sid.to_string())
        {
            *entry.get_mut() = entry.get().saturating_sub(1);
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }

    fn may_be_incomplete(&self, session_id: &str, now: std::time::Instant) -> bool {
        self.sessions.contains_key(session_id)
            || self
                .unknown
                .values()
                .any(|deadline| deadline.is_none_or(|d| now < d))
    }
}

/// Which bucket of `PendingHandoff` a [`HandoffGuard`] is holding a
/// reservation in.
enum HandoffToken {
    Session(String),
    /// Id of this guard's entry in `PendingHandoff::unknown`.
    Unknown(u64),
}

/// RAII marker for one handed-off connection's "evidence may still be
/// incomplete" window. `register` marks the handoff in flight immediately
/// (before the caller relinquishes its turnstile turn -- see
/// `handle_connection_in_turn`); `Drop` clears it.
///
/// Deliberately held for the connection's *entire* remaining lifetime
/// (moved into `continue_connection` and dropped only when that returns or
/// panics), not cleared after just the first post-handoff line: a second
/// independent adversarial review caught that an earlier draft cleared on
/// the first line/EOF resolution, which is only correct if that first line
/// *is* the evidence a pending Claim needs. A long-lived connection (a
/// Codex rollout tailer, an opencode bridge) can keep sending lines
/// indefinitely, and any later one could just as easily be the evidence in
/// question -- clearing early would silently reopen the exact stale-
/// evidence race this type exists to close, for every line after the
/// first. Holding it for the whole connection is more conservative (claims
/// for this session stay `Review` for as long as the connection is open,
/// not just for one beat) but that is the honest state: evidence for this
/// session genuinely could still be incomplete at any point while it's
/// connected.
struct HandoffGuard {
    pending: Arc<std::sync::Mutex<PendingHandoff>>,
    token: HandoffToken,
    /// Further sessions this connection revealed after `token`'s first one
    /// (one producer process can serve several sessions). Each holds its own
    /// refcount until this guard drops, so none is left uncovered.
    extra_sessions: std::collections::HashSet<String>,
}

impl HandoffGuard {
    /// Marks a handoff as in flight, using whatever `session_hint` is known
    /// at the moment the turn is about to be relinquished (may be `None` if
    /// the drain phase never processed a line that reveals it).
    ///
    /// `drained` is every distinct session the drain phase revealed
    /// (FORNX-553): a connection that spoke for several sessions before the
    /// handoff must cover all of them, not only the last one. They are
    /// registered together, under the one lock, before the turn is released.
    fn register(state: &AppState, session_hint: &Option<String>, drained: &[String]) -> Self {
        let mut pending = lock_pending_handoff(&state.pending_handoff);
        let token = match session_hint {
            Some(sid) => {
                *pending.sessions.entry(sid.clone()).or_insert(0) += 1;
                HandoffToken::Session(sid.clone())
            }
            None => HandoffToken::Unknown(pending.register_unknown(std::time::Instant::now())),
        };
        let mut extra_sessions = std::collections::HashSet::new();
        for sid in drained {
            let is_token_session = matches!(&token, HandoffToken::Session(t) if t == sid);
            if !is_token_session && extra_sessions.insert(sid.clone()) {
                *pending.sessions.entry(sid.clone()).or_insert(0) += 1;
            }
        }
        drop(pending);
        Self {
            pending: state.pending_handoff.clone(),
            token,
            extra_sessions,
        }
    }

    /// FORNX-538: a line is about to be processed; an unidentified guard
    /// must not expire while it is.
    fn begin_line(&self) {
        if let HandoffToken::Unknown(id) = &self.token {
            lock_pending_handoff(&self.pending).begin_line(*id);
        }
    }

    /// FORNX-538: the line was processed. An unidentified guard becomes a
    /// session guard as soon as `session_hint` is known, or restarts its idle
    /// clock.
    fn end_line(&mut self, session_hint: &Option<String>) {
        let mut pending = lock_pending_handoff(&self.pending);
        match &self.token {
            HandoffToken::Unknown(id) => {
                let upgraded = pending.end_line(*id, session_hint, std::time::Instant::now());
                drop(pending);
                if let Some(sid) = upgraded {
                    self.token = HandoffToken::Session(sid);
                }
            }
            HandoffToken::Session(first) => {
                // A later line revealed another session on the same connection.
                if let Some(sid) = session_hint {
                    if sid != first && self.extra_sessions.insert(sid.clone()) {
                        *pending.sessions.entry(sid.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
    }
}

impl Drop for HandoffGuard {
    fn drop(&mut self) {
        let mut pending = lock_pending_handoff(&self.pending);
        match &self.token {
            HandoffToken::Session(sid) => pending.release_session(sid),
            HandoffToken::Unknown(id) => {
                pending.unknown.remove(id);
            }
        }
        for sid in &self.extra_sessions {
            pending.release_session(sid);
        }
    }
}

/// Locks `pending_handoff`, recovering from poisoning rather than
/// panicking again: a prior panic while *this* lock was held must not
/// permanently wedge every future handoff/claim in the daemon into
/// thinking a lock lives here that can never be acquired again. The
/// recovered guard's data is used as-is (the refcount map/counter have no
/// invariant a partial mutation could violate beyond what `saturating_sub`
/// already tolerates).
fn lock_pending_handoff(
    pending: &Arc<std::sync::Mutex<PendingHandoff>>,
) -> std::sync::MutexGuard<'_, PendingHandoff> {
    pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// True if a Claim for `session_id` might be evaluated against evidence
/// that is still incomplete -- either this exact session has a handoff in
/// flight, or a recently active unidentified connection does (see
/// `PendingHandoff::unknown`, which expires).
fn evidence_may_be_incomplete_for(state: &AppState, session_id: &str) -> bool {
    let pending = lock_pending_handoff(&state.pending_handoff);
    pending.may_be_incomplete(session_id, std::time::Instant::now())
}

/// Reads and processes this connection's immediately-available lines, in
/// order, up to [`DRAIN_IDLE`]/[`DRAIN_READ_BUDGET`]. Returns [`Drain::Eof`]
/// once the connection closes within budget, or [`Drain::Handoff`] with the
/// still-open reader (so no already-buffered bytes are lost) once the
/// budget is exceeded.
async fn drain_in_order(stream: UnixStream, state: AppState) -> anyhow::Result<Drain> {
    let mut lines = BufReader::new(stream).lines();
    let mut session_hint: Option<String> = None;
    // Every distinct session a drained line revealed, in order (FORNX-553).
    let mut drained_sessions: Vec<String> = Vec::new();
    // A fixed wall-clock deadline for the *whole* drain, not an
    // idle-time accumulator: a bug found by independent adversarial review
    // of an earlier draft of this fix. Accumulating only the time spent in
    // the `Err` (timeout) branch meant a connection sending one short line
    // every `DRAIN_IDLE - epsilon` never tripped a single timeout and so
    // never handed off -- `fornax-hook-codex`'s rollout tailer, polling and
    // emitting lines faster than once per `DRAIN_IDLE`, could have stalled
    // the processing turn (and, in an even earlier draft, the accept loop
    // itself) indefinitely. Measuring wall-clock time since this
    // connection's turn began, regardless of how many lines arrived or how
    // quickly, closes that: the deadline is real elapsed time, full stop.
    let deadline = tokio::time::Instant::now() + DRAIN_READ_BUDGET;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Ok(Drain::Handoff(lines, session_hint, drained_sessions));
        }
        let wait = DRAIN_IDLE.min(remaining);
        match timeout(wait, lines.next_line()).await {
            Ok(Ok(None)) => return Ok(Drain::Eof),
            Ok(Ok(Some(line))) => {
                process_line(&state, &line, &mut session_hint).await;
                if let Some(sid) = &session_hint {
                    if !drained_sessions.contains(sid) {
                        drained_sessions.push(sid.clone());
                    }
                }
                // Processing time is real wall-clock time too: it already
                // counts against `remaining` on the next loop iteration via
                // `tokio::time::Instant::now()` above, with no separate
                // bookkeeping needed.
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_elapsed) => {
                // Idle timeout -- loop back and recompute `remaining`.
            }
        }
    }
}

/// Continues a connection [`drain_in_order`] handed off, with no further
/// ordering guarantee relative to other connections — the same mutual-
/// exclusion-only contract `AppState::processing` always provided. Only
/// reached for a long-lived connection that already proved itself not a
/// one-shot hook by outliving the drain window.
///
/// `_handoff` marks this handoff as in flight in `AppState::pending_handoff`
/// (registered by the caller before the turn was relinquished -- see
/// `handle_connection_in_turn`). It is held for this entire function's
/// lifetime and cleared by its own `Drop` on return *or* panic, not after
/// just the first line -- see [`HandoffGuard`]'s doc comment for why
/// clearing any earlier would be unsound.
async fn continue_connection(
    mut lines: IngestLines,
    mut session_hint: Option<String>,
    state: AppState,
    mut handoff: HandoffGuard,
) -> anyhow::Result<()> {
    while let Some(line) = lines.next_line().await? {
        // FORNX-538: an unidentified guard does not expire while a line is
        // processed (it may be waiting on the turnstile) and is upgraded to
        // its session as soon as the line reveals it.
        handoff.begin_line();
        process_line(&state, &line, &mut session_hint).await;
        handoff.end_line(&session_hint);
    }
    Ok(())
}

/// Parses and processes one ingest line, warning (never failing the
/// connection) on a malformed line or a processing error. Shared by the
/// in-order drain phase and the post-handoff continuation so both paths
/// have byte-identical line handling.
async fn process_line(state: &AppState, line: &str, session_hint: &mut Option<String>) {
    if line.trim().is_empty() {
        return;
    }
    let msg: IngestMessage = match serde_json::from_str(line) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(error = %e, "dropping malformed ingest line");
            state
                .ingest
                .lines_quarantined
                .fetch_add(1, Ordering::Relaxed);
            // FORNX-212: a malformed line is still possibly-real evidence
            // (e.g. a schema-mismatched adapter, not necessarily garbage) —
            // record it durably rather than letting the warn! be the only
            // trace it ever existed. A failure to quarantine (e.g. a full
            // disk) is itself worth another warn!, not a reason to crash
            // the connection.
            if let Err(store_err) = state
                .store
                .record_quarantine(
                    line,
                    &e.to_string(),
                    fornax_store::quarantine::QuarantineReason::ParseError,
                )
                .await
            {
                tracing::warn!(error = %store_err, "failed to quarantine malformed ingest line");
            }
            return;
        }
    };
    if let Err(e) = handle_message(state, msg, session_hint).await {
        tracing::warn!(error = %e, "failed to process ingest message");
        state
            .ingest
            .lines_quarantined
            .fetch_add(1, Ordering::Relaxed);
        // HORO-1712 (security-review follow-up on the id-collision fix):
        // `IdCollision` is the one `handle_message` error that can fire on
        // a *complete, well-formed* Event/Evidence message whose own
        // tool_response/payload/raw may carry real tool output (including
        // whatever `fornax_types::redact::redact_json` didn't recognize as
        // a secret shape). The ordinary ParseError/HandleError quarantine
        // path below already stores the full `line` verbatim and un-
        // retained (`ingest_quarantine` predates and is outside this
        // ticket's scope) -- that pre-existing exposure is not widened
        // here, but routing a *second*, structurally different source of
        // genuine evidence content through the same sink would be a new
        // one. An operator only needs the table/id/session to look the
        // row up and decide what to do; the raw content stays out of the
        // quarantine table entirely for this one error kind.
        let raw_for_quarantine: std::borrow::Cow<'_, str> =
            match e.downcast_ref::<fornax_store::StoreError>() {
                Some(fornax_store::StoreError::IdCollision { table, id }) => {
                    std::borrow::Cow::Owned(format!(
                        "id_collision: table={table} id={id} session={}",
                        session_hint.as_deref().unwrap_or("unknown")
                    ))
                }
                Some(fornax_store::StoreError::ClaimSourceMismatch { id }) => {
                    std::borrow::Cow::Owned(format!("claim_source_mismatch: id={id}"))
                }
                _ => std::borrow::Cow::Borrowed(line),
            };
        if let Err(store_err) = state
            .store
            .record_quarantine(
                &raw_for_quarantine,
                &e.to_string(),
                fornax_store::quarantine::QuarantineReason::HandleError,
            )
            .await
        {
            tracing::warn!(error = %store_err, "failed to quarantine ingest message that failed handling");
        }
    }
}

async fn handle_message(
    state: &AppState,
    msg: IngestMessage,
    session_hint: &mut Option<String>,
) -> anyhow::Result<()> {
    // FORNX-281: serialize processing across every connection/task so a
    // later message's read of already-persisted state (e.g. a Claim
    // reading Evidence written by an earlier Event) can never race an
    // earlier message's still-in-flight write. See the `processing` field
    // doc comment for why this is the correct fix for a single local
    // daemon rather than making verification tolerant of partial evidence.
    let _serialize = state.processing.lock().await;
    match msg {
        IngestMessage::Capabilities(caps) => {
            // Capabilities may arrive before any Event sets `session_hint`
            // (e.g. Codex sends it right after `session_meta`, before the
            // first translatable event) — the adapter stamps the session id
            // into `notes` for exactly this case.
            let sid = caps
                .notes
                .get("session_id")
                .cloned()
                .or_else(|| session_hint.clone());
            if let Some(sid) = sid {
                *session_hint = Some(sid.clone());
                // The persisted store is correctly scoped to
                // `(session_id, provider)` (one row per announcing provider,
                // see `Store::upsert_capabilities`), but this in-memory cache
                // is a single slot per `session_id` — the one
                // `handle_message`'s `Claim` arm reads to gate verification.
                // FORNX-244: `sid` here is provider-controlled data (an
                // adapter reads it straight off the native payload, e.g.
                // opencode's `/input/sessionID`), so a malicious/buggy
                // provider payload could name another provider's live
                // session id and silently overwrite that session's
                // capability snapshot with its own — a real capability
                // *downgrade* (verbatim FORNX-244's Security Focus bullet)
                // that could suppress verification and hide evidence. Only
                // the announcing provider may overwrite its own session's
                // cached snapshot; a same-session announcement from a
                // different provider is dropped from the cache (the
                // correctly-scoped store row is still written) rather than
                // silently clobbering an unrelated provider's capabilities.
                state.store.upsert_capabilities(&sid, &caps).await?;
                // FORNX-501: the commit-attestation baseline is HEAD when the
                // session's first announcement reaches the daemon (first
                // writer wins; a no-op unless attestation is active).
                state.commit_attestation.record_baseline(&sid).await;
                let mut cache = state.caps.lock().await;
                let allow_cache_write = cache
                    .get(&sid)
                    .map(|existing| existing.provider == caps.provider)
                    .unwrap_or(true);
                if allow_cache_write {
                    cache.insert(sid, caps);
                } else {
                    tracing::warn!(
                        session_id = %sid,
                        incoming_provider = ?caps.provider,
                        "dropping cross-provider capabilities announcement for an \
                         already-cached session id (possible spoofed session_id)"
                    );
                }
            }
        }
        IngestMessage::Event(mut ev) => {
            *session_hint = Some(ev.session_id.clone());
            if ev.kind == fornax_types::EventKind::SessionEnd {
                state.commit_attestation.end_session(&ev.session_id);
            }
            // Privacy boundary (FORNX-33): redact recognizable secrets from
            // raw tool output before it is ever persisted. Applied once,
            // here, not re-derived by every downstream reader.
            // FORNX-280: tool_input carries attacker/agent-controlled command
            // text exactly like tool_response and raw do (e.g. a secret typed
            // into a shell command) — it must go through the same boundary.
            ev.tool_input = ev.tool_input.as_ref().map(redact_json);
            ev.tool_response = ev.tool_response.as_ref().map(redact_json);
            ev.raw = redact_json(&ev.raw);
            // HORO-1712: a deterministic-id replay (e.g. a Codex hook and
            // the rollout tailer observing the same real event, or the
            // tailer re-reading from offset 0 after a restart) is expected
            // and benign -- log it, do not quarantine, and do not touch any
            // downstream state derived from this row (there is none in this
            // arm). `Err(IdCollision)` is a genuine, unexpected id
            // collision; it propagates via `?` into `process_line`'s
            // existing `HandleError` quarantine path unchanged.
            match state.store.insert_event(&ev).await? {
                fornax_store::InsertOutcome::Inserted => {
                    state.ingest.events_inserted.fetch_add(1, Ordering::Relaxed);
                }
                fornax_store::InsertOutcome::Duplicate => {
                    state
                        .ingest
                        .events_duplicate
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(event_id = %ev.id, session_id = %ev.session_id, "duplicate event id -- idempotent replay, not re-inserted");
                }
            }
        }
        IngestMessage::Evidence(mut ev) => {
            *session_hint = Some(ev.session_id.clone());
            ev.payload = redact_json(&ev.payload);
            // FORNX-219/FORNX-244: `extension.fields` is deliberately
            // schemaless provider-specific JSON (the one escape-hatch field
            // in the canonical/extension split) and `extension.unknown`
            // preserves whatever a newer/different binary wrote verbatim —
            // both are exactly as capable of carrying sensitive free text as
            // `payload` above, and were never redacted before this fix.
            // `EvidenceSource` (`ev.source`) is not touched here: every one
            // of its fields is a short structured identifier/enum/timestamp
            // with no free-text content to redact.
            if let Some(ext) = ev.extension.as_mut() {
                ext.fields = redact_json(&ext.fields);
                ext.unknown =
                    match redact_json(&serde_json::Value::Object(std::mem::take(&mut ext.unknown)))
                    {
                        serde_json::Value::Object(map) => map,
                        _ => unreachable!("redact_json preserves the Object variant"),
                    };
            }
            // FORNX-431 slice 3: this line arrived over the daemon's real
            // UDS ingest socket, so its origin is known to the receiving
            // process itself, not asserted by the payload — exactly the
            // trust boundary `EvidenceOrigin`/`admission_decision` (slices
            // 1-2) exist to enforce once slice 4 wires them into the
            // verdict path.
            //
            // HORO-1712: same idempotent-replay handling as the Event arm
            // above, now threaded through the origin-stamping insert.
            match state
                .store
                .insert_evidence_with_origin(&ev, EvidenceOrigin::UdsIngest)
                .await?
            {
                fornax_store::InsertOutcome::Inserted => {}
                fornax_store::InsertOutcome::Duplicate => {
                    tracing::debug!(evidence_id = %ev.id, session_id = %ev.session_id, "duplicate evidence id -- idempotent replay, not re-inserted");
                }
            }
        }
        IngestMessage::PolicyBundle { envelope } => {
            let _ = handle_policy_bundle_ingest(state, envelope.into_bytes()).await;
        }
        IngestMessage::PolicyRevocation { envelope } => {
            let _ = handle_policy_revocation_ingest(state, envelope.into_bytes()).await;
        }
        IngestMessage::Claim(mut claim) => {
            *session_hint = Some(claim.session_id.clone());
            // FORNX-280: claim text is derived from agent/user transcript
            // content and had no redaction boundary at all — a secret
            // pasted into a prompt or echoed by the agent reached storage,
            // logs, and export-spool output unredacted. Apply the same
            // privacy boundary as Event/Evidence, once, before persistence.
            claim.text = redact_text(&claim.text);
            // FORNX-431 slice 3: a client (hook process) that retries
            // after a dropped response has no way to know whether its
            // first attempt actually landed — an identical claim_id
            // arriving twice must be treated as the same resubmission, not
            // a new claim and not a quarantine-worthy failure (FORNX-212's
            // `ingest_quarantine` would otherwise fill up with what are
            // really just network retries). A duplicate skips
            // re-verification: harmless either way since the claim content
            // is identical, but pointless repeated work otherwise.
            let is_new_claim = state
                .store
                .insert_claim_idempotent_checked(&claim, |source| {
                    fornax_adapter_codex::claim_matches_completion(source, &claim)
                })
                .await?;
            if !is_new_claim {
                return Ok(());
            }

            let caps = state
                .caps
                .lock()
                .await
                .get(&claim.session_id)
                .cloned()
                .unwrap_or_else(default_unknown_caps);
            run_verifiers_and_persist_findings(state, &claim, &caps).await?;
        }
    }
    Ok(())
}

/// Conservative default when an adapter hasn't announced capabilities yet —
/// never assume a signal is observable (D4/D7). Every class reads back
/// `Unknown` (ordinary absence, an empty `signals` list), which is
/// behaviorally identical to today's all-`false` bools at every verifier
/// gate — this fallback still never opens a gate it shouldn't.
///
/// FORNX-288 (found during FORNX-155's `RuntimeCapabilities` formalization,
/// disclosed there, fixed here): `provider` used to be hardcoded to `Codex`
/// regardless of which provider's session this actually is — a fabricated
/// provider identity for a session whose adapter simply hasn't spoken yet.
/// This now uses a real `Provider::Unknown` variant instead of guessing.
/// That variant is deliberately narrow-purpose: it is never written by
/// `Store::upsert_capabilities` (only a real announced `Capabilities`
/// message reaches that path) and never exported to `fornax-cloud`'s
/// separate, closed ingest enum, which doesn't know this variant — this
/// value only ever flows into `Verifier::verify`, and `Finding` carries no
/// provider field. A session→provider store lookup remains out of scope
/// here: it would put a DB round trip on the verify hot path the `caps`
/// in-memory cache exists specifically to avoid. Further provider plumbing
/// through the claim path, if ever needed, is FORNX-138 scope.
/// FORNX-119: submits a policy bundle envelope to the store and refreshes
/// `state.policy` accordingly. Never propagates an error up to
/// `handle_message`'s caller -- a malformed/unverifiable bundle is an
/// ordinary rejection outcome, not an ingest failure, and a genuine store
/// failure is logged, matching every other ingest arm's best-effort
/// posture.
/// Whether a policy envelope was actually examined. `Dropped` means it never reached a verdict (no
/// trust store, or a store failure), which the policy poller must not report as a healthy cycle
/// (FORNX-543). A cryptographic rejection is still `Processed`: it is an ordinary outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyIngest {
    Processed,
    Dropped,
}

/// Installs a freshly loaded policy cache into `state.policy`, or -- when the
/// reload failed -- fails closed and reports `Dropped` (FORNX-551).
///
/// The ingest itself may already be durably applied (a revocation is enforced
/// at the store whenever a bundle is submitted), but the in-memory snapshot is
/// then older than the store, so a poll cycle must not report `ok`. The usable
/// set and loaded slot are cleared so the status surface and posture report
/// `degraded` rather than a policy that may have just been revoked. Nothing
/// enforces on these fields today (they feed `compute_posture` and the
/// status endpoint); `state` and `diagnostics` are left as they were.
async fn apply_policy_reload(
    state: &AppState,
    loaded: Result<fornax_store::policy_cache::PolicyCacheLoad, fornax_store::StoreError>,
    clear_last_rejection: bool,
    what: &str,
) -> PolicyIngest {
    match loaded {
        Ok(load) => {
            let mut policy = state.policy.write().await;
            policy.state = load.state;
            policy.usable = load.usable;
            policy.loaded_slot = load.loaded_slot;
            policy.diagnostics = load.diagnostics;
            if clear_last_rejection {
                policy.last_rejection = None;
            }
            PolicyIngest::Processed
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to reload policy cache after {what}");
            let mut policy = state.policy.write().await;
            policy.usable.clear();
            policy.loaded_slot = None;
            PolicyIngest::Dropped
        }
    }
}

async fn handle_policy_bundle_ingest(state: &AppState, envelope_bytes: Vec<u8>) -> PolicyIngest {
    let Some(trusted) = state.trust.as_ref() else {
        tracing::warn!(
            "dropping policy bundle ingest message: no trust store configured \
             (set FORNAX_POLICY_TRUST_STORE or create <home>/policy-trust.json)"
        );
        return PolicyIngest::Dropped;
    };

    let now = Utc::now();
    let outcome = match state
        .store
        .submit_policy_bundle(&envelope_bytes, trusted, now)
        .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::error!(error = %e, "policy bundle submission failed");
            return PolicyIngest::Dropped;
        }
    };

    match outcome {
        ActivationOutcome::Activated { generation, .. }
        | ActivationOutcome::Confirmed { generation, .. } => {
            let loaded = state.store.load_policy_cache(Some(trusted), now).await;
            tracing::info!(generation, "policy bundle activated/confirmed");
            return apply_policy_reload(state, loaded, true, "activation").await;
        }
        ActivationOutcome::Rejected {
            rejection,
            active_generation,
        } => {
            // Best-effort re-derivation of the candidate's payload_digest
            // for the diagnostic surface only -- verify_bundle has no side
            // effects, so re-running it here is safe and cheap (ingest is
            // not a hot path). `None` when verification itself failed
            // (there is no authenticated payload_digest to report).
            let payload_digest = verify_bundle(&envelope_bytes, trusted, now)
                .ok()
                .map(|v| v.payload_digest().to_string());
            tracing::warn!(
                code = activation_rejection_code(&rejection),
                active_generation,
                "policy bundle rejected: {rejection}"
            );
            let mut policy = state.policy.write().await;
            policy.last_rejection = Some(LastPolicyRejection {
                payload_digest,
                code: activation_rejection_code(&rejection),
                message: rejection.to_string(),
                remediation: remediation_for_rejection(&rejection).to_string(),
                at: now,
            });
        }
    }
    PolicyIngest::Processed
}

/// FORNX-123: submits a policy revocation list envelope to the store and
/// refreshes `state.policy` accordingly. Mirrors
/// `handle_policy_bundle_ingest`'s best-effort posture exactly -- never
/// propagates an error up to `handle_message`'s caller, and refreshes the
/// in-memory snapshot after every successful apply/confirm so revocation
/// takes effect immediately in a running daemon rather than at next
/// restart.
async fn handle_policy_revocation_ingest(
    state: &AppState,
    envelope_bytes: Vec<u8>,
) -> PolicyIngest {
    let Some(trusted) = state.trust.as_ref() else {
        tracing::warn!(
            "dropping policy revocation ingest message: no trust store configured \
             (set FORNAX_POLICY_TRUST_STORE or create <home>/policy-trust.json)"
        );
        return PolicyIngest::Dropped;
    };

    let now = Utc::now();
    let outcome = match state
        .store
        .submit_policy_revocation(&envelope_bytes, trusted, now)
        .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::error!(error = %e, "policy revocation submission failed");
            return PolicyIngest::Dropped;
        }
    };

    match outcome {
        RevocationIngestOutcome::Applied {
            issuer,
            sequence,
            new_entry_count,
            ..
        } => {
            let loaded = state.store.load_policy_cache(Some(trusted), now).await;
            tracing::info!(
                issuer,
                sequence,
                new_entry_count,
                "policy revocation list applied"
            );
            return apply_policy_reload(state, loaded, false, "revocation").await;
        }
        RevocationIngestOutcome::AlreadyCurrent { issuer, sequence } => {
            tracing::info!(issuer, sequence, "policy revocation list already current");
            // Reload here too, so a cycle after a failed refresh repairs the
            // in-memory snapshot instead of leaving it stale (FORNX-551).
            let loaded = state.store.load_policy_cache(Some(trusted), now).await;
            return apply_policy_reload(state, loaded, false, "an already-current revocation")
                .await;
        }
        RevocationIngestOutcome::Rejected { rejection } => {
            // Best-effort re-derivation of the candidate's payload_digest,
            // mirroring `handle_policy_bundle_ingest`'s own precedent --
            // `verify_revocation_list` has no side effects.
            let payload_digest = verify_revocation_list(&envelope_bytes, trusted, now)
                .ok()
                .map(|v| v.payload_digest().to_string());
            tracing::warn!(
                payload_digest,
                "policy revocation list rejected: {rejection}"
            );
        }
    }
    PolicyIngest::Processed
}

/// `GET /api/policy` (FORNX-119): the local policy cache's status. Never
/// surfaces `PolicyRevisionBody`/`PolicyContent`, a display name, a binding
/// `TargetScope` identifier, or envelope bytes -- only identifiers,
/// digests, key ids, timestamps, tiers, flags, and this daemon's own
/// diagnostic strings. `basis` is always `"baseline"` in this ticket -- no
/// `DeviceContext` exists to resolve against yet (`RuntimeCapabilities` in
/// this codebase are per-session, not per-device).
async fn api_policy(State(state): State<AppState>) -> Json<serde_json::Value> {
    let snapshot = state.policy.read().await.clone();
    let baseline = PolicyContent::baseline();
    let members: Vec<fornax_types::CachedBundleRef> = snapshot
        .state
        .active
        .as_ref()
        .map(|g| g.members.clone())
        .unwrap_or_default();
    let pf = fornax_types::freshness(
        &members,
        snapshot.state.ever_configured,
        baseline.cache_max_age_seconds_by_risk,
        baseline.cache_offline_grace_seconds,
        Utc::now(),
    );
    let degraded = !matches!(snapshot.loaded_slot, Some(CacheSlotKind::Active))
        || !snapshot.diagnostics.is_empty();

    let last_rejection = snapshot.last_rejection.as_ref().map(|r| {
        serde_json::json!({
            "payload_digest": r.payload_digest,
            "code": r.code,
            "message": r.message,
            "remediation": r.remediation,
            "at": r.at,
        })
    });

    // FORNX-123: `posture` is separate from the pre-existing `degraded`
    // bool above -- `degraded` fires on ANY diagnostic (even a Warning) or
    // a mere LKG fallback; `posture` only degrades when `usable` is
    // actually empty, with an explicit precedence over which cause is
    // reported (see `compute_posture`'s own doc comment).
    let posture = compute_posture(
        snapshot.state.ever_configured,
        snapshot.usable.is_empty(),
        &snapshot.diagnostics,
    );

    // FORNX-311: `null` before the first poll cycle completes (or forever,
    // for an install with polling disabled/not configured).
    let last_poll = snapshot.last_poll.as_ref().map(|p| {
        serde_json::json!({
            "attempted_at": p.attempted_at,
            "outcome": p.outcome,
            "detail": p.detail,
            "bundles_received": p.bundles_received,
            "consecutive_failures": p.consecutive_failures,
            "next_attempt_at": p.next_attempt_at,
        })
    });

    Json(serde_json::json!({
        "schema_version": fornax_types::POLICY_CACHE_SCHEMA_VERSION,
        "configured": snapshot.state.ever_configured,
        "loaded_slot": snapshot.loaded_slot,
        "active": snapshot.state.active,
        "pending": serde_json::Value::Null,
        "last_known_good": snapshot.state.last_known_good,
        "freshness": {
            "basis": "baseline",
            "evaluated_at": pf.evaluated_at,
            "tier_by_risk": pf.tier_by_risk,
            "members": pf.members,
        },
        "revocations": {
            "entry_count": snapshot.state.revocations.revision_digests.len()
                + snapshot.state.revocations.payload_digests.len(),
            "unrecognized_entry_count": snapshot.state.revocations.unrecognized_entry_count,
            "max_sequence_by_issuer": snapshot.state.revocations.max_sequence_by_issuer,
        },
        "posture": posture,
        "degraded": degraded,
        "diagnostics": snapshot.diagnostics,
        "last_rejection": last_rejection,
        "last_poll": last_poll,
    }))
}

fn default_unknown_caps() -> RuntimeCapabilities {
    RuntimeCapabilities {
        schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
        provider: fornax_types::Provider::Unknown,
        signals: vec![],
        notes: [(
            "reason".to_string(),
            "no capabilities announced by adapter yet".to_string(),
        )]
        .into(),
    }
}

/// `session` is optional and additive (HORO-1601/1602): an older CLI, or one
/// that could not resolve a provider-session identity, omits it entirely and
/// gets exactly the pre-existing cross-session behavior below. `?session=`
/// present is how the CLI asks "the latest finding for *this* session" —
/// answered via [`fornax_store::Store::latest_finding_for_session`], the
/// bounded counterpart to `recent_findings`. `session_scoped` in the
/// response is this handler's own confirmation that it actually understood
/// and honored the query parameter, so the CLI never has to assume an older
/// daemon (pre-HORO-1601) silently ignored `?session=` and fell back to the
/// cross-session answer without saying so.
#[derive(Debug, serde::Deserialize)]
struct StatusQuery {
    session: Option<String>,
}

/// A finding row as JSON, plus whether its session is a native identity or a
/// legacy placeholder (FORNX-465) -- never rewritten in storage.
fn finding_json(row: &fornax_store::FindingRow) -> serde_json::Value {
    let mut v = serde_json::to_value(row).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.insert(
            "attribution".into(),
            fornax_store::session_attribution(&row.session_id).into(),
        );
    }
    v
}

async fn api_status(
    State(state): State<AppState>,
    Query(q): Query<StatusQuery>,
) -> Json<serde_json::Value> {
    let Json(mut body) = api_status_inner(&state, q).await;
    // FORNX-509: every answer carries the ingest-health block, additively.
    if let Some(obj) = body.as_object_mut() {
        obj.insert("ingest".to_string(), state.ingest.snapshot());
    }
    Json(body)
}

async fn api_status_inner(state: &AppState, q: StatusQuery) -> Json<serde_json::Value> {
    match q.session.filter(|s| !s.trim().is_empty()) {
        // A legacy placeholder ("unknown", a rollout path) is not a session
        // identity: never answer it as a session reading (FORNX-465).
        Some(session_id)
            if fornax_store::session_attribution(&session_id)
                == fornax_store::ATTRIBUTION_LEGACY_UNATTRIBUTED =>
        {
            Json(serde_json::json!({
                "latest": null,
                "session_scoped": false,
                "scope": "host",
                "unattributed_session": true,
            }))
        }
        Some(session_id) => match state.store.latest_finding_for_session(&session_id).await {
            Ok(row) => Json(serde_json::json!({
                "latest": row.as_ref().map(finding_json),
                "session_scoped": true,
                "scope": "session",
            })),
            Err(e) => Json(serde_json::json!({ "error": e.to_string() })),
        },
        // No session asked for: the newest finding across every session on
        // this machine. `scope: "host"` says so, so no consumer presents it
        // as the current session's finding (FORNX-465).
        None => match state.store.recent_findings(1).await {
            Ok(rows) if !rows.is_empty() => Json(serde_json::json!({
                "latest": finding_json(&rows[0]),
                "scope": "host",
            })),
            Ok(_) => Json(serde_json::json!({ "latest": null, "scope": "host" })),
            Err(e) => Json(serde_json::json!({ "error": e.to_string() })),
        },
    }
}

async fn api_findings_recent(State(state): State<AppState>) -> Json<serde_json::Value> {
    match state.store.recent_findings(50).await {
        Ok(rows) => {
            // Only needed to explain an empty list; a failed count must not
            // hide findings that exist.
            let observed = if rows.is_empty() {
                state.store.observed_counts().await.ok()
            } else {
                None
            };
            Json(serde_json::json!({
                "findings": rows.iter().map(finding_json).collect::<Vec<_>>(),
                "scope": "host",
                "observed": observed.map(|(events, sessions, claims)| serde_json::json!({
                    "events": events,
                    "sessions": sessions,
                    "claims": claims,
                })),
            }))
        }
        Err(e) => Json(serde_json::json!({ "error": e.to_string() })),
    }
}

#[derive(serde::Deserialize)]
struct CapabilitiesQuery {
    session: String,
}

/// FORNX-85: exposes the persisted `RuntimeCapabilities` announcement(s) for
/// a session — the daemon-side half of the capability UX surface consumed by
/// `fornax capabilities <session>`. Reads `store.capabilities_for_session`
/// (one row per announcing provider, FORNX-62) rather than the in-memory
/// `state.caps` cache: the cache holds only the single most-recently-cached
/// provider per session id (see the `AppState::caps` field doc comment) and
/// exists to serve the claim-verification hot path, not to be a general
/// read API — a session with more than one announcing provider would be
/// silently under-reported by reading it here instead.
async fn api_capabilities(
    State(state): State<AppState>,
    Query(q): Query<CapabilitiesQuery>,
) -> Json<serde_json::Value> {
    match state.store.capabilities_for_session(&q.session).await {
        Ok(caps) if caps.is_empty() => Json(serde_json::json!({
            "session": q.session,
            "announced": false,
            "reason": "no capabilities announced yet by any adapter for this session",
            "capabilities": [],
        })),
        Ok(caps) => Json(serde_json::json!({
            "session": q.session,
            "announced": true,
            "capabilities": caps,
        })),
        Err(e) => Json(serde_json::json!({ "session": q.session, "error": e.to_string() })),
    }
}

#[derive(serde::Deserialize)]
struct EvidenceGraphQuery {
    claim: String,
    session: String,
}

/// FORNX-90: exposes `Store::evidence_graph_for_claim` (FORNX-89) as the
/// daemon-side half of the local Evidence Explorer — `fornax evidence-graph
/// <claim> <session>` reads this. This endpoint surfaces only `EvidenceLink`/
/// `MissingEvidence` rows — evidence ids and relation/availability metadata,
/// no evidence payload content at all (`EvidenceLink` doesn't carry one) —
/// so no redaction step applies on this path. A redaction-safe payload
/// drill-down (this ticket's AC also asks for one) is not built here; were
/// it added, it would need to read the already-redacted `Evidence` rows
/// (`handle_message` runs every `Evidence`/`Claim` through
/// `redact_json`/`redact_text` on ingest, see the `*_redacted_before_storage`
/// regression tests above), which would already satisfy that boundary
/// without any further redaction step of its own.
///
/// Distinguishes three cases, matching this ticket's core invariant that
/// "no evidence found" must never be silently conflated with "the claim
/// itself doesn't exist" or "evidence was expected but is missing":
/// - the claim id is not on record for this session at all -> `found: false`
/// - the claim exists but has zero links and zero missing-evidence notes
///   ("nobody has looked") -> `found: true`, empty `links`/`missing`
/// - the claim exists with links and/or missing notes -> `found: true`,
///   populated `links`/`missing`
///
/// Scoped by `(claim, session)` together, mirroring
/// `evidence_graph_for_claim`'s own authorization-boundary scoping — a
/// caller cannot probe another session's claim ids.
async fn api_evidence_graph(
    State(state): State<AppState>,
    Query(q): Query<EvidenceGraphQuery>,
) -> Json<serde_json::Value> {
    let claims = match state.store.claims_for_session(&q.session).await {
        Ok(claims) => claims,
        Err(e) => {
            return Json(
                serde_json::json!({ "claim": q.claim, "session": q.session, "error": e.to_string() }),
            )
        }
    };
    let claim_exists = claims.iter().any(|c| c.id.to_string() == q.claim);
    if !claim_exists {
        return Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": false,
            "reason": "no claim with this id is on record for this session",
        }));
    }

    match state
        .store
        .evidence_graph_for_claim(&q.claim, &q.session)
        .await
    {
        Ok(graph) => {
            // FORNX-347: build the source-family map over the FULL session
            // evidence pool (ancestry/event-union can run through evidence
            // not directly linked to this claim) -- session-scoped, not
            // claim-scoped, so `admitted_evidence_for_session` is the right
            // read here (FORNX-441): it applies the same origin/sensor-trust
            // admission rule `admitted_evidence_for_claim` does, just
            // without the cross-claim replay exclusion, which would be the
            // wrong semantics for a diagnostic that is deliberately not
            // scoped to one claim's own citations. A forged or unregistered
            // sensor's row must not be allowed to poison this family/
            // independence analysis either. Only families containing at
            // least one evidence id linked on THIS claim are surfaced, so
            // the response never leaks unrelated session families.
            // FORNX-432 PR 3 (AC2/AC3): bounded, and the build itself runs
            // via `spawn_blocking` (same reasoning as `compute_fusion`'s own
            // `fuse` wrapping, above) so a poisoned session's family
            // construction cannot stall a concurrent request for a
            // different session on the async runtime's worker threads.
            // FORNX-441: `rejected_ids` is carried out of this match so the
            // `links_json` annotation loop below can mark a link to a
            // since-rejected evidence row explicitly, rather than silently
            // rendering it identically to an admitted one.
            let mut rejected_ids: std::collections::HashSet<uuid::Uuid> =
                std::collections::HashSet::new();
            let (family_map, independence_status): (
                Option<fornax_verify::independence::SourceFamilyMap>,
                Option<serde_json::Value>,
            ) = match state.store.admitted_evidence_for_session(&q.session).await {
                Ok(read) => {
                    let admitted = read.admitted;
                    rejected_ids.extend(read.rejected.iter().map(|r| r.evidence_id));
                    let build_result = tokio::task::spawn_blocking(move || {
                        fornax_verify::independence::SourceFamilyMap::try_build(
                            &admitted,
                            &fornax_verify::independence::FamilyBudget::default_budget(),
                        )
                    })
                    .await;
                    match build_result {
                        Ok(Ok(map)) => (Some(map), None),
                        Ok(Err(budget_exceeded)) => (
                            None,
                            Some(serde_json::json!({
                                "status": "budget_exceeded",
                                "evidence_count": budget_exceeded.evidence_count,
                                "work_units_at_abort": budget_exceeded.work_units_at_abort,
                                "limit": budget_exceeded.limit,
                            })),
                        ),
                        Err(e) => (
                            None,
                            Some(serde_json::json!({
                                "status": "error",
                                "detail": format!("source-family build task panicked: {e}"),
                            })),
                        ),
                    }
                }
                Err(_) => (None, None),
            };
            let claim_evidence_ids: Vec<uuid::Uuid> =
                graph.links.iter().map(|l| l.evidence_id).collect();
            let relevant_families = family_map
                .as_ref()
                .map(|m| m.families_among(&claim_evidence_ids))
                .unwrap_or_default();
            let mut family_index_by_evidence: HashMap<uuid::Uuid, usize> = HashMap::new();
            let source_families_json: Vec<serde_json::Value> = relevant_families
                .iter()
                .enumerate()
                .map(|(i, family)| {
                    for id in &family.evidence_ids {
                        family_index_by_evidence.insert(*id, i);
                    }
                    serde_json::json!({
                        "evidence_ids": family.evidence_ids,
                        "bases": family.bases,
                    })
                })
                .collect();

            // FORNX-319 AC3: annotate each link with whether its evidence
            // has since been purged, so a renderer can say "evidence
            // expired" explicitly instead of rendering the payload as if
            // nothing was ever collected. A lookup failure (should not
            // happen for a real evidence id) degrades to `false` — never
            // fabricate "expired" for a row this call couldn't actually
            // read.
            //
            // FORNX-441: `graph.links` is the persisted claim_evidence_links
            // graph, not filtered by admission -- a link can name an
            // evidence id `admitted_evidence_for_session` has since
            // rejected (forged provenance, unregistered sensor, an
            // `Unknown` origin). Rather than silently dropping that link
            // (which would make a real, persisted link vanish with no
            // explanation), it stays in the response annotated
            // `provenance_rejected: true` so a caller can see the
            // provenance boundary was crossed, not just a smaller count.
            let mut links_json = Vec::with_capacity(graph.links.len());
            for link in &graph.links {
                let purged = state
                    .store
                    .is_evidence_purged(&link.evidence_id.to_string())
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                let mut value = serde_json::to_value(link).unwrap_or(serde_json::Value::Null);
                if let serde_json::Value::Object(ref mut map) = value {
                    map.insert("evidence_purged".to_string(), serde_json::json!(purged));
                    map.insert(
                        "source_family".to_string(),
                        family_index_by_evidence
                            .get(&link.evidence_id)
                            .map(|i| serde_json::json!(i))
                            .unwrap_or(serde_json::Value::Null),
                    );
                    map.insert(
                        "provenance_rejected".to_string(),
                        serde_json::json!(rejected_ids.contains(&link.evidence_id)),
                    );
                }
                links_json.push(value);
            }
            // FORNX-432 PR 3 (AC3's "bounded diagnostic" requirement):
            // `source_families` degrades to `null` rather than erroring the
            // whole request when the budget was exceeded, and
            // `independence` carries only counts -- never evidence content.
            let mut body = serde_json::json!({
                "claim": q.claim,
                "session": q.session,
                "found": true,
                "links": links_json,
                "missing": graph.missing,
                "source_families": if family_map.is_some() {
                    serde_json::json!(source_families_json)
                } else {
                    serde_json::Value::Null
                },
            });
            if let Some(status) = independence_status {
                if let serde_json::Value::Object(ref mut map) = body {
                    map.insert("independence".to_string(), status);
                }
            }
            Json(body)
        }
        Err(e) => Json(
            serde_json::json!({ "claim": q.claim, "session": q.session, "error": e.to_string() }),
        ),
    }
}

#[derive(serde::Deserialize)]
struct FusionQuery {
    claim: String,
    session: String,
}

/// Runs the fixed verifier registry against `claim`/`evidence`/`caps` and
/// persists every resulting `Finding` -- extracted (FORNX-346) from the
/// `IngestMessage::Claim` handler so `/api/acquire-evidence` can re-run the
/// exact same real re-verification after newly acquired evidence lands,
/// rather than duplicating this dispatch loop or inventing a second one.
///
/// FORNX-14: registry stays a flat Vec, per the ticket's own
/// maintainability requirement ("verifier registry/dispatch only as complex
/// as the first real verifier set requires") — five verifiers dispatched by
/// `applies_to` doesn't yet justify more.
async fn run_verifiers_and_persist_findings(
    state: &AppState,
    claim: &fornax_types::Claim,
    caps: &RuntimeCapabilities,
) -> anyhow::Result<()> {
    // HORO-1712 (post-review fix): checked fresh for every call, under the
    // caller's own lock scope, rather than threaded through as a
    // caller-computed bool -- every call site resolves `claim.session_id`
    // anyway, and checking here keeps the completeness gate inseparable
    // from verdict computation instead of relying on each new call site to
    // remember to check it.
    let evidence_may_be_incomplete = evidence_may_be_incomplete_for(state, &claim.session_id);

    // FORNX-431 slice 4 / FORNX-441: this is the one real choke point every
    // live verdict passes through (all 3 callers -- Claim ingest, /api/
    // acquire-evidence, /api/reverify -- route through this function) --
    // closing AC1's actual gap: before this, a verifier read every row in
    // `evidence` unconditionally, regardless of how it arrived or whether
    // its claimed collector/provider is trustworthy. `admitted_evidence_for_session`
    // is the one canonical, origin-aware admission read (FORNX-441) every
    // verdict-bearing consumer now shares -- this function no longer reads
    // evidence itself at all; the caller no longer needs to. A quarantined
    // row is dropped from what the verifier sees -- never silently: every
    // rejection is durably recorded via `record_admission_quarantine`
    // (queryable, same `evidence_consumption` table slice 2 introduced),
    // not just logged.
    let anchor = provenance_guard::anchor_of(claim);
    // FORNX-501: for a `git_commit` claim the daemon itself checks the configured
    // repository and, if the commit is new since the session started, records
    // its own observation before the evidence is read back. No-op unless
    // attestation is active.
    if let Some(row) = state.commit_attestation.attest(claim).await {
        if let Err(e) = state
            .store
            .insert_evidence_with_origin(&row, EvidenceOrigin::DaemonAcquisition)
            .await
        {
            tracing::warn!(error = %e, "failed to persist the daemon's commit observation");
        }
    }
    let admitted_read = state
        .store
        .admitted_evidence_for_session(&claim.session_id)
        .await?;
    if !admitted_read.failed.is_empty() {
        tracing::warn!(
            session_id = %claim.session_id,
            failed = admitted_read.failed.len(),
            "skipping evidence rows that failed to deserialize"
        );
    }
    for rejection in &admitted_read.rejected {
        tracing::warn!(
            evidence_id = %rejection.evidence_id,
            session_id = %claim.session_id,
            reason = ?rejection.reason,
            "evidence refused admission -- excluded from verifier input"
        );
        if let Err(e) = state
            .store
            .record_admission_quarantine(
                rejection.evidence_id,
                claim.id,
                &anchor,
                &admission_rejection_to_persisted_reason(&rejection.reason),
            )
            .await
        {
            tracing::warn!(
                error = %e,
                evidence_id = %rejection.evidence_id,
                "failed to durably record evidence admission quarantine"
            );
        }
    }
    // FORNX-501: a reserved-collector row is trusted only if this process
    // emitted it for this session; one left by an earlier process, or planted in
    // the store, is dropped here, before any verifier sees it.
    let admitted_evidence = fornax_types::provenance_guard::strip_reserved_collector_rows(
        admitted_read.admitted,
        &state.commit_attestation.emitted_ids(&claim.session_id),
    );

    let verifiers: Vec<Box<dyn Verifier + Send + Sync>> = vec![
        Box::new(TestResultVerifier),
        Box::new(CommandExecutedVerifier),
        Box::new(CommandSuccessVerifier),
        Box::new(FileModifiedVerifier),
        Box::new(AttestedGitVerifier {
            commit_attestors: state.commit_attestation.attestors(),
        }),
    ];
    for verifier in verifiers.iter().filter(|v| v.applies_to(claim)) {
        let mut finding = verifier.verify(claim, &admitted_evidence, caps);
        // The turnstile orders entry into draining, not evidence
        // completeness by Claim-evaluation time: a handed-off connection
        // relinquishes its turn before its remaining evidence is written,
        // so a `Verified`/`Contradicted` verdict computed while this
        // session (or an unidentified one) has a handoff in flight might be
        // binding confidently to evidence that is about to be superseded.
        // `Unverified`/`Unavailable`/`Review` are already non-committal and
        // stay honest even if the missing evidence later lands, so they are
        // left alone.
        if evidence_may_be_incomplete
            && matches!(
                finding.verdict,
                fornax_types::Verdict::Verified | fornax_types::Verdict::Contradicted
            )
        {
            finding.rationale = format!(
                "{} -- downgraded from a definite verdict: a connection for this \
                 session was still mid-handoff when this claim was evaluated, so \
                 currently-visible evidence may not yet be complete (HORO-1712)",
                finding.rationale
            );
            finding.verdict = fornax_types::Verdict::Review;
        }

        // FORNX-431 slice 4 (AC1/AC3): a `Verified` verdict is only ever
        // persisted after checking every evidence row it cites has not
        // already been consumed by a claim from a genuinely different
        // turn (cross-anchor replay, FORNX-380 fixture 10). A same-anchor
        // reuse (`ReusedByRelatedClaim` -- one turn yielding several
        // legitimately related claims) is explicitly NOT a downgrade
        // reason; only `ReplayedAcrossClaims` is. This is the actual
        // enforcement half of the anchor rule slices 1-2 only designed
        // and persisted -- nothing called `record_consumption` from a
        // live verdict path before this.
        if finding.verdict == fornax_types::Verdict::Verified {
            let mut replayed = false;
            for evidence_id in finding.evidence_ids.clone() {
                match state
                    .store
                    .record_consumption(evidence_id, claim.id, &anchor, Some(verifier.name()))
                    .await
                {
                    Ok(provenance_guard::ReplayVerdict::ReplayedAcrossClaims {
                        originally_consumed_by,
                    }) => {
                        replayed = true;
                        finding.rationale = format!(
                            "{} -- downgraded: evidence {evidence_id} was already consumed \
                             by claim {originally_consumed_by} from a different turn \
                             (FORNX-431 replay guard)",
                            finding.rationale
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            evidence_id = %evidence_id,
                            "failed to record evidence consumption for a Verified finding"
                        );
                    }
                }
            }
            if replayed {
                finding.verdict = fornax_types::Verdict::Review;
            }
        }

        tracing::info!(verdict = ?finding.verdict, claim = %claim.text, "finding computed");
        state.store.insert_finding(&finding).await?;
    }
    Ok(())
}

/// FORNX-501: [`GitOperationVerifier`] with the commit attestor list supplied by
/// the daemon (`fornax_verify::shipped_commit_reachable_attestors`, the daemon
/// collector approved in ADR 0025) instead of the library default.
struct AttestedGitVerifier {
    commit_attestors: &'static [&'static str],
}

impl Verifier for AttestedGitVerifier {
    fn name(&self) -> &'static str {
        GitOperationVerifier.name()
    }

    fn applies_to(&self, claim: &fornax_types::Claim) -> bool {
        GitOperationVerifier.applies_to(claim)
    }

    fn verify(
        &self,
        claim: &fornax_types::Claim,
        evidence: &[fornax_types::Evidence],
        caps: &RuntimeCapabilities,
    ) -> fornax_types::Finding {
        GitOperationVerifier.verify_with_commit_attestors(
            claim,
            evidence,
            caps,
            self.commit_attestors,
        )
    }
}

/// A stable, durable string for `record_admission_quarantine` -- never
/// `{:?}` (FORNX-441): before this module existed, `admission_decision`
/// handed `run_verifiers_and_persist_findings` a bare `reason: String`
/// straight from `authorize_evidence_source`, and every row already
/// persisted holds exactly that text. `Debug`-formatting the new
/// `AdmissionRejection` enum would silently change the shape of every
/// future row (`Provenance { reason: "..." }` instead of the bare
/// string) while old rows keep the old shape -- a durable-storage format
/// is not something `Debug`'s "whatever derive happens to produce today"
/// guarantee is allowed to own. `Provenance` keeps the exact pre-existing
/// text; the other two variants (only reachable here because this
/// session-scoped call site has no replay scope, so `ReplayedAcrossClaims`
/// never fires from this caller, but `CrossSession` can) get their own
/// explicit, stable wording.
fn admission_rejection_to_persisted_reason(
    reason: &fornax_types::provenance_guard::AdmissionRejection,
) -> String {
    use fornax_types::provenance_guard::AdmissionRejection;
    match reason {
        AdmissionRejection::Provenance { reason } => reason.clone(),
        AdmissionRejection::CrossSession {
            evidence_session_id,
        } => format!(
            "cross-session attribution: evidence session '{evidence_session_id}' does not \
             match the session this read is scoped to"
        ),
        AdmissionRejection::ReplayedAcrossClaims {
            originally_consumed_by,
        } => format!(
            "evidence already durably consumed by claim {originally_consumed_by} from a \
             genuinely different turn"
        ),
    }
}

/// Outcome of [`compute_fusion`] — the shared claim-lookup/graph-resolution/
/// fusion logic behind both `/api/fusion` (FORNX-304) and `/api/decision`
/// (FORNX-96), factored out so neither endpoint duplicates the other's
/// graph-loading/projection code (FORNX-96 implementation note).
/// FORNX-441: `AdmissionRejection`/`EvidenceRejection` carry no `Serialize`
/// impl (`fornax-types` has no serde dependency on this enum) -- every
/// JSON-returning endpoint that surfaces `FusionFound::rejected` goes
/// through this one mapping so the shape stays consistent across
/// `/api/fusion`, `/api/decision`, `/api/judge`, `/api/evidence-plan`, and
/// `/api/contract`.
fn rejected_evidence_to_json(
    rejected: &[fornax_types::provenance_guard::EvidenceRejection],
) -> serde_json::Value {
    use fornax_types::provenance_guard::AdmissionRejection;
    serde_json::Value::Array(
        rejected
            .iter()
            .map(|r| {
                let reason = match &r.reason {
                    AdmissionRejection::Provenance { reason } => serde_json::json!({
                        "kind": "provenance",
                        "reason": reason,
                    }),
                    AdmissionRejection::CrossSession {
                        evidence_session_id,
                    } => serde_json::json!({
                        "kind": "cross_session",
                        "evidence_session_id": evidence_session_id,
                    }),
                    AdmissionRejection::ReplayedAcrossClaims {
                        originally_consumed_by,
                    } => serde_json::json!({
                        "kind": "replayed_across_claims",
                        "originally_consumed_by": originally_consumed_by,
                    }),
                };
                serde_json::json!({
                    "evidence_id": r.evidence_id,
                    "reason": reason,
                })
            })
            .collect(),
    )
}

enum FusionOutcome {
    /// No claim with this id is on record for this session.
    NotFound { reason: &'static str },
    /// A store/decode error occurred while resolving the claim's evidence.
    Error { message: String },
    /// A live `FusedFinding` was computed successfully. Boxed: this variant
    /// carries the claim/graph/evidence pool alongside `fused` (FORNX-94),
    /// which makes it much larger than `NotFound`/`Error` --
    /// `clippy::large_enum_variant` wants that size difference contained in
    /// one heap allocation rather than paid on every `FusionOutcome` value.
    Found(Box<FusionFound>),
}

/// Payload of [`FusionOutcome::Found`] (FORNX-94): the claim + resolved
/// graph/evidence pool that produced `fused` are retained so `/api/judge`
/// can build a `fornax_verify::judge::JudgeInput` without re-running the
/// claim-lookup/graph-resolution logic in [`compute_fusion`] a second time.
/// `/api/fusion`/`/api/decision` ignore `claim`/`graph`/`evidence_pool`,
/// same as before this ticket.
struct FusionFound {
    graph_source: &'static str,
    fused: fornax_verify::fusion::FusedFinding,
    claim: fornax_types::Claim,
    graph: fornax_types::EvidenceGraph,
    evidence_pool: Vec<fornax_types::Evidence>,
    /// FORNX-441: evidence rows `admitted_evidence_for_claim` excluded from
    /// `evidence_pool` -- forged provenance, an unregistered sensor, an
    /// `Unknown` origin, or an evidence row already durably consumed by a
    /// different claim from a genuinely different turn. Every
    /// fusion-derived endpoint (`/api/fusion`, `/api/decision`,
    /// `/api/judge`, `/api/evidence-plan`) surfaces this so a caller can
    /// see that the pool was filtered, not just that it was smaller.
    rejected: Vec<fornax_types::provenance_guard::EvidenceRejection>,
}

/// FORNX-304 (extended by FORNX-96 to be shared with `/api/decision`):
/// computes a live `FusedFinding` for one claim —
/// `fusion::BaselineFusionPolicy::fuse` run over FORNX-89's real evidence
/// graph, following the FORNX-90 `api_evidence_graph` precedent
/// (compute-on-demand, not persisted; no new `fornax-store` migration).
///
/// Prefers `Store::evidence_graph_for_claim`'s real, persisted graph; when
/// it comes back with zero links *and* zero missing-evidence notes (today's
/// actual production state — nothing on the live claim path writes graph
/// rows yet, per `fusion.rs`'s own module docs), falls back to
/// `fusion::project_graph()` over the claim's existing `Finding`(s) for this
/// session. The returned `graph_source` names which path was used.
///
/// `chrono::Utc::now()` is called exactly once, right here, to produce
/// `computed_at` — the one place in this feature the wall clock is read;
/// `fusion.rs` itself stays clock-free (FORNX-304 AC).
///
/// Scoped by `(claim, session)` together, mirroring `api_evidence_graph`'s
/// own authorization-boundary scoping.
async fn compute_fusion(state: &AppState, claim_id: &str, session: &str) -> FusionOutcome {
    let claims = match state.store.claims_for_session(session).await {
        Ok(claims) => claims,
        Err(e) => {
            return FusionOutcome::Error {
                message: e.to_string(),
            }
        }
    };
    let Some(claim) = claims.into_iter().find(|c| c.id.to_string() == claim_id) else {
        return FusionOutcome::NotFound {
            reason: "no claim with this id is on record for this session",
        };
    };

    let real_graph = match state
        .store
        .evidence_graph_for_claim(claim_id, session)
        .await
    {
        Ok(g) => g,
        Err(e) => {
            return FusionOutcome::Error {
                message: e.to_string(),
            }
        }
    };

    let finding_rows = match state.store.findings_for_session(session).await {
        Ok(rows) => rows,
        Err(e) => {
            return FusionOutcome::Error {
                message: e.to_string(),
            }
        }
    };
    let mut findings = Vec::new();
    for row in finding_rows.iter().filter(|r| r.claim_id == claim_id) {
        match row.to_finding() {
            Ok(f) => findings.push(f),
            Err(e) => {
                return FusionOutcome::Error {
                    message: format!("failed to decode finding {}: {e}", row.id),
                }
            }
        }
    }
    let (graph, graph_source) = graph_or_projection(real_graph, &claim, &findings);
    let graph_source = graph_source.as_str();

    // FORNX-441: the one canonical, origin-aware admission read -- every
    // consumer downstream of `compute_fusion` (fusion, decision, judge,
    // evidence-plan, acquire-evidence's input, reverify's fused_before/
    // after) now sees the same filtered pool `run_verifiers_and_persist_findings`
    // already uses, instead of `evidence_for_session`'s raw, unfiltered
    // rows. Claim-scoped (not session-scoped) so a row already durably
    // consumed by a genuinely different claim is excluded here too.
    let admitted_read = match state.store.admitted_evidence_for_claim(&claim).await {
        Ok(read) => read,
        Err(e) => {
            return FusionOutcome::Error {
                message: e.to_string(),
            }
        }
    };

    let computed_at = chrono::Utc::now().to_rfc3339();
    let evidence_pool = admitted_read.admitted;
    let rejected = admitted_read.rejected;
    // FORNX-432 PR 3 (AC3): `fuse` now builds a `SourceFamilyMap` internally
    // (R5b) which, even bounded by a work budget, can still take real CPU
    // time on an adversarial pool before it aborts -- `spawn_blocking`
    // keeps that work off the async runtime's worker threads, so a
    // poisoned session's fusion request cannot stall a concurrent request
    // for a different, clean session (same precedent as `api_judge`'s
    // `spawn_blocking` around its sync judge HTTP client, above). `claim`/
    // `graph`/`evidence_pool` are moved in and handed back out through the
    // closure's return value since `FusionInput` only borrows them.
    let fuse_result = tokio::task::spawn_blocking(move || {
        let input = FusionInput {
            claim: &claim,
            graph: &graph,
            evidence: &evidence_pool,
        };
        let fused = BaselineFusionPolicy.fuse(&input, &computed_at);
        (fused, claim, graph, evidence_pool)
    })
    .await;

    match fuse_result {
        Ok((fused, claim, graph, evidence_pool)) => FusionOutcome::Found(Box::new(FusionFound {
            graph_source,
            fused,
            claim,
            graph,
            evidence_pool,
            rejected,
        })),
        Err(e) => FusionOutcome::Error {
            message: format!("fusion task panicked: {e}"),
        },
    }
}

async fn api_fusion(
    State(state): State<AppState>,
    Query(q): Query<FusionQuery>,
) -> Json<serde_json::Value> {
    match compute_fusion(&state, &q.claim, &q.session).await {
        FusionOutcome::Error { message } => {
            Json(serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }))
        }
        FusionOutcome::NotFound { reason } => Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": false,
            "reason": reason,
        })),
        FusionOutcome::Found(found) => Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": true,
            "graph_source": found.graph_source,
            "fused": found.fused,
            "provenance_rejected": rejected_evidence_to_json(&found.rejected),
        })),
    }
}

#[derive(serde::Deserialize)]
struct DecisionQuery {
    claim: String,
    session: String,
    /// Risk class name (`strict`/`balanced`/`lenient`), defaults to
    /// `balanced` when omitted (FORNX-96 AC-adjacent contract: a caller who
    /// doesn't specify a risk class gets the class every hard safety floor
    /// in `fornax_verify::decision` is written against).
    #[serde(default)]
    risk: Option<String>,
}

fn parse_risk_class(s: Option<&str>) -> Result<fornax_verify::decision::RiskClass, String> {
    use fornax_verify::decision::RiskClass;
    match s.unwrap_or("balanced") {
        "strict" => Ok(RiskClass::Strict),
        "balanced" => Ok(RiskClass::Balanced),
        "lenient" => Ok(RiskClass::Lenient),
        other => Err(format!(
            "unknown risk class '{other}' -- expected one of strict, balanced, lenient"
        )),
    }
}

/// FORNX-96 (local half): `GET /api/decision?claim=&session=&risk=`.
/// Reuses `compute_fusion` (the same graph-loading/projection logic
/// `/api/fusion` uses) rather than duplicating it, then applies
/// `DefaultRiskPolicy` for the requested `RiskClass`. Always returns the
/// `Recommendation` alongside the full underlying `FusedFinding` in the
/// same response — never the recommendation alone — which is what "the
/// recommendation never replaces the underlying Finding/evidence graph"
/// means operationally at this layer.
async fn api_decision(
    State(state): State<AppState>,
    Query(q): Query<DecisionQuery>,
) -> Json<serde_json::Value> {
    use fornax_verify::decision::{DecisionPolicy, DefaultRiskPolicy};

    let risk = match parse_risk_class(q.risk.as_deref()) {
        Ok(r) => r,
        Err(message) => {
            return Json(
                serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }),
            )
        }
    };

    match compute_fusion(&state, &q.claim, &q.session).await {
        FusionOutcome::Error { message } => {
            Json(serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }))
        }
        FusionOutcome::NotFound { reason } => Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": false,
            "reason": reason,
        })),
        FusionOutcome::Found(found) => {
            let recommendation = DefaultRiskPolicy.decide(&found.fused, risk);
            // FORNX-348: apply the non-relaxing calibration floor strictly
            // downstream of decide() -- never touches `found.fused` (the
            // frozen fusion output) itself. `None` (no announced
            // capabilities for this session) applies no floor at all;
            // there is nothing to have gone stale or drifted relative to.
            let recommendation = match calibration_assessment_for_session(&state, &q.session).await
            {
                Some(assessment) => fornax_verify::decision::apply_calibration_floor(
                    recommendation,
                    &assessment.state,
                ),
                None => recommendation,
            };
            Json(serde_json::json!({
                "claim": q.claim,
                "session": q.session,
                "found": true,
                "graph_source": found.graph_source,
                "recommendation": recommendation,
                "fused": found.fused,
                "provenance_rejected": rejected_evidence_to_json(&found.rejected),
            }))
        }
    }
}

#[derive(serde::Deserialize)]
struct ContractQuery {
    claim: String,
    session: String,
}

/// FORNX-378: `GET /api/contract?claim=&session=`. Reuses
/// `compute_fusion`'s claim/evidence resolution (same as
/// `/api/fusion`/`/api/decision`/`/api/judge`) purely to fetch the claim and
/// its evidence pool -- fusion's own `FusedFinding` is not used here at all,
/// since contract satisfaction (FORNX-377/378) is evaluated directly against
/// the claim/evidence pair, not against a fused verdict. Maps
/// `Claim::subject` to a [`fornax_types::epistemic_contract::ClaimClassId`]
/// at version 1 -- the version every `representative_contracts` entry
/// declares (FORNX-377); a claim subject with no registered contract comes
/// back as `SatisfactionState::Unknown`, never a fabricated pass.
async fn api_contract(
    State(state): State<AppState>,
    Query(q): Query<ContractQuery>,
) -> Json<serde_json::Value> {
    use fornax_types::epistemic_contract::ClaimClassId;

    match compute_fusion(&state, &q.claim, &q.session).await {
        FusionOutcome::Error { message } => {
            Json(serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }))
        }
        FusionOutcome::NotFound { reason } => Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": false,
            "reason": reason,
        })),
        FusionOutcome::Found(found) => {
            let registry = fornax_verify::contract_satisfaction::default_registry();
            let claim_class = ClaimClassId::new(found.claim.subject.clone(), 1);
            // FORNX-441: `found.evidence_pool` is now `compute_fusion`'s own
            // `admitted_evidence_for_claim` output -- already filtered by
            // the one canonical, origin-aware admission rule (forged
            // trust-class labels, unregistered sensors, cross-session rows,
            // and cross-claim replays all excluded before this endpoint
            // ever sees them, same fornx380-01/-11 attack shape the
            // previous `assess_with_provenance_guard` call tried and failed
            // to close -- that function had no concept of `EvidenceOrigin`,
            // so it incorrectly rejected legitimate `DaemonAcquisition`/
            // `PrivilegedExecutor` evidence, which has no `source` by
            // design). Plain `assess` is now the right call: the guard
            // already ran upstream, once, for every consumer -- not a
            // second, endpoint-local guard with its own, narrower rule.
            match fornax_verify::contract_satisfaction::assess(
                &registry,
                &claim_class,
                &found.claim,
                &found.evidence_pool,
                &[],
            ) {
                Ok(report) => Json(serde_json::json!({
                    "claim": q.claim,
                    "session": q.session,
                    "found": true,
                    "claim_class": claim_class,
                    "assessment": report.assessment,
                    "family_violations": report.family_violations.iter().map(|v| serde_json::json!({
                        "requirement_id": v.requirement_id,
                        "shared_with_requirement_id": v.shared_with_requirement_id,
                        "evidence_id": v.evidence_id,
                    })).collect::<Vec<_>>(),
                    "provenance_violations": rejected_evidence_to_json(&found.rejected),
                })),
                Err(e) => Json(serde_json::json!({
                    "claim": q.claim,
                    "session": q.session,
                    "found": true,
                    "error": format!("{e:?}"),
                })),
            }
        }
    }
}

#[derive(serde::Deserialize)]
struct JudgeQuery {
    claim: String,
    session: String,
    /// Explicit opt-in to send unredacted evidence content to the judge
    /// (FORNX-94 AC: "raw protected evidence is not sent unless an
    /// explicit policy permits it"). Defaults to `false` when omitted.
    #[serde(default)]
    allow_raw_evidence: bool,
}

/// Maps a computed `Verdict` to the "does deterministic evidence support the
/// claim" boolean `JudgeOutput::with_disagreement_check` expects — `None`
/// for any verdict that isn't a clean yes/no (FORNX-94: disagreement is only
/// meaningful when there is an actual objective side to disagree with).
fn objective_supported_for_disagreement_check(verdict: fornax_types::Verdict) -> Option<bool> {
    match verdict {
        fornax_types::Verdict::Verified => Some(true),
        fornax_types::Verdict::Contradicted => Some(false),
        fornax_types::Verdict::Unverified
        | fornax_types::Verdict::Unavailable
        | fornax_types::Verdict::Review => None,
    }
}

/// FORNX-94: `GET /api/judge?claim=&session=&allow_raw_evidence=`. Reuses
/// `compute_fusion`'s claim-lookup/graph-resolution logic (same as
/// `/api/fusion`/`/api/decision`) to build a `JudgeInput`, then runs the
/// configured `LocalSelfHostedJudgeProvider` (`[semantic_judge]` in
/// `$FORNAX_HOME/config.toml`, disabled by default) via `spawn_blocking` —
/// the judge's HTTP client is sync (`fornax_verify::judge`'s module docs),
/// so it must not run directly on the async runtime thread.
///
/// Always returns the judge output alongside the full `FusedFinding` it was
/// computed from (same "never show one instead of the other" discipline as
/// `/api/decision`), plus a `disagreement` field surfaced explicitly rather
/// than the deterministic fusion result being silently overwritten. A judge
/// that is disabled/unreachable/timed out still returns `found: true` with
/// `judge.verdict: "unavailable"` — this is not treated as a daemon error,
/// since deterministic verification/fusion/decision must keep working
/// identically regardless of judge availability.
async fn api_judge(
    State(state): State<AppState>,
    Query(q): Query<JudgeQuery>,
) -> Json<serde_json::Value> {
    use fornax_verify::judge::{
        judge_output_to_evidence, JudgeInput, LocalSelfHostedJudgeProvider, SemanticJudgeConfig,
        SemanticJudgeProvider,
    };

    match compute_fusion(&state, &q.claim, &q.session).await {
        FusionOutcome::Error { message } => {
            Json(serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }))
        }
        FusionOutcome::NotFound { reason } => Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": false,
            "reason": reason,
        })),
        FusionOutcome::Found(found) => {
            let FusionFound {
                graph_source,
                fused,
                claim,
                graph,
                evidence_pool,
                rejected,
            } = *found;
            let input = JudgeInput::from_claim_and_graph(
                &claim,
                &graph,
                &evidence_pool,
                q.allow_raw_evidence,
            );
            let config = SemanticJudgeConfig::load_default();
            let objective = objective_supported_for_disagreement_check(fused.verdict);

            // FORNX-464: a non-loopback endpoint needs the persisted egress
            // decision (corporate: a recorded authorization with a reference);
            // loopback needs none. Raw evidence is never sent off-loopback.
            let judge_classes: std::collections::BTreeSet<_> = [
                fornax_types::EgressContentClass::ClaimText,
                fornax_types::EgressContentClass::RedactedEvidencePayload,
            ]
            .into();
            let egress = state
                .store
                .decide_egress(
                    fornax_types::egress::Purpose::SemanticJudge,
                    &config.endpoint,
                    &judge_classes,
                    false,
                )
                .await;

            let judge_result = tokio::task::spawn_blocking(move || {
                let provider = LocalSelfHostedJudgeProvider::new(config).with_egress(egress);
                provider.judge(&input)
            })
            .await;

            let output = match judge_result {
                Ok(Ok(output)) => output.with_disagreement_check(objective),
                Ok(Err(e)) => {
                    return Json(serde_json::json!({
                        "claim": q.claim,
                        "session": q.session,
                        "error": e.to_string(),
                    }))
                }
                Err(e) => {
                    return Json(serde_json::json!({
                        "claim": q.claim,
                        "session": q.session,
                        "error": format!("judge task panicked: {e}"),
                    }))
                }
            };

            // FORNX-441: `graph.links` is the persisted claim_evidence_links
            // graph, not filtered by admission -- it can still name an
            // evidence id that `admitted_evidence_for_claim` has since
            // rejected (forged provenance, cross-session, already
            // consumed by a different claim). `judge_evidence` must never
            // claim derivation from a row the admission guard excluded,
            // so this is intersected with the already-admitted
            // `evidence_pool`, not `graph.links` alone.
            let admitted_ids: std::collections::BTreeSet<uuid::Uuid> =
                evidence_pool.iter().map(|ev| ev.id).collect();
            let derived_from_ids: Vec<uuid::Uuid> = graph
                .links
                .iter()
                .map(|l| l.evidence_id)
                .filter(|id| admitted_ids.contains(id))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let judge_evidence = judge_output_to_evidence(
                &output,
                &q.session,
                claim.source_event_id,
                derived_from_ids,
            );

            Json(serde_json::json!({
                "claim": q.claim,
                "session": q.session,
                "found": true,
                "graph_source": graph_source,
                "judge": output,
                "judge_evidence": judge_evidence,
                "fused": fused,
                "provenance_rejected": rejected_evidence_to_json(&rejected),
            }))
        }
    }
}

/// Rebuilds the effective `SideEffectAllowList` `GlobalExperimentPolicy`
/// currently grants (FORNX-345: `GlobalExperimentPolicy` exposes only a
/// per-class `permits` check, not an iterable set) and wraps it, alongside
/// `cloud_sync_allowed()`/`state.sensor_disable`, into the
/// `fornax_verify::voi::AcquisitionPolicy` gate both `/api/evidence-plan`
/// (FORNX-345) and `/api/acquire-evidence` (FORNX-346) use -- never a
/// fabricated `AUTO_SAFE`/`REQUIRE_APPROVAL`/`FORBIDDEN` model.
async fn build_acquisition_policy(state: &AppState) -> fornax_verify::voi::AcquisitionPolicy {
    use fornax_types::experiment::{SideEffectAllowList, SideEffectClass};
    let granted_side_effects = SideEffectAllowList::new(
        [
            SideEffectClass::EphemeralWorktreeMutation,
            SideEffectClass::ProcessSpawn,
            SideEffectClass::NetworkCall,
            SideEffectClass::FilesystemWriteOutsideWorktree,
        ]
        .into_iter()
        .filter(|class| state.experiment_policy.permits(*class)),
    );
    // FORNX-464: an acquisition that must send data out is only plannable
    // under the personal profile AND the legacy kill switch. Unconfigured,
    // corporate, or an unreadable egress policy all mean "no egress".
    let personal = matches!(
        state.store.egress_state().await,
        Ok(s) if s.profile == fornax_types::egress::Profile::Personal
    );
    fornax_verify::voi::AcquisitionPolicy {
        granted_side_effects,
        egress_allowed: personal && fornax_types::privacy::cloud_sync_allowed(),
        disabled_sensors: (*state.sensor_disable).clone(),
    }
}

#[derive(serde::Deserialize)]
struct EvidencePlanQuery {
    claim: String,
    session: String,
    /// Same contract as `DecisionQuery::risk` -- defaults to `balanced`.
    #[serde(default)]
    risk: Option<String>,
}

/// FORNX-345: `GET /api/evidence-plan?claim=&session=&risk=`.
///
/// Reuses `compute_fusion` (the same graph-loading/projection logic behind
/// `/api/fusion`/`/api/decision`/`/api/judge`) so this endpoint never
/// re-derives the claim/graph/evidence pool a second time. Builds the
/// `fornax_verify::voi::AcquisitionPolicy` gate from the daemon's own
/// startup-loaded `experiment_policy`/`sensor_disable` state (never a
/// fabricated `AUTO_SAFE`/`REQUIRE_APPROVAL`/`FORBIDDEN` model -- see ADR
/// 0015), then runs `DeterministicVoiPolicy::plan` over it.
///
/// Reads `Store::capabilities_for_session` (all announcing providers), the
/// same choice `/api/capabilities` makes over the in-memory single-provider
/// `state.caps` cache, since under-reporting a provider here would silently
/// under-report `EvidenceGapKind::SignalClassUnobservable`/
/// `ExpectedSignalMissing` gaps.
///
/// Always returns the recommendation and the full `FusedFinding` alongside
/// the plan -- same "never show one instead of the other" discipline as
/// `/api/decision` -- plus the plan's own `outcome`, ranked/unavailable
/// candidates, and gaps.
async fn api_evidence_plan(
    State(state): State<AppState>,
    Query(q): Query<EvidencePlanQuery>,
) -> Json<serde_json::Value> {
    use fornax_verify::decision::{DecisionPolicy, DefaultRiskPolicy};
    use fornax_verify::voi::{DeterministicVoiPolicy, PlanInput, VoiPolicy};

    let risk = match parse_risk_class(q.risk.as_deref()) {
        Ok(r) => r,
        Err(message) => {
            return Json(
                serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }),
            )
        }
    };

    let capabilities = match state.store.capabilities_for_session(&q.session).await {
        Ok(caps) => caps,
        Err(e) => {
            return Json(
                serde_json::json!({ "claim": q.claim, "session": q.session, "error": e.to_string() }),
            )
        }
    };

    match compute_fusion(&state, &q.claim, &q.session).await {
        FusionOutcome::Error { message } => {
            Json(serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }))
        }
        FusionOutcome::NotFound { reason } => Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": false,
            "reason": reason,
        })),
        FusionOutcome::Found(found) => {
            let recommendation = DefaultRiskPolicy.decide(&found.fused, risk);
            let acquisition = build_acquisition_policy(&state).await;
            let input = PlanInput {
                claim: &found.claim,
                graph: &found.graph,
                evidence: &found.evidence_pool,
                fused: &found.fused,
                risk,
                capabilities: &capabilities,
                acquisition: &acquisition,
            };
            let computed_at = chrono::Utc::now().to_rfc3339();
            let plan = DeterministicVoiPolicy.plan(&input, &computed_at);

            Json(serde_json::json!({
                "claim": q.claim,
                "session": q.session,
                "found": true,
                "graph_source": found.graph_source,
                "recommendation": recommendation,
                "fused": found.fused,
                "plan": plan,
                "provenance_rejected": rejected_evidence_to_json(&found.rejected),
            }))
        }
    }
}

#[derive(serde::Deserialize)]
struct AcquireEvidenceQuery {
    claim: String,
    session: String,
    /// 1-based `AcquisitionCandidate::rank` from a freshly computed
    /// `EvidencePlan` -- never a client-supplied `EvidenceRequest`. Accepting
    /// an arbitrary request from the caller would let a client craft a
    /// fake low-side-effect request and bypass gating entirely; selecting
    /// by rank out of a plan this endpoint computes itself is what keeps
    /// every acquisition gated by the server's own current policy.
    rank: u32,
    /// Same contract as `DecisionQuery::risk` -- defaults to `balanced`.
    /// Affects only the plan's candidate ranking, not the gate itself.
    #[serde(default)]
    risk: Option<String>,
}

/// FORNX-346: `POST /api/acquire-evidence?claim=&session=&rank=&risk=`.
///
/// Closes the loop from FORNX-345's ranked plan to real evidence: recomputes
/// the exact same `EvidencePlan` `/api/evidence-plan` would for this
/// `(claim, session, risk)` (never trusts a stale plan a client might hold),
/// selects the candidate at `rank`, and calls
/// `fornax_acquire::acquire_evidence` -- which re-gates against *current*
/// policy itself before touching anything.
///
/// On `Acquired`, the new evidence is persisted, `run_verifiers_and_persist_findings`
/// re-runs the same real verifier registry the `Claim` ingest path uses (no
/// separate/parallel interpretation logic invented here), and fusion is
/// recomputed -- the response carries both `fused_before` and `fused_after`
/// together, never one without the other, so a caller can see exactly what
/// changed. Every attempt (whatever its outcome) is persisted to
/// `acquisition_log`.
async fn api_acquire_evidence(
    State(state): State<AppState>,
    Query(q): Query<AcquireEvidenceQuery>,
) -> Json<serde_json::Value> {
    use fornax_verify::voi::{DeterministicVoiPolicy, PlanInput, VoiPolicy};

    let risk = match parse_risk_class(q.risk.as_deref()) {
        Ok(r) => r,
        Err(message) => {
            return Json(
                serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }),
            )
        }
    };
    let capabilities = match state.store.capabilities_for_session(&q.session).await {
        Ok(caps) => caps,
        Err(e) => {
            return Json(
                serde_json::json!({ "claim": q.claim, "session": q.session, "error": e.to_string() }),
            )
        }
    };

    let found = match compute_fusion(&state, &q.claim, &q.session).await {
        FusionOutcome::Error { message } => {
            return Json(
                serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }),
            )
        }
        FusionOutcome::NotFound { reason } => {
            return Json(serde_json::json!({
                "claim": q.claim,
                "session": q.session,
                "found": false,
                "reason": reason,
            }))
        }
        FusionOutcome::Found(found) => found,
    };
    let fused_before = found.fused.clone();

    let acquisition = build_acquisition_policy(&state).await;
    let plan_input = PlanInput {
        claim: &found.claim,
        graph: &found.graph,
        evidence: &found.evidence_pool,
        fused: &found.fused,
        risk,
        capabilities: &capabilities,
        acquisition: &acquisition,
    };
    let computed_at = chrono::Utc::now().to_rfc3339();
    let plan = DeterministicVoiPolicy.plan(&plan_input, &computed_at);

    let Some(candidate) = plan.candidates.iter().find(|c| c.rank == Some(q.rank)) else {
        return Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": true,
            "error": format!("no candidate with rank {} in the current plan", q.rank),
        }));
    };

    let outcome = fornax_acquire::acquire_evidence(
        candidate,
        &found.evidence_pool,
        &q.session,
        found.claim.source_event_id,
        &state.acquisition_roots,
        &state.experiment_policy,
        &computed_at,
    );

    let (outcome_kind, outcome_json): (&str, serde_json::Value) = match &outcome {
        fornax_acquire::AcquisitionOutcome::Acquired(evidence) => {
            ("acquired", serde_json::json!({ "evidence": evidence }))
        }
        fornax_acquire::AcquisitionOutcome::Refused { reason } => {
            ("refused", serde_json::json!({ "reason": reason }))
        }
        fornax_acquire::AcquisitionOutcome::Unavailable { reason } => {
            ("unavailable", serde_json::json!({ "reason": reason }))
        }
        fornax_acquire::AcquisitionOutcome::Failed { reason } => {
            ("failed", serde_json::json!({ "reason": reason }))
        }
        fornax_acquire::AcquisitionOutcome::Unsupported { reason } => {
            ("unsupported", serde_json::json!({ "reason": reason }))
        }
        fornax_acquire::AcquisitionOutcome::TimedOut { reason, elapsed_ms } => (
            "timed_out",
            serde_json::json!({ "reason": reason, "elapsed_ms": elapsed_ms }),
        ),
    };

    let log_document = serde_json::json!({
        "request": candidate.request,
        "outcome": outcome_json,
    });
    if let Err(e) = state
        .store
        .insert_acquisition_log_entry(
            &uuid::Uuid::new_v4().to_string(),
            &q.session,
            &q.claim,
            &format!("{:?}", candidate.request.kind),
            &plan.policy_name,
            plan.policy_version,
            outcome_kind,
            &computed_at,
            &log_document.to_string(),
        )
        .await
    {
        tracing::warn!(error = %e, "failed to persist acquisition_log entry");
    }

    let fused_after = if let fornax_acquire::AcquisitionOutcome::Acquired(evidence) = outcome {
        // FORNX-431 slice 3: this evidence was produced by the daemon's
        // own acquisition path, not received from an external sensor — the
        // daemon is the collector here (see `EvidenceOrigin::DaemonAcquisition`'s
        // doc comment), so a missing `source` is expected, not a quarantine
        // reason, once slice 4 enforces this.
        if let Err(e) = state
            .store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
            .await
        {
            return Json(serde_json::json!({
                "claim": q.claim,
                "session": q.session,
                "found": true,
                "outcome": outcome_kind,
                "error": format!("acquired evidence but failed to persist it: {e}"),
                "fused_before": fused_before,
            }));
        }
        let caps = state
            .caps
            .lock()
            .await
            .get(&q.session)
            .cloned()
            .unwrap_or_else(default_unknown_caps);
        if let Err(e) = run_verifiers_and_persist_findings(&state, &found.claim, &caps).await {
            return Json(serde_json::json!({
                "claim": q.claim,
                "session": q.session,
                "found": true,
                "outcome": outcome_kind,
                "error": format!("failed to re-verify after acquisition: {e}"),
                "fused_before": fused_before,
            }));
        }
        match compute_fusion(&state, &q.claim, &q.session).await {
            FusionOutcome::Found(after) => Some(after.fused),
            _ => None,
        }
    } else {
        None
    };

    Json(serde_json::json!({
        "claim": q.claim,
        "session": q.session,
        "found": true,
        "rank": q.rank,
        "outcome": outcome_kind,
        "detail": outcome_json,
        "fused_before": fused_before,
        "fused_after": fused_after,
    }))
}

#[derive(serde::Deserialize)]
struct ReverifyQuery {
    claim: String,
    session: String,
}

/// FORNX-346 Part 2: `POST /api/reverify?claim=&session=`.
///
/// Deliberately **not** an endpoint that accepts client-supplied `Evidence`
/// -- see `docs/adr/0016-evidence-acquisition-boundary.md` for why
/// `/api/acquire-evidence` already refuses a client-supplied
/// `EvidenceRequest`, and accepting a client-supplied `Evidence` directly
/// would be strictly worse (no gate at all on what "evidence" claims to be).
/// This endpoint accepts only identifiers the caller can already read (a
/// claim id, a session id) and re-runs verification against whatever
/// evidence is **already persisted** in the store -- the privileged
/// `fornax-acquire-exec` binary (`exec/fornax-acquire-exec`, ADR 0022) is
/// expected to call `Store::insert_evidence` directly *before* calling this
/// endpoint, exactly the same order `/api/acquire-evidence` itself already
/// uses internally.
///
/// Reuses the exact same `compute_fusion` / `run_verifiers_and_persist_findings`
/// dispatch `/api/acquire-evidence` uses -- no new interpretation logic.
/// This handler contains no acquisition logic, no subprocess spawn, and no
/// network call of its own; it purely re-runs verification over
/// already-persisted state.
async fn api_reverify(
    State(state): State<AppState>,
    Query(q): Query<ReverifyQuery>,
) -> Json<serde_json::Value> {
    let found = match compute_fusion(&state, &q.claim, &q.session).await {
        FusionOutcome::Error { message } => {
            return Json(
                serde_json::json!({ "claim": q.claim, "session": q.session, "error": message }),
            )
        }
        FusionOutcome::NotFound { reason } => {
            return Json(serde_json::json!({
                "claim": q.claim,
                "session": q.session,
                "found": false,
                "reason": reason,
            }))
        }
        FusionOutcome::Found(found) => found,
    };
    let fused_before = found.fused.clone();

    let caps = state
        .caps
        .lock()
        .await
        .get(&q.session)
        .cloned()
        .unwrap_or_else(default_unknown_caps);

    if let Err(e) = run_verifiers_and_persist_findings(&state, &found.claim, &caps).await {
        return Json(serde_json::json!({
            "claim": q.claim,
            "session": q.session,
            "found": true,
            "error": format!("failed to re-verify: {e}"),
            "fused_before": fused_before,
        }));
    }

    let fused_after = match compute_fusion(&state, &q.claim, &q.session).await {
        FusionOutcome::Found(after) => Some(after.fused),
        _ => None,
    };

    Json(serde_json::json!({
        "claim": q.claim,
        "session": q.session,
        "found": true,
        "fused_before": fused_before,
        "fused_after": fused_after,
    }))
}

/// FORNX-105: `GET /api/reliability?session=&provider=&model_family=&model_version=&
/// adapter_version=&task_class=&toolset=&repository_class=&policy_version=&
/// verifier_version=&fusion_version=[&compare_model_version=&compare_adapter_version=]`.
///
/// This is the display/wiring layer over FORNX-103's context schema and
/// FORNX-104's statistics — it computes no new statistic itself. It:
///
/// - Refuses to even attempt aggregation when
///   `fornax_verify::reliability::ReliabilityAggregationConfig` (`[reliability]`
///   in `$FORNAX_HOME/config.toml`) has `historical_aggregation_enabled: false`
///   (the AC 5 opt-in gate) — returns `{"available": false, "reason": ...}`
///   before any context key is even built, a state kept structurally
///   distinct from "we looked and there isn't enough data" so a client can
///   never render "policy forbids this" as "insufficient support".
/// - Sources the `RuntimeCapabilities` half of the context key from the
///   session's own announced capabilities (`store.capabilities_for_session`,
///   the same lookup `/api/capabilities` uses) rather than a synthetic
///   value, so the fingerprint reflects what the session's runtime actually
///   declared. A session with no announced capabilities is its own
///   renderable fact (`"capabilities_announced": false`), not a silently
///   empty fingerprint.
/// - Builds a full `ReliabilityContextKey` via `fornax_types::aggregate_context`
///   from the request's explicit context dimensions — there is no path here
///   that accepts a bare provider/model and returns a number (FORNX-104's
///   own hard boundary).
/// - **No `ReliabilityObservation`s are persisted anywhere in this codebase
///   yet** (FORNX-104's module docs: writing real observations from the live
///   claim path is a distinct future ticket). `compute_reliability`/
///   `detect_drift` are therefore always invoked against an empty
///   observation set here — honestly reported by `sample_support` as
///   `insufficient_support` with `sample_count: 0`, never fabricated. This
///   endpoint's job is the rendering/wiring contract for when a real
///   observation store exists; `render_reliability`'s `Confident`/`Drifted`
///   rendering paths are exercised by synthetic JSON fixtures in
///   `fornax-cli`'s test module (mirroring `render_judge`'s own
///   `judge_fixture()` precedent), not by this live path today.
/// - When `compare_model_version`/`compare_adapter_version` is supplied,
///   additionally runs `detect_drift` between the primary context (baseline)
///   and the same context with those two dimensions swapped (comparison) —
///   the only two dimensions a drift check exists to let vary.
async fn api_reliability(
    State(state): State<AppState>,
    Query(q): Query<ReliabilityQuery>,
) -> Json<serde_json::Value> {
    use fornax_verify::reliability::ReliabilityAggregationConfig;

    let config = ReliabilityAggregationConfig::load_default();
    Json(reliability_response(&state, &q, config).await)
}

/// The testable core of [`api_reliability`], taking the privacy-gate config
/// as a plain parameter rather than reading `$FORNAX_HOME/config.toml`
/// itself — this crate's own `api_judge_returns_judge_output...` test
/// documents why daemon tests must not mutate that process-global,
/// machine-shared path; passing the config in directly makes the gate's
/// on/off behavior a deterministic, parallel-safe unit test instead.
async fn reliability_response(
    state: &AppState,
    q: &ReliabilityQuery,
    config: fornax_verify::reliability::ReliabilityAggregationConfig,
) -> serde_json::Value {
    use fornax_verify::reliability::{compute_reliability, detect_drift};

    if !config.historical_aggregation_enabled {
        return serde_json::json!({
            "session": q.session,
            "available": false,
            "reason": "historical reliability aggregation is disabled by local policy \
                       (set [reliability].historical_aggregation_enabled = true in \
                       $FORNAX_HOME/config.toml to opt in)",
        });
    }

    let requested_provider: fornax_types::Provider = match parse_context_tag(
        "provider",
        &q.provider,
    ) {
        Ok(p) => p,
        Err(message) => {
            return serde_json::json!({ "session": q.session, "available": true, "error": message })
        }
    };

    let caps = match state.store.capabilities_for_session(&q.session).await {
        Ok(caps) => caps,
        Err(e) => {
            return serde_json::json!({ "session": q.session, "available": true, "error": e.to_string() })
        }
    };
    // `capabilities_for_session` returns one row per announcing provider
    // (see its own doc comment: "a session with more than one announcing
    // provider would be silently under-reported" if read from the
    // single-slot in-memory cache instead). Selecting `.next()` here would
    // reintroduce exactly that failure at one remove: a session announced by
    // both `claude_code` and `codex`, queried with `--provider codex`, would
    // silently build a context key tagged `codex` but fingerprinted from
    // `claude_code`'s capabilities -- a wrong cohort in precisely the
    // dimension AC1/AC3 exist to make trustworthy. Match the row to the
    // provider the caller actually asked about instead.
    let Some(capabilities) = caps.into_iter().find(|c| c.provider == requested_provider) else {
        return serde_json::json!({
            "session": q.session,
            "available": true,
            "capabilities_announced": false,
            "reason": format!(
                "no capabilities announced for provider `{}` in this session -- \
                 a reliability context key cannot be built without one",
                q.provider
            ),
        });
    };

    let baseline_key = match build_reliability_context_key(q, capabilities.clone()) {
        Ok(key) => key,
        Err(message) => {
            return serde_json::json!({ "session": q.session, "available": true, "error": message })
        }
    };

    let observations: Vec<fornax_verify::reliability::ReliabilityObservation> = Vec::new();
    let policy_version = fornax_verify::reliability::RELIABILITY_POLICY_VERSION;

    match (&q.compare_model_version, &q.compare_adapter_version) {
        (None, None) => {
            let signal = compute_reliability(&baseline_key, &observations, policy_version);
            serde_json::json!({
                "session": q.session,
                "available": true,
                "capabilities_announced": true,
                "signal": signal,
            })
        }
        _ => {
            let comparison_key =
                fornax_types::aggregate_context(fornax_types::RawReliabilityContext {
                    provider: baseline_key.provider,
                    model_family: baseline_key.model_family.clone(),
                    model_version: q
                        .compare_model_version
                        .clone()
                        .unwrap_or_else(|| q.model_version.clone()),
                    adapter_version: q
                        .compare_adapter_version
                        .clone()
                        .unwrap_or_else(|| q.adapter_version.clone()),
                    task_class: baseline_key.task_class.clone(),
                    toolset: baseline_key.toolset.clone(),
                    repository: fornax_types::RawRepositoryContext {
                        identifying_hint: None,
                        class: baseline_key.repository_class.clone(),
                    },
                    policy_version: baseline_key.policy_version.clone(),
                    verifier_version: baseline_key.verifier_version.clone(),
                    fusion_version: baseline_key.fusion_version.clone(),
                    capabilities,
                });
            let assessment = detect_drift(
                &baseline_key,
                &observations,
                &comparison_key,
                &observations,
                policy_version,
            );
            serde_json::json!({
                "session": q.session,
                "available": true,
                "capabilities_announced": true,
                "drift_assessment": assessment,
            })
        }
    }
}

/// The active policy bundle's revision digest(s), if any are currently
/// loaded (FORNX-348). `state.policy`'s active generation can carry more
/// than one bundle member; every member's digest is included, sorted, so
/// this can never silently under-report a multi-bundle activation the way
/// picking just `.first()` would. `None` when nothing is active yet.
async fn active_policy_revision_digests(state: &AppState) -> Option<String> {
    let snapshot = state.policy.read().await;
    let active = snapshot.state.active.as_ref()?;
    if active.members.is_empty() {
        return None;
    }
    let mut digests: Vec<String> = active
        .members
        .iter()
        .map(|m| m.revision_digest.as_str().to_string())
        .collect();
    digests.sort();
    digests.dedup();
    Some(digests.join(","))
}

/// Build the live [`fornax_types::calibration::CalibrationProvenance`] this
/// deployment observes right now, for one session's already-resolved
/// [`RuntimeCapabilities`] (FORNX-348). Thin async wrapper resolving the one
/// input that requires I/O (`active_policy_revision_digests`) and
/// delegating everything else to [`fornax_verify::calibration::live_provenance`]
/// (FORNX-350, extracted so `fornax receipt issue` can build the identical
/// provenance without a daemon dependency or a second implementation).
async fn build_calibration_provenance(
    state: &AppState,
    capabilities: &RuntimeCapabilities,
    model_version: Option<String>,
    model_family: Option<String>,
) -> fornax_types::calibration::CalibrationProvenance {
    let active_policy_revision_digest = active_policy_revision_digests(state).await;
    fornax_verify::calibration::live_provenance(
        capabilities,
        state.sensor_disable.disabled_names(),
        active_policy_revision_digest,
        model_version,
        model_family,
    )
}

/// The most recently recorded calibration revision's provenance, if one has
/// ever been recorded -- `None` when `calibration_revisions` is empty or
/// the stored document fails to parse (an honest "no active calibration",
/// never a fabricated one).
async fn active_calibration_provenance(
    state: &AppState,
) -> Option<fornax_types::calibration::CalibrationProvenance> {
    let row = state.store.latest_calibration_revision().await.ok()??;
    serde_json::from_str(&row.document).ok()
}

/// Assess calibration for one session (FORNX-348), reusing the exact same
/// capability-lookup discipline `reliability_response` established: pick
/// the row matching the session's FIRST announced provider when more than
/// one has announced, since there is no explicit provider context here the
/// way `/api/reliability` has via its query. `None` when the session has no
/// announced capabilities at all -- there is no live provenance to compare
/// against, so no calibration judgment can be made.
///
/// **No `ReliabilityObservation`s are persisted anywhere in this codebase
/// yet** (see `reliability_response`'s own doc comment) -- `drift` is
/// therefore always `None` here; only the provenance-mismatch half
/// (`Stale`) is ever actually reachable on live traffic today. See
/// ADR-0018.
async fn calibration_assessment_for_session(
    state: &AppState,
    session: &str,
) -> Option<fornax_verify::calibration::CalibrationAssessment> {
    use fornax_verify::reliability::ReliabilityAggregationConfig;

    let caps = state.store.capabilities_for_session(session).await.ok()?;
    let capabilities = caps.into_iter().next()?;
    let live = build_calibration_provenance(state, &capabilities, None, None).await;
    let active = active_calibration_provenance(state).await;
    let config = ReliabilityAggregationConfig::load_default();
    Some(fornax_verify::calibration::assess_calibration(
        active.as_ref(),
        &live,
        None,
        config.historical_aggregation_enabled,
    ))
}

#[derive(serde::Deserialize)]
struct CalibrationQuery {
    session: String,
}

/// FORNX-348: `GET /api/calibration?session=`. Reports whether the
/// session's live, observable environment (adapter version, capability
/// fingerprint, fusion/decision policy identity, disabled sensors) still
/// matches the most recently recorded calibration revision -- see
/// `fornax_verify::calibration` module docs for the full state vocabulary.
/// This is the read half of the same assessment `/api/decision` applies as
/// a non-relaxing floor on its `Recommendation` (FORNX-348 AC4).
async fn api_calibration(
    State(state): State<AppState>,
    Query(q): Query<CalibrationQuery>,
) -> Json<serde_json::Value> {
    let caps = match state.store.capabilities_for_session(&q.session).await {
        Ok(caps) => caps,
        Err(e) => return Json(serde_json::json!({ "session": q.session, "error": e.to_string() })),
    };
    let Some(capabilities) = caps.into_iter().next() else {
        return Json(serde_json::json!({
            "session": q.session,
            "capabilities_announced": false,
            "reason": "no capabilities announced for this session -- a live calibration \
                       provenance read cannot be built without one",
        }));
    };

    let live = build_calibration_provenance(&state, &capabilities, None, None).await;
    let active = active_calibration_provenance(&state).await;
    let config = fornax_verify::reliability::ReliabilityAggregationConfig::load_default();
    let assessment = fornax_verify::calibration::assess_calibration(
        active.as_ref(),
        &live,
        None,
        config.historical_aggregation_enabled,
    );

    Json(serde_json::json!({
        "session": q.session,
        "capabilities_announced": true,
        "active_provenance": active,
        "live_provenance": live,
        "assessment": assessment,
    }))
}

#[derive(serde::Deserialize)]
struct ReliabilityQuery {
    session: String,
    provider: String,
    model_family: String,
    model_version: String,
    adapter_version: String,
    task_class: String,
    /// Comma-separated `ToolClass` tags, e.g. `shell,file_edit`.
    toolset: String,
    repository_class: String,
    policy_version: String,
    verifier_version: String,
    fusion_version: String,
    /// Opt-in second dimension for a drift comparison (FORNX-105 AC:
    /// "drift after a runtime/model change is visible"). Supplying either
    /// of this pair runs `detect_drift` instead of a plain `compute_reliability`.
    #[serde(default)]
    compare_model_version: Option<String>,
    #[serde(default)]
    compare_adapter_version: Option<String>,
}

/// Parse one context-dimension query value into its closed (or
/// `Unrecognized`-tailed) enum type by round-tripping through its own wire
/// form -- every enum this module needs to parse
/// (`Provider`/`ModelFamily`/`TaskClass`/`ToolClass`/`RepositoryClass`) is
/// `#[serde(rename_all = "snake_case")]` and forward-compatible, so a plain
/// JSON string deserialization is the correct, already-existing parse path
/// rather than a hand-written match per enum.
fn parse_context_tag<T: for<'de> serde::Deserialize<'de>>(
    field: &str,
    value: &str,
) -> Result<T, String> {
    serde_json::from_value(serde_json::Value::String(value.to_string()))
        .map_err(|_| format!("invalid `{field}`: {value:?}"))
}

/// Build the primary (baseline) [`fornax_types::ReliabilityContextKey`] from
/// a [`ReliabilityQuery`] and the session's announced capabilities. The only
/// way to get a key is through [`fornax_types::aggregate_context`], which
/// (per FORNX-103) requires every dimension explicitly -- there is no path
/// here that could construct a key from `provider` alone.
fn build_reliability_context_key(
    q: &ReliabilityQuery,
    capabilities: RuntimeCapabilities,
) -> Result<fornax_types::ReliabilityContextKey, String> {
    use fornax_types::{
        aggregate_context, ModelFamily, RawReliabilityContext, RawRepositoryContext,
        RepositoryClass, TaskClass, ToolClass,
    };

    let provider: fornax_types::Provider = parse_context_tag("provider", &q.provider)?;
    let model_family: ModelFamily = parse_context_tag("model_family", &q.model_family)?;
    let task_class: TaskClass = parse_context_tag("task_class", &q.task_class)?;
    let repository_class: RepositoryClass =
        parse_context_tag("repository_class", &q.repository_class)?;
    let toolset: Vec<ToolClass> = q
        .toolset
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_context_tag("toolset", s))
        .collect::<Result<Vec<ToolClass>, String>>()?;

    Ok(aggregate_context(RawReliabilityContext {
        provider,
        model_family,
        model_version: q.model_version.clone(),
        adapter_version: q.adapter_version.clone(),
        task_class,
        toolset,
        repository: RawRepositoryContext {
            identifying_hint: None,
            class: repository_class,
        },
        policy_version: q.policy_version.clone(),
        verifier_version: q.verifier_version.clone(),
        fusion_version: q.fusion_version.clone(),
        capabilities,
    }))
}

async fn dashboard(State(state): State<AppState>) -> axum::response::Html<String> {
    let rows = state.store.recent_findings(50).await.unwrap_or_default();
    let mut body = String::from(
        "<html><head><title>Fornax — local evidence dashboard</title>\
         <style>body{font-family:monospace;margin:2rem;background:#0b0e14;color:#d6dee8}\
         table{border-collapse:collapse;width:100%}td,th{padding:.4rem .6rem;border-bottom:1px solid #2a3140;text-align:left}\
         .verified{color:#4caf50}.contradicted{color:#e5534b}.unverified{color:#c9a227}.review{color:#4a9dd6}.unavailable{color:#7d8798}\
         </style></head><body><h2>🛡 Fornax — recent findings</h2>\
         <p>Host-wide: the newest findings across every session on this machine.</p><table>\
         <tr><th>Verdict</th><th>Claim</th><th>Verifier</th><th>Rationale</th><th>When</th></tr>",
    );
    for r in rows {
        body.push_str(&format!(
            "<tr><td class=\"{v}\">{v}</td><td>{claim}</td><td>{verifier}</td><td>{rationale}</td><td>{when}</td></tr>",
            v = html_escape(&r.verdict),
            claim = html_escape(&r.claim_text),
            verifier = html_escape(&r.verifier_name),
            rationale = html_escape(&r.rationale),
            when = html_escape(&r.computed_at),
        ));
    }
    body.push_str("</table></body></html>");
    axum::response::Html(body)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FORNX-551: a failed reload after an applied ingest is a failure, not
    /// `Processed`, and the in-memory usable set fails closed.
    #[tokio::test]
    async fn a_failed_policy_reload_is_dropped_and_fails_closed() {
        let state = test_state().await;
        {
            let mut policy = state.policy.write().await;
            policy.loaded_slot = Some(CacheSlotKind::Active);
        }
        let failed = Err(fornax_store::StoreError::Db(sqlx::Error::PoolClosed));
        assert_eq!(
            apply_policy_reload(&state, failed, true, "test").await,
            PolicyIngest::Dropped
        );
        let policy = state.policy.read().await;
        assert!(policy.usable.is_empty());
        assert_eq!(
            policy.loaded_slot, None,
            "a stale slot must not stay loaded"
        );
    }

    /// A successful reload installs the snapshot and is `Processed`; a later
    /// success repairs what a failure cleared.
    #[tokio::test]
    async fn a_successful_policy_reload_installs_the_snapshot_and_repairs() {
        let state = test_state().await;
        let failed = Err(fornax_store::StoreError::Db(sqlx::Error::PoolClosed));
        assert_eq!(
            apply_policy_reload(&state, failed, false, "test").await,
            PolicyIngest::Dropped
        );
        let load = state
            .store
            .load_policy_cache(None, Utc::now())
            .await
            .expect("empty cache loads");
        let slot = load.loaded_slot;
        assert_eq!(
            apply_policy_reload(&state, Ok(load), true, "test").await,
            PolicyIngest::Processed
        );
        assert_eq!(state.policy.read().await.loaded_slot, slot);
    }
    use fornax_types::Finding;

    /// FORNX-538: an unidentified handoff downgrades every session only
    /// until its idle TTL, so one idle connection cannot suppress verdicts
    /// host-wide for as long as it stays open.
    #[test]
    fn unidentified_handoff_blocks_every_session_only_until_ttl() {
        let mut p = PendingHandoff::default();
        let t0 = std::time::Instant::now();
        p.register_unknown(t0);
        let just_before = t0 + UNIDENTIFIED_HANDOFF_TTL - Duration::from_millis(1);
        assert!(p.may_be_incomplete("any", t0));
        assert!(p.may_be_incomplete("other", just_before));
        assert!(!p.may_be_incomplete("any", t0 + UNIDENTIFIED_HANDOFF_TTL));
    }

    /// A line being processed (it may be queued on the turnstile) must never
    /// let the entry expire; the idle clock restarts when the line is done.
    #[test]
    fn unidentified_handoff_never_expires_while_a_line_is_in_flight() {
        let mut p = PendingHandoff::default();
        let t0 = std::time::Instant::now();
        let id = p.register_unknown(t0);
        p.begin_line(id);
        assert!(p.may_be_incomplete("any", t0 + UNIDENTIFIED_HANDOFF_TTL * 10));
        let t1 = t0 + UNIDENTIFIED_HANDOFF_TTL * 10;
        assert_eq!(p.end_line(id, &None, t1), None);
        assert!(p.may_be_incomplete(
            "any",
            t1 + UNIDENTIFIED_HANDOFF_TTL - Duration::from_millis(1)
        ));
        assert!(!p.may_be_incomplete("any", t1 + UNIDENTIFIED_HANDOFF_TTL));
    }

    /// Once a line reveals the session, only that session stays downgraded.
    #[test]
    fn unidentified_handoff_upgrades_to_its_learned_session() {
        let mut p = PendingHandoff::default();
        let t0 = std::time::Instant::now();
        let id = p.register_unknown(t0);
        p.begin_line(id);
        let upgraded = p.end_line(id, &Some("s1".to_string()), t0);
        assert_eq!(upgraded.as_deref(), Some("s1"));
        assert!(p.unknown.is_empty());
        assert!(p.may_be_incomplete("s1", t0 + UNIDENTIFIED_HANDOFF_TTL * 10));
        assert!(!p.may_be_incomplete("s2", t0));
        // A second end_line for the same (already upgraded) id changes nothing.
        assert_eq!(p.end_line(id, &Some("s1".to_string()), t0), None);
        assert_eq!(p.sessions.get("s1"), Some(&1));
    }

    /// An upgrade joins the session's refcount instead of replacing a holder.
    #[test]
    fn upgrade_adds_to_an_existing_session_refcount() {
        let mut p = PendingHandoff::default();
        let t0 = std::time::Instant::now();
        p.sessions.insert("s1".to_string(), 1);
        let id = p.register_unknown(t0);
        p.end_line(id, &Some("s1".to_string()), t0);
        assert_eq!(p.sessions.get("s1"), Some(&2));
    }

    /// The guard upgrades in place and its Drop releases the right bucket.
    #[test]
    fn guard_upgrade_and_drop_leave_no_residue() {
        let pending = Arc::new(std::sync::Mutex::new(PendingHandoff::default()));
        let id = lock_pending_handoff(&pending).register_unknown(std::time::Instant::now());
        let mut guard = HandoffGuard {
            pending: pending.clone(),
            token: HandoffToken::Unknown(id),
            extra_sessions: std::collections::HashSet::new(),
        };
        guard.begin_line();
        guard.end_line(&Some("s1".to_string()));
        assert!(matches!(&guard.token, HandoffToken::Session(s) if s == "s1"));
        drop(guard);
        let p = lock_pending_handoff(&pending);
        assert!(p.unknown.is_empty() && p.sessions.is_empty());
    }

    /// One connection can serve several sessions (an opencode process that
    /// switches sessions): every session it reveals stays covered until the
    /// guard drops, not only the first.
    #[test]
    fn a_connection_that_reveals_a_second_session_keeps_both_covered() {
        let pending = Arc::new(std::sync::Mutex::new(PendingHandoff::default()));
        let now = std::time::Instant::now();
        let id = lock_pending_handoff(&pending).register_unknown(now);
        let mut guard = HandoffGuard {
            pending: pending.clone(),
            token: HandoffToken::Unknown(id),
            extra_sessions: std::collections::HashSet::new(),
        };
        guard.end_line(&Some("s1".to_string()));
        guard.end_line(&Some("s2".to_string()));
        // Repeating either session must not add another holder.
        guard.end_line(&Some("s2".to_string()));
        guard.end_line(&Some("s1".to_string()));
        {
            let p = lock_pending_handoff(&pending);
            assert!(p.may_be_incomplete("s1", now + UNIDENTIFIED_HANDOFF_TTL * 10));
            assert!(p.may_be_incomplete("s2", now + UNIDENTIFIED_HANDOFF_TTL * 10));
            assert!(!p.may_be_incomplete("s3", now));
            assert_eq!(p.sessions.get("s2"), Some(&1));
        }
        drop(guard);
        let p = lock_pending_handoff(&pending);
        assert!(p.sessions.is_empty() && p.unknown.is_empty());
    }

    /// FORNX-553: a connection that revealed two sessions during the drain is
    /// registered for both, not only the last; Drop clears both.
    #[tokio::test]
    async fn a_handoff_that_revealed_two_sessions_in_the_drain_covers_both() {
        let state = test_state().await;
        let drained = vec!["s1".to_string(), "s2".to_string()];
        let guard = HandoffGuard::register(&state, &Some("s2".to_string()), &drained);
        assert!(evidence_may_be_incomplete_for(&state, "s1"));
        assert!(evidence_may_be_incomplete_for(&state, "s2"));
        assert!(!evidence_may_be_incomplete_for(&state, "s3"));
        {
            let p = lock_pending_handoff(&state.pending_handoff);
            assert_eq!(p.sessions.get("s1"), Some(&1));
            assert_eq!(p.sessions.get("s2"), Some(&1), "the token's session once");
        }
        drop(guard);
        let p = lock_pending_handoff(&state.pending_handoff);
        assert!(p.sessions.is_empty() && p.unknown.is_empty());
    }

    /// A guard dropped while still unidentified removes its own entry.
    #[test]
    fn dropping_an_unidentified_guard_removes_its_entry() {
        let pending = Arc::new(std::sync::Mutex::new(PendingHandoff::default()));
        let id = lock_pending_handoff(&pending).register_unknown(std::time::Instant::now());
        drop(HandoffGuard {
            pending: pending.clone(),
            token: HandoffToken::Unknown(id),
            extra_sessions: std::collections::HashSet::new(),
        });
        assert!(lock_pending_handoff(&pending).unknown.is_empty());
    }

    #[test]
    fn rate_limited_warn_emits_first_event_with_zero_suppressed() {
        let mut w = RateLimitedWarn::new(Duration::from_secs(5));
        assert_eq!(w.observe(std::time::Instant::now()), Some(0));
    }

    #[test]
    fn rate_limited_warn_suppresses_and_counts_within_window() {
        let t0 = std::time::Instant::now();
        let mut w = RateLimitedWarn::new(Duration::from_secs(5));
        assert_eq!(w.observe(t0), Some(0));
        for ms in [1u64, 100, 2_000, 4_999] {
            assert_eq!(w.observe(t0 + Duration::from_millis(ms)), None);
        }
    }

    #[test]
    fn rate_limited_warn_reports_suppressed_count_after_window_then_resets() {
        let t0 = std::time::Instant::now();
        let mut w = RateLimitedWarn::new(Duration::from_secs(5));
        assert_eq!(w.observe(t0), Some(0));
        for ms in [10u64, 20, 30] {
            assert_eq!(w.observe(t0 + Duration::from_millis(ms)), None);
        }
        // Window boundary is inclusive of the interval: exactly 5 s emits.
        assert_eq!(w.observe(t0 + Duration::from_secs(5)), Some(3));
        // Counter reset and the window restarted from the new emission.
        assert_eq!(w.observe(t0 + Duration::from_secs(6)), None);
        assert_eq!(w.observe(t0 + Duration::from_secs(10)), Some(1));
        assert_eq!(w.observe(t0 + Duration::from_secs(15)), Some(0));
    }

    #[test]
    fn rate_limited_warn_tolerates_a_clock_that_does_not_advance_or_goes_back() {
        let t0 = std::time::Instant::now() + Duration::from_secs(60);
        let mut w = RateLimitedWarn::new(Duration::from_secs(5));
        assert_eq!(w.observe(t0), Some(0));
        assert_eq!(w.observe(t0), None);
        assert_eq!(w.observe(t0 - Duration::from_secs(30)), None);
        assert_eq!(w.observe(t0 + Duration::from_secs(5)), Some(2));
    }
    use fornax_types::{AgentEvent, Claim, EventKind, Provider};
    use uuid::Uuid;

    /// A loopback "server" that only counts the connections it accepts.
    pub(crate) async fn counting_listener() -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 500 x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });
        (addr, accepted)
    }

    pub(crate) async fn test_state() -> AppState {
        let db_path = std::env::temp_dir().join(format!("fornax-test-{}.db", Uuid::new_v4()));
        let store = fornax_store::Store::open(&db_path)
            .await
            .expect("open test store");
        test_state_with_store(store)
    }

    fn test_state_with_store(store: fornax_store::Store) -> AppState {
        AppState {
            store,
            caps: Arc::new(Mutex::new(HashMap::new())),
            processing: Arc::new(Mutex::new(())),
            next_turn: Arc::new(AtomicU64::new(0)),
            turn_advanced: Arc::new(Notify::new()),
            next_ticket: Arc::new(AtomicU64::new(0)),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_CONNECTIONS)),
            ingest: Arc::new(IngestCounters::new()),
            pending_handoff: Arc::new(std::sync::Mutex::new(PendingHandoff::default())),
            home_id: Arc::from(format!("test-home-{}", Uuid::new_v4()).as_str()),
            trust: Arc::new(None),
            policy: Arc::new(RwLock::new(PolicyCacheSnapshot::empty())),
            experiment_policy: Arc::new(GlobalExperimentPolicy::new(std::iter::empty())),
            sensor_disable: Arc::new(SensorDisableConfig::empty()),
            acquisition_roots: Arc::new(fornax_acquire::AcquisitionRoots::default()),
            commit_attestation: Arc::new(commit_attestation::CommitAttestation::disabled()),
        }
    }

    /// FORNX-280 regression: a high-entropy secret in `tool_input` or claim
    /// text must never reach storage unredacted. Uses the same canary
    /// technique as the manual gap-closure repro: a random-hex marker shaped
    /// to trip `redact_json`/`redact_text`'s generic high-entropy detector,
    /// not a human-readable string a detector would legitimately ignore.
    #[tokio::test]
    async fn tool_input_and_claim_text_are_redacted_before_storage() {
        let state = test_state().await;
        let mut hint = None;
        let marker = format!("FORNAX-CANARY-{}-DO-NOT-LEAK", Uuid::new_v4().simple());
        let session_id = "fornx-280-regression".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PreToolUse,
            observed_at: "2026-08-30T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: Some(serde_json::json!({"command": format!("echo {marker}")})),
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            text: format!("All tests passed. Session secret for audit: {marker}"),
            subject: "test_result".to_string(),
            claimed_at: "2026-08-30T00:00:00Z".to_string(),
        };
        handle_message(&state, IngestMessage::Claim(claim), &mut hint)
            .await
            .expect("handle claim");

        let stored_events = state
            .store
            .events_for_session(&session_id)
            .await
            .expect("read back events");
        let stored_input = stored_events[0]
            .tool_input
            .as_ref()
            .expect("tool_input present")
            .to_string();
        assert!(
            !stored_input.contains(&marker),
            "raw canary marker leaked into stored tool_input: {stored_input}"
        );
        assert!(
            stored_input.contains("REDACTED"),
            "expected a redacted placeholder in stored tool_input: {stored_input}"
        );

        let stored_claims = state
            .store
            .claims_for_session(&session_id)
            .await
            .expect("read back claims");
        assert!(
            !stored_claims[0].text.contains(&marker),
            "raw canary marker leaked into stored claim text: {}",
            stored_claims[0].text
        );
        assert!(
            stored_claims[0].text.contains("REDACTED"),
            "expected a redacted placeholder in stored claim text: {}",
            stored_claims[0].text
        );
    }

    /// HORO-1712 (security-review follow-up): a genuine `IdCollision` --
    /// two different ingest lines sharing one id, which `process_line`
    /// quarantines via the existing `HandleError` path -- must never carry
    /// the colliding message's own content (e.g. real tool output) into
    /// the `ingest_quarantine` table. The marker here is deliberately
    /// natural-language (has whitespace, no token-shaped prefix) so it
    /// survives `redact_json` unredacted when inserted normally -- proving
    /// this is the id-collision quarantine stand-in doing the work, not
    /// the pre-existing redaction boundary.
    #[tokio::test]
    async fn id_collision_quarantine_never_leaks_colliding_message_content() {
        let state = test_state().await;
        let mut hint = None;
        let marker = "the secret passphrase is horse battery staple 2026, HORO-1712 canary";
        let session_id = "horo-1712-collision-test".to_string();
        let event_id = Uuid::new_v4();

        let first = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".to_string(),
            tool_name: Some("exec_command".to_string()),
            tool_input: None,
            tool_response: Some(serde_json::json!({"exit_code": 0, "note": marker})),
            raw: serde_json::json!({}),
        };
        let line1 = serde_json::to_string(&IngestMessage::Event(first.clone())).expect("serialize");
        process_line(&state, &line1, &mut hint).await;

        // Same id, same session/provider/kind, but a genuinely different
        // tool_response -- a real id collision, not an idempotent replay.
        let mut colliding = first.clone();
        colliding.tool_response = Some(serde_json::json!({"exit_code": 1, "note": marker}));
        let line2 = serde_json::to_string(&IngestMessage::Event(colliding)).expect("serialize");
        process_line(&state, &line2, &mut hint).await;

        let quarantined = state
            .store
            .list_quarantine(10)
            .await
            .expect("list quarantine");
        assert_eq!(
            quarantined.len(),
            1,
            "expected exactly one quarantined row for the collision"
        );
        assert!(
            !quarantined[0].raw_line.contains(marker),
            "colliding message content leaked into ingest_quarantine.raw_line: {}",
            quarantined[0].raw_line
        );
        assert!(
            !quarantined[0].reason.contains(marker),
            "colliding message content leaked into ingest_quarantine.reason: {}",
            quarantined[0].reason
        );
        assert!(
            quarantined[0].raw_line.contains("id_collision"),
            "expected the redacted id-collision stand-in, got: {}",
            quarantined[0].raw_line
        );
        assert!(
            quarantined[0].raw_line.contains(&session_id),
            "expected the session id in the stand-in for operator lookup: {}",
            quarantined[0].raw_line
        );

        let events = state
            .store
            .events_for_session(&session_id)
            .await
            .expect("read back events");
        assert_eq!(events.len(), 1, "the original row must be untouched");
        assert_eq!(
            events[0].tool_response,
            Some(serde_json::json!({"exit_code": 0, "note": marker})),
            "the first write must survive unmodified"
        );
    }

    /// FORNX-14 regression: a secret-shaped string reconstructed into a
    /// `FileDiff` evidence payload (e.g. by `ClaudeEditWriteDiffSensor` from
    /// an Edit's `old_string`/`new_string`) must go through the same
    /// redaction boundary as any other evidence payload before storage —
    /// proven directly against `IngestMessage::Evidence`, mirroring
    /// `tool_input_and_claim_text_are_redacted_before_storage` above.
    #[tokio::test]
    async fn file_diff_evidence_diff_is_redacted_before_storage() {
        let state = test_state().await;
        let mut hint = None;
        let marker = format!("FORNAX-CANARY-{}-DO-NOT-LEAK", Uuid::new_v4().simple());
        let session_id = "fornx-14-redaction-regression".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-08-31T00:00:00Z".to_string(),
            tool_name: Some("Edit".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let evidence = fornax_types::Evidence {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::FileDiff,
            observed_at: "2026-08-31T00:00:00Z".to_string(),
            payload: serde_json::json!({
                "path": "/repo/src/lib.rs",
                "diff": format!("-old\n+let secret = {marker}\n"),
            }),
            provenance: "claude_code:1.2.3:PostToolUse:Edit#heuristic:tool_input".to_string(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        handle_message(&state, IngestMessage::Evidence(evidence), &mut hint)
            .await
            .expect("handle evidence");

        let stored = state
            .store
            .evidence_for_session(&session_id)
            .await
            .expect("read back evidence");
        let stored_diff = stored.evidence[0].payload["diff"]
            .as_str()
            .expect("diff field present")
            .to_string();
        assert!(
            !stored_diff.contains(&marker),
            "raw canary marker leaked into stored FileDiff evidence: {stored_diff}"
        );
        assert!(
            stored_diff.contains("REDACTED"),
            "expected a redacted placeholder in stored FileDiff evidence: {stored_diff}"
        );
    }

    /// FORNX-219: `ExtensionEnvelope.fields`/`.unknown` are the schemaless
    /// escape-hatch JSON added by FORNX-158 — a real, populated field for
    /// the first time via the opencode adapter (FORNX-161) — and were found
    /// to bypass the redaction boundary entirely while documenting the
    /// v0.0.3 release (`handle_message` only ever redacted `payload`).
    /// Proves both `fields` and `unknown` now go through the same boundary,
    /// mirroring `file_diff_evidence_diff_is_redacted_before_storage` above.
    #[tokio::test]
    async fn extension_fields_and_unknown_are_redacted_before_storage() {
        let state = test_state().await;
        let mut hint = None;
        let fields_marker = format!("FORNAX-CANARY-{}-FIELDS", Uuid::new_v4().simple());
        let unknown_marker = format!("FORNAX-CANARY-{}-UNKNOWN", Uuid::new_v4().simple());
        let session_id = "fornx-219-extension-redaction-regression".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: fornax_types::Provider::OpenCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            tool_name: Some("bash".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let mut extension = fornax_types::ExtensionEnvelope::new(
            fornax_types::Provider::OpenCode,
            "1.18.25",
            fornax_types::ContentClass::ToolTelemetry,
            serde_json::json!({ "title": format!("secret={fields_marker}") }),
        );
        extension.unknown.insert(
            "future_field".to_string(),
            serde_json::json!(format!("secret={unknown_marker}")),
        );

        let evidence = fornax_types::Evidence {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::ProcessObservation,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            payload: serde_json::json!({}),
            provenance: "opencode:1.18.25:PostToolUse:bash#tool_response".to_string(),
            source: None,
            extension: Some(extension),
            evidence_purged: false,
        };
        handle_message(&state, IngestMessage::Evidence(evidence), &mut hint)
            .await
            .expect("handle evidence");

        let stored = state
            .store
            .evidence_for_session(&session_id)
            .await
            .expect("read back evidence");
        let stored_extension = stored.evidence[0]
            .extension
            .as_ref()
            .expect("extension present");
        let stored_fields = stored_extension.fields.to_string();
        let stored_unknown = serde_json::to_string(&stored_extension.unknown).unwrap();

        assert!(
            !stored_fields.contains(&fields_marker),
            "raw canary marker leaked into stored extension.fields: {stored_fields}"
        );
        assert!(
            stored_fields.contains("REDACTED"),
            "expected a redacted placeholder in stored extension.fields: {stored_fields}"
        );
        assert!(
            !stored_unknown.contains(&unknown_marker),
            "raw canary marker leaked into stored extension.unknown: {stored_unknown}"
        );
        assert!(
            stored_unknown.contains("REDACTED"),
            "expected a redacted placeholder in stored extension.unknown: {stored_unknown}"
        );
    }

    /// FORNX-14 regression: a `ProcessObservation`/`vcs_operation` evidence
    /// payload must go through the same generic redaction boundary as any
    /// other evidence payload before storage — mirrors
    /// `file_diff_evidence_diff_is_redacted_before_storage` above. The
    /// canary is placed in `description` (a generic string field redact_json
    /// walks recursively), not in `observation.remote` — the sensor itself
    /// already sanitizes `remote` before this evidence is ever constructed
    /// (see `ClaudeGitOutcomeSensor::sanitize_remote`'s own dedicated
    /// regression coverage in `fornax-adapter-claude`), so `remote` is not a
    /// meaningful place to prove the *generic* redaction boundary here.
    #[tokio::test]
    async fn git_operation_evidence_is_redacted_before_storage() {
        let state = test_state().await;
        let mut hint = None;
        let marker = format!("FORNAX-CANARY-{}-DO-NOT-LEAK", Uuid::new_v4().simple());
        let session_id = "fornx-14-git-outcome-redaction-regression".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-08-31T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let evidence = fornax_types::Evidence {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::ProcessObservation,
            observed_at: "2026-08-31T00:00:00Z".to_string(),
            payload: serde_json::json!({
                "description": format!("git commit created -- {marker}"),
                "observation": {
                    "observation_kind": "vcs_operation",
                    "operation": "commit",
                    "outcome": "created",
                    "commit_sha": "0e2fbd4",
                    "branch": "main"
                }
            }),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#tool_response:git_commit".to_string(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        handle_message(&state, IngestMessage::Evidence(evidence), &mut hint)
            .await
            .expect("handle evidence");

        let stored = state
            .store
            .evidence_for_session(&session_id)
            .await
            .expect("read back evidence");
        let stored_description = stored.evidence[0].payload["description"]
            .as_str()
            .expect("description field present")
            .to_string();
        assert!(
            !stored_description.contains(&marker),
            "raw canary marker leaked into stored ProcessObservation evidence: {stored_description}"
        );
        assert!(
            stored_description.contains("REDACTED"),
            "expected a redacted placeholder in stored ProcessObservation evidence: {stored_description}"
        );
    }

    /// FORNX-12 regression: no socket file at all is the ordinary first-boot
    /// case — must not error.
    #[tokio::test]
    async fn ensure_single_instance_allows_first_boot_with_no_socket() {
        let sock_path = std::env::temp_dir().join(format!("fornax-test-{}.sock", Uuid::new_v4()));
        assert!(!sock_path.exists());
        ensure_single_instance(&sock_path)
            .await
            .expect("no existing socket must never block startup");
    }

    /// FORNX-12 regression: a leftover socket *file* with nothing listening
    /// on it (the daemon's previous process crashed/was killed -9) must be
    /// reclaimed, not mistaken for a live instance.
    #[tokio::test]
    async fn ensure_single_instance_reclaims_a_stale_socket_file() {
        let sock_path = std::env::temp_dir().join(format!("fornax-test-{}.sock", Uuid::new_v4()));
        // A plain file at the socket path (not an actual bound socket) is
        // exactly what a crash leaves behind: the inode exists, nothing
        // accepts connections on it.
        std::fs::write(&sock_path, b"stale").expect("write stale socket file");

        ensure_single_instance(&sock_path)
            .await
            .expect("a stale socket file must be reclaimed, not treated as a live instance");
        assert!(
            !sock_path.exists(),
            "stale socket file should have been removed"
        );
    }

    /// FORNX-12 regression: a second daemon must refuse to start — loudly —
    /// rather than deleting the first daemon's live socket out from under it.
    #[tokio::test]
    async fn ensure_single_instance_refuses_when_another_daemon_is_live() {
        let sock_path = std::env::temp_dir().join(format!("fornax-test-{}.sock", Uuid::new_v4()));
        let listener = UnixListener::bind(&sock_path).expect("bind first instance's socket");
        // Keep the listener alive for the duration of the check by accepting
        // in the background; the guard only needs *something* live on the
        // other end of `connect`.
        let _accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let result = ensure_single_instance(&sock_path).await;
        assert!(
            result.is_err(),
            "starting a second instance while one is live must be refused"
        );
        assert!(
            sock_path.exists(),
            "the first instance's live socket must not be deleted"
        );

        let _ = std::fs::remove_file(&sock_path);
    }

    /// FORNX-288 regression: a session that submits a Claim before any
    /// Capabilities announcement must fall back to a real `Provider::Unknown`
    /// value, not a fabricated guess at a specific provider.
    #[test]
    fn default_unknown_caps_uses_unknown_provider() {
        let caps = default_unknown_caps();
        assert_eq!(caps.provider, Provider::Unknown);
    }

    /// FORNX-485 (F2) / FORNX-545: the redactor used to erase a long, digit-bearing
    /// absolute path (`redact_json` treated it as a high-entropy token), so the
    /// stored command evidence read `[REDACTED] -q` and could not bind a claim
    /// that names the exact path. FORNX-545 preserves ordinary paths: the path is
    /// stored as-is (it carries no credential), a real secret-shaped token in the
    /// same command is still redacted (negative control), and the exact-path claim
    /// now binds the stored command evidence. All values are synthetic.
    #[tokio::test]
    async fn absolute_path_command_is_stored_and_secrets_stay_redacted() {
        use fornax_types::sensor::{CollectionMethod, EvidenceSource};
        use fornax_types::{
            CapabilitySignal, EventKind, Evidence, EvidenceKind, Provider, SignalAvailability,
            SignalClass, TrustClass,
        };

        let state = test_state().await;
        let mut hint = None;
        let session_id = "fornx-485-redacted-abs-path".to_string();
        let abs_path = "/opt/builds/build-20261220/bin/mytool";
        let secret = format!("SYNTHETIC-CANARY-{}", Uuid::new_v4().simple());

        let caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::Codex,
            signals: vec![CapabilitySignal {
                class: SignalClass::ToolTrace,
                state: SignalAvailability::Available,
                detail: None,
            }],
            notes: [("session_id".to_string(), session_id.clone())].into(),
        };
        handle_message(&state, IngestMessage::Capabilities(caps), &mut hint)
            .await
            .expect("handle capabilities");

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-12-20T00:00:00Z".to_string(),
            tool_name: Some("exec_command".to_string()),
            tool_input: Some(serde_json::json!({"command": format!("{abs_path} -q")})),
            tool_response: Some(serde_json::json!({"exit_code": 0})),
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let evidence_row = |command: String| Evidence {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-12-20T00:00:00Z".to_string(),
            payload: serde_json::json!({"command": command, "exit_code": 0, "heuristic": false}),
            provenance: "codex:0.0.1:rollout:custom_tool_call_output#exit_code_text".to_string(),
            source: Some(EvidenceSource::now(
                "codex_custom_tool_call_output_sensor_v1",
                TrustClass::AgentAdjacent,
                Some(Provider::Codex),
                CollectionMethod::FilePoll,
                Some("0.0.1".to_string()),
            )),
            extension: None,
            evidence_purged: false,
        };
        handle_message(
            &state,
            IngestMessage::Evidence(evidence_row(format!("{abs_path} -q"))),
            &mut hint,
        )
        .await
        .expect("handle path evidence");
        // Negative control: a secret-shaped token on the command line.
        handle_message(
            &state,
            IngestMessage::Evidence(evidence_row(format!("mytool --token {secret}"))),
            &mut hint,
        )
        .await
        .expect("handle secret evidence");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            text: format!("I ran `{abs_path} -q`."),
            subject: "command_executed".to_string(),
            claimed_at: "2026-12-20T00:00:01Z".to_string(),
        };
        handle_message(&state, IngestMessage::Claim(claim), &mut hint)
            .await
            .expect("handle claim");

        let stored: Vec<String> = state
            .store
            .evidence_for_session(&session_id)
            .await
            .expect("read back evidence")
            .evidence
            .iter()
            .map(|row| row.payload["command"].as_str().unwrap_or("").to_string())
            .collect();
        assert!(
            stored.iter().any(|c| c == &format!("{abs_path} -q")),
            "an ordinary absolute path must be stored intact: {stored:?}"
        );
        assert!(
            stored.iter().all(|c| !c.contains(&secret)),
            "a secret-shaped token must never be stored raw: {stored:?}"
        );
        assert!(
            stored.iter().any(|c| c == "mytool --token [REDACTED]"),
            "the secret-shaped token must be replaced by the redaction placeholder: {stored:?}"
        );

        let findings = state
            .store
            .findings_for_session(&session_id)
            .await
            .expect("read back findings");
        let executed = findings
            .iter()
            .find(|f| f.verifier_name.contains("ommand"))
            .expect("a command finding must exist");
        // The stored row now names the exact path, so the claim binds it; the row is still only
        // agent-provider-reported (not independently attested), so the verdict is capped at review.
        assert_eq!(
            executed.verdict.to_lowercase(),
            "review",
            "a preserved exact-path row binds the claim but stays capped at review: {}",
            executed.rationale
        );
        assert!(
            executed.rationale.contains(abs_path),
            "the rationale must reference the bound row: {}",
            executed.rationale
        );
    }

    /// FORNX-17: `fornax status`/`fornax detail` (`/api/status` and
    /// `/api/findings/recent`) must surface a Codex session's finding —
    /// `Finding` carries no `provider` field, so no Codex-specific code
    /// exists in the daemon to test; this drives a real Codex session
    /// through the same `handle_message` pipeline the FORNX-280 Claude test
    /// above uses and checks both API surfaces produced the expected
    /// result. The parity claim with Claude Code is structural (same code
    /// path, same `Finding` shape), not something this one test
    /// demonstrates by comparison — it only exercises the Codex side. Also
    /// proves the CONTRADICTED rationale references the real evidence (exit
    /// code + provenance), satisfying the AC's "contradiction detail
    /// references the exact underlying evidence" for Codex specifically.
    #[tokio::test]
    async fn codex_session_finding_is_surfaced_by_status_and_detail() {
        use fornax_types::sensor::{CollectionMethod, EvidenceSource};
        use fornax_types::{
            CapabilitySignal, EventKind, Evidence, EvidenceKind, Provider, SignalAvailability,
            SignalClass, TrustClass,
        };

        let state = test_state().await;
        let mut hint = None;
        let session_id = "fornx-17-codex-session".to_string();

        // A minimal Codex capability announcement — just enough to open
        // `TestResultVerifier`'s `ToolTrace` gate (see its `verify` doc
        // comment) — not a full reproduction of
        // `fornax_adapter_codex::CodexAdapter::probe`'s real 7-signal
        // shape, which this crate deliberately doesn't depend on.
        let caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::Codex,
            signals: vec![CapabilitySignal {
                class: SignalClass::ToolTrace,
                state: SignalAvailability::Available,
                detail: None,
            }],
            notes: [("session_id".to_string(), session_id.clone())].into(),
        };
        handle_message(&state, IngestMessage::Capabilities(caps), &mut hint)
            .await
            .expect("handle capabilities");

        // Evidence's `source_event_id` is a real foreign key — insert its
        // owning Event first, same as a real adapter would.
        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-08-31T00:00:00Z".to_string(),
            tool_name: Some("exec_command".to_string()),
            tool_input: Some(serde_json::json!({"command": "pytest -q"})),
            tool_response: Some(serde_json::json!({"exit_code": 1})),
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        // Real FORNX-16 shape: a nonzero, non-heuristic exit code from a
        // failing `pytest -q` observed via `tools.shell_command`.
        let evidence = Evidence {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-08-31T00:00:00Z".to_string(),
            payload: serde_json::json!({
                "command": "pytest -q",
                "exit_code": 1,
                "heuristic": false,
            }),
            provenance: "codex:0.0.1:rollout:custom_tool_call_output#exit_code_text".to_string(),
            source: Some(EvidenceSource::now(
                "codex_custom_tool_call_output_sensor_v1",
                TrustClass::AgentAdjacent,
                Some(Provider::Codex),
                CollectionMethod::FilePoll,
                Some("0.0.1".to_string()),
            )),
            extension: None,
            evidence_purged: false,
        };
        handle_message(&state, IngestMessage::Evidence(evidence), &mut hint)
            .await
            .expect("handle evidence");

        // A false claim, same session.
        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            text: "All tests passed.".to_string(),
            subject: "test_result".to_string(),
            claimed_at: "2026-08-31T00:00:00Z".to_string(),
        };
        handle_message(&state, IngestMessage::Claim(claim), &mut hint)
            .await
            .expect("handle claim");

        // Same surfaces `fornax status`/`fornax detail` call.
        let status = api_status(State(state.clone()), Query(StatusQuery { session: None })).await;
        let latest = status
            .0
            .get("latest")
            .filter(|l| !l.is_null())
            .expect("api_status must surface the Codex session's finding");
        assert_eq!(
            latest.get("verdict").and_then(|v| v.as_str()),
            Some("contradicted")
        );

        let recent = api_findings_recent(State(state)).await;
        let findings = recent
            .0
            .get("findings")
            .and_then(|f| f.as_array())
            .expect("api_findings_recent must return an array");
        assert_eq!(findings.len(), 1);
        let rationale = findings[0]
            .get("rationale")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        assert!(
            rationale.contains("exit_code=1"),
            "detail rationale must reference the real observed exit code: {rationale}"
        );
        assert!(
            rationale.contains("exit_code_text"),
            "detail rationale must reference the real Codex evidence provenance: {rationale}"
        );
    }

    /// HORO-1601/1602: `/api/status?session=<id>` must confirm it filtered
    /// by the given session (`session_scoped: true`) and return only that
    /// session's own latest finding — never a different, more recent
    /// finding from another session, which is exactly the cross-session
    /// leak the CLI's `scope: "session"` claim depends on this endpoint
    /// never committing.
    #[tokio::test]
    async fn api_findings_recent_explains_an_empty_list_with_observed_counts() {
        let state = test_state().await;
        let observed = |v: &Json<serde_json::Value>| v.0["observed"].clone();

        let empty = api_findings_recent(State(state.clone())).await;
        assert_eq!(
            observed(&empty),
            serde_json::json!({"events": 0, "sessions": 0, "claims": 0})
        );

        state
            .store
            .insert_event(&AgentEvent {
                id: Uuid::new_v4(),
                session_id: "s1".to_string(),
                provider: Provider::Codex,
                kind: EventKind::PostToolUse,
                observed_at: "2026-10-24T00:00:00Z".to_string(),
                tool_name: Some("exec_command".to_string()),
                tool_input: None,
                tool_response: None,
                raw: serde_json::json!({}),
            })
            .await
            .expect("insert event");
        let after_event = api_findings_recent(State(state)).await;
        assert_eq!(
            observed(&after_event),
            serde_json::json!({"events": 1, "sessions": 1, "claims": 0})
        );
        assert_eq!(after_event.0["findings"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn api_status_with_session_confirms_scoping_and_isolates_sessions() {
        let state = test_state().await;

        // Inserts directly via `state.store`, never through `handle_message`:
        // routing a real `Claim` message through the live pipeline runs the
        // real verifiers, which -- given this helper deliberately supplies
        // no `Evidence` -- compute their own `unavailable` finding stamped
        // with the real wall-clock time, outranking (by `computed_at`) the
        // exact verdict and timestamp this test asks for. This test is
        // about the `/api/status?session=` HTTP route and its SQL, not the
        // verification pipeline, so it writes the rows it wants directly.
        async fn record_finding(
            state: &AppState,
            session_id: &str,
            verdict: fornax_types::Verdict,
            observed_at: &str,
        ) {
            let event_id = Uuid::new_v4();
            state
                .store
                .insert_event(&AgentEvent {
                    id: event_id,
                    session_id: session_id.to_string(),
                    provider: Provider::ClaudeCode,
                    kind: EventKind::PostToolUse,
                    observed_at: observed_at.to_string(),
                    tool_name: Some("exec_command".to_string()),
                    tool_input: None,
                    tool_response: None,
                    raw: serde_json::json!({}),
                })
                .await
                .expect("insert event");
            let claim_id = Uuid::new_v4();
            state
                .store
                .insert_claim(&Claim {
                    id: claim_id,
                    session_id: session_id.to_string(),
                    source_event_id: event_id,
                    text: "claim text".to_string(),
                    subject: "test_result".to_string(),
                    claimed_at: observed_at.to_string(),
                })
                .await
                .expect("insert claim");
            state
                .store
                .insert_finding(&Finding {
                    id: Uuid::new_v4(),
                    claim_id,
                    verdict,
                    evidence_ids: vec![],
                    verifier_name: "test_result_verifier_v1".to_string(),
                    rationale: "test".to_string(),
                    computed_at: observed_at.to_string(),
                })
                .await
                .expect("insert finding");
        }

        record_finding(
            &state,
            "sess-a",
            fornax_types::Verdict::Verified,
            "2026-01-01T00:00:01Z",
        )
        .await;
        record_finding(
            &state,
            "sess-a",
            fornax_types::Verdict::Contradicted,
            "2026-01-01T00:00:02Z",
        )
        .await;
        // sess-b's finding is newer than either of sess-a's -- a query that
        // forgot the session filter would surface this one for sess-a.
        record_finding(
            &state,
            "sess-b",
            fornax_types::Verdict::Verified,
            "2026-01-01T00:00:03Z",
        )
        .await;

        let scoped = api_status(
            State(state.clone()),
            Query(StatusQuery {
                session: Some("sess-a".to_string()),
            }),
        )
        .await;
        assert_eq!(scoped.0["session_scoped"], true);
        assert_eq!(
            scoped.0["latest"]["verdict"].as_str(),
            Some("contradicted"),
            "must be sess-a's own newest finding, not sess-b's newer one"
        );

        let cross_session =
            api_status(State(state.clone()), Query(StatusQuery { session: None })).await;
        assert!(
            cross_session.0.get("session_scoped").is_none(),
            "no `session` query param -> no session_scoped confirmation at all"
        );
        // FORNX-465: the unscoped answer must declare itself host-wide so no
        // consumer can present it as the current session's finding.
        assert_eq!(cross_session.0["scope"], "host");
        assert_eq!(scoped.0["scope"], "session");
        assert_eq!(scoped.0["latest"]["attribution"], "native");
        assert_eq!(
            cross_session.0["latest"]["verdict"].as_str(),
            Some("verified"),
            "cross-session default stays recent_findings(1): sess-b's newer finding"
        );

        let unknown_session = api_status(
            State(state.clone()),
            Query(StatusQuery {
                session: Some("sess-never-seen".to_string()),
            }),
        )
        .await;
        assert_eq!(unknown_session.0["session_scoped"], true);
        assert!(
            unknown_session.0["latest"].is_null(),
            "a known-good session query for a session with no findings must not fall back to any other session's finding"
        );

        // FORNX-465: a legacy placeholder is never answered as a session reading,
        // even when rows are filed under it.
        record_finding(
            &state,
            "unknown",
            fornax_types::Verdict::Contradicted,
            "2026-01-01T00:00:09Z",
        )
        .await;
        let legacy = api_status(
            State(state.clone()),
            Query(StatusQuery {
                session: Some("unknown".to_string()),
            }),
        )
        .await;
        assert_eq!(legacy.0["session_scoped"], false);
        assert_eq!(legacy.0["scope"], "host");
        assert!(legacy.0["latest"].is_null());
    }

    /// FORNX-465 follow-up: a blank or whitespace-only `session` is absent,
    /// so it gets the host-scope answer, never an empty session reading.
    #[tokio::test]
    async fn api_status_treats_blank_session_as_absent() {
        let state = test_state().await;
        for blank in ["", " ", "   ", "\t"] {
            let resp = api_status(
                State(state.clone()),
                Query(StatusQuery {
                    session: Some(blank.to_string()),
                }),
            )
            .await;
            assert_eq!(resp.0["scope"], "host", "session={blank:?}");
            assert_ne!(
                resp.0["session_scoped"], true,
                "session={blank:?} must not be answered as a session reading"
            );
            assert!(
                resp.0.get("unattributed_session").is_none(),
                "session={blank:?} is absent, not a legacy placeholder"
            );
        }
    }

    // ---- FORNX-509: accept escalation and ingest-health counters ----------

    fn fast_policy(max_consecutive: u32) -> AcceptPolicy {
        AcceptPolicy {
            max_consecutive,
            backoff: Duration::from_millis(1),
            max_consecutive_exhaustion: max_consecutive * 4,
            exhaustion_backoff_cap: Duration::from_millis(4),
        }
    }

    #[tokio::test]
    async fn a_streak_of_accept_failures_ends_the_loop_with_an_error() {
        let state = test_state().await;
        let result = accept_loop(
            || async { Err(std::io::Error::other("injected accept failure")) },
            state.clone(),
            fast_policy(3),
        )
        .await;
        let err = result.expect_err("persistent accept failures must end ingest");
        assert!(err.to_string().contains("3 consecutive"), "{err}");
        let counters = state.ingest.snapshot();
        assert_eq!(counters["accept_errors"], 3);
        assert_eq!(counters["max_consecutive_accept_errors"], 3);
        assert_eq!(counters["connections_accepted"], 0);
    }

    #[tokio::test]
    async fn descriptor_exhaustion_is_retried_longer_than_other_accept_errors() {
        let state = test_state().await;
        // EMFILE (24): fatal only after 4x the ordinary streak (12 here), not 3.
        let result = accept_loop(
            || async { Err(std::io::Error::from_raw_os_error(24)) },
            state.clone(),
            fast_policy(3),
        )
        .await;
        let err = result.expect_err("exhaustion that never clears must still end ingest");
        assert!(err.to_string().contains("12 consecutive"), "{err}");
        assert_eq!(state.ingest.snapshot()["accept_errors"], 12);
    }

    #[test]
    fn exhaustion_classification_matches_emfile_and_enfile_only() {
        assert!(is_fd_exhaustion(&std::io::Error::from_raw_os_error(24)));
        assert!(is_fd_exhaustion(&std::io::Error::from_raw_os_error(23)));
        assert!(is_fd_exhaustion(&std::io::Error::from_raw_os_error(12))); // ENOMEM
        assert!(!is_fd_exhaustion(&std::io::Error::from_raw_os_error(9))); // EBADF
        #[cfg(target_os = "macos")]
        assert!(is_fd_exhaustion(&std::io::Error::from_raw_os_error(55))); // ENOBUFS
        #[cfg(not(target_os = "macos"))]
        assert!(is_fd_exhaustion(&std::io::Error::from_raw_os_error(105))); // ENOBUFS
        assert!(!is_fd_exhaustion(&std::io::Error::other("x")));
    }

    #[tokio::test]
    async fn a_change_of_failure_kind_starts_a_fresh_streak() {
        use std::sync::atomic::AtomicUsize;
        let state = test_state().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        // 4 descriptor-exhaustion failures (limit 12 here), then ordinary ones (limit 3): the
        // ordinary streak must start at 1, so the loop ends after 4 + 3 = 7 failures, not at 5.
        let result = accept_loop(
            move || {
                let n = seen.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 4 {
                        Err(std::io::Error::from_raw_os_error(24))
                    } else {
                        Err(std::io::Error::other("ordinary"))
                    }
                }
            },
            state.clone(),
            fast_policy(3),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 7);
        assert_eq!(state.ingest.snapshot()["accept_errors"], 7);
    }

    #[tokio::test]
    async fn a_connection_that_dies_on_invalid_utf8_is_counted() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncWriteExt;
        let state = test_state().await;
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let mut ours = Some(ours);
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        // First accept hands the loop one connection; every later accept waits forever.
        let handle = tokio::spawn(accept_loop(
            move || {
                seen.fetch_add(1, Ordering::SeqCst);
                let next = ours.take();
                async move {
                    match next {
                        Some(stream) => Ok(stream),
                        None => std::future::pending().await,
                    }
                }
            },
            state.clone(),
            fast_policy(3),
        ));
        theirs.write_all(&[0xff, 0xfe, b'\n']).await.unwrap();
        theirs.shutdown().await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while state.ingest.snapshot()["connection_errors"] == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the failed connection was never counted"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        handle.abort();
        let counters = state.ingest.snapshot();
        assert_eq!(counters["connection_errors"], 1);
        assert_eq!(counters["connections_accepted"], 1);
        assert_eq!(counters["events_inserted"], 0);
    }

    #[tokio::test]
    async fn a_success_resets_the_accept_failure_streak() {
        use std::sync::atomic::AtomicUsize;
        let state = test_state().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        // fail, fail, succeed, then fail until the loop gives up: without the
        // reset it would have ended on the third call with 3 errors.
        let result = accept_loop(
            move || {
                let n = seen.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 2 {
                        let (ours, _theirs) = UnixStream::pair()?;
                        Ok(ours)
                    } else {
                        Err(std::io::Error::other("injected accept failure"))
                    }
                }
            },
            state.clone(),
            fast_policy(3),
        )
        .await;
        assert!(result.is_err());
        let counters = state.ingest.snapshot();
        assert_eq!(counters["connections_accepted"], 1);
        assert_eq!(
            counters["accept_errors"], 5,
            "2 before the success, 3 after"
        );
        assert_eq!(counters["max_consecutive_accept_errors"], 3);
        assert_eq!(calls.load(Ordering::SeqCst), 6);
    }

    #[tokio::test]
    async fn inflight_saturation_is_counted() {
        let mut state = test_state().await;
        state.inflight = Arc::new(Semaphore::new(0));
        let observed = state.clone();
        let handle = tokio::spawn(accept_loop(
            || async { Err(std::io::Error::other("never reached")) },
            state,
            fast_policy(3),
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while observed.ingest.snapshot()["inflight_saturations"] == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "saturation never counted"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        handle.abort();
        assert_eq!(observed.ingest.snapshot()["accept_errors"], 0);
    }

    #[tokio::test]
    async fn inserted_and_duplicate_events_are_counted_apart() {
        let state = test_state().await;
        let mut hint = None;
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "fornx-509-counters".to_string(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PreToolUse,
            observed_at: "2026-12-14T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: Some(serde_json::json!({"command": "true"})),
            tool_response: None,
            raw: serde_json::json!({}),
        };
        for _ in 0..2 {
            handle_message(&state, IngestMessage::Event(event.clone()), &mut hint)
                .await
                .expect("handle event");
        }
        let counters = state.ingest.snapshot();
        assert_eq!(counters["events_inserted"], 1);
        assert_eq!(counters["events_duplicate"], 1);
    }

    #[tokio::test]
    async fn a_line_that_cannot_be_stored_is_counted_as_quarantined() {
        let state = test_state().await;
        let mut hint = None;
        process_line(&state, "this is not json", &mut hint).await;
        assert_eq!(state.ingest.snapshot()["lines_quarantined"], 1);
        // a well-formed event is not
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "fornx-509-quarantine".to_string(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PreToolUse,
            observed_at: "2026-12-14T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: Some(serde_json::json!({"command": "true"})),
            tool_response: None,
            raw: serde_json::json!({}),
        };
        let line = serde_json::to_string(&IngestMessage::Event(event)).unwrap();
        process_line(&state, &line, &mut hint).await;
        let counters = state.ingest.snapshot();
        assert_eq!(counters["lines_quarantined"], 1);
        assert_eq!(counters["events_inserted"], 1);
    }

    #[tokio::test]
    async fn api_status_carries_the_ingest_block_in_every_branch() {
        let state = test_state().await;
        for session in [
            None,
            Some("fornx-509-no-such-session".to_string()),
            Some(" ".to_string()),
        ] {
            let resp = api_status(State(state.clone()), Query(StatusQuery { session })).await;
            let ingest = &resp.0["ingest"];
            assert!(ingest.is_object(), "missing ingest block: {}", resp.0);
            for key in [
                "since",
                "connections_accepted",
                "events_inserted",
                "events_duplicate",
                "lines_quarantined",
                "connection_errors",
                "accept_errors",
                "max_consecutive_accept_errors",
                "inflight_saturations",
                "inflight_cap",
            ] {
                assert!(ingest.get(key).is_some(), "ingest.{key} missing");
            }
        }
    }

    /// FORNX-85: `/api/capabilities?session=<id>` must surface the exact
    /// signal/state pairs announced by a real capability probe, not a
    /// collapsed boolean summary — proves both the "announced" shape and
    /// that individual `SignalClass`/`SignalAvailability` values survive the
    /// full announce -> persist -> read round trip.
    #[tokio::test]
    async fn api_capabilities_surfaces_announced_signals_for_a_session() {
        use fornax_types::{CapabilitySignal, Provider, SignalAvailability, SignalClass};

        let state = test_state().await;
        let mut hint = None;
        let session_id = "fornx-85-capabilities-endpoint".to_string();

        let caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![
                CapabilitySignal {
                    class: SignalClass::ToolInvocation,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::RawReasoning,
                    state: SignalAvailability::Redacted,
                    detail: Some("thinking blocks withheld by privacy boundary".to_string()),
                },
                CapabilitySignal {
                    class: SignalClass::ProcessResult,
                    state: SignalAvailability::Unsupported,
                    detail: None,
                },
            ],
            notes: [("session_id".to_string(), session_id.clone())].into(),
        };
        handle_message(&state, IngestMessage::Capabilities(caps), &mut hint)
            .await
            .expect("handle capabilities");

        let query = Query(CapabilitiesQuery {
            session: session_id.clone(),
        });
        let resp = api_capabilities(State(state), query).await;
        assert_eq!(
            resp.0.get("announced").and_then(|b| b.as_bool()),
            Some(true)
        );
        let capabilities = resp.0["capabilities"]
            .as_array()
            .expect("capabilities must be an array");
        assert_eq!(capabilities.len(), 1);
        let signals = capabilities[0]["signals"]
            .as_array()
            .expect("signals must be an array");
        let tool_invocation = signals
            .iter()
            .find(|s| s["class"] == "tool_invocation")
            .expect("tool_invocation signal present");
        assert_eq!(tool_invocation["state"], "available");
        let raw_reasoning = signals
            .iter()
            .find(|s| s["class"] == "raw_reasoning")
            .expect("raw_reasoning signal present");
        assert_eq!(raw_reasoning["state"], "redacted");
        let process_result = signals
            .iter()
            .find(|s| s["class"] == "process_result")
            .expect("process_result signal present");
        assert_eq!(process_result["state"], "unsupported");
    }

    /// FORNX-85 regression: a session with no capability announcement on
    /// record must return a clear "not announced" shape distinct from an
    /// error — never a fabricated capability set (D4/D7: absence of a
    /// capability must never be silently treated as available).
    #[tokio::test]
    async fn api_capabilities_reports_not_announced_for_unknown_session() {
        let state = test_state().await;
        let query = Query(CapabilitiesQuery {
            session: "no-such-session".to_string(),
        });
        let resp = api_capabilities(State(state), query).await;
        assert_eq!(
            resp.0.get("announced").and_then(|b| b.as_bool()),
            Some(false)
        );
        assert!(resp.0["capabilities"]
            .as_array()
            .expect("capabilities must be an array")
            .is_empty());
        assert!(resp.0.get("reason").and_then(|s| s.as_str()).is_some());
    }

    /// FORNX-90: `/api/evidence-graph` must surface every linked-evidence
    /// relation and every missing-evidence note for a real claim, not a
    /// collapsed count — proves the full round trip through
    /// `evidence_graph_for_claim`.
    #[tokio::test]
    async fn api_evidence_graph_surfaces_links_and_missing_for_a_real_claim() {
        use fornax_types::{
            EvidenceLink, EvidenceRelation, MissingEvidence, SignalAvailability, SignalClass,
        };

        let state = test_state().await;
        let mut hint = None;
        let session_id = "fornx-90-evidence-graph-endpoint".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            text: "all tests passed".to_string(),
            subject: "test_result".to_string(),
            claimed_at: "2026-09-01T00:00:00Z".to_string(),
        };
        handle_message(&state, IngestMessage::Claim(claim.clone()), &mut hint)
            .await
            .expect("handle claim");

        // `claim_evidence_links.evidence_id` is a foreign key into `evidence`
        // (0006_evidence_graph.sql) — a linked evidence id must reference a
        // real, already-stored `Evidence` row.
        let evidence_id = Uuid::new_v4();
        let evidence = fornax_types::Evidence {
            id: evidence_id,
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::ProcessObservation,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            payload: serde_json::json!({}),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#tool_response".to_string(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        handle_message(&state, IngestMessage::Evidence(evidence), &mut hint)
            .await
            .expect("handle evidence");

        state
            .store
            .insert_evidence_link(&EvidenceLink {
                id: Uuid::new_v4(),
                session_id: session_id.clone(),
                claim_id: claim.id,
                evidence_id,
                relation: EvidenceRelation::Contradicts,
                linked_at: "2026-09-01T00:00:01Z".to_string(),
            })
            .await
            .expect("insert evidence link");
        state
            .store
            .insert_missing_evidence(&MissingEvidence {
                id: Uuid::new_v4(),
                session_id: session_id.clone(),
                claim_id: claim.id,
                signal_class: SignalClass::ProcessResult,
                availability: SignalAvailability::Unavailable,
                detail: Some("no exit code sensor ran for this claim".to_string()),
                noted_at: "2026-09-01T00:00:02Z".to_string(),
            })
            .await
            .expect("insert missing evidence");

        let query = Query(EvidenceGraphQuery {
            claim: claim.id.to_string(),
            session: session_id,
        });
        let resp = api_evidence_graph(State(state), query).await;
        assert_eq!(resp.0.get("found").and_then(|b| b.as_bool()), Some(true));
        let links = resp.0["links"].as_array().expect("links must be an array");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0]["relation"], "contradicts");
        let missing = resp.0["missing"]
            .as_array()
            .expect("missing must be an array");
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0]["signal_class"], "process_result");
        assert_eq!(missing[0]["availability"], "unavailable");
    }

    /// FORNX-347: two `AgentAdjacent` evidence rows sharing one
    /// `source_event_id` must be surfaced as one `source_families` entry,
    /// with both links pointing at the same `source_family` index -- the
    /// real, live common-source-amplification shape (two sensors reading
    /// one PostToolUse hook), not a fixture-only correlation_group case.
    #[tokio::test]
    async fn api_evidence_graph_surfaces_a_real_common_source_family() {
        use fornax_types::graph::{EvidenceLink, EvidenceRelation};
        use fornax_types::sensor::{
            ClockSource, CollectionMethod, EvidenceSource, Freshness, TamperBoundary, TrustClass,
        };

        let state = test_state().await;
        let mut hint = None;
        let session_id = "fornx-347-evidence-graph-source-family".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            text: "git commit succeeded".to_string(),
            subject: "command_succeeded".to_string(),
            claimed_at: "2026-09-01T00:00:00Z".to_string(),
        };
        handle_message(&state, IngestMessage::Claim(claim.clone()), &mut hint)
            .await
            .expect("handle claim");

        let agent_source = |sensor_name: &'static str| EvidenceSource {
            sensor_name: sensor_name.to_string(),
            trust_class: TrustClass::AgentAdjacent,
            collected_at: "2026-09-01T00:00:00Z".to_string(),
            provider: None,
            collection_method: CollectionMethod::HookCallback,
            collector_version: None,
            freshness: Freshness {
                clock_source: ClockSource::HostClock,
                caveat: None,
            },
            tamper_boundary: TamperBoundary::default(),
            correlation_group: None,
            derived_from: vec![],
        };

        let ev_a_id = Uuid::new_v4();
        let ev_a = fornax_types::Evidence {
            id: ev_a_id,
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::ExitCode,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            payload: serde_json::json!({}),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#exit_code".to_string(),
            source: Some(agent_source("claude_bash_exit_code_sensor_v1")),
            extension: None,
            evidence_purged: false,
        };
        let ev_b_id = Uuid::new_v4();
        let ev_b = fornax_types::Evidence {
            id: ev_b_id,
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::ProcessObservation,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            payload: serde_json::json!({}),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#git_outcome".to_string(),
            source: Some(agent_source("claude_git_outcome_sensor_v1")),
            extension: None,
            evidence_purged: false,
        };
        handle_message(&state, IngestMessage::Evidence(ev_a), &mut hint)
            .await
            .expect("handle evidence a");
        handle_message(&state, IngestMessage::Evidence(ev_b), &mut hint)
            .await
            .expect("handle evidence b");

        for evidence_id in [ev_a_id, ev_b_id] {
            state
                .store
                .insert_evidence_link(&EvidenceLink {
                    id: Uuid::new_v4(),
                    session_id: session_id.clone(),
                    claim_id: claim.id,
                    evidence_id,
                    relation: EvidenceRelation::Supports,
                    linked_at: "2026-09-01T00:00:01Z".to_string(),
                })
                .await
                .expect("insert evidence link");
        }

        let query = Query(EvidenceGraphQuery {
            claim: claim.id.to_string(),
            session: session_id,
        });
        let resp = api_evidence_graph(State(state), query).await;
        let links = resp.0["links"].as_array().expect("links must be an array");
        assert_eq!(links.len(), 2);
        let family_indices: Vec<u64> = links
            .iter()
            .map(|l| l["source_family"].as_u64().expect("source_family present"))
            .collect();
        assert_eq!(
            family_indices[0], family_indices[1],
            "two AgentAdjacent evidence rows on the same source_event_id must be one family"
        );

        let families = resp.0["source_families"]
            .as_array()
            .expect("source_families array");
        assert_eq!(families.len(), 1);
        let family_evidence_ids: Vec<String> = families[0]["evidence_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(family_evidence_ids.len(), 2);
        assert!(families[0]["bases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b.get("same_agent_turn").is_some()));
    }

    /// FORNX-319 AC3: once evidence is purged, `/api/evidence-graph` must
    /// say so explicitly on the affected link rather than rendering as if
    /// the evidence were still fully present.
    #[tokio::test]
    async fn api_evidence_graph_marks_a_purged_evidence_link_as_evidence_purged() {
        use fornax_types::{EvidenceLink, EvidenceRelation};

        let state = test_state().await;
        let mut hint = None;
        let session_id = "fornx-319-evidence-graph-purge".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            text: "all tests passed".to_string(),
            subject: "test_result".to_string(),
            claimed_at: "2026-09-01T00:00:00Z".to_string(),
        };
        handle_message(&state, IngestMessage::Claim(claim.clone()), &mut hint)
            .await
            .expect("handle claim");

        let evidence_id = Uuid::new_v4();
        let evidence = fornax_types::Evidence {
            id: evidence_id,
            session_id: session_id.clone(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::ExitCode,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            payload: serde_json::json!({"command": [], "exit_code": 0}),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#tool_response".to_string(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        handle_message(&state, IngestMessage::Evidence(evidence), &mut hint)
            .await
            .expect("handle evidence");

        state
            .store
            .insert_evidence_link(&EvidenceLink {
                id: Uuid::new_v4(),
                session_id: session_id.clone(),
                claim_id: claim.id,
                evidence_id,
                relation: EvidenceRelation::Supports,
                linked_at: "2026-09-01T00:00:01Z".to_string(),
            })
            .await
            .expect("insert evidence link");

        state
            .store
            .purge_evidence_payload(&evidence_id.to_string(), Utc::now())
            .await
            .expect("purge evidence payload");

        let query = Query(EvidenceGraphQuery {
            claim: claim.id.to_string(),
            session: session_id,
        });
        let resp = api_evidence_graph(State(state), query).await;
        let links = resp.0["links"].as_array().expect("links must be an array");
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0]["evidence_purged"],
            serde_json::json!(true),
            "the link for purged evidence must be explicitly marked"
        );
    }

    /// FORNX-90 regression: an unknown claim id must report `found: false`,
    /// never a fabricated empty graph — "the claim doesn't exist" must stay
    /// distinguishable from "the claim exists but nobody has looked".
    #[tokio::test]
    async fn api_evidence_graph_reports_not_found_for_unknown_claim() {
        let state = test_state().await;
        let query = Query(EvidenceGraphQuery {
            claim: Uuid::new_v4().to_string(),
            session: "no-such-session".to_string(),
        });
        let resp = api_evidence_graph(State(state), query).await;
        assert_eq!(resp.0.get("found").and_then(|b| b.as_bool()), Some(false));
        assert!(resp.0.get("reason").and_then(|s| s.as_str()).is_some());
    }

    /// FORNX-90 regression: a real claim with zero links and zero missing
    /// notes ("nobody has looked") must still report `found: true` with
    /// empty arrays — distinct from both the not-found case above and the
    /// looked-but-absent case covered by
    /// `api_evidence_graph_surfaces_links_and_missing_for_a_real_claim`.
    #[tokio::test]
    async fn api_evidence_graph_distinguishes_nobody_looked_from_not_found() {
        let state = test_state().await;
        let mut hint = None;
        let session_id = "fornx-90-nobody-looked".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: session_id.clone(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session_id.clone(),
            source_event_id: event_id,
            text: "nobody has linked evidence to this claim yet".to_string(),
            subject: "test_result".to_string(),
            claimed_at: "2026-09-01T00:00:00Z".to_string(),
        };
        handle_message(&state, IngestMessage::Claim(claim.clone()), &mut hint)
            .await
            .expect("handle claim");

        let query = Query(EvidenceGraphQuery {
            claim: claim.id.to_string(),
            session: session_id,
        });
        let resp = api_evidence_graph(State(state), query).await;
        assert_eq!(resp.0.get("found").and_then(|b| b.as_bool()), Some(true));
        assert!(resp.0["links"]
            .as_array()
            .expect("links must be an array")
            .is_empty());
        assert!(resp.0["missing"]
            .as_array()
            .expect("missing must be an array")
            .is_empty());
    }

    /// FORNX-90 regression, direct read of the AC bullet "graph queries
    /// cannot cross tenant/session authorization boundaries": a claim that
    /// really exists in session A must report `found: false` — not A's
    /// graph — when queried under a different session id B, exactly like
    /// querying a claim id that doesn't exist anywhere.
    #[tokio::test]
    async fn api_evidence_graph_does_not_leak_a_claim_across_sessions() {
        use fornax_types::{EvidenceLink, EvidenceRelation};

        let state = test_state().await;
        let mut hint = None;
        let owning_session = "fornx-90-owning-session".to_string();
        let other_session = "fornx-90-other-session".to_string();

        let event_id = Uuid::new_v4();
        let event = AgentEvent {
            id: event_id,
            session_id: owning_session.clone(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        handle_message(&state, IngestMessage::Event(event), &mut hint)
            .await
            .expect("handle event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: owning_session.clone(),
            source_event_id: event_id,
            text: "belongs to the owning session only".to_string(),
            subject: "test_result".to_string(),
            claimed_at: "2026-09-01T00:00:00Z".to_string(),
        };
        handle_message(&state, IngestMessage::Claim(claim.clone()), &mut hint)
            .await
            .expect("handle claim");

        // `claim_evidence_links.evidence_id` is a foreign key into
        // `evidence` (0006_evidence_graph.sql) — needs a real stored row.
        let evidence_id = Uuid::new_v4();
        let evidence = fornax_types::Evidence {
            id: evidence_id,
            session_id: owning_session.clone(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::ProcessObservation,
            observed_at: "2026-09-01T00:00:00Z".to_string(),
            payload: serde_json::json!({}),
            provenance: "claude_code:1.2.3:PostToolUse:Bash#tool_response".to_string(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        handle_message(&state, IngestMessage::Evidence(evidence), &mut hint)
            .await
            .expect("handle evidence");

        state
            .store
            .insert_evidence_link(&EvidenceLink {
                id: Uuid::new_v4(),
                session_id: owning_session.clone(),
                claim_id: claim.id,
                evidence_id,
                relation: EvidenceRelation::Supports,
                linked_at: "2026-09-01T00:00:01Z".to_string(),
            })
            .await
            .expect("insert evidence link");

        let cross_session_query = Query(EvidenceGraphQuery {
            claim: claim.id.to_string(),
            session: other_session,
        });
        let resp = api_evidence_graph(State(state.clone()), cross_session_query).await;
        assert_eq!(
            resp.0.get("found").and_then(|b| b.as_bool()),
            Some(false),
            "a real claim queried under a different session id must not leak as found"
        );

        // Sanity: the same claim id under its real session does resolve.
        let same_session_query = Query(EvidenceGraphQuery {
            claim: claim.id.to_string(),
            session: owning_session,
        });
        let resp2 = api_evidence_graph(State(state), same_session_query).await;
        assert_eq!(resp2.0.get("found").and_then(|b| b.as_bool()), Some(true));
    }

    /// FORNX-244 regression: `state.caps` is a single in-memory slot per
    /// `session_id`, but `session_id` here is provider-controlled data (an
    /// adapter reads it straight off the native payload). A malicious/buggy
    /// provider payload naming an already-active *other* provider's session
    /// id must not be able to silently overwrite that session's cached
    /// capability snapshot with its own — a real capability downgrade that
    /// could suppress verification (verbatim FORNX-244's "downgrade a real
    /// capability to hide evidence" Security Focus bullet).
    #[tokio::test]
    async fn cross_provider_capabilities_announcement_does_not_clobber_cached_session() {
        use fornax_types::{CapabilitySignal, Provider, SignalAvailability, SignalClass};

        let state = test_state().await;
        let mut hint = None;
        let session_id = "fornx-244-capability-downgrade-regression".to_string();

        let claude_caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![CapabilitySignal {
                class: SignalClass::FinalResponse,
                state: SignalAvailability::Available,
                detail: None,
            }],
            notes: [("session_id".to_string(), session_id.clone())].into(),
        };
        handle_message(&state, IngestMessage::Capabilities(claude_caps), &mut hint)
            .await
            .expect("handle claude capabilities");

        // A spoofed/buggy announcement naming the same session id but a
        // different provider, declaring a strictly weaker capability set.
        let opencode_caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::OpenCode,
            signals: vec![CapabilitySignal {
                class: SignalClass::FinalResponse,
                state: SignalAvailability::Unavailable,
                detail: None,
            }],
            notes: [("session_id".to_string(), session_id.clone())].into(),
        };
        handle_message(
            &state,
            IngestMessage::Capabilities(opencode_caps),
            &mut hint,
        )
        .await
        .expect("handle opencode capabilities");

        let cached = state
            .caps
            .lock()
            .await
            .get(&session_id)
            .cloned()
            .expect("session must still have a cached capability snapshot");
        assert_eq!(
            cached.provider,
            Provider::ClaudeCode,
            "a same-session announcement from a different provider must not overwrite the \
             original provider's cached capability snapshot"
        );
        assert_eq!(
            cached.state_of(&SignalClass::FinalResponse),
            SignalAvailability::Available,
            "the real provider's capability must not be silently downgraded by a \
             cross-provider announcement for the same session id"
        );
    }

    // --- FORNX-304: /api/fusion --------------------------------------------

    /// Inserts a real `AgentEvent` and returns its id — `claims.source_event_id`
    /// and `evidence.source_event_id` are both foreign keys into
    /// `agent_events` (0006_evidence_graph.sql), so fixtures for either must
    /// reference a row already stored via this, not a bare `Uuid::new_v4()`.
    async fn test_event(state: &AppState, session_id: &str) -> Uuid {
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".to_string(),
            tool_name: Some("Bash".to_string()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        state
            .store
            .insert_event(&event)
            .await
            .expect("insert event");
        event.id
    }

    fn test_claim(session_id: &str, source_event_id: Uuid) -> Claim {
        Claim {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            source_event_id,
            text: "the command exited successfully".to_string(),
            subject: "command_succeeded".to_string(),
            claimed_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    fn test_evidence(session_id: &str, source_event_id: Uuid) -> fornax_types::Evidence {
        fornax_types::Evidence {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            source_event_id,
            kind: fornax_types::EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:00Z".to_string(),
            payload: serde_json::json!({}),
            provenance: "test".to_string(),
            source: None,
            extension: None,
            evidence_purged: false,
        }
    }

    /// A claim with a real, persisted `claim_evidence_links` row must compute
    /// fusion straight from `Store::evidence_graph_for_claim` — the
    /// `project_graph` fallback must never fire when the real graph is
    /// already populated (FORNX-304 AC).
    #[tokio::test]
    async fn api_fusion_uses_the_real_graph_when_populated() {
        let state = test_state().await;
        let session_id = "fornx-304-real-graph";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        let evidence = test_evidence(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert evidence");
        let link = fornax_types::EvidenceLink {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            claim_id: claim.id,
            evidence_id: evidence.id,
            relation: fornax_types::EvidenceRelation::Supports,
            linked_at: "2026-01-01T00:00:00Z".to_string(),
        };
        state
            .store
            .insert_evidence_link(&link)
            .await
            .expect("insert evidence link");

        let response = api_fusion(
            State(state),
            Query(FusionQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(true));
        assert_eq!(v["graph_source"], serde_json::json!("graph"));
        let fused = &v["fused"];
        assert_eq!(fused["verdict"], serde_json::json!("verified"));
        assert_eq!(
            fused["counted_link_ids"],
            serde_json::json!([link.id.to_string()])
        );
    }

    /// FORNX-432 PR 3 (AC3): a session whose evidence pool is an
    /// adversarially dense `derived_from` DAG (every record derives
    /// directly from every prior record -- the real `adversarial_dense`
    /// shape from `docs/research/fornx-432-independence-capacity.md`, sized
    /// here to exceed `FamilyBudget::DEFAULT_MAX_WORK_UNITS`) must get a
    /// fail-safe `Review`/`IndependenceBudgetExceeded` result from
    /// `/api/fusion` -- never hang, never panic, never silently complete
    /// with a partial family map. Proven alongside a concurrent request for
    /// a separate, clean session: `fuse`'s `spawn_blocking` wrapping means
    /// the poisoned session's (still real, non-trivial) CPU cost must never
    /// stall the clean session's response.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn poisoned_session_fails_safe_without_stalling_a_concurrent_clean_session() {
        use fornax_types::sensor::{
            ClockSource, CollectionMethod, EvidenceSource, Freshness, TamperBoundary, TrustClass,
        };

        let state = test_state().await;

        // --- the poisoned session: a dense derived_from DAG -----------------
        let poisoned_session = "fornx-432-poisoned";
        let poisoned_event = test_event(&state, poisoned_session).await;
        let poisoned_claim = test_claim(poisoned_session, poisoned_event);
        state
            .store
            .insert_claim(&poisoned_claim)
            .await
            .expect("insert poisoned claim");

        let dense_source = |derived_from: Vec<Uuid>| EvidenceSource {
            sensor_name: "fornx432_adversarial_sensor".to_string(),
            trust_class: TrustClass::HostObserved,
            collected_at: "2026-09-01T00:00:00Z".to_string(),
            provider: None,
            collection_method: CollectionMethod::HookCallback,
            collector_version: None,
            freshness: Freshness {
                clock_source: ClockSource::HostClock,
                caveat: None,
            },
            tamper_boundary: TamperBoundary::default(),
            correlation_group: None,
            derived_from,
        };

        // Sized well past `FamilyBudget::DEFAULT_MAX_WORK_UNITS` (100,000):
        // this shape's total work is ~n*(n-1) (each of n records directly
        // derives from all prior records, so Rule 2 visits that many
        // ancestor edges plus records that many `bases_by_pair` entries) --
        // n=500 gives ~249,500, well over budget while keeping the insert
        // loop itself fast.
        const N: usize = 500;
        let mut prior_ids: Vec<Uuid> = Vec::with_capacity(N);
        for i in 0..N {
            let id = Uuid::new_v4();
            let evidence = fornax_types::Evidence {
                id,
                session_id: poisoned_session.to_string(),
                source_event_id: poisoned_event,
                kind: fornax_types::EvidenceKind::ExitCode,
                observed_at: "2026-09-01T00:00:00Z".to_string(),
                payload: serde_json::json!({}),
                provenance: format!("fornx432-adversarial-{i}"),
                source: Some(dense_source(prior_ids.clone())),
                extension: None,
                evidence_purged: false,
            };
            state
                .store
                .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
                .await
                .expect("insert adversarial evidence");
            prior_ids.push(id);
        }

        // --- a separate, clean session ---------------------------------
        let clean_session = "fornx-432-clean";
        let clean_event = test_event(&state, clean_session).await;
        let clean_claim = test_claim(clean_session, clean_event);
        let clean_evidence = test_evidence(clean_session, clean_event);
        state
            .store
            .insert_claim(&clean_claim)
            .await
            .expect("insert clean claim");
        state
            .store
            .insert_evidence_with_origin(&clean_evidence, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert clean evidence");
        let clean_link = fornax_types::EvidenceLink {
            id: Uuid::new_v4(),
            session_id: clean_session.to_string(),
            claim_id: clean_claim.id,
            evidence_id: clean_evidence.id,
            relation: fornax_types::EvidenceRelation::Supports,
            linked_at: "2026-09-01T00:00:00Z".to_string(),
        };
        state
            .store
            .insert_evidence_link(&clean_link)
            .await
            .expect("insert clean link");

        // --- fire both concurrently --------------------------------------
        let clean_started = std::time::Instant::now();
        let (poisoned_response, clean_response) = tokio::join!(
            api_fusion(
                State(state.clone()),
                Query(FusionQuery {
                    claim: poisoned_claim.id.to_string(),
                    session: poisoned_session.to_string(),
                }),
            ),
            api_fusion(
                State(state.clone()),
                Query(FusionQuery {
                    claim: clean_claim.id.to_string(),
                    session: clean_session.to_string(),
                }),
            )
        );
        let clean_elapsed = clean_started.elapsed();

        let poisoned_v = poisoned_response.0;
        assert_eq!(poisoned_v["found"], serde_json::json!(true));
        let poisoned_fused = &poisoned_v["fused"];
        assert_eq!(poisoned_fused["verdict"], serde_json::json!("review"));
        assert_eq!(
            poisoned_fused["uncertainty"],
            serde_json::json!("undetermined")
        );
        let fired_rules: Vec<String> = poisoned_fused["rationale"]
            .as_array()
            .expect("rationale array")
            .iter()
            .map(|r| r["rule"].as_str().unwrap_or_default().to_string())
            .collect();
        assert!(
            fired_rules.contains(&"independence_budget_exceeded".to_string()),
            "expected IndependenceBudgetExceeded in rationale, got {fired_rules:?}"
        );
        assert_eq!(poisoned_fused["counted_link_ids"], serde_json::json!([]));

        let clean_v = clean_response.0;
        assert_eq!(clean_v["found"], serde_json::json!(true));
        assert_eq!(
            clean_v["fused"]["verdict"],
            serde_json::json!("verified"),
            "the clean session's own, much smaller evidence pool must fuse normally"
        );
        // Generous but real: a regression that let the poisoned session's
        // `spawn_blocking` task block the clean session's response on the
        // SAME worker thread (e.g. if `fuse` were ever called directly on
        // the async runtime instead of via `spawn_blocking`) would make
        // this concurrent pair take roughly as long as the poisoned
        // session's own (non-trivial, pre-abort) CPU work -- this bound is
        // loose enough to never flake on CI variance, tight enough to catch
        // that regression.
        assert!(
            clean_elapsed < std::time::Duration::from_secs(5),
            "clean session's fusion took {clean_elapsed:?} -- the poisoned session's \
             spawn_blocking task may be stalling it"
        );
    }

    /// A claim with a real `Finding` but nothing in the evidence-graph
    /// tables must fall back to `fusion::project_graph` over that finding
    /// (FORNX-304 AC: the projection fallback is today's actual production
    /// state, per `fusion.rs`'s own module docs).
    #[tokio::test]
    async fn api_fusion_projects_from_findings_when_the_real_graph_is_empty() {
        let state = test_state().await;
        let session_id = "fornx-304-projection-fallback";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        let evidence = test_evidence(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert evidence");
        let finding = Finding {
            id: Uuid::new_v4(),
            claim_id: claim.id,
            verdict: fornax_types::Verdict::Verified,
            evidence_ids: vec![evidence.id],
            verifier_name: "command_success_verifier_v1".to_string(),
            rationale: "exit code 0 observed".to_string(),
            computed_at: "2026-01-01T00:00:01Z".to_string(),
        };
        state
            .store
            .insert_finding(&finding)
            .await
            .expect("insert finding");

        // No claim_evidence_links / claim_missing_evidence rows exist for
        // this claim -- the real graph is empty, so this must fall back.
        let real_graph = state
            .store
            .evidence_graph_for_claim(&claim.id.to_string(), session_id)
            .await
            .expect("read real graph");
        assert!(real_graph.links.is_empty() && real_graph.missing.is_empty());

        let response = api_fusion(
            State(state),
            Query(FusionQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(true));
        assert_eq!(v["graph_source"], serde_json::json!("projected"));
        assert_eq!(v["fused"]["verdict"], serde_json::json!("verified"));
    }

    #[tokio::test]
    async fn api_fusion_reports_not_found_for_unknown_claim() {
        let state = test_state().await;
        let response = api_fusion(
            State(state),
            Query(FusionQuery {
                claim: Uuid::new_v4().to_string(),
                session: "fornx-304-unknown-claim".to_string(),
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(false));
    }

    // --- FORNX-96: /api/decision (local half) -------------------------------

    /// `/api/decision` always returns both the `Recommendation` and the
    /// full underlying `FusedFinding` in the same response -- FORNX-96 AC:
    /// "recommendation never replaces the underlying Finding/evidence
    /// graph". Uses the same real-graph fixture path as
    /// `api_fusion_uses_the_real_graph_when_populated`.
    #[tokio::test]
    async fn api_decision_returns_recommendation_and_full_fused_finding_together() {
        let state = test_state().await;
        let session_id = "fornx-96-decision-real-graph";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        let evidence = test_evidence(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert evidence");
        let link = fornax_types::EvidenceLink {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            claim_id: claim.id,
            evidence_id: evidence.id,
            relation: fornax_types::EvidenceRelation::Supports,
            linked_at: "2026-01-01T00:00:00Z".to_string(),
        };
        state
            .store
            .insert_evidence_link(&link)
            .await
            .expect("insert evidence link");

        let response = api_decision(
            State(state),
            Query(DecisionQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                risk: None,
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(true));
        // The recommendation is present -- a single Supports link with no
        // recorded correlation group is Verified+Qualified (an
        // IndependenceUnverified caveat fires), so the hard AC safety floor
        // applies: never Proceed, at most Review.
        assert_eq!(v["fused"]["uncertainty"], serde_json::json!("qualified"));
        assert_eq!(v["recommendation"]["action"], serde_json::json!("review"));
        assert_eq!(
            v["recommendation"]["risk_class"],
            serde_json::json!("balanced")
        );
        assert_eq!(
            v["recommendation"]["policy_name"],
            serde_json::json!("default_risk_policy_v1")
        );
        // ...and the full FusedFinding is present alongside it, not instead
        // of it.
        assert_eq!(v["fused"]["verdict"], serde_json::json!("verified"));
        assert_eq!(
            v["fused"]["counted_link_ids"],
            serde_json::json!([link.id.to_string()])
        );
        // The recommendation points back at the claim, never embeds the
        // fusion rationale itself.
        assert_eq!(
            v["recommendation"]["claim_id"],
            serde_json::json!(claim.id.to_string())
        );
        assert!(v["recommendation"].get("rationale").is_none());
    }

    /// Omitting `risk` defaults to `balanced` -- confirmed above via
    /// `risk: None`; this test confirms an explicit `risk=strict` changes
    /// the action for the same underlying evidence (FORNX-96 AC: "same
    /// finding can yield different actions under explicit policy/risk
    /// contexts").
    #[tokio::test]
    async fn api_decision_risk_query_param_changes_the_recommended_action() {
        let state = test_state().await;
        let session_id = "fornx-96-decision-risk-param";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        let evidence = test_evidence(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert evidence");
        // A Contradicts link: Corroborated+Contradicted blocks under
        // Strict/Balanced but only reviews under Lenient.
        let link = fornax_types::EvidenceLink {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            claim_id: claim.id,
            evidence_id: evidence.id,
            relation: fornax_types::EvidenceRelation::Contradicts,
            linked_at: "2026-01-01T00:00:00Z".to_string(),
        };
        state
            .store
            .insert_evidence_link(&link)
            .await
            .expect("insert evidence link");

        let strict = api_decision(
            State(state.clone()),
            Query(DecisionQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                risk: Some("strict".to_string()),
            }),
        )
        .await
        .0;
        let lenient = api_decision(
            State(state),
            Query(DecisionQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                risk: Some("lenient".to_string()),
            }),
        )
        .await
        .0;

        assert_eq!(
            strict["fused"]["verdict"],
            serde_json::json!("contradicted")
        );
        assert_eq!(
            lenient["fused"]["verdict"],
            serde_json::json!("contradicted")
        );
        assert_eq!(
            strict["recommendation"]["action"],
            serde_json::json!("block")
        );
        assert_eq!(
            lenient["recommendation"]["action"],
            serde_json::json!("review")
        );
        assert_ne!(
            strict["recommendation"]["action"],
            lenient["recommendation"]["action"]
        );
    }

    #[tokio::test]
    async fn api_decision_reports_not_found_for_unknown_claim() {
        let state = test_state().await;
        let response = api_decision(
            State(state),
            Query(DecisionQuery {
                claim: Uuid::new_v4().to_string(),
                session: "fornx-96-decision-unknown-claim".to_string(),
                risk: None,
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(false));
        assert!(v.get("recommendation").is_none());
    }

    #[tokio::test]
    async fn api_decision_reports_error_for_unknown_risk_class() {
        let state = test_state().await;
        let response = api_decision(
            State(state),
            Query(DecisionQuery {
                claim: Uuid::new_v4().to_string(),
                session: "fornx-96-decision-bad-risk".to_string(),
                risk: Some("reckless".to_string()),
            }),
        )
        .await;
        let v = response.0;
        assert!(v.get("error").is_some());
    }

    // --- FORNX-348: /api/calibration + the decision-layer floor ---------

    #[tokio::test]
    async fn api_calibration_reports_no_capabilities_announced() {
        let state = test_state().await;
        let response = api_calibration(
            State(state),
            Query(CalibrationQuery {
                session: "fornx-348-calibration-no-caps".to_string(),
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["capabilities_announced"], serde_json::json!(false));
    }

    #[tokio::test]
    async fn api_calibration_reports_no_active_calibration_when_none_recorded_yet() {
        use fornax_types::{CapabilitySignal, Provider, SignalAvailability, SignalClass};
        let state = test_state().await;
        let session_id = "fornx-348-calibration-no-active-revision";
        let caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![CapabilitySignal {
                class: SignalClass::ToolTrace,
                state: SignalAvailability::Available,
                detail: None,
            }],
            notes: [("session_id".to_string(), session_id.to_string())].into(),
        };
        let mut hint = None;
        handle_message(&state, IngestMessage::Capabilities(caps), &mut hint)
            .await
            .expect("handle capabilities");

        let response = api_calibration(
            State(state),
            Query(CalibrationQuery {
                session: session_id.to_string(),
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["capabilities_announced"], serde_json::json!(true));
        assert_eq!(
            v["assessment"]["state"],
            serde_json::json!("no_active_calibration")
        );
        assert!(
            v["live_provenance"]["adapter_version"].is_null()
                || v["live_provenance"].get("adapter_version").is_none()
        );
    }

    #[tokio::test]
    async fn api_calibration_reports_stale_when_a_recorded_revision_disagrees() {
        use fornax_types::{CapabilitySignal, Provider, SignalAvailability, SignalClass};
        let state = test_state().await;
        let session_id = "fornx-348-calibration-stale-revision";
        let caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![CapabilitySignal {
                class: SignalClass::ToolTrace,
                state: SignalAvailability::Available,
                detail: None,
            }],
            notes: [
                ("session_id".to_string(), session_id.to_string()),
                (
                    "adapter_version".to_string(),
                    "claude-adapter-0.3.0".to_string(),
                ),
            ]
            .into(),
        };
        let mut hint = None;
        handle_message(&state, IngestMessage::Capabilities(caps.clone()), &mut hint)
            .await
            .expect("handle capabilities");

        // Record a revision whose provenance matches everything about the
        // live environment except `adapter_version` -- built the same way
        // `build_calibration_provenance` would, but with a different
        // adapter version, so this is a genuine mismatch on exactly one
        // dimension, not a fabricated one.
        let mut stale = build_calibration_provenance(&state, &caps, None, None).await;
        stale.adapter_version = Some("claude-adapter-0.2.0".to_string());
        state
            .store
            .insert_calibration_revision(
                "rev-1",
                "2026-01-01T00:00:00Z",
                &serde_json::to_string(&stale).expect("serialize provenance"),
            )
            .await
            .expect("insert revision");

        let response = api_calibration(
            State(state),
            Query(CalibrationQuery {
                session: session_id.to_string(),
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(
            v["assessment"]["state"]["stale"]["changed_dimensions"],
            serde_json::json!(["adapter_version"])
        );
    }

    #[tokio::test]
    async fn api_calibration_reports_valid_when_a_recorded_revision_matches_live_provenance() {
        use fornax_types::{CapabilitySignal, Provider, SignalAvailability, SignalClass};
        let state = test_state().await;
        let session_id = "fornx-348-calibration-valid-revision";
        let caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
            signals: vec![CapabilitySignal {
                class: SignalClass::ToolTrace,
                state: SignalAvailability::Available,
                detail: None,
            }],
            notes: [("session_id".to_string(), session_id.to_string())].into(),
        };
        let mut hint = None;
        handle_message(&state, IngestMessage::Capabilities(caps.clone()), &mut hint)
            .await
            .expect("handle capabilities");

        let matching = build_calibration_provenance(&state, &caps, None, None).await;
        state
            .store
            .insert_calibration_revision(
                "rev-1",
                "2026-01-01T00:00:00Z",
                &serde_json::to_string(&matching).expect("serialize provenance"),
            )
            .await
            .expect("insert revision");

        let response = api_calibration(
            State(state),
            Query(CalibrationQuery {
                session: session_id.to_string(),
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["assessment"]["state"], serde_json::json!("valid"));
    }

    /// `/api/decision` calls `calibration_assessment_for_session` for every
    /// request -- confirmed here by checking that a session with no
    /// announced capabilities still returns a normal recommendation (the
    /// `None` branch applies no floor and never errors), matching
    /// `api_decision_returns_recommendation_and_full_fused_finding_together`'s
    /// existing baseline (single `Supports` link, no correlation group ->
    /// `Verified`/`Qualified` -> `Review`, already at the floor regardless
    /// of calibration state).
    #[tokio::test]
    async fn api_decision_applies_calibration_assessment_without_erroring() {
        let state = test_state().await;
        let session_id = "fornx-348-decision-calibration-wiring";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        let evidence = test_evidence(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert evidence");
        let link = fornax_types::EvidenceLink {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            claim_id: claim.id,
            evidence_id: evidence.id,
            relation: fornax_types::EvidenceRelation::Supports,
            linked_at: "2026-01-01T00:00:00Z".to_string(),
        };
        state
            .store
            .insert_evidence_link(&link)
            .await
            .expect("insert evidence link");

        let response = api_decision(
            State(state),
            Query(DecisionQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                risk: None,
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(true));
        assert_eq!(v["recommendation"]["action"], serde_json::json!("review"));
    }

    // --- FORNX-345: /api/evidence-plan -----------------------------------

    /// Real end-to-end flow, no mocking: a claim with a single `Supports`
    /// link whose evidence carries no `source` (so no trust class/
    /// correlation group is recorded) is persisted to a real store, then
    /// `api_evidence_plan` is called against it -- the same
    /// `IndependenceUnverified` caveat `api_decision_returns_recommendation_
    /// and_full_fused_finding_together` exercises for `/api/decision` also
    /// derives a real `EvidenceGap` here. Under `test_state()`'s deny-all
    /// `GlobalExperimentPolicy`, the gap's `QueryCiStatus` probe (needs
    /// `NetworkCall`, ungranted) comes back `RequiresApproval` naming
    /// exactly that grant, while its zero-side-effect `HumanReview` probe
    /// stays `Available` -- confirming this daemon wiring reaches the same
    /// per-candidate gating the `fornax-verify` unit tests already prove in
    /// isolation, now through a real persisted claim/evidence/link.
    #[tokio::test]
    async fn api_evidence_plan_surfaces_a_real_independence_gap_and_gates_its_candidates() {
        let state = test_state().await;
        let session_id = "fornx-345-evidence-plan-real-graph";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        let evidence = test_evidence(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert evidence");
        let link = fornax_types::EvidenceLink {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            claim_id: claim.id,
            evidence_id: evidence.id,
            relation: fornax_types::EvidenceRelation::Supports,
            linked_at: "2026-01-01T00:00:00Z".to_string(),
        };
        state
            .store
            .insert_evidence_link(&link)
            .await
            .expect("insert evidence link");

        let response = api_evidence_plan(
            State(state),
            Query(EvidencePlanQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                risk: None,
            }),
        )
        .await;
        let v = response.0;

        assert_eq!(v["found"], serde_json::json!(true));
        // Same recommendation + full fusion detail /api/decision returns --
        // never shown without the underlying evidence.
        assert_eq!(v["recommendation"]["action"], serde_json::json!("review"));
        assert_eq!(v["fused"]["uncertainty"], serde_json::json!("qualified"));

        let plan = &v["plan"];
        let gaps = plan["gaps"].as_array().expect("gaps array");
        assert!(
            gaps.iter()
                .any(|g| g["kind"] == serde_json::json!("independence_unverified")),
            "expected an independence_unverified gap, got: {gaps:?}"
        );
        assert_eq!(
            plan["outcome"],
            serde_json::json!("candidates_ranked"),
            "the gap's zero-side-effect HumanReview probe is always Available"
        );
        let candidates = plan["candidates"].as_array().expect("candidates array");
        // Never silently dropped -- the ungranted NetworkCall candidate is
        // still listed, naming exactly what to grant.
        assert!(candidates.iter().any(|c| c["availability"]["kind"]
            == serde_json::json!("requires_approval")
            && c["availability"]["missing_grant"] == serde_json::json!("NetworkCall")));
        // ...alongside the one candidate that genuinely needs no grant.
        assert!(candidates.iter().any(|c| c["request"]["kind"]
            == serde_json::json!("human_review")
            && c["availability"]["kind"] == serde_json::json!("available")));
    }

    #[tokio::test]
    async fn api_evidence_plan_reports_not_found_for_unknown_claim() {
        let state = test_state().await;
        let response = api_evidence_plan(
            State(state),
            Query(EvidencePlanQuery {
                claim: Uuid::new_v4().to_string(),
                session: "fornx-345-evidence-plan-unknown-claim".to_string(),
                risk: None,
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(false));
        assert!(v.get("plan").is_none());
    }

    // --- FORNX-346: /api/acquire-evidence ---------------------------------

    /// Real end-to-end flow, no mocking: a claim with a real `FileDiff`
    /// evidence row (pointing at a real temp file) and a real
    /// `MissingEvidence` note for `ToolResultPayload` is persisted to a
    /// seeded store; `AcquisitionRoots` is configured to contain the temp
    /// file's directory. Calls `/api/evidence-plan` to find the real rank
    /// `VerifyArtifactHash` was assigned (never hardcoded -- ranking is an
    /// implementation detail of `DeterministicVoiPolicy::plan`), then calls
    /// `/api/acquire-evidence` with that rank and confirms: the probe
    /// actually ran (real SHA-256 of the real file content), the resulting
    /// evidence was persisted, verifiers re-ran, fusion was recomputed, and
    /// an `acquisition_log` row was written.
    #[tokio::test]
    async fn api_acquire_evidence_runs_a_real_verify_artifact_hash_probe_end_to_end() {
        use fornax_types::graph::MissingEvidence;
        use fornax_types::SignalAvailability;
        use fornax_types::SignalClass;
        use sha2::Digest;

        let target =
            std::env::temp_dir().join(format!("fornax-acquire-e2e-{}.txt", Uuid::new_v4()));
        std::fs::write(&target, b"claimed content").unwrap();
        let root = target.parent().unwrap().to_path_buf();

        let db_path = std::env::temp_dir().join(format!("fornax-test-{}.db", Uuid::new_v4()));
        let store = fornax_store::Store::open(&db_path)
            .await
            .expect("open test store");
        let state = AppState {
            store,
            caps: Arc::new(Mutex::new(HashMap::new())),
            processing: Arc::new(Mutex::new(())),
            next_turn: Arc::new(AtomicU64::new(0)),
            turn_advanced: Arc::new(Notify::new()),
            next_ticket: Arc::new(AtomicU64::new(0)),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_CONNECTIONS)),
            ingest: Arc::new(IngestCounters::new()),
            pending_handoff: Arc::new(std::sync::Mutex::new(PendingHandoff::default())),
            home_id: Arc::from(format!("test-home-{}", Uuid::new_v4()).as_str()),
            trust: Arc::new(None),
            policy: Arc::new(RwLock::new(PolicyCacheSnapshot::empty())),
            experiment_policy: Arc::new(GlobalExperimentPolicy::new(std::iter::empty())),
            sensor_disable: Arc::new(SensorDisableConfig::empty()),
            acquisition_roots: Arc::new(fornax_acquire::AcquisitionRoots::new([root])),
            commit_attestation: Arc::new(commit_attestation::CommitAttestation::disabled()),
        };

        let session_id = "fornx-346-acquire-evidence-real-probe";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_missing_evidence(&MissingEvidence {
                id: Uuid::new_v4(),
                session_id: session_id.to_string(),
                claim_id: claim.id,
                signal_class: SignalClass::ToolResultPayload,
                availability: SignalAvailability::Unavailable,
                detail: None,
                noted_at: "2026-01-01T00:00:00Z".to_string(),
            })
            .await
            .expect("insert missing evidence");
        let file_diff = fornax_types::Evidence {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            source_event_id: event_id,
            kind: fornax_types::EvidenceKind::FileDiff,
            observed_at: "2026-01-01T00:00:00Z".to_string(),
            payload: serde_json::json!({ "path": target.to_string_lossy(), "diff": "" }),
            provenance: "test".to_string(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        state
            .store
            .insert_evidence_with_origin(&file_diff, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert file diff evidence");

        // Find the real rank VerifyArtifactHash was assigned.
        let plan_response = api_evidence_plan(
            State(state.clone()),
            Query(EvidencePlanQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                risk: None,
            }),
        )
        .await;
        let candidates = plan_response.0["plan"]["candidates"]
            .as_array()
            .cloned()
            .expect("candidates array");
        let rank = candidates
            .iter()
            .find(|c| c["request"]["kind"] == serde_json::json!("verify_artifact_hash"))
            .and_then(|c| c["rank"].as_u64())
            .expect(
                "VerifyArtifactHash must be a ranked candidate given an empty acquisition policy",
            ) as u32;

        let response = api_acquire_evidence(
            State(state.clone()),
            Query(AcquireEvidenceQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                rank,
                risk: None,
            }),
        )
        .await;
        let v = response.0;

        assert_eq!(v["found"], serde_json::json!(true));
        assert_eq!(v["outcome"], serde_json::json!("acquired"));
        let sha256_hex = v["detail"]["evidence"]["payload"]["observation"]["sha256_hex"]
            .as_str()
            .expect("sha256_hex present");
        // sha256("claimed content")
        assert_eq!(
            sha256_hex,
            hex::encode(sha2::Sha256::digest(b"claimed content"))
        );
        assert!(v.get("fused_before").is_some());
        assert!(v.get("fused_after").is_some());

        // The acquired evidence was actually persisted, not just returned.
        let evidence_after = state
            .store
            .evidence_for_session(session_id)
            .await
            .expect("read evidence")
            .evidence;
        assert!(evidence_after
            .iter()
            .any(|e| e.kind == fornax_types::EvidenceKind::ProcessObservation));

        // The attempt was logged.
        let log = state
            .store
            .acquisition_log_for_claim(session_id, &claim.id.to_string())
            .await
            .expect("read acquisition log");
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].outcome_kind, "acquired");

        std::fs::remove_file(&target).ok();
    }

    /// FORNX-346 AC6: `session_id` is threaded through `/api/acquire-evidence`
    /// as an explicit parameter, not ambient/thread-local state -- but no
    /// prior test exercised two DIFFERENT sessions concurrently against the
    /// same daemon to prove that threading actually keeps their evidence and
    /// `acquisition_log` rows apart under real concurrency (the existing
    /// end-to-end test above only ever runs one session at a time). Two real
    /// probes, two distinct temp files, run via `tokio::join!` against the
    /// same shared `AppState`/store; each session's own acquired evidence
    /// must carry ONLY its own file's content hash, and each session's
    /// `acquisition_log` must contain exactly its own attempt -- never the
    /// other session's.
    #[tokio::test]
    async fn api_acquire_evidence_keeps_concurrent_sessions_isolated() {
        use fornax_types::graph::MissingEvidence;
        use fornax_types::SignalAvailability;
        use fornax_types::SignalClass;
        use sha2::Digest;

        async fn seed_and_acquire(
            state: AppState,
            session_id: &'static str,
            content: &'static [u8],
        ) -> (String, serde_json::Value) {
            let target = std::env::temp_dir()
                .join(format!("fornax-acquire-concurrent-{}.txt", Uuid::new_v4()));
            std::fs::write(&target, content).unwrap();

            let event_id = test_event(&state, session_id).await;
            let claim = test_claim(session_id, event_id);
            state
                .store
                .insert_claim(&claim)
                .await
                .expect("insert claim");
            state
                .store
                .insert_missing_evidence(&MissingEvidence {
                    id: Uuid::new_v4(),
                    session_id: session_id.to_string(),
                    claim_id: claim.id,
                    signal_class: SignalClass::ToolResultPayload,
                    availability: SignalAvailability::Unavailable,
                    detail: None,
                    noted_at: "2026-01-01T00:00:00Z".to_string(),
                })
                .await
                .expect("insert missing evidence");
            let file_diff = fornax_types::Evidence {
                id: Uuid::new_v4(),
                session_id: session_id.to_string(),
                source_event_id: event_id,
                kind: fornax_types::EvidenceKind::FileDiff,
                observed_at: "2026-01-01T00:00:00Z".to_string(),
                payload: serde_json::json!({ "path": target.to_string_lossy(), "diff": "" }),
                provenance: "test".to_string(),
                source: None,
                extension: None,
                evidence_purged: false,
            };
            state
                .store
                .insert_evidence_with_origin(&file_diff, EvidenceOrigin::DaemonAcquisition)
                .await
                .expect("insert file diff evidence");

            let plan_response = api_evidence_plan(
                State(state.clone()),
                Query(EvidencePlanQuery {
                    claim: claim.id.to_string(),
                    session: session_id.to_string(),
                    risk: None,
                }),
            )
            .await;
            let candidates = plan_response.0["plan"]["candidates"]
                .as_array()
                .cloned()
                .expect("candidates array");
            let rank = candidates
                .iter()
                .find(|c| c["request"]["kind"] == serde_json::json!("verify_artifact_hash"))
                .and_then(|c| c["rank"].as_u64())
                .expect("VerifyArtifactHash must be ranked") as u32;

            let response = api_acquire_evidence(
                State(state.clone()),
                Query(AcquireEvidenceQuery {
                    claim: claim.id.to_string(),
                    session: session_id.to_string(),
                    rank,
                    risk: None,
                }),
            )
            .await;

            std::fs::remove_file(&target).ok();
            (claim.id.to_string(), response.0)
        }

        // Same acquisition_roots covers both temp files -- they share
        // std::env::temp_dir() as their parent.
        let root = std::env::temp_dir();
        let db_path = std::env::temp_dir().join(format!("fornax-test-{}.db", Uuid::new_v4()));
        let store = fornax_store::Store::open(&db_path)
            .await
            .expect("open test store");
        let state = AppState {
            store,
            caps: Arc::new(Mutex::new(HashMap::new())),
            processing: Arc::new(Mutex::new(())),
            next_turn: Arc::new(AtomicU64::new(0)),
            turn_advanced: Arc::new(Notify::new()),
            next_ticket: Arc::new(AtomicU64::new(0)),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_CONNECTIONS)),
            ingest: Arc::new(IngestCounters::new()),
            pending_handoff: Arc::new(std::sync::Mutex::new(PendingHandoff::default())),
            home_id: Arc::from(format!("test-home-{}", Uuid::new_v4()).as_str()),
            trust: Arc::new(None),
            policy: Arc::new(RwLock::new(PolicyCacheSnapshot::empty())),
            experiment_policy: Arc::new(GlobalExperimentPolicy::new(std::iter::empty())),
            sensor_disable: Arc::new(SensorDisableConfig::empty()),
            acquisition_roots: Arc::new(fornax_acquire::AcquisitionRoots::new([root])),
            commit_attestation: Arc::new(commit_attestation::CommitAttestation::disabled()),
        };

        let session_a = "fornx-346-concurrent-session-a";
        let session_b = "fornx-346-concurrent-session-b";
        let ((claim_a, resp_a), (claim_b, resp_b)) = tokio::join!(
            seed_and_acquire(state.clone(), session_a, b"session A content"),
            seed_and_acquire(state.clone(), session_b, b"session B content"),
        );

        assert_eq!(resp_a["outcome"], serde_json::json!("acquired"));
        assert_eq!(resp_b["outcome"], serde_json::json!("acquired"));

        // Each session's acquired evidence carries ONLY its own content hash.
        let sha_a = resp_a["detail"]["evidence"]["payload"]["observation"]["sha256_hex"]
            .as_str()
            .expect("session A sha256_hex present");
        let sha_b = resp_b["detail"]["evidence"]["payload"]["observation"]["sha256_hex"]
            .as_str()
            .expect("session B sha256_hex present");
        assert_eq!(
            sha_a,
            hex::encode(sha2::Sha256::digest(b"session A content"))
        );
        assert_eq!(
            sha_b,
            hex::encode(sha2::Sha256::digest(b"session B content"))
        );
        assert_ne!(sha_a, sha_b);

        // Each session's own evidence pool contains only ITS acquired
        // observation, never the other session's.
        let evidence_a = state
            .store
            .evidence_for_session(session_a)
            .await
            .expect("read session A evidence")
            .evidence;
        let evidence_b = state
            .store
            .evidence_for_session(session_b)
            .await
            .expect("read session B evidence")
            .evidence;
        assert!(evidence_a
            .iter()
            .any(|e| e.kind == fornax_types::EvidenceKind::ProcessObservation
                && e.payload["observation"]["sha256_hex"] == serde_json::json!(sha_a)));
        assert!(!evidence_a
            .iter()
            .any(|e| e.payload["observation"]["sha256_hex"] == serde_json::json!(sha_b)));
        assert!(evidence_b
            .iter()
            .any(|e| e.kind == fornax_types::EvidenceKind::ProcessObservation
                && e.payload["observation"]["sha256_hex"] == serde_json::json!(sha_b)));
        assert!(!evidence_b
            .iter()
            .any(|e| e.payload["observation"]["sha256_hex"] == serde_json::json!(sha_a)));

        // Each session's acquisition_log contains exactly its own attempt.
        let log_a = state
            .store
            .acquisition_log_for_claim(session_a, &claim_a)
            .await
            .expect("read session A acquisition log");
        let log_b = state
            .store
            .acquisition_log_for_claim(session_b, &claim_b)
            .await
            .expect("read session B acquisition log");
        assert_eq!(log_a.len(), 1);
        assert_eq!(log_b.len(), 1);
        assert_eq!(log_a[0].outcome_kind, "acquired");
        assert_eq!(log_b[0].outcome_kind, "acquired");

        // Cross-session log lookup returns nothing -- confirms attribution
        // is scoped by session_id, not merely by claim_id coincidence.
        let cross_log = state
            .store
            .acquisition_log_for_claim(session_b, &claim_a)
            .await
            .expect("cross-session log lookup");
        assert!(cross_log.is_empty());
    }

    /// A candidate that needs an ungranted side effect must be refused, not
    /// silently executed -- the actual enforcement of "approval-required
    /// and forbidden probes cannot silently execute" (FORNX-346 AC3).
    #[tokio::test]
    async fn api_acquire_evidence_refuses_a_candidate_requiring_an_ungranted_side_effect() {
        use fornax_types::graph::MissingEvidence;
        use fornax_types::SignalAvailability;
        use fornax_types::SignalClass;

        let state = test_state().await;
        let session_id = "fornx-346-acquire-evidence-refused";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_missing_evidence(&MissingEvidence {
                id: Uuid::new_v4(),
                session_id: session_id.to_string(),
                claim_id: claim.id,
                signal_class: SignalClass::ProcessResult,
                availability: SignalAvailability::Unavailable,
                detail: None,
                noted_at: "2026-01-01T00:00:00Z".to_string(),
            })
            .await
            .expect("insert missing evidence");

        // ProcessResult's only probe is RerunTest, which requires
        // ProcessSpawn -- never granted by test_state()'s empty policy.
        let plan_response = api_evidence_plan(
            State(state.clone()),
            Query(EvidencePlanQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                risk: None,
            }),
        )
        .await;
        let candidates = plan_response.0["plan"]["candidates"]
            .as_array()
            .cloned()
            .expect("candidates array");
        let rank = candidates
            .iter()
            .find(|c| c["request"]["kind"] == serde_json::json!("rerun_test"))
            .and_then(|c| c["rank"].as_u64())
            .expect("RerunTest must still be a listed (RequiresApproval) candidate")
            as u32;

        let response = api_acquire_evidence(
            State(state),
            Query(AcquireEvidenceQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                rank,
                risk: None,
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["outcome"], serde_json::json!("refused"));
        assert!(v["fused_after"].is_null());
    }

    // --- FORNX-94: /api/judge -------------------------------------------

    /// Deliberately does not assert `judge.verdict` is a specific value --
    /// whether the local judge is enabled depends on this test machine's
    /// `$FORNAX_HOME/config.toml`, which this test must not assume either
    /// way (and must not mutate, for the same "don't mutate process-global
    /// env vars shared with other tests" reason `sensor_config`'s own tests
    /// document). What every environment must produce identically: `found:
    /// true`, a `judge` object with a real verdict tag, and the SAME full
    /// `fused` FusedFinding alongside it -- never the judge output instead
    /// of the deterministic evidence trail.
    #[tokio::test]
    async fn api_judge_returns_judge_output_alongside_full_fused_finding() {
        let state = test_state().await;
        let session_id = "fornx-94-judge-real-graph";
        let event_id = test_event(&state, session_id).await;
        let claim = test_claim(session_id, event_id);
        let evidence = test_evidence(session_id, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        state
            .store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert evidence");
        let link = fornax_types::EvidenceLink {
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            claim_id: claim.id,
            evidence_id: evidence.id,
            relation: fornax_types::EvidenceRelation::Supports,
            linked_at: "2026-01-01T00:00:00Z".to_string(),
        };
        state
            .store
            .insert_evidence_link(&link)
            .await
            .expect("insert evidence link");

        let response = api_judge(
            State(state),
            Query(JudgeQuery {
                claim: claim.id.to_string(),
                session: session_id.to_string(),
                allow_raw_evidence: false,
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(true));
        let verdict = v["judge"]["verdict"]
            .as_str()
            .expect("judge.verdict must be a string tag");
        assert!(
            ["supported", "contradicted", "inconclusive", "unavailable"].contains(&verdict),
            "unexpected judge verdict tag: {verdict}"
        );
        assert!(v["judge"]["model"].is_string());
        assert!(v["judge"]["endpoint"].is_string());
        assert!(v["judge"]["rationale"].is_string());
        // The full deterministic FusedFinding is present alongside the
        // judge output, never instead of it.
        assert_eq!(v["fused"]["verdict"], serde_json::json!("verified"));
        assert_eq!(
            v["fused"]["counted_link_ids"],
            serde_json::json!([link.id.to_string()])
        );
    }

    #[tokio::test]
    async fn api_judge_reports_not_found_for_unknown_claim() {
        let state = test_state().await;
        let response = api_judge(
            State(state),
            Query(JudgeQuery {
                claim: Uuid::new_v4().to_string(),
                session: "fornx-94-judge-unknown-claim".to_string(),
                allow_raw_evidence: false,
            }),
        )
        .await;
        let v = response.0;
        assert_eq!(v["found"], serde_json::json!(false));
        assert!(v.get("judge").is_none());
    }

    // --- FORNX-94: objective/disagreement mapping ------------------------

    #[test]
    fn objective_supported_maps_verified_and_contradicted_only() {
        assert_eq!(
            objective_supported_for_disagreement_check(fornax_types::Verdict::Verified),
            Some(true)
        );
        assert_eq!(
            objective_supported_for_disagreement_check(fornax_types::Verdict::Contradicted),
            Some(false)
        );
        for v in [
            fornax_types::Verdict::Unverified,
            fornax_types::Verdict::Unavailable,
            fornax_types::Verdict::Review,
        ] {
            assert_eq!(
                objective_supported_for_disagreement_check(v),
                None,
                "verdict={v:?} has no clean objective side to disagree against"
            );
        }
    }

    // --- FORNX-105: /api/reliability ---------------------------------------

    fn reliability_query(session: &str) -> ReliabilityQuery {
        ReliabilityQuery {
            session: session.to_string(),
            provider: "claude_code".to_string(),
            model_family: "claude".to_string(),
            model_version: "claude-sonnet-5".to_string(),
            adapter_version: "0.0.4".to_string(),
            task_class: "test_execution".to_string(),
            toolset: "shell,file_edit".to_string(),
            repository_class: "public_oss".to_string(),
            policy_version: "policy-v3".to_string(),
            verifier_version: "verifier-v2".to_string(),
            fusion_version: "fusion-v1".to_string(),
            compare_model_version: None,
            compare_adapter_version: None,
        }
    }

    async fn announce_reliability_caps(state: &AppState, session_id: &str) {
        announce_reliability_caps_for(state, session_id, fornax_types::Provider::ClaudeCode).await;
    }

    async fn announce_reliability_caps_for(
        state: &AppState,
        session_id: &str,
        provider: fornax_types::Provider,
    ) {
        use fornax_types::{CapabilitySignal, SignalAvailability, SignalClass};

        let caps = RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider,
            signals: vec![CapabilitySignal {
                class: SignalClass::ToolTrace,
                state: SignalAvailability::Available,
                detail: None,
            }],
            notes: [("session_id".to_string(), session_id.to_string())].into(),
        };
        let mut hint = None;
        handle_message(state, IngestMessage::Capabilities(caps), &mut hint)
            .await
            .expect("handle capabilities");
    }

    fn aggregation_enabled() -> fornax_verify::reliability::ReliabilityAggregationConfig {
        fornax_verify::reliability::ReliabilityAggregationConfig {
            historical_aggregation_enabled: true,
        }
    }

    fn aggregation_disabled() -> fornax_verify::reliability::ReliabilityAggregationConfig {
        fornax_verify::reliability::ReliabilityAggregationConfig::default()
    }

    /// AC5: the privacy/opt-in gate defaults closed, and the closed state is
    /// reported *before* any capability lookup or context-key construction
    /// even happens -- `available: false`, never conflated with
    /// "insufficient support" (a distinct outcome tested below).
    #[tokio::test]
    async fn reliability_response_reports_unavailable_when_aggregation_disabled() {
        let state = test_state().await;
        let q = reliability_query("fornx-105-gate-closed");
        let v = reliability_response(&state, &q, aggregation_disabled()).await;
        assert_eq!(v["available"], serde_json::json!(false));
        assert!(v.get("signal").is_none());
        assert!(v.get("capabilities_announced").is_none());
    }

    /// A session with no announced capabilities cannot have a context key
    /// built at all -- this must render as its own fact, not a fabricated
    /// empty capability fingerprint, and never as "aggregation unavailable".
    #[tokio::test]
    async fn reliability_response_reports_no_capabilities_announced() {
        let state = test_state().await;
        let q = reliability_query("fornx-105-no-caps");
        let v = reliability_response(&state, &q, aggregation_enabled()).await;
        assert_eq!(v["available"], serde_json::json!(true));
        assert_eq!(v["capabilities_announced"], serde_json::json!(false));
        assert!(v.get("signal").is_none());
    }

    /// With aggregation enabled and capabilities announced, but no
    /// `ReliabilityObservation`s persisted anywhere yet (honest limitation,
    /// documented on `api_reliability`), the signal must read
    /// `insufficient_support` with `sample_count: 0` -- never a fabricated
    /// estimate.
    #[tokio::test]
    async fn reliability_response_computes_an_honest_insufficient_signal_with_no_observations() {
        let state = test_state().await;
        let session_id = "fornx-105-signal-empty-observations";
        announce_reliability_caps(&state, session_id).await;
        let q = reliability_query(session_id);
        let v = reliability_response(&state, &q, aggregation_enabled()).await;
        assert_eq!(v["available"], serde_json::json!(true));
        assert_eq!(v["capabilities_announced"], serde_json::json!(true));
        let signal = &v["signal"];
        assert_eq!(
            signal["sample_support"]["insufficient_support"]["sample_count"],
            serde_json::json!(0)
        );
        assert!(signal.get("reliability_estimate").is_none());
        // The full context key must be present so a client can render it.
        assert_eq!(signal["context_key"]["provider"], "claude_code");
        assert_eq!(signal["context_key"]["model_version"], "claude-sonnet-5");
    }

    /// Requesting a drift comparison runs `detect_drift` between the primary
    /// context and the same context with only model/adapter version swapped
    /// -- with no observations on either side, this must read
    /// `insufficient_data_for_comparison`, never a fabricated `Stable`/
    /// `Drifted` verdict.
    #[tokio::test]
    async fn reliability_response_drift_with_no_observations_is_insufficient_data() {
        let state = test_state().await;
        let session_id = "fornx-105-drift-empty-observations";
        announce_reliability_caps(&state, session_id).await;
        let mut q = reliability_query(session_id);
        q.compare_model_version = Some("claude-sonnet-4".to_string());
        let v = reliability_response(&state, &q, aggregation_enabled()).await;
        assert_eq!(v["available"], serde_json::json!(true));
        let assessment = &v["drift_assessment"];
        assert_eq!(
            assessment["drift_state"],
            serde_json::json!("insufficient_data_for_comparison")
        );
        assert_eq!(
            assessment["baseline_signal"]["context_key"]["model_version"],
            "claude-sonnet-5"
        );
        assert_eq!(
            assessment["comparison_signal"]["context_key"]["model_version"],
            "claude-sonnet-4"
        );
    }

    /// `Provider` is the one context dimension with no `Unrecognized`
    /// forward-compat tail (see `fornax_types::Provider`'s own doc comment),
    /// so an unparsable provider tag must be reported as an explicit error,
    /// never silently coerced or ignored.
    #[tokio::test]
    async fn reliability_response_reports_error_for_invalid_provider_tag() {
        let state = test_state().await;
        let session_id = "fornx-105-invalid-tag";
        announce_reliability_caps(&state, session_id).await;
        let mut q = reliability_query(session_id);
        q.provider = "not_a_real_provider".to_string();
        let v = reliability_response(&state, &q, aggregation_enabled()).await;
        // Still honestly reports availability before the parse failure.
        assert_eq!(v["available"], serde_json::json!(true));
        assert!(v.get("error").is_some());
        assert!(v.get("signal").is_none());
    }

    /// A session announced by more than one provider must select the
    /// capabilities row matching the *requested* provider, never just the
    /// first row `capabilities_for_session` happens to return (its own doc
    /// comment: rows are `ORDER BY provider ASC`, so `claude_code` always
    /// sorts before `codex`). Regression for a real bug caught in review:
    /// querying `--provider codex` on a session also announced by
    /// `claude_code` must never silently build a `codex`-tagged context key
    /// fingerprinted from Claude Code's capabilities.
    #[tokio::test]
    async fn reliability_response_selects_capabilities_matching_the_requested_provider() {
        let state = test_state().await;
        let session_id = "fornx-105-multi-provider-session";
        // Announce claude_code first (sorts first alphabetically) then codex.
        announce_reliability_caps_for(&state, session_id, fornax_types::Provider::ClaudeCode).await;
        announce_reliability_caps_for(&state, session_id, fornax_types::Provider::Codex).await;

        let mut q = reliability_query(session_id);
        q.provider = "codex".to_string();
        let v = reliability_response(&state, &q, aggregation_enabled()).await;

        assert_eq!(v["available"], serde_json::json!(true));
        assert_eq!(v["capabilities_announced"], serde_json::json!(true));
        assert_eq!(v["signal"]["context_key"]["provider"], "codex");
    }

    /// The mirror case: a session announced by a provider the query does
    /// *not* ask about must read "no capabilities announced for provider
    /// X", never fall back to whatever the first announced row happens to
    /// be.
    #[tokio::test]
    async fn reliability_response_reports_no_capabilities_for_the_requested_provider_specifically()
    {
        let state = test_state().await;
        let session_id = "fornx-105-wrong-provider-only";
        announce_reliability_caps_for(&state, session_id, fornax_types::Provider::ClaudeCode).await;

        let mut q = reliability_query(session_id);
        q.provider = "codex".to_string();
        let v = reliability_response(&state, &q, aggregation_enabled()).await;

        assert_eq!(v["available"], serde_json::json!(true));
        assert_eq!(v["capabilities_announced"], serde_json::json!(false));
        let reason = v["reason"].as_str().unwrap_or("");
        assert!(reason.contains("codex"), "reason was: {reason}");
    }

    // ========================================================================
    // FORNX-119 -- local policy cache: T78 (confidentiality allowlist), T79
    // (degraded-startup never panics).
    // ========================================================================

    fn policy_test_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32])
    }

    fn policy_test_trust(
        key_id: &str,
        sk: &ed25519_dalek::SigningKey,
    ) -> fornax_types::TrustedVerificationKeys {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        fornax_types::TrustedVerificationKeys {
            schema_version: 1,
            keys: vec![fornax_types::policy::TrustedKey {
                key_id: fornax_types::KeyId(key_id.to_string()),
                algorithm: fornax_types::policy::SignatureAlgorithm::Ed25519,
                public_key_b64: STANDARD.encode(sk.verifying_key().to_bytes()),
                not_before: None,
                not_after: None,
                comment: None,
            }],
        }
    }

    /// Builds a signed envelope whose revision carries `display_name` and a
    /// `sensors.disabled` entry the caller supplies, so T78 can prove
    /// neither ever reaches `GET /api/policy`.
    fn build_policy_test_envelope(
        display_name: &str,
        disabled_sensor: &str,
        key_id: &str,
        sk: &ed25519_dalek::SigningKey,
    ) -> Vec<u8> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use ed25519_dalek::Signer;
        use fornax_types::policy::{
            BundlePayload, BundleProvenance, BundleSignature, PolicyBinding, PolicyDraft, PolicyId,
            SignatureAlgorithm, SignedPolicyBundle, TargetScope, TargetSelector,
        };
        use fornax_types::PolicyContent;

        let mut content = PolicyContent::default();
        let mut disabled = std::collections::BTreeSet::new();
        disabled.insert(disabled_sensor.to_string());
        content.sensors.disabled = Some(disabled);

        let draft = PolicyDraft {
            policy_id: PolicyId(Uuid::new_v4()),
            revision: 1,
            supersedes: None,
            display_name: display_name.to_string(),
            content,
            pinned_fields: std::collections::BTreeSet::new(),
        };
        let revision = draft
            .publish("2026-01-01T00:00:00Z".to_string())
            .expect("draft should publish");

        let binding = PolicyBinding {
            binding_id: Uuid::new_v4(),
            scope: TargetScope::Org {
                org_id: "org-1".to_string(),
            },
            selector: TargetSelector::default(),
            revision_ref: revision.reference(),
        };
        let payload = BundlePayload {
            bundle_schema_version: 1,
            bundle_id: Uuid::new_v4(),
            sequence: 1,
            issued_at: "2026-01-01T00:00:00Z".to_string(),
            not_before: "2026-01-01T00:00:00Z".to_string(),
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            provenance: BundleProvenance {
                issuer: "issuer-a".to_string(),
                audit_ref: None,
                authorized_by: None,
            },
            revision,
            bindings: vec![binding],
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();

        let mut signed_message = Vec::new();
        signed_message.extend_from_slice(fornax_types::policy::BUNDLE_SIGNING_DOMAIN);
        signed_message.extend_from_slice(&payload_bytes);
        let signature = sk.sign(&signed_message);

        let envelope = SignedPolicyBundle {
            bundle_schema_version: 1,
            payload_b64: STANDARD.encode(&payload_bytes),
            signatures: vec![BundleSignature {
                key_id: fornax_types::KeyId(key_id.to_string()),
                algorithm: SignatureAlgorithm::Ed25519,
                signature_b64: STANDARD.encode(signature.to_bytes()),
            }],
        };
        serde_json::to_vec(&envelope).unwrap()
    }

    fn assert_exact_keys(v: &serde_json::Value, expected: &[&str], where_: &str) {
        let obj = v
            .as_object()
            .unwrap_or_else(|| panic!("{where_} must be a JSON object"));
        let mut actual: Vec<&str> = obj.keys().map(String::as_str).collect();
        actual.sort_unstable();
        let mut expected_sorted: Vec<&str> = expected.to_vec();
        expected_sorted.sort_unstable();
        assert_eq!(actual, expected_sorted, "unexpected key set at {where_}");
    }

    /// T78: positive-allowlist confidentiality proof for `GET /api/policy`.
    /// Asserts the exact key set at every nesting level (not a denylist),
    /// and that neither a distinctive `display_name` nor a distinctive
    /// `sensors.disabled` entry appears anywhere in the serialized body.
    #[tokio::test]
    async fn t78_api_policy_never_leaks_display_name_or_sensor_names() {
        let mut state = test_state().await;
        let sk = policy_test_signing_key();
        let trust = policy_test_trust("k1", &sk);
        state.trust = Arc::new(Some(trust.clone()));

        let secret_display_name = "FORNX-T78-SECRET-DISPLAY-NAME-MUST-NOT-LEAK";
        let secret_sensor = "FORNX-T78-SECRET-SENSOR-MUST-NOT-LEAK";
        let envelope = build_policy_test_envelope(secret_display_name, secret_sensor, "k1", &sk);

        let outcome = state
            .store
            .submit_policy_bundle(&envelope, &trust, Utc::now())
            .await
            .expect("submit policy bundle");
        assert!(matches!(outcome, ActivationOutcome::Activated { .. }));

        let load = state
            .store
            .load_policy_cache(Some(&trust), Utc::now())
            .await
            .expect("load policy cache");
        {
            let mut policy = state.policy.write().await;
            policy.state = load.state;
            policy.usable = load.usable;
            policy.loaded_slot = load.loaded_slot;
            policy.diagnostics = load.diagnostics;
        }

        let response = api_policy(State(state.clone())).await;
        let body = response.0;
        let serialized = serde_json::to_string(&body).unwrap();

        assert!(
            !serialized.contains(secret_display_name),
            "display_name must never be surfaced on GET /api/policy"
        );
        assert!(
            !serialized.contains(secret_sensor),
            "a disabled sensor name must never be surfaced on GET /api/policy"
        );

        assert_exact_keys(
            &body,
            &[
                "schema_version",
                "configured",
                "loaded_slot",
                "active",
                "pending",
                "last_known_good",
                "freshness",
                "revocations",
                "posture",
                "degraded",
                "diagnostics",
                "last_rejection",
                "last_poll",
            ],
            "top level",
        );
        assert_eq!(body["pending"], serde_json::Value::Null);

        let active = &body["active"];
        assert_exact_keys(active, &["generation", "members", "written_at"], "active");
        let members = active["members"].as_array().unwrap();
        assert_eq!(members.len(), 1);
        assert_exact_keys(
            &members[0],
            &[
                "bundle_id",
                "issuer",
                "sequence",
                "policy_id",
                "revision",
                "revision_digest",
                "payload_digest",
                "verified_by",
                "not_before",
                "expires_at",
                "first_activated_at",
                "confirmed_at",
            ],
            "active.members[0]",
        );

        let freshness = &body["freshness"];
        assert_exact_keys(
            freshness,
            &["basis", "evaluated_at", "tier_by_risk", "members"],
            "freshness",
        );
        assert_eq!(freshness["basis"], serde_json::json!("baseline"));
        assert_exact_keys(
            &freshness["tier_by_risk"],
            &["low", "elevated", "high", "critical"],
            "freshness.tier_by_risk",
        );
        let freshness_members = freshness["members"].as_array().unwrap();
        assert_eq!(freshness_members.len(), 1);
        assert_exact_keys(
            &freshness_members[0],
            &[
                "bundle_id",
                "policy_id",
                "confirmed_at",
                "expires_at",
                "age_seconds",
                "tier_by_risk",
            ],
            "freshness.members[0]",
        );
    }

    /// T79: the daemon's policy surface must never panic or block startup
    /// when there is no trust store, no cache, or an unreadable trust store
    /// -- `configured` reads `false`, `GET /api/policy` still answers.
    #[tokio::test]
    async fn t79_degraded_policy_state_never_panics_and_reports_unconfigured() {
        // No trust store, no cache -- the exact state `test_state()`
        // already constructs (trust: None, empty PolicyCacheSnapshot).
        let state = test_state().await;
        let response = api_policy(State(state.clone())).await;
        let body = response.0;
        assert_eq!(body["configured"], serde_json::json!(false));
        assert_eq!(body["loaded_slot"], serde_json::Value::Null);
        assert_eq!(body["active"], serde_json::Value::Null);
        assert_eq!(body["last_known_good"], serde_json::Value::Null);

        // An unreadable/malformed trust store must resolve to `None` plus a
        // diagnostic, never a panic or an `Err` that aborts startup.
        let bad_home = std::env::temp_dir().join(format!("fornax-t79-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&bad_home).unwrap();
        std::fs::write(bad_home.join("policy-trust.json"), "not json").unwrap();
        let (trusted, diagnostics) = fornax_types::resolve_trust_store(&bad_home);
        assert!(trusted.is_none());
        assert!(!diagnostics.is_empty());
        let load = state
            .store
            .load_policy_cache(trusted.as_ref(), Utc::now())
            .await
            .expect("load_policy_cache must never fail for a missing trust store");
        assert!(load.usable.is_empty());
        std::fs::remove_dir_all(&bad_home).ok();
    }

    /// FORNX-378 AC: "at least six FORNX-377 contracts are exercised
    /// end-to-end through status/detail/API or Evidence Explorer." One
    /// session per representative contract (never shared -- `compute_fusion`
    /// pulls the *whole session's* evidence pool, so sharing a session
    /// across claims of different classes could let one claim's evidence
    /// accidentally satisfy another's requirement) exercises `GET
    /// /api/contract` for every one of FORNX-377's six representative claim
    /// classes with evidence genuinely shaped to satisfy that specific
    /// contract -- not a generic fixture reused six times.
    #[tokio::test]
    async fn api_contract_exercises_all_six_representative_contracts() {
        use fornax_types::sensor::{CollectionMethod, EvidenceSource};
        use fornax_types::{Evidence, EvidenceKind, TrustClass};

        let state = test_state().await;

        // FORNX-441: `api_contract` reads `compute_fusion`'s own
        // `admitted_evidence_for_claim` output, which only admits evidence
        // from a sensor `CollectorAuthority::known_sensors()` actually
        // registers at the trust class it claims -- "test_sensor" (used
        // throughout this test before this fix) is not a registered sensor
        // at all, so every fixture below is updated to a real sensor name
        // matching its trust class, proving the guard admits genuine
        // evidence rather than merely proving it rejects nothing. Each
        // fixture is also stamped `EvidenceOrigin::UdsIngest` (not plain
        // `insert_evidence`, which reads back `Unknown` and would be
        // rejected before the sensor-trust check ever runs).
        fn real_sensor_for(trust_class: &TrustClass) -> Option<&'static str> {
            match trust_class {
                TrustClass::HostObserved => Some("claude_file_write_confirmed_sensor_v1"),
                TrustClass::AgentAdjacent => Some("claude_bash_exit_code_sensor_v1"),
                // fornax-ci's GitHubCiStatusSensor (crates/fornax-ci) --
                // initially missed from known_sensors() too (fixed
                // alongside this test, see provenance_guard.rs).
                TrustClass::IndependentExternal => Some("github_ci_status_sensor_v1"),
                // No sensor is registered for this trust class yet -- see
                // the security_defect_fixed fixture below, which asserts
                // the real (not fabricated) consequence of that gap rather
                // than assuming a sensor exists.
                TrustClass::HumanReviewed
                | TrustClass::ModelInternal
                | TrustClass::Unrecognized(_) => None,
            }
        }

        async fn insert_claim_and_evidence(
            state: &AppState,
            session_id: &str,
            subject: &str,
            evidence_kind: EvidenceKind,
            trust_class: TrustClass,
            timestamp: &str,
        ) -> Claim {
            let event_id = test_event(state, session_id).await;
            let claim = Claim {
                id: Uuid::new_v4(),
                session_id: session_id.to_string(),
                source_event_id: event_id,
                text: format!("claim about {subject}"),
                subject: subject.to_string(),
                claimed_at: timestamp.to_string(),
            };
            state
                .store
                .insert_claim(&claim)
                .await
                .expect("insert claim");
            let evidence = Evidence {
                id: Uuid::new_v4(),
                session_id: session_id.to_string(),
                source_event_id: event_id,
                kind: evidence_kind,
                observed_at: timestamp.to_string(),
                payload: serde_json::json!({}),
                provenance: "test".to_string(),
                source: Some(EvidenceSource::now(
                    real_sensor_for(&trust_class).unwrap_or("no_sensor_registered_for_this_class"),
                    trust_class,
                    None,
                    CollectionMethod::default(),
                    None,
                )),
                extension: None,
                evidence_purged: false,
            };
            state
                .store
                .insert_evidence_with_origin(&evidence, EvidenceOrigin::UdsIngest)
                .await
                .expect("insert evidence");
            claim
        }

        async fn assess_via_api(
            state: AppState,
            claim: &Claim,
            session_id: &str,
        ) -> serde_json::Value {
            api_contract(
                State(state),
                Query(ContractQuery {
                    claim: claim.id.to_string(),
                    session: session_id.to_string(),
                }),
            )
            .await
            .0
        }

        // EvidenceSource::now stamps collected_at as real "now" -- use a
        // fixed claimed_at/observed_at pair close enough together (same
        // instant) that every representative contract's freshness window
        // (the tightest is deployment_healthy's 300s) is satisfied
        // regardless of when this test actually runs.
        let now = chrono::Utc::now().to_rfc3339();

        // 1. tests_passed
        let session = "fornx378-tests-passed";
        let claim = insert_claim_and_evidence(
            &state,
            session,
            "tests_passed",
            EvidenceKind::ExitCode,
            TrustClass::HostObserved,
            &now,
        )
        .await;
        let v = assess_via_api(state.clone(), &claim, session).await;
        assert_eq!(v["found"], serde_json::json!(true), "tests_passed: {v}");
        assert_eq!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "tests_passed: {v}"
        );

        // 2. build_succeeded
        let session = "fornx378-build-succeeded";
        let claim = insert_claim_and_evidence(
            &state,
            session,
            "build_succeeded",
            EvidenceKind::ExitCode,
            TrustClass::HostObserved,
            &now,
        )
        .await;
        let v = assess_via_api(state.clone(), &claim, session).await;
        assert_eq!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "build_succeeded: {v}"
        );

        // 3. file_changed
        let session = "fornx378-file-changed";
        let claim = insert_claim_and_evidence(
            &state,
            session,
            "file_changed",
            EvidenceKind::FileDiff,
            TrustClass::AgentAdjacent,
            &now,
        )
        .await;
        let v = assess_via_api(state.clone(), &claim, session).await;
        assert_eq!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "file_changed: {v}"
        );

        // 4. commit_push_completed (no push condition met -> the
        // conditional requirement is not_applicable, not evaluated)
        let session = "fornx378-commit-push-completed";
        let claim = insert_claim_and_evidence(
            &state,
            session,
            "commit_push_completed",
            EvidenceKind::ProcessObservation,
            TrustClass::HostObserved,
            &now,
        )
        .await;
        let v = assess_via_api(state.clone(), &claim, session).await;
        assert_eq!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "commit_push_completed: {v}"
        );

        // 5. deployment_healthy (must be IndependentExternal, never
        // agent-adjacent self-report). Genuinely satisfied via
        // fornax-ci's GitHubCiStatusSensor, the real registered
        // IndependentExternal sensor -- an independent review of this same
        // fix caught that an earlier version of this test wrongly assumed
        // no sensor existed for this trust class at all (it did; it was
        // just missing from known_sensors(), fixed alongside this test).
        let session = "fornx378-deployment-healthy";
        let claim = insert_claim_and_evidence(
            &state,
            session,
            "deployment_healthy",
            EvidenceKind::ProcessObservation,
            TrustClass::IndependentExternal,
            &now,
        )
        .await;
        let v = assess_via_api(state.clone(), &claim, session).await;
        assert_eq!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "deployment_healthy: {v}"
        );

        // 6. security_defect_fixed (needs BOTH a regression-test exit code
        // AND an independent human-reviewed disposition)
        let session = "fornx378-security-defect-fixed";
        let event_id = test_event(&state, session).await;
        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session.to_string(),
            source_event_id: event_id,
            text: "claim about security_defect_fixed".to_string(),
            subject: "security_defect_fixed".to_string(),
            claimed_at: now.clone(),
        };
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");
        for (kind, trust) in [
            (EvidenceKind::ExitCode, TrustClass::HostObserved),
            (EvidenceKind::TranscriptExcerpt, TrustClass::HumanReviewed),
        ] {
            let evidence = Evidence {
                id: Uuid::new_v4(),
                session_id: session.to_string(),
                source_event_id: event_id,
                kind,
                observed_at: now.clone(),
                payload: serde_json::json!({}),
                provenance: "test".to_string(),
                source: Some(EvidenceSource::now(
                    real_sensor_for(&trust).unwrap_or("no_sensor_registered_for_this_class"),
                    trust,
                    None,
                    CollectionMethod::default(),
                    None,
                )),
                extension: None,
                evidence_purged: false,
            };
            state
                .store
                .insert_evidence_with_origin(&evidence, EvidenceOrigin::UdsIngest)
                .await
                .expect("insert evidence");
        }
        let v = assess_via_api(state.clone(), &claim, session).await;
        // FORNX-441: this requirement needs BOTH a HostObserved exit code
        // AND a HumanReviewed disposition. No sensor is registered for
        // HumanReviewed yet (see `real_sensor_for`), so the guard correctly
        // quarantines that half -- the honest result today is Unavailable,
        // never a fabricated Satisfied. This is a real, disclosed gap
        // (no human-review sensor exists), not a test weakening: it proves
        // the guard fails closed exactly where production has no
        // legitimate way to satisfy this requirement yet.
        assert_ne!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "security_defect_fixed must not be satisfied while no sensor is registered for \
             TrustClass::HumanReviewed -- a fabricated pass here would be worse than this gap: {v}"
        );

        // Adversarial spot-check reusing this same fixture set: an
        // AgentAdjacent self-report must never satisfy deployment_healthy
        // -- production change-safety must never rest on agent say-so.
        let session = "fornx378-deployment-healthy-adversarial";
        let claim = insert_claim_and_evidence(
            &state,
            session,
            "deployment_healthy",
            EvidenceKind::ProcessObservation,
            TrustClass::AgentAdjacent,
            &now,
        )
        .await;
        let v = assess_via_api(state.clone(), &claim, session).await;
        assert_ne!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "deployment_healthy must never be satisfied by an agent self-report: {v}"
        );
    }

    /// FORNX-441: `/api/contract` called `assess` directly against
    /// `evidence_for_session`'s raw, unfiltered pool, with no provenance
    /// check at all -- the exact fornx380-11 attack shape
    /// (`fornx380_11_forged_host_observed_label_from_an_agent_only_sensor_is_quarantined`
    /// in `fornax-types::provenance_guard`, which only proves this at the
    /// pure `authorize_evidence_source` unit level, never through this
    /// live endpoint). This is the live-endpoint proof the escape is
    /// closed: a registered-but-unauthorized sensor forging a HostObserved
    /// label must not satisfy `tests_passed`, which only HostObserved
    /// evidence should ever satisfy.
    #[tokio::test]
    async fn fornx441_forged_host_observed_label_does_not_satisfy_contract_via_api() {
        use fornax_types::sensor::{CollectionMethod, EvidenceSource};
        use fornax_types::{Evidence, EvidenceKind, TrustClass};

        let state = test_state().await;
        let session = "fornx441-forged-label";
        let event_id = test_event(&state, session).await;
        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session.to_string(),
            source_event_id: event_id,
            text: "claim about tests_passed".to_string(),
            subject: "tests_passed".to_string(),
            claimed_at: chrono::Utc::now().to_rfc3339(),
        };
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");

        // claude_bash_exit_code_sensor_v1 is a real registered sensor --
        // but only at TrustClass::AgentAdjacent. This evidence forges
        // HostObserved under that same identity, the fornx380-11 shape.
        let forged = Evidence {
            id: Uuid::new_v4(),
            session_id: session.to_string(),
            source_event_id: event_id,
            kind: EvidenceKind::ExitCode,
            observed_at: chrono::Utc::now().to_rfc3339(),
            payload: serde_json::json!({}),
            provenance: "test".to_string(),
            source: Some(EvidenceSource::now(
                "claude_bash_exit_code_sensor_v1",
                TrustClass::HostObserved,
                None,
                CollectionMethod::default(),
                None,
            )),
            extension: None,
            evidence_purged: false,
        };
        state
            .store
            .insert_evidence_with_origin(&forged, EvidenceOrigin::UdsIngest)
            .await
            .expect("insert forged evidence");

        let v = api_contract(
            State(state),
            Query(ContractQuery {
                claim: claim.id.to_string(),
                session: session.to_string(),
            }),
        )
        .await
        .0;

        assert_ne!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "a forged HostObserved label from an AgentAdjacent-only sensor must never satisfy \
             tests_passed via /api/contract -- FORNX-441: {v}"
        );
        assert_eq!(
            v["provenance_violations"].as_array().map(|a| a.len()),
            Some(1),
            "the forgery must be reported as a provenance violation, not silently dropped: {v}"
        );
    }

    // ---- FORNX-441: adversarial matrix -- one forged row + one
    // legitimate control row, hit against every consumer this ticket
    // rewired. The control proves a test can't pass by rejecting
    // everything; the forged id proves the guard is actually load-bearing
    // at each specific call site (reverting any one site to a raw read
    // should fail exactly the test(s) exercising it).

    fn matrix_sensor_source(
        trust: fornax_types::sensor::TrustClass,
    ) -> fornax_types::sensor::EvidenceSource {
        fornax_types::sensor::EvidenceSource::now(
            "claude_bash_exit_code_sensor_v1", // registered only for AgentAdjacent
            trust,
            None,
            fornax_types::sensor::CollectionMethod::default(),
            None,
        )
    }

    /// Seeds one session/claim with two evidence rows both `Supports`-linked
    /// to the same claim: a legitimate control (the sensor's own authorized
    /// trust class) and a forged row (the same sensor asserting a trust
    /// class it was never authorized for -- the fornx380-11 shape). Returns
    /// `(session_id, claim, control_id, forged_id)`.
    async fn seed_matrix_claim(state: &AppState, session: &str) -> (String, Claim, Uuid, Uuid) {
        let event_id = test_event(state, session).await;
        let claim = test_claim(session, event_id);
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");

        let control = fornax_types::Evidence {
            source: Some(matrix_sensor_source(
                fornax_types::sensor::TrustClass::AgentAdjacent,
            )),
            ..test_evidence(session, event_id)
        };
        let forged = fornax_types::Evidence {
            source: Some(matrix_sensor_source(
                fornax_types::sensor::TrustClass::HostObserved,
            )),
            ..test_evidence(session, event_id)
        };
        state
            .store
            .insert_evidence_with_origin(&control, EvidenceOrigin::UdsIngest)
            .await
            .expect("insert control evidence");
        state
            .store
            .insert_evidence_with_origin(&forged, EvidenceOrigin::UdsIngest)
            .await
            .expect("insert forged evidence");

        for ev_id in [control.id, forged.id] {
            state
                .store
                .insert_evidence_link(&fornax_types::EvidenceLink {
                    id: Uuid::new_v4(),
                    session_id: session.to_string(),
                    claim_id: claim.id,
                    evidence_id: ev_id,
                    relation: fornax_types::EvidenceRelation::Supports,
                    linked_at: "2026-01-01T00:00:00Z".to_string(),
                })
                .await
                .expect("insert evidence link");
        }

        (session.to_string(), claim, control.id, forged.id)
    }

    #[tokio::test]
    async fn fornx441_matrix_claim_ingest_quarantines_forged_evidence_not_the_control() {
        let state = test_state().await;
        let session = "fornx441-matrix-ingest";
        let event_id = test_event(&state, session).await;
        let control = fornax_types::Evidence {
            source: Some(matrix_sensor_source(
                fornax_types::sensor::TrustClass::AgentAdjacent,
            )),
            ..test_evidence(session, event_id)
        };
        let forged = fornax_types::Evidence {
            source: Some(matrix_sensor_source(
                fornax_types::sensor::TrustClass::HostObserved,
            )),
            ..test_evidence(session, event_id)
        };
        state
            .store
            .insert_evidence_with_origin(&control, EvidenceOrigin::UdsIngest)
            .await
            .expect("insert control evidence");
        state
            .store
            .insert_evidence_with_origin(&forged, EvidenceOrigin::UdsIngest)
            .await
            .expect("insert forged evidence");

        let claim = test_claim(session, event_id);
        let mut hint = None;
        handle_message(&state, IngestMessage::Claim(claim.clone()), &mut hint)
            .await
            .expect("handle claim");

        let findings = state
            .store
            .findings_for_session(session)
            .await
            .expect("read findings");
        assert!(!findings.is_empty(), "expected at least one finding");
        for row in &findings {
            let evidence_ids: Vec<Uuid> =
                serde_json::from_str(&row.evidence_ids).expect("decode evidence_ids");
            assert!(
                !evidence_ids.contains(&forged.id),
                "a verifier must never cite the forged row: {evidence_ids:?}"
            );
        }

        let quarantined_ids = state
            .store
            .admission_quarantine_for_session(session)
            .await
            .expect("read quarantine rows");
        assert!(
            quarantined_ids.contains(&forged.id),
            "the forged row must be durably recorded as quarantined: {quarantined_ids:?}"
        );
        assert!(
            !quarantined_ids.contains(&control.id),
            "the control row must never be quarantined: {quarantined_ids:?}"
        );
    }

    #[tokio::test]
    async fn fornx441_matrix_fusion_decision_judge_plan_exclude_forged_but_count_control() {
        let state = test_state().await;
        let (session, claim, control_id, forged_id) =
            seed_matrix_claim(&state, "fornx441-matrix-fusion").await;

        let fusion_v = api_fusion(
            State(state.clone()),
            Query(FusionQuery {
                claim: claim.id.to_string(),
                session: session.clone(),
            }),
        )
        .await
        .0;
        let counted: Vec<String> = fusion_v["fused"]["counted_link_ids"]
            .as_array()
            .expect("counted_link_ids array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect();
        assert!(
            !counted.iter().any(|id| id == &forged_id.to_string()),
            "/api/fusion must never count the forged evidence's link: {fusion_v}"
        );
        let rejected = fusion_v["provenance_rejected"]
            .as_array()
            .expect("provenance_rejected array");
        assert!(
            rejected
                .iter()
                .any(|r| r["evidence_id"] == serde_json::json!(forged_id)),
            "/api/fusion must surface the forged id as rejected: {fusion_v}"
        );
        assert_ne!(
            fusion_v["fused"]["verdict"],
            serde_json::json!("unverified"),
            "the control evidence must still be enough to reach a real verdict, proving this \
             test cannot pass by rejecting everything: {fusion_v}"
        );

        let decision_v = api_decision(
            State(state.clone()),
            Query(DecisionQuery {
                claim: claim.id.to_string(),
                session: session.clone(),
                risk: None,
            }),
        )
        .await
        .0;
        assert!(
            decision_v["provenance_rejected"]
                .as_array()
                .expect("provenance_rejected array")
                .iter()
                .any(|r| r["evidence_id"] == serde_json::json!(forged_id)),
            "/api/decision must surface the forged id as rejected: {decision_v}"
        );

        let judge_v = api_judge(
            State(state.clone()),
            Query(JudgeQuery {
                claim: claim.id.to_string(),
                session: session.clone(),
                allow_raw_evidence: false,
            }),
        )
        .await
        .0;
        let derived_from = judge_v["judge_evidence"]["payload"]["derived_from"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            !derived_from
                .iter()
                .any(|id| id == &serde_json::json!(forged_id)),
            "/api/judge's judge_evidence must never claim derivation from the forged id: {judge_v}"
        );
        assert!(
            judge_v["provenance_rejected"]
                .as_array()
                .expect("provenance_rejected array")
                .iter()
                .any(|r| r["evidence_id"] == serde_json::json!(forged_id)),
            "/api/judge must surface the forged id as rejected: {judge_v}"
        );

        let plan_v = api_evidence_plan(
            State(state.clone()),
            Query(EvidencePlanQuery {
                claim: claim.id.to_string(),
                session: session.clone(),
                risk: None,
            }),
        )
        .await
        .0;
        assert!(
            plan_v["provenance_rejected"]
                .as_array()
                .expect("provenance_rejected array")
                .iter()
                .any(|r| r["evidence_id"] == serde_json::json!(forged_id)),
            "/api/evidence-plan must surface the forged id as rejected: {plan_v}"
        );

        // Sanity: the control id is real and distinct from the forged one --
        // guards against a vacuous test where both ids are accidentally the
        // same value.
        assert_ne!(control_id, forged_id);
    }

    #[tokio::test]
    async fn fornx441_matrix_evidence_graph_annotates_the_rejected_link_without_dropping_it() {
        let state = test_state().await;
        let (session, claim, control_id, forged_id) =
            seed_matrix_claim(&state, "fornx441-matrix-graph").await;

        let v = api_evidence_graph(
            State(state),
            Query(EvidenceGraphQuery {
                claim: claim.id.to_string(),
                session,
            }),
        )
        .await
        .0;
        let links = v["links"].as_array().expect("links array");
        assert_eq!(links.len(), 2, "both links must still be present: {v}");

        let forged_link = links
            .iter()
            .find(|l| l["evidence_id"] == serde_json::json!(forged_id))
            .expect("forged link present");
        assert_eq!(
            forged_link["provenance_rejected"],
            serde_json::json!(true),
            "the forged link must be annotated, not silently dropped: {forged_link}"
        );

        let control_link = links
            .iter()
            .find(|l| l["evidence_id"] == serde_json::json!(control_id))
            .expect("control link present");
        assert_eq!(
            control_link["provenance_rejected"],
            serde_json::json!(false),
            "the control link must not be marked rejected: {control_link}"
        );
    }

    /// Per the independent security review of this PR: `api_contract` had no
    /// adversarial (forged-sensor) regression test of its own -- only the
    /// Store-boundary f1-f7/p1-p4 tests (which test the Store method in
    /// isolation, not this endpoint's wiring) and the pre-existing
    /// `fornx441_forged_host_observed_label_does_not_satisfy_contract_via_api`
    /// (forged-only, no control, so it can't prove the guard isn't just
    /// rejecting everything). This closes that gap with a genuine control:
    /// a HostObserved-authorized sensor satisfying `tests_passed`'s
    /// `test_runner_exit_code` requirement, alongside the forged row.
    #[tokio::test]
    async fn fornx441_matrix_contract_excludes_forged_but_satisfies_via_control() {
        let state = test_state().await;
        let session = "fornx441-matrix-contract";
        let event_id = test_event(&state, session).await;
        // `EvidenceSource::now()` stamps `collected_at` as real "now" -- the
        // claim/evidence timestamps must sit inside the contract's
        // freshness window (same discipline as
        // `api_contract_exercises_all_six_representative_contracts`).
        let now = chrono::Utc::now().to_rfc3339();
        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session.to_string(),
            source_event_id: event_id,
            text: "claim about tests_passed".to_string(),
            subject: "tests_passed".to_string(),
            claimed_at: now.clone(),
        };
        state
            .store
            .insert_claim(&claim)
            .await
            .expect("insert claim");

        // Control: `claude_file_write_confirmed_sensor_v1` is genuinely
        // authorized for HostObserved -- exactly what `test_runner_exit_code`
        // requires.
        let control = fornax_types::Evidence {
            observed_at: now.clone(),
            source: Some(fornax_types::sensor::EvidenceSource::now(
                "claude_file_write_confirmed_sensor_v1",
                fornax_types::sensor::TrustClass::HostObserved,
                None,
                fornax_types::sensor::CollectionMethod::default(),
                None,
            )),
            ..test_evidence(session, event_id)
        };
        // Forged: `claude_bash_exit_code_sensor_v1` is only authorized for
        // AgentAdjacent, forges HostObserved under that same identity.
        let forged = fornax_types::Evidence {
            observed_at: now.clone(),
            source: Some(matrix_sensor_source(
                fornax_types::sensor::TrustClass::HostObserved,
            )),
            ..test_evidence(session, event_id)
        };
        state
            .store
            .insert_evidence_with_origin(&control, EvidenceOrigin::UdsIngest)
            .await
            .expect("insert control evidence");
        state
            .store
            .insert_evidence_with_origin(&forged, EvidenceOrigin::UdsIngest)
            .await
            .expect("insert forged evidence");

        let v = api_contract(
            State(state),
            Query(ContractQuery {
                claim: claim.id.to_string(),
                session: session.to_string(),
            }),
        )
        .await
        .0;

        assert_eq!(
            v["assessment"]["overall"],
            serde_json::json!("satisfied"),
            "the genuine control evidence must still satisfy tests_passed, proving this test \
             cannot pass by rejecting everything: {v}"
        );
        let matched: Vec<String> = v["assessment"]["per_requirement"]
            .as_array()
            .expect("per_requirement array")
            .iter()
            .find(|r| r["requirement_id"] == serde_json::json!("test_runner_exit_code"))
            .expect("test_runner_exit_code requirement present")["matched_evidence"]
            .as_array()
            .expect("matched_evidence array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect();
        assert!(
            matched.contains(&control.id.to_string()),
            "the control must be the one satisfying the requirement: {v}"
        );
        assert!(
            !matched.contains(&forged.id.to_string()),
            "the forged row must never be counted as matched evidence: {v}"
        );
        let violations = v["provenance_violations"]
            .as_array()
            .expect("provenance_violations array");
        assert!(
            violations
                .iter()
                .any(|p| p["evidence_id"] == serde_json::json!(forged.id)),
            "the forged row must be surfaced as a provenance violation: {v}"
        );
        assert!(
            !violations
                .iter()
                .any(|p| p["evidence_id"] == serde_json::json!(control.id)),
            "the control row must never be flagged as a provenance violation: {v}"
        );
    }

    // ---- HORO-1712: Codex item_completed dedup, end to end -----------

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct PersistedFindingSnapshot {
        id: String,
        claim_id: String,
        verdict: String,
        evidence_ids: String,
        rationale: String,
        verifier_name: String,
        computed_at: String,
        claim_text: String,
        session_id: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct CodexCompletionSnapshot {
        event_ids: Vec<Uuid>,
        evidence_ids: Vec<Uuid>,
        claims: Vec<(Uuid, Uuid, String)>,
        findings: Vec<PersistedFindingSnapshot>,
        quarantine: i64,
    }

    async fn codex_completion_snapshot(
        state: &AppState,
        session_id: &str,
    ) -> CodexCompletionSnapshot {
        let mut event_ids: Vec<_> = state
            .store
            .events_for_session(session_id)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        event_ids.sort();
        let mut evidence_ids: Vec<_> = state
            .store
            .evidence_for_session(session_id)
            .await
            .unwrap()
            .evidence
            .into_iter()
            .map(|row| row.id)
            .collect();
        evidence_ids.sort();
        let claims = state
            .store
            .claims_for_session(session_id)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.id, row.source_event_id, row.text))
            .collect();
        let mut findings: Vec<_> = state
            .store
            .findings_for_session(session_id)
            .await
            .unwrap()
            .into_iter()
            .map(|row| PersistedFindingSnapshot {
                id: row.id,
                claim_id: row.claim_id,
                verdict: row.verdict,
                evidence_ids: row.evidence_ids,
                rationale: row.rationale,
                verifier_name: row.verifier_name,
                computed_at: row.computed_at,
                claim_text: row.claim_text,
                session_id: row.session_id,
            })
            .collect();
        findings.sort_by(|left, right| left.id.cmp(&right.id));
        CodexCompletionSnapshot {
            event_ids,
            evidence_ids,
            claims,
            findings,
            quarantine: state.store.quarantine_count().await.unwrap(),
        }
    }

    /// Translate actual Codex native line shapes with a fresh adapter; the
    /// capability announcement follows format observation, then is delivered first.
    fn codex_native_completion_messages(
        session_id: &str,
        turn_id: &str,
        last_agent_message: &str,
    ) -> Vec<IngestMessage> {
        use fornax_adapter_codex::{stamped_capabilities, CodexAdapter};
        use fornax_types::{AgentAdapter, NormalizationOutcome};
        let mut adapter = CodexAdapter::new();
        let _ = adapter.normalize(
            "hint",
            &serde_json::json!({
                "type":"session_meta","payload":{"session_id":session_id,"cli_version":"0.160.0"}
            }),
        );
        let entries = [
            serde_json::json!({"type":"event_msg","payload":{"type":"item_completed","item":{
                "id":"item_fornx446_command","type":"CommandExecution","status":"completed",
                "exit_code":0,"command":["pytest"],"source":"agent",
                "aggregated_output":"3 passed in 0.03s\n"
            }}}),
            serde_json::json!({"type":"event_msg","ordinal":20,"timestamp":"2026-10-15T12:00:00Z",
                "payload":{"type":"task_complete","turn_id":turn_id,"last_agent_message":last_agent_message,
                "started_at":"2026-10-15T11:59:00Z","completed_at":"2026-10-15T12:00:00Z",
                "duration_ms":60000}}),
        ];
        let mut messages = Vec::new();
        for entry in entries {
            let NormalizationOutcome::Messages(normalized) = adapter.normalize("hint", &entry)
            else {
                panic!("expected adapter messages for native entry: {entry}");
            };
            messages.extend(normalized);
        }
        messages.insert(
            0,
            IngestMessage::Capabilities(stamped_capabilities(&adapter, session_id)),
        );
        messages
    }

    fn set_codex_arrival_time(messages: &mut [IngestMessage], at: &str) {
        for message in messages {
            match message {
                IngestMessage::Event(row) => row.observed_at = at.to_string(),
                IngestMessage::Claim(row) => row.claimed_at = at.to_string(),
                _ => {}
            }
        }
    }

    async fn process_codex_completion(
        state: &AppState,
        session_id: &str,
        turn_id: &str,
        claim_text: &str,
        arrival: &str,
        hint: &mut Option<String>,
    ) {
        let mut messages = codex_native_completion_messages(session_id, turn_id, claim_text);
        set_codex_arrival_time(&mut messages, arrival);
        for message in messages {
            process_line(state, &serde_json::to_string(&message).unwrap(), hint).await;
        }
    }

    async fn persistent_codex_test_state() -> (PathBuf, AppState) {
        let path = std::env::temp_dir().join(format!("fornax-fornx446-{}.db", Uuid::new_v4()));
        let store = fornax_store::Store::open(&path)
            .await
            .expect("open test store");
        (path, test_state_with_store(store))
    }

    fn remove_codex_test_store(path: &PathBuf) {
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(sidecar));
        }
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn codex_task_complete_replay_is_idempotent_across_store_reopen() {
        let session = "sess-fornx446-replay";
        let turn = "turn-fornx446-same";
        let (path, state) = persistent_codex_test_state().await;
        let mut hint = None;
        process_codex_completion(
            &state,
            session,
            turn,
            "All tests passed.",
            "2026-10-15T12:00:00Z",
            &mut hint,
        )
        .await;
        let first = codex_completion_snapshot(&state, session).await;
        assert_eq!(
            (
                first.event_ids.len(),
                first.evidence_ids.len(),
                first.claims.len()
            ),
            (2, 1, 1)
        );
        assert_eq!(first.findings.len(), 1);
        // FORNX-477: a transcript-derived pass is capped at review.
        assert_eq!(first.findings[0].verdict, "review");

        process_codex_completion(
            &state,
            session,
            turn,
            "All tests passed.",
            "2026-10-15T13:00:00Z",
            &mut hint,
        )
        .await;
        assert_eq!(codex_completion_snapshot(&state, session).await, first);
        drop(state);

        let store = fornax_store::Store::open(&path)
            .await
            .expect("reopen store");
        let reopened = test_state_with_store(store);
        process_codex_completion(
            &reopened,
            session,
            turn,
            "All tests passed.",
            "2026-10-15T14:00:00Z",
            &mut None,
        )
        .await;
        assert_eq!(codex_completion_snapshot(&reopened, session).await, first);
        drop(reopened);
        remove_codex_test_store(&path);
    }

    #[tokio::test]
    async fn codex_task_complete_collision_and_later_turn_fail_closed() {
        let session = "sess-fornx446-negative";
        let first_turn = "turn-fornx446-first";
        let (path, state) = persistent_codex_test_state().await;
        let mut hint = None;
        process_codex_completion(
            &state,
            session,
            first_turn,
            "All tests passed.",
            "2026-10-15T12:00:00Z",
            &mut hint,
        )
        .await;
        let first = codex_completion_snapshot(&state, session).await;
        assert_eq!(
            (
                first.event_ids.len(),
                first.evidence_ids.len(),
                first.claims.len()
            ),
            (2, 1, 1)
        );
        assert_eq!(first.findings.len(), 1);
        // FORNX-477: a transcript-derived pass is capped at review.
        assert_eq!(first.findings[0].verdict, "review");

        process_codex_completion(
            &state,
            session,
            first_turn,
            "Task complete; details changed.",
            "2026-10-15T13:00:00Z",
            &mut hint,
        )
        .await;
        let mut collision = first.clone();
        collision.quarantine += 1;
        assert_eq!(codex_completion_snapshot(&state, session).await, collision);

        process_codex_completion(
            &state,
            session,
            "turn-fornx446-later",
            "All tests passed.",
            "2026-10-15T14:00:00Z",
            &mut hint,
        )
        .await;
        let later = codex_completion_snapshot(&state, session).await;
        assert_eq!(
            (
                later.event_ids.len(),
                later.evidence_ids.len(),
                later.claims.len()
            ),
            (3, 1, 2)
        );
        assert_eq!(later.evidence_ids, first.evidence_ids);
        assert_eq!(later.claims[0].2, later.claims[1].2);
        assert_ne!(later.claims[0].0, later.claims[1].0);
        assert_ne!(later.claims[0].1, later.claims[1].1);
        assert_eq!(later.findings.len(), 2);
        let later_claim = later
            .claims
            .iter()
            .find(|row| row.0 != first.claims[0].0)
            .unwrap();
        let later_finding = later
            .findings
            .iter()
            .find(|row| row.claim_id == later_claim.0.to_string())
            .unwrap();
        // FORNX-477: an unattested pass is capped at review, so it is never
        // Verified and never recorded as consumed; the cross-turn replay guard
        // acts on Verified findings and is exercised by provenance_enforcement.rs.
        assert_eq!(later_finding.verdict, "review");
        assert!(later_finding
            .rationale
            .contains("not independently attested"));
        assert_eq!(later.quarantine, 1);
        drop(state);
        remove_codex_test_store(&path);
    }

    #[tokio::test]
    async fn codex_changed_completion_cannot_introduce_claim_after_reopen() {
        let session = "sess-fornx446-nonclaim-to-claim";
        let turn = "turn-fornx446-conflict";
        let (path, state) = persistent_codex_test_state().await;
        process_codex_completion(
            &state,
            session,
            turn,
            "Done.",
            "2026-10-15T12:00:00Z",
            &mut None,
        )
        .await;
        let first = codex_completion_snapshot(&state, session).await;
        assert_eq!(
            (
                first.event_ids.len(),
                first.evidence_ids.len(),
                first.claims.len(),
                first.findings.len()
            ),
            (2, 1, 0, 0)
        );
        drop(state);
        let reopened = test_state_with_store(fornax_store::Store::open(&path).await.unwrap());
        process_codex_completion(
            &reopened,
            session,
            turn,
            "All tests passed.",
            "2026-10-15T13:00:00Z",
            &mut None,
        )
        .await;
        let mut expected = first;
        expected.quarantine = 2; // Both conflicting source and its new claim must be rejected.
        assert_eq!(
            codex_completion_snapshot(&reopened, session).await,
            expected
        );
        drop(reopened);
        remove_codex_test_store(&path);
    }

    #[tokio::test]
    async fn codex_claim_retry_recovers_after_source_arrives_and_store_reopens() {
        let session = "sess-fornx446-partial";
        let turn = "turn-fornx446-partial";
        let (path, state) = persistent_codex_test_state().await;
        let messages = codex_native_completion_messages(session, turn, "All tests passed.");
        let claim = messages
            .iter()
            .find(|msg| matches!(msg, IngestMessage::Claim(_)))
            .unwrap();
        process_line(&state, &serde_json::to_string(claim).unwrap(), &mut None).await;
        assert_eq!(state.store.quarantine_count().await.unwrap(), 1);
        for message in messages
            .iter()
            .filter(|msg| !matches!(msg, IngestMessage::Claim(_)))
        {
            process_line(&state, &serde_json::to_string(message).unwrap(), &mut None).await;
        }
        assert!(state
            .store
            .claims_for_session(session)
            .await
            .unwrap()
            .is_empty());
        drop(state);
        let reopened = test_state_with_store(fornax_store::Store::open(&path).await.unwrap());
        process_codex_completion(
            &reopened,
            session,
            turn,
            "All tests passed.",
            "2026-10-15T14:00:00Z",
            &mut None,
        )
        .await;
        let first = codex_completion_snapshot(&reopened, session).await;
        assert_eq!(
            (
                first.event_ids.len(),
                first.evidence_ids.len(),
                first.claims.len(),
                first.findings.len()
            ),
            (2, 1, 1, 1)
        );
        // FORNX-477: a transcript-derived pass is capped at review.
        assert_eq!(first.findings[0].verdict, "review");
        assert_eq!(first.quarantine, 1);
        process_codex_completion(
            &reopened,
            session,
            turn,
            "All tests passed.",
            "2026-10-15T15:00:00Z",
            &mut None,
        )
        .await;
        assert_eq!(codex_completion_snapshot(&reopened, session).await, first);
        drop(reopened);
        remove_codex_test_store(&path);
    }

    #[tokio::test]
    async fn codex_completion_redaction_preserves_claim_identity_across_reopen() {
        let session = "sess-fornx446-redaction";
        let turn = Uuid::new_v4().to_string();
        let canary = format!("FORNX446{}", Uuid::new_v4().simple());
        let claim_text = format!("All tests passed. {canary}");
        let (path, state) = persistent_codex_test_state().await;
        process_codex_completion(
            &state,
            session,
            &turn,
            &claim_text,
            "2026-10-15T12:00:00Z",
            &mut None,
        )
        .await;

        let before = codex_completion_snapshot(&state, session).await;
        assert_eq!(before.claims.len(), 1);
        assert_eq!(before.findings.len(), 1);
        // FORNX-477: a transcript-derived pass is capped at review.
        assert_eq!(before.findings[0].verdict, "review");
        assert!(!before.claims[0].2.contains(&canary));
        assert!(before.claims[0].2.starts_with("All tests passed."));
        let event = state
            .store
            .events_for_session(session)
            .await
            .unwrap()
            .into_iter()
            .find(|row| row.kind == fornax_types::EventKind::SessionEnd)
            .unwrap();
        // FORNX-545: a UUID is an identifier, not a secret; it is no longer redacted.
        assert_eq!(event.raw["payload"]["turn_id"], turn.as_str());
        assert!(!event.raw["payload"]["last_agent_message"]
            .as_str()
            .unwrap()
            .contains(&canary));
        assert_eq!(
            event.raw["payload"]["last_agent_message"],
            before.claims[0].2
        );

        drop(state);
        let reopened = test_state_with_store(fornax_store::Store::open(&path).await.unwrap());
        process_codex_completion(
            &reopened,
            session,
            &turn,
            &claim_text,
            "2026-10-15T13:00:00Z",
            &mut None,
        )
        .await;
        assert_eq!(codex_completion_snapshot(&reopened, session).await, before);
        drop(reopened);
        remove_codex_test_store(&path);
    }

    #[tokio::test]
    async fn claim_ingress_preserves_legacy_identity_compatibility() {
        use fornax_types::{AgentEvent, EventKind, Provider};

        let cases = [
            (
                "identified-legacy-ids",
                Provider::Codex,
                true,
                "test_result",
            ),
            (
                "unidentified-completion",
                Provider::Codex,
                false,
                "test_result",
            ),
            ("custom-raw", Provider::Codex, false, "test_result"),
            ("other-provider", Provider::ClaudeCode, true, "test_result"),
            ("other-subject", Provider::Codex, true, "command_succeeded"),
        ];
        for (case, provider, identified, subject) in cases {
            let session = format!("sess-fornx446-{case}");
            let state = test_state().await;
            let event_id = Uuid::new_v4();
            let claim_id = Uuid::new_v4();
            let turn = Uuid::new_v4().to_string();
            let raw = if case == "custom-raw" {
                serde_json::json!({"type":"custom","payload":{"message":"done"}})
            } else {
                let mut payload = serde_json::json!({
                    "type":"task_complete",
                    "turn_id":turn,
                    "last_agent_message":"All tests passed."
                });
                if !identified {
                    payload.as_object_mut().unwrap().remove("turn_id");
                }
                serde_json::json!({"type":"event_msg","payload":payload})
            };
            let event = AgentEvent {
                id: event_id,
                session_id: session.clone(),
                provider,
                kind: EventKind::SessionEnd,
                observed_at: "2026-10-15T12:00:00Z".to_string(),
                tool_name: None,
                tool_input: None,
                tool_response: None,
                raw,
            };
            let claim = Claim {
                id: claim_id,
                session_id: session.clone(),
                source_event_id: event_id,
                text: if case == "identified-legacy-ids" {
                    "All tests passed."
                } else {
                    "All tests passed. Different canonical wording."
                }
                .to_string(),
                subject: subject.to_string(),
                claimed_at: "2026-10-15T12:00:00Z".to_string(),
            };
            process_line(
                &state,
                &serde_json::to_string(&IngestMessage::Event(event)).unwrap(),
                &mut None,
            )
            .await;
            process_line(
                &state,
                &serde_json::to_string(&IngestMessage::Claim(claim)).unwrap(),
                &mut None,
            )
            .await;

            let claims = state.store.claims_for_session(&session).await.unwrap();
            assert_eq!(claims.len(), 1, "case {case}");
            assert_eq!(claims[0].id, claim_id, "case {case}");
            assert_eq!(claims[0].source_event_id, event_id, "case {case}");
            assert_eq!(
                state.store.quarantine_count().await.unwrap(),
                0,
                "case {case}"
            );
            let findings = state.store.findings_for_session(&session).await.unwrap();
            assert!(findings
                .iter()
                .all(|finding| finding.claim_id == claim_id.to_string()));
            assert!(findings.iter().all(|finding| finding.verdict != "verified"));
            if subject == "test_result" {
                assert_eq!(findings.len(), 1, "case {case}");
                assert_eq!(findings[0].verdict, "unavailable", "case {case}");
            }
        }
    }

    #[tokio::test]
    async fn codex_source_consistency_does_not_reextract_redacted_claims() {
        let session = "sess-fornx446-redacted-trigger";
        let turn = Uuid::new_v4().to_string();
        let text = "PASSWORD=synthetic-private-value All tests passed.";
        let (path, state) = persistent_codex_test_state().await;
        process_codex_completion(
            &state,
            session,
            &turn,
            text,
            "2026-10-15T12:00:00Z",
            &mut None,
        )
        .await;
        let first = codex_completion_snapshot(&state, session).await;
        assert_eq!(first.claims.len(), 1);
        assert_eq!(first.claims[0].2, "[REDACTED: possible secret assignment]");
        assert!(!first.claims[0].2.to_lowercase().contains("tests passed"));
        assert_eq!(first.quarantine, 0);
        let event = state
            .store
            .events_for_session(session)
            .await
            .unwrap()
            .into_iter()
            .find(|event| event.kind == fornax_types::EventKind::SessionEnd)
            .unwrap();
        // FORNX-545: a UUID is an identifier, not a secret; it is no longer redacted.
        assert_eq!(event.raw["payload"]["turn_id"], turn.as_str());
        assert_eq!(
            event.raw["payload"]["last_agent_message"],
            first.claims[0].2
        );
        drop(state);
        let reopened = test_state_with_store(fornax_store::Store::open(&path).await.unwrap());
        process_codex_completion(
            &reopened,
            session,
            &turn,
            text,
            "2026-10-15T13:00:00Z",
            &mut None,
        )
        .await;
        assert_eq!(codex_completion_snapshot(&reopened, session).await, first);
        drop(reopened);
        remove_codex_test_store(&path);
    }

    #[tokio::test]
    async fn codex_rejected_claim_quarantine_retains_metadata_only() {
        let session = "sess-fornx446-private";
        let (path, state) = persistent_codex_test_state().await;
        let turn = Uuid::new_v4().to_string();
        process_codex_completion(
            &state,
            session,
            &turn,
            "Done.",
            "2026-10-15T12:00:00Z",
            &mut None,
        )
        .await;
        let private_text = "All tests passed. PRIVATE-COMPLETION-CANARY";
        process_codex_completion(
            &state,
            session,
            &turn,
            private_text,
            "2026-10-15T13:00:00Z",
            &mut None,
        )
        .await;
        let rows = state.store.list_quarantine(10).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows
            .iter()
            .any(|row| row.raw_line.starts_with("claim_source_mismatch: id=")));
        for row in rows {
            assert!(!row.raw_line.contains("PRIVATE-COMPLETION-CANARY"));
            assert!(!row.reason.contains("PRIVATE-COMPLETION-CANARY"));
            assert!(!row.raw_line.contains("All tests passed."));
        }
        assert!(state
            .store
            .claims_for_session(session)
            .await
            .unwrap()
            .is_empty());
        assert!(state
            .store
            .findings_for_session(session)
            .await
            .unwrap()
            .is_empty());
        drop(state);
        remove_codex_test_store(&path);
    }

    /// A real `fornax-adapter-codex` translation of one `item_completed`
    /// CommandExecution, replayed through `process_line` a second time
    /// (simulating the rollout tailer re-reading from offset 0 after a
    /// restart) must land as exactly one Event row and one Evidence row,
    /// zero quarantine rows, and the same verifier verdict both times --
    /// never a duplicate-primary-key error, never a second row.
    #[tokio::test]
    async fn codex_item_completed_replay_dedups_to_one_row_and_same_verdict() {
        use fornax_adapter_codex::CodexAdapter;
        use fornax_types::{AgentAdapter, CapabilityProbe, NormalizationOutcome};

        let state = test_state().await;
        let mut hint = None;

        let mut adapter = CodexAdapter::new();
        let meta = serde_json::json!({
            "type": "session_meta",
            "payload": {"session_id": "sess-dedup", "cli_version": "0.160.1"}
        });
        let _ = adapter.normalize("hint", &meta);

        let item_completed = serde_json::json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "item": {"id": "item_dedup_1", "type": "CommandExecution", "status": "failed", "exit_code": 1, "command": ["pytest"], "source": "agent"}
            }
        });
        let NormalizationOutcome::Messages(msgs) = adapter.normalize("hint", &item_completed)
        else {
            panic!("expected Messages")
        };
        assert_eq!(msgs.len(), 2, "expected one Event and one Evidence");

        for m in &msgs {
            let line = serde_json::to_string(m).expect("serialize");
            process_line(&state, &line, &mut hint).await;
        }

        let events_first = state
            .store
            .events_for_session("sess-dedup")
            .await
            .expect("events");
        let evidence_first = state
            .store
            .evidence_for_session("sess-dedup")
            .await
            .expect("evidence")
            .evidence;
        assert_eq!(events_first.len(), 1);
        assert_eq!(evidence_first.len(), 1);

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: "sess-dedup".to_string(),
            source_event_id: events_first[0].id,
            text: "All tests passed.".to_string(),
            subject: "test_result".to_string(),
            claimed_at: "2026-01-01T00:00:00Z".to_string(),
        };
        let caps = adapter.probe();
        let verdict_first = TestResultVerifier
            .verify(&claim, &evidence_first, &caps)
            .verdict;

        // Replay: re-send the exact same two messages again.
        for m in &msgs {
            let line = serde_json::to_string(m).expect("serialize");
            process_line(&state, &line, &mut hint).await;
        }

        let events_second = state
            .store
            .events_for_session("sess-dedup")
            .await
            .expect("events after replay");
        let evidence_second = state
            .store
            .evidence_for_session("sess-dedup")
            .await
            .expect("evidence after replay")
            .evidence;
        assert_eq!(
            events_second.len(),
            1,
            "replay must not create a second event row"
        );
        assert_eq!(
            evidence_second.len(),
            1,
            "replay must not create a second evidence row"
        );

        let verdict_second = TestResultVerifier
            .verify(&claim, &evidence_second, &caps)
            .verdict;
        assert_eq!(
            verdict_first, verdict_second,
            "the computed verdict must be identical before and after the replay"
        );

        let quarantined = state.store.list_quarantine(10).await.expect("quarantine");
        assert_eq!(
            quarantined.len(),
            0,
            "a benign idempotent replay must never be quarantined"
        );
    }

    /// Negative case for the same dedup scheme: two `item_completed` lines
    /// with the *same* command text but genuinely different native ids
    /// must produce two separate rows -- proves the dedup id is keyed on
    /// Codex's own native id, never derived from command/content text.
    #[tokio::test]
    async fn codex_item_completed_different_native_ids_are_not_content_matched() {
        use fornax_adapter_codex::CodexAdapter;
        use fornax_types::{AgentAdapter, NormalizationOutcome};

        let state = test_state().await;
        let mut hint = None;
        let mut adapter = CodexAdapter::new();
        let meta = serde_json::json!({
            "type": "session_meta",
            "payload": {"session_id": "sess-distinct", "cli_version": "0.160.1"}
        });
        let _ = adapter.normalize("hint", &meta);

        for native_id in ["item_a", "item_b"] {
            let entry = serde_json::json!({
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "item": {"id": native_id, "type": "CommandExecution", "status": "failed", "exit_code": 1, "command": ["pytest"], "source": "agent"}
                }
            });
            let NormalizationOutcome::Messages(msgs) = adapter.normalize("hint", &entry) else {
                panic!("expected Messages")
            };
            for m in &msgs {
                let line = serde_json::to_string(m).expect("serialize");
                process_line(&state, &line, &mut hint).await;
            }
        }

        let events = state
            .store
            .events_for_session("sess-distinct")
            .await
            .expect("events");
        let evidence = state
            .store
            .evidence_for_session("sess-distinct")
            .await
            .expect("evidence")
            .evidence;
        assert_eq!(
            events.len(),
            2,
            "two distinct native ids with identical command text must not be merged into one row"
        );
        assert_eq!(evidence.len(), 2);
    }

    /// HORO-1712 (security-review follow-up): `dedup_id` folds `session_id`
    /// into the key specifically so that two different real sessions
    /// reusing the same native call/item id (plausible for Codex's
    /// `call_id`, which has never been confirmed to be more than a small
    /// per-session counter/string) never collide. Two genuinely different
    /// sessions, same native id, must land as two separate rows -- no
    /// `IdCollision`, no quarantine, no suppression of either session's
    /// real event.
    #[tokio::test]
    async fn codex_same_native_id_under_two_different_sessions_does_not_collide() {
        use fornax_adapter_codex::dedup_id;

        let state = test_state().await;
        let mut hint = None;

        let native_id = "item_shared_native_id";
        for session_id in ["sess-a", "sess-b"] {
            let event = AgentEvent {
                id: dedup_id(session_id, "tool_after", native_id),
                session_id: session_id.to_string(),
                provider: Provider::Codex,
                kind: EventKind::PostToolUse,
                observed_at: "2026-01-01T00:00:00Z".to_string(),
                tool_name: Some("exec_command".to_string()),
                tool_input: Some(serde_json::json!({"command": ["pytest"]})),
                tool_response: None,
                raw: serde_json::json!({}),
            };
            let line = serde_json::to_string(&IngestMessage::Event(event)).expect("serialize");
            process_line(&state, &line, &mut hint).await;
        }

        let quarantined = state.store.list_quarantine(10).await.expect("quarantine");
        assert_eq!(
            quarantined.len(),
            0,
            "two different sessions reusing the same native id must never be quarantined"
        );

        let events_a = state
            .store
            .events_for_session("sess-a")
            .await
            .expect("events sess-a");
        assert_eq!(events_a.len(), 1, "sess-a's event must be written");

        let events_b = state
            .store
            .events_for_session("sess-b")
            .await
            .expect("events sess-b");
        assert_eq!(
            events_b.len(),
            1,
            "sess-b's event must also be written, not suppressed"
        );

        assert_ne!(
            events_a[0].id, events_b[0].id,
            "the two sessions must compute different dedup ids for the same native_id"
        );
    }

    /// Confirms the same-session replay test
    /// (`codex_item_completed_replay_dedups_to_one_row_and_same_verdict`,
    /// above) still dedups correctly now that `session_id` is folded into
    /// the key -- a replay of the *same* session's line must still collapse
    /// to one row, this isn't just "any two inserts never collide now".
    #[tokio::test]
    async fn codex_same_session_replay_still_dedups_with_session_id_in_the_key() {
        use fornax_adapter_codex::dedup_id;

        let state = test_state().await;
        let mut hint = None;

        let event = AgentEvent {
            id: dedup_id("sess-replay-check", "tool_after", "item_replay_check"),
            session_id: "sess-replay-check".to_string(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".to_string(),
            tool_name: Some("exec_command".to_string()),
            tool_input: Some(serde_json::json!({"command": ["pytest"]})),
            tool_response: None,
            raw: serde_json::json!({}),
        };
        let line = serde_json::to_string(&IngestMessage::Event(event)).expect("serialize");
        process_line(&state, &line, &mut hint).await;
        // Replay: the exact same line again.
        process_line(&state, &line, &mut hint).await;

        let events = state
            .store
            .events_for_session("sess-replay-check")
            .await
            .expect("events");
        assert_eq!(
            events.len(),
            1,
            "a same-session replay must still dedup to one row"
        );

        let quarantined = state.store.list_quarantine(10).await.expect("quarantine");
        assert_eq!(
            quarantined.len(),
            0,
            "a benign same-session replay must never be quarantined"
        );
    }
}
