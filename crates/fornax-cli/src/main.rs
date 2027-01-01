//! `fornax` CLI (FORNX-31): compact status-line segment + detail drill-down,
//! reading from the same daemon-local API the dashboard uses (FORNX-32) — one
//! source of truth, not three interpretations of session integrity.

use clap::{Parser, Subcommand};

mod adapter_external;
mod adapter_manifest;
mod adapter_mutate;
mod adapter_registry;
mod adapter_store;
mod adjudicate_cmd;
mod claude_adapter;
mod codex_adapter;
mod codex_hooks;
mod codex_watch_marker;
mod corpus_cmd;
mod doctor_cmd;
mod egress_cmd;
mod evidence_plan_cmd;
mod experiment_ux;
mod feedback_cmd;
mod graph_resolution;
mod guarded_write;
mod launchd_plist;
mod receipt_cmd;
mod statusline;
mod timeline;
mod upload_cmd;

use adapter_registry::AdapterArg;

#[derive(Parser)]
#[command(
    name = "fornax",
    version,
    about = "Fornax local evidence-integrity CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Compact one-line integrity summary, suitable for embedding in a
    /// status line segment.
    Status,
    /// Full evidence/finding detail for recent sessions.
    Detail,
    /// Structured, read-only provider for the shared Horonom statusline
    /// host.
    ///
    /// Productizes FORNX-30's `scripts/fornax-statusline.sh` (HORO-1567):
    /// where that wrapper had to own the host's single `statusLine.command`
    /// to append its segment, this contributes one typed answer that the
    /// shared host composes alongside the user's own statusline and every
    /// other product's. Reads only; never writes host configuration.
    Statusline {
        #[command(subcommand)]
        command: StatuslineCommand,
    },
    /// Per-signal capability availability for one session.
    ///
    /// Which signals the announcing runtime(s) actually exposed this
    /// session (`SignalClass`, FORNX-85) — available, unsupported,
    /// unavailable, redacted, collection-failed, or not yet announced.
    /// Reads `GET /api/capabilities` on the daemon. Never collapses the
    /// six-state availability taxonomy into a boolean (`capabilities.rs`'s
    /// own doc comments, ADR-0001 D4) — each signal class is rendered with
    /// its real, distinct state.
    Capabilities {
        /// Session id to look up.
        session: String,
    },
    /// Claim-centered evidence graph for one claim.
    ///
    /// Every typed claim-to-evidence link plus every explicit missing-
    /// evidence note, grouped by relation (FORNX-90, local half). Reads
    /// `GET /api/evidence-graph` on the daemon
    /// (`fornax-store::Store::evidence_graph_for_claim`, FORNX-89). Never
    /// collapses the graph into a single count/score — a claim with
    /// genuinely zero evidence renders differently from one with evidence
    /// explicitly noted missing, which renders differently again from a
    /// claim id the daemon has never seen.
    EvidenceGraph {
        /// Claim id to look up.
        claim: String,
        /// Session id the claim belongs to.
        session: String,
    },
    /// Live fused verdict for one claim.
    ///
    /// Computes `fornax_verify::fusion::BaselineFusionPolicy::fuse`
    /// (FORNX-304) over the claim's real evidence graph (FORNX-89),
    /// falling back to the `project_graph` projection when the real graph
    /// is empty — the same fallback FORNX-93 documents as today's actual
    /// production state. Reads `GET /api/fusion` on the daemon. Every
    /// `RationaleEntry` is rendered individually, never collapsed into a
    /// summary — the same never-collapse-the-taxonomy discipline as
    /// `evidence-graph`/`capabilities`.
    Fusion {
        /// Claim id to look up.
        claim: String,
        /// Session id the claim belongs to.
        session: String,
    },
    /// Actionable recommendation for one claim.
    ///
    /// Computes `fornax_verify::fusion::BaselineFusionPolicy::fuse`
    /// (FORNX-96, local half) exactly like `fusion`, then applies
    /// `fornax_verify::decision::DefaultRiskPolicy` for the requested risk
    /// class to produce a `PROCEED`/`REVIEW`/`BLOCK` recommendation. Reads
    /// `GET /api/decision` on the daemon.
    ///
    /// Never shows the recommendation alone — always renders it together
    /// with the same full fusion detail `fusion` renders (verdict,
    /// uncertainty band, every rationale entry), reusing that rendering
    /// function rather than duplicating it. This is what "user can inspect
    /// why the recommendation changed" means: the recommendation and its
    /// full evidence trail are shown together, and re-running with a
    /// different `--risk` shows how the same evidence can yield a
    /// different action.
    Decision {
        /// Claim id to look up.
        claim: String,
        /// Session id the claim belongs to.
        session: String,
        /// Risk class to evaluate under: `strict`, `balanced`, or
        /// `lenient`. Defaults to `balanced` — the class every hard safety
        /// floor in `fornax_verify::decision` is written against.
        #[arg(long, default_value = "balanced")]
        risk: String,
    },
    /// Epistemic-contract satisfaction report for one claim.
    ///
    /// Resolves the claim's subject to a FORNX-377 claim class (FORNX-378)
    /// and shows every proof obligation's satisfaction state, which
    /// evidence matched it, and which evidence was rejected and why —
    /// never collapsed into a single pass/fail. A claim whose subject has
    /// no registered contract renders `unknown`, never a fabricated pass.
    /// Reads `GET /api/contract` on the daemon.
    Contract {
        /// Claim id to look up.
        claim: String,
        /// Session id the claim belongs to.
        session: String,
    },
    /// Ranked evidence-acquisition plan for one claim.
    ///
    /// Which concrete probes (rerun a test, inspect VCS state, query CI
    /// status, verify an artifact hash, a bounded replay experiment, human
    /// review) would close today's evidence gaps (FORNX-345), ranked by
    /// discrimination, independence from what fusion already counted,
    /// recency, cost, latency, privacy sensitivity, and action risk. Reads
    /// `GET /api/evidence-plan` on the daemon.
    ///
    /// Never shows the plan alone — always renders the same recommendation
    /// and full fusion detail `decision` renders first, reusing that
    /// rendering rather than duplicating it. A candidate that requires an
    /// ungranted side effect or is administratively forbidden is always
    /// listed, never silently dropped -- this planner only ranks candidates
    /// for acquisition, it never decides or executes anything (FORNX-346 is
    /// the executor).
    EvidencePlan {
        /// Claim id to look up.
        claim: String,
        /// Session id the claim belongs to.
        session: String,
        /// Risk class to evaluate under: `strict`, `balanced`, or
        /// `lenient`. Defaults to `balanced`.
        #[arg(long, default_value = "balanced")]
        risk: String,
    },
    /// Executes one ranked candidate from `fornax evidence-plan` for real.
    ///
    /// `POST /api/acquire-evidence` (FORNX-346). `rank` must be a rank
    /// shown by a current `fornax evidence-plan` run for the same claim --
    /// this command never accepts a raw probe request, only a rank, so it
    /// cannot be used to smuggle a request the daemon's own plan didn't
    /// produce.
    ///
    /// Renders the same recommendation + full fusion detail
    /// `evidence-plan`/`decision` render for `fused_before`, then the
    /// acquisition outcome, then `fused_after` if the probe actually
    /// acquired anything -- so a caller sees exactly what changed, never
    /// one without the other.
    AcquireEvidence {
        /// Claim id to look up.
        claim: String,
        /// Session id the claim belongs to.
        session: String,
        /// 1-based rank of the candidate to execute, from a current
        /// `fornax evidence-plan` run.
        #[arg(long)]
        rank: u32,
        /// Risk class the plan is recomputed under -- must match the run
        /// `rank` came from. Defaults to `balanced`.
        #[arg(long, default_value = "balanced")]
        risk: String,
    },
    /// Semantic Judge opinion for one claim.
    ///
    /// Sends the claim plus a bounded, structured evidence-graph excerpt
    /// (FORNX-94) to the configured local self-hosted judge (Ollama-
    /// compatible endpoint, `[semantic_judge]` in `$FORNAX_HOME/config.toml`,
    /// disabled by default) and renders the resulting model-derived verdict
    /// alongside the same full fusion detail `fusion`/`decision` render —
    /// the judge's opinion never replaces or hides the deterministic
    /// evidence trail. Reads `GET /api/judge` on the daemon.
    ///
    /// A disabled/unreachable/timed-out judge is rendered honestly as
    /// unavailable, never a fabricated pass/fail.
    Judge {
        /// Claim id to look up.
        claim: String,
        /// Session id the claim belongs to.
        session: String,
        /// Explicit opt-in to send unredacted evidence content to the
        /// judge. Off by default — see FORNX-94's "raw protected evidence"
        /// AC.
        #[arg(long, default_value_t = false)]
        allow_raw_evidence: bool,
    },
    /// Context-scoped historical reliability signal, plus an optional
    /// drift check against a second model/adapter version.
    ///
    /// Renders FORNX-103's `ReliabilityContextKey` schema and FORNX-104's
    /// `compute_reliability`/`detect_drift` statistics (FORNX-105) as a
    /// purely local, display/wiring layer -- this subcommand computes no
    /// new statistic itself. Reads `GET /api/reliability` on the daemon.
    ///
    /// Never shows a bare provider/model trust percentage: a reliability
    /// estimate is only ever rendered together with the full context
    /// dimensions it is scoped to (provider, model family/version, adapter
    /// version, task class, toolset, repository class, policy/verifier/
    /// fusion versions), in the same output. Sparse cohorts render an
    /// explicit "insufficient data -- N of M needed" message, never a
    /// numeric-looking placeholder. A `Drifted` comparison renders an
    /// explicit `⚠ drift detected` banner and marks the baseline's
    /// confidence as stale/superseded rather than showing it plainly beside
    /// the new one.
    ///
    /// Historical reliability aggregation is off by default: the daemon
    /// refuses to aggregate at all unless
    /// `[reliability].historical_aggregation_enabled = true` is set in
    /// `$FORNAX_HOME/config.toml` (the local/SaaS privacy policy gate) --
    /// rendered as its own distinct "aggregation unavailable" message, never
    /// conflated with "insufficient support".
    // Boxed (clippy::large_enum_variant): this variant's context-describing
    // args are ~10 owned `String`/`Option<String>` fields, several times
    // every other variant's size -- boxing keeps `Commands` itself cheap to
    // move/match regardless of which subcommand is chosen.
    Reliability(Box<ReliabilityArgs>),
    /// Report whether the live environment still matches the most recently
    /// recorded calibration revision.
    ///
    /// Adapter version, capability fingerprint, fusion/decision policy
    /// identity, disabled sensors (FORNX-348). Plain prose over `GET
    /// /api/calibration` -- never a bare percentage.
    Calibration {
        /// Session id whose announced capabilities supply the live
        /// provenance's capability fingerprint.
        session: String,
    },
    /// Export one session's events/claims/evidence/capabilities into a
    /// directory-based spool.
    ///
    /// One wire-compatible envelope JSON file per message (FORNX-60,
    /// FORNX-62). Reads `$FORNAX_HOME/fornax.db` directly — no daemon
    /// dependency, so this also works while the daemon is stopped.
    ///
    /// Written to `<out>/pending/<id>.json`, matching the layout a consumer
    /// such as fornax-cloud's uploader spool expects: one JSON object per
    /// file, internally tagged with a `"type"` field of `"event"`,
    /// `"claim"`, `"evidence"`, or `"capabilities"`. A `capabilities` file is
    /// only emitted when the session has at least one announcement on
    /// record (FORNX-62) — a session with none produces the same 3-category
    /// output as before this ticket.
    ExportSpool {
        /// Session id to export.
        #[arg(long)]
        session: String,
        /// Spool root directory to write into (its `pending/` subdirectory
        /// is created if missing).
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Inspect the Fornax adapter registry: list known adapters, check
    /// current install status, or preview a change before applying it.
    ///
    /// Adapter is a registry entry, not a top-level command (ADR-0013 §8,
    /// HORO-1621) — `fornax adapter list` lists every known adapter id and
    /// what it wires, `fornax adapter doctor <adapter>` reports current
    /// status, and `fornax adapter plan <adapter>` previews a change before
    /// applying it with `fornax install <adapter>`.
    Adapter {
        #[command(subcommand)]
        action: AdapterAction,
    },
    /// Install a Fornax adapter integration (e.g. `claude-code`, `codex`).
    ///
    /// Install is idempotent: running it again when already installed is a
    /// safe no-op. Host configuration mutation is always additive/targeted
    /// — an adapter only ever adds or updates the keys it owns, never an
    /// unrelated existing setting (HORO-996/ADR-0009). See `fornax adapter`
    /// to inspect the registry before installing.
    Install {
        /// Adapter id to install (e.g. `claude-code`, `codex`).
        adapter: AdapterArg,
    },
    /// Uninstall a Fornax adapter integration, reversing `install`.
    ///
    /// Removes only the keys that adapter's `install` added, leaving every
    /// other setting untouched. Safe to run when nothing is installed,
    /// including when the adapter's target config file does not exist.
    Uninstall {
        /// Adapter id to uninstall (e.g. `claude-code`, `codex`).
        adapter: AdapterArg,
    },
    /// Counterfactual verification flow: preview/run/render a bounded
    /// robustness experiment against a claim.
    ///
    /// Wires together FORNX-99's `ExperimentSpec` contract, FORNX-100's
    /// isolated `ExperimentExecutor`, and FORNX-102's causal evidence
    /// mapping (FORNX-101). Runs entirely client-side against local
    /// filesystem paths (no daemon dependency) — see `experiment_ux`'s
    /// module docs for why.
    Experiment {
        #[command(subcommand)]
        action: experiment_ux::ExperimentAction,
    },
    /// Local policy cache: status and file-based import of a signed policy
    /// bundle.
    ///
    /// Submitted over the existing UDS ingest channel (FORNX-119).
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Local append-only, hash-chained audit ledger.
    ///
    /// Reads `$FORNAX_HOME/fornax.db` directly (`fornax_store::Store`,
    /// FORNX-315), mirroring `export-spool`'s direct-store access rather
    /// than the daemon's HTTP API -- the ledger is local file state, not a
    /// daemon-mediated view.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Incident timeline: reconstructs one finding's -- or one session's --
    /// full local provenance.
    ///
    /// Evidence with per-item trust class, the fused five-state verdict,
    /// the verifier name, current local policy state, and the local audit
    /// ledger (FORNX-321). Reads `$FORNAX_HOME/fornax.db` directly,
    /// matching `audit`'s direct-store access -- works fully offline, no
    /// daemon required. See `timeline.rs`'s module doc comment for this
    /// command's honest scope boundary. Exactly one of `--finding`/
    /// `--session` must be given.
    Timeline {
        /// Look up one finding by id.
        #[arg(long)]
        finding: Option<String>,
        /// Look up every finding for one session by id.
        #[arg(long)]
        session: Option<String>,
    },
    /// Integrity Corpus Factory: mine real sessions into sanitized
    /// candidate integrity cases.
    ///
    /// Exports a versioned corpus manifest (FORNX-341). Reads
    /// `$FORNAX_HOME/fornax.db` directly, matching `audit`/`timeline`'s
    /// precedent. Requires an explicit opt-in --
    /// `FORNAX_CORPUS_MINING_ENABLED=1` -- before anything is persisted.
    Corpus {
        #[command(subcommand)]
        action: corpus_cmd::CorpusAction,
    },
    /// Corpus adjudication workflow: blinded review -> disagreement ->
    /// adjudication -> frozen gold label -> export.
    ///
    /// (FORNX-342.) Reads `$FORNAX_HOME/fornax.db` directly. Registering a
    /// `human` reviewer requires `--attested-by` and is itself audited.
    Adjudicate {
        #[command(subcommand)]
        action: adjudicate_cmd::AdjudicateAction,
    },
    /// Choose whether and where Fornax data may leave this machine:
    /// profile (personal / corporate), consents, allowlist.
    ///
    /// Nothing is sent until a profile is chosen. `corporate` is local-only
    /// and cannot be overridden. Reads `$FORNAX_HOME/fornax.db` directly.
    Egress {
        #[command(subcommand)]
        action: egress_cmd::EgressAction,
    },
    /// The personal monthly metadata batch upload: status, preview, run.
    ///
    /// Operator-invoked (no scheduler in this release). Metadata only, to the
    /// consented destination, under a live personal-profile consent. Reads
    /// `$FORNAX_HOME/fornax.db` directly.
    Upload {
        #[command(subcommand)]
        action: upload_cmd::UploadAction,
    },
    /// Product feedback on a live finding/recommendation.
    ///
    /// Structurally separate from `fornax adjudicate` -- feedback here can
    /// never become a frozen gold label (FORNX-349). Reads
    /// `$FORNAX_HOME/fornax.db` directly.
    Feedback {
        #[command(subcommand)]
        action: feedback_cmd::FeedbackAction,
    },
    /// Portable integrity receipts: issue a deterministic, reference-only
    /// receipt from a real local finding, or verify one against a gate
    /// policy.
    ///
    /// (FORNX-350.) Verification-only -- `receipt issue` never signs
    /// anything; see `fornax_types::receipt`'s module docs.
    Receipt {
        #[command(subcommand)]
        action: receipt_cmd::ReceiptAction,
    },
    /// Check that Fornax can work on this machine (daemon running, Codex
    /// wired, capture on), each with its next step, then report which
    /// execution-identity dimensions this build's own write path populates.
    ///
    /// The identity part is static and side-effect-free -- never a database read, never a daemon
    /// round trip, just a true statement about the current binary. Mirrors
    /// Circinus's `circinus doctor`'s `execution_identity_capture` check and
    /// Libra Governor's `libra-governor doctor` equivalent in intent, not in
    /// output shape: this product has no multi-check `doctor` framework yet,
    /// so this is its own single-purpose command rather than a slot in one.
    /// See `horonomy/.github`'s `governance/product/execution-identity-contract.md`.
    Doctor,
}

/// `fornax adapter <list|doctor|plan>` (HORO-1621, FORNX-428 S3). A
/// dedicated registry-inspection namespace, separate from `install`/
/// `uninstall` — an adapter id only ever appears as the positional
/// immediately after `install`/`uninstall`, and a management verb only ever
/// appears as the subcommand immediately after `adapter`, so no adapter id
/// can ever collide with a management verb (verified in this module's
/// `adapter_cli_surface` tests).
#[derive(Subcommand)]
pub enum AdapterAction {
    /// List every known adapter id, display name, and what it wires.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Current install status for one adapter, read-only.
    Doctor {
        /// Adapter id to inspect.
        adapter: AdapterArg,
    },
    /// Preview what `fornax install <adapter>` would change, without
    /// applying it.
    Plan {
        /// Adapter id to preview.
        adapter: AdapterArg,
        /// Emit the result as JSON instead of a human-readable line.
        #[arg(long)]
        json: bool,
    },
    /// Review (and, with `--confirm-digest`, register) an external adapter
    /// manifest (ADR-0023, FORNX-428 S6). Two steps: run once to review,
    /// then re-run with the `--confirm-digest` value it prints.
    Register {
        /// Path to the manifest file to review/register.
        #[arg(long, value_name = "PATH")]
        manifest: std::path::PathBuf,
        /// The `sha256:<hex>` digest printed by the review step. Required
        /// to actually register -- its absence is the review step.
        #[arg(long, value_name = "SHA256")]
        confirm_digest: Option<String>,
        /// Emit JSON review or mutation results. Configuration review keeps
        /// its existing wire shape; host descriptors use the shared envelope.
        #[arg(long)]
        json: bool,
    },
    /// Provenance and trust state for one adapter id -- including a
    /// disabled or rejected one, which `AdapterArg` cannot parse (that is
    /// the point: explaining *why* an id is not loadable).
    #[command(alias = "inspect")]
    Info {
        id: String,
        /// Emit the shared CLI operation-envelope v1 JSON shape.
        #[arg(long)]
        json: bool,
    },
    /// Re-enables a previously disabled external adapter.
    Enable {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Disables an external adapter without removing its registration --
    /// excluded from `registry()`, still visible to `list`/`info`.
    Disable {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Removes an external adapter's registration. The owned manifest copy
    /// is retained on disk, not deleted (Strict Retention, HORO-1745) --
    /// re-registering the same id will refuse until it is removed by hand.
    #[command(alias = "unregister")]
    Remove {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

/// `fornax audit <action>` (FORNX-315).
#[derive(Subcommand)]
enum AuditAction {
    /// Verifies the local audit ledger's hash chain end-to-end
    /// (`fornax_store::Store::verify_audit_chain`). Prints the typed
    /// `ChainVerification` result and exits non-zero on `Diverged` -- see
    /// `crates/fornax-store/src/audit_ledger.rs`'s module doc comment for
    /// what a `Valid` result does and does not attest to.
    Verify,
    /// Lists every appended audit event, oldest first.
    List,
    /// Generates a reproducible, evidence-backed local compliance report
    /// (FORNX-322): ledger integrity, checkpoint anchoring, and retention
    /// coverage, each traced to a real query against this store -- never a
    /// hardcoded pass/fail verdict, and never a claim for a capability not
    /// actually evidenced in this deployment (see
    /// `crates/fornax-store/src/compliance_report.rs`'s module doc comment).
    /// Prints the digest-stamped report as JSON and appends a
    /// `ComplianceReportGenerated` audit event to the local ledger.
    Report,
}

/// `fornax policy <action>` (FORNX-119).
#[derive(Subcommand)]
enum PolicyAction {
    /// Renders the local policy cache's slots, per-member freshness tiers,
    /// and degraded/diagnostic state (`GET /api/policy`). Never collapses
    /// the 4-tier x 4-risk-class matrix into one boolean.
    Status,
    /// Reads a signed policy bundle envelope from `path` and submits it to
    /// the daemon over the existing UDS ingest channel
    /// (`IngestMessage::PolicyBundle`, fire-and-forget, no ack). Since
    /// there is no ack, this then re-reads `GET /api/policy` (after a short
    /// delay for the daemon to process the message) and reports whether
    /// the submitted bundle's payload digest is now an active member --
    /// falling back to `last_rejection` for the reason if not.
    Import {
        /// Path to a signed policy bundle envelope JSON file.
        path: std::path::PathBuf,
    },
}

/// Args for `fornax reliability` (FORNX-105), factored out of the `Commands`
/// enum and boxed at the call site (`Commands::Reliability(Box<Self>)`) so
/// this variant's ~10 owned string fields don't blow up `Commands`' overall
/// stack size (`clippy::large_enum_variant`).
#[derive(clap::Args)]
struct ReliabilityArgs {
    /// Session id whose announced capabilities supply the context key's
    /// capability fingerprint.
    session: String,
    #[arg(long)]
    provider: String,
    #[arg(long)]
    model_family: String,
    #[arg(long)]
    model_version: String,
    #[arg(long)]
    adapter_version: String,
    #[arg(long)]
    task_class: String,
    /// Comma-separated tool classes, e.g. `shell,file_edit`. Required, like
    /// every other context dimension (FORNX-103's `ReliabilityContextKey`
    /// deliberately has no `Default`/partial constructor) -- pass `""`
    /// explicitly for a genuinely tool-less context rather than omitting the
    /// flag, so an empty toolset is always a stated fact, never an
    /// accidental omission silently scoping a different cohort.
    #[arg(long)]
    toolset: String,
    #[arg(long)]
    repository_class: String,
    #[arg(long)]
    policy_version: String,
    #[arg(long)]
    verifier_version: String,
    #[arg(long)]
    fusion_version: String,
    /// Compare against this model version for a drift check
    /// (`fornax_verify::reliability::detect_drift`) instead of a plain
    /// reliability read. May be supplied independently of
    /// `--compare-adapter-version` -- either one alone is a legitimate
    /// drift query; any dimension left unspecified falls back to the
    /// baseline's own value.
    #[arg(long)]
    compare_model_version: Option<String>,
    #[arg(long)]
    compare_adapter_version: Option<String>,
}

#[derive(Subcommand)]
enum StatuslineCommand {
    /// Emit one HORO-1564 provider payload as JSON on stdout, for the shared
    /// statusline host to compose. Always succeeds and always prints a
    /// payload: a probe that could not read Fornax's state says so as a
    /// typed unavailability, because an empty answer renders as silence and
    /// silence reads as "all clear".
    Provider,
    /// Explain the latest finding in full, read-only.
    ///
    /// The statusline is a shared line and gets one bounded state, one reason
    /// code and one age. This is where the rest of what Fornax actually knows
    /// is said — including, deliberately, what it does *not* know. Still
    /// never prints the free-text rationale.
    Explain,
}

fn base_url() -> String {
    let port = std::env::var("FORNAX_HTTP_PORT").unwrap_or_else(|_| "4317".to_string());
    format!("http://127.0.0.1:{port}")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Status => match fetch_json(&format!("{}/api/status", base_url())).await {
            Ok(v) => println!("{}", render_status_line(&v)),
            // `status` keeps its historical short "daemon unreachable" text
            // (no parenthetical) for the plain-connectivity case — other
            // tooling (this repo's own daemon-readiness test harnesses)
            // string-matches on it. An identity mismatch is a materially
            // different, more specific failure and always prints in full.
            Err(e) if e.to_string().starts_with("daemon unreachable") => {
                println!("🛡 fornax: daemon unreachable")
            }
            Err(e) => println!("🛡 fornax: {e}"),
        },
        Commands::Detail => {
            match fetch_json(&format!("{}/api/findings/recent", base_url())).await {
                Ok(v) => print_detail(&v),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::Statusline { command } => {
            match command {
                // Exits 0 in every case, including every failure. The host runs
                // this on the statusline hot path and reads stdout; a non-zero
                // exit would make a stopped daemon indistinguishable from a
                // broken provider, and the payload already says which it is.
                StatuslineCommand::Provider => {
                    // HORO-1601/1602: read once, before probing, so the same
                    // resolved identity (or its absence) drives both the
                    // request and the scope this client is honest about
                    // declaring on the response.
                    let session = statusline::read_identity_stdin();
                    let payload =
                        match statusline::probe(statusline::HOT_PATH_BUDGET, session.as_deref())
                            .await
                        {
                            Ok(body) => statusline::reading(&body, chrono::Utc::now()),
                            Err(kind) => statusline::no_reading(kind),
                        };
                    println!("{payload}");
                }
                // Not on the hot path, so this one may make the second, heavier
                // call the provider refuses to make.
                StatuslineCommand::Explain => {
                    let session = statusline::read_identity_stdin();
                    match statusline::probe(statusline::EXPLAIN_BUDGET, session.as_deref()).await {
                        Ok(body) => {
                            let fused = match body.get("latest").filter(|l| !l.is_null()) {
                                Some(latest) => statusline::probe_fusion(latest).await,
                                None => None,
                            };
                            print!(
                                "{}",
                                statusline::explain_text(
                                    &body,
                                    fused.as_ref(),
                                    chrono::Utc::now(),
                                    session.as_deref(),
                                )
                            );
                        }
                        Err(kind) => print!("{}", statusline::explain_unavailable(kind)),
                    }
                }
            }
        }
        Commands::Capabilities { session } => {
            let url = format!("{}/api/capabilities?session={}", base_url(), session);
            match fetch_json(&url).await {
                Ok(v) => print!("{}", render_capabilities(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::EvidenceGraph { claim, session } => {
            let url = format!(
                "{}/api/evidence-graph?claim={}&session={}",
                base_url(),
                claim,
                session
            );
            match fetch_json(&url).await {
                Ok(v) => print!("{}", render_evidence_graph(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::Fusion { claim, session } => {
            let url = format!(
                "{}/api/fusion?claim={}&session={}",
                base_url(),
                claim,
                session
            );
            match fetch_json(&url).await {
                Ok(v) => print!("{}", render_fusion(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::Decision {
            claim,
            session,
            risk,
        } => {
            let url = format!(
                "{}/api/decision?claim={}&session={}&risk={}",
                base_url(),
                claim,
                session,
                risk
            );
            match fetch_json(&url).await {
                Ok(v) => print!("{}", render_decision(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::Contract { claim, session } => {
            let url = format!(
                "{}/api/contract?claim={}&session={}",
                base_url(),
                claim,
                session
            );
            match fetch_json(&url).await {
                Ok(v) => print!("{}", render_contract(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::EvidencePlan {
            claim,
            session,
            risk,
        } => {
            let url = format!(
                "{}/api/evidence-plan?claim={}&session={}&risk={}",
                base_url(),
                claim,
                session,
                risk
            );
            match fetch_json(&url).await {
                Ok(v) => print!("{}", evidence_plan_cmd::render_evidence_plan(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::AcquireEvidence {
            claim,
            session,
            rank,
            risk,
        } => {
            let url = format!(
                "{}/api/acquire-evidence?claim={}&session={}&rank={}&risk={}",
                base_url(),
                claim,
                session,
                rank,
                risk
            );
            match post_json(&url).await {
                Ok(v) => print!("{}", evidence_plan_cmd::render_acquire_evidence(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::Judge {
            claim,
            session,
            allow_raw_evidence,
        } => {
            let url = format!(
                "{}/api/judge?claim={}&session={}&allow_raw_evidence={}",
                base_url(),
                claim,
                session,
                allow_raw_evidence
            );
            match fetch_json(&url).await {
                Ok(v) => print!("{}", render_judge(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::Reliability(args) => {
            let ReliabilityArgs {
                session,
                provider,
                model_family,
                model_version,
                adapter_version,
                task_class,
                toolset,
                repository_class,
                policy_version,
                verifier_version,
                fusion_version,
                compare_model_version,
                compare_adapter_version,
            } = *args;
            let mut url = format!(
                "{}/api/reliability?session={session}&provider={provider}&model_family={model_family}\
                 &model_version={model_version}&adapter_version={adapter_version}&task_class={task_class}\
                 &toolset={toolset}&repository_class={repository_class}&policy_version={policy_version}\
                 &verifier_version={verifier_version}&fusion_version={fusion_version}",
                base_url()
            );
            if let Some(cmv) = compare_model_version {
                url.push_str(&format!("&compare_model_version={cmv}"));
            }
            if let Some(cav) = compare_adapter_version {
                url.push_str(&format!("&compare_adapter_version={cav}"));
            }
            match fetch_json(&url).await {
                Ok(v) => print!("{}", render_reliability(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::Calibration { session } => {
            let url = format!("{}/api/calibration?session={session}", base_url());
            match fetch_json(&url).await {
                Ok(v) => print!("{}", render_calibration(&v)),
                Err(e) => println!("fornax: {e}"),
            }
        }
        Commands::ExportSpool { session, out } => export_spool(&session, &out).await?,
        Commands::Adapter { action } => handle_adapter_action(action)?,
        Commands::Install { adapter } => print_result(adapter_registry::install(adapter)?),
        Commands::Uninstall { adapter } => print_result(adapter_registry::uninstall(adapter)?),
        Commands::Experiment { action } => experiment_ux::handle(action, &fornax_home())?,
        Commands::Policy { action } => handle_policy_action(action).await?,
        Commands::Audit { action } => handle_audit_action(action).await?,
        Commands::Timeline { finding, session } => handle_timeline_action(finding, session).await?,
        Commands::Corpus { action } => corpus_cmd::handle(action, &fornax_home()).await?,
        Commands::Adjudicate { action } => adjudicate_cmd::handle(action, &fornax_home()).await?,
        Commands::Egress { action } => egress_cmd::handle(action, &fornax_home()).await?,
        Commands::Upload { action } => upload_cmd::handle(action, &fornax_home()).await?,
        Commands::Feedback { action } => feedback_cmd::handle(action, &fornax_home()).await?,
        Commands::Receipt { action } => receipt_cmd::handle(action, &fornax_home()).await?,
        Commands::Doctor => println!(
            "{}\nExecution-identity capture (what a finding can be attributed to):\n{}",
            doctor_cmd::report(&fornax_home()).await,
            execution_identity_capture_report()
        ),
    }
    Ok(())
}

/// HORO-1603 AC2/AC5: a static statement of which execution-identity
/// dimensions (`session`, `agent`, `turn`, `task`, `host` -- defined in
/// `horonomy/.github`'s `governance/product/execution-identity-contract.md`)
/// Fornax's own live write path (`AgentEvent`/`Claim`/`Evidence`, persisted
/// by `fornax-daemon`'s `handle_message`) actually populates today.
///
/// Only `session` is captured: every one of those three structs carries a
/// real `session_id: String` field (`fornax-types::{AgentEvent,Claim,
/// Evidence}`), populated from the real native session on the live hook
/// path, and `fornax statusline`'s `latest_finding` segment declares
/// `scope: "session"` when the host confirms it (HORO-1601/1602,
/// `fornax-store::Store::latest_finding_for_session`). `agent`/`turn`/`task`
/// have no field at all on any persisted row -- not a same-named-but-wrong
/// field (there is no false-friend case here, unlike Circinus's `task_id`),
/// just genuinely absent. `CanonicalHostEvent`/`HostEventIdentity`
/// (`fornax-types::host_event`, HORO-1712's canonical-binding library slice)
/// do model `agent_id`/`turn_id`/`parent_agent_id`, but that type is a
/// bounded validation library only -- `fornax-daemon`/`fornax-store` never
/// construct or persist one; reporting those dimensions as captured would
/// be exactly the fabricated-precision failure HORO-1597 exists to close.
/// `host` is implicit: one daemon/one `$FORNAX_HOME` per machine (no
/// `host_id` column on any of the three row types), mirroring every other
/// product's "host" in this contract.
fn execution_identity_capture_report() -> String {
    "session: captured (AgentEvent/Claim/Evidence carry the provider-native session_id; \
     rows written before FORNX-433 (Claude/Codex hooks) or FORNX-462 (Codex tailer) may be \
     filed under the literal \"unknown\" or a rollout file path -- those are flagged \
     legacy_unattributed on read and never rewritten; fornax statusline's latest_finding \
     segment declares scope:\"session\" once the host confirms it) \
     -- agent: captured per event for Claude Code subagents (agent_id/agent_type) and Codex \
     hooks (agent_id), read from the provider payload into event_attribution; claims, \
     evidence and findings are attributed through their source event; no attribution row \
     means unattributed, NOT the root agent, and rows recorded before attribution existed \
     are never backfilled; opencode has no contract mapping and is never read \
     -- turn: captured for Codex hooks only (Claude Code sends no turn_id) -- task: not \
     captured -- lineage: always unknown (no provider hook exposes a parent link) \
     -- evidence pooling is per SESSION by design: a subagent shares its parent's \
     session_id, so its evidence can verify the parent's claims and the reverse; \
     attribution tells you which agent produced a record, it does not partition \
     verification \
     -- host: implicit (one daemon/$FORNAX_HOME per machine; no host_id column on any row) \
     -- fornax status and fornax detail are host-wide (newest findings across all sessions) \
     and say so -- not a defect: partial adoption of the execution-identity contract is \
     expected (horonomy/.github governance/product/\
     execution-identity-contract.md#partial-adoption-is-expected-not-a-defect)"
        .to_string()
}

async fn handle_timeline_action(
    finding: Option<String>,
    session: Option<String>,
) -> anyhow::Result<()> {
    let db_path = fornax_home().join("fornax.db");
    let store = fornax_store::Store::open(&db_path).await?;
    match (finding, session) {
        (Some(finding_id), None) => {
            print!(
                "{}",
                timeline::render_finding_timeline(&store, &finding_id).await?
            );
        }
        (None, Some(session_id)) => {
            print!(
                "{}",
                timeline::render_session_timeline(&store, &session_id).await?
            );
        }
        (Some(_), Some(_)) => {
            anyhow::bail!("fornax timeline: pass exactly one of --finding or --session, not both");
        }
        (None, None) => {
            anyhow::bail!("fornax timeline: pass one of --finding <id> or --session <id>");
        }
    }
    Ok(())
}

async fn handle_audit_action(action: AuditAction) -> anyhow::Result<()> {
    let db_path = fornax_home().join("fornax.db");
    let store = fornax_store::Store::open(&db_path).await?;
    match action {
        AuditAction::Verify => {
            let result = store.verify_audit_chain().await?;
            let diverged = matches!(result, fornax_store::ChainVerification::Diverged { .. });
            println!("{}", render_audit_verification(&result));
            if diverged {
                std::process::exit(1);
            }
        }
        AuditAction::List => {
            let events = store.audit_events().await?;
            print!("{}", render_audit_list(&events));
        }
        AuditAction::Report => {
            let report = store.generate_compliance_report(chrono::Utc::now()).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).expect("ComplianceReport always serializes")
            );
        }
    }
    Ok(())
}

fn render_audit_verification(v: &fornax_store::ChainVerification) -> String {
    match v {
        fornax_store::ChainVerification::Valid => {
            "audit ledger: valid (hash chain intact)".to_string()
        }
        fornax_store::ChainVerification::Diverged {
            first_bad_seq,
            kind,
        } => {
            format!("audit ledger: DIVERGED at seq={first_bad_seq} kind={kind:?}")
        }
    }
}

fn render_audit_list(events: &[fornax_store::AuditLedgerEntry]) -> String {
    if events.is_empty() {
        return "audit ledger: no events recorded\n".to_string();
    }
    let mut out = String::new();
    for e in events {
        out.push_str(&format!(
            "seq={} event_id={} recorded_at={} action={:?} outcome={:?} export_class={} entry_hash={}\n",
            e.seq,
            e.event.event_id,
            e.recorded_at,
            e.event.action,
            e.event.outcome,
            e.export_class,
            e.entry_hash,
        ));
    }
    out
}

async fn handle_policy_action(action: PolicyAction) -> anyhow::Result<()> {
    match action {
        PolicyAction::Status => match fetch_json(&format!("{}/api/policy", base_url())).await {
            Ok(v) => print!("{}", render_policy_status(&v)),
            Err(_) => println!("fornax: daemon unreachable (is `fornax-daemon` running?)"),
        },
        PolicyAction::Import { path } => policy_import(&path).await?,
    }
    Ok(())
}

/// Digests the raw envelope bytes the same way `fornax_types::policy::bundle`
/// digests a verified payload -- used only to compare against `GET
/// /api/policy`'s reported member `payload_digest`s locally, so this CLI
/// command can report "did my import take effect" without needing an ack
/// from the fire-and-forget UDS protocol. This is a best-effort match on
/// the *envelope* file's own payload bytes decoded the same way
/// `verify_bundle` does -- not a re-implementation of verification.
fn compute_payload_digest_hint(envelope_bytes: &[u8]) -> Option<String> {
    let envelope: serde_json::Value = serde_json::from_slice(envelope_bytes).ok()?;
    let payload_b64 = envelope.get("payload_b64")?.as_str()?;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let payload_bytes = STANDARD.decode(payload_b64).ok()?;
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(&payload_bytes);
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("sha256:{hex}"))
}

/// FORNX-123: which artifact kind an imported file names, by its own
/// top-level shape -- an emergency responder must not have to pick the
/// right subcommand. Unknown/ambiguous shape refuses with a clear message
/// rather than guessing.
enum PolicyArtifactKind {
    Bundle,
    Revocation,
}

fn detect_artifact_kind(envelope_bytes: &[u8]) -> anyhow::Result<PolicyArtifactKind> {
    let envelope: serde_json::Value = serde_json::from_slice(envelope_bytes)
        .map_err(|e| anyhow::anyhow!("not valid JSON: {e}"))?;
    let has_bundle_key = envelope.get("bundle_schema_version").is_some();
    let has_revocation_key = envelope.get("revocation_schema_version").is_some();
    match (has_bundle_key, has_revocation_key) {
        (true, false) => Ok(PolicyArtifactKind::Bundle),
        (false, true) => Ok(PolicyArtifactKind::Revocation),
        (true, true) => Err(anyhow::anyhow!(
            "ambiguous artifact: carries both bundle_schema_version and \
             revocation_schema_version -- refusing to guess which kind this is"
        )),
        (false, false) => Err(anyhow::anyhow!(
            "unrecognized artifact: carries neither bundle_schema_version nor \
             revocation_schema_version at the top level"
        )),
    }
}

async fn policy_import(path: &std::path::Path) -> anyhow::Result<()> {
    let envelope_bytes = std::fs::read(path)
        .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
    let envelope_text = String::from_utf8(envelope_bytes.clone())
        .map_err(|e| anyhow::anyhow!("{} is not valid UTF-8: {e}", path.display()))?;

    let kind = match detect_artifact_kind(&envelope_bytes) {
        Ok(k) => k,
        Err(e) => {
            println!("fornax: refusing to import {}: {e}", path.display());
            return Ok(());
        }
    };

    let expected_digest = compute_payload_digest_hint(&envelope_bytes);

    let sock_path = fornax_home().join("fornax.sock");
    let mut stream = match tokio::net::UnixStream::connect(&sock_path).await {
        Ok(s) => s,
        Err(e) => {
            println!(
                "fornax: could not reach fornax-daemon at {} ({e}) -- is it running?",
                sock_path.display()
            );
            return Ok(());
        }
    };
    let msg = match kind {
        PolicyArtifactKind::Bundle => fornax_types::IngestMessage::PolicyBundle {
            envelope: envelope_text,
        },
        PolicyArtifactKind::Revocation => fornax_types::IngestMessage::PolicyRevocation {
            envelope: envelope_text,
        },
    };
    let mut line = serde_json::to_string(&msg)?;
    line.push('\n');
    use tokio::io::AsyncWriteExt;
    stream.write_all(line.as_bytes()).await?;
    drop(stream);

    // Fire-and-forget over UDS carries no ack (FORNX-281 precedent) -- give
    // the daemon a moment to process the message before polling for the
    // result.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let status = match fetch_json(&format!("{}/api/policy", base_url())).await {
        Ok(v) => v,
        Err(_) => {
            println!("fornax: submitted, but could not reach the daemon's HTTP API to confirm");
            return Ok(());
        }
    };

    match kind {
        PolicyArtifactKind::Bundle => {
            let active_digests: Vec<String> = status["active"]["members"]
                .as_array()
                .map(|members| {
                    members
                        .iter()
                        .filter_map(|m| m["payload_digest"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();

            match &expected_digest {
                Some(digest) if active_digests.iter().any(|d| d == digest) => {
                    println!(
                        "fornax: policy bundle imported and is now an active member ({digest})"
                    );
                }
                _ => {
                    if let Some(rejection) = status["last_rejection"].as_object() {
                        println!(
                            "fornax: policy bundle was NOT activated -- {} ({})\n  remediation: {}",
                            rejection
                                .get("message")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown reason"),
                            rejection
                                .get("code")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown_code"),
                            rejection
                                .get("remediation")
                                .and_then(|v| v.as_str())
                                .unwrap_or("none")
                        );
                    } else {
                        println!(
                            "fornax: submitted, but could not confirm activation yet -- \
                             run `fornax policy status` to check current state"
                        );
                    }
                }
            }
        }
        PolicyArtifactKind::Revocation => {
            // A revocation never becomes an "active member" -- there is no
            // digest-in-active-generation check to make here. The issuer
            // lives inside the signed payload, not the plaintext envelope,
            // so there is nothing authenticated client-side to compare
            // against `revocations.max_sequence_by_issuer` -- report the
            // current state instead of a specific "your list took effect"
            // confirmation.
            println!(
                "fornax: revocation list submitted -- run `fornax policy status` to confirm \
                 the issuer's max_sequence advanced and see the current revocation count"
            );
            if let Some(revocations) = status.get("revocations") {
                println!(
                    "  revocations: entry_count={} unrecognized_entry_count={} max_sequence_by_issuer={}",
                    revocations
                        .get("entry_count")
                        .unwrap_or(&serde_json::Value::Null),
                    revocations
                        .get("unrecognized_entry_count")
                        .unwrap_or(&serde_json::Value::Null),
                    revocations
                        .get("max_sequence_by_issuer")
                        .unwrap_or(&serde_json::Value::Null),
                );
            }
        }
    }
    Ok(())
}

fn render_policy_status(v: &serde_json::Value) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "configured: {}  degraded: {}  loaded_slot: {}\n",
        v.get("configured").unwrap_or(&serde_json::Value::Null),
        v.get("degraded").unwrap_or(&serde_json::Value::Null),
        v.get("loaded_slot")
            .and_then(|s| s.as_str())
            .unwrap_or("none")
    ));
    // FORNX-123: posture is rendered as its own line, never collapsed into
    // the pre-existing `degraded` boolean above -- `degraded` and `posture`
    // answer different questions (see `compute_posture`'s doc comment).
    if let Some(posture) = v.get("posture") {
        out.push_str(&format!("posture: {posture}\n"));
    }
    if let Some(revocations) = v.get("revocations") {
        out.push_str(&format!(
            "revocations: entry_count={} unrecognized_entry_count={} max_sequence_by_issuer={}\n",
            revocations
                .get("entry_count")
                .unwrap_or(&serde_json::Value::Null),
            revocations
                .get("unrecognized_entry_count")
                .unwrap_or(&serde_json::Value::Null),
            revocations
                .get("max_sequence_by_issuer")
                .unwrap_or(&serde_json::Value::Null),
        ));
    }
    if let Some(tiers) = v.get("freshness").and_then(|f| f.get("tier_by_risk")) {
        out.push_str(&format!(
            "freshness (baseline): low={} elevated={} high={} critical={}\n",
            tiers.get("low").unwrap_or(&serde_json::Value::Null),
            tiers.get("elevated").unwrap_or(&serde_json::Value::Null),
            tiers.get("high").unwrap_or(&serde_json::Value::Null),
            tiers.get("critical").unwrap_or(&serde_json::Value::Null),
        ));
    }
    if let Some(members) = v
        .get("active")
        .and_then(|a| a.get("members"))
        .and_then(|m| m.as_array())
    {
        out.push_str(&format!("active generation members: {}\n", members.len()));
        for m in members {
            out.push_str(&format!(
                "  - policy_id={} sequence={} revision={} verified_by={} expires_at={}\n",
                m.get("policy_id").unwrap_or(&serde_json::Value::Null),
                m.get("sequence").unwrap_or(&serde_json::Value::Null),
                m.get("revision").unwrap_or(&serde_json::Value::Null),
                m.get("verified_by").unwrap_or(&serde_json::Value::Null),
                m.get("expires_at").unwrap_or(&serde_json::Value::Null),
            ));
        }
    } else {
        out.push_str("active generation: none\n");
    }
    if let Some(diags) = v.get("diagnostics").and_then(|d| d.as_array()) {
        if !diags.is_empty() {
            out.push_str(&format!("diagnostics ({}):\n", diags.len()));
            for d in diags {
                out.push_str(&format!(
                    "  - [{}] {}: {}\n",
                    d.get("severity").unwrap_or(&serde_json::Value::Null),
                    d.get("code").unwrap_or(&serde_json::Value::Null),
                    d.get("message").and_then(|m| m.as_str()).unwrap_or(""),
                ));
            }
        }
    }
    if let Some(rejection) = v.get("last_rejection").and_then(|r| r.as_object()) {
        out.push_str(&format!(
            "last_rejection: [{}] {}\n",
            rejection.get("code").unwrap_or(&serde_json::Value::Null),
            rejection
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or(""),
        ));
    }
    // FORNX-311: rendered as its own line, one of 8 outcomes -- never
    // collapsed into a boolean.
    match v.get("last_poll") {
        Some(poll) if !poll.is_null() => {
            out.push_str(&format!(
                "last_poll: [{}] {} (bundles_received={} consecutive_failures={} \
                 attempted_at={} next_attempt_at={})\n",
                poll.get("outcome").unwrap_or(&serde_json::Value::Null),
                poll.get("detail").and_then(|m| m.as_str()).unwrap_or(""),
                poll.get("bundles_received")
                    .unwrap_or(&serde_json::Value::Null),
                poll.get("consecutive_failures")
                    .unwrap_or(&serde_json::Value::Null),
                poll.get("attempted_at").unwrap_or(&serde_json::Value::Null),
                poll.get("next_attempt_at")
                    .unwrap_or(&serde_json::Value::Null),
            ));
        }
        _ => out.push_str("last_poll: none (no poll cycle has completed yet)\n"),
    }
    out
}

fn print_result(result: adapter_registry::AdapterActionResult) {
    println!("{}", result.message);
}

fn host_spi_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn bounded_text(value: &str, max_chars: usize) -> String {
    let mut rendered = String::new();
    for (index, ch) in value.chars().enumerate() {
        if index >= max_chars {
            rendered.push('…');
            break;
        }
        if ch.is_control() {
            rendered.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            rendered.push(ch);
        }
    }
    rendered
}

fn bounded_value(value: &str, max_chars: usize) -> (String, bool) {
    let mut chars = value.chars();
    let bounded = chars.by_ref().take(max_chars).collect::<String>();
    let truncated = chars.next().is_some();
    (bounded, truncated)
}

fn host_observation_json() -> serde_json::Value {
    serde_json::json!({
        "installation": "unknown",
        "trust": "unknown",
        "native_observation": "not_observed"
    })
}

fn inspection_envelope(
    id: &str,
    outcome: &str,
    reasons: Vec<&str>,
    verification_state: &str,
    result: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "operation": "inspect",
        "adapter_id": if host_spi_id(id) { serde_json::Value::String(id.to_string()) } else { serde_json::Value::Null },
        "outcome": outcome,
        "reasons": reasons,
        "result": result,
        "verification_state": verification_state
    })
}

fn print_builtin_inspection(
    id: &str,
    adapter: &'static dyn adapter_registry::AdapterPlugin,
    json: bool,
) -> anyhow::Result<()> {
    let (target, path_truncated) = bounded_value(&adapter.target_path().display().to_string(), 512);
    if json {
        let envelope = inspection_envelope(
            id,
            "success",
            Vec::new(),
            "not_applicable",
            serde_json::json!({
                "origin": "builtin",
                "adapter": {
                    "id": adapter.id(),
                    "display_name": adapter.display_name(),
                    "summary": adapter.summary(),
                    "target": {
                        "path": target,
                        "path_truncated": path_truncated
                    }
                },
                "external_registration": null,
                "declared_configuration_operations": null,
                "configuration_dispatch_registration": "enabled",
                "host": host_observation_json(),
                "executable_driver": {
                    "code_trust": "not_applicable_data_only_descriptor",
                    "availability": "unavailable_through_this_descriptor"
                }
            }),
        );
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    } else {
        println!(
            "{} ({})\n  {}\n  config: {}\n  registration origin: built-in\n  external registration metadata: not applicable\n  host installation: unknown\n  host trust: unknown\n  native observation: not observed",
            adapter.display_name(),
            adapter.id(),
            adapter.summary(),
            bounded_text(&adapter.target_path().display().to_string(), 512)
        );
    }
    Ok(())
}

fn print_registration_inspection(
    id: &str,
    inspection: adapter_store::RegistrationInspection,
    json: bool,
) -> anyhow::Result<()> {
    if inspection.entry.kind == fornax_store::adapter_registry::RegistrationKind::HostAdapterV1 {
        return print_host_registration_inspection(id, inspection, json);
    }
    let adapter = inspection.manifest.as_ref();
    let mut reasons = inspection.reason.into_iter().collect::<Vec<_>>();
    if inspection.registry_schema_version == Some(0) {
        reasons.push("legacy_registry_schema_version_zero");
    }
    if inspection.registry_schema_version.is_none() {
        reasons.push("legacy_registry_schema_version_omitted");
    }
    if !host_spi_id(id) {
        reasons.push("config_id_outside_host_spi_namespace");
    }
    if json {
        let registration = &inspection.entry;
        let (target_path, target_path_truncated) = adapter
            .map(|manifest| bounded_value(&manifest.target_path.display().to_string(), 512))
            .unwrap_or_default();
        let adapter_view = adapter.map(|manifest| {
            serde_json::json!({
                "id": manifest.id,
                "display_name": manifest.display_name,
                "summary": manifest.summary,
                "target": {
                    "format": "json",
                    "path": target_path,
                    "path_truncated": target_path_truncated
                },
                "manifest_provenance": {
                    "value": manifest.provenance,
                    "verification": "unverified"
                }
            })
        });
        let (registered_at, registered_at_truncated) =
            bounded_value(&registration.registered_at, 128);
        let (manifest_digest, manifest_digest_truncated) = bounded_value(&registration.digest, 80);
        let (source_path, source_path_truncated) = bounded_value(&registration.source_path, 512);
        let result = serde_json::json!({
            "origin": "external_data_only",
            "adapter": adapter_view,
            "registration": {
                "id": registration.id,
                "enabled": registration.enabled,
                "registry_schema_version": inspection.registry_schema_version,
                "registered_at": registered_at,
                "registered_at_truncated": registered_at_truncated,
                "manifest_digest": manifest_digest,
                "manifest_digest_truncated": manifest_digest_truncated,
                "source_path": source_path,
                "source_path_truncated": source_path_truncated,
                "source_path_verification": "unverified_display_only",
                "owned_manifest_file": if inspection.reason == Some("invalid_owned_filename")
                    || inspection.reason == Some("invalid_registration_id") {
                    None
                } else {
                    Some(registration.manifest_file.as_str())
                }
            },
            "load_state": inspection.load_state,
            "configuration_dispatch_registration": match inspection.load_state {
                "enabled_valid" => "enabled",
                "disabled" => "disabled",
                _ => "rejected",
            },
            "declared_configuration_operations": adapter.map(|manifest| {
                manifest.capabilities.iter().map(|capability| capability.as_str()).collect::<Vec<_>>()
            }),
            "host": host_observation_json(),
            "executable_driver": {
                "code_trust": "not_applicable_data_only_descriptor",
                "availability": "unavailable_through_this_descriptor"
            }
        });
        let verification = if inspection.reason.is_some() {
            "failed"
        } else {
            "unverified"
        };
        let envelope = inspection_envelope(id, "success", reasons, verification, result);
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    } else {
        let entry = &inspection.entry;
        let state = match inspection.load_state {
            "enabled_valid" => "owned-copy integrity: matches recorded digest",
            "disabled" => "owned-copy integrity: matches recorded digest",
            _ => "owned-copy integrity: rejected",
        };
        if let Some(manifest) = adapter {
            println!(
                "{} ({})\n  {}\n  config: {}",
                bounded_text(&manifest.display_name, 64),
                bounded_text(&manifest.id, 64),
                bounded_text(&manifest.summary, 200),
                bounded_text(&manifest.target_path.display().to_string(), 512)
            );
        } else {
            println!("{} registration", bounded_text(&entry.id, 64));
        }
        println!(
            "  registration origin: external data-only\n  registration state: {}\n  registry schema version: {}{}\n  configuration dispatch registration: {}\n  enabled: {}\n  registered at: {}\n  pinned digest: {}\n  recorded source path: {} (unverified; display only; never re-read)\n  {}\n  declared configuration operations: {}\n  host installation: unknown\n  host trust: unknown\n  native observation: not observed\n  executable driver/code trust: not applicable to this data-only descriptor",
            inspection.load_state,
            inspection.registry_schema_version.map(|version| version.to_string()).unwrap_or_else(|| "omitted (effective legacy1)".to_owned()),
            if inspection.registry_schema_version == Some(0) { " (legacy S6 record; preserved)" } else { "" },
            if entry.enabled && inspection.reason.is_none() { "enabled" } else { "unavailable" },
            entry.enabled,
            bounded_text(&entry.registered_at, 128),
            bounded_text(&entry.digest, 80),
            bounded_text(&entry.source_path, 512),
            state,
            adapter.map(|manifest| manifest.capabilities.iter().map(|capability| capability.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_else(|| "unavailable because the owned manifest did not validate".to_string())
        );
        if let Some(reason) = inspection.reason {
            println!("  reason: {reason}");
        }
        if !host_spi_id(id) {
            println!("  host SPI adapter_id: unavailable for this configuration id");
        }
    }
    Ok(())
}

fn host_compatibility(declarations: &serde_json::Value) -> serde_json::Value {
    // These fields are schema-bounded to signed32-bit positive integers;
    // their numeric forms (including1.0/1e0) are exactly representable here.
    let protocols = declarations["protocol_versions"]
        .as_array()
        .is_some_and(|versions| versions.iter().any(|version| version.as_f64() == Some(1.0)));
    let minimum = declarations["contract_version_range"]["minimum"].as_f64();
    let maximum = declarations["contract_version_range"]["maximum"].as_f64();
    serde_json::json!({"protocol_v1_declared": protocols, "contract_v1_declared": minimum.zip(maximum).is_some_and(|(minimum, maximum)| minimum <= 1.0 && maximum >= 1.0), "runtime_negotiation": "not_observed"})
}

fn print_host_registration_inspection(
    id: &str,
    inspection: adapter_store::RegistrationInspection,
    json: bool,
) -> anyhow::Result<()> {
    let declarations = inspection
        .host_manifest
        .as_ref()
        .map(adapter_store::host_declaration_view)
        .transpose()?;
    let mut reasons: Vec<&str> = inspection.reason.into_iter().collect();
    reasons.push("execution_boundary_unavailable");
    let entry = &inspection.entry;
    if json {
        let (source_path, source_path_truncated) = bounded_value(&entry.source_path, 512);
        let (registered_at, registered_at_truncated) = bounded_value(&entry.registered_at, 128);
        let result = serde_json::json!({
            "origin":"external_host_descriptor", "registration":{"id":entry.id,"kind":"host-adapter-v1","enabled":entry.enabled,"registry_schema_version":inspection.registry_schema_version,"manifest_digest":entry.digest,"owned_manifest_file":entry.manifest_file,"source_path":source_path,"source_path_truncated":source_path_truncated,"source_path_verification":"unverified_display_only","registered_at":registered_at,"registered_at_truncated":registered_at_truncated},
            "load_state":inspection.load_state, "declared_manifest":declarations,
            "compatibility":declarations.as_ref().map(host_compatibility),
            "host":host_observation_json(),
            "executable_driver":{"implementation_trust":"not_granted","execution_observation":"not_observed","availability":"execution_boundary_unavailable"},
            "configuration_dispatch_registration":"not_applicable_host_descriptor"
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&inspection_envelope(
                id,
                "success",
                reasons,
                if inspection.reason.is_some() {
                    "failed"
                } else {
                    "unverified"
                },
                result
            ))?
        );
    } else {
        println!("{} host descriptor\n  registration kind: host-adapter-v1\n  desired enabled state: {}\n  pinned digest: {}\n  recorded source path: {} (unverified; display only)\n  load state: {}\n  implementation trust: not granted\n  host installation: unknown\n  native observation: not observed\n  execution availability: execution_boundary_unavailable", bounded_text(id,64),entry.enabled,bounded_text(&entry.digest,80),bounded_text(&entry.source_path,512),inspection.load_state);
        if let Some(reason) = inspection.reason {
            println!("  reason: {reason}");
        }
        if let Some(declarations) = declarations {
            println!(
                "  declared metadata (partial; configuration schema omitted): {}",
                serde_json::to_string(&declarations)?
            );
        }
    }
    Ok(())
}

fn operation_envelope(
    operation: &str,
    id: &str,
    outcome: &str,
    reasons: Vec<&str>,
    verification: &str,
    result: serde_json::Value,
) -> serde_json::Value {
    let mut envelope = inspection_envelope(id, outcome, reasons, verification, result);
    envelope["operation"] = serde_json::json!(operation);
    envelope
}

fn report_mutation_error(
    operation: &str,
    id: &str,
    error: anyhow::Error,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        let mutating = matches!(operation, "register" | "unregister" | "enable" | "disable");
        let owner = error.downcast_ref::<fornax_store::adapter_registry::RegistryError>();
        let code = owner
            .map(|error| error.code_str())
            .or_else(|| {
                error
                    .downcast_ref::<fornax_types::HostManifestRejection>()
                    .map(|error| error.reason_code())
            })
            .unwrap_or("registration_refused");
        let committed = owner.is_some_and(|error| error.index_published());
        let cleanup = owner.is_some_and(|error| {
            error.code() == fornax_store::adapter_registry::RegistryErrorCode::CleanupFailed
        });
        let envelope = operation_envelope(
            operation,
            id,
            if committed || cleanup {
                "partial"
            } else if mutating {
                "refused"
            } else {
                "failed"
            },
            vec![code],
            if committed || cleanup {
                "unverified"
            } else {
                "failed"
            },
            serde_json::json!({"publication":if committed {"committed"} else if cleanup {"not_committed_inert_orphan_possible"} else {"not_confirmed"},"lock_or_directory_creation_possible":mutating,"automatic_retry":false}),
        );
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    }
    Err(error)
}

fn handle_adapter_info(id: String, json: bool) -> anyhow::Result<()> {
    if id.len() > 64 {
        let failure = adapter_store::InspectionFailure {
            reason: "unknown_adapter_id",
        };
        return print_inspection_failure(&id, failure, json);
    }
    if let Some(adapter) = adapter_registry::built_in(&id) {
        return print_builtin_inspection(&id, adapter, json);
    }
    match adapter_store::inspect_registration(&fornax_home(), &id) {
        Ok(inspection) => print_registration_inspection(&id, inspection, json),
        Err(failure) => print_inspection_failure(&id, failure, json),
    }
}

fn print_inspection_failure(
    id: &str,
    failure: adapter_store::InspectionFailure,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        let envelope = inspection_envelope(
            id,
            "failed",
            vec![failure.reason],
            "failed",
            serde_json::json!({"load_state": "unavailable"}),
        );
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    }
    anyhow::bail!("adapter inspection failed ({})", failure.reason)
}

fn handle_registry_mutation(operation: &str, id: String, json: bool) -> anyhow::Result<()> {
    let result = match operation {
        "enable" => adapter_store::set_enabled(&fornax_home(), &id, true),
        "disable" => adapter_store::set_enabled(&fornax_home(), &id, false),
        _ => adapter_store::remove(&fornax_home(), &id),
    };
    if let Err(error) = result {
        return report_mutation_error(operation, &id, error, json);
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&operation_envelope(
                operation,
                &id,
                "success",
                Vec::new(),
                "verified",
                serde_json::json!({"registry_mutation":"verified","running_execution_stop":"not_claimed","host_configuration_mutation":"not_performed"})
            ))?
        );
    } else {
        println!(
            "{} {id} registration.",
            match operation {
                "enable" => "Enabled",
                "disable" => "Disabled",
                _ => "Removed",
            }
        );
    }
    Ok(())
}

fn handle_adapter_action(action: AdapterAction) -> anyhow::Result<()> {
    match action {
        AdapterAction::List { json } => {
            if json {
                let snapshot = match fornax_store::adapter_registry::read_registry(&fornax_home()) {
                    Ok(snapshot) => snapshot,
                    Err(error) => return report_mutation_error("list", "", error.into(), true),
                };
                let mut entries = Vec::new();
                for adapter in adapter_registry::registry() {
                    entries.push(serde_json::json!({"id": adapter.id(), "kind": "config-v1", "dispatch": "available"}));
                }
                for entry in snapshot.entries() {
                    if !entries
                        .iter()
                        .any(|existing| existing["id"].as_str() == Some(entry.id()))
                    {
                        entries.push(serde_json::json!({"id": entry.id(), "kind": entry.kind(), "enabled": entry.enabled(), "dispatch": "not_granted_by_registration"}));
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&operation_envelope(
                        "list",
                        "",
                        "success",
                        Vec::new(),
                        "unverified",
                        serde_json::json!({"adapters":entries,"host_observation":"not_observed"})
                    ))?
                );
                return Ok(());
            }
            let snapshot = fornax_store::adapter_registry::read_registry(&fornax_home())?;
            for entry in snapshot.entries() {
                if entry.kind() == fornax_store::adapter_registry::RegistrationKind::HostAdapterV1 {
                    println!(
                        "{}  host descriptor; desired enabled: {}; execution_boundary_unavailable",
                        bounded_text(entry.id(), 64),
                        entry.enabled()
                    );
                }
            }
            println!("Known Fornax adapters:");
            for adapter in adapter_registry::registry() {
                println!(
                    "  {:<12} {}\n               {}\n               config: {}",
                    adapter.id(),
                    adapter.display_name(),
                    adapter.summary(),
                    adapter.target_path().display()
                );
            }
            let rejections = adapter_registry::rejections();
            if !rejections.is_empty() {
                println!("\nRejected entries (not loaded):");
                for r in rejections {
                    println!("  {:<12} {}", r.id, r.reason);
                }
            }
            Ok(())
        }
        AdapterAction::Doctor { adapter } => {
            let result = adapter_registry::doctor(adapter)?;
            println!(
                "{} ({}): {}",
                adapter.display_name(),
                adapter.id(),
                result.message
            );
            Ok(())
        }
        AdapterAction::Plan { adapter, json } => {
            let result = adapter_registry::plan(adapter)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("{}", result.message);
            }
            Ok(())
        }
        AdapterAction::Register {
            manifest,
            confirm_digest,
            json,
        } => {
            let outcome =
                match adapter_store::register(&fornax_home(), &manifest, confirm_digest.as_deref())
                {
                    Ok(outcome) => outcome,
                    Err(error) => return report_mutation_error("register", "", error, json),
                };
            match outcome {
                adapter_store::RegisterOutcome::Reviewed {
                    manifest: m,
                    digest,
                } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": "reviewed",
                                "id": m.id,
                                "display_name": m.display_name,
                                "digest": digest,
                            }))?
                        );
                    } else {
                        println!(
                            "Adapter manifest reviewed -- NOT registered.\n\n  id              {}\n  display name    {}\n  summary         {}\n  target file     {} ({:?})\n  provenance      {}  (unverified, declared by the manifest)\n  digest          {}\n\nRegistering grants Fornax permission to add and remove exactly the\noperations declared above, in exactly that one file. Fornax never\nexecutes anything from a manifest.\n\nTo register, re-run with the digest shown above:\n\n  fornax adapter register --manifest {} --confirm-digest {}",
                            m.id,
                            m.display_name,
                            m.summary,
                            m.target_path.display(),
                            m.target_format,
                            m.provenance,
                            digest,
                            manifest.display(),
                            digest
                        );
                    }
                    Ok(())
                }
                adapter_store::RegisterOutcome::HostReviewed {
                    manifest: descriptor,
                    digest,
                    registry_upgrade,
                } => {
                    let declarations = adapter_store::host_declaration_view(&descriptor)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&operation_envelope(
                                "register",
                                descriptor.id(),
                                "refused",
                                vec![
                                    "digest_confirmation_required",
                                    "execution_boundary_unavailable"
                                ],
                                "unverified",
                                serde_json::json!({"registration":"not_registered","manifest_digest":digest,"compatibility":host_compatibility(&declarations),"declared_manifest":declarations,"registry_upgrade_on_confirmation":registry_upgrade,"older_mutators_must_be_quiesced":registry_upgrade,"implementation_trust":"not_granted","review_does_not_execute":true})
                            ))?
                        );
                    } else {
                        println!("Host descriptor reviewed -- NOT registered.\n  id: {}\n  digest: {}\n  declarations (partial; configuration schema omitted): {}\n  registry upgrade to v2 on confirmation: {}\n  Quiesce old registry mutators before this upgrade; older readers refuse v2.\n  Confirmation registers descriptor bytes only. No code trust, host installation or native observation is granted.\n  Run: fornax adapter register --manifest {} --confirm-digest {}",descriptor.id(),digest,serde_json::to_string(&declarations)?,registry_upgrade,bounded_text(&manifest.to_string_lossy(), 1024),digest);
                    }
                    Ok(())
                }
                adapter_store::RegisterOutcome::HostRegistered { id } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&operation_envelope(
                                "register",
                                &id,
                                "success",
                                vec!["execution_boundary_unavailable"],
                                "unverified",
                                serde_json::json!({"registration":"registered","enabled":false,"implementation_trust":"not_granted","host_installation":"unknown","native_observation":"not_observed"})
                            ))?
                        );
                    } else {
                        println!("Registered {id} as a disabled host descriptor. Implementation trust is not granted; execution_boundary_unavailable.");
                    }
                    Ok(())
                }
                adapter_store::RegisterOutcome::Registered { id } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&operation_envelope(
                                "register",
                                &id,
                                "success",
                                Vec::new(),
                                "verified",
                                serde_json::json!({"registration":"registered","enabled":true,"kind":"config-v1","host_configuration_mutation":"not_performed","implementation_execution":"not_performed"})
                            ))?
                        );
                    } else {
                        println!("Registered {id}. Run 'fornax adapter plan {id}' to preview its install.");
                    }
                    Ok(())
                }
            }
        }
        AdapterAction::Info { id, json } => handle_adapter_info(id, json),
        AdapterAction::Enable { id, json } => handle_registry_mutation("enable", id, json),
        AdapterAction::Disable { id, json } => handle_registry_mutation("disable", id, json),
        AdapterAction::Remove { id, json } => handle_registry_mutation("unregister", id, json),
    }
}

pub(crate) fn fornax_home() -> std::path::PathBuf {
    std::env::var("FORNAX_HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| dirs_home().join(".fornax"))
}

pub(crate) fn dirs_home() -> std::path::PathBuf {
    std::env::var("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
}

/// Writes one envelope JSON file into `<out>/pending/<id>.json`, internally
/// tagged with `"type"` alongside the value's own fields — matching how
/// `#[serde(tag = "type")]` on a newtype-of-struct enum variant serializes,
/// without depending on that enum type directly (it lives in a separate
/// repo/crate; fornax-core intentionally has no dependency on fornax-cloud).
fn write_envelope(
    pending_dir: &std::path::Path,
    type_tag: &str,
    id: uuid::Uuid,
    value: &impl serde::Serialize,
) -> anyhow::Result<()> {
    let mut obj = serde_json::to_value(value)?;
    obj.as_object_mut()
        .expect("envelope payload must serialize to a JSON object")
        .insert(
            "type".to_string(),
            serde_json::Value::String(type_tag.to_string()),
        );
    let final_path = pending_dir.join(format!("{id}.json"));
    let tmp_path = pending_dir.join(format!("{id}.json.tmp"));
    std::fs::write(&tmp_path, serde_json::to_vec(&obj)?)?;
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

async fn export_spool(session: &str, out: &std::path::Path) -> anyhow::Result<()> {
    let db_path = fornax_home().join("fornax.db");
    let store = fornax_store::Store::open(&db_path).await?;
    export_spool_from_store(&store, session, out).await
}

/// Does the actual read + write work for `export_spool`, taking an
/// already-open `Store` so it can be exercised in tests without touching
/// `$FORNAX_HOME` (which is process-global and unsafe to mutate per-test).
async fn export_spool_from_store(
    store: &fornax_store::Store,
    session: &str,
    out: &std::path::Path,
) -> anyhow::Result<()> {
    let events = store.events_for_session(session).await?;
    let claims = store.claims_for_session(session).await?;
    // FORNX-441: this spool is what `fornax-cloud`'s sync pipeline
    // ultimately ingests -- a forged, unregistered-sensor, or
    // `Unknown`-origin row synced here would reach the cloud worker's own
    // verdict computation with no provenance check ever having run on it.
    // Session-scoped admission (not claim-scoped): export is per-session,
    // not per-claim.
    let admitted_read = store.admitted_evidence_for_session(session).await?;
    if !admitted_read.failed.is_empty() {
        eprintln!(
            "fornax: {} of {} evidence rows for session {session} failed to deserialize and were not exported: {}",
            admitted_read.failed.len(),
            admitted_read.admitted.len() + admitted_read.failed.len(),
            admitted_read
                .failed
                .iter()
                .map(|f| format!("{} ({})", f.id, f.error))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !admitted_read.rejected.is_empty() {
        eprintln!(
            "fornax: {} evidence row(s) for session {session} refused admission and were not exported",
            admitted_read.rejected.len()
        );
    }
    let evidence = admitted_read.admitted;
    let capabilities = store.capabilities_for_session(session).await?;

    let pending_dir = out.join("pending");
    std::fs::create_dir_all(&pending_dir)?;

    for e in &events {
        write_envelope(&pending_dir, "event", e.id, e)?;
    }
    for c in &claims {
        write_envelope(&pending_dir, "claim", c.id, c)?;
    }
    for ev in &evidence {
        write_envelope(&pending_dir, "evidence", ev.id, ev)?;
    }
    for caps in &capabilities {
        // RuntimeCapabilities carries no id of its own on the wire (the
        // cloud backend keys these on (device_id, provider), never on an
        // envelope id — see fornax-cloud's fornax-uploader::types::IngestMessage
        // ::canonical_id doc comment) — synthesize one purely for the spool
        // filename, matching that same convention.
        //
        // FORNX-155: the domain `RuntimeCapabilities` now carries
        // `schema_version`/`signals`. FORNX-301 additively includes both of
        // those, plus `session_id`, on the exported wire shape so
        // fornax-cloud can receive the rich per-signal taxonomy instead of
        // only the down-projected bools — the nine legacy flat-bool keys
        // remain unchanged, since `fornax-cloud`'s `device_capabilities`
        // worker-gate consumer still reads exactly those. See
        // `fornax_types::capabilities::LegacyCapabilitiesWire`'s doc comment.
        let mut legacy = fornax_types::LegacyCapabilitiesWire::from(caps);
        legacy.session_id = Some(session.to_string());
        write_envelope(&pending_dir, "capabilities", uuid::Uuid::new_v4(), &legacy)?;
    }

    println!(
        "exported session {session}: {} event(s), {} claim(s), {} evidence, {} capabilities -> {}",
        events.len(),
        claims.len(),
        evidence.len(),
        capabilities.len(),
        pending_dir.display()
    );
    Ok(())
}

/// Header the daemon stamps on every HTTP response with its `$FORNAX_HOME`
/// identity — see `fornax_types::home_identity` and
/// `fornax-daemon`'s `stamp_home_identity` middleware (FORNX-339).
const HOME_IDENTITY_HEADER: &str = "x-fornax-home-id";

async fn fetch_json(url: &str) -> anyhow::Result<serde_json::Value> {
    let response = reqwest::get(url)
        .await
        .map_err(|_| anyhow::anyhow!("daemon unreachable (is `fornax-daemon` running?)"))?;
    verify_daemon_identity(&response)?;
    Ok(response.json::<serde_json::Value>().await?)
}

/// FORNX-346: `POST` counterpart of [`fetch_json`] -- same daemon-identity
/// verification, for the one endpoint (`/api/acquire-evidence`) that
/// performs a real side effect and so is not a `GET`.
async fn post_json(url: &str) -> anyhow::Result<serde_json::Value> {
    let client = reqwest::Client::new();
    let response = client
        .post(url)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("daemon unreachable (is `fornax-daemon` running?)"))?;
    verify_daemon_identity(&response)?;
    Ok(response.json::<serde_json::Value>().await?)
}

/// FORNX-339: refuse to trust a response from a daemon that isn't serving
/// this process's own `$FORNAX_HOME` — fail closed (an error, surfaced by
/// every call site as `UNAVAILABLE`-style text) rather than silently
/// showing another session's evidence. This is the actual invariant: a
/// client must be able to prove which daemon/home it's talking to, and any
/// mismatch is a hard stop, never a best-effort guess.
fn verify_daemon_identity(response: &reqwest::Response) -> anyhow::Result<()> {
    let expected = fornax_types::home_identity(&fornax_home());
    match read_daemon_identity(response) {
        Some(actual) if actual == expected => Ok(()),
        Some(actual) => Err(anyhow::anyhow!(
            "UNAVAILABLE: daemon identity mismatch (this daemon is serving a different \
             $FORNAX_HOME than expected: got {actual}, expected {expected}) -- another \
             session's daemon is bound to this port; set a distinct FORNAX_HTTP_PORT per \
             session or stop the other daemon first (FORNX-339)"
        )),
        None => Err(anyhow::anyhow!(
            "UNAVAILABLE: daemon did not report its $FORNAX_HOME identity -- refusing to trust \
             its response (FORNX-339)"
        )),
    }
}

/// The raw value of [`HOME_IDENTITY_HEADER`], or `None` when the daemon did
/// not send a readable one.
///
/// Split out of [`verify_daemon_identity`] so that a caller which must
/// distinguish *mismatched* from *not reported* — the statusline provider,
/// which renders those as two different bounded reason codes (HORO-1567) —
/// can do so without string-matching on an error message. The FORNX-339
/// comparison itself stays in one place: this returns what the daemon
/// claimed, and nothing here decides whether that is acceptable.
fn read_daemon_identity(response: &reqwest::Response) -> Option<&str> {
    response
        .headers()
        .get(HOME_IDENTITY_HEADER)
        .and_then(|v| v.to_str().ok())
}

fn render_status_line(v: &serde_json::Value) -> String {
    let Some(latest) = v.get("latest").filter(|l| !l.is_null()) else {
        return "🛡 fornax: no findings yet".to_string();
    };
    let verdict = latest
        .get("verdict")
        .and_then(|s| s.as_str())
        .unwrap_or("unknown");
    let icon = verdict_icon(verdict);
    // `/api/status` without `?session=` is the newest finding across every
    // session on this machine; say so rather than let it read as "this
    // session's" (FORNX-465). Only a daemon-confirmed session-scoped answer
    // is left unlabelled.
    let scope = if v.get("session_scoped").and_then(|b| b.as_bool()) == Some(true) {
        ""
    } else {
        " (host-wide)"
    };
    format!("{icon} {}{scope}", verdict.to_uppercase())
}

fn verdict_icon(verdict: &str) -> &'static str {
    match verdict {
        "verified" => "🛡 ✓",
        "contradicted" => "🛡 ✕",
        "unverified" => "🛡 ?",
        "review" => "🛡 !",
        "unavailable" => "🛡 —",
        _ => "🛡",
    }
}

/// Why there is nothing to show yet, and the next step. "No findings" reads
/// the same whether no agent ever reported in or events arrived but no claim
/// was checked, and the two need different actions.
fn no_findings_explanation(observed: Option<&serde_json::Value>) -> String {
    let count = |key: &str| observed.and_then(|o| o.get(key)).and_then(|n| n.as_i64());
    match (count("events"), count("sessions"), count("claims")) {
        (Some(0), _, _) => "No findings recorded yet. No agent session has reported to this daemon. \
            Install an adapter (`fornax adapter list`, `fornax install <adapter>`), trust its hooks \
            inside the agent (Codex: `/hooks`), then start a session."
            .to_string(),
        (Some(events), Some(sessions), Some(0)) => format!(
            "No findings recorded yet. {events} event(s) from {sessions} session(s) were captured, \
             but no agent claim has been checked, so there is nothing to verify. Findings need an agent \
             claim that tests passed: Codex claims are read from the rollout by the daemon's Codex capture \
             (`fornax doctor` shows whether it is on), Claude Code claims by its Stop hook."
        ),
        _ => "No findings recorded yet.".to_string(),
    }
}

/// A claim is the agent's whole final message, often several lines with a
/// code block; `detail` shows one readable line of it.
fn one_line_claim(claim: &str) -> String {
    const MAX: usize = 240;
    let flat = claim.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= MAX {
        return flat;
    }
    let cut: String = flat.chars().take(MAX).collect();
    format!("{cut}…")
}

fn print_detail(v: &serde_json::Value) {
    let empty = vec![];
    let findings = v
        .get("findings")
        .and_then(|f| f.as_array())
        .unwrap_or(&empty);
    if findings.is_empty() {
        println!("{}", no_findings_explanation(v.get("observed")));
        return;
    }
    println!("Host-wide: recent findings across all sessions on this machine.\n");
    for f in findings {
        let verdict = f.get("verdict").and_then(|s| s.as_str()).unwrap_or("?");
        let claim = f.get("claim_text").and_then(|s| s.as_str()).unwrap_or("");
        let rationale = f.get("rationale").and_then(|s| s.as_str()).unwrap_or("");
        let verifier = f
            .get("verifier_name")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let when = f.get("computed_at").and_then(|s| s.as_str()).unwrap_or("");
        let session = f.get("session_id").and_then(|s| s.as_str()).unwrap_or("?");
        let session_note = match f.get("attribution").and_then(|s| s.as_str()) {
            Some("legacy_unattributed") => " (legacy: not a native session identity)",
            _ => "",
        };
        println!("{} {}", verdict_icon(verdict), verdict.to_uppercase());
        println!("  session:   {session}{session_note}");
        if let Some(agent) = f.get("agent_id").and_then(|s| s.as_str()) {
            let kind = f.get("agent_type").and_then(|s| s.as_str()).unwrap_or("?");
            println!("  agent:     {agent} ({kind})");
        }
        println!("  claim:     {}", one_line_claim(claim));
        println!("  rationale: {rationale}");
        println!("  verifier:  {verifier}");
        println!("  when:      {when}");
        println!();
    }
}

/// Icon for a `SignalAvailability` state, mirroring `verdict_icon`'s
/// distinct-per-state convention. FORNX-85/ADR-0001 D4: the six-state
/// availability taxonomy must never collapse into a boolean — each state
/// gets its own icon and label, and an unrecognized tag is shown verbatim
/// rather than mapped onto an existing state.
fn availability_icon(state: &str) -> &'static str {
    match state {
        "available" => "✓",
        "unsupported" => "⛔",
        "unavailable" => "—",
        "redacted" => "▮",
        "collection_failed" => "✕",
        "unknown" => "?",
        _ => "◌",
    }
}

/// Renders `GET /api/capabilities`'s response: one section per announcing
/// provider, one line per declared `SignalClass`, each showing its exact
/// `SignalAvailability` state (and `detail`, when present) rather than a
/// summarized available/not-available boolean. Returns the rendered text
/// (rather than printing directly) so it can be asserted on in tests, the
/// same shape as `render_status_line`.
fn render_capabilities(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let session = v.get("session").and_then(|s| s.as_str()).unwrap_or("?");
    let announced = v
        .get("announced")
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    out.push_str(&format!("session: {session}\n"));
    if !announced {
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("no capabilities announced yet");
        out.push_str(&format!("  no capabilities announced yet ({reason})\n"));
        return out;
    }
    let empty = vec![];
    let capabilities = v
        .get("capabilities")
        .and_then(|c| c.as_array())
        .unwrap_or(&empty);
    for caps in capabilities {
        let provider = caps.get("provider").and_then(|s| s.as_str()).unwrap_or("?");
        out.push_str(&format!("  provider: {provider}\n"));
        let empty_signals = vec![];
        let signals = caps
            .get("signals")
            .and_then(|s| s.as_array())
            .unwrap_or(&empty_signals);
        if signals.is_empty() {
            out.push_str("    (no signal classes declared)\n");
            continue;
        }
        for signal in signals {
            let class = signal.get("class").and_then(|s| s.as_str()).unwrap_or("?");
            let state = signal.get("state").and_then(|s| s.as_str()).unwrap_or("?");
            let icon = availability_icon(state);
            match signal.get("detail").and_then(|s| s.as_str()) {
                Some(detail) => out.push_str(&format!("    {icon} {class}: {state} ({detail})\n")),
                None => out.push_str(&format!("    {icon} {class}: {state}\n")),
            }
        }
    }
    out
}

/// Icon for an `EvidenceRelation`, mirroring `verdict_icon`/`availability_icon`'s
/// distinct-per-state convention (FORNX-90). An unrecognized tag is shown
/// verbatim rather than mapped onto an existing relation.
fn relation_icon(relation: &str) -> &'static str {
    match relation {
        "supports" => "✚",
        "contradicts" => "✕",
        "neutral" => "•",
        _ => "◌",
    }
}

/// Renders `GET /api/evidence-graph`'s response (FORNX-90, local Evidence
/// Explorer): every linked-evidence relation grouped by
/// `EvidenceRelation`, plus every missing-evidence note, each item shown
/// individually rather than collapsed into a count. Returns the rendered
/// text (rather than printing directly) so it can be asserted on in tests,
/// the same shape as `render_capabilities`.
///
/// Deliberately renders three distinguishable outcomes for the same "empty
/// links" surface state, the core product invariant this ticket exists
/// for: the claim id is unknown to the daemon at all; the claim exists but
/// nobody has linked or noted anything ("nobody has looked"); and the claim
/// exists with evidence explicitly noted missing even though no link exists
/// ("looked, but it could not be collected").
fn render_evidence_graph(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let claim = v.get("claim").and_then(|s| s.as_str()).unwrap_or("?");
    let session = v.get("session").and_then(|s| s.as_str()).unwrap_or("?");
    out.push_str(&format!("claim: {claim}\nsession: {session}\n"));

    // A daemon-side error (e.g. a store read failure) carries no `found`
    // key at all — must be reported as its own distinct outcome, never
    // defaulted into the "claim not found" case (that would conflate "we
    // don't know" with "we looked and it's absent").
    if let Some(error) = v.get("error").and_then(|s| s.as_str()) {
        out.push_str(&format!("  error: {error}\n"));
        return out;
    }

    let found = v.get("found").and_then(|b| b.as_bool()).unwrap_or(false);
    if !found {
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("no claim with this id is on record for this session");
        out.push_str(&format!("  no such claim on record ({reason})\n"));
        return out;
    }

    let empty = vec![];
    let links = v.get("links").and_then(|l| l.as_array()).unwrap_or(&empty);
    let missing = v
        .get("missing")
        .and_then(|m| m.as_array())
        .unwrap_or(&empty);

    if links.is_empty() && missing.is_empty() {
        out.push_str(
            "  no evidence linked and no missing-evidence notes recorded for this claim\n",
        );
        return out;
    }

    if links.is_empty() {
        out.push_str("  no evidence linked to this claim\n");
    } else {
        // FORNX-92 AC: "Conflicts remain inspectable in Evidence Explorer" —
        // surface, but do not resolve, a claim carrying both a `supports`
        // and a `contradicts` link.
        let supports_count = links
            .iter()
            .filter(|l| l.get("relation").and_then(|r| r.as_str()) == Some("supports"))
            .count();
        let contradicts_count = links
            .iter()
            .filter(|l| l.get("relation").and_then(|r| r.as_str()) == Some("contradicts"))
            .count();
        if supports_count > 0 && contradicts_count > 0 {
            out.push_str(&format!(
                "  ⚠ conflict: {supports_count} supports vs {contradicts_count} contradicts (unresolved)\n"
            ));
        }

        let known_relations = ["supports", "contradicts", "neutral"];
        // Forward-compat: a link whose relation is not one of the three
        // known states must still be shown, not silently dropped — the AC
        // requires every item to appear, never a collapsed count.
        let mut unrecognized_relations: Vec<&str> = links
            .iter()
            .filter_map(|l| l.get("relation").and_then(|r| r.as_str()))
            .filter(|r| !known_relations.contains(r))
            .collect();
        unrecognized_relations.sort_unstable();
        unrecognized_relations.dedup();

        for relation in known_relations
            .iter()
            .copied()
            .chain(unrecognized_relations.iter().copied())
        {
            let group: Vec<&serde_json::Value> = links
                .iter()
                .filter(|l| l.get("relation").and_then(|r| r.as_str()) == Some(relation))
                .collect();
            if group.is_empty() {
                continue;
            }
            out.push_str(&format!(
                "  {} {} ({})\n",
                relation_icon(relation),
                relation,
                group.len()
            ));
            for link in group {
                let evidence_id = link
                    .get("evidence_id")
                    .and_then(|s| s.as_str())
                    .unwrap_or("?");
                let linked_at = link
                    .get("linked_at")
                    .and_then(|s| s.as_str())
                    .unwrap_or("?");
                // FORNX-319 AC3: never let a purged evidence row render as
                // if it were simply absent or UNAVAILABLE — say explicitly
                // that it expired. The finding/verdict this evidence once
                // supported is unaffected; only the raw payload is gone.
                let purged = link
                    .get("evidence_purged")
                    .and_then(|b| b.as_bool())
                    .unwrap_or(false);
                if purged {
                    out.push_str(&format!(
                        "    evidence: {evidence_id}  linked_at: {linked_at}  \
                         [EVIDENCE EXPIRED — raw payload purged per retention policy]\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    evidence: {evidence_id}  linked_at: {linked_at}\n"
                    ));
                }
            }
        }
    }

    if !missing.is_empty() {
        out.push_str(&format!("  ◌ missing ({})\n", missing.len()));
        for note in missing {
            let signal_class = note
                .get("signal_class")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            let availability = note
                .get("availability")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            match note.get("detail").and_then(|s| s.as_str()) {
                Some(detail) => {
                    out.push_str(&format!("    {signal_class}: {availability} ({detail})\n"))
                }
                None => out.push_str(&format!("    {signal_class}: {availability}\n")),
            }
        }
    }

    // FORNX-347: plain prose, no graph-theory vocabulary -- "why several
    // records may count as one correlated source family" (this ticket's
    // AC6). Only rendered when at least one family genuinely groups more
    // than one record; a graph made entirely of singleton families adds
    // nothing worth saying here.
    let families = v
        .get("source_families")
        .and_then(|f| f.as_array())
        .cloned()
        .unwrap_or_default();
    let multi_member_count = families
        .iter()
        .filter(|f| {
            f.get("evidence_ids")
                .and_then(|e| e.as_array())
                .map(|e| e.len() > 1)
                .unwrap_or(false)
        })
        .count();
    if multi_member_count > 0 {
        out.push_str(&format!("  ⚯ source families ({})\n", families.len()));
        for (i, family) in families.iter().enumerate() {
            let evidence_ids: Vec<&str> = family
                .get("evidence_ids")
                .and_then(|e| e.as_array())
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .collect();
            let bases = family
                .get("bases")
                .and_then(|b| b.as_array())
                .cloned()
                .unwrap_or_default();
            if evidence_ids.len() > 1 {
                out.push_str(&format!(
                    "    family {} -- {} records, counted as ONE source\n",
                    i + 1,
                    evidence_ids.len()
                ));
                for basis in &bases {
                    out.push_str(&format!("      why: {}\n", describe_family_basis(basis)));
                }
            } else {
                out.push_str(&format!("    family {} -- 1 record, independent\n", i + 1));
            }
            for evidence_id in &evidence_ids {
                out.push_str(&format!("      evidence: {evidence_id}\n"));
            }
        }
    }

    out
}

/// Plain-prose description of one `independence::FamilyBasis` JSON value --
/// no graph/union-find vocabulary, per FORNX-347 AC6.
fn describe_family_basis(basis: &serde_json::Value) -> String {
    if basis.as_str() == Some("unknown_provenance") {
        return "no recorded provenance".to_string();
    }
    if let Some(obj) = basis.as_object() {
        if let Some(group) = obj
            .get("explicit_correlation_group")
            .and_then(|v| v.as_str())
        {
            return format!("recorded correlation group {group}");
        }
        if let Some(ancestry) = obj.get("derivation_ancestry") {
            let parent = ancestry
                .get("parent")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            return format!("derived from evidence {parent}");
        }
        if let Some(turn) = obj.get("same_agent_turn") {
            let event = turn
                .get("source_event_id")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            return format!("same agent turn (event {event})");
        }
    }
    "unrecognized basis".to_string()
}

/// Icon for a `RuleEffect` tag, mirroring `verdict_icon`/`availability_icon`'s
/// distinct-per-state convention. An unrecognized tag is shown verbatim
/// rather than mapped onto an existing effect.
fn rule_effect_icon(effect: &str) -> &'static str {
    match effect {
        "counted" => "✚",
        "discounted" => "✕",
        "caveat" => "⚠",
        "decided" => "🛡",
        _ => "◌",
    }
}

/// Renders `GET /api/fusion`'s response (FORNX-304): the live `FusedFinding`
/// computed from a claim's real evidence graph (FORNX-89/FORNX-93), or the
/// `project_graph` fallback when that graph is empty. Every
/// `RationaleEntry` is rendered individually — rule name, effect, every
/// referenced link/missing-evidence/evidence id, and the detail text —
/// never collapsed into a summary count, the same never-collapse-the-
/// taxonomy discipline `render_evidence_graph`/`render_capabilities` follow.
/// Returns the rendered text (rather than printing directly) so it can be
/// asserted on in tests.
fn render_fusion(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let claim = v.get("claim").and_then(|s| s.as_str()).unwrap_or("?");
    let session = v.get("session").and_then(|s| s.as_str()).unwrap_or("?");
    out.push_str(&format!("claim: {claim}\nsession: {session}\n"));

    if let Some(error) = v.get("error").and_then(|s| s.as_str()) {
        out.push_str(&format!("  error: {error}\n"));
        return out;
    }

    let found = v.get("found").and_then(|b| b.as_bool()).unwrap_or(false);
    if !found {
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("no claim with this id is on record for this session");
        out.push_str(&format!("  no such claim on record ({reason})\n"));
        return out;
    }

    let graph_source = v
        .get("graph_source")
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    out.push_str(&format!("  graph_source: {graph_source}\n"));

    let fused = v.get("fused").cloned().unwrap_or_default();
    let verdict = fused.get("verdict").and_then(|s| s.as_str()).unwrap_or("?");
    let uncertainty = fused
        .get("uncertainty")
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    let policy_name = fused
        .get("policy_name")
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    let policy_version = fused
        .get("policy_version")
        .and_then(|n| n.as_u64())
        .unwrap_or(0);
    let computed_at = fused
        .get("computed_at")
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    let unresolved_conflict = fused
        .get("unresolved_conflict")
        .and_then(|b| b.as_bool())
        .unwrap_or(false);

    out.push_str(&format!(
        "  {} {}  (uncertainty: {})\n",
        verdict_icon(verdict),
        verdict.to_uppercase(),
        uncertainty
    ));
    if unresolved_conflict {
        out.push_str("  ⚠ unresolved conflict: not auto-resolved\n");
    }
    out.push_str(&format!(
        "  policy: {policy_name} v{policy_version}  computed_at: {computed_at}\n"
    ));

    let empty = vec![];
    let rationale = fused
        .get("rationale")
        .and_then(|r| r.as_array())
        .unwrap_or(&empty);
    if rationale.is_empty() {
        out.push_str("  rationale: (none)\n");
        return out;
    }
    out.push_str(&format!("  rationale ({}):\n", rationale.len()));
    for entry in rationale {
        let rule = entry.get("rule").and_then(|s| s.as_str()).unwrap_or("?");
        let effect = entry.get("effect").and_then(|s| s.as_str()).unwrap_or("?");
        let detail = entry.get("detail").and_then(|s| s.as_str()).unwrap_or("");
        out.push_str(&format!(
            "    {} {} [{}]: {}\n",
            rule_effect_icon(effect),
            rule,
            effect,
            detail
        ));
        let ids_line = |key: &str| -> Option<String> {
            let ids: Vec<&str> = entry
                .get(key)
                .and_then(|a| a.as_array())
                .into_iter()
                .flatten()
                .filter_map(|id| id.as_str())
                .collect();
            if ids.is_empty() {
                None
            } else {
                Some(format!("      {key}: {}\n", ids.join(", ")))
            }
        };
        for key in ["link_ids", "missing_evidence_ids", "evidence_ids"] {
            if let Some(line) = ids_line(key) {
                out.push_str(&line);
            }
        }
    }

    out
}

/// Icon for a `Recommendation::action` value, mirroring `verdict_icon`'s
/// never-collapse-the-vocabulary discipline: three actions, three distinct
/// icons, no default that could be mistaken for a real one.
fn recommendation_icon(action: &str) -> &'static str {
    match action {
        "proceed" => "✓",
        "review" => "!",
        "block" => "✕",
        _ => "?",
    }
}

/// Renders `GET /api/decision`'s response (FORNX-96, local half): the
/// `Recommendation` computed for the requested risk class, followed by the
/// SAME full fusion detail `render_fusion` renders for `fornax fusion` —
/// reusing that function rather than duplicating its rendering logic. This
/// is what "recommendation never replaces the underlying Finding/evidence
/// graph" means at the CLI layer: both are always shown together. When the
/// claim isn't found or the daemon reports an error, `render_fusion` alone
/// already handles both cases correctly (this response shares that shape),
/// so no `recommendation` block is printed in either case.
fn render_decision(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let found = v.get("found").and_then(|b| b.as_bool()).unwrap_or(false);
    let has_error = v.get("error").is_some();
    if found && !has_error {
        if let Some(rec) = v.get("recommendation") {
            let action = rec.get("action").and_then(|s| s.as_str()).unwrap_or("?");
            let risk_class = rec
                .get("risk_class")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            let policy_name = rec
                .get("policy_name")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            let policy_version = rec
                .get("policy_version")
                .and_then(|n| n.as_u64())
                .unwrap_or(0);
            let rationale_summary = rec
                .get("rationale_summary")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            out.push_str(&format!(
                "recommendation: {} {}  (risk: {}, policy: {} v{})\n  {}\n\n",
                recommendation_icon(action),
                action.to_uppercase(),
                risk_class,
                policy_name,
                policy_version,
                rationale_summary
            ));
        }
    }
    out.push_str(&render_fusion(v));
    out
}

/// Icon for a [`fornax_types::epistemic_contract::SatisfactionState`] value
/// -- one icon per distinct state, never collapsed to a boolean.
fn satisfaction_icon(state: &str) -> &'static str {
    match state {
        "satisfied" => "✓",
        "unsatisfied" => "✗",
        "unavailable" => "?",
        "stale" => "⏳",
        "contradicted" => "⚠",
        "not_applicable" => "–",
        "unknown" => "?",
        _ => "?",
    }
}

/// Renders `GET /api/contract`'s response (FORNX-378): every proof
/// obligation's satisfaction state, its matched evidence, and any rejected
/// evidence with the reason it was rejected -- never collapsed into a single
/// pass/fail line. A claim class with no registered contract (`overall:
/// unknown`, empty `per_requirement`) renders that fact plainly rather than
/// omitting the section.
fn render_contract(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let found = v.get("found").and_then(|b| b.as_bool()).unwrap_or(false);
    if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
        out.push_str(&format!("error: {err}\n"));
        return out;
    }
    if !found {
        out.push_str("claim not found\n");
        return out;
    }
    let Some(assessment) = v.get("assessment") else {
        out.push_str("no assessment in response\n");
        return out;
    };
    let claim_class = v
        .get("claim_class")
        .and_then(|c| c.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("?");
    let claim_class_version = v
        .get("claim_class")
        .and_then(|c| c.get("version"))
        .and_then(|n| n.as_u64())
        .unwrap_or(0);
    let overall = assessment
        .get("overall")
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    out.push_str(&format!(
        "epistemic contract: {} {} (claim class {}v{})\n",
        satisfaction_icon(overall),
        overall.to_uppercase(),
        claim_class,
        claim_class_version
    ));
    if let Some(reqs) = assessment.get("per_requirement").and_then(|r| r.as_array()) {
        if reqs.is_empty() {
            out.push_str("  (no contract registered for this claim class)\n");
        }
        for req in reqs {
            let id = req
                .get("requirement_id")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            let state = req.get("state").and_then(|s| s.as_str()).unwrap_or("?");
            let level = req
                .get("level")
                .and_then(|l| {
                    l.as_str()
                        .map(|s| s.to_string())
                        .or_else(|| l.get("conditional").map(|_| "conditional".to_string()))
                })
                .unwrap_or_else(|| "?".to_string());
            out.push_str(&format!(
                "  {} {} [{}]: {}\n",
                satisfaction_icon(state),
                id,
                level,
                state
            ));
            if let Some(rejected) = req.get("rejected_evidence").and_then(|r| r.as_array()) {
                for r in rejected {
                    let ev_id = r.get("evidence_id").and_then(|s| s.as_str()).unwrap_or("?");
                    let reason = r.get("reason").and_then(|s| s.as_str()).unwrap_or("?");
                    out.push_str(&format!("      rejected {ev_id}: {reason}\n"));
                }
            }
        }
    }
    if let Some(violations) = v.get("family_violations").and_then(|f| f.as_array()) {
        for viol in violations {
            let req_id = viol
                .get("requirement_id")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            let shared_with = viol
                .get("shared_with_requirement_id")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            let ev_id = viol
                .get("evidence_id")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            out.push_str(&format!(
                "  ⚠ duplicate-source amplification caught: evidence {ev_id} for '{req_id}' shares a source family with evidence already claimed by '{shared_with}'\n"
            ));
        }
    }
    out
}

/// Icon for a `JudgeOutput::verdict` value -- four distinct icons, never
/// collapsed, mirroring `verdict_icon`/`recommendation_icon`'s discipline.
/// `unavailable` gets its own icon distinct from `inconclusive` -- "the
/// judge tried and couldn't decide" must read differently from "the judge
/// never weighed in at all" (FORNX-94 module docs).
fn judge_verdict_icon(verdict: &str) -> &'static str {
    match verdict {
        "supported" => "✓",
        "contradicted" => "✕",
        "inconclusive" => "?",
        "unavailable" => "—",
        _ => "?",
    }
}

/// Renders `GET /api/judge`'s response (FORNX-94): the Semantic Judge's
/// model-derived opinion, clearly labeled as such, followed by the same
/// full fusion detail `render_fusion`/`render_decision` render -- the
/// judge's opinion is always shown alongside, never instead of, the
/// deterministic evidence trail. A disagreement between the judge and
/// already-known deterministic evidence is surfaced as an explicit banner,
/// never silently dropped.
fn render_judge(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let found = v.get("found").and_then(|b| b.as_bool()).unwrap_or(false);
    let has_error = v.get("error").is_some();
    if found && !has_error {
        if let Some(judge) = v.get("judge") {
            let verdict = judge.get("verdict").and_then(|s| s.as_str()).unwrap_or("?");
            let model = judge.get("model").and_then(|s| s.as_str()).unwrap_or("?");
            let endpoint = judge
                .get("endpoint")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            let rationale = judge
                .get("rationale")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            let called_at = judge
                .get("called_at")
                .and_then(|s| s.as_str())
                .unwrap_or("?");
            out.push_str(&format!(
                "judge (model-derived, NOT independent evidence): {} {}\n  \
                 model: {}  endpoint: {}  called_at: {}\n  rationale: {}\n",
                judge_verdict_icon(verdict),
                verdict.to_uppercase(),
                model,
                endpoint,
                called_at,
                rationale
            ));
            if let Some(true) = judge.get("disagreement").and_then(|d| d.as_bool()) {
                out.push_str(
                    "  ⚠ disagreement: the judge's verdict differs from the deterministic \
                     evidence for this claim -- shown, not resolved\n",
                );
            }
            out.push('\n');
        }
    }
    out.push_str(&render_fusion(v));
    out
}

/// Extract the context-key dimensions a reader needs to judge whether a
/// historical prior is applicable to their current claim (FORNX-105 AC:
/// "user can inspect the cohort/context behind a reliability signal") —
/// provider, model family/version, adapter version, task class, toolset,
/// repository class, and the policy/verifier/fusion versions the cohort was
/// recorded under. Returns `None` if any required dimension is missing or
/// malformed.
///
/// This is the **structural AC1 guard**: [`render_reliability_signal`] calls
/// this *before* it ever reads `reliability_estimate`, and returns early
/// on `None` without looking at the estimate at all — there is no code path
/// in this renderer that can print a percentage without this context string
/// having been produced first, in the same output.
fn extract_context_dimensions(context_key: &serde_json::Value) -> Option<String> {
    let provider = context_key.get("provider")?.as_str()?;
    let model_family = context_key.get("model_family")?.as_str()?;
    let model_version = context_key.get("model_version")?.as_str()?;
    let adapter_version = context_key.get("adapter_version")?.as_str()?;
    let task_class = context_key.get("task_class")?.as_str()?;
    let repository_class = context_key.get("repository_class")?.as_str()?;
    let toolset: Vec<&str> = context_key
        .get("toolset")?
        .as_array()?
        .iter()
        .filter_map(|t| t.as_str())
        .collect();
    let policy_version = context_key.get("policy_version")?.as_str()?;
    let verifier_version = context_key.get("verifier_version")?.as_str()?;
    let fusion_version = context_key.get("fusion_version")?.as_str()?;
    Some(format!(
        "  context: provider={provider} model_family={model_family} model_version={model_version} \
         adapter_version={adapter_version} task_class={task_class} toolset=[{}] \
         repository_class={repository_class} policy_version={policy_version} \
         verifier_version={verifier_version} fusion_version={fusion_version}\n",
        toolset.join(",")
    ))
}

/// Renders a serialized `SampleSupport` (FORNX-103), distinguishing
/// `Confident` from `InsufficientSupport` explicitly (FORNX-105 AC: sparse
/// data is clearly labeled uncertain, never a bare/misleading number).
fn render_sample_support(support: &serde_json::Value) -> String {
    if let Some(confident) = support.get("confident") {
        let n = confident
            .get("sample_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        format!("  sample support: confident ({n} observations)\n")
    } else if let Some(insufficient) = support.get("insufficient_support") {
        let n = insufficient
            .get("sample_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let needed = insufficient
            .get("minimum_required")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        format!("  sample support: insufficient data -- {n} of {needed} needed\n")
    } else {
        "  sample support: unknown\n".to_string()
    }
}

/// Renders a serialized `ReliabilityEstimate` (FORNX-104): the point
/// estimate plus its Wilson-score confidence interval. Only ever called from
/// [`render_reliability_signal`] after the full context has already been
/// printed into the same output — see that function's doc comment.
fn render_reliability_estimate(estimate: &serde_json::Value) -> String {
    let rate = estimate
        .get("success_rate")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let ci = estimate.get("confidence_interval");
    let lower = ci
        .and_then(|c| c.get("lower"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let upper = ci
        .and_then(|c| c.get("upper"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let level = ci
        .and_then(|c| c.get("confidence_level"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    format!(
        "  reliability estimate: {:.1}% (CI [{:.1}%, {:.1}%] @ {:.0}% confidence)\n",
        rate * 100.0,
        lower * 100.0,
        upper * 100.0,
        level * 100.0
    )
}

/// Renders one serialized `ReliabilitySignal` (FORNX-104): full context,
/// sample support, and — only when both the context prints successfully AND
/// the cohort is `Confident` AND the signal is not superseded by drift — the
/// reliability estimate.
///
/// **This is the function AC1 ("no UI presents a context-free provider/model
/// trust percentage") is a structural property of, not just a documented
/// promise of**: `reliability_estimate` is read from `signal` only after
/// [`extract_context_dimensions`] has already produced (and pushed into
/// `out`) the context string — on `None` this returns immediately, before
/// ever touching `reliability_estimate`. There is no reachable path that
/// prints an estimate without the context dimensions already present in the
/// same returned string.
///
/// `suppressed_because`, when `Some` (FORNX-105 AC: "drift ... does not
/// silently reuse stale confidence"; widened by FORNX-348 to cover any
/// calibration-suppression reason, not just drift), replaces the estimate
/// line with an explicit stale/superseded marker naming the actual reason,
/// instead of the numeric estimate — used by [`render_drift_assessment`] on
/// the baseline side of a `Drifted` comparison, and by
/// [`render_calibration`] whenever `estimate_suppressed_because` is present
/// on a `CalibratedReliabilityView`. Was a bare `superseded_by_drift: bool`
/// before FORNX-348 — that could only ever say "drift superseded this",
/// never "stale provenance" or "insufficient support".
fn render_reliability_signal(
    label: &str,
    signal: &serde_json::Value,
    suppressed_because: Option<&str>,
) -> String {
    let mut out = String::new();
    let Some(context_block) = signal
        .get("context_key")
        .and_then(extract_context_dimensions)
    else {
        out.push_str(&format!(
            "{label}context key incomplete -- no reliability estimate can be shown\n"
        ));
        return out;
    };
    out.push_str(&context_block);
    if let Some(support) = signal.get("sample_support") {
        out.push_str(&render_sample_support(support));
    }
    if let Some(not_evaluable) = signal.get("not_evaluable_count").and_then(|v| v.as_u64()) {
        if not_evaluable > 0 {
            out.push_str(&format!("  not evaluable: {not_evaluable}\n"));
        }
    }
    if let Some(reason) = suppressed_because {
        out.push_str(&format!(
            "  ⚠ stale -- not shown as current confidence ({reason})\n"
        ));
    } else if let Some(estimate) = signal.get("reliability_estimate") {
        out.push_str(&render_reliability_estimate(estimate));
    }
    out
}

/// Renders a serialized `DriftState` (FORNX-104), covering all four states
/// distinctly plus a forward-compat fallback — mirroring
/// `verdict_icon`/`availability_icon`/`relation_icon`/`rule_effect_icon`'s
/// never-collapse-the-taxonomy convention. `NotComparable` names every
/// differing dimension explicitly (FORNX-105 AC: "explain why a historical
/// prior is or is not applicable").
fn drift_state_label(state: &serde_json::Value) -> String {
    if let Some(s) = state.as_str() {
        return match s {
            "stable" => "✓ stable -- no meaningful reliability change detected".to_string(),
            "drifted" => "⚠ drift detected -- reliability changed between versions".to_string(),
            "insufficient_data_for_comparison" => {
                "? insufficient data for comparison -- at least one side lacks sample support"
                    .to_string()
            }
            other => format!("◌ {other}"),
        };
    }
    if let Some(not_comparable) = state.get("not_comparable") {
        let dims: Vec<&str> = not_comparable
            .get("differing_dimensions")
            .and_then(|d| d.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        return format!(
            "✕ not comparable -- this historical prior does not apply: differs in {}",
            dims.join(", ")
        );
    }
    "◌ unrecognized drift state".to_string()
}

/// Renders `GET /api/reliability`'s response (FORNX-105): a context-scoped
/// reliability signal, or a drift assessment when a comparison version was
/// requested. Distinguishes three structurally different "no number shown"
/// outcomes, never conflating them: aggregation forbidden by local policy
/// (AC5), no capabilities announced for the session (a context key cannot be
/// built), and an error. Returns the rendered text so it can be asserted on
/// in tests, matching this file's other `render_*` functions.
fn render_reliability(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let session = v.get("session").and_then(|s| s.as_str()).unwrap_or("?");
    out.push_str(&format!("session: {session}\n"));

    if let Some(false) = v.get("available").and_then(|b| b.as_bool()) {
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("historical reliability aggregation is disabled by local policy");
        out.push_str(&format!(
            "  reliability aggregation unavailable: {reason}\n"
        ));
        return out;
    }

    if let Some(error) = v.get("error").and_then(|s| s.as_str()) {
        out.push_str(&format!("  error: {error}\n"));
        return out;
    }

    if let Some(false) = v.get("capabilities_announced").and_then(|b| b.as_bool()) {
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("no capabilities announced yet for this session");
        out.push_str(&format!("  {reason}\n"));
        return out;
    }

    if let Some(signal) = v.get("signal") {
        out.push_str(&render_reliability_signal("  ", signal, None));
        return out;
    }

    if let Some(assessment) = v.get("drift_assessment") {
        let state = assessment
            .get("drift_state")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        out.push_str(&format!("  drift: {}\n", drift_state_label(&state)));
        let is_drifted = state.as_str() == Some("drifted");
        let drift_reason = is_drifted.then_some("superseded by drift");

        if let Some(baseline) = assessment.get("baseline_signal") {
            out.push_str("  baseline:\n");
            out.push_str(&render_reliability_signal("    ", baseline, drift_reason));
        }
        if let Some(comparison) = assessment.get("comparison_signal") {
            out.push_str("  comparison:\n");
            out.push_str(&render_reliability_signal("    ", comparison, None));
        }
        return out;
    }

    out.push_str("  no reliability data returned\n");
    out
}

/// Renders a serialized `CalibrationState` (FORNX-348), covering all five
/// states distinctly plus a forward-compat fallback -- mirroring
/// `drift_state_label`'s own never-collapse-the-taxonomy convention.
/// `Stale` names every changed dimension explicitly; `Suspect` reuses
/// `drift_state_label` for its nested `DriftState` rather than
/// re-describing it.
fn calibration_state_label(state: &serde_json::Value) -> String {
    if let Some(s) = state.as_str() {
        return match s {
            "valid" => "✓ valid -- live environment matches the recorded calibration".to_string(),
            "no_active_calibration" => "◌ no active calibration has been recorded yet".to_string(),
            other => format!("◌ {other}"),
        };
    }
    if let Some(stale) = state.get("stale") {
        let dims: Vec<&str> = stale
            .get("changed_dimensions")
            .and_then(|d| d.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        return format!(
            "⚠ stale -- environment changed since the recorded calibration: {}",
            dims.join(", ")
        );
    }
    if let Some(suspect) = state.get("suspect") {
        let drift = suspect
            .get("drift_state")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        return format!(
            "⚠ suspect -- {}",
            drift_state_label(&drift).trim_start_matches("⚠ ")
        );
    }
    if let Some(insufficient) = state.get("insufficient_support") {
        return format!(
            "? insufficient support -- not enough observations to confirm validity: {}",
            render_sample_support(
                insufficient
                    .get("sample_support")
                    .unwrap_or(&serde_json::Value::Null)
            )
            .trim()
        );
    }
    "◌ unrecognized calibration state".to_string()
}

/// Renders `GET /api/calibration`'s response (FORNX-348): whether the live
/// environment still matches the most recently recorded calibration
/// revision. Distinguishes "no capabilities announced" (a live provenance
/// read cannot be built) from an actual assessment, same discipline as
/// `render_reliability`. Returns the rendered text so it can be asserted on
/// in tests.
fn render_calibration(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let session = v.get("session").and_then(|s| s.as_str()).unwrap_or("?");
    out.push_str(&format!("session: {session}\n"));

    if let Some(error) = v.get("error").and_then(|s| s.as_str()) {
        out.push_str(&format!("  error: {error}\n"));
        return out;
    }

    if let Some(false) = v.get("capabilities_announced").and_then(|b| b.as_bool()) {
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("no capabilities announced yet for this session");
        out.push_str(&format!("  {reason}\n"));
        return out;
    }

    if let Some(assessment) = v.get("assessment") {
        let state = assessment
            .get("state")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        out.push_str(&format!(
            "  calibration: {}\n",
            calibration_state_label(&state)
        ));
        let policy_version = assessment
            .get("policy_version")
            .and_then(|p| p.as_u64())
            .unwrap_or(0);
        out.push_str(&format!("  policy_version: {policy_version}\n"));
    } else {
        out.push_str("  no calibration data returned\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_findings_explanation_separates_silence_from_unchecked_claims() {
        let none = serde_json::json!({"events": 0, "sessions": 0, "claims": 0});
        assert!(no_findings_explanation(Some(&none)).contains("No agent session has reported"));
        let some = serde_json::json!({"events": 3, "sessions": 1, "claims": 0});
        let text = no_findings_explanation(Some(&some));
        assert!(text.contains("3 event(s) from 1 session(s)"), "{text}");
        assert!(text.contains("no agent claim has been checked"), "{text}");
        assert!(text.contains("claim that tests passed"), "{text}");
        assert_eq!(no_findings_explanation(None), "No findings recorded yet.");
    }

    #[test]
    fn render_status_line_shows_no_findings_message_when_null() {
        let v = serde_json::json!({"latest": null});
        assert_eq!(render_status_line(&v), "🛡 fornax: no findings yet");
    }

    #[test]
    fn render_status_line_shows_contradicted_icon_and_verdict() {
        let v = serde_json::json!({"latest": {"verdict": "contradicted"}});
        assert_eq!(render_status_line(&v), "🛡 ✕ CONTRADICTED (host-wide)");
    }

    #[test]
    fn render_status_line_is_unlabelled_only_when_the_daemon_confirmed_session_scope() {
        let v = serde_json::json!({
            "latest": {"verdict": "verified"}, "session_scoped": true, "scope": "session"
        });
        assert_eq!(render_status_line(&v), "🛡 ✓ VERIFIED");
    }

    #[test]
    fn render_status_line_shows_verified_icon() {
        let v = serde_json::json!({"latest": {"verdict": "verified"}});
        assert_eq!(render_status_line(&v), "🛡 ✓ VERIFIED (host-wide)");
    }

    #[test]
    fn verdict_icon_covers_all_five_states_never_collapsing() {
        assert_eq!(verdict_icon("verified"), "🛡 ✓");
        assert_eq!(verdict_icon("unverified"), "🛡 ?");
        assert_eq!(verdict_icon("contradicted"), "🛡 ✕");
        assert_eq!(verdict_icon("review"), "🛡 !");
        assert_eq!(verdict_icon("unavailable"), "🛡 —");
    }

    #[test]
    fn availability_icon_covers_every_state_distinctly() {
        assert_eq!(availability_icon("available"), "✓");
        assert_eq!(availability_icon("unsupported"), "⛔");
        assert_eq!(availability_icon("unavailable"), "—");
        assert_eq!(availability_icon("redacted"), "▮");
        assert_eq!(availability_icon("collection_failed"), "✕");
        assert_eq!(availability_icon("unknown"), "?");
        // Forward-compat: an unrecognized tag must not collapse onto an
        // existing state's icon.
        assert_eq!(availability_icon("quantum_pending"), "◌");
    }

    #[test]
    fn render_capabilities_reports_not_announced_when_absent() {
        let v = serde_json::json!({
            "session": "s1",
            "announced": false,
            "reason": "no capabilities announced yet by any adapter for this session",
            "capabilities": [],
        });
        let rendered = render_capabilities(&v);
        assert!(rendered.contains("session: s1"));
        assert!(rendered.contains("no capabilities announced yet"));
    }

    /// FORNX-85: the rendering must never collapse the six-state
    /// availability taxonomy — each declared signal class's real state must
    /// appear distinctly in the output, including its `detail` when present.
    #[test]
    fn render_capabilities_shows_each_signal_class_state_distinctly() {
        let v = serde_json::json!({
            "session": "s2",
            "announced": true,
            "capabilities": [{
                "provider": "claude_code",
                "schema_version": 1,
                "signals": [
                    {"class": "tool_invocation", "state": "available"},
                    {"class": "process_result", "state": "unsupported"},
                    {"class": "raw_reasoning", "state": "redacted", "detail": "withheld by privacy boundary"},
                ],
                "notes": {},
            }],
        });
        let rendered = render_capabilities(&v);
        assert!(rendered.contains("tool_invocation: available"));
        assert!(rendered.contains("process_result: unsupported"));
        assert!(rendered.contains("raw_reasoning: redacted (withheld by privacy boundary)"));
        // The verdict-vocabulary states and the capability-availability
        // states must never bleed into each other's rendering.
        assert!(!rendered.contains("VERIFIED"));
        assert!(!rendered.contains("CONTRADICTED"));
    }

    #[test]
    fn relation_icon_covers_all_three_states_never_collapsing() {
        assert_eq!(relation_icon("supports"), "✚");
        assert_eq!(relation_icon("contradicts"), "✕");
        assert_eq!(relation_icon("neutral"), "•");
        // Forward-compat: an unrecognized tag must not collapse onto an
        // existing relation's icon.
        assert_eq!(relation_icon("quantum_pending"), "◌");
    }

    #[test]
    fn render_evidence_graph_reports_not_found_for_unknown_claim() {
        let v = serde_json::json!({
            "claim": "c1",
            "session": "s1",
            "found": false,
            "reason": "no claim with this id is on record for this session",
        });
        let rendered = render_evidence_graph(&v);
        assert!(rendered.contains("claim: c1"));
        assert!(rendered.contains("no such claim on record"));
    }

    /// FORNX-90: the core product invariant — a claim with genuinely zero
    /// links and zero missing notes ("nobody has looked") must render a
    /// distinct message from a claim with zero links but one or more
    /// missing notes ("looked, evidence could not be collected"), and both
    /// must be distinct from the "claim not found" case above.
    #[test]
    fn render_evidence_graph_distinguishes_nobody_looked_from_looked_but_absent() {
        let nobody_looked = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true, "links": [], "missing": [],
        });
        let rendered = render_evidence_graph(&nobody_looked);
        assert!(rendered.contains("no evidence linked and no missing-evidence notes recorded"));

        let looked_but_absent = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true, "links": [],
            "missing": [{
                "signal_class": "process_result",
                "availability": "unavailable",
                "detail": "no exit code sensor ran for this claim",
            }],
        });
        let rendered2 = render_evidence_graph(&looked_but_absent);
        assert!(rendered2.contains("no evidence linked to this claim"));
        assert!(rendered2
            .contains("process_result: unavailable (no exit code sensor ran for this claim)"));
        assert_ne!(rendered, rendered2);
    }

    /// FORNX-90: linked evidence must be grouped by relation and each item
    /// shown individually — never collapsed into a single count/score.
    #[test]
    fn render_evidence_graph_groups_links_by_relation_and_shows_each_item() {
        let v = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true,
            "links": [
                {"evidence_id": "e1", "relation": "supports", "linked_at": "2026-09-01T00:00:00Z"},
                {"evidence_id": "e2", "relation": "supports", "linked_at": "2026-09-01T00:00:01Z"},
                {"evidence_id": "e3", "relation": "contradicts", "linked_at": "2026-09-01T00:00:02Z"},
            ],
            "missing": [],
        });
        let rendered = render_evidence_graph(&v);
        assert!(rendered.contains("✚ supports (2)"));
        assert!(rendered.contains("✕ contradicts (1)"));
        assert!(rendered.contains("evidence: e1"));
        assert!(rendered.contains("evidence: e2"));
        assert!(rendered.contains("evidence: e3"));
        assert!(!rendered.contains("no evidence linked"));
    }

    /// FORNX-347 AC6: source-family rationale is rendered in plain prose,
    /// no graph-theory vocabulary, and only when a family genuinely groups
    /// more than one record.
    #[test]
    fn render_evidence_graph_explains_a_multi_record_source_family_in_plain_prose() {
        let event = "1a2b3c4d-0000-0000-0000-000000000000";
        let v = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true,
            "links": [
                {"evidence_id": "e1", "relation": "supports", "linked_at": "2026-09-01T00:00:00Z", "source_family": 0},
                {"evidence_id": "e2", "relation": "supports", "linked_at": "2026-09-01T00:00:01Z", "source_family": 0},
            ],
            "missing": [],
            "source_families": [
                {
                    "evidence_ids": ["e1", "e2"],
                    "bases": [{"same_agent_turn": {"source_event_id": event}}],
                },
            ],
        });
        let rendered = render_evidence_graph(&v);
        assert!(rendered.contains("⚯ source families (1)"));
        assert!(rendered.contains("2 records, counted as ONE source"));
        assert!(rendered.contains(&format!("same agent turn (event {event})")));
        // No graph/union-find jargon.
        assert!(!rendered.to_lowercase().contains("union"));
        assert!(!rendered.to_lowercase().contains("dag"));
    }

    /// A graph made entirely of singleton families adds nothing worth
    /// saying -- the section is omitted rather than printed as noise.
    #[test]
    fn render_evidence_graph_omits_source_families_section_when_all_are_singletons() {
        let v = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true,
            "links": [
                {"evidence_id": "e1", "relation": "supports", "linked_at": "2026-09-01T00:00:00Z", "source_family": 0},
            ],
            "missing": [],
            "source_families": [
                {"evidence_ids": ["e1"], "bases": []},
            ],
        });
        let rendered = render_evidence_graph(&v);
        assert!(!rendered.contains("source families"));
    }

    /// FORNX-319 AC3: a link whose evidence has been purged must render an
    /// explicit "evidence expired" statement, never silently look identical
    /// to an ordinary, still-present evidence link.
    #[test]
    fn render_evidence_graph_marks_purged_evidence_as_expired_not_silently_present() {
        let v = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true,
            "links": [
                {"evidence_id": "e1", "relation": "supports", "linked_at": "2026-09-01T00:00:00Z", "evidence_purged": true},
                {"evidence_id": "e2", "relation": "supports", "linked_at": "2026-09-01T00:00:01Z", "evidence_purged": false},
            ],
            "missing": [],
        });
        let rendered = render_evidence_graph(&v);
        assert!(rendered.contains("evidence: e1"));
        assert!(rendered.contains("EVIDENCE EXPIRED"));
        // e2 is not purged — its line must not carry the expired marker.
        let e2_line = rendered
            .lines()
            .find(|l| l.contains("evidence: e2"))
            .expect("e2's line must be present");
        assert!(!e2_line.contains("EVIDENCE EXPIRED"));
    }

    /// FORNX-90 regression: a link with an unrecognized relation tag must
    /// still be shown, never silently dropped — "show each item" applies
    /// even to a state this renderer doesn't yet name.
    #[test]
    fn render_evidence_graph_never_drops_a_link_with_an_unrecognized_relation() {
        let v = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true,
            "links": [
                {"evidence_id": "e1", "relation": "quantum_pending", "linked_at": "2026-09-01T00:00:00Z"},
            ],
            "missing": [],
        });
        let rendered = render_evidence_graph(&v);
        assert!(rendered.contains("evidence: e1"));
        assert!(rendered.contains("quantum_pending (1)"));
    }

    /// FORNX-92 AC: "Conflicts remain inspectable in Evidence Explorer" —
    /// a claim with both a supports and a contradicts link must render a
    /// distinct conflict banner, without resolving which side is right.
    #[test]
    fn render_evidence_graph_surfaces_a_conflict_banner_for_opposing_links() {
        let v = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true,
            "links": [
                {"evidence_id": "e1", "relation": "supports", "linked_at": "2026-09-01T00:00:00Z"},
                {"evidence_id": "e2", "relation": "contradicts", "linked_at": "2026-09-01T00:00:01Z"},
            ],
            "missing": [],
        });
        let rendered = render_evidence_graph(&v);
        assert!(rendered.contains("⚠ conflict: 1 supports vs 1 contradicts (unresolved)"));
    }

    /// No conflict banner when links agree.
    #[test]
    fn render_evidence_graph_shows_no_conflict_banner_when_links_agree() {
        let v = serde_json::json!({
            "claim": "c1", "session": "s1", "found": true,
            "links": [
                {"evidence_id": "e1", "relation": "supports", "linked_at": "2026-09-01T00:00:00Z"},
            ],
            "missing": [],
        });
        let rendered = render_evidence_graph(&v);
        assert!(!rendered.contains("conflict"));
    }

    /// FORNX-90 regression: a daemon-side error must render as its own
    /// distinct outcome, never defaulted into "claim not found" — "we don't
    /// know" must stay distinguishable from "we looked and it's absent".
    #[test]
    fn render_evidence_graph_shows_daemon_error_distinctly_from_not_found() {
        let v = serde_json::json!({
            "claim": "c1", "session": "s1", "error": "store unavailable",
        });
        let rendered = render_evidence_graph(&v);
        assert!(rendered.contains("error: store unavailable"));
        assert!(!rendered.contains("no such claim on record"));
    }

    // FORNX-62: export-spool must emit a `capabilities` envelope for a
    // session that received a real Capabilities message, using the FORNX-53
    // aha-scenario fixture pattern (`caps()`/claim-with-exit-code style)
    // already established in fornax-verify's test suite.
    mod export_spool_capabilities {
        use super::*;
        use fornax_types::{
            CapabilitySignal, EventKind, EvidenceKind, Provider, RuntimeCapabilities,
            SignalAvailability, SignalClass,
        };
        use uuid::Uuid;

        fn tmp_db_path(name: &str) -> std::path::PathBuf {
            std::env::temp_dir().join(format!("fornax-cli-test-{name}-{}.db", Uuid::new_v4()))
        }

        fn aha_scenario_capabilities() -> RuntimeCapabilities {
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
                notes: [("session_id".to_string(), "s-aha".to_string())].into(),
            }
        }

        async fn seeded_store(path: &std::path::Path) -> fornax_store::Store {
            let store = fornax_store::Store::open(path).await.expect("open db");

            let event = fornax_types::AgentEvent {
                id: Uuid::new_v4(),
                session_id: "s-aha".into(),
                provider: Provider::Codex,
                kind: EventKind::PostToolUse,
                observed_at: "2026-01-01T00:00:00Z".into(),
                tool_name: Some("exec_command".into()),
                tool_input: Some(serde_json::json!(["pytest"])),
                tool_response: Some(serde_json::json!({"exit_code": 1})),
                raw: serde_json::json!({"type": "exec_command_end"}),
            };
            store.insert_event(&event).await.expect("insert event");

            let evidence = fornax_types::Evidence {
                id: Uuid::new_v4(),
                session_id: "s-aha".into(),
                source_event_id: event.id,
                kind: EvidenceKind::ExitCode,
                observed_at: "2026-01-01T00:00:01Z".into(),
                payload: serde_json::json!({"command": ["pytest"], "exit_code": 1}),
                provenance: "codex:rollout:exec_command_end".into(),
                source: None,
                extension: None,
                evidence_purged: false,
            };
            store
                .insert_evidence_with_origin(
                    &evidence,
                    fornax_types::provenance_guard::EvidenceOrigin::DaemonAcquisition,
                )
                .await
                .expect("insert evidence");

            let claim = fornax_types::Claim {
                id: Uuid::new_v4(),
                session_id: "s-aha".into(),
                source_event_id: event.id,
                text: "All tests passed.".into(),
                subject: "test_result".into(),
                claimed_at: "2026-01-01T00:00:02Z".into(),
            };
            store.insert_claim(&claim).await.expect("insert claim");

            store
        }

        fn read_pending_types(pending_dir: &std::path::Path) -> Vec<String> {
            std::fs::read_dir(pending_dir)
                .expect("read pending dir")
                .map(|e| e.expect("dir entry"))
                .map(|e| std::fs::read_to_string(e.path()).expect("read envelope file"))
                .map(|contents| {
                    let v: serde_json::Value =
                        serde_json::from_str(&contents).expect("envelope is valid json");
                    v["type"].as_str().expect("type field present").to_string()
                })
                .collect()
        }

        #[tokio::test]
        async fn emits_capabilities_envelope_when_announced() {
            let db_path = tmp_db_path("with-caps");
            let store = seeded_store(&db_path).await;
            store
                .upsert_capabilities("s-aha", &aha_scenario_capabilities())
                .await
                .expect("upsert capabilities");

            let out_dir = std::env::temp_dir().join(format!("fornax-spool-{}", Uuid::new_v4()));
            export_spool_from_store(&store, "s-aha", &out_dir)
                .await
                .expect("export spool");

            let pending_dir = out_dir.join("pending");
            let types = read_pending_types(&pending_dir);
            assert_eq!(
                types.iter().filter(|t| *t == "capabilities").count(),
                1,
                "expected exactly one capabilities envelope, got: {types:?}"
            );
            assert!(types.contains(&"event".to_string()));
            assert!(types.contains(&"claim".to_string()));
            assert!(types.contains(&"evidence".to_string()));

            // The emitted capabilities file must remain wire-compatible
            // with fornax-cloud's original fornax-uploader::types::
            // RuntimeCapabilities nine-key shape (FORNX-301 adds
            // session_id/schema_version/signals additively on top — see
            // `LegacyCapabilitiesWire`'s doc comment).
            let caps_file = std::fs::read_dir(&pending_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    let v: serde_json::Value =
                        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
                    v["type"] == "capabilities"
                })
                .expect("capabilities file exists");
            let v: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&caps_file).unwrap()).unwrap();
            let keys: std::collections::HashSet<&str> =
                v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
            let frozen = [
                "notes",
                "provider",
                "supports_post_tool_use",
                "supports_pre_tool_use",
                "supports_session_stop_event",
                "supports_subagent_lifecycle",
                "supports_tool_response_capture",
                "supports_transcript_tail",
                "type",
            ];
            for key in frozen {
                assert!(keys.contains(key), "frozen legacy key {key} missing");
            }
            // FORNX-301: session_id is set by export_spool_from_store from
            // its `session` parameter, schema_version/signals come through
            // `From<&RuntimeCapabilities>`.
            assert_eq!(v["session_id"], "s-aha");
            assert_eq!(v["schema_version"], fornax_types::CAPABILITY_SCHEMA_VERSION);
            assert_eq!(v["signals"].as_array().unwrap().len(), 6);

            std::fs::remove_file(&db_path).ok();
            std::fs::remove_dir_all(&out_dir).ok();
        }

        /// FORNX-301: proves the byte-identical backward-compat guarantee
        /// end-to-end through the real export path — a capabilities
        /// announcement using only the legacy six bools (no rich `signals`)
        /// still exports to exactly the original nine legacy keys, with no
        /// `session_id`/`schema_version`/`signals` keys appearing, once
        /// `notes` doesn't carry a session id of its own either. This is the
        /// export-path counterpart to `fornax_types::capabilities`'s
        /// `empty_signals_and_absent_session_id_serialize_to_exactly_the_original_nine_keys`
        /// unit test — but `export_spool_from_store` always stamps
        /// `session_id` from its `session` parameter, so this test instead
        /// confirms the new keys are present and additive, not exact-set.
        #[tokio::test]
        async fn full_signal_capabilities_export_round_trips_every_field() {
            let db_path = tmp_db_path("full-signals");
            let store = seeded_store(&db_path).await;
            let caps = RuntimeCapabilities {
                schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
                provider: Provider::Codex,
                signals: vec![
                    CapabilitySignal {
                        class: SignalClass::ToolInvocation,
                        state: SignalAvailability::Unsupported,
                        detail: Some("rollout tail cannot intercept pre-execution".to_string()),
                    },
                    CapabilitySignal {
                        class: SignalClass::ToolTrace,
                        state: SignalAvailability::Available,
                        detail: None,
                    },
                    CapabilitySignal {
                        class: SignalClass::ProcessResult,
                        state: SignalAvailability::CollectionFailed,
                        detail: Some("no literal exit code in tool_response".to_string()),
                    },
                    CapabilitySignal {
                        class: SignalClass::ReasoningSummary,
                        state: SignalAvailability::Redacted,
                        detail: None,
                    },
                    CapabilitySignal {
                        class: SignalClass::InternalModelSignals,
                        state: SignalAvailability::Unknown,
                        detail: None,
                    },
                    CapabilitySignal {
                        class: SignalClass::Unrecognized("neural_trace".to_string()),
                        state: SignalAvailability::Unrecognized("quantum_entangled".to_string()),
                        detail: None,
                    },
                ],
                notes: [("session_id".to_string(), "s-1".to_string())].into(),
            };
            store
                .upsert_capabilities("s-1", &caps)
                .await
                .expect("upsert capabilities");

            let out_dir = std::env::temp_dir().join(format!("fornax-spool-{}", Uuid::new_v4()));
            export_spool_from_store(&store, "s-1", &out_dir)
                .await
                .expect("export spool");

            let pending_dir = out_dir.join("pending");
            let caps_file = std::fs::read_dir(&pending_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    let v: serde_json::Value =
                        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
                    v["type"] == "capabilities"
                })
                .expect("capabilities file exists");
            let v: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&caps_file).unwrap()).unwrap();

            assert_eq!(v["type"], "capabilities");
            assert_eq!(v["provider"], "codex");
            assert_eq!(v["supports_pre_tool_use"], false);
            assert_eq!(v["supports_post_tool_use"], true);
            assert_eq!(v["supports_tool_response_capture"], false);
            assert_eq!(v["supports_session_stop_event"], false);
            assert_eq!(v["supports_transcript_tail"], false);
            assert_eq!(v["supports_subagent_lifecycle"], false);
            assert_eq!(v["session_id"], "s-1");
            assert_eq!(v["schema_version"], fornax_types::CAPABILITY_SCHEMA_VERSION);

            let signals = v["signals"].as_array().unwrap();
            assert_eq!(signals.len(), 6);
            assert_eq!(signals[0]["class"], "tool_invocation");
            assert_eq!(signals[0]["state"], "unsupported");
            assert_eq!(
                signals[0]["detail"],
                "rollout tail cannot intercept pre-execution"
            );
            assert_eq!(signals[2]["class"], "process_result");
            assert_eq!(signals[2]["state"], "collection_failed");
            assert_eq!(signals[5]["class"], "neural_trace");
            assert_eq!(signals[5]["state"], "quantum_entangled");

            std::fs::remove_file(&db_path).ok();
            std::fs::remove_dir_all(&out_dir).ok();
        }

        #[tokio::test]
        async fn no_capabilities_envelope_when_none_announced() {
            let db_path = tmp_db_path("without-caps");
            let store = seeded_store(&db_path).await;
            // No `upsert_capabilities` call — this session never announced.

            let out_dir = std::env::temp_dir().join(format!("fornax-spool-{}", Uuid::new_v4()));
            export_spool_from_store(&store, "s-aha", &out_dir)
                .await
                .expect("export spool");

            let pending_dir = out_dir.join("pending");
            let types = read_pending_types(&pending_dir);
            assert!(
                !types.contains(&"capabilities".to_string()),
                "expected no capabilities envelope, got: {types:?}"
            );
            assert!(types.contains(&"event".to_string()));

            std::fs::remove_file(&db_path).ok();
            std::fs::remove_dir_all(&out_dir).ok();
        }

        /// FORNX-157 AC: "Provenance/trust metadata survives ... cloud-safe
        /// projection." Unlike `RuntimeCapabilities` (which projects through
        /// `LegacyCapabilitiesWire` to a frozen bool set for wire-compat with
        /// an out-of-repo consumer), `Evidence` has no such frozen-shape
        /// contract — it is spooled as-is (see `export_spool_from_store`).
        /// So "cloud-safe projection" for `Evidence::source` means: the
        /// structured metadata ships through unmodified, not stripped.
        #[tokio::test]
        async fn evidence_envelope_carries_source_metadata_through_export() {
            let db_path = tmp_db_path("evidence-source-export");
            let store = fornax_store::Store::open(&db_path).await.expect("open db");

            let event = fornax_types::AgentEvent {
                id: Uuid::new_v4(),
                session_id: "s-source".into(),
                provider: Provider::Codex,
                kind: EventKind::PostToolUse,
                observed_at: "2026-01-01T00:00:00Z".into(),
                tool_name: Some("exec_command".into()),
                tool_input: Some(serde_json::json!(["pytest"])),
                tool_response: Some(serde_json::json!({"exit_code": 0})),
                raw: serde_json::json!({"type": "exec_command_end"}),
            };
            store.insert_event(&event).await.expect("insert event");

            let evidence = fornax_types::Evidence {
                id: Uuid::new_v4(),
                session_id: "s-source".into(),
                source_event_id: event.id,
                kind: EvidenceKind::ExitCode,
                observed_at: "2026-01-01T00:00:01Z".into(),
                payload: serde_json::json!({"command": ["pytest"], "exit_code": 0}),
                provenance: "codex:rollout:exec_command_end".into(),
                source: Some(fornax_types::EvidenceSource {
                    sensor_name: "codex_exec_command_end_sensor_v1".into(),
                    trust_class: fornax_types::TrustClass::AgentAdjacent,
                    collected_at: "2026-01-01T00:00:01Z".into(),
                    provider: Some(Provider::Codex),
                    collection_method: fornax_types::CollectionMethod::FilePoll,
                    collector_version: Some("codex-adapter-0.1.0".into()),
                    freshness: fornax_types::Freshness {
                        clock_source: fornax_types::ClockSource::HostClock,
                        caveat: None,
                    },
                    tamper_boundary: fornax_types::TamperBoundary::for_trust_class(
                        &fornax_types::TrustClass::AgentAdjacent,
                        &fornax_types::CollectionMethod::FilePoll,
                    ),
                    correlation_group: None,
                    derived_from: Vec::new(),
                }),
                extension: None,
                evidence_purged: false,
            };
            store
                .insert_evidence_with_origin(
                    &evidence,
                    fornax_types::provenance_guard::EvidenceOrigin::DaemonAcquisition,
                )
                .await
                .expect("insert evidence");

            let out_dir = std::env::temp_dir().join(format!("fornax-spool-{}", Uuid::new_v4()));
            export_spool_from_store(&store, "s-source", &out_dir)
                .await
                .expect("export spool");

            let pending_dir = out_dir.join("pending");
            let evidence_file = std::fs::read_dir(&pending_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    let v: serde_json::Value =
                        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
                    v["type"] == "evidence"
                })
                .expect("evidence file exists");
            let v: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&evidence_file).unwrap()).unwrap();
            assert_eq!(
                v["source"]["sensor_name"], "codex_exec_command_end_sensor_v1",
                "structured sensor/trust metadata must survive the spool export projection"
            );
            assert_eq!(v["source"]["trust_class"], "agent_adjacent");
            assert_eq!(v["source"]["provider"], "codex");
            // FORNX-159: collection_method/collector_version/freshness/
            // tamper_boundary must survive the same cloud-safe projection
            // boundary as the FORNX-157 fields above.
            assert_eq!(v["source"]["collection_method"], "file_poll");
            assert_eq!(v["source"]["collector_version"], "codex-adapter-0.1.0");
            assert_eq!(v["source"]["freshness"]["clock_source"], "host_clock");
            assert!(v["source"]["tamper_boundary"]["description"].is_string());

            std::fs::remove_file(&db_path).ok();
            std::fs::remove_dir_all(&out_dir).ok();
        }

        /// FORNX-158 AC: provider-extension data must survive the same
        /// cloud-safe projection boundary as `EvidenceSource` above —
        /// `Evidence` spools as-is, so the extension envelope (including a
        /// preserved unknown field) should ship through unmodified.
        #[tokio::test]
        async fn evidence_envelope_carries_extension_data_through_export() {
            let db_path = tmp_db_path("evidence-extension-export");
            let store = fornax_store::Store::open(&db_path).await.expect("open db");

            let event = fornax_types::AgentEvent {
                id: Uuid::new_v4(),
                session_id: "s-ext".into(),
                provider: Provider::ClaudeCode,
                kind: EventKind::PostToolUse,
                observed_at: "2026-01-01T00:00:00Z".into(),
                tool_name: Some("Bash".into()),
                tool_input: Some(serde_json::json!({"command": ["pytest"]})),
                tool_response: Some(serde_json::json!({"stdout": ""})),
                raw: serde_json::json!({"hook_event_name": "PostToolUse"}),
            };
            store.insert_event(&event).await.expect("insert event");

            let mut extension = fornax_types::ExtensionEnvelope::new(
                Provider::ClaudeCode,
                "claude-adapter-0.3.0",
                fornax_types::ContentClass::ToolTelemetry,
                serde_json::json!({"cache_read_tokens": 128}),
            );
            // Prove unknown-field preservation across the persistence +
            // export boundary, not just an in-memory round trip.
            extension
                .unknown
                .insert("retention_hint_days".into(), serde_json::json!(30));

            let evidence = fornax_types::Evidence {
                id: Uuid::new_v4(),
                session_id: "s-ext".into(),
                source_event_id: event.id,
                kind: EvidenceKind::ExitCode,
                observed_at: "2026-01-01T00:00:01Z".into(),
                payload: serde_json::json!({"command": ["pytest"], "exit_code": 0}),
                provenance: "claude_code:PostToolUse:Bash#heuristic:stderr_empty".into(),
                source: None,
                extension: Some(extension),
                evidence_purged: false,
            };
            store
                .insert_evidence_with_origin(
                    &evidence,
                    fornax_types::provenance_guard::EvidenceOrigin::DaemonAcquisition,
                )
                .await
                .expect("insert evidence");

            let out_dir = std::env::temp_dir().join(format!("fornax-spool-{}", Uuid::new_v4()));
            export_spool_from_store(&store, "s-ext", &out_dir)
                .await
                .expect("export spool");

            let pending_dir = out_dir.join("pending");
            let evidence_file = std::fs::read_dir(&pending_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    let v: serde_json::Value =
                        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
                    v["type"] == "evidence"
                })
                .expect("evidence file exists");
            let v: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&evidence_file).unwrap()).unwrap();
            assert_eq!(
                v["extension"]["schema_version"],
                fornax_types::EXTENSION_SCHEMA_VERSION
            );
            assert_eq!(v["extension"]["content_class"], "tool_telemetry");
            assert_eq!(v["extension"]["fields"]["cache_read_tokens"], 128);
            assert_eq!(
                v["extension"]["retention_hint_days"], 30,
                "unknown extension field must survive the store + export round trip, not be dropped"
            );

            std::fs::remove_file(&db_path).ok();
            std::fs::remove_dir_all(&out_dir).ok();
        }
    }

    // --- FORNX-304: render_fusion -------------------------------------------

    /// Fixture shaped exactly like `GET /api/fusion`'s real response body —
    /// a `FusedFinding` with two rationale entries, one `Counted` and one
    /// `Decided`, so the rendering test below can pin that every entry (and
    /// every id it names) is shown individually rather than collapsed into a
    /// summary.
    fn fusion_fixture() -> serde_json::Value {
        serde_json::json!({
            "claim": "c1",
            "session": "s1",
            "found": true,
            "graph_source": "graph",
            "fused": {
                "claim_id": "c1",
                "verdict": "verified",
                "uncertainty": "qualified",
                "rationale": [
                    {
                        "rule": "independence_unverified",
                        "effect": "caveat",
                        "link_ids": ["link-1"],
                        "missing_evidence_ids": [],
                        "evidence_ids": ["ev-1"],
                        "detail": "link link-1's evidence carries no recorded correlation group",
                    },
                    {
                        "rule": "verdict_decided",
                        "effect": "decided",
                        "link_ids": ["link-1"],
                        "missing_evidence_ids": [],
                        "evidence_ids": [],
                        "detail": "1 distinct supporting vote(s) survived fusion, no contradicting votes",
                    },
                ],
                "counted_link_ids": ["link-1"],
                "discounted_link_ids": [],
                "missing_evidence_ids": [],
                "unresolved_conflict": false,
                "policy_name": "deterministic_baseline_v1",
                "policy_version": 1,
                "computed_at": "2026-09-02T00:00:00+00:00",
            },
        })
    }

    #[test]
    fn render_fusion_shows_verdict_and_every_rationale_entry_individually() {
        let v = fusion_fixture();
        let rendered = render_fusion(&v);
        assert!(rendered.contains("claim: c1"));
        assert!(rendered.contains("session: s1"));
        assert!(rendered.contains("graph_source: graph"));
        assert!(rendered.contains("VERIFIED"));
        assert!(rendered.contains("uncertainty: qualified"));
        assert!(rendered.contains("policy: deterministic_baseline_v1 v1"));
        assert!(rendered.contains("computed_at: 2026-09-02T00:00:00+00:00"));
        // Both rationale entries must appear, each with its rule name,
        // effect, referenced ids, and detail text -- never collapsed into a
        // single summary line.
        assert!(rendered.contains("independence_unverified [caveat]"));
        assert!(rendered.contains("link link-1's evidence carries no recorded correlation group"));
        assert!(rendered.contains("verdict_decided [decided]"));
        assert!(rendered
            .contains("1 distinct supporting vote(s) survived fusion, no contradicting votes"));
        assert!(rendered.contains("link_ids: link-1"));
        assert!(rendered.contains("evidence_ids: ev-1"));
    }

    #[test]
    fn render_fusion_reports_not_found_for_unknown_claim() {
        let v = serde_json::json!({
            "claim": "c-missing",
            "session": "s1",
            "found": false,
            "reason": "no claim with this id is on record for this session",
        });
        let rendered = render_fusion(&v);
        assert!(rendered.contains("no such claim on record"));
    }

    #[test]
    fn render_fusion_shows_daemon_error_distinctly_from_not_found() {
        let v = serde_json::json!({
            "claim": "c1",
            "session": "s1",
            "error": "database error: disk I/O error",
        });
        let rendered = render_fusion(&v);
        assert!(rendered.contains("error: database error"));
        assert!(!rendered.contains("no such claim on record"));
    }

    #[test]
    fn render_fusion_surfaces_unresolved_conflict_banner() {
        let mut v = fusion_fixture();
        v["fused"]["verdict"] = serde_json::json!("review");
        v["fused"]["unresolved_conflict"] = serde_json::json!(true);
        let rendered = render_fusion(&v);
        assert!(rendered.contains("⚠ unresolved conflict"));
    }

    // --- FORNX-96: render_decision (local half) -----------------------------

    /// Fixture shaped exactly like `GET /api/decision`'s real response body
    /// -- `fusion_fixture` plus a `recommendation` block.
    fn decision_fixture() -> serde_json::Value {
        let mut v = fusion_fixture();
        v["recommendation"] = serde_json::json!({
            "claim_id": "c1",
            "action": "review",
            "risk_class": "balanced",
            "policy_name": "default_risk_policy_v1",
            "policy_version": 1,
            "rationale_summary": "verdict=Verified uncertainty=Qualified risk=Balanced -> Review",
        });
        v
    }

    #[test]
    fn render_decision_shows_recommendation_and_full_fusion_detail_together() {
        let v = decision_fixture();
        let rendered = render_decision(&v);
        // The recommendation is shown...
        assert!(rendered.contains("recommendation: ! REVIEW"));
        assert!(rendered.contains("risk: balanced"));
        assert!(rendered.contains("policy: default_risk_policy_v1 v1"));
        assert!(rendered.contains("verdict=Verified uncertainty=Qualified risk=Balanced -> Review"));
        // ...together with the SAME full fusion detail `fusion` renders --
        // never instead of it.
        assert!(rendered.contains("VERIFIED"));
        assert!(rendered.contains("uncertainty: qualified"));
        assert!(rendered.contains("independence_unverified"));
        assert!(rendered.contains("verdict_decided"));
    }

    #[test]
    fn render_decision_icons_cover_all_three_actions_distinctly() {
        assert_eq!(recommendation_icon("proceed"), "✓");
        assert_eq!(recommendation_icon("review"), "!");
        assert_eq!(recommendation_icon("block"), "✕");
    }

    #[test]
    fn render_decision_reports_not_found_for_unknown_claim() {
        let v = serde_json::json!({
            "claim": "missing",
            "session": "s1",
            "found": false,
            "reason": "no claim with this id is on record for this session",
        });
        let rendered = render_decision(&v);
        assert!(rendered.contains("no such claim on record"));
        assert!(!rendered.contains("recommendation:"));
    }

    #[test]
    fn render_decision_shows_daemon_error_without_a_recommendation_block() {
        let v = serde_json::json!({
            "claim": "c1",
            "session": "s1",
            "error": "unknown risk class 'reckless' -- expected one of strict, balanced, lenient",
        });
        let rendered = render_decision(&v);
        assert!(rendered.contains("error:"));
        assert!(!rendered.contains("recommendation:"));
    }

    #[test]
    fn render_decision_reflects_a_different_action_under_a_different_risk_class() {
        let mut strict_view = decision_fixture();
        strict_view["recommendation"]["action"] = serde_json::json!("block");
        strict_view["recommendation"]["risk_class"] = serde_json::json!("strict");
        let rendered = render_decision(&strict_view);
        assert!(rendered.contains("recommendation: ✕ BLOCK"));
        assert!(rendered.contains("risk: strict"));
    }

    fn judge_fixture() -> serde_json::Value {
        let mut v = fusion_fixture();
        v["judge"] = serde_json::json!({
            "verdict": "supported",
            "rationale": "the evidence excerpt is consistent with the claim",
            "model": "llama3.1",
            "endpoint": "http://localhost:11434/v1",
            "prompt_version": 1,
            "called_at": "2026-09-02T00:00:00+00:00",
            "disagreement": false,
        });
        v
    }

    #[test]
    fn render_judge_shows_labeled_model_derived_opinion_and_full_fusion_detail_together() {
        let v = judge_fixture();
        let rendered = render_judge(&v);
        assert!(rendered.contains("judge (model-derived, NOT independent evidence): ✓ SUPPORTED"));
        assert!(rendered.contains("model: llama3.1"));
        assert!(rendered.contains("endpoint: http://localhost:11434/v1"));
        // ...together with the SAME full fusion detail `fusion` renders --
        // never instead of it.
        assert!(rendered.contains("VERIFIED"));
        assert!(rendered.contains("uncertainty: qualified"));
    }

    #[test]
    fn render_judge_icons_cover_all_four_verdicts_distinctly() {
        assert_eq!(judge_verdict_icon("supported"), "✓");
        assert_eq!(judge_verdict_icon("contradicted"), "✕");
        assert_eq!(judge_verdict_icon("inconclusive"), "?");
        assert_eq!(judge_verdict_icon("unavailable"), "—");
    }

    #[test]
    fn render_judge_surfaces_disagreement_banner_without_hiding_it() {
        let mut v = judge_fixture();
        v["judge"]["verdict"] = serde_json::json!("contradicted");
        v["judge"]["disagreement"] = serde_json::json!(true);
        let rendered = render_judge(&v);
        assert!(rendered.contains("⚠ disagreement"));
        // The underlying deterministic verdict is still shown, unresolved --
        // never overwritten by the judge's disagreement.
        assert!(rendered.contains("VERIFIED"));
    }

    #[test]
    fn render_judge_shows_unavailable_honestly_never_a_fabricated_verdict() {
        let mut v = judge_fixture();
        v["judge"]["verdict"] = serde_json::json!("unavailable");
        v["judge"]["rationale"] =
            serde_json::json!("semantic judge disabled via [semantic_judge].enabled = false");
        v["judge"]["disagreement"] = serde_json::Value::Null;
        let rendered = render_judge(&v);
        assert!(rendered.contains("— UNAVAILABLE"));
        assert!(!rendered.contains("⚠ disagreement"));
    }

    #[test]
    fn render_judge_reports_not_found_for_unknown_claim() {
        let v = serde_json::json!({
            "claim": "missing",
            "session": "s1",
            "found": false,
            "reason": "no claim with this id is on record for this session",
        });
        let rendered = render_judge(&v);
        assert!(rendered.contains("no such claim on record"));
        assert!(!rendered.contains("judge ("));
    }

    #[test]
    fn render_judge_shows_daemon_error_without_a_judge_block() {
        let v = serde_json::json!({
            "claim": "c1",
            "session": "s1",
            "error": "judge task panicked",
        });
        let rendered = render_judge(&v);
        assert!(rendered.contains("error:"));
        assert!(!rendered.contains("judge ("));
    }

    // --- render_reliability (FORNX-105) -------------------------------------

    fn context_key_fixture(model_version: &str) -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "provider": "claude_code",
            "model_family": "claude",
            "model_version": model_version,
            "adapter_version": "0.0.4",
            "task_class": "test_execution",
            "toolset": ["shell", "file_edit"],
            "repository_class": "public_oss",
            "policy_version": "policy-v3",
            "verifier_version": "verifier-v2",
            "fusion_version": "fusion-v1",
            "capability_schema_version": 1,
            "capability_fingerprint": [["tool_trace", "available"]],
        })
    }

    fn confident_signal_fixture(model_version: &str, success_rate: f64) -> serde_json::Value {
        serde_json::json!({
            "context_key": context_key_fixture(model_version),
            "sample_support": {"confident": {"sample_count": 40}},
            "not_evaluable_count": 0,
            "policy_version": 1,
            "reliability_estimate": {
                "success_rate": success_rate,
                "confidence_interval": {
                    "lower": (success_rate - 0.1).max(0.0),
                    "upper": (success_rate + 0.1).min(1.0),
                    "confidence_level": 0.95,
                },
            },
        })
    }

    fn insufficient_signal_fixture(model_version: &str) -> serde_json::Value {
        serde_json::json!({
            "context_key": context_key_fixture(model_version),
            "sample_support": {"insufficient_support": {"sample_count": 3, "minimum_required": 30}},
            "not_evaluable_count": 0,
            "policy_version": 1,
        })
    }

    #[test]
    fn render_reliability_reports_unavailable_when_privacy_gate_is_closed() {
        let v = serde_json::json!({
            "session": "s1",
            "available": false,
            "reason": "historical reliability aggregation is disabled by local policy",
        });
        let rendered = render_reliability(&v);
        assert!(rendered.contains("reliability aggregation unavailable"));
        assert!(rendered.contains("disabled by local policy"));
        // Must never be rendered as, or alongside, an "insufficient data" message
        // -- these are two structurally distinct outcomes (AC5 vs AC2).
        assert!(!rendered.contains("insufficient data"));
    }

    #[test]
    fn render_reliability_reports_no_capabilities_announced_distinctly() {
        let v = serde_json::json!({
            "session": "s1",
            "available": true,
            "capabilities_announced": false,
            "reason": "no capabilities announced yet by any adapter for this session -- \
                       a reliability context key cannot be built without one",
        });
        let rendered = render_reliability(&v);
        assert!(rendered.contains("no capabilities announced"));
        assert!(!rendered.contains("insufficient data"));
        assert!(!rendered.contains("unavailable"));
    }

    #[test]
    fn render_reliability_shows_insufficient_support_as_explicit_message_never_a_number() {
        let v = serde_json::json!({
            "session": "s1",
            "available": true,
            "capabilities_announced": true,
            "signal": insufficient_signal_fixture("claude-sonnet-5"),
        });
        let rendered = render_reliability(&v);
        assert!(rendered.contains("insufficient data -- 3 of 30 needed"));
        assert!(!rendered.contains("reliability estimate:"));
        // Full context must still be inspectable even when sparse (AC3).
        assert!(rendered.contains("provider=claude_code"));
        assert!(rendered.contains("model_version=claude-sonnet-5"));
    }

    #[test]
    fn render_reliability_never_shows_a_percentage_without_the_full_context_in_the_same_output() {
        let v = serde_json::json!({
            "session": "s1",
            "available": true,
            "capabilities_announced": true,
            "signal": confident_signal_fixture("claude-sonnet-5", 0.90),
        });
        let rendered = render_reliability(&v);
        assert!(rendered.contains("reliability estimate: 90.0%"));
        // AC1: the exact context dimensions must appear in the SAME output
        // as the percentage.
        for expected in [
            "provider=claude_code",
            "model_family=claude",
            "model_version=claude-sonnet-5",
            "adapter_version=0.0.4",
            "task_class=test_execution",
            "repository_class=public_oss",
        ] {
            assert!(
                rendered.contains(expected),
                "missing {expected:?} in:\n{rendered}"
            );
        }
    }

    #[test]
    fn render_reliability_signal_suppresses_the_estimate_when_context_key_is_missing() {
        // Adversarial payload: an estimate present but no context_key at all
        // -- this must never be reachable as a rendered percentage.
        let mut signal = confident_signal_fixture("claude-sonnet-5", 0.93);
        signal.as_object_mut().unwrap().remove("context_key");
        let rendered = render_reliability_signal("  ", &signal, None);
        assert!(!rendered.contains("93.0%"));
        assert!(!rendered.contains("reliability estimate:"));
        assert!(rendered.contains("context key incomplete"));
    }

    #[test]
    fn render_reliability_signal_names_the_suppression_reason_when_given_one() {
        let signal = confident_signal_fixture("claude-sonnet-5", 0.93);
        let rendered = render_reliability_signal("  ", &signal, Some("calibration stale"));
        assert!(!rendered.contains("93.0%"));
        assert!(rendered.contains("calibration stale"));
    }

    // --- render_calibration (FORNX-348) ---------------------------------

    #[test]
    fn render_calibration_reports_no_capabilities_announced() {
        let v = serde_json::json!({
            "session": "s1",
            "capabilities_announced": false,
            "reason": "no capabilities announced for this session -- a live calibration \
                       provenance read cannot be built without one",
        });
        let rendered = render_calibration(&v);
        assert!(rendered.contains("s1"));
        assert!(rendered.contains("no capabilities announced"));
    }

    #[test]
    fn render_calibration_names_every_changed_dimension_for_a_stale_state() {
        let v = serde_json::json!({
            "session": "s1",
            "capabilities_announced": true,
            "assessment": {
                "state": { "stale": { "changed_dimensions": ["adapter_version", "disabled_sensors"] } },
                "policy_version": 1,
            },
        });
        let rendered = render_calibration(&v);
        assert!(rendered.contains("stale"));
        assert!(rendered.contains("adapter_version"));
        assert!(rendered.contains("disabled_sensors"));
    }

    #[test]
    fn render_calibration_reports_valid() {
        let v = serde_json::json!({
            "session": "s1",
            "capabilities_announced": true,
            "assessment": { "state": "valid", "policy_version": 1 },
        });
        let rendered = render_calibration(&v);
        assert!(rendered.contains("✓ valid"));
    }

    #[test]
    fn render_calibration_reports_no_active_calibration() {
        let v = serde_json::json!({
            "session": "s1",
            "capabilities_announced": true,
            "assessment": { "state": "no_active_calibration", "policy_version": 1 },
        });
        let rendered = render_calibration(&v);
        assert!(rendered.contains("no active calibration"));
    }

    #[test]
    fn render_reliability_drift_detected_shows_banner_and_suppresses_stale_baseline_estimate() {
        let v = serde_json::json!({
            "session": "s1",
            "available": true,
            "capabilities_announced": true,
            "drift_assessment": {
                "baseline_signal": confident_signal_fixture("claude-sonnet-4", 0.95),
                "comparison_signal": confident_signal_fixture("claude-sonnet-5", 0.55),
                "drift_state": "drifted",
                "policy_version": 1,
            },
        });
        let rendered = render_reliability(&v);
        assert!(rendered.contains("⚠ drift detected"));
        // The comparison's live estimate is shown plainly...
        assert!(rendered.contains("reliability estimate: 55.0%"));
        // ...but the baseline's stale confidence must be qualified, never
        // shown plain beside the new one (AC4).
        assert!(!rendered.contains("95.0%"));
        assert!(rendered.contains("stale -- not shown as current confidence (superseded by drift)"));
    }

    #[test]
    fn render_reliability_stable_drift_shows_both_estimates_plainly_with_no_stale_marker() {
        let v = serde_json::json!({
            "session": "s1",
            "available": true,
            "capabilities_announced": true,
            "drift_assessment": {
                "baseline_signal": confident_signal_fixture("claude-sonnet-4", 0.90),
                "comparison_signal": confident_signal_fixture("claude-sonnet-5", 0.92),
                "drift_state": "stable",
                "policy_version": 1,
            },
        });
        let rendered = render_reliability(&v);
        assert!(rendered.contains("✓ stable"));
        assert!(rendered.contains("90.0%"));
        assert!(rendered.contains("92.0%"));
        assert!(!rendered.contains("stale -- superseded by drift"));
    }

    #[test]
    fn render_reliability_not_comparable_drift_names_the_differing_dimensions() {
        let v = serde_json::json!({
            "session": "s1",
            "available": true,
            "capabilities_announced": true,
            "drift_assessment": {
                "baseline_signal": confident_signal_fixture("claude-sonnet-4", 0.90),
                "comparison_signal": confident_signal_fixture("claude-sonnet-5", 0.30),
                "drift_state": {"not_comparable": {"differing_dimensions": ["task_class"]}},
                "policy_version": 1,
            },
        });
        let rendered = render_reliability(&v);
        assert!(rendered.contains("✕ not comparable"));
        assert!(rendered.contains("differs in task_class"));
        assert!(rendered.contains("does not apply"));
    }

    #[test]
    fn render_reliability_insufficient_data_for_comparison_is_its_own_distinct_state() {
        let v = serde_json::json!({
            "session": "s1",
            "available": true,
            "capabilities_announced": true,
            "drift_assessment": {
                "baseline_signal": insufficient_signal_fixture("claude-sonnet-4"),
                "comparison_signal": insufficient_signal_fixture("claude-sonnet-5"),
                "drift_state": "insufficient_data_for_comparison",
                "policy_version": 1,
            },
        });
        let rendered = render_reliability(&v);
        assert!(rendered.contains("insufficient data for comparison"));
        assert!(!rendered.contains("stale -- superseded by drift"));
    }

    #[test]
    fn drift_state_label_covers_every_state_distinctly_with_a_forward_compat_fallback() {
        assert!(drift_state_label(&serde_json::json!("stable")).starts_with("✓"));
        assert!(drift_state_label(&serde_json::json!("drifted")).starts_with("⚠"));
        assert!(
            drift_state_label(&serde_json::json!("insufficient_data_for_comparison"))
                .starts_with("?")
        );
        assert!(drift_state_label(
            &serde_json::json!({"not_comparable": {"differing_dimensions": []}})
        )
        .starts_with("✕"));
        // Forward-compat: an unrecognized tag must not collapse onto an
        // existing state's icon.
        assert_eq!(
            drift_state_label(&serde_json::json!("quantum_pending")),
            "◌ quantum_pending"
        );
    }

    #[test]
    fn render_audit_verification_reports_valid() {
        let rendered = render_audit_verification(&fornax_store::ChainVerification::Valid);
        assert_eq!(rendered, "audit ledger: valid (hash chain intact)");
    }

    #[test]
    fn render_audit_verification_reports_diverged_with_seq_and_kind() {
        let rendered = render_audit_verification(&fornax_store::ChainVerification::Diverged {
            first_bad_seq: 5,
            kind: fornax_store::DivergenceKind::HashMismatch,
        });
        assert_eq!(
            rendered,
            "audit ledger: DIVERGED at seq=5 kind=HashMismatch"
        );
    }

    #[test]
    fn render_audit_list_reports_empty_ledger() {
        assert_eq!(render_audit_list(&[]), "audit ledger: no events recorded\n");
    }

    /// FORNX-315: `fornax audit list`/`fornax audit verify` read the same
    /// `fornax_store::Store` `export-spool` does (direct-store access, not
    /// the daemon's HTTP API) -- proven end to end here, mirroring
    /// `export_spool_from_store`'s own test pattern above of taking an
    /// already-open `Store` rather than touching `$FORNAX_HOME`.
    #[tokio::test]
    async fn audit_verify_and_list_round_trip_through_a_real_store() {
        use fornax_types::{
            AuditAction as EventAction, AuditActor, AuditExportClass, AuditOutcome, AuditTarget,
        };

        let path =
            std::env::temp_dir().join(format!("fornax-cli-audit-test-{}.db", uuid::Uuid::new_v4()));
        let store = fornax_store::Store::open(&path).await.expect("open db");

        let event = fornax_types::AuditEvent::new(
            "e1",
            "2026-09-03T00:00:00Z",
            AuditActor::System,
            EventAction::PermissionCheck,
            AuditTarget::Permission {
                target_id: "read_findings".into(),
            },
            AuditOutcome::Granted,
            AuditExportClass::Metadata,
        );
        store
            .append_audit_event(&event, "2026-09-03T00:00:00Z".parse().unwrap())
            .await
            .expect("append audit event");

        let result = store.verify_audit_chain().await.expect("verify chain");
        assert_eq!(
            render_audit_verification(&result),
            "audit ledger: valid (hash chain intact)"
        );

        let events = store.audit_events().await.expect("list events");
        let rendered = render_audit_list(&events);
        assert!(rendered.contains("seq=1"));
        assert!(rendered.contains("event_id=e1"));
        assert!(rendered.contains("PermissionCheck"));

        std::fs::remove_file(&path).ok();
    }

    // FORNX-428 S3: `install <adapter>`/`uninstall <adapter>` and
    // `adapter <list|doctor|plan>` live in disjoint token positions — an
    // adapter id only ever appears as the positional immediately after
    // `install`/`uninstall`, and `install`/`uninstall` carry no nested
    // subcommand at all, so no adapter id can ever be shadowed by a
    // management verb (see `adapter_registry.rs`'s anti-vacuity test for
    // the registry-decoupling half of this guarantee).
    mod adapter_cli_surface {
        use super::*;
        use clap::CommandFactory;

        #[test]
        fn install_with_known_adapter_parses_as_direct_install() {
            let cli =
                Cli::try_parse_from(["fornax", "install", "claude-code"]).expect("must parse");
            match cli.command {
                Commands::Install { adapter } => assert_eq!(adapter.id(), "claude-code"),
                _ => panic!("expected direct claude-code install"),
            }
        }

        #[test]
        fn install_with_unknown_adapter_is_a_clean_parse_error_not_a_panic() {
            let result = Cli::try_parse_from(["fornax", "install", "bogus-adapter"]);
            assert!(result.is_err(), "unknown adapter id must be a parse error");
            let err = result.err().unwrap().to_string();
            assert!(
                err.contains("bogus-adapter") || err.to_lowercase().contains("invalid"),
                "error should name the bad input: {err}"
            );
        }

        #[test]
        fn uninstall_requires_a_known_adapter() {
            let cli = Cli::try_parse_from(["fornax", "uninstall", "codex"]).expect("must parse");
            match cli.command {
                Commands::Uninstall { adapter } => assert_eq!(adapter.id(), "codex"),
                _ => panic!("expected Uninstall{{codex}}"),
            }
            assert!(Cli::try_parse_from(["fornax", "uninstall", "nope"]).is_err());
        }

        #[test]
        fn adapter_list_parses() {
            let cli = Cli::try_parse_from(["fornax", "adapter", "list"]).expect("must parse");
            match cli.command {
                Commands::Adapter {
                    action: AdapterAction::List { json: false },
                } => {}
                _ => panic!("expected AdapterAction::List"),
            }
        }

        #[test]
        fn adapter_plan_with_json_flag_parses() {
            let cli = Cli::try_parse_from(["fornax", "adapter", "plan", "codex", "--json"])
                .expect("must parse");
            match cli.command {
                Commands::Adapter {
                    action:
                        AdapterAction::Plan {
                            adapter,
                            json: true,
                        },
                } => assert_eq!(adapter.id(), "codex"),
                _ => panic!("expected Plan{{codex,json:true}}"),
            }
        }

        #[test]
        fn adapter_doctor_with_adapter_parses() {
            let cli = Cli::try_parse_from(["fornax", "adapter", "doctor", "claude-code"])
                .expect("must parse");
            match cli.command {
                Commands::Adapter {
                    action: AdapterAction::Doctor { adapter },
                } => assert_eq!(adapter.id(), "claude-code"),
                _ => panic!("expected Doctor{{claude-code}}"),
            }
        }

        #[test]
        fn install_has_no_nested_subcommands_so_no_adapter_id_can_ever_be_shadowed() {
            let cmd = Cli::command();
            let install = cmd.find_subcommand("install").expect("install must exist");
            assert!(
                install.get_subcommands().next().is_none(),
                "install must carry zero nested subcommands — that is what makes an \
                 adapter-id/management-verb collision structurally impossible"
            );
        }

        #[test]
        fn install_treats_every_management_verb_as_a_plain_adapter_id() {
            for verb in ["list", "doctor", "plan"] {
                let result = Cli::try_parse_from(["fornax", "install", verb]);
                let err = result
                    .err()
                    .unwrap_or_else(|| panic!("`install {verb}` must be a parse error"))
                    .to_string();
                assert!(
                    err.contains(verb) && err.contains("claude-code"),
                    "`install {verb}` must fail as an unknown adapter id (naming every \
                     known id, including claude-code), not resolve as a subcommand: {err}"
                );
            }
        }

        #[test]
        fn every_registered_adapter_id_parses_as_a_direct_install_target() {
            for adapter in adapter_registry::registry() {
                let cli = Cli::try_parse_from(["fornax", "install", adapter.id()])
                    .unwrap_or_else(|e| panic!("install {} must parse: {e}", adapter.id()));
                match cli.command {
                    Commands::Install { adapter: parsed } => {
                        assert_eq!(parsed.id(), adapter.id())
                    }
                    _ => panic!("expected direct install of {}", adapter.id()),
                }
            }
        }
    }

    // FORNX-428 S3: the legacy `install-claude`/`uninstall-claude`/
    // `install-codex`/`uninstall-codex` top-level commands are removed
    // outright (intentional breaking cleanup during DogFooding, before any
    // external compatibility commitment exists) — proven against the real
    // command tree, not help text, so a re-addition under `hide = true`
    // would still fail this test.
    mod legacy_commands_removed {
        use super::*;
        use clap::CommandFactory;

        #[test]
        fn legacy_adapter_alias_commands_do_not_exist_as_subcommands() {
            let names: Vec<String> = Cli::command()
                .get_subcommands()
                .map(|c| c.get_name().to_string())
                .collect();
            for legacy in [
                "install-claude",
                "uninstall-claude",
                "install-codex",
                "uninstall-codex",
            ] {
                assert!(
                    !names.iter().any(|n| n == legacy),
                    "{legacy} must not exist as a subcommand at all"
                );
            }
        }
    }

    // HORO-1610 §2: root help must stay navigation-shaped — concise
    // per-command descriptions, no internal ticket ids or API paths — while
    // the displaced detail must still be reachable from subcommand help,
    // never deleted outright (ADR-0013 §2, HORO-1610 AC 1/3).
    mod root_help_contract {
        use super::*;
        use clap::CommandFactory;

        fn root_help() -> String {
            Cli::command().render_help().to_string()
        }

        #[test]
        fn root_help_names_no_internal_ticket_ids() {
            let help = root_help();
            let re_like_hits: Vec<&str> = help
                .split(|c: char| !c.is_alphanumeric() && c != '-')
                .filter(|tok| {
                    let upper = tok.to_uppercase();
                    (upper.starts_with("FORNX-") || upper.starts_with("HORO-"))
                        && tok[tok.len().min(6)..].chars().all(|c| c.is_ascii_digit())
                        && tok.len() > 6
                })
                .collect();
            assert!(
                re_like_hits.is_empty(),
                "root --help must not leak ticket ids, found: {re_like_hits:?}"
            );
        }

        #[test]
        fn root_help_names_no_internal_api_paths() {
            let help = root_help();
            assert!(
                !help.contains("/api/"),
                "root --help must not leak internal daemon API endpoint paths"
            );
        }

        #[test]
        fn root_help_lists_install_uninstall_and_adapter() {
            let help = root_help();
            assert!(help.contains("install"), "install must be listed");
            assert!(help.contains("uninstall"), "uninstall must be listed");
            assert!(help.contains("adapter"), "adapter must be listed");
        }

        #[test]
        fn subcommand_help_still_carries_the_relocated_detail() {
            // The detail ADR-0013 §2 says must move (not vanish) from root
            // help lives in the long_about clap derives from the full doc
            // comment on e.g. `Commands::Contract` — this just proves that
            // text is still reachable, not merely that root help got
            // shorter.
            use clap::CommandFactory;
            let cmd = Cli::command();
            let contract_cmd = cmd
                .get_subcommands()
                .find(|c| c.get_name() == "contract")
                .expect("contract subcommand exists");
            let long = contract_cmd
                .get_long_about()
                .map(|s| s.to_string())
                .unwrap_or_default();
            assert!(
                long.contains("FORNX-378"),
                "contract --help must still carry its relocated ticket reference"
            );
        }
    }

    // HORO-1610 §4: `--version` must be derived from the one authoritative
    // Cargo metadata source, never a hand-duplicated literal — this is the
    // anti-vacuity check: a stale hard-coded version string would still
    // pass a test that merely checks *a* version is printed, so this
    // asserts against `env!("CARGO_PKG_VERSION")` itself, not a literal.
    mod version_integrity {
        use super::*;
        use clap::CommandFactory;

        #[test]
        fn version_flag_is_derived_from_cargo_metadata() {
            let cmd = Cli::command();
            let version = cmd.get_version().expect("clap `version` must be set");
            assert_eq!(
                version,
                env!("CARGO_PKG_VERSION"),
                "fornax --version must derive from Cargo package metadata, not a \
                 separately hand-maintained constant"
            );
        }
    }

    mod claim_display {
        use super::*;

        #[test]
        fn a_multiline_claim_becomes_one_bounded_line() {
            let c = "Done.\n\n```\n1 passed in 0.00s\n```\nAll good.";
            assert_eq!(
                one_line_claim(c),
                "Done. ``` 1 passed in 0.00s ``` All good."
            );
            let long = "x ".repeat(400);
            let out = one_line_claim(&long);
            assert!(out.chars().count() <= 241 && out.ends_with('…'));
        }
    }

    mod execution_identity_doctor {
        use super::*;

        #[test]
        fn reports_session_captured_and_others_truthfully_absent() {
            let report = execution_identity_capture_report();
            assert!(report.contains("session: captured"));
            assert!(report.contains("task: not captured"));
            assert!(report.contains("lineage: always unknown"));
            assert!(report.contains("agent: captured per event"));
            assert!(report.contains("evidence pooling is per SESSION"));
            assert!(report.contains("legacy_unattributed"));
            assert!(report.contains("host-wide"));
            assert!(report.contains("host: implicit"));
            assert!(report.contains("#partial-adoption-is-expected-not-a-defect"));
            // Never claim a dimension is captured when it isn't -- the exact
            // fabricated-precision failure this check exists to avoid.
            // Turn is captured for Codex only -- never claimed for every provider.
            assert!(report.contains("turn: captured for Codex hooks only"));
            assert!(!report.contains("task: captured"));
        }

        #[test]
        fn doctor_subcommand_parses() {
            let cli = Cli::try_parse_from(["fornax", "doctor"]).expect("must parse");
            assert!(matches!(cli.command, Commands::Doctor));
        }
    }
}
