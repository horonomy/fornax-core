//! Local immutable evidence store (FORNX-26). SQLite in WAL mode. Rows are
//! inserted, never mutated — sessions can be replayed against future
//! verifiers (FORNX-49) from this store alone, with no network/adapter
//! dependency.

use fornax_types::execution_identity;
use fornax_types::{
    AgentEvent, Claim, DatasetLineageTag, Evidence, EvidenceGraph, EvidenceLink, Finding,
    LegacyCapabilitiesWire, MissingEvidence, RuntimeCapabilities, TenantRef,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::path::Path;
use std::str::FromStr;

pub mod acquisition;
pub mod adapter_registry;
pub mod adjudication;
pub mod admitted_evidence;
pub mod audit_checkpoint;
pub mod audit_ledger;
pub mod calibration;
pub mod compliance_report;
pub mod corpus;
pub mod egress;
pub mod evidence_consumption;
pub mod feedback;
pub mod policy_cache;
pub mod quarantine;
pub mod retention;
pub mod upload;

pub use audit_checkpoint::{
    evaluate_checkpoint_consistency, AuditCheckpointReceipt, CheckpointConsistencyVerdict,
};
pub use audit_ledger::{AppendedAuditEvent, AuditLedgerEntry, ChainVerification, DivergenceKind};
pub use compliance_report::{
    CheckpointAnchoringSection, ComplianceReport, ComplianceReportBody, LedgerIntegritySection,
    LedgerIntegrityStatus, RetentionClassObservation, RetentionSection,
};

/// Serializes every test in this crate that reads/writes
/// `FORNAX_CORPUS_MINING_ENABLED` (`retention.rs` and `corpus.rs` both have
/// one) -- `std::env::set_var` is process-global and cargo runs tests in
/// parallel by default, so two tests in different files touching the same
/// env var race each other even though each is individually a single,
/// self-contained test per that file's own convention.
#[cfg(test)]
pub(crate) static CORPUS_MINING_GATE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// FORNX-464: an egress state change was refused, or persisted egress
    /// state could not be understood (callers deny).
    #[error("egress policy: {0}")]
    InvalidEgress(String),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// FORNX-119: a persisted policy-cache row failed to reconstruct into
    /// its typed form (e.g. a timestamp column that fails RFC3339 parsing).
    /// This should never happen for a row this crate itself wrote — it
    /// indicates on-disk corruption or manual tampering with `fornax.db`.
    #[error("policy cache data corrupt: {0}")]
    PolicyCacheCorrupt(String),
    /// FORNX-315: a persisted `audit_events` row's `payload` failed to
    /// deserialize back into `AuditEvent`. Should never happen for a row
    /// `Store::append_audit_event` itself wrote -- indicates on-disk
    /// corruption or manual tampering with `fornax.db` (in which case
    /// `Store::verify_audit_chain` is the authoritative check, not this
    /// error path -- see `audit_ledger.rs`'s trust-boundary doc comment).
    #[error("audit ledger data corrupt: {0}")]
    AuditLedgerCorrupt(String),
    /// FORNX-431: a persisted `evidence_consumption` row's `claim_id` or
    /// `anchor_event_id` failed to parse back into a `Uuid`. Should never
    /// happen for a row `Store::record_consumption` itself wrote --
    /// indicates on-disk corruption or manual tampering with `fornax.db`.
    #[error("evidence consumption ledger data corrupt: {0}")]
    EvidenceConsumptionCorrupt(String),
    /// FORNX-341: `Store::insert_corpus_candidate` refuses to persist while
    /// `fornax_types::privacy::corpus_mining_allowed` is closed (the
    /// default). Unlike `retention::longitudinal_persistence_allowed`'s
    /// other classes, nothing upstream of this insert already checked the
    /// gate — this is the enforcement point, not just documentation of one.
    #[error(
        "corpus mining is disabled -- set FORNAX_CORPUS_MINING_ENABLED=1 to opt in (FORNX-341)"
    )]
    CorpusMiningDisabled,
    /// FORNX-342: `gold_labels` is insert-only (`(case_id, revision)` is its
    /// primary key) -- a caller must compute the next revision number via
    /// `fornax_corpus::adjudication::next_revision`, never overwrite an
    /// existing one.
    #[error("gold label revision {case_id}#{revision} is already frozen -- relabeling must use the next revision number, never overwrite one")]
    GoldLabelAlreadyFrozen { case_id: String, revision: u32 },
    /// HORO-1712: `insert_event`/`insert_evidence` are idempotent on a
    /// primary-key id collision (see [`InsertOutcome`]) -- a hook and the
    /// rollout tailer observing the *same* real event compute the same
    /// deterministic id (`fornax_adapter_codex::dedup_id`) and the second
    /// insert is a safe no-op. This variant is the *other* case: the
    /// incoming row's own identifying tuple (`session_id`/`provider`/`kind`,
    /// plus `source_event_id` for evidence) does not match the row already
    /// stored under that id -- a genuine id collision, not an idempotent
    /// replay. Must never be silently resolved by overwriting the existing
    /// row (rows are immutable by this crate's own convention); the caller
    /// is expected to quarantine it instead.
    #[error(
        "id collision: {table} row {id} already exists with a different session/provider/kind \
         tuple than this insert attempted -- not a safe idempotent replay"
    )]
    IdCollision { table: &'static str, id: String },
    /// FORNX-431: `insert_claim_idempotent`'s `ON CONFLICT (id) DO NOTHING`
    /// fired, but the colliding row's content doesn't match the incoming
    /// claim -- a genuine UUID collision (or a forged/replayed id), not a
    /// legitimate retry of the same submission. Returning `Ok(false)` here
    /// (this crate's prior behavior) would have been indistinguishable from
    /// a real idempotent resubmission, and the daemon's caller skips
    /// re-verification on `false` -- silently treating a divergent claim as
    /// "already seen" with no quarantine trail at all. Fail closed instead:
    /// propagate this as an error so `process_line` (FORNX-212) quarantines
    /// it, the same path a genuinely unprocessable line already takes.
    #[error("claim id {id} collides with an existing row whose content differs -- not a legitimate retry")]
    ClaimIdCollision { id: String },
    #[error("claim id {id} does not match its persisted source event")]
    ClaimSourceMismatch { id: String },
    /// FORNX-433 AC3: a blank/empty `session_id` must never be silently
    /// accepted -- that is exactly the shape that used to let multiple real
    /// sessions collide into one shared fake "unknown" session upstream
    /// (now fixed at the adapter layer, see `fornax-adapter-claude`/
    /// `-opencode`'s `translate` functions). This is the fail-closed
    /// boundary for any other caller of this store, including a UDS client
    /// that bypasses an adapter entirely: propagate as an error so
    /// `process_line` quarantines it, same as `ClaimIdCollision`.
    #[error("{kind} row has a blank session_id -- refusing to persist, this cannot be scoped to any real session")]
    MissingSessionIdentity { kind: &'static str },
    /// FORNX-466 AC3: a canonical host identity that does not describe the
    /// event it was supplied with (different session or provider).
    #[error("host identity does not match the event: {field}")]
    HostIdentityMismatch { field: &'static str },
}

/// Outcome of an idempotent insert (`Store::insert_event`/
/// `Store::insert_evidence`, HORO-1712). `Duplicate` means the exact row id
/// already existed with a matching core identifying tuple -- the insert was
/// a safe no-op, e.g. a hook observation and a rollout-tailer observation of
/// the same real event, or the rollout tailer re-reading from offset 0 after
/// a restart. Callers that only cared about "did this succeed" (the
/// overwhelming majority -- see call sites across `fornax-cli`/
/// `fornax-daemon`) can keep using `?`/`.expect(..)` unchanged; only a
/// caller that needs to distinguish a fresh insert from a replay (currently
/// `fornax-daemon::handle_message`) matches on this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    Inserted,
    Duplicate,
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Serialize a simple string-like enum (serde `rename_all = "snake_case"`) to
/// its bare tag, e.g. `Verdict::Contradicted` -> `"contradicted"`, not the
/// JSON-quoted `"\"contradicted\""` that plain `to_string()` would produce.
fn tag(v: &impl serde::Serialize) -> Result<String> {
    match serde_json::to_value(v)? {
        serde_json::Value::String(s) => Ok(s),
        other => Ok(other.to_string()),
    }
}

fn from_tag<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    Ok(serde_json::from_value(serde_json::Value::String(
        s.to_string(),
    ))?)
}

/// HORO-1712: structural JSON equality between an already-persisted
/// column's raw text and an incoming in-memory value, used by the
/// `insert_event`/`insert_evidence` idempotent-replay check. Deliberately
/// not a raw string comparison: `serde_json::Value::to_string()` is not
/// guaranteed to be byte-identical across two structurally-equal values
/// (e.g. differing key insertion order if the `preserve_order` feature is
/// ever enabled upstream) -- parsing both sides back into `Value` and
/// comparing with `==` is the actual "same content" check. A stored column
/// that fails to parse is treated as *not* matching (fail closed into
/// `IdCollision`, never a silent `Duplicate`).
fn json_str_eq(stored: &str, incoming: &serde_json::Value) -> bool {
    serde_json::from_str::<serde_json::Value>(stored)
        .map(|parsed| &parsed == incoming)
        .unwrap_or(false)
}

/// Same as [`json_str_eq`], for the nullable JSON columns
/// (`tool_input`/`tool_response`) where both "column is NULL" and "field is
/// `None`" must agree, not just the JSON content when both are present.
fn json_opt_eq(stored: &Option<String>, incoming: Option<&serde_json::Value>) -> bool {
    match (stored, incoming) {
        (None, None) => true,
        (Some(s), Some(v)) => json_str_eq(s, v),
        _ => false,
    }
}

/// HORO-1712: the `(session_id, provider, kind, tool_name, tool_input,
/// tool_response, raw)` tuple read back by `insert_event`'s idempotent-
/// replay check (see that method's doc comment) -- named purely to keep
/// clippy's `type_complexity` lint happy, no behavior of its own.
type ExistingEventTuple = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

/// Shared insert body for a `dataset_lineage_tags` row, generic over
/// `sqlx::Executor` so it can run against either the pool (`Store::
/// record_lineage_tag`, e.g. from `retention`'s own tests) or an
/// in-progress transaction (the four `insert_*` methods below, FORNX-319
/// AC1 — the row and its lineage tag must commit or roll back together).
pub(crate) async fn insert_lineage_tag_row<'e, E>(
    executor: E,
    record_table: &str,
    record_id: &str,
    tag: &DatasetLineageTag,
) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let retention_class_tag = match serde_json::to_value(&tag.retention_class)? {
        serde_json::Value::String(s) => s,
        other => other.to_string(),
    };
    sqlx::query(
        "INSERT INTO dataset_lineage_tags
            (id, record_table, record_id, schema_version, retention_class, tenant_ref,
             source_record_ids, recorded_at, deletion_requested_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(record_table)
    .bind(record_id)
    .bind(tag.schema_version as i64)
    .bind(retention_class_tag)
    .bind(&tag.tenant_ref.0)
    .bind(serde_json::to_string(&tag.source_record_ids)?)
    .bind(&tag.recorded_at)
    .bind(&tag.deletion_requested_at)
    .execute(executor)
    .await?;
    Ok(())
}

/// `<path>` with `suffix` appended to the file name, e.g.
/// `append_ext("a/db.sqlite", "-wal")` -> `a/db.sqlite-wal` (SQLite's own
/// naming convention for WAL-mode sidecar files, not a `.` extension).
#[cfg(unix)]
fn append_ext(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

/// Best-effort 0600 chmod. Silently does nothing if the file doesn't exist
/// yet (WAL/SHM sidecars may not be created until the first checkpoint) or
/// the chmod fails for another reason — never block store startup on this.
#[cfg(unix)]
fn chmod_owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        let _ = std::fs::set_permissions(path, perms);
    }
}

#[derive(Clone)]
pub struct Store {
    pub(crate) pool: SqlitePool,
}

impl Store {
    /// Open (creating if absent) the SQLite store at `path` in WAL mode, and
    /// run migrations. On Unix, the file is created with 0600 permissions —
    /// evidence payloads may carry secrets from raw tool output (see
    /// docs/research/adapter-capability-matrix.md), so the store must never
    /// default to world-readable (FORNX-33 acceptance).
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))
            .map_err(StoreError::Db)?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            // FORNX-319: WAL mode still allows only one writer transaction
            // at a time. Without a busy timeout, a live insert racing a
            // retention-sweep batch's transaction gets an immediate
            // `SQLITE_BUSY` error instead of waiting a bounded amount of
            // time for the other writer to finish — exactly the failure
            // mode AC4 ("does not measurably block a concurrent insert")
            // must not produce. Each sweep batch is already bounded (see
            // `retention::Store::sweep_expired_records`), so 5s is a
            // generous ceiling, never the expected wait.
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| StoreError::Db(e.into()))?;

        #[cfg(unix)]
        {
            // In WAL mode the most recently written rows live in the
            // `-wal` sidecar (and its `-shm` index) until a checkpoint, not
            // in the main file — chmod all three or the 0600 guarantee
            // above is defeated for exactly the newest evidence/claims.
            for sidecar in [
                path.to_path_buf(),
                append_ext(path, "-wal"),
                append_ext(path, "-shm"),
            ] {
                chmod_owner_only(&sidecar);
            }
        }

        Ok(Self { pool })
    }

    /// Close every connection, waiting for them: a writable store checkpoints
    /// its WAL on the last close, so the files on disk are settled afterwards.
    pub async fn close(self) {
        self.pool.close().await;
    }

    /// Open an existing store for reading only: never creates the file, never
    /// runs migrations, never changes the journal mode or permissions. For
    /// diagnostics (`fornax doctor`) that must not alter a live user database.
    pub async fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let opts = SqliteConnectOptions::new()
            .filename(path.as_ref())
            .read_only(true)
            .create_if_missing(false)
            .busy_timeout(std::time::Duration::from_secs(1));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        Ok(Self { pool })
    }

    /// Insert one `agent_events` row and, atomically in the same
    /// transaction, its `dataset_lineage_tags` row (FORNX-319 AC1) — a
    /// failed tag insert rolls back the event insert too, so AC1 ("every
    /// row has a corresponding lineage tag") is never merely probabilistic.
    /// No `tenant_id` column exists on `agent_events` itself (FORNX-103/106:
    /// `TenantRef` stays schema-only locally) — `session_id` is used as this
    /// local daemon's closest available tenant-scoping key; see
    /// `retention::retention_class_for_table`'s doc comment for the same
    /// choice applied uniformly across all four insert paths.
    pub async fn insert_event(&self, e: &AgentEvent) -> Result<InsertOutcome> {
        if e.session_id.trim().is_empty() {
            return Err(StoreError::MissingSessionIdentity {
                kind: "agent_events",
            });
        }
        let provider_tag = tag(&e.provider)?;
        let kind_tag = tag(&e.kind)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome = sqlx::query(
            "INSERT INTO agent_events (id, session_id, provider, kind, observed_at, tool_name, tool_input, tool_response, raw)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO NOTHING",
        )
        .bind(e.id.to_string())
        .bind(&e.session_id)
        .bind(&provider_tag)
        .bind(&kind_tag)
        .bind(&e.observed_at)
        .bind(&e.tool_name)
        .bind(e.tool_input.as_ref().map(|v| v.to_string()))
        .bind(e.tool_response.as_ref().map(|v| v.to_string()))
        .bind(e.raw.to_string())
        .execute(&mut *tx)
        .await?;

        if outcome.rows_affected() == 0 {
            // HORO-1712: id already present -- either a safe idempotent
            // replay (same core tuple, including content) or a genuine id
            // collision. Read back inside the same transaction so this
            // check sees a consistent snapshot even under concurrent
            // writers.
            //
            // A prior version of this check compared only
            // (session_id, provider, kind) and treated any id match as a
            // safe replay. That is a first-writer-wins integrity hole: two
            // genuinely different events colliding on the same id (a bug
            // elsewhere, or two sources disagreeing about what happened)
            // would silently keep whichever arrived first and discard the
            // second's real content, with no quarantine trail at all. The
            // content columns (`tool_name`/`tool_input`/`tool_response`/
            // `raw`) are compared too -- `tool_input`/`tool_response`/`raw`
            // structurally (via `json_opt_eq`/parse-then-`==`), not by raw
            // string, since two structurally-equal JSON values are not
            // always byte-identical once re-serialized. `redact_json`
            // (`fornax-daemon::handle_message`) is a pure, deterministic
            // function of its input, so a genuine replay of the same
            // original event redacts to the same bytes both times -- this
            // is not excusing an untested claim, it never special-cases
            // redaction at all. `observed_at` is still excluded: it is a
            // fresh `Utc::now()` at translate time and legitimately differs
            // between two observations of the same real event.
            let existing: Option<ExistingEventTuple> = sqlx::query_as(
                "SELECT session_id, provider, kind, tool_name, tool_input, tool_response, raw
                 FROM agent_events WHERE id = ?1",
            )
            .bind(e.id.to_string())
            .fetch_optional(&mut *tx)
            .await?;
            return match existing {
                Some((sid, prov, kind, tool_name, tool_input, tool_response, raw))
                    if sid == e.session_id
                        && prov == provider_tag
                        && kind == kind_tag
                        && tool_name == e.tool_name
                        && json_opt_eq(&tool_input, e.tool_input.as_ref())
                        && json_opt_eq(&tool_response, e.tool_response.as_ref())
                        && json_str_eq(&raw, &e.raw) =>
                {
                    tx.commit().await?;
                    Ok(InsertOutcome::Duplicate)
                }
                _ => Err(StoreError::IdCollision {
                    table: "agent_events",
                    id: e.id.to_string(),
                }),
            };
        }

        // FORNX-466: provider-native agent/turn attribution, read once here
        // from the untouched provider payload through the shared contract
        // normalizer, in the event's own transaction.
        insert_event_attribution(&mut tx, e, &provider_tag).await?;

        let lineage_tag = DatasetLineageTag::new(
            retention::retention_class_for_table("agent_events"),
            TenantRef(e.session_id.clone()),
        );
        insert_lineage_tag_row(&mut *tx, "agent_events", &e.id.to_string(), &lineage_tag).await?;
        tx.commit().await?;
        Ok(InsertOutcome::Inserted)
    }

    /// See [`Store::insert_event`]'s doc comment — same atomic
    /// insert-plus-lineage-tag shape (FORNX-319 AC1).
    pub async fn insert_claim(&self, c: &Claim) -> Result<()> {
        self.insert_claim_idempotent(c).await?;
        Ok(())
    }

    /// Same insert as [`Store::insert_claim`], but a `c.id` that already
    /// exists is treated as a resubmission, not an error (FORNX-431 slice
    /// 3): the daemon's UDS path has no way to know whether a client
    /// retried after a dropped response, so an identical claim arriving
    /// twice must not land in `ingest_quarantine` as a spurious
    /// `HandleError` — that would make FORNX-212's quarantine table noisy
    /// with "failures" that are actually just network retries, not real
    /// unprocessable input. Returns `true` if this call actually inserted a
    /// new row, `false` if `c.id` already existed (caller decides whether
    /// re-verifying an already-known claim is worth doing — this method
    /// only answers "is this new or not").
    pub async fn insert_claim_idempotent(&self, c: &Claim) -> Result<bool> {
        self.insert_claim_inner(c, None::<fn(&AgentEvent) -> bool>)
            .await
    }

    /// Validate adapter-specific source consistency in the insertion transaction.
    /// Keep the source read atomic with insertion across reconnects and retention;
    /// the original insertion API keeps its existing contract.
    pub async fn insert_claim_idempotent_checked<F>(&self, c: &Claim, check: F) -> Result<bool>
    where
        F: FnOnce(&AgentEvent) -> bool + Send,
    {
        self.insert_claim_inner(c, Some(check)).await
    }

    async fn insert_claim_inner<F>(&self, c: &Claim, check: Option<F>) -> Result<bool>
    where
        F: FnOnce(&AgentEvent) -> bool + Send,
    {
        if c.session_id.trim().is_empty() {
            return Err(StoreError::MissingSessionIdentity { kind: "claims" });
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(check) = check {
            let row = sqlx::query_as::<_, EventRow>(
                "SELECT id, session_id, provider, kind, observed_at, tool_name, tool_input, tool_response, raw
                 FROM agent_events WHERE id = ?1",
            )
            .bind(c.source_event_id.to_string())
            .fetch_optional(&mut *tx)
            .await?;
            let source: Option<AgentEvent> = row.map(TryInto::try_into).transpose()?;
            if !source.as_ref().is_some_and(check) {
                return Err(StoreError::ClaimSourceMismatch {
                    id: c.id.to_string(),
                });
            }
        }
        let result = sqlx::query(
            "INSERT INTO claims (id, session_id, source_event_id, text, subject, claimed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(c.id.to_string())
        .bind(&c.session_id)
        .bind(c.source_event_id.to_string())
        .bind(&c.text)
        .bind(&c.subject)
        .bind(&c.claimed_at)
        .execute(&mut *tx)
        .await?;
        let inserted = result.rows_affected() > 0;
        if inserted {
            let lineage_tag = DatasetLineageTag::new(
                retention::retention_class_for_table("claims"),
                TenantRef(c.session_id.clone()),
            );
            insert_lineage_tag_row(&mut *tx, "claims", &c.id.to_string(), &lineage_tag).await?;
            tx.commit().await?;
            return Ok(true);
        }

        // `ON CONFLICT DO NOTHING` fired -- a row with this id already
        // exists. Read it back and compare: only a byte-for-byte match on
        // every field is a legitimate retry (`Ok(false)`); any divergence
        // is a genuine collision, failed closed as an error rather than
        // silently treated as "already seen" (see `StoreError::
        // ClaimIdCollision`'s doc comment).
        let existing: (String, String, String, String) = sqlx::query_as(
            "SELECT session_id, source_event_id, text, subject FROM claims WHERE id = ?1",
        )
        .bind(c.id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;

        if existing
            == (
                c.session_id.clone(),
                c.source_event_id.to_string(),
                c.text.clone(),
                c.subject.clone(),
            )
        {
            Ok(false)
        } else {
            Err(StoreError::ClaimIdCollision {
                id: c.id.to_string(),
            })
        }
    }

    /// Persist an event bound from a validated canonical host observation
    /// together with the attribution its typed identity carried (FORNX-466
    /// AC3). `bind_host_event` yields an `AgentEvent` with a null `raw`, so the
    /// payload-based attribution in [`Store::insert_event`] has nothing to
    /// read; the canonical identity is the source here. Nothing is derived or
    /// defaulted: an absent agent/turn stays absent, and blank values are
    /// treated as absent. `agent_type` is not part of the canonical identity
    /// and is left unset.
    pub async fn insert_bound_host_event(
        &self,
        e: &AgentEvent,
        identity: &fornax_types::host_event::HostEventIdentity,
    ) -> Result<InsertOutcome> {
        use fornax_types::host_event::HostLineageStatus;
        if identity.provider_session_id.as_deref() != Some(e.session_id.as_str()) {
            return Err(StoreError::HostIdentityMismatch {
                field: "provider_session_id",
            });
        }
        if identity.tool_provider != tag(&e.provider)? {
            return Err(StoreError::HostIdentityMismatch {
                field: "tool_provider",
            });
        }
        let outcome = self.insert_event(e).await?;
        fn clean(v: &Option<String>) -> Option<&str> {
            v.as_deref().map(str::trim).filter(|v| !v.is_empty())
        }
        let (agent_id, turn_id) = (clean(&identity.agent_id), clean(&identity.turn_id));
        if agent_id.is_none() && turn_id.is_none() {
            return Ok(outcome);
        }
        let lineage = match identity.lineage_status {
            HostLineageStatus::Root => "root",
            HostLineageStatus::Child => "child",
            HostLineageStatus::Unknown => "unknown",
        };
        sqlx::query(
            "INSERT OR IGNORE INTO event_attribution (event_id, agent_id, agent_type, turn_id, lineage_status)
             VALUES (?1, ?2, NULL, ?3, ?4)",
        )
        .bind(e.id.to_string())
        .bind(agent_id)
        .bind(turn_id)
        .bind(lineage)
        .execute(&self.pool)
        .await?;
        Ok(outcome)
    }

    /// See [`Store::insert_event`]'s doc comment — same atomic
    /// insert-plus-lineage-tag shape (FORNX-319 AC1). `ev.evidence_purged`
    /// is always `false` for a freshly-collected row; a purge only ever
    /// happens later, via [`retention::purge_evidence_payload`].
    pub async fn insert_evidence(&self, ev: &Evidence) -> Result<InsertOutcome> {
        self.insert_evidence_with_origin_opt(ev, None).await
    }

    /// Same insert as [`Store::insert_evidence`], additionally stamping
    /// `evidence.ingress_origin` with how `ev` actually arrived (FORNX-431
    /// slice 3 — slice 2 added the column, this is the first real writer of
    /// it). `origin` must come from the receiving process's own knowledge
    /// of its transport/call path (UDS ingest, the acquisition HTTP
    /// handler, a privileged executor) — never from anything inside `ev`
    /// itself, which is exactly the untrusted-payload-label problem this
    /// column exists to not be. Callers that don't yet have a real origin
    /// to assert (CLI imports, internal replay/migration helpers, tests)
    /// keep using [`Store::insert_evidence`], which leaves the column NULL
    /// — read back as [`fornax_types::provenance_guard::EvidenceOrigin::Unknown`],
    /// not silently upgraded to anything trusted.
    pub async fn insert_evidence_with_origin(
        &self,
        ev: &Evidence,
        origin: fornax_types::provenance_guard::EvidenceOrigin,
    ) -> Result<InsertOutcome> {
        self.insert_evidence_with_origin_opt(ev, origin.as_column_str())
            .await
    }

    /// HORO-1712 + FORNX-431 slice 3, unioned: shared insert body.
    /// `ON CONFLICT(id) DO NOTHING` plus the readback-and-compare below
    /// (see the `rows_affected() == 0` arm) makes a same-id insert
    /// idempotent on a safe replay and fail-closed into `IdCollision` on a
    /// genuine content mismatch; `ingress_origin` is bound alongside the
    /// rest of the row so both concerns share one atomic transaction.
    /// `ingress_origin` is deliberately not part of the replay-match
    /// comparison below -- the same real event can legitimately be
    /// observed via two different transports (e.g. a future hook path vs.
    /// the rollout tailer), so a differing origin on a replay is expected,
    /// not a collision; whichever insert won first keeps its stamped
    /// origin, same treatment as `observed_at`.
    async fn insert_evidence_with_origin_opt(
        &self,
        ev: &Evidence,
        ingress_origin: Option<&'static str>,
    ) -> Result<InsertOutcome> {
        if ev.session_id.trim().is_empty() {
            return Err(StoreError::MissingSessionIdentity { kind: "evidence" });
        }
        let source = ev.source.as_ref().map(serde_json::to_string).transpose()?;
        let extension = ev
            .extension
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let kind_tag = tag(&ev.kind)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome = sqlx::query(
            "INSERT INTO evidence (id, session_id, source_event_id, kind, observed_at, payload, provenance, source, extension, evidence_purged, ingress_origin)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO NOTHING",
        )
        .bind(ev.id.to_string())
        .bind(&ev.session_id)
        .bind(ev.source_event_id.to_string())
        .bind(&kind_tag)
        .bind(&ev.observed_at)
        .bind(ev.payload.to_string())
        .bind(&ev.provenance)
        .bind(source)
        .bind(extension)
        .bind(ev.evidence_purged)
        .bind(ingress_origin)
        .execute(&mut *tx)
        .await?;

        if outcome.rows_affected() == 0 {
            // HORO-1712: no `provider` column exists on `evidence` -- the
            // closest-to-provider-scoping tuple this table actually has is
            // `(session_id, kind, source_event_id)`.
            //
            // `payload` IS compared (structurally, not by raw string --
            // `json_str_eq` parses both sides first, since two
            // structurally-equal JSON values are not always byte-identical
            // once re-serialized). An earlier version of this check
            // deliberately excluded `payload`, reasoning that "daemon-side
            // redaction may rewrite it" -- but `redact_json`
            // (`fornax-daemon::handle_message`, `fornax_types::redact`) is
            // a pure pattern-based classifier with no randomness or
            // timestamp input, so a genuine replay of the same original
            // evidence redacts to the same bytes both times. Skipping the
            // comparison was a first-writer-wins integrity hole: two
            // genuinely different payloads colliding on the same id (a bug
            // elsewhere, or a hook/rollout disagreement about what a
            // command's exit code actually was) would silently keep
            // whichever arrived first and discard the second's real
            // content, with no quarantine trail. Only `observed_at` stays
            // excluded: it is a fresh `Utc::now()` at translate time and
            // legitimately differs between two observations of the same
            // real event.
            let existing: Option<(String, String, String, String)> = sqlx::query_as(
                "SELECT session_id, kind, source_event_id, payload FROM evidence WHERE id = ?1",
            )
            .bind(ev.id.to_string())
            .fetch_optional(&mut *tx)
            .await?;
            let source_event_id = ev.source_event_id.to_string();
            return match existing {
                Some((sid, kind, src_event, payload))
                    if sid == ev.session_id
                        && kind == kind_tag
                        && src_event == source_event_id
                        && json_str_eq(&payload, &ev.payload) =>
                {
                    tx.commit().await?;
                    Ok(InsertOutcome::Duplicate)
                }
                _ => Err(StoreError::IdCollision {
                    table: "evidence",
                    id: ev.id.to_string(),
                }),
            };
        }

        let lineage_tag = DatasetLineageTag::new(
            retention::retention_class_for_table("evidence"),
            TenantRef(ev.session_id.clone()),
        );
        insert_lineage_tag_row(&mut *tx, "evidence", &ev.id.to_string(), &lineage_tag).await?;
        tx.commit().await?;
        Ok(InsertOutcome::Inserted)
    }

    /// See [`Store::insert_event`]'s doc comment — same atomic
    /// insert-plus-lineage-tag shape (FORNX-319 AC1). `Finding` carries no
    /// `session_id` of its own, unlike the other three record types — this
    /// resolves it from the referenced `claims` row, inside the same
    /// transaction, so the tenant scoping stays uniform across all four
    /// insert paths without adding a column to `findings`. A `claim_id`
    /// with no matching `claims` row (should not happen for a finding
    /// produced by this crate's own verify pipeline) tags the finding under
    /// an explicit orphaned-tenant marker rather than silently skipping the
    /// tag or panicking.
    pub async fn insert_finding(&self, f: &Finding) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let claim_session_id: Option<String> =
            sqlx::query_scalar("SELECT session_id FROM claims WHERE id = ?1")
                .bind(f.claim_id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        sqlx::query(
            "INSERT INTO findings (id, claim_id, verdict, evidence_ids, verifier_name, rationale, computed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(f.id.to_string())
        .bind(f.claim_id.to_string())
        .bind(tag(&f.verdict)?)
        .bind(serde_json::to_string(&f.evidence_ids)?)
        .bind(&f.verifier_name)
        .bind(&f.rationale)
        .bind(&f.computed_at)
        .execute(&mut *tx)
        .await?;
        let tenant = TenantRef(
            claim_session_id.unwrap_or_else(|| format!("orphaned-finding-claim-{}", f.claim_id)),
        );
        let lineage_tag =
            DatasetLineageTag::new(retention::retention_class_for_table("findings"), tenant);
        insert_lineage_tag_row(&mut *tx, "findings", &f.id.to_string(), &lineage_tag).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Record a typed claim-to-evidence relationship (FORNX-89). Additive
    /// linkage row — does not change how `claims`/`evidence` are stored or
    /// interpreted. The caller is responsible for `link.session_id` matching
    /// the session the referenced claim actually belongs to; this method
    /// does not validate that against the `claims` table. A mismatched
    /// `session_id` does not leak the row into another session's queries —
    /// `evidence_graph_for_claim` scopes on the `(claim_id, session_id)`
    /// pair — but it does make the row invisible to every query, since no
    /// query will ever present that exact wrong pair.
    pub async fn insert_evidence_link(&self, link: &EvidenceLink) -> Result<()> {
        sqlx::query(
            "INSERT INTO claim_evidence_links (id, session_id, claim_id, evidence_id, relation, linked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(link.id.to_string())
        .bind(&link.session_id)
        .bind(link.claim_id.to_string())
        .bind(link.evidence_id.to_string())
        .bind(tag(&link.relation)?)
        .bind(&link.linked_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Record a claim's explicit note that evidence of a given `SignalClass`
    /// was expected but could not be collected/observed (FORNX-89) — keeps
    /// "no evidence found" distinguishable from "evidence could not exist".
    pub async fn insert_missing_evidence(&self, missing: &MissingEvidence) -> Result<()> {
        sqlx::query(
            "INSERT INTO claim_missing_evidence (id, session_id, claim_id, signal_class, availability, detail, noted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(missing.id.to_string())
        .bind(&missing.session_id)
        .bind(missing.claim_id.to_string())
        .bind(tag(&missing.signal_class)?)
        .bind(tag(&missing.availability)?)
        .bind(&missing.detail)
        .bind(&missing.noted_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The full evidence graph for one claim (FORNX-89): every typed
    /// claim-to-evidence link plus every explicit missing-evidence note,
    /// both ordered oldest first. Read-only, in-process — no HTTP surface
    /// (FORNX-90 "Evidence Explorer" is the separate ticket that exposes
    /// this to users). A `Finding` reaches its evidence graph via
    /// `finding.claim_id` — there is no separate `evidence_graph_for_finding`.
    ///
    /// Scoped by `(claim_id, session_id)`, not `claim_id` alone (FORNX-89 AC:
    /// "graph queries cannot cross tenant/session authorization boundaries")
    /// — a caller must already know which session a claim belongs to, and a
    /// mismatched pair returns an empty graph rather than another session's
    /// rows.
    pub async fn evidence_graph_for_claim(
        &self,
        claim_id: &str,
        session_id: &str,
    ) -> Result<EvidenceGraph> {
        let link_rows = sqlx::query_as::<_, EvidenceLinkRow>(
            "SELECT id, session_id, claim_id, evidence_id, relation, linked_at
             FROM claim_evidence_links WHERE claim_id = ?1 AND session_id = ?2 ORDER BY linked_at ASC",
        )
        .bind(claim_id)
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        let links = link_rows
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>>>()?;

        let missing_rows = sqlx::query_as::<_, MissingEvidenceRow>(
            "SELECT id, session_id, claim_id, signal_class, availability, detail, noted_at
             FROM claim_missing_evidence WHERE claim_id = ?1 AND session_id = ?2 ORDER BY noted_at ASC",
        )
        .bind(claim_id)
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        let missing = missing_rows
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>>>()?;

        Ok(EvidenceGraph { links, missing })
    }

    /// All evidence rows for a session, oldest first — the input a verifier
    /// needs alongside a claim.
    ///
    /// FORNX-289: one row that fails to deserialize (e.g. an `extension`
    /// blob stamped with a `schema_version` this binary no longer/doesn't
    /// yet support, see `ExtensionEnvelope`'s `TryFrom`) must not take down
    /// the whole session's evidence read — a verifier still needs the N-1
    /// good rows. The failure is not silently dropped either: it comes back
    /// in `failed`, named by row id, so the caller can decide what "N of M
    /// evidence rows for this session failed to deserialize" means for it
    /// (log, surface to an operator, etc). This is deliberately scoped to
    /// *this* session-wide query — a direct single-row read/version-check
    /// elsewhere still fails loudly per FORNX-158's original design.
    pub async fn evidence_for_session(&self, session_id: &str) -> Result<EvidenceReadOutcome> {
        let rows = sqlx::query_as::<_, EvidenceRow>(
            "SELECT id, session_id, source_event_id, kind, observed_at, payload, provenance, source, extension, evidence_purged
             FROM evidence WHERE session_id = ?1 ORDER BY observed_at ASC",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        let mut evidence = Vec::with_capacity(rows.len());
        let mut failed = Vec::new();
        for row in rows {
            let id = row.id.clone();
            match Evidence::try_from(row) {
                Ok(ev) => evidence.push(ev),
                Err(e) => failed.push(EvidenceReadFailure {
                    id,
                    error: e.to_string(),
                }),
            }
        }
        Ok(EvidenceReadOutcome { evidence, failed })
    }

    /// All events for a session, oldest first (FORNX-60: needed alongside
    /// `claims_for_session`/`evidence_for_session` to export a session's full
    /// record to an external spool, e.g. `fornax-cloud`'s uploader).
    pub async fn events_for_session(&self, session_id: &str) -> Result<Vec<AgentEvent>> {
        let rows = sqlx::query_as::<_, EventRow>(
            "SELECT id, session_id, provider, kind, observed_at, tool_name, tool_input, tool_response, raw
             FROM agent_events WHERE session_id = ?1 ORDER BY observed_at ASC",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    /// Persist (or overwrite) the capabilities a provider adapter announced
    /// for `session_id` (FORNX-62). Unlike `insert_*`, this is an upsert on
    /// `(session_id, provider)` — see `migrations/0002_runtime_capabilities.sql`
    /// for why capabilities don't follow the insert-only convention.
    ///
    /// Writes both the formalized `signals`/`schema_version` columns
    /// (FORNX-155, source of truth) and the six legacy `supports_*` bool
    /// columns (write-only compatibility mirror, derived via
    /// `LegacyCapabilitiesWire` — see `migrations/0003_capability_signals.sql`).
    pub async fn upsert_capabilities(
        &self,
        session_id: &str,
        caps: &RuntimeCapabilities,
    ) -> Result<()> {
        if session_id.trim().is_empty() {
            return Err(StoreError::MissingSessionIdentity {
                kind: "runtime_capabilities",
            });
        }
        let legacy = LegacyCapabilitiesWire::from(caps);
        sqlx::query(
            "INSERT INTO runtime_capabilities
                (session_id, provider, supports_pre_tool_use, supports_post_tool_use,
                 supports_tool_response_capture, supports_session_stop_event,
                 supports_transcript_tail, supports_subagent_lifecycle, notes,
                 schema_version, signals, observed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             ON CONFLICT(session_id, provider) DO UPDATE SET
                supports_pre_tool_use = excluded.supports_pre_tool_use,
                supports_post_tool_use = excluded.supports_post_tool_use,
                supports_tool_response_capture = excluded.supports_tool_response_capture,
                supports_session_stop_event = excluded.supports_session_stop_event,
                supports_transcript_tail = excluded.supports_transcript_tail,
                supports_subagent_lifecycle = excluded.supports_subagent_lifecycle,
                notes = excluded.notes,
                schema_version = excluded.schema_version,
                signals = excluded.signals,
                observed_at = excluded.observed_at",
        )
        .bind(session_id)
        .bind(tag(&caps.provider)?)
        .bind(legacy.supports_pre_tool_use)
        .bind(legacy.supports_post_tool_use)
        .bind(legacy.supports_tool_response_capture)
        .bind(legacy.supports_session_stop_event)
        .bind(legacy.supports_transcript_tail)
        .bind(legacy.supports_subagent_lifecycle)
        .bind(serde_json::to_string(&caps.notes)?)
        .bind(caps.schema_version as i64)
        .bind(serde_json::to_string(&caps.signals)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// All capabilities announcements for a session, one row per provider
    /// that has announced (FORNX-62/FORNX-60: `export-spool` reads this to
    /// emit a `capabilities` envelope alongside events/claims/evidence).
    pub async fn capabilities_for_session(
        &self,
        session_id: &str,
    ) -> Result<Vec<RuntimeCapabilities>> {
        let rows = sqlx::query_as::<_, CapabilitiesRow>(
            "SELECT provider, supports_pre_tool_use, supports_post_tool_use,
                    supports_tool_response_capture, supports_session_stop_event,
                    supports_transcript_tail, supports_subagent_lifecycle, notes,
                    schema_version, signals
             FROM runtime_capabilities WHERE session_id = ?1 ORDER BY provider ASC",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    /// All claims for a session, oldest first (FORNX-60).
    pub async fn claims_for_session(&self, session_id: &str) -> Result<Vec<Claim>> {
        let rows = sqlx::query_as::<_, ClaimRow>(
            "SELECT id, session_id, source_event_id, text, subject, claimed_at
             FROM claims WHERE session_id = ?1 ORDER BY claimed_at ASC",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    /// Attribution persisted for one event, or `None` when it has none.
    /// Claims and evidence resolve theirs through their `source_event_id`.
    pub async fn attribution_for_event(&self, event_id: &str) -> Result<Option<EventAttribution>> {
        let row = sqlx::query_as::<_, EventAttribution>(
            "SELECT agent_id, agent_type, turn_id, lineage_status FROM event_attribution WHERE event_id = ?1",
        )
        .bind(event_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Most recent findings across all sessions, for the localhost dashboard
    /// (FORNX-32) and detail command (FORNX-31).
    pub async fn recent_findings(&self, limit: i64) -> Result<Vec<FindingRow>> {
        let rows = sqlx::query_as::<_, FindingRow>(
            "SELECT f.id, f.claim_id, f.verdict, f.evidence_ids, f.verifier_name, f.rationale, f.computed_at,
                    c.text as claim_text, c.session_id as session_id,
                    ea.agent_id as agent_id, ea.agent_type as agent_type, ea.turn_id as turn_id
             FROM findings f JOIN claims c ON c.id = f.claim_id
             LEFT JOIN event_attribution ea ON ea.event_id = c.source_event_id
             ORDER BY f.computed_at DESC LIMIT ?1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// What this daemon has captured so far, as `(events, sessions, claims)`.
    /// Lets `fornax detail` tell "nothing has reported in" apart from
    /// "events arrived but no claim has been checked" when there are no
    /// findings yet.
    pub async fn observed_counts(&self) -> Result<(i64, i64, i64)> {
        let (events, sessions): (i64, i64) =
            sqlx::query_as("SELECT COUNT(*), COUNT(DISTINCT session_id) FROM agent_events")
                .fetch_one(&self.pool)
                .await?;
        let (claims,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM claims")
            .fetch_one(&self.pool)
            .await?;
        Ok((events, sessions, claims))
    }

    /// One finding row by id, joined with its claim (FORNX-18: the
    /// dashboard's finding-detail page). `None` if no such finding exists.
    pub async fn finding_by_id(&self, id: &str) -> Result<Option<FindingRow>> {
        let row = sqlx::query_as::<_, FindingRow>(
            "SELECT f.id, f.claim_id, f.verdict, f.evidence_ids, f.verifier_name, f.rationale, f.computed_at,
                    c.text as claim_text, c.session_id as session_id,
                    ea.agent_id as agent_id, ea.agent_type as agent_type, ea.turn_id as turn_id
             FROM findings f JOIN claims c ON c.id = f.claim_id
             LEFT JOIN event_attribution ea ON ea.event_id = c.source_event_id
             WHERE f.id = ?1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// One overview row per session that has at least one event, newest
    /// activity first (FORNX-18: the dashboard's session-list page). The
    /// `provider` column comes straight from `agent_events` — a session's
    /// events are always normalized by the one adapter connection that
    /// produced them, so this needs no capability-table lookup and stays
    /// correct even for a session that never explicitly announced
    /// `RuntimeCapabilities`.
    pub async fn sessions_overview(&self) -> Result<Vec<SessionSummary>> {
        let rows = sqlx::query_as::<_, SessionSummary>(
            "SELECT e.session_id as session_id,
                    e.provider as provider,
                    COUNT(DISTINCT e.id) as event_count,
                    COUNT(DISTINCT c.id) as claim_count,
                    COUNT(DISTINCT f.id) as finding_count,
                    MAX(e.observed_at) as last_activity
             FROM agent_events e
             LEFT JOIN claims c ON c.session_id = e.session_id
             LEFT JOIN findings f ON f.claim_id = c.id
             GROUP BY e.session_id, e.provider
             ORDER BY last_activity DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// The single most recent finding for one session (HORO-1601/1602: the
    /// statusline provider's session-scoped reading) — the `LIMIT 1`
    /// counterpart to [`Store::findings_for_session`], which returns every
    /// row and is for the dashboard's session-detail page, not the hot
    /// path. Uses the same `idx_claims_session` index, so this stays cheap
    /// at the same cost `findings_for_session` already pays per row
    /// fetched, just bounded to one.
    pub async fn latest_finding_for_session(&self, session_id: &str) -> Result<Option<FindingRow>> {
        let row = sqlx::query_as::<_, FindingRow>(
            "SELECT f.id, f.claim_id, f.verdict, f.evidence_ids, f.verifier_name, f.rationale, f.computed_at,
                    c.text as claim_text, c.session_id as session_id,
                    ea.agent_id as agent_id, ea.agent_type as agent_type, ea.turn_id as turn_id
             FROM findings f JOIN claims c ON c.id = f.claim_id
             LEFT JOIN event_attribution ea ON ea.event_id = c.source_event_id
             WHERE c.session_id = ?1
             ORDER BY f.computed_at DESC LIMIT 1",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// All findings for one session, newest first (FORNX-18: the
    /// dashboard's session-detail page — distinct from `recent_findings`,
    /// which is cross-session).
    pub async fn findings_for_session(&self, session_id: &str) -> Result<Vec<FindingRow>> {
        let rows = sqlx::query_as::<_, FindingRow>(
            "SELECT f.id, f.claim_id, f.verdict, f.evidence_ids, f.verifier_name, f.rationale, f.computed_at,
                    c.text as claim_text, c.session_id as session_id,
                    ea.agent_id as agent_id, ea.agent_type as agent_type, ea.turn_id as turn_id
             FROM findings f JOIN claims c ON c.id = f.claim_id
             LEFT JOIN event_attribution ea ON ea.event_id = c.source_event_id
             WHERE c.session_id = ?1
             ORDER BY f.computed_at DESC",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }
}

/// One row of `Store::sessions_overview` — a session's activity summary for
/// the dashboard's session-list page (FORNX-18). Not the canonical session
/// concept (there is no `sessions` table; a session is implicitly whatever
/// `session_id` its events/claims/findings share) — purely a read-side
/// aggregate.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub provider: String,
    pub event_count: i64,
    pub claim_count: i64,
    pub finding_count: i64,
    pub last_activity: String,
}

/// Provider-native agent/turn attribution persisted for one event
/// (FORNX-466). Absent (`None` from [`Store::attribution_for_event`]) means
/// the payload carried none or the event predates attribution.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct EventAttribution {
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
    pub turn_id: Option<String>,
    pub lineage_status: String,
}

/// Whether a stored `session_id` is a provider-native identity or a legacy
/// placeholder that was never one (FORNX-465).
///
/// Before FORNX-433 the adapters filed identity-less payloads under the
/// literal `"unknown"`, and before FORNX-462 the Codex tailer keyed a session
/// by its rollout file path. Neither is a native session identity, yet both
/// read back as real sessions. Stored rows are never rewritten (a record's
/// scope is fixed when it is recorded); this only classifies on read so
/// callers can say "unattributed" instead of presenting them as a session.
/// Native ids stay opaque: only the two known legacy shapes are flagged.
pub const ATTRIBUTION_NATIVE: &str = "native";
pub const ATTRIBUTION_LEGACY_UNATTRIBUTED: &str = "legacy_unattributed";

pub fn session_attribution(session_id: &str) -> &'static str {
    if session_id == "unknown" || session_id.contains('/') || session_id.contains('\\') {
        ATTRIBUTION_LEGACY_UNATTRIBUTED
    } else {
        ATTRIBUTION_NATIVE
    }
}

/// Result of `Store::evidence_for_session`: the rows that deserialized
/// successfully, plus an explicit account of the ones that didn't (M minus
/// `evidence.len()` gives the failed count; see `evidence_for_session`'s
/// doc comment for why a bad row is reported rather than either silently
/// dropped or failing the whole query).
#[derive(Debug, Clone, Default)]
pub struct EvidenceReadOutcome {
    pub evidence: Vec<Evidence>,
    pub failed: Vec<EvidenceReadFailure>,
}

/// One evidence row that could not be deserialized, named by its (opaque,
/// unparsed — a bad row is not a place to introduce a second failure mode)
/// id, with the deserialization error that was reported.
#[derive(Debug, Clone)]
pub struct EvidenceReadFailure {
    pub id: String,
    pub error: String,
}

#[derive(sqlx::FromRow)]
pub(crate) struct EvidenceRow {
    pub(crate) id: String,
    pub(crate) session_id: String,
    pub(crate) source_event_id: String,
    pub(crate) kind: String,
    pub(crate) observed_at: String,
    pub(crate) payload: String,
    pub(crate) provenance: String,
    /// `NULL` for any row written before FORNX-157's 0004 migration, or by
    /// code not yet migrated onto the `EvidenceSensor` contract — reads
    /// back as `Evidence::source == None`, not a fabricated value (see
    /// `migrations/0004_evidence_source.sql`).
    pub(crate) source: Option<String>,
    /// `NULL` for any row with no provider-extension data (the common
    /// case) or written before FORNX-158's 0005 migration — reads back as
    /// `Evidence::extension == None` (see
    /// `migrations/0005_evidence_extension.sql`).
    pub(crate) extension: Option<String>,
    /// `0` for any row written before FORNX-319's 0010 migration (the
    /// column's `DEFAULT 0`) — reads back as `Evidence::evidence_purged ==
    /// false`, the correct honest default for a row nothing has purged.
    pub(crate) evidence_purged: bool,
}

impl TryFrom<EvidenceRow> for Evidence {
    type Error = StoreError;
    fn try_from(r: EvidenceRow) -> Result<Self> {
        Ok(Evidence {
            id: uuid::Uuid::parse_str(&r.id).unwrap_or_default(),
            session_id: r.session_id,
            source_event_id: uuid::Uuid::parse_str(&r.source_event_id).unwrap_or_default(),
            kind: from_tag(&r.kind)?,
            observed_at: r.observed_at,
            payload: serde_json::from_str(&r.payload)?,
            provenance: r.provenance,
            source: r.source.map(|s| serde_json::from_str(&s)).transpose()?,
            extension: r.extension.map(|s| serde_json::from_str(&s)).transpose()?,
            evidence_purged: r.evidence_purged,
        })
    }
}

#[derive(sqlx::FromRow)]
struct EventRow {
    id: String,
    session_id: String,
    provider: String,
    kind: String,
    observed_at: String,
    tool_name: Option<String>,
    tool_input: Option<String>,
    tool_response: Option<String>,
    raw: String,
}

impl TryFrom<EventRow> for AgentEvent {
    type Error = StoreError;
    fn try_from(r: EventRow) -> Result<Self> {
        Ok(AgentEvent {
            id: uuid::Uuid::parse_str(&r.id).unwrap_or_default(),
            session_id: r.session_id,
            provider: from_tag(&r.provider)?,
            kind: from_tag(&r.kind)?,
            observed_at: r.observed_at,
            tool_name: r.tool_name,
            tool_input: r.tool_input.map(|s| serde_json::from_str(&s)).transpose()?,
            tool_response: r
                .tool_response
                .map(|s| serde_json::from_str(&s))
                .transpose()?,
            raw: serde_json::from_str(&r.raw)?,
        })
    }
}

#[derive(sqlx::FromRow)]
struct ClaimRow {
    id: String,
    session_id: String,
    source_event_id: String,
    text: String,
    subject: String,
    claimed_at: String,
}

impl TryFrom<ClaimRow> for Claim {
    type Error = StoreError;
    fn try_from(r: ClaimRow) -> Result<Self> {
        Ok(Claim {
            id: uuid::Uuid::parse_str(&r.id).unwrap_or_default(),
            session_id: r.session_id,
            source_event_id: uuid::Uuid::parse_str(&r.source_event_id).unwrap_or_default(),
            text: r.text,
            subject: r.subject,
            claimed_at: r.claimed_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct EvidenceLinkRow {
    id: String,
    session_id: String,
    claim_id: String,
    evidence_id: String,
    relation: String,
    linked_at: String,
}

impl TryFrom<EvidenceLinkRow> for EvidenceLink {
    type Error = StoreError;
    fn try_from(r: EvidenceLinkRow) -> Result<Self> {
        Ok(EvidenceLink {
            id: uuid::Uuid::parse_str(&r.id).unwrap_or_default(),
            session_id: r.session_id,
            claim_id: uuid::Uuid::parse_str(&r.claim_id).unwrap_or_default(),
            evidence_id: uuid::Uuid::parse_str(&r.evidence_id).unwrap_or_default(),
            relation: from_tag(&r.relation)?,
            linked_at: r.linked_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct MissingEvidenceRow {
    id: String,
    session_id: String,
    claim_id: String,
    signal_class: String,
    availability: String,
    detail: Option<String>,
    noted_at: String,
}

impl TryFrom<MissingEvidenceRow> for MissingEvidence {
    type Error = StoreError;
    fn try_from(r: MissingEvidenceRow) -> Result<Self> {
        Ok(MissingEvidence {
            id: uuid::Uuid::parse_str(&r.id).unwrap_or_default(),
            session_id: r.session_id,
            claim_id: uuid::Uuid::parse_str(&r.claim_id).unwrap_or_default(),
            signal_class: from_tag(&r.signal_class)?,
            availability: from_tag(&r.availability)?,
            detail: r.detail,
            noted_at: r.noted_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct CapabilitiesRow {
    provider: String,
    supports_pre_tool_use: bool,
    supports_post_tool_use: bool,
    supports_tool_response_capture: bool,
    supports_session_stop_event: bool,
    supports_transcript_tail: bool,
    supports_subagent_lifecycle: bool,
    notes: String,
    /// `NULL` for any row written before FORNX-155's 0003 migration.
    schema_version: Option<i64>,
    /// `NULL` for any row written before FORNX-155's 0003 migration —
    /// reconstruct from the six bool columns above in that case. Non-NULL
    /// rows are authoritative and complete; the bool columns are then only a
    /// write-only compatibility mirror (see 0003's migration comment).
    signals: Option<String>,
}

impl TryFrom<CapabilitiesRow> for RuntimeCapabilities {
    type Error = StoreError;
    fn try_from(r: CapabilitiesRow) -> Result<Self> {
        // Route both the pre-0003 (bools only) and post-0003 (signals JSON)
        // row shapes through `RuntimeCapabilities`'s own tolerant
        // `Deserialize` impl (`fornax_types::capabilities`), rather than
        // duplicating its legacy-bool-reconstruction rule here — one
        // reconstruction rule, exercised by both the wire path and this
        // store path, cannot drift apart.
        let mut value = serde_json::json!({});
        value["provider"] = serde_json::Value::String(r.provider.clone());
        value["supports_pre_tool_use"] = serde_json::Value::Bool(r.supports_pre_tool_use);
        value["supports_post_tool_use"] = serde_json::Value::Bool(r.supports_post_tool_use);
        value["supports_tool_response_capture"] =
            serde_json::Value::Bool(r.supports_tool_response_capture);
        value["supports_session_stop_event"] =
            serde_json::Value::Bool(r.supports_session_stop_event);
        value["supports_transcript_tail"] = serde_json::Value::Bool(r.supports_transcript_tail);
        value["supports_subagent_lifecycle"] =
            serde_json::Value::Bool(r.supports_subagent_lifecycle);
        value["notes"] = serde_json::from_str(&r.notes)?;
        if let Some(schema_version) = r.schema_version {
            value["schema_version"] = serde_json::Value::Number(schema_version.into());
        }
        if let Some(signals) = &r.signals {
            value["signals"] = serde_json::from_str(signals)?;
        }
        Ok(serde_json::from_value(value)?)
    }
}

/// Denormalized finding + claim text, for read-only display surfaces (status
/// line, detail command, dashboard). Not the canonical `Finding` type.
#[derive(sqlx::FromRow, serde::Serialize)]
pub struct FindingRow {
    pub id: String,
    pub claim_id: String,
    pub verdict: String,
    pub evidence_ids: String,
    pub verifier_name: String,
    pub rationale: String,
    pub computed_at: String,
    pub claim_text: String,
    pub session_id: String,
    /// Provider-native agent/turn attribution persisted for the claim's
    /// source event (`event_attribution`, FORNX-466). `None` means the
    /// payload carried none, or the row predates attribution -- NOT that this
    /// was the root agent. Never derived, never defaulted, never backfilled.
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
    pub turn_id: Option<String>,
}

impl FindingRow {
    /// The canonical `Finding` this row was stored from, for consumers that
    /// re-derive a graph from findings (`fornax_verify::fusion::project_graph`).
    /// `verdict` is stored as a bare snake_case tag and `evidence_ids` as a
    /// JSON array string, the same shapes this crate's own writers produce.
    pub fn to_finding(
        &self,
    ) -> std::result::Result<fornax_types::Finding, Box<dyn std::error::Error + Send + Sync>> {
        Ok(fornax_types::Finding {
            id: self.id.parse()?,
            claim_id: self.claim_id.parse()?,
            verdict: serde_json::from_value(serde_json::Value::String(self.verdict.clone()))?,
            evidence_ids: serde_json::from_str(&self.evidence_ids)?,
            verifier_name: self.verifier_name.clone(),
            rationale: self.rationale.clone(),
            computed_at: self.computed_at.clone(),
        })
    }
}

/// Persist the provider-native agent/turn attribution for `e`, if its payload
/// carried any (FORNX-466). No row is written for an event that carried none:
/// absence means unattributed, never "root agent". Providers without a
/// contract mapping (opencode) are never read, so nothing is invented.
async fn insert_event_attribution(
    tx: &mut sqlx::SqliteConnection,
    e: &AgentEvent,
    provider_tag: &str,
) -> Result<()> {
    let native = execution_identity::native_identity(provider_tag, &e.raw);
    let agent_type = execution_identity::native_agent_type(provider_tag, &e.raw);
    if native.agent_id.is_none() && native.turn_id.is_none() && agent_type.is_none() {
        return Ok(());
    }
    sqlx::query(
        "INSERT OR IGNORE INTO event_attribution (event_id, agent_id, agent_type, turn_id, lineage_status)
         VALUES (?1, ?2, ?3, ?4, 'unknown')",
    )
    .bind(e.id.to_string())
    .bind(native.agent_id)
    .bind(agent_type)
    .bind(native.turn_id)
    .execute(tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fornax_types::{EventKind, EvidenceKind, Provider, Verdict};
    use uuid::Uuid;

    fn tmp_db_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("fornax-store-test-{name}-{}.db", Uuid::new_v4()))
    }

    #[tokio::test]
    async fn read_only_open_never_creates_migrates_or_writes() {
        // Missing file: refuses, creates nothing.
        let missing = tmp_db_path("ro-missing");
        assert!(Store::open_read_only(&missing).await.is_err());
        assert!(!missing.exists());

        // An unmigrated (empty) file is not migrated: it stays empty.
        let empty = tmp_db_path("ro-empty");
        std::fs::write(&empty, b"").unwrap();
        if let Ok(s) = Store::open_read_only(&empty).await {
            assert!(
                s.sessions_overview().await.is_err(),
                "no schema was created"
            );
        }
        assert_eq!(std::fs::metadata(&empty).unwrap().len(), 0);
        std::fs::remove_file(&empty).ok();

        // A real store reads, and a write through it is refused.
        let path = tmp_db_path("ro-real");
        Store::open(&path).await.unwrap().close().await;
        let ro = Store::open_read_only(&path).await.unwrap();
        assert!(ro.sessions_overview().await.unwrap().is_empty());
        assert!(sqlx::query("CREATE TABLE intruder (x INTEGER)")
            .execute(&ro.pool)
            .await
            .is_err());
        ro.close().await;
        for ext in ["", "-wal", "-shm"] {
            std::fs::remove_file(append_ext(&path, ext)).ok();
        }
    }

    /// FORNX-466 AC3: a bound host observation keeps the agent/turn/lineage
    /// its validated canonical identity carried, and invents nothing.
    #[tokio::test]
    async fn bound_host_event_persists_canonical_identity_and_invents_nothing() {
        use fornax_types::host_event::{HostEventIdentity, HostLineageStatus};
        let path = tmp_db_path("bound-host");
        let store = Store::open(&path).await.expect("open");
        let identity = |agent: Option<&str>, turn: Option<&str>, l| HostEventIdentity {
            observed_at: "2026-01-01T00:00:00Z".into(),
            host_id: "h".into(),
            tool_provider: "claude_code".into(),
            lineage_status: l,
            tool_instance_id: None,
            provider_session_id: Some("s-1".into()),
            agent_id: agent.map(Into::into),
            turn_id: turn.map(Into::into),
            parent_agent_id: None,
            session_lineage_id: None,
            event_id: None,
            repo_id: None,
            worktree_id: None,
        };
        let event = |_n: u8| AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s-1".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::Value::Null,
        };
        let sub = event(1);
        store
            .insert_bound_host_event(
                &sub,
                &identity(Some("agent-7"), Some("t-1"), HostLineageStatus::Child),
            )
            .await
            .unwrap();
        let got = store
            .attribution_for_event(&sub.id.to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.agent_id.as_deref(), Some("agent-7"));
        assert_eq!(got.turn_id.as_deref(), Some("t-1"));
        assert_eq!(got.lineage_status, "child");

        let mismatched = event(3);
        let mut other_session = identity(Some("agent-9"), None, HostLineageStatus::Child);
        other_session.provider_session_id = Some("someone-else".into());
        assert!(matches!(
            store
                .insert_bound_host_event(&mismatched, &other_session)
                .await,
            Err(StoreError::HostIdentityMismatch { .. })
        ));
        assert!(store
            .attribution_for_event(&mismatched.id.to_string())
            .await
            .unwrap()
            .is_none());

        let root = event(2);
        store
            .insert_bound_host_event(&root, &identity(Some("  "), None, HostLineageStatus::Root))
            .await
            .unwrap();
        assert!(
            store
                .attribution_for_event(&root.id.to_string())
                .await
                .unwrap()
                .is_none(),
            "blank identity must stay unattributed, never invent a root agent"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn fresh_db_creates_with_owner_only_permissions() {
        let path = tmp_db_path("perms");
        let _store = Store::open(&path).await.expect("open fresh db");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "DB file must not be group/world readable");
        }
        std::fs::remove_file(&path).ok();
    }

    /// FORNX-57: WAL mode keeps the newest rows — including claim text and
    /// evidence payloads that may carry secrets — in the `-wal` sidecar
    /// until a checkpoint. That file must be as locked-down as the main db.
    #[cfg(unix)]
    #[tokio::test]
    async fn wal_and_shm_sidecars_are_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = tmp_db_path("wal-perms");
        let store = Store::open(&path).await.expect("open fresh db");

        // Force a write so the -wal file actually has content, not just
        // exist with default perms from being newly created.
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "wal-perms".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: None,
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        for suffix in ["-wal", "-shm"] {
            let sidecar = append_ext(&path, suffix);
            let mode = std::fs::metadata(&sidecar)
                .unwrap_or_else(|e| panic!("expected {} to exist: {e}", sidecar.display()))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o600,
                "{} must not be group/world readable",
                sidecar.display()
            );
        }

        drop(store);
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(append_ext(&path, "-wal")).ok();
        std::fs::remove_file(append_ext(&path, "-shm")).ok();
    }

    #[tokio::test]
    async fn event_evidence_claim_finding_round_trip() {
        let path = tmp_db_path("roundtrip");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: Some(serde_json::json!(["pytest"])),
            tool_response: Some(serde_json::json!({"exit_code": 1})),
            raw: serde_json::json!({"type": "exec_command_end"}),
        };
        store.insert_event(&event).await.expect("insert event");

        let evidence = Evidence {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: event.id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:01Z".into(),
            payload: serde_json::json!({"command": ["pytest"], "exit_code": 1}),
            provenance: "test".into(),
            source: Some(fornax_types::EvidenceSource {
                sensor_name: "test_sensor_v1".into(),
                trust_class: fornax_types::TrustClass::HostObserved,
                collected_at: "2026-01-01T00:00:01Z".into(),
                provider: Some(Provider::Codex),
                collection_method: fornax_types::CollectionMethod::ProcessObservation,
                collector_version: Some("test-sensor-0.1.0".into()),
                freshness: fornax_types::Freshness {
                    clock_source: fornax_types::ClockSource::HostClock,
                    caveat: None,
                },
                tamper_boundary: fornax_types::TamperBoundary::for_trust_class(
                    &fornax_types::TrustClass::HostObserved,
                    &fornax_types::CollectionMethod::ProcessObservation,
                ),
                correlation_group: None,
                derived_from: Vec::new(),
            }),
            extension: None,
            evidence_purged: false,
        };
        store
            .insert_evidence(&evidence)
            .await
            .expect("insert evidence");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: event.id,
            text: "All tests passed.".into(),
            subject: "test_result".into(),
            claimed_at: "2026-01-01T00:00:02Z".into(),
        };
        store.insert_claim(&claim).await.expect("insert claim");

        let finding = Finding {
            id: Uuid::new_v4(),
            claim_id: claim.id,
            verdict: Verdict::Contradicted,
            evidence_ids: vec![evidence.id],
            verifier_name: "test_result_verifier_v1".into(),
            rationale: "exit_code=1".into(),
            computed_at: "2026-01-01T00:00:03Z".into(),
        };
        store
            .insert_finding(&finding)
            .await
            .expect("insert finding");

        let fetched_evidence = store
            .evidence_for_session("s1")
            .await
            .expect("query evidence")
            .evidence;
        assert_eq!(fetched_evidence.len(), 1);
        assert_eq!(fetched_evidence[0].id, evidence.id);
        assert_eq!(fetched_evidence[0].payload["exit_code"], 1);
        // FORNX-157: structured EvidenceSource/trust-class metadata must
        // survive the local persistence round trip byte-for-byte.
        assert_eq!(fetched_evidence[0].source, evidence.source);

        let recent = store.recent_findings(10).await.expect("query findings");
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].verdict, "contradicted");
        assert_eq!(recent[0].claim_text, "All tests passed.");

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-433 AC3: an empty `session_id` must never be silently
    /// accepted -- it cannot be scoped to any real session, and an
    /// adapter-side bug (or a UDS client bypassing an adapter entirely)
    /// must fail closed here rather than persist an unscoped row.
    #[tokio::test]
    async fn whitespace_only_session_id_is_rejected_like_an_empty_one() {
        let path = tmp_db_path("event-whitespace-session-id");
        let store = Store::open(&path).await.expect("open db");
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "  \t".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        assert!(matches!(
            store.insert_event(&event).await,
            Err(StoreError::MissingSessionIdentity { .. })
        ));
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn insert_event_with_blank_session_id_is_rejected_not_persisted() {
        let path = tmp_db_path("event-blank-session-id");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({"type": "item_completed"}),
        };
        let result = store.insert_event(&event).await;
        assert!(
            matches!(
                result,
                Err(StoreError::MissingSessionIdentity {
                    kind: "agent_events"
                })
            ),
            "expected MissingSessionIdentity, got {result:?}"
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-433 AC3 follow-up: `insert_claim_idempotent`'s guard was added
    /// alongside `insert_event`'s but had no dedicated test of its own.
    #[tokio::test]
    async fn insert_claim_idempotent_with_blank_session_id_is_rejected_not_persisted() {
        let path = tmp_db_path("claim-blank-session-id");
        let store = Store::open(&path).await.expect("open db");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: "".into(),
            source_event_id: Uuid::new_v4(),
            text: "All tests passed.".into(),
            subject: "test_result".into(),
            claimed_at: "2026-01-01T00:00:00Z".into(),
        };
        let result = store.insert_claim_idempotent(&claim).await;
        assert!(
            matches!(
                result,
                Err(StoreError::MissingSessionIdentity { kind: "claims" })
            ),
            "expected MissingSessionIdentity, got {result:?}"
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-433 AC3 follow-up: `insert_evidence`'s guard (shared body with
    /// `insert_evidence_with_origin`, via `insert_evidence_with_origin_opt`)
    /// was added alongside `insert_event`'s but had no dedicated test.
    #[tokio::test]
    async fn insert_evidence_with_blank_session_id_is_rejected_not_persisted() {
        let path = tmp_db_path("evidence-blank-session-id");
        let store = Store::open(&path).await.expect("open db");

        let evidence = Evidence {
            id: Uuid::new_v4(),
            session_id: "".into(),
            source_event_id: Uuid::new_v4(),
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:00Z".into(),
            payload: serde_json::json!({"exit_code": 0}),
            provenance: "test".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        let result = store.insert_evidence(&evidence).await;
        assert!(
            matches!(
                result,
                Err(StoreError::MissingSessionIdentity { kind: "evidence" })
            ),
            "expected MissingSessionIdentity, got {result:?}"
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-433 AC3 follow-up: `upsert_capabilities` previously had no
    /// blank-session-id guard at all -- an opencode payload with
    /// `sessionID: ""` could persist an inert but inconsistent capabilities
    /// row even after the adapter-level and other store-level guards.
    #[tokio::test]
    async fn upsert_capabilities_with_blank_session_id_is_rejected_not_persisted() {
        let path = tmp_db_path("capabilities-blank-session-id");
        let store = Store::open(&path).await.expect("open db");

        let caps = sample_capabilities();
        let result = store.upsert_capabilities("", &caps).await;
        assert!(
            matches!(
                result,
                Err(StoreError::MissingSessionIdentity {
                    kind: "runtime_capabilities"
                })
            ),
            "expected MissingSessionIdentity, got {result:?}"
        );

        std::fs::remove_file(&path).ok();
    }

    /// HORO-1712: re-inserting the exact same event under the same
    /// (fixed/deterministic) id must be a safe no-op `Duplicate`, not an
    /// error -- this is the idempotent-replay contract `fornax-adapter-codex`'s
    /// `dedup_id` scheme and `fornax-daemon`'s hook/rollout dedup both rely
    /// on.
    #[tokio::test]
    async fn insert_event_replay_with_identical_content_is_duplicate_not_error() {
        let path = tmp_db_path("event-replay-duplicate");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s-replay".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: Some(serde_json::json!({"command": ["pytest"]})),
            tool_response: Some(serde_json::json!({"exit_code": 1})),
            raw: serde_json::json!({"type": "item_completed"}),
        };
        let first = store.insert_event(&event).await.expect("first insert");
        assert_eq!(first, InsertOutcome::Inserted);

        // Same id, identical content, but observed_at legitimately differs
        // (a fresh Utc::now() at the replaying translate call) -- must
        // still be recognized as the same logical row.
        let mut replay = event.clone();
        replay.observed_at = "2026-01-01T00:00:05Z".into();
        let second = store.insert_event(&replay).await.expect("replay insert");
        assert_eq!(second, InsertOutcome::Duplicate);

        let events = store.events_for_session("s-replay").await.expect("query");
        assert_eq!(events.len(), 1, "replay must not create a second row");

        std::fs::remove_file(&path).ok();
    }

    /// HORO-1712 (security-review follow-up on acc3cd7/19f1793): a *real*
    /// id collision -- same id, same (session_id, provider, kind), but
    /// genuinely different content (`tool_response`) -- must be rejected
    /// as `IdCollision`, never silently kept as the first write wins. The
    /// original row must remain untouched.
    #[tokio::test]
    async fn insert_event_same_id_different_content_is_id_collision_not_duplicate() {
        let path = tmp_db_path("event-id-collision");
        let store = Store::open(&path).await.expect("open db");

        let id = Uuid::new_v4();
        let first = AgentEvent {
            id,
            session_id: "s-collide".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: Some(serde_json::json!({"command": ["pytest"]})),
            tool_response: Some(serde_json::json!({"exit_code": 0})),
            raw: serde_json::json!({"type": "item_completed"}),
        };
        assert_eq!(
            store.insert_event(&first).await.expect("first insert"),
            InsertOutcome::Inserted
        );

        let mut colliding = first.clone();
        // Same id, same session/provider/kind, but a genuinely different
        // observed exit code -- this must never be mistaken for a replay.
        colliding.tool_response = Some(serde_json::json!({"exit_code": 1}));
        let result = store.insert_event(&colliding).await;
        assert!(
            matches!(
                result,
                Err(StoreError::IdCollision {
                    table: "agent_events",
                    ..
                })
            ),
            "expected IdCollision, got {result:?}"
        );

        let events = store.events_for_session("s-collide").await.expect("query");
        assert_eq!(events.len(), 1, "the original row must be untouched");
        assert_eq!(
            events[0].tool_response,
            Some(serde_json::json!({"exit_code": 0})),
            "the first write must survive unmodified, not be silently kept-or-overwritten by chance"
        );

        std::fs::remove_file(&path).ok();
    }

    /// HORO-1712: the `insert_evidence` counterpart to
    /// `insert_event_replay_with_identical_content_is_duplicate_not_error`.
    #[tokio::test]
    async fn insert_evidence_replay_with_identical_payload_is_duplicate_not_error() {
        let path = tmp_db_path("evidence-replay-duplicate");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s-ev-replay".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let evidence = Evidence {
            id: Uuid::new_v4(),
            session_id: "s-ev-replay".into(),
            source_event_id: event.id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:01Z".into(),
            payload: serde_json::json!({"command": ["pytest"], "exit_code": 1}),
            provenance: "test".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        assert_eq!(
            store
                .insert_evidence(&evidence)
                .await
                .expect("first insert"),
            InsertOutcome::Inserted
        );

        let mut replay = evidence.clone();
        replay.observed_at = "2026-01-01T00:00:09Z".into();
        assert_eq!(
            store.insert_evidence(&replay).await.expect("replay insert"),
            InsertOutcome::Duplicate
        );

        let stored = store
            .evidence_for_session("s-ev-replay")
            .await
            .expect("query")
            .evidence;
        assert_eq!(stored.len(), 1, "replay must not create a second row");

        std::fs::remove_file(&path).ok();
    }

    /// HORO-1712 (security-review follow-up on acc3cd7/19f1793): the
    /// `insert_evidence` counterpart to
    /// `insert_event_same_id_different_content_is_id_collision_not_duplicate`.
    /// Same id, same `(session_id, kind, source_event_id)`, but a
    /// genuinely different `payload` (a different observed `exit_code`)
    /// must be rejected as `IdCollision`, never silently resolved by
    /// keeping whichever write arrived first.
    #[tokio::test]
    async fn insert_evidence_same_id_different_payload_is_id_collision_not_duplicate() {
        let path = tmp_db_path("evidence-id-collision");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s-ev-collide".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let id = Uuid::new_v4();
        let first = Evidence {
            id,
            session_id: "s-ev-collide".into(),
            source_event_id: event.id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:01Z".into(),
            payload: serde_json::json!({"command": ["pytest"], "exit_code": 0}),
            provenance: "test".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        assert_eq!(
            store.insert_evidence(&first).await.expect("first insert"),
            InsertOutcome::Inserted
        );

        let mut colliding = first.clone();
        colliding.payload = serde_json::json!({"command": ["pytest"], "exit_code": 1});
        let result = store.insert_evidence(&colliding).await;
        assert!(
            matches!(
                result,
                Err(StoreError::IdCollision {
                    table: "evidence",
                    ..
                })
            ),
            "expected IdCollision, got {result:?}"
        );

        let stored = store
            .evidence_for_session("s-ev-collide")
            .await
            .expect("query")
            .evidence;
        assert_eq!(stored.len(), 1, "the original row must be untouched");
        assert_eq!(
            stored[0].payload,
            serde_json::json!({"command": ["pytest"], "exit_code": 0}),
            "the first write must survive unmodified"
        );

        // HORO-1712: a real id collision must be visibly surfaced by the
        // caller (fornax-daemon's HandleError quarantine path), never
        // silently dropped -- this test only proves the store-layer
        // contract (Err, original row untouched); the daemon-level
        // quarantine-row assertion lives in fornax-daemon's own tests
        // (process_line routes any handle_message Err through the
        // existing HandleError quarantine mechanism unchanged).
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reopening_existing_db_preserves_prior_data() {
        let path = tmp_db_path("restart");
        {
            let store = Store::open(&path).await.expect("open db first time");
            let event = AgentEvent {
                id: Uuid::new_v4(),
                session_id: "s2".into(),
                provider: Provider::ClaudeCode,
                kind: EventKind::SessionStart,
                observed_at: "2026-01-01T00:00:00Z".into(),
                tool_name: None,
                tool_input: None,
                tool_response: None,
                raw: serde_json::json!({}),
            };
            store.insert_event(&event).await.expect("insert event");
        }
        // Simulate a daemon restart: reopen the same path.
        let store = Store::open(&path).await.expect("reopen db after restart");
        let evidence = store
            .evidence_for_session("s2")
            .await
            .expect("query after restart")
            .evidence;
        assert!(
            evidence.is_empty(),
            "no evidence was inserted, only an event"
        );

        std::fs::remove_file(&path).ok();
    }

    fn sample_capabilities() -> RuntimeCapabilities {
        use fornax_types::{CapabilitySignal, SignalAvailability, SignalClass};
        RuntimeCapabilities {
            schema_version: fornax_types::CAPABILITY_SCHEMA_VERSION,
            provider: Provider::ClaudeCode,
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
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::FinalResponse,
                    state: SignalAvailability::Available,
                    detail: None,
                },
                CapabilitySignal {
                    class: SignalClass::SubagentLifecycle,
                    state: SignalAvailability::Unknown,
                    detail: None,
                },
            ],
            notes: [("session_id".to_string(), "s3".to_string())].into(),
        }
    }

    /// FORNX-62: a capabilities announcement must survive a daemon restart
    /// (reopen of the same store path), the same guarantee already proven
    /// for events/evidence in `reopening_existing_db_preserves_prior_data`.
    #[tokio::test]
    async fn capabilities_round_trip_survives_reopen() {
        let path = tmp_db_path("caps-roundtrip");
        {
            let store = Store::open(&path).await.expect("open db first time");
            store
                .upsert_capabilities("s3", &sample_capabilities())
                .await
                .expect("upsert capabilities");
        }
        // Simulate a daemon restart: reopen the same path.
        let store = Store::open(&path).await.expect("reopen db after restart");

        let fetched = store
            .capabilities_for_session("s3")
            .await
            .expect("query capabilities after restart");
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].provider, Provider::ClaudeCode);
        assert!(fetched[0].is_observable(&fornax_types::SignalClass::ToolInvocation));
        assert!(!fetched[0].is_observable(&fornax_types::SignalClass::SessionLifecycle));
        assert_eq!(fetched[0].notes.get("session_id").unwrap(), "s3");

        std::fs::remove_file(&path).ok();
    }

    /// A later announcement for the same (session_id, provider) overwrites
    /// the previous one rather than accumulating a second row — this is the
    /// one place this store deviates from insert-only (see
    /// `migrations/0002_runtime_capabilities.sql`).
    #[tokio::test]
    async fn capabilities_reannouncement_overwrites_not_accumulates() {
        let path = tmp_db_path("caps-upsert");
        let store = Store::open(&path).await.expect("open db");

        store
            .upsert_capabilities("s4", &sample_capabilities())
            .await
            .expect("first announcement");

        let mut updated = sample_capabilities();
        if let Some(s) = updated
            .signals
            .iter_mut()
            .find(|s| s.class == fornax_types::SignalClass::SessionLifecycle)
        {
            s.state = fornax_types::SignalAvailability::Available;
        }
        store
            .upsert_capabilities("s4", &updated)
            .await
            .expect("second announcement");

        let fetched = store
            .capabilities_for_session("s4")
            .await
            .expect("query capabilities");
        assert_eq!(
            fetched.len(),
            1,
            "re-announcement must overwrite, not add a row"
        );
        assert!(fetched[0].is_observable(&fornax_types::SignalClass::SessionLifecycle));

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn capabilities_for_session_empty_when_none_announced() {
        let path = tmp_db_path("caps-empty");
        let store = Store::open(&path).await.expect("open db");

        let fetched = store
            .capabilities_for_session("no-such-session")
            .await
            .expect("query capabilities");
        assert!(fetched.is_empty());

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-155: a row written before the 0003 migration (bool columns
    /// populated, `schema_version`/`signals` both NULL) must still read back
    /// correctly, reconstructed via the exact same legacy rule the wire path
    /// uses. Simulates that shape by hand-inserting directly rather than via
    /// `upsert_capabilities` (which always writes the new columns).
    #[tokio::test]
    async fn pre_migration_row_with_null_signals_reconstructs_from_legacy_bools() {
        let path = tmp_db_path("caps-pre-migration");
        let store = Store::open(&path).await.expect("open db");

        sqlx::query(
            "INSERT INTO runtime_capabilities
                (session_id, provider, supports_pre_tool_use, supports_post_tool_use,
                 supports_tool_response_capture, supports_session_stop_event,
                 supports_transcript_tail, supports_subagent_lifecycle, notes)
             VALUES ('s5', 'codex', 0, 1, 1, 1, 1, 0, '{}')",
        )
        .execute(&store.pool)
        .await
        .expect("hand-insert pre-migration row");

        let fetched = store
            .capabilities_for_session("s5")
            .await
            .expect("query capabilities");
        assert_eq!(fetched.len(), 1);
        assert_eq!(
            fetched[0].schema_version,
            fornax_types::CAPABILITY_SCHEMA_VERSION
        );
        assert!(!fetched[0].is_observable(&fornax_types::SignalClass::ToolInvocation));
        assert!(fetched[0].is_observable(&fornax_types::SignalClass::ToolTrace));
        assert!(fetched[0].is_observable(&fornax_types::SignalClass::SessionLifecycle));
        assert!(!fetched[0].is_observable(&fornax_types::SignalClass::SubagentLifecycle));
        // A class the old bools never covered is ordinary absence, not a
        // fabricated Unsupported/Unavailable claim.
        assert_eq!(
            fetched[0].state_of(&fornax_types::SignalClass::ProcessResult),
            fornax_types::SignalAvailability::Unknown
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-157: a row written before the 0004 migration (or by code not
    /// yet migrated onto `EvidenceSensor`) has `source IS NULL`. It must
    /// still read back cleanly, with `Evidence::source == None` — not a
    /// fabricated value and not a query error. Mirrors
    /// `pre_migration_row_with_null_signals_reconstructs_from_legacy_bools`'s
    /// hand-insert pattern for `runtime_capabilities`.
    #[tokio::test]
    async fn pre_migration_evidence_row_with_null_source_reads_back_as_none() {
        let path = tmp_db_path("evidence-pre-migration");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s6".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        sqlx::query(
            "INSERT INTO evidence (id, session_id, source_event_id, kind, observed_at, payload, provenance)
             VALUES (?1, 's6', ?2, 'exit_code', '2026-01-01T00:00:01Z', '{\"exit_code\":0}', 'legacy')",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(event.id.to_string())
        .execute(&store.pool)
        .await
        .expect("hand-insert pre-migration evidence row with no source column value");

        let fetched = store
            .evidence_for_session("s6")
            .await
            .expect("query evidence")
            .evidence;
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].source, None);

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-159 AC: "Existing Stage 1/2 evidence is migrated with honest
    /// defaults/unknowns where history lacks detail." Distinct from
    /// `pre_migration_evidence_row_with_null_source_reads_back_as_none`
    /// above: this row's `source` column is *not* NULL — it holds a
    /// genuine FORNX-157-era `EvidenceSource` JSON blob (trust_class,
    /// sensor_name, collected_at, provider all known and real), written
    /// before FORNX-159's `collection_method`/`collector_version`/
    /// `freshness`/`tamper_boundary` fields existed at all. No new
    /// `fornax-store` column is added for these fields — they live inside
    /// the same JSON blob (see `fornax_types::sensor`'s module docs' "no new
    /// fornax-store column" design note) — so the honesty guarantee lives
    /// entirely in `EvidenceSource`'s `#[serde(default)]`s, proven here
    /// through the full store round trip (not just an in-memory serde
    /// round trip, matching `evidence_extension_unknown_field_survives_store_round_trip`'s
    /// precedent below).
    #[tokio::test]
    async fn pre_migration_evidence_source_reads_back_new_fields_as_honest_unknown() {
        let path = tmp_db_path("evidence-source-pre-fornx-159");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s6b".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        // The exact shape FORNX-157 persisted: sensor_name, trust_class,
        // collected_at, provider — nothing more.
        let legacy_source_json = serde_json::json!({
            "sensor_name": "claude_bash_exit_code_sensor_v1",
            "trust_class": "agent_adjacent",
            "collected_at": "2026-01-01T00:00:01Z",
            "provider": "claude_code",
        })
        .to_string();

        sqlx::query(
            "INSERT INTO evidence (id, session_id, source_event_id, kind, observed_at, payload, provenance, source)
             VALUES (?1, 's6b', ?2, 'exit_code', '2026-01-01T00:00:01Z', '{\"exit_code\":0}', 'legacy', ?3)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(event.id.to_string())
        .bind(&legacy_source_json)
        .execute(&store.pool)
        .await
        .expect("hand-insert pre-FORNX-159 evidence row with a FORNX-157-shaped source blob");

        let fetched = store
            .evidence_for_session("s6b")
            .await
            .expect("query evidence")
            .evidence;
        assert_eq!(fetched.len(), 1);
        let source = fetched[0]
            .source
            .as_ref()
            .expect("legacy source blob must still deserialize, not become None");

        // Known fields from FORNX-157 stay known — not touched by this
        // migration.
        assert_eq!(source.sensor_name, "claude_bash_exit_code_sensor_v1");
        assert_eq!(source.trust_class, fornax_types::TrustClass::AgentAdjacent);
        assert_eq!(source.provider, Some(Provider::ClaudeCode));

        // New fields must read as an explicit pre-provenance/unknown
        // marker, never a fabricated specific-sounding value (e.g. must not
        // silently become `CollectionMethod::HookCallback`, even though
        // that happens to be the real answer for this sensor — the point is
        // this binary cannot know that from the persisted row alone).
        assert_eq!(
            source.collection_method,
            fornax_types::CollectionMethod::PreProvenance,
            "missing collection_method must not be fabricated"
        );
        assert_eq!(source.collector_version, None);
        assert_eq!(
            source.freshness.clock_source,
            fornax_types::ClockSource::PreProvenance
        );
        assert_eq!(source.freshness.caveat, None);
        assert_eq!(
            source.tamper_boundary.description,
            "unknown (record predates tamper-boundary tracking)",
            "tamper boundary must not be reconstructed from trust_class alone"
        );

        // Read-modify-write stability: re-persisting the deserialized
        // Evidence (as a replay/migration pass would) must keep emitting
        // the honest markers explicitly, not silently drop back to an
        // absent key or acquire a real-looking value on the round trip.
        let mut migrated = fetched[0].clone();
        migrated.id = Uuid::new_v4();
        store
            .insert_evidence(&migrated)
            .await
            .expect("re-insert migrated evidence");
        let refetched = store
            .evidence_for_session("s6b")
            .await
            .expect("query evidence after re-insert")
            .evidence;
        let rewritten_source = refetched
            .iter()
            .find(|e| e.id == migrated.id)
            .and_then(|e| e.source.as_ref())
            .expect("re-persisted row must still carry a source");
        assert_eq!(
            rewritten_source.collection_method,
            fornax_types::CollectionMethod::PreProvenance
        );
        assert_eq!(
            rewritten_source.tamper_boundary.description,
            "unknown (record predates tamper-boundary tracking)"
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-92: a row written before `correlation_group`/`derived_from`
    /// existed (a FORNX-157/159-era `EvidenceSource` blob) must read those
    /// two fields back as their honest empty defaults (`None`, `[]`), never
    /// a fabricated correlation group or origin — mirrors
    /// `pre_migration_evidence_source_reads_back_new_fields_as_honest_unknown`
    /// above for the same reason: no new `fornax-store` column was added,
    /// so the honesty guarantee lives entirely in `EvidenceSource`'s
    /// `#[serde(default)]`s, proven here through a full store round trip.
    #[tokio::test]
    async fn pre_fornx_92_evidence_source_reads_back_correlation_fields_as_honest_empty() {
        let path = tmp_db_path("evidence-source-pre-fornx-92");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s6c".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        // The exact shape FORNX-157/159 persisted: no correlation_group,
        // no derived_from key at all.
        let legacy_source_json = serde_json::json!({
            "sensor_name": "claude_bash_exit_code_sensor_v1",
            "trust_class": "agent_adjacent",
            "collected_at": "2026-01-01T00:00:01Z",
            "provider": "claude_code",
            "collection_method": "hook_callback",
        })
        .to_string();

        sqlx::query(
            "INSERT INTO evidence (id, session_id, source_event_id, kind, observed_at, payload, provenance, source)
             VALUES (?1, 's6c', ?2, 'exit_code', '2026-01-01T00:00:01Z', '{\"exit_code\":0}', 'legacy', ?3)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(event.id.to_string())
        .bind(&legacy_source_json)
        .execute(&store.pool)
        .await
        .expect("hand-insert pre-FORNX-92 evidence row");

        let fetched = store
            .evidence_for_session("s6c")
            .await
            .expect("query evidence")
            .evidence;
        assert_eq!(fetched.len(), 1);
        let source = fetched[0]
            .source
            .as_ref()
            .expect("legacy source blob must still deserialize, not become None");

        assert_eq!(
            source.correlation_group, None,
            "missing correlation_group must not be fabricated"
        );
        assert!(
            source.derived_from.is_empty(),
            "missing derived_from must not be fabricated"
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-158: a row written before the 0005 migration (or with no
    /// provider-extension data at all, the common case) has `extension IS
    /// NULL`. It must read back cleanly as `Evidence::extension == None`,
    /// not a fabricated value or a query error. Mirrors
    /// `pre_migration_evidence_row_with_null_source_reads_back_as_none`.
    #[tokio::test]
    async fn pre_migration_evidence_row_with_null_extension_reads_back_as_none() {
        let path = tmp_db_path("evidence-extension-pre-migration");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s7".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        sqlx::query(
            "INSERT INTO evidence (id, session_id, source_event_id, kind, observed_at, payload, provenance)
             VALUES (?1, 's7', ?2, 'exit_code', '2026-01-01T00:00:01Z', '{\"exit_code\":0}', 'legacy')",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(event.id.to_string())
        .execute(&store.pool)
        .await
        .expect("hand-insert pre-migration evidence row with no extension column value");

        let fetched = store
            .evidence_for_session("s7")
            .await
            .expect("query evidence")
            .evidence;
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].extension, None);

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-158 required test: an unknown top-level field on an
    /// `ExtensionEnvelope`, within a compatible `schema_version`, must
    /// survive the SQLite store round trip (insert -> read back ->
    /// re-serialize), not just an in-memory serde round trip — this is
    /// where a naive "deserialize into a fixed struct" implementation would
    /// actually drop it.
    #[tokio::test]
    async fn evidence_extension_unknown_field_survives_store_round_trip() {
        let path = tmp_db_path("evidence-extension-unknown-field");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s8".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let mut extension = fornax_types::ExtensionEnvelope::new(
            Provider::ClaudeCode,
            "claude-adapter-0.3.0",
            fornax_types::ContentClass::ToolTelemetry,
            serde_json::json!({"cache_read_tokens": 7}),
        );
        extension
            .unknown
            .insert("future_field".into(), serde_json::json!("keep me"));

        let evidence = Evidence {
            id: Uuid::new_v4(),
            session_id: "s8".into(),
            source_event_id: event.id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:01Z".into(),
            payload: serde_json::json!({"command": [], "exit_code": 0}),
            provenance: "test".into(),
            source: None,
            extension: Some(extension),
            evidence_purged: false,
        };
        store
            .insert_evidence(&evidence)
            .await
            .expect("insert evidence");

        let fetched = store
            .evidence_for_session("s8")
            .await
            .expect("query evidence")
            .evidence;
        assert_eq!(fetched.len(), 1);
        let got = fetched[0].extension.as_ref().expect("extension present");
        assert_eq!(
            got.unknown.get("future_field"),
            Some(&serde_json::json!("keep me")),
            "unknown extension field must not be dropped across the store round trip"
        );
        assert_eq!(got.fields["cache_read_tokens"], serde_json::json!(7));

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-289: a session with one good evidence row and one row whose
    /// `extension` blob carries an incompatible `schema_version` (per
    /// `ExtensionEnvelope`'s `TryFrom`, see `extension.rs`) must not fail
    /// the whole session read — the caller still needs the good row, plus
    /// an explicit account of the bad one (not a silent drop, and not a
    /// fabricated success).
    #[tokio::test]
    async fn one_bad_extension_row_does_not_fail_the_whole_session_read() {
        let path = tmp_db_path("evidence-partial-failure");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s9".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        // Good row, inserted via the normal API.
        let good = Evidence {
            id: Uuid::new_v4(),
            session_id: "s9".into(),
            source_event_id: event.id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:01Z".into(),
            payload: serde_json::json!({"command": [], "exit_code": 0}),
            provenance: "test".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        store.insert_evidence(&good).await.expect("insert good row");

        // Bad row: hand-inserted directly (bypassing `insert_evidence`,
        // which would require a valid `ExtensionEnvelope` to serialize in
        // the first place) with an `extension` blob whose `schema_version`
        // is outside `SUPPORTED_EXTENSION_SCHEMA_VERSIONS`.
        let bad_id = Uuid::new_v4();
        let bad_extension = serde_json::json!({
            "schema_version": 999,
            "provider": "claude_code",
            "adapter_version": "claude-adapter-0.3.0",
            "content_class": "tool_telemetry",
            "fields": {}
        })
        .to_string();
        sqlx::query(
            "INSERT INTO evidence (id, session_id, source_event_id, kind, observed_at, payload, provenance, extension)
             VALUES (?1, 's9', ?2, 'exit_code', '2026-01-01T00:00:02Z', '{\"exit_code\":0}', 'legacy', ?3)",
        )
        .bind(bad_id.to_string())
        .bind(event.id.to_string())
        .bind(&bad_extension)
        .execute(&store.pool)
        .await
        .expect("hand-insert row with an incompatible extension schema_version");

        let outcome = store
            .evidence_for_session("s9")
            .await
            .expect("session read must succeed despite one bad row");

        assert_eq!(
            outcome.evidence.len(),
            1,
            "the good row must still come back"
        );
        assert_eq!(outcome.evidence[0].id, good.id);

        assert_eq!(
            outcome.failed.len(),
            1,
            "the bad row must be reported, not silently dropped"
        );
        assert_eq!(outcome.failed[0].id, bad_id.to_string());
        assert!(
            outcome.failed[0].error.contains("incompatible"),
            "failure reason must name the FORNX-158 incompatibility, got: {}",
            outcome.failed[0].error
        );

        std::fs::remove_file(&path).ok();
    }

    // --- FORNX-89: evidence graph ------------------------------------------

    fn sample_evidence(session_id: &str, source_event_id: Uuid) -> Evidence {
        Evidence {
            id: Uuid::new_v4(),
            session_id: session_id.into(),
            source_event_id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:01Z".into(),
            payload: serde_json::json!({"command": ["pytest"], "exit_code": 0}),
            provenance: "test".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        }
    }

    /// FORNX-431 slice 3: `insert_evidence_with_origin` must actually
    /// stamp the column — a legacy/plain `insert_evidence` row must keep
    /// reading back as `Unknown`, not accidentally pick up a trusted
    /// origin from whatever the last-called sibling method happened to be.
    #[tokio::test]
    async fn insert_evidence_with_origin_stamps_the_column_insert_evidence_does_not() {
        use fornax_types::provenance_guard::EvidenceOrigin;

        let path = tmp_db_path("origin-stamp");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: None,
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");
        let event_id = event.id;
        let stamped = sample_evidence("s1", event_id);
        let stamped_id = stamped.id;
        store
            .insert_evidence_with_origin(&stamped, EvidenceOrigin::DaemonAcquisition)
            .await
            .expect("insert with origin");

        let unstamped = sample_evidence("s1", event_id);
        let unstamped_id = unstamped.id;
        store
            .insert_evidence(&unstamped)
            .await
            .expect("insert without origin");

        assert_eq!(
            store.evidence_origin(stamped_id).await.unwrap(),
            EvidenceOrigin::DaemonAcquisition
        );
        assert_eq!(
            store.evidence_origin(unstamped_id).await.unwrap(),
            EvidenceOrigin::Unknown,
            "insert_evidence must never silently pick up a trusted origin"
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-431 slice 3: a privileged-executor origin round-trips the same
    /// way — this is the exact stamp `fornax-acquire-exec` applies.
    #[tokio::test]
    async fn insert_evidence_with_origin_privileged_executor_round_trips() {
        use fornax_types::provenance_guard::EvidenceOrigin;

        let path = tmp_db_path("origin-privileged");
        let store = Store::open(&path).await.expect("open db");
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: None,
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");
        let evidence = sample_evidence("s1", event.id);
        let id = evidence.id;
        store
            .insert_evidence_with_origin(&evidence, EvidenceOrigin::PrivilegedExecutor)
            .await
            .expect("insert with origin");
        assert_eq!(
            store.evidence_origin(id).await.unwrap(),
            EvidenceOrigin::PrivilegedExecutor
        );
        std::fs::remove_file(&path).ok();
    }

    /// FORNX-431 slice 3: a client retrying after a dropped response must
    /// not have its retry treated as a constraint-violation error — the
    /// schema-level `ON CONFLICT (id) DO NOTHING` plus this method's
    /// `Ok(false)` return is the whole contract.
    #[tokio::test]
    async fn insert_claim_idempotent_reports_duplicate_without_erroring() {
        let path = tmp_db_path("claim-idempotent");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: None,
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            source_event_id: event.id,
            text: "idempotency test claim".into(),
            subject: "test".into(),
            claimed_at: "2026-01-01T00:00:01Z".into(),
        };

        let first = store
            .insert_claim_idempotent(&claim)
            .await
            .expect("first insert");
        assert!(first, "the first insert of a new claim must report true");

        let second = store
            .insert_claim_idempotent(&claim)
            .await
            .expect("second insert must not error");
        assert!(
            !second,
            "an identical retry must report false, not insert a duplicate"
        );

        let claims = store.claims_for_session("s1").await.expect("read claims");
        assert_eq!(
            claims.len(),
            1,
            "exactly one claim row must exist after two identical submissions"
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-431 gap closure: before this fix, `insert_claim_idempotent`
    /// returned `Ok(false)` for ANY id collision, legitimate retry or not
    /// -- a genuinely different claim minted with a colliding id would be
    /// silently treated as "already seen, skip verification" with no
    /// quarantine trail. A real collision must fail closed instead.
    #[tokio::test]
    async fn insert_claim_idempotent_fails_closed_on_a_genuine_id_collision() {
        let path = tmp_db_path("claim-id-collision");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "s1".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: None,
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let shared_id = Uuid::new_v4();
        let original = Claim {
            id: shared_id,
            session_id: "s1".into(),
            source_event_id: event.id,
            text: "original claim text".into(),
            subject: "test".into(),
            claimed_at: "2026-01-01T00:00:01Z".into(),
        };
        let first = store
            .insert_claim_idempotent(&original)
            .await
            .expect("first insert");
        assert!(first);

        // Same id, different text -- a genuine collision, never a
        // legitimate retry of `original`.
        let colliding = Claim {
            id: shared_id,
            text: "an entirely different assertion".into(),
            ..original.clone()
        };
        let result = store.insert_claim_idempotent(&colliding).await;
        assert!(
            matches!(result, Err(StoreError::ClaimIdCollision { .. })),
            "a content-divergent collision must be a hard error, not Ok(false): {result:?}"
        );

        // The original row must survive untouched -- the collision is
        // rejected, never allowed to overwrite.
        let claims = store.claims_for_session("s1").await.expect("read claims");
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].text, "original claim text");

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-89 core scenario: a claim with 2 supporting + 1 contradicting
    /// evidence link, plus one explicit missing-evidence marker, round-trips
    /// through the store — and none of this touches how `Evidence`/`Claim`
    /// themselves are stored (asserted via the untouched
    /// `evidence_for_session`/`claims_for_session` reads below).
    #[tokio::test]
    async fn claim_evidence_graph_round_trips_with_supports_contradicts_and_missing() {
        use fornax_types::{EvidenceRelation, SignalAvailability, SignalClass};

        let path = tmp_db_path("evidence-graph-roundtrip");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "sg1".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: "sg1".into(),
            source_event_id: event.id,
            text: "All tests passed.".into(),
            subject: "test_result".into(),
            claimed_at: "2026-01-01T00:00:02Z".into(),
        };
        store.insert_claim(&claim).await.expect("insert claim");

        let ev_a = sample_evidence("sg1", event.id);
        let ev_b = sample_evidence("sg1", event.id);
        let ev_c = sample_evidence("sg1", event.id);
        for ev in [&ev_a, &ev_b, &ev_c] {
            store.insert_evidence(ev).await.expect("insert evidence");
        }

        let link_a = EvidenceLink {
            id: Uuid::new_v4(),
            session_id: "sg1".into(),
            claim_id: claim.id,
            evidence_id: ev_a.id,
            relation: EvidenceRelation::Supports,
            linked_at: "2026-01-01T00:00:03Z".into(),
        };
        let link_b = EvidenceLink {
            id: Uuid::new_v4(),
            session_id: "sg1".into(),
            claim_id: claim.id,
            evidence_id: ev_b.id,
            relation: EvidenceRelation::Supports,
            linked_at: "2026-01-01T00:00:04Z".into(),
        };
        let link_c = EvidenceLink {
            id: Uuid::new_v4(),
            session_id: "sg1".into(),
            claim_id: claim.id,
            evidence_id: ev_c.id,
            relation: EvidenceRelation::Contradicts,
            linked_at: "2026-01-01T00:00:05Z".into(),
        };
        for link in [&link_a, &link_b, &link_c] {
            store
                .insert_evidence_link(link)
                .await
                .expect("insert evidence link");
        }

        let missing = MissingEvidence {
            id: Uuid::new_v4(),
            session_id: "sg1".into(),
            claim_id: claim.id,
            signal_class: SignalClass::ProcessResult,
            availability: SignalAvailability::Unavailable,
            detail: Some("no process-result sensor observed this claim".into()),
            noted_at: "2026-01-01T00:00:06Z".into(),
        };
        store
            .insert_missing_evidence(&missing)
            .await
            .expect("insert missing evidence");

        let graph = store
            .evidence_graph_for_claim(&claim.id.to_string(), "sg1")
            .await
            .expect("query evidence graph");

        assert_eq!(graph.links.len(), 3);
        let supports = graph
            .links
            .iter()
            .filter(|l| l.relation == EvidenceRelation::Supports)
            .count();
        let contradicts = graph
            .links
            .iter()
            .filter(|l| l.relation == EvidenceRelation::Contradicts)
            .count();
        assert_eq!(supports, 2);
        assert_eq!(contradicts, 1);

        assert_eq!(graph.missing.len(), 1);
        assert_eq!(graph.missing[0].signal_class, SignalClass::ProcessResult);
        assert_eq!(
            graph.missing[0].availability,
            SignalAvailability::Unavailable
        );
        assert_eq!(
            graph.missing[0].detail.as_deref(),
            Some("no process-result sensor observed this claim")
        );

        // Nothing about existing Evidence/Claim storage changed shape.
        let evidence = store
            .evidence_for_session("sg1")
            .await
            .expect("query evidence")
            .evidence;
        assert_eq!(evidence.len(), 3);
        let claims = store.claims_for_session("sg1").await.expect("query claims");
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].id, claim.id);

        std::fs::remove_file(&path).ok();
    }

    /// A claim with zero links and zero missing-evidence notes ("nobody has
    /// looked yet") must be distinguishable from a claim with zero links but
    /// a non-empty missing-evidence list ("evidence could not exist") — the
    /// FORNX-89 core invariant, proven end-to-end through the store.
    #[tokio::test]
    async fn claim_with_no_evidence_is_distinguishable_from_claim_with_missing_evidence_noted() {
        use fornax_types::{SignalAvailability, SignalClass};

        let path = tmp_db_path("evidence-graph-missing-distinct");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "sg2".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: None,
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let claim_untouched = Claim {
            id: Uuid::new_v4(),
            session_id: "sg2".into(),
            source_event_id: event.id,
            text: "Nobody has verified this yet.".into(),
            subject: "test_result".into(),
            claimed_at: "2026-01-01T00:00:01Z".into(),
        };
        let claim_known_absent = Claim {
            id: Uuid::new_v4(),
            session_id: "sg2".into(),
            source_event_id: event.id,
            text: "Deployment succeeded.".into(),
            subject: "deployment_result".into(),
            claimed_at: "2026-01-01T00:00:02Z".into(),
        };
        store
            .insert_claim(&claim_untouched)
            .await
            .expect("insert claim");
        store
            .insert_claim(&claim_known_absent)
            .await
            .expect("insert claim");

        store
            .insert_missing_evidence(&MissingEvidence {
                id: Uuid::new_v4(),
                session_id: "sg2".into(),
                claim_id: claim_known_absent.id,
                signal_class: SignalClass::ProcessResult,
                availability: SignalAvailability::Unsupported,
                detail: Some("this runtime cannot observe deployment outcomes".into()),
                noted_at: "2026-01-01T00:00:03Z".into(),
            })
            .await
            .expect("insert missing evidence");

        let untouched_graph = store
            .evidence_graph_for_claim(&claim_untouched.id.to_string(), "sg2")
            .await
            .expect("query untouched graph");
        let known_absent_graph = store
            .evidence_graph_for_claim(&claim_known_absent.id.to_string(), "sg2")
            .await
            .expect("query known-absent graph");

        assert!(untouched_graph.links.is_empty());
        assert!(untouched_graph.missing.is_empty());

        assert!(known_absent_graph.links.is_empty());
        assert_eq!(known_absent_graph.missing.len(), 1);

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-89 AC: "graph queries cannot cross tenant/session authorization
    /// boundaries." A correct `claim_id` paired with the *wrong*
    /// `session_id` must come back empty, not leak another session's links.
    #[tokio::test]
    async fn evidence_graph_query_does_not_cross_session_boundary() {
        use fornax_types::EvidenceRelation;

        let path = tmp_db_path("evidence-graph-session-boundary");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "sg3".into(),
            provider: Provider::ClaudeCode,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: "sg3".into(),
            source_event_id: event.id,
            text: "All tests passed.".into(),
            subject: "test_result".into(),
            claimed_at: "2026-01-01T00:00:01Z".into(),
        };
        store.insert_claim(&claim).await.expect("insert claim");

        let evidence = sample_evidence("sg3", event.id);
        store
            .insert_evidence(&evidence)
            .await
            .expect("insert evidence");

        store
            .insert_evidence_link(&EvidenceLink {
                id: Uuid::new_v4(),
                session_id: "sg3".into(),
                claim_id: claim.id,
                evidence_id: evidence.id,
                relation: EvidenceRelation::Supports,
                linked_at: "2026-01-01T00:00:02Z".into(),
            })
            .await
            .expect("insert evidence link");

        let correct_session = store
            .evidence_graph_for_claim(&claim.id.to_string(), "sg3")
            .await
            .expect("query with correct session");
        assert_eq!(correct_session.links.len(), 1);

        let wrong_session = store
            .evidence_graph_for_claim(&claim.id.to_string(), "some-other-session")
            .await
            .expect("query with wrong session must not error");
        assert!(
            wrong_session.links.is_empty(),
            "a mismatched session_id must not return another session's evidence links"
        );

        std::fs::remove_file(&path).ok();
    }

    /// FORNX-89 AC: "existing v0.2 evidence can migrate/replay into the
    /// graph model." Simulates a pre-FORNX-89 evidence row (hand-inserted,
    /// `source IS NULL`, same shape as
    /// `pre_migration_evidence_row_with_null_source_reads_back_as_none`)
    /// being linked into the new graph model exactly as a replay pass would
    /// — proving the graph accepts legacy evidence with no special-casing.
    #[tokio::test]
    async fn legacy_pre_migration_evidence_can_be_linked_into_the_evidence_graph() {
        use fornax_types::EvidenceRelation;

        let path = tmp_db_path("evidence-graph-legacy-replay");
        let store = Store::open(&path).await.expect("open db");

        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: "sg4".into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("exec_command".into()),
            tool_input: None,
            tool_response: None,
            raw: serde_json::json!({}),
        };
        store.insert_event(&event).await.expect("insert event");

        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: "sg4".into(),
            source_event_id: event.id,
            text: "All tests passed.".into(),
            subject: "test_result".into(),
            claimed_at: "2026-01-01T00:00:01Z".into(),
        };
        store.insert_claim(&claim).await.expect("insert claim");

        // Legacy evidence row: no `source` column value at all, as a v0.2
        // (pre-FORNX-157) evidence row would look on disk.
        let legacy_evidence_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO evidence (id, session_id, source_event_id, kind, observed_at, payload, provenance)
             VALUES (?1, 'sg4', ?2, 'exit_code', '2026-01-01T00:00:02Z', '{\"exit_code\":0}', 'legacy')",
        )
        .bind(legacy_evidence_id.to_string())
        .bind(event.id.to_string())
        .execute(&store.pool)
        .await
        .expect("hand-insert legacy pre-FORNX-89 evidence row");

        // A replay pass links the legacy evidence into the graph model with
        // no special API, no migration of the `evidence` row itself.
        store
            .insert_evidence_link(&EvidenceLink {
                id: Uuid::new_v4(),
                session_id: "sg4".into(),
                claim_id: claim.id,
                evidence_id: legacy_evidence_id,
                relation: EvidenceRelation::Supports,
                linked_at: "2026-01-01T00:00:03Z".into(),
            })
            .await
            .expect("link legacy evidence into the graph");

        let graph = store
            .evidence_graph_for_claim(&claim.id.to_string(), "sg4")
            .await
            .expect("query evidence graph");
        assert_eq!(graph.links.len(), 1);
        assert_eq!(graph.links[0].evidence_id, legacy_evidence_id);

        // The legacy evidence row itself is untouched: still reads back with
        // `source == None`, exactly as before this ticket.
        let evidence = store
            .evidence_for_session("sg4")
            .await
            .expect("query evidence")
            .evidence;
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].source, None);

        std::fs::remove_file(&path).ok();
    }

    /// A finding for one session, with a given verdict and timestamp,
    /// inserted via its own fresh event+claim (findings never share a claim)
    /// so `latest_finding_for_session`/`recent_findings` can be exercised
    /// without an unrelated evidence row.
    async fn insert_session_finding(
        store: &Store,
        session_id: &str,
        verdict: Verdict,
        computed_at: &str,
    ) {
        insert_session_finding_with_raw(
            store,
            session_id,
            verdict,
            computed_at,
            serde_json::json!({}),
        )
        .await;
    }

    async fn insert_session_finding_with_raw(
        store: &Store,
        session_id: &str,
        verdict: Verdict,
        computed_at: &str,
        raw: serde_json::Value,
    ) {
        let event = AgentEvent {
            id: Uuid::new_v4(),
            session_id: session_id.into(),
            provider: Provider::Codex,
            kind: EventKind::PostToolUse,
            observed_at: computed_at.into(),
            tool_name: Some("exec_command".into()),
            tool_input: None,
            tool_response: None,
            raw,
        };
        store.insert_event(&event).await.expect("insert event");
        let claim = Claim {
            id: Uuid::new_v4(),
            session_id: session_id.into(),
            source_event_id: event.id,
            text: "claim text".into(),
            subject: "test_result".into(),
            claimed_at: computed_at.into(),
        };
        store.insert_claim(&claim).await.expect("insert claim");
        store
            .insert_finding(&Finding {
                id: Uuid::new_v4(),
                claim_id: claim.id,
                verdict,
                evidence_ids: vec![],
                verifier_name: "test_result_verifier_v1".into(),
                rationale: "test".into(),
                computed_at: computed_at.into(),
            })
            .await
            .expect("insert finding");
    }

    #[tokio::test]
    async fn latest_finding_for_session_is_the_newest_row_for_that_session_only() {
        let path = tmp_db_path("latest-finding-for-session");
        let store = Store::open(&path).await.expect("open db");

        insert_session_finding(&store, "sess-a", Verdict::Verified, "2026-01-01T00:00:01Z").await;
        insert_session_finding(
            &store,
            "sess-a",
            Verdict::Contradicted,
            "2026-01-01T00:00:02Z",
        )
        .await;
        // A different session's later finding must never be returned for
        // "sess-a" -- this is the whole reason this method exists instead
        // of reusing cross-session `recent_findings`.
        insert_session_finding(&store, "sess-b", Verdict::Verified, "2026-01-01T00:00:03Z").await;

        let latest = store
            .latest_finding_for_session("sess-a")
            .await
            .expect("query latest finding for session")
            .expect("sess-a has a finding");
        assert_eq!(latest.verdict, "contradicted");
        assert_eq!(latest.session_id, "sess-a");

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn finding_carries_the_native_subagent_identity_only_when_the_payload_has_one() {
        let path = tmp_db_path("finding-agent-attribution");
        let store = Store::open(&path).await.expect("open db");

        insert_session_finding_with_raw(
            &store,
            "sess-agent",
            Verdict::Verified,
            "2026-01-01T00:00:01Z",
            serde_json::json!({"agent_id": "agent-7", "agent_type": "Explore"}),
        )
        .await;
        let row = store
            .latest_finding_for_session("sess-agent")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.agent_id.as_deref(), Some("agent-7"));
        assert_eq!(row.agent_type.as_deref(), Some("Explore"));

        // No agent field: None, never a defaulted "root".
        insert_session_finding(
            &store,
            "sess-root",
            Verdict::Verified,
            "2026-01-01T00:00:02Z",
        )
        .await;
        let row = store
            .latest_finding_for_session("sess-root")
            .await
            .unwrap()
            .unwrap();
        assert!(row.agent_id.is_none() && row.agent_type.is_none());

        // Malformed raw JSON must not break the query either.
        insert_session_finding_with_raw(
            &store,
            "sess-malformed",
            Verdict::Verified,
            "2026-01-01T00:00:00Z",
            serde_json::Value::String("{not json".into()),
        )
        .await;
        let row = store
            .latest_finding_for_session("sess-malformed")
            .await
            .unwrap()
            .unwrap();
        assert!(row.agent_id.is_none());

        // A non-string agent_id is not an identity and must not break the query.
        insert_session_finding_with_raw(
            &store,
            "sess-odd",
            Verdict::Verified,
            "2026-01-01T00:00:03Z",
            serde_json::json!({"agent_id": 42}),
        )
        .await;
        let row = store
            .latest_finding_for_session("sess-odd")
            .await
            .unwrap()
            .unwrap();
        assert!(row.agent_id.is_none());

        std::fs::remove_file(&path).ok();
    }

    fn event_with_raw(session: &str, provider: Provider, raw: serde_json::Value) -> AgentEvent {
        AgentEvent {
            id: Uuid::new_v4(),
            session_id: session.into(),
            provider,
            kind: EventKind::PostToolUse,
            observed_at: "2026-01-01T00:00:00Z".into(),
            tool_name: Some("Bash".into()),
            tool_input: None,
            tool_response: None,
            raw,
        }
    }

    /// FORNX-466 AC1: attribution is read from the provider payload through
    /// the shared normalizer, stored per event, and only when present.
    #[tokio::test]
    async fn event_attribution_is_stored_only_for_authentic_native_fields() {
        let path = tmp_db_path("event-attribution");
        let store = Store::open(&path).await.expect("open db");

        let sub = event_with_raw(
            "s-1",
            Provider::ClaudeCode,
            serde_json::json!({"session_id": "s-1", "agent_id": "a-9", "agent_type": "general-purpose", "prompt_id": "p-1"}),
        );
        let main = event_with_raw(
            "s-1",
            Provider::ClaudeCode,
            serde_json::json!({"session_id": "s-1"}),
        );
        let codex = event_with_raw(
            "c-1",
            Provider::Codex,
            serde_json::json!({"session_id": "c-1", "turn_id": "t-7"}),
        );
        // Claude sends no turn_id; one in the payload must not be adopted.
        let claude_turn = event_with_raw(
            "s-2",
            Provider::ClaudeCode,
            serde_json::json!({"session_id": "s-2", "turn_id": "t-1"}),
        );
        // opencode has no contract mapping: never read, never invented.
        let opencode = event_with_raw(
            "o-1",
            Provider::OpenCode,
            serde_json::json!({"agent_id": "x", "turn_id": "y"}),
        );
        for e in [&sub, &main, &codex, &claude_turn, &opencode] {
            store.insert_event(e).await.unwrap();
        }

        let got = store
            .attribution_for_event(&sub.id.to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.agent_id.as_deref(), Some("a-9"));
        assert_eq!(got.agent_type.as_deref(), Some("general-purpose"));
        assert_eq!(got.turn_id, None);
        assert_eq!(got.lineage_status, "unknown");

        assert!(store
            .attribution_for_event(&main.id.to_string())
            .await
            .unwrap()
            .is_none());
        let c = store
            .attribution_for_event(&codex.id.to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((c.agent_id, c.turn_id.as_deref()), (None, Some("t-7")));
        assert!(store
            .attribution_for_event(&claude_turn.id.to_string())
            .await
            .unwrap()
            .is_none());
        assert!(store
            .attribution_for_event(&opencode.id.to_string())
            .await
            .unwrap()
            .is_none());

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn deleting_an_event_removes_its_attribution() {
        let path = tmp_db_path("event-attribution-cascade");
        let store = Store::open(&path).await.expect("open db");
        let e = event_with_raw(
            "s-1",
            Provider::ClaudeCode,
            serde_json::json!({"session_id": "s-1", "agent_id": "a-1"}),
        );
        store.insert_event(&e).await.unwrap();
        sqlx::query("DELETE FROM agent_events WHERE id = ?1")
            .bind(e.id.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM event_attribution")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
        std::fs::remove_file(&path).ok();
    }

    /// FORNX-466 AC4 + AC2: two concurrent sessions and one subagent with
    /// intentionally different results. Session A never shows B's finding;
    /// the subagent's evidence is attributable to (session, agent); the
    /// per-session evidence pool is unchanged (pinned, disclosed in doctor).
    #[tokio::test]
    async fn two_sessions_and_a_subagent_stay_isolated_and_attributable() {
        let path = tmp_db_path("two-sessions-one-subagent");
        let store = Store::open(&path).await.expect("open db");

        let a_main = event_with_raw(
            "sess-a",
            Provider::ClaudeCode,
            serde_json::json!({"session_id": "sess-a"}),
        );
        let a_sub = event_with_raw(
            "sess-a",
            Provider::ClaudeCode,
            serde_json::json!({"session_id": "sess-a", "agent_id": "agent-7", "agent_type": "Explore"}),
        );
        let b_main = event_with_raw(
            "sess-b",
            Provider::ClaudeCode,
            serde_json::json!({"session_id": "sess-b"}),
        );
        for e in [&a_main, &a_sub, &b_main] {
            store.insert_event(e).await.unwrap();
        }

        let mk_evidence = |session: &str, event: &AgentEvent, exit: i64| Evidence {
            id: Uuid::new_v4(),
            session_id: session.into(),
            source_event_id: event.id,
            kind: EvidenceKind::ExitCode,
            observed_at: "2026-01-01T00:00:01Z".into(),
            payload: serde_json::json!({"exit_code": exit}),
            provenance: "test".into(),
            source: None,
            extension: None,
            evidence_purged: false,
        };
        let sub_ev = mk_evidence("sess-a", &a_sub, 0);
        let main_ev = mk_evidence("sess-a", &a_main, 1);
        let b_ev = mk_evidence("sess-b", &b_main, 0);
        for ev in [&sub_ev, &main_ev, &b_ev] {
            store.insert_evidence(ev).await.unwrap();
        }

        // The subagent's evidence resolves to (sess-a, agent-7) through its source event.
        let attr = store
            .attribution_for_event(&sub_ev.source_event_id.to_string())
            .await
            .unwrap()
            .expect("subagent evidence is attributable");
        assert_eq!(attr.agent_id.as_deref(), Some("agent-7"));
        assert_eq!(sub_ev.session_id, "sess-a");
        // Main-session evidence is unattributed, not "root".
        assert!(store
            .attribution_for_event(&main_ev.source_event_id.to_string())
            .await
            .unwrap()
            .is_none());

        // Pooling decision (FORNX-466 AC2), pinned: evidence is pooled per
        // session, so sess-a's pool holds BOTH its main and subagent
        // evidence -- and none of sess-b's.
        let pool = store.evidence_for_session("sess-a").await.unwrap().evidence;
        let ids: Vec<_> = pool.iter().map(|e| e.id).collect();
        assert!(ids.contains(&sub_ev.id) && ids.contains(&main_ev.id));
        assert!(!ids.contains(&b_ev.id));

        // Findings: sess-a's newest is its own, sess-b's newer one never shows.
        let mk_finding = |event: &AgentEvent, session: &str, verdict: Verdict, at: &str| {
            (
                Claim {
                    id: Uuid::new_v4(),
                    session_id: session.into(),
                    source_event_id: event.id,
                    text: "claim".into(),
                    subject: "test_result".into(),
                    claimed_at: at.into(),
                },
                verdict,
                at.to_string(),
            )
        };
        let cases = [
            mk_finding(&a_sub, "sess-a", Verdict::Verified, "2026-01-01T00:00:02Z"),
            mk_finding(
                &b_main,
                "sess-b",
                Verdict::Contradicted,
                "2026-01-01T00:00:03Z",
            ),
        ];
        for (claim, verdict, at) in &cases {
            store.insert_claim(claim).await.unwrap();
            store
                .insert_finding(&Finding {
                    id: Uuid::new_v4(),
                    claim_id: claim.id,
                    verdict: *verdict,
                    evidence_ids: vec![],
                    verifier_name: "test".into(),
                    rationale: "r".into(),
                    computed_at: at.clone(),
                })
                .await
                .unwrap();
        }
        let a = store
            .latest_finding_for_session("sess-a")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.verdict, "verified");
        assert_eq!(a.session_id, "sess-a");
        assert_eq!(a.agent_id.as_deref(), Some("agent-7"));
        assert_eq!(a.agent_type.as_deref(), Some("Explore"));
        let b = store
            .latest_finding_for_session("sess-b")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(b.verdict, "contradicted");
        assert!(b.agent_id.is_none());

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn legacy_placeholder_session_ids_are_flagged_unattributed_on_read() {
        assert_eq!(
            session_attribution("unknown"),
            ATTRIBUTION_LEGACY_UNATTRIBUTED
        );
        assert_eq!(
            session_attribution("/Users/x/.codex/sessions/2026/10/rollout-1.jsonl"),
            ATTRIBUTION_LEGACY_UNATTRIBUTED
        );
        assert_eq!(
            session_attribution("01a133e8-c9c5-7f70-88f1-9cad93738293"),
            ATTRIBUTION_NATIVE
        );
        assert_eq!(session_attribution("sess-1"), ATTRIBUTION_NATIVE);
        assert_eq!(
            session_attribution("rollout\\2026\\a.jsonl"),
            ATTRIBUTION_LEGACY_UNATTRIBUTED
        );
    }

    #[tokio::test]
    async fn latest_finding_for_session_is_none_for_an_unknown_session() {
        let path = tmp_db_path("latest-finding-for-unknown-session");
        let store = Store::open(&path).await.expect("open db");
        insert_session_finding(&store, "sess-a", Verdict::Verified, "2026-01-01T00:00:01Z").await;

        let latest = store
            .latest_finding_for_session("sess-never-seen")
            .await
            .expect("query latest finding for session");
        assert!(latest.is_none());

        std::fs::remove_file(&path).ok();
    }
}
