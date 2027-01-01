//! Background audit checkpoint submission transport (FORNX-317, ADR-0012).
//!
//! **Push, not pull** -- unlike `policy_poll` (which pulls bundles/
//! revocations), this task periodically `POST`s this device's current
//! local audit-ledger head to `POST /v1/devices/me/audit-checkpoints` and
//! stores the cloud's countersigned response. See
//! `docs/adr/0012-audit-checkpoints.md` for the full wire contract this
//! module implements byte-for-byte.
//!
//! **Best-effort, never load-bearing for the local critical path (ADR-0001
//! D2).** A failed submission -- unreachable cloud, malformed response, a
//! response that fails [`fornax_types::verify_audit_checkpoint`] -- is
//! logged and the cycle ends; it must never block, delay, or fail local
//! evidence capture, and never panics past its own spawned task (mirroring
//! `policy_poll`'s panic-containment discipline).
//!
//! **Gated on [`fornax_types::privacy::cloud_sync_allowed`]** -- checkpoint
//! submission sends this device's ledger head to `fornax-cloud`, which is
//! exactly the kind of cloud egress that gate exists to control. Disabled
//! by default.
//!
//! **Empty ledger -> no submission** (ADR-0012 §2.2): a device with no
//! audit events has no head to attest, so this task simply skips the
//! cycle rather than posting.
//!
//! **`device_reported_chain_status` is derived from
//! `Store::verify_audit_chain` directly**, not from the (separate)
//! `Store::evaluate_all_checkpoint_receipts` §8.2 comparison against prior
//! receipts -- the wire field describes "is my own hash chain internally
//! self-consistent right now", which is exactly what
//! `ChainVerification` answers. A `evaluate_all_checkpoint_receipts`
//! finding of e.g. `AnchorRewritten` against a *prior* receipt is a
//! stronger, additional signal with no defined slot in this wire
//! vocabulary (ADR-0012 defines `divergence_kind` only for
//! `fornax_store::DivergenceKind`'s four variants) -- this task logs it at
//! `warn` but does not attempt to fold it into `device_reported_chain_status`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use fornax_types::{
    verify_audit_checkpoint, AuditCheckpointRequest, DeviceReportedChainStatus, LedgerHead,
};

use crate::AppState;

const CHECKPOINT_URL_ENV: &str = "FORNAX_AUDIT_CHECKPOINT_URL";
const CREDENTIAL_FILE_ENV: &str = "FORNAX_DEVICE_CREDENTIAL_FILE";
const INTERVAL_ENV: &str = "FORNAX_AUDIT_CHECKPOINT_INTERVAL_SECONDS";
const DEFAULT_CREDENTIAL_FILE_NAME: &str = "device-credential";
pub(crate) const DEFAULT_INTERVAL_SECONDS: u64 = 3600;
pub(crate) const MIN_INTERVAL_SECONDS: u64 = 60;
pub(crate) const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Never `Debug`/`Display`s its contents -- mirrors
/// `policy_poll::DeviceCredential`'s exact discipline.
struct DeviceCredential(String);

impl DeviceCredential {
    fn as_str(&self) -> &str {
        &self.0
    }
}

struct SubmitConfig {
    url: reqwest::Url,
    credential: DeviceCredential,
    interval: Duration,
}

/// The one HTTP client the checkpoint push uses. No redirects: an allowlisted
/// host must not be able to forward the push (and its bearer credential) to a
/// destination nobody authorized. If the builder fails there is no fallback
/// to a default client (which would follow redirects); the push is skipped.
fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("static reqwest client configuration is valid")
}

/// Spawns the checkpoint submission supervisor task. Always returns a
/// `JoinHandle`, even when disabled, so `main()` can `.abort()` it
/// unconditionally at shutdown -- mirroring `policy_poll::spawn`.
pub(crate) fn spawn(state: AppState, home: PathBuf) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { supervisor_loop(state, home).await })
}

async fn supervisor_loop(state: AppState, home: PathBuf) {
    // ADR-0012 §8.2: "Run this check on daemon start and before each new
    // checkpoint submission." Unconditional -- run even when submission
    // itself ends up disabled below, since a device can hold prior
    // receipts (from before cloud sync was disabled, or from a restore)
    // that are still worth re-checking against the current local ledger.
    evaluate_and_log_receipts(&state).await;

    let Some(config) = resolve_submit_config(&home) else {
        tracing::info!(
            "audit checkpoint submission disabled: {CHECKPOINT_URL_ENV} is not set or cloud \
             sync is not enabled (this is the expected state for most installs)"
        );
        return;
    };

    let http = build_http_client();

    let mut first_tick = true;
    loop {
        // First tick uses a short startup jitter (mirroring
        // `policy_poll::run_supervisor_inner`'s 0..=30s), not the full
        // interval -- so a fresh install/restart doesn't wait up to
        // `DEFAULT_INTERVAL_SECONDS` (1 hour) before its first submission.
        let wait = if first_tick {
            first_tick = false;
            Duration::from_secs(startup_jitter_seconds())
        } else {
            config.interval
        };
        tokio::time::sleep(wait).await;

        let cycle_state = state.clone();
        let cycle_http = http.clone();
        let cycle_url = config.url.clone();
        let cycle_credential = config.credential.as_str().to_string();

        // Panic containment: each attempt is its own spawned task, its
        // result discarded on join failure -- never propagated, mirroring
        // `policy_poll::run_supervisor_inner`.
        if let Err(_join_err) = tokio::spawn(async move {
            submit_one_cycle(&cycle_state, &cycle_http, &cycle_url, &cycle_credential).await;
        })
        .await
        {
            tracing::warn!("audit checkpoint submission cycle task panicked");
        }
    }
}

/// `0..=30` seconds -- see `policy_poll::startup_jitter_seconds`'s
/// identical rationale (avoid a fleet-restart thundering herd without a
/// `rand` dependency).
fn startup_jitter_seconds() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_nanos()) % 31)
        .unwrap_or(0)
}

/// ADR-0012 §8.2: runs the comparison for every stored receipt against the
/// CURRENT local chain, logging (never suppressing) any non-`Consistent`
/// finding. Never panics, never returns an error.
async fn evaluate_and_log_receipts(state: &AppState) {
    match state.store.evaluate_all_checkpoint_receipts().await {
        Ok(results) => {
            for (receipt, verdict) in results {
                if verdict != fornax_store::CheckpointConsistencyVerdict::Consistent {
                    tracing::warn!(
                        checkpoint_seq = receipt.checkpoint_seq,
                        head_ledger_seq = receipt.head_ledger_seq,
                        verdict = ?verdict,
                        "audit checkpoint: a previously-attested head is no longer consistent \
                         with the local ledger"
                    );
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit checkpoint submission: failed to evaluate prior receipts");
        }
    }
}

/// One end-to-end submission attempt. Never panics, never returns an
/// error -- every failure is logged and swallowed, per this module's
/// best-effort discipline.
async fn submit_one_cycle(
    state: &AppState,
    http: &reqwest::Client,
    url: &reqwest::Url,
    credential: &str,
) {
    submit_one_cycle_with_gate(
        state,
        http,
        url,
        credential,
        fornax_types::privacy::cloud_sync_allowed(),
    )
    .await;
}

/// [`submit_one_cycle`] with the legacy env kill switch passed in, so tests
/// need not race on a process-global env var.
///
/// FORNX-464: every cycle re-asks the persisted egress policy, so revoking a
/// consent or entering the corporate profile stops the very next push. A
/// denial (or an unreadable policy) sends nothing and opens no connection.
async fn submit_one_cycle_with_gate(
    state: &AppState,
    http: &reqwest::Client,
    url: &reqwest::Url,
    credential: &str,
    legacy_cloud_sync_gate_open: bool,
) {
    if !egress_permits(state, url, legacy_cloud_sync_gate_open).await {
        return;
    }

    // FORNX-546: a response can only be verified against a trust store, and a
    // cloud that accepted a checkpoint the device then cannot store leaves the
    // device one sequence behind forever. Decide this BEFORE the POST so an
    // unverifiable response is never requested in the first place.
    let Some(trust) = state.trust.as_ref() else {
        note_failure(
            "no trust store configured; checkpoint submission needs one to verify the response",
        );
        return;
    };

    let events = match state.store.audit_events().await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "audit checkpoint submission: failed to read local ledger");
            return;
        }
    };
    // ADR-0012 §2.2: an empty ledger has no head to attest -- skip.
    let Some(tail) = events.last() else {
        return;
    };

    let chain = match state.store.verify_audit_chain().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "audit checkpoint submission: failed to verify local chain");
            return;
        }
    };
    let device_reported_chain_status = match &chain {
        fornax_store::ChainVerification::Valid => DeviceReportedChainStatus {
            status: "valid".to_string(),
            first_bad_ledger_seq: None,
            divergence_kind: None,
        },
        fornax_store::ChainVerification::Diverged {
            first_bad_seq,
            kind,
        } => DeviceReportedChainStatus {
            status: "diverged".to_string(),
            first_bad_ledger_seq: Some(*first_bad_seq),
            divergence_kind: Some(divergence_kind_wire_str(*kind).to_string()),
        },
    };

    // ADR-0012 §8.2: run the comparison against prior receipts (again,
    // right before this new submission -- see `evaluate_and_log_receipts`'s
    // other call site at daemon start) and log (never suppress) any
    // non-`Consistent` finding -- see this module's top doc comment for
    // why it is not folded into the wire status above.
    evaluate_and_log_receipts(state).await;

    let next_checkpoint_seq = match state.store.latest_audit_checkpoint_receipt().await {
        Ok(Some(latest)) => latest.checkpoint_seq + 1,
        Ok(None) => 1,
        Err(e) => {
            tracing::warn!(error = %e, "audit checkpoint submission: failed to read prior receipt");
            return;
        }
    };

    let request = AuditCheckpointRequest {
        checkpoint_schema_version: fornax_types::AUDIT_CHECKPOINT_SCHEMA_VERSION,
        checkpoint_seq: next_checkpoint_seq,
        observed_at: rfc3339_z(Utc::now()),
        head: LedgerHead {
            ledger_seq: tail.seq,
            entry_hash: tail.entry_hash.clone(),
        },
        device_reported_chain_status,
    };

    let response = match http
        .post(url.clone())
        .bearer_auth(credential)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&request)
        .timeout(Duration::from_secs(20))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %classify_transport_error(&e), "audit checkpoint submission: request failed");
            return;
        }
    };

    let status = response.status();
    if status == reqwest::StatusCode::CONFLICT {
        // FORNX-546: the cloud enforces `last + 1`. A 409 means this device's
        // idea of the last sequence is behind the cloud's (an earlier response
        // was accepted but never stored). Adopt the cloud's latest receipt so
        // the next cycle continues from it.
        note_failure("cloud rejected the checkpoint sequence (409); reconciling with its latest");
        reconcile_with_cloud_latest(
            state,
            http,
            url,
            credential,
            trust,
            legacy_cloud_sync_gate_open,
        )
        .await;
        return;
    }
    if !status.is_success() {
        note_failure(&format!("non-2xx response ({})", status.as_u16()));
        return;
    }

    let Some(body) = read_limited_body(response).await else {
        note_failure("response could not be read within the size limit");
        return;
    };

    if verify_and_store(
        state,
        trust,
        body,
        Some((next_checkpoint_seq, tail.seq, tail.entry_hash.as_str())),
    )
    .await
    {
        note_success();
    } else {
        note_failure("response was not stored");
    }
}

/// Consecutive cycles that ended without a stored receipt. After this many the
/// log line is `error!` so a stalled device is visible, not a run of warnings.
const STALLED_AFTER_FAILURES: u32 = 3;
static CONSECUTIVE_FAILURES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn note_failure(reason: &str) {
    let n = CONSECUTIVE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if n >= STALLED_AFTER_FAILURES {
        tracing::error!(
            consecutive_failures = n,
            "audit checkpoint submission is stalled: {reason}"
        );
    } else {
        tracing::warn!(
            consecutive_failures = n,
            "audit checkpoint submission: {reason}"
        );
    }
}

fn note_success() {
    CONSECUTIVE_FAILURES.store(0, std::sync::atomic::Ordering::Relaxed);
}

/// FORNX-464: every send re-asks the persisted egress policy.
async fn egress_permits(state: &AppState, url: &reqwest::Url, legacy_gate_open: bool) -> bool {
    let classes: std::collections::BTreeSet<_> =
        [fornax_types::EgressContentClass::EvidenceMetadata].into();
    match state
        .store
        .decide_egress(
            fornax_types::egress::Purpose::AuditCheckpoint,
            url.as_str(),
            &classes,
            legacy_gate_open,
        )
        .await
    {
        Ok(permit) => {
            permit.authorizes(fornax_types::egress::Purpose::AuditCheckpoint, url.as_str())
        }
        Err(denial) => {
            tracing::info!(
                reason = denial.code(),
                "audit checkpoint request skipped: denied by egress policy"
            );
            false
        }
    }
}

async fn read_limited_body(mut response: reqwest::Response) -> Option<Vec<u8>> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                body.extend_from_slice(&chunk);
                if body.len() > MAX_RESPONSE_BYTES {
                    return None;
                }
            }
            Ok(None) => return Some(body),
            Err(e) => {
                tracing::warn!(error = %classify_transport_error(&e), "audit checkpoint: failed reading response body");
                return None;
            }
        }
    }
}

/// Verifies a countersigned checkpoint envelope and stores it as a receipt.
/// `expect_head` is `Some` for a response to this device's own submission (the
/// echo must match, §8.2) and `None` for the cloud's latest during
/// reconciliation, whose head is whatever the cloud last accepted.
async fn verify_and_store(
    state: &AppState,
    trust: &fornax_types::policy::TrustedVerificationKeys,
    body: Vec<u8>,
    expect: Option<(u64, i64, &str)>,
) -> bool {
    let verified = match verify_audit_checkpoint(&body, trust, Utc::now()) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "audit checkpoint: response failed verification");
            return false;
        }
    };

    // The store keeps sequences as i64; a larger one would wrap and sort below
    // every stored receipt.
    if i64::try_from(verified.checkpoint_seq()).is_err() {
        tracing::warn!("audit checkpoint: response sequence is out of range; refusing to store it");
        return false;
    }

    if let Some((want_checkpoint_seq, seq, hash)) = expect {
        if verified.checkpoint_seq() != want_checkpoint_seq {
            tracing::warn!(
                "audit checkpoint submission: response is for a different checkpoint sequence \
                 than the one submitted; refusing to store it"
            );
            return false;
        }
        if verified.head().ledger_seq != seq || verified.head().entry_hash != hash {
            tracing::warn!(
                "audit checkpoint submission: verified response's head does not match what this \
                 device submitted; refusing to store it"
            );
            return false;
        }
    }

    // §3.2: "A device must check [device_id] equals its own." This device
    // has no independent config source for its own device_id, so the check is
    // against the FIRST receipt this device ever stored.
    match state.store.first_audit_checkpoint_receipt().await {
        Ok(Some(anchor)) if anchor.device_id != verified.device_id() => {
            tracing::warn!(
                "audit checkpoint: verified response's device_id does not match this device's \
                 own bootstrap anchor; refusing to store it"
            );
            return false;
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(error = %e, "audit checkpoint: failed to read bootstrap anchor receipt");
            return false;
        }
    }

    // Receipts are append-only evidence: never replace or roll one back, and
    // never bootstrap the device identity from a receipt the local ledger
    // cannot vouch for.
    match state.store.latest_audit_checkpoint_receipt().await {
        Ok(Some(latest)) => {
            let seq = verified.checkpoint_seq();
            if seq <= latest.checkpoint_seq {
                let same = seq == latest.checkpoint_seq
                    && latest.head_ledger_seq == verified.head().ledger_seq
                    && latest.head_entry_hash == verified.head().entry_hash;
                if same {
                    tracing::info!(
                        checkpoint_seq = seq,
                        "audit checkpoint: receipt already stored; nothing to adopt"
                    );
                } else {
                    tracing::error!(
                        checkpoint_seq = seq,
                        local_latest_seq = latest.checkpoint_seq,
                        "audit checkpoint: the cloud's receipt contradicts or rolls back a \
                         stored one (equivocation); refusing to store it"
                    );
                }
                return false;
            }
            // A reconciled receipt's head may only move forward from the stored one.
            if expect.is_none() {
                let head = verified.head();
                let regresses = head.ledger_seq < latest.head_ledger_seq
                    || (head.ledger_seq == latest.head_ledger_seq
                        && head.entry_hash != latest.head_entry_hash);
                if regresses {
                    tracing::error!(
                        checkpoint_seq = seq,
                        "audit checkpoint: the cloud's latest receipt regresses or contradicts \
                         the stored head (equivocation); refusing to store it"
                    );
                    return false;
                }
            }
        }
        Ok(None) => {
            // No anchor yet. A reconciled receipt has no echo check, so it must
            // name a head this device's own ledger actually contains.
            if expect.is_none() {
                let head = verified.head();
                let bound = match state.store.audit_events().await {
                    Ok(events) => events
                        .iter()
                        .any(|e| e.seq == head.ledger_seq && e.entry_hash == head.entry_hash),
                    Err(_) => false,
                };
                if !bound {
                    tracing::error!(
                        "audit checkpoint: the cloud's latest receipt names a head this \
                         device's ledger does not contain and there is no stored receipt to \
                         anchor it; refusing to adopt it (operator action needed)"
                    );
                    return false;
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit checkpoint: failed to read latest receipt");
            return false;
        }
    }

    let Ok(envelope_json) = String::from_utf8(body) else {
        tracing::warn!("audit checkpoint: verified response body was not valid UTF-8");
        return false;
    };

    match state
        .store
        .store_audit_checkpoint_receipt(&verified, &envelope_json)
        .await
    {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "audit checkpoint: failed to persist verified receipt");
            false
        }
    }
}

/// `<submit url>/latest`, the cloud's current checkpoint for this device.
fn latest_url(url: &reqwest::Url) -> Option<reqwest::Url> {
    let mut latest = url.clone();
    latest
        .path_segments_mut()
        .ok()?
        .pop_if_empty()
        .push("latest");
    Some(latest)
}

/// FORNX-546: fetches the cloud's latest receipt for this device, verifies it
/// and stores it, so `latest_audit_checkpoint_receipt + 1` matches what the
/// cloud expects. The GET is its own egress decision: a permit is
/// destination-exact, so `/latest` must be authorized like the submit URL.
async fn reconcile_with_cloud_latest(
    state: &AppState,
    http: &reqwest::Client,
    url: &reqwest::Url,
    credential: &str,
    trust: &fornax_types::policy::TrustedVerificationKeys,
    legacy_gate_open: bool,
) {
    let Some(latest) = latest_url(url) else {
        return;
    };
    if !egress_permits(state, &latest, legacy_gate_open).await {
        note_failure("reconciliation needs egress authorization for the /latest destination");
        return;
    }
    let response = match http
        .get(latest)
        .bearer_auth(credential)
        .header(reqwest::header::ACCEPT, "application/json")
        .timeout(Duration::from_secs(20))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            note_failure(&format!(
                "latest checkpoint request returned {}",
                r.status().as_u16()
            ));
            return;
        }
        Err(e) => {
            note_failure(&format!(
                "latest checkpoint request failed: {}",
                classify_transport_error(&e)
            ));
            return;
        }
    };
    let Some(body) = read_limited_body(response).await else {
        note_failure("latest checkpoint response could not be read");
        return;
    };
    if verify_and_store(state, trust, body, None).await {
        tracing::info!("audit checkpoint: adopted the cloud's latest receipt; resuming from it");
    } else {
        note_failure("latest checkpoint response was not stored");
    }
}

fn divergence_kind_wire_str(kind: fornax_store::DivergenceKind) -> &'static str {
    use fornax_store::DivergenceKind as K;
    use fornax_types::divergence_kind_wire as W;
    match kind {
        K::HashMismatch => W::HASH_MISMATCH,
        K::MissingSeq => W::MISSING_SEQ,
        K::TruncatedTail => W::TRUNCATED_TAIL,
        K::RelinkedPrevHash => W::RELINKED_PREV_HASH,
    }
}

/// ADR-0012 §4.2: "seconds precision, no fractional part, literal trailing
/// `Z`, never `+00:00`" -- `chrono`'s `to_rfc3339()` emits `+00:00`, which
/// is why this uses an explicit `strftime`-style format string instead.
fn rfc3339_z(dt: chrono::DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn classify_transport_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "request timed out".to_string()
    } else if e.is_connect() {
        "connection failed".to_string()
    } else if e.is_decode() {
        "response decode error".to_string()
    } else if e.is_body() {
        "response body error".to_string()
    } else {
        "transport error".to_string()
    }
}

/// Mirrors `policy_poll::resolve_poll_config`'s discipline: reads env vars
/// once, requires both a valid URL and a readable credential file, and
/// additionally requires [`fornax_types::privacy::cloud_sync_allowed`].
fn resolve_submit_config(home: &Path) -> Option<SubmitConfig> {
    if !fornax_types::privacy::cloud_sync_allowed() {
        return None;
    }

    let raw_url = std::env::var(CHECKPOINT_URL_ENV).ok()?;
    if raw_url.trim().is_empty() {
        return None;
    }
    let url = reqwest::Url::parse(&raw_url).ok()?;
    let host_is_local = matches!(url.host_str(), Some("127.0.0.1") | Some("localhost"));
    if url.scheme() != "https" && !(url.scheme() == "http" && host_is_local) {
        tracing::warn!(
            scheme = %url.scheme(),
            "audit checkpoint submission disabled: {CHECKPOINT_URL_ENV} must use https://"
        );
        return None;
    }

    let credential_path = std::env::var(CREDENTIAL_FILE_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(DEFAULT_CREDENTIAL_FILE_NAME));
    let raw_credential = std::fs::read_to_string(&credential_path).ok()?;
    let credential_value = raw_credential
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if credential_value.is_empty() {
        return None;
    }

    let mut interval_secs = std::env::var(INTERVAL_ENV)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_INTERVAL_SECONDS);
    if interval_secs < MIN_INTERVAL_SECONDS {
        interval_secs = MIN_INTERVAL_SECONDS;
    }

    Some(SubmitConfig {
        url,
        credential: DeviceCredential(credential_value),
        interval: Duration::from_secs(interval_secs),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t01_disabled_without_cloud_sync_enabled() {
        std::env::remove_var("FORNAX_CLOUD_SYNC_ENABLED");
        std::env::set_var(CHECKPOINT_URL_ENV, "https://cloud.example.com/checkpoints");
        let home =
            std::env::temp_dir().join(format!("fnx-checkpoint-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&home).unwrap();
        assert!(resolve_submit_config(&home).is_none());
        std::env::remove_var(CHECKPOINT_URL_ENV);
        std::fs::remove_dir_all(&home).ok();
    }

    use crate::tests::counting_listener;

    async fn state_with_ledger() -> AppState {
        let mut state = crate::tests::test_state().await;
        state.trust = std::sync::Arc::new(Some(test_trust().1));
        // A non-empty audit ledger, so a permitted cycle would reach the network.
        state
            .store
            .set_egress_profile(fornax_types::egress::Profile::Unconfigured, "test", false)
            .await
            .unwrap();
        state
    }

    async fn run_cycle(state: &AppState, addr: std::net::SocketAddr, gate: bool) {
        let url = reqwest::Url::parse(&format!("http://{addr}/checkpoints")).unwrap();
        let http = build_http_client();
        submit_one_cycle_with_gate(state, &http, &url, "test-credential", gate).await;
    }

    fn connections(c: &std::sync::atomic::AtomicUsize) -> usize {
        c.load(std::sync::atomic::Ordering::SeqCst)
    }

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use fornax_types::policy::{
        BundleSignature, KeyId, SignatureAlgorithm, TrustedKey, TrustedVerificationKeys,
    };
    use std::sync::{Arc, Mutex};

    const DEVICE: &str = "d41d8cd9-8f00-4204-a980-0998ecf8427e";

    fn test_trust() -> (SigningKey, TrustedVerificationKeys) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let trust = TrustedVerificationKeys {
            schema_version: 1,
            keys: vec![TrustedKey {
                key_id: KeyId("k1".to_string()),
                algorithm: SignatureAlgorithm::Ed25519,
                public_key_b64: B64.encode(key.verifying_key().to_bytes()),
                not_before: None,
                not_after: None,
                comment: None,
            }],
        };
        (key, trust)
    }

    /// A countersigned envelope for `seq` attesting an arbitrary head.
    fn signed_envelope(seq: u64, head_seq: i64, head_hash: &str, device: &str) -> Vec<u8> {
        let (key, _) = test_trust();
        let payload = fornax_types::AuditCheckpointPayload {
            checkpoint_schema_version: fornax_types::AUDIT_CHECKPOINT_SCHEMA_VERSION,
            issuer: "fornax-cloud:org-1".to_string(),
            device_id: device.to_string(),
            checkpoint_seq: seq,
            issued_at: "2026-09-03T00:00:05Z".to_string(),
            observed_at: "2026-09-03T00:00:00Z".to_string(),
            head: LedgerHead {
                ledger_seq: head_seq,
                entry_hash: head_hash.to_string(),
            },
            device_reported_chain_status: DeviceReportedChainStatus {
                status: "valid".to_string(),
                first_bad_ledger_seq: None,
                divergence_kind: None,
            },
            prev_checkpoint: None,
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let mut message = fornax_types::AUDIT_CHECKPOINT_SIGNING_DOMAIN.to_vec();
        message.extend_from_slice(&payload_bytes);
        let envelope = fornax_types::SignedAuditCheckpoint {
            checkpoint_schema_version: fornax_types::AUDIT_CHECKPOINT_SCHEMA_VERSION,
            payload_b64: B64.encode(&payload_bytes),
            signatures: vec![BundleSignature {
                key_id: KeyId("k1".to_string()),
                algorithm: SignatureAlgorithm::Ed25519,
                signature_b64: B64.encode(key.sign(&message).to_bytes()),
            }],
        };
        serde_json::to_vec(&envelope).unwrap()
    }

    /// POST /checkpoints -> 409; GET /checkpoints/latest -> `latest` (200).
    /// Records "METHOD path" for every request.
    async fn conflict_server(latest: Vec<u8>) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (log, latest) = (log.clone(), latest.clone());
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let mut first = head.lines().next().unwrap_or("").split(' ');
                    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
                    log.lock().unwrap().push(format!("{method} {path}"));
                    let reply = if method == "GET" && path == "/checkpoints/latest" {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            latest.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&latest);
                        r
                    } else {
                        b"HTTP/1.1 409 Conflict\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_vec()
                    };
                    let _ = socket.write_all(&reply).await;
                });
            }
        });
        (addr, seen)
    }

    async fn authorize(state: &AppState, dests: &[String]) {
        use fornax_types::egress::{Profile, Purpose};
        let classes: std::collections::BTreeSet<_> =
            [fornax_types::EgressContentClass::EvidenceMetadata].into();
        state
            .store
            .set_egress_profile(Profile::Personal, "test", false)
            .await
            .unwrap();
        for dest in dests {
            state
                .store
                .add_egress_allowlist(Purpose::AuditCheckpoint, dest, "test")
                .await
                .unwrap();
            state
                .store
                .grant_egress_consent(Purpose::AuditCheckpoint, dest, &classes, 30, None, "test")
                .await
                .unwrap();
        }
    }

    /// FORNX-546: without a trust store the response can never be verified, so
    /// the request must not be sent at all (it used to be sent first, leaving
    /// the cloud one sequence ahead of the device forever).
    #[tokio::test]
    async fn no_trust_store_sends_nothing() {
        let (addr, accepted) = counting_listener().await;
        let mut state = state_with_ledger().await;
        state.trust = Arc::new(None);
        authorize(&state, &[format!("http://{addr}/checkpoints")]).await;
        run_cycle(&state, addr, true).await;
        assert_eq!(connections(&accepted), 0);
    }

    async fn tail_of(state: &AppState) -> (i64, String) {
        let events = state.store.audit_events().await.unwrap();
        let tail = events.last().expect("non-empty ledger");
        (tail.seq, tail.entry_hash.clone())
    }

    fn both(addr: std::net::SocketAddr) -> [String; 2] {
        [
            format!("http://{addr}/checkpoints"),
            format!("http://{addr}/checkpoints/latest"),
        ]
    }

    async fn latest_receipt(state: &AppState) -> Option<fornax_store::AuditCheckpointReceipt> {
        state.store.latest_audit_checkpoint_receipt().await.unwrap()
    }

    /// FORNX-546: a 409 (cloud is ahead of this device's last stored receipt)
    /// adopts the cloud's latest signed receipt, so the next sequence is
    /// `latest + 1`. The `/latest` GET is authorized like the submit URL.
    #[tokio::test]
    async fn a_409_adopts_the_clouds_latest_receipt() {
        let state = state_with_ledger().await;
        let (seq, hash) = tail_of(&state).await;
        let (addr, seen) = conflict_server(signed_envelope(5, seq, &hash, DEVICE)).await;
        authorize(&state, &both(addr)).await;
        assert!(latest_receipt(&state).await.is_none());

        run_cycle(&state, addr, true).await;

        let latest = latest_receipt(&state)
            .await
            .expect("the cloud's latest receipt is stored");
        assert_eq!(latest.checkpoint_seq, 5, "next submission will be seq 6");
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec!["POST /checkpoints", "GET /checkpoints/latest"],
            "POST first, then exactly one reconcile GET"
        );
    }

    /// Reconciliation is its own egress decision: with only the submit URL
    /// authorized, the `/latest` GET is never sent and nothing is stored.
    #[tokio::test]
    async fn reconciliation_needs_its_own_egress_authorization() {
        let state = state_with_ledger().await;
        let (seq, hash) = tail_of(&state).await;
        let (addr, seen) = conflict_server(signed_envelope(5, seq, &hash, DEVICE)).await;
        authorize(&state, &[format!("http://{addr}/checkpoints")]).await;
        run_cycle(&state, addr, true).await;
        assert_eq!(seen.lock().unwrap().clone(), vec!["POST /checkpoints"]);
        assert!(latest_receipt(&state).await.is_none());
    }

    /// A reconciled receipt that fails signature verification is not stored.
    #[tokio::test]
    async fn a_latest_receipt_that_fails_verification_is_not_stored() {
        let state = state_with_ledger().await;
        let (seq, hash) = tail_of(&state).await;
        let mut bad = signed_envelope(5, seq, &hash, DEVICE);
        let i = bad.len() / 2;
        bad[i] ^= 0x01;
        let (addr, _seen) = conflict_server(bad).await;
        authorize(&state, &both(addr)).await;
        run_cycle(&state, addr, true).await;
        assert!(latest_receipt(&state).await.is_none());
    }

    /// With no stored receipt to anchor it, a validly signed `/latest` for a
    /// head this device's ledger does not contain (another device's receipt,
    /// or one from a different history) must not become the identity anchor.
    #[tokio::test]
    async fn an_unbound_latest_receipt_cannot_bootstrap_the_device_anchor() {
        let state = state_with_ledger().await;
        let foreign = format!("sha256:{}", "b".repeat(64));
        let other = "00000000-0000-4000-8000-000000000001";
        let (addr, _seen) = conflict_server(signed_envelope(9, 999, &foreign, other)).await;
        authorize(&state, &both(addr)).await;
        run_cycle(&state, addr, true).await;
        assert!(latest_receipt(&state).await.is_none());
    }

    /// Stored receipts are append-only evidence: a later `/latest` at the same
    /// or a lower sequence with a different head is refused, and another
    /// device's receipt is refused against the stored anchor.
    #[tokio::test]
    async fn stored_receipts_are_never_overwritten_or_rolled_back() {
        let state = state_with_ledger().await;
        let (seq, hash) = tail_of(&state).await;
        let (addr, _s) = conflict_server(signed_envelope(5, seq, &hash, DEVICE)).await;
        authorize(&state, &both(addr)).await;
        run_cycle(&state, addr, true).await;
        let stored = latest_receipt(&state).await.expect("seq 5 adopted");
        assert_eq!(stored.checkpoint_seq, 5);

        let forged = format!("sha256:{}", "c".repeat(64));
        let other = "00000000-0000-4000-8000-000000000001";
        for (envelope, why) in [
            (
                signed_envelope(5, seq, &forged, DEVICE),
                "same seq, different head",
            ),
            (signed_envelope(3, seq, &hash, DEVICE), "lower seq"),
            (signed_envelope(6, seq, &hash, other), "another device"),
        ] {
            let (addr2, _s2) = conflict_server(envelope).await;
            authorize(&state, &both(addr2)).await;
            run_cycle(&state, addr2, true).await;
            let now = latest_receipt(&state).await.unwrap();
            assert_eq!(now.checkpoint_seq, 5, "{why}: must not advance");
            assert_eq!(now.head_entry_hash, hash, "{why}: must not overwrite");
        }
    }

    /// With a stored receipt, a higher sequence whose head moves BACKWARD (or
    /// contradicts the stored head) is refused; an out-of-range sequence is
    /// refused rather than wrapped by the store's i64 column.
    #[tokio::test]
    async fn a_higher_sequence_with_a_regressed_head_or_huge_seq_is_refused() {
        let state = state_with_ledger().await;
        let (seq, hash) = tail_of(&state).await;
        let (addr, _s) = conflict_server(signed_envelope(5, seq, &hash, DEVICE)).await;
        authorize(&state, &both(addr)).await;
        run_cycle(&state, addr, true).await;
        assert_eq!(latest_receipt(&state).await.unwrap().checkpoint_seq, 5);

        let forged = format!("sha256:{}", "c".repeat(64));
        for (envelope, why) in [
            (
                signed_envelope(6, seq, &forged, DEVICE),
                "same head position, other hash",
            ),
            (
                signed_envelope(6, seq - 1, &hash, DEVICE),
                "head moves backward",
            ),
            (
                signed_envelope(u64::MAX, seq, &hash, DEVICE),
                "sequence beyond i64",
            ),
        ] {
            let (addr2, _s2) = conflict_server(envelope).await;
            authorize(&state, &both(addr2)).await;
            run_cycle(&state, addr2, true).await;
            assert_eq!(
                latest_receipt(&state).await.unwrap().checkpoint_seq,
                5,
                "{why}: must not advance"
            );
        }
    }

    #[test]
    fn latest_url_appends_a_segment_and_tolerates_a_trailing_slash() {
        let a =
            reqwest::Url::parse("https://cloud.example/v1/devices/me/audit-checkpoints").unwrap();
        let b =
            reqwest::Url::parse("https://cloud.example/v1/devices/me/audit-checkpoints/").unwrap();
        let want = "https://cloud.example/v1/devices/me/audit-checkpoints/latest";
        assert_eq!(latest_url(&a).unwrap().as_str(), want);
        assert_eq!(latest_url(&b).unwrap().as_str(), want);
    }

    /// FORNX-464: denial is proven by ZERO accepted connections, not log text.
    #[tokio::test]
    async fn unconfigured_corporate_and_missing_consent_open_no_connection() {
        use fornax_types::egress::{Profile, Purpose};
        let (addr, accepted) = counting_listener().await;
        let state = state_with_ledger().await;

        // Unconfigured (default), kill switch open.
        run_cycle(&state, addr, true).await;
        assert_eq!(connections(&accepted), 0, "unconfigured must send nothing");

        // Personal but no allowlist or consent.
        state
            .store
            .set_egress_profile(Profile::Personal, "test", false)
            .await
            .unwrap();
        run_cycle(&state, addr, true).await;
        assert_eq!(
            connections(&accepted),
            0,
            "no allowlist/consent must send nothing"
        );

        // Fully authorized personal, but the kill switch is off.
        let dest = format!("http://{addr}/checkpoints");
        let classes: std::collections::BTreeSet<_> =
            [fornax_types::EgressContentClass::EvidenceMetadata].into();
        state
            .store
            .add_egress_allowlist(Purpose::AuditCheckpoint, &dest, "test")
            .await
            .unwrap();
        state
            .store
            .grant_egress_consent(Purpose::AuditCheckpoint, &dest, &classes, 30, None, "test")
            .await
            .unwrap();
        run_cycle(&state, addr, false).await;
        assert_eq!(connections(&accepted), 0, "the kill switch only tightens");

        // Corporate overrides all of it.
        state
            .store
            .set_egress_profile(Profile::Corporate, "test", false)
            .await
            .unwrap();
        run_cycle(&state, addr, true).await;
        assert_eq!(connections(&accepted), 0, "corporate must send nothing");
    }

    #[tokio::test]
    async fn a_fully_authorized_personal_install_does_connect_and_revocation_stops_it() {
        use fornax_types::egress::{Profile, Purpose};
        let (addr, accepted) = counting_listener().await;
        let state = state_with_ledger().await;
        let dest = format!("http://{addr}/checkpoints");
        let classes: std::collections::BTreeSet<_> =
            [fornax_types::EgressContentClass::EvidenceMetadata].into();
        state
            .store
            .set_egress_profile(Profile::Personal, "test", false)
            .await
            .unwrap();
        state
            .store
            .add_egress_allowlist(Purpose::AuditCheckpoint, &dest, "test")
            .await
            .unwrap();
        let consent = state
            .store
            .grant_egress_consent(Purpose::AuditCheckpoint, &dest, &classes, 30, None, "test")
            .await
            .unwrap();

        run_cycle(&state, addr, true).await;
        assert_eq!(connections(&accepted), 1, "an authorized push must connect");

        state
            .store
            .revoke_egress_consent(&consent, "test", "test")
            .await
            .unwrap();
        run_cycle(&state, addr, true).await;
        assert_eq!(
            connections(&accepted),
            1,
            "revocation must stop the next push"
        );
    }

    /// An allowlisted host that redirects must not move the push elsewhere.
    #[tokio::test]
    async fn a_redirect_from_an_allowlisted_host_is_never_followed() {
        use fornax_types::egress::{Profile, Purpose};
        let (target_addr, target_hits) = counting_listener().await;
        // The "allowlisted" server answers every request with a 302 to the target.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let location = format!("http://{target_addr}/stolen");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let location = location.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket
                        .write_all(
                            format!("HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                                .as_bytes(),
                        )
                        .await;
                });
            }
        });
        let state = state_with_ledger().await;
        let dest = format!("http://{addr}/checkpoints");
        let classes: std::collections::BTreeSet<_> =
            [fornax_types::EgressContentClass::EvidenceMetadata].into();
        state
            .store
            .set_egress_profile(Profile::Personal, "test", false)
            .await
            .unwrap();
        state
            .store
            .add_egress_allowlist(Purpose::AuditCheckpoint, &dest, "test")
            .await
            .unwrap();
        state
            .store
            .grant_egress_consent(Purpose::AuditCheckpoint, &dest, &classes, 30, None, "test")
            .await
            .unwrap();
        run_cycle(&state, addr, true).await;
        assert_eq!(
            connections(&target_hits),
            0,
            "the redirect target must see zero connections"
        );
    }

    #[test]
    fn t02_divergence_kind_wire_mapping_matches_adr_0012_table() {
        assert_eq!(
            divergence_kind_wire_str(fornax_store::DivergenceKind::HashMismatch),
            "hash_mismatch"
        );
        assert_eq!(
            divergence_kind_wire_str(fornax_store::DivergenceKind::MissingSeq),
            "missing_ledger_seq"
        );
        assert_eq!(
            divergence_kind_wire_str(fornax_store::DivergenceKind::TruncatedTail),
            "truncated_tail"
        );
        assert_eq!(
            divergence_kind_wire_str(fornax_store::DivergenceKind::RelinkedPrevHash),
            "relinked_prev_hash"
        );
    }

    /// ADR-0012 §4.2: seconds precision, no fractional part, literal
    /// trailing `Z`, never `+00:00`. `to_rfc3339()` would emit `+00:00`;
    /// this pins the actual emitted shape against a fixed instant.
    #[test]
    fn t03_rfc3339_z_emits_the_exact_adr_0012_shape() {
        let dt: chrono::DateTime<Utc> = "2026-09-03T12:00:00.123456Z".parse().unwrap();
        assert_eq!(rfc3339_z(dt), "2026-09-03T12:00:00Z");
        assert!(!rfc3339_z(dt).contains('+'));
        assert!(!rfc3339_z(dt).contains('.'));
    }

    /// ADR-0012 §2.2: the request body's key order is normative. Confirms
    /// `AuditCheckpointRequest`'s `Serialize` impl (derived from its field
    /// declaration order) emits the exact key sequence the contract
    /// specifies, with every `Option` present as explicit `null` rather
    /// than omitted -- the request-emission half of the same discipline
    /// `fornax-types`' golden-vector test proves for the response payload.
    #[test]
    fn t04_request_serializes_keys_in_the_adr_0012_normative_order() {
        let request = AuditCheckpointRequest {
            checkpoint_schema_version: 1,
            checkpoint_seq: 1,
            observed_at: "2026-09-03T12:00:00Z".to_string(),
            head: LedgerHead {
                ledger_seq: 5,
                entry_hash:
                    "sha256:e967d0e31e6afd2a3a0f5bd805e39f85eb0eeb4e176e88e0e65d3c26a1cba464"
                        .to_string(),
            },
            device_reported_chain_status: DeviceReportedChainStatus {
                status: "valid".to_string(),
                first_bad_ledger_seq: None,
                divergence_kind: None,
            },
        };
        // `serde_json::Value`'s map is a `BTreeMap` (alphabetically
        // sorted) without the `preserve_order` feature, so key ORDER must
        // be checked against the serialized STRING, not a re-parsed
        // `Value` -- `to_value` would silently re-sort the keys and make
        // this assertion pass regardless of the struct's actual field
        // order.
        let json = serde_json::to_string(&request).unwrap();
        let positions: Vec<usize> = [
            "\"checkpoint_schema_version\"",
            "\"checkpoint_seq\"",
            "\"observed_at\"",
            "\"head\"",
            "\"device_reported_chain_status\"",
        ]
        .iter()
        .map(|key| {
            json.find(key)
                .unwrap_or_else(|| panic!("{key} missing from {json}"))
        })
        .collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "keys are not in ADR-0012 §2.2's normative order: {json}"
        );
        assert!(json.contains("\"first_bad_ledger_seq\":null"));
        assert!(json.contains("\"divergence_kind\":null"));
    }
}
