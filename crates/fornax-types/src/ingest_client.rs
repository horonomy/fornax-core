//! The one-shot hook's client side of the daemon's ingest socket (FORNX-509).
//!
//! Std only: a hook is a short-lived process that must never block an agent's
//! turn, so this module has no async runtime and no new dependency.
//!
//! What it adds over a bare `UnixStream::connect`:
//!
//! * **Bounded retry for a full listen backlog.** When more hook processes
//!   connect at the same instant than the OS listen backlog allows (128 on the
//!   measured macOS host), `connect` fails with `ECONNREFUSED`/`EAGAIN` while
//!   the daemon is healthy. Those errors are retried, with jittered backoff, for
//!   at most [`RETRY_BUDGET`].
//! * **No retry when there is no daemon.** `ECONNREFUSED` also means "stale
//!   socket, nothing listening". The daemon writes `fornaxd.pid` while it runs
//!   and removes it on a clean stop, so a retry happens only when that file is
//!   present. `ENOENT` (no socket file) and every other error return at once.
//! * **A hard wall-clock cap** over connect, retries and the write
//!   ([`TOTAL_DEADLINE`]). A write to a daemon that stopped reading would
//!   otherwise block without limit once the payload exceeds the socket buffer.
//! * **A drop trace.** An event that is lost after the daemon was known to be
//!   running is recorded as one JSON line (no payload) in
//!   `$FORNAX_HOME/ingest-drops.jsonl`, so the loss is visible to
//!   `fornax doctor` instead of silent.
//!
//! The client never spools or replays payloads: a copy outside the daemon would
//! bypass its redaction.
//!
//! Known limits: a send cut off by the deadline after a partial write leaves a final line without a
//! newline; the daemon quarantines that fragment as a parse error in its own store (not lost, not
//! replayed, not a duplicate). Also: a daemon that runs but cannot be reached for a reason other than a full backlog
//! (for example the socket was unlinked, or a permission error) leaves no drop trace, and a recycled
//! pid can make a stale `fornaxd.pid` read as alive (bounded by the retry budget).

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Retry only while this much time has been spent connecting.
pub const RETRY_BUDGET: Duration = Duration::from_millis(200);
/// Backoff before retry 1..=5, before jitter.
const BASE_DELAYS_MS: [u64; 5] = [5, 10, 20, 40, 80];
/// Wall-clock cap over connect, retries and the whole write.
pub const TOTAL_DEADLINE: Duration = Duration::from_millis(2000);
/// The drop trace stops growing at this size.
pub const DROP_FILE_CAP_BYTES: u64 = 64 * 1024;

const DROP_FILE: &str = "ingest-drops.jsonl";
const PID_FILE: &str = "fornaxd.pid";

/// `$FORNAX_HOME`, else `$HOME/.fornax`.
pub fn fornax_home() -> PathBuf {
    std::env::var("FORNAX_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".fornax")
        })
}

pub fn sock_path(home: &Path) -> PathBuf {
    home.join("fornax.sock")
}

pub fn drop_file_path(home: &Path) -> PathBuf {
    home.join(DROP_FILE)
}

/// Is the daemon that wrote `fornaxd.pid` still running? A crash or SIGKILL leaves both the pid
/// file and the socket behind, and a stale socket also answers `ECONNREFUSED`: without this check
/// every hook would sleep through all the retries and record a false drop until the daemon is
/// restarted. Only called on the refused-connect path. It is a `kill(pid, 0)` system call through
/// `rustix` (no subprocess: the workspace forbids spawning in production code). `ESRCH` is the only
/// answer that means "gone"; `EPERM` means the process exists under another user, and anything
/// else is treated as alive, the bounded retry being the cheaper mistake. A recycled pid reads as
/// alive; the retry budget still bounds that.
fn daemon_pid_alive(home: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(home.join(PID_FILE)) else {
        return false;
    };
    let Some(pid) = text
        .trim()
        .parse::<u32>()
        .ok()
        .and_then(|n| i32::try_from(n).ok())
        .and_then(rustix::process::Pid::from_raw)
    else {
        // not a number, zero, or too large to be a pid
        return false;
    };
    !matches!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    )
}

/// Connect with a hard time limit. A blocking `connect` to an AF_UNIX listener whose accept queue
/// is full sleeps in the kernel until the peer accepts (Linux), so the deadline must not depend
/// on it returning: the connect runs on a helper thread and is abandoned when time runs out (the
/// hook process exits right after, which ends the thread).
pub fn connect_bounded(path: &Path, limit: Duration) -> io::Result<UnixStream> {
    let (tx, rx) = std::sync::mpsc::channel();
    let path = path.to_path_buf();
    // `thread::spawn` panics when the OS cannot start a thread, which is exactly what happens when
    // many hooks start at once under resource pressure; a hook must never panic, so that case is
    // reported like any other connect failure.
    std::thread::Builder::new().spawn(move || {
        let _ = tx.send(UnixStream::connect(path));
    })?;
    match rx.recv_timeout(limit) {
        Ok(result) => result,
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
    }
}

/// Backoff before each retry: the base delays with +/-25% jitter from `seed`.
/// Pure, so the schedule can be tested.
pub fn retry_delays(seed: u64) -> [Duration; 5] {
    let mut out = [Duration::ZERO; 5];
    let mut state = seed | 1;
    for (slot, base) in out.iter_mut().zip(BASE_DELAYS_MS) {
        // xorshift: a tiny deterministic jitter source, no dependency.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let quarter = base as f64 / 4.0;
        let jitter = (state % 1000) as f64 / 1000.0 * 2.0 * quarter - quarter;
        *slot = Duration::from_micros(((base as f64 + jitter) * 1000.0) as u64);
    }
    out
}

fn jitter_seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_nanos()))
        .unwrap_or(1);
    nanos ^ (u64::from(std::process::id()) << 32)
}

/// Connect errors that mean "the listener is full right now".
fn is_backlog_refusal(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendResult {
    /// Every byte was written to the daemon's socket.
    Delivered,
    /// No daemon to talk to (no socket, no pid file, or an unrelated error):
    /// nothing was lost that a running daemon had accepted a chance to take.
    NoDaemon,
    /// The daemon was running but kept refusing connections for the whole retry budget.
    DroppedRefused,
    /// Connected, but the payload could not be written before the deadline.
    DroppedWriteTimeout,
    /// Connected, but the write failed.
    DroppedWriteError,
}

impl SendResult {
    fn drop_reason(self) -> Option<&'static str> {
        match self {
            SendResult::DroppedRefused => Some("refused_after_retry"),
            SendResult::DroppedWriteTimeout => Some("write_timeout"),
            SendResult::DroppedWriteError => Some("write_error"),
            SendResult::Delivered | SendResult::NoDaemon => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SendOutcome {
    pub result: SendResult,
    /// Connect attempts made (1 = no retry).
    pub attempts: u32,
    pub elapsed: Duration,
}

/// Send `lines` (each one newline-terminated JSON message, concatenated) to
/// the daemon in `home`, using `connect` to open the socket. Best effort: it
/// returns an outcome, never an error, and never takes longer than
/// [`TOTAL_DEADLINE`] plus one OS call.
pub fn send_with<C>(home: &Path, payload: &[u8], mut connect: C, delays: &[Duration]) -> SendOutcome
where
    C: FnMut(&Path) -> io::Result<UnixStream>,
{
    let start = Instant::now();
    let sock = sock_path(home);
    let mut attempts = 0u32;
    let mut stream = loop {
        attempts += 1;
        match connect(&sock) {
            Ok(s) => break s,
            Err(e) => {
                let retryable = is_backlog_refusal(&e) && daemon_pid_alive(home);
                let next = delays.get(attempts as usize - 1).copied();
                match next {
                    Some(delay) if retryable && start.elapsed() + delay <= RETRY_BUDGET => {
                        std::thread::sleep(delay);
                    }
                    _ => {
                        let result = if retryable {
                            SendResult::DroppedRefused
                        } else {
                            SendResult::NoDaemon
                        };
                        return SendOutcome {
                            result,
                            attempts,
                            elapsed: start.elapsed(),
                        };
                    }
                }
            }
        }
    };

    // `set_write_timeout` bounds ONE write call, and a stalled peer that reads a little can make
    // `write_all` call write again and again, each getting a fresh timeout. So write by hand and
    // give every call only what is left of the overall deadline.
    let mut written = 0usize;
    let result = loop {
        if written == payload.len() {
            break SendResult::Delivered;
        }
        let remaining = TOTAL_DEADLINE.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break SendResult::DroppedWriteTimeout;
        }
        let _ = stream.set_write_timeout(Some(remaining));
        match stream.write(&payload[written..]) {
            Ok(0) => break SendResult::DroppedWriteError,
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break SendResult::DroppedWriteTimeout;
            }
            Err(_) => break SendResult::DroppedWriteError,
        }
    };
    SendOutcome {
        result,
        attempts,
        elapsed: start.elapsed(),
    }
}

/// The hook entry point: send, and leave a drop trace if an event was lost
/// while the daemon was running.
pub fn send_lines(hook: &str, lines: &[String]) -> SendOutcome {
    let home = fornax_home();
    let mut payload = Vec::new();
    for line in lines {
        payload.extend_from_slice(line.as_bytes());
        if !line.ends_with('\n') {
            payload.push(b'\n');
        }
    }
    let started = Instant::now();
    let outcome = send_with(
        &home,
        &payload,
        |p| connect_bounded(p, TOTAL_DEADLINE.saturating_sub(started.elapsed())),
        &retry_delays(jitter_seed()),
    );
    if let Some(reason) = outcome.result.drop_reason() {
        record_drop(&home, hook, reason, &outcome, lines.len());
    }
    outcome
}

/// Append one drop line. Never creates directories, never grows the file past
/// [`DROP_FILE_CAP_BYTES`], ignores every I/O error: a hook must not fail
/// because it could not report that it failed.
pub fn record_drop(home: &Path, hook: &str, reason: &str, outcome: &SendOutcome, messages: usize) {
    let path = drop_file_path(home);
    if std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) >= DROP_FILE_CAP_BYTES {
        return;
    }
    let line = serde_json::json!({
        "ts": chrono::Utc::now().to_rfc3339(),
        "hook": hook,
        "reason": reason,
        "attempts": outcome.attempts,
        "elapsed_ms": outcome.elapsed.as_millis() as u64,
        "messages": messages,
    });
    let mut bytes = line.to_string().into_bytes();
    bytes.push(b'\n');
    use std::os::unix::fs::OpenOptionsExt;
    // NOFOLLOW: never append through a symlink planted at the trace path; NONBLOCK: a FIFO there
    // must not hold the hook at open().
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(flags)
        .open(&path)
    {
        // One write call: an O_APPEND write of this size is not interleaved.
        let _ = f.write_all(&bytes);
    }
}

/// What `fornax doctor` shows about drops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropSummary {
    pub count: usize,
    pub last_ts: String,
    pub last_reason: String,
    /// The trace file reached its size cap, so older or later drops may be missing.
    pub capped: bool,
}

/// Summarise the drop trace, or `None` when there is none. Bounded read.
pub fn summarize_drops(home: &Path) -> Option<DropSummary> {
    use std::io::Read;
    let path = drop_file_path(home);
    // Same open flags as the writer: never follow a symlink planted at the trace path, and never
    // block on a FIFO there (`fornax doctor` would otherwise hang); only a regular file counts.
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(&path)
            .ok()?
    };
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    let mut text = String::new();
    file.take(DROP_FILE_CAP_BYTES + 4096)
        .read_to_string(&mut text)
        .ok()?;
    let mut count = 0usize;
    let mut last: Option<(String, String)> = None;
    for line in text.lines() {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            count += 1;
            last = Some((
                v["ts"].as_str().unwrap_or("").to_string(),
                v["reason"].as_str().unwrap_or("").to_string(),
            ));
        }
    }
    let (last_ts, last_reason) = last?;
    Some(DropSummary {
        count,
        last_ts,
        last_reason,
        capped: len >= DROP_FILE_CAP_BYTES,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn temp_home(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("fx-ic-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn refused() -> io::Result<UnixStream> {
        Err(io::Error::from(io::ErrorKind::ConnectionRefused))
    }

    fn fast_delays() -> [Duration; 5] {
        [Duration::from_millis(1); 5]
    }

    #[test]
    fn the_retry_schedule_is_bounded_and_jittered_within_25_percent() {
        for seed in [1u64, 7, 12345, u64::MAX] {
            let d = retry_delays(seed);
            for (got, base) in d.iter().zip(BASE_DELAYS_MS) {
                let ms = got.as_secs_f64() * 1000.0;
                assert!(
                    ms >= base as f64 * 0.75 - 0.01 && ms <= base as f64 * 1.25 + 0.01,
                    "{ms} vs {base}"
                );
            }
            let total: Duration = d.iter().sum();
            assert!(
                total <= RETRY_BUDGET, // 155 ms base + at most 25% jitter
                "schedule total {total:?}"
            );
        }
    }

    #[test]
    fn no_socket_file_means_one_attempt_and_no_trace() {
        let home = temp_home("enoent");
        std::fs::write(home.join(PID_FILE), std::process::id().to_string()).unwrap();
        let mut calls = 0;
        let out = send_with(
            &home,
            b"x\n",
            |_| {
                calls += 1;
                Err(io::Error::from(io::ErrorKind::NotFound))
            },
            &fast_delays(),
        );
        assert_eq!((out.result, calls), (SendResult::NoDaemon, 1));
    }

    #[test]
    fn refused_without_a_pid_file_is_not_retried() {
        let home = temp_home("nopid");
        let mut calls = 0;
        let out = send_with(
            &home,
            b"x\n",
            |_| {
                calls += 1;
                refused()
            },
            &fast_delays(),
        );
        assert_eq!((out.result, calls), (SendResult::NoDaemon, 1));
    }

    #[test]
    fn refused_with_a_pid_file_is_retried_then_dropped_within_budget() {
        let home = temp_home("retry");
        std::fs::write(home.join(PID_FILE), std::process::id().to_string()).unwrap();
        let mut calls = 0;
        // Fixed 1 ms delays: the call count must not depend on how long a loaded machine oversleeps.
        let out = send_with(
            &home,
            b"x\n",
            |_| {
                calls += 1;
                refused()
            },
            &fast_delays(),
        );
        assert_eq!(out.result, SendResult::DroppedRefused);
        assert_eq!(calls, 6, "one attempt plus five retries");
        assert!(out.elapsed <= RETRY_BUDGET, "{:?}", out.elapsed);
    }

    #[test]
    fn a_stale_pid_file_is_not_retried_and_leaves_no_false_drop() {
        let home = temp_home("stalepid");
        // A pid far above any real pid_max (macOS 99998, Linux at most 4194304): certainly gone.
        std::fs::write(home.join(PID_FILE), "2000000000").unwrap();
        let mut calls = 0;
        let out = send_with(
            &home,
            b"x\n",
            |_| {
                calls += 1;
                refused()
            },
            &retry_delays(5),
        );
        assert_eq!((out.result, calls), (SendResult::NoDaemon, 1));
        assert!(out.result.drop_reason().is_none());
    }

    #[test]
    fn a_symlink_or_fifo_at_the_trace_path_is_not_read() {
        use std::os::unix::fs::symlink;
        let home = temp_home("sumlink");
        let real = home.join("real.jsonl");
        std::fs::write(
            &real,
            "{\"ts\":\"2026-12-16T00:00:00Z\",\"reason\":\"refused_after_retry\"}\n",
        )
        .unwrap();
        let trace = drop_file_path(&home);
        symlink(&real, &trace).unwrap();
        assert!(
            summarize_drops(&home).is_none(),
            "symlink must not be followed"
        );
        std::fs::remove_file(&trace).unwrap();
        std::fs::copy(&real, &trace).unwrap();
        assert_eq!(summarize_drops(&home).unwrap().count, 1);
    }

    #[test]
    fn a_live_pid_reads_as_alive_and_pid_zero_or_overflow_do_not() {
        let home = temp_home("pidkinds");
        std::fs::write(home.join(PID_FILE), std::process::id().to_string()).unwrap();
        assert!(daemon_pid_alive(&home));
        for bogus in ["0", "4294967295", "-1", "", "12abc"] {
            std::fs::write(home.join(PID_FILE), bogus).unwrap();
            assert!(!daemon_pid_alive(&home), "{bogus:?}");
        }
    }

    #[test]
    fn a_pid_file_that_is_not_a_number_is_not_a_running_daemon() {
        let home = temp_home("badpid");
        std::fs::write(home.join(PID_FILE), "not-a-pid").unwrap();
        let out = send_with(&home, b"x\n", |_| refused(), &fast_delays());
        assert_eq!(out.result, SendResult::NoDaemon);
    }

    #[test]
    fn a_bounded_connect_reaches_a_listener_and_reports_a_missing_socket() {
        let home = temp_home("bounded");
        let sock = sock_path(&home);
        let err = connect_bounded(&sock, Duration::from_secs(2)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let _listener = UnixListener::bind(&sock).unwrap();
        assert!(connect_bounded(&sock, Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn success_on_a_later_attempt_stops_retrying_and_delivers() {
        let home = temp_home("later");
        std::fs::write(home.join(PID_FILE), std::process::id().to_string()).unwrap();
        let listener = UnixListener::bind(sock_path(&home)).unwrap();
        let mut calls = 0;
        let sock = sock_path(&home);
        let out = send_with(
            &home,
            b"hello\n",
            |_| {
                calls += 1;
                if calls < 3 {
                    refused()
                } else {
                    UnixStream::connect(&sock)
                }
            },
            &fast_delays(),
        );
        assert_eq!((out.result, out.attempts), (SendResult::Delivered, 3));
        let (mut conn, _) = listener.accept().unwrap();
        let mut got = String::new();
        std::io::Read::read_to_string(&mut conn, &mut got).unwrap();
        assert_eq!(got, "hello\n");
    }

    #[test]
    fn a_daemon_that_never_reads_cannot_hold_the_hook_past_the_deadline() {
        let home = temp_home("stuck");
        let listener = UnixListener::bind(sock_path(&home)).unwrap(); // never accepts, never reads
        let sock = sock_path(&home);
        let payload = vec![b'a'; 4 * 1024 * 1024]; // far past the socket buffer
        let started = Instant::now();
        let out = send_with(
            &home,
            &payload,
            |_| UnixStream::connect(&sock),
            &fast_delays(),
        );
        assert_eq!(out.result, SendResult::DroppedWriteTimeout);
        assert!(
            // Generous margin: this guards against an unbounded hang, not against scheduler jitter.
            started.elapsed() < TOTAL_DEADLINE + Duration::from_millis(2000),
            "{:?}",
            started.elapsed()
        );
        drop(listener);
    }

    #[test]
    fn drop_trace_is_appended_capped_and_summarised() {
        let home = temp_home("trace");
        let outcome = SendOutcome {
            result: SendResult::DroppedRefused,
            attempts: 6,
            elapsed: Duration::from_millis(150),
        };
        assert_eq!(summarize_drops(&home), None);
        record_drop(
            &home,
            "fornax-hook-claude",
            "refused_after_retry",
            &outcome,
            1,
        );
        record_drop(&home, "fornax-hook-claude", "write_timeout", &outcome, 2);
        let s = summarize_drops(&home).expect("summary");
        assert_eq!(
            (s.count, s.last_reason.as_str(), s.capped),
            (2, "write_timeout", false)
        );
        // never grows past the cap
        std::fs::write(
            drop_file_path(&home),
            vec![b'x'; DROP_FILE_CAP_BYTES as usize],
        )
        .unwrap();
        let before = std::fs::metadata(drop_file_path(&home)).unwrap().len();
        record_drop(&home, "h", "write_error", &outcome, 1);
        assert_eq!(
            std::fs::metadata(drop_file_path(&home)).unwrap().len(),
            before
        );
    }

    #[test]
    fn a_missing_home_directory_is_never_created_by_the_trace() {
        let home = std::env::temp_dir().join(format!("fx-ic-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let outcome = SendOutcome {
            result: SendResult::DroppedRefused,
            attempts: 6,
            elapsed: Duration::ZERO,
        };
        record_drop(&home, "h", "refused_after_retry", &outcome, 1);
        assert!(!home.exists());
    }
}
