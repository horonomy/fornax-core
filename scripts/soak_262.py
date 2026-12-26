#!/usr/bin/env python3
"""FORNX-262 isolated soak harness (python3 stdlib only).

Starts a `fornax-daemon` binary you name, in a throwaway `$FORNAX_HOME` under a
fresh temp dir (never your real `~/.fornax`), drives synthetic events through the
`fornax-load-harness` binary in short chunks for `--duration-s`, samples the
daemon's RSS, open FDs, threads and WAL/db size every `--sample-interval-s`,
reconciles every submitted event id against the store (zero loss), evaluates
explicit thresholds and writes `soak-report.json` + `soak-report.md`.

DURATION IS A PARAMETER, NOT A SPEC. This harness defines no "required soak".
What duration, rate and thresholds FORNX-262 requires is an OPEN FOUNDER
DECISION. A report from this tool is LOCAL-EQUIVALENT synthetic evidence for the
parameters it records; it never proves a criterion by itself.

Exit codes: 0 all evaluated thresholds pass; 1 threshold breach (or a
threshold that could not be evaluated); 2 usage error; 3 run error (daemon did
not start, load harness failed).

It only ever signals the daemon and load-harness pids it started and removes
only the temp dir it created, also on SIGINT/SIGTERM.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import shutil
import signal
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXIT_PASS, EXIT_BREACH, EXIT_USAGE, EXIT_RUN_ERROR = 0, 1, 2, 3
LOAD_HARNESS_INTEGRITY_EXIT = 3  # fornax-load-harness: lost/duplicate/unreconciled events
SANDBOX_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


class UsageError(Exception):
    pass


class RunError(Exception):
    pass


# --------------------------------------------------------------------- args

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="FORNX-262 isolated soak harness. Duration is a parameter; the "
        "required soak spec is an open founder decision. Local-equivalent synthetic evidence only.")
    p.add_argument("--daemon", required=True, type=Path, help="path to the fornax-daemon binary")
    p.add_argument("--load-harness", required=True, type=Path,
                   help="path to the fornax-load-harness binary (the event driver)")
    p.add_argument("--duration-s", required=True, type=float, help="seconds to drive load")
    p.add_argument("--out-dir", required=True, type=Path, help="where the JSON and Markdown reports go")
    p.add_argument("--sample-interval-s", type=float, default=5.0)
    p.add_argument("--chunk-events", type=int, default=200,
                   help="events per load-harness invocation (steady profile, one event at a time)")
    p.add_argument("--rate-eps", type=float, default=0.0,
                   help="cap on events/second (0 = closed loop, as fast as the daemon commits)")
    p.add_argument("--client", choices=("plain", "retry"), default="plain")
    p.add_argument("--commit-timeout-ms", type=int, default=2000)
    p.add_argument("--grace-ms", type=int, default=3000)
    p.add_argument("--git-rev", default=None, help="commit under test (default: git HEAD of this checkout)")
    p.add_argument("--label", default="", help="free-text label recorded in the report")
    g = p.add_argument_group("thresholds (omitted = not enforced, recorded as not_set; zero loss is always enforced)")
    g.add_argument("--max-rss-growth-pct", type=float, default=None)
    g.add_argument("--max-fd-growth", type=int, default=None)
    g.add_argument("--max-thread-growth", type=int, default=None)
    g.add_argument("--max-p99-ms", type=float, default=None)
    g.add_argument("--min-samples", type=int, default=5,
                   help="fewer samples than this makes growth thresholds NOT_EVALUATED (counted as breach)")
    return p


FLOAT_OPTIONS = ("duration_s", "sample_interval_s", "rate_eps", "max_rss_growth_pct", "max_p99_ms")


def validate_args(a: argparse.Namespace) -> None:
    for name, path in (("--daemon", a.daemon), ("--load-harness", a.load_harness)):
        if not (path.is_file() and os.access(path, os.X_OK)):
            raise UsageError(f"{name} {path} is not an executable file")
    # inf and nan pass every ordering check below (inf > 0, nan < 0 is False), so reject them first:
    # an infinite duration is an unbounded run and nan/inf thresholds produce non-standard report JSON.
    for name in FLOAT_OPTIONS:
        v = getattr(a, name)
        if v is not None and not math.isfinite(v):
            raise UsageError(f"--{name.replace('_', '-')} must be a finite number")
    if not a.duration_s > 0:
        raise UsageError("--duration-s must be > 0")
    if not a.sample_interval_s > 0:
        raise UsageError("--sample-interval-s must be > 0")
    if a.sample_interval_s > a.duration_s:
        raise UsageError("--sample-interval-s must not exceed --duration-s")
    if a.chunk_events < 1:
        raise UsageError("--chunk-events must be >= 1")
    if a.rate_eps < 0:
        raise UsageError("--rate-eps must be >= 0")
    if a.min_samples < 2:
        raise UsageError("--min-samples must be >= 2")
    for name in ("max_rss_growth_pct", "max_fd_growth", "max_thread_growth", "max_p99_ms"):
        v = getattr(a, name)
        if v is not None and v < 0:
            raise UsageError(f"--{name.replace('_', '-')} must be >= 0")


# ----------------------------------------------------- pure evaluation logic

def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round(q / 100.0 * (len(s) - 1)))))
    return s[k]


def _edge_medians(values: list[float]) -> tuple[float, float]:
    n = max(1, len(values) // 5)
    return statistics.median(values[:n]), statistics.median(values[-n:])


def growth(samples: list[dict], key: str) -> dict | None:
    """Baseline = median of first fifth of samples, final = median of last fifth.
    The first sample is dropped as warm-up when there are enough samples."""
    vals = [s[key] for s in samples if s.get(key) is not None]
    if len(vals) >= 6:
        vals = vals[1:]
    if len(vals) < 2:
        return None
    base, final = _edge_medians(vals)
    return {"baseline": base, "final": final, "abs": final - base,
            "pct": ((final - base) / base * 100.0) if base else None, "max": max(vals)}


def evaluate_thresholds(samples: list[dict], loss: dict, p99_ms: float | None,
                        thr: dict, min_samples: int, totals: dict | None = None, *,
                        late_unmeasured: int = 0) -> list[dict]:
    """Each result: name, status in PASS/FAIL/NOT_EVALUATED/not_set, observed, limit.

    When `totals` is given, a run that delivered no event measured nothing: zero loss over zero events is
    vacuous, so `events_delivered` is NOT_EVALUATED (a breach exit), never a measured pass.

    `late_unmeasured` counts durable events that missed the budget but carry no latency (found only at
    reconciliation). They are not loss, but the tail is then incomplete: a measured p99 within the limit cannot
    be reported PASS, while a measured p99 already over the limit stays a FAIL."""
    if totals is not None and not isinstance(totals, dict):
        # An int here is almost certainly a late-event count that belongs in `late_unmeasured=`.
        raise TypeError("totals must be a dict or None; pass late_unmeasured by keyword")
    out: list[dict] = []
    lost = loss.get("lost", 0) + loss.get("missing_in_store", 0) + loss.get("unresolved_misses", 0)
    out.append({"name": "zero_loss", "status": "PASS" if lost == 0 else "FAIL",
                "observed": lost, "limit": 0})
    if totals is not None:
        delivered = totals.get("committed", 0)
        out.append({"name": "events_delivered", "status": "PASS" if delivered > 0 else "NOT_EVALUATED",
                    "observed": delivered, "limit": "> 0"})

    def growth_check(name: str, key: str, limit, field: str) -> None:
        if limit is None:
            out.append({"name": name, "status": "not_set", "observed": None, "limit": None})
            return
        # The minimum counts usable observations of THIS metric: sample_pid can return None for one metric while
        # the others succeed, and growth() drops those, so len(samples) alone overstates the evidence.
        usable = sum(1 for smp in samples if smp.get(key) is not None)
        g = growth(samples, key) if usable >= min_samples else None
        if g is None or g[field] is None:
            out.append({"name": name, "status": "NOT_EVALUATED", "observed": None, "limit": limit})
            return
        out.append({"name": name, "status": "PASS" if g[field] <= limit else "FAIL",
                    "observed": g[field], "limit": limit})

    growth_check("rss_growth_pct", "rss_kb", thr.get("max_rss_growth_pct"), "pct")
    growth_check("fd_growth", "fds", thr.get("max_fd_growth"), "abs")
    growth_check("thread_growth", "threads", thr.get("max_thread_growth"), "abs")
    lim = thr.get("max_p99_ms")
    if lim is None:
        out.append({"name": "p99_ms", "status": "not_set", "observed": p99_ms, "limit": None})
    elif p99_ms is None:
        out.append({"name": "p99_ms", "status": "NOT_EVALUATED", "observed": None, "limit": lim})
    elif not p99_ms <= lim:
        # `not <=` (not `>`): an unordered value (nan observation or limit) fails closed, as it always did.
        out.append({"name": "p99_ms", "status": "FAIL", "observed": p99_ms, "limit": lim})
    elif late_unmeasured > 0:
        out.append({"name": "p99_ms", "status": "NOT_EVALUATED", "observed": p99_ms, "limit": lim,
                    "late_unmeasured": late_unmeasured})
    else:
        out.append({"name": "p99_ms", "status": "PASS", "observed": p99_ms, "limit": lim})
    return out


def exit_code_for(results: list[dict]) -> int:
    return EXIT_PASS if all(r["status"] in ("PASS", "not_set") for r in results) else EXIT_BREACH


def _label_lines(rep: dict) -> list[str]:
    g = rep["git"]
    if g.get("rev_source") != "supplied":
        return []
    return [f"- **Commit label is supplied (--git-rev) and NOT verified against the checkout.** Checkout HEAD at "
            f"start: `{g.get('observed_head') or 'unknown'}`"]


def _identity_line(rep: dict) -> str:
    chk = rep.get("identity_check")
    if chk is None:
        return "not recorded"
    parts = [f"changed: {', '.join(chk['changed'])}" if chk["changed"] else "no change observed"]
    if chk["unknown"]:
        parts.append(f"unknown: {', '.join(chk['unknown'])}")
    return "; ".join(parts) + " (observed at start and end only, not continuously)"


def render_markdown(rep: dict) -> str:
    L = ["# FORNX-262 soak harness report", "",
         "**LOCAL-EQUIVALENT synthetic run. The duration is a parameter, not the required soak "
         "(the required spec is an open founder decision). Not hosted CI, not QA, not a criterion pass.**", "",
         f"- Verdict: **{rep['verdict']}**",
         f"- Label: {rep['label'] or '-'}",
         f"- Commit: `{rep['git']['rev']}` (source={rep['git'].get('rev_source', '?')}, "
         f"dirty={'unknown' if rep['git']['dirty'] is None else rep['git']['dirty']})",
         *_label_lines(rep),
         f"- Daemon sha256: `{rep['binaries']['daemon_sha256']}`",
         f"- Load harness sha256: `{rep['binaries']['load_harness_sha256']}`",
         f"- Identity at end of run: {_identity_line(rep)}",
         f"- Host: {rep['host']}", f"- Started: {rep['started_utc']}",
         f"- Parameters: `{json.dumps(rep['parameters'], sort_keys=True)}`",
         f"- Actual load duration: {rep['actual_duration_s']:.1f} s", "",
         "## Totals", ""]
    t = rep["totals"]
    for k in ("submitted", "committed", "lost", "submit_errors", "missing_in_store", "throughput_eps",
              "p50_ms", "p99_ms", "max_ms"):
        L.append(f"- {k}: {t.get(k)}")
    L += ["", "## Thresholds", "", "| check | status | observed | limit |", "|---|---|---|---|"]
    for r in rep["thresholds"]:
        L.append(f"| {r['name']} | {r['status']} | {r['observed']} | {r['limit']} |")
    L += ["", "## Per-interval samples", "",
          "| t (s) | rss_kb | fds | threads | wal_B | db_B | accepted | delivered | eps | p50 ms | p99 ms |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in rep["samples"]:
        L.append("| " + " | ".join(str(s.get(k)) for k in (
            "t_s", "rss_kb", "fds", "threads", "wal_bytes", "db_bytes",
            "interval_accepted", "interval_delivered", "interval_eps", "interval_p50_ms", "interval_p99_ms")) + " |")
    if rep.get("notes"):
        L += ["", "## Notes", ""] + [f"- {n}" for n in rep["notes"]]
    return "\n".join(L) + "\n"


# ------------------------------------------------------------ process probes

def sample_pid(pid: int) -> dict:
    """RSS/FDs/threads for exactly one pid. Linux via /proc, macOS via ps/lsof."""
    s: dict = {"rss_kb": None, "fds": None, "threads": None}
    proc = Path(f"/proc/{pid}")
    if proc.is_dir():
        try:
            for line in (proc / "status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    s["rss_kb"] = int(line.split()[1])
                elif line.startswith("Threads:"):
                    s["threads"] = int(line.split()[1])
            s["fds"] = len(os.listdir(proc / "fd"))
        except OSError:
            pass
        return s
    try:
        r = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=10)
        if r.stdout.strip():
            s["rss_kb"] = int(r.stdout.strip())
        r = subprocess.run(["ps", "-M", "-p", str(pid)], capture_output=True, text=True, timeout=10)
        lines = [x for x in r.stdout.splitlines() if x.strip()]
        if len(lines) > 1:
            s["threads"] = len(lines) - 1
        r = subprocess.run(["lsof", "-p", str(pid), "-F", "f"], capture_output=True, text=True, timeout=20)
        fds = [x for x in r.stdout.splitlines() if x.startswith("f") and x[1:].isdigit()]
        if fds:
            s["fds"] = len(fds)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return s


def file_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def git_info(rev: str | None) -> dict:
    """The checkout's commit and tracked-file state. `dirty` is None (unknown) when `git status` could not be run:
    a failed status is not evidence of a clean tree. `rev_source` says whether `rev` came from --git-rev (a label
    that is not checked against the checkout) or from the checkout's HEAD. `observed_head` is always what the
    checkout's HEAD read gave (None when it could not be read), also when a label was supplied."""
    def run(*a: str) -> str | None:
        try:
            r = subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return None
        return r.stdout.strip() if r.returncode == 0 else None
    head = run("rev-parse", "HEAD")
    status = run("status", "--porcelain", "--untracked-files=no")
    return {"rev": rev or head or "unknown", "observed_head": head,
            "rev_source": "supplied" if rev else ("git" if head else "unknown"),
            "dirty": None if status is None else bool(status)}


def observe_identity(a: argparse.Namespace) -> dict:
    """One observation of the inputs under test. A hash that cannot be read is None (unknown), not an error."""
    def digest(path: Path) -> str | None:
        try:
            return sha256_file(path)
        except OSError:
            return None
    return {"git": git_info(a.git_rev),
            "binaries": {"daemon_sha256": digest(a.daemon), "load_harness_sha256": digest(a.load_harness)}}


def compare_identity(start: dict, end: dict) -> dict:
    """Compare the two observations (taken before and after the run; nothing in between, so this is NOT a claim of
    continuous identity). `changed` lists fields known to differ; `unknown` lists fields where either observation
    is unknown, so no conclusion is drawn. No acceptance policy: the caller decides what a change means."""
    pairs = {"git.observed_head": (start["git"]["observed_head"], end["git"]["observed_head"]),
             "git.dirty": (start["git"]["dirty"], end["git"]["dirty"]),
             "daemon_sha256": (start["binaries"]["daemon_sha256"], end["binaries"]["daemon_sha256"]),
             "load_harness_sha256": (start["binaries"]["load_harness_sha256"], end["binaries"]["load_harness_sha256"])}
    unknown = [k for k, (x, y) in pairs.items() if x is None or y is None]
    changed = [k for k, (x, y) in pairs.items() if k not in unknown and x != y]
    return {"observed": "start_and_end_only", "changed": changed, "unknown": unknown}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# -------------------------------------------------------------------- run

class Run:
    def __init__(self, a: argparse.Namespace):
        self.a = a
        self.home: Path | None = None
        self.daemon: subprocess.Popen | None = None
        self.child: subprocess.Popen | None = None

    def cleanup(self) -> None:
        for proc in (self.child, self.daemon):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        if self.home is not None:
            shutil.rmtree(self.home, ignore_errors=True)
            self.home = None

    def start_daemon(self) -> None:
        # Short dir under /tmp: unix socket paths are limited to ~104 bytes on macOS.
        self.home = Path(tempfile.mkdtemp(prefix="fx262-", dir="/tmp")).resolve()
        env = {"HOME": str(self.home), "PATH": SANDBOX_PATH, "FORNAX_HOME": str(self.home),
               "FORNAX_HTTP_PORT": str(free_port()), "RUST_LOG": "info"}
        with open(self.home / "daemon.log", "ab") as log:
            self.daemon = subprocess.Popen([str(self.a.daemon)], env=env, stdout=log, stderr=log,
                                           stdin=subprocess.DEVNULL)
        sock = self.home / "fornax.sock"
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.daemon.poll() is not None:
                raise RunError(f"daemon exited early with code {self.daemon.returncode}")
            if sock.exists():
                try:
                    with socket.socket(socket.AF_UNIX) as c:
                        c.settimeout(1)
                        c.connect(str(sock))
                    return
                except OSError:
                    pass
            time.sleep(0.1)
        raise RunError("daemon socket not ready within 30 s")

    def launch_chunk(self, idx: int) -> tuple[Path, Path]:
        assert self.home is not None
        led, res = self.home / f"ledger-{idx}.jsonl", self.home / f"result-{idx}.json"
        cmd = [str(self.a.load_harness), "--fornax-home", str(self.home), "--profile", "steady",
               "--count", str(self.a.chunk_events), "--client", self.a.client,
               "--commit-timeout-ms", str(self.a.commit_timeout_ms), "--grace-ms", str(self.a.grace_ms),
               "--ledger", str(led), "--out", str(res)]
        self.child = subprocess.Popen(cmd, env={"HOME": str(self.home), "PATH": SANDBOX_PATH},
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      stdin=subprocess.DEVNULL)
        return led, res

    def execute(self) -> dict:
        a = self.a
        self.start_daemon()
        assert self.home is not None and self.daemon is not None
        pid = self.daemon.pid
        t0 = time.time()
        end = t0 + a.duration_s
        samples: list[dict] = []
        ledgers: list[Path] = []
        chunk_idx, led, res, chunk_started = 0, None, None, 0.0
        interval_chunks: list[dict] = []
        next_sample = t0 + a.sample_interval_s
        next_chunk_at = t0
        notes: list[str] = []
        integrity_failures = 0

        def take_sample(now: float) -> None:
            s = {"t_s": round(now - t0, 1), **sample_pid(pid),
                 "wal_bytes": file_size(self.home / "fornax.db-wal"),
                 "db_bytes": file_size(self.home / "fornax.db")}
            acc = sum(c["submitted"] for c in interval_chunks)
            dlv = sum(c["committed"] for c in interval_chunks)
            interval = a.sample_interval_s
            s.update(interval_accepted=acc, interval_delivered=dlv, interval_eps=round(dlv / interval, 2),
                     interval_p50_ms=(statistics.median([c["p50_ms"] for c in interval_chunks])
                                      if interval_chunks else None),
                     interval_p99_ms=(max(c["p99_ms"] for c in interval_chunks) if interval_chunks else None))
            interval_chunks.clear()
            samples.append(s)

        while True:
            now = time.time()
            if self.daemon.poll() is not None:
                raise RunError(f"daemon died during the run (exit {self.daemon.returncode})")
            if self.child is not None and self.child.poll() is not None:
                if self.child.returncode == LOAD_HARNESS_INTEGRITY_EXIT:
                    # Result and ledger are still written; stop driving and let reconciliation count it.
                    integrity_failures += 1
                    end = min(end, now)
                    notes.append(f"load harness chunk {chunk_idx} reported an integrity failure (exit 3)")
                elif self.child.returncode != 0:
                    raise RunError(f"load harness chunk {chunk_idx} exited {self.child.returncode}")
                interval_chunks.append(_chunk_summary(res))  # type: ignore[arg-type]
                ledgers.append(led)  # type: ignore[arg-type]
                self.child = None
                if a.rate_eps > 0:
                    next_chunk_at = chunk_started + a.chunk_events / a.rate_eps
            if self.child is None and now < end and now >= next_chunk_at:
                chunk_idx += 1
                chunk_started = now
                led, res = self.launch_chunk(chunk_idx)
            if now >= next_sample:
                take_sample(now)
                next_sample += a.sample_interval_s
            if now >= end and self.child is None:
                break
            time.sleep(0.05)
        actual = time.time() - t0
        if len(samples) < a.min_samples:
            notes.append(f"only {len(samples)} samples (< --min-samples {a.min_samples}): growth thresholds not evaluable")
        # Stop the daemon cleanly, then reconcile ledgers against the store read-only.
        clean, stop_detail = self._stop_daemon()
        notes.append(f"daemon stopped cleanly on SIGTERM: {clean} ({stop_detail})")
        totals, loss = reconcile(self.home / "fornax.db", ledgers, integrity_failures)
        if totals.get("late_unmeasured"):
            notes.append(f"{totals['late_unmeasured']} durable late event(s) have no measured latency: "
                         "p99/max cover only the measured events")
        totals["throughput_eps"] = round(totals["committed"] / actual, 2) if actual else None
        return {"samples": samples, "totals": totals, "loss": loss, "actual_duration_s": actual, "notes": notes}

    def _stop_daemon(self) -> tuple[bool, str]:
        """SIGTERM the daemon. Clean only if it exits with status 0 within 30 s: the daemon handles SIGTERM
        gracefully, so a nonzero exit, a death by signal (negative status) or no exit in time is not a clean stop."""
        assert self.daemon is not None
        self.daemon.terminate()
        try:
            rc = self.daemon.wait(timeout=30)
        except subprocess.TimeoutExpired:
            return False, "no exit within 30 s"
        if rc == 0:
            return True, "exit 0"
        if rc is not None and rc < 0:
            return False, f"killed by signal {-rc}"
        return False, f"exit {rc}"


def _chunk_summary(res: Path) -> dict:
    d = json.loads(res.read_text())
    return {"submitted": d.get("submitted", 0), "committed": d.get("committed", 0),
            "p50_ms": d.get("p50_ms") or 0.0, "p99_ms": d.get("p99_ms") or 0.0}


def reconcile(db: Path, ledgers: list[Path], integrity_failures: int = 0) -> tuple[dict, dict]:
    """Every ledger id the load harness saw accepted must be in the store (identity, not count)."""
    # Event ids are fresh UUIDs, one ledger row per id (the load harness counts a repeated id as an integrity
    # failure). Repeated rows collapse only when they are the same evidence (an identical row). Any difference
    # (another outcome, another latency, a latency present in one and absent in the other) makes the id
    # contradictory: unresolved evidence counted as loss, excluded from the latency metrics, and independent
    # of row order. Never a first- or last-row-wins pick that can hide an accepted-but-missing event.
    rows_by_id: dict[str, dict[str, dict]] = {}
    for p in ledgers:
        for line in p.read_text().splitlines():
            r = json.loads(line)
            rows_by_id.setdefault(r["id"], {}).setdefault(json.dumps(r, sort_keys=True), r)
    contradictory = sorted(i for i, distinct in rows_by_id.items() if len(distinct) > 1)
    outcomes: dict[str, str] = {}
    lat: list[float] = []
    late_unmeasured: set[str] = set()
    for i, distinct in rows_by_id.items():
        if len(distinct) > 1:
            continue
        ((_, r),) = distinct.items()
        outcome = r["outcome"]
        outcomes[i] = outcome
        # "late" events committed past the timeout: they are the slowest, so they must count toward p99.
        if outcome in ("within_budget", "late") and r.get("latency_ms") is not None:
            lat.append(float(r["latency_ms"]))
        elif outcome == "late":
            late_unmeasured.add(i)  # durable but found only at reconciliation: latency unknown
    unresolved = (integrity_failures + len(contradictory)
                  + sum(1 for o in outcomes.values() if o == "unresolved_miss"))
    not_admitted = {"submit_error", "refused_at_connect", "write_failed"}
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        in_store = {row[0] for row in con.execute("SELECT id FROM agent_events")}
    finally:
        con.close()
    accepted = {i for i, o in outcomes.items() if o not in not_admitted}
    missing = sorted(accepted - in_store)
    submit_errors = sum(1 for o in outcomes.values() if o in not_admitted)
    committed = len(accepted & in_store)
    totals = {"submitted": len(outcomes) + len(contradictory), "committed": committed, "submit_errors": submit_errors,
              "contradictory_duplicate_ids": len(contradictory),
              "missing_in_store": len(missing), "lost": sum(1 for o in outcomes.values() if o == "lost"),
              "late_unmeasured": len(late_unmeasured),
              "p50_ms": percentile(lat, 50), "p99_ms": percentile(lat, 99), "max_ms": max(lat) if lat else None}
    loss = {"lost": totals["lost"], "missing_in_store": len(missing), "unresolved_misses": unresolved}
    return totals, loss


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        a = parser.parse_args(argv)
        validate_args(a)
    except UsageError as e:
        print(f"usage error: {e}", file=sys.stderr)
        return EXIT_USAGE
    except SystemExit as e:
        return EXIT_USAGE if e.code else EXIT_PASS
    run = Run(a)

    def on_signal(signum, _frame):  # noqa: ANN001
        raise KeyboardInterrupt(f"signal {signum}")
    signal.signal(signal.SIGTERM, on_signal)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        identity_start = observe_identity(a)
        result = run.execute()
    except (RunError, KeyboardInterrupt, OSError, ValueError, KeyError, sqlite3.Error) as e:
        print(f"run error: {e}", file=sys.stderr)
        return EXIT_RUN_ERROR
    finally:
        run.cleanup()
    identity_end = observe_identity(a)
    thr = {k: getattr(a, k) for k in ("max_rss_growth_pct", "max_fd_growth", "max_thread_growth", "max_p99_ms")}
    results = evaluate_thresholds(result["samples"], result["loss"], result["totals"]["p99_ms"], thr, a.min_samples,
                                    result["totals"],
                                    late_unmeasured=result["totals"].get("late_unmeasured", 0))
    code = exit_code_for(results)
    params = {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(a).items()
              if k not in ("out_dir", "daemon", "load_harness", "label", "git_rev")}
    rep = {"verdict": "PASS" if code == EXIT_PASS else "THRESHOLD_BREACH",
           "scope": "LOCAL-EQUIVALENT synthetic; duration is a parameter, not the required soak",
           "label": a.label, "git": identity_start["git"], "started_utc": started,
           "host": f"{platform.system()} {platform.machine()} {platform.release()}",
           "binaries": identity_start["binaries"], "identity_end": identity_end,
           "identity_check": compare_identity(identity_start, identity_end),
           "parameters": params, "thresholds": results, **result}
    a.out_dir.mkdir(parents=True, exist_ok=True)
    (a.out_dir / "soak-report.json").write_text(json.dumps(rep, indent=2) + "\n")
    (a.out_dir / "soak-report.md").write_text(render_markdown(rep))
    print(f"{rep['verdict']}: report in {a.out_dir}")
    return code


if __name__ == "__main__":
    sys.exit(main())
