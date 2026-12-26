import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import soak_262 as s

THR_NONE = {"max_rss_growth_pct": None, "max_fd_growth": None, "max_thread_growth": None, "max_p99_ms": None}
NO_LOSS = {"lost": 0, "missing_in_store": 0, "unresolved_misses": 0}


def samples(rss, fds=None, threads=None):
    n = len(rss)
    return [{"rss_kb": r, "fds": (fds or [10] * n)[i], "threads": (threads or [8] * n)[i]}
            for i, r in enumerate(rss)]


def by_name(results):
    return {r["name"]: r for r in results}


class Thresholds(unittest.TestCase):
    def test_flat_run_passes(self):
        r = s.evaluate_thresholds(samples([1000] * 10), NO_LOSS, 7.0,
                                  {"max_rss_growth_pct": 5, "max_fd_growth": 2, "max_thread_growth": 2, "max_p99_ms": 10}, 5)
        self.assertEqual(s.exit_code_for(r), s.EXIT_PASS)
        self.assertTrue(all(x["status"] == "PASS" for x in r))

    def test_rss_growth_breach(self):
        r = by_name(s.evaluate_thresholds(samples([1000] * 5 + [1500] * 5), NO_LOSS, 7.0,
                                          {**THR_NONE, "max_rss_growth_pct": 10}, 5))
        self.assertEqual(r["rss_growth_pct"]["status"], "FAIL")
        self.assertAlmostEqual(r["rss_growth_pct"]["observed"], 50.0)

    def test_fd_growth_breach(self):
        fds = [10] * 5 + [40] * 5
        res = s.evaluate_thresholds(samples([1000] * 10, fds=fds), NO_LOSS, 7.0, {**THR_NONE, "max_fd_growth": 5}, 5)
        self.assertEqual(by_name(res)["fd_growth"]["status"], "FAIL")
        self.assertEqual(s.exit_code_for(res), s.EXIT_BREACH)

    def test_thread_growth_breach(self):
        th = [8] * 5 + [20] * 5
        res = by_name(s.evaluate_thresholds(samples([1000] * 10, threads=th), NO_LOSS, 7.0,
                                            {**THR_NONE, "max_thread_growth": 3}, 5))
        self.assertEqual(res["thread_growth"]["status"], "FAIL")

    def test_loss_breach_always_enforced(self):
        res = s.evaluate_thresholds(samples([1000] * 10), {**NO_LOSS, "missing_in_store": 1}, 7.0, THR_NONE, 5)
        self.assertEqual(by_name(res)["zero_loss"]["status"], "FAIL")
        self.assertEqual(s.exit_code_for(res), s.EXIT_BREACH)

    def test_p99_ceiling_breach(self):
        res = by_name(s.evaluate_thresholds(samples([1000] * 10), NO_LOSS, 50.0, {**THR_NONE, "max_p99_ms": 20}, 5))
        self.assertEqual(res["p99_ms"]["status"], "FAIL")

    def test_too_few_samples_is_not_evaluated_and_breaches(self):
        res = s.evaluate_thresholds(samples([1000] * 3), NO_LOSS, 7.0, {**THR_NONE, "max_rss_growth_pct": 10}, 5)
        self.assertEqual(by_name(res)["rss_growth_pct"]["status"], "NOT_EVALUATED")
        self.assertEqual(s.exit_code_for(res), s.EXIT_BREACH)

    def test_zero_delivered_events_is_not_a_measured_pass(self):
        # Zero loss over zero events is vacuous: with NO thresholds set the run must still not pass.
        r = s.evaluate_thresholds(samples([1000] * 10), NO_LOSS, None, {}, 5, {"committed": 0, "submitted": 0})
        self.assertEqual(by_name(r)["events_delivered"]["status"], "NOT_EVALUATED")
        self.assertEqual(s.exit_code_for(r), s.EXIT_BREACH)

    def test_delivered_events_keep_a_flat_run_passing(self):
        r = s.evaluate_thresholds(samples([1000] * 10), NO_LOSS, 7.0, {}, 5, {"committed": 500, "submitted": 500})
        self.assertEqual(by_name(r)["events_delivered"]["status"], "PASS")
        self.assertEqual(s.exit_code_for(r), s.EXIT_PASS)

    def test_sparse_metric_observations_are_not_evaluable(self):
        # Fewer usable RSS observations than --min-samples (5): NOT_EVALUATED, which is a breach.
        cases = {"2 of 5": [100, None, None, None, 100],
                 "2 of 10": [100] + [None] * 8 + [100],
                 "4 of 5": [100, 100, None, 100, 100]}
        for label, rss in cases.items():
            with self.subTest(case=label):
                r = s.evaluate_thresholds(samples(rss), NO_LOSS, 7.0, {"max_rss_growth_pct": 5}, 5)
                self.assertEqual(by_name(r)["rss_growth_pct"]["status"], "NOT_EVALUATED")
                self.assertEqual(s.exit_code_for(r), s.EXIT_BREACH)

    def test_enough_usable_observations_still_evaluate_and_metrics_are_independent(self):
        # Exactly --min-samples usable values (gaps elsewhere do not matter) evaluate normally.
        ok = samples([100, 100, 100, 100, 100, 100], fds=[10, None, None, None, None, None])
        r = by_name(s.evaluate_thresholds(ok, NO_LOSS, 7.0, {"max_rss_growth_pct": 5, "max_fd_growth": 2}, 5))
        self.assertEqual(r["rss_growth_pct"]["status"], "PASS")        # unaffected by the sparse fds
        self.assertEqual(r["fd_growth"]["status"], "NOT_EVALUATED")    # one usable fds observation
        grow = samples([100] * 5 + [200] * 5)
        self.assertEqual(by_name(s.evaluate_thresholds(grow, NO_LOSS, 7.0, {"max_rss_growth_pct": 5}, 5))
                         ["rss_growth_pct"]["status"], "FAIL")          # real breach still a FAIL
        exact = samples([100, 100, 100, None, 100, 100])               # 5 usable of 6 == min 5
        self.assertEqual(by_name(s.evaluate_thresholds(exact, NO_LOSS, 7.0, {"max_rss_growth_pct": 5}, 5))
                         ["rss_growth_pct"]["status"], "PASS")

    def test_sparse_metric_with_unset_limit_stays_not_set(self):
        r = by_name(s.evaluate_thresholds(samples([100, None, None, None, 100]), NO_LOSS, 7.0, {}, 5))
        self.assertEqual(r["rss_growth_pct"]["status"], "not_set")

    def test_unset_thresholds_are_not_enforced(self):
        res = s.evaluate_thresholds(samples([1000, 9000] * 5), NO_LOSS, 7.0, THR_NONE, 5)
        self.assertEqual(s.exit_code_for(res), s.EXIT_PASS)
        self.assertEqual(by_name(res)["rss_growth_pct"]["status"], "not_set")

    def test_percentile(self):
        self.assertEqual(s.percentile([], 99), None)
        self.assertEqual(s.percentile([1, 2, 3, 4, 5], 50), 3)
        self.assertEqual(s.percentile(list(range(1, 101)), 99), 99)


class Args(unittest.TestCase):
    def parse(self, *extra, daemon=sys.executable, harness=sys.executable, dur="10"):
        a = s.build_parser().parse_args(["--daemon", daemon, "--load-harness", harness, "--duration-s", dur,
                                         "--out-dir", "/tmp/x", *extra])
        s.validate_args(a)
        return a

    def test_valid(self):
        self.assertEqual(self.parse().duration_s, 10)

    def test_missing_binary_rejected(self):
        with self.assertRaises(s.UsageError):
            self.parse(daemon="/nonexistent/daemon")

    def test_bad_values_rejected(self):
        for bad in (["--sample-interval-s", "0"], ["--chunk-events", "0"], ["--rate-eps", "-1"],
                    ["--max-rss-growth-pct", "-1"], ["--sample-interval-s", "99"], ["--min-samples", "1"]):
            with self.subTest(bad=bad), self.assertRaises(s.UsageError):
                self.parse(*bad)
        with self.assertRaises(s.UsageError):
            self.parse(dur="0")

    def test_main_usage_exit_code(self):
        self.assertEqual(s.main(["--daemon", "/nope", "--load-harness", "/nope", "--duration-s", "5",
                                 "--out-dir", "/tmp/x"]), s.EXIT_USAGE)


class FiniteArgs(unittest.TestCase):
    """inf/nan on the five float options are usage errors raised before any Run exists (offline, no process)."""

    def parse(self, *extra, dur="10"):
        a = s.build_parser().parse_args(["--daemon", sys.executable, "--load-harness", sys.executable,
                                         "--duration-s", dur, "--out-dir", "/tmp/x", *extra])
        s.validate_args(a)
        return a

    def test_non_finite_values_are_usage_errors(self):
        cases = [("--duration-s", "inf"), ("--duration-s", "nan"), ("--sample-interval-s", "inf"),
                 ("--sample-interval-s", "nan"), ("--rate-eps", "inf"), ("--rate-eps", "nan"),
                 ("--max-rss-growth-pct", "inf"), ("--max-rss-growth-pct", "nan"),
                 ("--max-p99-ms", "inf"), ("--max-p99-ms", "nan")]
        for opt, val in cases:
            with self.subTest(opt=opt, val=val):
                with self.assertRaises(s.UsageError) as ctx:
                    if opt == "--duration-s":
                        self.parse(dur=val)
                    else:
                        self.parse(opt, val)
                self.assertIn("finite", str(ctx.exception))

    def test_infinite_duration_with_infinite_interval_is_still_rejected(self):
        with self.assertRaises(s.UsageError):
            self.parse("--sample-interval-s", "inf", dur="inf")

    def test_finite_values_and_unset_thresholds_are_accepted(self):
        a = self.parse("--rate-eps", "0", "--sample-interval-s", "2.5", "--max-rss-growth-pct", "5",
                       "--max-p99-ms", "10.5")
        self.assertEqual((a.rate_eps, a.sample_interval_s, a.max_rss_growth_pct, a.max_p99_ms),
                         (0.0, 2.5, 5.0, 10.5))
        self.assertIsNone(self.parse().max_p99_ms)

    def test_main_returns_usage_exit_before_a_run_is_created(self):
        for argv in (["--duration-s", "inf"], ["--duration-s", "10", "--rate-eps", "nan"],
                     ["--duration-s", "10", "--max-p99-ms", "inf"]):
            with self.subTest(argv=argv), mock.patch.object(s, "Run", side_effect=AssertionError("Run created")):
                code = s.main(["--daemon", sys.executable, "--load-harness", sys.executable,
                               "--out-dir", "/tmp/x", *argv])
                self.assertEqual(code, s.EXIT_USAGE)


class Report(unittest.TestCase):
    def test_markdown_states_scope_and_rows(self):
        rep = {"verdict": "PASS", "label": "t", "git": {"rev": "abc", "dirty": False},
               "binaries": {"daemon_sha256": "d", "load_harness_sha256": "h"}, "host": "x", "started_utc": "z",
               "parameters": {"duration_s": 1}, "actual_duration_s": 1.0,
               "totals": {"submitted": 1}, "thresholds": [{"name": "zero_loss", "status": "PASS", "observed": 0, "limit": 0}],
               "samples": [{"t_s": 1.0}], "notes": ["n"]}
        md = s.render_markdown(rep)
        self.assertIn("not the required soak", md)
        self.assertIn("| zero_loss | PASS | 0 | 0 |", md)
        self.assertIn("`abc`", md)


STUB_DAEMON = '''#!{py}
import os, signal, socket, sqlite3, sys, time
home = os.environ["FORNAX_HOME"]
c = sqlite3.connect(home + "/fornax.db"); c.execute("create table agent_events(id text primary key)"); c.commit(); c.close()
srv = socket.socket(socket.AF_UNIX); srv.bind(home + "/fornax.sock"); srv.listen(8)
signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
while True: time.sleep(0.1)
'''

STUB_HARNESS = '''#!{py}
import json, sqlite3, sys, uuid
a = sys.argv; g = lambda f: a[a.index(f) + 1]
home, n = g("--fornax-home"), int(g("--count"))
drop = {drop}
ids = [str(uuid.uuid4()) for _ in range(n)]
c = sqlite3.connect(home + "/fornax.db")
for i in ids[: n - drop]: c.execute("insert into agent_events values (?)", (i,))
c.commit(); c.close()
with open(g("--ledger"), "w") as f:
    for i in ids: f.write(json.dumps({{"id": i, "outcome": "within_budget", "latency_ms": 5.0}}) + "\\n")
json.dump({{"submitted": n, "committed": n, "p50_ms": 5.0, "p99_ms": 6.0}}, open(g("--out"), "w"))
sys.exit(0)
'''


def write_exe(path: Path, body: str) -> Path:
    path.write_text(body)
    path.chmod(0o755)
    return path


class Orchestration(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.daemon = write_exe(self.tmp / "daemon", STUB_DAEMON.format(py=sys.executable))

    def harness(self, drop):
        return write_exe(self.tmp / "harness", STUB_HARNESS.format(py=sys.executable, drop=drop))

    def run_main(self, drop, *extra):
        out = self.tmp / "out"
        code = s.main(["--daemon", str(self.daemon), "--load-harness", str(self.harness(drop)), "--duration-s", "2",
                       "--sample-interval-s", "0.5", "--chunk-events", "10", "--out-dir", str(out), *extra])
        return code, out

    @staticmethod
    def leftover_homes():
        return {p for p in Path("/tmp").glob("fx262-*")}

    def test_clean_run_passes_writes_reports_and_cleans_up(self):
        before = self.leftover_homes()
        code, out = self.run_main(0, "--min-samples", "3", "--max-fd-growth", "50")
        self.assertEqual(code, s.EXIT_PASS)
        rep = json.loads((out / "soak-report.json").read_text())
        self.assertEqual(rep["totals"]["missing_in_store"], 0)
        self.assertGreater(rep["totals"]["submitted"], 0)
        self.assertEqual(rep["totals"]["submitted"], rep["totals"]["committed"])
        self.assertTrue((out / "soak-report.md").is_file())
        self.assertEqual(len(rep["binaries"]["daemon_sha256"]), 64)
        self.assertEqual(self.leftover_homes(), before)

    def test_loss_is_detected_via_store_reconciliation(self):
        code, out = self.run_main(1, "--min-samples", "3")
        self.assertEqual(code, s.EXIT_BREACH)
        rep = json.loads((out / "soak-report.json").read_text())
        self.assertGreater(rep["totals"]["missing_in_store"], 0)
        self.assertEqual(rep["verdict"], "THRESHOLD_BREACH")

    def test_reconcile_store_error_is_run_error_not_breach(self):
        import sqlite3 as sq
        from unittest import mock
        with mock.patch.object(s, "reconcile", side_effect=sq.OperationalError("no such table: agent_events")):
            code, out = self.run_main(0, "--min-samples", "3")
        self.assertEqual(code, s.EXIT_RUN_ERROR)
        self.assertFalse((out / "soak-report.json").exists())

    def test_sigterm_cleans_up_own_daemon_and_home(self):
        before = self.leftover_homes()
        h = self.harness(0)
        proc = subprocess.Popen([sys.executable, str(Path(s.__file__)), "--daemon", str(self.daemon),
                                 "--load-harness", str(h), "--duration-s", "60", "--out-dir", str(self.tmp / "o2")],
                                stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        while time.time() < deadline and self.leftover_homes() == before:
            time.sleep(0.1)
        self.assertNotEqual(self.leftover_homes(), before, "daemon home never appeared")
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=30)
        self.assertEqual(proc.returncode, s.EXIT_RUN_ERROR)
        self.assertEqual(self.leftover_homes(), before)


class StopDaemonTruth(unittest.TestCase):
    """_stop_daemon reports a clean stop only for exit 0 in time. Mock daemon only: no process is started."""

    class FakeDaemon:
        def __init__(self, rc=None, timeout=False):
            self.rc, self.timeout, self.terminated, self.wait_timeout = rc, timeout, False, None

        def terminate(self):
            self.terminated = True

        def wait(self, timeout=None):
            self.wait_timeout = timeout
            if self.timeout:
                raise subprocess.TimeoutExpired("fornax-daemon", timeout)
            return self.rc

    def stop(self, daemon):
        run = s.Run.__new__(s.Run)
        run.daemon = daemon
        return run._stop_daemon()

    def test_exit_zero_is_clean(self):
        d = self.FakeDaemon(rc=0)
        self.assertEqual(self.stop(d), (True, "exit 0"))
        self.assertTrue(d.terminated)
        self.assertEqual(d.wait_timeout, 30)

    def test_nonzero_exit_is_not_clean(self):
        self.assertEqual(self.stop(self.FakeDaemon(rc=1)), (False, "exit 1"))

    def test_death_by_signal_is_not_clean(self):
        self.assertEqual(self.stop(self.FakeDaemon(rc=-15)), (False, "killed by signal 15"))
        self.assertEqual(self.stop(self.FakeDaemon(rc=-9)), (False, "killed by signal 9"))

    def test_no_exit_in_time_is_not_clean(self):
        self.assertEqual(self.stop(self.FakeDaemon(timeout=True)), (False, "no exit within 30 s"))


class Reconcile(unittest.TestCase):
    def _db(self, d, ids):
        import sqlite3 as sq
        db = Path(d) / "fornax.db"
        con = sq.connect(db)
        con.execute("CREATE TABLE agent_events (id TEXT)")
        con.executemany("INSERT INTO agent_events VALUES (?)", [(i,) for i in ids])
        con.commit()
        con.close()
        return db

    def _ledger(self, d, rows):
        p = Path(d) / "ledger.jsonl"
        p.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
        return p

    def test_late_events_count_toward_p99(self):
        with tempfile.TemporaryDirectory() as d:
            rows = [{"id": f"e{i}", "outcome": "within_budget", "latency_ms": 1.0} for i in range(90)]
            rows += [{"id": f"l{i}", "outcome": "late", "latency_ms": 900.0} for i in range(10)]
            db = self._db(d, [r["id"] for r in rows])
            totals, loss = s.reconcile(db, [self._ledger(d, rows)])
            self.assertGreaterEqual(totals["p99_ms"], 900.0)
            self.assertEqual(loss["missing_in_store"], 0)

    def _two_ledgers(self, d, first, second):
        a, b = Path(d) / "chunk1.jsonl", Path(d) / "chunk2.jsonl"
        a.write_text("\n".join(json.dumps(r) for r in first) + "\n")
        b.write_text("\n".join(json.dumps(r) for r in second) + "\n")
        return [a, b]

    def test_contradictory_duplicate_ids_fail_closed_in_every_order(self):
        # Store holds only b. `a` is recorded both accepted and as a submit error: the accepted-but-missing
        # event must not vanish, whichever row or chunk comes first.
        a_ok = {"id": "a", "outcome": "within_budget", "latency_ms": 900.0}
        a_err = {"id": "a", "outcome": "write_failed"}
        b_ok = {"id": "b", "outcome": "within_budget", "latency_ms": 1.0}
        layouts = {"same ledger ok,err": ([a_ok, a_err, b_ok],), "same ledger err,ok": ([a_err, a_ok, b_ok],),
                   "chunks ok|err": ([a_ok], [a_err, b_ok]), "chunks err|ok": ([a_err], [a_ok, b_ok])}
        results = {}
        for label, parts in layouts.items():
            with self.subTest(layout=label), tempfile.TemporaryDirectory() as d:
                db = self._db(d, ["b"])
                if len(parts) == 1:
                    ledgers = [self._ledger(d, parts[0])]
                else:
                    ledgers = self._two_ledgers(d, *parts)
                totals, loss = s.reconcile(db, ledgers)
                results[label] = (totals, loss)
                self.assertEqual(loss["unresolved_misses"], 1)
                self.assertEqual(totals["contradictory_duplicate_ids"], 1)
                self.assertEqual(totals["submitted"], 2)
                self.assertLess(totals["p99_ms"], 900.0)  # the contradictory id's latency is not measured
                r = s.evaluate_thresholds(samples([1000] * 10), loss, totals["p99_ms"], THR_NONE, 5)
                self.assertEqual(by_name(r)["zero_loss"]["status"], "FAIL")
        self.assertEqual(len({json.dumps(v, sort_keys=True) for v in results.values()}), 1)  # order-independent

    def test_same_outcome_with_different_timing_is_unresolved_in_every_order(self):
        # Both rows say within_budget but disagree on latency (or one omits it): not equivalent evidence, so the
        # id is unresolved and contributes no latency, whichever row or chunk comes first.
        fast = {"id": "a", "outcome": "within_budget", "latency_ms": 1.0}
        slow = {"id": "a", "outcome": "within_budget", "latency_ms": 900.0}
        bare = {"id": "a", "outcome": "within_budget"}
        b_ok = {"id": "b", "outcome": "within_budget", "latency_ms": 2.0}
        results = {}
        for name, (x, y) in {"fast/slow": (fast, slow), "slow/fast": (slow, fast),
                             "fast/bare": (fast, bare), "bare/fast": (bare, fast)}.items():
            for layout in ("same ledger", "separate chunks"):
                with self.subTest(rows=name, layout=layout), tempfile.TemporaryDirectory() as d:
                    db = self._db(d, ["a", "b"])
                    ledgers = ([self._ledger(d, [x, y, b_ok])] if layout == "same ledger"
                               else self._two_ledgers(d, [x], [y, b_ok]))
                    totals, loss = s.reconcile(db, ledgers)
                    results[(name, layout)] = json.dumps([totals, loss], sort_keys=True)
                    self.assertEqual(loss["unresolved_misses"], 1)
                    self.assertEqual(totals["contradictory_duplicate_ids"], 1)
                    self.assertEqual(totals["p99_ms"], 2.0)   # only b's latency is measured
                    self.assertEqual(totals["max_ms"], 2.0)
                    r = s.evaluate_thresholds(samples([1000] * 10), loss, totals["p99_ms"], {**THR_NONE, "max_p99_ms": 10}, 5)
                    self.assertEqual(by_name(r)["zero_loss"]["status"], "FAIL")
                    self.assertEqual(by_name(r)["p99_ms"]["status"], "PASS")   # the 900 ms row never reaches p99
        pairs = [("fast/slow", "slow/fast"), ("fast/bare", "bare/fast")]
        for a, b in pairs:
            for layout in ("same ledger", "separate chunks"):
                self.assertEqual(results[(a, layout)], results[(b, layout)])

    def test_identical_duplicate_rows_collapse_and_unique_ids_are_unchanged(self):
        row = {"id": "a", "outcome": "within_budget", "latency_ms": 5.0}
        with tempfile.TemporaryDirectory() as d:
            totals, loss = s.reconcile(self._db(d, ["a", "b"]),
                                       [self._ledger(d, [row, row, {"id": "b", "outcome": "within_budget",
                                                                    "latency_ms": 1.0}])])
        self.assertEqual((totals["submitted"], totals["committed"], totals["contradictory_duplicate_ids"]), (2, 2, 0))
        self.assertEqual(loss["unresolved_misses"], 0)
        self.assertEqual(totals["max_ms"], 5.0)

    def test_missing_event_is_loss_and_unadmitted_is_not(self):
        with tempfile.TemporaryDirectory() as d:
            rows = [{"id": "a", "outcome": "within_budget", "latency_ms": 1.0},
                    {"id": "b", "outcome": "within_budget", "latency_ms": 1.0},
                    {"id": "c", "outcome": "refused_at_connect"}]
            db = self._db(d, ["a"])
            totals, loss = s.reconcile(db, [self._ledger(d, rows)])
            self.assertEqual(loss["missing_in_store"], 1)
            self.assertEqual(totals["submit_errors"], 1)


@unittest.skipUnless(os.environ.get("FORNAX_SOAK_DAEMON") and os.environ.get("FORNAX_SOAK_LOAD_HARNESS"),
                     "NOT_RUN: set FORNAX_SOAK_DAEMON and FORNAX_SOAK_LOAD_HARNESS to real release binaries")
class RealSmoke(unittest.TestCase):
    def test_short_real_run(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        code = s.main(["--daemon", os.environ["FORNAX_SOAK_DAEMON"], "--load-harness",
                       os.environ["FORNAX_SOAK_LOAD_HARNESS"], "--duration-s", "8", "--sample-interval-s", "1",
                       "--out-dir", str(out)])
        self.assertEqual(code, s.EXIT_PASS)
        rep = json.loads((out / "soak-report.json").read_text())
        self.assertEqual(rep["totals"]["missing_in_store"], 0)


if __name__ == "__main__":
    unittest.main()
