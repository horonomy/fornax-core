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


class RunIdentity(unittest.TestCase):
    """Identity of the inputs under test: pure mocks, no real binary, no git on the checkout, no process."""

    @staticmethod
    def git_returning(head="h" * 40, status=""):
        def fake_run(cmd, **kw):
            sub = cmd[3]
            out = {"rev-parse": head, "status": status}[sub]
            return subprocess.CompletedProcess(cmd, 0 if out is not None else 128, stdout=out or "", stderr="")
        return fake_run

    def test_failed_status_is_unknown_not_clean(self):
        with mock.patch.object(s.subprocess, "run", self.git_returning(status=None)):
            g = s.git_info(None)
        self.assertIsNone(g["dirty"])
        self.assertEqual((g["rev"], g["rev_source"]), ("h" * 40, "git"))

    def test_clean_and_dirty_status(self):
        with mock.patch.object(s.subprocess, "run", self.git_returning(status="")):
            self.assertIs(s.git_info(None)["dirty"], False)
        with mock.patch.object(s.subprocess, "run", self.git_returning(status=" M scripts/soak_262.py")):
            self.assertIs(s.git_info(None)["dirty"], True)

    def test_failed_rev_parse_is_unknown(self):
        with mock.patch.object(s.subprocess, "run", self.git_returning(head=None)):
            g = s.git_info(None)
        self.assertEqual((g["rev"], g["rev_source"]), ("unknown", "unknown"))

    def test_supplied_rev_is_a_label_not_checked_against_the_checkout(self):
        with mock.patch.object(s.subprocess, "run", self.git_returning(head="a" * 40, status="")):
            g = s.git_info("deadbeef")
        self.assertEqual((g["rev"], g["rev_source"]), ("deadbeef", "supplied"))   # HEAD differs, label kept as supplied
        self.assertEqual(g["observed_head"], "a" * 40)                            # ...and the observed HEAD is retained
        self.assertIs(g["dirty"], False)

    def test_supplied_label_with_failed_head_read_keeps_label_and_unknown_head(self):
        with mock.patch.object(s.subprocess, "run", self.git_returning(head=None, status="")):
            g = s.git_info("L")
        self.assertEqual((g["rev"], g["rev_source"], g["observed_head"]), ("L", "supplied", None))

    def test_git_unavailable_does_not_raise_and_is_unknown(self):
        for exc in (OSError("no git"), subprocess.TimeoutExpired("git", 30)):
            with self.subTest(exc=type(exc).__name__), mock.patch.object(s.subprocess, "run", side_effect=exc):
                g = s.git_info(None)
            self.assertEqual((g["rev"], g["dirty"]), ("unknown", None))

    @staticmethod
    def ident(rev="r1", dirty=False, d="d1", h="h1", label=None):
        # `rev` is the observed HEAD; `label` (a supplied --git-rev) is what the report names, if any.
        return {"git": {"rev": label or rev or "unknown", "observed_head": rev, "dirty": dirty}, "binaries": {"daemon_sha256": d, "load_harness_sha256": h}}

    def test_compare_stable_identity(self):
        c = s.compare_identity(self.ident(), self.ident())
        self.assertEqual((c["changed"], c["unknown"], c["observed"]), ([], [], "start_and_end_only"))

    def test_compare_reports_each_changed_field(self):
        c = s.compare_identity(self.ident(), self.ident(rev="r2", dirty=True, d="d2", h="h2"))
        self.assertEqual(sorted(c["changed"]), ["daemon_sha256", "git.dirty", "git.observed_head", "load_harness_sha256"])
        self.assertEqual(c["unknown"], [])

    def test_constant_label_does_not_hide_a_changed_checkout(self):
        c = s.compare_identity(self.ident(rev="A", label="L"), self.ident(rev="B", label="L"))
        self.assertEqual(c["changed"], ["git.observed_head"])

    def test_constant_label_with_stable_checkout_is_a_clean_control(self):
        c = s.compare_identity(self.ident(rev="A", label="L"), self.ident(rev="A", label="L"))
        self.assertEqual((c["changed"], c["unknown"]), ([], []))

    def test_constant_label_does_not_hide_a_failed_head_read(self):
        c = s.compare_identity(self.ident(rev="A", label="L"), self.ident(rev=None, label="L"))
        self.assertEqual((c["changed"], c["unknown"]), ([], ["git.observed_head"]))

    def test_unknown_on_either_side_draws_no_conclusion(self):
        for start, end, field in [(self.ident(dirty=None), self.ident(dirty=True), "git.dirty"),
                                  (self.ident(), self.ident(d=None), "daemon_sha256"),
                                  (self.ident(rev=None), self.ident(rev="r1"), "git.observed_head")]:
            with self.subTest(field=field):
                c = s.compare_identity(start, end)
                self.assertIn(field, c["unknown"])
                self.assertNotIn(field, c["changed"])

    def test_unreadable_binary_is_unknown_not_a_crash(self):
        a = s.build_parser().parse_args(["--daemon", "/x", "--load-harness", "/y", "--duration-s", "1",
                                         "--out-dir", "/nonexistent-never-written"])
        with mock.patch.object(s.subprocess, "run", self.git_returning()), \
                mock.patch.object(s, "sha256_file", side_effect=OSError("gone")):
            o = s.observe_identity(a)
        self.assertEqual(o["binaries"], {"daemon_sha256": None, "load_harness_sha256": None})

    def run_main(self, observations):
        """main() with a fake Run and scripted identity observations; returns (report dict, call order)."""
        calls = []
        tmp = Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, tmp, True)
        it = iter(observations)

        class FakeRun:
            def __init__(self, a): pass
            def execute(self):
                calls.append("execute")
                return {"samples": [], "loss": {}, "totals": {"p99_ms": None}, "actual_duration_s": 1.0, "notes": []}
            def cleanup(self): calls.append("cleanup")

        def observe(a):
            calls.append("observe"); return next(it)

        with mock.patch.object(s, "Run", FakeRun), mock.patch.object(s, "observe_identity", observe), \
                mock.patch.object(s, "evaluate_thresholds", lambda *x, **k: []):
            code = s.main(["--daemon", sys.executable, "--load-harness", sys.executable, "--duration-s", "60",
                           "--out-dir", str(tmp)])
        self.assertEqual(code, s.EXIT_PASS)
        return json.loads((tmp / "soak-report.json").read_text()), calls, (tmp / "soak-report.md").read_text()

    def test_identity_is_observed_before_and_after_execute(self):
        rep, calls, md = self.run_main([self.ident(), self.ident()])
        self.assertEqual(calls, ["observe", "execute", "cleanup", "observe"])
        self.assertEqual(rep["identity_check"]["changed"], [])
        self.assertIn("no change observed", md)
        self.assertIn("start and end only, not continuously", md)

    def test_rebuilt_binary_during_run_is_recorded_and_start_identity_is_what_the_report_names(self):
        rep, _, md = self.run_main([self.ident(d="old"), self.ident(d="new")])
        self.assertEqual(rep["binaries"]["daemon_sha256"], "old")           # the start observation, not the end one
        self.assertEqual(rep["identity_end"]["binaries"]["daemon_sha256"], "new")
        self.assertEqual(rep["identity_check"]["changed"], ["daemon_sha256"])
        self.assertEqual(rep["verdict"], "PASS")                            # recorded, no acceptance policy invented
        self.assertIn("changed: daemon_sha256", md)

    def test_supplied_label_is_flagged_unverified_in_markdown_with_the_observed_head(self):
        a, b = self.ident(rev="A", label="L"), self.ident(rev="B", label="L")
        a["git"]["rev_source"] = b["git"]["rev_source"] = "supplied"
        rep, _, md = self.run_main([a, b])
        self.assertIn("NOT verified against the checkout", md)
        self.assertIn("`A`", md)
        self.assertEqual(rep["identity_check"]["changed"], ["git.observed_head"])

    def test_unknown_dirty_state_is_rendered_unknown(self):
        rep, _, md = self.run_main([self.ident(dirty=None), self.ident(dirty=None)])
        self.assertIn("dirty=unknown", md)
        self.assertIn("unknown: git.dirty", md)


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


    def _evaluate(self, rows, limit):
        with tempfile.TemporaryDirectory() as d:
            totals, loss = s.reconcile(self._db(d, [r["id"] for r in rows]), [self._ledger(d, rows)])
        thr = {**THR_NONE, "max_p99_ms": limit}
        res = s.evaluate_thresholds(samples([1000] * 10), loss, totals["p99_ms"], thr, 5,
                                    late_unmeasured=totals["late_unmeasured"])
        return totals, loss, by_name(res), s.exit_code_for(res)

    def test_late_event_without_latency_is_not_a_p99_pass_in_either_order(self):
        ok = {"id": "a", "outcome": "within_budget", "latency_ms": 1.0}
        late_null = {"id": "b", "outcome": "late", "latency_ms": None}
        late_absent = {"id": "b", "outcome": "late"}
        for name, rows in {"ok,null": [ok, late_null], "null,ok": [late_null, ok],
                           "ok,absent": [ok, late_absent], "absent,ok": [late_absent, ok]}.items():
            with self.subTest(rows=name):
                totals, loss, res, code = self._evaluate(rows, 10)
                self.assertEqual((totals["late_unmeasured"], totals["p99_ms"]), (1, 1.0))
                # nothing invented: only the one measured latency feeds the statistics
                self.assertEqual((totals["p50_ms"], totals["max_ms"]), (1.0, 1.0))
                self.assertEqual(res["p99_ms"]["status"], "NOT_EVALUATED")
                self.assertEqual(code, s.EXIT_BREACH)
                # durable events are not loss
                self.assertEqual(res["zero_loss"]["status"], "PASS")
                self.assertEqual(loss, {"lost": 0, "missing_in_store": 0, "unresolved_misses": 0})

    def test_unordered_p99_values_still_fail_closed(self):
        nan = float("nan")
        no_loss = {"lost": 0, "missing_in_store": 0, "unresolved_misses": 0}
        cases = {"finite p99, nan limit": (1.0, nan), "nan p99, finite limit": (nan, 10.0),
                 "nan p99, nan limit": (nan, nan)}
        for name, (p99, lim) in cases.items():
            for unmeasured in (0, 1):
                with self.subTest(case=name, late_unmeasured=unmeasured):
                    r = by_name(s.evaluate_thresholds(samples([1000] * 10), no_loss, p99,
                                                      {**THR_NONE, "max_p99_ms": lim}, 5,
                                                      late_unmeasured=unmeasured))
                    self.assertEqual(r["p99_ms"]["status"], "FAIL")
                    self.assertEqual(s.exit_code_for(list(r.values())), s.EXIT_BREACH)

    def test_late_unmeasured_is_keyword_only_and_totals_stays_positional(self):
        # Integration of two contracts: main takes `totals` as the 6th positional argument, and the late-event
        # count is keyword-only. A non-dict 6th positional (e.g. an int count) is refused instead of being
        # silently reinterpreted; a dict is the totals; a 7th positional is refused.
        no_loss = {"lost": 0, "missing_in_store": 0, "unresolved_misses": 0}
        thr = {**THR_NONE, "max_p99_ms": 10}
        five = s.evaluate_thresholds(samples([1000] * 10), no_loss, 1.0, thr, 5)
        self.assertEqual(by_name(five)["p99_ms"]["status"], "PASS")
        named = s.evaluate_thresholds(samples([1000] * 10), no_loss, 1.0, thr, 5, late_unmeasured=2)
        self.assertEqual(by_name(named)["p99_ms"]["status"], "NOT_EVALUATED")
        for ambiguous in (2, "5", [1]):
            with self.subTest(sixth=ambiguous), self.assertRaises(TypeError):
                s.evaluate_thresholds(samples([1000] * 10), no_loss, 1.0, thr, 5, ambiguous)
        with self.assertRaises(TypeError):
            s.evaluate_thresholds(samples([1000] * 10), no_loss, 1.0, thr, 5, {"committed": 5}, 2)
        both = by_name(s.evaluate_thresholds(samples([1000] * 10), no_loss, 1.0, thr, 5, {"committed": 5},
                                             late_unmeasured=2))
        self.assertEqual(both["events_delivered"]["status"], "PASS")
        self.assertEqual(both["p99_ms"]["status"], "NOT_EVALUATED")

    def test_late_unmeasured_with_duplicate_rows_counts_once_and_contradictions_are_excluded(self):
        # Combined semantics of duplicate-id handling and unmeasured-late counting.
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        late = {"id": "a", "outcome": "late", "latency_ms": None}
        ledger = self._ledger(d, (
            late, late,                                                    # identical duplicate: one event
            {"id": "b", "outcome": "late", "latency_ms": None},
            {"id": "b", "outcome": "late", "latency_ms": 900.0},           # contradictory: unresolved, not late
            {"id": "c", "outcome": "late", "latency_ms": 1500.0}))
        db = self._db(d, ["a", "b", "c"])
        totals, loss = s.reconcile(db, [ledger])
        self.assertEqual(totals["late_unmeasured"], 1)                     # only "a", once
        self.assertEqual(totals["contradictory_duplicate_ids"], 1)
        self.assertEqual(loss["unresolved_misses"], 1)                     # "b" fails closed as loss
        self.assertEqual(totals["p99_ms"], 1500.0)                         # "b" excluded from the latency metrics

    def test_known_breach_stays_a_fail_and_other_controls(self):
        ok = {"id": "a", "outcome": "within_budget", "latency_ms": 20.0}
        late_null = {"id": "b", "outcome": "late", "latency_ms": None}
        _, _, res, code = self._evaluate([ok, late_null], 10)
        self.assertEqual(res["p99_ms"]["status"], "FAIL")      # measured 20 ms > 10: not masked as NOT_EVALUATED
        self.assertEqual(code, s.EXIT_BREACH)
        # no threshold set: stays not_set, the run is not failed for the missing latency, the count is visible
        totals, _, res, code = self._evaluate([{"id": "a", "outcome": "within_budget", "latency_ms": 1.0}, late_null], None)
        self.assertEqual(res["p99_ms"]["status"], "not_set")
        self.assertEqual((code, totals["late_unmeasured"]), (s.EXIT_PASS, 1))
        # fully observed: a measured late event within the limit and plain events still PASS
        measured = {"id": "b", "outcome": "late", "latency_ms": 5.0}
        totals, _, res, code = self._evaluate([{"id": "a", "outcome": "within_budget", "latency_ms": 1.0}, measured], 10)
        self.assertEqual((res["p99_ms"]["status"], code, totals["late_unmeasured"]), ("PASS", s.EXIT_PASS, 0))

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
