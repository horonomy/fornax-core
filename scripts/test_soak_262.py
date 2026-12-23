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


class Report(unittest.TestCase):
    def _chunk(self, **kw):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "chunk.json"
            p.write_text(json.dumps(kw))
            return s._chunk_summary(p)

    def test_chunk_without_within_budget_events_has_no_latency(self):
        late = self._chunk(submitted=10, committed=0, committed_within_budget=0, late_committed=10,
                           p50_ms=0.0, p99_ms=0.0)
        self.assertEqual((late["committed"], late["late"], late["p50_ms"], late["p99_ms"]), (0, 10, None, None))
        missing = self._chunk(submitted=4, committed=4)             # older stub shape: no percentile fields
        self.assertEqual((missing["p50_ms"], missing["p99_ms"]), (None, None))

    def test_measured_zero_latency_stays_zero(self):
        zero = self._chunk(submitted=10, committed=10, late_committed=0, p50_ms=0.0, p99_ms=0.0)
        self.assertEqual((zero["p50_ms"], zero["p99_ms"]), (0.0, 0.0))
        self.assertEqual(s.interval_stats([zero], 5.0)["interval_p50_ms"], 0.0)

    def test_interval_p50_p99_ignore_unmeasured_chunks_in_any_order(self):
        late = self._chunk(submitted=10, committed=0, late_committed=10, p50_ms=0.0, p99_ms=0.0)
        meas = self._chunk(submitted=10, committed=10, late_committed=0, p50_ms=8.0, p99_ms=9.0)
        for name, chunks in {"late,meas": [late, meas], "meas,late": [meas, late]}.items():
            with self.subTest(order=name):
                r = s.interval_stats(chunks, 5.0)
                self.assertEqual((r["interval_p50_ms"], r["interval_p99_ms"]), (8.0, 9.0))  # no 0.0 in the median
                self.assertEqual((r["interval_accepted"], r["interval_delivered"], r["interval_late_committed"]),
                                 (20, 10, 10))
                self.assertEqual(r["interval_eps"], 2.0)
        only_late = s.interval_stats([late], 5.0)
        self.assertEqual((only_late["interval_p50_ms"], only_late["interval_p99_ms"]), (None, None))
        self.assertEqual((only_late["interval_delivered"], only_late["interval_late_committed"]), (0, 10))
        self.assertEqual(s.interval_stats([], 5.0)["interval_p50_ms"], None)

    def test_interval_latency_is_median_of_chunk_p50_and_max_of_chunk_p99_not_pooled(self):
        # One 101 ms event in a tiny chunk and 1000 events of 1 ms in a big chunk: the pooled percentiles are 1/1,
        # the documented per-chunk aggregation gives 51/101. The report must say which one it is.
        small = self._chunk(submitted=1, committed=1, p50_ms=101.0, p99_ms=101.0)
        big = self._chunk(submitted=1000, committed=1000, p50_ms=1.0, p99_ms=1.0)
        for name, chunks in {"small,big": [small, big], "big,small": [big, small]}.items():
            with self.subTest(order=name):
                r = s.interval_stats(chunks, 5.0)
                self.assertEqual((r["interval_p50_ms"], r["interval_p99_ms"]), (51.0, 101.0))
        pooled = sorted([101.0] + [1.0] * 1000)
        self.assertEqual((pooled[round(0.5 * 1000)], pooled[round(0.99 * 1000)]), (1.0, 1.0))  # why the label matters
        r = s.interval_stats([small, big], 5.0)
        self.assertIn("interval_p50_ms", r)    # JSON keys unchanged
        self.assertIn("interval_p99_ms", r)
        rep = {"verdict": "PASS", "label": "t", "git": {"rev": "abc", "dirty": False},
               "binaries": {"daemon_sha256": "d", "load_harness_sha256": "h"}, "host": "x", "started_utc": "z",
               "parameters": {"duration_s": 1}, "actual_duration_s": 1.0, "totals": {"submitted": 1},
               "thresholds": [], "notes": [], "samples": [{"t_s": 1.0, **r}],
               "tail_interval": {"t_s": 2.0, "elapsed_s": 1.0, **r}}
        md = s.render_markdown(rep)
        self.assertEqual(md.count("median of chunk p50 (ms) | max of chunk p99 (ms)"), 2)   # regular + tail table
        self.assertNotIn("| p50 ms | p99 ms |", md)
        self.assertIn("NOT percentiles pooled over all events", md)
        self.assertIn("| 51.0 | 101.0 |", md)

    def test_markdown_labels_and_missing_latency(self):
        rep = {"verdict": "PASS", "label": "t", "git": {"rev": "abc", "dirty": False},
               "binaries": {"daemon_sha256": "d", "load_harness_sha256": "h"}, "host": "x", "started_utc": "z",
               "parameters": {"duration_s": 1}, "actual_duration_s": 1.0, "totals": {"submitted": 1},
               "thresholds": [], "notes": [],
               "samples": [{"t_s": 1.0, **s.interval_stats([self._chunk(submitted=3, committed=0, late_committed=3)], 5.0)},
                           {"t_s": 2.0, **s.interval_stats([self._chunk(submitted=3, committed=3, p50_ms=0.0, p99_ms=0.0)], 5.0)}]}
        md = s.render_markdown(rep)
        self.assertIn("delivered (within budget)", md)
        self.assertIn("| late |", md.replace("| late | eps", "| late |"))
        self.assertIn("| 3 | 0 | 3 | 0.0 | n/a | n/a |", md)       # all-late interval: counted, no latency
        self.assertIn("| 3 | 3 | 0 | 0.6 | 0.0 | 0.0 |", md)       # measured zero stays 0.0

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


class _FakeClock:
    """Separate wall (`time`) and monotonic clocks. `now` is the monotonic clock; the wall clock is `now` plus an
    offset that `wall_step=(elapsed_s, delta_s)` moves once, like an NTP/manual clock change. `stall` advances both
    (the loop really did not run, like a suspended host)."""

    def __init__(self, stall=None, wall_step=None):
        self.now = 1000.0
        self.t0 = self.now
        self.stall = stall            # (elapsed_s, extra_s)
        self.stalled = False
        self.wall_step = wall_step    # (elapsed_s, delta_s): moves ONLY the wall clock
        self.wall_offset = 5_000_000.0
        self.stepped = False

    def time(self):
        return self.now + self.wall_offset

    def monotonic(self):
        return self.now

    def sleep(self, dt):
        self.now += dt
        if self.stall and not self.stalled and self.now - self.t0 >= self.stall[0]:
            self.stalled = True
            self.now += self.stall[1]
        if self.wall_step and not self.stepped and self.now - self.t0 >= self.wall_step[0]:
            self.stepped = True
            self.wall_offset += self.wall_step[1]


class _FakeDaemon:
    returncode = None
    pid = 4242

    def poll(self):
        return None


class _FakeChild:
    def __init__(self, clock, finish_at, rc):
        self.clock, self.finish_at, self.returncode = clock, finish_at, rc

    def poll(self):
        return self.returncode if self.clock.now >= self.finish_at else None


class FinalPartialInterval(unittest.TestCase):
    """Run.execute with a fake clock, fake children and a fake daemon: no process, no sleep, no real time."""

    def execute(self, duration, interval, chunk_lengths, rcs=None, events=10, stall=None, wall_step=None):
        clock = _FakeClock(stall, wall_step)
        self.clock = clock
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        a = s.build_parser().parse_args(["--daemon", "/x", "--load-harness", "/x", "--duration-s", str(duration),
                                         "--sample-interval-s", str(interval), "--out-dir", str(tmp)])
        run = s.Run(a)
        lengths, codes = list(chunk_lengths), list(rcs or [0] * len(chunk_lengths))
        self.reconcile_args = None

        def launch_chunk(i):
            led, res = tmp / f"l{i}.jsonl", tmp / f"r{i}.json"
            led.write_text("")
            res.write_text(json.dumps({"submitted": events, "committed": events, "late_committed": 0,
                                       "p50_ms": 8.0, "p99_ms": 9.0}))
            run.child = _FakeChild(clock, clock.now + lengths[(i - 1) % len(lengths)],
                                   codes[(i - 1) % len(codes)] if rcs else 0)
            return led, res

        def start_daemon():
            run.home, run.daemon = tmp, _FakeDaemon()

        def fake_reconcile(db, ledgers, integrity_failures=0):
            self.reconcile_args = (len(ledgers), integrity_failures)
            return {"committed": 10 * len(ledgers), "p99_ms": 9.0}, {}

        with mock.patch.object(s, "time", clock), mock.patch.object(run, "start_daemon", start_daemon), \
                mock.patch.object(run, "launch_chunk", launch_chunk), \
                mock.patch.object(run, "_stop_daemon", lambda: (True, "exit 0")), \
                mock.patch.object(s, "sample_pid", lambda pid: {"rss_kb": 1000, "fds": 10, "threads": 8}), \
                mock.patch.object(s, "file_size", lambda p: 0), mock.patch.object(s, "reconcile", fake_reconcile):
            return run.execute()

    def test_last_chunk_after_the_final_tick_is_reported_once_with_its_own_elapsed_time(self):
        r = self.execute(12, 10, [4, 5, 3])      # sample at 10 s; the third chunk ends at ~12 s
        self.assertEqual(len(r["samples"]), 1)    # no extra (fake) growth observation
        self.assertEqual(r["samples"][0]["interval_delivered"], 20)
        tail = r["tail_interval"]
        self.assertEqual((tail["interval_accepted"], tail["interval_delivered"]), (10, 10))
        self.assertNotIn("rss_kb", tail)          # not a resource sample
        self.assertAlmostEqual(tail["elapsed_s"], 2.0, delta=0.2)
        self.assertGreater(tail["interval_eps"], 4.0)   # 10 events over ~2 s, not diluted by the 10 s interval
        self.assertEqual(r["samples"][0]["interval_delivered"] + tail["interval_delivered"], 30)

    def test_every_chunk_is_reported_exactly_once_across_layouts(self):
        for duration, interval, lengths in [(12, 10, [4, 5, 3]), (10, 5, [10]), (7, 3, [2, 2, 2, 2]),
                                            (5, 20, [1, 1, 1]), (6, 2, [3, 3])]:
            with self.subTest(duration=duration, interval=interval, lengths=lengths):
                r = self.execute(duration, interval, lengths)
                reported = sum(x["interval_accepted"] for x in r["samples"])
                reported += (r["tail_interval"] or {}).get("interval_accepted", 0)
                self.assertEqual(reported, 10 * self.reconcile_args[0])   # == chunks in the ledgers

    def test_no_tail_when_the_last_chunk_was_consumed_by_a_tick(self):
        r = self.execute(10, 5, [10])
        self.assertIsNone(r["tail_interval"])
        self.assertEqual(sum(x["interval_delivered"] for x in r["samples"]), 10)

    def test_early_integrity_exit_reports_the_chunks_since_the_last_tick(self):
        r = self.execute(100, 10, [4, 2], rcs=[0, 3])       # chunk 2 exits 3 at ~6 s, before any tick
        self.assertEqual(r["samples"], [])
        self.assertEqual(self.reconcile_args, (2, 1))        # both ledgers, one integrity failure
        tail = r["tail_interval"]
        self.assertEqual(tail["interval_delivered"], 20)
        self.assertAlmostEqual(tail["elapsed_s"], 6.0, delta=0.3)
        self.assertAlmostEqual(tail["interval_eps"], 20 / tail["elapsed_s"], delta=0.1)
        self.assertTrue(any("integrity failure" in n for n in r["notes"]))

    @staticmethod
    def _gaps(samples):
        ts = [smp["t_s"] for smp in samples]
        return [round(b - a, 1) for a, b in zip(ts, ts[1:])]

    def test_stalled_tick_uses_the_real_window_and_does_not_cluster_catch_up_samples(self):
        # duration 60 s, tick every 10 s, the loop stalls at ~5 s for 30 s (first tick observed at ~35 s).
        # 70 deliveries over ~35 s are ~2 eps (nominal 10 s would say 7) and the missed ticks are skipped.
        r = self.execute(60, 10, [3], events=35, stall=(5, 30))
        first = r["samples"][0]
        self.assertAlmostEqual(first["t_s"], 35.0, delta=0.3)
        self.assertEqual(first["interval_delivered"], 70)
        self.assertAlmostEqual(first["interval_eps"], 70 / first["t_s"], delta=0.05)   # ~2.0, not 7.0
        self.assertLess(first["interval_eps"], 2.5)
        self.assertTrue(all(g >= 9.0 for g in self._gaps(r["samples"])), self._gaps(r["samples"]))  # no cluster
        self.assertTrue(any("2 sample tick(s) were missed" in n for n in r["notes"]), r["notes"])
        # report schema unchanged: the same keys as an on-time sample
        on_time = self.execute(30, 10, [1], events=10)
        self.assertEqual(set(first), set(on_time["samples"][0]))

    def test_on_time_ticks_keep_their_nominal_rate_and_skip_nothing(self):
        r = self.execute(30, 10, [1], events=10)
        self.assertEqual(self._gaps(r["samples"]), [10.0, 10.0][: len(r["samples"]) - 1])
        for smp in r["samples"]:
            self.assertAlmostEqual(smp["interval_eps"], smp["interval_delivered"] / 10.0, delta=0.4)
        self.assertFalse(any("missed" in n for n in r["notes"]))

    def test_conservation_and_no_clustering_across_stall_layouts(self):
        layouts = [(60, 10, [3], 35, (5, 30)), (20, 10, [2], 7, (12, 20)), (30, 10, [4], 9, (28, 15)),
                   (60, 10, [3], 35, None), (12, 10, [4, 5, 3], 10, None)]
        for duration, interval, lengths, events, stall in layouts:
            with self.subTest(duration=duration, stall=stall):
                r = self.execute(duration, interval, lengths, events=events, stall=stall)
                reported = sum(smp["interval_accepted"] for smp in r["samples"])
                reported += (r["tail_interval"] or {}).get("interval_accepted", 0)
                self.assertEqual(reported, events * self.reconcile_args[0])     # each chunk exactly once
                self.assertTrue(all(g >= 0.9 * interval for g in self._gaps(r["samples"])), self._gaps(r["samples"]))
                self.assertTrue(all("rss_kb" in smp for smp in r["samples"]))   # samples keep their observations
                if r["tail_interval"]:
                    self.assertNotIn("rss_kb", r["tail_interval"])              # the tail is never a sample

    def test_a_sample_just_before_the_next_tick_is_not_followed_by_a_near_empty_one(self):
        # First tick observed at ~19.9-20.0 s (ticks 10 and 20 both passed or nearly): the next grid tick would give
        # a window of 0.0-0.1 s. It is merged: no near-empty observation, real windows afterwards.
        for stall in [(9.0, 10.9), (9.5, 10.4), (9.9, 9.95), (5.0, 14.95), (8.0, 11.9)]:
            with self.subTest(stall=stall):
                r = self.execute(40, 10, [3], events=35, stall=stall)
                gaps = self._gaps(r["samples"])
                self.assertTrue(all(g >= 5.0 for g in gaps), gaps)             # nothing closer than half an interval
                self.assertGreaterEqual(r["samples"][0]["t_s"], 19.0)
                for smp in r["samples"]:
                    if smp["interval_delivered"]:
                        self.assertGreater(smp["interval_eps"], 0)
                reported = sum(smp["interval_accepted"] for smp in r["samples"])
                reported += (r["tail_interval"] or {}).get("interval_accepted", 0)
                self.assertEqual(reported, 35 * self.reconcile_args[0])        # tail conservation holds
                merged = [n for n in r["notes"] if "merged into it" in n]
                self.assertEqual(len(merged), 1, r["notes"])
                self.assertFalse(any("were missed" in n for n in r["notes"]), r["notes"])  # no invented missed count

    def test_on_time_grid_is_unchanged_by_the_close_pair_rule(self):
        r = self.execute(40, 10, [1], events=10)
        self.assertEqual(self._gaps(r["samples"]), [10.0, 10.0, 10.0])
        self.assertEqual(r["samples"][0]["t_s"], 10.0)
        self.assertFalse(any(("missed" in n) or ("merged" in n) for n in r["notes"]), r["notes"])

    def test_stall_before_the_end_does_not_dilute_or_inflate_the_tail(self):
        r = self.execute(40, 10, [3], events=35, stall=(8, 25))   # tick at ~33 s, run ends at 40 s
        tail = r["tail_interval"]
        if tail:
            self.assertAlmostEqual(tail["interval_eps"], tail["interval_delivered"] / tail["elapsed_s"], delta=0.05)

    def test_markdown_renders_the_final_partial_interval(self):
        r = self.execute(12, 10, [4, 5, 3])
        rep = {"verdict": "PASS", "label": "t", "git": {"rev": "abc", "dirty": False},
               "binaries": {"daemon_sha256": "d", "load_harness_sha256": "h"}, "host": "x", "started_utc": "z",
               "parameters": {"duration_s": 12}, "actual_duration_s": r["actual_duration_s"],
               "totals": {"submitted": 30}, "thresholds": [], "samples": r["samples"], "notes": r["notes"],
               "tail_interval": r["tail_interval"]}
        md = s.render_markdown(rep)
        self.assertIn("## Final partial interval", md)
        self.assertNotIn("## Final partial interval", s.render_markdown({**rep, "tail_interval": None}))

    def test_forward_wall_step_does_not_end_the_run_early_or_dilute_eps(self):
        # +120 s wall step after ~1 s of a 60 s run: a wall-clock deadline would end the run at ~1 s.
        r = self.execute(60, 20, [5], wall_step=(1, 120))
        self.assertAlmostEqual(self.clock.now - self.clock.t0, 60.0, delta=1.0)
        self.assertAlmostEqual(r["actual_duration_s"], 60.0, delta=1.0)
        self.assertEqual(len(r["samples"]), 3)
        self.assertEqual([x["t_s"] for x in r["samples"]], [20.0, 40.0, 60.0])
        self.assertEqual(self.reconcile_args[0], 12)        # ledgers for the whole 60 s, not ~1 s

    def test_backward_wall_step_does_not_extend_the_run(self):
        r = self.execute(60, 20, [5], wall_step=(10, -300))
        self.assertAlmostEqual(self.clock.now - self.clock.t0, 60.0, delta=1.0)   # real elapsed, not 360 s
        self.assertAlmostEqual(r["actual_duration_s"], 60.0, delta=1.0)
        self.assertEqual([x["t_s"] for x in r["samples"]], [20.0, 40.0, 60.0])

    def test_tail_denominator_ignores_wall_steps_in_both_directions(self):
        for delta in (120, -300):
            with self.subTest(delta=delta):
                r = self.execute(12, 10, [4, 5, 3], wall_step=(11, delta))   # step lands before the final chunk
                tail = r["tail_interval"]
                self.assertAlmostEqual(tail["elapsed_s"], 2.0, delta=0.2)
                self.assertGreater(tail["interval_eps"], 4.0)
                self.assertAlmostEqual(r["actual_duration_s"], 12.0, delta=0.3)

    def test_on_time_run_is_identical_with_and_without_a_wall_step_control(self):
        base = self.execute(12, 10, [4, 5, 3])
        stepped = self.execute(12, 10, [4, 5, 3], wall_step=(3, 500))
        self.assertEqual(base["samples"], stepped["samples"])
        self.assertEqual(base["tail_interval"], stepped["tail_interval"])
        self.assertAlmostEqual(base["actual_duration_s"], stepped["actual_duration_s"], places=6)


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


class _FakeSock:
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def settimeout(self, t): pass
    def connect(self, p): raise OSError("never ready")


class DaemonReadyDeadline(unittest.TestCase):
    """start_daemon's 30 s ready deadline with a fake daemon process, fake socket and fake clocks."""

    def attempt(self, wall_step):
        clock = _FakeClock(wall_step=wall_step)
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        a = s.build_parser().parse_args(["--daemon", "/x", "--load-harness", "/x", "--duration-s", "60",
                                         "--out-dir", str(tmp)])
        run = s.Run(a)
        (tmp / "fornax.sock").write_text("")                  # exists, but connect always fails
        with mock.patch.object(s, "time", clock), mock.patch.object(s.tempfile, "mkdtemp", lambda **k: str(tmp)), \
                mock.patch.object(s, "free_port", lambda: 1), \
                mock.patch.object(s.subprocess, "Popen", lambda *x, **k: _FakeDaemon()), \
                mock.patch.object(s.socket, "socket", lambda *x, **k: _FakeSock()):
            with self.assertRaises(s.RunError) as cm:
                run.start_daemon()
        return clock, str(cm.exception)

    def test_deadline_is_30_monotonic_seconds_without_a_wall_step(self):
        clock, msg = self.attempt(None)
        self.assertIn("not ready within 30 s", msg)
        self.assertAlmostEqual(clock.now - clock.t0, 30.0, delta=0.2)

    def test_forward_wall_step_does_not_cut_the_ready_wait_short(self):
        clock, msg = self.attempt((1, 120))
        self.assertAlmostEqual(clock.now - clock.t0, 30.0, delta=0.2)      # a wall deadline would stop at ~1 s

    def test_backward_wall_step_does_not_extend_the_ready_wait(self):
        clock, msg = self.attempt((1, -300))
        self.assertAlmostEqual(clock.now - clock.t0, 30.0, delta=0.2)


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

    def test_run_level_percentiles_pool_only_events_with_a_measured_latency(self):
        rows = [{"id": "w1", "outcome": "within_budget", "latency_ms": 1.0},
                {"id": "w2", "outcome": "within_budget", "latency_ms": 3.0},
                {"id": "w3", "outcome": "within_budget", "latency_ms": 5.0},
                {"id": "l1", "outcome": "late", "latency_ms": 100.0},
                {"id": "ln", "outcome": "late", "latency_ms": None},          # durable, latency unknown: excluded
                {"id": "x1", "outcome": "lost"},                              # never durable: excluded
                {"id": "x2", "outcome": "unresolved_miss"},                   # excluded
                {"id": "e1", "outcome": "refused_at_connect"},                # not admitted: excluded
                {"id": "e2", "outcome": "write_failed"},                      # not admitted: excluded
                {"id": "e3", "outcome": "submit_error"}]                      # not admitted: excluded
        with tempfile.TemporaryDirectory() as d:
            totals, loss = s.reconcile(self._db(d, ["w1", "w2", "w3", "l1", "ln", "x2"]), [self._ledger(d, rows)])
        # pooled over exactly [1.0, 3.0, 5.0, 100.0] (a stray 0.0 for the unknown-latency event would move p50 to 3.0)
        self.assertEqual((totals["p50_ms"], totals["p99_ms"], totals["max_ms"]), (5.0, 100.0, 100.0))
        # `submitted` in Totals counts every ledger id, submit errors included (unlike the per-chunk `accepted`)
        self.assertEqual((totals["submitted"], totals["submit_errors"]), (10, 3))
        # accepted AND in the store: w1, w2, w3, l1, ln and x2 (an unresolved_miss is an accepted outcome; existing
        # arithmetic, unchanged here)
        self.assertEqual(totals["committed"], 6)
        self.assertEqual((loss["lost"], loss["missing_in_store"], loss["unresolved_misses"]), (1, 1, 1))
        # an excluded outcome never leaks a latency into the pool, even if one is present on the row
        with tempfile.TemporaryDirectory() as d:
            noisy = [{"id": "a", "outcome": "within_budget", "latency_ms": 2.0},
                     {"id": "b", "outcome": "lost", "latency_ms": 9999.0},
                     {"id": "c", "outcome": "refused_at_connect", "latency_ms": 9999.0}]
            t2, _ = s.reconcile(self._db(d, ["a"]), [self._ledger(d, noisy)])
        self.assertEqual((t2["p99_ms"], t2["max_ms"]), (2.0, 2.0))

    def test_report_text_states_the_run_level_population_and_what_accepted_means(self):
        rep = {"verdict": "PASS", "label": "t", "git": {"rev": "abc", "dirty": False},
               "binaries": {"daemon_sha256": "d", "load_harness_sha256": "h"}, "host": "x", "started_utc": "z",
               "parameters": {"duration_s": 1}, "actual_duration_s": 1.0, "totals": {"submitted": 1},
               "thresholds": [], "notes": [], "samples": [{"t_s": 1.0}]}
        md = s.render_markdown(rep)
        self.assertNotIn("pooled over every ledger event", md)
        self.assertIn("pooled only over ledger events with a measured latency", md)
        self.assertIn("lost, not-admitted, unresolved and late-without-latency events are excluded", md)
        self.assertIn("events the socket accepted", md)
        self.assertIn("`submitted` in Totals counts every ledger id including submit errors", md)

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
