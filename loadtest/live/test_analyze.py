#!/usr/bin/env python3
"""Tests for analyze.py and flood.py on hand-written data with known answers.

Run: python3 loadtest/live/test_analyze.py
"""
import csv
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze  # noqa: E402
import flood  # noqa: E402

START = 1_000_000  # wall-clock second of the scenario start
HEADER = ["metric_name", "timestamp", "metric_value", "extra_tags"]


def k6_rows(step, n_ok, n_fail, latency_ms, phase="hold", cls="503"):
    """journey_* rows for one step, all at a second inside that step."""
    ts = START + step * 15 + 10
    rows = []
    for _ in range(n_ok):
        tags = f"journey=refresh&step={step}&phase={phase}"
        rows.append(["journey_ms", ts, latency_ms, tags])
        rows.append(["journey_ok", ts, 1, tags])
    for _ in range(n_fail):
        tags = f"journey=refresh&step={step}&phase={phase}"
        rows.append(["journey_ms", ts, latency_ms, tags])
        rows.append(["journey_ok", ts, 0, tags])
        rows.append(["journey_fail", ts, 1, f"{tags}&cls={cls}"])
    return rows


class AnalyzeTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        # Ramp: 10/s + 10/s per step, 3 steps of 5 s ramp + 10 s hold.
        rows = []
        rows += k6_rows(0, 100, 0, 5.0)  # healthy
        rows += k6_rows(1, 196, 4, 80.0)  # 2% errors, p99 80 ms
        rows += k6_rows(2, 100, 200, 900.0)  # collapse
        rows += k6_rows(1, 0, 50, 1.0, phase="ramp")  # ramp seconds: ignored
        rows.append(["dropped_iterations", START + 15 + 10, 3, ""])
        self.raw = os.path.join(self.dir, "raw.csv")
        with open(self.raw, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(HEADER)
            w.writerows(rows)
        self.summary = os.path.join(self.dir, "summary.json")
        with open(self.summary, "w") as f:
            json.dump({"started_at": START * 1000}, f)
        self.sampler = os.path.join(self.dir, "sampler.csv")
        with open(self.sampler, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(
                ["ts", "alive", "pid", "cpu_ticks", "clk_tck", "rss_kb", "threads", "fds",
                 "mem_available_kb", "disk_writes", "disk_write_sectors", "load1"]
            )
            # Step 0 hold: 150 ticks/s at 100 ticks/s = 150% CPU, 20 writes/s.
            for i, sec in enumerate(range(START + 5, START + 15)):
                w.writerow([sec, 1, 7, 150 * i, 100, 2048 + i, 9, 30, 4_000_000, 20 * i, 0, 1.0])
            # Step 2 hold: the process is gone.
            for sec in range(START + 35, START + 45):
                w.writerow([sec, 0, "", "", 100, "", "", "", 4_000_000, 0, 0, 1.0])

    def run_analyze(self, budget):
        args = analyze.argparse.Namespace(
            raw=self.raw, summary=self.summary, sampler=self.sampler, journey="refresh",
            start_rate=10, step_rate=10, steps=3, hold_s=10, ramp_s=5, budget_ms=budget,
            out=os.path.join(self.dir, "out.json"),
        )
        return analyze.analyze(args)

    def test_hold_rows_rates_and_errors(self):
        r = self.run_analyze(budget=100)
        s0, s1, s2 = r["steps"]
        self.assertEqual(s0["offered_rps"], 10)
        self.assertEqual(s0["ok_rps"], 10.0)
        self.assertEqual(s0["error_ratio"], 0.0)
        # The 50 failures tagged "ramp" in step 1 are not counted.
        self.assertEqual(s1["completed_rps"], 20.0)
        self.assertEqual(s1["error_ratio"], 0.02)
        self.assertEqual(s1["fail_classes"], {"503": 4})
        self.assertEqual(s1["dropped"], 3)
        self.assertAlmostEqual(s2["error_ratio"], 200 / 300, places=4)

    def test_percentiles_are_nearest_rank(self):
        self.assertEqual(analyze.percentile([1, 2, 3, 4], 50), 2)
        self.assertEqual(analyze.percentile([1, 2, 3, 4], 99), 4)
        self.assertIsNone(analyze.percentile([], 99))

    def test_knees(self):
        r = self.run_analyze(budget=100)
        self.assertEqual(r["error_knee_rps"], 20)
        self.assertEqual(r["collapse_rps"], 30)
        self.assertEqual(r["latency_knee_rps"], 30)  # step 2: p99 900 ms
        self.assertEqual(r["sustained_rps"], 10)
        r = self.run_analyze(budget=50)
        self.assertEqual(r["latency_knee_rps"], 20)

    def test_two_generators_add_up(self):
        # A second generator with the same rows: every step doubles, rates add.
        raw2 = os.path.join(self.dir, "raw2.csv")
        with open(self.raw) as src, open(raw2, "w") as dst:
            dst.write(src.read())
        args = analyze.argparse.Namespace(
            raw=[self.raw, raw2], summary=[self.summary, self.summary], sampler=None,
            gen_sampler=[], journey="refresh", start_rate=10, step_rate=10, steps=3,
            hold_s=10, ramp_s=5, budget_ms=100, out=os.path.join(self.dir, "out2.json"),
        )
        r = analyze.analyze(args)
        s0, s1 = r["steps"][0], r["steps"][1]
        self.assertEqual(s0["ok_rps"], 20.0)
        self.assertEqual(s1["completed_rps"], 40.0)
        self.assertEqual(s1["error_ratio"], 0.02)
        self.assertEqual(s1["fail_classes"], {"503": 8})
        self.assertEqual(s1["dropped"], 6)

    def test_server_columns(self):
        r = self.run_analyze(budget=100)
        s0 = r["steps"][0]
        self.assertEqual(s0["server_cpu_pct_mean"], 150.0)
        self.assertEqual(s0["disk_write_iops_mean"], 20.0)
        self.assertTrue(s0["server_alive"])
        self.assertFalse(r["steps"][2]["server_alive"])

    def test_rates_list_gives_each_step_its_offered_rate(self):
        # A #913 ladder step list (stress.js RATES_PM): offered rates are the list's.
        args = analyze.argparse.Namespace(
            raw=self.raw, summary=self.summary, sampler=self.sampler, journey="refresh",
            start_rate=0, step_rate=0, steps=3, hold_s=10, ramp_s=5, budget_ms=100,
            rates="2.5,5,10", out=os.path.join(self.dir, "out3.json"),
        )
        r = analyze.analyze(args)
        self.assertEqual([s["offered_rps"] for s in r["steps"]], [2.5, 5, 10])
        # dropped_ratio uses the listed rate: 3 dropped of 5/s x 10 s.
        self.assertEqual(r["steps"][1]["dropped_ratio"], 0.06)
        args.rates = "1,2"
        with self.assertRaises(SystemExit):
            analyze.analyze(args)

    def test_disk_write_bytes(self):
        r = self.run_analyze(budget=100)
        # The sampler wrote 0 sectors: 0 MB/s, not missing.
        self.assertEqual(r["steps"][0]["disk_write_mbps_mean"], 0.0)

    def summary_ended(self, name, ended_s):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            json.dump({"started_at": START * 1000, "ended_at": ended_s * 1000}, f)
        return path

    def test_a_step_whose_hold_the_run_did_not_reach_is_not_complete(self):
        # #913: k6 stopped 1 s into step 1's hold (Ory, 2026-11-25): its 23 journeys
        # are not a step. Holds end at START + 15, + 30, + 45.
        self.summary = self.summary_ended("cut.json", START + 31)
        r = self.run_analyze(budget=100)
        self.assertEqual([s["hold_complete"] for s in r["steps"]], [True, True, False])
        self.summary = self.summary_ended("full.json", START + 45)
        r = self.run_analyze(budget=100)
        self.assertEqual([s["hold_complete"] for s in r["steps"]], [True, True, True])

    def test_every_generator_must_reach_the_hold_end(self):
        raw2 = os.path.join(self.dir, "raw2.csv")
        with open(self.raw) as src, open(raw2, "w") as dst:
            dst.write(src.read())
        args = analyze.argparse.Namespace(
            raw=[self.raw, raw2],
            summary=[self.summary_ended("g1.json", START + 50), self.summary_ended("g2.json", START + 40)],
            sampler=None, gen_sampler=[], journey="refresh", start_rate=10, step_rate=10, steps=3,
            hold_s=10, ramp_s=5, budget_ms=100, out=os.path.join(self.dir, "out4.json"),
        )
        r = analyze.analyze(args)
        self.assertEqual([s["hold_complete"] for s in r["steps"]], [True, True, False])

    def test_a_summary_without_an_end_marks_no_step(self):
        # A summary from before ended_at: the steps are as complete as before.
        r = self.run_analyze(budget=100)
        self.assertEqual([s.get("hold_complete") for s in r["steps"]], [None, None, None])

    def test_error_free_rate_is_the_highest_step_served_without_an_error(self):
        # Step 1 has 2% errors. The p99 budget does not matter for this rate.
        self.assertEqual(self.run_analyze(budget=1)["error_free_rps"], 10)

    def test_error_free_rate_needs_the_offered_load_to_start(self):
        # 20 dropped of 100: the step has no failed journey, but it did not serve its rate.
        with open(self.raw, "a", newline="") as f:
            csv.writer(f).writerow(["dropped_iterations", START + 10, 20, ""])
        self.assertIsNone(self.run_analyze(budget=100)["error_free_rps"])


class FloodTest(unittest.TestCase):
    """A login-flood run: step 0 refresh alone, step 1 refresh + flood, step 2 flood alone."""

    SUSTAINED = {"login": 40, "refresh": 20}
    RATES = {"login": [0, 80, 80], "refresh": [10, 10, 0]}

    def grade(self, logins=(200, 380), quiet_ms=20.0, flood_ms=40.0, flood_ok=100, flood_failed=0,
              dropped=0, cls="login_submit:503", offered_logins=800):
        """Holds are 10 s: 100 refreshes and 800 logins are offered in each."""
        rows = []

        def add(journey, step, n_ok, n_fail, ms):
            ts = START + step * 15 + 10
            tags = f"journey={journey}&step={step}&phase=hold"
            for i in range(n_ok + n_fail):
                rows.append(["journey_ms", ts, ms, journey, tags])
                rows.append(["journey_ok", ts, int(i < n_ok), journey, tags])
                if i >= n_ok:
                    rows.append(["journey_fail", ts, 1, journey, f"{tags}&cls={cls}"])

        add("refresh", 0, 100, 0, quiet_ms)
        add("refresh", 1, flood_ok, flood_failed, flood_ms)
        for step, served in enumerate(logins, start=1):
            add("login", step, served, offered_logins - served, 300.0)
        rows.append(["dropped_iterations", START + 25, dropped, "refresh", ""])
        with tempfile.TemporaryDirectory() as d:
            raw, summary = os.path.join(d, "raw.csv"), os.path.join(d, "summary.json")
            with open(raw, "w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["metric_name", "timestamp", "metric_value", "scenario", "extra_tags"])
                w.writerows(rows)
            with open(summary, "w") as f:
                json.dump({"started_at": START * 1000, "ended_at": (START + 45) * 1000,
                           "flood": {"sustained": self.SUSTAINED, "rates": self.RATES,
                                     "hold_s": 10, "ramp_s": 5}}, f)
            return flood.grade(raw, summary)

    def test_both_budgets_met_at_their_limits(self):
        # Spec: 40/s sustained, 80/s offered, at least 36/s served; p99 20 ms -> 40 ms.
        r = self.grade(logins=(200, 360))
        self.assertEqual(r["goodput"]["served_rps"], 36.0)
        self.assertEqual(r["goodput"]["needed_rps"], 36.0)
        self.assertTrue(r["goodput"]["met"])
        self.assertEqual(r["side"]["refresh"]["quiet_p99_ms"], 20.0)
        self.assertEqual(r["side"]["refresh"]["flood_p99_ms"], 40.0)
        self.assertTrue(r["side"]["refresh"]["met"])
        self.assertTrue(r["met"])

    def test_goodput_counts_only_served_logins_of_the_flood_alone(self):
        # Step 1's logins share the server with refresh and are not graded.
        r = self.grade(logins=(400, 359))
        self.assertEqual(r["goodput"]["served_rps"], 35.9)
        self.assertFalse(r["goodput"]["met"])
        self.assertFalse(r["met"])

    def test_side_journey_p99_above_twice_the_quiet_p99_misses(self):
        r = self.grade(flood_ms=40.1)
        self.assertFalse(r["side"]["refresh"]["met"])
        self.assertTrue(r["goodput"]["met"])
        self.assertFalse(r["met"])

    def test_side_journey_failures_above_one_percent_miss(self):
        self.assertTrue(self.grade(flood_ok=99, flood_failed=1)["side"]["refresh"]["met"])
        r = self.grade(flood_ok=98, flood_failed=2)["side"]["refresh"]
        self.assertEqual(r["flood_failure_ratio"], 0.02)
        self.assertFalse(r["met"])

    def test_side_journeys_that_never_started_are_failures(self):
        # k6 had no free VU for 5 of the 100: they are not in finished journeys.
        r = self.grade(flood_ok=95, dropped=5)["side"]["refresh"]
        self.assertEqual(r["flood_failure_ratio"], 0.05)
        self.assertFalse(r["met"])

    def test_a_side_journey_without_data_misses(self):
        self.assertFalse(self.grade(flood_ok=0)["side"]["refresh"]["met"])

    def test_an_overloaded_quiet_step_gives_no_verdict(self):
        r = flood.side_verdict({"p99_ms": 500.0, "failure_ratio": 0.2}, {"p99_ms": 600.0, "failure_ratio": 0.0},
                               {"finished_ratio": 1.0})
        self.assertFalse(r["met"])
        self.assertIn("without the flood", r["note"])
        self.assertIn("**not graded**", flood.verdict_line("`refresh`", r, ""))

    def test_a_side_journey_beside_a_flood_that_never_came_gives_no_verdict(self):
        r = self.grade(logins=(5, 380), offered_logins=759)["side"]["refresh"]
        self.assertFalse(r["met"])
        self.assertIn("no full flood", r["note"])
        self.assertIsNone(self.grade(offered_logins=760)["side"]["refresh"]["note"])

    def test_logins_refused_by_something_other_than_the_gate_are_named(self):
        self.assertIsNone(self.grade()["goodput"]["note"])
        self.assertIsNone(self.grade(cls="login_page:e1050")["goodput"]["note"])
        # 401: the login form again, which is how a per-IP or per-account limit answers.
        r = self.grade(cls="login_submit:401")
        self.assertIn("login_submit:401", r["goodput"]["note"])
        self.assertFalse(r["goodput"]["met"])

    def test_the_report_states_both_verdicts(self):
        text = flood.markdown(self.grade(flood_ms=50.0))
        self.assertIn("Login goodput past saturation: **met**", text)
        self.assertIn("`refresh` during the flood: **missed**", text)


if __name__ == "__main__":
    unittest.main()
