#!/usr/bin/env python3
"""Tests for learner_rss.py, the verdict of the learner round (cluster-learner.sh,
cluster-membership-changes task 4.4). Each case builds the samples, events, members
and logs of a round in memory; nothing is read from AWS.

Usage: python3 -I loadtest/live/test_learner_rss.py
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import learner_rss  # noqa: E402

MIB = 1024  # KiB
T_ADD = 10_000.0
T_PROMOTED = T_ADD + 400.0
BASE = 300 * MIB  # RssAnon at rest, KiB
LEARNER_BASE = 40 * MIB


def samples(start, end, anon=BASE, pid=100, alive=1, step=1.0, **over):
    """1 Hz sampler rows from start to end inclusive. anon is a value or a
    function of ts; over maps ts to a dict of column overrides."""
    rows = []
    ts = start
    while ts <= end + 1e-9:
        value = anon(ts) if callable(anon) else anon
        row = {
            "ts": ts,
            "alive": alive,
            "pid": pid if alive else None,
            "rss_kb": None if value is None else value + 20 * MIB,
            "rss_anon_kb": value,
            "rss_file_kb": None if value is None else 20 * MIB,
            "mem_available_kb": 3_000_000,
        }
        row.update(over.get(ts, {}))
        rows.append(row)
        ts += step
    return rows


def members(leader=1, learner_lag=None, learner_role="learner"):
    body = {
        "leader_id": leader,
        "voters": [
            {"node_id": i, "role": "voter", "matched_index": 100, "lag": 0} for i in (1, 2, 3)
        ],
        "learners": [],
        "joint": False,
    }
    if learner_lag is not None:
        member = {"node_id": 4, "role": learner_role, "matched_index": 1, "lag": learner_lag}
        if learner_role == "voter":
            body["voters"].append(member)
        else:
            body["learners"].append(member)
    return body


def poll(start, end, leader=1, lag_at=lambda ts: None):
    """Members polls at 1 Hz; lag_at gives node 4's lag (None: not a member)."""
    out = []
    ts = start
    while ts <= end:
        out.append({"ts": ts, "ok": True, "members": members(leader, lag_at(ts))})
        ts += 1.0
    return out


def default_events():
    return {
        "learner_start": (T_ADD - 180, ""),
        "add_start": (T_ADD, ""),
        "add_done": (T_ADD + 200, "0"),
        "promote_start": (T_ADD + 201, ""),
        "promote_done": (T_PROMOTED, "0"),
        "end": (T_PROMOTED + 310, ""),
    }


def round_data(leader_anon=BASE, learner_anon=LEARNER_BASE, **kw):
    """A clean round: node 1 leads, node 4 is added at T_ADD and promoted at T_PROMOTED."""
    nodes = {
        1: samples(T_ADD - 400, T_PROMOTED + 310, leader_anon),
        2: samples(T_ADD - 400, T_PROMOTED + 310, BASE + 5 * MIB),
        3: samples(T_ADD - 400, T_PROMOTED + 310, BASE + 7 * MIB),
        4: samples(T_ADD - 400, T_ADD - 181, None, alive=0)
        + samples(T_ADD - 180, T_PROMOTED + 310, learner_anon, pid=400),
    }
    data = {
        "nodes": nodes,
        "events": default_events(),
        "members": poll(T_ADD - 120, T_PROMOTED + 310,
                        lag_at=lambda ts: None if ts < T_ADD + 2 else (
                            900_000 if ts < T_ADD + 150 else 0)),
        "logs": {},
    }
    data.update(kw)
    return data


def analyze(data):
    return learner_rss.analyze(data["nodes"], data["events"], data["members"], data["logs"],
                               learner=4)


def peak_at(ts_peak, value, base=BASE):
    return lambda ts: base + value if ts == ts_peak else base


class Verdict(unittest.TestCase):
    def test_a_clean_round_passes(self):
        r = analyze(round_data())
        self.assertEqual(r["verdict"], "PASS", r)
        self.assertEqual(r["leader"], 1)
        self.assertEqual(r["nodes"]["1"]["rise_mib"], 0.0)
        self.assertEqual(r["nodes"]["4"]["rise_mib"], 0.0)
        self.assertEqual(r["void_reasons"], [])

    def test_a_rise_of_exactly_512_mib_passes(self):
        r = analyze(round_data(leader_anon=peak_at(T_ADD + 30, 512 * MIB)))
        self.assertEqual(r["nodes"]["1"]["rise_mib"], 512.0)
        self.assertEqual(r["verdict"], "PASS", r)

    def test_a_rise_of_512_mib_and_1_kib_fails(self):
        r = analyze(round_data(leader_anon=peak_at(T_ADD + 30, 512 * MIB + 1)))
        self.assertEqual(r["verdict"], "FAIL", r)
        self.assertTrue(any("leader" in reason and "512" in reason for reason in r["reasons"]),
                        r["reasons"])

    def test_the_learner_rise_is_judged_too(self):
        r = analyze(round_data(learner_anon=peak_at(T_ADD + 300, 600 * MIB, LEARNER_BASE)))
        self.assertEqual(r["verdict"], "FAIL", r)
        self.assertAlmostEqual(r["nodes"]["4"]["rise_mib"], 600.0)
        self.assertTrue(any("learner" in reason for reason in r["reasons"]), r["reasons"])

    def test_the_leader_is_the_members_leader_at_the_add(self):
        data = round_data(members=poll(T_ADD - 120, T_PROMOTED + 310, leader=2))
        data["nodes"][2] = samples(T_ADD - 400, T_PROMOTED + 310,
                                   peak_at(T_ADD + 30, 700 * MIB))
        r = analyze(data)
        self.assertEqual(r["leader"], 2)
        self.assertEqual(r["verdict"], "FAIL", r)
        self.assertEqual(r["nodes"]["1"]["role"], "voter")
        self.assertEqual(r["nodes"]["2"]["role"], "leader")

    def test_the_other_voters_are_reported_but_not_judged(self):
        data = round_data()
        data["nodes"][3] = samples(T_ADD - 400, T_PROMOTED + 310, peak_at(T_ADD + 30, 900 * MIB))
        r = analyze(data)
        self.assertEqual(r["verdict"], "PASS", r)
        self.assertAlmostEqual(r["nodes"]["3"]["rise_mib"], 900.0)


class Baseline(unittest.TestCase):
    def test_the_median_baseline_resists_a_spike(self):
        anon = lambda ts: BASE + 60 * MIB if ts == T_ADD - 30 else BASE  # noqa: E731
        r = analyze(round_data(leader_anon=anon))
        self.assertEqual(r["nodes"]["1"]["baseline_kib"], BASE)
        self.assertEqual(r["verdict"], "PASS", r)

    def test_a_sample_before_the_baseline_window_is_not_in_it(self):
        anon = lambda ts: BASE - 200 * MIB if ts < T_ADD - 60 else BASE  # noqa: E731
        r = analyze(round_data(leader_anon=anon))
        self.assertEqual(r["nodes"]["1"]["baseline_kib"], BASE)
        self.assertEqual(r["nodes"]["1"]["baseline_rows"], 60)

    def test_the_sample_at_the_add_is_in_the_window_not_the_baseline(self):
        r = analyze(round_data(leader_anon=peak_at(T_ADD, 100 * MIB)))
        self.assertEqual(r["nodes"]["1"]["baseline_kib"], BASE)
        self.assertAlmostEqual(r["nodes"]["1"]["rise_mib"], 100.0)

    def test_the_last_sample_of_the_window_counts_and_the_next_does_not(self):
        r = analyze(round_data(leader_anon=peak_at(T_PROMOTED + 300, 100 * MIB)))
        self.assertAlmostEqual(r["nodes"]["1"]["rise_mib"], 100.0)
        r = analyze(round_data(leader_anon=peak_at(T_PROMOTED + 301, 900 * MIB)))
        self.assertEqual(r["nodes"]["1"]["rise_mib"], 0.0)
        self.assertEqual(r["verdict"], "PASS", r)

    def test_the_retained_rise_is_the_last_minute_against_the_baseline(self):
        anon = lambda ts: BASE + 30 * MIB if ts > T_PROMOTED + 240 else BASE  # noqa: E731
        r = analyze(round_data(leader_anon=anon))
        self.assertAlmostEqual(r["nodes"]["1"]["retained_mib"], 30.0)

    def test_vmrss_and_rssfile_rises_are_informational(self):
        data = round_data()
        for row in data["nodes"][1]:
            if row["ts"] == T_ADD + 50:
                row["rss_file_kb"] += 2000 * MIB
                row["rss_kb"] += 2000 * MIB
        r = analyze(data)
        self.assertEqual(r["verdict"], "PASS", r)
        self.assertAlmostEqual(r["nodes"]["1"]["file_rise_mib"], 2000.0)
        self.assertAlmostEqual(r["nodes"]["1"]["vmrss_rise_mib"], 2000.0)

    def test_the_lowest_mem_available_is_reported(self):
        data = round_data()
        data["nodes"][4][-50]["mem_available_kb"] = 123_456
        r = analyze(data)
        self.assertEqual(r["nodes"]["4"]["min_mem_available_kib"], 123_456)


class Void(unittest.TestCase):
    def assert_void(self, data, word):
        r = analyze(data)
        self.assertEqual(r["verdict"], "VOID", r)
        self.assertTrue(any(word in reason for reason in r["void_reasons"]), r["void_reasons"])

    def test_a_gap_over_5_s_is_void(self):
        data = round_data()
        data["nodes"][1] = [row for row in data["nodes"][1]
                            if not T_ADD + 100 < row["ts"] < T_ADD + 106.5]
        self.assert_void(data, "gap")

    def test_a_gap_of_5_s_is_not_void(self):
        data = round_data()
        data["nodes"][1] = [row for row in data["nodes"][1]
                            if not T_ADD + 100 < row["ts"] < T_ADD + 105]
        self.assertEqual(analyze(data)["verdict"], "PASS")

    def test_a_pid_change_in_the_baseline_is_void(self):
        data = round_data()
        for row in data["nodes"][1]:
            if row["ts"] >= T_ADD - 20:
                row["pid"] = 101
        self.assert_void(data, "pid")

    def test_a_leader_change_is_void(self):
        data = round_data()
        for sample in data["members"]:
            if sample["ts"] >= T_ADD + 250:
                sample["members"]["leader_id"] = 3
        self.assert_void(data, "leader")

    def test_a_noisy_baseline_is_void(self):
        anon = lambda ts: BASE + 65 * MIB if ts == T_ADD - 10 else BASE  # noqa: E731
        self.assert_void(round_data(leader_anon=anon), "baseline")

    def test_too_few_baseline_rows_is_void(self):
        data = round_data()
        data["nodes"][4] = (samples(T_ADD - 400, T_ADD - 41, None, alive=0)
                            + samples(T_ADD - 40, T_PROMOTED + 310, LEARNER_BASE, pid=400))
        self.assert_void(data, "baseline")

    def test_samples_that_end_before_the_window_does_are_void(self):
        data = round_data()
        data["nodes"][4] = [row for row in data["nodes"][4] if row["ts"] <= T_PROMOTED + 200]
        self.assert_void(data, "end")

    def test_no_members_sample_at_the_add_is_void(self):
        data = round_data(members=[])
        self.assert_void(data, "leader")

    def test_a_failed_members_poll_is_skipped(self):
        data = round_data()
        data["members"].insert(5, {"ts": T_ADD - 100, "ok": False, "error": "timeout"})
        self.assertEqual(analyze(data)["verdict"], "PASS")


class Fail(unittest.TestCase):
    def test_a_crash_in_the_window_fails(self):
        data = round_data()
        for row in data["nodes"][1]:
            if row["ts"] >= T_ADD + 100:
                row.update(alive=0, pid=None, rss_anon_kb=None, rss_kb=None, rss_file_kb=None)
        r = analyze(data)
        self.assertEqual(r["verdict"], "FAIL", r)
        self.assertTrue(any("exited" in reason for reason in r["reasons"]), r["reasons"])

    def test_a_restart_in_the_window_fails(self):
        data = round_data()
        for row in data["nodes"][4]:
            if row["ts"] >= T_ADD + 100:
                row["pid"] = 401
        r = analyze(data)
        self.assertEqual(r["verdict"], "FAIL", r)

    def test_the_learner_not_running_before_it_starts_is_ignored(self):
        r = analyze(round_data())
        self.assertEqual(r["verdict"], "PASS", r)

    def test_a_failed_promote_fails(self):
        data = round_data()
        data["events"]["promote_done"] = (T_ADD + 2000, "3")
        r = analyze(data)
        self.assertEqual(r["verdict"], "FAIL", r)
        self.assertTrue(any("promote" in reason for reason in r["reasons"]), r["reasons"])

    def test_a_failed_add_fails(self):
        data = round_data()
        data["events"]["add_done"] = (T_ADD + 900, "1")
        del data["events"]["promote_start"]
        del data["events"]["promote_done"]
        r = analyze(data)
        self.assertEqual(r["verdict"], "FAIL", r)
        self.assertTrue(any("add" in reason for reason in r["reasons"]), r["reasons"])

    def test_a_fail_is_not_hidden_by_a_void_reason(self):
        data = round_data(leader_anon=peak_at(T_ADD + 30, 600 * MIB))
        data["nodes"][2] = [row for row in data["nodes"][2]
                            if not T_ADD + 100 < row["ts"] < T_ADD + 120]
        for sample in data["members"]:
            if sample["ts"] >= T_ADD + 250:
                sample["members"]["leader_id"] = 3
        r = analyze(data)
        self.assertEqual(r["verdict"], "FAIL", r)
        self.assertTrue(r["void_reasons"], r)


class CatchUp(unittest.TestCase):
    def test_catch_up_needs_two_samples_in_a_row(self):
        lags = {T_ADD + 10: 5000, T_ADD + 11: 50, T_ADD + 12: 3000, T_ADD + 13: 80,
                T_ADD + 14: 60}
        data = round_data(members=poll(T_ADD - 120, T_PROMOTED + 310,
                                       lag_at=lambda ts: None if ts < T_ADD + 10
                                       else lags.get(ts, 0)))
        r = analyze(data)
        self.assertAlmostEqual(r["catch_up_s"], 13.0)

    def test_a_lag_of_100_is_caught_up_and_101_is_not(self):
        lags = {T_ADD + 10: 101, T_ADD + 11: 101, T_ADD + 12: 100, T_ADD + 13: 100}
        data = round_data(members=poll(T_ADD - 120, T_PROMOTED + 310,
                                       lag_at=lambda ts: None if ts < T_ADD + 10
                                       else lags.get(ts, 0)))
        self.assertAlmostEqual(analyze(data)["catch_up_s"], 12.0)

    def test_a_failed_poll_between_two_samples_breaks_the_run(self):
        polls = poll(T_ADD - 120, T_PROMOTED + 310,
                     lag_at=lambda ts: None if ts < T_ADD + 10 else (
                         5000 if ts < T_ADD + 20 else 0))
        polls = [p for p in polls if p["ts"] != T_ADD + 21]
        polls.insert(0, {"ts": T_ADD + 20.5, "ok": False, "error": "timeout"})
        polls.sort(key=lambda p: p["ts"])
        r = analyze(round_data(members=polls))
        self.assertAlmostEqual(r["catch_up_s"], 22.0)

    def test_a_learner_that_never_catches_up_has_no_catch_up_time(self):
        data = round_data(members=poll(T_ADD - 120, T_PROMOTED + 310,
                                       lag_at=lambda ts: None if ts < T_ADD + 2 else 5000))
        r = analyze(data)
        self.assertIsNone(r["catch_up_s"])

    def test_a_null_lag_is_not_caught_up(self):
        data = round_data()
        for sample in data["members"]:
            for member in sample["members"]["learners"]:
                member["lag"] = None
        self.assertIsNone(analyze(data)["catch_up_s"])

    def test_the_promote_and_add_times_are_from_the_add(self):
        r = analyze(round_data())
        self.assertAlmostEqual(r["add_s"], 200.0)
        self.assertAlmostEqual(r["promote_s"], 400.0)


class Logs(unittest.TestCase):
    def test_snapshot_build_and_install_come_from_the_logs(self):
        def iso(ts):
            import datetime
            return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ")
        leader_log = [
            f"{iso(T_ADD - 500)}  INFO hearth::cluster::state_machine: snapshot built "
            "snapshot_id=old realms=2 rows=5",
            f"\x1b[2m{iso(T_ADD + 0.5)}\x1b[0m \x1b[32m INFO\x1b[0m hearth::cluster: membership "
            "change: the Raft log was never purged; purging it up to a snapshot before the add",
            f"\x1b[2m{iso(T_ADD + 40.25)}\x1b[0m \x1b[32m INFO\x1b[0m "
            "hearth::cluster::state_machine: snapshot built \x1b[3msnapshot_id\x1b[0m\x1b[2m=\x1b[0m"
            "1-2-3 \x1b[3mrealms\x1b[0m\x1b[2m=\x1b[0m2 \x1b[3mrows\x1b[0m\x1b[2m=\x1b[0m1000123",
        ]
        learner_log = [
            f"{iso(T_ADD + 130.5)}  INFO hearth::cluster::state_machine: snapshot installed "
            "snapshot_id=1-2-3 realms=2 rows=1000123",
        ]
        r = analyze(round_data(logs={1: leader_log, 4: learner_log}))
        self.assertAlmostEqual(r["snapshot"]["built_s"], 40.25, places=3)
        self.assertEqual(r["snapshot"]["built_rows"], 1000123)
        self.assertAlmostEqual(r["snapshot"]["installed_s"], 130.5, places=3)
        self.assertEqual(r["snapshot"]["installed_rows"], 1000123)
        self.assertTrue(r["snapshot"]["purged_before_add"])

    def test_missing_logs_leave_the_snapshot_times_empty(self):
        r = analyze(round_data())
        self.assertIsNone(r["snapshot"]["built_s"])
        self.assertIsNone(r["snapshot"]["installed_s"])
        self.assertEqual(r["verdict"], "PASS")


class Files(unittest.TestCase):
    def write_round(self, d, data):
        with open(os.path.join(d, "events.tsv"), "w") as f:
            for name, (ts, detail) in data["events"].items():
                f.write(f"{name}\t{ts:.3f}\t{detail}\n")
        with open(os.path.join(d, "members.jsonl"), "w") as f:
            for sample in data["members"]:
                f.write(json.dumps(sample) + "\n")
            f.write('{"ts": 1, "ok": tr')  # a line cut off when the poller stopped
        cols = ["ts", "alive", "pid", "cpu_ticks", "clk_tck", "rss_kb", "threads", "fds",
                "mem_available_kb", "disk_writes", "disk_write_sectors", "load1",
                "rss_anon_kb", "rss_file_kb"]
        for node, rows in data["nodes"].items():
            os.makedirs(os.path.join(d, f"node{node}"), exist_ok=True)
            with open(os.path.join(d, f"node{node}", "samples.csv"), "w") as f:
                f.write(",".join(cols) + "\n")
                for row in rows:
                    f.write(",".join("" if row.get(c) is None else str(row.get(c, 0))
                                     for c in cols) + "\n")

    def test_main_reads_a_results_dir_and_writes_the_verdict(self):
        with tempfile.TemporaryDirectory() as d:
            self.write_round(d, round_data())
            code = learner_rss.main([d])
            self.assertEqual(code, 0)
            with open(os.path.join(d, "verdict.json")) as f:
                verdict = json.load(f)
            self.assertEqual(verdict["verdict"], "PASS")
            with open(os.path.join(d, "summary.md")) as f:
                summary = f.read()
            self.assertIn("PASS", summary)
            self.assertIn("RssAnon", summary)

    def test_main_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            self.write_round(d, round_data(leader_anon=peak_at(T_ADD + 30, 600 * MIB)))
            self.assertEqual(learner_rss.main([d]), 1)
        with tempfile.TemporaryDirectory() as d:
            data = round_data()
            for sample in data["members"]:
                if sample["ts"] >= T_ADD + 250:
                    sample["members"]["leader_id"] = 3
            self.write_round(d, data)
            self.assertEqual(learner_rss.main([d]), 3)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(learner_rss.main([d]), 2)


if __name__ == "__main__":
    unittest.main()
