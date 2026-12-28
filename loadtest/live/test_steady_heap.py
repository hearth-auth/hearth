#!/usr/bin/env python3
"""Tests for steady_heap.py on generated runs with known slopes.

Run: python3 loadtest/live/test_steady_heap.py
"""
import contextlib
import io
import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import steady_heap  # noqa: E402

MIB = 2**20
T0 = 1_800_000_000
CAP = 20_000
BLOCK = 32 * MIB
RATE = 120.0


def run(d, minutes=305, leak=0.0, overhead=0.0, fill_min=40, ok_rate=0.999, rate_frac=1.0,
        wobble_mib=0.0, block_top=1.0, block_fill_min=None, spike_mib=0.0, spike_at=170,
        seed=1):
    """Writes a run's metrics.txt and k6-summary.json to d.

    Scrapes every 5 s from T0, where the load starts. The hot tier and the block cache fill
    linearly until fill_min, then stay at their limits, and the hot tier evicts from then on.
    The block cache stops at block_top of its limit (a store too small to fill it), and
    fills until block_fill_min (default fill_min).
    The SST readers grow with the stored data, and the memtable fills and flushes every
    200 s, so a 10-minute bin holds whole cycles. `allocated` is a base plus all of these (the memtable at 1.5 times its gauge),
    plus `leak` bytes per journey, plus noise. `resident` is `allocated` plus a fixed
    overhead, plus `overhead` bytes per journey. wobble_mib adds a square wave with a
    20-minute period from minute 80, which leaves the slope near zero and the bound wide.
    spike_mib adds that much to `allocated` for the 10 minutes from minute spike_at.
    """
    rng = random.Random(seed)
    rate = RATE * rate_frac
    lines = []
    for i in range(minutes * 12 + 1):
        t = i * 5
        m = t / 60
        full = min(1.0, m / fill_min)
        entries = CAP * full
        evictions = max(0.0, (m - fill_min) * 60 * 100)
        hot = entries * 300
        block = BLOCK * block_top * min(1.0, m / (block_fill_min or fill_min))
        sst = MIB + 0.2 * MIB * m / 60
        memtable = 8 * MIB * ((t % 200) / 200)
        wobble = 0.0
        if wobble_mib and m >= 80:
            wobble = wobble_mib * MIB * (1 if int((m - 80) // 10) % 2 == 0 else -1)
        spike = spike_mib * MIB if spike_at <= m < spike_at + 10 else 0.0
        allocated = (60 * MIB + hot + block + sst + 1.5 * memtable + leak * rate * t
                     + wobble + spike + rng.gauss(0, 0.5 * MIB))
        resident = allocated + 20 * MIB + overhead * rate * t + rng.gauss(0, 0.5 * MIB)
        ts = T0 + t
        for name, value in (
            ("hearth_allocator_allocated_bytes", allocated),
            ("hearth_allocator_resident_bytes", resident),
            ("hearth_allocator_tcache_bytes", 8 * MIB),
            ("hearth_storage_hot_tier_entries", entries),
            ("hearth_storage_hot_tier_evictions_total", evictions),
            ("hearth_storage_hot_tier_bytes", hot),
            ("hearth_storage_block_cache_bytes", block),
            ("hearth_storage_sst_reader_bytes", sst),
            ('hearth_storage_memtable_bytes{state="active"}', memtable),
            ('hearth_storage_memtable_bytes{state="flushing"}', 0),
        ):
            lines.append(f"{ts} {name} {value:.6e}\n")
    with open(f"{d}/metrics.txt", "w") as f:
        f.writelines(lines)
    with open(f"{d}/k6-summary.json", "w") as f:
        json.dump({"journeys": int(rate * minutes * 60), "ok_rate": ok_rate,
                   "started_at": T0 * 1000}, f)


def judge(d, *extra):
    """Runs steady_heap.main on d with the test's limits; returns (exit code, output)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = steady_heap.main([
            "--hot-tier-capacity", str(CAP), "--block-cache-bytes", str(BLOCK),
            "--duration-s", str(305 * 60), "--target-rate", str(RATE), *extra, d])
    return code, out.getvalue()


class SteadyHeapTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_flat_run_passes(self):
        run(self.d)
        code, out = judge(self.d)
        self.assertEqual(code, 0, out)
        self.assertIn("VERDICT: PASS", out)
        self.assertIn("steady from minute 80", out)
        self.assertIn("window: minutes 80-260, 18 bins of 10 min", out)
        self.assertRegex(out, r"unexplained live heap: .*highest bin [\d.]+ MiB, limit [\d.]+ MiB "
                              r"\(start [\d.]+ MiB \+ 30 %\) PASS")

    def test_each_ten_minutes_of_the_load_have_a_row(self):
        run(self.d, spike_mib=12.0, spike_at=170)
        _, out = judge(self.d)
        rows = {int(r[0]): r for r in
                (line.split(" | ") for line in out.splitlines() if " | " in line)
                if r[0].isdigit()}
        self.assertEqual(sorted(rows), list(range(0, 300, 10)), out)
        quiet, spike = ([float(x) for x in rows[m][1:]] for m in (160, 170))
        self.assertAlmostEqual(quiet[0] - sum(quiet[1:5]), quiet[5], delta=0.3)
        self.assertAlmostEqual(spike[0] - quiet[0], 12.0, delta=0.5)
        self.assertAlmostEqual(spike[5] - quiet[5], 12.0, delta=0.5)
        self.assertAlmostEqual(quiet[6], 8.0, delta=0.1)
        self.assertAlmostEqual(quiet[7], 20.0, delta=0.3)

    def test_a_row_names_each_part_and_a_gap_has_no_row(self):
        def scrape(factor):
            return {name: factor * MIB * 2**i for i, name in enumerate(
                [steady_heap.GAUGED[0], steady_heap.GAUGED[1], steady_heap.GAUGED[2],
                 steady_heap.GAUGED[3], steady_heap.GAUGED[4], steady_heap.ALLOCATED,
                 steady_heap.RESIDENT, steady_heap.THREAD_CACHES])}
        scrapes = [(T0 - 5, scrape(100)), (T0, scrape(1)), (T0 + 1200, scrape(2)),
                   (T0 + 1800, scrape(100))]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            steady_heap.print_course(scrapes, T0, 1800, 10)
        self.assertEqual(out.getvalue().splitlines(), [
            "from minute | allocated | hot tier | block cache | SST readers | memtables"
            " | unexplained | of it thread caches | overhead (MiB)",
            "0 | 32.0 | 1.0 | 2.0 | 4.0 | 24.0 | 1.0 | 128.0 | 32.0",
            "20 | 64.0 | 2.0 | 4.0 | 8.0 | 48.0 | 2.0 | 256.0 | 64.0"])

    def test_a_live_heap_leak_fails(self):
        run(self.d, leak=10.0)
        code, out = judge(self.d)
        self.assertEqual(code, 1, out)
        self.assertIn("VERDICT: FAIL", out)
        self.assertRegex(out, r"unexplained live heap: \+(9|10|11)\.\d B/journey")

    def test_a_growing_allocator_overhead_fails(self):
        run(self.d, overhead=10.0)
        code, out = judge(self.d)
        self.assertEqual(code, 1, out)
        self.assertIn("VERDICT: FAIL", out)
        self.assertRegex(out, r"allocator overhead: \+(9|10|11)\.\d B/journey")

    def test_a_leak_below_the_mark_passes(self):
        run(self.d, leak=1.0)
        code, out = judge(self.d)
        self.assertEqual(code, 0, out)
        self.assertIn("VERDICT: PASS", out)

    def test_a_wide_bound_does_not_block_a_pass(self):
        # The square wave widens the bound past the mark, but the slope stays near zero
        # and every bin stays within 30 % of the start.
        run(self.d, wobble_mib=10.0)
        code, out = judge(self.d)
        self.assertEqual(code, 0, out)
        self.assertIn("VERDICT: PASS", out)
        bound = float(out.split("unexplained live heap:")[1].split("95 % bound ")[1].split(";")[0])
        self.assertGreater(bound, 3.0, out)

    def test_a_jump_above_the_budget_fails(self):
        # One bin in the middle of the window is 30 MiB (about 45 %) above the start. The
        # slope stays below the mark, so only the budget fails the run.
        run(self.d, spike_mib=30.0)
        code, out = judge(self.d)
        self.assertEqual(code, 1, out)
        self.assertIn("VERDICT: FAIL", out)
        self.assertRegex(out, r"unexplained live heap: [+-][0-2]\.\d B/journey")
        self.assertRegex(out, r"unexplained live heap: .*limit [\d.]+ MiB .* FAIL")

    def test_a_step_within_the_budget_and_below_the_mark_passes(self):
        # Like the jump, but 5 MiB (about 8 %): within the budget.
        run(self.d, spike_mib=5.0)
        code, out = judge(self.d)
        self.assertEqual(code, 0, out)
        self.assertIn("VERDICT: PASS", out)

    def test_caches_that_never_fill_are_inconclusive(self):
        run(self.d, fill_min=150)
        code, out = judge(self.d)
        self.assertEqual(code, 1, out)
        self.assertIn("VERDICT: INCONCLUSIVE", out)
        self.assertIn("no steady state by minute 120", out)

    def test_a_block_cache_that_stops_below_its_limit_is_steady(self):
        run(self.d, block_top=0.5)
        code, out = judge(self.d)
        self.assertEqual(code, 0, out)
        self.assertIn("steady from minute 80", out)

    def test_a_block_cache_still_growing_is_not_steady(self):
        run(self.d, block_fill_min=150)
        code, out = judge(self.d)
        self.assertEqual(code, 1, out)
        self.assertIn("no steady state by minute 120", out)

    def test_a_late_steady_state_starts_the_window_later(self):
        run(self.d, fill_min=100)
        code, out = judge(self.d)
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"steady from minute 10[0-9]")

    def test_a_run_shorter_than_the_window_is_inconclusive(self):
        run(self.d, minutes=250)
        code, out = judge(self.d, "--duration-s", str(250 * 60))
        self.assertEqual(code, 1, out)
        self.assertIn("VERDICT: INCONCLUSIVE", out)
        self.assertIn("ends before the measurement window", out)

    def test_failed_journeys_make_the_run_invalid(self):
        run(self.d, ok_rate=0.95)
        code, out = judge(self.d)
        self.assertEqual(code, 1, out)
        self.assertIn("VERDICT: INVALID", out)

    def test_a_low_journey_rate_makes_the_run_invalid(self):
        run(self.d, rate_frac=0.8)
        code, out = judge(self.d)
        self.assertEqual(code, 1, out)
        self.assertIn("VERDICT: INVALID", out)

    def test_a_round_dir_with_one_summary_per_generator_is_judged(self):
        # round.sh keeps summary-g<i>.json per generator (cloud.sh), not k6-summary.json.
        run(self.d)
        with open(f"{self.d}/k6-summary.json") as f:
            total = json.load(f)
        os.remove(f"{self.d}/k6-summary.json")
        half = total["journeys"] // 2
        for i, (journeys, ok_rate, late_ms) in enumerate(
                [(half, 0.999, 0), (total["journeys"] - half, 0.997, 2000)], start=1):
            with open(f"{self.d}/summary-g{i}.json", "w") as f:
                json.dump({"journey": "mix", "journeys": journeys, "ok_rate": ok_rate,
                           "started_at": total["started_at"] + late_ms}, f)
        code, out = judge(self.d)
        self.assertEqual(code, 0, out)
        self.assertIn("VERDICT: PASS", out)
        self.assertIn("2 generator summaries", out)
        self.assertIn("ok rate 99.80%", out)
        self.assertIn("steady from minute 80", out)


if __name__ == "__main__":
    unittest.main()
