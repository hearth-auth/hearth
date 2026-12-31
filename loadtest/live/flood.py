#!/usr/bin/env python3
"""Grades a login-flood run (stress.js JOURNEY=login-flood) against the two
login-overload budgets of the performance-budgets spec:

  goodput  logins served per second at twice the sustained rate, with nothing
           else running, are at least 90% of the sustained rate. A shed login
           (503) is not served.
  side     while the flood runs, each other journey at half its own sustained
           rate keeps its p99 within twice its p99 without the flood, and at
           most 1% of its offered requests fail. A request that k6 could not
           start, because every VU still waited for the server, is a failure.

Inputs:
  --raw          k6 CSV output; --summary  stress.js summary JSON, which holds
                 the steps' rates
  --sampler, --gen-sampler  sampler.sh CSVs of the server and of k6, optional
  --out          verdict JSON; the Markdown report goes to stdout

A budget is not graded, and does not count as met, when a side journey failed
without the flood too, when k6 did not finish the flood's logins, or when a login
was refused rather than shed.

Exit status: 0 when both budgets are met, 1 when not.
"""
import argparse
import json
import sys
from collections import defaultdict

import analyze

GOODPUT_MIN = 0.90
SIDE_P99_MAX = 2.0
SIDE_FAILURES_MAX = 0.01
FLOOD_FINISHED_MIN = 0.95


def step_numbers(report, step, hold_s):
    """What one journey did in one step, or a step without a finished journey."""
    row = next((r for r in report["steps"] if r["step"] == step and r["finished"] > 0), None)
    if row is None:
        return {"step": step, "ok_rps": 0.0, "failure_ratio": 1.0, "finished_ratio": 0.0, "p50_ms": None, "p99_ms": None,
                "fail_classes": {}}
    # Against the offered load, so a request that never started counts too.
    served = row["finished"] - row["failed"]
    offered = row["offered_rps"] * hold_s
    return {
        **row,
        "failure_ratio": round(max(0.0, 1 - served / offered), 4),
        "finished_ratio": round(row["finished"] / offered, 4),
    }


def side_verdict(quiet, flood, logins):
    p99s = quiet["p99_ms"], flood["p99_ms"]
    note = None
    if logins["finished_ratio"] < FLOOD_FINISHED_MIN:
        note = (f"only {100 * logins['finished_ratio']:.0f}% of the flood's logins got an answer: "
                "there was no full flood, raise VUS")
    if quiet["failure_ratio"] > SIDE_FAILURES_MAX:
        note = "overloaded without the flood too: lower its rate, or run it apart (SIDE_GROUPS)"
    return {
        "quiet_p99_ms": p99s[0],
        "flood_p99_ms": p99s[1],
        "p99_ratio": round(p99s[1] / p99s[0], 2) if all(p99s) else None,
        "flood_failure_ratio": flood["failure_ratio"],
        "note": note,
        "met": note is None
        and all(p99s)
        and p99s[1] <= SIDE_P99_MAX * p99s[0]
        and flood["failure_ratio"] <= SIDE_FAILURES_MAX,
    }


def is_refusal(cls):
    """A login the server refused, as a per-IP or per-account limit does (401),
    rather than shed (503), failed (5xx) or did not answer (e<k6 error code>)."""
    status = cls.rpartition(":")[2]
    return status.isdigit() and int(status) < 500


def goodput_verdict(sustained, flood):
    needed = round(GOODPUT_MIN * sustained, 1)
    refused = {c: n for c, n in flood["fail_classes"].items() if is_refusal(c)}
    note = None
    if refused:
        note = "refused by a limit other than the KDF gate: " + ", ".join(
            f"`{c}` × {n}" for c, n in sorted(refused.items()))
    return {
        "sustained_rps": sustained,
        "served_rps": flood["ok_rps"],
        "needed_rps": needed,
        "served_ratio": round(flood["ok_rps"] / sustained, 3),
        "note": note,
        "met": note is None and flood["ok_rps"] >= needed,
    }


def grade(raw, summary_path, sampler=None, gen_sampler=None):
    with open(summary_path) as f:
        run = json.load(f)["flood"]
    rates, hold_s = run["rates"], run["hold_s"]
    steps = {}
    for journey, offered in rates.items():
        report = analyze.analyze(argparse.Namespace(
            raw=raw, summary=summary_path, sampler=sampler, gen_sampler=gen_sampler, journey=journey,
            only=journey, start_rate=0, step_rate=0, steps=len(offered), hold_s=hold_s,
            ramp_s=run["ramp_s"], rates=",".join(map(str, offered)), budget_ms=float("inf")))
        steps[journey] = {
            i: {**step_numbers(report, i, hold_s), "offered_rps": rate}
            for i, rate in enumerate(offered) if rate > 0
        }
    side = {}
    for journey in rates:
        if journey == "login":
            continue
        # A side journey runs in two steps: without the flood, then with it.
        quiet, flood = sorted(steps[journey])
        side[journey] = side_verdict(steps[journey][quiet], steps[journey][flood], steps["login"][flood])
    goodput = goodput_verdict(run["sustained"]["login"], steps["login"][len(rates["login"]) - 1])
    return {
        "goodput": goodput,
        "side": side,
        "met": goodput["met"] and all(s["met"] for s in side.values()),
        "sustained": run["sustained"],
        "steps": steps,
    }


def verdict_line(name, verdict, facts):
    if verdict["note"]:
        return f"- {name}: **not graded** ({facts}). Reason: {verdict['note']}."
    return f"- {name}: **{'met' if verdict['met'] else 'missed'}** ({facts})."


def markdown(report):
    fmt = analyze.fmt
    g = report["goodput"]
    lines = ["## Verdicts", "", verdict_line(
        "Login goodput past saturation", g,
        f"{fmt(g['served_rps'])}/s served at twice the sustained {g['sustained_rps']}/s, "
        f"needs {fmt(g['needed_rps'])}/s")]
    for journey, s in report["side"].items():
        lines.append(verdict_line(
            f"`{journey}` during the flood", s,
            f"p99 {fmt(s['quiet_p99_ms'], 2)} ms without, {fmt(s['flood_p99_ms'], 2)} ms with the flood, "
            f"{fmt(s['p99_ratio'], 2)}x of at most {SIDE_P99_MAX:.0f}x; "
            f"{100 * s['flood_failure_ratio']:.2f}% failed of at most {100 * SIDE_FAILURES_MAX:.0f}%"))
    lines += [
        "", "## Flood steps", "",
        "| step | journey | offered/s | served/s | not served | p50 ms | p99 ms | server CPU % | k6 CPU % |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    rows = sorted(((i, j, r) for j, by_step in report["steps"].items() for i, r in by_step.items()),
                  key=lambda x: x[:2])
    for i, journey, r in rows:
        lines.append(
            f"| {i + 1} | {journey} | {r['offered_rps']} | {fmt(r['ok_rps'])} | {100 * r['failure_ratio']:.2f}% | "
            f"{fmt(r['p50_ms'], 2)} | {fmt(r['p99_ms'], 2)} | {fmt(r.get('server_cpu_pct_mean'))} | "
            f"{fmt(r.get('generator_cpu_pct_mean'))} |")
    classes = defaultdict(int)
    for _, journey, r in rows:
        for c, n in r["fail_classes"].items():
            classes[journey, c] += n
    if classes:
        lines += ["", "Failure classes: " + ", ".join(f"{j} `{c}` × {n}" for (j, c), n in sorted(classes.items()))]
    return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--raw", required=True)
    p.add_argument("--summary", required=True)
    p.add_argument("--sampler")
    p.add_argument("--gen-sampler")
    p.add_argument("--out", required=True)
    args = p.parse_args()
    report = grade(args.raw, args.summary, args.sampler, args.gen_sampler)
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    sys.stdout.write(markdown(report))
    return 0 if report["met"] else 1


if __name__ == "__main__":
    sys.exit(main())
