#!/usr/bin/env python3
"""The verdict of the learner round (cluster-learner.sh, cluster-membership-changes task 4.4):
does adding and promoting a learner on a 1M-user store raise the anonymous RSS of the
leader or of the learner by more than 512 MiB?

Usage: learner_rss.py [--learner ID] <results dir>

The results dir holds, from cluster-learner.sh:
  node<i>/samples.csv  sampler.sh at 1 Hz on node i (RssAnon, VmRSS, RssFile, MemAvailable)
  node<i>/hearth.log   node i's log (optional: the snapshot times come from it)
  events.tsv           "<name> TAB <unix ts> TAB <detail>": learner_start, add_start,
                       add_done and promote_done (detail: the CLI's exit status),
                       promote_start, end
  members.jsonl        GET /admin/cluster/members at 1 Hz on a voter that is not the
                       leader (a follower forwards the call, so the lag is the leader's):
                       {"ts", "ok", "members"} per line; a failed poll has "ok": false

Method:
1. The leader is the members' leader_id in the last poll at most 10 s before the add.
   The judged nodes are that leader and the learner; the other voters are reported.
2. Per node, the baseline is the median RssAnon over [add - 60 s, add), and the window is
   [add, promoted + 300 s] (on a failed promote it ends at the "end" event). The rise is
   the highest RssAnon in the window minus the baseline. RssAnon is the heap and other
   private memory: a snapshot held in memory shows there, while mapped SST pages (RssFile)
   are page cache the kernel can drop. VmRSS and RssFile rises, the retained rise (the
   median of the window's last 60 s minus the baseline) and the lowest MemAvailable are
   informational.
3. The catch-up time runs from the add to the first of two polls in a row (no failed
   poll between them) in which the learner's lag is at most 100 entries.
4. The snapshot times run from the add to the leader's first "snapshot built" line and the
   learner's first "snapshot installed" line at or after it (log timestamps, UTC).

Verdicts, the first that applies:
- FAIL: the add or the promote did not succeed; a node exited (no process, or a new pid)
  in the window; the leader's or the learner's rise is over 512 MiB (524,288 KiB).
- VOID: no leader known at the add; the leader changed in the window; for a judged node,
  a gap between samples of more than 5 s, samples that end before the window does, a new
  pid or no process in the baseline, fewer than 50 baseline samples, or a baseline whose
  highest and lowest RssAnon differ by more than 64 MiB. A VOID round may be run again.
- PASS otherwise. A VOID reason never hides a FAIL: a gap can hide memory, not make it.

Writes verdict.json and summary.md into the results dir and prints the verdict. Exit
status: 0 PASS, 1 FAIL, 3 VOID, 2 when the input cannot be read.
"""
import argparse
import calendar
import csv
import json
import os
import re
import statistics
import sys

LIMIT_KIB = 512 * 1024
BASELINE_S = 60.0
AFTER_PROMOTE_S = 300.0
RETAINED_S = 60.0
MAX_GAP_S = 5.0
MIN_BASELINE_ROWS = 50
MAX_BASELINE_SPREAD_KIB = 64 * 1024
CAUGHT_UP_LAG = 100
LEADER_POLL_MAX_AGE_S = 10.0

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_STAMP = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z")
_ROWS = re.compile(r"\brows=(\d+)")
_INT_COLS = ("alive", "pid", "rss_kb", "rss_anon_kb", "rss_file_kb", "mem_available_kb")


class InputError(Exception):
    """The results dir cannot be read."""


def load_samples(path):
    """sampler.sh rows as dicts: ts a float, the memory columns ints or None."""
    rows = []
    with open(path, newline="") as f:
        for raw in csv.DictReader(f):
            try:
                row = {"ts": float(raw["ts"])}
            except (KeyError, TypeError, ValueError):
                continue
            for col in _INT_COLS:
                value = raw.get(col)
                row[col] = int(value) if value not in (None, "") else None
            rows.append(row)
    rows.sort(key=lambda r: r["ts"])
    return rows


def load_events(path):
    events = {}
    with open(path) as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 2 or parts[0] in events:
                continue
            events[parts[0]] = (float(parts[1]), parts[2] if len(parts) > 2 else "")
    return events


def load_members(path):
    polls = []
    with open(path) as f:
        for line in f:
            try:
                poll = json.loads(line)
            except json.JSONDecodeError:
                continue  # a line cut off when the poller stopped
            if isinstance(poll, dict) and "ts" in poll:
                polls.append(poll)
    polls.sort(key=lambda p: p["ts"])
    return polls


def log_ts(line):
    """The unix time of a log line's leading UTC timestamp, or None."""
    m = _STAMP.match(_ANSI.sub("", line))
    if not m:
        return None
    y, mo, d, h, mi, s, frac = m.groups()
    whole = calendar.timegm((int(y), int(mo), int(d), int(h), int(mi), int(s)))
    return whole + (float("0." + frac) if frac else 0.0)


def load_log(path):
    """The lines of a log that the snapshot times need."""
    keep = []
    with open(path, errors="replace") as f:
        for line in f:
            if "snapshot" in line or "membership change" in line:
                keep.append(line.rstrip("\n"))
    return keep


def _median(values):
    return statistics.median(values) if values else None


def _rise(rows, col, baseline_rows, lo, hi):
    base = _median([r[col] for r in baseline_rows if r[col] is not None])
    window = [r[col] for r in rows if lo <= r["ts"] <= hi and r[col] is not None]
    if base is None or not window:
        return base, None, None
    return base, max(window), max(window) - base


def node_report(rows, t_add, window_end):
    """Rises, baseline quality and exits of one node."""
    lo = t_add - BASELINE_S
    first_alive = next((i for i, r in enumerate(rows) if r["alive"] == 1), None)
    live = rows[first_alive:] if first_alive is not None else []
    baseline = [r for r in live if lo <= r["ts"] < t_add and r["alive"] == 1
                and r["rss_anon_kb"] is not None]
    report = {"baseline_rows": len(baseline), "exits": [], "baseline_trouble": [],
              "gaps": [], "ends_early_s": None}
    base, peak, rise = _rise(live, "rss_anon_kb", baseline, t_add, window_end)
    report.update(baseline_kib=base, peak_kib=peak,
                  rise_mib=None if rise is None else rise / 1024)
    for col, key in (("rss_kb", "vmrss_rise_mib"), ("rss_file_kb", "file_rise_mib")):
        _, _, r = _rise(live, col, baseline, t_add, window_end)
        report[key] = None if r is None else r / 1024
    tail = [r["rss_anon_kb"] for r in live if window_end - RETAINED_S <= r["ts"] <= window_end
            and r["rss_anon_kb"] is not None]
    report["retained_mib"] = None if base is None or not tail else (_median(tail) - base) / 1024
    mem = [r["mem_available_kb"] for r in rows if t_add <= r["ts"] <= window_end
           and r["mem_available_kb"] is not None]
    report["min_mem_available_kib"] = min(mem) if mem else None
    spread = [r["rss_anon_kb"] for r in baseline]
    report["baseline_spread_mib"] = (max(spread) - min(spread)) / 1024 if spread else None

    prev = None
    for r in live:
        if prev is not None and lo <= r["ts"] <= window_end:
            changed = r["alive"] != 1 or (prev["alive"] == 1 and r["pid"] != prev["pid"])
            if changed and (prev["alive"] == 1):
                what = "no process" if r["alive"] != 1 else f"new pid {r['pid']}"
                where = report["exits"] if r["ts"] >= t_add else report["baseline_trouble"]
                where.append(f"{what} at {r['ts'] - t_add:+.0f} s")
        prev = r
    in_range = [r["ts"] for r in rows if lo - MAX_GAP_S <= r["ts"] <= window_end + MAX_GAP_S]
    edges = [lo] + [t for t in in_range if lo <= t <= window_end]
    for a, b in zip(edges, edges[1:]):
        if b - a > MAX_GAP_S:
            report["gaps"].append(f"{b - a:.1f} s at {a - t_add:+.0f} s")
    last = rows[-1]["ts"] if rows else None
    if last is None or window_end - last > MAX_GAP_S:
        report["ends_early_s"] = None if last is None else window_end - last
    return report


def _lag_of(members, node):
    for member in members.get("voters", []) + members.get("learners", []):
        if member.get("node_id") == node:
            return member.get("lag")
    return None


def catch_up(polls, t_add, learner):
    prev_ok = None
    for poll in polls:
        if poll["ts"] < t_add:
            continue
        if not poll.get("ok"):
            prev_ok = None
            continue
        lag = _lag_of(poll.get("members") or {}, learner)
        caught = lag is not None and lag <= CAUGHT_UP_LAG
        if caught and prev_ok is not None:
            return prev_ok - t_add
        prev_ok = poll["ts"] if caught else None
    return None


def snapshot_times(logs, leader, learner, t_add):
    out = {"built_s": None, "built_rows": None, "installed_s": None, "installed_rows": None,
           "purged_before_add": None}

    def first(lines, text, after):
        for line in lines:
            ts = log_ts(line)
            plain = _ANSI.sub("", line)
            if ts is not None and ts >= after and text in plain:
                rows = _ROWS.search(plain)
                return ts, int(rows.group(1)) if rows else None
        return None, None

    leader_log = logs.get(leader)
    if leader_log is not None:
        ts, rows = first(leader_log, "snapshot built", t_add - 1)
        if ts is not None:
            out["built_s"], out["built_rows"] = ts - t_add, rows
        purge, _ = first(leader_log, "the Raft log was never purged", t_add - 1)
        out["purged_before_add"] = purge is not None
    learner_log = logs.get(learner)
    if learner_log is not None:
        ts, rows = first(learner_log, "snapshot installed", t_add - 1)
        if ts is not None:
            out["installed_s"], out["installed_rows"] = ts - t_add, rows
    return out


def analyze(nodes, events, polls, logs, learner=4):
    """The round's verdict. nodes: {id: sampler rows}; events: {name: (ts, detail)};
    polls: members polls; logs: {id: lines}."""
    if "add_start" not in events:
        raise InputError("events.tsv has no add_start")
    t_add = events["add_start"][0]
    fail, void = [], []

    add = events.get("add_done")
    promote = events.get("promote_done")
    add_ok = add is not None and add[1] == "0"
    promote_ok = promote is not None and promote[1] == "0"
    if not add_ok:
        fail.append("the add did not succeed" + (f" (exit {add[1]})" if add else ""))
    elif not promote_ok:
        fail.append("the promote did not succeed" + (f" (exit {promote[1]})" if promote else ""))
    if promote_ok:
        window_end = promote[0] + AFTER_PROMOTE_S
    elif "end" in events:
        window_end = events["end"][0]
    else:
        window_end = max((rows[-1]["ts"] for rows in nodes.values() if rows), default=t_add)

    ok_polls = [p for p in polls if p.get("ok")]
    before = [p for p in ok_polls if t_add - LEADER_POLL_MAX_AGE_S <= p["ts"] <= t_add]
    leader = before[-1]["members"].get("leader_id") if before else None
    if leader is None:
        void.append("no leader known at the add (no members poll in the 10 s before it)")
    else:
        for p in ok_polls:
            if t_add <= p["ts"] <= window_end and p["members"].get("leader_id") != leader:
                void.append(f"the leader changed from {leader} to "
                            f"{p['members'].get('leader_id')} at {p['ts'] - t_add:+.0f} s")
                break

    reports = {}
    for node in sorted(nodes):
        rep = node_report(nodes[node], t_add, window_end)
        rep["role"] = ("learner" if node == learner else
                       "leader" if node == leader else "voter")
        reports[str(node)] = rep
        for e in rep["exits"]:
            fail.append(f"node {node} ({rep['role']}) exited in the window: {e}")

    for node in (leader, learner):
        if node is None:
            continue
        rep = reports.get(str(node))
        name = f"node {node} ({'learner' if node == learner else 'leader'})"
        if rep is None:
            void.append(f"{name}: no samples")
            continue
        if rep["rise_mib"] is not None and rep["rise_mib"] * 1024 > LIMIT_KIB:
            fail.append(f"{name}: RssAnon rise {rep['rise_mib']:.1f} MiB is over 512 MiB")
        for g in rep["gaps"]:
            void.append(f"{name}: a sample gap of {g}")
        if rep["ends_early_s"] is not None:
            void.append(f"{name}: the samples end {rep['ends_early_s']:.0f} s before the "
                        "window does")
        for t in rep["baseline_trouble"]:
            void.append(f"{name}: pid change or no process in the baseline: {t}")
        if rep["baseline_rows"] < MIN_BASELINE_ROWS:
            void.append(f"{name}: {rep['baseline_rows']} baseline samples, fewer than "
                        f"{MIN_BASELINE_ROWS}")
        elif rep["baseline_spread_mib"] * 1024 > MAX_BASELINE_SPREAD_KIB:
            void.append(f"{name}: the baseline RssAnon spread is "
                        f"{rep['baseline_spread_mib']:.1f} MiB, over 64 MiB")
        if rep["rise_mib"] is None:
            void.append(f"{name}: no RssAnon rise (no baseline or no samples in the window)")

    verdict = "FAIL" if fail else "VOID" if void else "PASS"
    return {
        "verdict": verdict,
        "reasons": fail,
        "void_reasons": void,
        "leader": leader,
        "learner": learner,
        "window_s": window_end - t_add,
        "add_s": add[0] - t_add if add else None,
        "promote_s": promote[0] - t_add if promote else None,
        "catch_up_s": catch_up(polls, t_add, learner),
        "snapshot": snapshot_times(logs, leader, learner, t_add),
        "nodes": reports,
    }


def _fmt(value, digits=1, unit=""):
    return "—" if value is None else f"{value:,.{digits}f}{unit}"


def markdown(r):
    lines = [f"# Learner round: {r['verdict']}", ""]
    for reason in r["reasons"]:
        lines.append(f"- FAIL: {reason}")
    for reason in r["void_reasons"]:
        lines.append(f"- VOID: {reason}")
    if r["reasons"] or r["void_reasons"]:
        lines.append("")
    snap = r["snapshot"]
    lines += [
        "| From the add (s) | |",
        "|---|---:|",
        f"| add returned | {_fmt(r['add_s'])} |",
        f"| snapshot built on the leader | {_fmt(snap['built_s'])} |",
        f"| snapshot installed on the learner | {_fmt(snap['installed_s'])} |",
        f"| caught up (lag ≤ {CAUGHT_UP_LAG}, two polls) | {_fmt(r['catch_up_s'])} |",
        f"| promoted | {_fmt(r['promote_s'])} |",
        "",
        f"Snapshot rows: built {_fmt(snap['built_rows'], 0)}, installed "
        f"{_fmt(snap['installed_rows'], 0)}. Log purged before the add: "
        f"{snap['purged_before_add']}.",
        "",
        "RssAnon is judged (limit 512 MiB for the leader and the learner); the other "
        "columns are informational. MiB.",
        "",
        "| Node | Role | RssAnon baseline | RssAnon peak | RssAnon rise | retained | "
        "VmRSS rise | RssFile rise | lowest MemAvailable |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for node, rep in sorted(r["nodes"].items(), key=lambda kv: int(kv[0])):
        mib = lambda kib: None if kib is None else kib / 1024  # noqa: E731
        lines.append(
            f"| {node} | {rep['role']} | {_fmt(mib(rep['baseline_kib']))} | "
            f"{_fmt(mib(rep['peak_kib']))} | {_fmt(rep['rise_mib'])} | "
            f"{_fmt(rep['retained_mib'])} | {_fmt(rep['vmrss_rise_mib'])} | "
            f"{_fmt(rep['file_rise_mib'])} | {_fmt(mib(rep['min_mem_available_kib']))} |")
    lines += ["", f"Window: {_fmt(r['window_s'], 0)} s from the add "
              f"(baseline: the {BASELINE_S:.0f} s before it)."]
    return "\n".join(lines) + "\n"


def read_dir(d):
    try:
        events = load_events(os.path.join(d, "events.tsv"))
        polls = load_members(os.path.join(d, "members.jsonl"))
    except OSError as e:
        raise InputError(str(e)) from e
    nodes, logs = {}, {}
    for name in sorted(os.listdir(d)):
        m = re.fullmatch(r"node(\d+)", name)
        if not m:
            continue
        node = int(m.group(1))
        path = os.path.join(d, name, "samples.csv")
        if os.path.exists(path):
            nodes[node] = load_samples(path)
        log = os.path.join(d, name, "hearth.log")
        if os.path.exists(log):
            logs[node] = load_log(log)
    if not nodes:
        raise InputError("no node<i>/samples.csv")
    return nodes, events, polls, logs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("dir")
    ap.add_argument("--learner", type=int, default=4)
    args = ap.parse_args(argv)
    try:
        nodes, events, polls, logs = read_dir(args.dir)
        result = analyze(nodes, events, polls, logs, learner=args.learner)
    except (InputError, ValueError) as e:
        print(f"learner_rss: {e}", file=sys.stderr)
        return 2
    with open(os.path.join(args.dir, "verdict.json"), "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    with open(os.path.join(args.dir, "summary.md"), "w") as f:
        f.write(markdown(result))
    print(f"learner_rss: {result['verdict']}")
    for reason in result["reasons"] + result["void_reasons"]:
        print(f"  {reason}")
    return {"PASS": 0, "FAIL": 1, "VOID": 3}[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
