"""Rule-based (C `replay` engine) stats collector → stats.json.

The C engine has no built-in JSON output or target-crash detection; crash/
coverage tracking lives in the compare scripts (run_ngap_compare.sh etc.),
which already emit:
  - bugs.csv        rows "t_sec,nf,event"           (external PID watchdog)
  - coverage_ts.csv rows "t_sec,<pct or counts>"    (gcov sampler)
  - tool.log        replay stderr, incl. periodic
                    "Statistics of forwarded packets %.2f pps (total: %N packets)"
                    and final "Packets forwarded: %N, dropped: %N"

This collector tails those and writes the shared dashboard stats.json, so the
same viewer renders rule-based runs. Point it at a run's output dir:

    python -m fuzzer.dashboard.rule_collector <out_dir> --stats-file run.json \
        [--protocol ngap] [--target 127.0.0.5:38412]

Until the C engine grows a native JSON hook, this is the rule-based bridge.
"""

import argparse
import os
import re
import time

from fuzzer.dashboard import StatsWriter

_PPS = re.compile(r"forwarded packets ([\d.]+) pps \(total: (\d+) packets\)")
_FINAL = re.compile(r"Packets forwarded: (\d+), dropped: (\d+)")


def _tail_counts(log_path):
    """Return (packets_forwarded, packets_dropped, pps) from the newest lines."""
    fwd = dropped = 0
    pps = 0.0
    try:
        with open(log_path, errors="ignore") as f:
            for line in f:
                m = _PPS.search(line)
                if m:
                    pps, fwd = float(m.group(1)), int(m.group(2))
                    continue
                m = _FINAL.search(line)
                if m:
                    fwd, dropped = int(m.group(1)), int(m.group(2))
    except FileNotFoundError:
        pass
    return fwd, dropped, pps


def _count_bugs(bugs_csv):
    """Count crash events and the age of the most recent one."""
    n, last_t = 0, None
    try:
        with open(bugs_csv, errors="ignore") as f:
            for line in f:
                parts = line.strip().split(",")
                if len(parts) >= 3 and "crash" in parts[2].lower():
                    n += 1
                    try:
                        last_t = float(parts[0])
                    except ValueError:
                        pass
    except FileNotFoundError:
        pass
    return n, last_t


def _latest_coverage(cov_csv):
    try:
        with open(cov_csv, errors="ignore") as f:
            rows = [r.strip() for r in f if r.strip()]
        if rows:
            last = rows[-1].split(",")
            if len(last) >= 2:
                return float(last[1])
    except (FileNotFoundError, ValueError):
        pass
    return None


def main():
    ap = argparse.ArgumentParser(description="Rule-based fuzzing stats collector")
    ap.add_argument("out_dir", help="Run output dir containing tool.log / bugs.csv / coverage_ts.csv")
    ap.add_argument("--stats-file", required=True)
    ap.add_argument("--protocol", default="")
    ap.add_argument("--target", default="")
    ap.add_argument("--log", default="tool.log")
    ap.add_argument("--interval", type=float, default=2.0)
    a = ap.parse_args()

    w = StatsWriter(path=a.stats_file, mode="rule-based",
                    protocol=a.protocol, target=a.target)
    log_path = os.path.join(a.out_dir, a.log)
    bugs_csv = os.path.join(a.out_dir, "bugs.csv")
    cov_csv = os.path.join(a.out_dir, "coverage_ts.csv")
    prev_crashes = 0
    try:
        while True:
            fwd, dropped, pps = _tail_counts(log_path)
            crashes, _last_t = _count_bugs(bugs_csv)
            cov = _latest_coverage(cov_csv)
            if crashes > prev_crashes:
                w.mark_crash()   # "last crash ago" timed by the collector's own clock
            prev_crashes = crashes
            w.set_execs(fwd)   # packets forwarded == execs for rule-based
            patch = {
                "findings": {"crashes": {"total": crashes, "unique": crashes}},
                "rule_based": {"packets_forwarded": fwd, "packets_dropped": dropped,
                               "pps": round(pps, 1)},
            }
            if cov is not None:
                patch["coverage"] = {"percent": cov}
            w.merge(patch)
            time.sleep(a.interval)
    except KeyboardInterrupt:
        w.finish("stopped")


if __name__ == "__main__":
    main()
