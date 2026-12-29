"""One-command rule-based fuzzer + live dashboard (single terminal).

Mirrors the RL experience: run the rule-based C `replay` engine in a loop and
render the dashboard in-place; Ctrl-C stops the fuzzer and the view together.

    sudo -v        # cache sudo creds once (replay needs root to inject packets)
    PYTHONPATH=. ./venv/bin/python -m fuzzer.dashboard.rule_run \
        --pcap dicom_dataset/abnormal/invalid_pdu_type.pcap \
        --target 127.0.0.1:4242 --protocol dicom

For richer metrics (crashes + coverage) point --run-dir at a compare-harness
output dir that also has bugs.csv / coverage_ts.csv; this runner reads them too.
"""

import argparse
import os
import re
import signal
import subprocess
import sys
import time

from fuzzer.dashboard import StatsWriter
from fuzzer.dashboard import viewer

_FINAL = re.compile(r"Packets forwarded: (\d+), dropped: (\d+)")
_PPS = re.compile(r"forwarded packets ([\d.]+) pps \(total: (\d+) packets\)")


def _cumulative(log_path):
    """Cumulative packets across all replay passes in the log + live pps.

    Each pass is a fresh process that resets its own counter, so we sum the
    per-pass finals and add the in-progress pass's running total.
    """
    fwd = dropped = passes = 0
    pps = 0.0
    inflight = 0
    try:
        with open(log_path, errors="ignore") as f:
            for line in f:
                m = _FINAL.search(line)
                if m:
                    fwd += int(m.group(1)); dropped += int(m.group(2))
                    passes += 1; inflight = 0
                    continue
                m = _PPS.search(line)
                if m:
                    pps = float(m.group(1)); inflight = int(m.group(2))
    except FileNotFoundError:
        pass
    return fwd + inflight, dropped, pps, passes


def _count_bugs(bugs_csv):
    n = 0
    try:
        with open(bugs_csv, errors="ignore") as f:
            n = sum(1 for ln in f if "crash" in ln.lower() or ",down" in ln.lower())
    except FileNotFoundError:
        pass
    return n


def _latest_cov(cov_csv):
    try:
        with open(cov_csv, errors="ignore") as f:
            rows = [r.strip() for r in f if r.strip()]
        if rows:
            parts = rows[-1].split(",")
            if len(parts) >= 2:
                return float(parts[-1] if "." in parts[-1] else parts[1])
    except (FileNotFoundError, ValueError):
        pass
    return None


def _build_cmd(a, host, port):
    transport = {"dicom": "TCP", "sbi": "TCP", "ngap": "SCTP",
                 "pfcp": "UDP", "gtpu": "UDP"}.get(a.protocol, a.transport)
    # Replay needs root to inject packets. If we're already root (recommended:
    # run the whole wrapper under sudo) spawn it directly so we can kill our own
    # process group on exit; otherwise fall back to an inner sudo.
    prefix = [] if os.geteuid() == 0 else ["sudo"]
    cmd = prefix + [a.binary, "replay", "-t", a.pcap,
           "-X", "forward.enable=true",
           "-X", f"forward.default={a.forward_default}",
           "-X", f"forward.target-protocols={transport}",
           "-X", f"forward.target-hosts={host}",
           "-X", f"forward.target-ports={port}",
           "-X", f"forward.output-nic={a.nic}",
           "-X", "output.enable=false"]
    if a.exclude_rules:
        cmd += ["-X", f"engine.exclude-rules={a.exclude_rules}"]
    return cmd


def main():
    ap = argparse.ArgumentParser(description="Rule-based fuzzer + live dashboard")
    ap.add_argument("--pcap", required=True, help="Seed pcap to replay")
    ap.add_argument("--target", required=True, help="host:port of the target")
    ap.add_argument("--protocol", default="dicom",
                    help="dicom|sbi|ngap|pfcp|gtpu (sets transport)")
    ap.add_argument("--transport", default="TCP", help="Override transport if --protocol unknown")
    ap.add_argument("--nic", default="lo", help="forward.output-nic (lo for loopback targets)")
    ap.add_argument("--exclude-rules", default="", help="engine.exclude-rules range")
    ap.add_argument("--forward-default", default="FORWARD", help="FORWARD|DROP")
    ap.add_argument("--binary", default="./networkfuzzer")
    ap.add_argument("--run-dir", default="/tmp/rbrun",
                    help="Where tool.log is written (and bugs.csv/coverage_ts.csv read)")
    ap.add_argument("--stats-file", default=None)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--once", action="store_true", help="Single pass (don't loop)")
    ap.add_argument("--no-dashboard", dest="dashboard", action="store_false")
    ap.set_defaults(dashboard=True)
    a = ap.parse_args()

    host, _, port = a.target.partition(":")
    os.makedirs(a.run_dir, exist_ok=True)
    log_path = os.path.join(a.run_dir, "tool.log")
    bugs_csv = os.path.join(a.run_dir, "bugs.csv")
    cov_csv = os.path.join(a.run_dir, "coverage_ts.csv")
    open(log_path, "w").close()   # fresh log so counts start at 0
    # Start the run-dir clean: rule_run spawns its OWN replay (which produces no
    # bugs.csv/coverage_ts.csv), so any such files are stale from a previous run
    # or a compare-harness dir — remove them to avoid reporting phantom crashes/
    # coverage. (Bare replay has no crash detection or coverage; those need the
    # compare harness.)
    for _stale in ("bugs.csv", "coverage_ts.csv"):
        try:
            os.remove(os.path.join(a.run_dir, _stale))
        except OSError:
            pass
    stats_file = a.stats_file or os.path.join(a.run_dir, "stats.json")

    cmd = _build_cmd(a, host, port)
    w = StatsWriter(path=stats_file, mode="rule-based",
                    protocol=a.protocol, target=a.target)
    inline = a.dashboard and sys.stdout.isatty()
    is_root = os.geteuid() == 0
    if not is_root:
        print("note: not running as root — replay uses an inner sudo and Ctrl-C "
              "cleanup is best-effort. Recommended: sudo -E env PYTHONPATH=. "
              "./venv/bin/python -m fuzzer.dashboard.rule_run ...")
    if not inline:
        print(f"rule-based stats → {stats_file}  "
              f"(view: python -m fuzzer.dashboard.viewer {stats_file})")

    proc = None
    prev_bugs = 0
    stop = False

    # Treat SIGTERM like Ctrl-C so the finally-block cleanup (kill the replay,
    # flush final stats) also runs when stopped by `kill`/`timeout`, not just Ctrl-C.
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))

    def _spawn():
        lf = open(log_path, "ab")
        # Detached session so our Ctrl-C doesn't go straight to sudo/replay via the
        # shared tty; we stop it explicitly in the finally block.
        return subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=lf,
                                stderr=subprocess.STDOUT, start_new_session=True)

    try:
        while not stop:
            if proc is None or proc.poll() is not None:
                if proc is not None and a.once:
                    break
                proc = _spawn()
            fwd, dropped, pps, passes = _cumulative(log_path)
            bugs = _count_bugs(bugs_csv)
            cov = _latest_cov(cov_csv)
            if bugs > prev_bugs:
                w.mark_crash(); prev_bugs = bugs
            w.set_execs(fwd)
            patch = {"findings": {"crashes": {"total": bugs, "unique": bugs}},
                     "rule_based": {"packets_forwarded": fwd, "packets_dropped": dropped,
                                    "pps": round(pps, 1), "passes": passes}}
            if cov is not None:
                patch["coverage"] = {"percent": cov}
            w.merge(patch)
            if inline:
                screen = (viewer._render(w.data, stats_file)
                          + f"\n{viewer.DIM}  Ctrl-C to stop{viewer.R}\n")
                sys.stdout.write("\033[2J\033[H" + screen.replace("\n", "\r\n"))
                sys.stdout.flush()
            time.sleep(a.interval)
    except KeyboardInterrupt:
        pass
    finally:
        # Stop the detached replay. As root we kill our own process group directly
        # (reliable); otherwise fall back to an inner sudo pkill (best effort).
        kill = ["pkill", "-9", "-f", "networkfuzzer replay"] if is_root \
            else ["sudo", "-n", "pkill", "-9", "-f", "networkfuzzer replay"]
        for _ in range(5):
            if is_root and proc is not None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    pass
            try:
                subprocess.run(kill, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=10)
            except Exception:
                pass
            if subprocess.run(["pgrep", "-f", "networkfuzzer replay"],
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode != 0:
                break
            time.sleep(0.3)
        w.finish("stopped")
        if inline:
            sys.stdout.write("\r\nstopped.\r\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
