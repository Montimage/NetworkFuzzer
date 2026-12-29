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
import json
import os
import signal
import subprocess
import sys
import time

from fuzzer.dashboard import StatsWriter
from fuzzer.dashboard import viewer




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


def _transport_for(protocol, override):
    return {"dicom": "TCP", "sbi": "TCP", "ngap": "SCTP",
            "pfcp": "UDP", "gtpu": "UDP"}.get(protocol, override)


def _probe_target(host, port, transport, timeout=2.0):
    """Liveness probe of the target port.

    Returns True (accepted → up), False (refused → down/crashed), or None
    (inconclusive: connect timeout under load, or UDP/SCTP not probeable here).
    Only the up→down transition is treated as a crash by the caller, so an
    inconclusive result never produces a false positive.
    """
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    import socket as _s
    t = (transport or "TCP").upper()
    if t == "UDP":
        return None  # no handshake — port liveness can't be probed reliably
    proto = 0
    if t == "SCTP":
        proto = getattr(_s, "IPPROTO_SCTP", None)
        if proto is None:
            return None  # kernel/python without SCTP sockets
    try:
        sock = _s.socket(_s.AF_INET, _s.SOCK_STREAM, proto)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        sock.connect((host, port))
        return True
    except ConnectionRefusedError:
        return False       # port closed → process down
    except OSError:
        return None        # timeout/unreachable → inconclusive (don't flip)
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _probe_process(pattern):
    """Liveness by process presence (for UDP NFs with no probeable handshake,
    e.g. open5GS UPF on PFCP/GTP-U). Returns True (alive), False (gone), or
    None (pgrep unavailable). Requires running on the NF's host — rule_run
    already runs locally under sudo, so pgrep sees root-owned NF processes.

    Excludes our own process group: `pgrep -f <pattern>` also matches rule_run's
    own command line (the pattern is in its argv), which would otherwise mask a
    real NF death as 'alive'."""
    try:
        r = subprocess.run(["pgrep", "-f", pattern], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True)
    except Exception:
        return None
    if r.returncode not in (0, 1):   # 1 = no match; anything else = pgrep error
        return None
    try:
        mypgid = os.getpgrp()
    except Exception:
        mypgid = -1
    excl = {os.getpid(), os.getppid()}
    for tok in r.stdout.split():
        try:
            pid = int(tok)
        except ValueError:
            continue
        if pid in excl:
            continue
        try:
            if os.getpgid(pid) == mypgid:   # same group = us / our wrappers
                continue
        except OSError:
            continue
        return True                          # a real other process matches
    return False


def _read_engine(path):
    """Read the current pass's counts from the engine's native stats file
    (replay.c NF_STATS_FILE hook): (forwarded, received, pps, alerts)."""
    try:
        with open(path) as f:
            rb = json.load(f).get("rule_based", {})
        return (int(rb.get("packets_forwarded", 0)), int(rb.get("packets_received", 0)),
                float(rb.get("pps", 0.0)), int(rb.get("alerts", 0)))
    except Exception:
        return (0, 0, 0.0, 0)


def _build_cmd(a, host, port):
    transport = _transport_for(a.protocol, a.transport)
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
    ap.add_argument("--no-health-probe", dest="health_probe", action="store_false",
                    help="Disable the TCP/SCTP target liveness probe (crash detection)")
    ap.add_argument("--probe-timeout", type=float, default=2.0,
                    help="Target liveness probe connect timeout (seconds)")
    ap.add_argument("--probe-confirm", type=int, default=2,
                    help="Consecutive down-probes required to count a crash")
    ap.add_argument("--health-pgrep", default=None,
                    help="Detect target death by process presence (pgrep -f PATTERN) "
                         "instead of a port probe. Needed for UDP NFs (PFCP/GTP-U); "
                         "e.g. open5gs-upfd. Auto-defaults to open5gs-upfd for UDP.")
    ap.set_defaults(dashboard=True, health_probe=True)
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

    # The engine writes its own stats here (replay.c NF_STATS_FILE hook): richer
    # than log-parsing (gives alerts/rules-fired) and exact. Each replay pass is a
    # fresh process that resets the file, so we accumulate completed passes.
    engine_json = os.path.join(a.run_dir, "engine.json")
    try:
        os.remove(engine_json)
    except OSError:
        pass
    child_env = {**os.environ, "NF_STATS_FILE": engine_json}
    base_fwd = base_alerts = passes = 0

    # Target liveness probe (crash detection). The bare C engine can't tell if
    # the target died; we probe each tick and count an up→down transition as a
    # crash. TCP/SCTP (SBI/NGAP/DICOM) use a connect probe; UDP NFs (PFCP/GTP-U)
    # have no handshake, so fall back to process-liveness (pgrep), defaulting to
    # open5GS's UPF. Inconclusive probes never flip state (no false positives).
    transport = _transport_for(a.protocol, a.transport)
    pgrep_pat = a.health_pgrep
    if (not pgrep_pat and transport == "UDP"
            and a.protocol in ("pfcp", "gtpu")):
        pgrep_pat = "open5gs-upfd"   # local open5GS default; override for free5GC
    probe_mode = None
    if a.health_probe:
        if pgrep_pat and _probe_process(pgrep_pat) is not None:
            probe_mode = "process"
        elif _probe_target(host, port, transport, timeout=a.probe_timeout) is not None:
            probe_mode = "port"
    if a.health_probe and probe_mode is None:
        print(f"note: liveness probe unavailable for {transport} target "
              f"{a.target} — crash detection disabled. For UDP NFs pass "
              f"--health-pgrep <process> (e.g. open5gs-upfd).")
    elif probe_mode == "process":
        print(f"crash detection: process-liveness (pgrep -f '{pgrep_pat}')")

    def _probe():
        if probe_mode == "process":
            return _probe_process(pgrep_pat)
        if probe_mode == "port":
            return _probe_target(host, port, transport, timeout=a.probe_timeout)
        return None

    probe_crashes = 0
    consec_down = 0
    health_up = True

    def _spawn():
        lf = open(log_path, "ab")
        # Detached session so our Ctrl-C doesn't go straight to sudo/replay via the
        # shared tty; we stop it explicitly in the finally block.
        return subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=lf,
                                stderr=subprocess.STDOUT, start_new_session=True,
                                env=child_env)

    try:
        while not stop:
            if proc is None or proc.poll() is not None:
                if proc is not None:
                    # Pass finished: fold its final counts into the running totals.
                    f_fwd, _f_recv, _f_pps, f_alerts = _read_engine(engine_json)
                    base_fwd += f_fwd; base_alerts += f_alerts; passes += 1
                    if a.once:
                        break
                try:
                    os.remove(engine_json)   # fresh file for the next pass
                except OSError:
                    pass
                proc = _spawn()
            cur_fwd, _recv, cur_pps, cur_alerts = _read_engine(engine_json)
            fwd = base_fwd + cur_fwd
            alerts = base_alerts + cur_alerts
            bugs = _count_bugs(bugs_csv)          # crashes: compare-harness only
            cov = _latest_cov(cov_csv)            # coverage: compare-harness only
            if bugs > prev_bugs:
                w.mark_crash(); prev_bugs = bugs

            # Liveness probe → crash on confirmed up→down transition.
            if probe_mode:
                res = _probe()
                if res is True:
                    health_up = True
                    consec_down = 0
                elif res is False:
                    consec_down += 1
                    if health_up and consec_down >= a.probe_confirm:
                        probe_crashes += 1
                        health_up = False
                        w.mark_crash()
                # res is None → inconclusive: leave state unchanged

            crashes = bugs + probe_crashes
            w.set_execs(fwd)
            patch = {"findings": {"crashes": {"total": crashes, "unique": crashes}},
                     "rule_based": {"packets_forwarded": fwd, "pps": round(cur_pps, 1),
                                    "alerts": alerts, "passes": passes}}
            if probe_mode:
                patch["health"] = {"healthy": health_up}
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
