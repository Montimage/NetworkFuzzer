"""Terminal dashboard for live fuzzing stats (stdlib only, no deps).

    python -m fuzzer.dashboard.viewer <stats.json> [<stats2.json> ...]

Polls the stats file(s) every second and renders an AFL++-style status screen.
Works for both RL and rule-based runs; it only reads — it never writes — so it
cannot affect a running fuzzer, and it tolerates a missing/partial file.
"""

import json
import os
import sys
import time

R = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"
CYAN = "\033[36m"; GREEN = "\033[32m"; YELLOW = "\033[33m"; RED = "\033[31m"; GREY = "\033[90m"


def _c(s, col):
    return f"{col}{s}{R}"


def _dur(sec):
    sec = int(sec or 0)
    h, rem = divmod(sec, 3600); m, s = divmod(rem, 60)
    return f"{h:d}:{m:02d}:{s:02d}"


def _ago(sec):
    if sec is None:
        return _c("never", GREY)
    sec = int(sec)
    if sec < 60:
        return f"{sec}s ago"
    return f"{sec // 60}m {sec % 60}s ago"


def _bar(frac, width=28):
    frac = max(0.0, min(1.0, frac or 0.0))
    n = int(frac * width)
    return "[" + "#" * n + "-" * (width - n) + f"] {frac * 100:4.1f}%"


def _row(label, value, col=None):
    v = _c(value, col) if col else value
    return f"  {DIM}{label:<20}{R} {v}"


def _read(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


def _render(d, path):
    out = []
    if d is None:
        out.append(_c(f"  waiting for {path} …", GREY))
        return "\n".join(out)

    status = d.get("status", "?")
    scol = {"running": GREEN, "done": CYAN, "stopped": YELLOW, "error": RED}.get(status, GREY)
    hdr = (f"{BOLD}{d.get('run_id', '?')}{R}  "
           f"{_c(d.get('mode', '?'), CYAN)}  {d.get('protocol', '')}  "
           f"→ {d.get('target', '')}  [{_c(status, scol)}]")
    out.append(hdr)
    out.append(_c("─" * 72, GREY))

    ex = d.get("execs", {})
    total = ex.get("total", 0); tgt = ex.get("total_target")
    out.append(_row("run time", _dur(d.get("elapsed_sec"))))
    out.append(_row("execs", f"{total:,}  ({ex.get('per_sec', 0):.1f}/s)", GREEN))
    if tgt:
        out.append(_row("", _bar(total / tgt if tgt else 0)))

    cov = d.get("coverage", {})
    if cov.get("line_pct") is not None:
        lt = f"  ({cov.get('lines')}/{cov.get('lines_total')})" if cov.get("lines_total") else ""
        out.append(_row("coverage (line)", _bar(cov["line_pct"] / 100.0) + lt, YELLOW))
    if cov.get("func_pct") is not None:
        ft = f"  ({cov.get('funcs')}/{cov.get('funcs_total')})" if cov.get("funcs_total") else ""
        out.append(_row("coverage (func)", _bar(cov["func_pct"] / 100.0) + ft, YELLOW))
    if cov.get("line_pct") is None and cov.get("func_pct") is None:
        if cov.get("percent") is not None:
            out.append(_row("coverage", _bar(cov["percent"] / 100.0), YELLOW))
        elif any(cov.get(k) is not None for k in ("lines", "functions", "edges")):
            parts = [f"{k}={cov[k]}" for k in ("edges", "lines", "functions") if cov.get(k) is not None]
            out.append(_row("coverage", ", ".join(parts), YELLOW))

    f = d.get("findings", {})
    cr = f.get("crashes", {}); hg = f.get("hangs", {})
    ccol = RED if cr.get("total") else GREY
    out.append(_row("crashes", f"{cr.get('total', 0)} ({cr.get('unique', 0)} unique)  "
                               f"last: {_ago(cr.get('last_sec_ago'))}", ccol))
    out.append(_row("hangs", f"{hg.get('total', 0)} ({hg.get('unique', 0)} unique)"))
    out.append(_row("corpus", f"{f.get('corpus_saved', 0)} saved, "
                              f"{f.get('corpus_skipped_dups', 0)} dup-skipped"))
    san = f.get("sanitizer")
    if san:
        total = sum(san.values())
        brk = ", ".join(f"{k}:{v}" for k, v in sorted(san.items(), key=lambda kv: -kv[1]))
        out.append(_row("sanitizer (ASAN)", f"{total}  [{brk}]", RED))

    h = d.get("health", {})
    if h.get("healthy") is not None or h.get("restarts"):
        hc = GREEN if h.get("healthy") else RED
        out.append(_row("target", f"{'up' if h.get('healthy') else 'DOWN'}  "
                                  f"restarts={h.get('restarts', 0)}", hc))

    rl = d.get("rl")
    if rl:
        out.append(_c("  ── RL ──────────────────────────────────────", GREY))
        if rl.get("reward_mean") is not None:
            out.append(_row("reward (mean ep)", f"{rl['reward_mean']}"))
        out.append(_row("novel states/traj", f"{rl.get('novel_states', 0)} / "
                                             f"{rl.get('novel_trajectories', 0)}", CYAN))
        if rl.get("exploit_fraction") is not None:
            out.append(_row("exploit fraction", _bar(rl["exploit_fraction"], 16)))
        for a in (rl.get("top_actions") or [])[:5]:
            out.append(f"    {DIM}{a['action'][:34]:<34}{R} "
                       f"avg={a['avg_reward']:<5} n={a['n']:<5} cr={a['crashes']}")
        rt = rl.get("response_types") or {}
        if rt:
            out.append(_row("responses", ", ".join(f"{k}:{v}" for k, v in list(rt.items())[:5])))

    rb = d.get("rule_based")
    if rb:
        out.append(_c("  ── rule-based ──────────────────────────────", GREY))
        out.append(_row("packets", f"fwd={rb.get('packets_forwarded', 0):,}  "
                                   f"dropped={rb.get('packets_dropped', 0):,}  "
                                   f"{rb.get('pps', 0):.1f} pps", GREEN))
        out.append(_row("alerts (rules fired)", f"{rb.get('alerts', 0)}", YELLOW))
        for rid, n in list((rb.get("rules_fired") or {}).items())[:5]:
            out.append(f"    {DIM}{str(rid)[:34]:<34}{R} {n}")

    age = time.time() - d.get("updated_at", 0)
    stale = _c(f"  (stale {int(age)}s)", RED) if age > 5 else ""
    out.append(_c("─" * 72, GREY) + stale)
    return "\n".join(out)


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    interval = float(os.environ.get("DASH_INTERVAL", "1.0"))
    try:
        while True:
            blocks = [_render(_read(p), p) for p in argv]
            screen = (_c(f"NetworkFuzzer dashboard — {time.strftime('%H:%M:%S')}"
                         f"  (Ctrl-C to quit)\n\n", BOLD)
                      + "\n\n".join(blocks) + "\n")
            # Explicit \r\n keeps alignment even if the tty is left in raw mode.
            sys.stdout.write("\033[2J\033[H" + screen.replace("\n", "\r\n"))
            sys.stdout.flush()
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
