"""stats.json writer + RL snapshot extractor (stdlib only).

Schema (one JSON object, all keys optional except the header):

    schema_version   int
    run_id           str          "pfcp-open5gs-20261228-153000"
    mode             "rl" | "rule-based"
    protocol         str          "pfcp" / "dicom" / "ngap" ...
    target           str          "127.0.0.7:8805"
    status           "running" | "done" | "stopped" | "error"
    start_time       epoch float
    updated_at       epoch float
    elapsed_sec      float
    execs            {total:int, per_sec:float}         # steps (RL) / packets (rule)
    coverage         {percent:float|None, lines, functions, edges}   # null until gcov
    findings         {crashes:{total,unique,last_sec_ago},
                      hangs:{total,unique,last_sec_ago},
                      corpus_saved:int, corpus_skipped_dups:int}
    health           {healthy:bool|None, restarts:int, last_restart_sec_ago}
    rl               {reward_mean, novel_states, novel_trajectories,
                      exploit_fraction, response_types:{...},
                      top_actions:[{action,avg_reward,n,crashes,hangs}]}
    rule_based       {packets_forwarded, packets_dropped, pps,
                      rules_fired:{rule_id:count}, alerts:int}

The viewer renders the common blocks plus whichever of rl/rule_based is present.
"""

import json
import os
import tempfile
import time
from typing import Any, Dict, Optional

SCHEMA_VERSION = 1


class StatsWriter:
    """Accumulates a stats dict and writes it atomically, at most once per
    `min_interval` seconds (except forced flushes). Safe to call on a hot loop.
    """

    def __init__(self, path: str, mode: str, protocol: str = "",
                 target: str = "", run_id: str = "", total_execs: int = 0,
                 min_interval: float = 1.0):
        self.path = path
        self.min_interval = min_interval
        now = time.time()
        self._mono0 = time.monotonic()
        self._last_write = 0.0
        self._last_execs = 0
        self._last_rate_mono = self._mono0
        # Rolling exec-rate so the number doesn't swing wildly between writes.
        self._rate = 0.0
        self.data: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id or _default_run_id(mode, protocol),
            "mode": mode,
            "protocol": protocol,
            "target": target,
            "status": "running",
            "start_time": now,
            "updated_at": now,
            "elapsed_sec": 0.0,
            "execs": {"total": 0, "per_sec": 0.0},
            "coverage": {"percent": None, "lines": None,
                         "functions": None, "edges": None},
            "findings": {
                "crashes": {"total": 0, "unique": 0, "last_sec_ago": None},
                "hangs": {"total": 0, "unique": 0, "last_sec_ago": None},
                "corpus_saved": 0, "corpus_skipped_dups": 0,
            },
            "health": {"healthy": None, "restarts": 0, "last_restart_sec_ago": None},
        }
        if total_execs:
            self.data["execs"]["total_target"] = total_execs
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self._write(force=True)

    # -- updating ----------------------------------------------------------
    def set_execs(self, total: int):
        """Record exec count and refresh the rolling per-second rate."""
        mono = time.monotonic()
        dt = mono - self._last_rate_mono
        if dt >= 0.5:
            inst = (total - self._last_execs) / dt if dt > 0 else 0.0
            # EMA smoothing so the displayed rate is stable
            self._rate = inst if self._rate == 0 else 0.6 * self._rate + 0.4 * inst
            self._last_execs = total
            self._last_rate_mono = mono
        self.data["execs"]["total"] = total
        self.data["execs"]["per_sec"] = round(self._rate, 2)

    def merge(self, patch: Dict[str, Any]):
        """Deep-merge a partial update into the stats dict (then throttled write)."""
        _deep_merge(self.data, patch)
        self._write()

    def mark_crash(self):
        self.data["findings"]["crashes"]["last_sec_ago"] = 0.0
        self._crash_mono = time.monotonic()

    # -- lifecycle ---------------------------------------------------------
    def flush(self):
        self._write(force=True)

    def finish(self, status: str = "done"):
        self.data["status"] = status
        self._write(force=True)

    # -- internals ---------------------------------------------------------
    def _write(self, force: bool = False):
        now = time.monotonic()
        if not force and (now - self._last_write) < self.min_interval:
            return
        self._last_write = now
        self.data["elapsed_sec"] = round(now - self._mono0, 1)
        self.data["updated_at"] = time.time()
        # Refresh "time since last crash" if we have a marker
        cm = getattr(self, "_crash_mono", None)
        if cm is not None:
            self.data["findings"]["crashes"]["last_sec_ago"] = round(now - cm, 1)
        try:
            d = os.path.dirname(os.path.abspath(self.path)) or "."
            fd, tmp = tempfile.mkstemp(dir=d, prefix=".stats-", suffix=".json")
            with os.fdopen(fd, "w") as f:
                json.dump(self.data, f, separators=(",", ":"))
            os.replace(tmp, self.path)   # atomic: readers never see a partial file
        except Exception:
            # The dashboard must never be able to break a fuzzing run.
            try:
                os.unlink(tmp)
            except Exception:
                pass


def _default_run_id(mode: str, protocol: str) -> str:
    return f"{protocol or mode}-{time.strftime('%Y%m%d-%H%M%S')}"


def _deep_merge(dst: Dict[str, Any], patch: Dict[str, Any]):
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v


# ---------------------------------------------------------------------------
# RL snapshot: pull a stats patch from the live SB3 model + GenericFuzzEnv.
# Everything is getattr/try-guarded so a missing attribute never breaks training
# and works for both GenericFuzzEnv (5G) and DicomFuzzEnv.
# ---------------------------------------------------------------------------
def rl_snapshot(model_obj, crashes: int, hangs: int, unique_crashes: int,
                num_timesteps: int) -> Dict[str, Any]:
    patch: Dict[str, Any] = {
        "findings": {
            "crashes": {"total": crashes, "unique": unique_crashes},
            "hangs": {"total": hangs},
        },
    }
    env = _unwrap_env(model_obj)
    if env is not None:
        counters = _getattr_env(model_obj, "counters") or {}
        rt = counters.get("response_types") if isinstance(counters, dict) else None
        # DicomFuzzEnv exposes _corpus_idx; GenericFuzzEnv (5G) exposes _corpus_saved.
        _saved = _getattr_env(model_obj, "_corpus_idx")
        if _saved is None:
            _saved = _getattr_env(model_obj, "_corpus_saved")
        patch["findings"]["corpus_saved"] = _safe_int(_saved)
        patch["findings"]["corpus_skipped_dups"] = _safe_int(
            _getattr_env(model_obj, "_skipped_duplicates"))
        known_down = _getattr_env(model_obj, "_server_known_down")
        # Unified novelty via env.metrics_snapshot() — 5G reports state/trajectory
        # tokens; DICOM (and other engines) report their own signal via the
        # adapter.novelty_snapshot() hook. Falls back to 0 if unavailable.
        _nov = _env_method(model_obj, "metrics_snapshot") or {}
        rl: Dict[str, Any] = {
            "exploit_fraction": _safe_float(_getattr_env(model_obj, "_exploit_fraction")),
            "novel_states": _safe_int(_nov.get("novel_states")),
            "novel_trajectories": _safe_int(_nov.get("novel_trajectories")),
        }
        if isinstance(rt, dict) and rt:
            # Top 8 response types by count — enough for a live histogram.
            rl["response_types"] = dict(sorted(rt.items(), key=lambda kv: -kv[1])[:8])
        actions = _top_actions(model_obj)
        if actions:
            rl["top_actions"] = actions
        patch["rl"] = rl
        if known_down is not None:
            patch["health"] = {"healthy": not bool(known_down)}
        san = _sanitizer_breakdown(model_obj)
        if san:
            patch["findings"]["sanitizer"] = san
    # Mean episode reward from SB3's rolling buffer, if available.
    rew = _mean_ep_reward(model_obj)
    if rew is not None:
        patch.setdefault("rl", {})["reward_mean"] = round(rew, 2)
    # gcov coverage (gcov build only; None otherwise → coverage line stays hidden).
    cov = _coverage(model_obj)
    if cov:
        patch["coverage"] = cov
    return patch


def _coverage(model_obj):
    try:
        cov = model_obj.get_env().env_method("coverage_snapshot")[0]
    except Exception:
        return None
    return cov if isinstance(cov, dict) else None


_SANITIZER_CLASSES = (
    "heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow",
    "heap-use-after-free", "use-after-free", "use-after-poison", "double-free",
    "alloc-dealloc-mismatch", "dynamic-stack-buffer-overflow", "stack-overflow",
    "container-overflow", "negative-size-param", "attempting-free",
)


def _classify_sanitizer(sig: str):
    """Map a crash signature to a sanitizer class, or None for non-ASAN crashes.
    Signatures come from NfMonitor._sanitizer_signature (ASAN build)."""
    if not sig:
        return None
    s = sig.lower()
    for cls in _SANITIZER_CLASSES:
        if s.startswith(cls):
            return cls
    if s.startswith("ubsan"):
        return "ubsan"
    if "addresssanitizer" in s:
        return "asan-other"
    if s.startswith("segv") or "sigsegv" in s:
        return "segv"
    return None


def _sanitizer_breakdown(model_obj):
    """Aggregate the env's crash signatures by sanitizer class (ASAN build)."""
    totals = _getattr_env(model_obj, "_crash_sig_totals")
    if not isinstance(totals, dict) or not totals:
        return None
    out = {}
    for sig, cnt in totals.items():
        cls = _classify_sanitizer(sig)
        if cls:
            out[cls] = out.get(cls, 0) + _safe_int(cnt)
    return out or None


def _unwrap_env(model_obj):
    try:
        return model_obj.get_env()
    except Exception:
        return None


def _getattr_env(model_obj, name):
    try:
        return model_obj.get_env().get_attr(name)[0]
    except Exception:
        return None


def _env_method(model_obj, name, *args):
    try:
        return model_obj.get_env().env_method(name, *args)[0]
    except Exception:
        return None


def _top_actions(model_obj, n: int = 8):
    try:
        env = model_obj.get_env()
        stats = env.env_method("get_action_stats", n)[0]
    except Exception:
        return None
    out = []
    for name, d in stats or []:
        if isinstance(d, dict):
            # get_action_stats returns {"count","reward","crashes","hangs"};
            # derive n and the average reward from those.
            cnt = _safe_int(d.get("count", d.get("n")))
            rew = _safe_float(d.get("reward", 0.0))
            avg = d.get("avg", d.get("avg_reward"))
            avg = _safe_float(avg) if avg is not None else (rew / cnt if cnt else 0.0)
            out.append({
                "action": name,
                "avg_reward": round(avg, 2),
                "n": cnt,
                "crashes": _safe_int(d.get("crashes")),
                "hangs": _safe_int(d.get("hangs")),
            })
    return out or None


def _mean_ep_reward(model_obj):
    try:
        buf = getattr(model_obj, "ep_info_buffer", None)
        if buf:
            rs = [e["r"] for e in buf if "r" in e]
            if rs:
                return sum(rs) / len(rs)
    except Exception:
        pass
    return None


def _safe_int(v) -> int:
    try:
        return int(v)
    except Exception:
        return 0


def _safe_float(v) -> float:
    try:
        return float(v)
    except Exception:
        return 0.0


def _safe_len(v) -> int:
    try:
        return len(v)
    except Exception:
        return 0
