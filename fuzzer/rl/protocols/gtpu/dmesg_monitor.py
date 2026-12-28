#!/usr/bin/env python3
"""
Kernel event monitor for gtp5g (free5GC GTP-U data plane).

Phase 1 — Observability only: captures dmesg events from the K8s worker
VM via a persistent SSH connection to /dev/kmsg, classifies them into
severity levels, and logs per-step JSONL for post-run analysis.

NO reward modification.  NO crash detection override.

Architecture:
  - Persistent SSH → `cat /dev/kmsg` on the worker VM
  - Sequence-number tracking (monotonic /dev/kmsg seq) for exact windowing
  - Boot-id tracking to detect worker reboots
  - Automatic reconnection with backoff
  - 4-level classification: reject / warning / kernel_fault / panic

Usage:
  from fuzzer.rl.dmesg_monitor import DmesgMonitor

  dm = DmesgMonitor(worker_host="192.168.56.10", worker_user="vagrant",
                    ssh_key="~/.vagrant.d/insecure_private_key",
                    jsonl_path="dmesg_events.jsonl")
  dm.start()

  # Per-step in the fuzzing loop:
  snap = dm.snapshot()
  # ... send GTP-U packet ...
  time.sleep(0.05)  # small settle window
  events = dm.events_since(snap)
  dm.log_step(step=42, action="ext_chain_64", events=events)

  dm.stop()

Design choices aligned with the second reviewer's corrections:
  A. `scheduling while atomic` → warning, not crash
  B. Reconnection + boot_id tracking for SSH drops / worker reboots
  C. Per-message granularity possible (snapshot before each send)
  D. Separate module from monitor.py (~2000 lines already)
"""

import json
import logging
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Event classification
# ---------------------------------------------------------------------------

@dataclass
class KernelEvent:
    """A single classified kernel log event."""
    seq: int                  # /dev/kmsg sequence number
    boot_id: str              # boot_id when this event was captured
    timestamp_us: int         # kernel monotonic timestamp (microseconds)
    facility: int             # syslog facility
    level: int                # syslog level (0=emerg .. 7=debug)
    category: str             # reject | forward | warning | kernel_fault | panic
    raw: str                  # original line from /dev/kmsg
    matched_pattern: str = "" # which pattern triggered classification


@dataclass(frozen=True)
class DmesgCursor:
    """Composite snapshot cursor: (boot_id, seq).

    After a worker reboot, seq numbers restart from 0.  A plain int cursor
    would miss every post-reboot event whose seq is below the pre-reboot
    snapshot.  The boot_id component detects this and treats ALL post-reboot
    events as new.
    """
    boot_id: Optional[str]
    seq: int


# gtp5g-specific patterns, ordered by severity (highest first).
# Each tuple: (category, compiled_regex, human_label)
_GTP5G_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    # ── panic (category: panic) ──────────────────────────────────────────
    ("panic",        re.compile(r"Kernel panic", re.IGNORECASE),
     "Kernel panic"),

    # ── warning before kernel_fault: "scheduling while atomic" contains
    # "BUG:" but is a warning, not a confirmed fault.  Must match first.
    ("warning",      re.compile(r"scheduling while atomic"),
     "scheduling while atomic"),

    # ── kernel_fault: confirmed kernel faults ────────────────────────────
    ("kernel_fault", re.compile(r"Oops:"),
     "Oops"),
    ("kernel_fault", re.compile(r"general protection fault"),
     "general protection fault"),
    ("kernel_fault", re.compile(r"BUG:\s"),
     "BUG"),
    ("kernel_fault", re.compile(r"unable to handle kernel"),
     "unable to handle kernel"),
    ("kernel_fault", re.compile(r"double fault:"),
     "double fault"),
    ("kernel_fault", re.compile(r"stack-protector:\s.*stack.smashing"),
     "stack smashing"),
    ("kernel_fault", re.compile(r"KASAN:\s"),
     "KASAN"),
    ("kernel_fault", re.compile(r"UBSAN:\s"),
     "UBSAN"),
    ("warning",      re.compile(r"WARNING:\s.*CPU:\s"),
     "WARNING trace"),
    ("warning",      re.compile(r"RCU detected stall"),
     "RCU stall"),
    ("warning",      re.compile(r"INFO:\s*task\s.*blocked for more than"),
     "hung task"),
    ("warning",      re.compile(r"Call Trace:"),
     "Call Trace"),
    ("warning",      re.compile(r"gtp5g.*WARN", re.IGNORECASE),
     "gtp5g WARN"),

    # ── reject: normal input validation rejections ───────────────────────
    # MUST come before "forward" — function names like gtp1u_udp_encap_recv
    # contain "encap" but are reject paths, not forwarding activity.
    ("reject",       re.compile(r"gtp5g.*No PDR match", re.IGNORECASE),
     "No PDR match"),
    ("reject",       re.compile(r"gtp5g.*Failed to (?:pull|push)", re.IGNORECASE),
     "Failed to pull/push"),
    ("reject",       re.compile(r"gtp5g.*Invalid", re.IGNORECASE),
     "Invalid (gtp5g)"),
    ("reject",       re.compile(r"gtp5g.*(?:drop|discard)", re.IGNORECASE),
     "gtp5g drop"),
    ("reject",       re.compile(r"gtp5g.*(?:Unknown|unsupported)", re.IGNORECASE),
     "gtp5g unknown/unsupported"),
    ("reject",       re.compile(r"gtp5g.*echo.+(?:shall|should|must)", re.IGNORECASE),
     "gtp5g echo reject"),

    # ── forward: gtp5g forwarding activity ───────────────────────────────
    # Only match explicit forwarding verbs, NOT function names like
    # gtp1u_udp_encap_recv (which is the receive entry point for ALL
    # GTP-U packets, including rejected ones).
    ("forward",      re.compile(r"gtp5g.*(?:forwarding|forwarded|fwd[^a-z])",
                                re.IGNORECASE),
     "gtp5g forward"),

    # ── catch-all for any gtp5g line not matched above ───────────────────
    ("other",        re.compile(r"gtp5g", re.IGNORECASE),
     "gtp5g (other)"),
]

# Non-gtp5g kernel events we still want to see (network/memory subsystem)
_KERNEL_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("panic",        re.compile(r"Kernel panic"),          "Kernel panic"),
    ("warning",      re.compile(r"scheduling while atomic"), "sched while atomic"),
    ("kernel_fault", re.compile(r"Oops:"),                "Oops"),
    ("kernel_fault", re.compile(r"BUG:\s"),                "BUG"),
    ("warning",      re.compile(r"RCU detected stall"),    "RCU stall"),
    ("kernel_fault", re.compile(r"KASAN:\s"),              "KASAN"),
]


def _classify_kmsg_line(line: str) -> Optional[Tuple[str, str]]:
    """Classify a /dev/kmsg line.  Returns (category, pattern_label) or None."""
    # /dev/kmsg format: "priority,seq,timestamp,-;message\n"
    # We want the message part after the semicolon.
    semi = line.find(";")
    msg = line[semi + 1:] if semi >= 0 else line

    # First pass: gtp5g-specific patterns (most useful)
    for cat, pat, label in _GTP5G_PATTERNS:
        if pat.search(msg):
            return (cat, label)

    # Second pass: general kernel faults (non-gtp5g)
    for cat, pat, label in _KERNEL_PATTERNS:
        if pat.search(msg):
            return (cat, label)

    return None


def _parse_kmsg_header(line: str) -> Optional[Tuple[int, int, int, int]]:
    """Parse /dev/kmsg structured line.

    Format: "priority,sequence,timestamp,-;message"
    Returns (priority, seq, timestamp_us, facility) or None.
    """
    semi = line.find(";")
    if semi < 0:
        return None
    header = line[:semi]
    parts = header.split(",")
    if len(parts) < 3:
        return None
    try:
        priority = int(parts[0])
        seq = int(parts[1])
        timestamp_us = int(parts[2])
        facility = priority >> 3
        level = priority & 0x07
        return (level, seq, timestamp_us, facility)
    except (ValueError, IndexError):
        return None


# ---------------------------------------------------------------------------
# DmesgMonitor
# ---------------------------------------------------------------------------

class DmesgMonitor:
    """Persistent SSH-based /dev/kmsg monitor for gtp5g kernel events.

    Thread-safe.  The background reader thread appends to a ring buffer;
    the fuzzing thread takes snapshots and reads events between snapshots.
    """

    def __init__(self,
                 worker_host: str,
                 worker_user: str = "vagrant",
                 ssh_key: Optional[str] = None,
                 ssh_port: int = 22,
                 jsonl_path: Optional[str] = None,
                 maxevents: int = 100_000,
                 reconnect_delay: float = 2.0,
                 max_reconnect_delay: float = 30.0):
        """
        Args:
            worker_host: IP or hostname of the K8s worker VM running gtp5g.
            worker_user: SSH user (default: vagrant).
            ssh_key:     Path to SSH private key (default: standard vagrant key).
            ssh_port:    SSH port (default: 22).
            jsonl_path:  Path for per-step JSONL log.  None = no logging.
            maxevents:   Ring buffer capacity.
            reconnect_delay:     Initial reconnect backoff (seconds).
            max_reconnect_delay: Maximum reconnect backoff (seconds).
        """
        self._host = worker_host
        self._user = worker_user
        self._key = os.path.expanduser(ssh_key) if ssh_key else None
        self._port = ssh_port
        self._jsonl_path = jsonl_path
        self._jsonl_file = None
        self._reconnect_delay = reconnect_delay
        self._max_reconnect_delay = max_reconnect_delay

        # Ring buffer of KernelEvents, indexed by seq
        self._buf: List[KernelEvent] = []
        self._maxevents = maxevents
        self._lock = threading.Lock()

        # Boot-id tracking: detect worker reboots
        self._boot_id: Optional[str] = None
        self._boot_id_changed = False

        # State
        self._proc: Optional[subprocess.Popen] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._connected = False
        self._last_seq = -1  # last seen /dev/kmsg sequence number
        self._initial_replay_done = False  # first connect: skip old buffer

        # Statistics
        self._stats = {
            "total_events": 0,
            "by_category": {"reject": 0, "forward": 0, "warning": 0,
                            "kernel_fault": 0, "panic": 0, "other": 0},
            "reconnects": 0,
            "boot_id_changes": 0,
            "seq_gaps": 0,       # non-consecutive seq numbers detected
            "epipe_events": 0,   # EPIPE from /dev/kmsg (messages lost)
        }

    # ── Lifecycle ────────────────────────────────────────────────────────

    def start(self) -> None:
        """Start the background reader thread."""
        if self._thread is not None and self._thread.is_alive():
            logger.warning("DmesgMonitor already running")
            return
        if self._jsonl_path:
            self._jsonl_file = open(self._jsonl_path, "a", buffering=1)
        self._stop.clear()
        self._thread = threading.Thread(target=self._reader_loop, daemon=True,
                                        name="dmesg-monitor")
        self._thread.start()
        logger.info("DmesgMonitor started → %s@%s:%d",
                     self._user, self._host, self._port)

    def stop(self) -> None:
        """Stop the background reader and close SSH."""
        self._stop.set()
        self._kill_ssh()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        if self._jsonl_file:
            self._jsonl_file.close()
            self._jsonl_file = None
        logger.info("DmesgMonitor stopped.  Stats: %s", self._stats)

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def boot_id(self) -> Optional[str]:
        return self._boot_id

    @property
    def stats(self) -> Dict:
        return dict(self._stats)

    # ── Snapshot / events API (called by the fuzzing thread) ─────────────

    def snapshot(self) -> DmesgCursor:
        """Return a composite cursor (boot_id, seq).

        Call BEFORE sending a GTP-U packet.  Then call events_since(cursor)
        AFTER a settle window to get kernel events triggered by that packet.
        """
        with self._lock:
            return DmesgCursor(boot_id=self._boot_id, seq=self._last_seq)

    def events_since(self, cursor: DmesgCursor) -> List[KernelEvent]:
        """Return all events newer than the cursor.

        If the worker rebooted since the cursor was taken (boot_id changed),
        ALL buffered events are returned — seq numbers from the old boot are
        meaningless after a reboot.
        """
        with self._lock:
            if cursor.boot_id is not None and cursor.boot_id != self._boot_id:
                # Worker rebooted → everything in the buffer is new
                return list(self._buf)
            return [e for e in self._buf if e.seq > cursor.seq]

    def events_by_category(self, cursor: DmesgCursor) -> Dict[str, List[KernelEvent]]:
        """Return events grouped by category."""
        events = self.events_since(cursor)
        grouped: Dict[str, List[KernelEvent]] = {}
        for e in events:
            grouped.setdefault(e.category, []).append(e)
        return grouped

    def has_kernel_fault(self, cursor: DmesgCursor) -> bool:
        """True if any kernel_fault or panic event since cursor."""
        events = self.events_since(cursor)
        return any(e.category in ("kernel_fault", "panic") for e in events)

    def has_panic(self, cursor: DmesgCursor) -> bool:
        """True if a Kernel panic event since cursor."""
        events = self.events_since(cursor)
        return any(e.category == "panic" for e in events)

    def worker_rebooted(self, cursor: DmesgCursor) -> bool:
        """True if the worker's boot_id changed since the cursor was taken."""
        return (cursor.boot_id is not None
                and self._boot_id is not None
                and cursor.boot_id != self._boot_id)

    # ── JSONL logging ────────────────────────────────────────────────────

    def log_step(self, step: int, action: str, events: List[KernelEvent],
                 episode: int = 0, extra: Optional[Dict] = None) -> None:
        """Write a JSONL record for this step.  Phase 1: observability only.

        Each record includes ``monitor_connected`` so that post-run analysis
        can distinguish "no kernel events observed" from "monitor was down
        and could not observe anything".
        """
        if not self._jsonl_file:
            return
        record = {
            "ts": time.time(),
            "episode": episode,
            "step": step,
            "action": action,
            "monitor_connected": self._connected,
            "boot_id": self._boot_id,
            "seq_gaps_total": self._stats["seq_gaps"],
            "epipe_events_total": self._stats["epipe_events"],
            "reconnects_total": self._stats["reconnects"],
            "n_events": len(events),
            "categories": {cat: 0 for cat in
                           ("reject", "forward", "warning", "kernel_fault",
                            "panic", "other")},
            "events": [],
        }
        for e in events:
            record["categories"][e.category] = (
                record["categories"].get(e.category, 0) + 1)
            record["events"].append({
                "seq": e.seq,
                "category": e.category,
                "pattern": e.matched_pattern,
                "raw": e.raw[:300],  # truncate very long lines
            })
        if extra:
            record["extra"] = extra
        try:
            self._jsonl_file.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception as exc:
            logger.debug("JSONL write error: %s", exc)

    # ── SSH / reader internals ───────────────────────────────────────────

    def _ssh_cmd(self, remote_cmd: str) -> List[str]:
        """Build the SSH command list."""
        cmd = [
            "ssh",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=10",
            "-o", "ServerAliveCountMax=3",
            "-p", str(self._port),
        ]
        if self._key:
            cmd += ["-i", self._key]
        cmd += [f"{self._user}@{self._host}", remote_cmd]
        return cmd

    def _fetch_boot_id(self) -> Optional[str]:
        """Read /proc/sys/kernel/random/boot_id from the worker."""
        try:
            r = subprocess.run(
                self._ssh_cmd("cat /proc/sys/kernel/random/boot_id"),
                capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                return r.stdout.strip()
        except Exception:
            pass
        return None

    def _kill_ssh(self) -> None:
        p = self._proc
        if p and p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self._proc = None
        self._connected = False

    def _reader_loop(self) -> None:
        """Background loop: connect SSH, read /dev/kmsg, reconnect on failure."""
        backoff = self._reconnect_delay

        while not self._stop.is_set():
            # 1) Check boot_id
            new_bid = self._fetch_boot_id()
            if new_bid:
                if self._boot_id is not None and new_bid != self._boot_id:
                    logger.warning("DmesgMonitor: worker rebooted! "
                                   "boot_id %s → %s", self._boot_id, new_bid)
                    self._boot_id_changed = True
                    self._stats["boot_id_changes"] += 1
                    # Clear buffer — old seq numbers are from previous boot
                    with self._lock:
                        self._buf.clear()
                        self._last_seq = -1
                else:
                    self._boot_id_changed = False
                self._boot_id = new_bid

            # 2) Open SSH → read /dev/kmsg
            #    /dev/kmsg is non-consuming (each reader has its own cursor)
            #    and provides structured output with sequence numbers.
            #
            #    On first connect we use a Python one-liner that SEEK_ENDs
            #    before reading, so only NEW messages are received (not the
            #    full kernel buffer from boot).  On reconnects we use plain
            #    cat since _last_seq filtering handles dedup, and we want
            #    to catch any events we missed during the disconnect.
            if not self._initial_replay_done:
                # First connect: skip to end of buffer, read only new msgs.
                # Uses sudo -n to fail immediately if password is needed.
                # Uses a heredoc-fed Python script to avoid newline escaping
                # issues in the SSH command string.
                # The remote script:
                # 1. Opens /dev/kmsg in O_NONBLOCK
                # 2. Drains the existing buffer to find the last seq number
                #    (without emitting those old messages)
                # 3. Emits DMESG_READY:<last_seq> so the local side knows
                #    where the kernel buffer stood at campaign start
                # 4. Continues reading new messages in a blocking loop
                remote_cmd = (
                    "sudo -n python3 -c '"
                    "import os,sys,time,errno\n"
                    "fd=os.open(\"/dev/kmsg\",os.O_RDONLY|os.O_NONBLOCK)\n"
                    "last=-1\n"
                    "while True:\n"
                    " try:\n"
                    "  rec=os.read(fd,8192)\n"
                    "  if rec:\n"
                    "   for ln in rec.split(b\"\\n\"):\n"
                    "    if ln:\n"
                    "     parts=ln.split(b\",\",3)\n"
                    "     if len(parts)>=2:\n"
                    "      try: last=int(parts[1])\n"
                    "      except ValueError: pass\n"
                    " except BlockingIOError: break\n"
                    " except OSError: break\n"
                    "sys.stdout.write(\"DMESG_READY:\"+str(last)+\"\\n\")\n"
                    "sys.stdout.flush()\n"
                    "buf=b\"\"; errs=0\n"
                    "while errs<5:\n"
                    " try:\n"
                    "  chunk=os.read(fd,8192)\n"
                    "  if chunk:\n"
                    "   buf+=chunk\n"
                    "   while b\"\\n\" in buf:\n"
                    "    line,buf=buf.split(b\"\\n\",1)\n"
                    "    sys.stdout.buffer.write(line+b\"\\n\")\n"
                    "    sys.stdout.buffer.flush()\n"
                    "   errs=0\n"
                    " except BlockingIOError: time.sleep(0.02)\n"
                    " except OSError as e:\n"
                    "  if e.errno==errno.EPIPE:\n"
                    "   sys.stdout.write(\"DMESG_EPIPE\\n\"); sys.stdout.flush()\n"
                    "  errs+=1; time.sleep(0.1)\n"
                    "'"
                )
            else:
                # Reconnect: read full buffer (dedup via _last_seq).
                remote_cmd = "sudo -n cat /dev/kmsg"
            try:
                self._proc = subprocess.Popen(
                    self._ssh_cmd(remote_cmd),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,  # line-buffered
                )
                # Do NOT set connected=True yet.  Wait for the first valid
                # /dev/kmsg line to confirm the SSH tunnel + sudo + read are
                # all working.  This prevents a successful SSH handshake with
                # a failing sudo from being reported as "connected".
                stream_confirmed = False
                logger.info("DmesgMonitor: SSH process started → %s", self._host)

                # 3) Read lines
                for line in self._proc.stdout:
                    if self._stop.is_set():
                        break
                    line = line.rstrip("\n")
                    if not line:
                        continue

                    # Sentinel markers from the remote reader script
                    if line.startswith("DMESG_READY:"):
                        if not stream_confirmed:
                            stream_confirmed = True
                            self._connected = True
                            self._initial_replay_done = True
                            backoff = self._reconnect_delay
                            # Parse the last seq from the kernel buffer so
                            # reconnects with `cat /dev/kmsg` can skip all
                            # pre-campaign messages.
                            try:
                                init_seq = int(line.split(":", 1)[1])
                            except (ValueError, IndexError):
                                init_seq = 0
                            with self._lock:
                                if self._last_seq < 0:
                                    self._last_seq = init_seq
                            logger.info("DmesgMonitor: stream confirmed "
                                        "(READY, kernel buffer last seq=%d)",
                                        init_seq)
                        continue
                    if line == "DMESG_EPIPE":
                        self._stats["epipe_events"] += 1
                        logger.warning("DmesgMonitor: EPIPE — kernel ring "
                                       "buffer overrun, messages lost")
                        continue

                    # Confirm stream on first valid /dev/kmsg line (fallback
                    # for reconnects that use plain `cat /dev/kmsg`)
                    if not stream_confirmed:
                        parsed = _parse_kmsg_header(line)
                        if parsed is not None:
                            stream_confirmed = True
                            self._connected = True
                            backoff = self._reconnect_delay
                            logger.info("DmesgMonitor: stream confirmed "
                                        "(first valid kmsg line received)")

                    self._process_kmsg_line(line)

                # SSH ended (worker down, connection lost, etc.)
                self._connected = False
                if self._proc:
                    self._proc.wait(timeout=2)

            except Exception as exc:
                logger.debug("DmesgMonitor SSH error: %s", exc)
                self._connected = False

            self._kill_ssh()

            if not self._stop.is_set():
                self._stats["reconnects"] += 1
                logger.info("DmesgMonitor: reconnecting in %.1fs…", backoff)
                self._stop.wait(backoff)
                backoff = min(backoff * 1.5, self._max_reconnect_delay)

    def _process_kmsg_line(self, line: str) -> None:
        """Parse and optionally classify a /dev/kmsg line."""
        parsed = _parse_kmsg_header(line)
        if parsed is None:
            return  # continuation line or malformed

        level, seq, timestamp_us, facility = parsed

        # Skip old lines (from before our connection; /dev/kmsg replays the buffer)
        if seq <= self._last_seq and self._last_seq >= 0:
            return

        # Detect sequence gaps (messages we missed — buffer overrun or
        # disconnect).  Only meaningful when _last_seq is valid (>= 0)
        # and within the same boot.
        if self._last_seq >= 0 and seq > self._last_seq + 1:
            gap = seq - self._last_seq - 1
            self._stats["seq_gaps"] += 1
            logger.debug("DmesgMonitor: seq gap detected: %d → %d "
                         "(%d messages missed)", self._last_seq, seq, gap)

        # Classify
        result = _classify_kmsg_line(line)
        if result is None:
            # Not a gtp5g or relevant kernel event — update seq, skip
            with self._lock:
                self._last_seq = max(self._last_seq, seq)
            return

        category, pattern_label = result

        event = KernelEvent(
            seq=seq,
            boot_id=self._boot_id or "",
            timestamp_us=timestamp_us,
            facility=facility,
            level=level,
            category=category,
            raw=line,
            matched_pattern=pattern_label,
        )

        with self._lock:
            self._last_seq = seq
            self._buf.append(event)
            # Trim ring buffer
            if len(self._buf) > self._maxevents:
                self._buf = self._buf[-self._maxevents:]

        # Update stats
        self._stats["total_events"] += 1
        self._stats["by_category"][category] = (
            self._stats["by_category"].get(category, 0) + 1)


# ---------------------------------------------------------------------------
# Convenience: summary of events for display
# ---------------------------------------------------------------------------

def summarize_events(events: List[KernelEvent]) -> Dict[str, int]:
    """Count events by category."""
    counts: Dict[str, int] = {}
    for e in events:
        counts[e.category] = counts.get(e.category, 0) + 1
    return counts


def format_event_summary(events: List[KernelEvent]) -> str:
    """One-line summary for logging."""
    if not events:
        return "no kernel events"
    counts = summarize_events(events)
    parts = [f"{cat}={n}" for cat, n in sorted(counts.items()) if n > 0]
    return " ".join(parts)
