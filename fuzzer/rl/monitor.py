#!/usr/bin/env python3
"""
Generic 5G NF process monitor supporting open5GS and free5GC.

Drop-in replacement for:
  - protocols/ngap/open5gs_monitor.py  (Open5GSMonitor)
  - protocols/sbi/open5gs_sbi_monitor.py  (Open5GsSbiMonitor)

Both adapters now construct NfMonitor(core=...) instead of the core-specific
classes.  The old files are left in place for reference.
"""

import os
import threading
from collections import deque
import re
import json
import subprocess
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Per-core process name tables
# ---------------------------------------------------------------------------

_PROC_NAMES: Dict[str, Dict[str, str]] = {
    'open5gs': {
        'NRF':  'open5gs-nrfd',
        'AMF':  'open5gs-amfd',
        'SMF':  'open5gs-smfd',
        'UDM':  'open5gs-udmd',
        'UDR':  'open5gs-udrd',
        'PCF':  'open5gs-pcfd',
        'AUSF': 'open5gs-ausfd',
        'BSF':  'open5gs-bsfd',
        'NSSF': 'open5gs-nssfd',
        'UPF':  'open5gs-upfd',
        'CHF':  'open5gs-chfd',
    },
    'free5gc': {
        'NRF':  'nrf',
        'AMF':  'amf',
        'SMF':  'smf',
        'UDM':  'udm',
        'UDR':  'udr',
        'PCF':  'pcf',
        'AUSF': 'ausf',
        'BSF':  'bsf',
        'NSSF': 'nssf',
        'UPF':  'upf',
        'CHF':  'chf',
    },
    # ella-core is a single snap binary; all NF types share the same process
    'ella': {nf: 'cored' for nf in
             ('NRF', 'AMF', 'SMF', 'UDM', 'UDR', 'PCF', 'AUSF', 'BSF', 'NSSF', 'UPF')},
}

# ---------------------------------------------------------------------------
# Error keywords per core (lines worth collecting from logs)
# ---------------------------------------------------------------------------

_ERROR_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    'open5gs': (
        'Segmentation fault', 'core dumped', 'SIGSEGV', 'SIGABRT', 'Aborted',
        'assert', 'FATAL',
        'ERROR', 'WARNING',
    ),
    'free5gc': (
        'Segmentation fault', 'core dumped', 'SIGSEGV', 'SIGABRT',
        'panic:', 'goroutine', 'runtime error:',
        '[FATA]', '[ERRO]', '[WARN]',
        # Raw Go/SCTP error lines that have no log-level prefix
        'SCTPConn:', 'bad file descriptor', 'connection reset by peer',
    ),
    'ella': (
        'panic:', 'goroutine', 'runtime error:',
        'Segmentation fault', 'SIGSEGV', 'SIGABRT',
        '"level":"error"', '"level":"fatal"', '"level":"warn"',
    ),
}

# ---------------------------------------------------------------------------
# Background noise patterns per core
# ---------------------------------------------------------------------------

_NOISE_PATTERNS: Dict[str, Tuple[str, ...]] = {
    'ella': (
        # Raft consensus chatter — normal single-node startup behaviour
        'heartbeat timeout reached',
        'entering candidate state',
        'pre-vote successful',
        'election won',
        'entering leader state',
        'Leadership acquired',
        # Health / registration background noise
        'health check',
        'leadership_acquired',
        # eBPF UPF loading failure on kernel <6.x — infrastructure issue, not a fuzz crash
        'Loading bpf objects failed',
        'upf_n3_n6_entrypoint_func',
        'failed to load eBPF program',
        'failed to load N3/N6 program',
        'invalid func unknown',
    ),
    'open5gs': (
        'Retry registration with NRF',
        "Couldn't connect to server",
        'ogs_sbi_client_handler() failed',
        'nf-sm.c',
    ),
    'free5gc': (
        'Failed to connect to NRF',
        'Retry sending to NRF',
        'NRF registration',
    ),
}

# ---------------------------------------------------------------------------
# Severity weights per core
# ---------------------------------------------------------------------------

_LEVEL_SEVERITY: Dict[str, Dict[str, float]] = {
    'ella': {
        'panic:':              1.00,
        'runtime error:':      0.97,
        'Segmentation fault':  1.00,
        'SIGSEGV':             1.00,
        'SIGABRT':             1.00,
        '"level":"fatal"':     1.00,
        '"level":"error"':     0.85,
        '"level":"warn"':      0.50,
    },
    'open5gs': {
        'Segmentation fault': 1.00,
        'core dumped':        1.00,
        'SIGSEGV':            1.00,
        'SIGABRT':            1.00,
        'Aborted':            0.95,
        'assert':             0.90,
        'FATAL':              1.00,
        'ERROR':              0.85,
        'WARN':               0.50,
        'WARNING':            0.50,
    },
    'free5gc': {
        'Segmentation fault': 1.00,
        'core dumped':        1.00,
        'SIGSEGV':            1.00,
        'SIGABRT':            1.00,
        'panic:':             1.00,
        'runtime error:':     0.97,
        'nil pointer':        0.95,
        'goroutine':          0.90,
        '[FATA]':             1.00,
        '[ERRO]':             0.85,
        '[WARN]':             0.50,
    },
}

# ---------------------------------------------------------------------------
# Depth patterns — open5GS NGAP
# (copied from protocols/ngap/open5gs_monitor.py _DEPTH_PATTERNS)
# ---------------------------------------------------------------------------

_OPEN5GS_NGAP_DEPTH: List[Tuple[float, str]] = [
    (0.95, 'aper_decode'),
    (0.93, 'tlv_decode'),
    (0.92, 'tlv_build'),
    (0.90, 'Not enough pkbuf'),
    (0.90, 'pkbuf'),
    (0.88, 'ies.c'),
    (0.88, 'decoder.c'),
    (0.87, 'nas-5gs-plain'),
    (0.86, 'ogs_nas_5gs_decode_registration_request'),
    (0.84, 'ogs_nas_5gs_decode_5gs_mobile_identity'),
    (0.85, 'nas-decoder'),
    (0.85, 'nas_5gs_decode'),
    (0.83, 'ogs_nas_5gmm_decode'),
    (0.80, 'Integrity check'),
    (0.78, 'MAC failure'),
    (0.75, 'integrity'),
    (0.73, 'ciphering'),
    (0.70, 'gmm-handler'),
    (0.70, '5gmm-handler'),
    (0.68, 'gmm-sm.c'),
    (0.66, 'gmm_handle_registration_request'),
    (0.68, 'ngap-path'),
    (0.66, 'authentication'),
    (0.65, 'Invalid 5GMM message type'),
    (0.63, 'NIA0'),
    (0.62, 'NEA0 can be used'),
    (0.60, 'security mode'),
    (0.52, 'nas-path.c'),
    (0.57, 'amf-sm'),
    (0.55, 'context.c'),
    (0.48, 'GUTI has already been allocated'),
    (0.53, 'Failed to find'),
    (0.50, 'ngap-handler'),
    (0.48, 'No AMF-UE-NGAP-ID'),
    (0.48, 'No RAN_UE_NGAP_ID'),
    (0.47, 'No NAS_PDU'),
    (0.47, 'No UserLocationInformation'),
    (0.46, 'Invalid AMF_UE_NGAP_ID'),
    (0.45, 'Registration reject'),
    (0.45, 'amf_sbi_send_deactivate_all_ue_in_gnb'),
    (0.45, 'UE context not found'),
    (0.43, 'no_ue_context'),
    (0.42, 'No RAN UE Context'),
    (0.42, 'ran-ue'),
    (0.40, 'AMF-UE'),
    (0.38, 'Cannot find AMF-UE'),
    (0.37, 'Cannot find Served TAI'),
    (0.35, 'Cannot find S_NSSAI'),
    (0.35, 'No TAI'),
    (0.33, 'No PLMN'),
    (0.33, 'No SupportedTAList'),
    (0.31, 'No globalGNB_ID'),
    (0.30, 'No GlobalRANNodeID'),
    (0.29, 'NG-Setup failure'),
    (0.28, 'association'),
    (0.25, 'N2'),
    (0.22, 'SCTP'),
    (0.20, 'ngap-sm.c'),
    (0.15, 'Not implemented'),
    (0.10, 'timer'),
    (0.08, 'sbi-path.c'),
    (0.05, 'nf-sm.c'),
    (0.08, 'sbi'),
    (0.08, 'SBI'),
    # Component fallbacks
    (0.88, '[tlv]'),
    (0.82, '[nas]'),
    (0.72, '[gmm]'),
    (0.50, '[ngap]'),
    (0.42, '[amf]'),
    (0.30, '[mem]'),
    (0.25, '[event]'),
    (0.20, '[sctp]'),
    (0.15, '[sock]'),
    (0.08, '[sbi]'),
    (0.05, '[app]'),
]

# ---------------------------------------------------------------------------
# Depth patterns — open5GS SBI
# (copied from protocols/sbi/open5gs_sbi_monitor.py _DEPTH_PATTERNS)
# ---------------------------------------------------------------------------

_OPEN5GS_SBI_DEPTH: List[Tuple[float, str]] = [
    (0.95, 'ogs_json_'),
    (0.93, 'json_parse'),
    (0.93, 'ogs_yaml_'),
    (0.92, 'cJSON_Parse'),
    (0.90, 'ogs_sbi_body_'),
    (0.90, 'sbi_message'),
    (0.88, 'OpenAPI_'),
    (0.87, 'ogs_sbi_response_'),
    (0.86, 'ogs_sbi_request_'),
    (0.85, 'ogs_sbi_header_'),
    (0.84, 'MandatoryIeMissing'),
    (0.83, 'MandatoryFieldMissing'),
    (0.82, 'InvalidMandatoryParameter'),
    (0.88, 'ogs_nas_5gs_decode'),
    (0.87, 'nas-5gs-plain'),
    (0.86, 'ogs_nas_5gmm_decode'),
    (0.85, 'nas-decoder'),
    (0.80, 'nrf-handler'),
    (0.78, 'nrf-sm'),
    (0.76, 'amf-handler'),
    (0.75, 'smf-handler'),
    (0.74, 'udm-handler'),
    (0.72, 'sbi-handler'),
    (0.70, 'gmm-handler'),
    (0.68, 'gmm-sm'),
    (0.66, 'smf-sm'),
    (0.64, 'nrf-context'),
    (0.62, 'smf-context'),
    (0.60, 'amf-context'),
    (0.75, 'HTTP2_PROTOCOL_ERROR'),
    (0.73, 'h2_error'),
    (0.72, 'nghttp2_'),
    (0.70, 'GOAWAY'),
    (0.68, 'RST_STREAM'),
    (0.57, 'nf-instance'),
    (0.55, 'sbi-path'),
    (0.53, 'nf-type'),
    (0.52, 'PLMN mismatch'),
    (0.50, 'S-NSSAI mismatch'),
    (0.50, 'DNN'),
    (0.48, 'PDU Session'),
    (0.47, 'UE context'),
    (0.47, 'SUPI'),
    (0.45, 'subscription'),
    (0.43, 'Invalid nfType'),
    (0.35, 'sbi connect'),
    (0.33, 'sbi server'),
    (0.31, 'HTTP/2 connection'),
    (0.30, 'TLS'),
    (0.28, 'TCP'),
    (0.20, 'nf-sm.c'),
    (0.15, 'Not implemented'),
    (0.10, 'timer'),
    (0.08, 'heartbeat'),
    (0.05, 'health-check'),
    # Component fallbacks
    (0.90, '[sbi]'),
    (0.85, '[nas]'),
    (0.80, '[smf]'),
    (0.80, '[nrf]'),
    (0.78, '[amf]'),
    (0.75, '[udm]'),
    (0.72, '[pcf]'),
    (0.70, '[ausf]'),
    (0.60, '[ngap]'),
    (0.55, '[gmm]'),
    (0.45, '[tlv]'),
    (0.35, '[mem]'),
    (0.25, '[event]'),
    (0.20, '[sock]'),
    (0.15, '[app]'),
]

# ---------------------------------------------------------------------------
# Depth patterns — free5GC NGAP
# ---------------------------------------------------------------------------

_FREE5GC_NGAP_DEPTH: List[Tuple[float, str]] = [
    # Go runtime crash
    (0.97, 'panic:'),
    (0.96, 'runtime error:'),
    (0.95, 'nil pointer dereference'),
    (0.94, 'index out of range'),
    (0.93, 'slice bounds out of range'),
    (0.90, 'goroutine'),
    # APER / ASN.1 decode
    (0.90, '[Aper]'),
    (0.88, 'aper'),
    # NAS layer
    (0.86, '[Nas5GS]'),
    (0.84, '[Nas]'),
    (0.82, 'NAS'),
    # GMM handler
    (0.78, '[Gmm]'),
    (0.76, 'GMM'),
    (0.74, 'HandleRegistrationRequest'),
    (0.72, 'HandleAuthenticationResponse'),
    (0.70, 'HandleSecurityModeComplete'),
    (0.68, 'HandleDeregistrationRequest'),
    (0.66, 'HandleServiceRequest'),
    # NGAP handler
    (0.62, '[Ngap]'),
    (0.60, 'NGAP'),
    (0.58, 'HandleNGSetupRequest'),
    (0.56, 'HandleInitialUEMessage'),
    (0.54, 'HandleUplinkNASTransport'),
    (0.52, 'HandleUEContextReleaseRequest'),
    (0.50, 'HandlePDUSessionResourceSetupResponse'),
    # AMF context / UE context
    (0.50, 'UE Context'),
    (0.48, 'AmfUe'),
    (0.46, 'RanUe'),
    (0.45, 'SUPI'),
    (0.44, 'PDU Session'),
    (0.42, 'FindAmfUe'),
    (0.40, 'FindRanUe'),
    # AMF general
    (0.38, '[AMF]'),
    (0.36, '[Amf]'),
    # Consumer / SBI calls from AMF
    (0.30, '[Consumer]'),
    # Connection / transport
    (0.25, 'Association'),
    (0.22, 'SCTP'),
    (0.22, 'SCTPConn'),
    (0.20, 'N2'),
    # Background
    (0.10, 'NRF'),
    (0.08, 'Failed to connect'),
]

# ---------------------------------------------------------------------------
# Depth patterns — free5GC SBI
# ---------------------------------------------------------------------------

_FREE5GC_SBI_DEPTH: List[Tuple[float, str]] = [
    # Go runtime crash
    (0.97, 'panic:'),
    (0.96, 'runtime error:'),
    (0.95, 'nil pointer dereference'),
    (0.94, 'index out of range'),
    (0.93, 'slice bounds out of range'),
    (0.90, 'goroutine'),
    # SBI / JSON deep paths
    (0.88, 'json'),
    (0.86, 'unmarshal'),
    (0.85, 'Marshal'),
    (0.84, 'OpenAPI'),
    (0.82, 'MandatoryFieldMissing'),
    (0.80, 'InvalidFormat'),
    (0.78, 'InvalidParam'),
    # NF-specific handlers
    (0.76, '[NRF]'),
    (0.75, '[Nrf]'),
    (0.72, '[SMF]'),
    (0.72, '[Smf]'),
    (0.70, '[AMF]'),
    (0.70, '[Amf]'),
    (0.68, '[UDM]'),
    (0.66, '[UDR]'),
    (0.65, '[PCF]'),
    (0.64, '[AUSF]'),
    # Application-level errors
    (0.60, 'SUPI'),
    (0.58, 'NF Instance'),
    (0.56, 'PDU Session'),
    (0.54, 'PLMN'),
    (0.52, 'S-NSSAI'),
    (0.50, 'subscription'),
    # SBI routing / HTTP
    (0.45, 'ResourceNotFound'),
    (0.42, 'MethodNotAllowed'),
    (0.40, 'UnsupportedMediaType'),
    # Transport
    (0.30, 'http2'),
    (0.28, 'GOAWAY'),
    (0.25, 'RST_STREAM'),
    (0.20, 'TLS'),
    # Background
    (0.10, 'Failed to connect'),
    (0.08, 'heartbeat'),
]

_DEPTH_PATTERNS: Dict[str, Dict[str, List[Tuple[float, str]]]] = {
    'open5gs': {'ngap': _OPEN5GS_NGAP_DEPTH, 'sbi': _OPEN5GS_SBI_DEPTH},
    'free5gc':  {'ngap': _FREE5GC_NGAP_DEPTH, 'sbi': _FREE5GC_SBI_DEPTH},
    # ella is Go-based; reuse free5GC depth patterns as a starting point
    'ella':     {'ngap': _FREE5GC_NGAP_DEPTH, 'sbi': _FREE5GC_SBI_DEPTH},
}

# ---------------------------------------------------------------------------
# Crash-signature regexes per core
# ---------------------------------------------------------------------------

_ANSI_ESC = re.compile(r'\x1b\[[0-9;]*m')

# Sanitizer (ASAN/UBSan) report parsing — reports go to <log_dir>/asan.<pid> /
# ubsan.<pid> (open5gs.sh ASAN_OPTIONS/UBSAN_OPTIONS log_path), separate from the
# NF's own log. Used to turn an ASAN-induced process death into a rich signature.
_ASAN_ERR_RE   = re.compile(r'(?:ERROR|SUMMARY): AddressSanitizer:\s*([a-z0-9_-]+)')
_ASAN_FRAME_RE = re.compile(r'#\d+ 0x[0-9a-fA-F]+ in (\S+) ([^\s:]+:\d+)')
_UBSAN_RE      = re.compile(r'([^\s:]+:\d+:\d+): runtime error: (.+)')

_LCOV_MAJOR = None
def _lcov_major() -> int:
    """Cached lcov major version. `--parallel` is lcov 2.x only; on 1.x it errors
    out and silently yields zero coverage (the bug this guards against)."""
    global _LCOV_MAJOR
    if _LCOV_MAJOR is None:
        try:
            out = subprocess.run(['lcov', '--version'], capture_output=True,
                                 text=True, timeout=5).stdout
            m = re.search(r'LCOV version (\d+)', out)
            _LCOV_MAJOR = int(m.group(1)) if m else 1
        except Exception:
            _LCOV_MAJOR = 1
    return _LCOV_MAJOR

# File:line extraction regexes for AFL-style source coverage tracking.
# open5GS: "message.c:1381" or "(../lib/sbi/message.c:1381)"
_OPEN5GS_FILE_LINE_RE = re.compile(r'([a-zA-Z0-9_-]+\.c):(\d+)')
# free5GC: "[handler/management.go:87]" or "consumer/nf_management.go:87"
_FREE5GC_FILE_LINE_RE = re.compile(r'([a-zA-Z0-9_/.-]+\.go):(\d+)')

_FATAL_SKIP: Dict[str, re.Pattern] = {
    'open5gs': re.compile(r'backtrace\(\) returned|ogs_abort\b', re.IGNORECASE),
    'free5gc':  re.compile(r'^$'),
    'ella':     re.compile(r'^$'),
}

_FATAL_RE: Dict[str, re.Pattern] = {
    'open5gs': re.compile(
        r'FATAL[:\s]+(.+?)\s*$|'
        r'(Assertion.+?failed[^)]*\))|'
        r'(Segmentation fault|SIGSEGV|SIGABRT|Aborted|core dumped)',
        re.IGNORECASE,
    ),
    'free5gc': re.compile(
        r'panic:\s*(.+?)\s*$|'
        r'(runtime error:\s*.+?)\s*$|'
        r'(nil pointer dereference|index out of range|slice bounds out of range)|'
        r'(Segmentation fault|SIGSEGV|SIGABRT)',
        re.IGNORECASE,
    ),
    'ella': re.compile(
        r'panic:\s*(.+?)\s*$|'
        r'(runtime error:\s*.+?)\s*$|'
        r'(nil pointer dereference|index out of range|slice bounds out of range)|'
        r'(Segmentation fault|SIGSEGV|SIGABRT)',
        re.IGNORECASE,
    ),
}


# ---------------------------------------------------------------------------
# Live K8s log follower
# ---------------------------------------------------------------------------

class _K8sLogFollower:
    """Background thread that tails an NF's pod logs in real time (free5GC/K8s).

    `kubectl logs --previous` only reaches one restart back, but a UPF panic
    triggers a gtp5g "file exists" restart cascade that pushes the panic
    container several restarts back within milliseconds. A persistent
    `kubectl logs -f`, re-spawned whenever the current container ends, records
    every line (including the panic) in a rolling in-memory buffer the instant
    it is written — so the crash signature survives the cascade.

    Best-effort and self-contained: it never raises into the caller, runs as a
    daemon thread (dies with the process), and resolves the pod itself so it is
    decoupled from NfMonitor's pod cache. On each re-attach it also pulls the
    just-ended container's tail via --previous as insurance against lines the
    stream missed at exit.
    """

    def __init__(self, kubeconfig: Optional[str], namespace: str, token: str,
                 maxlines: int = 50000):
        self._kubeconfig = kubeconfig
        self._namespace = namespace
        self._token = token
        # (seq, line): the monotonically increasing seq lets a reader take only
        # the lines produced SINCE a mark, so each crash is scoped to its own
        # window and never inherits an earlier crash's signature.
        self._buf: "deque[Tuple[int, str]]" = deque(maxlen=maxlines)
        self._seq = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._proc: Optional[subprocess.Popen] = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _kubectl(self, *args: str) -> List[str]:
        cmd = ['kubectl']
        if self._kubeconfig:
            cmd += ['--kubeconfig', self._kubeconfig]
        cmd += ['-n', self._namespace, *args]
        return cmd

    def _resolve_pod(self) -> Optional[str]:
        try:
            r = subprocess.run(
                self._kubectl('get', 'pods', '-o',
                              'jsonpath={range .items[*]}{.metadata.name}{" "}'
                              '{.status.phase}{"\\n"}{end}'),
                capture_output=True, text=True, timeout=5)
            if r.returncode != 0:
                return None
            running, any_match = None, None
            for line in r.stdout.splitlines():
                name, _, phase = line.partition(' ')
                if self._token not in name.lower():
                    continue
                any_match = any_match or name
                if phase == 'Running':
                    running = running or name
            return running or any_match
        except Exception:
            return None

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        p = self._proc
        if p and p.poll() is None:
            try:
                p.terminate()
            except Exception:
                pass

    def mark(self) -> int:
        """Current cursor: pass to snapshot_since() to get only later lines."""
        with self._lock:
            return self._seq

    def snapshot_since(self, mark: int) -> List[str]:
        """Lines produced AFTER `mark` — i.e. this crash's own window."""
        with self._lock:
            return [ln for seq, ln in self._buf if seq > mark]

    def _run(self) -> None:
        while not self._stop.is_set():
            pod = self._resolve_pod()
            if not pod:
                self._stop.wait(0.5)
                continue
            try:
                # --tail=0: only lines produced DURING the run (a pre-run panic
                # from earlier testing must not land in the buffer).
                self._proc = subprocess.Popen(
                    self._kubectl('logs', '-f', '--timestamps', '--tail=0', pod),
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                for line in self._proc.stdout:          # streams until container ends
                    if self._stop.is_set():
                        break
                    with self._lock:
                        self._seq += 1
                        self._buf.append((self._seq, line.rstrip('\n')))
                try:
                    self._proc.terminate()
                except Exception:
                    pass
            except Exception:
                pass
            # Container ended (restart/CrashLoop): re-attach to the new one. NO
            # --previous backfill here — re-appending the dead container's tail
            # would give those lines fresh seq numbers that could re-enter a LATER
            # crash's window, defeating the per-crash cursor. The live -f stream
            # already captured the panic in real time (stderr is flushed before
            # exit); if it somehow didn't, the monitor's --previous/current
            # fallback covers it.
            if not self._stop.is_set():
                self._stop.wait(0.3)


# ---------------------------------------------------------------------------
# NfMonitor
# ---------------------------------------------------------------------------

class NfMonitor:
    """Unified 5G NF process and log monitor for open5GS, free5GC, and ella.

    Presents the same interface as the legacy Open5GSMonitor /
    Open5GsSbiMonitor classes so adapters can use it without changes to
    their call sites.
    """

    OPEN5GS = 'open5gs'
    FREE5GC  = 'free5gc'
    ELLA     = 'ella'

    def __init__(self,
                 core:        str = 'open5gs',
                 primary_nf:  str = 'AMF',
                 log_path:    Optional[str] = None,
                 extra_nfs:   Optional[List[str]] = None,
                 protocol:    str = 'ngap',
                 bin_dir:     Optional[str] = None,
                 gcov_gcda_dir: Optional[str] = None,
                 gcov_src_dir:  Optional[str] = None,
                 go_cover_dir:  Optional[str] = None,
                 runtime:     str = 'local',
                 kubeconfig:  Optional[str] = None,
                 k8s_namespace: Optional[str] = None):
        if core not in (self.OPEN5GS, self.FREE5GC, self.ELLA):
            raise ValueError(f"Unknown core '{core}'. Use 'open5gs', 'free5gc', or 'ella'.")
        if protocol not in ('ngap', 'sbi'):
            raise ValueError(f"Unknown protocol '{protocol}'. Use 'ngap' or 'sbi'.")

        self._core       = core
        self._primary_nf = primary_nf.upper()
        self._extra_nfs  = [n.upper() for n in (extra_nfs or [])]
        self._all_nfs    = [self._primary_nf] + self._extra_nfs
        self._protocol   = protocol
        self._bin_dir    = bin_dir  # free5GC bin/ path for specific pgrep
        self._runtime    = runtime
        self._kubeconfig = os.path.expanduser(kubeconfig) if kubeconfig else None
        self._k8s_namespace = k8s_namespace
        self._k8s_restart_baseline: Dict[str, int] = {}
        self._k8s_previous_log_nf: Optional[str] = None
        # Frozen crash-log snapshot so get_crash_signature() and get_stack_trace()
        # (called back-to-back in _save_crash_corpus) read the SAME logs — the
        # container can restart/CrashLoop between two separate kubectl fetches.
        self._k8s_crash_log_cache: List[str] = []
        # Identity of the pod each NF's restart baseline belongs to.  A pod
        # recreation (our --restart-cmd, a reschedule) gives a NEW uid and resets
        # restartCount to 0; without tracking the uid the stale baseline would
        # mask the next real crash (0 > old_baseline == False).
        self._k8s_pod_uid: Dict[str, str] = {}
        # Short-TTL cache of the last pod probe, keyed by NF.  is_alive,
        # detect_crash and the log helpers each call _k8s_pod_info within the
        # same fuzzing step; the cache collapses those into ONE `kubectl get`
        # per NF per step (throughput + API-server load), and — crucially — a
        # failed probe (None) is cached too, so all consumers see the SAME
        # "unknown" verdict for the whole TTL instead of some seeing a phantom
        # crash.  Value: (monotonic_ts, info_or_None).
        self._k8s_pod_cache: Dict[str, Tuple[float, Optional[Dict[str, object]]]] = {}
        self._k8s_cache_ttl: float = 1.0

        if self._runtime not in ('local', 'k8s'):
            raise ValueError(f"Unknown runtime '{self._runtime}'. Use 'local' or 'k8s'.")
        if self._runtime == 'k8s' and self._core != self.FREE5GC:
            raise ValueError("Kubernetes runtime is currently supported only for core='free5gc'.")

        # Live log follower (free5GC/K8s only): `kubectl logs --previous` reaches
        # only ONE restart back, but a UPF panic here triggers a gtp5g "file
        # exists" restart cascade that pushes the panic container >1 restart back
        # within milliseconds — unreachable by the time detect_crash() fires. A
        # background `kubectl logs -f`, re-attached across restarts, captures the
        # panic line in real time as it is written, before the container dies.
        self._k8s_follower: Optional["_K8sLogFollower"] = None
        self._k8s_follower_mark = 0      # cursor: window start for the next crash
        if self._runtime == 'k8s':
            self._k8s_follower = _K8sLogFollower(
                kubeconfig=self._kubeconfig,
                namespace=self._k8s_namespace_for_nf(self._primary_nf),
                token=self._primary_nf.lower(),
            )
            self._k8s_follower.start()

        # gcov coverage mode (open5GS only, requires --gcov build + gcov_ctrl.so)
        # gcov_gcda_dir: BUILD_DIR/src (where .gcda files are written at runtime)
        # gcov_src_dir:  open5GS source root (for gcovr --root)
        self._gcov_gcda_dir = gcov_gcda_dir
        self._gcov_src_dir  = gcov_src_dir
        # Per-episode gcov coverage set (file, lineno) — cleared in reset_episode()
        self._gcov_line_coverage: Set[Tuple[str, int]] = set()

        # Go coverage mode (free5GC / ella — Go cores).  go_cover_dir is the
        # GOCOVERDIR the -cover binary writes to; the cumulative set of covered
        # blocks is campaign-scoped (not reset per episode), so the reward pays
        # for blocks newly covered across the whole campaign (AFL-style).
        self._go_cover_dir = go_cover_dir
        self._go_cover_coverage: Set[str] = set()
        self._go_cover_eval_counter = 0

        # Select per-core tables
        self._error_kw    = _ERROR_KEYWORDS[core]
        self._noise       = _NOISE_PATTERNS[core]
        self._severity    = _LEVEL_SEVERITY[core]
        self._depth_pats  = _DEPTH_PATTERNS[core][protocol]
        self._fatal_skip  = _FATAL_SKIP[core]
        self._fatal_re    = _FATAL_RE[core]

        # Log path: caller-supplied > default derivation
        if log_path:
            self._log_path = log_path
        elif core == self.OPEN5GS:
            self._log_path = f'/var/log/open5gs/{primary_nf.lower()}.log'
        elif core == self.ELLA:
            self._log_path = '/tmp/ella-logs/cored.log'
        else:
            self._log_path = f'/tmp/free5gc-logs/{primary_nf.lower()}.log'

        # Novelty / frequency tracking for anomaly_score.
        # Both are per-episode: reset at each episode boundary so the reward
        # signal stays stationary across training.  Persisting them across
        # episodes causes freq_factor to collapse to ~0 after hundreds of
        # episodes of the same WARN lines, killing the learning signal.
        self._seen_errors: Set[str] = set()
        self._error_freq:  Dict[str, int] = {}
        # AFL-style source coverage: (basename, lineno) pairs seen this episode.
        # Cleared each episode so the coverage bonus stays informative throughout training.
        self._file_line_coverage: Set[Tuple[str, int]] = set()
        # RSS baseline per NF for memory growth detection (key=NF name, val=MB)
        self._rss_baseline_mb: Dict[str, Optional[float]] = {}

    # ── Kubernetes helpers (free5GC runtime=k8s) ─────────────────────────

    def _kubectl(self, *args: str, timeout: float = 4.0) -> subprocess.CompletedProcess:
        cmd = ['kubectl']
        if self._kubeconfig:
            cmd += ['--kubeconfig', self._kubeconfig]
        cmd += list(args)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def _k8s_namespace_for_nf(self, nf: str) -> str:
        if self._k8s_namespace:
            return self._k8s_namespace
        return 'up' if nf.upper() == 'UPF' else 'cp'

    # Container states that mean the container died abnormally (as opposed to a
    # benign Pending/terminating/ContainerCreating window during a rollout).
    _K8S_CRASH_REASONS = frozenset({
        'Error', 'CrashLoopBackOff', 'OOMKilled',
        'RunContainerError', 'StartError', 'DeadlineExceeded',
    })

    def _k8s_pod_info(self, nf: str, force_refresh: bool = False) -> Optional[Dict[str, object]]:
        """Cached front-end for _k8s_pod_info_raw.

        Returns the raw probe result, or the cached one when it is younger than
        _k8s_cache_ttl.  A None (probe failed / pod not found) is cached too, so
        every consumer in the same step agrees on "unknown" rather than one of
        them spuriously reporting the NF dead.  Return value semantics:
          dict  -> pod observed (see 'alive'/'crashy')
          None  -> UNKNOWN (kubectl failed, timed out, or no matching pod)
        Callers MUST treat None as unknown, never as "dead".

        force_refresh=True bypasses the cache entirely — used on the authoritative
        crash-confirmation path (check_health / detect_crash) so the verdict
        reflects state AFTER the current request rather than a pre-request
        snapshot, which would attribute the crash to the wrong PFCP input.
        """
        key = nf.upper()
        now = time.monotonic()
        if not force_refresh:
            cached = self._k8s_pod_cache.get(key)
            if cached is not None and (now - cached[0]) <= self._k8s_cache_ttl:
                return cached[1]
        info = self._k8s_pod_info_raw(key)
        self._k8s_pod_cache[key] = (now, info)
        return info

    def _k8s_invalidate_cache(self, nf: Optional[str] = None) -> None:
        """Drop cached pod info so the next probe is fresh (after kill/restart)."""
        if nf is None:
            self._k8s_pod_cache.clear()
        else:
            self._k8s_pod_cache.pop(nf.upper(), None)

    def _k8s_pod_info_raw(self, nf: str) -> Optional[Dict[str, object]]:
        """Return status for the pod hosting *nf*, or None when it cannot be found."""
        nf_up = nf.upper()
        namespace = self._k8s_namespace_for_nf(nf_up)
        try:
            r = self._kubectl('get', 'pods', '-n', namespace, '-o', 'json')
            if r.returncode != 0:
                return None
            doc = json.loads(r.stdout or '{}')
            items = doc.get('items', [])
            token = f'free5gc-{nf_up.lower()}'
            matches = [item for item in items
                       if token in item.get('metadata', {}).get('name', '').lower()]
            if not matches:
                # Fallback for chart/name variations: match the NF token as a full-ish
                # component in the pod name (e.g. userplane-free5gc-upf-...).
                needle = nf_up.lower()
                matches = [item for item in items
                           if needle in item.get('metadata', {}).get('name', '').lower()]
            if not matches:
                return None

            # Prefer a non-terminating Running pod when old/new revisions coexist
            # during a delete-based restart: the OLD pod is Running+deletionTimestamp
            # (Terminating) while the NEW one comes up, and selecting the old one
            # would report alive=False and stall recovery until it fully disappears.
            item = next(
                (x for x in matches
                 if x.get('status', {}).get('phase') == 'Running'
                 and not x.get('metadata', {}).get('deletionTimestamp')),
                None,
            )
            if item is None:
                # No healthy Running pod yet (replacement still starting) — fall
                # back to any Running pod, else the first match.
                item = next((x for x in matches
                             if x.get('status', {}).get('phase') == 'Running'),
                            matches[0])
            meta = item.get('metadata', {})
            status = item.get('status', {})
            statuses = status.get('containerStatuses') or []
            container_name = None
            restart_count = 0
            running = False
            ready = False
            waiting_reason = ''
            last_reason = ''
            last_exit: Optional[int] = None
            if statuses:
                # Prefer a container whose name contains the NF token.
                cs = next((x for x in statuses
                           if nf_up.lower() in x.get('name', '').lower()), statuses[0])
                container_name = cs.get('name')
                restart_count = int(cs.get('restartCount', 0) or 0)
                ready = bool(cs.get('ready', False))
                state = cs.get('state') or {}
                running = bool(state.get('running'))
                waiting_reason = (state.get('waiting') or {}).get('reason', '')
                term = (cs.get('lastState') or {}).get('terminated') or {}
                last_reason = term.get('reason', '') or ''
                _ec = term.get('exitCode')
                last_exit = int(_ec) if isinstance(_ec, int) else None

            # A pod being deleted still reports phase=Running with a live container
            # for its whole grace period; deletionTimestamp is the reliable "this
            # pod is going away" signal.  Required so a delete-based restart does
            # not let _restart_server validate the OLD (terminating) pod as healthy.
            deleting = meta.get('deletionTimestamp') is not None
            # alive = actually serving: Running phase, container running, readiness
            # probe passed, and not being torn down.  Requiring Ready stops
            # _restart_server from resuming fuzzing against a half-initialised UPF.
            alive = (status.get('phase') == 'Running'
                     and running and ready and not deleting)
            # "crashy" = an OBSERVED abnormal-death signal, distinct from a
            # transient not-yet-running window.  Only trusted when the container
            # is not currently running (a container that already recovered is
            # accounted for by the restartCount delta instead).
            crashy = (not running) and (
                waiting_reason in self._K8S_CRASH_REASONS
                or last_reason in self._K8S_CRASH_REASONS
                or (last_exit is not None and last_exit != 0)
            )

            return {
                'name': meta.get('name'),
                'uid': meta.get('uid'),
                'namespace': namespace,
                'phase': status.get('phase'),
                'container': container_name,
                'restart_count': restart_count,
                'ready': ready,
                'running': running,
                'deleting': deleting,
                'waiting_reason': waiting_reason,
                'last_terminated_reason': last_reason,
                'last_exit_code': last_exit,
                'alive': alive,
                'crashy': crashy,
            }
        except Exception:
            return None

    def _k8s_alive(self, nf: str, force_refresh: bool = False) -> bool:
        info = self._k8s_pod_info(nf, force_refresh=force_refresh)
        if info is None:
            # UNKNOWN probe (kubectl blip/timeout) — fail OPEN.  A transient
            # control-plane hiccup must not be mistaken for a dead NF, or every
            # such blip becomes a phantom crash in the campaign counters.
            return True
        if not bool(info.get('alive')):
            # Pod present but NOT serving yet (Pending / not-Ready / terminating).
            # Do NOT establish or rebaseline here: a pod that restarts during its
            # own init (restartCount 0->1) while still not-Ready would otherwise
            # freeze a baseline of 0, and once it finally goes Ready that init
            # restart would be mis-attributed to the first fuzz packet. Wait until
            # the pod is genuinely Running+Ready so the baseline captures the new
            # pod's SETTLED restartCount.
            return False
        # Healthy pod (Running+Ready+not-deleting): establish (or, on pod
        # recreation, re-establish) the restart baseline here.  This runs during
        # _restart_server's post-restart check_health loop, BEFORE fuzzing resumes,
        # so the first post-restart packet is judged against the NEW pod's real,
        # settled restartCount.  A new uid means a new pod whose counter restarted,
        # so its current restartCount becomes the baseline.
        key = nf.upper()
        current = int(info.get('restart_count', 0))
        uid = info.get('uid')
        prev_uid = self._k8s_pod_uid.get(key)
        if uid is not None and prev_uid is not None and uid != prev_uid:
            self._k8s_pod_uid[key] = uid
            self._k8s_restart_baseline[key] = current
        else:
            self._k8s_restart_baseline.setdefault(key, current)
            if uid is not None:
                self._k8s_pod_uid.setdefault(key, uid)
        return True

    def _k8s_logs(self, n: int, nf: Optional[str] = None,
                  since_time: Optional[str] = None,
                  previous: bool = False) -> List[str]:
        nf_up = (nf or self._primary_nf).upper()
        info = self._k8s_pod_info(nf_up)
        if not info or not info.get('name'):
            return []
        args = ['logs', '-n', str(info['namespace']), str(info['name'])]
        if info.get('container'):
            args += ['-c', str(info['container'])]
        if previous:
            args.append('--previous')
        if since_time:
            args.append(f'--since-time={since_time}')
        else:
            args += ['--tail', str(n)]
        try:
            r = self._kubectl(*args, timeout=5.0)
            if r.returncode != 0:
                return []
            return r.stdout.splitlines()
        except Exception:
            return []

    # ── Process name lookup ───────────────────────────────────────────────

    def _proc_name(self, nf: Optional[str] = None) -> str:
        nf = (nf or self._primary_nf).upper()
        return _PROC_NAMES[self._core].get(nf, nf.lower())

    # ── Process alive checks ──────────────────────────────────────────────

    def _pgrep_alive(self, nf: str) -> bool:
        """Return True if the NF process is running."""
        nf_up = nf.upper()
        try:
            if self._core == self.ELLA:
                # Prefer the ASAN source binary when it is running
                r = subprocess.run(['pgrep', '-x', 'ella-core-asan'],
                                   capture_output=True, timeout=2)
                if r.returncode == 0:
                    return True
                # Snap binary runs as /snap/ella-core/*/bin/core.
                # pgrep -f is ~200x faster than `snap services ella-core.cored`
                # (11ms vs 2s) — critical since this is called every training step.
                r = subprocess.run(
                    ['pgrep', '-f', r'/snap/ella-core.*/bin/core'],
                    capture_output=True, timeout=2,
                )
                return r.returncode == 0
            elif self._core == self.FREE5GC and self._bin_dir:
                # pgrep -f on the bin path matches both '<nf>' and the coverage
                # build '<nf>_cover' (substring of the cmdline).
                bin_path = os.path.join(self._bin_dir, nf_up.lower())
                r = subprocess.run(
                    ['pgrep', '-f', bin_path],
                    capture_output=True, timeout=2,
                )
            elif self._core == self.FREE5GC:
                # No bin_dir (e.g. preflight): match the process name, accepting the
                # '<nf>_cover' coverage binary too, so coverage runs aren't reported down.
                proc = self._proc_name(nf_up)
                r = subprocess.run(
                    ['pgrep', '-x', f'{proc}(_cover)?'],
                    capture_output=True, timeout=2,
                )
            else:
                proc = self._proc_name(nf_up)
                r = subprocess.run(
                    ['pgrep', '-x', proc],
                    capture_output=True, timeout=2,
                )
            return r.returncode == 0
        except Exception:
            return False

    def is_alive(self, nf: Optional[str] = None, force_refresh: bool = False) -> bool:
        nf = (nf or self._primary_nf).upper()
        if self._core == self.FREE5GC and self._runtime == 'k8s':
            return self._k8s_alive(nf, force_refresh=force_refresh)
        return self._pgrep_alive(nf)

    # Aliases used by NGAP adapter
    def is_amf_alive(self) -> bool:
        return self.is_alive(self._primary_nf)

    # Aliases used by SBI adapter
    def is_nf_alive(self, nf: Optional[str] = None) -> bool:
        return self.is_alive(nf or self._primary_nf)

    def detect_crash(self, force_refresh: bool = False) -> bool:
        """True if any monitored NF stopped or restarted unexpectedly."""
        if self._core == self.FREE5GC and self._runtime == 'k8s':
            for nf in self._all_nfs:
                key = nf.upper()
                info = self._k8s_pod_info(key, force_refresh=force_refresh)
                if info is None:
                    # UNKNOWN probe — fail OPEN.  Never turn a kubectl blip into a
                    # crash; a real crash leaves an observable trace (restartCount
                    # delta or a crashy container state) that a later probe sees.
                    continue
                current = int(info.get('restart_count', 0))
                uid = info.get('uid')
                prev_uid = self._k8s_pod_uid.get(key)
                if uid is not None:
                    self._k8s_pod_uid[key] = uid
                if prev_uid is not None and uid is not None and uid != prev_uid:
                    # Pod recreated: restartCount restarted at 0.  Rebaseline to
                    # the new pod and do NOT count the recreation as a crash — the
                    # crash that may have caused it was already observed on the
                    # previous pod (restartCount delta / crashy) before replacement.
                    self._k8s_restart_baseline[key] = current
                    continue
                previous = self._k8s_restart_baseline.get(key)
                if previous is None:
                    # First observation this campaign — establish the baseline and
                    # attribute nothing: a pod that was already crashed/looping
                    # before we sent any traffic is a broken testbed, not OUR crash.
                    self._k8s_restart_baseline[key] = current
                    continue
                if current > previous:
                    # Kubernetes may restart a crashed container so quickly that a
                    # plain "is it Running?" check misses the crash. A restartCount
                    # increase is the authoritative, OBSERVED crash signal.
                    self._k8s_restart_baseline[key] = current
                    self._k8s_previous_log_nf = key
                    self._k8s_crash_log_cache = []
                    self._freeze_k8s_follower_crash_window()   # scope logs to THIS crash
                    return True
                # Container observed down with an abnormal-exit reason (e.g.
                # CrashLoopBackOff, non-zero exit) and not yet restarted — also a
                # real crash.  Benign Pending/terminating windows are NOT crashy.
                if info.get('crashy'):
                    self._k8s_previous_log_nf = key
                    self._k8s_crash_log_cache = []
                    self._freeze_k8s_follower_crash_window()   # scope logs to THIS crash
                    return True
            return False
        return any(not self.is_alive(nf) for nf in self._all_nfs)

    # ── Process termination ───────────────────────────────────────────────

    def kill(self, nf: Optional[str] = None,
             grace_seconds: float = 3.0) -> bool:
        nf = (nf or self._primary_nf).upper()
        if self._core == self.FREE5GC and self._runtime == 'k8s':
            info = self._k8s_pod_info(nf)
            if not info or not info.get('name'):
                return True
            try:
                r = self._kubectl('delete', 'pod', '-n', str(info['namespace']),
                                  str(info['name']), '--wait=false', timeout=8.0)
                # The pod we cached is now being torn down; force a fresh probe
                # next time so we don't read stale "alive" state during the kill.
                self._k8s_invalidate_cache(nf)
                return r.returncode == 0
            except Exception:
                return False
        if not self.is_alive(nf):
            return True
        proc = self._proc_name(nf)
        try:
            if self._core == self.ELLA:
                # Stop whichever variant is running
                subprocess.run(['pkill', '-TERM', '-x', 'ella-core-asan'],
                               capture_output=True, timeout=5)
                subprocess.run(['snap', 'stop', 'ella-core.cored'],
                               capture_output=True, timeout=10)
            elif self._core == self.FREE5GC and self._bin_dir:
                bin_path = os.path.join(self._bin_dir, nf.lower())
                subprocess.run(['pkill', '-TERM', '-f', bin_path],
                               capture_output=True, timeout=5)
            else:
                subprocess.run(['pkill', '-TERM', '-x', proc],
                               capture_output=True, timeout=5)
        except Exception:
            pass
        deadline = time.monotonic() + grace_seconds
        while time.monotonic() < deadline:
            time.sleep(0.5)
            if not self.is_alive(nf):
                return True
        try:
            if self._core == self.ELLA:
                subprocess.run(['pkill', '-KILL', '-x', 'cored'],
                               capture_output=True, timeout=5)
            elif self._core == self.FREE5GC and self._bin_dir:
                subprocess.run(['pkill', '-KILL', '-f',
                                os.path.join(self._bin_dir, nf.lower())],
                               capture_output=True, timeout=5)
            else:
                subprocess.run(['pkill', '-KILL', '-x', proc],
                               capture_output=True, timeout=5)
            time.sleep(1.0)
        except Exception:
            pass
        return not self.is_alive(nf)

    # Aliases
    def kill_amf(self, grace_seconds: float = 3.0) -> bool:
        return self.kill(self._primary_nf, grace_seconds)

    def kill_nf(self, nf: Optional[str] = None,
                grace_seconds: float = 3.0) -> bool:
        return self.kill(nf, grace_seconds)

    def reset_episode(self) -> None:
        """Reset per-episode novelty and frequency counters.

        Must be called at each RL episode boundary (env.reset()).  Without
        this, freq_factor collapses to ~0 after hundreds of episodes of the
        same WARN lines, making the anomaly_score near-zero and killing the
        learning signal.
        """
        self._seen_errors.clear()
        self._error_freq.clear()
        self._file_line_coverage.clear()
        self._k8s_previous_log_nf = None
        self._k8s_crash_log_cache = []
        self._k8s_pod_cache.clear()
        # _gcov_line_coverage intentionally NOT cleared here — it is campaign-scoped,
        # not episode-scoped.  Clearing it every episode makes every episode "discover"
        # the same ~576 lines and the campaign total never grows.
        # It is reset only in gcov_campaign_reset() at the start of a new campaign.

    # ── Resource monitoring ───────────────────────────────────────────────

    def _get_nf_pid(self, nf: Optional[str] = None) -> Optional[int]:
        """Return the PID of the NF process, or None if not running."""
        nf = (nf or self._primary_nf).upper()
        if self._core == self.FREE5GC and self._runtime == 'k8s':
            # Host /proc PIDs are unrelated to container PIDs. Resource monitoring
            # is disabled for this first Kubernetes backend.
            return None
        try:
            if self._core == self.FREE5GC and self._bin_dir:
                bin_path = os.path.join(self._bin_dir, nf.lower())
                r = subprocess.run(['pgrep', '-f', bin_path],
                                   capture_output=True, text=True, timeout=2)
            else:
                proc = self._proc_name(nf)
                r = subprocess.run(['pgrep', '-x', proc],
                                   capture_output=True, text=True, timeout=2)
            if r.returncode == 0:
                return int(r.stdout.strip().split('\n')[0])
        except Exception:
            pass
        return None

    def get_nf_rss_mb(self, nf: Optional[str] = None) -> Optional[float]:
        """Return resident set size in MB for the NF process, or None."""
        pid = self._get_nf_pid(nf)
        if pid is None:
            return None
        try:
            with open(f'/proc/{pid}/status') as f:
                for line in f:
                    if line.startswith('VmRSS:'):
                        return int(line.split()[1]) / 1024.0
        except Exception:
            pass
        return None

    def get_nf_fd_count(self, nf: Optional[str] = None) -> Optional[int]:
        """Return open file-descriptor count for the NF process, or None."""
        pid = self._get_nf_pid(nf)
        if pid is None:
            return None
        try:
            return len(os.listdir(f'/proc/{pid}/fd'))
        except Exception:
            return None

    def check_resource_growth(self, nf: Optional[str] = None,
                               rss_warn_mb: float = 200.0,
                               rss_restart_mb: float = 500.0) -> Optional[str]:
        """Return a message if RSS has grown beyond a threshold since baseline.

        First call sets the baseline; subsequent calls compare against it.
        Returns None when growth is within rss_warn_mb.
        Returns a string starting with "CRITICAL: " when growth exceeds
        rss_restart_mb — the caller should treat this as a restart trigger.
        """
        nf = (nf or self._primary_nf).upper()
        rss = self.get_nf_rss_mb(nf)
        if rss is None:
            return None
        baseline = self._rss_baseline_mb.get(nf)
        if baseline is None:
            self._rss_baseline_mb[nf] = rss
            return None
        growth = rss - baseline
        if growth <= rss_warn_mb:
            return None
        fds = self.get_nf_fd_count(nf)
        fd_str = f', {fds} open fds' if fds is not None else ''
        msg = (f'{nf} RSS grew {growth:.0f} MB '
               f'({baseline:.0f} → {rss:.0f} MB{fd_str})')
        if growth > rss_restart_mb:
            # Reset baseline so the next restart gets a fresh reference point.
            self._rss_baseline_mb[nf] = None
            return f'CRITICAL: {msg}'
        return msg

    # ── Log helpers ───────────────────────────────────────────────────────

    def _tail_log(self, n: int, log_path: Optional[str] = None) -> List[str]:
        if self._core == self.FREE5GC and self._runtime == 'k8s':
            # If a container restarted, its panic is normally in "kubectl logs
            # --previous"; use it for crash signatures/stack traces.
            if self._k8s_previous_log_nf:
                lines = self._k8s_logs(n, self._k8s_previous_log_nf, previous=True)
                if lines:
                    return lines
            return self._k8s_logs(n, self._primary_nf)

        path = log_path or self._log_path
        if not os.path.exists(path):
            return []
        try:
            r = subprocess.run(
                ['tail', '-n', str(n), path],
                capture_output=True, text=True, timeout=2,
            )
            return r.stdout.splitlines()
        except Exception:
            return []

    def _is_error_line(self, line: str) -> bool:
        return (any(k in line for k in self._error_kw)
                and not any(p in line for p in self._noise))

    def recent_errors(self, n: int = 30) -> List[str]:
        return [l for l in self._tail_log(n) if self._is_error_line(l)]

    def recent_logs_by_level(self, n: int = 30) -> Dict[str, List[str]]:
        buckets: Dict[str, List[str]] = {'fatal': [], 'error': [], 'warn': []}
        if self._core == self.OPEN5GS:
            fatal_kw = {'FATAL', 'assert', 'Segmentation fault', 'core dumped',
                        'SIGSEGV', 'SIGABRT', 'Aborted'}
            for line in self._tail_log(n):
                if any(k in line for k in fatal_kw):
                    buckets['fatal'].append(line)
                elif 'ERROR' in line:
                    buckets['error'].append(line)
                elif 'WARNING' in line or 'WARN' in line:
                    buckets['warn'].append(line)
        else:  # free5GC
            for line in self._tail_log(n):
                if any(k in line for k in ('[FATA]', 'panic:', 'runtime error:',
                                            'nil pointer', 'SIGSEGV', 'SIGABRT')):
                    buckets['fatal'].append(line)
                elif '[ERRO]' in line:
                    buckets['error'].append(line)
                elif '[WARN]' in line:
                    buckets['warn'].append(line)
        return buckets

    def snapshot_log_position(self) -> int:
        if self._core == self.FREE5GC and self._runtime == 'k8s':
            # File byte offsets do not exist for kubectl logs. Store an epoch-ns
            # timestamp; lines_since_snapshot converts it to --since-time.
            return time.time_ns()
        if not os.path.exists(self._log_path):
            return 0
        try:
            return os.path.getsize(self._log_path)
        except OSError:
            return 0

    def lines_since_snapshot(self, offset: int) -> List[str]:
        if self._core == self.FREE5GC and self._runtime == 'k8s':
            try:
                dt = datetime.fromtimestamp(offset / 1_000_000_000,
                                            tz=timezone.utc)
                since = dt.isoformat(timespec='microseconds').replace('+00:00', 'Z')
                previous = self._k8s_previous_log_nf == self._primary_nf
                lines = self._k8s_logs(10000, self._primary_nf,
                                       since_time=since, previous=previous)
                return [l for l in lines if not l.startswith('time="')]
            except Exception:
                return []

        if not os.path.exists(self._log_path):
            return []
        try:
            with open(self._log_path, 'rb') as f:
                f.seek(offset)
                raw = f.read()
            lines = raw.decode('utf-8', errors='replace').splitlines()
            # free5GC writes each event twice: structured (time="...") then bracket
            # ([WARN][AMF][Ngap]...).  Drop the structured duplicates so depth
            # patterns (which match bracket tokens like [Ngap]) work on all lines.
            if self._core == self.FREE5GC:
                lines = [l for l in lines if not l.startswith('time="')]
            return lines
        except OSError:
            return []

    def _freeze_k8s_follower_crash_window(self) -> None:
        """Freeze the follower's log window for THIS crash, at detection time.

        Window = lines produced since the previous crash's end mark, up to NOW
        (detection). Called from detect_crash() the instant restartCount++ or a
        crashy state is observed, so:
          * detection is always strictly LATER than the -f stream delivering the
            panic (K8s status propagation is slower than log streaming), so the
            panic is already in the window;
          * the window END is fixed at detection, excluding any secondary gtp5g
            crash that follows, and the cursor advances past it so the NEXT crash
            starts a fresh window — no earlier signature can leak forward.
        A non-empty window is authoritative (panic or not → honest 'unknown',
        never a stale one). An empty window (follower not attached / quiet) leaves
        the cache empty so _k8s_crash_lines() falls back to kubectl.
        """
        if self._k8s_follower is None:
            return
        end_mark = self._k8s_follower.mark()
        lines = self._k8s_follower.snapshot_since(self._k8s_follower_mark)
        self._k8s_follower_mark = end_mark
        if lines:
            self._k8s_crash_log_cache = lines

    def _k8s_crash_lines(self, n: int = 4000) -> List[str]:
        """Logs to scan for THIS crash's signature on free5GC/K8s.

        Normally returns the window frozen at detection by
        _freeze_k8s_follower_crash_window() (shared by get_crash_signature and
        get_stack_trace). The kubectl --previous/current fetch below is used ONLY
        when the follower was unavailable (never attached, or its window was
        empty) — best effort.
        """
        if self._k8s_crash_log_cache:
            return self._k8s_crash_log_cache          # frozen for this crash

        nf = self._k8s_previous_log_nf or self._primary_nf
        previous_lines = self._k8s_logs(n, nf, previous=True)
        current_lines  = self._k8s_logs(n, nf, previous=False)
        for candidate in (previous_lines, current_lines):
            if candidate and self.detect_panic_in_lines(candidate):
                self._k8s_crash_log_cache = candidate
                return candidate
        self._k8s_crash_log_cache = previous_lines + current_lines
        return self._k8s_crash_log_cache

    def _sanitizer_signature(self, fresh_sec: float = 180.0) -> Optional[str]:
        """Return a signature from a recent ASAN/UBSan report, if any.

        With an ASAN build run fatal (abort_on_error=1), a memory bug kills the NF;
        the report is written to <log_dir>/asan.<pid> (not the NF log). We read the
        newest such file (if written within fresh_sec) and build a signature like
        'heap-buffer-overflow in <func> (file:line)'. Returns None on a plain build
        (no sanitizer files) so callers fall back to the NF-log fatal scan.
        """
        import glob as _glob
        try:
            log_dir = os.path.dirname(self._log_path)
        except Exception:
            return None
        if not log_dir:
            return None
        cands = _glob.glob(os.path.join(log_dir, 'asan.*')) + \
                _glob.glob(os.path.join(log_dir, 'ubsan.*'))
        if not cands:
            return None
        try:
            newest = max(cands, key=os.path.getmtime)
            if time.time() - os.path.getmtime(newest) > fresh_sec:
                return None   # stale report from an earlier crash
            with open(newest, errors='ignore') as f:
                text = f.read(20000)
        except Exception:
            return None
        m = _ASAN_ERR_RE.search(text)
        if m:
            fr = _ASAN_FRAME_RE.search(text)
            return (f'{m.group(1)} in {fr.group(1)} ({fr.group(2)})'
                    if fr else f'AddressSanitizer: {m.group(1)}')
        u = _UBSAN_RE.search(text)
        if u:
            return f'UBSan: {u.group(2).strip()[:80]} ({u.group(1)})'
        return None

    def get_crash_signature(self, n: int = 150) -> str:
        san = self._sanitizer_signature()   # ASAN/UBSan report → rich signature
        if san:
            return san
        lines = (self._k8s_crash_lines()
                 if self._core == self.FREE5GC and self._runtime == 'k8s'
                 else self._tail_log(n))
        for line in reversed(lines):
            clean = _ANSI_ESC.sub('', line)
            if self._fatal_skip.search(clean):
                continue
            m = self._fatal_re.search(clean)
            if m:
                sig = next(g for g in m.groups() if g)
                return sig.strip()
        return 'unknown'

    def detect_panic_in_lines(self, lines: List[str]) -> Optional[str]:
        """Scan the given (new) log lines for a Go panic / fatal runtime error.

        Unlike detect_crash() (which only checks process liveness), this catches
        panics that were *recovered* — e.g. free5GC's gin Recovery middleware logs
        the panic + stack trace but keeps the process alive.  Those are real defect
        findings that leave no dead process for detect_crash() to see.

        Uses the per-core _fatal_re, so it matches panic:/runtime error:/nil-deref/
        index-OOB (free5GC, ella) or FATAL/Assertion/SIGSEGV (open5GS) — and never
        the ordinary [ERRO]/[WARN] flood.  Returns a short signature, or None.
        """
        for line in lines:
            clean = _ANSI_ESC.sub('', line)
            if self._fatal_skip.search(clean):
                continue
            m = self._fatal_re.search(clean)
            if m:
                sig = next((g for g in m.groups() if g), None)
                if sig:
                    return sig.strip()
        return None

    def get_stack_trace(self, n: int = 150) -> List[str]:
        if self._core == self.OPEN5GS:
            fatal_kw = ('FATAL', 'Assertion', 'SIGSEGV', 'SIGABRT', 'Aborted',
                        'Segmentation fault', 'core dumped', 'ERROR')
        else:
            fatal_kw = ('[FATA]', '[ERRO]', 'panic:', 'runtime error:',
                        'goroutine', 'SIGSEGV', 'SIGABRT')
        src = (self._k8s_crash_lines()
               if self._core == self.FREE5GC and self._runtime == 'k8s'
               else self._tail_log(n))
        lines = []
        for line in src:
            clean = _ANSI_ESC.sub('', line)
            if any(k in clean for k in fatal_kw):
                lines.append(clean.strip())
        return lines[-30:]

    # ── Depth / severity scoring ──────────────────────────────────────────

    def _line_depth(self, line: str) -> float:
        for score, pattern in self._depth_pats:
            if pattern in line:
                return score
        return 0.05

    def max_depth_reached(self, lines: Optional[List[str]] = None) -> float:
        """Return the highest depth score seen across ALL log lines (INFO + WARN + ERRO).

        Unlike anomaly_score, this does not filter to error lines — it scans every
        line so that successful protocol progression logged at INFO level is visible.
        Use this as the 'how deep did we get' signal; use anomaly_score for 'how
        broken was it at that depth'.
        """
        if lines is None:
            lines = self._tail_log(50)
        best = 0.05
        for line in lines:
            # Skip structured-format duplicate lines (free5GC logs each event twice)
            if self._core == self.FREE5GC and line.startswith('time="'):
                continue
            d = self._line_depth(_ANSI_ESC.sub('', line))
            if d > best:
                best = d
        return best

    def _line_severity(self, line: str) -> float:
        """Return severity weight for one log line."""
        if self._core == self.OPEN5GS:
            for kw in ('Segmentation fault', 'core dumped', 'SIGSEGV', 'SIGABRT',
                       'Aborted', 'assert', 'FATAL'):
                if kw in line:
                    return self._severity.get(kw, 1.0)
            for kw in ('ERROR', 'WARNING'):
                if f'] {kw}:' in line:
                    return self._severity.get(kw, 0.50)
            return 0.40
        else:  # free5GC
            for kw in ('panic:', 'runtime error:', 'nil pointer', 'SIGSEGV', 'SIGABRT'):
                if kw in line:
                    return self._severity.get(kw, 1.0)
            for token in ('[FATA]', '[ERRO]', '[WARN]'):
                if token in line:
                    return self._severity.get(token, 0.50)
            return 0.40

    # ── Composite anomaly score ───────────────────────────────────────────

    def anomaly_score(self, lines: Optional[List[str]] = None) -> float:
        """Return composite anomaly score [0.0, 1.0].

        Algorithm (same as Open5GsSbiMonitor):
          1. depth × severity × freq_factor per error line
          2. Sum top-3 distinct depth buckets (weights 1.0, 0.5, 0.25)
          3. +0.15 novelty bonus for any first-ever unique error signature
          4. Capped at 0.95 (1.0 reserved for process crash)
        """
        if self.detect_crash():
            return 1.0

        if lines is None:
            errors = self.recent_errors()
        else:
            errors = [l for l in lines if self._is_error_line(l)]

        if not errors:
            return 0.0

        bucket_scores: Dict[float, float] = {}
        novel = False
        for line in errors:
            depth    = self._line_depth(line)
            severity = self._line_severity(line)
            sig      = line[-80:].strip()

            freq = self._error_freq.get(sig, 0)
            self._error_freq[sig] = freq + 1
            freq_factor = 1.0 / (1.0 + freq * 0.4)

            weighted = depth * severity * freq_factor
            bucket   = round(depth, 1)
            if weighted > bucket_scores.get(bucket, 0.0):
                bucket_scores[bucket] = weighted

            if sig not in self._seen_errors:
                novel = True
                self._seen_errors.add(sig)

        top3    = sorted(bucket_scores.values(), reverse=True)[:3]
        weights = [1.0, 0.5, 0.25]
        score   = sum(w * s for w, s in zip(weights, top3))
        score  += 0.15 if novel else 0.0
        return min(score, 0.95)

    # ── File:line coverage (AFL-style at log level) ───────────────────────

    def new_file_lines(self, lines: List[str]) -> List[Tuple[str, int]]:
        """Return (filename, lineno) pairs newly seen in *lines* this episode.

        Extracts source locations from NF log output using per-core patterns:
          open5GS: ``message.c:1381``  (C source file:line)
          free5GC: ``management.go:87``  (Go source file:line)

        Only locations not previously seen this episode are returned and added
        to the coverage set.  Call reset_episode() to clear between episodes.
        """
        newly_seen: List[Tuple[str, int]] = []
        for loc in self.extract_file_lines(lines):
            if loc not in self._file_line_coverage:
                self._file_line_coverage.add(loc)
                newly_seen.append(loc)
        return newly_seen

    def extract_file_lines(self, lines: List[str]) -> List[Tuple[str, int]]:
        """Extract (basename, lineno) source locations from log lines.

        Read-only: unlike new_file_lines() this does NOT update the episode
        coverage set, so it can be used to compute a per-step state signature
        without disturbing the coverage-based reward.
        """
        locs: List[Tuple[str, int]] = []
        pattern = (_OPEN5GS_FILE_LINE_RE if self._core == self.OPEN5GS
                   else _FREE5GC_FILE_LINE_RE)
        for line in lines:
            clean = _ANSI_ESC.sub('', line)
            for m in pattern.finditer(clean):
                # Normalise to basename so ../lib/sbi/message.c and message.c
                # map to the same coverage key.
                fname = os.path.basename(m.group(1))
                locs.append((fname, int(m.group(2))))
        return locs

    @property
    def file_line_coverage_count(self) -> int:
        """Number of distinct (file, line) locations seen this episode."""
        return len(self._file_line_coverage)

    # ── gcov-based coverage (open5GS --gcov build + gcov_ctrl.so) ────────

    def gcov_campaign_reset(self, nf: Optional[str] = None) -> bool:
        """Initialise _gcov_line_coverage with the current on-disk baseline.

        Must be called at the START of each fuzzing campaign (not between episodes).

        Strategy — no file deletion or zeroing (avoids lcov version quirks and root
        permission issues).  Instead:
          1. Read whatever .gcda data exists from previous runs.
          2. Pre-populate _gcov_line_coverage with those lines so they are treated
             as "already seen" — only code paths newly reached DURING this campaign
             will earn gcov rewards.
          3. Send SIGUSR1 to clear in-memory counters so the first request starts clean.
        """
        if not self._gcov_gcda_dir:
            return False

        # Baseline: absorb all previously covered lines so they don't earn rewards
        baseline_path = self._gcov_src_dir or self._gcov_gcda_dir
        try:
            covered = self._gcov_read_covered_lines(baseline_path)
            self._gcov_line_coverage = set(covered)
        except Exception:
            self._gcov_line_coverage.clear()

        # Clear in-memory counters so the first request's dump is clean
        self.gcov_reset(nf)
        return True

    # Path to the dedicated gcov signal wrapper installed via:
    #   sudo install -m 755 scripts/gcov_signal.sh /usr/local/bin/open5gs-gcov-signal
    #   echo "$USER ALL=(root) NOPASSWD: /usr/local/bin/open5gs-gcov-signal" \
    #     | sudo tee /etc/sudoers.d/open5gs-gcov
    _GCOV_SIGNAL_HELPER = '/usr/local/bin/open5gs-gcov-signal'

    def _send_signal(self, pid: int, sig: int) -> bool:
        """Send *sig* to *pid*, with two privilege-escalation fallbacks.

        NF processes run as root (started via ``sudo open5gs.sh start --gcov``).
        When the fuzzer runs as a regular user, ``os.kill`` raises PermissionError.

        Fallback order:
          1. os.kill (works when fuzzer runs as root or same user as NF)
          2. sudo -n open5gs-gcov-signal <sig> <pid>  (requires sudoers entry)
          3. sudo -n kill -<sig> <pid>                (requires broad sudo kill)
        """
        try:
            os.kill(pid, sig)
            return True
        except PermissionError:
            pass
        except OSError:
            return False

        # Fallback 1: dedicated gcov signal helper (narrow sudoers rule)
        if os.path.exists(self._GCOV_SIGNAL_HELPER):
            try:
                r = subprocess.run(
                    ['sudo', '-n', self._GCOV_SIGNAL_HELPER, str(sig), str(pid)],
                    capture_output=True, timeout=3,
                )
                if r.returncode == 0:
                    return True
            except Exception:
                pass

        # Fallback 2: generic sudo kill (works if user has broad passwordless sudo)
        try:
            r = subprocess.run(
                ['sudo', '-n', 'kill', f'-{sig}', str(pid)],
                capture_output=True, timeout=3,
            )
            return r.returncode == 0
        except Exception:
            return False

    def gcov_reset(self, nf: Optional[str] = None) -> bool:
        """Send SIGUSR1 → __gcov_reset() clears in-memory gcov counters.

        Call immediately BEFORE a fuzz request for per-request coverage isolation.
        Requires the NF to have been started with LD_PRELOAD=gcov_ctrl.so.
        """
        import signal as _signal
        pid = self._get_nf_pid(nf)
        if pid is None:
            return False
        return self._send_signal(pid, _signal.SIGUSR1)

    def gcov_dump(self, nf: Optional[str] = None) -> bool:
        """Send SIGUSR2 → __gcov_dump() flushes gcov counters to .gcda files.

        Call immediately AFTER a fuzz request, then gcov_new_lines() to read coverage.
        """
        import signal as _signal
        pid = self._get_nf_pid(nf)
        if pid is None:
            return False
        return self._send_signal(pid, _signal.SIGUSR2)

    def gcov_new_lines(self,
                       nf_filter: Optional[str] = None,
                       dump_first: bool = False,
                       wait_ms: int = 80,
                       eval_every: int = 1) -> List[Tuple[str, int]]:
        """Return (filename, lineno) pairs newly covered since campaign start.

        _gcov_line_coverage is campaign-scoped (not episode-scoped) — it grows
        monotonically until gcov_campaign_reset() is called at the next campaign start.

        Args:
            nf_filter:   Source subdirectory to restrict coverage to, e.g. "src/nrf".
            dump_first:  If True, send SIGUSR2 before reading (always done so .gcda
                         stays current even on skipped lcov steps).
            wait_ms:     Milliseconds to wait after dump before reading .gcda files.
            eval_every:  Run the expensive lcov capture only every N calls.
                         On skipped calls neither SIGUSR2 nor lcov is invoked.  Coverage
                         counters remain in memory and are dumped on the next evaluated
                         step.  Use 5–10 to reduce overhead ~5–10×
                         with minimal loss of signal resolution.
        """
        if not self._gcov_gcda_dir or not self._gcov_src_dir:
            return []

        # Rate-limit BOTH the expensive lcov capture and the SIGUSR2 dump that
        # feeds it. Dumping every .gcda for the whole program on every request is
        # the dominant per-step cost (~0.3-0.5s/step → ~1.9 exec/s); since gcov
        # counters are kept cumulative across requests (see adapter
        # pre_request_snapshot — no per-request reset), a single dump right
        # before each lcov read captures everything covered since the last read,
        # so intermediate per-step dumps are pure overhead.
        self._gcov_eval_counter = getattr(self, '_gcov_eval_counter', 0) + 1
        if self._gcov_eval_counter % eval_every != 0:
            return []

        if dump_first:
            self.gcov_dump()
        if wait_ms > 0:
            time.sleep(wait_ms / 1000.0)

        filter_path = (os.path.join(self._gcov_src_dir, nf_filter)
                       if nf_filter else self._gcov_src_dir)

        try:
            covered = self._gcov_read_covered_lines(filter_path)
        except Exception:
            return []

        newly_seen: List[Tuple[str, int]] = []
        for fname, lineno in covered:
            loc = (fname, lineno)
            if loc not in self._gcov_line_coverage:
                self._gcov_line_coverage.add(loc)
                newly_seen.append(loc)
        return newly_seen

    def _gcov_read_covered_lines(self, filter_path: str) -> List[Tuple[str, int]]:
        """Run lcov and return all (basename, lineno) with execution count > 0."""
        import tempfile
        fd, info_file = tempfile.mkstemp(suffix='.info', prefix='nf_gcov_')
        os.close(fd)
        try:
            _cmd = [
                'lcov', '--capture',
                '--directory',      self._gcov_gcda_dir,
                '--base-directory', self._gcov_src_dir,
                '--output-file',    info_file,
                '--gcov-tool',      'gcov',
                '--ignore-errors',  'source,gcov',
            ]
            if _lcov_major() >= 2:
                _cmd.append('--parallel')   # lcov 2.x only; errors on 1.x
            r = subprocess.run(_cmd, capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                return []

            # Filter to NF-specific source directory when requested
            if filter_path != self._gcov_src_dir:
                rel = os.path.relpath(filter_path, self._gcov_src_dir)
                subprocess.run(
                    ['lcov', '--extract', info_file, f'*/{rel}/*',
                     '--output-file', info_file],
                    capture_output=True, text=True, timeout=10,
                )

            return self._parse_lcov_info(info_file)
        finally:
            try:
                os.unlink(info_file)
            except OSError:
                pass

    def _parse_lcov_info(self, info_file: str) -> List[Tuple[str, int]]:
        """Parse lcov .info; return (basename, lineno) pairs with count > 0.

        Also tallies LF/LH (lines found/hit) and FNF/FNH (functions found/hit) and
        caches a summary dict on self._gcov_summary (line%/func% with totals) for
        the dashboard — computed from the same .info, so no extra lcov cost.
        """
        covered: List[Tuple[str, int]] = []
        current_file = ''
        lf = lh = fnf = fnh = 0
        try:
            with open(info_file) as f:
                for raw in f:
                    line = raw.rstrip()
                    if line.startswith('SF:'):
                        current_file = os.path.basename(line[3:])
                    elif line.startswith('DA:') and current_file:
                        parts = line[3:].split(',')
                        if len(parts) >= 2:
                            try:
                                lineno = int(parts[0])
                                count  = int(parts[1])
                                if count > 0:
                                    covered.append((current_file, lineno))
                            except ValueError:
                                pass
                    elif line.startswith('LF:'):
                        try: lf += int(line[3:])
                        except ValueError: pass
                    elif line.startswith('LH:'):
                        try: lh += int(line[3:])
                        except ValueError: pass
                    elif line.startswith('FNF:'):
                        try: fnf += int(line[4:])
                        except ValueError: pass
                    elif line.startswith('FNH:'):
                        try: fnh += int(line[4:])
                        except ValueError: pass
        except OSError:
            pass
        self._gcov_summary = {
            'lines_covered': lh, 'lines_total': lf,
            'line_pct': round(100.0 * lh / lf, 1) if lf else None,
            'funcs_covered': fnh, 'funcs_total': fnf,
            'func_pct': round(100.0 * fnh / fnf, 1) if fnf else None,
        }
        return covered

    def gcov_coverage_summary(self) -> Optional[Dict]:
        """Cached line/function coverage from the last lcov read (dashboard)."""
        return getattr(self, '_gcov_summary', None)

    @property
    def gcov_coverage_count(self) -> int:
        """Number of distinct (file, line) locations covered by gcov this episode."""
        return len(self._gcov_line_coverage)

    # ── Go coverage (free5GC / ella — runtime/coverage + `go tool covdata`) ──
    # The Go analog of the gcov path above.  The -cover binary (built with
    # -covermode=atomic, started under GOCOVERDIR) flushes a counter snapshot on
    # SIGUSR2 without exiting (see scripts/free5gc.sh build-cover dumper).  We
    # diff the covered blocks against the campaign-cumulative set and reward new
    # blocks.  Coverage is block/statement-level (file:sL.sC,eL.eC), not edges.

    @staticmethod
    def _go_bin() -> str:
        import shutil
        return shutil.which('go') or '/usr/local/go/bin/go'

    def go_cover_dump(self, nf: Optional[str] = None) -> bool:
        """SIGUSR2 the running -cover NF so it flushes counters to GOCOVERDIR.

        The NF process name is '<nf>_cover'.  free5GC NFs usually run as root
        (started via sudo), so a same-user os.kill may be denied — fall back to
        passwordless `sudo -n kill`.
        """
        if self._core == self.FREE5GC and self._runtime == 'k8s':
            return False
        import signal as _signal
        nf = (nf or self._primary_nf).lower()
        proc = f'{nf}_cover'
        try:
            out = subprocess.run(['pgrep', '-x', proc],
                                 capture_output=True, text=True, timeout=3)
            if out.returncode != 0 or not out.stdout.strip():
                return False
            pid = out.stdout.strip().split('\n')[0]
            try:
                os.kill(int(pid), _signal.SIGUSR2)
                return True
            except PermissionError:
                r = subprocess.run(['sudo', '-n', 'kill', '-USR2', pid],
                                   stdin=subprocess.DEVNULL, capture_output=True,
                                   timeout=5, start_new_session=True)  # keep sudo off our tty
                return r.returncode == 0
        except Exception:
            return False

    def go_cover_new_lines(self,
                           dump_first: bool = True,
                           wait_ms: int = 120,
                           eval_every: int = 1) -> List[str]:
        """Return coverage blocks newly covered since campaign start.

        Mirrors gcov_new_lines: campaign-scoped cumulative set, SIGUSR2 dump +
        `go tool covdata textfmt` read, rate-limited by eval_every.  Returns the
        list of newly-covered block ids (file:sLine.sCol,eLine.eCol).
        """
        if not self._go_cover_dir:
            return []

        # Cheap path on non-eval steps: do nothing at all.  Counters are
        # cumulative in the process, so a single fresh dump right before each
        # covdata read captures everything — intermediate per-step dumps (each a
        # pgrep + sudo-kill) are pure overhead and are skipped.
        self._go_cover_eval_counter += 1
        if self._go_cover_eval_counter % eval_every != 0:
            return []

        # Eval step: dump a fresh cumulative snapshot, let it land, then read.
        if dump_first:
            self.go_cover_dump()
            if wait_ms > 0:
                time.sleep(wait_ms / 1000.0)

        try:
            covered = self._go_cover_read_covered()
        except Exception:
            return []

        newly: List[str] = []
        for unit in covered:
            if unit not in self._go_cover_coverage:
                self._go_cover_coverage.add(unit)
                newly.append(unit)
        return newly

    def _go_cover_read_covered(self) -> List[str]:
        """Run `go tool covdata textfmt` and return block ids with count > 0.

        Counters are cumulative per process (atomic mode), so the newest snapshot
        already contains all hits.  After reading we delete the consumed
        covcounters files (keeping covmeta) so covdata stays fast as the campaign
        accumulates dumps.
        """
        import glob as _glob
        import tempfile
        d = self._go_cover_dir
        if not _glob.glob(os.path.join(d, 'covmeta.*')):
            return []
        if not _glob.glob(os.path.join(d, 'covcounters.*')):
            return []

        fd, prof = tempfile.mkstemp(suffix='.txt', prefix='gocov_')
        os.close(fd)
        try:
            r = subprocess.run(
                [self._go_bin(), 'tool', 'covdata', 'textfmt',
                 f'-i={d}', f'-o={prof}'],
                capture_output=True, text=True, timeout=60,
            )
            if r.returncode != 0:
                return []
            covered = self._parse_go_profile(prof)
            # Drop consumed counter files (keep meta); next dump rewrites cumulative.
            for f in _glob.glob(os.path.join(d, 'covcounters.*')):
                try:
                    os.unlink(f)
                except OSError:
                    pass
            return covered
        finally:
            try:
                os.unlink(prof)
            except OSError:
                pass

    @staticmethod
    def _parse_go_profile(path: str) -> List[str]:
        """Parse a `go tool covdata textfmt` profile; return covered block ids.

        Format per line: `file.go:sLine.sCol,eLine.eCol numStmts count`.
        A block is covered iff count > 0.  The `file:range` is the unique id.
        """
        covered: List[str] = []
        try:
            with open(path) as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith('mode:'):
                        continue
                    # rightmost two space-separated fields are numStmts and count
                    parts = line.rsplit(' ', 2)
                    if len(parts) != 3:
                        continue
                    block_id, _stmts, count = parts
                    try:
                        if int(count) > 0:
                            covered.append(block_id)
                    except ValueError:
                        continue
        except OSError:
            pass
        return covered

    def go_cover_campaign_reset(self) -> None:
        """Clear the cumulative Go-coverage set at the start of a campaign."""
        self._go_cover_coverage.clear()
        self._go_cover_eval_counter = 0

    @property
    def go_cover_count(self) -> int:
        """Number of distinct Go coverage blocks covered so far this campaign."""
        return len(self._go_cover_coverage)
