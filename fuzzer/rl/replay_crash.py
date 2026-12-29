#!/usr/bin/env python3
"""
Crash reproducer for RL fuzzing corpus.

Replays the exact PDU bytes saved by the fuzzer when a crash was detected,
sending them over the same transport (SCTP/TCP) to confirm the crash is
reproducible.

Supports both old (flat) and new (crash_trigger-nested) corpus file formats.
Supports NGAP/SCTP (AMF) and SBI/HTTP2-over-TCP (NRF, SMF, UDM, ...) protocols.

Usage:
    # Replay a single crash file (protocol/host/port auto-detected from file)
    python -m fuzzer.rl.replay_crash fuzzer/data/crashes/crash_<ts>.json --repeat 5

    # Replay all crash files in the corpus directory
    python -m fuzzer.rl.replay_crash fuzzer/data/crashes/

    # Override host/port (default: taken from crash file's 'target' field)
    python -m fuzzer.rl.replay_crash crash.json --host 127.0.0.5 --port 38412

    # Verbose: show raw bytes for each message
    python -m fuzzer.rl.replay_crash crash.json --verbose
"""

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import time
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


_IPPROTO_SCTP = 132
_SCTP_SNDINFO = 2
_SCTP_NODELAY = getattr(socket, 'SCTP_NODELAY', 3)
_NGAP_PPID    = 60

# Known open5GS NF IP → process name mapping (open5GS sample.yaml defaults)
_IP_TO_NF: dict[str, str] = {
    '127.0.0.5':  'amf',
    '127.0.0.4':  'smf',
    '127.0.0.7':  'upf',
    '127.0.0.10': 'nrf',
    '127.0.0.12': 'udm',
    '127.0.0.20': 'udr',
    '127.0.0.11': 'ausf',
    '127.0.0.13': 'pcf',
}
_PROC_NAMES: dict[str, str] = {
    'amf':  'open5gs-amfd',
    'smf':  'open5gs-smfd',
    'upf':  'open5gs-upfd',
    'nrf':  'open5gs-nrfd',
    'udm':  'open5gs-udmd',
    'udr':  'open5gs-udrd',
    'ausf': 'open5gs-ausfd',
    'pcf':  'open5gs-pcfd',
}


# Runtime backend. Defaults intentionally preserve the historical Open5GS/local
# behaviour, so existing replay commands do not need any new arguments.
_RUNTIME = {
    "core": "open5gs",
    "free5gc_runtime": "k8s",
    "kubeconfig": None,
    "k8s_namespace": None,
    "nf": None,
}


def configure_runtime(core: str = "open5gs", free5gc_runtime: str = "k8s",
                      kubeconfig: str | None = None,
                      k8s_namespace: str | None = None,
                      nf: str | None = None) -> None:
    _RUNTIME.update({
        "core": core,
        "free5gc_runtime": free5gc_runtime,
        "kubeconfig": os.path.expanduser(kubeconfig) if kubeconfig else None,
        "k8s_namespace": k8s_namespace,
        "nf": nf.lower() if nf else None,
    })


def _kubectl_base(nf_key: str) -> list[str]:
    ns = _RUNTIME.get("k8s_namespace") or ("up" if nf_key.lower() == "upf" else "cp")
    cmd = ["kubectl"]
    if _RUNTIME.get("kubeconfig"):
        cmd += ["--kubeconfig", _RUNTIME["kubeconfig"]]
    cmd += ["-n", ns]
    return cmd


def _k8s_nf_state(nf_key: str) -> dict:
    """Return a crash-sensitive K8s NF state snapshot.

    restart_count is retained so a fast container crash+restart is still detected
    even when the pod is Ready again by the time the replay script polls it.
    """
    try:
        raw = subprocess.check_output(
            _kubectl_base(nf_key) + ["get", "pods", "-l", f"nf={nf_key.lower()}", "-o", "json"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        items = json.loads(raw).get("items", [])
    except Exception:
        return {"alive": False, "uid": None, "restart_count": 0, "pod": None}

    if not items:
        return {"alive": False, "uid": None, "restart_count": 0, "pod": None}

    # Prefer a non-terminating Running pod when old/new pods briefly coexist.
    item = next((x for x in items
                 if x.get("status", {}).get("phase") == "Running"
                 and not x.get("metadata", {}).get("deletionTimestamp")), None)
    if item is None:
        item = next((x for x in items
                     if x.get("status", {}).get("phase") == "Running"), items[0])

    meta = item.get("metadata", {})
    status = item.get("status", {})
    css = status.get("containerStatuses") or []
    ready = bool(css) and all(bool(cs.get("ready")) for cs in css)
    running = bool(css) and all(bool((cs.get("state") or {}).get("running")) for cs in css)
    restart_count = sum(int(cs.get("restartCount", 0) or 0) for cs in css)
    deleting = meta.get("deletionTimestamp") is not None
    alive = status.get("phase") == "Running" and ready and running and not deleting
    return {
        "alive": alive,
        "uid": meta.get("uid"),
        "restart_count": restart_count,
        "pod": meta.get("name"),
    }


def _get_nf_state(nf_key: str) -> dict:
    if _RUNTIME.get("core") == "free5gc" and _RUNTIME.get("free5gc_runtime") == "k8s":
        return _k8s_nf_state(nf_key)

    proc = _PROC_NAMES.get(nf_key, f'open5gs-{nf_key}d')
    try:
        out = subprocess.check_output(['pgrep', '-x', proc], stderr=subprocess.DEVNULL)
        alive = bool(out.strip())
    except subprocess.CalledProcessError:
        alive = False
    return {"alive": alive, "uid": None, "restart_count": 0, "pod": None}


def _crash_observed(before: dict, after: dict, transport_crash: bool = False) -> bool:
    if transport_crash:
        return True
    if before.get("alive") and not after.get("alive"):
        return True
    if _RUNTIME.get("core") == "free5gc" and _RUNTIME.get("free5gc_runtime") == "k8s":
        b_uid, a_uid = before.get("uid"), after.get("uid")
        if b_uid and a_uid and b_uid != a_uid:
            return True
        if b_uid and a_uid and b_uid == a_uid:
            if int(after.get("restart_count", 0)) > int(before.get("restart_count", 0)):
                return True
    return False


def _observe_after_send(nf_key: str, before: dict, settle_time: float,
                        transport_crash: bool = False) -> tuple[dict, bool]:
    """Poll briefly after replay so delayed crashes/restarts are not missed."""
    deadline = time.monotonic() + max(0.0, settle_time)
    last = _get_nf_state(nf_key)
    if _crash_observed(before, last, transport_crash):
        return last, True
    while time.monotonic() < deadline:
        time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
        last = _get_nf_state(nf_key)
        if _crash_observed(before, last, transport_crash):
            return last, True
    return last, False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_nf_alive(nf_key: str) -> bool:
    return bool(_get_nf_state(nf_key).get("alive"))


def _nf_from_target(target: str) -> str:
    """Guess NF key, preserving historical Open5GS mapping by default."""
    if _RUNTIME.get("core") == "free5gc":
        return _RUNTIME.get("nf") or "upf"
    host = target.split(':')[0] if ':' in target else target
    return _IP_TO_NF.get(host, 'amf')


def _extract_messages_fields(record: dict) -> tuple[list, dict]:
    """Return (messages, fields) from either old (flat) or new (crash_trigger) format."""
    if 'crash_trigger' in record:
        trig = record['crash_trigger']
        return trig.get('messages', []), trig.get('fields', {})
    return record.get('messages', []), record.get('fields', {})


# ---------------------------------------------------------------------------
# SCTP transport (NGAP)
# ---------------------------------------------------------------------------

def _send_sctp(host: str, port: int, messages: list[tuple[str, bytes]],
               connect_timeout: float, recv_timeout: float,
               verbose: bool) -> dict:
    """Open one SCTP association, send all messages, collect responses."""
    result = {"connected": False, "responses": [], "crash": False, "hang": False, "error": None}

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, _IPPROTO_SCTP)
    sock.setsockopt(_IPPROTO_SCTP, _SCTP_NODELAY, 1)
    sock.settimeout(connect_timeout)

    try:
        sock.connect((host, port))
    except socket.timeout:
        result["hang"] = True
        result["error"] = f"connect timeout after {connect_timeout}s"
        sock.close()
        return result
    except ConnectionRefusedError:
        result["crash"] = True
        result["error"] = "connection refused (process not listening)"
        sock.close()
        return result
    except OSError as e:
        result["error"] = str(e)
        sock.close()
        return result

    result["connected"] = True

    for msg_type, data in messages:
        if verbose:
            print(f"  -> Sending {msg_type} ({len(data)} bytes): {data.hex()}")

        sndinfo = struct.pack('=HHIIi', 0, 0, socket.htonl(_NGAP_PPID), 0, 0)
        try:
            sock.sendmsg([data], [(_IPPROTO_SCTP, _SCTP_SNDINFO, sndinfo)])
        except OSError as e:
            result["error"] = f"send error on {msg_type}: {e}"
            break

        sock.settimeout(recv_timeout)
        try:
            resp = sock.recv(4096)
            if resp:
                rtype = _parse_ngap_type(resp)
                result["responses"].append({"msg_type": msg_type, "response": rtype,
                                            "hex": resp.hex(), "len": len(resp)})
                if verbose:
                    print(f"  <- Response ({len(resp)} bytes, {rtype}): {resp.hex()}")
            else:
                result["responses"].append({"msg_type": msg_type, "response": "closed"})
        except socket.timeout:
            result["responses"].append({"msg_type": msg_type, "response": "recv_timeout"})
            result["hang"] = True
            if verbose:
                print(f"  <- recv timeout on {msg_type}")

    try:
        sock.close()
    except OSError:
        pass

    return result


def _parse_ngap_type(data: bytes) -> str:
    """Return a human-readable NGAP PDU type from raw bytes."""
    _NAMES = {
        (0x20, 21): 'NGSetupResponse',
        (0x40, 21): 'NGSetupFailure',
        (0x00, 15): 'InitialContextSetup',
        (0x00, 46): 'DownlinkNASTransport',
        (0x00,  9): 'ErrorIndication',
        (0x20, 41): 'UEContextReleaseCommand',
        (0x20, 25): 'UEContextReleaseComplete',
        (0x00, 14): 'Paging',
    }
    if len(data) < 2:
        return 'too_short'
    return _NAMES.get((data[0], data[1]), f'ngap_0x{data[0]:02x}_proc{data[1]}')


# ---------------------------------------------------------------------------
# TCP transport (SBI / HTTP2)
# ---------------------------------------------------------------------------

def _send_tcp_sbi(host: str, port: int, messages: list[tuple[str, bytes]],
                  connect_timeout: float, recv_timeout: float,
                  verbose: bool) -> dict:
    """
    Replay SBI messages over TCP.

    Each message in the corpus is a complete HTTP/2 frame sequence (including
    the client preface), so each is sent on its own fresh TCP connection,
    mirroring the ephemeral-connection model used by the fuzzer.
    """
    result = {"connected": False, "responses": [], "crash": False, "hang": False, "error": None}

    for msg_type, data in messages:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(connect_timeout)

        try:
            sock.connect((host, port))
        except socket.timeout:
            result["hang"] = True
            result["error"] = f"connect timeout on {msg_type} after {connect_timeout}s"
            sock.close()
            return result
        except ConnectionRefusedError:
            result["crash"] = True
            result["error"] = f"connection refused on {msg_type} (process not listening)"
            sock.close()
            return result
        except OSError as e:
            result["error"] = f"connect error on {msg_type}: {e}"
            sock.close()
            return result

        result["connected"] = True

        if verbose:
            print(f"  -> Sending {msg_type} ({len(data)} bytes): {data[:64].hex()}...")

        try:
            sock.sendall(data)
        except (ConnectionResetError, BrokenPipeError) as e:
            result["responses"].append({"msg_type": msg_type, "response": "reset"})
            result["crash"] = True
            result["error"] = f"send reset on {msg_type}: {e}"
            sock.close()
            return result
        except OSError as e:
            result["error"] = f"send error on {msg_type}: {e}"
            sock.close()
            return result

        sock.settimeout(recv_timeout)
        try:
            resp = sock.recv(65536)
            if resp:
                rtype = _classify_h2_response(resp)
            else:
                rtype = "closed"
            result["responses"].append({"msg_type": msg_type, "response": rtype,
                                        "len": len(resp) if resp else 0})
            if verbose:
                print(f"  <- Response ({len(resp) if resp else 0} bytes, {rtype})")
        except socket.timeout:
            result["responses"].append({"msg_type": msg_type, "response": "recv_timeout"})
            result["hang"] = True
            if verbose:
                print(f"  <- recv timeout on {msg_type}")
        except ConnectionResetError:
            result["responses"].append({"msg_type": msg_type, "response": "reset"})
            result["crash"] = True
            if verbose:
                print(f"  <- connection reset on {msg_type}")

        try:
            sock.close()
        except OSError:
            pass

    return result


def _send_udp_pfcp(host: str, port: int, messages: list[tuple[str, bytes]],
                   connect_timeout: float, recv_timeout: float,
                   verbose: bool,
                   local_port: int = 8806) -> dict:
    """
    Replay PFCP messages over UDP.

    PFCP/N4 runs over UDP. We bind to the same local port used by the fuzzer
    so Open5GS sees the same PFCP peer tuple: 127.0.0.1:8806 -> UPF:8805.
    """
    result = {
        "connected": True,
        "responses": [],
        "crash": False,
        "hang": False,
        "error": None,
    }

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(recv_timeout)

    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("", local_port))
    except OSError as e:
        result["connected"] = False
        result["error"] = f"UDP bind failed on local port {local_port}: {e}"
        sock.close()
        return result

    for msg_type, data in messages:
        if verbose:
            print(f"  -> Sending {msg_type} ({len(data)} bytes) via UDP: {data.hex()}")

        try:
            sock.sendto(data, (host, port))
        except OSError as e:
            result["error"] = f"UDP send error on {msg_type}: {e}"
            break

        try:
            resp, _addr = sock.recvfrom(65535)
            if resp:
                result["responses"].append({
                    "msg_type": msg_type,
                    "response": "udp_response",
                    "len": len(resp),
                    "hex": resp.hex() if verbose else "",
                })
                if verbose:
                    print(f"  <- UDP response ({len(resp)} bytes): {resp.hex()}")
            else:
                result["responses"].append({
                    "msg_type": msg_type,
                    "response": "closed",
                    "len": 0,
                })
        except socket.timeout:
            result["responses"].append({
                "msg_type": msg_type,
                "response": "recv_timeout",
            })
            if verbose:
                print(f"  <- recv timeout on {msg_type}")

    try:
        sock.close()
    except OSError:
        pass

    return result


def _classify_h2_response(data: bytes) -> str:
    """Rough classification of an HTTP/2 response frame."""
    if not data:
        return "closed"
    # GOAWAY frame type = 0x7
    if len(data) >= 4 and data[3] == 0x7:
        return "goaway"
    # RST_STREAM frame type = 0x3
    if len(data) >= 4 and data[3] == 0x3:
        return "rst_stream"
    # SETTINGS frame type = 0x4
    if len(data) >= 4 and data[3] == 0x4:
        return "settings"
    # HTTP/2 response headers usually start with a HEADERS frame (type=0x1)
    if len(data) >= 4 and data[3] == 0x1:
        return "headers"
    return f"h2_type0x{data[3]:02x}" if len(data) >= 4 else "too_short"


# ---------------------------------------------------------------------------
# Core replay logic
# ---------------------------------------------------------------------------

def _restart_nf(restart_cmd: str, nf_key: str, wait: float = 4.0) -> bool:
    """Run restart_cmd and wait for the NF to come up. Returns True if alive."""
    try:
        cp = subprocess.run(restart_cmd, shell=True, check=False,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if (_RUNTIME.get("core") == "free5gc"
                and _RUNTIME.get("free5gc_runtime") == "k8s"
                and cp.returncode != 0):
            print(f"  restart_cmd exited with status {cp.returncode}")
            return False
    except Exception as e:
        print(f"  restart_cmd failed: {e}")
        return False
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if _is_nf_alive(nf_key):
            return True
        time.sleep(0.5)
    return _is_nf_alive(nf_key)


def replay_file(path: str, host: str | None, port: int | None, repeat: int,
                connect_timeout: float, recv_timeout: float,
                verbose: bool, flood: int = 0, restart_cmd: str = "",
                settle_time: float = 0.5, use_history: bool = True) -> int:
    """Replay one crash corpus file. Returns number of confirmed crashes.

    flood > 0: keep sending the saved messages in a loop up to `flood` total
    sends, checking after each batch whether the NF died.  Use this for
    state-dependent crashes where a single replay of the saved sequence is not
    enough — e.g. subscription-pool exhaustion needs ~1024 sends to trigger.
    """
    with open(path) as f:
        record = json.load(f)

    protocol = record.get('protocol', 'ngap')
    target_str = record.get('target', '')

    # Derive host/port from crash file when not overridden on CLI
    file_host, file_port = None, None
    if ':' in target_str:
        file_host, _p = target_str.rsplit(':', 1)
        try:
            file_port = int(_p)
        except ValueError:
            pass
    if protocol == 'ngap':
        default_host, default_port = '127.0.0.5', 38412
    elif protocol == 'pfcp':
        default_host, default_port = '127.0.0.7', 8805
    else:
        default_host, default_port = '127.0.0.10', 7777

    effective_host = host or file_host or default_host
    effective_port = port or file_port or default_port

    raw_messages, fields = _extract_messages_fields(record)
    # State-dependent crashes need the whole since-restart PDU history replayed to
    # rebuild server state; `session_history` (when present) supersedes the lone
    # trigger. Disable with --no-history to replay only the trigger action.
    history = record.get("session_history") or []
    used_history = bool(use_history and history)
    if used_history:
        raw_messages = history
    messages = [(mt, bytes.fromhex(hx)) for mt, hx in raw_messages]

    # Detection mode from crash file (old: 'response', new: 'detection')
    detection = record.get('detection') or record.get('response', 'unknown')

    print(f"\n{'=' * 60}")
    print(f"File:      {path}")
    print(f"Protocol:  {protocol}")
    print(f"Target:    {effective_host}:{effective_port}  (recorded: {target_str})")
    print(f"Detection: {detection}")
    print(f"Fields:    {fields}")
    if used_history:
        _types = [m[0] for m in raw_messages]
        _tail = _types[-6:]
        print(f"Messages:  {len(_types)} PDUs from session_history "
              f"(rebuilds server state); tail={_tail}")
    else:
        print(f"Messages:  {[m[0] for m in raw_messages]}"
              + ("" if history else "  (no session_history in corpus)"))
    if flood:
        print(f"Mode:      FLOOD (up to {flood} total message sends)")
    print(f"{'=' * 60}")

    if not messages:
        print("No messages in corpus file — skipping.")
        return 0

    nf_key = _nf_from_target(target_str or f"{effective_host}:{effective_port}")

    # ── Flood mode ────────────────────────────────────────────────────────────
    # For state-dependent crashes the corpus only captures the final trigger,
    # not the full history that built up the server state.  Flood mode replays
    # the saved messages repeatedly until the NF crashes or the send limit is
    # reached, printing progress every 50 sends.
    if flood:
        total_sends = 0
        print(f"  Flooding {nf_key} — watching for crash (Ctrl+C to stop)...")
        while total_sends < flood:
            state_before = _get_nf_state(nf_key)
            nf_before = bool(state_before.get("alive"))
            if not nf_before:
                print(f"  {nf_key} already down before send #{total_sends + 1}")
                break

            if protocol == 'sbi':
                result = _send_tcp_sbi(effective_host, effective_port, messages,
                                       connect_timeout, recv_timeout, False)
            elif protocol == 'pfcp':
                  result = _send_udp_pfcp(effective_host, effective_port, messages,
                                          connect_timeout, recv_timeout, False)
            else:
                  result = _send_sctp(effective_host, effective_port, messages,
                                      connect_timeout, recv_timeout, False)

            total_sends += len(messages)

            state_after, crashed = _observe_after_send(
                nf_key, state_before, settle_time, transport_crash=bool(result["crash"])
            )
            if crashed:
                print(f"\n  *** CRASH CONFIRMED after {total_sends} total message sends ***")
                print(f"  Root cause: check NF log for FATAL/assert lines near this timestamp")
                print(f"    sudo scripts/open5gs.sh watch v2.7.7 --errors")
                return 1

            if total_sends % 50 == 0:
                responses = ", ".join(r["response"] for r in result["responses"]) or "none"
                print(f"  {total_sends:5d} sends  |  last responses=[{responses}]  |  "
                      f"{nf_key} alive=True")

        print(f"\n  No crash after {total_sends} sends — NF survived.")
        return 0

    # ── Normal repeat mode ────────────────────────────────────────────────────
    confirmed = 0
    for i in range(repeat):
        if restart_cmd:
            if not _is_nf_alive(nf_key):
                print(f"  Restarting {nf_key} before run {i+1}/{repeat}...")
                if not _restart_nf(restart_cmd, nf_key):
                    print(f"  WARNING: {nf_key} still down after restart — run {i+1} skipped")
                    continue
            else:
                # NF alive; still restart to get a clean slate between runs
                _restart_nf(restart_cmd, nf_key)

        state_before = _get_nf_state(nf_key)
        nf_before = bool(state_before.get("alive"))

        if protocol == 'sbi':
            result = _send_tcp_sbi(effective_host, effective_port, messages,
                                   connect_timeout, recv_timeout, verbose)
        elif protocol == 'pfcp':
              result = _send_udp_pfcp(effective_host, effective_port, messages,
                                      connect_timeout, recv_timeout, verbose)
        else:
              result = _send_sctp(effective_host, effective_port, messages,
                                  connect_timeout, recv_timeout, verbose)

        state_after, crashed = _observe_after_send(
            nf_key, state_before, settle_time, transport_crash=bool(result["crash"])
        )
        nf_after = bool(state_after.get("alive"))

        status = "OK"
        if crashed:
            status = "CRASH CONFIRMED"
            confirmed += 1
        elif result["hang"]:
            status = "HANG"
        elif not result["connected"]:
            status = f"NO CONNECTION ({result['error']})"

        responses = ", ".join(r["response"] for r in result["responses"]) or "none"
        print(f"  Run {i+1}/{repeat}: {status}  |  responses=[{responses}]  |  "
              f"{nf_key}_before={nf_before} after={nf_after}")

        if status == "CRASH CONFIRMED":
            print(f"  *** TRUE POSITIVE — {nf_key} process died after replaying this sequence ***")
            print(f"  Root cause: check NF log for fatal/panic/assert lines near this timestamp")
            if _RUNTIME.get("core") == "open5gs":
                print(f"    sudo scripts/open5gs.sh watch v2.7.7 --errors")
            else:
                print(f"    kubectl -n {_RUNTIME.get('k8s_namespace') or 'up'} logs <pod> --previous")
            time.sleep(2.0)

    return confirmed


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Replay crash corpus files to confirm RL fuzzer findings",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("path", help="Path to a crash JSON file or a directory of crash files")
    parser.add_argument("--host", default=None,
                        help="Override target host (default: taken from crash file)")
    parser.add_argument("--port", type=int, default=None,
                        help="Override target port (default: taken from crash file)")
    parser.add_argument("--repeat", type=int, default=3,
                        help="How many times to replay each crash (default: 3)")
    parser.add_argument("--flood", type=int, default=0,
                        help="Flood mode: keep sending saved messages up to N total sends "
                             "until NF crashes. Use for state-dependent crashes that require "
                             "accumulated server state (e.g. --flood 1500 for pool exhaustion).")
    parser.add_argument("--restart-cmd", default="",
                        metavar="CMD",
                        help="Shell command to restart NFs between replay runs "
                             "(e.g. 'sudo scripts/open5gs.sh restart v2.7.7'). "
                             "Ensures each run starts with a live NF for clean confirmation.")
    parser.add_argument("--connect-timeout", type=float, default=3.0)
    parser.add_argument("--recv-timeout", type=float, default=2.0)
    parser.add_argument("--settle-time", type=float, default=0.5,
                        help="Seconds to watch target state after each replay for delayed crashes")
    parser.add_argument("--core", choices=["open5gs", "free5gc"], default="open5gs",
                        help="Target core backend (default: open5gs; preserves old behaviour)")
    parser.add_argument("--free5gc-runtime", choices=["k8s"], default="k8s",
                        help="free5GC runtime backend (currently: k8s)")
    parser.add_argument("--kubeconfig", default=None,
                        help="Kubeconfig for free5GC/K8s, e.g. ~/.kube/free5gc-config")
    parser.add_argument("--k8s-namespace", default=None,
                        help="Namespace for the target NF (UPF defaults to 'up')")
    parser.add_argument("--nf", default=None,
                        help="NF key for free5GC/K8s health checks (e.g. upf)")
    parser.add_argument("--verbose", action="store_true",
                        help="Print raw hex bytes for each message")
    parser.add_argument("--no-history", dest="use_history", action="store_false",
                        help="Replay only the trigger action, not the saved "
                             "session_history (state-dependent crashes may not reproduce).")
    parser.set_defaults(use_history=True)
    args = parser.parse_args()

    configure_runtime(
        core=args.core,
        free5gc_runtime=args.free5gc_runtime,
        kubeconfig=args.kubeconfig,
        k8s_namespace=args.k8s_namespace,
        nf=args.nf,
    )

    if not os.path.exists(args.path):
        print(f"Error: path not found: {args.path}")
        return 1

    if os.path.isdir(args.path):
        files = sorted(
            f for f in (os.path.join(args.path, n) for n in os.listdir(args.path))
            if f.endswith('.json')
        )
        if not files:
            print(f"No .json files found in {args.path}")
            return 1
    else:
        files = [args.path]

    print(f"Replaying {len(files)} crash file(s)")

    total_confirmed = 0
    for path in files:
        total_confirmed += replay_file(
            path, args.host, args.port, args.repeat,
            args.connect_timeout, args.recv_timeout, args.verbose,
            flood=args.flood, restart_cmd=args.restart_cmd,
            settle_time=args.settle_time, use_history=args.use_history,
        )

    print(f"\n{'=' * 60}")
    print(f"RESULT: {total_confirmed}/{len(files)} crash(es) confirmed as TRUE POSITIVES")
    print(f"{'=' * 60}")
    return 0 if total_confirmed > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
