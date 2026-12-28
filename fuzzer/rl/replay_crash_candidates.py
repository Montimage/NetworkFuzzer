#!/usr/bin/env python3
"""
Replay candidate crash triggers from a robust crash corpus.

It tests:
- crash_trigger
- detection_action
- preceding_action
- recent actions individually
- grouped sequences of recent actions
"""

import argparse
import json
import os
import time
import hashlib
from typing import Dict, List, Tuple, Any

from fuzzer.rl.replay_crash import (
    _send_tcp_sbi,
    _send_udp_pfcp,
    _send_sctp,
    _is_nf_alive,
    _restart_nf,
    _nf_from_target,
    _get_nf_state,
    _observe_after_send,
    configure_runtime,
)

Message = Tuple[str, bytes]


def _messages_from_action(action: Dict[str, Any]) -> List[Message]:
    return [(mt, bytes.fromhex(hx)) for mt, hx in action.get("messages", [])]


def _names(messages: List[Message]) -> List[str]:
    return [m[0] for m in messages]


def _dedup_key(messages: List[Message]) -> tuple:
    """Stable dedup key based on the full message bytes.

    Do not deduplicate on the HTTP/2 prefix only: SBI messages often start with
    the same "PRI * HTTP/2.0" preface, while their JSON bodies differ.
    """
    return tuple(
        (mt, hashlib.sha256(data).hexdigest())
        for mt, data in messages
    )


def _candidate_actions(record: Dict[str, Any], window_tail: int, max_seq_len: int,
                       recent_action_id: int | None = None,
                       all_recent: bool = False):
    candidates = []

    def add(name: str, messages: List[Message], meta: Dict[str, Any] | None = None):
        if messages:
            candidates.append({
                "name": name,
                "messages": messages,
                "meta": meta or {},
            })

    all_actions = record.get("recent_actions", []) or []

    # Explicit modes are intentionally exclusive: they let a researcher replay
    # exactly one recorded action, or the entire recorded history as one sequence.
    if recent_action_id is not None:
        action = next((a for a in all_actions if a.get("action_id") == recent_action_id), None)
        if action is None:
            return []
        add(
            f"recent_single[action_id={recent_action_id}]",
            _messages_from_action(action),
            {"action_id": recent_action_id, "fields": action.get("fields", {})},
        )
        return candidates

    if all_recent:
        grouped: List[Message] = []
        ids = []
        for action in all_actions:
            grouped.extend(_messages_from_action(action))
            ids.append(action.get("action_id"))
        add(
            f"recent_all[len={len(all_actions)},ids={ids}]",
            grouped,
            {"action_ids": ids, "fields": all_actions[-1].get("fields", {}) if all_actions else {}},
        )
        return candidates

    # Historical/default candidate behaviour: unchanged.
    if record.get("crash_trigger"):
        add(
            "crash_trigger",
            _messages_from_action(record["crash_trigger"]),
            {"fields": record["crash_trigger"].get("fields", {})},
        )

    if record.get("detection_action"):
        add(
            "detection_action",
            _messages_from_action(record["detection_action"]),
            {"fields": record["detection_action"].get("fields", {})},
        )

    if record.get("preceding_action"):
        add(
            "preceding_action",
            _messages_from_action(record["preceding_action"]),
            {"fields": record["preceding_action"].get("fields", {})},
        )

    recent = all_actions
    if window_tail > 0:
        recent = recent[-window_tail:]
    n = len(recent)

    windows = []  # ((reach, length), start, end_exclusive)
    for length in range(1, max_seq_len + 1):
        for start in range(0, n - length + 1):
            end = start + length
            reach = (n - 1) - start
            windows.append(((reach, length), start, end))
    windows.sort(key=lambda w: w[0])

    for _key, start, end in windows:
        grouped: List[Message] = []
        action_ids = []
        for action in recent[start:end]:
            grouped.extend(_messages_from_action(action))
            action_ids.append(action.get("action_id"))

        if end - start == 1:
            add(
                f"recent_single[index={start},action_id={action_ids[0]}]",
                grouped,
                {"index": start, "action_id": action_ids[0], "fields": recent[start].get("fields", {})},
            )
        else:
            add(
                f"recent_group[start={start},end={end-1},len={end-start},ids={action_ids}]",
                grouped,
                {"start": start, "end": end - 1, "action_ids": action_ids,
                 "fields": recent[end - 1].get("fields", {})},
            )

    seen = set()
    out = []
    for candidate in candidates:
        key = _dedup_key(candidate["messages"])
        if key in seen:
            continue
        seen.add(key)
        out.append(candidate)
    return out

def _target(record: Dict[str, Any], host: str | None, port: int | None):
    protocol = record.get("protocol", "ngap")
    target_str = record.get("target", "")

    file_host, file_port = None, None
    if ":" in target_str:
        file_host, p = target_str.rsplit(":", 1)
        try:
            file_port = int(p)
        except ValueError:
            pass

    if protocol == "ngap":
        default_host, default_port = "127.0.0.5", 38412
    elif protocol == "pfcp":
        default_host, default_port = "127.0.0.7", 8805
    else:
        default_host, default_port = "127.0.0.10", 7777

    effective_host = host or file_host or default_host
    effective_port = port or file_port or default_port
    nf_key = _nf_from_target(target_str or f"{effective_host}:{effective_port}")

    return protocol, target_str, effective_host, effective_port, nf_key


def _send(protocol: str, host: str, port: int, messages: List[Message],
          connect_timeout: float, recv_timeout: float, verbose: bool):
    if protocol == "sbi":
        return _send_tcp_sbi(host, port, messages, connect_timeout, recv_timeout, verbose)
    if protocol == "pfcp":
        return _send_udp_pfcp(host, port, messages, connect_timeout, recv_timeout, verbose)
    return _send_sctp(host, port, messages, connect_timeout, recv_timeout, verbose)


def _confirm_messages(protocol: str, host: str, port: int, nf_key: str,
                      messages: List[Message], restart_cmd: str,
                      connect_timeout: float, recv_timeout: float,
                      settle_time: float,
                      verbose: bool = False) -> bool:
    """Return True if this exact message sequence kills the target NF."""
    if restart_cmd:
        _restart_nf(restart_cmd, nf_key, wait=5.0)
        time.sleep(1.0)

    state_before = _get_nf_state(nf_key)
    if not state_before.get("alive"):
        return False

    result = _send(
        protocol, host, port, messages,
        connect_timeout, recv_timeout, verbose
    )

    _state_after, crashed = _observe_after_send(
        nf_key, state_before, settle_time, transport_crash=bool(result["crash"])
    )
    return crashed


def _minimize_messages(protocol: str, host: str, port: int, nf_key: str,
                       messages: List[Message], restart_cmd: str,
                       connect_timeout: float, recv_timeout: float,
                       settle_time: float,
                       verbose: bool = False) -> List[Message]:
    """Greedy message-level minimization.

    Starting from a crashing sequence, try removing one message at a time.
    If the reduced sequence still crashes, keep the reduction and continue.
    This finds a smaller reproducer such as:
        nrf_nf_register + nrf_nf_register + smf_ctx_create + smf_ctx_create
    ->  smf_ctx_create + smf_ctx_create
    """
    minimal = list(messages)
    changed = True

    print()
    print("  Minimizing confirmed sequence...")

    while changed and len(minimal) > 1:
        changed = False

        for i in range(len(minimal)):
            trial = minimal[:i] + minimal[i + 1:]
            print(f"    Try remove #{i}: {_names(trial)}")

            if _confirm_messages(
                protocol, host, port, nf_key, trial, restart_cmd,
                connect_timeout, recv_timeout, settle_time, verbose=False
            ):
                removed = minimal[i][0]
                minimal = trial
                changed = True
                print(f"    kept reduction: removed {removed}")
                break

    print(f"  Minimal sequence: {_names(minimal)}")
    return minimal



def _write_confirmed_json(record: Dict[str, Any], save_dir: str,
                          candidate_name: str,
                          original_messages: List[Message],
                          confirmed_messages: List[Message],
                          minimized: bool,
                          candidate_fields: Dict[str, Any] | None = None) -> str:
    """Write a replay_crash-compatible JSON for the confirmed candidate."""
    os.makedirs(save_dir, exist_ok=True)

    ts = int(time.time() * 1000)
    path = os.path.join(save_dir, f"confirmed_candidate_{ts}.json")

    fields = candidate_fields
    if fields is None:
        fields = (record.get("crash_trigger") or {}).get("fields", {})

    out = {
        "timestamp": ts,
        "target": record.get("target"),
        "protocol": record.get("protocol"),
        "detection": record.get("detection", "unknown"),
        "error": None,
        "crash_signature": record.get("crash_signature"),
        "stack_trace": record.get("stack_trace", []),

        "crash_trigger": {
            "fields": fields,
            "messages": [(mt, data.hex()) for mt, data in confirmed_messages],
            "decoded": [],
        },

        "reproducing_candidate": {
            "source": "replay_crash_candidates",
            "candidate": candidate_name,
            "original_messages": _names(original_messages),
            "confirmed_messages": _names(confirmed_messages),
            "minimized": minimized,
            "replay_result": "confirmed",
            "note": "This JSON was generated from a confirmed candidate sequence and can be replayed with fuzzer.rl.replay_crash.",
        },
    }

    with open(path, "w") as f:
        json.dump(out, f, indent=2)

    return path


def main():
    p = argparse.ArgumentParser(description="Try candidate crash triggers from recent_actions")
    p.add_argument("path")
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--restart-cmd", default="")
    p.add_argument("--window-tail", type=int, default=25,
                   help="Only test the last N recent actions")
    p.add_argument("--max-seq-len", type=int, default=4,
                   help="Max number of recent actions grouped together")
    p.add_argument("--max-tests", type=int, default=0,
                   help="Cap on candidates actually tested (0 = no cap). "
                        "Use a small value (e.g. 6) for inline use during training.")
    p.add_argument("--connect-timeout", type=float, default=3.0)
    p.add_argument("--recv-timeout", type=float, default=2.0)
    p.add_argument("--settle-time", type=float, default=0.8,
                   help="Seconds to watch target state after a candidate for delayed crashes")
    p.add_argument("--core", choices=["open5gs", "free5gc"], default="open5gs",
                   help="Target core backend (default: open5gs; old commands unchanged)")
    p.add_argument("--free5gc-runtime", choices=["k8s"], default="k8s")
    p.add_argument("--kubeconfig", default=None)
    p.add_argument("--k8s-namespace", default=None)
    p.add_argument("--nf", default=None,
                   help="Target NF key for free5GC/K8s health checks, e.g. upf")
    p.add_argument("--recent-action-id", type=int, default=None,
                   help="Test only one recorded recent_actions action_id")
    p.add_argument("--all-recent", action="store_true",
                   help="Replay ALL recorded recent_actions as one sequence; if it crashes, minimize that sequence")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--continue-after-crash", action="store_true")
    p.add_argument("--no-minimize", action="store_true",
                   help="Do not try to minimize a confirmed crashing sequence")
    p.add_argument("--save-dir", default="",
                   help="Directory where a replay_crash-compatible confirmed JSON is written")
    args = p.parse_args()

    if args.recent_action_id is not None and args.all_recent:
        p.error("--recent-action-id and --all-recent are mutually exclusive")

    configure_runtime(
        core=args.core,
        free5gc_runtime=args.free5gc_runtime,
        kubeconfig=args.kubeconfig,
        k8s_namespace=args.k8s_namespace,
        nf=args.nf,
    )

    with open(args.path) as f:
        record = json.load(f)

    protocol, target_str, host, port, nf_key = _target(record, args.host, args.port)
    candidates = _candidate_actions(
        record, args.window_tail, args.max_seq_len,
        recent_action_id=args.recent_action_id,
        all_recent=args.all_recent,
    )
    if args.max_tests > 0:
        candidates = candidates[:args.max_tests]

    print(f"File:       {args.path}")
    print(f"Protocol:   {protocol}")
    print(f"Target:     {host}:{port}  recorded={target_str}")
    print(f"NF:         {nf_key}")
    print(f"Candidates: {len(candidates)}")
    print(f"Crash sig:  {record.get('crash_signature')}")
    print("=" * 70)

    confirmed = 0

    for idx, cand in enumerate(candidates, 1):
        name = cand["name"]
        messages = cand["messages"]

        print()
        print(f"[{idx}/{len(candidates)}] Testing {name}")
        print(f"Messages: {_names(messages)}")

        if args.restart_cmd:
            _restart_nf(args.restart_cmd, nf_key, wait=5.0)
            time.sleep(1.0)

        state_before = _get_nf_state(nf_key)
        nf_before = bool(state_before.get("alive"))
        if not nf_before:
            print(f"  SKIP: {nf_key} is down before candidate")
            continue

        result = _send(
            protocol, host, port, messages,
            args.connect_timeout, args.recv_timeout, args.verbose
        )

        state_after, crashed = _observe_after_send(
            nf_key, state_before, args.settle_time,
            transport_crash=bool(result["crash"]),
        )
        nf_after = bool(state_after.get("alive"))

        responses = ", ".join(r["response"] for r in result["responses"]) or "none"

        print(f"  responses=[{responses}] | before={nf_before} after={nf_after}")

        if crashed:
            confirmed += 1
            print("  *** CRASH CONFIRMED FOR THIS CANDIDATE ***")
            print(f"  Candidate: {name}")
            print(f"  Messages: {_names(messages)}")

            confirmed_messages = messages
            minimized = False

            if not args.no_minimize:
                minimal = _minimize_messages(
                    protocol, host, port, nf_key, messages,
                    args.restart_cmd,
                    args.connect_timeout,
                    args.recv_timeout,
                    args.settle_time,
                    verbose=False,
                )
                if _dedup_key(minimal) != _dedup_key(messages):
                    minimized = True
                    confirmed_messages = minimal
                    print("  *** MINIMAL REPRODUCER FOUND ***")
                    print(f"  Original: {_names(messages)}")
                    print(f"  Minimal:  {_names(minimal)}")

            if args.save_dir:
                saved_path = _write_confirmed_json(
                    record,
                    args.save_dir,
                    name,
                    messages,
                    confirmed_messages,
                    minimized,
                    cand.get("meta", {}).get("fields"),
                )
                print(f"  Saved confirmed JSON: {saved_path}")

            if not args.continue_after_crash:
                break

    print()
    print("=" * 70)
    print(f"Confirmed candidates: {confirmed}")
    print("=" * 70)
    return 0 if confirmed else 1


if __name__ == "__main__":
    raise SystemExit(main())
