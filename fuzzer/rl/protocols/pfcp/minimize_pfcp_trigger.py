#!/usr/bin/env python3
"""
minimize_pfcp_trigger.py
Minimise crash_trigger.messages d'un JSON de crash PFCP
(format : liste de paires [name, hex]).

Différences vs minimize_pfcp_window.py :
  - lit crash_trigger.messages  (pas recent_actions)
  - pas de --start-index/--end-index : on prend tous les messages
  - unité de minimisation = message individuel (pas action multi-messages)
  - corrige le bug endpoint : i += chunk au lieu de i += 1 lors du skip
"""
import argparse
import json
import socket
import subprocess
import time
from pathlib import Path


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def alive(process_name):
    return subprocess.run(
        ["pgrep", "-x", process_name],
        capture_output=True,
        text=True,
    ).returncode == 0


def restart(cmd, wait):
    if cmd:
        print(f"[+] restart: {cmd}")
        subprocess.run(cmd, shell=True, check=False)
        time.sleep(wait)


def send_messages(messages, args):
    """
    messages : liste de (idx, name, bytes)
    Retourne True si crash détecté.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(args.recv_timeout)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)

    try:
        sock.bind(("", args.local_port))
    except OSError as e:
        sock.close()
        raise SystemExit(f"[-] bind UDP local port {args.local_port} failed: {e}")

    try:
        for n, (idx, name, data) in enumerate(messages, 1):
            if not alive(args.process_name):
                print(f"[CRASH] down before msg {n}: msg[{idx}] :: {name}")
                return True

            if args.verbose:
                print(f"[>] {n:04d}/{len(messages)} msg[{idx}] :: {name} len={len(data)}")

            sock.sendto(data, (args.host, args.port))

            if not args.no_recv:
                try:
                    resp, _ = sock.recvfrom(65535)
                    if args.verbose:
                        print(f"[<] response len={len(resp)}")
                except socket.timeout:
                    if args.verbose:
                        print("[<] no response")

            time.sleep(args.delay)

            if not alive(args.process_name):
                print(f"[CRASH] died after msg {n}: msg[{idx}] :: {name}")
                return True

        time.sleep(args.settle)
        return not alive(args.process_name)

    finally:
        sock.close()


def confirm_messages(kept, args, label):
    """kept : liste de (idx, name, bytes)"""
    print()
    print("=" * 80)
    print(label)
    print(f"[+] messages={len(kept)}")
    print(f"[+] first=msg[{kept[0][0]}] :: {kept[0][1]}")
    print(f"[+] last =msg[{kept[-1][0]}] :: {kept[-1][1]}")
    print("=" * 80)

    restart(args.restart_cmd, args.restart_wait)

    if not alive(args.process_name):
        print(f"[-] {args.process_name} is down before test")
        return False

    crashed = send_messages(kept, args)
    print(f"[=] result: {'CRASH' if crashed else 'alive'}")
    return crashed


def save_minimized(record, kept, args):
    if not args.save:
        return

    out = {
        "timestamp": int(time.time() * 1000),
        "target": f"{args.host}:{args.port}",
        "protocol": record.get("protocol"),
        "detection": record.get("detection", "minimized_trigger"),
        "crash_signature": record.get("crash_signature"),
        "stack_trace": record.get("stack_trace", []),
        "crash_trigger": {
            "fields": {},
            "messages": [[name, data.hex()] for _idx, name, data in kept],
            "decoded": [],
        },
        "minimized_from": {
            "source": args.json_file,
            "original_message_count": record.get("_original_count"),
            "kept_indices": [idx for idx, _name, _data in kept],
        },
    }

    Path(args.save).parent.mkdir(parents=True, exist_ok=True)
    Path(args.save).write_text(json.dumps(out, indent=2))
    print(f"[+] saved: {args.save}")


def summarize_kept(kept):
    print()
    print("=" * 80)
    print("[+] KEPT MESSAGES")
    print("=" * 80)
    for idx, name, data in kept:
        print(f"  msg[{idx:03d}] {name:40s} {data[:8].hex()}…  ({len(data)} bytes)")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(
        description="Minimise crash_trigger.messages d'un JSON de crash PFCP"
    )
    p.add_argument("json_file")
    p.add_argument("--host", default="127.0.0.7")
    p.add_argument("--port", type=int, default=8805)
    p.add_argument("--local-port", type=int, default=8806)
    p.add_argument("--process-name", default="open5gs-upfd")
    p.add_argument("--restart-cmd", default="")
    p.add_argument("--restart-wait", type=float, default=1.0)
    p.add_argument("--recv-timeout", type=float, default=0.5)
    p.add_argument("--delay", type=float, default=0.05)
    p.add_argument("--settle", type=float, default=1.5)
    p.add_argument("--chunk-sizes", default="16,8,4,2,1",
                   help="tailles de blocs testés successivement (défaut: 16,8,4,2,1)")
    p.add_argument("--no-recv", action="store_true")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--allow-remove-endpoints", action="store_true",
                   help="autoriser la suppression du premier et dernier message")
    p.add_argument("--save", default="",
                   help="chemin de sortie pour le JSON minimisé")
    args = p.parse_args()

    record = json.loads(Path(args.json_file).read_text())
    raw = record.get("crash_trigger", {}).get("messages", [])
    if not raw:
        raise SystemExit("[-] crash_trigger.messages vide ou absent")

    record["_original_count"] = len(raw)

    # kept : liste de (idx_1based, name, bytes)
    kept = [(i + 1, name, bytes.fromhex(hx)) for i, (name, hx) in enumerate(raw)]

    print(f"[+] file      : {args.json_file}")
    print(f"[+] signature : {record.get('crash_signature')}")
    print(f"[+] messages  : {len(kept)}")
    print(f"[+] no_recv   : {args.no_recv}")

    if not confirm_messages(kept, args, "BASELINE CONFIRMATION"):
        raise SystemExit("[-] baseline ne crashe pas — vérifier restart/host/port")

    chunk_sizes = [int(x.strip()) for x in args.chunk_sizes.split(",") if x.strip()]

    for chunk in chunk_sizes:
        print()
        print("#" * 80)
        print(f"[+] PASS chunk={chunk}  (kept={len(kept)} messages)")
        print("#" * 80)

        i = 0
        while i < len(kept):
            block = kept[i:i + chunk]
            if not block:
                break

            # Protection endpoints : ne jamais retirer le premier ou le dernier message
            if not args.allow_remove_endpoints:
                block_set = {m[0] for m in block}
                if kept[0][0] in block_set or kept[-1][0] in block_set:
                    i += chunk   # ← bug corrigé : chunk et non 1
                    continue

            trial = kept[:i] + kept[i + chunk:]
            if not trial:
                i += chunk
                continue

            b0, b1 = block[0][0], block[-1][0]
            names = [m[1] for m in block]
            print()
            print(f"Try remove msg[{b0}..{b1}] ({len(block)} msgs: {names})")

            if confirm_messages(trial, args, f"TRY REMOVE msg[{b0}..{b1}]"):
                print(f"[+] réduit : supprimé msg[{b0}..{b1}]")
                kept = trial
                save_minimized(record, kept, args)
                i = max(0, i - chunk)
            else:
                print(f"[-] indispensable : msg[{b0}..{b1}]")
                i += chunk

    summarize_kept(kept)
    save_minimized(record, kept, args)

    print()
    print("=" * 80)
    print(f"[+] FINAL : {len(kept)} messages")
    print("=" * 80)


if __name__ == "__main__":
    main()
