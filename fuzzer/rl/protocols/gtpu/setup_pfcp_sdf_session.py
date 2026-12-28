#!/usr/bin/env python3
"""setup_pfcp_sdf_session.py — provision a PFCP session with SDF-filter PDR.

Usage:
    python tools/setup_pfcp_sdf_session.py \
        --upf-pfcp 127.0.0.7:8805 --cp-ip 127.0.0.5 \
        --teid 0x12345678 [--debug]
"""
import argparse, ipaddress, socket, struct, sys, time

_MSG_HEARTBEAT_REQ    = 1
_MSG_HEARTBEAT_RESP   = 2
_MSG_ASSOC_SETUP_REQ  = 5
_MSG_ASSOC_SETUP_RESP = 6
_MSG_SESSION_ESTAB_REQ  = 50
_MSG_SESSION_ESTAB_RESP = 51
_MSG_SESSION_DEL_REQ    = 54
_MSG_SESSION_DEL_RESP   = 55
_MSG_SESSION_REPORT_REQ  = 56
_MSG_SESSION_REPORT_RESP = 57

_IE_CREATE_PDR = 1; _IE_PDI = 2; _IE_CREATE_FAR = 3
_IE_CAUSE = 19; _IE_SOURCE_INTERFACE = 20; _IE_F_TEID = 21
_IE_SDF_FILTER = 23; _IE_UE_IP_ADDRESS = 93; _IE_PRECEDENCE = 29
_IE_APPLY_ACTION = 44; _IE_FORWARDING_PARAMETERS = 4; _IE_OUTER_HEADER_CREATION = 84; _IE_PDR_ID = 56; _IE_F_SEID = 57
_IE_NODE_ID = 60; _IE_FAR_ID = 108; _IE_RECOVERY_TS = 96
_IE_OUTER_HEADER_REMOVAL = 95

_HDR_NODE = 0x20; _HDR_SESSION = 0x21
_IFACE_ACCESS = 0
# Apply Action est décodé en UINT16 dans open5GS v2.7.7 (message->apply_action.u16).
# DROP = OGS_PFCP_APPLY_ACTION_DROP = (1<<8) = 0x0100 (FORW=0x0200, BUFF=0x0400).
_AA_DROP = 0x0100; _AA_FORW = 0x0200; _AA_BUFF = 0x0400

def _ie(t, v):  return struct.pack('>HH', t, len(v)) + v
def _grp(t, *c): return _ie(t, b''.join(c))

def _node_hdr(msg_type, body, seq=1):
    # length = body + seq(3) + spare(1), excluding first 4 header bytes
    length = len(body) + 4
    return (struct.pack('>BBH', _HDR_NODE, msg_type, length)
            + struct.pack('>BBB', (seq>>16)&0xFF, (seq>>8)&0xFF, seq&0xFF)
            + b'\x00' + body)

def _session_hdr(msg_type, seid, body, seq=1):
    # length = body + SEID(8) + seq(3) + spare(1), excluding first 4 header bytes
    # open5GS checks: expected_total_length = length + 4 == actual_packet_size
    length = len(body) + 12
    return (struct.pack('>BBH', _HDR_SESSION, msg_type, length)
            + struct.pack('>Q', seid)
            + struct.pack('>BBB', (seq>>16)&0xFF, (seq>>8)&0xFF, seq&0xFF)
            + b'\x00' + body)

def _ie_node_id(ip):
    return _ie(_IE_NODE_ID, b'\x00' + ipaddress.IPv4Address(ip).packed)

def _ie_recovery_ts(ts: int) -> bytes:
    """Recovery Timestamp IE — DOIT être identique dans tous les messages d'une même session.
    L'UPF compare le RTS de l'Association Setup avec celui du Heartbeat Response :
    si différent → 'Remote PFCP restarted' → restoration et drop des sessions en cours.
    """
    return _ie(_IE_RECOVERY_TS, struct.pack('>I', ts & 0xFFFFFFFF))

def _ie_f_seid(seid, ip):
    return _ie(_IE_F_SEID, b'\x02' + struct.pack('>Q', seid)
               + ipaddress.IPv4Address(ip).packed)

def _ie_f_teid(teid, ip):
    # V4=1, CHOOSE=0 — on fournit le TEID
    return _ie(_IE_F_TEID, b'\x01' + struct.pack('>I', teid & 0xFFFFFFFF)
               + ipaddress.IPv4Address(ip).packed)


def _ie_outer_header_creation(teid, ip):
    # Outer Header Creation:
    # GTP-U over UDP/IPv4
    description = struct.pack('>H', 0x0100)

    return _ie(
        _IE_OUTER_HEADER_CREATION,
        description +
        struct.pack('>I', teid & 0xFFFFFFFF) +
        ipaddress.IPv4Address(ip).packed
    )

def _ie_ue_ip(ip):
    return _ie(_IE_UE_IP_ADDRESS, b'\x02' + ipaddress.IPv4Address(ip).packed)

def _ie_sdf_filter(flow_desc):
    # TS 29.244 §8.2.5 : octet 5 = flags (FD = bit 1 = 0x01), octet 6 = spare.
    # open5GS ogs_pfcp_parse_sdf_filter lit flags puis spare2, et ne lit la
    # Flow Description QUE si filter->fd est set. Donc octet 5 = 0x01, octet 6 = 0x00.
    fd = flow_desc.encode('ascii')
    return _ie(_IE_SDF_FILTER, b'\x01\x00' + struct.pack('>H', len(fd)) + fd)

def build_heartbeat_resp(req, ts: int):
    if len(req) < 8:
        raise ValueError("PFCP Heartbeat Request tronqué (<8 octets)")
    seq = (req[4] << 16) | (req[5] << 8) | req[6]
    return _node_hdr(_MSG_HEARTBEAT_RESP, _ie_recovery_ts(ts), seq)

def build_assoc_setup(cp_ip, ts: int, seq=1):
    return _node_hdr(_MSG_ASSOC_SETUP_REQ,
                     _ie_node_id(cp_ip) + _ie_recovery_ts(ts), seq)

def build_session_estab(cp_ip, upf_gtpu_ip, cp_seid, teid, flow_desc,
                        ue_ip='10.45.0.2', seq=2):
    pdi = _grp(_IE_PDI,
               _ie(_IE_SOURCE_INTERFACE, bytes([_IFACE_ACCESS])),
               _ie_f_teid(teid, upf_gtpu_ip),  # IP = UPF GTP-U interface, pas CP
               _ie_ue_ip(ue_ip),
               _ie_sdf_filter(flow_desc))
    create_pdr = _grp(_IE_CREATE_PDR,
                      _ie(_IE_PDR_ID, struct.pack('>H', 1)),
                      _ie(_IE_PRECEDENCE, struct.pack('>I', 100)),
                      pdi,
                      _ie(_IE_FAR_ID, struct.pack('>I', 1)),
                      _ie(_IE_OUTER_HEADER_REMOVAL, bytes([0])))
    forwarding_parameters = _grp(
        _IE_FORWARDING_PARAMETERS,
        _ie_outer_header_creation(teid, cp_ip)
    )

    create_far = _grp(
        _IE_CREATE_FAR,
        _ie(_IE_FAR_ID, struct.pack('>I', 1)),
        _ie(_IE_APPLY_ACTION, struct.pack('>H', _AA_FORW)),
        forwarding_parameters
    )
    body = _ie_node_id(cp_ip) + _ie_f_seid(cp_seid, cp_ip) + create_pdr + create_far
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0, body, seq)

def build_session_del(upf_seid, seq=3):
    # Session Deletion Request (TS 29.244 §7.5.4) : le SEID d'en-tête = SEID
    # attribué par l'UPF (up_f_seid), qui identifie la session à supprimer.
    # Aucun IE obligatoire dans le corps.
    return _session_hdr(_MSG_SESSION_DEL_REQ, upf_seid, b'', seq)


def build_session_report_resp(req, upf_seid, cause=1):
    """Build PFCP Session Report Response for a Session Report Request.

    The response reuses the request sequence number and addresses the
    UPF session using the UP F-SEID learned at Session Establishment.
    Cause=1 means Request accepted.
    """
    if len(req) < 16:
        raise ValueError("PFCP Session Report Request tronqué (<16 octets)")
    if req[1] != _MSG_SESSION_REPORT_REQ:
        raise ValueError(
            f"PFCP message type inattendu pour Session Report: {req[1]}"
        )

    # Session-related PFCP message with S=1:
    # SEID occupies bytes 4..11, sequence bytes 12..14.
    seq = (req[12] << 16) | (req[13] << 8) | req[14]

    body = _ie(_IE_CAUSE, bytes([cause & 0xFF]))

    return _session_hdr(
        _MSG_SESSION_REPORT_RESP,
        upf_seid,
        body,
        seq,
    )

def parse_pfcp(data):
    if not data or len(data) < 8:
        return {'type': 'truncated', 'cause': None, 'header_seid': None,
                'up_f_seid': None, 'remote_seid': None, 'sequence': None, 'ok': False}
    flags, msg_type = data[0], data[1]
    has_seid = bool(flags & 0x01)
    names = {1:'heartbeat_req', 2:'heartbeat_resp',
             6:'assoc_setup_resp', 51:'session_estab_resp', 55:'session_del_resp', 56:'session_report_req'}
    resp_name = names.get(msg_type, f'unknown_{msg_type}')
    cause = None
    # Numéro de séquence : offset 12 si SEID présent (S=1), sinon 4.
    # La réponse PFCP recopie le seq de la requête (TS 29.244 §7.2.2.2) → on
    # s'en sert pour corréler la transaction et ignorer une réponse périmée.
    seq_off = 12 if has_seid else 4
    sequence = None
    if len(data) >= seq_off + 3:
        sequence = (data[seq_off] << 16) | (data[seq_off+1] << 8) | data[seq_off+2]
    # IMPORTANT (TS 29.244 / open5GS v2.7.7) : dans une Session Estab Response,
    # le SEID de l'EN-TÊTE = smf_n4_f_seid.seid = le SEID du CP (celui qu'on a
    # envoyé, cp_seid). Le SEID attribué par l'UPF est dans l'UP F-SEID IE
    # (type 57), construit depuis sess->upf_n4_seid. On ne DOIT jamais utiliser
    # le SEID d'en-tête comme substitut de l'UP F-SEID.
    header_seid = None
    up_f_seid = None
    if has_seid and len(data) >= 12:
        header_seid = struct.unpack('>Q', data[4:12])[0]
    ie_offset = 16 if (has_seid and len(data) >= 16) else 8
    while ie_offset + 4 <= len(data):
        try:
            it, il = struct.unpack('>HH', data[ie_offset:ie_offset+4])
            if ie_offset + 4 + il > len(data):      # longueur falsifiée/tronquée
                break
            iv = data[ie_offset+4:ie_offset+4+il]
            if it == _IE_CAUSE and il >= 1:
                cause = iv[0]
            elif it == _IE_F_SEID and il >= 9:
                up_f_seid = struct.unpack('>Q', iv[1:9])[0]
            ie_offset += 4 + il
        except Exception:
            break
    return {'type': resp_name, 'msg_type': msg_type, 'cause': cause,
            'header_seid': header_seid, 'up_f_seid': up_f_seid,
            'remote_seid': up_f_seid if up_f_seid is not None else header_seid,
            'sequence': sequence, 'ok': cause == 1, 'raw': data}

def pfcp_exchange(sock, msg, target, expected_type, ts: int, expected_seq=None,
                  timeout=5.0, max_rounds=10, debug=False):
    sock.settimeout(timeout)
    sock.sendto(msg, target)

    # Dump what we sent (debug)
    if debug:
        print(f"    [tx] {len(msg)}B flags=0x{msg[0]:02x} msg_type={msg[1]} "
              f"hex={msg[:min(32,len(msg))].hex()}")

    for attempt in range(max_rounds):
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            return {'type':'timeout','ok':False,'cause':None,'remote_seid':None}

        # N'accepter que les datagrammes venant de l'UPF ciblé.
        if addr[0] != target[0] or addr[1] != target[1]:
            if debug:
                print(f"    [debug] paquet ignoré depuis {addr}, attendu {target}")
            continue

        parsed = parse_pfcp(data)
        if debug:
            if len(data) >= 2:
                print(f"    [rx] {len(data)}B flags=0x{data[0]:02x} msg_type={data[1]} "
                      f"({parsed['type']}) cause={parsed.get('cause')} "
                      f"seid={parsed.get('remote_seid')} seq={parsed.get('sequence')}")
                print(f"         hex={data[:min(32,len(data))].hex()}")
            else:
                print(f"    [rx] datagramme tronqué {len(data)}B hex={data.hex()}")

        if parsed['type'] == 'heartbeat_req':
            try:
                hb = build_heartbeat_resp(data, ts)
            except ValueError:
                if debug:
                    print("    [debug] Heartbeat Request tronqué — ignoré")
                continue
            sock.sendto(hb, addr)
            print(f"    → Heartbeat Request reçu, Heartbeat Response envoyé "
                  f"(tentative {attempt+1})")
            if debug:
                print(f"    [tx] HB resp {len(hb)}B hex={hb[:16].hex()}")
            continue

        if parsed['type'] == expected_type:
            # Corréler la séquence : ignorer une réponse périmée du mauvais xact.
            if expected_seq is not None and parsed.get('sequence') != expected_seq:
                if debug:
                    print(f"    [debug] {parsed['type']} seq={parsed.get('sequence')} "
                          f"≠ attendu {expected_seq} — réponse périmée ignorée")
                continue
            return parsed

        # Message inattendu : loguer et continuer d'attendre
        if debug:
            print(f"    [debug] message inattendu '{parsed['type']}' — on continue")
        continue

    return {'type':'timeout','ok':False,'cause':None,'remote_seid':None}

def teardown_session(sock, target, upf_seid, recovery_ts, timeout=5.0, debug=False):
    """Envoie une Session Deletion Request (SEID d'en-tête = up_f_seid)."""
    if upf_seid is None:
        print("    [cleanup] pas d'UPF SEID connu — Session Deletion ignorée.")
        return
    print(f"    [cleanup] Session Deletion Request (UPF SEID=0x{upf_seid:016X})...")
    resp = pfcp_exchange(sock, build_session_del(upf_seid, seq=3),
                         target, 'session_del_resp', recovery_ts, expected_seq=3,
                         timeout=timeout, debug=debug)
    if resp['type'] == 'session_del_resp' and resp.get('ok'):
        print(f"    [cleanup] ✓ session supprimée (cause={resp['cause']}).")
    elif resp['type'] == 'session_del_resp':
        print(f"    [cleanup] ✗ suppression refusée (cause={resp.get('cause')}).")
    else:
        print(f"    [cleanup] réponse {resp['type']} — suppression non confirmée.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--upf-pfcp', default='127.0.0.7:8805')
    ap.add_argument('--cp-ip',    default='127.0.0.5')
    ap.add_argument('--teid',     default='0x00000001')
    ap.add_argument('--ue-ip',    default='10.45.0.2')
    ap.add_argument('--sdf',      default='permit out ip from any to assigned')
    ap.add_argument('--upf-gtpu', default=None,
                    help='UPF GTP-U interface IP (défaut: même host que --upf-pfcp)')
    ap.add_argument('--cp-seid',  default='0xF0000001')
    ap.add_argument('--timeout',  type=float, default=5.0)
    ap.add_argument('--debug',    action='store_true',
                    help='Dump all TX/RX PFCP packets (hex)')
    ap.add_argument('--keep-alive', action='store_true',
                    help='Après établissement, garder le socket ouvert et répondre '
                         'aux Heartbeat Requests de l\'UPF (association maintenue '
                         'pour toute la durée du fuzzing). Bloque le terminal.')
    ap.add_argument('--cleanup-on-exit', action='store_true',
                    help='Envoyer une PFCP Session Deletion Request avant de sortir '
                         '(évite l\'accumulation de sessions/PDR résiduels entre runs). '
                         'Nécessite --keep-alive ; déclenché sur Ctrl-C.')
    args = ap.parse_args()

    # Sans --keep-alive, le script sort juste après l'établissement : un cleanup
    # supprimerait la session avant que le fuzzer démarre. On interdit donc la combo.
    if args.cleanup_on_exit and not args.keep_alive:
        ap.error("--cleanup-on-exit nécessite --keep-alive "
                 "(sinon la session serait supprimée avant le lancement du fuzzer)")

    host, port_str = args.upf_pfcp.rsplit(':', 1)
    target  = (host, int(port_str))
    teid         = int(args.teid, 0) & 0xFFFFFFFF
    upf_gtpu_ip  = args.upf_gtpu or host  # UPF GTP-U IP (N3 interface)
    cp_seid = int(args.cp_seid, 0)

    print(f"[*] UPF PFCP endpoint : {target[0]}:{target[1]}")
    print(f"[*] UPF GTP-U IP     : {upf_gtpu_ip}")
    print(f"[*] CP IP             : {args.cp_ip}")
    print(f"[*] TEID à enregistrer: 0x{teid:08X}")
    print(f"[*] UE IP             : {args.ue_ip}")
    print(f"[*] SDF filter        : {args.sdf}")
    print()

    # Recovery Time Stamp — sémantique 3GPP : instant de démarrage de l'entité
    # PFCP (secondes depuis 1900, NTP). Il doit rester constant PENDANT la vie du
    # processus et ne changer qu'après un vrai redémarrage du nœud.
    #
    # Ici on le garde constant AUSSI entre les runs, délibérément. L'UPF ne
    # compare le RTS que via les heartbeats (handler.c) : si le RTS reçu >
    # remote_recovery stocké, il arme restoration_required → pfcp_restoration()
    # → upf_sess_remove() sur TOUTES les sessions du node. Or remote_recovery
    # persiste sur le node entre nos runs. Un RTS croissant (ex. NTP réel) ferait
    # donc, dès le 2e run, détecter un "redémarrage" au premier heartbeat APRÈS
    # la création de notre session → suppression de notre PROPRE session vivante
    # en plein fuzzing. La constante évite ça (reçu == stocké → pas de restoration).
    # Ce n'est PAS le comportement PFCP général ; c'est un fixture de labo. Le
    # nettoyage du résiduel se fait explicitement via --cleanup-on-exit, pas via
    # une restoration déclenchée par le temps.
    recovery_ts = 0xEE000001   # constant sur toute la durée du run ET entre runs

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Pas de SO_REUSEADDR : un bind qui échoue en EADDRINUSE révèle
    # immédiatement qu'un autre setup tourne déjà sur CP_IP:8805.
    try:
        sock.bind((args.cp_ip, 8805))
    except OSError as e:
        print(f"    ✗ Impossible de binder sur {args.cp_ip}:8805 : {e}")
        print("      lsof -i UDP:8805 pour identifier le processus")
        sys.exit(1)

    # ── 1. Association Setup ──────────────────────────────────────────────────
    print("[1/2] PFCP Association Setup Request...")
    resp = pfcp_exchange(sock, build_assoc_setup(args.cp_ip, recovery_ts, seq=1),
                         target, 'assoc_setup_resp', recovery_ts, expected_seq=1,
                         timeout=args.timeout, debug=args.debug)
    if resp['type'] == 'timeout':
        print(f"    ✗ Timeout — UPF inaccessible ({target[0]}:{target[1]})")
        print("      Vérifie : open5gs-upfd tourne, IP/port corrects")
        sys.exit(1)
    if resp['type'] != 'assoc_setup_resp':
        print(f"    ✗ Réponse inattendue : {resp['type']} (msg_type={resp.get('msg_type')})")
        sys.exit(1)
    if not resp['ok']:
        print(f"    ✗ Association refusée (cause={resp['cause']})")
        sys.exit(1)
    print(f"    ✓ Association acceptée (cause={resp['cause']})")

    # ── 2. Session Establishment ──────────────────────────────────────────────
    print("[2/2] PFCP Session Establishment Request...")
    print(f"      PDR: F-TEID=0x{teid:08X} @ {upf_gtpu_ip} (UPF GTP-U), SDF='{args.sdf}'")
    resp = pfcp_exchange(
        sock,
        build_session_estab(args.cp_ip, upf_gtpu_ip, cp_seid, teid, args.sdf, args.ue_ip, seq=2),
        target, 'session_estab_resp', recovery_ts, expected_seq=2,
        timeout=args.timeout, debug=args.debug)

    if resp['type'] == 'timeout':
        sock.close()
        print("    ✗ Timeout — vérifier le log UPF :")
        print(f"      tail -50 /tmp/open5gs-*/logs/upf.log | grep -E 'PFCP|error|cause|TEID'")
        sys.exit(1)
    if resp['type'] != 'session_estab_resp':
        sock.close()
        print(f"    ✗ Réponse inattendue : {resp['type']}")
        sys.exit(1)
    if not resp['ok']:
        sock.close()
        cause = resp['cause']
        # Valeurs PFCP Cause exactes (open5GS v2.7.7 lib/pfcp/types.h,
        # TS 29.244 Table 8.2.1-1) — NE PAS confondre avec un décalage.
        causes = {64:"Request rejected", 65:"Session context not found",
                  66:"Mandatory IE missing", 67:"Conditional IE missing",
                  68:"Invalid length", 69:"Mandatory IE incorrect",
                  70:"Invalid forwarding policy",
                  71:"Invalid F-TEID allocation option",
                  72:"No established PFCP Association",
                  73:"Rule creation/modification failure",
                  74:"PFCP entity in congestion", 75:"No resources available",
                  76:"Service not supported", 77:"System failure"}
        print(f"    ✗ Session Establishment refusée (cause={cause}: "
              f"{causes.get(cause,'voir TS 29.244 Table 8.2.1-1')})")
        sys.exit(1)

    # UP F-SEID IE (type 57) = SEID attribué par l'UPF. Le SEID d'en-tête vaut
    # notre cp_seid et ne doit PAS être affiché comme "UPF SEID".
    upf_seid = resp['up_f_seid']
    if upf_seid is None:
        # open5GS met TOUJOURS l'UP F-SEID dans une réponse acceptée
        # (rsp->up_f_seid.presence = 1). Son absence est anormale.
        print("    ⚠ Réponse acceptée mais UP F-SEID IE absent — état de session")
        print("      douteux (UPF malformé ou parsing incorrect).")
        if args.cleanup_on_exit:
            sock.close()
            print("    ✗ --cleanup-on-exit impossible sans identifier la session.")
            sys.exit(1)
    seid_str = f"0x{upf_seid:016X}" if upf_seid is not None else "(UP F-SEID IE absent)"
    print(f"    ✓ Session établie (cause={resp['cause']}, UPF SEID={seid_str})")
    print()
    print("=" * 60)
    print(f"    export GTPU_KNOWN_TEID=0x{teid:08X}")
    print( "    export GTPU_DEEP_READY=1")
    print()
    print("    python -m fuzzer.rl.train_protocol \\")
    print( "      --protocol gtpu \\")
    print( "      --scenario gtpu_4491_ipv4_too_short \\")
    print(f"      --target-host {upf_gtpu_ip} \\")
    print( "      --target-port 2152 \\")
    print( "      --timesteps 5000")
    print("=" * 60)

    if not args.keep_alive:
        # cleanup_on_exit implique keep_alive (vérifié plus haut), donc ici pas de teardown.
        sock.close()
        print()
        print("[!] Sans --keep-alive : l'UPF passe en 'will_associate' après ~10s")
        print("    sans Heartbeat Response et spamme son log ('No Heartbeat from")
        print("    SMF', 'Retry association ...'). La session survit (open5GS ne la")
        print("    supprime pas sur simple perte de heartbeat), mais le log parsé")
        print("    par le monitor sera pollué. Pour un run réel : --keep-alive.")
        return

    # ── keep-alive : maintenir l'association en répondant aux Heartbeat Req ────
    print()
    print("[keep-alive] association maintenue — réponse aux Heartbeat Requests.")
    print("             Ctrl-C pour arrêter" +
          (" (Session Deletion envoyée avant de sortir)." if args.cleanup_on_exit
           else " (la session reste installée côté UPF)."))
    sock.settimeout(30.0)
    hb_count = 0
    try:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            if addr[0] != target[0] or addr[1] != target[1]:
                if args.debug:
                    print(f"    [keep-alive] paquet ignoré depuis {addr}")
                continue
            parsed = parse_pfcp(data)
            if parsed['type'] == 'heartbeat_req':
                try:
                    sock.sendto(build_heartbeat_resp(data, recovery_ts), addr)
                except ValueError:
                    continue
                hb_count += 1
                if args.debug or hb_count % 10 == 1:
                    print(f"    ← Heartbeat Request #{hb_count} → Response envoyé")

            elif parsed['type'] == 'session_report_req':
                try:
                    resp = build_session_report_resp(
                        data,
                        upf_seid
                    )
                    sock.sendto(resp, addr)
                    print(
                        "    ← Session Report Request → Response envoyé"
                    )
                except Exception:
                    print(
                        "    [keep-alive] Session Report Response failed"
                    )

            elif args.debug:
                print(f"    [keep-alive] message '{parsed['type']}' ignoré")
    except KeyboardInterrupt:
        print(f"\n[keep-alive] arrêt ({hb_count} heartbeats traités).")
        if args.cleanup_on_exit:
            teardown_session(sock, target, upf_seid, recovery_ts,
                             args.timeout, args.debug)
    finally:
        sock.close()

if __name__ == '__main__':
    main()
