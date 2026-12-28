#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gtpu_preflight.py — Pré-vol plan de données GTP-U avant lancement du fuzzer (v2).

POURQUOI
--------
`setup_pfcp_sdf_session.py` conclut sur `resp['ok']` (cause == REQUEST_ACCEPTED)
et imprime « ✓ Session établie » puis la commande d'entraînement. Or open5GS
renvoie `Cause = REQUEST_ACCEPTED` même sur échec interne PFCP (n4-handler.c) —
mécanisme de #4699 : le peer GTP-U est ajouté à `gtpu_peer_list` AVANT
`ogs_gtp_connect()`, et sur échec de connect le nœud reste `sa_family == 0`.
Le PFCP répond ACCEPTED mais le contexte N3 peut être inutilisable. Sans test
plan de données, une install cassée (mauvais --upf-gtpu, peer empoisonné, socket
N3 absent) imprime « ✓ », on lance 5000 timesteps, chaque probe retombe sur un
lookup-miss, et comme la détection du fuzzer est monitor-based on lit « 0 crash »
alors qu'on n'est jamais entré : LE faux négatif qui invaliderait un 0-crash.

VÉRIFIÉ CONTRE LA SOURCE (v2.7.7, src/upf/gtp-path.c)
----------------------------------------------------
`from` est l'adresse source réelle du datagramme (recvfrom, ~L291). L'Echo
Response (~L328) ET l'Error Indication (~L419-425, ~L492-498) partent vers
`&from` : donc les réponses reviennent sur le PORT SOURCE de la sonde (2153),
pas sur 2152. Détection response-based sur 2153 = correcte.

Deux subtilités de cette source, prises en compte ici :

  (a) Fenêtre de restauration TS23.527. Les DEUX émissions d'Error Indication
      sont sous `if (now > local_recovery + association_interval)`. Pendant les
      premières `association_interval` secondes après un (re)démarrage UPF, un
      TEID mort donne un cleanup MUET (ni Error Indication, ni log). « Silence »
      n'est donc PAS une preuve de vie dans cette fenêtre.

  (b) Le match PDR exige TEID **ET** QFI **ET** SDF :
        if (list_first(&pdr->rule_list) &&
            ogs_pfcp_pdr_rule_find_by_packet(pdr,pkbuf)==NULL) continue;
        ... if (!pdr) { Send Error Indication }
      Sur un TEID VIVANT, un inner packet qui ne matche pas le SDF provoque
      quand même une Error Indication. L'inner packet DOIT donc matcher le SDF
      installé par le script (et porter le PDU Session Container/QFI si le PDR a
      un QFI non nul — sinon le check `pdr->qfi && …` est skippé).

CE QUE FAIT LE PRÉ-VOL
----------------------
Depuis 2153 vers <upf_gtpu_ip>:2152 :

  A. Liveness socket N3 — Echo Request → Echo Response. Isole « mauvais
     --upf-gtpu / socket N3 absent ». Non affecté par la fenêtre (a).

  Périmètre : le préflight envoie un G-PDU UPLINK (ACCESS→CORE) et valide donc
  l'atteignabilité de `ogs_pfcp_pdr_rule_find_by_packet` — le locus exact de
  #4491, ce qui conditionne la validité d'un 0-crash sur les scénarios
  gtpu_4491_*. Il ne teste PAS le peer GTP-U downlink (F-TEID de l'OHC du FAR),
  qui est le locus de #4699 : une sonde uplink ne l'exerce jamais.

  B. Liveness TEID/PDR — contrôle DIFFÉRENTIEL, qui neutralise (a) :
       • sonde RÉELLE : G-PDU (inner matchant le SDF) sur le TEID provisionné.
       • sonde BIDON  : G-PDU sur un TEID sûrement non provisionné.
     L'Error Indication rejoue le TEID fautif dans son IE TEID Data I, donc on
     apparie réponse↔sonde par TEID (robuste au timing). Verdict :
       réel=silence & bidon=errind  → l'UPF erronne bien MAINTENANT et le TEID
                                       réel est matché               → VIVANT
       réel=errind  & bidon=errind  → TEID réel non matché (#4699 /
                                       SDF/QFI qui ne matche pas)     → MORT
       réel=silence & bidon=silence → fenêtre de suppression (a), ou
                                       rien n'arrive (mais A l'a réfuté)
                                                          → INCONCLUSIF (on ne
                                       lance pas ; réessayer après
                                       association_interval)
       réel=errind  & bidon=silence → contradictoire       → INCONCLUSIF

  + Corroboration log : lignes AJOUTÉES seulement (diff par offset). Marqueurs
    d'échec ('Cannot decode', 'Invalid packet', 'error indication', 'assert'…)
    rétrogradent un VIVANT en MORT.

Retourne True (vivant → imprimer la commande) / False (ne PAS lancer).

INTÉGRATION dans setup_pfcp_sdf_session.py
------------------------------------------
Après le print « ✓ Session établie (...) » et AVANT le bloc d'export :

    from gtpu_preflight import preflight_dataplane

    # inner_ip DOIT matcher le flow description du SDF que le script a installé.
    # Réutilise les composantes 5-tuple utilisées pour construire le SDF Filter
    # IE (src/dst UE-IP, proto, ports), p.ex. :
    #   inner = build_valid_inner_ipv4(src=ue_ip, dst=sdf_dst, sport=..., dport=...)
    if not preflight_dataplane(upf_gtpu_ip, teid, inner_ip=inner,
                               timeout=args.timeout, debug=args.debug):
        sock.close()
        sys.exit(2)     # accepté ≠ vivant → on n'imprime PAS l'entraînement.

Le module referme son socket 2153 (finally) → pas de conflit avec le fuzzer
(terminal 2) ni le keep-alive (socket PFCP 8805 seulement). Ne pas l'appeler
depuis la boucle keep-alive.

Dépendances : stdlib uniquement.
"""

import glob
import os
import socket
import struct
import time


# ── Constantes GTP-U (TS 29.281) ──────────────────────────────────────────────
_GTPU_PORT     = 2152
_FUZZ_SRC_PORT = 2153
_MT_ECHO_REQ   = 0x01
_MT_ECHO_RSP   = 0x02
_MT_ERROR_IND  = 0x1A
_MT_GPDU       = 0xFF
_FLAGS_NOSEQ   = 0x30            # ver=1, PT=1, E=S=PN=0
_FLAGS_SEQ     = 0x32            # ver=1, PT=1, S=1

_LOG_FAIL_MARKERS = (
    "cannot decode gtpu", "invalid packet", "error indication",
    "no context", "assertion", "runtime error:", "addresssanitizer",
)


# ── Builders paquets ──────────────────────────────────────────────────────────
def _gtpu_echo_request(seq=0):
    return (struct.pack("!BBH", _FLAGS_SEQ, _MT_ECHO_REQ, 4)
            + b"\x00\x00\x00\x00" + struct.pack("!H", seq & 0xFFFF)
            + b"\x00" + b"\x00")


def _ipv4_checksum(hdr):
    s = 0
    for i in range(0, len(hdr), 2):
        s += (hdr[i] << 8) + hdr[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def build_valid_inner_ipv4(src="10.45.0.2", dst="10.45.0.1",
                           sport=2000, dport=3000, payload=b"\x00\x00\x00\x00"):
    """
    Paquet IPv4/UDP bien formé pour l'étage B.

    ATTENTION : les valeurs par défaut sont des PLACEHOLDERS. Sur un TEID
    vivant, si ce 5-tuple ne matche pas le SDF provisionné, l'UPF renvoie
    quand même une Error Indication (rule_find_by_packet == NULL) → faux MORT.
    Passe donc src/dst/sport/dport cohérents avec ton flow description.
    """
    total = 20 + 8 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s",
                      0x45, 0x00, total, 0x0000, 0x0000, 64, 17, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", _ipv4_checksum(hdr)) + hdr[12:]
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return hdr + udp


def _gtpu_gpdu(teid, inner):
    return (struct.pack("!BBH", _FLAGS_NOSEQ, _MT_GPDU, len(inner))
            + struct.pack("!I", teid) + inner)


# ── Log (diff par offset) ─────────────────────────────────────────────────────
def _resolve_log(log_glob):
    hits = glob.glob(log_glob)
    return max(hits, key=os.path.getmtime) if hits else None


def _log_offset(path):
    try:
        return os.path.getsize(path) if path else 0
    except OSError:
        return 0


def _log_new_since(path, prev_off):
    if not path:
        return []
    try:
        with open(path, "rb") as f:
            f.seek(prev_off)
            chunk = f.read().decode("utf-8", "replace").lower()
    except OSError:
        return []
    return [m for m in _LOG_FAIL_MARKERS if m in chunk]


# ── I/O socket ────────────────────────────────────────────────────────────────
def _open_probe_socket(src_port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", src_port))
    return s


def _error_ind_teid(raw):
    """TEID Data I (IE type 16) d'une Error Indication, ou None."""
    body = raw[8:]
    i = 0
    while i < len(body):
        if body[i] == 0x10 and i + 5 <= len(body):
            return struct.unpack("!I", body[i + 1:i + 5])[0]
        i += 1
    return None


def _probe_gpdu(sock, dst, teid, inner, timeout, debug=False):
    """
    Envoie un G-PDU sur `teid` et renvoie 'error_ind' si une Error Indication
    dont le TEID Data I == teid revient avant `timeout`, sinon 'silent'.
    Apparie par TEID → insensible à l'ordre/aux réponses tardives d'une
    autre sonde.
    """
    sock.sendto(_gtpu_gpdu(teid, inner), dst)
    deadline = time.time() + timeout
    while True:
        remaining = deadline - time.time()
        if remaining <= 0:
            return "silent"
        sock.settimeout(remaining)
        try:
            raw, peer = sock.recvfrom(4096)
        except socket.timeout:
            return "silent"
        if len(raw) < 2 or raw[1] != _MT_ERROR_IND:
            if debug:
                mt = raw[1] if len(raw) >= 2 else -1
                print(f"    [preflight] ignore msg_type=0x{mt:02X} de {peer}")
            continue
        bad = _error_ind_teid(raw)
        if debug:
            print(f"    [preflight] Error Indication TEID Data I="
                  f"{'0x%08X' % bad if bad is not None else '?'}")
        if bad is None or bad == teid:
            return "error_ind"
        # Error Indication pour un AUTRE teid (sonde précédente) : on continue.


def _verdict(r_real, r_bogus, markers):
    """Table de vérité pure (testable sans réseau). → (ok: bool, msg: str)."""
    if markers:
        return False, ("log UPF signale : " + ", ".join(sorted(set(markers))))
    if r_real == "silent" and r_bogus == "error_ind":
        return True, "TEID réel matché, UPF émet des Error Indications (hors fenêtre)"
    if r_real == "error_ind" and r_bogus == "error_ind":
        return False, ("G-PDU uplink n'a matché aucun PDR — inner qui ne matche "
                       "pas le SDF/QFI, TEID erroné (--teid ≠ GTPU_KNOWN_TEID), "
                       "ou PDR non installé malgré ACCEPTED. (PAS #4699 : celui-ci "
                       "empoisonne le peer DOWNLINK, jamais exercé en uplink.)")
    if r_real == "silent" and r_bogus == "silent":
        return False, ("INCONCLUSIF — silence sur les deux sondes : très "
                       "probablement la fenêtre de suppression TS23.527 "
                       "(association_interval après (re)démarrage UPF). "
                       "Réessaie dans quelques secondes")
    return False, ("INCONCLUSIF — réponses contradictoires "
                   f"(réel={r_real}, bidon={r_bogus})")


# ── Pré-vol ───────────────────────────────────────────────────────────────────
def preflight_dataplane(upf_gtpu_ip, teid, *, bogus_teid=None,
                        src_port=_FUZZ_SRC_PORT, gtpu_port=_GTPU_PORT,
                        inner_ip=None, timeout=2.0,
                        log_glob="/tmp/open5gs-*/logs/upf.log", debug=False):
    dst = (upf_gtpu_ip, gtpu_port)
    if inner_ip is None:
        inner_ip = build_valid_inner_ipv4()
    if bogus_teid is None:
        bogus_teid = teid ^ 0xFFFFFFFF          # sûrement non provisionné

    print()
    print("─" * 60)
    print(f"[pré-vol] N3 : {src_port} → {upf_gtpu_ip}:{gtpu_port} "
          f"(TEID=0x{teid:08X}, bidon=0x{bogus_teid:08X})")

    try:
        sock = _open_probe_socket(src_port)
    except OSError as e:
        print(f"    ✗ bind du port source {src_port} impossible : {e}")
        print("      (le fuzzer le tient déjà ? il doit être libre ici.)")
        return False

    try:
        # ── Étage A : Echo ────────────────────────────────────────────────────
        sock.sendto(_gtpu_echo_request(), dst)
        sock.settimeout(timeout)
        got_echo = False
        deadline = time.time() + timeout
        while time.time() < deadline:
            sock.settimeout(max(0.01, deadline - time.time()))
            try:
                raw, _ = sock.recvfrom(4096)
            except socket.timeout:
                break
            if len(raw) >= 2 and raw[1] == _MT_ECHO_RSP:
                got_echo = True
                break
        if not got_echo:
            print("    ✗ A) pas d'Echo Response — socket N3 injoignable.")
            print(f"        → vérifie --upf-gtpu ({upf_gtpu_ip}), l'écoute en "
                  f"{gtpu_port}/udp, et le routage.")
            return False
        print(f"    ✓ A) Echo Response — socket N3 vivant ({upf_gtpu_ip}:{gtpu_port}).")

        # ── Étage B : différentiel réel vs bidon ──────────────────────────────
        log_path = _resolve_log(log_glob)
        off0 = _log_offset(log_path)

        r_real = _probe_gpdu(sock, dst, teid, inner_ip, timeout, debug=debug)
        r_bogus = _probe_gpdu(sock, dst, bogus_teid, inner_ip, timeout, debug=debug)

        time.sleep(0.2)                          # laisse l'UPF flusher le log
        markers = _log_new_since(log_path, off0)

        print(f"    · sonde réelle=0x{teid:08X} → {r_real}")
        print(f"    · sonde bidon =0x{bogus_teid:08X} → {r_bogus}")

        ok, msg = _verdict(r_real, r_bogus, markers)
        if ok:
            print(f"    ✓ B) {msg}.")
            print("─" * 60)
            print("    → plan de données confirmé, zone #4491 atteignable.")
        else:
            print(f"    ✗ B) {msg}.")
        return ok

    finally:
        sock.close()


# ── Smoke test autonome ───────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Pré-vol plan de données GTP-U.")
    ap.add_argument("upf_gtpu_ip")
    ap.add_argument("teid", help="ex. 0x00000001")
    ap.add_argument("--bogus-teid", default=None)
    ap.add_argument("--inner-hex", default=None,
                    help="inner IP en hex (doit matcher le SDF). Défaut: placeholder")
    ap.add_argument("--src-port", type=int, default=_FUZZ_SRC_PORT)
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--debug", action="store_true")
    a = ap.parse_args()
    inner = bytes.fromhex(a.inner_hex) if a.inner_hex else None
    bogus = int(a.bogus_teid, 0) if a.bogus_teid else None
    ok = preflight_dataplane(a.upf_gtpu_ip, int(a.teid, 0), bogus_teid=bogus,
                             inner_ip=inner, src_port=a.src_port,
                             timeout=a.timeout, debug=a.debug)
    raise SystemExit(0 if ok else 2)
