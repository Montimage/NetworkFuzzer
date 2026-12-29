#!/usr/bin/env python3
"""
GTP-U (GTPv1-U) Protocol Adapter for RL fuzzing of 5G UPF (N3 interface).

3GPP TS 29.281 — UDP port 2152
Targets:  open5GS ogc-upfd  (N3 interface, process: open5gs-upfd)
          free5GC go-upf    (N3 interface, process: upf)

Attack surface (87 issues, 25+ severe):
  - Unknown TEID G-PDU → should return Error Indication but UPF crashes (open5GS #4123)
  - Zero TEID G-PDU → nil TEID-context deref in open5GS ogs_pfcp_up_sess_find_by_teid()
  - Extension header length=0 → parser infinite loop (open5GS #3891)
  - Extension header chain overflow → heap OOB via declared len > actual (open5GS #3892)
  - Truncated mandatory header (< 8 bytes) → ogs_pkbuf_pull() underread
  - PDU Session Container (0x85) with minimal or truncated extension header
  - Declared Length > payload → OOB read (free5GC #601)
  - Large G-PDU payload → GTP-U reassembly heap exhaustion

GTP-U Header format (mandatory 8 bytes):
  Byte 0: Flags  [VVV=001 | P=1 | R=0 | E | S | PN]
  Byte 1: Message Type
  Bytes 2-3: Length (big-endian, excludes first 8 bytes)
  Bytes 4-7: TEID (big-endian)

Optional 4-byte suffix (if E=1 or S=1 or PN=1):
  Bytes 8-9:  Sequence Number
  Byte 10:    N-PDU Number
  Byte 11:    Next Extension Header Type

Extension Header format (TS 29.281 §5.2.1):
  Byte 0:     Length (in 4-octet units, including this byte and trailer)
  Bytes 1...: Content (Length*4 - 2 bytes)
  Last byte:  Next Extension Header Type
"""

import glob
import os
import random
import socket
import struct
import time
import logging
from typing import Any, Dict, List, Optional, Tuple

from fuzzer.rl.base.protocol_adapter import (
    ProtocolAdapter,
    FieldDefinition,
    StateTransition,
    PayloadTarget,
    FuzzScenario,
    HealthCheckResult,
    register_protocol,
)
from fuzzer.rl.monitor import NfMonitor
from .pfcp_control import PfcpSessionManager

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

GTPU_PORT = 2152
GTPU_RECV_TIMEOUT = 1.5

# Flags byte: VVV=001 (GTPv1), P=1 (GTP not GTP'), R=0
_FLAGS_MINIMAL  = 0x30   # no optional fields
_FLAGS_WITH_SEQ = 0x32   # S=1, sequence number present
_FLAGS_WITH_EXT = 0x34   # E=1, extension header present
_FLAGS_ALL_OPT  = 0x36   # legacy Open5GS: E=1, S=1, PN=0 (free5GC sets PN separately)
_FLAGS_BAD_VER0 = 0x10   # version=0 (invalid)
_FLAGS_BAD_VER7 = 0xF0   # version=7 (invalid)
_FLAGS_PT_ZERO  = 0x20   # PT=0 → GTP' confusion

# Message types  (TS 29.281 Table 6.1-1)
_MSG_ECHO_REQ    = 1
_MSG_ECHO_RESP   = 2
_MSG_ERR_IND     = 26
_MSG_SUPP_EH     = 31
_MSG_END_MARKER  = 254
_MSG_GPDU        = 255

# Extension header types  (TS 29.281 Table 5.2.1-3)
_EH_NONE         = 0x00
_EH_UDP_PORT     = 0x40
_EH_PDCP_PDU     = 0x80
_EH_NR_RAN       = 0x84
_EH_PDU_SESS     = 0x85   # PDU Session Container (TS 29.281 §5.2.2.7); carries QFI/RQI on N3/N9
_EH_PDCP_NUMBER  = 0xC0   # PDCP PDU Number (4G) — was mislabelled PDU Session Container

# TEID sweep targets
_TEID_ZERO    = 0x00000000
_TEID_ONE     = 0x00000001
_TEID_MAX     = 0xFFFFFFFF
_TEID_UNKNOWN = 0xDEADBEEF   # should trigger Error Indication
_TEID_HIGH    = 0x80000000   # sign-flip boundary

# Minimal inner IPv4 ICMP packet (28 bytes) for G-PDU payload
_INNER_PING = (
    b'\x45\x00\x00\x1c'          # IPv4, IHL=5, len=28
    b'\x00\x01\x00\x00'          # ID=1, no frag
    b'\x40\x01\x00\x00'          # TTL=64, proto=ICMP, csum=0
    b'\x7f\x00\x00\x01'          # src=127.0.0.1
    b'\x01\x01\x01\x01'          # dst=1.1.1.1
    b'\x08\x00\x00\x00\x00\x01\x00\x01'  # ICMP echo request
)
_INNER_GARBAGE = b'\xff\xfe\xfd' + b'\xab' * 60   # not a valid IP packet

# Information Elements for Echo Request (TS 29.281 §7.2.1)
# IE Type=14 (Recovery), len=1, restart_counter=0
_IE_RECOVERY = b'\x0e\x00'

# Information Elements for Error Indication (TS 29.281)
# TEID Data I is a TV IE: type + 4-byte TEID, with no length field.
_IE_TEID_DATA_I = 0x10

# GTP-U Peer Address is a TLV IE: type + 2-byte length + address.
_IE_GTPU_PEER_ADDRESS = 0x85


# ---------------------------------------------------------------------------
# Wire format helpers
# ---------------------------------------------------------------------------

def _mandatory_hdr(flags: int, msg_type: int, payload: bytes, teid: int = 0) -> bytes:
    """Build 8-byte mandatory GTP-U header + payload."""
    length = len(payload)
    return struct.pack('>BBHI', flags, msg_type, length, teid) + payload


def _optional_hdr(flags: int, msg_type: int, payload: bytes, teid: int = 0,
                  seq: int = 1, npdu: int = 0, next_eh: int = _EH_NONE) -> bytes:
    """Build mandatory header + optional 4-byte suffix + payload."""
    inner = struct.pack('>HBB', seq, npdu, next_eh) + payload
    length = len(inner)
    return struct.pack('>BBHI', flags, msg_type, length, teid) + inner


def _ext_hdr(eh_type: int, content: bytes, next_eh: int = _EH_NONE) -> bytes:
    """Build a single extension header.  Length is in 4-octet units."""
    raw = content + bytes([next_eh])
    # pad to multiple of 4 minus 2 (length byte + next_eh byte already 2)
    total = len(raw) + 1  # +1 for length field itself
    pad = (4 - (total % 4)) % 4
    raw += b'\x00' * pad
    length_units = (total + pad) // 4
    return bytes([length_units]) + raw


def _g_pdu_with_ext(teid: int, eh_type: int, eh_content: bytes,
                    inner: bytes = _INNER_PING,
                    next_eh: int = _EH_NONE) -> bytes:
    """G-PDU with a single extension header."""
    eh = _ext_hdr(eh_type, eh_content, next_eh)
    return _optional_hdr(_FLAGS_WITH_EXT, _MSG_GPDU,
                         eh + inner, teid=teid,
                         seq=1, npdu=0, next_eh=eh_type)


# ---------------------------------------------------------------------------
# Message builders  (one function per message type)
# ---------------------------------------------------------------------------

def _echo_request(seq: int = 1) -> bytes:
    # With S=1: optional 4-byte suffix (seq, npdu, nextEH) BEFORE IEs per TS 29.281 §5.1
    opt = struct.pack('>HBB', seq, 0, _EH_NONE)
    body = opt + _IE_RECOVERY
    length = len(body)
    return struct.pack('>BBHI', _FLAGS_WITH_SEQ, _MSG_ECHO_REQ, length, 0) + body


def _g_pdu_valid(teid: int = _TEID_ONE) -> bytes:
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, _INNER_PING, teid)


def _g_pdu_unknown_teid() -> bytes:
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, _INNER_PING, _TEID_UNKNOWN)


def _g_pdu_zero_teid() -> bytes:
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, _INNER_PING, _TEID_ZERO)


def _g_pdu_max_teid() -> bytes:
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, _INNER_PING, _TEID_MAX)


def _g_pdu_teid_high() -> bytes:
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, _INNER_PING, _TEID_HIGH)


def _g_pdu_truncated_header() -> bytes:
    """Only 4 bytes — mandatory header is 8; parser must handle short reads."""
    return struct.pack('>BBHI', _FLAGS_MINIMAL, _MSG_GPDU, 20, _TEID_ONE)[:4]


def _g_pdu_empty_payload(teid: int = _TEID_ONE) -> bytes:
    """G-PDU with length=0 — empty inner packet; nil deref in IP header access."""
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, b'', teid)


def _g_pdu_overflow_length(teid: int = _TEID_ONE, extra: int = 30000) -> bytes:
    """Header declares length >> actual bytes sent — OOB read in ogs_pkbuf_pull()."""
    real_payload = _INNER_PING  # 28 bytes
    fake_length = len(real_payload) + extra
    return struct.pack('>BBHI', _FLAGS_MINIMAL, _MSG_GPDU, fake_length, teid) + real_payload


def _g_pdu_large_payload(teid: int = _TEID_ONE) -> bytes:
    """Max-size IPv4/UDP G-PDU (may require IP fragmentation on the path)."""
    # IPv4 max UDP payload: 65535 - 20 (IPv4) - 8 (UDP) = 65507.
    # The mandatory GTP-U header occupies 8 bytes, leaving 65499 inner bytes.
    inner_len = 65507 - 8
    payload = b'\x45\x00' + struct.pack('>H', inner_len) + b'\x00' * (inner_len - 4)
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, payload, teid)


def _g_pdu_garbage_inner(teid: int = _TEID_ONE) -> bytes:
    """G-PDU containing garbage bytes — not a valid IP packet; tests inner-parse guards."""
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, _INNER_GARBAGE, teid)


def _g_pdu_bad_version_zero(teid: int = _TEID_ONE) -> bytes:
    return _mandatory_hdr(_FLAGS_BAD_VER0, _MSG_GPDU, _INNER_PING, teid)


def _g_pdu_bad_version_seven(teid: int = _TEID_ONE) -> bytes:
    return _mandatory_hdr(_FLAGS_BAD_VER7, _MSG_GPDU, _INNER_PING, teid)


def _g_pdu_pt_zero(teid: int = _TEID_ONE) -> bytes:
    """PT=0 means GTP', not GTP-U — version/protocol confusion."""
    return _mandatory_hdr(_FLAGS_PT_ZERO, _MSG_GPDU, _INNER_PING, teid)


def _g_pdu_all_flags(teid: int = _TEID_ONE) -> bytes:
    """Legacy wire format: E=S=1, PN=0 (kept unchanged for Open5GS).

    build_message() emits E=S=PN=1 (0x37) on free5GC instead.
    """
    return _optional_hdr(_FLAGS_ALL_OPT, _MSG_GPDU, _EH_NONE.to_bytes(1, 'big') + _INNER_PING,
                         teid=teid, seq=1, npdu=1, next_eh=_EH_NONE)


def _g_pdu_ext_hdr_zero_len(teid: int = _TEID_ONE) -> bytes:
    """Extension header with length=0 — undefined per spec; likely infinite loop.
    open5GS #3891: ogs_gtpu_extension_header_parse() while(*p) loop with len=0."""
    bad_eh = b'\x00' + b'\x00' + bytes([_EH_NONE])  # length=0
    return _optional_hdr(_FLAGS_WITH_EXT, _MSG_GPDU,
                         bad_eh + _INNER_PING, teid=teid,
                         seq=1, npdu=0, next_eh=_EH_PDU_SESS)


def _g_pdu_ext_hdr_overflow(teid: int = _TEID_ONE) -> bytes:
    """Extension header declares length=255 (1020 bytes) but only 8 bytes present.
    OOB read when parser advances by declared length past buffer end."""
    bad_eh = b'\xff' + b'\x00' * 6 + bytes([_EH_NONE])  # len=255 units
    return _optional_hdr(_FLAGS_WITH_EXT, _MSG_GPDU,
                         bad_eh + _INNER_PING, teid=teid,
                         seq=1, npdu=0, next_eh=_EH_PDU_SESS)


def _g_pdu_ext_hdr_loop(teid: int = _TEID_ONE) -> bytes:
    """Extension header's Next EH Type = same type — creates a parse loop.
    Parser follows next_eh pointers; looping back to self causes infinite iteration."""
    loop_eh = b'\x01' + b'\x00' * 2 + bytes([_EH_PDU_SESS])  # next=self
    return _optional_hdr(_FLAGS_WITH_EXT, _MSG_GPDU,
                         loop_eh + _INNER_PING, teid=teid,
                         seq=1, npdu=0, next_eh=_EH_PDU_SESS)


def _g_pdu_ext_hdr_pdu_sess(teid: int = _TEID_ONE, qfi: int = 1) -> bytes:
    """PDU Session Container (0x85) with UL PDU Session Info (5G SA, N3 uplink).

    pdu_type=1 (UL) is required: open5GS extracts qos_flow_identifier in
    lib/gtp/util.c only when ext_hdesc.array[i].pdu_type ==
    OGS_GTP2_EXTENSION_HEADER_PDU_TYPE_UL_PDU_SESSION_INFORMATION (= 1).
    With pdu_type=0 (DL) the QFI field is silently ignored and the comparison
    pdr->qfi != header_desc.qos_flow_identifier in upf/gtp-path.c is never
    reached. Verified against open5GS v2.7.7 lib/gtp/v2/types.h and
    lib/gtp/util.c.
    """
    # byte0: pdu_type=1 (UL) in bits[7:4] → 0x10; spare in bits[3:0]
    # byte1: QFI in bits[5:0] per ED3(ppi:1, rqi:1, qfi:6) — same layout on
    #        BE and LE hosts because ED3 reversal compensates GCC bitfield order.
    pdu_sess_content = bytes([0x10, qfi & 0x3F])
    return _g_pdu_with_ext(teid, _EH_PDU_SESS, pdu_sess_content)


def _g_pdu_ext_hdr_pdu_sess_short(teid: int = _TEID_ONE) -> bytes:
    """Legacy 'short' name: a minimal 4-byte PDU Session Container EH.

    _ext_hdr() pads the empty input to a full 4-byte extension (length=1),
    producing two zero-valued content octets. This is NOT wire-truncated.
    Actual free5GC EH truncation probes are free5gc_ext_length_byte_missing
    and free5gc_ext_truncated_tail.
    """
    pdu_sess_content = b''  # _ext_hdr() adds two zero content octets
    eh = _ext_hdr(_EH_PDU_SESS, pdu_sess_content, _EH_NONE)
    return _optional_hdr(_FLAGS_WITH_EXT, _MSG_GPDU,
                         eh + _INNER_PING, teid=teid,
                         seq=1, npdu=0, next_eh=_EH_PDU_SESS)


def _g_pdu_ext_hdr_nr_ran(teid: int = _TEID_ONE) -> bytes:
    """NR RAN Container (0x84) extension header — TS 38.425 §5.5.1."""
    nr_ran_content = b'\x00\x00\x00\x00'  # minimal NR RAN container
    return _g_pdu_with_ext(teid, _EH_NR_RAN, nr_ran_content)


def _g_pdu_ext_hdr_chain(teid: int = _TEID_ONE, depth: int = 10) -> bytes:
    """Deep chain of extension headers — tests loop/stack depth in EH traversal."""
    # Build chain from innermost outward
    next_type = _EH_NONE
    chain = b''
    for _ in range(depth):
        content = b'\xAA\xBB'  # 2-byte dummy content
        eh = bytes([1]) + content + bytes([next_type])  # len=1 unit = 4 bytes
        chain = eh + chain
        next_type = _EH_UDP_PORT
    return _optional_hdr(_FLAGS_WITH_EXT, _MSG_GPDU,
                         chain + _INNER_PING, teid=teid,
                         seq=1, npdu=0, next_eh=_EH_UDP_PORT)


def _g_pdu_ext_hdr_unknown_type(teid: int = _TEID_ONE) -> bytes:
    """Extension header with unknown type 0x77 — tests default case handling."""
    return _g_pdu_with_ext(teid, 0x77, b'\xDE\xAD')


def _error_indication(teid: int = _TEID_UNKNOWN,
                      peer_addr: bytes = b'\x7f\x00\x00\x07') -> bytes:
    """Build a GTP-U Error Indication message.

    TEID Data I is a TV IE (type 16): type + 4-byte TEID.
    GTP-U Peer Address is a TLV IE (type 133):
    type + 2-byte length + IPv4/IPv6 address.

    For the UPF to reach the FAR-matching path, the TEID and peer address
    should correspond to the Outer Header Creation configured through PFCP.
    """
    if len(peer_addr) not in (4, 16):
        raise ValueError("peer_addr must be an IPv4 or IPv6 address")

    ie_teid = struct.pack(
        '>BI',
        _IE_TEID_DATA_I,
        teid & 0xffffffff,
    )

    ie_peer = (
        struct.pack(
            '>BH',
            _IE_GTPU_PEER_ADDRESS,
            len(peer_addr),
        )
        + peer_addr
    )

    return _mandatory_hdr(
        _FLAGS_MINIMAL,
        _MSG_ERR_IND,
        ie_teid + ie_peer,
        teid=0,
    )


def _end_marker(teid: int = _TEID_ONE) -> bytes:
    """End Marker (msg_type=254) — signals end of data forwarding for a TEID."""
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_END_MARKER, b'', teid)


def _unknown_msg_type(teid: int = _TEID_ONE) -> bytes:
    """Undefined message type 0x64 (100) — tests default/unknown-type guard."""
    return _mandatory_hdr(_FLAGS_MINIMAL, 0x64, _INNER_PING, teid)


def _supp_ext_hdr_notification() -> bytes:
    """Supported Extension Headers Notification (msg_type=31)."""
    # IE: Extension Header Type List (type=141), len=2, [0x85, 0x84]
    ie_ehlist = b'\x8d\x00\x02' + bytes([_EH_PDU_SESS, _EH_NR_RAN])
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_SUPP_EH, ie_ehlist, teid=0)


def _echo_no_recovery() -> bytes:
    """Echo Request without Recovery IE — tests mandatory-IE absence handling."""
    opt = struct.pack('>HBB', 1, 0, _EH_NONE)   # seq=1, npdu=0, nextEH=0, no IEs
    return struct.pack('>BBHI', _FLAGS_WITH_SEQ, _MSG_ECHO_REQ, len(opt), 0) + opt


# ---------------------------------------------------------------------------
# _MSG_TABLE  maps name → builder
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Inner-IP builders for deep PDR/SDF-filter path (#4491-class probes)
# Require a live PFCP session with SDF-filter PDR (internally provisioned by default).
# Target: lib/pfcp/rule-match.c : ogs_pfcp_pdr_rule_find_by_packet()
# ---------------------------------------------------------------------------

def _ipv4_hdr(proto: int, total_len: int, body: bytes = b'',
              ihl: int = 5, *, src_ip: str, dst_ip: str) -> bytes:
    """Minimal IPv4 header + body, no checksum; explicit inner IP addresses."""
    return struct.pack('>BBHHHBBH4s4s',
        (4 << 4) | ihl,
        0, total_len, 1, 0, 64, proto, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    ) + body


def _g_pdu_inner_ipv4_too_short(teid: int = _TEID_ONE) -> bytes:
    """G-PDU: 10-byte inner IPv4 (< 20B struct ip minimum).
    pdr_rule_find_by_packet reads ip_src/dst/proto without pkbuf->len>=20 check.
    Needs active TEID + PDR with any-IP SDF rule (proto=0).
    """
    inner = b'\x45\x00' + b'\x00' * 8
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, inner, teid)


def _g_pdu_inner_tcp_ihl_oob(teid: int = _TEID_ONE, *,
                                src_ip: str, dst_ip: str) -> bytes:
    """G-PDU: IPv4/TCP IHL=15 (60-byte hdr declared, 20 bytes present).
    rule-match.c: ip_hlen=60 -> tcph=data+60 -> th_sport/th_dport OOB.
    Needs active TEID + PDR with TCP SDF rule (port constraint active).
    """
    inner = (
        b'\x4f\x00\x00\x28'
        b'\x00\x01\x00\x00'
        b'\x40\x06\x00\x00'
        + socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
    )
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, inner, teid)


def _g_pdu_inner_tcp_port_truncated(teid: int = _TEID_ONE, *,
                                    src_ip: str, dst_ip: str) -> bytes:
    """G-PDU: IPv4/TCP — 2 bytes TCP header (sport only, dport absent).
    rule-match.c line 237: th_dport at offset 2 is missing.
    Needs active TEID + PDR with TCP SDF rule checking dst port.
    """
    inner = _ipv4_hdr(6, 22, b'\x30\x39', src_ip=src_ip, dst_ip=dst_ip)
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, inner, teid)


def _g_pdu_inner_udp_port_truncated(teid: int = _TEID_ONE, *,
                                    src_ip: str, dst_ip: str) -> bytes:
    """G-PDU: IPv4/UDP — 2 bytes UDP header (sport only, dport absent).
    rule-match.c line 266: uh_dport at offset 2 is missing.
    Needs active TEID + PDR with UDP SDF rule checking dst port.
    """
    inner = _ipv4_hdr(17, 22, b'\x30\x39', src_ip=src_ip, dst_ip=dst_ip)
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, inner, teid)


def _g_pdu_inner_ipv6_hbh_overflow(teid: int = _TEID_ONE) -> bytes:
    """G-PDU: IPv6 + HBH ip6e_len=255, ip6e_nxt=TCP(6).
    decode_ipv6_header: p += (255<<3)+8=2048 in plen=4 window;
    *proto=6, *hlen=2088 -> tcph=data+2088 -> th_sport/th_dport double OOB.
    Needs active TEID + PDR with IPv6/TCP SDF rule (port constraint).
    """
    inner = (
        struct.pack('>I', (6 << 28)) +
        struct.pack('>HBB', 4, 0, 64) +
        b'\x00' * 16 +
        b'\x00' * 16 +
        b'\x06\xff\x00\x00'
    )
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, inner, teid)


def _g_pdu_inner_ipv6_ext_truncated(teid: int = _TEID_ONE) -> bytes:
    """G-PDU: IPv6 + HBH body 1 byte (ip6e_len absent).
    decode_ipv6_header reads ext->ip6e_len at p+1 past actual data.
    Needs active TEID + PDR with IPv6 SDF rule.
    """
    inner = (
        struct.pack('>I', (6 << 28)) +
        struct.pack('>HBB', 1, 0, 64) +
        b'\x00' * 16 +
        b'\x00' * 16 +
        b'\x3b'
    )
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, inner, teid)


# ---------------------------------------------------------------------------
# free5GC/gtp5g v0.8.10-specific N3 probes.
# Kept separate from _MSG_TABLE so open5GS receives NO additional actions.
# All packets are bounded and well below IPv4 UDP EMSGSIZE limits.
# ---------------------------------------------------------------------------

def _free5gc_echo_s_truncated(optional_bytes: int) -> bytes:
    """Echo Request with S=1 but fewer than 4 optional bytes on the wire.

    The GTP-U length declares the expected 4-byte suffix; the datagram is
    deliberately shorter.  The gtp5g v0.8.10 echo path reads seq_number
    without a separate pskb_may_pull() for the optional header.
    """
    if optional_bytes not in (0, 2):
        raise ValueError('optional_bytes must be 0 or 2')
    optional = struct.pack('>HBB', 1, 0, _EH_NONE)[:optional_bytes]
    return struct.pack('>BBHI', _FLAGS_WITH_SEQ, _MSG_ECHO_REQ, 4, 0) + optional


def _free5gc_ext_chain_bounded(teid: int, src_ip: str, dst_ip: str,
                               depth: int = 64) -> bytes:
    """64 linked headers and a valid UE-origin IPv4/UDP payload (max 128)."""
    if not 1 <= depth <= 128:
        raise ValueError('depth must be in [1, 128]')
    # Keep generic Open5GS chain builder intact; replace only its fixed
    # 127.0.0.1 inner payload with a real PFCP UE/destination flow.
    pkt = _g_pdu_ext_hdr_chain(teid, depth=depth)
    inner = _free5gc_ipv4_udp_with_total_len(
        teid, src_ip, dst_ip, 28)[8:]
    return pkt[:-len(_INNER_PING)] + inner


def _free5gc_ext_boundary(teid: int, actual_ext_bytes: bytes) -> bytes:
    """E=1, next EH=0x85, extension missing or shorter than 4 bytes.

    Unlike the declared GTP-U length tests, the mandatory length matches the
    wire bytes; this isolates the extension-header pskb_may_pull() guards.
    """
    if actual_ext_bytes not in (b'', b'\x01\xaa\xbb'):
        raise ValueError('unsupported boundary case')
    return _optional_hdr(_FLAGS_WITH_EXT, _MSG_GPDU,
                         actual_ext_bytes, teid=teid, next_eh=_EH_PDU_SESS)


def _free5gc_ipv4_udp_with_total_len(teid: int, src_ip: str, dst_ip: str,
                                      ip_total_len: int, version: int = 4) -> bytes:
    """Valid 8B UDP datagram, with one intentionally inconsistent IPv4 field.

    IPv4 checksum is recomputed so the probe isolates total_length/version.
    IP src/dst match the PFCP UE and remote endpoint (unlike _INNER_PING).
    """
    if not 0 <= ip_total_len <= 65535 or not 0 <= version <= 15:
        raise ValueError('IPv4 header field out of range')
    udp = struct.pack('>HHHH', 12345, 33434, 8, 0)  # UDP checksum 0 is legal for IPv4
    inner = bytearray(_ipv4_hdr(17, ip_total_len, udp, src_ip=src_ip, dst_ip=dst_ip))
    inner[0] = (version << 4) | 5
    words = struct.unpack('>10H', inner[:20])
    total = sum(words)
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    struct.pack_into('>H', inner, 10, (~total) & 0xffff)
    return _mandatory_hdr(_FLAGS_MINIMAL, _MSG_GPDU, bytes(inner), teid)


# Separate namespace: none of these actions is available with core='open5gs'.
_FREE5GC_MSG_TABLE: Dict[str, Any] = {
    # #1: Echo Request S bit with absent / partially present sequence suffix.
    'free5gc_echo_s_no_optional': lambda teid, seq: _free5gc_echo_s_truncated(0),
    'free5gc_echo_s_partial_optional': lambda teid, seq: _free5gc_echo_s_truncated(2),
    # #7: bounded 64-extension chain. Generic 10-extension builder is unchanged.
    'free5gc_ext_chain_64': lambda teid, seq, src, dst: _free5gc_ext_chain_bounded(teid, src, dst),
    # #11: missing ext-length byte, or extlen=1 with one byte of trailer absent.
    'free5gc_ext_length_byte_missing': lambda teid, seq: _free5gc_ext_boundary(teid, b''),
    'free5gc_ext_truncated_tail': lambda teid, seq: _free5gc_ext_boundary(teid, b'\x01\xaa\xbb'),
    # #6: existing generic wire builder, exposed under a free5GC-specific name.
    'free5gc_ext_zero_len_regression': lambda teid, seq: _g_pdu_ext_hdr_zero_len(teid),
    # #12: new IPv4 total-length / version probes (existing IHL/ports builders retained).
    'free5gc_inner_ipv4_total_len_short': lambda teid, seq, src, dst: _free5gc_ipv4_udp_with_total_len(teid, src, dst, 12),
    'free5gc_inner_ipv4_total_len_long': lambda teid, seq, src, dst: _free5gc_ipv4_udp_with_total_len(teid, src, dst, 65535),
    'free5gc_inner_ipv4_bad_version': lambda teid, seq, src, dst: _free5gc_ipv4_udp_with_total_len(teid, src, dst, 28, version=5),
}
_FREE5GC_INNER_IPV4_MSGS = frozenset((
    'free5gc_inner_ipv4_total_len_short',
    'free5gc_inner_ipv4_total_len_long',
    'free5gc_inner_ipv4_bad_version',
))
_FREE5GC_UE_IPV4_MSGS = _FREE5GC_INNER_IPV4_MSGS | {'free5gc_ext_chain_64'}


_MSG_TABLE: Dict[str, Any] = {
    'echo_request':               lambda teid, seq: _echo_request(seq),
    'echo_no_recovery':           lambda teid, seq: _echo_no_recovery(),
    'g_pdu_valid':                lambda teid, seq: _g_pdu_valid(teid),
    'g_pdu_unknown_teid':         lambda teid, seq: _g_pdu_unknown_teid(),
    'g_pdu_zero_teid':            lambda teid, seq: _g_pdu_zero_teid(),
    'g_pdu_max_teid':             lambda teid, seq: _g_pdu_max_teid(),
    'g_pdu_teid_high':            lambda teid, seq: _g_pdu_teid_high(),
    'g_pdu_teid_sweep':           lambda teid, seq: _g_pdu_valid(teid),
    'g_pdu_truncated_header':     lambda teid, seq: _g_pdu_truncated_header(),
    'g_pdu_empty_payload':        lambda teid, seq: _g_pdu_empty_payload(teid),
    'g_pdu_overflow_length':      lambda teid, seq: _g_pdu_overflow_length(teid),
    'g_pdu_large_payload':        lambda teid, seq: _g_pdu_large_payload(teid),
    'g_pdu_garbage_inner':        lambda teid, seq: _g_pdu_garbage_inner(teid),
    'g_pdu_bad_version_zero':     lambda teid, seq: _g_pdu_bad_version_zero(teid),
    'g_pdu_bad_version_seven':    lambda teid, seq: _g_pdu_bad_version_seven(teid),
    'g_pdu_pt_zero':              lambda teid, seq: _g_pdu_pt_zero(teid),
    'g_pdu_all_flags':            lambda teid, seq: _g_pdu_all_flags(teid),
    'g_pdu_ext_hdr_zero_len':     lambda teid, seq: _g_pdu_ext_hdr_zero_len(teid),
    'g_pdu_ext_hdr_overflow':     lambda teid, seq: _g_pdu_ext_hdr_overflow(teid),
    'g_pdu_ext_hdr_loop':         lambda teid, seq: _g_pdu_ext_hdr_loop(teid),
    'g_pdu_ext_hdr_pdu_sess':     lambda teid, seq: _g_pdu_ext_hdr_pdu_sess(teid),  # qfi injected in build_message
    'g_pdu_ext_hdr_pdu_sess_short': lambda teid, seq: _g_pdu_ext_hdr_pdu_sess_short(teid),
    'g_pdu_ext_hdr_nr_ran':       lambda teid, seq: _g_pdu_ext_hdr_nr_ran(teid),
    'g_pdu_ext_hdr_chain':        lambda teid, seq: _g_pdu_ext_hdr_chain(teid),
    'g_pdu_ext_hdr_unknown_type': lambda teid, seq: _g_pdu_ext_hdr_unknown_type(teid),
    'error_indication':           lambda teid, seq: _error_indication(teid),
    'end_marker':                 lambda teid, seq: _end_marker(teid),
    'unknown_msg_type':           lambda teid, seq: _unknown_msg_type(teid),
    'supp_ext_hdr_notification':  lambda teid, seq: _supp_ext_hdr_notification(),
    # -- #4491-class (need GTPU_KNOWN_TEID + SDF-filter PDR) --
    'g_pdu_inner_ipv4_too_short':       lambda teid, seq: _g_pdu_inner_ipv4_too_short(teid),
    'g_pdu_inner_tcp_ihl_oob':          lambda teid, seq, ue_ip, remote_ip: _g_pdu_inner_tcp_ihl_oob(teid, src_ip=ue_ip, dst_ip=remote_ip),
    'g_pdu_inner_tcp_port_truncated':   lambda teid, seq, ue_ip, remote_ip: _g_pdu_inner_tcp_port_truncated(teid, src_ip=ue_ip, dst_ip=remote_ip),
    'g_pdu_inner_udp_port_truncated':   lambda teid, seq, ue_ip, remote_ip: _g_pdu_inner_udp_port_truncated(teid, src_ip=ue_ip, dst_ip=remote_ip),
    'g_pdu_inner_ipv6_hbh_overflow':    lambda teid, seq: _g_pdu_inner_ipv6_hbh_overflow(teid),
    'g_pdu_inner_ipv6_ext_truncated':   lambda teid, seq: _g_pdu_inner_ipv6_ext_truncated(teid),
}


# Only these three deep G-PDU builders accept the configured UE/remote IPv4.
_DEEP_UPLINK_IPV4_MSGS = frozenset((
    'g_pdu_inner_tcp_ihl_oob',
    'g_pdu_inner_tcp_port_truncated',
    'g_pdu_inner_udp_port_truncated',
))


def _gtpu_inner_payload(packet: bytes) -> Optional[bytes]:
    """Return the G-PDU inner payload after optional/extension headers.

    Return None on a malformed header: do not infer forwarding from a TEID
    alone. The forwarding observer compares full inner bytes so that repeated
    actions with different fuzzed payloads are not mixed up.
    """
    if len(packet) < 8 or packet[1] != _MSG_GPDU:
        return None
    hdrlen = 8
    if packet[0] & 0x07:  # any of E/S/PN implies 4 optional octets
        if len(packet) < 12:
            return None
        next_eh = packet[11]
        hdrlen = 12
        # A nonzero NEH is parsed even with E=0 on gtp5g v0.8.10.
        for _ in range(128):
            if not next_eh:
                break
            if hdrlen >= len(packet):
                return None
            length = packet[hdrlen] * 4
            if length < 4 or hdrlen + length > len(packet):
                return None
            next_eh = packet[hdrlen + length - 1]
            hdrlen += length
        else:
            return None
    return packet[hdrlen:]


# ---------------------------------------------------------------------------
# Response parser
# ---------------------------------------------------------------------------

def _parse_gtpu_response(data: bytes) -> Dict[str, Any]:
    if not data or len(data) < 8:
        return {'msg_type': 'truncated', 'raw_len': len(data) if data else 0}
    flags, msg_type, length, teid = struct.unpack('>BBHI', data[:8])
    version = (flags >> 5) & 0x7
    return {
        'msg_type':    msg_type,
        'teid':        teid,
        'length':      length,
        'version':     version,
        'has_ext':     bool(flags & 0x04),
        'has_seq':     bool(flags & 0x02),
        'label': {
            1:   'echo_request',
            2:   'echo_response',
            26:  'error_indication',
            254: 'end_marker',
            255: 'g_pdu',
        }.get(msg_type, f'msg_type_{msg_type}'),
    }


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------


@register_protocol('gtpu')
class GtpuAdapter(ProtocolAdapter):
    """GTP-U adapter targeting the UPF N3 interface (UDP 2152).

    STEP 1 — v3 interface port only. This makes the adapter instantiable and
    actually driven by GenericFuzzEnv (compute_reward / get_scenarios /
    recv_data / reset_episode), with UDP transport via get_connection_params.
    Deferred, on purpose:
      * step 2 — UPF process/log monitor (2a/2b) for real crash detection over
                 UDP (silence != crash), mirroring the PFCP adapter;
      * step 3 — fix _EH_PDU_SESS to 0x85 (PDU Session Container) and review the
                 extension-header scenarios.
    Reward here is response-based only.
    """

    PROTOCOL_NAME = 'gtpu'
    DEFAULT_PORT  = GTPU_PORT

    # Fixed local UDP port — like PFCP, the UPF tracks GTP-U peers by (IP, port)
    # for TEID context lookup; a fresh ephemeral port per episode churns peer
    # tables. 2153 is adjacent to GTP-U 2152 and unused.
    LOCAL_GTPU_PORT = 2153

    # TEID values swept by the 'teid' semantic field
    _TEID_VALUES = [
        _TEID_ZERO, _TEID_ONE, 2, 3, 5, 10, 100,
        _TEID_HIGH, _TEID_MAX, _TEID_UNKNOWN,
        0x00000010, 0x00000100, 0x00001000,
    ]
    # Sequence number sweep
    _SEQ_VALUES = [0, 1, 2, 255, 256, 65534, 65535]
    # QFI (6-bit field, bits[5:0] of PDU Session Container byte1).
    # 0=reserved/no-match, 1=nominal, 9=second common test value, 63=max valid.
    # Values ≥64 are clipped by (& 0x3F) in the builder — not useful as boundary.
    _QFI_VALUES = [0, 1, 9, 63]

    def __init__(self, target_host: str = '127.0.0.1',
                 target_port: int = GTPU_PORT, **kwargs):
        self.target_host = target_host
        self.target_port = target_port
        self._core = kwargs.get('core', 'open5gs')
        self._seq = 1
        self._known_teid = int(os.environ.get('GTPU_KNOWN_TEID', str(_TEID_ONE)), 0) & 0xFFFFFFFF
        self._teid_idx = 0
        self._crash_this_step = False      # set by compute_reward, read by the env
        self._warned_empty_log = False

        # Optional internal PFCP state manager.  When enabled by train_protocol,
        # the GTP-U run provisions its own valid PDR/F-TEID instead of relying on
        # an external setup_pfcp_sdf_session.py process + GTPU_KNOWN_TEID export.
        self._auto_pfcp = bool(kwargs.get('auto_pfcp', False))
        # Same UE address for PFCP provisioning and inner uplink packets.
        # With external provisioning, match --ue-ip via pfcp_ue_ip or GTPU_UE_IP.
        self._ue_ip = kwargs.get('pfcp_ue_ip') or os.environ.get('GTPU_UE_IP', '10.45.0.2')
        self._inner_dst_ip = kwargs.get('gtpu_inner_dst_ip') or '1.1.1.1'
        # Opt-in, free5GC Kubernetes only: passive G-PDU capture at the FAR peer
        # (PFCP CP IP, UDP/2152). No packet construction/reward changes.
        observe_forwarding = bool(kwargs.get('observe_forwarding', False))
        runtime = kwargs.get('free5gc_runtime') or kwargs.get('runtime') or 'local'
        if observe_forwarding and not (self._core == 'free5gc' and runtime == 'k8s'):
            raise ValueError('GTP-U forwarding observation requires free5gc k8s')
        self._observe_forwarding = observe_forwarding
        self._forward_sock: Optional[socket.socket] = None
        self._forward_bind_ip = kwargs.get('pfcp_cp_ip') or '192.168.56.1'
        # Forwarded G-PDUs can use a different source IP from the N3 target.
        # Keep an explicit allowlist; optional extra IPs support external PFCP.
        self._forward_source_ips = {self.target_host}
        if self._observe_forwarding:
            pfcp_host = kwargs.get('pfcp_host')
            if pfcp_host:
                self._forward_source_ips.add(pfcp_host)
            self._forward_source_ips.update(
                ip.strip() for ip in os.environ.get('GTPU_FORWARD_SOURCE_IPS', '').split(',')
                if ip.strip()
            )
        self._pfcp = None
        if self._auto_pfcp:
            def _as_int(value, default):
                if value is None:
                    return default
                return int(value, 0) if isinstance(value, str) else int(value)

            self._pfcp = PfcpSessionManager(
                upf_pfcp_host=kwargs.get('pfcp_host') or target_host,
                upf_gtpu_ip=target_host,
                upf_pfcp_port=_as_int(kwargs.get('pfcp_port'), 8805),
                cp_ip=kwargs.get('pfcp_cp_ip', '127.0.0.6'),
                cp_port=_as_int(kwargs.get('pfcp_cp_port'), 8805),
                teid_base=_as_int(kwargs.get('pfcp_teid_base'), 0x10000001),
                cp_seid_base=_as_int(kwargs.get('pfcp_cp_seid_base'), 0xF1000001),
                ue_ip=self._ue_ip,
                sdf=kwargs.get('pfcp_sdf') or 'permit out ip from any to assigned',
                timeout=float(kwargs.get('pfcp_timeout', 5.0)),
                free5gc_ul_ohr=(kwargs.get('core') == 'free5gc'),
            )

        # GTP-U targets the UPF (N3), so crash detection must watch the UPF
        # process + log, NOT UDP reachability: a forwarded G-PDU produces no
        # reply, and a dead UPF looks identical over UDP (silence != crash).
        # NfMonitor accepts protocol 'ngap'|'sbi'; 'sbi' is fine — is_alive /
        # detect_crash / anomaly_score key off process liveness and log severity,
        # not protocol specifics.
        core = kwargs.get('core', 'open5gs')
        # Kubernetes monitoring only for free5GC; Open5GS stays unchanged.
        runtime = (kwargs.get('free5gc_runtime') or kwargs.get('runtime')
                   or 'local')
        if core == 'free5gc' and runtime == 'k8s':
            self._monitor = NfMonitor(
                core=core, primary_nf='UPF', protocol='sbi',
                log_path=kwargs.get('nf_log'), runtime='k8s',
                kubeconfig=kwargs.get('kubeconfig'),
                k8s_namespace=kwargs.get('k8s_namespace'),
            )
        else:
            log_path = kwargs.get('nf_log') or self._resolve_upf_log(core)
            self._monitor = NfMonitor(core=core, primary_nf='UPF',
                                      protocol='sbi', log_path=log_path,
                                      bin_dir=kwargs.get('bin_dir'),
                                      gcov_gcda_dir=kwargs.get('gcov_gcda_dir'),
                                      gcov_src_dir=kwargs.get('gcov_src_dir'))

        # BEGIN PHASE1_GTPU_KERNEL_MONITOR — opt-in, free5GC/k8s GTP-U ONLY.
        # No changes to NfMonitor, PPO reward, crash detection, scenarios or Open5GS.
        self._dmesg_monitor = None
        self._dmesg_cursor = None
        self._dmesg_begin_stats = None
        if bool(kwargs.get('observe_kernel', False)):
            if not (core == 'free5gc' and runtime == 'k8s'):
                raise ValueError('Kernel observability requires GTP-U/free5gc/k8s')
            ssh_host = kwargs.get('kernel_ssh_host')
            if not ssh_host:
                raise ValueError('Kernel observability requires kernel_ssh_host')
            from fuzzer.rl.protocols.gtpu.dmesg_monitor import DmesgMonitor
            self._dmesg_monitor = DmesgMonitor(
                worker_host=ssh_host,
                worker_user=kwargs.get('kernel_ssh_user') or 'vagrant',
                ssh_key=kwargs.get('kernel_ssh_key'),
                ssh_port=int(kwargs.get('kernel_ssh_port') or 22),
                ssh_config=kwargs.get('kernel_ssh_config'),
                jsonl_path=kwargs.get('kernel_jsonl_path'),
            )
            self._dmesg_monitor.start()
            if not self._dmesg_monitor.wait_ready(timeout=10.0):
                self._dmesg_monitor.stop()
                raise ValueError(
                    'DmesgMonitor not ready: check worker SSH config, sudo -n '
                    'and /dev/kmsg permissions (no training started)'
                )
            logger.info('PHASE1 GTP-U kernel monitor ready (passive, no PPO reward)')
        # END PHASE1_GTPU_KERNEL_MONITOR

    # BEGIN PHASE1_GTPU_KERNEL_MONITOR — optional per-message kernel observation.
    def begin_kernel_observation(self, packet: bytes) -> None:
        """Record kernel cursor immediately before this GTP-U message."""
        mon = self._dmesg_monitor
        if mon is None:
            return
        self._dmesg_cursor = mon.snapshot()
        self._dmesg_begin_stats = mon.stats

    def end_kernel_observation(self, packet: bytes, *, step: int,
                               episode: int, message_index: int,
                               is_setup: bool, response: str,
                               message_type: str,
                               action_id: int = 0) -> Optional[Dict[str, Any]]:
        """Write diagnostics only; never alters reward or crash state."""
        mon, cursor = self._dmesg_monitor, self._dmesg_cursor
        self._dmesg_cursor = None
        if mon is None or cursor is None:
            return None
        events = mon.events_since(cursor)
        stats = mon.stats
        before = self._dmesg_begin_stats or {}
        categories = {}
        for event in events:
            categories[event.category] = categories.get(event.category, 0) + 1
        result = {
            'monitor_connected': mon.connected,
            'events': len(events),
            'categories': categories,
            'seq_gaps_delta': stats['seq_gaps'] - before.get('seq_gaps', 0),
            'epipe_events_delta': stats['epipe_events'] - before.get('epipe_events', 0),
            'reconnects_delta': stats['reconnects'] - before.get('reconnects', 0),
            'worker_rebooted': mon.worker_rebooted(cursor),
        }
        mon.log_step(step=step, action=f'gtpu:{response}',
                     episode=episode, events=events,
                     extra={**result, 'message_index': message_index,
                            'is_setup': is_setup, 'response': response,
                            'action_id': action_id})
        return result
    # END PHASE1_GTPU_KERNEL_MONITOR

    @staticmethod
    def _resolve_upf_log(core: str) -> str:
        """Locate the UPF log: most recently modified /tmp/open5gs-*-logs/*upf*.log."""
        if core == 'open5gs':
            candidates = glob.glob('/tmp/open5gs-*-logs/*upf*.log')
            if candidates:
                return max(candidates, key=os.path.getmtime)
            return '/tmp/open5gs-v2.7.7-logs/upf.log'
        return '/tmp/free5gc-logs/upf.log'

    # ── Identity / transport ──────────────────────────────────────────────────

    @property
    def protocol_name(self) -> str:
        return 'gtpu'

    @property
    def default_port(self) -> int:
        return GTPU_PORT

    def get_connection_params(self) -> Dict[str, Any]:
        return {'socket_type': 'udp', 'use_ssl': False,
                'udp_local_port': self.LOCAL_GTPU_PORT}

    # ── Runtime PFCP state for stateful/deep GTP-U fuzzing ───────────────────

    def prepare_runtime_state(self) -> None:
        """Provision a valid PDR/F-TEID before GenericFuzzEnv builds actions."""
        if self._pfcp is not None:
            self._known_teid = self._pfcp.ensure_session()
            logger.info("GTP-U runtime TEID = 0x%08x", self._known_teid)
        if self._observe_forwarding and self._forward_sock is None:
            listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                # No SO_REUSEPORT: two listeners must not split forwarded PDUs.
                listener.bind((self._forward_bind_ip, GTPU_PORT))
                listener.setblocking(False)
            except OSError:
                listener.close()
                raise RuntimeError(
                    f'Cannot observe forwarding on {self._forward_bind_ip}:{GTPU_PORT}; '
                    'stop any existing UDP/2152 observer and check the bind IP'
                )
            self._forward_sock = listener
            logger.info('GTP-U forwarding observer bound to %s:%d; allowed source IPs: %s',
                        self._forward_bind_ip, GTPU_PORT,
                        ', '.join(sorted(self._forward_source_ips)))

    def begin_forwarding_observation(self, packet: bytes) -> None:
        """Discard stale datagrams before sending each G-PDU (opt-in only)."""
        sock = self._forward_sock
        if sock is None or len(packet) < 8 or packet[1] != _MSG_GPDU:
            return
        for _ in range(4096):
            try:
                sock.recvfrom(65535)
            except BlockingIOError:
                break

    def end_forwarding_observation(self, packet: bytes) -> Optional[bool]:
        """Return whether the exact inner G-PDU was observed via the FAR peer.

        False means *not observed during this receive window*, NOT proven
        rejected; the UDP forwarding path may be delayed or redirected.
        None means not applicable (e.g. Echo) or observation disabled.
        """
        sock = self._forward_sock
        if sock is None or len(packet) < 8 or packet[1] != _MSG_GPDU:
            return None
        expected_inner = _gtpu_inner_payload(packet)
        observed = False
        for _ in range(4096):
            try:
                received, addr = sock.recvfrom(65535)
            except BlockingIOError:
                break
            if addr[0] not in self._forward_source_ips or len(received) < 8:
                continue
            # Match full packet (fast path), or identical inner G-PDU payload.
            # The latter tolerates a FAR rewriting the outer GTP-U header/TEID.
            if received == packet or (
                    expected_inner is not None
                    and _gtpu_inner_payload(received) == expected_inner):
                observed = True
        return observed

    def build_runtime_error_indication(self) -> bytes:
        """Build Error Indication matching the active PFCP FAR."""
        if self._pfcp is not None and self._pfcp.current_teid is not None:
            teid = self._pfcp.current_teid
            peer = socket.inet_aton(self._pfcp.cp_ip)
            return _error_indication(teid, peer)

        return _error_indication(
            self._known_teid,
            socket.inet_aton(self.target_host)
        )

    def on_target_restart(self) -> None:
        """Recreate PFCP state after GenericFuzzEnv restarts the UPF."""
        if self._pfcp is not None:
            self._known_teid = self._pfcp.reprovision()
            logger.info("GTP-U runtime TEID after restart = 0x%08x", self._known_teid)

    def close(self) -> None:
        # BEGIN PHASE1_GTPU_KERNEL_MONITOR — release SSH reader on env.close().
        if self._dmesg_monitor is not None:
            self._dmesg_monitor.stop()
            self._dmesg_monitor = None
        # END PHASE1_GTPU_KERNEL_MONITOR
        if self._forward_sock is not None:
            self._forward_sock.close()
            self._forward_sock = None
        if self._pfcp is not None:
            self._pfcp.close(cleanup=True)

    # ── Grammar ───────────────────────────────────────────────────────────────

    def get_semantic_fields(self) -> List[FieldDefinition]:
        return self._field_definitions()

    def get_mutation_values(self, field_name: str) -> List[Any]:
        return {'teid': self._TEID_VALUES,
                'seq_num': self._SEQ_VALUES,
                'qfi': self._QFI_VALUES}.get(field_name, [])

    def get_state_transitions(self) -> List[StateTransition]:
        return self._state_transitions()

    def get_payload_targets(self) -> List[PayloadTarget]:
        return self._payload_targets()

    def get_message_types(self) -> List[str]:
        names = list(_MSG_TABLE.keys())
        if self._core == 'free5gc':
            # Inner-IP probes need a real TEID/PDR.  Do not offer them otherwise.
            external_ready = (
                os.environ.get('GTPU_DEEP_READY', '0').strip().lower() in ('1', 'true', 'yes')
                and bool(os.environ.get('GTPU_KNOWN_TEID', '').strip())
            )
            deep_ready = self._auto_pfcp or external_ready
            names.extend(name for name in _FREE5GC_MSG_TABLE
                         if deep_ready or name not in _FREE5GC_INNER_IPV4_MSGS)
        return names

    # ── Message construction ──────────────────────────────────────────────────

    def build_message(self, message_type: str,
                      fields: Dict[str, Any],
                      payloads: Dict[str, bytes]) -> bytes:
        fields = fields or {}
        payloads = payloads or {}
        # The 'teid'/'seq_num' semantic fields carry ACTUAL values (from their
        # valid/boundary sets) — used directly, no index indirection.
        teid = int(fields.get('teid', self._known_teid)) & 0xFFFFFFFF
        seq  = int(fields.get('seq_num', 1)) & 0xFFFF
        qfi  = int(fields.get('qfi', 1)) & 0x3F

        # Deep probes must always use the registered TEID (self._known_teid).
        # Semantic/boundary teid mutations (0x0, 0xDEADBEEF, 0xFFFFFFFF …)
        # would miss the PFCP session and fall back to the lookup-miss path.
        if message_type.startswith('g_pdu_inner_') or (
            self._core == 'free5gc' and message_type in _FREE5GC_MSG_TABLE
            and message_type not in ('free5gc_echo_s_no_optional',
                                     'free5gc_echo_s_partial_optional')
        ):
            teid = self._known_teid
            logger.info("GTPU_DEEP_ACTION %s teid=0x%08x", message_type, teid)

        # Explicitly reject free5GC-only action names when using Open5GS.
        if message_type in _FREE5GC_MSG_TABLE and self._core != 'free5gc':
            raise ValueError(f'{message_type} requires core=free5gc')
        builder = _MSG_TABLE.get(message_type)
        if builder is None and self._core == 'free5gc':
            builder = _FREE5GC_MSG_TABLE.get(message_type)
        if builder is None:
            logger.warning('Unknown GTP-U message type: %s', message_type)
            return _echo_request(seq)
        try:
            if self._core == 'free5gc' and message_type == 'g_pdu_all_flags':
                # Preserve Open5GS's legacy 0x36 builder. For free5GC, exercise
                # E=S=PN=1 (0x37) with a well-formed inner IP matching the PFCP
                # UE/SDF reference flow; the PN flag itself is the variable.
                ue_ip = self._pfcp.ue_ip if self._pfcp is not None else self._ue_ip
                inner = _free5gc_ipv4_udp_with_total_len(
                    teid, ue_ip, self._inner_dst_ip, 28)[8:]
                pkt = _optional_hdr(
                    _FLAGS_ALL_OPT | 0x01, _MSG_GPDU, inner,
                    teid=teid, seq=seq, npdu=1, next_eh=_EH_NONE)
            elif message_type == 'error_indication':
                pkt = self.build_runtime_error_indication()
                logger.info(
                    "GTPU_ERROR_INDICATION_RUNTIME teid=0x%08x peer=%s",
                    self._pfcp.current_teid
                    if self._pfcp is not None and self._pfcp.current_teid is not None
                    else self._known_teid,
                    self._pfcp.cp_ip if self._pfcp is not None else self.target_host,
                )
            elif message_type == 'g_pdu_ext_hdr_pdu_sess':
                pkt = _g_pdu_ext_hdr_pdu_sess(teid, qfi)
                logger.debug(
                    'GTPU_PDU_SESS teid=0x%08x qfi=%d', teid, qfi,
                )
            elif message_type in _DEEP_UPLINK_IPV4_MSGS or message_type in _FREE5GC_UE_IPV4_MSGS:
                ue_ip = self._pfcp.ue_ip if self._pfcp is not None else self._ue_ip
                pkt = builder(teid, seq, ue_ip, self._inner_dst_ip)
                logger.debug('GTPU_DEEP_IPV4 src=%s dst=%s', ue_ip, self._inner_dst_ip)
            else:
                pkt = builder(teid, seq)
        except Exception as e:
            logger.warning('GTP-U build_message(%s) failed: %s', message_type, e)
            if message_type in _FREE5GC_MSG_TABLE:
                raise  # Do not silently replace a free5GC probe by an Echo.
            return _echo_request(seq)

        # free5GC only: use the PFCP-provisioned UE IP in reference G-PDUs.
        # Keep Open5GS reference packets unchanged.
        if (
            self._core == 'free5gc'
            and len(pkt) >= 8
            and pkt[1] == _MSG_GPDU
            and pkt.endswith(_INNER_PING)
        ):
            ue_ip = self._pfcp.ue_ip if self._pfcp is not None else self._ue_ip
            inner_ref = bytearray(_INNER_PING)
            inner_ref[12:16] = socket.inet_aton(ue_ip)
            pkt = pkt[:-len(_INNER_PING)] + bytes(inner_ref)

        # Optional inner-IP payload override for G-PDU messages.
        inner = payloads.get('inner_ip')
        if (
            inner
            and len(pkt) >= 8
            and message_type.startswith('g_pdu')
            and not message_type.startswith('g_pdu_inner_')
        ):
            hdr = pkt[:8]
            hdr = hdr[:2] + struct.pack('>H', len(inner)) + hdr[4:]
            return hdr + inner
        return pkt

    # ── Transport recv (the env owns the socket and the send) ─────────────────

    def recv_data(self, sock: Any, timeout: float, buf_size: int = 65535) -> bytes:
        sock.settimeout(timeout)
        try:
            data, _ = sock.recvfrom(buf_size)
            return data
        except socket.timeout:
            return b''
        except OSError:
            # Preserve real socket errors on free5GC Kubernetes.
            if (getattr(self._monitor, '_core', None) == 'free5gc'
                    and getattr(self._monitor, '_runtime', None) == 'k8s'):
                raise
            return b''
        except Exception:
            return b''

    # ── Response handling / reward ────────────────────────────────────────────

    # The generic env classifies responses via parsed['type'] (default
    # 'unknown') and counts successes via parsed['success']. Expose both, like
    # the other v3 adapters, otherwise every response falls into 'unknown'.
    _SUCCESS_LABELS = ('echo_response', 'error_indication', 'end_marker', 'g_pdu')

    def parse_response(self, data: Optional[bytes]) -> Dict[str, Any]:
        if not data:                        # None or b'' (timeout / no reply)
            return {'type': 'no_response', 'success': False,
                    'label': 'timeout', 'msg_type': 'no_response'}
        parsed = _parse_gtpu_response(data)
        label = parsed.get('label', 'unknown')
        parsed['type'] = label
        parsed['success'] = label in self._SUCCESS_LABELS
        return parsed

    def is_interesting_response(self, response: Dict[str, Any]) -> Tuple[bool, float]:
        rtype = response.get('type', response.get('label', 'timeout'))
        if rtype in ('timeout', 'no_response', 'closed'):
            return False, 0.0
        if rtype == 'error_indication':
            return True, 1.0
        if rtype in ('end_marker', 'truncated', 'g_pdu'):
            return True, 0.6
        if rtype == 'echo_response':
            return True, 0.3
        return True, 0.4

    def compute_reward(self, response: Dict[str, Any], response_time_ms: float,
                       field_mutations: Dict[str, Any],
                       payload_injections: Dict[str, bytes],
                       log_snapshot: int = 0) -> float:
        # Authoritative crash signal for GTP-U = UPF process death (UDP silence
        # is NOT). Cache it so the env's 2b hook can promote it to a counted
        # crash without a second pgrep; when down, the env applies the deduped
        # crash reward + corpus, so return 0 here to avoid double-counting.
        self._crash_this_step = self._monitor.detect_crash()
        if self._crash_this_step:
            return 0.0

        reward = 0.0

        # Log-anomaly reward, scoped to lines written SINCE the snapshot so a
        # FATAL/assert produced by THIS request is rewarded (and cannot be farmed
        # across steps). anomaly_score weights fatal/assert lines near 1.0. This
        # is the DOMINANT signal for GTP-U: most malformed G-PDUs get no reply,
        # so the useful gradient comes from the UPF log, not the wire.
        if log_snapshot > 0:
            new_lines = self._monitor.lines_since_snapshot(log_snapshot)
            score = self._monitor.anomaly_score(lines=new_lines)
            if score > 0:
                reward += min(score * 60.0, 60.0)

        rtype = response.get('type', response.get('label', 'timeout'))

        # No reply is NORMAL for a forwarded/malformed G-PDU over UDP — small
        # baseline, no silence-farming bonus and no penalty spiral.
        if rtype in ('no_response', 'timeout', 'closed'):
            return reward + 0.1

        reward += {
            'echo_response':    0.5,   # target alive (liveness, not depth)
            'error_indication': 3.0,   # UPF processed unknown TEID and replied — depth
            'g_pdu':            1.0,   # unexpected G-PDU echoed back
            'truncated':        1.0,   # malformed reply — parser reached our code
            'end_marker':       1.5,   # state change triggered
        }.get(rtype, 0.5)

        # Slow response bonus (possible resource exhaustion under this input).
        if response_time_ms > 200:
            reward += 10.0
        elif response_time_ms > 100:
            reward += 5.0

        return reward

    # ── Health check (Echo probe; monitor-based liveness is step 2) ───────────

    def check_health(self, host: str = None, port: int = None,
                     timeout: float = 5.0) -> HealthCheckResult:
        host = host or self.target_host
        port = port or self.target_port
        # Authoritative liveness = UPF process, not UDP reachability. A dead UPF
        # and a live-but-silent UPF look identical over UDP, so the process check
        # is what lets the env distinguish a crash (process_alive=False) from
        # ordinary silence (a forwarded G-PDU simply produces no reply).
        if not self._monitor.is_alive('UPF'):
            return HealthCheckResult(
                is_healthy=False, latency_ms=0.0,
                error='UPF process not running',
                details={'process_alive': False})

        # Process alive → probe with Echo for latency, but never report the UPF
        # as down just because UDP is silent.
        start = time.time()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, 'SO_REUSEPORT'):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            try:
                sock.bind(('', self.LOCAL_GTPU_PORT))
            except OSError:
                pass
            sock.settimeout(timeout)
            sock.sendto(_echo_request(seq=0xFFFF), (host, port))
            try:
                resp, _ = sock.recvfrom(65535)
                parsed = _parse_gtpu_response(resp)
                return HealthCheckResult(
                    is_healthy=True,
                    latency_ms=(time.time() - start) * 1000,
                    details={'process_alive': True, 'echo': parsed.get('label')})
            except socket.timeout:
                return HealthCheckResult(
                    is_healthy=True,
                    latency_ms=(time.time() - start) * 1000,
                    details={'process_alive': True,
                             'note': 'no echo reply — UPF process is up'})
        except OSError as e:
            # Local socket error, not UPF death (process check already passed).
            return HealthCheckResult(is_healthy=True, latency_ms=0.0,
                                     details={'process_alive': True,
                                              'socket_error': str(e)})
        finally:
            if sock is not None:
                sock.close()

    # ── Episode lifecycle ─────────────────────────────────────────────────────

    def reset_episode(self) -> None:
        self._seq = 1
        if self._pfcp is not None and self._pfcp.current_teid is not None:
            self._known_teid = self._pfcp.current_teid
        else:
            self._known_teid = int(os.environ.get('GTPU_KNOWN_TEID', str(_TEID_ONE)), 0) & 0xFFFFFFFF
        self._teid_idx = 0
        self._crash_this_step = False
        self._monitor.reset_episode()

    def pre_request_snapshot(self) -> int:
        """Snapshot the UPF log position before a request so compute_reward
        scores only the lines produced by THIS request (no cross-request lag)."""
        pos = self._monitor.snapshot_log_position()
        if pos == 0 and not self._warned_empty_log:
            self._warned_empty_log = True
            logger.warning("UPF log snapshot is 0 — verify the log path resolves to "
                           "a live UPF log; crash/anomaly reward depends on it.")
        return pos

    # ── Scenarios ─────────────────────────────────────────────────────────────

    def get_scenarios(self) -> List[FuzzScenario]:
        api = 'GTPU_N3'
        base = [
            FuzzScenario(
                name='gtpu_unknown_teid_flood', target_api=api,
                setup_messages=[], fuzz_message='g_pdu_unknown_teid',
                description='Flood UPF with unknown-TEID G-PDUs — crash or Error Indication storm',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_ext_hdr_zero_len', target_api=api,
                setup_messages=['echo_request'], fuzz_message='g_pdu_ext_hdr_zero_len',
                description='Extension header length=0 crash probe (open5GS #3891)',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_ext_hdr_overflow', target_api=api,
                setup_messages=['echo_request'], fuzz_message='g_pdu_ext_hdr_overflow',
                description='Extension header OOB-read probe (open5GS #3892)',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_pdu_sess_short', target_api=api,
                setup_messages=[], fuzz_message='g_pdu_ext_hdr_pdu_sess_short',
                description='Legacy short-named PDU Session Container: 4-byte EH, zero-filled body (not truncated)',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_overflow_length', target_api=api,
                setup_messages=[], fuzz_message='g_pdu_overflow_length',
                description='Declared length overflow → OOB read',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_teid_sweep', target_api=api,
                setup_messages=['echo_request'], fuzz_message='g_pdu_teid_sweep',
                description='Sweep TEID values via the semantic field — find allocated TEIDs',
                relevant_fields=['teid']),
            FuzzScenario(
                name='gtpu_end_marker_race', target_api=api,
                setup_messages=['end_marker'], fuzz_message='g_pdu_valid',
                description='End Marker then G-PDU on same TEID — dangling reference',
                relevant_fields=['teid']),
        ]
        if self._core == 'free5gc':
            base.extend([
                FuzzScenario(
                    name='gtpu_free5gc_echo_s_no_optional', target_api=api,
                    setup_messages=[], fuzz_message='free5gc_echo_s_no_optional',
                    description='gtp5g v0.8.10: Echo S=1, optional 4-byte suffix absent',
                    relevant_fields=[]),
                FuzzScenario(
                    name='gtpu_free5gc_echo_s_partial_optional', target_api=api,
                    setup_messages=[], fuzz_message='free5gc_echo_s_partial_optional',
                    description='gtp5g v0.8.10: Echo S=1, only 2/4 optional bytes present',
                    relevant_fields=[]),
                FuzzScenario(
                    name='gtpu_free5gc_ext_chain_64', target_api=api,
                    setup_messages=[], fuzz_message='free5gc_ext_chain_64',
                    description='64 linked extension headers, bounded packet size',
                    relevant_fields=[]),
                FuzzScenario(
                    name='gtpu_free5gc_ext_length_byte_missing', target_api=api,
                    setup_messages=[], fuzz_message='free5gc_ext_length_byte_missing',
                    description='E=1 and next EH nonzero, but no extension-length byte',
                    relevant_fields=[]),
                FuzzScenario(
                    name='gtpu_free5gc_ext_truncated_tail', target_api=api,
                    setup_messages=[], fuzz_message='free5gc_ext_truncated_tail',
                    description='Extension declares 4 bytes, only 3 supplied',
                    relevant_fields=[]),
                FuzzScenario(
                    name='gtpu_free5gc_ext_zero_len_regression', target_api=api,
                    setup_messages=[], fuzz_message='free5gc_ext_zero_len_regression',
                    description='Regression for gtp5g #74: zero extension length',
                    relevant_fields=[]),
            ])

        # GTPU_N3_DEEP needs a real PDR/F-TEID.  Prefer the internal PFCP
        # manager; keep the old env-var path as a backwards-compatible fallback.
        external_ready = (
            os.environ.get('GTPU_DEEP_READY', '0').strip().lower() in ('1', 'true', 'yes')
            and bool(os.environ.get('GTPU_KNOWN_TEID', '').strip())
        )
        if not (self._auto_pfcp or external_ready):
            return base

        deep = [
            FuzzScenario(
                name='gtpu_4491_ipv4_too_short', target_api='GTPU_N3_DEEP',
                setup_messages=[], fuzz_message='g_pdu_inner_ipv4_too_short',
                description='Deep: truncated IPv4 inner (<20B). Needs GTPU_KNOWN_TEID + any-IP SDF rule.',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_4491_tcp_ihl_oob', target_api='GTPU_N3_DEEP',
                setup_messages=[], fuzz_message='g_pdu_inner_tcp_ihl_oob',
                description='Deep: IHL=15 -> ip_hlen=60 -> tcph OOB. Needs GTPU_KNOWN_TEID + TCP SDF rule.',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_4491_udp_port_truncated', target_api='GTPU_N3_DEEP',
                setup_messages=[], fuzz_message='g_pdu_inner_udp_port_truncated',
                description='Deep: UDP 2B header, uh_dport absent. Needs GTPU_KNOWN_TEID + UDP SDF rule.',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_4491_tcp_port_truncated', target_api='GTPU_N3_DEEP',
                setup_messages=[], fuzz_message='g_pdu_inner_tcp_port_truncated',
                description='Deep: TCP 2B header, th_dport absent. Needs GTPU_KNOWN_TEID + TCP SDF rule.',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_4491_ipv6_hbh_overflow', target_api='GTPU_N3_DEEP',
                setup_messages=[], fuzz_message='g_pdu_inner_ipv6_hbh_overflow',
                description='Deep: HBH ip6e_len=255 ip6e_nxt=TCP -> hlen=2088 double OOB. Needs GTPU_KNOWN_TEID + IPv6/TCP SDF rule.',
                relevant_fields=[]),
            FuzzScenario(
                name='gtpu_4491_ipv6_ext_truncated', target_api='GTPU_N3_DEEP',
                setup_messages=[], fuzz_message='g_pdu_inner_ipv6_ext_truncated',
                description='Deep: HBH 1B body, ip6e_len absent. Needs GTPU_KNOWN_TEID + IPv6 SDF rule.',
                relevant_fields=[]),
        ]
        if self._core == 'free5gc':
            deep.extend([
                FuzzScenario(
                    name='gtpu_free5gc_inner_ipv4_total_len_short',
                    target_api='GTPU_N3_DEEP', setup_messages=[],
                    fuzz_message='free5gc_inner_ipv4_total_len_short',
                    description='Live PDR: IPv4 total_length=12 with 28 actual bytes',
                    relevant_fields=[]),
                FuzzScenario(
                    name='gtpu_free5gc_inner_ipv4_total_len_long',
                    target_api='GTPU_N3_DEEP', setup_messages=[],
                    fuzz_message='free5gc_inner_ipv4_total_len_long',
                    description='Live PDR: IPv4 total_length=65535 with 28 actual bytes',
                    relevant_fields=[]),
                FuzzScenario(
                    name='gtpu_free5gc_inner_ipv4_bad_version',
                    target_api='GTPU_N3_DEEP', setup_messages=[],
                    fuzz_message='free5gc_inner_ipv4_bad_version',
                    description='Live PDR: inner IPv4 version=5, otherwise 28-byte UDP',
                    relevant_fields=[]),
            ])
        return base + deep


    def detect_log_panic(self, log_snapshot: int):
        """Return panic signature from UPF log since snapshot, or None."""
        if not log_snapshot or self._monitor is None:
            return None
        try:
            lines = self._monitor.lines_since_snapshot(log_snapshot)
            return self._monitor.detect_panic_in_lines(lines) if lines else None
        except Exception:
            return None

    def step_log_signature(self, log_snapshot: int):
        """Stable hash of UPF file:line locations logged since snapshot."""
        if not log_snapshot or self._monitor is None:
            return None
        try:
            lines = self._monitor.lines_since_snapshot(log_snapshot)
            if not lines:
                return None
            locs = sorted(set(self._monitor.extract_file_lines(lines)))
            return str(hash(tuple(locs)) & 0xFFFFFFFF) if locs else None
        except Exception:
            return None

    def _field_definitions(self) -> List[FieldDefinition]:
        return [
            FieldDefinition(
                name='teid',
                offset=4, size=4, encoding='uint32_be',
                # First valid value is the runtime PFCP-provisioned TEID so
                # non-mutating state/scenario actions also use a live tunnel.
                valid_values=[self._known_teid, 2, 3],
                boundary_values=[_TEID_ZERO, _TEID_HIGH, _TEID_MAX, _TEID_UNKNOWN],
                description='GTP-U TEID (0=null deref, max=OOB, high=sign-flip)',
            ),
            FieldDefinition(
                name='seq_num',
                offset=8, size=2, encoding='uint16_be',
                valid_values=[1, 2],
                boundary_values=[0, 255, 256, 65534, 65535],
                description='GTP-U sequence number in optional header',
            ),
            FieldDefinition(
                name='qfi',
                offset=None, size=1, encoding='uint8',
                valid_values=[1, 9],
                boundary_values=[0, 63],
                description=(
                    'PDU Session Container QFI (6-bit, bits[5:0] of byte1). '
                    'pdu_type=1 (UL, byte0=0x10) is required for open5GS to '
                    'extract this field (lib/gtp/util.c). Exercises '
                    'pdr->qfi != header_desc.qos_flow_identifier in '
                    'upf/gtp-path.c. Known-informed hint: QFI=0 has no '
                    'matching PDR; QFI matching the provisioned PFCP PDR '
                    'exercises the forwarding path.'
                ),
            ),
        ]

    def _state_transitions(self) -> List[StateTransition]:
        # Base transitions — always in action space.
        base = [
            # -- TEID attacks --
            StateTransition('g_pdu_unknown_teid',
                            ['g_pdu_unknown_teid'],
                            'G-PDU unknown TEID → should trigger Error Indication, may crash'),
            StateTransition('g_pdu_zero_teid',
                            ['g_pdu_zero_teid'],
                            'G-PDU TEID=0 → nil context deref in TEID lookup'),
            StateTransition('g_pdu_max_teid',
                            ['g_pdu_max_teid'],
                            'G-PDU TEID=0xFFFFFFFF → array OOB in TEID hash'),
            StateTransition('g_pdu_teid_high',
                            ['g_pdu_teid_high'],
                            'G-PDU TEID=0x80000000 → sign-flip boundary'),
            StateTransition('g_pdu_teid_sweep',
                            ['g_pdu_teid_sweep'],
                            'G-PDU with RL-selected TEID value'),
            # -- Header attacks --
            StateTransition('truncated_header',
                            ['g_pdu_truncated_header'],
                            'Packet shorter than 8-byte mandatory header'),
            StateTransition('empty_payload',
                            ['g_pdu_empty_payload'],
                            'G-PDU length=0 — nil deref in inner IP header access'),
            StateTransition('overflow_length',
                            ['g_pdu_overflow_length'],
                            'Declared length >> actual payload — OOB read'),
            StateTransition('bad_version_zero',
                            ['g_pdu_bad_version_zero'],
                            'Version=0 in flags byte — version check bypass'),
            StateTransition('bad_version_seven',
                            ['g_pdu_bad_version_seven'],
                            'Version=7 in flags byte — out-of-range version'),
            StateTransition('pt_zero',
                            ['g_pdu_pt_zero'],
                            'PT=0 (GTP\') in G-PDU — protocol type confusion'),
            StateTransition('all_opt_flags',
                            ['g_pdu_all_flags'],
                            'Open5GS legacy: E=S=1, PN=0; free5GC: E=S=PN=1 (0x37)'),
            # -- Extension header attacks --
            StateTransition('ext_hdr_zero_len',
                            ['g_pdu_ext_hdr_zero_len'],
                            'Extension header length=0 → infinite parse loop (#3891)'),
            StateTransition('ext_hdr_overflow',
                            ['g_pdu_ext_hdr_overflow'],
                            'Extension header declares length=255 units → heap OOB (#3892)'),
            StateTransition('ext_hdr_loop',
                            ['g_pdu_ext_hdr_loop'],
                            'Extension header next-type = self → circular parse loop'),
            StateTransition('ext_hdr_pdu_sess',
                            ['g_pdu_ext_hdr_pdu_sess'],
                            'PDU Session Container (0x85) — 5G SA extension header'),
            StateTransition('ext_hdr_pdu_sess_short',
                            ['g_pdu_ext_hdr_pdu_sess_short'],
                            'Legacy minimal 4-byte PDU Session Container EH, zero-filled body (not truncated)'),
            StateTransition('ext_hdr_nr_ran',
                            ['g_pdu_ext_hdr_nr_ran'],
                            'NR RAN Container (0x84) — TS 38.425 extension header'),
            StateTransition('ext_hdr_chain',
                            ['g_pdu_ext_hdr_chain'],
                            'Chained extension headers (depth=10) — traversal exhaustion'),
            StateTransition('ext_hdr_unknown_type',
                            ['g_pdu_ext_hdr_unknown_type'],
                            'Unknown extension header type 0x77 — default-case guard'),
            # -- Payload attacks --
            StateTransition('large_payload',
                            ['g_pdu_large_payload'],
                            '64 KB inner payload — GTP-U reassembly / heap exhaustion'),
            StateTransition('garbage_inner',
                            ['g_pdu_garbage_inner'],
                            'Inner packet is not valid IP — inner-parse guard'),
            # -- Control messages --
            StateTransition('echo_valid',
                            ['echo_request'],
                            'Valid Echo Request — baseline health probe'),
            StateTransition('echo_no_recovery_ie',
                            ['echo_no_recovery'],
                            'Echo Request without Recovery IE — mandatory-IE absence'),
            StateTransition('error_indication_inject',
                            ['error_indication'],
                            'Error Indication injected towards UPF — reverse role'),
            StateTransition('end_marker_inject',
                            ['end_marker'],
                            'End Marker for known TEID — session-teardown race'),
            StateTransition('unknown_msg',
                            ['unknown_msg_type'],
                            'Undefined message type 0x64 — unknown-type guard'),
            StateTransition('supp_eh_notification',
                            ['supp_ext_hdr_notification'],
                            'Supported Extension Headers Notification'),
            # -- Compound sequences --
            StateTransition('echo_then_unknown_teid',
                            ['echo_request', 'g_pdu_unknown_teid'],
                            'Echo exchange followed by unknown TEID G-PDU'),
            StateTransition('overflow_then_valid',
                            ['g_pdu_overflow_length', 'g_pdu_valid'],
                            'Overflow attack followed by valid G-PDU (use-after-free probe)'),
            StateTransition('ext_hdr_then_valid',
                            ['g_pdu_ext_hdr_zero_len', 'g_pdu_valid'],
                            'EH zero-len loop trigger then valid packet (recovery probe)'),
            StateTransition('end_marker_then_pdu',
                            ['end_marker', 'g_pdu_valid'],
                            'End Marker teardown then G-PDU on same TEID (dangling ref)'),
            StateTransition('multi_overflow',
                            ['g_pdu_overflow_length', 'g_pdu_overflow_length',
                             'g_pdu_overflow_length'],
                            'Three consecutive overflow-length G-PDUs (heap spray)'),
            StateTransition('ext_chain_then_pdu_sess',
                            ['g_pdu_ext_hdr_chain', 'g_pdu_ext_hdr_pdu_sess_short'],
                            'Deep EH chain followed by short PDU Session Container'),
        ]
        if self._core == 'free5gc':
            base.extend([
                StateTransition('free5gc_echo_s_no_optional',
                                ['free5gc_echo_s_no_optional'],
                                'gtp5g: S=1 Echo with missing sequence suffix'),
                StateTransition('free5gc_echo_s_partial_optional',
                                ['free5gc_echo_s_partial_optional'],
                                'gtp5g: S=1 Echo with partial sequence suffix'),
                StateTransition('free5gc_ext_chain_64',
                                ['free5gc_ext_chain_64'],
                                'gtp5g: bounded chain of 64 extension headers'),
                StateTransition('free5gc_ext_length_byte_missing',
                                ['free5gc_ext_length_byte_missing'],
                                'gtp5g: absent extension length byte'),
                StateTransition('free5gc_ext_truncated_tail',
                                ['free5gc_ext_truncated_tail'],
                                'gtp5g: extension truncated at buffer boundary'),
                StateTransition('free5gc_ext_zero_len_regression',
                                ['free5gc_ext_zero_len_regression'],
                                'gtp5g #74: zero ext length regression test'),
            ])

        # #4491-class deep probes: gated identically to get_scenarios().
        # Internal PFCP provisioning is preferred.  The old environment-variable
        # path is retained so existing scripts continue to work unchanged.
        external_ready = (
            os.environ.get('GTPU_DEEP_READY', '0').strip().lower() in ('1', 'true', 'yes')
            and bool(os.environ.get('GTPU_KNOWN_TEID', '').strip())
        )
        if not (self._auto_pfcp or external_ready):
            return base

        deep = [
            StateTransition('gtpu_4491_ipv4_too_short',
                            ['g_pdu_inner_ipv4_too_short'],
                            'Deep probe: active TEID + SDF PDR + truncated inner IPv4 (<20B) — '
                            'pdr_rule_find_by_packet reads ip_src/dst/proto without len check'),
            StateTransition('gtpu_4491_tcp_ihl_oob',
                            ['g_pdu_inner_tcp_ihl_oob'],
                            'Deep probe: active TEID + SDF PDR + IHL=15 → ip_hlen=60 → '
                            'tcph=data+60 reads th_sport/th_dport OOB'),
            StateTransition('gtpu_4491_udp_port_truncated',
                            ['g_pdu_inner_udp_port_truncated'],
                            'Deep probe: active TEID + SDF PDR + UDP 2B header → '
                            'uh_dport at offset 2 is absent'),
            StateTransition('gtpu_4491_tcp_port_truncated',
                            ['g_pdu_inner_tcp_port_truncated'],
                            'Deep probe: active TEID + SDF PDR + TCP 2B header → '
                            'th_dport at offset 2 is absent'),
            StateTransition('gtpu_4491_ipv6_hbh_overflow',
                            ['g_pdu_inner_ipv6_hbh_overflow'],
                            'Deep probe: active TEID + SDF PDR + HBH ip6e_len=255 ip6e_nxt=TCP → '
                            'hlen=2088 then tcph=data+2088 double OOB'),
            StateTransition('gtpu_4491_ipv6_ext_truncated',
                            ['g_pdu_inner_ipv6_ext_truncated'],
                            'Deep probe: active TEID + SDF PDR + HBH 1B body → '
                            'ip6e_len absent past actual data'),
        ]
        if self._core == 'free5gc':
            deep.extend([
                StateTransition('free5gc_inner_ipv4_total_len_short',
                                ['free5gc_inner_ipv4_total_len_short'],
                                'Live PDR: actual IPv4 length 28, declared 12'),
                StateTransition('free5gc_inner_ipv4_total_len_long',
                                ['free5gc_inner_ipv4_total_len_long'],
                                'Live PDR: actual IPv4 length 28, declared 65535'),
                StateTransition('free5gc_inner_ipv4_bad_version',
                                ['free5gc_inner_ipv4_bad_version'],
                                'Live PDR: version nibble 5 instead of 4'),
            ])
        return base + deep


    def _payload_targets(self) -> List[PayloadTarget]:
        return [
            PayloadTarget(name='inner_ip', field_name='inner_ip', max_size=65507),
            PayloadTarget(name='ext_hdr_content', field_name='ext_hdr_content', max_size=1024),
        ]
