#!/usr/bin/env python3
"""
DICOM Protocol Adapter.

Implements ProtocolAdapter for DICOM (Digital Imaging and Communications in Medicine).
Supports fuzzing of PACS servers like Orthanc, DCMTK, dcm4chee.
"""

import struct
import socket
import time
import random
import json
import glob
import logging
from typing import List, Dict, Any, Tuple, Optional

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..', '..'))

from fuzzer.rl.base.protocol_adapter import (
    ProtocolAdapter,
    FieldDefinition,
    StateTransition,
    PayloadTarget,
    HealthCheckResult,
    register_protocol,
)
# Reuse the shared payload catalogue so DICOM and 5G draw from the same set.
from fuzzer.rl.base.generic_env import GENERIC_PAYLOADS

logger = logging.getLogger(__name__)


# =============================================================================
# DICOM Constants
# =============================================================================

# PDU Types
PDU_TYPES = {
    0x01: "A-ASSOCIATE-RQ",
    0x02: "A-ASSOCIATE-AC",
    0x03: "A-ASSOCIATE-RJ",
    0x04: "P-DATA-TF",
    0x05: "A-RELEASE-RQ",
    0x06: "A-RELEASE-RP",
    0x07: "A-ABORT",
}

# DIMSE Commands
DIMSE_COMMANDS = {
    0x0001: "C-STORE-RQ",
    0x8001: "C-STORE-RSP",
    0x0010: "C-GET-RQ",
    0x8010: "C-GET-RSP",
    0x0020: "C-FIND-RQ",
    0x8020: "C-FIND-RSP",
    0x0021: "C-MOVE-RQ",
    0x8021: "C-MOVE-RSP",
    0x0030: "C-ECHO-RQ",
    0x8030: "C-ECHO-RSP",
    0x0FFF: "C-CANCEL-RQ",
}

# Semantic mutation values
MESSAGE_ID_VALUES = [1, 2, 3, 4, 5, 6, 7, 255, 256, 32767, 32768, 65534, 65535, 0]
COMMAND_FIELD_VALUES = [
    0x0001, 0x0010, 0x0020, 0x0021, 0x0030, 0x0FFF,  # C-class requests
    0x0100, 0x0110, 0x0120, 0x0130, 0x0140, 0x0150,  # N-class requests
    0x8001, 0x8010, 0x8020, 0x8021, 0x8030,          # Valid responses
    0x0000, 0x0002, 0x00FF, 0x7FFF, 0x8000, 0xFFFF,  # Boundaries
]
DATA_SET_TYPE_VALUES = [0x0101, 0x0102, 0x0000, 0x0100, 0x0103, 0x01FF, 0xFFFF]
CONTEXT_ID_VALUES = [1, 3, 5, 127, 129, 253, 255, 0, 2, 254]  # Odd=valid, Even=invalid
PDV_FLAGS_VALUES = [0x00, 0x01, 0x02, 0x03, 0x04, 0x80, 0xFF]
MAX_PDU_LENGTH_VALUES = [16384, 32768, 65536, 0, 1, 100, 0x7FFFFFFF, 0xFFFFFFFF]


# ---------------------------------------------------------------------------
# `session` mode: byte-level, DICOM-structure-aware mutation of a PDATA PDU sent
# inside a VALID association (ported from the legacy DicomSessionEnv). 14 ops ×
# curated structure offsets reach the DIMSE command parser. Structure-focused:
# only the fixed-offset PDATA hotspots are targeted (bounded action space).
# ---------------------------------------------------------------------------
SESSION_MUT_NAMES = [
    "flip", "replace", "increment", "zero", "max",      # 0-4  basic
    "decrement", "boundary",                             # 5-6  DICOM-aware
    "length_zero", "length_max", "length_off1", "length_off_neg",  # 7-10 length
    "null_inject", "swap", "repeat",                     # 11-13
]
# (name, start_offset) of the fixed-offset PDATA structure hotspots.
SESSION_TARGETS = [
    ("pdu_length", 2), ("pdv_length", 6), ("context_id", 10),
    ("msg_control", 11), ("cmd_group_len", 16), ("affected_sop_len", 24),
]
# 4-byte length fields: (start, end). PDU/PDV lengths are big-endian; the DIMSE
# fields (offset >= 12) are little-endian.
SESSION_LENGTH_FIELDS = [(2, 6), (6, 10), (16, 20), (24, 28)]
SESSION_BOUNDARY_VALUES = [0x00, 0x01, 0x7E, 0x7F, 0x80, 0x81, 0xFE, 0xFF,
                           0x20, 0x09, 0x0A, 0x0D, 0x2F, 0x3A, 0x40, 0x5B, 0x60, 0x7B]


def _session_length_field(offset):
    """Return (start, end) if offset begins a 4-byte length field, else None."""
    for start, end in SESSION_LENGTH_FIELDS:
        if offset == start:
            return start, end
    return None


def _apply_byte_mutation(buf, offset, mut):
    """Apply mutation op `mut` (index into SESSION_MUT_NAMES) to bytearray `buf`
    at `offset`, in place. Mirrors DicomSessionEnv._apply_mutation."""
    if offset >= len(buf):
        return
    orig = buf[offset]
    lf = _session_length_field(offset)
    if mut == 0:      # flip
        buf[offset] = orig ^ (1 << random.randint(0, 7))
    elif mut == 1:    # replace
        buf[offset] = random.randint(0, 255)
    elif mut == 2:    # increment
        buf[offset] = (orig + 1) % 256
    elif mut == 3:    # zero
        buf[offset] = 0x00
    elif mut == 4:    # max
        buf[offset] = 0xFF
    elif mut == 5:    # decrement
        buf[offset] = (orig - 1) % 256
    elif mut == 6:    # boundary
        buf[offset] = random.choice(SESSION_BOUNDARY_VALUES)
    elif mut in (7, 8):  # length_zero / length_max
        fill = 0x00 if mut == 7 else 0xFF
        if lf:
            for i in range(lf[0], min(lf[1], len(buf))):
                buf[i] = fill
        else:
            buf[offset] = fill
    elif mut in (9, 10):  # length_off1 / length_off_neg
        if lf and lf[1] <= len(buf):
            start, end = lf
            is_dimse = offset >= 12
            fmt = '<I' if is_dimse else '>I'
            val = struct.unpack(fmt, bytes(buf[start:end]))[0]
            val = min(val + 1, 0xFFFFFFFF) if mut == 9 else max(val - 1, 0)
            buf[start:end] = struct.pack(fmt, val)
        else:
            buf[offset] = (orig + 1) % 256 if mut == 9 else (orig - 1) % 256
    elif mut == 11:   # null_inject
        buf[offset] = 0x00
    elif mut == 12:   # swap with next byte
        if offset + 1 < len(buf):
            buf[offset], buf[offset + 1] = buf[offset + 1], orig
    elif mut == 13:   # repeat byte
        for i in range(random.randint(2, 4)):
            if offset + i < len(buf):
                buf[offset + i] = orig


# ---------------------------------------------------------------------------
# Fuzzing dictionaries: curated value pools (AE titles, UIDs, patient names,
# CVE payloads) kept as editable .txt data next to the adapter and loaded at
# runtime relative to __file__. Each maps to one or more payload targets; a
# payload action picks random.choice from the pool (same pattern as
# GENERIC_PAYLOADS), so the action space stays small.
# ---------------------------------------------------------------------------
_DICT_DIR = os.path.join(os.path.dirname(__file__), "dictionaries")
_DICT_CACHE: Dict[str, List[bytes]] = {}

# payload target name -> dictionary file stems feeding it
TARGET_DICTS = {
    "called_ae":        ["ae_titles", "exploit_ae_titles"],
    "calling_ae":       ["ae_titles", "exploit_ae_titles"],
    "abstract_syntax":  ["abstract_syntaxes", "sop_class_uids", "exploit_sop_uids"],
    "transfer_syntax":  ["transfer_syntaxes"],
    "patient_name":     ["patient_names", "cfind_patient_wildcards"],
    "worklist_patient": ["patient_names", "cfind_patient_wildcards"],
    "sop_instance_uid": ["sop_class_uids", "exploit_sop_uids"],
    "study_uid":        ["study_instance_uids"],
}


def _load_dict(name: str) -> List[bytes]:
    """Load dictionaries/<name>.txt as a list of byte values (one per line,
    skipping blanks and '#' comments). Cached; missing file -> []."""
    if name in _DICT_CACHE:
        return _DICT_CACHE[name]
    vals: List[bytes] = []
    try:
        with open(os.path.join(_DICT_DIR, f"{name}.txt"), encoding="utf-8") as f:
            for line in f:
                s = line.rstrip("\n")
                if not s.strip() or s.lstrip().startswith("#"):
                    continue
                vals.append(s.encode("latin-1", "replace"))
    except OSError:
        pass
    _DICT_CACHE[name] = vals
    return vals


@register_protocol("dicom")
class DicomAdapter(ProtocolAdapter):
    """DICOM protocol adapter for RL fuzzing."""

    def __init__(self, called_ae: str = "ORTHANC", calling_ae: str = "FUZZER",
                 seed_dir: Optional[str] = None):
        self.called_ae = called_ae.encode() if isinstance(called_ae, str) else called_ae
        self.calling_ae = calling_ae.encode() if isinstance(calling_ae, str) else calling_ae
        # --- Transport/novelty state owned by the adapter (DICOM runs its own
        # single-association multi-PDU exchange via execute_sequence, below) ---
        self._corpus_idx: int = 0
        self._consecutive_busy: int = 0
        self._seen_mutation_keys: set = set()   # hang-dedup buckets
        self._hang_counts: Dict[str, int] = {}  # diminishing per-action hang reward
        self._skipped_duplicates: int = 0
        self._seeds: List[Dict[str, Any]] = []
        if seed_dir:
            self._load_seeds(seed_dir)

    @property
    def protocol_name(self) -> str:
        return "dicom"

    @property
    def default_port(self) -> int:
        return 4242

    def get_semantic_fields(self) -> List[FieldDefinition]:
        return [
            FieldDefinition(
                name="message_id",
                offset=None,  # Variable position in DIMSE
                size=2,
                encoding="uint16_le",
                valid_values=[1, 2, 3, 4, 5, 6, 7],
                boundary_values=[0, 255, 256, 32767, 65535],
                description="DIMSE Message ID (1-65535, 0 is invalid)"
            ),
            FieldDefinition(
                name="command_field",
                offset=None,
                size=2,
                encoding="uint16_le",
                valid_values=[0x0030],  # C-ECHO-RQ
                boundary_values=[0x0000, 0x8030, 0xFFFF],
                description="DIMSE Command Field"
            ),
            FieldDefinition(
                name="data_set_type",
                offset=None,
                size=2,
                encoding="uint16_le",
                valid_values=[0x0101],  # No dataset
                boundary_values=[0x0102, 0x0000, 0xFFFF],
                description="Data Set Type (0x0101=none, 0x0102=present)"
            ),
            FieldDefinition(
                name="context_id",
                offset=10,  # In PDATA PDV
                size=1,
                encoding="uint8",
                valid_values=[1, 3, 5],  # Odd numbers
                boundary_values=[0, 2, 254, 255],
                description="Presentation Context ID (odd 1-255)"
            ),
            FieldDefinition(
                name="msg_control",
                offset=11,  # In PDATA PDV
                size=1,
                encoding="uint8",
                valid_values=[0x03],  # Last fragment, command
                boundary_values=[0x00, 0x80, 0xFF],
                description="PDV Message Control flags"
            ),
            FieldDefinition(
                name="max_pdu_length",
                offset=None,  # In User Info
                size=4,
                encoding="uint32_be",
                valid_values=[16384, 32768],
                boundary_values=[0, 1, 0xFFFFFFFF],
                description="Maximum PDU Length"
            ),
        ]

    def get_mutation_values(self, field_name: str) -> List[Any]:
        values_map = {
            "message_id": MESSAGE_ID_VALUES,
            "command_field": COMMAND_FIELD_VALUES,
            "data_set_type": DATA_SET_TYPE_VALUES,
            "context_id": CONTEXT_ID_VALUES,
            "msg_control": PDV_FLAGS_VALUES,
            "max_pdu_length": MAX_PDU_LENGTH_VALUES,
        }
        return values_map.get(field_name, [])

    def get_message_types(self) -> List[str]:
        return [
            "assoc_rq", "assoc_rq_multi",
            "pdata", "release_rq", "abort", "assoc_ac", "assoc_rj",
            "pdata_valid",
            "pdata_c_store", "pdata_c_store_partial",
            "pdata_c_store_ct",                          # CT Storage on negotiated ctx=3
            "pdata_c_find", "pdata_c_find_qr",          # C-FIND: generic vs negotiated ctx=5
            "pdata_c_find_study",                        # Study Root C-FIND
            "pdata_c_find_worklist",                     # Modality Worklist C-FIND
            "pdata_c_move", "pdata_c_move_qr",           # C-MOVE: generic vs negotiated ctx=7
            "pdata_c_get",
            "pdata_c_cancel",                            # C-CANCEL-RQ (cancel in-progress op)
            "pdata_n_get", "pdata_n_event",
            "pdata_n_action", "pdata_n_create",          # N-ACTION, N-CREATE
            "pdata_n_set", "pdata_n_delete",             # N-SET, N-DELETE
        ]

    def build_message(self, message_type: str, fields: Dict[str, Any],
                      payloads: Dict[str, bytes]) -> bytes:
        if message_type == "assoc_rq":
            return self._build_assoc_rq(fields, payloads)
        elif message_type == "assoc_rq_multi":
            return self._build_assoc_rq_multi(fields, payloads)
        elif message_type == "pdata":
            return self._build_pdata(fields)
        elif message_type == "pdata_valid":
            return self._build_pdata_valid(fields)
        elif message_type == "pdata_c_store":
            return self._build_pdata_c_store(fields, payloads)
        elif message_type == "pdata_c_store_partial":
            return self._build_pdata_c_store_partial(fields, payloads)
        elif message_type == "pdata_c_store_ct":
            return self._build_pdata_c_store_ct(fields, payloads)
        elif message_type == "pdata_c_find":
            return self._build_pdata_c_find(fields, payloads)
        elif message_type == "pdata_c_find_qr":
            return self._build_pdata_c_find_qr(fields, payloads)
        elif message_type == "pdata_c_find_study":
            return self._build_pdata_c_find_study(fields, payloads)
        elif message_type == "pdata_c_find_worklist":
            return self._build_pdata_c_find_worklist(fields, payloads)
        elif message_type == "pdata_c_move":
            return self._build_pdata_c_move(fields, payloads)
        elif message_type == "pdata_c_move_qr":
            return self._build_pdata_c_move_qr(fields, payloads)
        elif message_type == "pdata_c_get":
            return self._build_pdata_c_get(fields)
        elif message_type == "pdata_c_cancel":
            return self._build_pdata_c_cancel(fields)
        elif message_type == "pdata_n_get":
            return self._build_pdata_n_get(fields)
        elif message_type == "pdata_n_event":
            return self._build_pdata_n_event(fields)
        elif message_type == "pdata_n_action":
            return self._build_pdata_n_action(fields)
        elif message_type == "pdata_n_create":
            return self._build_pdata_n_create(fields)
        elif message_type == "pdata_n_set":
            return self._build_pdata_n_set(fields)
        elif message_type == "pdata_n_delete":
            return self._build_pdata_n_delete(fields)
        elif message_type == "release_rq":
            return struct.pack('>BBi', 0x05, 0, 4) + b'\x00\x00\x00\x00'
        elif message_type == "abort":
            return struct.pack('>BBi', 0x07, 0, 4) + b'\x00\x00\x00\x00'
        elif message_type == "assoc_ac":
            return struct.pack('>BBi', 0x02, 0, 4) + b'\x00\x00\x00\x00'
        elif message_type == "assoc_rj":
            return struct.pack('>BBi', 0x03, 0, 4) + b'\x00\x01\x01\x01'
        else:
            return self._build_pdata(fields)

    def _build_assoc_rq(self, fields: Dict[str, Any], payloads: Dict[str, bytes]) -> bytes:
        """Build A-ASSOCIATE-RQ PDU."""
        # Get AE titles (possibly from payloads for injection)
        called = payloads.get("called_ae", self.called_ae)
        calling = payloads.get("calling_ae", self.calling_ae)

        # Pad AE titles to 16 bytes
        if isinstance(called, str):
            called = called.encode()
        if isinstance(calling, str):
            calling = calling.encode()
        # Pad short AE titles to the 16-byte field; do NOT truncate oversized
        # ones — sending >16 bytes is a deliberate fuzz case (CVE-2015-8979).
        # The PDU length field below is computed from the actual bytes, so an
        # oversized title yields a structurally-consistent (but malformed) PDU.
        called = called.ljust(16)
        calling = calling.ljust(16)

        # Protocol version
        proto_ver = 1

        # Application Context
        app_ctx_uid = b'1.2.840.10008.3.1.1.1'
        app_ctx = struct.pack('>BBH', 0x10, 0, len(app_ctx_uid)) + app_ctx_uid

        # Abstract Syntax (possibly from payload)
        abs_uid = payloads.get("abstract_syntax", b'1.2.840.10008.1.1')  # Verification
        if isinstance(abs_uid, str):
            abs_uid = abs_uid.encode()
        abs_syn = struct.pack('>BBH', 0x30, 0, len(abs_uid)) + abs_uid

        # Transfer Syntax (possibly from payload)
        xfer_uid = payloads.get("transfer_syntax", b'1.2.840.10008.1.2')  # Implicit VR LE
        if isinstance(xfer_uid, str):
            xfer_uid = xfer_uid.encode()
        xfer_syn = struct.pack('>BBH', 0x40, 0, len(xfer_uid)) + xfer_uid

        # Presentation Context
        pres_ctx_data = struct.pack('>BBBB', 1, 0, 0, 0) + abs_syn + xfer_syn
        pres_ctx = struct.pack('>BBH', 0x20, 0, len(pres_ctx_data)) + pres_ctx_data

        # User Information
        max_pdu = fields.get("max_pdu_length", 16384)
        max_pdu_item = struct.pack('>BBH', 0x51, 0, 4) + struct.pack('>I', max_pdu & 0xFFFFFFFF)

        impl_uid = payloads.get("impl_uid", b'1.2.826.0.1.3680043.9.3811.2.0.2')
        if isinstance(impl_uid, str):
            impl_uid = impl_uid.encode()
        impl_item = struct.pack('>BBH', 0x52, 0, len(impl_uid)) + impl_uid

        user_info = struct.pack('>BBH', 0x50, 0, len(max_pdu_item) + len(impl_item)) + max_pdu_item + impl_item

        # Build variable items
        variable = app_ctx + pres_ctx + user_info

        # Build PDU
        reserved32 = b'\x00' * 32
        pdu_data = struct.pack('>H', proto_ver) + b'\x00\x00' + called + calling + reserved32 + variable
        pdu = struct.pack('>BBi', 0x01, 0, len(pdu_data)) + pdu_data

        return pdu

    def _build_pdata(self, fields: Dict[str, Any]) -> bytes:
        """Build P-DATA-TF PDU with DIMSE command."""
        ctx_id = fields.get("context_id", 1)
        msg_ctrl = fields.get("msg_control", 0x03)
        cmd_field = fields.get("command_field", 0x0030)
        msg_id = fields.get("message_id", 1)
        ds_type = fields.get("data_set_type", 0x0101)

        # Affected SOP Class UID (Verification)
        uid = b'1.2.840.10008.1.1'
        if len(uid) % 2:
            uid += b'\x00'

        # Build DIMSE command set (implicit VR little-endian)
        elem_0002 = struct.pack('<HH I', 0x0000, 0x0002, len(uid)) + uid
        elem_0100 = struct.pack('<HH I H', 0x0000, 0x0100, 2, cmd_field & 0xFFFF)
        elem_0110 = struct.pack('<HH I H', 0x0000, 0x0110, 2, msg_id & 0xFFFF)
        elem_0800 = struct.pack('<HH I H', 0x0000, 0x0800, 2, ds_type & 0xFFFF)

        command_set = elem_0002 + elem_0100 + elem_0110 + elem_0800
        elem_0000 = struct.pack('<HH I I', 0x0000, 0x0000, 4, len(command_set))
        command_set = elem_0000 + command_set

        # Build PDV
        pdv_data = struct.pack('>BB', ctx_id & 0xFF, msg_ctrl & 0xFF) + command_set
        pdv_item = struct.pack('>I', len(pdv_data)) + pdv_data

        # Build PDATA PDU
        pdata = struct.pack('>BBi', 0x04, 0, len(pdv_item)) + pdv_item

        return pdata

    def _build_dimse_command(self, sop_class_uid: bytes, cmd_field: int, msg_id: int,
                              ds_type: int, extra_elements: bytes = b'') -> bytes:
        """Build a generic DIMSE command dataset (implicit VR little-endian)."""
        if len(sop_class_uid) % 2:
            sop_class_uid += b'\x00'
        elem_0002 = struct.pack('<HH I', 0x0000, 0x0002, len(sop_class_uid)) + sop_class_uid
        elem_0100 = struct.pack('<HH I H', 0x0000, 0x0100, 2, cmd_field & 0xFFFF)
        elem_0110 = struct.pack('<HH I H', 0x0000, 0x0110, 2, msg_id & 0xFFFF)
        elem_0800 = struct.pack('<HH I H', 0x0000, 0x0800, 2, ds_type & 0xFFFF)
        body = elem_0002 + elem_0100 + elem_0110 + extra_elements + elem_0800
        elem_0000 = struct.pack('<HH I I', 0x0000, 0x0000, 4, len(body))
        return elem_0000 + body

    def _build_pdata_pdv(self, ctx_id: int, msg_ctrl: int, command_set: bytes) -> bytes:
        """Wrap a command set in a PDV and PDATA PDU."""
        pdv_data = struct.pack('>BB', ctx_id & 0xFF, msg_ctrl & 0xFF) + command_set
        pdv_item = struct.pack('>I', len(pdv_data)) + pdv_data
        return struct.pack('>BBi', 0x04, 0, len(pdv_item)) + pdv_item

    def _build_pdata_valid(self, fields: Dict[str, Any]) -> bytes:
        """Build a valid C-ECHO-RQ P-DATA-TF that the server should respond to."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        uid = b'1.2.840.10008.1.1'
        command_set = self._build_dimse_command(uid, 0x0030, msg_id, 0x0101)
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_pdata_c_store(self, fields: Dict[str, Any], payloads: Dict[str, bytes]) -> bytes:
        """Build C-STORE-RQ P-DATA-TF (DataSetType=0x0102, dataset present → server waits)."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)

        sop_class = b'1.2.840.10008.5.1.4.1.1.2'  # CT Image Storage
        sop_instance = payloads.get("sop_instance_uid", b'1.2.3.4.5.6.7.8.9.10.11')
        if isinstance(sop_instance, str):
            sop_instance = sop_instance.encode()
        if len(sop_instance) % 2:
            sop_instance += b'\x00'

        # (0000,0600) Move Destination / Priority / SOP Instance UID
        elem_0600 = struct.pack('<HH I', 0x0000, 0x0700, 2) + struct.pack('<H', 0x0000)  # Priority=MEDIUM
        elem_1000 = struct.pack('<HH I', 0x0000, 0x1000, len(sop_instance)) + sop_instance  # SOP Instance UID

        command_set = self._build_dimse_command(sop_class, 0x0001, msg_id, 0x0102,
                                                 extra_elements=elem_0600 + elem_1000)

        # Append a minimal dataset PDV (Patient Name + pixel placeholder)
        patient_name = payloads.get("patient_name", b'TEST^PATIENT')
        if isinstance(patient_name, str):
            patient_name = patient_name.encode()
        if len(patient_name) % 2:
            patient_name += b' '
        # (0010,0010) Patient Name
        ds_elem_0010 = struct.pack('<HH I', 0x0010, 0x0010, len(patient_name)) + patient_name
        # (7FE0,0010) Pixel Data (minimal, 8 bytes)
        pixel_data = b'\x00' * 8
        ds_elem_pixel = struct.pack('<HH I', 0x7FE0, 0x0010, len(pixel_data)) + pixel_data
        dataset = ds_elem_0010 + ds_elem_pixel

        cmd_pdu = self._build_pdata_pdv(ctx_id, 0x03, command_set)
        ds_pdv_data = struct.pack('>BB', ctx_id & 0xFF, 0x02) + dataset  # 0x02 = last fragment, data
        ds_pdv_item = struct.pack('>I', len(ds_pdv_data)) + ds_pdv_data
        ds_pdu = struct.pack('>BBi', 0x04, 0, len(ds_pdv_item)) + ds_pdv_item
        return cmd_pdu + ds_pdu

    def _build_pdata_c_find(self, fields: Dict[str, Any], payloads: Dict[str, bytes]) -> bytes:
        """Build C-FIND-RQ P-DATA-TF (Patient Root Q/R, DataSetType=0x0102)."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)

        sop_class = b'1.2.840.10008.5.1.4.1.2.1.1'  # Patient Root Q/R - FIND
        command_set = self._build_dimse_command(sop_class, 0x0020, msg_id, 0x0102)

        # Dataset: Patient Name wildcard + Query Retrieve Level
        patient_name = payloads.get("patient_name", b'*')
        if isinstance(patient_name, str):
            patient_name = patient_name.encode()
        if len(patient_name) % 2:
            patient_name += b' '
        qr_level = b'PATIENT '  # 8 bytes (even)
        ds_elem_0010 = struct.pack('<HH I', 0x0010, 0x0010, len(patient_name)) + patient_name
        ds_elem_0008 = struct.pack('<HH I', 0x0008, 0x0052, len(qr_level)) + qr_level
        dataset = ds_elem_0008 + ds_elem_0010

        cmd_pdu = self._build_pdata_pdv(ctx_id, 0x03, command_set)
        ds_pdv_data = struct.pack('>BB', ctx_id & 0xFF, 0x02) + dataset
        ds_pdv_item = struct.pack('>I', len(ds_pdv_data)) + ds_pdv_data
        ds_pdu = struct.pack('>BBi', 0x04, 0, len(ds_pdv_item)) + ds_pdv_item
        return cmd_pdu + ds_pdu

    def _build_pdata_c_move(self, fields: Dict[str, Any], payloads: Dict[str, bytes]) -> bytes:
        """Build C-MOVE-RQ P-DATA-TF (Study Root Q/R Move, DataSetType=0x0102)."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)

        sop_class = b'1.2.840.10008.5.1.4.1.2.2.2'  # Study Root Q/R - MOVE
        dest_ae = payloads.get("called_ae", self.called_ae)
        if isinstance(dest_ae, str):
            dest_ae = dest_ae.encode()
        dest_ae = dest_ae.ljust(16)   # no truncation: allow oversized dest AE for fuzzing
        elem_0600 = struct.pack('<HH I', 0x0000, 0x0600, len(dest_ae)) + dest_ae  # Move Destination

        command_set = self._build_dimse_command(sop_class, 0x0021, msg_id, 0x0102,
                                                 extra_elements=elem_0600)

        patient_name = payloads.get("patient_name", b'*')
        if isinstance(patient_name, str):
            patient_name = patient_name.encode()
        if len(patient_name) % 2:
            patient_name += b' '
        qr_level = b'STUDY   '  # 8 bytes
        ds_elem_0010 = struct.pack('<HH I', 0x0010, 0x0010, len(patient_name)) + patient_name
        ds_elem_0052 = struct.pack('<HH I', 0x0008, 0x0052, len(qr_level)) + qr_level
        dataset = ds_elem_0052 + ds_elem_0010

        cmd_pdu = self._build_pdata_pdv(ctx_id, 0x03, command_set)
        ds_pdv_data = struct.pack('>BB', ctx_id & 0xFF, 0x02) + dataset
        ds_pdv_item = struct.pack('>I', len(ds_pdv_data)) + ds_pdv_data
        ds_pdu = struct.pack('>BBi', 0x04, 0, len(ds_pdv_item)) + ds_pdv_item
        return cmd_pdu + ds_pdu

    def _build_pdata_c_get(self, fields: Dict[str, Any]) -> bytes:
        """Build C-GET-RQ P-DATA-TF (Patient Root Q/R Get, DataSetType=0x0102)."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)

        sop_class = b'1.2.840.10008.5.1.4.1.2.1.3'  # Patient Root Q/R - GET
        command_set = self._build_dimse_command(sop_class, 0x0010, msg_id, 0x0102)

        qr_level = b'PATIENT '
        ds_elem_0052 = struct.pack('<HH I', 0x0008, 0x0052, len(qr_level)) + qr_level
        dataset = ds_elem_0052

        cmd_pdu = self._build_pdata_pdv(ctx_id, 0x03, command_set)
        ds_pdv_data = struct.pack('>BB', ctx_id & 0xFF, 0x02) + dataset
        ds_pdv_item = struct.pack('>I', len(ds_pdv_data)) + ds_pdv_data
        ds_pdu = struct.pack('>BBi', 0x04, 0, len(ds_pdv_item)) + ds_pdv_item
        return cmd_pdu + ds_pdu

    def _build_pdata_c_store_partial(self, fields: Dict[str, Any],
                                      payloads: Dict[str, bytes]) -> bytes:
        """C-STORE command PDV only — DataSetType=0x0102 tells server dataset is coming,
        but no dataset PDV follows. Server blocks waiting for dataset PDVs → true hang."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        sop_class = b'1.2.840.10008.5.1.4.1.1.2'  # CT Image Storage

        sop_instance = payloads.get("sop_instance_uid", b'1.2.3.4.5.6.7.8.9.10.11')
        if isinstance(sop_instance, str):
            sop_instance = sop_instance.encode()
        if len(sop_instance) % 2:
            sop_instance += b'\x00'
        elem_1000 = struct.pack('<HH I', 0x0000, 0x1000, len(sop_instance)) + sop_instance

        # DataSetType=0x0102: dataset is present — server waits for dataset PDVs
        command_set = self._build_dimse_command(sop_class, 0x0001, msg_id, 0x0102,
                                                 extra_elements=elem_1000)
        # Return ONLY the command PDV — no dataset PDV intentionally omitted
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_pdata_n_get(self, fields: Dict[str, Any]) -> bytes:
        """N-GET-RQ (CommandField=0x0110) — N-class commands are rarely fuzzed."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        # Modality Performed Procedure Step — common N-GET target in PACS workflows
        sop_class = b'1.2.840.10008.3.1.3.5'
        sop_instance = b'1.2.3.4.5.6.7.8.9.10.11'
        if len(sop_instance) % 2:
            sop_instance += b'\x00'
        elem_1001 = struct.pack('<HH I', 0x0000, 0x1001, len(sop_instance)) + sop_instance
        command_set = self._build_dimse_command(sop_class, 0x0110, msg_id, 0x0101,
                                                 extra_elements=elem_1001)
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_pdata_n_event(self, fields: Dict[str, Any]) -> bytes:
        """N-EVENT-REPORT-RQ (CommandField=0x0100) — notification command."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        sop_class = b'1.2.840.10008.1.1'  # Verification SOP Class
        event_type_id = struct.pack('<HH I H', 0x0000, 0x1002, 2, 1)  # EventTypeID=1
        command_set = self._build_dimse_command(sop_class, 0x0100, msg_id, 0x0101,
                                                 extra_elements=event_type_id)
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_assoc_rq_multi(self, fields: Dict[str, Any], payloads: Dict[str, bytes]) -> bytes:
        """Build A-ASSOCIATE-RQ offering multiple presentation contexts.

        ctx=1: Verification SOP (C-ECHO)
        ctx=3: CT Image Storage (C-STORE) — Explicit VR LE
        ctx=5: Patient Root Q/R Find (C-FIND)
        ctx=7: Patient Root Q/R Move (C-MOVE)
        ctx=9: Modality Worklist Find
        """
        called = payloads.get("called_ae", self.called_ae)
        calling = payloads.get("calling_ae", self.calling_ae)
        if isinstance(called, str):
            called = called.encode()
        if isinstance(calling, str):
            calling = calling.encode()
        # Pad short AE titles to the 16-byte field; do NOT truncate oversized
        # ones — sending >16 bytes is a deliberate fuzz case (CVE-2015-8979).
        # The PDU length field below is computed from the actual bytes, so an
        # oversized title yields a structurally-consistent (but malformed) PDU.
        called = called.ljust(16)
        calling = calling.ljust(16)

        app_ctx_uid = b'1.2.840.10008.3.1.1.1'
        app_ctx = struct.pack('>BBH', 0x10, 0, len(app_ctx_uid)) + app_ctx_uid

        xfer_implicit = b'1.2.840.10008.1.2'    # Implicit VR LE
        xfer_explicit = b'1.2.840.10008.1.2.1'  # Explicit VR LE

        def make_pres_ctx(ctx_id, abs_uid, xfer_uid=None):
            if xfer_uid is None:
                xfer_uid = xfer_implicit
            abs_syn = struct.pack('>BBH', 0x30, 0, len(abs_uid)) + abs_uid
            xfer_syn = struct.pack('>BBH', 0x40, 0, len(xfer_uid)) + xfer_uid
            data = struct.pack('>BBBB', ctx_id, 0, 0, 0) + abs_syn + xfer_syn
            return struct.pack('>BBH', 0x20, 0, len(data)) + data

        contexts = [
            make_pres_ctx(1, b'1.2.840.10008.1.1'),                       # Verification
            make_pres_ctx(3, b'1.2.840.10008.5.1.4.1.1.2', xfer_explicit), # CT Image Storage
            make_pres_ctx(5, b'1.2.840.10008.5.1.4.1.2.1.1'),              # Patient Root Find
            make_pres_ctx(7, b'1.2.840.10008.5.1.4.1.2.1.2'),              # Patient Root Move
            make_pres_ctx(9, b'1.2.840.10008.5.1.4.31'),                   # Modality Worklist
        ]
        all_pres_ctx = b''.join(contexts)

        max_pdu = fields.get("max_pdu_length", 16384)
        max_pdu_item = struct.pack('>BBH', 0x51, 0, 4) + struct.pack('>I', max_pdu & 0xFFFFFFFF)
        impl_uid = payloads.get("impl_uid", b'1.2.826.0.1.3680043.9.3811.2.0.2')
        if isinstance(impl_uid, str):
            impl_uid = impl_uid.encode()
        impl_item = struct.pack('>BBH', 0x52, 0, len(impl_uid)) + impl_uid
        user_info = struct.pack('>BBH', 0x50, 0, len(max_pdu_item) + len(impl_item)) + max_pdu_item + impl_item

        variable = app_ctx + all_pres_ctx + user_info
        reserved32 = b'\x00' * 32
        pdu_data = struct.pack('>H', 1) + b'\x00\x00' + called + calling + reserved32 + variable
        return struct.pack('>BBi', 0x01, 0, len(pdu_data)) + pdu_data

    def _build_pdata_c_find_qr(self, fields: Dict[str, Any], payloads: Dict[str, bytes]) -> bytes:
        """C-FIND-RQ on properly negotiated Patient Root Q/R Find context (ctx_id=5).

        Used with assoc_rq_multi which negotiates this context.
        """
        msg_id = fields.get("message_id", 1)
        ctx_id = 5  # Patient Root Q/R Find, negotiated in assoc_rq_multi
        sop_class = b'1.2.840.10008.5.1.4.1.2.1.1'
        command_set = self._build_dimse_command(sop_class, 0x0020, msg_id, 0x0102)

        patient_name = payloads.get("patient_name", b'*')
        if isinstance(patient_name, str):
            patient_name = patient_name.encode()
        if len(patient_name) % 2:
            patient_name += b' '
        qr_level = b'PATIENT '
        ds_elem_0010 = struct.pack('<HH I', 0x0010, 0x0010, len(patient_name)) + patient_name
        ds_elem_0008 = struct.pack('<HH I', 0x0008, 0x0052, len(qr_level)) + qr_level
        dataset = ds_elem_0008 + ds_elem_0010

        cmd_pdu = self._build_pdata_pdv(ctx_id, 0x03, command_set)
        ds_pdv_data = struct.pack('>BB', ctx_id & 0xFF, 0x02) + dataset
        ds_pdv_item = struct.pack('>I', len(ds_pdv_data)) + ds_pdv_data
        ds_pdu = struct.pack('>BBi', 0x04, 0, len(ds_pdv_item)) + ds_pdv_item
        return cmd_pdu + ds_pdu

    def _build_pdata_c_store_ct(self, fields: Dict[str, Any], payloads: Dict[str, bytes]) -> bytes:
        """C-STORE-RQ on properly negotiated CT Image Storage context (ctx_id=3).

        Used with assoc_rq_multi which negotiates this context.
        Dataset uses partial send (DataSetType=0x0102, no dataset PDV follows) → hang.
        """
        msg_id = fields.get("message_id", 1)
        ctx_id = 3  # CT Image Storage, negotiated in assoc_rq_multi
        sop_class = b'1.2.840.10008.5.1.4.1.1.2'

        sop_instance = payloads.get("sop_instance_uid", b'1.2.3.4.5.6.7.8.9.10.11')
        if isinstance(sop_instance, str):
            sop_instance = sop_instance.encode()
        if len(sop_instance) % 2:
            sop_instance += b'\x00'

        elem_0700 = struct.pack('<HH I', 0x0000, 0x0700, 2) + struct.pack('<H', 0x0000)  # Priority
        elem_1000 = struct.pack('<HH I', 0x0000, 0x1000, len(sop_instance)) + sop_instance

        # DataSetType=0x0102: dataset present — server waits for dataset PDVs
        command_set = self._build_dimse_command(sop_class, 0x0001, msg_id, 0x0102,
                                                 extra_elements=elem_0700 + elem_1000)
        # Send only the command PDV; omitting dataset PDV causes server to block waiting
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_pdata_c_move_qr(self, fields: Dict[str, Any], payloads: Dict[str, bytes]) -> bytes:
        """C-MOVE-RQ on properly negotiated Patient Root Q/R Move context (ctx_id=7)."""
        msg_id = fields.get("message_id", 1)
        ctx_id = 7  # Patient Root Q/R Move, negotiated in assoc_rq_multi
        sop_class = b'1.2.840.10008.5.1.4.1.2.1.2'

        dest_ae = payloads.get("called_ae", self.called_ae)
        if isinstance(dest_ae, str):
            dest_ae = dest_ae.encode()
        dest_ae = dest_ae.ljust(16)   # no truncation: allow oversized dest AE for fuzzing
        elem_0600 = struct.pack('<HH I', 0x0000, 0x0600, len(dest_ae)) + dest_ae

        command_set = self._build_dimse_command(sop_class, 0x0021, msg_id, 0x0102,
                                                 extra_elements=elem_0600)
        patient_name = payloads.get("patient_name", b'*')
        if isinstance(patient_name, str):
            patient_name = patient_name.encode()
        if len(patient_name) % 2:
            patient_name += b' '
        qr_level = b'PATIENT '
        ds_elem_0010 = struct.pack('<HH I', 0x0010, 0x0010, len(patient_name)) + patient_name
        ds_elem_0052 = struct.pack('<HH I', 0x0008, 0x0052, len(qr_level)) + qr_level
        dataset = ds_elem_0052 + ds_elem_0010

        cmd_pdu = self._build_pdata_pdv(ctx_id, 0x03, command_set)
        ds_pdv_data = struct.pack('>BB', ctx_id & 0xFF, 0x02) + dataset
        ds_pdv_item = struct.pack('>I', len(ds_pdv_data)) + ds_pdv_data
        ds_pdu = struct.pack('>BBi', 0x04, 0, len(ds_pdv_item)) + ds_pdv_item
        return cmd_pdu + ds_pdu

    def _build_pdata_c_cancel(self, fields: Dict[str, Any]) -> bytes:
        """C-CANCEL-RQ (0x0FFF) — cancel a pending C-FIND or C-MOVE operation.

        The Message ID references the pending operation. For fuzzing we send
        arbitrary message IDs to test cancel handler robustness.
        """
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        uid = b'1.2.840.10008.1.1'
        command_set = self._build_dimse_command(uid, 0x0FFF, msg_id, 0x0101)
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_pdata_c_find_study(self, fields: Dict[str, Any],
                                   payloads: Dict[str, bytes]) -> bytes:
        """C-FIND Study Root Q/R — study-level query (different SOP class and code path)."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        sop_class = b'1.2.840.10008.5.1.4.1.2.2.1'  # Study Root Q/R - FIND
        command_set = self._build_dimse_command(sop_class, 0x0020, msg_id, 0x0102)

        study_uid = payloads.get("study_uid", b'*')
        if isinstance(study_uid, str):
            study_uid = study_uid.encode()
        if len(study_uid) % 2:
            study_uid += b' '
        qr_level = b'STUDY   '
        ds_elem_000D = struct.pack('<HH I', 0x0020, 0x000D, len(study_uid)) + study_uid
        ds_elem_0052 = struct.pack('<HH I', 0x0008, 0x0052, len(qr_level)) + qr_level
        dataset = ds_elem_0052 + ds_elem_000D

        cmd_pdu = self._build_pdata_pdv(ctx_id, 0x03, command_set)
        ds_pdv_data = struct.pack('>BB', ctx_id & 0xFF, 0x02) + dataset
        ds_pdv_item = struct.pack('>I', len(ds_pdv_data)) + ds_pdv_data
        ds_pdu = struct.pack('>BBi', 0x04, 0, len(ds_pdv_item)) + ds_pdv_item
        return cmd_pdu + ds_pdu

    def _build_pdata_c_find_worklist(self, fields: Dict[str, Any],
                                      payloads: Dict[str, bytes]) -> bytes:
        """C-FIND Modality Worklist — exercises the worklist scheduling handler."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        sop_class = b'1.2.840.10008.5.1.4.31'  # Modality Worklist Information Model - FIND
        command_set = self._build_dimse_command(sop_class, 0x0020, msg_id, 0x0102)

        patient_name = payloads.get("patient_name", b'*')
        if isinstance(patient_name, str):
            patient_name = patient_name.encode()
        if len(patient_name) % 2:
            patient_name += b' '
        ds_elem_0010 = struct.pack('<HH I', 0x0010, 0x0010, len(patient_name)) + patient_name
        dataset = ds_elem_0010

        cmd_pdu = self._build_pdata_pdv(ctx_id, 0x03, command_set)
        ds_pdv_data = struct.pack('>BB', ctx_id & 0xFF, 0x02) + dataset
        ds_pdv_item = struct.pack('>I', len(ds_pdv_data)) + ds_pdv_data
        ds_pdu = struct.pack('>BBi', 0x04, 0, len(ds_pdv_item)) + ds_pdv_item
        return cmd_pdu + ds_pdu

    def _build_pdata_n_action(self, fields: Dict[str, Any]) -> bytes:
        """N-ACTION-RQ (0x0130) — Storage Commitment Push (or any N-ACTION service)."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        # Storage Commitment Push SOP Class
        sop_class = b'1.2.840.10008.1.9'
        sop_instance = b'1.2.3.4.5.6.7.8.9.10.11'
        if len(sop_instance) % 2:
            sop_instance += b'\x00'
        elem_1000 = struct.pack('<HH I', 0x0000, 0x1000, len(sop_instance)) + sop_instance
        elem_1008 = struct.pack('<HH I H', 0x0000, 0x1008, 2, 1)  # Action Type ID = 1
        command_set = self._build_dimse_command(sop_class, 0x0130, msg_id, 0x0102,
                                                 extra_elements=elem_1000 + elem_1008)
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_pdata_n_create(self, fields: Dict[str, Any]) -> bytes:
        """N-CREATE-RQ (0x0140) — create a SOP instance (e.g. Modality Procedure Step)."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        # Modality Performed Procedure Step SOP Class
        sop_class = b'1.2.840.10008.3.1.2.3.3'
        sop_instance = b'1.2.3.4.5.9999'
        if len(sop_instance) % 2:
            sop_instance += b'\x00'
        elem_1000 = struct.pack('<HH I', 0x0000, 0x1000, len(sop_instance)) + sop_instance
        command_set = self._build_dimse_command(sop_class, 0x0140, msg_id, 0x0101,
                                                 extra_elements=elem_1000)
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_pdata_n_set(self, fields: Dict[str, Any]) -> bytes:
        """N-SET-RQ (0x0120) — modify attributes of a SOP instance."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        sop_class = b'1.2.840.10008.3.1.2.3.3'  # Modality Performed Procedure Step
        sop_instance = b'1.2.3.4.5.9999'
        if len(sop_instance) % 2:
            sop_instance += b'\x00'
        # Requested SOP Instance UID (0000,1001)
        elem_1001 = struct.pack('<HH I', 0x0000, 0x1001, len(sop_instance)) + sop_instance
        command_set = self._build_dimse_command(sop_class, 0x0120, msg_id, 0x0102,
                                                 extra_elements=elem_1001)
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def _build_pdata_n_delete(self, fields: Dict[str, Any]) -> bytes:
        """N-DELETE-RQ (0x0150) — delete a SOP instance."""
        ctx_id = fields.get("context_id", 1)
        msg_id = fields.get("message_id", 1)
        sop_class = b'1.2.840.10008.3.1.2.3.3'
        sop_instance = b'1.2.3.4.5.9999'
        if len(sop_instance) % 2:
            sop_instance += b'\x00'
        elem_1001 = struct.pack('<HH I', 0x0000, 0x1001, len(sop_instance)) + sop_instance
        command_set = self._build_dimse_command(sop_class, 0x0150, msg_id, 0x0101,
                                                 extra_elements=elem_1001)
        return self._build_pdata_pdv(ctx_id, 0x03, command_set)

    def get_state_transitions(self) -> List[StateTransition]:
        return [
            # Valid sequences
            StateTransition("normal", ["assoc_rq", "pdata", "release_rq"],
                           "Normal association with C-ECHO", is_valid=True),
            StateTransition("normal_no_release", ["assoc_rq", "pdata"],
                           "Association without release", is_valid=True),

            # Invalid sequences (for fuzzing)
            StateTransition("pdata_first", ["pdata"],
                           "PDATA without association", is_valid=False),
            StateTransition("double_assoc", ["assoc_rq", "assoc_rq"],
                           "Two association requests", is_valid=False),
            StateTransition("pdata_flood", ["assoc_rq", "pdata", "pdata", "pdata", "pdata"],
                           "Multiple PDATA in sequence", is_valid=False, flood=True),
            StateTransition("abort_continue", ["assoc_rq", "abort", "pdata"],
                           "Continue after abort", is_valid=False),
            StateTransition("release_continue", ["assoc_rq", "release_rq", "pdata"],
                           "Continue after release", is_valid=False),
            StateTransition("immediate_abort", ["assoc_rq", "abort"],
                           "Immediate abort after association", is_valid=False),
            StateTransition("client_sends_ac", ["assoc_ac"],
                           "Client sends ASSOC-AC (server role)", is_valid=False),
            StateTransition("client_sends_rj", ["assoc_rj"],
                           "Client sends ASSOC-RJ (server role)", is_valid=False),

            # Multi-step sequences: valid echo first, then target command
            StateTransition("echo_then_store", ["assoc_rq", "pdata_valid", "pdata_c_store"],
                           "Valid C-ECHO then C-STORE hang", is_valid=False),
            StateTransition("echo_then_find", ["assoc_rq", "pdata_valid", "pdata_c_find"],
                           "Valid C-ECHO then C-FIND patient enum", is_valid=False),
            StateTransition("echo_then_move", ["assoc_rq", "pdata_valid", "pdata_c_move"],
                           "Valid C-ECHO then C-MOVE", is_valid=False),
            StateTransition("echo_then_get", ["assoc_rq", "pdata_valid", "pdata_c_get"],
                           "Valid C-ECHO then C-GET", is_valid=False),
            StateTransition("multi_command",
                           ["assoc_rq", "pdata_valid", "pdata_c_store", "pdata_c_find"],
                           "4-PDU deep chain: echo → store → find", is_valid=False),
            StateTransition("store_then_find", ["assoc_rq", "pdata_c_store", "pdata_c_find"],
                           "C-STORE then C-FIND", is_valid=False),
            StateTransition("cfind_flood",
                           ["assoc_rq", "pdata_c_find", "pdata_c_find", "pdata_c_find"],
                           "C-FIND flood", is_valid=False, flood=True),
            StateTransition("cstore_flood",
                           ["assoc_rq", "pdata_c_store", "pdata_c_store", "pdata_c_store"],
                           "C-STORE flood", is_valid=False, flood=True),
            StateTransition("echo_store_find",
                           ["assoc_rq", "pdata_valid", "pdata_c_store", "pdata_c_move"],
                           "4-PDU: echo → store → move", is_valid=False),

            # Partial dataset attacks: command PDV says dataset present, none follows
            StateTransition("partial_store",
                           ["assoc_rq", "pdata_c_store_partial"],
                           "C-STORE command only (no dataset PDV) → server blocks waiting",
                           is_valid=False),
            StateTransition("echo_partial_store",
                           ["assoc_rq", "pdata_valid", "pdata_c_store_partial"],
                           "Valid echo then partial C-STORE (no dataset)", is_valid=False),
            StateTransition("partial_store_then_find",
                           ["assoc_rq", "pdata_c_store_partial", "pdata_c_find"],
                           "Partial C-STORE then C-FIND", is_valid=False),
            StateTransition("partial_store_flood",
                           ["assoc_rq", "pdata_c_store_partial", "pdata_c_store_partial",
                            "pdata_c_store_partial"],
                           "Partial C-STORE flood", is_valid=False, flood=True),

            # N-class DIMSE commands (rarely fuzzed, potentially buggy handlers)
            StateTransition("n_get_attack",
                           ["assoc_rq", "pdata_n_get"],
                           "N-GET-RQ (0x0110) — N-class handler attack", is_valid=False),
            StateTransition("n_event_attack",
                           ["assoc_rq", "pdata_n_event"],
                           "N-EVENT-REPORT-RQ (0x0100) attack", is_valid=False),
            StateTransition("echo_n_get",
                           ["assoc_rq", "pdata_valid", "pdata_n_get"],
                           "Valid echo then N-GET", is_valid=False),
            StateTransition("n_get_then_find",
                           ["assoc_rq", "pdata_n_get", "pdata_c_find"],
                           "N-GET then C-FIND", is_valid=False),
            StateTransition("n_get_flood",
                           ["assoc_rq", "pdata_n_get", "pdata_n_get", "pdata_n_get"],
                           "N-GET flood", is_valid=False, flood=True),

            # 5-6 PDU deep chains
            StateTransition("echo_find_store",
                           ["assoc_rq", "pdata_valid", "pdata_c_find", "pdata_c_store"],
                           "5-PDU: echo → C-FIND → C-STORE", is_valid=False),
            StateTransition("echo_store_find_move",
                           ["assoc_rq", "pdata_valid", "pdata_c_store", "pdata_c_find",
                            "pdata_c_move"],
                           "5-PDU: echo → store → find → move", is_valid=False),
            StateTransition("echo_partial_find_move",
                           ["assoc_rq", "pdata_valid", "pdata_c_store_partial", "pdata_c_find",
                            "pdata_c_move"],
                           "5-PDU: echo → partial-store → find → move", is_valid=False),
            StateTransition("full_workflow",
                           ["assoc_rq", "pdata_valid", "pdata_c_store", "pdata_c_find",
                            "pdata_c_get", "pdata_c_move"],
                           "6-PDU full DICOM workflow", is_valid=False),

            # Multi-context sequences: properly negotiated SOP classes
            # These reach the real C-FIND/C-STORE handlers (different code path
            # from Verification SOP context attacks above).
            StateTransition("multi_ctx_find",
                           ["assoc_rq_multi", "pdata_c_find_qr"],
                           "Multi-ctx ASSOC + C-FIND on negotiated Q/R ctx=5", is_valid=False),
            StateTransition("multi_ctx_store",
                           ["assoc_rq_multi", "pdata_c_store_ct"],
                           "Multi-ctx ASSOC + C-STORE on negotiated CT ctx=3 (partial)", is_valid=False),
            StateTransition("multi_ctx_store_find",
                           ["assoc_rq_multi", "pdata_c_store_ct", "pdata_c_find_qr"],
                           "Multi-ctx: C-STORE then C-FIND on negotiated contexts", is_valid=False),
            StateTransition("multi_ctx_full",
                           ["assoc_rq_multi", "pdata_valid", "pdata_c_store_ct",
                            "pdata_c_find_qr", "pdata_c_move_qr"],
                           "5-PDU multi-context full workflow on negotiated contexts", is_valid=False),

            # C-CANCEL attacks — cancel in-progress C-FIND or C-MOVE
            StateTransition("find_then_cancel",
                           ["assoc_rq", "pdata_c_find", "pdata_c_cancel"],
                           "C-FIND then C-CANCEL — cancel handler robustness", is_valid=False),
            StateTransition("move_then_cancel",
                           ["assoc_rq", "pdata_c_move", "pdata_c_cancel"],
                           "C-MOVE then C-CANCEL", is_valid=False),
            StateTransition("multi_ctx_find_cancel",
                           ["assoc_rq_multi", "pdata_c_find_qr", "pdata_c_cancel"],
                           "Negotiated C-FIND then C-CANCEL", is_valid=False),

            # N-class DIMSE commands: N-ACTION, N-CREATE, N-SET, N-DELETE
            StateTransition("n_action_attack",
                           ["assoc_rq", "pdata_n_action"],
                           "N-ACTION-RQ (0x0130) storage commitment handler", is_valid=False),
            StateTransition("n_create_attack",
                           ["assoc_rq", "pdata_n_create"],
                           "N-CREATE-RQ (0x0140) modality procedure step creation", is_valid=False),
            StateTransition("n_set_attack",
                           ["assoc_rq", "pdata_n_set"],
                           "N-SET-RQ (0x0120) SOP instance attribute modification", is_valid=False),
            StateTransition("n_delete_attack",
                           ["assoc_rq", "pdata_n_delete"],
                           "N-DELETE-RQ (0x0150) SOP instance deletion", is_valid=False),
            StateTransition("echo_n_create",
                           ["assoc_rq", "pdata_valid", "pdata_n_create"],
                           "Valid C-ECHO then N-CREATE (create worklist entry)", is_valid=False),
            StateTransition("n_set_then_delete",
                           ["assoc_rq", "pdata_n_set", "pdata_n_delete"],
                           "N-SET then N-DELETE — modify then delete", is_valid=False),

            # Study and worklist queries: different SOP classes and code paths
            StateTransition("study_find",
                           ["assoc_rq", "pdata_c_find_study"],
                           "C-FIND Study Root Q/R — study-level query handler", is_valid=False),
            StateTransition("worklist_find",
                           ["assoc_rq", "pdata_c_find_worklist"],
                           "C-FIND Modality Worklist — scheduling handler", is_valid=False),
            StateTransition("worklist_then_store",
                           ["assoc_rq", "pdata_c_find_worklist", "pdata_c_store"],
                           "Worklist query then C-STORE chain", is_valid=False),
            StateTransition("echo_study_find",
                           ["assoc_rq", "pdata_valid", "pdata_c_find_study"],
                           "Valid C-ECHO then Study Root C-FIND", is_valid=False),
            StateTransition("multi_ctx_worklist",
                           ["assoc_rq_multi", "pdata_c_find_worklist"],
                           "Multi-ctx ASSOC then Modality Worklist C-FIND", is_valid=False),
        ]

    def get_payload_targets(self) -> List[PayloadTarget]:
        return [
            # ASSOC_RQ fields — injected in every sequence
            PayloadTarget("called_ae", "called_ae", max_size=16, encoding="string"),
            PayloadTarget("calling_ae", "calling_ae", max_size=16, encoding="string"),
            PayloadTarget("abstract_syntax", "abstract_syntax", max_size=64, encoding="bytes"),
            PayloadTarget("transfer_syntax", "transfer_syntax", max_size=64, encoding="bytes"),
            PayloadTarget("impl_uid", "impl_uid", max_size=64, encoding="bytes"),
            # Dataset fields — only reachable via specific DIMSE commands;
            # preferred_sequence routes the action to the right PDU type.
            PayloadTarget("patient_name", "patient_name", max_size=64, encoding="string",
                          preferred_sequence="echo_then_find"),
            PayloadTarget("sop_instance_uid", "sop_instance_uid", max_size=64, encoding="string",
                          preferred_sequence="echo_partial_store"),
            # Study Root query injection: injectable into Study Root C-FIND (0020,000D)
            PayloadTarget("study_uid", "study_uid", max_size=64, encoding="string",
                          preferred_sequence="study_find"),
            # Worklist patient name injection (same field name, different delivery path)
            PayloadTarget("worklist_patient", "patient_name", max_size=64, encoding="string",
                          preferred_sequence="worklist_find"),
        ]

    def parse_response(self, data: bytes) -> Dict[str, Any]:
        if not data:
            return {"type": "empty", "success": False}

        pdu_type = data[0]
        result = {
            "type": PDU_TYPES.get(pdu_type, f"type_{pdu_type:02x}"),
            "pdu_type": pdu_type,
            "success": False,
            "raw_length": len(data),
        }

        if pdu_type == 0x02:  # A-ASSOCIATE-AC
            result["success"] = True
            result["type"] = "accept"
        elif pdu_type == 0x03:  # A-ASSOCIATE-RJ
            result["type"] = "reject"
            if len(data) >= 10:
                result["reject_result"] = data[7]
                result["reject_source"] = data[8]
                result["reject_reason"] = data[9]
        elif pdu_type == 0x04:  # P-DATA-TF
            result["success"] = True
            result["type"] = "pdata"
        elif pdu_type == 0x06:  # A-RELEASE-RP
            result["success"] = True
            result["type"] = "release"
        elif pdu_type == 0x07:  # A-ABORT
            result["type"] = "abort"
            if len(data) >= 10:
                result["abort_source"] = data[8]
                result["abort_reason"] = data[9]

        return result

    def is_interesting_response(self, response: Dict[str, Any]) -> Tuple[bool, float]:
        resp_type = response.get("type", "")

        # Response rewards (multipliers applied to 15.0 base).
        # Ordering matches "how deep into server code did we reach":
        #   pdata/type_xx > empty > accept > release > abort >> reject/reset
        #
        # IMPORTANT: abort is intentionally LOW (0.3) to prevent the RL from
        # exploiting fast abort-inducing actions.  At 500ms per step, abort
        # would otherwise beat hang (4.5s) on reward-per-second even though
        # hang is the actual DoS vulnerability we want to find.
        rewards = {
            "pdata":   (True, 5.0),   # Server processed DIMSE and returned data (deepest path)
            "empty":   (True, 2.5),   # Closed without response (unexpected state)
            "accept":  (True, 1.0),   # Association accepted
            "release": (True, 0.8),   # Normal release
            "abort":   (True, 0.3),   # Server rejected PDU — common, not interesting
            "reject":  (False, 0.2),  # Association rejected (very common)
            "reset":   (False, 0.1),  # TCP reset (very common)
            "timeout": (True, 0.0),   # Handled separately by _send_sequence hang logic
        }

        # Unknown response types are very interesting (undocumented server state)
        if resp_type.startswith("type_"):
            return (True, 5.0)

        return rewards.get(resp_type, (False, 0.5))

    def check_health(self, host: str, port: int, timeout: float = 5.0) -> HealthCheckResult:
        """Send C-ECHO to check server health."""
        result = HealthCheckResult(is_healthy=False)

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)

            t_start = time.monotonic()
            sock.connect((host, port))

            # Send ASSOC_RQ
            assoc_rq = self._build_assoc_rq({}, {})
            sock.sendall(assoc_rq)

            # Get response
            resp = sock.recv(4096)
            t_end = time.monotonic()

            result.latency_ms = (t_end - t_start) * 1000

            if resp and resp[0] == 0x02:  # ASSOC_AC
                result.is_healthy = True
                result.details["association"] = "accepted"

                # Send C-ECHO
                pdata = self._build_pdata({"command_field": 0x0030, "message_id": 1})
                sock.sendall(pdata)

                echo_resp = sock.recv(4096)
                if echo_resp and echo_resp[0] == 0x04:
                    result.details["c_echo"] = "success"
                else:
                    result.details["c_echo"] = "failed"

            elif resp and resp[0] == 0x03:
                result.details["association"] = "rejected"
            else:
                result.details["association"] = "unknown"

            sock.close()

        except socket.timeout:
            result.error = "timeout"
        except ConnectionRefusedError:
            result.error = "connection_refused"
        except Exception as e:
            result.error = str(e)

        return result

    def compute_reward(self, response: Dict[str, Any], response_time_ms: float,
                       field_mutations: Dict[str, Any],
                       payload_injections: Dict[str, bytes]) -> float:
        """DICOM-specific reward computation."""
        reward = 0.0

        # Base reward from response
        is_interesting, multiplier = self.is_interesting_response(response)
        if is_interesting:
            reward += 15.0 * multiplier

        # Slow-response bonus: reward responses significantly slower than the
        # server's normal latency (~315ms for this Orthanc instance).
        # Flat +25 for anything >100ms was useless since ALL responses are >315ms.
        # Now reward only genuinely abnormal slowness.
        if response_time_ms > 3000:     # >3s: very suspicious, possible blocking
            reward += 20.0
        elif response_time_ms > 1500:   # >1.5s: noticeably slow
            reward += 10.0
        elif response_time_ms > 800:    # >800ms: slightly above baseline (315ms)
            reward += 4.0

        # Semantic mutation bonus
        critical_fields = {"message_id", "context_id", "command_field"}
        for field in critical_fields:
            if field in field_mutations:
                val = field_mutations[field]
                # Bonus for boundary values
                if field == "message_id" and val in (0, 65535, 32767):
                    reward += 5.0
                elif field == "context_id" and val in (0, 2, 254):  # Invalid even
                    reward += 5.0
                elif field == "command_field" and val in (0x8030, 0xFFFF, 0x0000):
                    reward += 5.0

        # Payload bonus
        if payload_injections:
            reward += 8.0 * len(payload_injections)

        return reward

    # =========================================================================
    # Engine hooks — DICOM owns its action space, transport and corpus format.
    # GenericFuzzEnv calls these (all optional/guarded) so DICOM runs on the
    # single shared RL engine instead of a forked env. See generic_env.py.
    # =========================================================================

    def build_actions(self, env) -> List[Tuple[str, Dict[str, Any]]]:
        """DICOM action space (semantic / state / payload / combo), by mode.

        Replaces the generic 5G action builder for DICOM so the 5G-only
        categories (seq_payload, scenario, body_fuzz, …) are not emitted.
        """
        actions: List[Tuple[str, Dict[str, Any]]] = []
        semantic_fields   = self.get_semantic_fields()
        state_transitions = self.get_state_transitions()
        payload_targets   = self.get_payload_targets()
        mode = getattr(env, 'mode', 'hybrid')

        if mode in ("semantic", "hybrid"):
            for fd in semantic_fields:
                for val in self.get_mutation_values(fd.name):
                    actions.append(("semantic", {"field": fd.name, "value": val}))

        if mode in ("state", "hybrid"):
            for t in state_transitions:
                actions.append(("state", {"sequence": t.name,
                                          "messages": t.message_sequence,
                                          "flood": t.flood}))

        if mode in ("aggressive", "hybrid"):
            for target in payload_targets:
                for payload_type in GENERIC_PAYLOADS:
                    actions.append(("payload", {"target": target.name,
                                                "payload_type": payload_type}))
                # Curated DICOM dictionary values for this target (one action per
                # non-empty dictionary; a value is random.choice'd at execution).
                for dname in TARGET_DICTS.get(target.name, []):
                    if _load_dict(dname):
                        actions.append(("payload", {"target": target.name,
                                                    "dict": dname}))

        if mode == "hybrid" and semantic_fields and state_transitions:
            invalid_states = [t for t in state_transitions if not t.is_valid]
            for fd in semantic_fields[:3]:
                for val in self.get_mutation_values(fd.name)[:3]:
                    for st in invalid_states[:3]:
                        actions.append(("combo", {"field": fd.name, "value": val,
                                                  "sequence": st.name,
                                                  "messages": st.message_sequence,
                                                  "flood": st.flood}))

        if mode == "session":
            # Byte-level structure-aware PDATA mutation inside a valid association.
            for name, offset in SESSION_TARGETS:
                for mut, mut_name in enumerate(SESSION_MUT_NAMES):
                    actions.append(("session", {"name": name, "offset": offset,
                                                "mut": mut, "mut_name": mut_name}))
        return actions

    def novelty_snapshot(self) -> Dict[str, Any]:
        """Dashboard novelty signal for DICOM: distinct semantic hang buckets."""
        return {"novel_states": len(self._seen_mutation_keys),
                "novel_trajectories": 0}

    def seed_fields(self) -> Optional[Dict[str, Any]]:
        """~15% of episodes, start fields from a loaded seed corpus entry."""
        if self._seeds and random.random() < 0.15:
            return dict(random.choice(self._seeds))
        return None

    def _load_seeds(self, seed_dir: str):
        """Load seed field dicts from *.json corpus sidecars under seed_dir."""
        patterns = [
            os.path.join(seed_dir, "*.json"),
            os.path.join(seed_dir, "hangs", "*.json"),
            os.path.join(seed_dir, "crashes", "*.json"),
        ]
        for pat in patterns:
            for path in glob.glob(pat):
                try:
                    with open(path) as f:
                        data = json.load(f)
                    if data.get("fields"):
                        self._seeds.append(data["fields"])
                except Exception:
                    pass
        if self._seeds:
            logger.info("[seeds] Loaded %d seed field dicts from %s",
                        len(self._seeds), seed_dir)

    def execute_sequence(self, env, action_type: str,
                         action_params: Dict[str, Any]) -> Tuple[float, Dict[str, Any]]:
        """DICOM transport: apply the mutation, pick the PDU sequence, run the
        single-association multi-PDU exchange, and save a corpus entry on
        crash/hang. Operates on the shared env's field/payload/counter state."""
        info = {"action_type": action_type, "response": "none",
                "crash": False, "hang": False}
        if not env.target_host:
            return 0.0, info

        # Apply mutation / payload
        if action_type == "semantic":
            env.current_fields[action_params["field"]] = action_params["value"]
            info["mutation"] = f"{action_params['field']}={action_params['value']}"
        elif action_type == "payload":
            target = action_params["target"]
            if "dict" in action_params:
                dname = action_params["dict"]
                pool = _load_dict(dname)
                if pool:
                    env.current_payloads[target] = random.choice(pool)
                info["payload"] = f"dict:{dname}->{target}"
            else:
                payload_type = action_params["payload_type"]
                env.current_payloads[target] = random.choice(GENERIC_PAYLOADS[payload_type])
                info["payload"] = f"{payload_type}->{target}"
        elif action_type == "combo":
            env.current_fields[action_params["field"]] = action_params["value"]
            info["mutation"] = f"{action_params['field']}={action_params['value']}"

        if action_type == "session":
            # Byte-level structure-aware mutation of a valid PDATA, sent inside a
            # valid association so the mutated PDU reaches the DIMSE command parser.
            p = action_params
            info["mutation"] = f"{p['name']}:{p['mut_name']}"
            info["sequence"] = "session"
            assoc = self.build_message("assoc_rq", env.current_fields, {})
            seed = bytearray(self.build_message("pdata_valid", env.current_fields, {}))
            _apply_byte_mutation(seed, p["offset"], p["mut"])
            reward, exec_info = self._send_sequence(
                env, ["assoc_rq", "pdata"], action_type="session",
                prebuilt=[("assoc_rq", assoc), ("pdata", bytes(seed))])
        else:
            # Determine the message sequence
            flood_mode = False
            if action_type in ("state", "combo"):
                messages = action_params.get("messages", self.get_message_types()[:1])
                info["sequence"] = action_params.get("sequence", "default")
                flood_mode = action_params.get("flood", False)
            elif action_type == "payload":
                # Route dataset-level payloads (patient_name, sop_instance_uid) into
                # the DIMSE command that actually carries them (C-FIND / C-STORE).
                target = action_params["target"]
                preferred_seq = None
                for pt in self.get_payload_targets():
                    if pt.name == target and getattr(pt, "preferred_sequence", None):
                        preferred_seq = pt.preferred_sequence
                        break
                messages = None
                if preferred_seq:
                    for t in self.get_state_transitions():
                        if t.name == preferred_seq:
                            messages = t.message_sequence
                            flood_mode = t.flood
                            info["sequence"] = t.name
                            break
                    else:
                        preferred_seq = None
                if not preferred_seq:
                    valid = [t for t in self.get_state_transitions() if t.is_valid]
                    messages = min(valid, key=lambda t: len(t.message_sequence)).message_sequence
            else:
                # Default: shortest valid sequence (avoids release_rq false timeouts).
                valid = [t for t in self.get_state_transitions() if t.is_valid]
                messages = (min(valid, key=lambda t: len(t.message_sequence)).message_sequence
                            if valid else self.get_message_types()[:1])

            reward, exec_info = self._send_sequence(env, messages, flood_mode=flood_mode,
                                                    action_type=action_type)
        info.update(exec_info)

        # Corpus saving (one entry per novel semantic hang bucket; every crash).
        if info.get("crash"):
            self._save_corpus_entry(env, "crash", reward, info)
        elif info.get("hang"):
            if self._is_novel_hang(info):
                self._save_corpus_entry(env, "hang", reward, info)
            else:
                self._skipped_duplicates += 1
                env._skipped_duplicates = getattr(env, "_skipped_duplicates", 0) + 1
        return reward, info

    def _send_sequence(self, env, message_types: List[str],
                       flood_mode: bool = False,
                       action_type: str = "unknown",
                       prebuilt: Optional[List[Tuple[str, bytes]]] = None
                       ) -> Tuple[float, Dict[str, Any]]:
        """Send a DICOM PDU sequence on one association; classify hang vs busy.

        prebuilt: optional list of (label, raw_bytes) PDUs to send verbatim instead
        of building each from env fields (used by `session` mode, which sends a
        pre-mutated PDATA)."""
        info = {"responses": [], "response": "none", "crash": False,
                "hang": False, "response_time_ms": 0}
        total_reward = 0.0
        conn_params = self.get_connection_params()
        sent_pdus: List[Tuple[str, bytes]] = []
        recv_pdus: List[Tuple[str, bytes]] = []

        try:
            if conn_params.get('socket_type') == 'udp':
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if conn_params.get('tcp_nodelay') and conn_params.get('socket_type') != 'udp':
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(5.0)
            sock.connect((env.target_host, env.target_port))

            seq = prebuilt if prebuilt is not None else message_types
            n_msgs = len(seq)
            for i, item in enumerate(seq):
                is_last = (i == n_msgs - 1)
                if prebuilt is not None:
                    msg_type, message = item
                else:
                    msg_type = item
                    message = self.build_message(
                        message_type=msg_type,
                        fields=env.current_fields,
                        payloads={k: v for k, v in env.current_payloads.items() if v is not None},
                    )
                sent_pdus.append((msg_type, message))
                t_start = time.monotonic()

                try:
                    sock.sendall(message)
                except (BrokenPipeError, ConnectionResetError):
                    info["responses"].append({"message": msg_type, "response": "closed",
                                              "time_ms": (time.monotonic() - t_start) * 1000})
                    info["response"] = "closed"
                    break

                # Per-PDU timeout: last/ASSOC get a full 4s window; flood
                # intermediates 0.3s; other intermediates 1.5s (aborts ~300ms).
                is_assoc = (i == 0)
                if is_last or is_assoc:
                    recv_timeout = 4.0
                elif flood_mode:
                    recv_timeout = 0.3
                else:
                    recv_timeout = 1.5
                sock.settimeout(recv_timeout)

                try:
                    resp_data = sock.recv(4096)
                    resp_time = (time.monotonic() - t_start) * 1000
                    if not resp_data:
                        parsed = {"type": "closed", "success": False}
                    else:
                        parsed = self.parse_response(resp_data)
                        recv_pdus.append((msg_type, resp_data))
                    info["responses"].append({"message": msg_type,
                                              "response": parsed.get("type", "unknown"),
                                              "time_ms": resp_time,
                                              "recv_bytes": len(resp_data) if resp_data else 0})
                    info["response"] = parsed.get("type", "unknown")
                    info["response_time_ms"] = resp_time
                    total_reward += self.compute_reward(
                        response=parsed, response_time_ms=resp_time,
                        field_mutations=env.current_fields,
                        payload_injections={k: v for k, v in env.current_payloads.items() if v})
                    if parsed.get("success"):
                        env.counters["successes"] += 1

                except socket.timeout:
                    elapsed_ms = (time.monotonic() - t_start) * 1000
                    if not is_last and flood_mode:
                        info["responses"].append({"message": msg_type,
                                                  "response": "flood_continue",
                                                  "time_ms": elapsed_ms})
                        continue

                    import select as _select
                    try:
                        rd, _, ex = _select.select([sock], [], [sock], 0.1)
                        if ex:
                            socket_alive = False
                        elif rd:
                            peek = sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                            socket_alive = len(peek) > 0
                        else:
                            socket_alive = True
                    except Exception:
                        socket_alive = False

                    # Real DICOM hang requires getting past the ASSOC stage; a
                    # timeout on ASSOC_RQ with socket alive is server overload.
                    got_past_assoc = any(
                        r["response"] in ("accept", "pdata", "release")
                        for r in info["responses"])

                    if socket_alive and not got_past_assoc:
                        info["responses"].append({"message": msg_type,
                                                  "response": "server_busy",
                                                  "time_ms": elapsed_ms})
                        info["response"] = "server_busy"
                        info["response_time_ms"] = elapsed_ms
                        info["hang"] = False
                        info["server_busy"] = True
                        self._consecutive_busy += 1
                        time.sleep(min(0.5 * self._consecutive_busy, 5.0))
                    else:
                        self._consecutive_busy = 0
                        label = "true_hang" if socket_alive else "timeout"
                        info["responses"].append({"message": msg_type, "response": label,
                                                  "time_ms": elapsed_ms})
                        info["response"] = label
                        info["response_time_ms"] = elapsed_ms
                        info["hang"] = socket_alive
                        if socket_alive:
                            env.counters["hangs"] += 1
                            n = self._hang_counts.get(action_type, 0)
                            self._hang_counts[action_type] = n + 1
                            total_reward += (80.0 if n == 0 else 40.0 if n == 1
                                             else 15.0 if n < 10 else 3.0)
                        else:
                            total_reward += 5.0
                    break

            # Depth bonus: reward intermediate PDUs that drew valid responses.
            depth_bonus = sum(3.0 for r in info["responses"]
                              if r["response"] not in ("timeout", "true_hang",
                                                       "closed", "flood_continue"))
            if len(info["responses"]) > 1 and depth_bonus > 0:
                total_reward += depth_bonus

            # On hang, send A-ABORT so Orthanc tears down its stuck thread.
            if info.get("hang"):
                try:
                    abort_pdu = struct.pack('>BBi', 0x07, 0, 4) + b'\x00\x00\x00\x00'
                    sock.settimeout(0.5)
                    sock.sendall(abort_pdu)
                except Exception:
                    pass
                time.sleep(0.5)
            sock.close()

        except ConnectionResetError:
            info["response"] = "reset"
            total_reward += 5.0
        except ConnectionRefusedError:
            info["response"] = "refused"
            time.sleep(0.3)
            health = self.check_health(env.target_host, env.target_port, timeout=2.0)
            if not health.is_healthy:
                info["crash"] = True
                env.counters["crashes"] += 1
                total_reward += 150.0
        except Exception as e:
            info["response"] = "error"
            info["error"] = str(e)
            env.counters["errors"] += 1
            total_reward += 3.0

        info["sent_pdus"] = sent_pdus
        info["recv_pdus"] = recv_pdus
        env.response_history.append(info["response"])
        return total_reward, info

    def _is_novel_hang(self, info: Dict[str, Any]) -> bool:
        """One corpus entry per (action_type, mutation/payload/sequence) bucket."""
        key = (f"{info.get('action_type', 'unknown')}:"
               f"{info.get('mutation') or info.get('payload') or info.get('sequence') or '?'}")
        if key in self._seen_mutation_keys:
            return False
        self._seen_mutation_keys.add(key)
        return True

    def _save_corpus_entry(self, env, kind: str, ep_reward: float,
                           info: Dict[str, Any]) -> str:
        """Write <dir>/<kind>s/<kind>_NNNN_<ts>.{bin,resp.bin,json}.

        The .resp.bin holds server PDUs so C-FIND responses can be decoded
        offline (pydicom) to extract leaked patient data.
        """
        base = env.crash_dir if kind == "crash" else env.hang_dir
        if not base:
            return ""
        subdir = os.path.join(base, f"{kind}s")
        os.makedirs(subdir, exist_ok=True)
        ts = int(time.time())
        stem = f"{kind}_{self._corpus_idx:04d}_{ts}"
        self._corpus_idx += 1
        env._corpus_saved = getattr(env, "_corpus_saved", 0) + 1

        sent_pdus = info.get("sent_pdus", [])
        raw = b"".join(p for _, p in sent_pdus) if sent_pdus else b""
        if raw:
            with open(os.path.join(subdir, f"{stem}.bin"), "wb") as f:
                f.write(raw)
        recv_pdus = info.get("recv_pdus", [])
        if recv_pdus:
            with open(os.path.join(subdir, f"{stem}.resp.bin"), "wb") as f:
                f.write(b"".join(p for _, p in recv_pdus))

        meta = {
            "kind": kind, "index": self._corpus_idx - 1, "timestamp": ts,
            "protocol": self.protocol_name, "action_type": info.get("action_type"),
            "mutation": info.get("mutation"), "payload": info.get("payload"),
            "sequence": info.get("sequence"), "response": info.get("response"),
            "response_time_ms": info.get("response_time_ms"),
            "episode_reward": ep_reward, "fields": dict(env.current_fields),
            "sent_pdu_types": [pt for pt, _ in sent_pdus],
            "sent_pdu_sizes": [len(p) for _, p in sent_pdus],
            "exchanges": info.get("responses", []),
        }
        json_path = os.path.join(subdir, f"{stem}.json")
        with open(json_path, "w") as f:
            json.dump(meta, f, indent=2, default=str)
        logger.warning("[CORPUS] Saved %s -> %s", kind, json_path)
        return json_path
