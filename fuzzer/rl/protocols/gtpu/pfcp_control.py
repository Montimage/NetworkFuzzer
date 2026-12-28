"""PFCP runtime-state manager for the GTP-U fuzzer.

The GTP-U fuzzer needs at least one PDR/F-TEID installed in the UPF to reach
stateful/deep packet-processing paths.  This module provisions that state
internally, keeps the PFCP association alive, and can recreate the session
after an UPF restart.
"""

import logging
import socket
import threading
from typing import Optional

from .setup_pfcp_sdf_session import (
    build_assoc_setup,
    build_heartbeat_resp,
    build_session_del,
    build_session_estab,
    build_session_report_resp,
    parse_pfcp,
    pfcp_exchange,
)

logger = logging.getLogger(__name__)


def _add_free5gc_ul_ohr(packet: bytes) -> bytes:
    """Add Outer Header Removal (IE 95, GTP-U/UDP/IPv4) inside Create PDR.

    Limited to the baseline PFCP Session Establishment built for GTP-U.
    Lengths are validated and adjusted at both PFCP and grouped-IE levels.
    """
    if len(packet) < 16 or packet[1] != 50 or not (packet[0] & 0x01):
        raise ValueError("Expected a PFCP Session Establishment Request with SEID")
    if int.from_bytes(packet[2:4], "big") != len(packet) - 4:
        raise ValueError("Invalid PFCP message length")

    position = 16  # PFCP session header, S=1
    pdrs = []
    while position < len(packet):
        if position + 4 > len(packet):
            raise ValueError("Truncated top-level PFCP IE")
        ie_type = int.from_bytes(packet[position:position+2], "big")
        ie_length = int.from_bytes(packet[position+2:position+4], "big")
        end = position + 4 + ie_length
        if end > len(packet):
            raise ValueError("Invalid top-level PFCP IE length")
        if ie_type == 1:  # Create PDR
            has_pdi = False
            child = position + 4
            while child < end:
                if child + 4 > end:
                    raise ValueError("Truncated Create PDR child IE")
                child_type = int.from_bytes(packet[child:child+2], "big")
                child_len = int.from_bytes(packet[child+2:child+4], "big")
                child_end = child + 4 + child_len
                if child_end > end:
                    raise ValueError("Invalid Create PDR child IE length")
                if child_type == 95:
                    return packet  # Already has OHR; no duplicate
                if child_type == 2:
                    has_pdi = True
                child = child_end
            if not has_pdi:
                raise ValueError("Create PDR has no PDI")
            pdrs.append((position, ie_length, end))
        position = end
    if len(pdrs) != 1:
        raise ValueError(f"Expected one baseline Create PDR, got {len(pdrs)}")

    start, old_length, end = pdrs[0]
    ohr = bytes.fromhex("005f000100")  # type=95, length=1, GTP-U/UDP/IPv4
    result = bytearray(packet)
    result[end:end] = ohr
    result[start+2:start+4] = (old_length + len(ohr)).to_bytes(2, "big")
    result[2:4] = (len(result) - 4).to_bytes(2, "big")
    return bytes(result)


class PfcpSessionManager:
    """Own one PFCP association + one baseline session for GTP-U fuzzing."""

    def __init__(
        self,
        upf_pfcp_host: str,
        upf_gtpu_ip: str,
        upf_pfcp_port: int = 8805,
        cp_ip: str = "127.0.0.6",
        cp_port: int = 8805,
        teid_base: int = 0x10000001,
        cp_seid_base: int = 0xF1000001,
        ue_ip: str = "10.45.0.2",
        sdf: str = "permit out ip from any to assigned",
        timeout: float = 5.0,
        recovery_ts: int = 0xEE000002,
        free5gc_ul_ohr: bool = False,
    ):
        self.target = (upf_pfcp_host, int(upf_pfcp_port))
        self.upf_gtpu_ip = upf_gtpu_ip
        self.cp_ip = cp_ip
        self.cp_port = int(cp_port)
        self.teid_base = int(teid_base) & 0xFFFFFFFF
        self.cp_seid_base = int(cp_seid_base) & 0xFFFFFFFFFFFFFFFF
        self.ue_ip = ue_ip
        self.sdf = sdf
        self.timeout = float(timeout)
        self.recovery_ts = int(recovery_ts) & 0xFFFFFFFF
        self._free5gc_ul_ohr = bool(free5gc_ul_ohr)

        self.sock: Optional[socket.socket] = None
        self.current_teid: Optional[int] = None
        self.upf_seid: Optional[int] = None
        self.cp_seid: Optional[int] = None

        self._generation = 0
        self._lock = threading.RLock()
        self._hb_stop = threading.Event()
        self._hb_thread: Optional[threading.Thread] = None

    def _next_ids(self):
        self._generation += 1
        teid = (self.teid_base + self._generation - 1) & 0xFFFFFFFF
        if teid == 0:
            self._generation += 1
            teid = (self.teid_base + self._generation - 1) & 0xFFFFFFFF
        cp_seid = (self.cp_seid_base + self._generation - 1) & 0xFFFFFFFFFFFFFFFF
        return teid, cp_seid

    def _new_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Deliberately no SO_REUSEADDR: a duplicate PFCP controller should fail
        # immediately instead of sharing the same CP endpoint.
        sock.bind((self.cp_ip, self.cp_port))
        return sock

    def ensure_session(self) -> int:
        """Return the active baseline TEID, provisioning it if necessary."""
        with self._lock:
            if self.current_teid is not None and self.upf_seid is not None and self.sock is not None:
                return self.current_teid
        return self.provision()

    def provision(self) -> int:
        """Create a fresh association and baseline PFCP session."""
        with self._lock:
            self._stop_heartbeat(close_socket=True)
            self.current_teid = None
            self.upf_seid = None
            self.cp_seid = None

            teid, cp_seid = self._next_ids()
            sock = self._new_socket()
            self.sock = sock

            try:
                assoc = pfcp_exchange(
                    sock,
                    build_assoc_setup(self.cp_ip, self.recovery_ts, seq=1),
                    self.target,
                    "assoc_setup_resp",
                    self.recovery_ts,
                    expected_seq=1,
                    timeout=self.timeout,
                )
                if assoc.get("type") != "assoc_setup_resp" or not assoc.get("ok"):
                    raise RuntimeError(
                        f"PFCP Association Setup failed: type={assoc.get('type')} cause={assoc.get('cause')}"
                    )

                session_request = build_session_estab(
                    self.cp_ip,
                    self.upf_gtpu_ip,
                    cp_seid,
                    teid,
                    self.sdf,
                    self.ue_ip,
                    seq=2,
                )
                if self._free5gc_ul_ohr:
                    session_request = _add_free5gc_ul_ohr(session_request)

                estab = pfcp_exchange(
                    sock,
                    session_request,
                    self.target,
                    "session_estab_resp",
                    self.recovery_ts,
                    expected_seq=2,
                    timeout=self.timeout,
                )
                if estab.get("type") != "session_estab_resp" or not estab.get("ok"):
                    raise RuntimeError(
                        f"PFCP Session Establishment failed: type={estab.get('type')} cause={estab.get('cause')}"
                    )
                if estab.get("up_f_seid") is None:
                    raise RuntimeError("PFCP Session Establishment accepted without UP F-SEID")

                self.current_teid = teid
                self.cp_seid = cp_seid
                self.upf_seid = int(estab["up_f_seid"])
                self._start_heartbeat()

                logger.info(
                    "GTP-U PFCP state ready: TEID=0x%08x UPF-SEID=0x%016x CP=%s:%d",
                    self.current_teid,
                    self.upf_seid,
                    self.cp_ip,
                    self.cp_port,
                )
                return self.current_teid

            except Exception:
                try:
                    sock.close()
                except Exception:
                    pass
                self.sock = None
                self.current_teid = None
                self.upf_seid = None
                self.cp_seid = None
                raise

    def reprovision(self) -> int:
        """Forget stale UPF state and create a fresh PFCP session."""
        logger.info("Re-provisioning GTP-U PFCP state after target restart")
        return self.provision()

    def _start_heartbeat(self) -> None:
        self._hb_stop.clear()
        self._hb_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="gtpu-pfcp-heartbeat",
            daemon=True,
        )
        self._hb_thread.start()

    def _heartbeat_loop(self) -> None:
        sock = self.sock
        if sock is None:
            return
        try:
            sock.settimeout(1.0)
            while not self._hb_stop.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break

                if addr[0] != self.target[0] or addr[1] != self.target[1]:
                    continue

                parsed = parse_pfcp(data)
                if parsed.get("type") == "heartbeat_req":
                    try:
                        sock.sendto(build_heartbeat_resp(data, self.recovery_ts), addr)
                    except (OSError, ValueError):
                        if not self._hb_stop.is_set():
                            logger.debug("PFCP heartbeat response failed", exc_info=True)

                elif parsed.get("type") == "session_report_req":
                    try:
                        if self.upf_seid is None:
                            logger.warning(
                                "PFCP Session Report Request received without active UPF SEID"
                            )
                            continue

                        response = build_session_report_resp(
                            data,
                            self.upf_seid,
                            cause=1,
                        )
                        sock.sendto(response, addr)

                        logger.info(
                            "PFCP Session Report Response sent "
                            "(seq=%s, UPF-SEID=0x%016x)",
                            parsed.get("sequence"),
                            self.upf_seid,
                        )

                    except (OSError, ValueError):
                        if not self._hb_stop.is_set():
                            logger.debug(
                                "PFCP Session Report Response failed",
                                exc_info=True,
                            )
        finally:
            # pfcp_exchange() changes socket timeouts; keep no assumptions here.
            pass

    def _stop_heartbeat(self, close_socket: bool) -> None:
        self._hb_stop.set()
        sock = self.sock
        if close_socket and sock is not None:
            try:
                sock.close()
            except Exception:
                pass
            self.sock = None

        thread = self._hb_thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        self._hb_thread = None

    def close(self, cleanup: bool = True) -> None:
        """Stop heartbeats and optionally delete the baseline PFCP session."""
        with self._lock:
            self._stop_heartbeat(close_socket=False)
            sock = self.sock
            try:
                if cleanup and sock is not None and self.upf_seid is not None:
                    resp = pfcp_exchange(
                        sock,
                        build_session_del(self.upf_seid, seq=3),
                        self.target,
                        "session_del_resp",
                        self.recovery_ts,
                        expected_seq=3,
                        timeout=min(self.timeout, 2.0),
                    )
                    if resp.get("type") == "session_del_resp" and resp.get("ok"):
                        logger.info("GTP-U baseline PFCP session deleted")
                    else:
                        logger.debug(
                            "PFCP cleanup not confirmed: type=%s cause=%s",
                            resp.get("type"),
                            resp.get("cause"),
                        )
            except Exception:
                # Cleanup must never mask the training result / Ctrl-C path.
                logger.debug("PFCP cleanup failed", exc_info=True)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
                self.sock = None
                self.current_teid = None
                self.upf_seid = None
                self.cp_seid = None
