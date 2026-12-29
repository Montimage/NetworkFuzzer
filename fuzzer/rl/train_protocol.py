#!/usr/bin/env python3
"""
Protocol-Agnostic RL Fuzzer Training.

This script uses the new refactored architecture with protocol adapters.
It can fuzz any protocol that has a registered adapter.

Usage:
    # DICOM fuzzing (default)
    python -m fuzzer.rl.train_protocol --protocol dicom \
        --target-host 192.168.1.100 --target-port 4242 \
        --mode hybrid --timesteps 20000 --test

    # List available protocols
    python -m fuzzer.rl.train_protocol --list-protocols

    # DICOM with specific options
    python -m fuzzer.rl.train_protocol --protocol dicom \
        --target-host localhost --target-port 4242 \
        --called-ae ORTHANC --mode semantic --timesteps 10000
"""

import json
import os
import sys
import time
import argparse
import logging

import numpy as np

# Ensure imports work
if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("rl_fuzzer_training.log"),
        logging.StreamHandler(),
    ]
)
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(
        description="Protocol-Agnostic RL Fuzzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # DICOM fuzzing against Orthanc
  %(prog)s --protocol dicom --target-host localhost --target-port 4242 \\
      --called-ae ORTHANC --mode hybrid --timesteps 20000 --test

  # DICOM semantic fuzzing
  %(prog)s --protocol dicom --target-host localhost --target-port 4242 \\
      --mode semantic --timesteps 10000

  # List available protocols
  %(prog)s --list-protocols
"""
    )

    # Protocol selection
    parser.add_argument("--protocol", type=str, default="dicom",
                        help="Protocol to fuzz (default: dicom)")
    parser.add_argument("--list-protocols", action="store_true",
                        help="List available protocol adapters")

    # Target configuration
    parser.add_argument("--target-host", type=str, default=None,
                        help="Target server hostname/IP")
    parser.add_argument("--target-port", type=int, default=None,
                        help="Target server port (default: protocol-specific)")

    # Protocol-specific options — DICOM
    parser.add_argument("--called-ae", type=str, default="ORTHANC",
                        help="DICOM: Called AE title")
    parser.add_argument("--calling-ae", type=str, default="NETWORKFUZZER",
                        help="DICOM: Calling AE title")

    # Protocol-specific options — NGAP / open5GS
    parser.add_argument("--gnb-id", type=int, default=1,
                        help="NGAP: gNB identifier (default: 1)")
    parser.add_argument("--plmn-mcc", type=str, default="999",
                        help="NGAP/SBI: PLMN Mobile Country Code (default: 999)")
    parser.add_argument("--plmn-mnc", type=str, default="70",
                        help="NGAP/SBI: PLMN Mobile Network Code (default: 70)")
    parser.add_argument("--amf-log", type=str, default="",
                        help="NGAP: path to AMF log file for crash detection "
                             "(auto-derived from --core when not set)")

    # Protocol-specific options — SBI (HTTP/2 5G Service-Based Interface)
    parser.add_argument("--nf-type", type=str, default="NRF",
                        choices=["NRF", "AMF", "SMF", "UDM", "UDR", "PCF", "AUSF", "BSF", "NSSF", "SCP"],
                        help="SBI: target NF type (default: NRF)")
    parser.add_argument("--nf-types", nargs='+', metavar='NF',
                        help="SBI: fuzz multiple NF types sequentially "
                             "(e.g. --nf-types NRF SMF PCF). "
                             "Each runs for --timesteps with its own saved model.")
    parser.add_argument("--nf-log", type=str, default="",
                        help="SBI: override NF log file path for crash/anomaly detection")
    parser.add_argument("--extra-nfs", type=str, default="",
                        help="SBI: comma-separated extra NF types to monitor for crashes "
                             "(e.g. 'AMF,SMF' when fuzzing NRF to detect cascade crashes)")

    # Fuzzing mode
    parser.add_argument("--mode", type=str, default="hybrid",
                        choices=["semantic", "aggressive", "state", "hybrid"],
                        help="Fuzzing mode (default: hybrid)")

    # Training parameters
    parser.add_argument("--random", action="store_true",
                        help="RL-FREE baseline: select actions uniformly at random "
                             "(no learning). Used with --api fivgee to reproduce a "
                             "FivGeeFuzz-style schema fuzzer for comparison.")
    parser.add_argument("--algorithm", type=str, default="PPO",
                        choices=["DQN", "PPO"],
                        help="RL algorithm (default: PPO)")
    parser.add_argument("--timesteps", type=int, default=50000,
                        help="Training timesteps (default: 50000)")
    parser.add_argument("--max-steps", type=int, default=30,
                        help="Max steps per episode (default: 30)")

    # Output
    parser.add_argument("--model-out", type=str, default="fuzzer/data/models/rl_fuzzer",
                        help="Model output path")
    parser.add_argument("--load-model", type=str, default=None,
                        help="Path to a previously saved model to continue training from "
                             "(e.g. fuzzer/data/models/rl_fuzzer). Omit the .zip extension.")
    parser.add_argument("--output-dir", type=str, default="fuzzer/data/pcap_output/rl_generated",
                        help="Output directory for generated traffic")

    # Testing
    parser.add_argument("--test", action="store_true",
                        help="Run test episodes after training")
    parser.add_argument("--n-test", type=int, default=10,
                        help="Number of test episodes (default: 10)")

    # Timeouts
    parser.add_argument("--recv-timeout", type=float, default=0.5,
                        help="Per-message recv timeout in seconds (default: 0.5)")
    parser.add_argument("--connect-timeout", type=float, default=3.0,
                        help="Socket connect timeout in seconds (default: 3.0)")
    parser.add_argument("--inter-step-delay", type=float, default=0.0,
                        help="Sleep between actions in seconds (default: 0.0). "
                             "Use 0.1-0.5 to avoid SCTP backlog flooding.")
    parser.add_argument("--persistent-conn", action="store_true",
                        help="Reuse one SCTP/TCP association per episode instead of "
                             "opening a new connection per action. More realistic "
                             "(real gNBs maintain a single SCTP association) and "
                             "avoids N2 listener overload.")
    parser.add_argument("--restart-cmd", type=str, default=None,
                        dest="amf_restart_cmd",
                        help="Shell command to restart all NFs after a crash/hang. "
                             "Example: 'sudo scripts/open5gs.sh restart v2.7.7'. "
                             "Auto-derived from --open5gs-dir when not set.")
    parser.add_argument("--open5gs-dir", type=str, default=None,
                        help="Path to open5GS source tree for auto-deriving restart "
                             "command (default: ../open5gs relative to CWD)")

    # Core selection
    parser.add_argument("--core", type=str, default="open5gs",
                        choices=["open5gs", "free5gc", "ella"],
                        help="5G core implementation to target (default: open5gs)")
    parser.add_argument("--free5gc-dir", type=str, default=None,
                        help="Path to free5GC repo root for binary/log path "
                             "auto-derivation (default: ~/free5gc)")
    parser.add_argument("--gcov-gcda-dir", type=str, default=None,
                        dest="gcov_gcda_dir",
                        help="Path to open5GS BUILD_DIR/src where .gcda files are written "
                             "(enables gcov source-level coverage reward). "
                             "Example: ~/open5gs/build_v2.7.7/src")
    parser.add_argument("--gcov-src-dir", type=str, default=None,
                        dest="gcov_src_dir",
                        help="Path to open5GS source root, used as gcovr --root. "
                             "Example: ~/open5gs  (default: parent of --gcov-gcda-dir)")
    parser.add_argument("--go-cover-dir", type=str, default=None,
                        dest="go_cover_dir",
                        help="GOCOVERDIR of a running -cover free5GC/ella NF "
                             "(enables Go coverage-guided reward). Auto-derived from "
                             "/tmp/free5gc-*-cov/<nf> for --core free5gc when unset.")

    # Exploration
    parser.add_argument("--exploration-rate", type=float, default=0.15,
                        help="Novel combo exploration rate 0.0-1.0 (default: 0.15)")

    # Action space filtering
    parser.add_argument("--api", type=str, default=None,
                        help="Restrict fuzzing to a message/scenario name prefix "
                             "(e.g. 'nrf_nf_register', 'nrf_', 'amf_', 'smf_'). "
                             "Only scenarios and state transitions whose messages "
                             "all start with this prefix are included.")
    parser.add_argument("--scenario", type=str, default=None,
                        help="Comma-separated list of exact scenario names to fuzz "
                             "(e.g. 'nrf_fuzz_register_body,nrf_fuzz_subscribe_flood'). "
                             "Lists available scenarios when used with --list-scenarios.")
    parser.add_argument("--list-scenarios", action="store_true",
                        help="Print all available scenario names for the chosen protocol and exit.")
    parser.add_argument("--api-token", dest="api_token", type=str, default=None,
                        help="Bearer token for ella_api protocol (JWT or API token).")
    parser.add_argument("--learning-rate", dest="learning_rate", type=float, default=None,
                        help="Override PPO/DQN learning rate (e.g. 0.0001). Default: 3e-4 for PPO.")
    parser.add_argument("--max-spec-per-op", dest="max_spec_per_op", type=int, default=None,
                        help="Cap spec scenarios per OpenAPI operation to reduce action-space size "
                             "for NFs with many operations (e.g. UDM has 73 ops). "
                             "Recommended: 4-8 for UDM/PCF, None (default) for NRF/AMF/SMF.")
    parser.add_argument("--skip-probe", action="store_true", default=False,
                        help="Skip spec endpoint discovery probe (use all spec ops from the spec file). "
                             "Useful when the server isn't up yet or for offline analysis.")
    parser.add_argument("--log-level", default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        help="Logging verbosity (DEBUG shows per-response status codes).")
    parser.add_argument("--no-seq-reward", dest="seq_reward", action="store_false",
                        default=True,
                        help="Disable the sequence-of-states reward (novel per-step "
                             "state tokens + novel state trajectories). On by default.")
    # ── RQ2 ablation toggles ──────────────────────────────────────────────────
    parser.add_argument("--no-spec-mutations", dest="no_spec_mutations",
                        action="store_true", default=False,
                        help="ABLATION: drop 3GPP-spec-derived actions — the "
                             "'semantic' category and 'specsem_*' scenarios mined from "
                             "the parsed OpenAPI spec. Hand-crafted and 'fivgee_*' "
                             "schema actions are retained.")
    parser.add_argument("--no-stateful-chains", dest="no_stateful_chains",
                        action="store_true", default=False,
                        help="ABLATION: drop producer→consumer chaining — the "
                             "seq_payload/seq_mutation/state/combo categories and any "
                             "scenario with setup_messages (stateful create→operate). "
                             "Single-shot scenarios and body_fuzz are retained.")
    parser.add_argument("--anneal-steps", dest="anneal_steps", type=int, default=None,
                        help="Horizon for setup-step mutation explore→exploit anneal "
                             "in stateful scenarios. Defaults to --timesteps. Early "
                             "training mutates setup steps (explore error paths); late "
                             "training keeps them valid so the resource is created.")

    # ── free5GC runtime / Kubernetes (PFCP, GTP-U, and free5GC SBI/NGAP) ──────
    parser.add_argument("--free5gc-runtime", type=str, default="local",
                        choices=["local", "k8s"],
                        help="How free5GC is executed: local processes or Kubernetes "
                             "(default: local). Ignored for --core open5gs.")
    parser.add_argument("--kubeconfig", type=str,
                        default=os.path.expanduser("~/.kube/free5gc-config"),
                        help="Kubernetes kubeconfig used by the free5GC k8s monitor "
                             "(default: ~/.kube/free5gc-config)")
    parser.add_argument("--k8s-cp-namespace", type=str, default="cp",
                        help="Kubernetes namespace containing free5GC control-plane NFs "
                             "(default: cp)")
    parser.add_argument("--k8s-up-namespace", type=str, default="up",
                        help="Kubernetes namespace containing the free5GC UPF "
                             "(default: up)")
    parser.add_argument("--pfcp-cp-ip", type=str, default=None, dest="pfcp_cp_ip",
                        help="PFCP fuzzer's OWN address, announced as Node ID / "
                             "F-SEID CP address (the fake SMF identity). Distinct "
                             "from --target-host (the UPF). Default: adopt "
                             "--target-host (legacy localhost behaviour only).")

    # ── GTP-U data-plane / internal PFCP state ───────────────────────────────
    parser.add_argument("--gtpu-pfcp-host", type=str, default=None,
                        help="GTP-U: UPF N4/PFCP host (default: --target-host)")
    parser.add_argument("--gtpu-pfcp-port", type=int, default=8805,
                        help="GTP-U: UPF N4/PFCP port (default: 8805)")
    parser.add_argument("--gtpu-pfcp-cp-ip", type=str, default="127.0.0.6",
                        help="GTP-U: local CP IP used by the internal PFCP manager")
    parser.add_argument("--gtpu-pfcp-cp-port", type=int, default=8805,
                        help="GTP-U: local PFCP source port (default: 8805)")
    parser.add_argument("--gtpu-teid-base", type=str, default="0x10000001",
                        help="GTP-U: first internally provisioned TEID")
    parser.add_argument("--gtpu-ue-ip", type=str, default="10.45.0.2",
                        help="GTP-U: UE IP installed in the baseline PDR")
    parser.add_argument("--gtpu-sdf", type=str, default=None,
                        help="GTP-U: SDF filter installed in the baseline PDR")
    parser.add_argument("--no-gtpu-auto-pfcp", action="store_true",
                        help="Disable internal PFCP/TEID provisioning and use the "
                             "legacy external GTPU_KNOWN_TEID setup")
    parser.add_argument("--gtpu-observe-forwarding", action="store_true",
                        help="GTP-U: passively observe whether the UPF forwarded a "
                             "G-PDU to the FAR peer's UDP/2152 (observation only)")
    # Passive gtp5g kernel-log monitor (GTP-U free5GC k8s only; NO PPO reward).
    parser.add_argument('--gtpu-observe-kernel', action='store_true',
                        help='GTP-U free5GC k8s only: passive gtp5g kernel logs, NO PPO reward')
    parser.add_argument('--gtpu-kernel-ssh-host', default=None,
                        help='Worker SSH host for /dev/kmsg capture')
    parser.add_argument('--gtpu-kernel-ssh-config', default=None,
                        help='SSH config file for the worker connection')
    parser.add_argument('--gtpu-kernel-ssh-user', default='vagrant',
                        help='Worker SSH user without --gtpu-kernel-ssh-config')
    parser.add_argument('--gtpu-kernel-ssh-key', default=None,
                        help='Worker SSH identity file without --gtpu-kernel-ssh-config')
    parser.add_argument('--gtpu-kernel-ssh-port', type=int, default=22,
                        help='Worker SSH port without --gtpu-kernel-ssh-config')
    parser.add_argument('--gtpu-kernel-jsonl',
                        default='fuzzer/data/kernel_events_gtpu.jsonl',
                        help='Passive per-message kernel event log (JSONL)')
    # Seed corpus
    parser.add_argument("--seed-dir", type=str, default=None,
                        help="Directory with prior corpus .json files to seed field mutations")
    parser.add_argument("--stats-file", type=str, default=None,
                        help="Write live dashboard stats to this JSON file (default: "
                             "fuzzer/data/dashboard/<protocol>-<port>.json). Read it with "
                             "`python -m fuzzer.dashboard.viewer <file>`.")
    parser.add_argument("--no-dashboard", dest="dashboard", action="store_false",
                        help="Disable the live dashboard (by default it renders in-place "
                             "in the terminal, AFL++ style, when stdout is a TTY).")
    parser.set_defaults(dashboard=True)

    args = parser.parse_args()

    # Multi-NF sequential dispatch: re-invoke once per NF type as a subprocess
    if getattr(args, 'nf_types', None):
        import subprocess
        # Strip --nf-types and its values from argv to build per-NF command
        base_argv = []
        skip = 0
        for i, a in enumerate(sys.argv[1:], 1):
            if skip:
                skip -= 1
                continue
            if a == '--nf-types':
                skip = len(args.nf_types)
                continue
            if a in args.nf_types and sys.argv[i - 1] == '--nf-types':
                continue
            base_argv.append(a)
        total = len(args.nf_types)
        for idx, nf in enumerate(args.nf_types, 1):
            model_out = f"{args.model_out}_{nf.lower()}"
            cmd = [sys.executable, '-m', 'fuzzer.rl.train_protocol',
                   '--nf-type', nf, '--model-out', model_out] + base_argv
            print(f"\n{'=' * 60}")
            print(f"  NF {idx}/{total}: {nf}")
            print(f"{'=' * 60}")
            try:
                subprocess.run(cmd, check=False)
            except KeyboardInterrupt:
                print(f"\nInterrupted — stopping after NF {nf} ({idx}/{total})")
                break
        return 0

    # Apply log level before anything else so DEBUG output from imports is captured
    logging.getLogger().setLevel(getattr(logging, args.log_level))

    # Import protocol adapter system
    from fuzzer.rl.base.protocol_adapter import get_protocol_adapter, list_protocols

    # Register all protocols by importing the protocols module
    import fuzzer.rl.protocols

    # List protocols if requested (no adapter needed)
    if args.list_protocols:
        print("\nAvailable Protocol Adapters:")
        print("-" * 40)
        for proto in list_protocols():
            _a = get_protocol_adapter(proto)
            print(f"  {proto:<12} (default port: {_a.default_port})")
        print()
        return 0

    # Parse filters
    scenario_filter = [s.strip() for s in args.scenario.split(',') if s.strip()] \
                      if args.scenario else None
    api_filter = args.api or None

    # NF host tables (indexed by core)
    _SBI_NF_HOSTS = {
        'open5gs': {
            'NRF': '127.0.0.10', 'UDR': '127.0.0.20', 'UDM': '127.0.0.12',
            'AUSF': '127.0.0.11', 'BSF': '127.0.0.15', 'PCF': '127.0.0.13',
            'NSSF': '127.0.0.14', 'AMF': '127.0.0.5',  'SMF': '127.0.0.4',
        },
        'free5gc': {
            'NRF': '127.0.0.10', 'AMF': '127.0.0.18', 'SMF': '127.0.0.2',
            'UDR': '127.0.0.4',  'UDM': '127.0.0.3',  'AUSF': '127.0.0.9',
            'PCF': '127.0.0.7',  'BSF': '127.0.0.31', 'NSSF': '127.0.0.15',
            'CHF': '127.0.0.113',
        },
        # ella-core: all NFs behind a single TLS API endpoint (port 5002)
        'ella': {nf: '127.0.0.1' for nf in
                 ('NRF', 'AMF', 'SMF', 'UDM', 'UDR', 'PCF', 'AUSF', 'BSF', 'NSSF')},
    }
    _NGAP_AMF_HOST = {'open5gs': '127.0.0.5', 'free5gc': '127.0.0.18',
                      'ella': '10.3.0.2'}

    # Auto-derive log paths before building adapters
    import glob as _glob

    def _find_open5gs_log(nf_name: str) -> str:
        """Return the most-recently-written open5gs NF log from runtime tmp dirs."""
        dirs = sorted(_glob.glob('/tmp/open5gs-*-logs'), reverse=True)
        for d in dirs:
            p = f'{d}/{nf_name}.log'
            if os.path.exists(p):
                return p
        # Fall back to install path
        return f'/home/strongcourage/open5gs/install/var/log/open5gs/{nf_name}.log'

    if args.protocol.lower() in ('ngap', 'ngap_nas') and not args.amf_log:
        if args.core == 'free5gc':
            _ld = sorted(_glob.glob('/tmp/free5gc-*-logs'), reverse=True)
            args.amf_log = f'{_ld[0]}/amf.log' if _ld else '/tmp/free5gc-logs/amf.log'
        elif args.core == 'ella':
            args.amf_log = '/tmp/ella-logs/cored.log'
        else:
            args.amf_log = _find_open5gs_log('amf')

    if args.protocol.lower() == 'sbi' and not args.nf_log:
        if args.core == 'open5gs':
            args.nf_log = _find_open5gs_log(args.nf_type.lower())
        elif args.core == 'ella':
            args.nf_log = '/tmp/ella-logs/cored.log'

    # free5GC bin dir for process detection (not used by ella)
    _free5gc_dir = args.free5gc_dir or os.path.expanduser('~/free5gc')
    _bin_dir = os.path.join(_free5gc_dir, 'bin') if args.core == 'free5gc' else None

    # free5GC Kubernetes runtime helpers (PFCP/GTP-U, and free5GC SBI/NGAP).
    _free5gc_k8s = (args.core == 'free5gc'
                    and getattr(args, 'free5gc_runtime', 'local') == 'k8s')
    _kubeconfig = os.path.expanduser(args.kubeconfig) if getattr(args, 'kubeconfig', None) else None

    # Passive GTP-U kernel monitor: guard against cross-protocol activation.
    if getattr(args, 'gtpu_observe_kernel', False):
        if not (args.protocol.lower() == 'gtpu' and args.core == 'free5gc' and _free5gc_k8s):
            parser.error('--gtpu-observe-kernel requires --protocol gtpu '
                         '--core free5gc --free5gc-runtime k8s')
        if not args.gtpu_kernel_ssh_host:
            parser.error('--gtpu-observe-kernel requires --gtpu-kernel-ssh-host')

    # Get protocol adapter
    try:
        adapter_kwargs = {}
        # Shared gcov dirs (open5GS --gcov build) — used by sbi/pfcp/ngap/gtpu so
        # source-level line+function coverage works for ALL 5G protocols.
        _gcov_gcda = getattr(args, 'gcov_gcda_dir', None)
        _gcov_src = getattr(args, 'gcov_src_dir', None)
        if _gcov_gcda and not _gcov_src:
            _gcov_src = os.path.dirname(_gcov_gcda.rstrip('/'))
        if args.protocol.lower() == "dicom":
            adapter_kwargs = {
                "called_ae": args.called_ae,
                "calling_ae": args.calling_ae,
            }
        elif args.protocol.lower() in ("ngap", "ngap_nas"):
            # Go coverage-guided reward for the AMF (free5GC): --go-cover-dir, else
            # auto-derive /tmp/free5gc-*-cov/amf when a start-cover AMF is running.
            _go_cover = getattr(args, 'go_cover_dir', None)
            if not _go_cover and args.core == 'free5gc':
                _cd = sorted(_glob.glob('/tmp/free5gc-*-cov'), reverse=True)
                _cand = (os.path.join(_cd[0], 'amf') if _cd else None)
                if _cand and os.path.isdir(_cand):
                    _go_cover = _cand
            adapter_kwargs = {
                "gnb_id":   args.gnb_id,
                "plmn_mcc": args.plmn_mcc,
                "plmn_mnc": args.plmn_mnc,
                "amf_log":  args.amf_log,
                "core":     args.core,
                "bin_dir":  _bin_dir,
                "go_cover_dir": _go_cover,
                "gcov_gcda_dir": _gcov_gcda,
                "gcov_src_dir":  _gcov_src,
            }
        elif args.protocol.lower() == "sbi":
            extra = [n.strip().upper() for n in args.extra_nfs.split(',')
                     if n.strip()] if args.extra_nfs else []
            # Go coverage-guided reward (free5GC): use --go-cover-dir, else
            # auto-derive from the newest /tmp/free5gc-*-cov/<nf> if it exists
            # (i.e. a start-cover NF is running).  Inactive otherwise.
            _go_cover = getattr(args, 'go_cover_dir', None)
            if not _go_cover and args.core == 'free5gc':
                _cd = sorted(_glob.glob('/tmp/free5gc-*-cov'), reverse=True)
                _cand = (os.path.join(_cd[0], args.nf_type.lower()) if _cd else None)
                if _cand and os.path.isdir(_cand):
                    _go_cover = _cand
            adapter_kwargs = {
                "nf_type":        args.nf_type,
                "plmn_mcc":       args.plmn_mcc,
                "plmn_mnc":       args.plmn_mnc,
                "nf_log":         args.nf_log,
                "extra_nfs":      extra,
                "core":           args.core,
                "bin_dir":        _bin_dir,
                "gcov_gcda_dir":  _gcov_gcda,
                "gcov_src_dir":   _gcov_src,
                "go_cover_dir":   _go_cover,
                "max_spec_per_op": getattr(args, 'max_spec_per_op', None),
            }
        elif args.protocol.lower() == "ella_api":
            adapter_kwargs = {
                "log_path":  getattr(args, "amf_log", None) or "/tmp/ella-logs/cored.log",
                "core":      args.core,
                "api_token": getattr(args, "api_token", None),
            }
        elif args.protocol.lower() == "pfcp":
            # PFCPAdapter defaults to core=open5gs if core is not forwarded.
            # Pass it explicitly so --core free5gc really selects the free5GC
            # monitor, and select kubectl-backed monitoring only for k8s runtime.
            adapter_kwargs = {
                "core":          args.core,
                "nf_log":        args.nf_log or None,
                "bin_dir":       _bin_dir,
                "go_cover_dir":  args.go_cover_dir,
                "runtime":       "k8s" if _free5gc_k8s else "local",
                "kubeconfig":    _kubeconfig,
                "k8s_namespace": args.k8s_up_namespace,
                "gcov_gcda_dir": _gcov_gcda,
                "gcov_src_dir":  _gcov_src,
                # Fake-SMF identity (Node ID / F-SEID), decoupled from --target-host
                # (the UPF's N4 address).  None keeps the legacy behaviour.
                "cp_ip":         args.pfcp_cp_ip,
            }
            if _free5gc_k8s and not args.pfcp_cp_ip:
                raise SystemExit(
                    "ERROR: --core free5gc --free5gc-runtime k8s --protocol pfcp "
                    "requires --pfcp-cp-ip. Without it the fake SMF adopts "
                    "--target-host (the UPF's own N4 address) as its Node ID / "
                    "F-SEID, producing a scientifically invalid campaign. Set it "
                    "to the fuzzer's own source address toward the UPF — on the "
                    "host: `ip route get <UPF-N4-IP>` and use the `src` field."
                )
        elif args.protocol.lower() == "gtpu":
            _auto_pfcp = (
                (args.core == "open5gs" or _free5gc_k8s)
                and not args.no_gtpu_auto_pfcp
            )
            adapter_kwargs = {
                "target_host":        args.target_host or "127.0.0.1",
                "target_port":        args.target_port or 2152,
                "core":               args.core,
                "bin_dir":            _bin_dir,
                "gcov_gcda_dir":      _gcov_gcda,
                "gcov_src_dir":       _gcov_src,
                "nf_log":             args.nf_log or None,
                "free5gc_runtime":    args.free5gc_runtime,
                "kubeconfig":         _kubeconfig,
                "k8s_namespace":      args.k8s_up_namespace,
                "auto_pfcp":          _auto_pfcp,
                "pfcp_host":          args.gtpu_pfcp_host or args.target_host,
                "pfcp_port":          args.gtpu_pfcp_port,
                "pfcp_cp_ip":         args.gtpu_pfcp_cp_ip,
                "pfcp_cp_port":       args.gtpu_pfcp_cp_port,
                "pfcp_teid_base":     int(args.gtpu_teid_base, 0),
                "pfcp_ue_ip":         args.gtpu_ue_ip,
                "pfcp_sdf":           args.gtpu_sdf,
                "observe_forwarding": args.gtpu_observe_forwarding,
                "observe_kernel":     args.gtpu_observe_kernel,
                "kernel_ssh_host":    args.gtpu_kernel_ssh_host,
                "kernel_ssh_config":  args.gtpu_kernel_ssh_config,
                "kernel_ssh_user":    args.gtpu_kernel_ssh_user,
                "kernel_ssh_key":     args.gtpu_kernel_ssh_key,
                "kernel_ssh_port":    args.gtpu_kernel_ssh_port,
                "kernel_jsonl_path":  args.gtpu_kernel_jsonl,
            }
        adapter = get_protocol_adapter(args.protocol, **adapter_kwargs)
    except ValueError as e:
        logger.error(str(e))
        return 1

    # Derive --target-host from --nf-type / --core when not specified
    if not args.target_host:
        if args.protocol.lower() == 'sbi':
            args.target_host = _SBI_NF_HOSTS[args.core].get(
                args.nf_type.upper(), '127.0.0.1')
        elif args.protocol.lower() in ('ngap', 'ngap_nas'):
            args.target_host = _NGAP_AMF_HOST[args.core]
        elif args.protocol.lower() == 'ella_api':
            args.target_host = '10.3.0.2' if args.core == 'ella' else 'localhost'

    # Derive --nf-log from --nf-type / --core when not specified
    if args.protocol.lower() == 'sbi' and not args.nf_log:
        if args.core == 'free5gc':
            import glob as _glob
            _ld = sorted(_glob.glob('/tmp/free5gc-*-logs'), reverse=True)
            args.nf_log = (f'{_ld[0]}/{args.nf_type.lower()}.log'
                           if _ld else f'/tmp/free5gc-logs/{args.nf_type.lower()}.log')
        else:
            args.nf_log = f'/tmp/open5gs-v277-logs/{args.nf_type.lower()}.log'
        # propagate into the already-built adapter
        adapter._monitor._log_path = args.nf_log

    # Derive --restart-cmd from the core build tree when not specified
    if not args.amf_restart_cmd:
        if args.protocol.lower() == 'sbi':
            nf = args.nf_type.lower()
        elif args.protocol.lower() in ('gtpu', 'pfcp'):
            nf = 'upf'          # PFCP/N4 and GTP-U/N3 both target the UPF
        else:
            nf = 'amf'
        if args.core == 'ella':
            # ella-core: single cored process (snap or ASAN source build)
            _ella_script = os.path.join(os.getcwd(), 'scripts', 'ella.sh')
            _ella_asan = os.path.expanduser('~/ella-core/ella-core-asan')
            if os.path.isfile(_ella_asan):
                # Source build with ASAN
                args.amf_restart_cmd = f'sudo {_ella_script} restart-source'
            else:
                # Snap deployment
                args.amf_restart_cmd = f'sudo {_ella_script} restart'
        elif args.core == 'free5gc':
            nf_bin = os.path.join(_free5gc_dir, 'bin', nf)
            nf_cfg = os.path.join(_free5gc_dir, 'config', f'{nf}cfg.yaml')
            nf_log = args.nf_log or f'/tmp/free5gc-logs/{nf}.log'
            if os.path.isfile(nf_bin):
                args.amf_restart_cmd = (
                    f'{nf_bin} --config {nf_cfg} -l {nf_log} >> {nf_log} 2>&1 &'
                )
        else:
            open5gs_dir = args.open5gs_dir or os.path.abspath(
                os.path.join(os.getcwd(), '../open5gs'))
            nf_bin = os.path.join(open5gs_dir, 'build', 'src', nf, f'open5gs-{nf}d')
            nf_cfg = os.path.join(open5gs_dir, 'build', 'configs', 'open5gs', f'{nf}.yaml')
            nf_log = args.nf_log or f'/tmp/open5gs-v277-logs/{nf}.log'
            if os.path.isfile(nf_bin):
                args.amf_restart_cmd = (
                    f'{nf_bin} -c {nf_cfg} -l {nf_log} >> {nf_log} 2>&1 &'
                )

    # Determine port
    target_port = args.target_port or adapter.default_port

    # List scenarios if requested (adapter now available)
    if args.list_scenarios:
        print(f"\nAvailable scenarios for '{args.protocol}':")
        print(f"{'Name':<45} {'Fuzz target':<30} Setup messages")
        print("-" * 100)
        for s in adapter.get_scenarios():
            selected = ""
            if scenario_filter and s.name in scenario_filter:
                selected = " ✓"
            elif api_filter and s.name.startswith(api_filter):
                selected = " ✓"
            setup = ', '.join(s.setup_messages) if s.setup_messages else "(none)"
            print(f"  {s.name + selected:<45} {s.fuzz_message:<30} {setup}")
        print()
        return 0

    # Print configuration
    print("\n" + "=" * 70)
    print(f"PROTOCOL-AGNOSTIC RL FUZZER")
    print("=" * 70)
    print(f"Protocol:    {adapter.protocol_name}")
    print(f"Core:        {args.core}")
    print(f"Mode:        {args.mode}")
    print(f"Algorithm:   {args.algorithm}")
    print(f"Timesteps:   {args.timesteps}")
    print(f"Max steps:   {args.max_steps}")
    if args.target_host:
        print(f"Target:      {args.target_host}:{target_port}")
        if args.protocol.lower() == "dicom":
            print(f"DICOM AE:    Called={args.called_ae}, Calling={args.calling_ae}")
        elif args.protocol.lower() in ("ngap", "ngap_nas"):
            print(f"NGAP:        gNB-ID={args.gnb_id}  PLMN={args.plmn_mcc}/{args.plmn_mnc}")
            print(f"AMF log:     {args.amf_log}")
        elif args.protocol.lower() == "sbi":
            print(f"SBI NF:      {args.nf_type}  PLMN={args.plmn_mcc}/{args.plmn_mnc}")
            if args.extra_nfs:
                print(f"Monitor NFs: {args.extra_nfs}")
    else:
        print(f"Target:      offline (no live testing)")
    print("=" * 70 + "\n")

    # Show protocol capabilities
    semantic_fields = adapter.get_semantic_fields()
    state_transitions = adapter.get_state_transitions()
    payload_targets = adapter.get_payload_targets()

    print(f"Protocol capabilities:")
    print(f"  Semantic fields:    {len(semantic_fields)}")
    for f in semantic_fields[:5]:
        print(f"    - {f.name}: {f.description}")
    print(f"  State transitions:  {len(state_transitions)}")
    print(f"  Payload targets:    {len(payload_targets)}")
    print()

    # Initial health check
    if args.target_host:
        print("--- Initial Health Check ---")
        health = adapter.check_health(args.target_host, target_port)
        print(f"  Healthy:  {health.is_healthy}")
        print(f"  Latency:  {health.latency_ms:.1f} ms")
        if health.details:
            for k, v in health.details.items():
                print(f"  {k}:  {v}")
        if health.error:
            print(f"  Error:    {health.error}")
        print()

    # Spec endpoint discovery probe (SBI only)
    if args.protocol.lower() == 'sbi' and args.target_host and not getattr(args, 'skip_probe', False):
        print("--- Spec Endpoint Discovery ---")
        probe_results = adapter.probe_spec_endpoints(args.target_host, target_port)
        kept, pruned = adapter.prune_unimplemented_ops(probe_results)
        impl    = sum(1 for v in probe_results.values() if v == 'implemented')
        unknown = sum(1 for v in probe_results.values() if v == 'unknown')
        print(f"  Probed:    {kept + pruned} spec operations")
        print(f"  Active:    {kept} kept ({impl} confirmed, {unknown} unknown/state-dependent)")
        print(f"  Pruned:    {pruned} not implemented (404: unrouted / unsupported method)")
        print()

    # Create environment
    from fuzzer.rl.base.generic_env import GenericFuzzEnv

    if api_filter or scenario_filter:
        label = f"api='{api_filter}'" if api_filter else ""
        if scenario_filter:
            label += (" " if label else "") + f"scenarios={scenario_filter}"
        print(f"Action filter: {label}")

    # DICOM uses its own self-contained env (dicom_env.DicomFuzzEnv) with the
    # DICOM-tuned execution loop (flood mode, per-PDU adaptive timeouts, payload
    # routing, seed corpus). All other protocols (NGAP/PFCP/GTP-U/SBI/NAS/ella)
    # use the 5G/generic engine (generic_env.GenericFuzzEnv) with its stateful
    # chains, spec mutations, deferred-state hooks and process-death crash
    # promotion. Kept as separate classes so the two engines never conflict.
    if args.protocol == 'dicom':
        from fuzzer.rl.base.dicom_env import DicomFuzzEnv
        env = DicomFuzzEnv(
            adapter=adapter,
            target_host=args.target_host,
            target_port=target_port,
            max_steps=args.max_steps,
            mode=args.mode,
            corpus_dir=args.output_dir,
            seed_dir=args.seed_dir,
        )
    else:
        env = GenericFuzzEnv(
            adapter=adapter,
            target_host=args.target_host,
            target_port=target_port,
            max_steps=args.max_steps,
            mode=args.mode,
            recv_timeout=args.recv_timeout,
            connect_timeout=args.connect_timeout,
            inter_step_delay=args.inter_step_delay,
            persistent_conn=args.persistent_conn,
            scenario_filter=scenario_filter,
            api_filter=api_filter,
            seq_reward=args.seq_reward,
            anneal_steps=(args.anneal_steps if args.anneal_steps is not None
                          else args.timesteps),
            no_spec_mutations=args.no_spec_mutations,
            no_stateful_chains=args.no_stateful_chains,
        )

    if args.amf_restart_cmd and hasattr(env, 'set_restart_cmd'):
        env.set_restart_cmd(args.amf_restart_cmd)
        print(f"Auto-restart: {args.amf_restart_cmd}")

    print(f"Environment created with {env.n_actions} actions")
    print()

    # RL-FREE baseline: uniform random action selection (no learning). Reproduces a
    # FivGeeFuzz-style schema fuzzer when combined with --api fivgee. Prints an SB3-
    # compatible "total_timesteps N" line so external harnesses parse executions the
    # same way as the RL path.
    if args.random:
        print("RL-FREE mode: uniform random action selection (no model training)")
        start_time = time.monotonic()
        steps = 0
        try:
            reset_out = env.reset()
            while steps < args.timesteps:
                action = env.action_space.sample()
                step_out = env.step(action)
                done = (step_out[2] or step_out[3]) if len(step_out) == 5 else step_out[2]
                steps += 1
                if steps % 100 == 0:
                    print(f"| time/                   |             |")
                    print(f"|    total_timesteps      | {steps:<11} |", flush=True)
                if done:
                    env.reset()
            _print_training_summary(env, None, start_time, adapter,
                                    args.target_host, target_port)
        except KeyboardInterrupt:
            import signal as _signal
            _signal.signal(_signal.SIGINT, _signal.SIG_IGN)
            _print_training_summary(env, None, start_time, adapter,
                                    args.target_host, target_port)
        finally:
            env.close()
            print("\nDone.")
        return 0

    # Create and train agent
    from fuzzer.rl.agent import create_agent, load_agent, train_agent, run_agent

    if args.load_model:
        model_path = args.load_model
        print(f"Loading model from {model_path} (continuing training)...")
        model = load_agent(model_path, env, algorithm=args.algorithm)
    else:
        agent_kwargs = {}
        if args.learning_rate is not None:
            agent_kwargs["learning_rate"] = args.learning_rate
        elif env.n_actions > 4000:
            # Large action spaces need a smaller learning rate to avoid KL spikes
            # that cause PPO early stopping and policy divergence (seen with UDM).
            agent_kwargs["learning_rate"] = 1e-4
            print(f"Large action space ({env.n_actions} actions) — auto-set lr=1e-4")
        model = create_agent(env, algorithm=args.algorithm, **agent_kwargs)
    start_time = time.monotonic()

    stats_writer = None
    dashboard_inline = False
    if args.dashboard or args.stats_file:
        stats_path = (args.stats_file
                      or f"fuzzer/data/dashboard/{args.protocol}-{target_port}.json")
        # Render in-place only on a real terminal; when piped/backgrounded we just
        # write stats.json (so an external `viewer` still works) and keep logs.
        dashboard_inline = args.dashboard and sys.stdout.isatty()
        from fuzzer.dashboard import StatsWriter
        stats_writer = StatsWriter(
            path=stats_path, mode="rl", protocol=args.protocol,
            target=f"{args.target_host}:{target_port}", total_execs=args.timesteps)
        if dashboard_inline:
            # Route logs off the terminal so the live screen stays clean; they
            # still go to rl_fuzzer_training.log. Ctrl-C stops (model is saved).
            _root = logging.getLogger()
            for _h in list(_root.handlers):
                if type(_h) is logging.StreamHandler:   # not FileHandler (a subclass)
                    _root.removeHandler(_h)
        else:
            print(f"Live dashboard stats → {stats_path}  "
                  f"(view: python -m fuzzer.dashboard.viewer {stats_path})")

    try:
        model = train_agent(model, total_timesteps=args.timesteps,
                            model_path=args.model_out, stats_writer=stats_writer,
                            render_inline=dashboard_inline)

        _print_training_summary(env, model, start_time, adapter,
                                 args.target_host, target_port)

        # Test
        if args.test:
            # Ensure the server is alive before running test episodes.
            # Training may have ended with the NF crashed; restart it now so
            # the test episodes produce meaningful rewards rather than all 0.0.
            if args.target_host:
                health = adapter.check_health(args.target_host, target_port)
                if not health.is_healthy and args.amf_restart_cmd and hasattr(env, '_restart_server'):
                    print("Server down before test — restarting...")
                    env._restart_server()
                    health = adapter.check_health(args.target_host, target_port)
                if not health.is_healthy:
                    print("WARNING: server still unhealthy — test rewards will be 0.0 "
                          "(connection refused). Pass --restart-cmd to auto-recover.")

            print(f"\n{'=' * 90}")
            print(f"TEST RUN ({args.n_test} episodes)")
            print(f"{'=' * 90}")

            results = run_agent(model, env, n_episodes=args.n_test)

            os.makedirs(args.output_dir, exist_ok=True)

            print(f"\n{'Ep':>3} {'Reward':>7} {'Action Type':<12} {'Details':<30} "
                  f"{'Response':<12} {'Crash':>6} {'Hang':>6}")
            print("-" * 100)

            total_crashes = 0
            total_hangs = 0
            action_results = {}

            for i, (pdu_bytes, ep_reward, info) in enumerate(results):
                action_type = info.get('action_type', 'unknown')
                details = info.get('mutation', info.get('payload', info.get('sequence', '-')))
                resp = info.get('response', 'none')
                crash = "CRASH!" if info.get('crash', False) else ""
                hang = "HANG!" if info.get('hang', False) else ""

                if info.get('crash'):
                    total_crashes += 1
                    if pdu_bytes:
                        p = env.save_corpus_entry('crash', i, pdu_bytes, ep_reward, info)
                        print(f"      [SAVED CRASH] {p}")
                if info.get('hang'):
                    total_hangs += 1
                    if pdu_bytes:
                        p = env.save_corpus_entry('hang', i, pdu_bytes, ep_reward, info)
                        print(f"      [SAVED HANG]  {p}")

                # Track action effectiveness
                action_key = f"{action_type}"
                if action_key not in action_results:
                    action_results[action_key] = {"count": 0, "reward": 0, "crashes": 0, "hangs": 0}
                action_results[action_key]["count"] += 1
                action_results[action_key]["reward"] += ep_reward
                if info.get('crash'):
                    action_results[action_key]["crashes"] += 1
                if info.get('hang'):
                    action_results[action_key]["hangs"] += 1

                print(f"{i+1:>3} {ep_reward:>7.1f} {action_type:<12} {str(details)[:30]:<30} "
                      f"{resp:<12} {crash:>6} {hang:>6}")

                # Show response sequence
                for r in info.get('responses', []):
                    print(f"      -> {r['message']}: {r['response']} ({r.get('time_ms', 0):.0f}ms)")

            print("-" * 100)

            rewards = [r[1] for r in results]
            print(f"\nSummary:")
            print(f"  Avg reward:     {sum(rewards)/len(rewards):.1f}")
            print(f"  Total crashes:  {total_crashes}")
            print(f"  Total hangs:    {total_hangs}")

            print(f"\n  Action type effectiveness:")
            for action, data in sorted(action_results.items(), key=lambda x: -x[1]["reward"]):
                avg = data['reward'] / max(data['count'], 1)
                print(f"    {action:<15} avg={avg:.1f} "
                      f"crashes={data['crashes']} hangs={data['hangs']} n={data['count']}")

            # Show top actions from environment stats
            print(f"\n  Top actions (from training):")
            for action, stats in env.get_action_stats(10):
                avg = stats['reward'] / max(stats['count'], 1)
                print(f"    {action:<40} avg={avg:.1f} n={stats['count']}")

            # Final health check
            if args.target_host:
                print(f"\n--- Post-Training Health Check ---")
                health = adapter.check_health(args.target_host, target_port)
                print(f"  Healthy:  {health.is_healthy}")
                print(f"  Latency:  {health.latency_ms:.1f} ms")
                if health.details.get('status') is not None:
                    print(f"  HTTP:     {health.details['status']}  {health.details.get('health_path', '')}")
                if health.error:
                    print(f"  Error:    {health.error}")

    except KeyboardInterrupt:
        import signal as _signal
        _signal.signal(_signal.SIGINT, _signal.SIG_IGN)   # block further Ctrl+C during cleanup
        _print_training_summary(env, model, start_time, adapter,
                                args.target_host, target_port)

    finally:
        env.close()
        print("\nDone.")

    return 0


def _print_training_summary(env, model, start_time, adapter, target_host, target_port):
    """Print training summary after completion or Ctrl+C interruption."""
    elapsed = time.monotonic() - start_time

    interrupted = model is not None and hasattr(model, 'num_timesteps') and \
                  model.num_timesteps < getattr(model, '_total_timesteps', model.num_timesteps + 1)
    label = "TRAINING INTERRUPTED (Ctrl+C)" if interrupted else "TRAINING COMPLETE"
    print(f"\n{'=' * 70}")
    print(f"{label}")
    print(f"{'=' * 70}")

    # Duration
    mins, secs = divmod(elapsed, 60)
    hrs, mins = divmod(mins, 60)
    if hrs > 0:
        print(f"  Duration:       {int(hrs)}h {int(mins)}m {int(secs)}s")
    elif mins > 0:
        print(f"  Duration:       {int(mins)}m {int(secs)}s")
    else:
        print(f"  Duration:       {secs:.1f}s")

    # Timesteps from model
    if model and hasattr(model, 'num_timesteps'):
        print(f"  Timesteps:      {model.num_timesteps}")

    # Emit a harness-parseable execution count from the env's true cross-mode step
    # counter (incremented once per message sent, in BOTH RL and --random paths).
    # SB3's own 'total_timesteps' table only prints after a full rollout, so a
    # crash-heavy RL run that never completes one would otherwise be scored execs=0.
    print(f"|    total_timesteps      | {getattr(env, '_total_steps', 0):<11} |", flush=True)

    # Environment counters
    print(f"  Hangs:          {env.counters['hangs']}")
    print(f"  Crashes:        {env.counters['crashes']}")
    print(f"  Successes:      {env.counters['successes']}")
    print(f"  Errors:         {env.counters['errors']}")

    # Response type breakdown — shows whether the target is actually responding
    rt = env.counters.get('response_types', {})
    total_rt = sum(rt.values())
    if total_rt:
        print(f"\n  Response types  ({total_rt} total responses received):")
        for rtype, cnt in sorted(rt.items(), key=lambda x: -x[1]):
            bar = "█" * min(cnt * 20 // max(total_rt, 1), 20)
            print(f"    {rtype:<30} {cnt:>5}  {bar}")
    else:
        print(f"\n  Response types: none recorded (target may not be reachable)")

    # Top actions
    top_actions = env.get_action_stats(10)
    if top_actions:
        print(f"\n  Top actions (by avg reward):")
        for action, stats in top_actions:
            avg = stats['reward'] / max(stats['count'], 1)
            print(f"    {action:<40} avg={avg:.1f} n={stats['count']} "
                  f"crashes={stats['crashes']} hangs={stats['hangs']}")

    # Health check
    if target_host:
        print(f"\n--- Post-Interrupt Health Check ---")
        try:
            health = adapter.check_health(target_host, target_port, timeout=3.0)
            print(f"  Healthy:  {health.is_healthy}")
            print(f"  Latency:  {health.latency_ms:.1f} ms")
            if health.details.get('status') is not None:
                print(f"  HTTP:     {health.details['status']}  {health.details.get('health_path', '')}")
            if health.error:
                print(f"  Error:    {health.error}")
        except Exception as e:
            print(f"  Health check failed: {e}")

    print(f"{'=' * 70}")


if __name__ == "__main__":
    sys.exit(main())
