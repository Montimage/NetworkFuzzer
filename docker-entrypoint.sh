#!/usr/bin/env bash
# NetworkFuzzer container entrypoint.
#
# One image serves every supported protocol (DICOM + 5G: sbi, ngap, ngap_nas,
# pfcp, gtpu, ella_api) in either fuzzing mode. Behaviour is driven by env vars
# so the same container works from `docker run -e ...` and from the Helm chart's
# ConfigMap. With no vars it idles so you can `exec` in and run commands by hand.
#
#   ALGO=rl    → RL fuzzer      (fuzzer/rl/train_protocol.py)
#   ALGO=rule  → rule-based     (fuzzer.dashboard.rule_run, needs SEED_PCAP)
#   ALGO=idle  → sleep forever  (manual: kubectl exec / docker exec)
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/mmt/networkfuzzer}"
cd "$INSTALL_DIR"
export PYTHONPATH="${INSTALL_DIR}:${PYTHONPATH:-}"
PY="${PYTHON:-python3}"

ALGO="${ALGO:-idle}"                       # rl | rule | idle
PROTOCOL="${PROTOCOL:-dicom}"              # dicom|sbi|ngap|ngap_nas|pfcp|gtpu|ella_api
TARGET_HOST="${TARGET_HOST:-127.0.0.1}"
TARGET_PORT="${TARGET_PORT:-}"            # empty → adapter default port
CORE="${CORE:-open5gs}"                    # open5gs | free5gc (5G only)

# RL knobs
FUZZ_MODE="${FUZZ_MODE:-hybrid}"          # semantic|aggressive|state|hybrid
FUZZ_TIMESTEPS="${FUZZ_TIMESTEPS:-50000}"
FUZZ_SCENARIO="${FUZZ_SCENARIO:-}"        # optional --scenario filter
FUZZ_API="${FUZZ_API:-}"                  # optional --api prefix filter
CALLED_AE="${CALLED_AE:-ORTHANC}"         # DICOM only
CALLING_AE="${CALLING_AE:-FUZZER}"        # DICOM only
OUTPUT_DIR="${OUTPUT_DIR:-fuzzer/data/crashes/${PROTOCOL}}"

# Rule-based knobs
SEED_PCAP="${SEED_PCAP:-}"                 # required for ALGO=rule
NIC="${NIC:-lo}"

EXTRA_ARGS="${EXTRA_ARGS:-}"              # escape hatch, appended verbatim

port_args=()
[ -n "$TARGET_PORT" ] && port_args=(--target-port "$TARGET_PORT")

case "$ALGO" in
  idle)
    echo "[entrypoint] idle — container is up; exec in to run fuzzing commands."
    exec tail -f /dev/null
    ;;

  rl)
    echo "[entrypoint] RL fuzzing: protocol=$PROTOCOL target=$TARGET_HOST:${TARGET_PORT:-default}" \
         "mode=$FUZZ_MODE steps=$FUZZ_TIMESTEPS core=$CORE"
    args=(fuzzer/rl/train_protocol.py
          --protocol "$PROTOCOL"
          --target-host "$TARGET_HOST"
          "${port_args[@]}"
          --mode "$FUZZ_MODE"
          --timesteps "$FUZZ_TIMESTEPS"
          --output-dir "$OUTPUT_DIR"
          --core "$CORE")
    if [ "$PROTOCOL" = "dicom" ]; then
      args+=(--called-ae "$CALLED_AE" --calling-ae "$CALLING_AE")
    fi
    [ -n "$FUZZ_SCENARIO" ] && args+=(--scenario "$FUZZ_SCENARIO")
    [ -n "$FUZZ_API" ] && args+=(--api "$FUZZ_API")
    # shellcheck disable=SC2086
    exec "$PY" "${args[@]}" $EXTRA_ARGS
    ;;

  rule)
    if [ -z "$SEED_PCAP" ]; then
      echo "ERROR: ALGO=rule requires SEED_PCAP (a seed pcap to replay)." >&2
      exit 1
    fi
    if [ -z "$TARGET_PORT" ]; then
      echo "ERROR: ALGO=rule requires TARGET_PORT." >&2
      exit 1
    fi
    echo "[entrypoint] rule-based fuzzing: protocol=$PROTOCOL target=$TARGET_HOST:$TARGET_PORT pcap=$SEED_PCAP"
    # shellcheck disable=SC2086
    exec "$PY" -m fuzzer.dashboard.rule_run \
        --pcap "$SEED_PCAP" \
        --target "${TARGET_HOST}:${TARGET_PORT}" \
        --protocol "$PROTOCOL" \
        --nic "$NIC" \
        --no-dashboard $EXTRA_ARGS
    ;;

  *)
    echo "ERROR: unknown ALGO='$ALGO' (expected rl|rule|idle)." >&2
    exit 1
    ;;
esac
