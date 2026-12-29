# NetworkFuzzer

**NetworkFuzzer** evaluates network components by replaying, mutating and
injecting protocol traffic into a target — in both the control and data planes,
online or offline. It ships two complementary fuzzing engines behind one tool:

- **Rule-based engine** (C) — replays a seed pcap through the target while
  [MMT-Security](https://github.com/montimage/mmt-dpi) detection rules flag
  protocol anomalies on the wire.
- **RL engine** (Python) — a reinforcement-learning fuzzer (PPO, via
  Stable-Baselines3) that learns which mutations and message sequences drive the
  target into new states, crashes and hangs.

Both feed a live **AFL++-style dashboard** (execs/s, crashes, hangs, coverage,
reward, novelty) and share one protocol-adapter layer, so adding or fuzzing a
protocol is the same regardless of engine.

## Supported protocols

| Protocol   | Transport | Default port | Typical target                     |
|------------|-----------|--------------|------------------------------------|
| `dicom`    | TCP       | 4242         | PACS (Orthanc, DCMTK, dcm4chee)    |
| `sbi`      | TCP/HTTP2 | 7777 / 8000  | 5G core SBI NFs (NRF/UDM/SMF/…)    |
| `ngap`     | SCTP      | 38412        | 5G AMF (NG Application Protocol)    |
| `ngap_nas` | SCTP      | 38412        | 5G AMF (NAS inside NGAP)            |
| `pfcp`     | UDP       | 8805         | 5G UPF (N4)                         |
| `gtpu`     | UDP       | 2152         | 5G UPF (N3, GTP-U user plane)       |
| `ella_api` | TCP/HTTP  | 5002         | ella-core management API           |

`open5gs` and `free5gc` cores are both supported for the 5G protocols (`--core`).

## Repository layout

- `src/` — C source of the rule-based NetworkFuzzer engine
- `rules/` — example MMT-Security XML rules
- `fuzzer/rl/` — RL fuzzer (`train_protocol.py`, protocol adapters, engine)
- `fuzzer/dashboard/` — live dashboard + one-command rule-based runner
- `scripts/` — target setup helpers (`open5gs.sh`, `free5gc.sh`, `ella.sh`, …)
- `k8s/helm-chart/` — Helm chart to deploy the fuzzer in Kubernetes
- `docs/` — [documentation](docs/)
- `test/` — testing code

## Installation

### Native build

```bash
# System dependencies (Ubuntu/Debian)
sudo apt-get install -y gcc g++ make git python3 python3-pip tcpdump \
     iproute2 procps lcov libxml2-dev libpcap-dev libconfuse-dev libsctp-dev

# Build MMT-DPI (dependency of the C engine), then NetworkFuzzer
git clone --depth 1 https://github.com/Montimage/mmt-dpi.git
(cd mmt-dpi/sdk && make -j && sudo make install && sudo ldconfig)
make && make sample-rules          # builds ./networkfuzzer + compiles rules

# Python RL stack (in a virtualenv)
python3 -m venv venv && . venv/bin/activate
pip install -r utils/requirements.txt
```

### Docker

```bash
docker build -t networkfuzzer .
# The image entrypoint dispatches RL/rule-based fuzzing via env vars (see below).
```

## Usage

### RL fuzzing (with dashboard)

The dashboard renders in-place by default on a TTY; press **Ctrl-C** to stop
(the model is saved) and resume later with `--load-model`.

```bash
# DICOM (target: Orthanc on 4242)
python fuzzer/rl/train_protocol.py --protocol dicom \
    --target-host 127.0.0.1 --target-port 4242 --called-ae ORTHANC \
    --mode hybrid --timesteps 50000

# 5G PFCP (target: open5GS UPF N4)
python fuzzer/rl/train_protocol.py --protocol pfcp \
    --target-host 127.0.0.7 --target-port 8805 --core open5gs

# List everything the RL engine supports
python fuzzer/rl/train_protocol.py --list-protocols
```

### Rule-based fuzzing (with dashboard)

Replays a seed pcap through the target. Needs root (raw-socket injection) and
`--nic lo` for loopback targets:

```bash
sudo -E env PYTHONPATH=. python -m fuzzer.dashboard.rule_run \
    --pcap dicom_dataset/normal/c-echo_request.pcap \
    --target 127.0.0.1:4242 --protocol dicom --nic lo
```

Crash detection is built in: TCP/SCTP targets are probed by connect; UDP NFs
(PFCP/GTP-U) use process liveness (`--health-pgrep`, defaults to `open5gs-upfd`).

### Dashboard only

Both engines write a `stats.json`; point the stdlib viewer at it to watch from
another terminal:

```bash
python -m fuzzer.dashboard.viewer fuzzer/data/dashboard/<protocol>-<port>.json
```

## Target under test

For 5G, `scripts/open5gs.sh` clones, builds and runs an open5GS core locally,
with optional ASAN (memory-bug crashes) or gcov (live coverage) builds:

```bash
sudo scripts/open5gs.sh setup v2.7.7          # build (ASAN by default)
sudo scripts/open5gs.sh start v2.7.7          # run all NFs
#   add --gcov for a coverage build, --no-asan for a plain build
```

## Docker / Kubernetes

The container runs any protocol in either mode, driven by environment variables
(`ALGO`, `PROTOCOL`, `TARGET_HOST`, `TARGET_PORT`, …). `ALGO=idle` (default)
keeps the pod up for manual `exec`.

```bash
# RL fuzz PFCP against a UPF, straight from Docker:
docker run --rm --cap-add=NET_ADMIN --cap-add=NET_RAW \
    -e ALGO=rl -e PROTOCOL=pfcp -e TARGET_HOST=127.0.0.7 -e TARGET_PORT=8805 \
    networkfuzzer
```

### Helm

```bash
helm install nf k8s/helm-chart/ \
    --set networkfuzzer.config.protocol=pfcp \
    --set networkfuzzer.config.algo=rl \
    --set networkfuzzer.config.targetHost=10.0.0.7 \
    --set networkfuzzer.config.targetPort=8805

# DICOM example:
helm install nf k8s/helm-chart/ \
    --set networkfuzzer.config.protocol=dicom \
    --set networkfuzzer.config.algo=rl \
    --set networkfuzzer.config.targetHost=orthanc.svc \
    --set networkfuzzer.config.targetPort=4242
```

All knobs are documented in [`k8s/helm-chart/values.yaml`](k8s/helm-chart/values.yaml).
Crash/hang corpora and dashboard stats persist on the chart's PVC under
`fuzzer/data`.

## License

MIT — see [LICENSE](LICENSE).
