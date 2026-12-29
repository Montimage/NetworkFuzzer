# NetworkFuzzer

**NetworkFuzzer** evaluates network components by replaying, mutating and
injecting protocol traffic into a target — in both the control and data planes,
online or offline. It ships two complementary fuzzing engines behind one tool:

- **Rule-based engine** (C) — an extended version of
  [5GReplay](https://github.com/montimage/5greplay) that replays a seed pcap
  through the target while [MMT-Security](https://github.com/montimage/mmt-dpi)
  detection rules flag protocol anomalies on the wire.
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
pip install -r requirements.txt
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

**Fuzzing modes** (`--mode`, applies to both DICOM and 5G) select which action
families the agent explores:

| `--mode`     | Actions explored |
|--------------|------------------|
| `semantic`   | single-field boundary/invalid mutations in their correct message context |
| `aggressive` | payload injection (overflows, format strings, null bytes, …) |
| `state`      | protocol state-machine sequences (valid + invalid orderings) |
| `session`    | fuzzing **inside an established session** — 5G: stateful sequence+payload/mutation chains; DICOM: byte-level, structure-aware mutation of a PDATA PDU within a valid association (reaches the DIMSE command parser) |
| `hybrid`     | all of the above combined (default) |

```bash
# e.g. focus on deep, session-based fuzzing only:
python fuzzer/rl/train_protocol.py --protocol dicom --target-host 127.0.0.1 \
    --target-port 4242 --called-ae ORTHANC --mode session --timesteps 50000
```

![RL fuzzing dashboard](docs/assets/dashboard-rl.svg)

*RL dashboard: execs/s, crashes/hangs, corpus, episode reward, novel states and
top actions — here fuzzing DICOM against Orthanc.*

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

![Rule-based fuzzing dashboard](docs/assets/dashboard-rule-based.svg)

*Rule-based dashboard: packets forwarded, pps, alerts (MMT-Security rules fired)
and target health — the replay engine driven through the same live view.*

### Dashboard only

Both engines write a `stats.json`; point the stdlib viewer at it to watch from
another terminal:

```bash
python -m fuzzer.dashboard.viewer fuzzer/data/dashboard/<protocol>-<port>.json
```

## MCP server (AI agent integration)

NetworkFuzzer ships a [Model Context Protocol](https://modelcontextprotocol.io)
server so an AI agent (Claude Desktop/Code, …) can drive fuzzing in natural
language. It runs over **stdio** — the MCP client launches it locally on demand,
so there is nothing to host.

### Setup

```bash
pip install -r requirements.txt            # includes the `mcp` package
NETWORKFUZZER_PYTHON=$(pwd)/venv/bin/python3 bash scripts/setup_mcp.sh
```

`setup_mcp.sh` verifies the server, generates its launcher + `.mcp.json`
(auto-detected by Claude Code), and prints a Claude Desktop config snippet.
Restart your client to load the `networkfuzzer` server.

### Tools

| Tool | Purpose |
|---|---|
| `networkfuzzer_list_protocols` | list RL protocols + fuzzing modes |
| `networkfuzzer_fuzz` | start RL fuzzing (DICOM/5G) as a background job |
| `networkfuzzer_job_status` / `networkfuzzer_jobs` / `networkfuzzer_stop` | poll / list / stop fuzz jobs |
| `networkfuzzer_results` | read a run's crashes / hangs / coverage |
| `networkfuzzer_replay` | rule-based pcap replay (needs root) |
| `networkfuzzer_generate_rule` | LLM rule generation (needs `OPENAI_API_KEY`) |
| `networkfuzzer_compile_rule` | compile an XML rule → `.so` |
| `networkfuzzer_list_attributes` | list MMT protocol fields (for rule authoring) |

### Example prompts

> *"Fuzz DICOM on 127.0.0.1:4242 in session mode, then tell me if it crashed."*
> *"Fuzz the open5GS UPF (pfcp, 127.0.0.7) and poll the job."*
> *"List dicom attributes, generate a rule that fuzzes oversized Calling AE titles, compile it, then replay a pcap through it."*

The agent maps each request to a tool from the tool **descriptions** the server
advertises (name + docstring + parameter schema) and fills the arguments — e.g.
*"list dicom attributes"* → `networkfuzzer_list_attributes(protocol="dicom")`.

Notes:
- RL fuzzing needs a live target and runs as a background job (poll with `networkfuzzer_job_status`).
- Rule-based `replay` injects on a NIC, so run the client/server with **root**.
- `networkfuzzer_generate_rule` needs `OPENAI_API_KEY` and the `utils/llm_rule_gen` deps.

## Target under test

For 5G, `scripts/open5gs.sh` clones, builds and runs an open5GS core locally,
with optional ASAN (memory-bug crashes) or gcov (live coverage) builds.

Install a **specific version** (pass the git tag) — recommended, and required to
reproduce version-specific bugs such as the case study below:

```bash
sudo scripts/open5gs.sh setup v2.7.7          # clone + checkout v2.7.7 + build
sudo scripts/open5gs.sh start v2.7.7          # run all NFs
```

Install the **newest release** (omit the version — the script resolves the latest
tag from GitHub automatically):

```bash
sudo scripts/open5gs.sh setup                 # build the latest open5GS release
sudo scripts/open5gs.sh start                 # run all NFs
```

Build variants (append the flag, and use the matching version on `start`):

```bash
#   (default)     ASAN build  — memory bugs become fatal, counted crashes
sudo scripts/open5gs.sh setup v2.7.7 --gcov   # gcov build — live line/func coverage
sudo scripts/open5gs.sh setup v2.7.7 --no-asan # plain build — no instrumentation
```

## Case study: reproducing an SMF crash ([open5gs#4532](https://github.com/open5gs/open5gs/issues/4532))

NetworkFuzzer's SBI fuzzer found an **unauthenticated remote DoS in the open5GS
SMF**: a single `POST /nsmf-pdusession/v1/sm-contexts` with an **empty `supi`**
aborts the process at `ogs_assert(klen)` (`lib/core/ogs-hash.c:316`), because
`strlen("") == 0` is passed as a hash-key length. Affected **v2.7.7**
(**CVE-2026-78810** — RESERVED; CVSS 3.1 **8.6 High**); fixed on `main`. 

### 1. Install and run the buggy version (v2.7.7)

```bash
sudo scripts/open5gs.sh setup v2.7.7     # clone + checkout v2.7.7 + build
sudo scripts/open5gs.sh start v2.7.7     # start all NFs (NRF, SMF, …)
```

The SMF SBI interface comes up on `127.0.0.4:7777`.

### 2. Reproduce deterministically (one request)

```bash
curl --http2-prior-knowledge \
  -X POST http://127.0.0.4:7777/nsmf-pdusession/v1/sm-contexts \
  -H "Content-Type: application/json" \
  -d '{
    "supi": "",
    "pduSessionId": 1,
    "dnn": "internet",
    "sNssai": {"sst": 1, "sd": "010203"},
    "servingNfId": "11111111-1111-1111-1111-111111111111",
    "guami": {"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "020040"},
    "servingNetwork": {"mcc": "001", "mnc": "01"},
    "requestType": "INITIAL_REQUEST",
    "anType": "3GPP_ACCESS",
    "ratType": "NR",
    "smContextStatusUri": "http://127.0.0.5:7777/namf-callback/v1/x/sm-context-status/1"
  }'
# The SMF aborts immediately; curl then hangs (no response) — the NF is down.
```

### 3. Or let the fuzzer find it

The RL SBI fuzzer mutates the `sm-contexts` create request (including empty /
boundary `supi` values) and classifies the resulting process death as a crash.
The triggering request and the full PDU history are saved for replay.

```bash
python fuzzer/rl/train_protocol.py --protocol sbi --nf-type SMF \
    --target-host 127.0.0.4 --target-port 7777 --timesteps 20000

# Replay a saved crash corpus against a fresh SMF to confirm reproduction:
python fuzzer/rl/replay_crash.py fuzzer/data/crashes/<crash>.json
```

Tip: the default ASAN build gives a sanitizer-backed trace; add `--gcov` to the
setup/start to watch which SMF source lines the fuzzer reached on the dashboard.

### 4. Crash trace

![SMF crash trace (open5gs#4532)](docs/assets/smf-crash-4532.svg)

```text
12/29 14:23:18.513: [core] FATAL: ogs_hash_get_debug: Assertion `klen' failed. (../lib/core/ogs-hash.c:316)
12/29 14:23:18.562: [core] FATAL: backtrace() returned 10 addresses (../lib/core/ogs-abort.c:37)
    libogscore.so.2(ogs_hash_get_debug+0x183)
    open5gs-smfd(+0xfaeab)      # smf_ue_find_by_supi / smf_sess_add_by_sm_context
    open5gs-smfd(+0x102068)     # nsmf-pdusession sm-contexts create handler
    libogscore.so.2(ogs_fsm_dispatch+0x1ad)
```

### 5. Root cause and fix

`smf_ue_find_by_supi()` looks the UE up in a hash keyed by the SUPI string; an
empty SUPI gives `klen = 0`, tripping `ogs_assert(klen)`. The fix (on `main`)
rejects empty SUPI at the SMF entry points (the same guard the AUSF already had
in PR #3742) and validates `pduSessionId` via `ogs_pdu_session_id_is_valid()`
before the lookup. The same pattern affects `amf_ue_find_by_supi()` and
`udm_ue_find_by_supi()`.