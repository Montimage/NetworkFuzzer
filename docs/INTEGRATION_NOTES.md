# PFCP/GTP-U Integration Notes (branch `merge/pfcp-gtpu`)

Integrating collaborator **ea1809**'s PFCP/GTP-U work onto `main` so the framework
supports both the 5G control/data plane (SBI, NGAP, NAS, PFCP, GTP-U) and DICOM.

> This file is a working note for the integration. Safe to `git rm` once the
> branch is merged and validated.

## Branch layout

`merge/pfcp-gtpu` = `origin/main` (which already contains the 5G→main merge) + 4 commits:

| Commit | Author | Contents |
|--------|--------|----------|
| `34a8271` | ea1809 | PFCP/GTP-U adapters + 8 new tool files (setup_pfcp_*, gtpu_preflight, pfcp_control, dmesg_monitor, minimize/replay_crash_candidates) |
| `bd0457c` | ea1809 | NfMonitor + replay_crash extensions (free5GC/k8s support) |
| `392ab3e` | maintainer | Reconciliation fixes (agent.py PPO reverts, .gitignore narrowing, dmesg import) |
| `b0f32e2` | maintainer | PFCP/GTP-U adapter hooks wired into main's engine |

## Why her shared files were grafted, not merged

ea1809's `train_protocol.py` and `base/generic_env.py` were based on a **stale
checkout**. Taking them verbatim would have dropped recent work: NAS
registration-request variants, RQ2 ablation toggles, `anneal_steps`, ella-core
support, `--api-token`/`--skip-probe`, and correct free5GC IPs (she had UDM/UDR
swapped). So instead:

- Her **new files + adapters** were taken verbatim (authorship preserved).
- Her **PFCP/GTP-U engine hooks** were re-applied on top of **main's** versions
  as `getattr`/`hasattr`-guarded calls — no-ops for DICOM/SBI/NGAP/NAS/ella,
  active only for PFCP/GTP-U.

### Decisions
- **Crash reward/dedup = main's scheme** (flat +200, dedup by `(signature,
  category)`, up to 5 saves/sig). ea1809's novelty-based scheme (+200/+5/+50,
  signature-only) was rejected: it collapses for adapters without a crash
  signature (e.g. DICOM → all `unknown`, only first crash saved).
- PPO defaults kept at main's (`n_steps=256`, `ent_coef=0.05`). The useful
  ProgressCallback fix (read crash/hang counters from the env via VecEnv) was kept.
- `.gitignore` narrowed so tracked model source / data JSON/CSV stay tracked.

### Hooks wired into `generic_env.py` (all guarded)
`prepare_runtime_state`, `is_state_dependent` (deferred build), `recv_response_for_request`,
`begin/end_forwarding_observation`, `begin/end_kernel_observation`,
`on_target_restart` (+ configurable `RESTART_HEALTH_TIMEOUT`, default 45s),
`adapter.close()`, free5GC/k8s empty-datagram handling.

## Validation TODO (needs a live 5G core)

Run on a box with open5GS v2.7.7 up and a Python 3.9+ fuzzer venv active
(`PYTHONPATH=.`). NGAP first = regression check for the engine graft.

```bash
# 1) NGAP — regression + known AMF issues (AMF N2, SCTP 38412)
CORE=open5gs TIMESTEPS=20000 ./scripts/fuzz_amf.sh

# 2) PFCP — new stateful hooks (UPF N4, UDP 8805)
#    --pfcp-cp-ip is the fuzzer's OWN loopback (fake SMF). It MUST differ from the
#    real SMF/UPF (127.0.0.4 / 127.0.0.7), which already own :8805 — otherwise the
#    source bind collides (EADDRINUSE) and no datagram is sent. 127.0.0.250 works.
python3 -m fuzzer.rl.train_protocol --protocol pfcp --core open5gs \
  --target-host 127.0.0.7 --target-port 8805 --pfcp-cp-ip 127.0.0.250 \
  --timesteps 20000 \
  --restart-cmd 'sudo ./scripts/open5gs.sh restart v2.7.7'

# 3) GTP-U — data plane + auto PFCP provisioning (UPF N3, UDP 2152)
#    NOTE: --gtpu-observe-forwarding is free5gc-k8s only (it raises on open5gs);
#    omit it here. Also pass --pfcp-cp-ip for a loopback NOT already bound by the
#    real SMF/UPF (e.g. 127.0.0.6, the default) so the fuzzer's PFCP source does
#    not collide on :8805.
python3 -m fuzzer.rl.train_protocol --protocol gtpu --core open5gs \
  --target-host 127.0.0.7 --target-port 2152 --timesteps 20000 \
  --restart-cmd 'sudo ./scripts/open5gs.sh restart v2.7.7'
```

## Environment gotchas

- **Python 3.9+ required.** `sbi/adapter.py` and `replay_crash*.py` use `dict[...]`
  / `str | None` generics. On 3.8 the fuzzer won't even start (protocols/__init__
  imports sbi eagerly). On 3.8, add `from __future__ import annotations` to:
  `sbi/adapter.py`, `replay_crash.py`, `replay_crash_candidates.py`,
  `replay_crash_candidates_exact_raw.py` (the other sbi files already have it).
- **Scripts expect `./venv`** in the repo root (`fuzz_amf.sh` etc. fall back to
  system `python3` otherwise). Create it: `python3 -m venv venv && source
  venv/bin/activate && pip install -r utils/requirements.txt`.
- **C engine** (`replay`/`compile`) needs MMT-DPI at `/opt/mmt/dpi`; then `make`.

## Remaining merge path to a single `main`

1. Validate `merge/pfcp-gtpu` (above), then merge → `main`.
2. Merge `intact` (DICOM) → `main`: conflicts in ~4 files (mostly `generic_env.py`),
   pre-existing between 5G and intact.
3. Tag a release. Use merge/rebase, **not squash**, to preserve per-commit authorship.
