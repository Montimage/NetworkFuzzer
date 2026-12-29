"""NetworkFuzzer MCP server.

Exposes NetworkFuzzer's fuzzing capabilities as Model Context Protocol tools so
an MCP client (Claude, etc.) can drive RL and rule-based fuzzing of DICOM and 5G
core protocols. Thin wrapper over FuzzerRunner (subprocess calls to the same CLIs
you'd run by hand).

Transport: stdio (default) — launched as a subprocess by the MCP client.

Run:
    python3 -m fuzzer.mcp.server

Register (Claude Desktop / Code mcpServers):
    {
      "networkfuzzer": {
        "command": "python3",
        "args": ["-m", "fuzzer.mcp.server"],
        "cwd": "/path/to/NetworkFuzzer"
      }
    }
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from mcp.server.fastmcp import FastMCP

from fuzzer.agent.runner import FuzzerRunner, DEFAULT_PORTS, FUZZ_MODES

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
runner = FuzzerRunner(project_root=str(_PROJECT_ROOT))

mcp = FastMCP(
    "NetworkFuzzer",
    instructions=(
        "NetworkFuzzer fuzzes DICOM and 5G core protocols (sbi, ngap, pfcp, gtpu) "
        "with two engines: RL-guided fuzzing and rule-based pcap replay. "
        "Typical flow: networkfuzzer_list_protocols to see what's supported, then "
        "networkfuzzer_fuzz (RL, runs as a background job — poll with "
        "networkfuzzer_job_status) or networkfuzzer_replay (rule-based, synchronous) "
        "against a running target. Fuzzing needs a live target; rule-based replay "
        "needs root (NIC injection)."
    ),
)

_STATS_DIR = _PROJECT_ROOT / "fuzzer" / "data" / "dashboard"


def _stats_path(tag: str) -> str:
    _STATS_DIR.mkdir(parents=True, exist_ok=True)
    return str(_STATS_DIR / f"mcp-{tag}.json")


@mcp.tool()
def networkfuzzer_list_protocols() -> str:
    """List the protocols and fuzzing modes NetworkFuzzer supports.

    Returns the RL protocol adapters (dicom, sbi, ngap, ngap_nas, pfcp, gtpu,
    ella_api) with their default ports, and the available --mode values
    (semantic, aggressive, state, session, hybrid). Call this first to pick a
    valid protocol/mode before fuzzing.
    """
    protocols = runner.list_protocols()
    out = {
        "protocols": [{"name": p, "default_port": DEFAULT_PORTS.get(p)} for p in protocols],
        "modes": FUZZ_MODES,
    }
    return json.dumps(out, indent=2)


@mcp.tool()
def networkfuzzer_fuzz(
    protocol: str,
    target_host: str,
    target_port: Optional[int] = None,
    mode: str = "hybrid",
    timesteps: int = 5000,
    core: str = "open5gs",
    called_ae: str = "ORTHANC",
    calling_ae: str = "FUZZER",
) -> str:
    """Start RL-guided fuzzing against a live target (DICOM or 5G) as a BACKGROUND job.

    Returns immediately with a job_id — campaigns run for minutes. Poll progress
    with networkfuzzer_job_status(job_id), list all with networkfuzzer_jobs(),
    and stop early with networkfuzzer_stop(job_id). The RL agent learns which
    mutations/sequences drive the target into new states, crashes and hangs.

    Args:
        protocol: dicom | sbi | ngap | ngap_nas | pfcp | gtpu | ella_api.
        target_host: target IP/hostname (e.g. 127.0.0.1 for Orthanc, 127.0.0.7 for open5GS UPF).
        target_port: target port; omit to use the protocol default.
        mode: semantic | aggressive | state | session | hybrid (default hybrid).
        timesteps: RL training steps (default 5000; larger = longer).
        core: 5G core implementation — open5gs | free5gc (ignored for dicom).
        called_ae/calling_ae: DICOM AE titles (ignored for 5G).
    """
    if protocol not in DEFAULT_PORTS:
        return f"ERROR: unknown protocol '{protocol}'. Valid: {', '.join(DEFAULT_PORTS)}"
    if mode not in FUZZ_MODES:
        return f"ERROR: unknown mode '{mode}'. Valid: {', '.join(FUZZ_MODES)}"
    info = runner.start_rl_fuzz(
        protocol=protocol, target_host=target_host, target_port=target_port,
        mode=mode, timesteps=timesteps, core=core,
        called_ae=called_ae, calling_ae=calling_ae,
    )
    info["poll_with"] = f"networkfuzzer_job_status(job_id='{info['job_id']}')"
    return json.dumps(info, indent=2)


@mcp.tool()
def networkfuzzer_job_status(job_id: str) -> str:
    """Status + live progress of a background fuzz job (from networkfuzzer_fuzz).

    Reports state (running | done | failed), elapsed time, and live progress
    (execs, crashes, hangs, coverage) read from the job's stats file.
    """
    return json.dumps(runner.job_status(job_id), indent=2)


@mcp.tool()
def networkfuzzer_jobs() -> str:
    """List all fuzz jobs started this session, with their state and progress."""
    return json.dumps(runner.list_jobs(), indent=2)


@mcp.tool()
def networkfuzzer_stop(job_id: str) -> str:
    """Stop a running background fuzz job (saves the model + marks stats stopped)."""
    return json.dumps(runner.stop_job(job_id), indent=2)


@mcp.tool()
def networkfuzzer_replay(
    pcap: str,
    target_host: str,
    target_port: Optional[int] = None,
    protocol: str = "dicom",
    nic: str = "lo",
    timeout: int = 300,
) -> str:
    """Run rule-based fuzzing: replay a seed pcap through the target (single pass).

    Mutates/replays the pcap while MMT-Security rules flag anomalies, with
    built-in target crash detection (TCP/SCTP connect probe, or process-liveness
    for UDP NFs). Needs root for NIC injection — run the MCP server with
    privileges. Read outcomes with networkfuzzer_results on the returned path.

    Args:
        pcap: path to the seed pcap to replay.
        target_host: target IP/hostname.
        target_port: target port; omit to use the protocol default.
        protocol: dicom | sbi | ngap | pfcp | gtpu (sets transport).
        nic: output NIC (lo for loopback targets).
        timeout: wall-clock limit in seconds.
    """
    port = target_port or DEFAULT_PORTS.get(protocol)
    if not port:
        return f"ERROR: no default port for '{protocol}'; pass target_port."
    if not os.path.isfile(pcap):
        return f"ERROR: seed pcap not found: {pcap}"
    stats = _stats_path(f"replay-{protocol}")
    result = runner.run_replay(
        pcap=pcap, target_host=target_host, target_port=port,
        protocol=protocol, nic=nic, stats_file=stats, timeout=timeout,
    )
    return f"{result.summary()}\n\nStats file (use networkfuzzer_results): {stats}"


@mcp.tool()
def networkfuzzer_results(stats_file: str) -> str:
    """Read a fuzzing run's results from its stats file.

    Returns execs, crashes/hangs (with uniqueness), corpus saved, target health,
    and coverage (when a gcov build was targeted) — the same data the live
    dashboard shows. Pass the path returned by networkfuzzer_fuzz/replay.
    """
    d = runner.read_stats(stats_file)
    if "error" in d:
        return d["error"]
    findings = d.get("findings", {})
    summary = {
        "protocol": d.get("protocol"),
        "mode": d.get("mode"),
        "status": d.get("status"),
        "execs": d.get("execs", {}).get("total"),
        "crashes": findings.get("crashes", {}),
        "hangs": findings.get("hangs", {}),
        "corpus_saved": findings.get("corpus_saved"),
        "coverage": d.get("coverage"),
        "health": d.get("health"),
    }
    return json.dumps(summary, indent=2)


# ---------------------------------------------------------------------------
# Rule authoring (rule-based path): generate -> compile -> replay
# ---------------------------------------------------------------------------

@mcp.tool()
def networkfuzzer_generate_rule(
    prompt: str,
    save: bool = True,
    output_file: Optional[str] = None,
    model: Optional[str] = None,
) -> str:
    """Generate an MMT fuzzing/detection rule (XML) from a natural-language prompt
    using the LLM rule generator.

    Produces a rule you can then compile (networkfuzzer_compile_rule) and use in
    rule-based replay. Requires OPENAI_API_KEY in the server environment and the
    utils/llm_rule_gen dependencies installed.

    Args:
        prompt: what the rule should do, e.g. "fuzz oversized Calling AE Titles".
        save: save the generated rule under rules/ (default True).
        output_file: specific output filename under rules/ (implies save).
        model: OpenAI model (default gpt-4).
    """
    result = runner.run_generate_rule(
        prompt=prompt, save=save, output_file=output_file, model=model)
    return result.summary()


@mcp.tool()
def networkfuzzer_compile_rule(xml_path: str, output_so: Optional[str] = None) -> str:
    """Compile an MMT XML rule into a loadable .so plugin for the rule-based engine.

    Args:
        xml_path: path to the rule .xml (e.g. one from networkfuzzer_generate_rule).
        output_so: output .so path (default: same name/dir as the .xml).
    """
    if not os.path.isfile(xml_path):
        return f"ERROR: rule XML not found: {xml_path}"
    result = runner.run_compile(input_xml=xml_path, output_so=output_so)
    return result.summary()


@mcp.tool()
def networkfuzzer_list_attributes(protocol: Optional[str] = None) -> str:
    """List protocol fields a rule can reference (from the MMT engine).

    With no argument, returns the list of known protocols. Pass a protocol name
    (e.g. 'dicom', 'ngap', 'pfcp', 'gtp') to get that protocol's attributes —
    useful context when writing or generating rules.
    """
    return json.dumps(runner.list_attributes(protocol=protocol), indent=2)


def main():
    mcp.run()


if __name__ == "__main__":
    main()
