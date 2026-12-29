"""FuzzerRunner — translates structured calls into NetworkFuzzer CLI commands
executed via subprocess, returning structured results.

Backs the MCP server (fuzzer/mcp/server.py). Covers the two supported fuzzing
approaches for DICOM and 5G:
  - RL fuzzing        → python -m fuzzer.rl.train_protocol
  - rule-based replay → python -m fuzzer.dashboard.rule_run
plus rule compilation and protocol listing.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class RunResult:
    """Result of a NetworkFuzzer CLI invocation."""

    success: bool
    exit_code: int
    stdout: str
    stderr: str
    output_dir: Optional[str] = None
    duration_seconds: float = 0.0

    def summary(self) -> str:
        status = "SUCCESS" if self.success else f"FAILED (exit code {self.exit_code})"
        lines = [f"Status: {status}", f"Duration: {self.duration_seconds:.1f}s"]
        if self.output_dir:
            lines.append(f"Output: {self.output_dir}")
        stdout_lines = self.stdout.strip().splitlines()
        if stdout_lines:
            lines.append("--- Output (last 30 lines) ---")
            lines.extend(stdout_lines[-30:])
        if not self.success and self.stderr.strip():
            lines.append("--- Errors (last 15 lines) ---")
            lines.extend(self.stderr.strip().splitlines()[-15:])
        return "\n".join(lines)


# Protocol -> default target port (mirrors the adapters' default_port()).
DEFAULT_PORTS = {
    "dicom": 4242, "sbi": 7777, "ngap": 38412, "ngap_nas": 38412,
    "pfcp": 8805, "gtpu": 2152, "ella_api": 5002,
}
FUZZ_MODES = ["semantic", "aggressive", "state", "session", "hybrid"]


class FuzzerRunner:
    """Runs NetworkFuzzer CLI commands as subprocesses."""

    def __init__(self, project_root: Optional[str] = None, python_bin: Optional[str] = None):
        if project_root:
            self.project_root = Path(project_root).resolve()
        else:
            # This file is at fuzzer/agent/runner.py
            self.project_root = Path(__file__).resolve().parent.parent.parent
        self.python_bin = python_bin or os.environ.get("PYTHON", sys.executable)
        self.networkfuzzer_bin = str(self.project_root / "networkfuzzer")

    def _run(self, cmd: list[str], timeout: int = 600,
             env_extra: Optional[dict] = None) -> RunResult:
        env = os.environ.copy()
        env.setdefault("PYTHONPATH", str(self.project_root))
        if env_extra:
            env.update(env_extra)
        start = time.monotonic()
        try:
            proc = subprocess.run(
                cmd, cwd=str(self.project_root), capture_output=True,
                text=True, timeout=timeout, env=env,
            )
            return RunResult(
                success=proc.returncode == 0, exit_code=proc.returncode,
                stdout=proc.stdout, stderr=proc.stderr,
                duration_seconds=round(time.monotonic() - start, 2),
            )
        except subprocess.TimeoutExpired as e:
            return RunResult(
                success=False, exit_code=-1, stdout=e.stdout or "",
                stderr=f"Command timed out after {timeout}s",
                duration_seconds=round(time.monotonic() - start, 2),
            )
        except FileNotFoundError as e:
            return RunResult(
                success=False, exit_code=-1, stdout="",
                stderr=f"Command not found: {e}",
                duration_seconds=round(time.monotonic() - start, 2),
            )

    # -- RL fuzzing (DICOM + 5G) -------------------------------------------
    def run_rl_fuzz(
        self,
        protocol: str = "dicom",
        target_host: str = "127.0.0.1",
        target_port: Optional[int] = None,
        mode: str = "hybrid",
        timesteps: int = 5000,
        core: str = "open5gs",
        called_ae: str = "ORTHANC",
        calling_ae: str = "FUZZER",
        output_dir: Optional[str] = None,
        stats_file: Optional[str] = None,
        timeout: int = 1800,
    ) -> RunResult:
        """RL-guided fuzzing via fuzzer.rl.train_protocol (works for every protocol)."""
        cmd = [
            self.python_bin, "-m", "fuzzer.rl.train_protocol",
            "--protocol", protocol,
            "--target-host", target_host,
            "--mode", mode,
            "--timesteps", str(timesteps),
            "--core", core,
        ]
        if target_port:
            cmd += ["--target-port", str(target_port)]
        if protocol == "dicom":
            cmd += ["--called-ae", called_ae, "--calling-ae", calling_ae]
        if output_dir:
            cmd += ["--output-dir", output_dir]
        if stats_file:
            cmd += ["--stats-file", stats_file]
        result = self._run(cmd, timeout=timeout)
        result.output_dir = output_dir or f"fuzzer/data/crashes/{protocol}"
        return result

    # -- Rule-based replay (DICOM + 5G) ------------------------------------
    def run_replay(
        self,
        pcap: str,
        target_host: str,
        target_port: int,
        protocol: str = "dicom",
        nic: str = "lo",
        stats_file: Optional[str] = None,
        timeout: int = 300,
    ) -> RunResult:
        """Rule-based replay of a seed pcap via fuzzer.dashboard.rule_run (single pass).

        NOTE: the rule-based engine injects on a NIC, so this needs root — run the
        MCP server with privileges (e.g. under sudo) for replay to work.
        """
        cmd = [
            self.python_bin, "-m", "fuzzer.dashboard.rule_run",
            "--pcap", pcap,
            "--target", f"{target_host}:{target_port}",
            "--protocol", protocol,
            "--nic", nic,
            "--once", "--no-dashboard",
        ]
        if stats_file:
            cmd += ["--stats-file", stats_file]
        return self._run(cmd, timeout=timeout)

    # -- Rule compilation ---------------------------------------------------
    def run_compile(self, input_xml: str, output_so: Optional[str] = None,
                    timeout: int = 60) -> RunResult:
        """Compile an MMT XML rule into a .so plugin (rule-based engine)."""
        if output_so is None:
            output_so = str(Path(input_xml).with_suffix(".so"))
        result = self._run([self.networkfuzzer_bin, "compile", output_so, input_xml],
                           timeout=timeout)
        if result.success:
            result.output_dir = str(Path(output_so).parent)
        return result

    # -- Introspection ------------------------------------------------------
    def list_protocols(self) -> list[str]:
        """Protocol adapters supported by the RL fuzzer."""
        result = self._run(
            [self.python_bin, "-m", "fuzzer.rl.train_protocol", "--list-protocols"],
            timeout=60,
        )
        protocols = []
        if result.success:
            for line in result.stdout.splitlines():
                line = line.strip()
                if not line or line.startswith("-") or line.lower().startswith("available"):
                    continue
                name = line.split()[0]
                if name in DEFAULT_PORTS:
                    protocols.append(name)
        return protocols or list(DEFAULT_PORTS)

    def list_fuzz_modes(self) -> list[str]:
        return list(FUZZ_MODES)

    def read_stats(self, stats_file: str) -> dict:
        """Read a dashboard stats.json (written by RL/rule runs) into a dict."""
        try:
            with open(stats_file) as f:
                return json.load(f)
        except Exception as e:
            return {"error": f"could not read {stats_file}: {e}"}
