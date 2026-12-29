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
        # Background jobs (RL fuzzing): job_id -> dict(proc, stats_file, log_file, meta)
        self._jobs: dict = {}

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

    # -- RL fuzzing (DICOM + 5G), async background job ----------------------
    def start_rl_fuzz(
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
    ) -> dict:
        """Launch RL fuzzing (fuzzer.rl.train_protocol) in the BACKGROUND and
        return immediately. Campaigns run for minutes, so the MCP tool starts a
        job and the client polls job_status()/read_stats(). Works for every
        protocol (--protocol; +--core for 5G)."""
        job_id = f"{protocol}-{mode}-{int(time.time())}"
        logs = self.project_root / "fuzzer" / "data" / "mcp_jobs"
        logs.mkdir(parents=True, exist_ok=True)
        stats_file = stats_file or str(logs / f"{job_id}.json")
        log_file = str(logs / f"{job_id}.log")
        out_dir = output_dir or f"fuzzer/data/crashes/{protocol}"

        cmd = [
            self.python_bin, "-m", "fuzzer.rl.train_protocol",
            "--protocol", protocol, "--target-host", target_host,
            "--mode", mode, "--timesteps", str(timesteps), "--core", core,
            "--output-dir", out_dir, "--stats-file", stats_file,
        ]
        if target_port:
            cmd += ["--target-port", str(target_port)]
        if protocol == "dicom":
            cmd += ["--called-ae", called_ae, "--calling-ae", calling_ae]

        env = os.environ.copy()
        env.setdefault("PYTHONPATH", str(self.project_root))
        # Child keeps its own dup of the fd, so close our copy after spawning.
        with open(log_file, "w") as lf:
            proc = subprocess.Popen(
                cmd, cwd=str(self.project_root), stdin=subprocess.DEVNULL,
                stdout=lf, stderr=subprocess.STDOUT, env=env, start_new_session=True,
            )
        self._jobs[job_id] = {
            "proc": proc, "stats_file": stats_file, "log_file": log_file,
            "protocol": protocol, "mode": mode, "started": time.time(),
            "target": f"{target_host}:{target_port or DEFAULT_PORTS.get(protocol)}",
        }
        return {"job_id": job_id, "stats_file": stats_file, "log_file": log_file,
                "pid": proc.pid, "target": self._jobs[job_id]["target"]}

    def job_status(self, job_id: str) -> dict:
        """Status of a background fuzz job (running | finished + exit code) plus
        its live stats summary."""
        job = self._jobs.get(job_id)
        if not job:
            return {"error": f"unknown job_id '{job_id}'"}
        rc = job["proc"].poll()
        if rc is None:
            state = "running"
        elif job.get("stopped"):
            state = "stopped"
        elif rc == 0:
            state = "done"
        else:
            state = f"failed({rc})"
        out = {
            "job_id": job_id, "state": state, "protocol": job["protocol"],
            "mode": job["mode"], "target": job["target"],
            "elapsed_sec": round(time.time() - job["started"], 1),
            "stats_file": job["stats_file"], "log_file": job["log_file"],
        }
        stats = self.read_stats(job["stats_file"])
        if "error" not in stats:
            f = stats.get("findings", {})
            out["progress"] = {
                "execs": stats.get("execs", {}).get("total"),
                "crashes": f.get("crashes", {}).get("total"),
                "hangs": f.get("hangs", {}).get("total"),
                "coverage": stats.get("coverage"),
            }
        return out

    def list_jobs(self) -> list[dict]:
        return [self.job_status(jid) for jid in self._jobs]

    def stop_job(self, job_id: str) -> dict:
        job = self._jobs.get(job_id)
        if not job:
            return {"error": f"unknown job_id '{job_id}'"}
        if job["proc"].poll() is None:
            job["stopped"] = True
            try:
                os.killpg(os.getpgid(job["proc"].pid), 15)  # SIGTERM the group
            except Exception:
                job["proc"].terminate()
            return {"job_id": job_id, "state": "stopping"}
        return {"job_id": job_id, "state": "already-finished"}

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

    # -- Rule authoring (rule-based path): generate → compile → (replay) -----
    def run_generate_rule(self, prompt: str, save: bool = True,
                          output_file: Optional[str] = None,
                          model: Optional[str] = None, timeout: int = 180) -> RunResult:
        """Generate an MMT fuzzing/detection rule from a natural-language prompt
        via the LLM rule generator (`networkfuzzer generate`). Needs OPENAI_API_KEY
        in the environment and the utils/llm_rule_gen deps installed."""
        cmd = [self.networkfuzzer_bin, "generate"]
        if model:
            cmd += ["-m", model]
        if output_file:
            cmd += ["-o", output_file]   # implies save to rules/
        elif save:
            cmd += ["-s"]
        cmd += [prompt]
        return self._run(cmd, timeout=timeout)

    def list_attributes(self, protocol: Optional[str] = None,
                        timeout: int = 30) -> dict:
        """List MMT protocols (and, when `protocol` is given, that protocol's
        attributes) — the fields a rule can reference. The raw `list` output is
        ~8k lines, so this returns protocol names by default and filters to one
        protocol's attribute block on request."""
        res = self._run([self.networkfuzzer_bin, "list"], timeout=timeout)
        if not res.success:
            return {"error": res.stderr.strip() or "list command failed"}
        lines = res.stdout.splitlines()
        if not protocol:
            protos = [ln.strip() for ln in lines if ln.startswith("Protocol id")]
            return {"protocols": protos, "count": len(protos)}
        block, capture = [], False
        for ln in lines:
            if ln.startswith("Protocol id"):
                capture = protocol.lower() in ln.lower()
            if capture:
                block.append(ln.rstrip())
        return {"protocol": protocol, "attributes": block,
                "found": bool(block)}

    def read_stats(self, stats_file: str) -> dict:
        """Read a dashboard stats.json (written by RL/rule runs) into a dict."""
        try:
            with open(stats_file) as f:
                return json.load(f)
        except Exception as e:
            return {"error": f"could not read {stats_file}: {e}"}
