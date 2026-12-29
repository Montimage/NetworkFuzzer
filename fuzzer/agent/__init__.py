"""NetworkFuzzer runner — subprocess layer driving the fuzzing CLIs.

Used by the MCP server (fuzzer/mcp/server.py).
"""
from fuzzer.agent.runner import FuzzerRunner, RunResult

__all__ = ["FuzzerRunner", "RunResult"]
