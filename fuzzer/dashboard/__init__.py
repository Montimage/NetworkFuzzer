"""Live fuzzing dashboard.

A single JSON file (stats.json) is the contract between any fuzzing run and the
viewer: the run *writes* it (throttled, atomic), the viewer only *reads* it.
This keeps the fuzzer hot loop fast and the viewer decoupled/crash-proof —
the same design AFL++ uses with its plain-text fuzzer_stats file.

Supported run modes: "rl" (fuzzer.rl.train_protocol) and "rule-based"
(the C `replay` engine, collected from the compare-script outputs).
"""

from .stats import StatsWriter, rl_snapshot, SCHEMA_VERSION

__all__ = ["StatsWriter", "rl_snapshot", "SCHEMA_VERSION"]
