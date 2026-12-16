"""Command entry point. Every tool call runs the hook, so `agent-guard hook` loads only the hook's own modules."""
from __future__ import annotations

import importlib
import sys
import time


def main(argv: list[str] | None = None) -> int:
    started = time.monotonic()  # before the hook's modules load: the usage report's hook latency counts from here
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["hook"]:
        return importlib.import_module("agentguard.hookcli").main(args, started)
    return importlib.import_module("agentguard.cli").main(args)
