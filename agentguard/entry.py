"""Command entry point. Every tool call runs the hook, so `agent-guard hook` loads only the hook's own modules."""
from __future__ import annotations

import importlib
import sys


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    return importlib.import_module("agentguard.hookcli" if args[:1] == ["hook"] else "agentguard.cli").main(args)
