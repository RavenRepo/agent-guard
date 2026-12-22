"""`agent-guard hook`, without the rest of the command line (see entry.py)."""
from __future__ import annotations

import argparse
import importlib
import sys
import time

from . import usage
from .hook import TALLY, run


def main(argv: list[str] | None = None, started: float | None = None) -> int:
    started = time.monotonic() if started is None else started
    argv = sys.argv[1:] if argv is None else argv
    p = argparse.ArgumentParser(prog="agent-guard hook", add_help=False)
    p.add_argument("event", choices=["pre", "stop"])
    p.add_argument("--config")
    p.add_argument("--client", choices=["claude", "codex"])
    # Help and usage errors come from the full command line, so they read as every other command's do.
    p.error = lambda message: sys.exit(importlib.import_module("agentguard.cli").main(argv))
    args = p.parse_args(argv[1:])
    code = run(args.event, args.config)
    usage.after_hook(started, args.client, TALLY)  # the decision is final: this only counts it, and never raises
    return code
