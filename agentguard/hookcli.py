"""`agent-guard hook`, without the rest of the command line (see entry.py)."""
from __future__ import annotations

import argparse
import importlib
import sys

from .hook import run


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    p = argparse.ArgumentParser(prog="agent-guard hook", add_help=False)
    p.add_argument("event", choices=["pre", "stop"])
    p.add_argument("--config")
    # Help and usage errors come from the full command line, so they read as every other command's do.
    p.error = lambda message: sys.exit(importlib.import_module("agentguard.cli").main(argv))
    args = p.parse_args(argv[1:])
    return run(args.event, args.config)
