"""`agent-guard hook`, without the rest of the command line (see entry.py)."""
from __future__ import annotations

import argparse

from .hook import run


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agent-guard hook", description="harness hook: reads the event on stdin")
    p.add_argument("event", choices=["pre", "stop"])
    p.add_argument("--config", help="the policy file (registrations pin it; it overrides every other source)")
    args = p.parse_args((argv or ["hook"])[1:])
    return run(args.event, args.config)
