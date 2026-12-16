"""The hook's side of the opt-in usage report (docs/TELEMETRY.md). Every tool call loads this module, so it imports only
modules the hook has already loaded, and it never connects: agentguard/telemetry.py sends, in a process of its own."""
from __future__ import annotations

import json
import os
import time

from . import config as C

OFF_VALUES = ("0", "false", "off", "no")


def consent(env, cfg: dict) -> tuple[bool, str]:
    """Whether the usage report is on, and the rule that decided. The first match wins, and the environment can only
    turn it off."""
    if env.get("DO_NOT_TRACK", "") not in ("", "0"):
        return False, "DO_NOT_TRACK is set"
    if env.get("AGENT_GUARD_TELEMETRY", "").strip().lower() in OFF_VALUES:
        return False, "AGENT_GUARD_TELEMETRY turns it off"
    if env.get("CI", "").strip().lower() not in ("", "0", "false"):
        return False, "CI is set"
    if os.geteuid() == 0:
        return False, "running as root"
    if cfg.get("telemetry") is True:
        return True, f"the policy says true ({cfg.get('_path')})"
    return False, f"the policy doesn't say true ({cfg.get('_path')})"


def log_error(cfg: dict | None, error: str) -> None:
    """Append a telemetry-error line to the event log. Unlike the hook's own writer it never falls back to stderr, which
    the client shows the agent: the usage report must not change what a hook call prints."""
    path = os.path.expanduser((cfg or {}).get("log") or C.DEFAULTS["log"])
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()), "kind": "telemetry-error", "error": error}
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    except (OSError, ValueError):
        return  # neither the report nor the event log can be written: nothing records this failure (a stated limit)


def after_hook(started: float, client: str | None, tally: dict) -> None:
    """Count one hook call in the usage report once its decision is final. It never raises and never prints."""
    cfg = tally.get("cfg")
    try:
        if not cfg or not consent(os.environ, cfg)[0]:
            return
    except Exception as exc:  # the decision stands; only this call's count is lost
        log_error(cfg, type(exc).__name__)
