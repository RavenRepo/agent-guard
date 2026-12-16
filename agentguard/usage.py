"""The hook's side of the opt-in usage report (docs/TELEMETRY.md). Every tool call loads this module, so it imports only
modules the hook has already loaded, and it never connects: agentguard/telemetry.py sends, in a process of its own."""
from __future__ import annotations

import os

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
