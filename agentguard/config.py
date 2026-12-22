"""Configuration. The system file wins: an agent can't loosen the guard from its environment or home directory.

Resolution order: an explicit --config (only registrations and tests pass one), then /etc/agent-guard/config.json,
then AGENT_GUARD_CONFIG (honoured only when no system file exists, for development), then the user file.
The file is validated on load; an invalid setting falls back to the strict default and is reported."""
from __future__ import annotations

import datetime as _dt
import fnmatch
import json
import os
import re
import stat

HOME = os.path.expanduser("~")
SYSTEM_CONFIG = "/etc/agent-guard/config.json"
USER_CONFIG = os.path.join(HOME, ".config", "agent-guard", "config.json")
ROLES = ("builder",)

DEFAULTS = {
    "mode": "enforce",          # "enforce" refuses; "warn" only logs
    "enforce_paths": [],        # empty: every directory; else only under these prefixes
    "exclude_paths": [],
    "roles": [],                # [{"role": "builder", "paths": [glob, ...]}]: assigned by the operator, by path
    "disabled_rules": [],
    "allow": [],                # [{"rule", "path" (glob), "until" (YYYY-MM-DD), "reason", "approved_by"}], all required
    "guard_paths": [],          # more files agents may not change
    "rule_packs": ["/etc/agent-guard/rules.d"],  # extra rule packs (files or directories); they can only add rules
    "log": "~/.local/state/agent-guard/events.jsonl",
    "state_dir": "~/.local/state/agent-guard",
    "stop_blocks": 2,           # refusals per session or subagent before a claim is let through; a clean stop resets
    "check_wrappers": [],       # programs that run another check, e.g. a lock or queue script: "run-check pnpm test"
    "telemetry": False,         # send the opt-in daily usage report (docs/TELEMETRY.md); the environment can only turn it off
}


def config_path(explicit: str | None = None) -> str:
    if explicit:
        return os.path.expanduser(explicit)
    if os.path.exists(SYSTEM_CONFIG):
        return SYSTEM_CONFIG
    if os.environ.get("AGENT_GUARD_CONFIG"):
        return os.path.expanduser(os.environ["AGENT_GUARD_CONFIG"])
    return USER_CONFIG


def _valid_allow(a) -> str | None:
    if not isinstance(a, dict):
        return "not an object"
    for key in ("rule", "path", "until", "reason", "approved_by"):
        if not isinstance(a.get(key), str) or not a[key].strip():
            return f"missing {key}"
    # fromisoformat alone also reads 20270101 and 2027-W01-1 on Python 3.11+. The messages leave the value out: they
    # are logged, and an invalid until may be free text.
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", a["until"]):
        return "until must be a date written YYYY-MM-DD"
    try:
        _dt.date.fromisoformat(a["until"])
    except ValueError:
        return "until is not a calendar date"
    return None


def _file_name(p: str) -> bool:
    """No NUL and no lone surrogate (\\ud800): no file name holds one, and a path with one fails every call that uses it."""
    try:
        os.fsencode(p)
    except UnicodeError:
        return False
    return "\0" not in p


def validate(cfg: dict) -> list[str]:
    """Fix up an invalid configuration in place, choosing the strict option, and return what was wrong."""
    errors = []
    if cfg.get("mode") not in ("enforce", "warn"):
        errors.append(f"mode {cfg.get('mode')!r} is not enforce or warn; using enforce")
        cfg["mode"] = "enforce"
    for key in ("allow", "roles", "enforce_paths", "exclude_paths", "disabled_rules", "guard_paths", "rule_packs", "check_wrappers"):
        if not isinstance(cfg.get(key), list):
            errors.append(f"{key} must be a list; using the default")
            cfg[key] = list(DEFAULTS[key])
    for key in ("enforce_paths", "exclude_paths", "guard_paths", "rule_packs"):
        errors += [f"{key} entry ignored: not a string" for p in cfg[key] if not isinstance(p, str)]
        cfg[key] = [p for p in cfg[key] if isinstance(p, str)]
    for key in ("enforce_paths", "exclude_paths", "guard_paths"):  # a rule pack's: the pack loader names the error
        errors += [f"{key} entry ignored: not a file name" for p in cfg[key] if not _file_name(p)]
        cfg[key] = [p for p in cfg[key] if _file_name(p)]
    kept = []
    for a in cfg["allow"]:
        why = _valid_allow(a)
        if why:  # name the entry by rule and path only: reason and approved_by are free text
            shown = {k: a.get(k) for k in ("rule", "path")} if isinstance(a, dict) else type(a).__name__
            errors.append(f"allow entry ignored ({why}): {json.dumps(shown)[:160]}")
        else:
            kept.append(a)
    cfg["allow"] = kept
    roles = []
    for r in cfg["roles"]:
        if (isinstance(r, dict) and r.get("role") in ROLES and isinstance(r.get("paths"), list) and r["paths"]
                and all(isinstance(g, str) for g in r["paths"])):
            roles.append(r)
        else:
            errors.append(f"role entry ignored: {json.dumps(r)[:160]}")
    cfg["roles"] = roles
    for key in ("log", "state_dir"):
        # A relative path would follow the agent's working directory.
        value = cfg.get(key)
        if not isinstance(value, str) or "\0" in value or not os.path.isabs(os.path.expanduser(value)):
            errors.append(f"{key} must be an absolute path or start with ~; using the default")
            cfg[key] = DEFAULTS[key]
            continue
        try:
            os.fsencode(value)
        except UnicodeError:  # such as an unpaired surrogate: no file can have that name
            errors.append(f"{key} can't be encoded as a file name; using the default")
            cfg[key] = DEFAULTS[key]
    if type(cfg.get("stop_blocks")) is not int or cfg["stop_blocks"] < 1:  # bool is an int subclass: true is not 1
        errors.append("stop_blocks must be a positive integer; using 2")
        cfg["stop_blocks"] = 2
    if type(cfg.get("telemetry")) is not bool:  # only a real yes turns the report on: "true" or 1 is not consent
        errors.append("telemetry must be true or false; using false")
        cfg["telemetry"] = False
    return errors


REFUSED = "the hooks refuse every tool call until it is fixed"  # a policy that exists but can't be used


def load(explicit: str | None = None) -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    path = config_path(explicit)
    errors, broken = [], ""
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:  # no policy: the defaults
        mode = None
    except OSError as e:  # such as a folder above it that can't be searched: say so, don't pass it off as no policy
        mode, broken = None, f"can't be read ({type(e).__name__})"
        errors.append(f"{path}: {e}; {REFUSED}")
    if mode is not None and stat.S_ISREG(mode):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                cfg.update(data)
            else:
                broken = "isn't a JSON object"
                errors.append(f"{path}: not a JSON object; {REFUSED}")
        except (OSError, ValueError, RecursionError) as e:  # never raise: the hook loads this before it can refuse
            broken = f"can't be read ({type(e).__name__})" if isinstance(e, OSError) else "isn't valid JSON"
            errors.append(f"{path}: {e}; {REFUSED}")
    elif mode is not None:  # a folder, or a pipe that open would wait on
        broken = "isn't a regular file"
        errors.append(f"{path}: not a regular file; {REFUSED}")
    errors += validate(cfg)
    cfg["_path"] = path
    cfg["_errors"] = errors
    if broken:  # a policy that exists but can't be used: the hooks refuse every tool call (the operator's settings are unknown)
        cfg["_broken"] = broken
    return cfg


def role_for(path: str, cfg: dict) -> str | None:
    """The operator assigns roles by path in the config. AGENT_GUARD_ROLE can only tighten (set builder), never loosen."""
    real = os.path.realpath(os.path.expanduser(path)) if path else ""
    for r in cfg.get("roles") or []:
        if any(fnmatch.fnmatch(real, os.path.expanduser(g)) or fnmatch.fnmatch(path, os.path.expanduser(g)) for g in r["paths"]):
            return r["role"]
    if os.environ.get("AGENT_GUARD_ROLE") in ROLES:
        return os.environ["AGENT_GUARD_ROLE"]
    return cfg.get("_role_override")
