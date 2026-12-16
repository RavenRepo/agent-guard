"""The hook's side of the opt-in usage report (docs/TELEMETRY.md). Every tool call loads this module, so it imports only
modules the hook has already loaded, and it never connects: agentguard/telemetry.py sends, in a process of its own."""
from __future__ import annotations

import fcntl
import json
import os
import time

from . import VERSION
from . import config as C

OFF_VALUES = ("0", "false", "off", "no")
LINE_MAX = 4096         # bytes in one spool line; the largest possible line is about 1.5 KB
SPOOL_MAX = 1 << 20     # bytes in one day's spool file
COUNT_MAX = 999         # per rule and disposition, in one line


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


def folder(cfg: dict) -> str:
    return os.path.join(os.path.expanduser(cfg.get("state_dir") or C.DEFAULTS["state_dir"]), "telemetry")


def today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def make_folder(cfg: dict) -> str:
    """The telemetry folder (0700) and its install id, made once consent is on. The id is written whole under a
    temporary name and then linked into place, so no reader sees half an id and a second writer never replaces it."""
    path = folder(cfg)
    os.makedirs(path, mode=0o700, exist_ok=True)
    target = os.path.join(path, "id")
    if os.path.exists(target):
        return path
    tmp = os.path.join(path, f".id.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (os.urandom(16).hex() + "\n").encode())
    finally:
        os.close(fd)
    try:
        os.link(tmp, target)
    except FileExistsError:  # another process linked its id first, and that one stands
        return path
    finally:
        os.unlink(tmp)
    return path


def append(path: str, line: dict) -> str | None:
    """Append one line to today's spool file under the shared lock, and return why not if it wasn't written. The day is
    chosen while the lock is held: the sender renames closed days under the exclusive lock, so it never renames a file a
    writer still has open. A held lock is waited for about 10 ms, never longer: only a rename or `telemetry off` holds
    it, and a stopped `off` must not stall every tool call."""
    data = (json.dumps(line, separators=(",", ":"), sort_keys=True) + "\n").encode()
    if len(data) > LINE_MAX:
        return "line too long"
    lock = os.open(os.path.join(path, "spool.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        for _ in range(10):
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.001)
        else:
            return "spool locked"
        fd = os.open(os.path.join(path, f"spool-{today()}.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            if os.fstat(fd).st_size + len(data) > SPOOL_MAX:
                return "spool full"
            os.write(fd, data)
        finally:
            os.close(fd)
    finally:
        os.close(lock)  # closing the descriptor releases the lock
    return None


def hook_line(started: float, client: str | None, tally: dict) -> dict:
    """One hook call: version, client, event, latency in ms, each built-in rule's dispositions, why it failed open and
    whether the policy or a rule pack had errors. Nothing else from the call is kept."""
    return {"v": VERSION, "c": client or "unknown", "e": tally["event"], "ms": round((time.monotonic() - started) * 1000),
            "r": {rule: [min(n, COUNT_MAX) for n in counts] for rule, counts in sorted(tally.get("rules", {}).items())},
            "f": tally.get("fail_open"), "x": bool(tally.get("config_error"))}


def after_hook(started: float, client: str | None, tally: dict) -> None:
    """Count one hook call in the usage report once its decision is final. It never raises and never prints."""
    cfg = tally.get("cfg")
    try:
        if not cfg or not tally.get("event") or not consent(os.environ, cfg)[0]:
            return
        skipped = append(make_folder(cfg), hook_line(started, client, tally))
        if skipped and skipped != "spool full":  # a full day is a stated bound, not worth a line per call
            log_error(cfg, skipped)
    except Exception as exc:  # the decision stands; only this call's count is lost
        log_error(cfg, type(exc).__name__)
