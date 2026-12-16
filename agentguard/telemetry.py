"""The opt-in usage report's sender (docs/TELEMETRY.md). It runs only as its own process, started by the hook once a
day or by `agent-guard telemetry send`; the hook never imports it."""
from __future__ import annotations

import collections
import datetime as _dt
import fcntl
import json
import math
import os
import re
import sys

from . import usage
from . import rules as R

SCHEMA = 1
# Every field the report holds, as docs/TELEMETRY.md lists them. A new field needs a row there and the maintainer's
# approval (CONTRIBUTING.md).
FIELDS = ("schema", "install_id", "os", "python", "policy.disabled", "policy.exceptions", "days[].day", "days[].version",
          "days[].calls", "days[].latency_ms", "days[].rules", "days[].fail_open", "days[].config_errors", "days[].features")
CLIENTS = ("claude", "codex", "unknown")
EVENTS = ("pre", "stop", "subagent_stop")
FAIL_OPEN = ("bad_event", "subagent_not_judged", "OSError", "KeyError", "ValueError", "TypeError", "RecursionError", "other")
FEATURES = ("scan", "prove", "build")
COUNT_MAX, FEATURE_MAX, LATENCY_MAX = 99999, 999, 9995
DAYS_MAX = 7            # days kept and sent; older closed days are deleted unsent
BODY_MAX = 32 * 1024    # bytes; the endpoint refuses more too
SPOOL_RE = re.compile(r"spool-(\d{4}-\d{2}-\d{2})\.jsonl")
TAKEN_RE = re.compile(r"spool-(\d{4}-\d{2}-\d{2})\.jsonl\.\d+\.taken")
VERSION_RE = re.compile(r"\d+\.\d+\.\d+")


def builtin_ids() -> set[str]:
    """The rules that ship with agent-guard: the built-in rules and the core pack. Only these ids are ever sent."""
    return {*R.BUILTIN, *(r.id for r in R.load_packs(())[0] if r.pack == R.CORE_PACK)}


def rotate(path: str) -> None:
    """Rename every closed day's spool file to <name>.<pid>.taken under the exclusive lock. Writers choose the day and
    finish their write under the shared lock, so once this lock is held no writer has a renamed file open, and every
    later write goes to today's file. The pid keeps a second file for one day apart if the clock steps back."""
    lock = os.open(os.path.join(path, "spool.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        day = usage.today()
        for name in sorted(os.listdir(path)):
            m = SPOOL_RE.fullmatch(name)
            if m and m.group(1) < day:
                os.rename(os.path.join(path, name), os.path.join(path, f"{name}.{os.getpid()}.taken"))
    finally:
        os.close(lock)


def oldest_day() -> str:
    return (_dt.datetime.now(_dt.timezone.utc).date() - _dt.timedelta(days=DAYS_MAX)).isoformat()


def closed_files(path: str, taken_only: bool) -> tuple[list[str], list[str]]:
    """The files a report is built from, sorted, and those too old to send. With taken_only false (a dry run), closed
    days that haven't been renamed yet count too, as the next send would rename them."""
    today, oldest, keep, old = usage.today(), oldest_day(), [], []
    for name in sorted(os.listdir(path)):
        m = TAKEN_RE.fullmatch(name) or (None if taken_only else SPOOL_RE.fullmatch(name))
        if m and m.group(1) < today:
            (keep if m.group(1) >= oldest else old).append(os.path.join(path, name))
    return keep, old


def _counts(value, size: int) -> list[int] | None:
    ok = isinstance(value, list) and len(value) == size and all(type(n) is int and n >= 0 for n in value)
    return value if ok else None


def _add(counter: dict, key, n: int, cap: int) -> None:
    counter[key] = min(counter.get(key, 0) + n, cap)


def _round5(ms: float) -> int:
    return min(5 * round(ms / 5), LATENCY_MAX)


def aggregate(files: list[str], builtin: set[str]) -> tuple[list[dict], int]:
    """One entry per (day, version), and the number of bad lines skipped. Only closed keys and capped values pass: a
    line that isn't a well-formed hook or feature line is skipped, an unknown rule id is dropped. The same files always
    give the same entries."""
    days: dict = {}
    latencies: dict = collections.defaultdict(lambda: collections.defaultdict(list))
    bad = 0
    for path in files:
        day = (TAKEN_RE.fullmatch(os.path.basename(path)) or SPOOL_RE.fullmatch(os.path.basename(path))).group(1)
        with open(path, "rb") as fh:
            for raw in fh:
                try:
                    line = json.loads(raw) if len(raw) <= usage.LINE_MAX else None
                except ValueError:
                    line = None
                feature = isinstance(line, dict) and line.get("feat") in FEATURES and len(line) == 2
                rules = line.get("r") if isinstance(line, dict) else None
                call = (isinstance(rules, dict) and line.get("c") in CLIENTS and line.get("e") in EVENTS
                        and type(line.get("ms")) is int and line["ms"] >= 0 and all(_counts(v, 5) for v in rules.values())
                        and (line.get("f") is None or line.get("f") in FAIL_OPEN) and type(line.get("x")) is bool)
                if not (feature or call) or not isinstance(line.get("v"), str):
                    bad += 1
                    continue
                version = line["v"] if VERSION_RE.fullmatch(line["v"]) else "other"
                entry = days.setdefault((day, version), {"day": day, "version": version, "calls": {}, "latency_ms": {},
                                                         "rules": {}, "fail_open": {}, "config_errors": 0, "features": {}})
                if feature:
                    _add(entry["features"], line["feat"], 1, FEATURE_MAX)
                    continue
                _add(entry["calls"].setdefault(line["c"], {}), line["e"], 1, COUNT_MAX)
                latencies[(day, version)][line["e"]].append(line["ms"])
                for rule, counts in rules.items():
                    if rule in builtin:
                        total = entry["rules"].setdefault(rule, [0, 0, 0, 0, 0])
                        entry["rules"][rule] = [min(a + b, COUNT_MAX) for a, b in zip(total, counts, strict=True)]
                if line["f"]:
                    _add(entry["fail_open"], line["f"], 1, COUNT_MAX)
                entry["config_errors"] = min(entry["config_errors"] + line["x"], COUNT_MAX)
    for key, by_event in latencies.items():
        for event, values in by_event.items():
            values.sort()
            days[key]["latency_ms"][event] = [_round5(values[math.ceil(q * len(values)) - 1]) for q in (0.5, 0.95)]
    return [days[k] for k in sorted(days)][-DAYS_MAX:], bad


def policy_fields(cfg: dict, builtin: set[str]) -> dict:
    """The built-in rules the policy turns off, and how many unexpired exceptions each has (1, 2 or 3+), as the policy
    is when the report is built: not a history."""
    today = _dt.date.today()  # as the hook judges an entry's until date
    counts = collections.Counter(a["rule"] for a in cfg.get("allow") or []
                                 if (a["rule"] in builtin or a["rule"] == "*") and _dt.date.fromisoformat(a["until"]) >= today)
    return {"disabled": sorted(set(cfg.get("disabled_rules") or []) & builtin),
            "exceptions": {rule: "3+" if n >= 3 else str(n) for rule, n in sorted(counts.items())}}


def platform_fields() -> dict:
    py = sys.version_info[:2]
    return {"os": {"linux": "linux", "darwin": "darwin"}.get(sys.platform, "other"),
            "python": f"{py[0]}.{py[1]}" if (3, 10) <= py <= (3, 14) else "other"}


def build(cfg: dict, install_id: str | None, files: list[str]) -> tuple[dict, bytes, int]:
    """The report, its exact body, and the number of bad lines skipped."""
    builtin = builtin_ids()
    days, bad = aggregate(files, builtin)
    report = {"schema": SCHEMA, "install_id": install_id, **platform_fields(), "policy": policy_fields(cfg, builtin), "days": days}
    return report, json.dumps(report, sort_keys=True, separators=(",", ":")).encode(), bad
