"""The opt-in usage report's sender (docs/TELEMETRY.md). It runs only as its own process, started by the hook once a
day or by `agent-guard telemetry send`; the hook never imports it."""
from __future__ import annotations

import collections
import contextlib
import datetime as _dt
import errno
import fcntl
import http.client
import json
import math
import os
import re
import select
import shutil
import signal
import stat
import sys
import time
import urllib.error
import urllib.request

from . import VERSION, usage
from . import config as C
from . import rules as R

# The one address reports go to. Nothing in the environment changes it: no override, no proxy, no redirect.
ENDPOINT = "https://canontel.technobic.com/v1/report"
CONTACT = "privacy@technobic.com"  # where to ask for a report's deletion; docs/TELEMETRY.md gives the same address
TIMEOUT = 10            # seconds for the connection and the response
SEND_LIMIT = 20         # seconds for a whole send (SIGALRM)
OFF_WAIT = 25           # seconds `telemetry off` waits for a send that started earlier: the send's limit and a margin
PROC = "/proc"
FIELD_PAGE = f"https://github.com/RavenRepo/agent-guard/blob/v{VERSION}/docs/TELEMETRY.md"
# Set on the commands an agent runs: by Claude Code (CLAUDECODE, CLAUDE_CODE_CHILD_SESSION, CLAUDE_CODE_ENTRYPOINT) and by
# Codex (the rest). docs/TELEMETRY.md says why each. An agent can unset them: `on` refusing is defence in depth.
AGENT_SESSION = ("CLAUDECODE", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_ENTRYPOINT", "CODEX_THREAD_ID", "CODEX_SESSION_ID",
                 "CODEX_TOOL_CALL_ID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED")
# The installer asks the same question (install/installer.py; a test keeps the two equal).
QUESTION = f"""agent-guard can send its maintainer one usage report a day. It is pseudonymous:
it is tied to a random install id (shown by `agent-guard telemetry status`),
and it holds counts only: how often the hooks ran and how fast, which built-in
rules fired, which built-in rules your policy turns off or excepts, failures,
and the agent-guard, Python and OS versions. Never code, paths, host names,
session ids or anything an agent wrote. Reports are kept 13 months.
Every field: {FIELD_PAGE}
Turn it off any time: agent-guard telemetry off, or DO_NOT_TRACK=1.
Send the daily usage report? Type y for yes; anything else, or no answer in 60 seconds, means no. [y/N] """
SCHEMA = 1
# Every field the report holds, as docs/TELEMETRY.md lists them. A new field needs a row there and the maintainer's
# approval (CONTRIBUTING.md).
FIELDS = ("schema", "install_id", "os", "python", "policy.disabled", "policy.exceptions", "days[].day", "days[].version",
          "days[].calls", "days[].latency_ms", "days[].rules", "days[].fail_open", "days[].config_errors", "days[].features")
CLIENTS = ("claude", "codex", "unknown")
EVENTS = ("pre", "stop", "subagent_stop")
FAIL_OPEN = ("bad_event", "subagent_not_judged", "stop_deadline", "OSError", "KeyError", "ValueError", "TypeError", "RecursionError",
             "other")
FEATURES = ("scan", "prove", "build")
COUNT_MAX, FEATURE_MAX, LATENCY_MAX = 99999, 999, 9995
DAYS_MAX = 7            # days kept and sent; older closed days are deleted unsent
BODY_MAX = 32 * 1024    # bytes; the endpoint refuses more too
SPOOL_RE = re.compile(r"spool-([0-9]{4}-[0-9]{2}-[0-9]{2})\.jsonl")  # ASCII digits: a file name's day is sent
TAKEN_RE = re.compile(r"spool-([0-9]{4}-[0-9]{2}-[0-9]{2})\.jsonl\.[0-9]+\.taken")
# The report server's answers to a report it can't take. Sent again it would be refused again, so its days are deleted;
# any other failure (429, 5xx, no connection, no answer) keeps them for the next day's send.
MALFORMED = ("HTTP 400", "HTTP 411", "HTTP 413", "HTTP 415")
VERSION_RE = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}")  # the report server's limit; anything else is "other"


def builtin_ids() -> set[str]:
    """The rules that ship with agent-guard: the built-in rules and the core pack. Only these ids are ever sent."""
    return {*R.BUILTIN, *(r.id for r in R.load_packs(())[0] if r.pack == R.CORE_PACK)}


def listing(path: str) -> list[str]:
    """The names in the telemetry folder, opened as usage.open_folder opens it."""
    dfd = usage.open_folder(path)
    try:
        return os.listdir(dfd)
    finally:
        os.close(dfd)


def remove(path: str) -> None:
    """Delete one entry of the telemetry folder, relative to the folder opened safely: a link is removed, not followed,
    and a folder planted there goes with what it holds (usage.clear)."""
    dfd = usage.open_folder(os.path.dirname(path))
    try:
        usage.clear(dfd, os.path.basename(path))
    finally:
        os.close(dfd)


def remove_folder(path: str) -> None:
    """Delete the telemetry folder: a link or a file standing in its place is removed, never followed."""
    if os.path.islink(path) or not os.path.isdir(path):
        os.unlink(path)
    else:
        shutil.rmtree(path)


def rotate(path: str) -> None:
    """Rename every closed day's spool file to <name>.<pid>.taken under the exclusive lock. Writers choose the day and
    finish their write under the shared lock, so once this lock is held no writer has a renamed file open, and every
    later write goes to today's file. The pid keeps a second file for one day apart if the clock steps back."""
    dfd = usage.open_folder(path)
    try:
        lock = usage.open_lock(dfd, "spool.lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            day = usage.today()
            for name in sorted(os.listdir(dfd)):
                m = SPOOL_RE.fullmatch(name)
                if m and m.group(1) < day:
                    with contextlib.suppress(OSError):  # something planted at the new name: the day waits for the next send
                        os.rename(name, f"{name}.{os.getpid()}.taken", src_dir_fd=dfd, dst_dir_fd=dfd)
        finally:
            os.close(lock)
    finally:
        os.close(dfd)


def oldest_day() -> str:
    return (_dt.datetime.now(_dt.timezone.utc).date() - _dt.timedelta(days=DAYS_MAX)).isoformat()


def closed_files(path: str, taken_only: bool) -> tuple[list[str], list[str]]:
    """The files a report is built from, sorted, and those too old to send. With taken_only false (a dry run), closed
    days that haven't been renamed yet count too, as the next send would rename them."""
    today, oldest, keep, old = usage.today(), oldest_day(), [], []
    for name in sorted(listing(path)):
        m = TAKEN_RE.fullmatch(name) or (None if taken_only else SPOOL_RE.fullmatch(name))
        if m and m.group(1) < today:
            (keep if m.group(1) >= oldest and _is_date(m.group(1)) else old).append(os.path.join(path, name))
    return keep, old


def _is_date(text: str) -> bool:
    try:
        _dt.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _counts(value, size: int) -> list[int] | None:
    ok = isinstance(value, list) and len(value) == size and all(type(n) is int and n >= 0 for n in value)
    return value if ok else None


def _add(counter: dict, key, n: int, cap: int) -> None:
    counter[key] = min(counter.get(key, 0) + n, cap)


def _round5(ms: float) -> int:
    return min(5 * round(ms / 5), LATENCY_MAX)


def day_of(path: str) -> str:
    return (TAKEN_RE.fullmatch(os.path.basename(path)) or SPOOL_RE.fullmatch(os.path.basename(path))).group(1)


def open_read(path: str) -> int:
    """A file of the telemetry folder, opened for reading as usage.open_entry opens it."""
    dfd = usage.open_folder(os.path.dirname(path))
    try:
        return usage.open_entry(dfd, os.path.basename(path), os.O_RDONLY)
    finally:
        os.close(dfd)


def parse(raw: bytes) -> dict | None:
    """A spool line, if it is a well-formed hook or feature line; else None, and it is skipped."""
    try:
        line = json.loads(raw) if len(raw) <= usage.LINE_MAX else None
    except (ValueError, RecursionError):  # not JSON, or nested past the parser's limit
        return None
    feature = isinstance(line, dict) and line.get("feat") in FEATURES and len(line) == 2
    rules = line.get("r") if isinstance(line, dict) else None
    call = (isinstance(rules, dict) and line.get("c") in CLIENTS and line.get("e") in EVENTS
            and type(line.get("ms")) is int and line["ms"] >= 0 and all(_counts(v, 5) for v in rules.values())
            and "f" in line and (line["f"] is None or line["f"] in FAIL_OPEN) and type(line.get("x")) is bool)
    return line if (feature or call) and isinstance(line.get("v"), str) else None


def version_of(line: dict) -> str:
    return line["v"] if VERSION_RE.fullmatch(line["v"]) else "other"


def aggregate(files: list[str], builtin: set[str]) -> tuple[list[dict], int]:
    """The oldest DAYS_MAX entries of one per (day, version), and the number of bad lines skipped. Only closed keys and
    capped values pass: a line that isn't a well-formed hook or feature line is skipped, an unknown rule id is dropped,
    and a file that isn't safe to read (usage.open_entry) counts as one bad line. The same files always give the same
    entries. The lines of the entries past DAYS_MAX stay for the next report (see settle)."""
    days: dict = {}
    latencies: dict = collections.defaultdict(lambda: collections.defaultdict(list))
    bad = 0
    for path in files:
        day = day_of(path)
        try:
            fd = open_read(path)
        except OSError:
            bad += 1
            continue
        with os.fdopen(fd, "rb") as fh:
            for raw in fh:
                line = parse(raw)
                if line is None:
                    bad += 1
                    continue
                feature, version = line.get("feat") in FEATURES and len(line) == 2, version_of(line)  # as parse decides
                entry = days.setdefault((day, version), {"day": day, "version": version, "calls": {}, "latency_ms": {},
                                                         "rules": {}, "fail_open": {}, "config_errors": 0, "features": {}})
                if feature:
                    _add(entry["features"], line["feat"], 1, FEATURE_MAX)
                    continue
                _add(entry["calls"].setdefault(line["c"], {}), line["e"], 1, COUNT_MAX)
                latencies[(day, version)][line["e"]].append(min(line["ms"], LATENCY_MAX))
                for rule, counts in line["r"].items():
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
    return [days[k] for k in sorted(days)][:DAYS_MAX], bad


def settle(files: list[str], sent: list[dict]) -> None:
    """Delete what a report carried: from each file the lines of the (day, version) entries it held, and the bad lines,
    which were counted as skipped. A file left empty is deleted, and one that isn't safe to read too (aggregate skipped
    it). The lines of an entry the report had no room for stay for the next send. A file that can't be settled stays as
    it is, and the files after it are settled all the same."""
    carried = {(d["day"], d["version"]) for d in sent}
    for path in files:
        with contextlib.suppress(OSError):
            settle_file(path, carried)


def settle_file(path: str, carried: set) -> None:
    day, total, keep = day_of(path), 0, []
    try:
        with os.fdopen(open_read(path), "rb") as fh:
            for raw in fh:
                total += 1
                line = parse(raw)
                if line is not None and (day, version_of(line)) not in carried:
                    keep.append(raw)
    except OSError:
        keep = []
    if not keep:
        remove(path)
    elif len(keep) < total:
        dfd = usage.open_folder(os.path.dirname(path))
        try:
            tmp = f".settle.{os.getpid()}.tmp"
            with os.fdopen(usage.create(dfd, tmp), "wb") as fh:
                fh.writelines(keep)
            os.replace(tmp, os.path.basename(path), src_dir_fd=dfd, dst_dir_fd=dfd)
        finally:
            os.close(dfd)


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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # a 3xx then fails like any other error: reports go to one fixed address only


def post(body: bytes) -> str | None:
    """POST the report to ENDPOINT, and return what went wrong, if anything. No proxy from the environment, no
    redirect, default TLS verification."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    request = urllib.request.Request(ENDPOINT, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": f"agent-guard/{VERSION}"})
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            return None if 200 <= response.status < 300 else f"HTTP {response.status}"
    except urllib.error.HTTPError as e:  # 3xx, 4xx and 5xx: _send keeps the files, except for MALFORMED
        e.close()
        return f"HTTP {e.code}"
    except (OSError, ValueError, http.client.HTTPException) as e:  # no connection, a timeout, TLS, a garbled answer
        return f"{type(e).__name__}: {getattr(e, 'reason', e)}"[:200]


def read_entry(path: str, name: str, size: int = 1 << 16) -> bytes | None:
    """The start of a file of the telemetry folder, or None if it is missing or isn't safe to read (usage.open_entry)."""
    try:
        dfd = usage.open_folder(path)
        try:
            fd = usage.open_entry(dfd, name, os.O_RDONLY)
        finally:
            os.close(dfd)
    except OSError:
        return None
    try:
        return os.read(fd, size)
    except OSError:
        return None
    finally:
        os.close(fd)


def read_state(path: str) -> dict:
    try:
        state = json.loads(read_entry(path, "state.json") or b"{}")
    except ValueError:  # missing, unsafe or corrupt: start again
        return {}
    return state if isinstance(state, dict) else {}


def write_state(path: str, **changes) -> None:
    """Replace state.json whole, through a temporary file created exclusively (usage.create)."""
    state = {**read_state(path), **changes}
    tmp = f".state.{os.getpid()}.tmp"
    dfd = usage.open_folder(path)
    try:
        with os.fdopen(usage.create(dfd, tmp), "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        try:
            os.replace(tmp, "state.json", src_dir_fd=dfd, dst_dir_fd=dfd)
        except IsADirectoryError:  # a folder planted at its name: removed first, never followed, as usage.create does
            usage.clear(dfd, "state.json")
            os.replace(tmp, "state.json", src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)


def read_id(path: str) -> str | None:
    """The install id, or None if there is none, or it isn't a regular file this user alone can write, or it doesn't
    hold 32 lowercase hexadecimal characters: a link to another file, a host's id say, is never read."""
    value = (read_entry(path, "id", 64) or b"").decode("ascii", "replace").strip()
    return value if re.fullmatch(r"[0-9a-f]{32}", value) else None


def send() -> tuple[int, str]:
    """Send the closed days now: the exit code and a line for the user. Consent is checked from a fresh policy load
    after taking send.lock and again just before connecting, so a `telemetry off` that ran meanwhile wins. On a 2xx
    what the report held is deleted (settle), and on one of the MALFORMED answers too; on anything else it stays, and the
    next day's send carries it again (up to seven days), which the endpoint treats as the same report."""
    cfg = C.load()
    on, why = usage.consent(os.environ, cfg)
    if not on:
        return 0, f"telemetry is off ({why}): nothing was sent"
    path = usage.folder(cfg)
    try:
        dfd = usage.open_folder(path)
    except FileNotFoundError:  # no folder: no hook has counted anything yet
        return 0, "nothing to send"
    except OSError as e:  # a link, or a folder not this user's alone
        return 1, f"not sent: {path} can't be used ({e})"
    try:
        lock = usage.open_lock(dfd, "send.lock")
    except OSError as e:
        return 1, f"not sent: {path}/send.lock can't be used ({e})"
    finally:
        os.close(dfd)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0, "another send is running"
        os.ftruncate(lock, 0)
        os.write(lock, f"{os.getpid()}\n".encode())  # for `telemetry off`, which names the send it waits for
        cfg = C.load()
        if not usage.consent(os.environ, cfg)[0]:  # check 1
            return 0, "telemetry is off: nothing was sent"
        signal.alarm(SEND_LIMIT)
        try:
            return _send(path, cfg)
        finally:
            signal.alarm(0)
    finally:
        os.close(lock)


def _send(path: str, cfg: dict) -> tuple[int, str]:
    try:
        rotate(path)
    except OSError as e:
        return 1, f"not sent: {path}/spool.lock can't be used ({e})"
    files, old = closed_files(path, taken_only=True)
    today = usage.today()
    for name in listing(path):
        if name.startswith("claim-") and name[len("claim-"):] < today:
            old.append(os.path.join(path, name))
    for stale in old:
        with contextlib.suppress(OSError):  # it is tried again at the next send
            remove(stale)
    if not files:
        return 0, "nothing to send"
    usage.make_folder(cfg)
    install_id = read_id(path)
    report, body, bad = build(cfg, install_id, files)
    skipped = f"{bad} bad spool line(s) skipped" if bad else None
    if not report["days"]:  # only bad lines, or files it can't read: they are settled, and no empty report is posted
        settle(files, [])
        return 0, "nothing to send"
    error = (f"the report is {len(body)} bytes, over {BODY_MAX}" if len(body) > BODY_MAX
             else None if install_id else "the install id is missing, not this user's own file, or not 32 hex characters")
    if not error:
        if not usage.consent(os.environ, C.load())[0]:  # check 2, just before connecting
            return 0, "telemetry is off: nothing was sent"
        error = post(body)
    if error in MALFORMED:
        settle(files, report["days"])
        error = f"{error}: the report server called the report malformed; its {len(report['days'])} day(s) were deleted"
        write_state(path, last_error="; ".join(filter(None, [error, skipped]))[:200])
        return 1, f"not sent: {error}"
    if error:
        write_state(path, last_error="; ".join(filter(None, [error, skipped]))[:200])
        return 1, f"not sent: {error}; the days stay queued for the next send"
    settle(files, report["days"])
    write_state(path, last_sent=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"), last_error=skipped)
    return 0, f"sent {len(report['days'])} day(s) to {ENDPOINT}"


def dry_run() -> int:
    """Print the exact report the next send would post, built from the closed days and the policy as they are now.
    It renames nothing, writes nothing and opens no socket."""
    cfg = C.load()
    on, why = usage.consent(os.environ, cfg)
    if not on:
        print(f"telemetry is off ({why}): nothing is sent. With it on, the next send would post this:", file=sys.stderr)
    path = usage.folder(cfg)
    try:
        files = closed_files(path, taken_only=False)[0]
    except OSError:  # no folder, or one that can't be used
        files = []
    report, _, bad = build(cfg, read_id(path), files)
    print(json.dumps(report, indent=2, sort_keys=True))
    print(f"to {ENDPOINT}" + (f"; {bad} bad spool line(s) would be skipped" if bad else ""), file=sys.stderr)
    return 0


def read_policy(path: str) -> dict | None:
    """The policy file as written, or None if there is none. Raises OSError or ValueError if it can't be used."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return None
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    return data


def write_policy(path: str, data: dict) -> None:
    """Replace the policy atomically, keeping its file mode."""
    folder = os.path.dirname(path) or "."
    os.makedirs(folder, exist_ok=True)
    mode = os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o644
    tmp = os.path.join(folder, f".{os.path.basename(path)}.telemetry-{os.getpid()}.tmp")
    if os.path.lexists(tmp):  # a stale temporary file or a planted link: removed, never followed
        os.unlink(tmp)
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2) + "\n")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def status() -> int:
    cfg = C.load()
    on, why = usage.consent(os.environ, cfg)
    try:
        raw = read_policy(cfg["_path"])
        setting = "no policy file" if raw is None else json.dumps(raw["telemetry"]) if "telemetry" in raw else "not set"
    except (OSError, ValueError) as e:
        setting = f"can't be read: {e}"
    path = usage.folder(cfg)
    try:
        kind = os.lstat(path).st_mode
    except OSError:
        kind = None
    made = kind is not None and stat.S_ISDIR(kind)
    state = read_state(path) if made else {}
    print(f"telemetry: {'on' if on else 'off'} ({why})")
    print(f"policy: {cfg['_path']} (telemetry: {setting})")
    print(f"install id: {read_id(path) or 'none yet'}")
    print(f"folder: {path}" + ("" if made else " (not created)" if kind is None else
                               " (not a folder: it isn't used; `agent-guard telemetry off` deletes it)"))
    if not on and made:
        print("  the folder is left from when telemetry was on; `agent-guard telemetry off` deletes it")
    print(f"last sent: {state.get('last_sent') or 'never'}")
    print(f"last error: {state.get('last_error') or 'none'}")
    print(f"report address: {ENDPOINT}")
    print(f"fields: {FIELD_PAGE}")
    return 0


def ask(timeout: float = 60) -> bool:
    """Show the question; only y or yes, in any case, is a yes. Ctrl-C reaches the caller as KeyboardInterrupt."""
    sys.stdout.write(QUESTION)
    sys.stdout.flush()
    if select.select([sys.stdin], [], [], timeout)[0]:
        return sys.stdin.readline().strip().lower() in ("y", "yes")
    print()
    return False


def agent_session(env) -> str | None:
    """The first AGENT_SESSION variable env sets, if any: a sign this runs inside an agent's session."""
    return next((name for name in AGENT_SESSION if env.get(name)), None)


def turn_on() -> int:
    agent = agent_session(os.environ)
    if agent:
        print(f"agent-guard telemetry on: {agent} is set, so this runs inside an agent session, and only you can opt in: "
              "run it from your own terminal, outside the agent", file=sys.stderr)
        return 1
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("agent-guard telemetry on: it asks first, and needs a terminal to ask; an operator can set "
              '"telemetry": true in the policy instead', file=sys.stderr)
        return 1
    cfg = C.load()
    path = cfg["_path"]
    try:
        raw = read_policy(path)
    except (OSError, ValueError) as e:
        print(f"agent-guard telemetry on: can't read the policy {path}: {e}", file=sys.stderr)
        return 1
    folder = os.path.dirname(path) or "."
    if os.path.isdir(folder) and not os.access(folder, os.W_OK):
        print(f"agent-guard telemetry on: you can't change {path}; run it with sudo", file=sys.stderr)
        return 1
    try:
        yes = ask()
    except KeyboardInterrupt:
        yes = False
        print()
    if not yes:
        print("telemetry: no; nothing changed")
        return 0
    was_on = (raw or {}).get("telemetry") is True
    try:
        write_policy(path, {**(raw or {}), "telemetry": True})
    except OSError as e:
        print(f"agent-guard telemetry on: can't write {path}: {e}; run it with sudo", file=sys.stderr)
        return 1
    print(f"telemetry: yes; {path} says true")
    if os.geteuid() != 0:
        folder = usage.folder(cfg)
        if not was_on:  # a folder left by a hook that was running when telemetry was turned off: start empty
            with contextlib.suppress(OSError):
                remove_folder(folder)
        try:
            usage.make_folder(cfg)
            install_id = read_id(folder)
            print(f"install id: {install_id}" if install_id else f"note: {folder}/id can't be read safely, so nothing is "
                  "sent: delete it, and the next send makes a new one")
        except OSError as e:
            print(f"note: {folder} can't be used ({e}); `agent-guard telemetry off` deletes it")
    on, why = usage.consent(os.environ, C.load())
    if not on:
        print(f"note: it stays off here while {why}")
    return 0


def senders() -> list[int]:
    """Running senders, found by their command line: any that ends with `telemetry send [--background]`."""
    found = []
    for name in os.listdir(PROC):
        if not name.isdigit() or int(name) == os.getpid():
            continue
        try:
            with open(os.path.join(PROC, name, "cmdline"), "rb") as fh:
                argv = [a for a in fh.read().split(b"\0") if a]
        except OSError:  # it ended while we looked, or isn't ours to read
            continue
        if argv[-2:] == [b"telemetry", b"send"] or argv[-3:] == [b"telemetry", b"send", b"--background"]:
            found.append(int(name))
    return sorted(found)


def turn_off() -> int:
    """Exit 0 means no telemetry byte will leave for this policy; exit 1 means telemetry is off but that couldn't be
    confirmed or the folder stays, or the policy couldn't be changed. It never contacts the server."""
    cfg = C.load()
    path = cfg["_path"]
    try:
        raw = read_policy(path)
    except (OSError, ValueError):  # the hooks can't use it either: for them telemetry is off
        raw = None
    if raw is not None and raw.get("telemetry") is not False:
        try:
            write_policy(path, {**raw, "telemetry": False})
        except OSError as e:
            if raw.get("telemetry") is True:
                print(f"agent-guard telemetry off: telemetry stays on: you can't change {path} ({e.strerror}). Run "
                      "`sudo agent-guard telemetry off`, or set DO_NOT_TRACK=1 for your own sessions.", file=sys.stderr)
                return 1
    folder = usage.folder(cfg)
    deadline = time.monotonic() + OFF_WAIT
    if os.geteuid() == 0:  # root opens no user folder: it waits for running senders to end
        while True:
            pids = senders()
            if not pids:
                print(f"telemetry is off. Each agent user's telemetry folder ({folder} for this policy) stays: "
                      "`agent-guard telemetry off`, run as that user, deletes it.")
                return 0
            if time.monotonic() >= deadline:
                print(f"telemetry is off, but a send that started earlier hasn't ended (process {', '.join(map(str, pids))}); "
                      "one report may still leave. Run `agent-guard telemetry off` again to confirm.", file=sys.stderr)
                return 1
            time.sleep(0.5)
    try:
        dfd = usage.open_folder(folder)
    except FileNotFoundError:
        print("telemetry is off; there is no telemetry folder to delete")
        return 0
    except OSError:  # a link, or a folder not this user's alone: no hook or sender uses it, so nothing to wait for
        return remove_unused(folder)
    install_id = read_id(folder)
    if install_id:
        print(f"install id: {install_id}. To have its reports deleted, send it to {CONTACT}, as docs/TELEMETRY.md "
              "describes; keep it now, it can't be recovered after this.")
    elif usage.has(dfd, "id"):
        os.close(dfd)
        print(f"telemetry is off, but {folder}/id can't be read safely (a link, a file others can write, or not 32 "
              "hexadecimal characters), so the folder stays: if you may want your reports deleted, copy the install id "
              f"from it first. Then delete {folder}/id and run `agent-guard telemetry off` again.", file=sys.stderr)
        return 1
    try:
        lock = usage.open_lock(dfd, "send.lock")
    except OSError:  # no sender can open it either: nothing to wait for
        os.close(dfd)
        return remove_unused(folder)
    try:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    holder = os.pread(lock, 32, 0).decode(errors="replace").strip() or "unknown"
                    print(f"telemetry is off, but a send that started earlier hasn't ended (process {holder} holds the "
                          "lock); one report may still leave. Run `agent-guard telemetry off` again to confirm.", file=sys.stderr)
                    return 1
                time.sleep(0.1)
        try:
            spool = usage.open_lock(dfd, "spool.lock")
        except OSError:  # no hook can open it either: nothing to wait for
            return remove_unused(folder)
        try:
            while True:  # a hook holds it only for one append; a stopped one must not hang off
                try:
                    fcntl.flock(spool, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        print(f"telemetry is off and no send is running, but a hook holds {folder}/spool.lock, so the "
                              "folder stays. Run `agent-guard telemetry off` again to delete it.", file=sys.stderr)
                        return 1
                    time.sleep(0.1)
            for attempt in (1, 2):  # a hook that loaded the policy before off may add a file while it is deleted
                try:
                    if not os.path.samestat(os.fstat(dfd), os.lstat(folder)):
                        print(f"telemetry is off and no send is running, but {folder} was replaced while off ran, so it "
                              "stays. Run `agent-guard telemetry off` again to delete it.", file=sys.stderr)
                        return 1
                    shutil.rmtree(folder)
                    break
                except OSError as e:
                    if attempt == 2 or e.errno != errno.ENOTEMPTY:
                        print(f"telemetry is off and no send is running, but {folder} couldn't be deleted ({e.strerror}). "
                              "Run `agent-guard telemetry off` again to delete it.", file=sys.stderr)
                        return 1
        finally:
            os.close(spool)
    finally:
        os.close(lock)
        os.close(dfd)
    print(f"telemetry is off; deleted {folder}")
    return 0


def remove_unused(folder: str) -> int:
    """`telemetry off`'s end for a folder no hook or sender can use: delete it as it stands (remove_folder)."""
    try:
        remove_folder(folder)
    except OSError as e:
        print(f"telemetry is off, but {folder} couldn't be deleted ({e.strerror}). Run `agent-guard telemetry off` again "
              "to delete it.", file=sys.stderr)
        return 1
    print(f"telemetry is off; deleted {folder}")
    return 0


def main(args) -> int:
    """`agent-guard telemetry status|on|off|send`"""
    if args.action == "send" and args.dry_run:
        return dry_run()
    if args.action == "send" and args.background:
        if os.getsid(0) != os.getpid():
            os.setsid()  # spawned by a Python that couldn't start it in a session of its own
        send()
        return 0
    if args.action == "send":
        code, message = send()
        print(message)
        return code
    return {"status": status, "on": turn_on, "off": turn_off}[args.action]()
