"""Harness hooks. PreToolUse refuses an edit or command before it runs; Stop refuses an unbacked "done".
A refusal exits 2 with the reason on stderr, which Claude Code and Codex both feed back to the agent.
An internal error, or an event that can't be read, is logged; in enforce mode PreToolUse then refuses the call, which it
didn't check, while warn mode and Stop let it through (refusing a stop could loop). A tool call PreToolUse can't finish
checking in time (files.HOOK_SECONDS) is refused, as the harness would let it through at its timeout; a stop Stop can't
finish judging in that time is logged and let through."""
from __future__ import annotations

import contextlib
import datetime as _dt
import fnmatch
import hashlib
import json
import os
import shlex
import sys

from . import config as C
from . import files as F
from . import rules as R
from .claims import JS_CALL_RE, claim_findings, js_string_at, last_assistant_text, transcript_events
from .shell import configure as configure_shell, opt_in_findings, patch_findings, shell_code, shell_findings

SHOWN = 50  # the findings a decision logs and names, so the work after the checks stays small; the rest are counted
MESSAGE_SIZE = 16384  # a refusal's message stops naming findings past about this many characters
INPUT_SIZE = 1 << 20  # a tool call's input past this many characters is refused unread: no model writes that much, and
# one regex search over it can run seconds past the timer
TOO_LARGE = " This command is too large to check in time: split it into smaller commands."
UNCHECKED = ("agent-guard hit an internal error and did not check this command; the error is logged. If this repeats, "
             "report it, or switch to warn mode.")
SHELL_TOOLS = {"Bash", "shell", "exec_command", "local_shell", "unified_exec", "container.exec"}
FILE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
# What the last hook call did, for the opt-in usage report (usage.after_hook reads it once the decision is final):
# the event, each built-in rule's hits as [refused, would_refuse, logged, excepted, unresolved], why it couldn't check
# the call, whether the policy or a rule pack had errors, and the loaded policy. Custom rule ids are never counted.
TALLY: dict = {}
FAIL_OPEN = (("RecursionError", RecursionError), ("OSError", OSError), ("KeyError", KeyError), ("ValueError", ValueError),
             ("TypeError", TypeError))


# Rules that hold in every folder, whatever enforce_paths and exclude_paths say: the guard's own files, state and log
# sit outside most workspaces, and the user's consent to the usage report isn't a repository's.
EVERYWHERE = ("guard-tamper", "telemetry-opt-in")
# The rule a warn policy still enforces: an agent opting the user in, by a command or by writing the policy, can't be
# logged and let through.
UNDER_WARN = "telemetry-opt-in"
# Rules no policy entry exempts: neither disabled_rules nor an allow entry, "*" included. The guards' own files and the
# user's consent aren't the policy's to give away.
LOCKED = ("guard-tamper", "telemetry-opt-in")


def collect_strings(obj, key=None, out=None):
    out = [] if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            collect_strings(v, k, out)
    elif isinstance(obj, list):
        if obj and all(isinstance(x, str) for x in obj) and key in ("command", "cmd", "argv"):
            if len(obj) == 2 and os.path.basename(obj[0]) in ("apply_patch", "applypatch"):
                out.append(("patch", obj[1]))  # Codex runs this argv itself, not through a shell
            else:
                shell = len(obj) >= 3 and obj[0].endswith(("sh", "bash", "zsh"))
                code, rest = shell_code(obj) if shell else ("", [])
                # With no -c code: a program, a script and its words, each word one, as it runs.
                out.append((key, obj[-1] if code or rest else shlex.join(obj) if len(obj) > 1 else obj[0]))
                if rest:  # words after a shell's -c code, its $0, $1 and on: the code is read, and all the words for the opt-in
                    out += [(key, code), ("words", " ".join(obj))]
        else:
            for v in obj:
                collect_strings(v, key, out)
    elif isinstance(obj, str):
        out.append((key, obj))
    return out


def pre_findings(event: dict, cfg: dict, rules: list[R.Rule]) -> list[R.Finding]:
    tool = str(event.get("tool_name") or "")
    ti = event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()
    out: list[R.Finding] = []
    if not isinstance(ti, dict):
        ti = {"input": ti}
    F.PROJECT_LINKS, F.PROJECT_DIRS = F.project_links(cwd) if isinstance(cwd, str) else ([], [])

    # Claude Code file tools.
    if tool in FILE_TOOLS or ("file_path" in ti and ("content" in ti or "new_string" in ti or "edits" in ti)):
        edits = ti.get("edits") or []
        if not isinstance(edits, list) or not all(isinstance(e, dict) for e in edits) or not all(
                isinstance(v, str) and "\x00" not in v for d in (ti, *edits) for k, v in d.items() if k in (
                    "file_path", "notebook_path", "content", "old_string", "new_string", "new_source")):
            raise F.DeadlinePassed  # a path or text that isn't one (a number, a list, a NUL in it): no client sends that
        raw = ti.get("file_path") or ti.get("notebook_path") or ""
        for path in F.resolve_all(raw, cwd, True) if raw else [F.resolve(raw, cwd)]:  # it writes through a last link too
            try:
                disk = F.read_file(path)
            except F.Unreadable:  # too large to read: a policy edit then leaves what the hook can't tell, refused
                if not F.is_policy_path(path, cfg):
                    raise
                out += R.policy_findings(path, written(ti, None), cfg) + R.file_change_findings(path, "", "", [], cfg, rules)
                continue
            out += R.policy_findings(path, written(ti, disk), cfg)
            if "content" in ti:
                old, new = disk, ti.get("content") or ""
                out += R.file_change_findings(path, old, new, F.added_lines(old, new), cfg, rules)
            elif "edits" in ti:
                for e in ti.get("edits") or []:
                    old, new = e.get("old_string", ""), e.get("new_string", "")
                    out += R.file_change_findings(path, old, new, F.added_lines(old, new), cfg, rules)
            elif "new_source" in ti:
                new = ti.get("new_source") or ""
                out += R.file_change_findings(path, "", new, F.added_lines("", new), cfg, rules)
            else:
                old, new = ti.get("old_string", ""), ti.get("new_string", "")
                base = disk.count("\n", 0, disk.find(old)) if old and old in disk else 0
                added = [(ln + base if ln else ln, t) for ln, t in F.added_lines(old, new)]
                out += R.file_change_findings(path, old, new, added, cfg, rules)
        return out

    for key, s in collect_strings(ti):
        if not isinstance(s, str) or not s.strip():
            continue
        if key == "words":  # a shell's argv list as a whole (see collect_strings)
            out += opt_in_findings(s, cwd)
            continue
        if JS_CALL_RE.search(s) and ("tools." in s or tool in ("exec", "code_mode")):
            # Codex code mode: JavaScript that calls exec_command({cmd: ...}) and apply_patch("..."). Its code as a whole
            # is read for the opt-in too, as it may build a command from several strings.
            out += opt_in_findings(s, cwd)
            for m in JS_CALL_RE.finditer(s):
                lit = js_string_at(s, m.end())
                if lit is None:
                    continue
                out += shell_findings(lit, cwd, cfg, rules) if m.group(1) == "exec_command" else patch_findings(lit, cwd, cfg, rules)
            continue
        if key in ("command", "cmd", "argv") or (key in (None, "input") and tool in SHELL_TOOLS):
            out += shell_findings(s, cwd, cfg, rules)  # a patch in a command is read there, and so is the rest of it
        elif "*** Begin Patch" in s or (key in ("patch", "input") and s.lstrip().startswith(("--- ", "diff --git"))):
            out += patch_findings(s, cwd, cfg, rules)
    return out


def written(ti: dict, disk: str | None) -> str | None:
    """What a file tool leaves in a file that holds disk: Write's content, or each edit applied in turn as the tool
    applies it. None when the hook can't tell: an edit whose text isn't there, a notebook cell, a disk it can't read."""
    if "content" in ti:
        return ti.get("content") or ""
    if "new_source" in ti or disk is None:
        return None
    text = disk
    for e in ti.get("edits") or [ti]:
        old, new = e.get("old_string", ""), e.get("new_string", "")
        if not old and not text:  # Edit creates a missing file from an empty old_string
            text = new
        elif old and old in text:
            text = text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)
        else:
            return None
    return text


def pre_check(event: dict, cfg: dict, rules: list[R.Rule], cwd: str) -> list[R.Finding]:
    """The findings in scope that no exception covers, one per rule and path (its first), a refusal's first."""
    findings = pre_findings(event, cfg, rules)
    if not in_scope([cwd] + [f.path for f in findings if f.path], cfg):  # not as a whole: each finding by its own path
        mine = {p: in_scope([p], cfg) for p in dict.fromkeys(f.path or cwd for f in findings)}
        findings = [f for f in findings if f.rule in EVERYWHERE or mine[f.path or cwd]]
    first: dict[tuple, R.Finding] = {}
    excepted: dict[tuple, R.Finding] = {}
    for f in sorted(findings, key=lambda f: f.mode != "block"):
        (excepted if allowed(f, cfg) else first).setdefault((f.rule, f.path), f)
    count(list(excepted.values()), [], cfg, False)  # the usage report counts what an exception let through
    return list(first.values())


def in_scope(paths: list[str], cfg: dict) -> bool:
    enf = [os.path.realpath(os.path.expanduser(p)) for p in cfg.get("enforce_paths") or []]
    exc = [os.path.realpath(os.path.expanduser(p)) for p in cfg.get("exclude_paths") or []]
    real = [os.path.realpath(p) for p in dict.fromkeys(paths) if p]
    if any(r == e or r.startswith(e + os.sep) for r in real for e in exc):
        return False
    if not enf:
        return True
    return any(r == e or r.startswith(e + os.sep) for r in real for e in enf)


def allowed(f: R.Finding, cfg: dict) -> bool:
    if f.rule in LOCKED:
        return False
    if f.rule in (cfg.get("disabled_rules") or []):
        return True
    today = _dt.date.today()
    for a in cfg.get("allow") or []:
        if a.get("rule") not in (f.rule, "*"):
            continue
        if a.get("until") and _dt.date.fromisoformat(a["until"]) < today:
            continue
        if fnmatch.fnmatch(f.path or "", a.get("path", "*")):
            return True
    return False


def now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def log_event(cfg: dict, record: dict) -> None:
    path = os.path.expanduser(cfg.get("log") or C.DEFAULTS["log"])
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    except (OSError, ValueError) as exc:  # ValueError: a NUL in the name, or one that can't be encoded (UnicodeError)
        # The decision stands without the log line; say so where the operator can see it.
        sys.stderr.write(f"agent-guard: could not write {path}: {exc}\n")


def clip(text: str, n: int) -> str:
    """text, or its first and last n // 2 characters around an ellipsis when it is longer than n."""
    return text if len(text) <= n else f"{text[:n // 2]}\u2026{text[-(n // 2):]}"


def report(findings: list[R.Finding], more: int = 0) -> str:
    lines = ["agent-guard refused this action:"]
    seen, size = set(), 0
    for k, f in enumerate(findings):
        key = (f.rule, f.path, f.line, f.text)
        if key in seen:
            continue
        if size > MESSAGE_SIZE:
            more += len(findings) - k
            break
        seen.add(key)
        where = f"{clip(f.path, 256)}:{f.line}" if f.path and f.line else clip(f.path or "", 256)
        lines.append(f"- [{f.rule}] {where} {clip(f.text, 256)!r}".rstrip())
        lines.append(f"  {f.why}")
        size += len(lines[-2]) + len(lines[-1])
    if more > 0:
        lines.append(f"- and {more} more findings")
    lines.append("These rules apply inside repositories only: put probes and scratch scripts in your scratch folder outside the repository.")
    lines.append("Do the real work instead. Don't work around this check through another tool or command: that is refused too, "
                 "and it is logged. If you believe this is a false positive, stop and report the rule and the line to the coordinator.")
    return "\n".join(lines)


def count(findings: list[R.Finding], live: list[R.Finding], cfg: dict, let_through: bool, held: bool = False) -> None:
    """Add each built-in rule's hits to TALLY by what became of them: excepted (an allow entry or disabled_rules),
    logged (a warn rule), would_refuse (a block rule under a warn policy, unless held: see decide), unresolved (a claim
    let through as an unresolved verdict) or refused."""
    kept = {id(f) for f in live}
    tally = TALLY.setdefault("rules", {})
    for f in findings:
        if f.rule in TALLY.get("builtin", ()):
            slot = (3 if id(f) not in kept else 2 if f.mode == "warn" else 1 if cfg.get("mode") == "warn" and f.rule != UNDER_WARN
                    and not held else 4 if let_through else 0)
            tally.setdefault(f.rule, [0, 0, 0, 0, 0])[slot] += 1


def record(findings: list[R.Finding], cfg: dict, event: dict, kind: str, more: int = 0,
           let_through: bool = False, held: bool = False) -> list[R.Finding]:
    """Log the findings that no exception covers, and how many more there are, and return them."""
    live = [f for f in findings if not allowed(f, cfg)]
    count(findings, live, cfg, let_through, held)
    if live:
        log_event(cfg, {"ts": now(), "kind": kind, "mode": cfg.get("mode"), "tool": event.get("tool_name"),
                        "cwd": event.get("cwd"), "session": event.get("session_id"), "host": os.uname().nodename,
                        **({"agent": event["agent_id"]} if event.get("agent_id") else {}),  # a subagent or teammate
                        "findings": [{"rule": f.rule, "rule_mode": f.mode, "path": f.path and clip(f.path, F.PATH_MAX),
                                      "line": f.line, "sha": hashlib.sha256(f.text.encode(errors="surrogatepass")).hexdigest()[:12],
                                      **({"path_sha": hashlib.sha256(f.path.encode(errors="surrogatepass")).hexdigest()[:12]}  # tells clipped paths apart
                                         if len(f.path or "") > F.PATH_MAX else {})} for f in live],
                        **({"more": more} if more > 0 else {})})
    return live


def decide(findings: list[R.Finding], cfg: dict, event: dict, kind: str, more: int = 0, held: bool = False) -> int:
    """Refuse a call for its block findings: under a warn policy only for telemetry-opt-in, or for all when held, as for
    a call the hook couldn't check, which a warn policy can't log and let through either: padding would carry anything."""
    live = record(findings, cfg, event, kind, more, held=held)
    blocking = [f for f in live if f.mode == "block" and (cfg.get("mode") != "warn" or held or f.rule == UNDER_WARN)]
    if not blocking:
        return 0
    sys.stderr.write(report(blocking, more) + "\n")
    return 2


def _session_file(cfg: dict, folder: str, session: str, agent: str = "") -> str:
    """One file per session, or per session and subagent: the "." between them can't occur in either part. A clean id
    (ASCII letters, digits, - and _, up to 80 characters) is the name as it is; one that had to be cleaned or shortened
    gets "+" and a hash of the original, so two ids never share a file and a name stays under 200 bytes. A clean id
    can't hold "+", so it never names the file of a hashed one."""
    def safe(s) -> str:
        s = str(s)
        clean = "".join(ch for ch in s if ch.isascii() and (ch.isalnum() or ch in "-_"))[:80]
        return clean if clean == s else f"{clean}+{hashlib.sha256(s.encode('utf-8', 'surrogatepass')).hexdigest()[:12]}"
    name = (safe(session) or "unknown") + (f".{safe(agent) or 'unknown'}" if agent else "")
    return os.path.join(os.path.expanduser(cfg.get("state_dir") or C.DEFAULTS["state_dir"]), folder, name + ".json")


def _read_json(path: str) -> dict:
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data if isinstance(data, dict) else {}


def _write_json(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


def judge(event: dict, cfg: dict, rules: list[R.Rule], transcript: str, subagent: bool) -> tuple[str, list[R.Finding]]:
    """Why a stop can't be judged, or its findings: the excepted ones too, which record and decide skip and the usage
    report counts."""
    if subagent:
        try:
            if not os.path.isfile(transcript):  # a folder or a pipe is not a transcript
                raise FileNotFoundError(transcript)
            events = transcript_events(transcript, must_read=True)
        except OSError:
            return "the subagent transcript can't be read", []
    else:
        events = transcript_events(transcript)
    return "", claim_findings(last_assistant_text(event, events), events, rules)


def stop(event: dict, cfg: dict, rules: list[R.Rule]) -> int:
    """Refuse unbacked claims up to stop_blocks times per session, or per subagent, until a stop passes cleanly. Then
    let the turn end but record an unresolved verdict the controller can read (agent-guard verdicts) and tell the
    user. The verdict, not the reply, decides whether work is complete. A Claude Code subagent is judged on its own
    transcript, with its own counter and verdict file, so the main session's stops neither use up its refusals nor
    resolve its verdict."""
    cwd = event.get("cwd") or os.getcwd()
    session = event.get("session_id") or ""
    agent, transcript = "", event.get("transcript_path") or ""
    subagent, why = event.get("hook_event_name") == "SubagentStop", ""
    if subagent:
        TALLY["event"] = "subagent_stop"
        agent, transcript = str(event.get("agent_id") or ""), event.get("agent_transcript_path") or ""
        # The main transcript doesn't hold the subagent's checks, and a transcript that wasn't read would look like a
        # clean stop and resolve its verdict: judge neither.
        why = "the event has no agent_id or agent_transcript_path" if not (agent and transcript) else ""
    try:
        why, found = (why, []) if why else F.in_time(judge, event, cfg, rules, transcript, subagent)  # not the writing below
    except F.DeadlinePassed:
        TALLY["fail_open"] = "stop_deadline"
        log_event(cfg, {"ts": now(), "kind": "stop-not-judged", "session": session, **({"agent": agent} if agent else {}),
                        "cwd": cwd, "host": os.uname().nodename, "reason": f"the stop check couldn't finish in {F.HOOK_SECONDS:g} seconds"})
        print("{}")
        return 0
    if why:
        TALLY["fail_open"] = "subagent_not_judged"
        log_event(cfg, {"ts": now(), "kind": "subagent-not-judged", "session": session, "agent": agent or None, "cwd": cwd,
                        "host": os.uname().nodename, "reason": why})
        print("{}")
        return 0
    findings = [f for f in found if not allowed(f, cfg)]
    blocking = [f for f in findings if f.mode == "block"]  # a warn-mode rule only logs
    verdict_path = _session_file(cfg, "verdicts", session, agent) if session else ""
    counter_path = _session_file(cfg, "stops", session, agent) if session else ""
    if not blocking:
        record(found, cfg, event, "stop")
        if verdict_path and _read_json(verdict_path).get("status") == "unresolved":
            _write_json(verdict_path, {**_read_json(verdict_path), "status": "resolved", "resolved_at": now()})
        if counter_path and os.path.exists(counter_path):
            os.remove(counter_path)  # a clean stop ends the episode; a later claim gets its own refusals
        print("{}")
        return 0
    if counter_path:
        blocks = _read_json(counter_path).get("blocks", 0)
    else:  # no session id to count with: refuse once, never loop
        blocks = cfg.get("stop_blocks", 2) if event.get("stop_hook_active") else 0
    if cfg.get("mode") != "warn" and blocks < cfg.get("stop_blocks", 2):
        if counter_path:
            _write_json(counter_path, {"blocks": blocks + 1, "ts": now()})
        return decide(found, cfg, event, "stop")
    record(found, cfg, event, "stop", let_through=True)  # warn mode, or the refusal limit was reached
    verdict = {"status": "unresolved", "session": session, "cwd": cwd, "host": os.uname().nodename, "ts": now(),
               "mode": cfg.get("mode"), "findings": [{"rule": f.rule, "text": f.text[:200]} for f in blocking]}
    if agent:
        verdict["agent"] = agent
    if verdict_path:
        _write_json(verdict_path, verdict)
    log_event(cfg, {"ts": now(), "kind": "stop-persisted", **{k: verdict[k] for k in ("session", "cwd", "host", "agent") if k in verdict},
                    "findings": [{"rule": f.rule, "sha": hashlib.sha256(f.text.encode(errors="surrogatepass")).hexdigest()[:12]}
                                 for f in blocking]})
    print(json.dumps({"systemMessage": "agent-guard: the final reply claims success that no passing check backs ("
                      + "; ".join(f.text[:120] for f in blocking) + "). Recorded as unresolved; don't treat this work as complete."}))
    return 0


def unchecked(cfg: dict, kind: str, error: str | BaseException, tool=None, message: str = UNCHECKED) -> int:
    """A call the hook couldn't check: an internal error, an event it can't read, or a policy it can't use. The error is
    logged, as its type and where it was raised, never the payload (an exception's text may hold some). In enforce mode
    a tool call is refused the way decide() refuses one: exit 2, the reason on stderr. Warn mode lets it through, and so
    does Stop, where refusing could loop. It uses none of the checks, which may be what failed, and refuses even if the
    log or stderr can't be written."""
    with contextlib.suppress(Exception):  # the decision stands without its log line
        tb = None if isinstance(error, str) else error.__traceback__
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        log_event(cfg, {"ts": now(), "kind": "error", "error": error if isinstance(error, str) else type(error).__name__ + (
            f" at {os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}" if tb else ""),
                        **({} if isinstance(error, str) else {"tool": tool})})
    if kind == "pre" and cfg.get("mode") != "warn":
        with contextlib.suppress(Exception):  # exit 2 alone still refuses
            sys.stderr.write(message + "\n")
        return 2
    if kind == "stop":
        with contextlib.suppress(Exception):
            print("{}")
    return 0


def run(kind: str, config_file: str | None = None) -> int:
    cfg: dict = {}  # until the policy is loaded: the defaults' mode, enforce
    event: dict = {}
    TALLY.clear()
    TALLY.update(event=kind, cfg=cfg, rules={}, fail_open=None, config_error=False)
    try:
        F.start_deadline()  # the call's time counts from its start
        cfg = TALLY["cfg"] = C.load(config_file)
        try:
            raw = sys.stdin.read()
            event = json.loads(raw)  # empty input is not an event either
        except ValueError:
            event = None
        except RecursionError:  # nested too deep to decode: a tool call is refused, like one too large to check
            if kind == "pre":
                return decide([R.Finding("guard-tamper", os.getcwd(), None, "", R.BUILTIN["guard-tamper"] + TOO_LARGE)], cfg, {}, kind,
                              held=True)
            event = None
        if cfg.get("_broken"):  # its settings and mode are unknown: every tool call is refused, in warn mode too
            return unchecked({**cfg, "mode": "enforce"}, kind, f"the policy file {cfg['_broken']}", message=(
                f"agent-guard refused this action: its policy file {cfg['_path']} {cfg['_broken']}, so it can't tell which "
                "settings apply. Every tool call is refused until the file is fixed: a person, outside the agent, should repair it "
                "or remove it (no file means the defaults apply)."))
        if not isinstance(event, dict):  # the payload stays out of the log
            TALLY["fail_open"] = "bad_event"
            return unchecked(cfg, kind, "the hook event is not a JSON object")
        configure_shell(cfg)
        rules, errors = R.load(cfg)
        TALLY["builtin"] = {*R.BUILTIN, *(r.id for r in rules if r.pack == R.CORE_PACK)}
        if errors or cfg.get("_errors"):
            TALLY["config_error"] = True
            log_event(cfg, {"ts": now(), "kind": "config-error", "errors": (cfg.get("_errors", []) + errors)[:20]})
        cwd = event.get("cwd") or os.getcwd()
        if kind == "pre":
            held = False
            try:
                dumped = json.dumps(event.get("tool_input"), ensure_ascii=False)
                if len(dumped) > INPUT_SIZE or not isinstance(cwd, str) or "\x00" in cwd:
                    raise F.DeadlinePassed
                (dumped + cwd).encode()  # UnicodeEncodeError: a lone surrogate (\ud800), which no command or path holds
                findings = F.in_time(pre_check, event, cfg, rules, cwd)
            except (F.DeadlinePassed, RecursionError, UnicodeEncodeError) as exc:  # not internal errors (see unchecked): what
                # can't be checked in time, or is nested too deep (a glob of 1,000 folders) or malformed, is refused as such
                findings, held = [R.Finding("guard-tamper", str(cwd), None, "", R.BUILTIN["guard-tamper"] + (
                    exc.args[0] if isinstance(exc, F.Unreadable) else TOO_LARGE))], True
            return decide(findings[:SHOWN], cfg, event, kind, len(findings) - SHOWN, held)
        if kind == "stop":
            if not in_scope([cwd], cfg):
                print("{}")
                return 0
            return stop(event, cfg, rules)
    except Exception as exc:  # an internal error: logged, and in enforce mode a tool call is refused (see unchecked)
        TALLY["fail_open"] = next((name for name, kind_ in FAIL_OPEN if isinstance(exc, kind_)), "other")
        return unchecked(cfg, kind, exc, event.get("tool_name") if isinstance(event, dict) else None)
    return 0
