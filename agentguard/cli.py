"""agent-guard command line."""
from __future__ import annotations

import argparse
import collections
import datetime as _dt
import glob
import json
import os
import re
import subprocess
import sys

from . import VERSION, mcp, telemetry, usage
from . import config as C
from . import files as F
from . import rules as R
from .claims import claim_findings, transcript_events
from .hook import allowed, pre_findings
from .hook import run as run_hook
from .prove import run as prove
from .scan import scan_diff, scan_files
from .shell import configure


def cmd_rules(args) -> int:
    cfg = C.load()
    rules, errors = R.load(cfg)
    if args.action == "list":
        for rid, why in sorted(R.BUILTIN.items()):
            print(f"{rid:24} built-in  block  {why}")
        for r in rules:
            print(f"{r.id:24} {r.kind:8}  {r.mode:5}  {r.help}  [{os.path.basename(r.pack)}]")
    elif args.action == "check":
        packs = list({os.path.realpath(p): p for p in args.packs or [R.CORE_PACK]}.values())  # each file once
        # A checked pack takes the place of the configured pack that is the same file, by canonical path, or else of the
        # one configured pack with its file name, such as a staged copy of an installed pack. The name is the one in
        # rule_packs or in a folder it names: a symlink's own name, not its target's. With several of that name, or two
        # checked packs for one configured pack, which one goes where can't be guessed. A pack that replaces none is
        # added. Ids, duplicates and errors are then those of the resulting set, as the loader will see it once the
        # checked packs are installed, and the policy's errors count too, as scan would refuse them. A configured pack
        # counts even when the loader skipped all its rules. The core pack is matched only by its canonical path: a pack
        # can't replace core rules, whatever its name.
        files, missing = R.pack_files(cfg)
        slots, added, failed = {}, [], 0  # a configured pack, or the core pack -> the checked pack in its place
        for path in packs:
            exact = [f for f in [R.CORE_PACK, *files] if os.path.realpath(f) == os.path.realpath(path)]
            named = sorted({f for f in files if os.path.basename(f) == os.path.basename(path)})
            if not exact and len(named) > 1:
                print("ERROR", f"{path}: {len(named)} loaded packs are named {os.path.basename(path)} "
                      f"({', '.join(named)}); pass the installed path of the pack it replaces")
                failed += 1
                continue
            targets = exact or named
            taken = next((t for t in targets if t in slots), None)
            if taken:
                print("ERROR", f"{path} and {slots[taken]} would both replace {taken}; check them one at a time")
                failed += 1
            elif targets:
                slots.update(dict.fromkeys(targets, path))
            else:
                added.append(path)
        rules, errors = R.load_packs((*(slots.get(f, f) for f in files), *added))
        for e in cfg["_errors"] + missing + [e for _, e in errors]:
            print("ERROR", e)
            failed += 1
        for path in packs:
            if path not in (*slots.values(), *added):
                continue
            mine = [r for r in rules if os.path.realpath(r.pack) == os.path.realpath(path)]
            for f in R.selftest(mine, cfg):
                print("FAIL", f)
                failed += 1
            print(f"{path}: {len(mine)} rule(s), {'OK' if not failed else f'{failed} problem(s)'}")
        return 1 if failed else 0
    for e in cfg["_errors"]:
        print("policy error:", e, file=sys.stderr)
    for e in errors:
        print("pack error:", e, file=sys.stderr)
    return 1 if errors or cfg["_errors"] else 0


def cmd_selftest(args) -> int:
    cfg = C.load()
    rules, errors = R.load(cfg)
    failures = cfg["_errors"] + errors + R.selftest(rules, cfg)
    for f in failures:
        print("FAIL", f)
    print(f"{len(rules)} pattern rules, {sum(len(r.examples.get('refuse', [])) + len(r.examples.get('allow', [])) for r in rules)} examples: "
          f"{'OK' if not failures else f'{len(failures)} failure(s)'}")
    return 1 if failures else 0


def emit(findings) -> int:
    for f in findings:
        print(json.dumps({"rule": f.rule, "mode": f.mode, "path": f.path, "line": f.line, "text": f.text}))
    sys.stderr.write(f"{len(findings)} finding(s)\n")
    return 1 if any(f.mode == "block" for f in findings) else 0


def load_rules(cmd: str, cfg: dict) -> list[R.Rule] | None:
    """The rules, or None once the errors are printed. A policy or rule pack with errors loads with settings or rules
    missing, and a check run without them would pass a partial result off as a clean one, so the command stops (exit 2)
    instead, as `verdicts` does when it can't use the policy."""
    rules, errors = R.load(cfg)
    for e in cfg["_errors"] + errors:
        print(f"agent-guard {cmd}: not checked: {e}", file=sys.stderr)
    return None if cfg["_errors"] or errors else rules


def cmd_scan(args) -> int:
    cfg = C.load()
    if args.role:
        cfg["_role_override"] = args.role
    rules = load_rules("scan", cfg)
    if rules is None:
        return 2
    try:
        findings = scan_diff(args.base, cfg, rules, args.repo)
    except OSError as e:  # git didn't start, so there is no git output to explain
        print(f"agent-guard scan: could not run git: {e}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as e:
        reason = ((e.stderr or "").strip().splitlines() or ["git failed"])[0].rstrip(".")
        git = lambda *a: subprocess.run(["git", "-C", args.repo, *a], capture_output=True).returncode == 0
        # A repository with a HEAD but no merge base with BASE: usually a shallow CI clone.
        shallow = git("rev-parse", "--verify", "--quiet", "HEAD") and not git("merge-base", args.base, "HEAD")
        print(f"agent-guard scan: git diff {args.base}...HEAD failed: {reason}"
              + (". The base is missing from this clone or shares no history with HEAD; a CI checkout needs fetch-depth: 0."
                 if shallow else ""), file=sys.stderr)
        return 2
    return emit([f for f in findings if not allowed(f, cfg)])


def cmd_verdicts(args) -> int:
    cfg = C.load()
    # The default folder is not where a rejected (or unreadable) state_dir kept its verdicts: don't report it as clear.
    bad = [e for e in cfg["_errors"] if e.startswith(("state_dir ", cfg["_path"] + ": "))]
    if bad:
        print(f"agent-guard verdicts: not checked, the policy's state_dir can't be used: {bad[0].rsplit('; ', 1)[0]}",
              file=sys.stderr)
        return 2
    folder = os.path.join(os.path.expanduser(cfg.get("state_dir") or C.DEFAULTS["state_dir"]), "verdicts")
    # listdir, not glob: glob reports a folder it can't read, or a state_dir that is a file, as holding no verdicts.
    try:
        names = sorted(n for n in os.listdir(folder) if n.endswith(".json") and not n.startswith("."))
    except FileNotFoundError:  # no verdict recorded yet
        names = []
    except OSError as e:
        print(f"agent-guard verdicts: not checked, can't list {folder}: {e}", file=sys.stderr)
        return 2
    unresolved = 0
    for path in (os.path.join(folder, n) for n in names):
        try:
            with open(path, encoding="utf-8") as fh:
                v = json.load(fh)
            if not isinstance(v, dict):
                raise ValueError("not a JSON object")
        except (OSError, ValueError) as e:
            print(f"agent-guard verdicts: not checked, can't read {path}: {e}", file=sys.stderr)
            return 2
        if args.session and v.get("session") != args.session:
            continue
        if v.get("status") == "unresolved":
            unresolved += 1
        if v.get("status") == "unresolved" or args.all:
            print(json.dumps(v))
    return 1 if unresolved else 0


def cmd_files(args) -> int:
    cfg = C.load()
    rules = load_rules("files", cfg)
    if rules is None:
        return 2
    return emit(scan_files(args.paths, rules))


def cmd_replay(args) -> int:
    """Replay recorded Claude Code tool calls and turn ends through the rules (read-only), to measure a rule before enforcing it."""
    cfg = C.load()
    configure(cfg)
    if args.role:
        cfg["_role_override"] = args.role
    rules = load_rules("replay", cfg)
    if rules is None:
        return 2
    if args.rule:
        unknown = sorted(set(args.rule) - set(R.BUILTIN) - {r.id for r in rules})
        if unknown:
            print(f"agent-guard replay: unknown rule id {', '.join(unknown)}; `agent-guard rules` lists them", file=sys.stderr)
            return 2
        rules = [r for r in rules if r.id in args.rule]
    chosen = lambda found: [x for x in found if not args.rule or x.rule in args.rule]  # built-in rules always run: filter what they find
    F.read_file = lambda p, decides=False: ""  # judge each Write as new content: the files on disk have moved on since
    since = args.since
    calls, hits, claims, ex = collections.Counter(), collections.Counter(), collections.Counter(), collections.defaultdict(list)
    refused_calls = refused_turns = turns = 0
    redact = lambda t: re.sub(r"[A-Za-z0-9_\-]{32,}", "[redacted]", t)[:120]
    folders = [f"*{args.pattern}*", "**"] if args.pattern else ["**"]  # two "**" in a row would match files more than once
    found = glob.glob(os.path.join(os.path.expanduser(args.projects), *folders, "*.jsonl"), recursive=True)
    # "**" also walks symlinked folders, so one transcript can match under several names: read each file once.
    files = [f for f in {os.path.realpath(f): f for f in found}.values()
             if os.path.getmtime(f) >= _dt.datetime.fromisoformat(since).timestamp()]
    for f in files:
        with open(f, errors="replace") as fh:
            for line in fh:
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                ts = o.get("timestamp", "") if isinstance(o, dict) else None
                if not isinstance(ts, str) or ts < since:
                    continue
                m = o.get("message") or {}
                if not isinstance(m, dict) or m.get("role") != "assistant" or not isinstance(m.get("content"), list):
                    continue
                for it in m["content"]:
                    if not isinstance(it, dict) or it.get("type") != "tool_use" or it.get("name") not in ("Edit", "Write", "MultiEdit", "Bash"):
                        continue
                    calls[it["name"]] += 1
                    fs = chosen(pre_findings({"tool_name": it["name"], "tool_input": it.get("input") or {}, "cwd": o.get("cwd") or "/"}, cfg, rules))
                    refused_calls += bool(fs)
                    for rid in sorted({x.rule for x in fs}):
                        hits[rid] += 1
                        if len(ex[rid]) < args.examples:
                            x = next(y for y in fs if y.rule == rid)
                            ex[rid].append(f"{it['name']}: {os.path.basename(x.path or '')}:{x.line or ''} {redact(x.text)}")
        evs = transcript_events(f)
        for i, (k, d) in enumerate(evs):
            if (k == "assistant_text" and (i + 1 == len(evs) or evs[i + 1][0] == "user_text")
                    and isinstance(d.get("ts"), str) and d["ts"] >= since):
                turns += 1
                found = chosen(claim_findings(d.get("text", ""), evs[:i + 1], rules))
                refused_turns += bool(found)
                for x in found:
                    claims[x.rule] += 1
                    if len(ex[x.rule]) < args.examples:
                        ex[x.rule].append(redact(x.text))
    print(json.dumps({"host": os.uname().nodename, "since": since, "role": cfg.get("_role_override"),
                      "transcripts": len(files), "tool_calls": dict(calls), "tool_calls_total": sum(calls.values()),
                      "refused_tool_calls": refused_calls, "rule_hits_by_rule": dict(hits.most_common()),
                      "turn_ends": turns, "refused_turn_ends": refused_turns, "claim_hits_by_rule": dict(claims),
                      "limits": ["a call can hit several rules: rule hits exceed refused calls",
                                 "writes are judged as new files (history on disk has moved on)",
                                 "tool calls and turn ends are both filtered to the --since window"],
                      "examples": ex}, indent=1))
    return 0


# The commands the usage report counts, by the name it counts them under (docs/TELEMETRY.md).
FEATURES = {"scan": "scan", "prove": "prove", "run": "build", "serve": "build", "verify": "build"}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="agent-guard", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hook", help="harness hook: reads the event on stdin")
    h.add_argument("event", choices=["pre", "stop"])
    h.add_argument("--config", help="the policy file (registrations pin it; it overrides every other source)")
    h.add_argument("--client", choices=["claude", "codex"], help="the client that runs the hook (registrations name it)")
    rl = sub.add_parser("rules", help="list the rules, or check rule packs")
    rl.add_argument("action", choices=["list", "check"], nargs="?", default="list")
    rl.add_argument("packs", nargs="*")
    sub.add_parser("selftest", help="every pattern rule refuses its faults and allows its clean twins")
    s = sub.add_parser("scan", help="the content rules over git diff BASE...HEAD")
    s.add_argument("base", nargs="?", default="origin/main")
    s.add_argument("--repo", default=".")
    s.add_argument("--role", choices=["builder"], help="apply a role's file policy (builders may not change tests)")
    v = sub.add_parser("verdicts", help="completion verdicts recorded by the Stop hook; exit 1 if any is unresolved, "
                         "2 if they can't be read")
    v.add_argument("--session")
    v.add_argument("--all", action="store_true", help="also list resolved verdicts")
    fl = sub.add_parser("files", help="the content rules over whole files (calibration)")
    fl.add_argument("paths", nargs="+")
    rp = sub.add_parser("replay", help="replay recorded agent sessions through the rules (read-only)")
    rp.add_argument("--since", default=(_dt.date.today() - _dt.timedelta(days=7)).isoformat())
    rp.add_argument("--pattern", default="")
    rp.add_argument("--projects", default="~/.claude/projects")
    rp.add_argument("--rule", action="append")
    rp.add_argument("--role", choices=["builder"])
    rp.add_argument("--examples", type=int, default=3)
    for mode in ("serve", "run", "verify"):
        cmd = sub.add_parser(mode, help={"serve": "guarded-build tools over MCP stdio", "run": "launch a guarded builder",
                                         "verify": "re-check an accepted change on the landing commit"}[mode])
        cmd.add_argument("--repo", required=True)
        cmd.add_argument("--contract", required=True)
        cmd.add_argument("--node", help="the Node executable to mount in the sandbox")
        if mode == "verify":
            cmd.add_argument("--bundle", required=True)
            cmd.add_argument("--commit", required=True)
        else:
            cmd.add_argument("--out", required=True, help="a new operator-owned run directory")
        if mode == "serve":
            cmd.add_argument("--run-id", help=argparse.SUPPRESS)
    pv = sub.add_parser("prove", help="make the real Claude Code and Codex clients deliver events to the guard")
    where = pv.add_mutually_exclusive_group(required=True)
    where.add_argument("--installed", action="store_true", help="use the system registrations and policy")
    where.add_argument("--disposable", choices=["warn", "enforce"], help="register for this run only, with a throwaway policy")
    pv.add_argument("--client", action="append", choices=["claude", "codex"])
    pv.add_argument("--probe-parent", help="where to create the probe repository (default: the first enforce path)")
    pv.add_argument("--allow-missing", action="store_true", help="skip a client that is not installed; at least one client must still be proved")
    tm = sub.add_parser("telemetry", help="the opt-in usage report (docs/TELEMETRY.md)")
    tm.add_argument("action", choices=["status", "on", "off", "send"],
                    help="status shows whether it is on and why; on asks first; off deletes this user's telemetry folder; "
                         "send sends now")
    tm.add_argument("--dry-run", action="store_true", help="send: print the exact report, and send nothing")
    tm.add_argument("--background", action="store_true", help=argparse.SUPPRESS)  # how the hook starts it: prints nothing
    sub.add_parser("version")
    args = p.parse_args(argv)
    if args.cmd in FEATURES:
        usage.note_feature(C.load(), FEATURES[args.cmd])
    if args.cmd == "hook":
        return run_hook(args.event, args.config)
    if args.cmd == "prove":
        return prove(args.installed, args.disposable or "warn", args.client or ["claude", "codex"], args.probe_parent, args.allow_missing)
    if args.cmd == "version":
        print(VERSION)
        return 0
    if args.cmd == "telemetry":
        return telemetry.main(args)
    if args.cmd in ("serve", "run", "verify"):
        try:
            return {"serve": mcp.serve_main, "run": mcp.launch, "verify": mcp.verify}[args.cmd](args)
        except mcp.ERRORS as error:
            print(f"agent-guard stopped: {error}", file=sys.stderr)
            return 1
    return {"rules": cmd_rules, "selftest": cmd_selftest, "scan": cmd_scan, "files": cmd_files, "replay": cmd_replay,
            "verdicts": cmd_verdicts}[args.cmd](args)
