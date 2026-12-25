#!/usr/bin/env python3
"""Install, prove, inspect and undo agent-guard on one host.

  sudo /usr/bin/python3 -I -B install/installer.py install --agent-user dev --enforce-paths /home/dev/work:/home/dev/repos
  sudo /usr/bin/python3 -I -B install/installer.py status
  sudo /usr/bin/python3 -I -B install/installer.py undo [--purge]
(as install/install.sh runs it: the interpreter the hooks use, so the bytecode is compiled for it).

Install first asks, once and on a terminal only, whether to send the usage report (docs/TELEMETRY.md). It asks before
it changes anything, its log included, and stores the answer in the policy at once.

Install is a transaction:
- it stages the package's own files (its Python source, its rule pack and the launcher) in a root-owned directory and
  installs from there, compiled to checked-hash bytecode as root (the hooks run with -B, so they never write any);
- it records each registration file's original content, or its absence, the first time it touches it (a reinstall
  never overwrites that record);
- it writes every file atomically;
- it registers the hooks as system hooks (Claude Code managed settings and /etc/codex/hooks.json, which Codex trusts
  by policy).
It then runs the activation proof as the agent user with the real clients. If the proof fails, times out or can't
start, the registrations are rolled back and the command exits non-zero. Undo removes only agent-guard's own entries, and deletes a
registration file it created when nothing else is left in it.

--root PREFIX puts every system path under PREFIX and skips the root check and the proof (for tests)."""
from __future__ import annotations

import argparse
import compileall
import datetime as _dt
import fnmatch
import hashlib
import importlib.util
import json
import os
import pwd
import py_compile
import re
import select
import shutil
import stat
import subprocess
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent
# What the package ships, by folder of the checkout (pyproject.toml's package and package data, and the launcher). The
# installer copies only these, as regular files, and compiles the bytecode itself. Names starting with a dot aren't
# part of the package and are skipped.
SHIPPED = {"agentguard": "*.py", "agentguard/rulepacks": "*.json", "bin": "agent-guard"}
MARK = "agent-guard"
HOOK_EVENTS = {
    "claude": [("PreToolUse", "Edit|Write|MultiEdit|NotebookEdit|Bash", "pre"), ("Stop", None, "stop"), ("SubagentStop", None, "stop")],
    "codex": [("PreToolUse", "*", "pre"), ("Stop", None, "stop")],
}
# agentguard/telemetry.py's AGENT_SESSION, which this installer can't import (it runs isolated); a test keeps them equal.
AGENT_SESSION = ("CLAUDECODE", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_ENTRYPOINT", "CODEX_THREAD_ID", "CODEX_SESSION_ID",
                 "CODEX_TOOL_CALL_ID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED")
# agentguard/telemetry.py's QUESTION, which this installer can't import (it runs isolated); a test keeps them equal.
QUESTION = """agent-guard can send its maintainer one usage report a day. It is pseudonymous:
it is tied to a random install id (shown by `agent-guard telemetry status`),
and it holds counts only: how often the hooks ran and how fast, which built-in
rules fired, which built-in rules your policy turns off or excepts, failures,
and the agent-guard, Python and OS versions. Never code, paths, host names,
session ids or anything an agent wrote. Reports are kept 13 months.
Every field: https://github.com/RavenRepo/agent-guard/blob/v{version}/docs/TELEMETRY.md
Turn it off any time: agent-guard telemetry off, or DO_NOT_TRACK=1.
Send the daily usage report? Type y for yes; anything else, or no answer in 60 seconds, means no. [y/N] """


class Paths:
    def __init__(self, root: str):
        r = Path(root)
        self.root = r
        self.lib = r / "usr/local/lib/agent-guard"
        self.etc = r / "etc/agent-guard"
        self.config = self.etc / "config.json"
        self.rules_d = self.etc / "rules.d"
        self.state = r / "var/lib/agent-guard"
        self.state_file = self.state / "state.json"
        self.logs = r / "var/log/agent-guard"
        self.registrations = {"claude": r / "etc/claude-code/managed-settings.json", "codex": r / "etc/codex/hooks.json"}

    def system(self, p: Path) -> str:
        """The path as the hooks will see it on the host (without the test prefix)."""
        return "/" + str(p.relative_to(self.root)) if self.root != Path("/") else str(p)


class Log:
    def __init__(self, folder: Path):
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o750)
        self.path = folder / f"install-{_dt.datetime.now(_dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.log"

    def __call__(self, *parts):
        line = " ".join(str(p) for p in parts)
        print(line)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.agent-guard-{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_text(path: Path) -> str | None:
    return path.read_text(encoding="utf-8") if path.is_file() else None


def load_state(paths: Paths) -> dict:
    text = read_text(paths.state_file)
    return json.loads(text) if text else {"originals": {}, "installs": []}


def strip_ours(data: dict) -> dict:
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event in list(hooks):
            groups = [g for g in hooks[event] if MARK not in json.dumps(g)]
            if groups:
                hooks[event] = groups
            else:
                del hooks[event]
        if not hooks:
            del data["hooks"]
    return data


def registration(current: str | None, client: str, hook: str) -> str:
    data = strip_ours(json.loads(current)) if current else {}
    hooks = data.setdefault("hooks", {})
    for event, matcher, arg in HOOK_EVENTS[client]:
        group = {"hooks": [{"type": "command", "command": f"{hook} {arg} --client {client}", "timeout": 10}]}
        if matcher:
            group["matcher"] = matcher
        hooks.setdefault(event, []).append(group)
    return json.dumps(data, indent=2) + "\n"


def write_registrations(paths: Paths, plan: dict[str, str], log: Log) -> dict[str, str | None]:
    """Write every registration or none: on a failure, put back what was there before this run."""
    before = {c: read_text(paths.registrations[c]) for c in plan}
    written = []
    try:
        for client, text in plan.items():
            atomic_write(paths.registrations[client], text)
            written.append(client)
            log("registered", paths.registrations[client])
    except Exception:
        restore(paths, {c: before[c] for c in written}, log)
        raise
    return before


def restore(paths: Paths, before: dict[str, str | None], log: Log) -> None:
    for client, text in before.items():
        target = paths.registrations[client]
        if text is None:
            target.unlink(missing_ok=True)
            log("removed", target)
        else:
            atomic_write(target, text)
            log("restored", target)


def manifest(folder: Path) -> dict[str, str]:
    out = {}
    for p in sorted(folder.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            out[str(p.relative_to(folder))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def shipped_kind(rel: str) -> str | None:
    """What the package ships at this path of the checkout ("agentguard/rules.py"): "folder" for a folder on the way to
    one SHIPPED names, "file" for a file name SHIPPED admits there, None for anything else. A name that starts with a
    dot is never part of the package."""
    if rel.rpartition("/")[2].startswith("."):
        return None
    if any(folder == rel or folder.startswith(rel + "/") for folder in SHIPPED):
        return "folder"
    folder, _, name = rel.rpartition("/")
    return "file" if folder in SHIPPED and fnmatch.fnmatchcase(name, SHIPPED[folder]) else None


def copy_folder(folder_fd: int, rel: str, target: Path) -> int:
    """Copy what the package ships from the folder open at folder_fd (rel: its path in the package) to the new folder
    target, as content only: this process makes each folder 0755 and each file 0644, whatever the source's modes, owner
    or attributes. An entry is opened without following a link, and its type is checked on the descriptor it is read
    from. An entry the package ships that is not of its kind stops the install; any other entry stays behind and is
    counted. Returns that count."""
    os.mkdir(target, 0o755)
    left = 0
    for name in sorted(os.listdir(folder_fd)):
        sub = f"{rel}/{name}"
        kind = shipped_kind(sub)
        if kind is None:
            left += 1
            continue
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder_fd)
        except OSError as exc:
            raise RuntimeError(f"{sub} can't be opened as a {kind} of the package: {exc.strerror}") from exc
        try:
            mode = os.fstat(fd).st_mode
            if kind == "folder" and stat.S_ISDIR(mode):
                left += copy_folder(fd, sub, target / name)
            elif kind == "file" and stat.S_ISREG(mode):
                with os.fdopen(fd, "rb", closefd=False) as src:
                    data = src.read()
                with os.fdopen(os.open(target / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644),
                               "wb") as out:
                    out.write(data)
            else:
                raise RuntimeError(f"{sub} is not a regular {kind}, as the package's {kind}s are")
        finally:
            os.close(fd)
    return left


def copy_package(source: Path, dest: Path) -> int:
    """Copy what the package ships from source, a checkout or a staged copy, into the folder dest (see copy_folder)."""
    left = 0
    for part in ("agentguard", "bin"):
        fd = os.open(source / part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            left += copy_folder(fd, part, dest / part)
        finally:
            os.close(fd)
    return left


def install_package(paths: Paths, stamp: str, log: Log) -> dict[str, str]:
    staging = paths.state / f"staging-{stamp}"
    fresh = paths.lib.with_name("agent-guard.new")
    for folder in (staging, fresh):
        shutil.rmtree(folder, ignore_errors=True)
    try:
        for folder in (staging, fresh):
            folder.mkdir(0o755, parents=True)
        left = copy_package(SOURCE, staging)
        staged = manifest(staging)
        copy_package(staging, fresh)
        if manifest(fresh) != staged:
            raise RuntimeError("the installed copy differs from the staged copy")
        # Bytecode made here, as root, in the root-owned tree, is the only bytecode the hooks load: none comes from the
        # checkout (see SHIPPED), and the hooks run with -B, so they never write any. Checked-hash: Python hashes the
        # source on every import and compiles the source itself when the .pyc doesn't match it, so a stale .pyc can't
        # decide.
        if not compileall.compile_dir(fresh / "agentguard", quiet=1, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH):
            raise RuntimeError("the installed copy does not compile")
        for p in (fresh, *fresh.rglob("*")):  # after the compile: this also sets the bytecode's modes
            os.chmod(p, 0o755 if p.is_dir() or p.name == "agent-guard" else 0o644)
    except BaseException:  # nothing of this run stays, and the live install, untouched so far, stays as it was
        for folder in (staging, fresh):
            shutil.rmtree(folder, ignore_errors=True)
        raise
    old = paths.lib.with_name("agent-guard.old")
    shutil.rmtree(old, ignore_errors=True)
    if paths.lib.exists():
        os.replace(paths.lib, old)
    os.replace(fresh, paths.lib)
    shutil.rmtree(old, ignore_errors=True)
    shutil.rmtree(staging, ignore_errors=True)
    log("installed", paths.lib, f"({len(staged)} files; {left} other entries in the checkout's package folders not copied)")
    return staged


def bytecode(lib: Path) -> list[str]:
    """What this interpreter (the hooks', /usr/bin/python3, when run by install.sh) does with the installed bytecode, read
    from the disk: the modules it loads from a .pyc that matches their source, the ones it compiles from source instead,
    and bytecode it would run without checking it against its source, or that someone other than root could change."""
    sources = sorted((lib / "agentguard").rglob("*.py"))
    current, ignored, unchecked = 0, [], []
    for source in sources:
        pyc = Path(importlib.util.cache_from_source(source))
        if not pyc.is_file():
            continue
        head = pyc.read_bytes()[:16]
        if head == importlib.util.MAGIC_NUMBER + b"\3\0\0\0" + importlib.util.source_hash(source.read_bytes()):
            current += 1
        elif head[:8] in (importlib.util.MAGIC_NUMBER + b"\0\0\0\0", importlib.util.MAGIC_NUMBER + b"\1\0\0\0"):
            unchecked.append(str(pyc.relative_to(lib)))  # timestamp or unchecked-hash: Python doesn't hash the source
        else:
            ignored.append(str(source.relative_to(lib)))
    # Outside __pycache__, Python loads a .pyc as it is when no .py sits beside it.
    unchecked += [str(p.relative_to(lib)) for p in sorted(lib.rglob("*.pyc"))
                  if "__pycache__" not in p.parts and not p.with_suffix(".py").exists()]
    loose =[str(p.relative_to(lib)) for p in sorted(lib.rglob("*")) if "__pycache__" in p.parts
             and (p.lstat().st_uid != os.geteuid() or p.lstat().st_mode & 0o022)]  # root's, except under a test --root
    lines = [f"bytecode: {current} of {len(sources)} modules current for {sys.implementation.cache_tag}, checked against their "
             "source on every import" + (f"; compiled from source on every call, as their bytecode doesn't match: {', '.join(ignored)}"
                                         if ignored else "")]
    if unchecked:
        lines.append(f"bytecode WARNING: Python runs these without checking them against their source: {', '.join(unchecked)}")
    if loose:
        lines.append(f"bytecode WARNING: not owned by root, or writable by group or others: {', '.join(loose)}")
    return lines


def new_policy(paths: Paths, agent_home: str, enforce_paths: list[str], mode: str | None) -> dict:
    return {"mode": mode or "warn", "enforce_paths": enforce_paths or [agent_home], "exclude_paths": [], "roles": [],
            "disabled_rules": [], "allow": [], "rule_packs": [paths.system(paths.rules_d)],
            "log": f"{agent_home}/.local/state/agent-guard/events.jsonl", "state_dir": f"{agent_home}/.local/state/agent-guard"}


def write_config(paths: Paths, agent_home: str, enforce_paths: list[str], mode: str | None, log: Log) -> dict:
    current = read_text(paths.config)
    if current is None:
        cfg = new_policy(paths, agent_home, enforce_paths, mode)
        atomic_write(paths.config, json.dumps(cfg, indent=2) + "\n")
        log("wrote", paths.config)
    else:
        cfg = json.loads(current)
        changed = False
        if mode and cfg.get("mode") != mode:
            cfg["mode"] = mode
            changed = True
        if enforce_paths and cfg.get("enforce_paths") != enforce_paths:
            cfg["enforce_paths"] = enforce_paths
            changed = True
        if changed:
            atomic_write(paths.config, json.dumps(cfg, indent=2) + "\n")
            log("updated", paths.config)
        else:
            log("kept", paths.config)
    paths.rules_d.mkdir(parents=True, exist_ok=True)
    return cfg


def proof_command(agent_user: str, entry: Path) -> list[str]:
    """Run the proof in the agent user's own login shell, so it sees the PATH their sessions get (zsh users often set it
    only for zsh). `sudo -i` starts that shell as a login shell itself, which also suits csh and tcsh, where `-l` must be
    the only option. An account whose shell can't run commands gets the Bash login used before."""
    proof = ["/usr/bin/python3", "-I", "-B", str(entry), "prove", "--installed"]
    shell = pwd.getpwnam(agent_user).pw_shell
    if not shell or os.path.basename(shell) in ("nologin", "false") or not os.access(shell, os.X_OK):
        return ["sudo", "-u", agent_user, "-H", "--", "bash", "-lc", " ".join(proof)]
    return ["sudo", "-i", "-u", agent_user, "--", *proof]


def prove(paths: Paths, agent_user: str, log: Log) -> bool:
    cmd = proof_command(agent_user, paths.lib / "bin" / "agent-guard")
    run = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    for line in (run.stdout + run.stderr).splitlines():
        log("  ", line)
    return run.returncode == 0


def prepare_install(args, paths: Paths) -> argparse.Namespace:
    """Everything install needs to know before it changes anything. It only reads."""
    # Read, not imported: the installer runs isolated (python3 -I). Checked before the package or the state changes.
    version = re.search(r'^VERSION = "([^"]+)"$', (SOURCE / "agentguard" / "__init__.py").read_text(encoding="utf-8"), re.M)
    if not version:
        raise RuntimeError("agentguard/__init__.py sets no VERSION")
    current = read_text(paths.config)
    policy = json.loads(current) if current is not None else None
    if policy is not None and not isinstance(policy, dict):
        raise ValueError(f"{paths.config} is not a JSON object")
    return argparse.Namespace(version=version.group(1), user=pwd.getpwnam(args.agent_user), policy=policy,
                              enforce_paths=[p for p in (args.enforce_paths or "").split(":") if p])


def not_asked(env) -> str | None:
    """Why the question isn't shown here: the switches usage.consent reads, apart from root (this runs as root), or an
    agent's session, which `agent-guard telemetry on` refuses too."""
    if env.get("DO_NOT_TRACK", "") not in ("", "0"):
        return "DO_NOT_TRACK is set"
    if env.get("AGENT_GUARD_TELEMETRY", "").strip().lower() in ("0", "false", "off", "no"):
        return "AGENT_GUARD_TELEMETRY turns it off"
    if env.get("CI", "").strip().lower() not in ("", "0", "false"):
        return "CI is set"
    agent = next((name for name in AGENT_SESSION if env.get(name)), None)
    if agent:
        return (f"{agent} is set, so this runs inside an agent session: run the installer from your own terminal, outside the "
                "agent, to be asked")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return "no terminal"
    return None


def ask_telemetry(args, prep) -> tuple[bool | None, str]:
    """The answer to store (None: store nothing) and the log's first line. Ctrl-C reaches the caller as KeyboardInterrupt."""
    if prep.policy is not None and "telemetry" in prep.policy:  # --no-telemetry answers only a question still open
        return None, f"telemetry: not asked (the policy says {json.dumps(prep.policy['telemetry'])})"
    if args.no_telemetry:
        return False, "telemetry: no (--no-telemetry)"
    reason = not_asked(os.environ)
    if reason:
        return None, f"telemetry: not asked ({reason})"
    sys.stdout.write(QUESTION.format(version=prep.version))
    sys.stdout.flush()
    if not select.select([sys.stdin], [], [], args.prompt_timeout)[0]:
        print()
        return False, "telemetry: no (no answer)"
    yes = sys.stdin.readline().strip().lower() in ("y", "yes")
    return yes, f"telemetry: {'yes' if yes else 'no'} (asked)"


def store_answer(paths: Paths, prep, args, answer: bool) -> None:
    """The run's first change: the answer in the policy, or on a new host the whole policy install would write. The
    policy is read again here: the question may have waited a minute, and a change made meanwhile stays."""
    current = read_text(paths.config)
    policy = json.loads(current) if current is not None else new_policy(paths, prep.user.pw_dir, prep.enforce_paths, args.mode)
    atomic_write(paths.config, json.dumps({**policy, "telemetry": answer}, indent=2) + "\n")


def cmd_install(args, paths: Paths, log: Log, prep) -> int:
    version, user, enforce_paths = prep.version, prep.user, prep.enforce_paths
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    state = load_state(paths)
    for client, target in paths.registrations.items():
        if client not in state["originals"]:  # first touch only: a reinstall never overwrites the original
            state["originals"][client] = {"existed": target.is_file(), "content": read_text(target)}
    paths.state.mkdir(parents=True, exist_ok=True)
    atomic_write(paths.state_file, json.dumps(state, indent=2) + "\n", 0o600)
    staged = install_package(paths, stamp, log)
    cfg = write_config(paths, user.pw_dir, enforce_paths, args.mode, log)
    hook = f"/usr/bin/python3 -I -B {paths.system(paths.lib / 'bin' / 'agent-guard')} hook --config {paths.system(paths.config)}"
    # Each command names its client (hook pre --client codex), so the usage report can tell the two apart.
    plan = {c: registration(read_text(paths.registrations[c]), c, hook) for c in paths.registrations}
    before = write_registrations(paths, plan, log)
    # Each folder the install makes or writes in ends 0755, whatever made it: another umask, or an earlier install's.
    for folder in (paths.etc, paths.rules_d, paths.state, *(target.parent for target in paths.registrations.values())):
        os.chmod(folder, 0o755)
    try:
        proved = args.skip_prove or prove(paths, args.agent_user, log)
    except Exception as exc:  # a proof that times out or can't start proves nothing either
        log(f"activation proof raised {type(exc).__name__}: {exc}")
        proved = False
    for line in bytecode(paths.lib):  # as the proof's hook calls left it
        log(line)
    if not proved:
        log("activation proof FAILED: rolling back the registrations")
        restore(paths, before, log)
        return 1
    state["installs"].append({"at": stamp, "version": version,
                              "files": len(staged), "mode": cfg.get("mode")})
    atomic_write(paths.state_file, json.dumps(state, indent=2) + "\n", 0o600)
    log(f"done. effective mode: {cfg.get('mode')}; enforce paths: {cfg.get('enforce_paths')}; proof: "
        + ("skipped (--skip-prove)" if args.skip_prove else "passed"))
    return 0


def cmd_undo(args, paths: Paths, log: Log) -> int:
    state = load_state(paths)
    for client, target in paths.registrations.items():
        text = read_text(target)
        if text is None:
            continue
        data = strip_ours(json.loads(text))
        original = state["originals"].get(client, {})
        if not data and not original.get("existed", True):
            target.unlink()
            log("removed", target, "(agent-guard created it)")
        else:
            atomic_write(target, json.dumps(data, indent=2) + "\n")
            log("cleaned", target)
    caches = sorted(paths.lib.rglob("__pycache__"))
    for cache in caches:
        shutil.rmtree(cache)
    log("removed the bytecode from", paths.lib, f"({len(caches)} folders)")
    if args.purge:
        for p in (paths.lib, paths.etc, paths.state):
            shutil.rmtree(p, ignore_errors=True)
            log("purged", p)
    else:
        log("left", paths.lib, "and", paths.config, "in place (use --purge to remove them)")
    return 0


def cmd_status(args, paths: Paths, log: Log) -> int:
    cfg = json.loads(read_text(paths.config) or "{}")
    for client, target in paths.registrations.items():
        text = read_text(target)
        ours = text is not None and MARK in text
        log(f"{client}: {'registered' if ours else 'not registered'} in {target}")
    log(f"mode: {cfg.get('mode', 'not configured')}; enforce paths: {cfg.get('enforce_paths')}")
    setting = json.dumps(cfg["telemetry"]) if "telemetry" in cfg else "not asked"
    log(f"telemetry: {'on' if cfg.get('telemetry') is True else 'off'} (policy: {setting})")
    for line in bytecode(paths.lib):
        log(line)
    return 0


def main() -> int:
    os.umask(0o022)  # what every file and folder the installer makes starts from, whatever the caller's umask
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("action", choices=["install", "undo", "status"])
    p.add_argument("--agent-user", default="dev")
    p.add_argument("--enforce-paths", help="colon-separated; default: the agent user's home (new config only)")
    p.add_argument("--mode", choices=["warn", "enforce"], help="set the policy mode (default: warn for a new config, else unchanged)")
    p.add_argument("--purge", action="store_true", help="undo: also remove the package, policy and state")
    p.add_argument("--no-telemetry", action="store_true",
                   help="install: answer no to the usage report without asking, unless the policy holds an answer "
                        "(for scripted and fleet installs)")
    p.add_argument("--root", default="/", help=argparse.SUPPRESS)
    p.add_argument("--skip-prove", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--prompt-timeout", type=float, help=argparse.SUPPRESS)
    args = p.parse_args()
    testing = args.root != "/"
    if not testing and os.geteuid() != 0:
        print("run as root (sudo)", file=sys.stderr)
        return 1
    if (args.skip_prove or args.prompt_timeout is not None) and not testing:
        print("--skip-prove and --prompt-timeout are for tests only", file=sys.stderr)
        return 1
    if args.prompt_timeout is None:
        args.prompt_timeout = 60
    paths = Paths(args.root)
    first = None
    if args.action == "install":  # the question comes before any change, the log included
        prep = prepare_install(args, paths)
        try:
            answer, first = ask_telemetry(args, prep)
        except KeyboardInterrupt:
            store_answer(paths, prep, args, False)
            print("\ntelemetry: no (interrupted); install stopped")
            return 130
        if answer is not None:
            store_answer(paths, prep, args, answer)
    log = Log(paths.logs)
    if first:
        log(first)
    log(f"== agent-guard {args.action} on {os.uname().nodename}, log {log.path}")
    if args.action == "install":
        return cmd_install(args, paths, log, prep)
    return {"undo": cmd_undo, "status": cmd_status}[args.action](args, paths, log)


if __name__ == "__main__":
    sys.exit(main())
