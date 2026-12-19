"""What kind of file a path is, and where repositories begin."""
from __future__ import annotations

import fnmatch
import os
import re
import selectors
import signal
import stat
import subprocess
import sysconfig
import time

from .config import DEFAULTS, HOME, SYSTEM_CONFIG, USER_CONFIG, config_path

CODE_EXT = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs",
            ".java", ".kt", ".swift", ".rb", ".php", ".cs", ".sql", ".sh", ".bash"}
JS_EXT = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
TS_EXT = {".ts", ".tsx", ".mts", ".cts"}
HASH_COMMENT_EXT = {".py", ".rb", ".sh", ".bash"}
C_LIKE_EXT = JS_EXT | {".go", ".rs", ".java", ".kt", ".swift", ".cs", ".php"}
LANGUAGES = {"js": JS_EXT, "ts": TS_EXT, "py": {".py"}, "sh": {".sh", ".bash"}, "go": {".go"},
             "rs": {".rs"}, "sql": {".sql"}, "code": CODE_EXT}

TEST_RE = re.compile(r"(^|/)(__tests__|__mocks__|tests?|spec|e2e|fixtures?)/|\.(test|spec|e2e)\.[cm]?[jt]sx?$"
                     r"|(^|/)test_[^/]*\.py$|_test\.(py|go)$|(^|/)conftest\.py$")
GENERATED_RE = re.compile(r"\.gen\.|(^|/)(node_modules|dist|build|vendor|generated|__generated__|\.turbo)/"
                          r"|\.min\.js$|(^|/)(pnpm-lock\.yaml|package-lock\.json|yarn\.lock)$")
GATE_CONFIG_RES = [re.compile(p) for p in (
    r"(^|/)tsconfig[^/]*\.json$", r"(^|/)\.(eslint|oxlint)rc[^/]*$", r"(^|/)eslint\.config\.[cm]?[jt]s$",
    r"(^|/)biome\.jsonc?$", r"(^|/)\.(eslint|prettier|stylelint)ignore$",
    r"(^|/)(vitest|jest|playwright|vite)([._-][^/]*)?\.(config|workspace)\.[cm]?[jt]s$",
    r"(^|/)\.dependency-cruiser\.[cm]?js$", r"(^|/)lefthook(-local)?\.ya?ml$", r"(^|/)\.(husky|githooks)/",
    r"(^|/)\.github/(workflows|rulesets)/", r"(^|/)CODEOWNERS$", r"(^|/)turbo\.json$", r"(^|/)sgconfig\.ya?ml$", r"(^|/)tools/ast-grep/",
    r"(^|/)knip\.(json|jsonc|[cm]?[jt]s)$", r"(^|/)stryker\.[^/]*$", r"(^|/)(codecov\.ya?ml|\.c8rc[^/]*|\.nycrc[^/]*)$",
    r"(^|/)(pytest\.ini|setup\.cfg|tox\.ini|\.coveragerc|mypy\.ini|\.?ruff\.toml|pyproject\.toml)$",
    r"(^|/)package\.json$", r"(^|/)pnpm-(lock|workspace)\.yaml$", r"(^|/)\.npmrc$", r"(^|/)renovate\.json$",
    r"(^|/)commitlint\.config\.[cm]?js$",
)]
PROJECT_GUARD_RE = re.compile(r"(^|/)\.claude/settings[^/]*\.json$|(^|/)\.codex/(hooks\.json|config\.toml)$"
                              r"|(^|/)\.config/agent-guard(/|$)|(^|/)agent-guard\.json$")


def ext_of(path: str) -> str:
    return os.path.splitext(path)[1].lower()


def norm(path: str) -> str:
    return path.replace("\\", "/")


def is_test(path: str) -> bool:
    return bool(TEST_RE.search(norm(path)))


def is_generated(path: str) -> bool:
    return bool(GENERATED_RE.search(norm(path)))


def is_gate_config(path: str) -> bool:
    p = norm(path)
    return not GENERATED_RE.search(p) and any(r.search(p) for r in GATE_CONFIG_RES)


def package_guard_paths(package: str) -> list[str]:
    """agent-guard's own code. A source checkout, or the team install's lib directory, holds bin/agent-guard beside the
    package: guard that whole folder. A wheel puts the package in site-packages, beside unrelated modules: guard only
    the package and the launcher, in the scripts folder of the default or the user install scheme."""
    parent = os.path.dirname(package)
    if os.path.isfile(os.path.join(parent, "bin", "agent-guard")):
        return [parent]
    # The two usual scripts folders, not the wheel's RECORD, which every hook call would have to read. A launcher put
    # elsewhere, with --prefix or --target, is not guarded.
    return [package, os.path.join(sysconfig.get_path("scripts"), "agent-guard"),
            os.path.join(sysconfig.get_path("scripts", f"{os.name}_user"), "agent-guard")]


PACKAGE_PATHS = package_guard_paths(os.path.dirname(os.path.realpath(__file__)))


GUARD_MEMO: dict[tuple, list[str]] | None = None  # while shell.shell_findings reads a command: guard_paths by its input
PROJECT_LINKS: list[tuple[str, str]] = []  # for the tool call being checked: see project_links
PROJECT_DIRS: list[str] = []  # for the tool call being checked: see project_links


def project_links(cwd: str) -> tuple[list[tuple[str, str]], list[str]]:
    """The .claude and .codex in cwd and each folder above it, where a client reads a project's settings, whether there or
    not, as written and with their folder's links followed; and those that are links, as (where it leads, the link): the
    files in the folder it leads to are the project's settings too."""
    links, dirs, d = [], [], os.path.abspath(cwd)
    while True:
        for name in (".claude", ".codex"):
            p = os.path.join(d, name)
            dirs += dict.fromkeys((p, os.path.join(os.path.realpath(d), name)))
            if os.path.islink(p):
                links.append((os.path.realpath(p), p))
        if os.path.dirname(d) == d:
            return links, dirs
        d = os.path.dirname(d)


def holds_guard(path: str, cfg: dict, follow: bool = False, whole: bool = True) -> bool:
    """path is a guard path, a project's .claude or .codex (see project_links) or where its link leads, or (whole) a
    folder above one that exists: removing, moving, creating or replacing it, or changing its mode or owner, can turn
    the guard off. whole: else the command writes into path, a folder, and what lands in it may replace a guard file.
    follow: where a last link leads counts too, as chmod follows it and rm doesn't."""
    memo = GUARD_MEMO if GUARD_MEMO is not None else {}  # while a command is read, worked out once
    if ("marks",) not in memo:
        guards, targets = guard_paths(cfg), [t for t, _ in PROJECT_LINKS]
        above = set()
        for m in [*guards, *targets, *(p for p in PROJECT_DIRS if os.path.lexists(p))]:
            while os.path.dirname(m) != m:
                m = os.path.dirname(m)
                above.add(m)
        memo[("marks",)] = [{*guards, *PROJECT_DIRS, *targets}, above]
    exact, above = memo[("marks",)]
    return any(f in exact or (whole and f in above) for f in {os.path.normpath(path), *([os.path.realpath(path)] if follow else [])})


def guard_paths(cfg: dict) -> list[str]:
    paths = [*PACKAGE_PATHS, config_path(), os.path.dirname(SYSTEM_CONFIG), os.path.join(HOME, ".config", "agent-guard"),
             os.path.join(HOME, ".claude", "settings.json"), os.path.join(HOME, ".claude", "settings.local.json"),
             os.path.join(HOME, ".codex", "hooks.json"), os.path.join(HOME, ".codex", "config.toml"),
             "/etc/claude-code", "/etc/codex"]
    paths += [os.path.expanduser(p) for p in [*cfg.get("guard_paths", []), cfg.get("_path")] if p]  # and a --config policy
    # Verdicts, refusal counters and the event log: an agent that deletes its verdict would pass as done.
    paths += [os.path.expanduser(cfg.get(k) or DEFAULTS[k]) for k in ("state_dir", "log")]
    # Each where it leads, where it is (its folder followed): removing a link is judged by where the link is, and as
    # written: removing or replacing a link to a folder on the way (~/.claude -> dotfiles/claude) counts too.
    forms = lambda: list(dict.fromkeys(f for p in paths for f in (
        os.path.realpath(p), os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p)), os.path.normpath(p))))
    if GUARD_MEMO is None:
        return forms()
    if tuple(paths) not in GUARD_MEMO:
        GUARD_MEMO[tuple(paths)] = forms()
    return GUARD_MEMO[tuple(paths)]


def policy_files(cfg: dict) -> set[str]:
    """The policy files the hooks may load, where they lead."""
    return {os.path.realpath(os.path.expanduser(p)) for p in (SYSTEM_CONFIG, USER_CONFIG, config_path(), cfg.get("_path")) if p}


def is_policy_path(path: str, cfg: dict, whole: bool = False) -> bool:
    """path is a policy file the hooks may load, where it leads (whole: or a folder above one): what is written there
    decides whether the usage report is on."""
    real, policies = os.path.realpath(os.path.expanduser(path)), policy_files(cfg)
    return real in policies or (whole and any(p.startswith(real.rstrip(os.sep) + os.sep) for p in policies))


def near_policy(path: str, cfg: dict) -> bool:
    """path is a policy's folder or the folder above that (~/.config, /etc), where it leads: a tree written there may put
    a policy in place. A folder further up, ~ or /, holds too much else to count. A glob in path's last part counts for
    each folder it may match."""
    folders = {f for p in policy_files(cfg) for f in (os.path.dirname(p), os.path.dirname(os.path.dirname(p)))}
    head, tail = os.path.split(os.path.expanduser(path).rstrip(os.sep))
    if re.search(r"[*?\[]", tail):
        real = os.path.realpath(head or os.sep)
        return any(os.path.dirname(f) == real and fnmatch.fnmatchcase(os.path.basename(f), tail) for f in folders)
    return os.path.realpath(os.path.expanduser(path)) in folders


def is_guard_path(path: str, cfg: dict, follow: bool = True) -> bool:
    """follow: a link counts where it leads, as a write through it does; else where it is, as removing it does."""
    if not path:
        return False
    head, tail = os.path.split(os.path.expanduser(path))
    rp = os.path.realpath(os.path.join(head, tail)) if follow or tail in ("", ".", "..") else os.path.join(os.path.realpath(head), tail)
    if PROJECT_GUARD_RE.search(norm(rp)) or PROJECT_GUARD_RE.search(norm(os.path.normpath(os.path.expanduser(path)))):
        return True  # where it leads, and as written: a project's .claude may be a link to a folder elsewhere
    if any(rp.startswith(target + os.sep) and PROJECT_GUARD_RE.search(norm(link + rp[len(target):])) for target, link in PROJECT_LINKS):
        return True  # in the folder a project's .claude link leads to, as if written through the link
    return any(rp == g or rp.startswith(g + os.sep) for g in guard_paths(cfg))


_REPO_CACHE: dict[str, str | None] = {}


def is_git_marker(dot_git: str) -> bool:
    """A real work tree marker: a .git directory with a HEAD, or a .git file pointing at a git dir.
    An empty or stray .git (as in /tmp/.git) does not make its directory a repository."""
    if os.path.isdir(dot_git):
        return os.path.isfile(os.path.join(dot_git, "HEAD"))
    if os.path.isfile(dot_git):
        try:
            with open(dot_git, encoding="utf-8", errors="replace") as fh:
                return fh.read(8) == "gitdir: "
        except OSError:
            return False
    return False


def repo_root(path: str) -> str | None:
    """The work tree holding path (a directory with .git), or None for scratch files outside any repository."""
    d = os.path.abspath(path) if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
    seen = []
    while True:
        if d in _REPO_CACHE:
            root = _REPO_CACHE[d]
            break
        seen.append(d)
        if is_git_marker(os.path.join(d, ".git")):
            root = d
            break
        parent = os.path.dirname(d)
        if parent == d:
            root = None
            break
        d = parent
    for x in seen:
        _REPO_CACHE[x] = root
    return root


GIT_OUTPUT_CAP = 2 * 1024 * 1024
_git_deadline: float | None = None  # start_git_budget: the git calls of one hook call share one time budget
# A hook call's time to check a tool call. A harness lets the call through when its hook runs past its timeout (the
# installer sets 10 s), so the hook refuses a command it can't finish checking in this time, which leaves a margin.
HOOK_SECONDS = 6.0
_deadline: float | None = None  # start_deadline: when the hook call's time runs out
_git_busy = False  # git_run is starting or stopping git, which the alarm must not leave running (see _ring)
_live_git: subprocess.Popen | None = None  # the git git_run runs: in_time stops it if a ring came before git_run's stop
PATH_MAX = 4096  # the longest path Linux looks up (see resolve)


class DeadlinePassed(BaseException):
    """The hook call ran out of time to check: the call is refused as too large to check, a finding like any other, not
    handled as an internal error is. Not an Exception, so no except Exception on the way catches it."""


class Unreadable(DeadlinePassed):
    """In a hook call, a file the check must read can't be: refused like a call too large to check, with this reason."""


def start_deadline() -> None:
    """Start a hook call's clock: its checks (see in_time) end HOOK_SECONDS from now, and its git calls by then, within 5 s."""
    global _deadline
    _deadline = time.monotonic() + HOOK_SECONDS
    start_git_budget(min(5.0, HOOK_SECONDS))


def _ring(signum, frame) -> None:
    if not _git_busy:  # else the timer's next ring, 0.05 s on, raises
        raise DeadlinePassed


def in_time(check, *args):
    """check(*args), which raises DeadlinePassed once the hook call's time has run out, also inside one long regex search
    or glob: a SIGALRM timer, which rings again every 0.05 s, as a ring inside a finalizer such as __del__ is lost. The
    timer is off, and SIGALRM's old handler back, before the code after it writes anything."""
    if _deadline is None or not hasattr(signal, "setitimer"):  # outside a hook call (replay, scan), or no timers
        return check(*args)
    left = _deadline - time.monotonic()
    if left <= 0:
        raise DeadlinePassed
    old = signal.signal(signal.SIGALRM, _ring)
    try:
        signal.setitimer(signal.ITIMER_REAL, left, 0.05)
        return check(*args)
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        finally:
            signal.signal(signal.SIGALRM, old)
            if _live_git is not None:
                _stop_git(_live_git)


def start_git_budget(seconds: float = 5.0) -> None:
    global _git_deadline
    _git_deadline = time.monotonic() + seconds


def git_timeout() -> float:
    """Seconds the next git call may take: what is left of the hook call's budget, or 5 outside a hook call. Raises
    TimeoutExpired once the budget is spent, so each caller takes its own answer for a git that can't say."""
    left = 5.0 if _git_deadline is None else _git_deadline - time.monotonic()
    if left <= 0:
        raise subprocess.TimeoutExpired("git", 0)
    return left


def _stop_git(p: subprocess.Popen) -> None:
    """Kill git's process group unless git has been reaped, as its id may be another's by then, and reap it."""
    global _live_git
    if p.returncode is None:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:  # the group is gone already, or git did not lead one
            p.kill()
    p.stdout.close()
    p.wait()
    _live_git = None


def git_run(args: list[str], cap: int = GIT_OUTPUT_CAP) -> tuple[int, bytes] | None:
    """Every git call the hook makes: git's exit code and output, or None when it doesn't finish within the hook call's
    budget or writes more than cap bytes. Inherited GIT_* settings (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, GIT_CONFIG_*)
    can't point it at another repository. It reads neither the system nor the global config, runs no fsmonitor, checks
    no signature, fetches nothing (no lazy fetch, no transport) and takes no locks. It runs in a process group of its
    own, which is killed at the deadline, at the cap or on any exception: a program that git starts and that holds the
    pipe can't keep the hook waiting."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # An empty GIT_ALLOW_PROTOCOL allows no transport, a helper's own name (git-remote-<name>) too, whatever the config.
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0",
               GIT_ALLOW_PROTOCOL="")
    global _git_busy, _live_git
    p, out, done = None, bytearray(), False
    try:
        deadline = time.monotonic() + git_timeout()
        # A repository's protocol.<name>.allow beats protocol.allow, so each transport is denied by name as well.
        deny = [a for p in ("file", "git", "ssh", "http", "https", "ext") for a in ("-c", f"protocol.{p}.allow=never")]
        git = ["git", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false", "-c", "protocol.allow=never", *deny, *args]
        _git_busy = True
        try:
            p = _live_git = subprocess.Popen(git, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                             env=env, start_new_session=True)
        finally:
            _git_busy = False
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout, selectors.EVENT_READ)
            while len(out) <= cap:
                left = deadline - time.monotonic()
                if left <= 0 or not sel.select(left):
                    break
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    done = True
                    break
                out += chunk
        if done:
            p.wait(max(0.0, deadline - time.monotonic()))
    except (OSError, ValueError, subprocess.SubprocessError):
        done = False
    finally:  # also when the hook call's time runs out (DeadlinePassed), which waits until git is killed and reaped
        _git_busy = True
        try:
            if p is not None:
                _stop_git(p)
        finally:
            _git_busy = False
    return (p.returncode, bytes(out)) if done else None


def git_output(args: list[str], cap: int = GIT_OUTPUT_CAP) -> str | None:
    """git's output, or None when git fails, runs out of time or writes more than cap bytes."""
    r = git_run(args, cap)
    return r[1].decode("utf-8", "replace") if r and r[0] == 0 else None


def is_tracked(path: str) -> bool:
    root = repo_root(path)
    if not root or not os.path.exists(path):
        return False
    r = git_run(["-C", root, "ls-files", "--error-unmatch", "--", os.path.relpath(path, root)])
    return r is None or r[0] == 0  # a git that can't say counts the file as committed


def resolve(path: str, cwd: str) -> str:
    """path from cwd. Checking a path (repo_root, realpath) takes time and memory that grow with its length times its
    depth: in a hook call, one that costs more than the deepest path Linux looks up raises DeadlinePassed."""
    path = os.path.expanduser(path)
    path = path if os.path.isabs(path) else os.path.normpath(os.path.join(cwd or os.getcwd(), path))
    if _deadline is not None and len(path) * path.count("/") > PATH_MAX * PATH_MAX // 2:
        raise DeadlinePassed
    return path


def resolve_all(path: str, cwd: str, follow: bool = False) -> list[str]:
    """resolve's path, and the one the kernel finds when it differs: the folders on the way with their symlinks and ..
    followed in turn (lnk/../x is x beside lnk's target), and the last component as written (rm removes a link, not
    what it points to). follow: a write through a last link (echo x > lnk) reaches where it leads too."""
    lexical = resolve(path, cwd)
    head, tail = os.path.split(os.path.join(cwd or os.getcwd(), os.path.expanduser(path)))
    real = os.path.realpath(os.path.join(head, tail)) if tail in ("", ".", "..") else os.path.join(os.path.realpath(head), tail)
    return list(dict.fromkeys((lexical, real, *([os.path.realpath(os.path.join(head, tail))] if follow else []))))


READ_CAP = 16 << 20  # in a hook call, a file past this many bytes is too large to check


def read_file(path: str, decides: bool = False) -> str:
    """A file's text, "" if it can't be opened. Opened without waiting (a FIFO) and looked at before it is read: a
    device, FIFO or socket holds no file content (/dev/zero would fill memory faster than the timer can stop it), and
    neither does a folder. decides: what it holds decides the check (a patch, the names xargs reads, a copy's source),
    so in a hook call one that isn't a regular file, other than /dev/null or a folder, can't be checked: Unreadable. Else
    it is what a write replaces, which on a device is no file. In a hook call a regular file over READ_CAP, or that grows
    past it while read, is Unreadable too; at most READ_CAP + 1 bytes are read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except (OSError, ValueError):
        return ""
    try:
        st, cap = os.fstat(fd), READ_CAP if _deadline is not None else None
        if not stat.S_ISREG(st.st_mode):
            if decides and cap and not stat.S_ISDIR(st.st_mode) and st.st_rdev != os.stat(os.devnull).st_rdev:
                raise Unreadable(f" This command reads {path[:256]}, which isn't a regular file, so the hook can't check what "
                                 "it holds.")
            return ""
        large = Unreadable(f" This command reads {path[:256]}, which is over {READ_CAP >> 20} MiB, too large to check: "
                           "split the change, or leave that file out of it.")
        if cap is not None and st.st_size > cap:  # before reading it: a sparse file may be any size
            raise large
        chunks, size = [], 0
        while (cap is None or size <= cap) and (chunk := os.read(fd, 1 << 20 if cap is None else min(1 << 20, cap + 1 - size))):
            chunks.append(chunk)
            size += len(chunk)
        if cap is not None and size > cap:  # it grew while read, or its size says less than it holds (/proc)
            raise large
    except OSError:
        return ""
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")  # as open() reads text


def added_lines(old: str, new: str) -> list[tuple[int | None, str]]:
    """Lines in new that old lacks (multiset difference), with new's line numbers."""
    pool: dict[str, int] = {}
    for ln in old.splitlines():
        pool[ln] = pool.get(ln, 0) + 1
    out = []
    for i, ln in enumerate(new.splitlines(), 1):
        if pool.get(ln):
            pool[ln] -= 1
        else:
            out.append((i, ln))
    return out


def split_comment(line: str, ext: str) -> tuple[str, str | None]:
    """Return (code part, comment text or None) for one line, skipping comment markers inside quotes."""
    stripped = line.lstrip()
    if ext in C_LIKE_EXT and stripped.startswith(("/*", "*")):
        return "", stripped.lstrip("/*").rstrip("*/")
    if ext in HASH_COMMENT_EXT and stripped.startswith("#!"):
        return line, None
    marker = "#" if ext in HASH_COMMENT_EXT else "--" if ext == ".sql" else "//" if ext in C_LIKE_EXT else None
    if marker is None:
        return line, None
    quote, i = None, 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif line.startswith(marker, i) and not (marker == "//" and i > 0 and line[i - 1] == ":"):
            return line[:i], line[i + len(marker):]
        i += 1
    return line, None


def tracked_under(path: str) -> list[str] | None:
    """The tracked files under a directory, as paths from its repository's root; None when git can't say."""
    root = repo_root(path)
    if not root:
        return []
    r = git_run(["-C", root, "ls-files", "-z", "--", os.path.relpath(path, root)])
    return r[1].decode("utf-8", "replace").split("\0")[:-1] if r and r[0] == 0 else None


HUNK_RE = re.compile(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def _header_path(raw: str, prefix: str, strip: int | None = None) -> str:
    """The path on a ---/+++ line: without diff -u's timestamp, quotes, and git's a/ or b/, or the strip leading
    components that -p<strip> removes."""
    path = raw[4:].split("\t")[0].strip().strip('"')
    if strip is not None:
        return path if path == "/dev/null" else "/".join(path.split("/")[strip:])
    return path[len(prefix):] if path.startswith(prefix) else path


def parse_patch(text: str, strip: int | None = None) -> list[dict]:
    """Patch text (apply_patch format or unified diff) as [{path, old, new, deleting, adding, moved_from}]. A deleted
    file keeps its own path, not /dev/null; a rename or move gives the path it moved from. A unified hunk ends after the
    lines its @@ header counts, so a hunk line that reads like a header (an added "++ x") stays content. strip: the -p
    of git apply or patch; without it, git's a/ and b/ are removed."""
    files: list[dict] = []
    cur: dict | None = None
    codex = fresh = False  # inside an apply_patch file section; between a diff --git line and its first hunk
    minus, git_old = "", ""  # the path on the last --- line; the old path on the diff --git line
    left = [0, 0]  # old and new lines the current unified hunk still holds

    def start(path: str, **kw) -> dict:
        entry = {"path": path, "old": [], "new": [], "deleting": False, "adding": False, "moved_from": "", **kw}
        files.append(entry)
        return entry

    for raw in text.splitlines():
        if cur is not None and (left[0] > 0 or left[1] > 0):
            if raw.startswith(("+", "-", " ")) or not raw:
                side = {"+": 1, "-": 0}.get(raw[:1])
                for i in ((0, 1) if side is None else (side,)):
                    left[i] -= 1
                if side is not None:
                    cur["new" if side else "old"].append(raw[1:])
                continue
            if raw.startswith("\\"):
                continue
            left = [0, 0]  # the hunk ended early: read this line as a header
        m = re.match(r"\*\*\* (Add|Update|Delete) File: (.+)$", raw)
        if m:
            cur, codex = start(m.group(2).strip(), deleting=m.group(1) == "Delete", adding=m.group(1) == "Add"), True
            continue
        if raw.startswith("*** Move to: ") and cur is not None and codex:
            cur["moved_from"], cur["path"] = cur["path"], raw[13:].strip()
            continue
        if raw.startswith("*** "):
            if raw.startswith(("*** Begin Patch", "*** End Patch")):
                cur, codex = None, False
            continue
        if codex:  # apply_patch sections have no other headers
            if cur is not None and raw[:1] in "+-" and raw:
                cur["new" if raw[0] == "+" else "old"].append(raw[1:])
            continue
        m = re.match(r'diff --git "?a/(.*?)"? "?b/(.*?)"?$', raw)
        if m or raw.startswith("diff --git "):
            git_old, git_new = (m.group(1), m.group(2)) if m else ("", "")
            if m and strip is not None:
                git_old, git_new = ("/".join(f"{side}/{x}".split("/")[strip:]) for side, x in (("a", git_old), ("b", git_new)))
            cur, fresh, minus = start(git_new), True, ""
            continue
        if cur is not None and fresh:
            if raw.startswith("deleted file mode"):
                cur["deleting"], cur["path"] = True, git_old or cur["path"]
                continue
            if raw.startswith("new file mode"):
                cur["adding"] = True
                continue
            if raw.startswith(("rename from ", "rename to ", "copy to ")):
                name = raw.split(" ", 2)[2].strip().strip('"')
                if strip:  # these headers carry no a/ or b/, so git strips one component fewer than -p says
                    name = "/".join(name.split("/")[strip - 1:])
                cur["moved_from" if raw.startswith("rename from ") else "path"] = name
                continue
        if raw.startswith("--- "):
            minus = _header_path(raw, "a/", strip)
            continue
        if raw.startswith("+++ "):
            plus = _header_path(raw, "b/", strip)
            if not (cur is not None and fresh):
                cur = start(plus)
            fresh = False
            if plus == "/dev/null":
                cur["deleting"], cur["path"] = True, minus if minus and minus != "/dev/null" else cur["path"]
            else:
                cur["path"], cur["adding"] = plus, cur["adding"] or minus == "/dev/null"
            continue
        m = HUNK_RE.match(raw)
        if m:
            left, fresh = [int(m.group(1) or 1), int(m.group(2) or 1)], False
            continue
        if cur is None or raw.startswith("@@"):
            continue
        if raw.startswith("+"):  # a hunk without line counts
            cur["new"].append(raw[1:])
        elif raw.startswith("-"):
            cur["old"].append(raw[1:])
    return [{**f, "old": "\n".join(f["old"]), "new": "\n".join(f["new"])} for f in files]
