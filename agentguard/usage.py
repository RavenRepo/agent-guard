"""The hook's side of the opt-in usage report (docs/TELEMETRY.md). Every tool call loads this module, so it imports only
modules the hook has already loaded, and it never connects: agentguard/telemetry.py sends, in a process of its own."""
from __future__ import annotations

import errno
import fcntl
import json
import os
import signal
import stat
import sys
import time

from . import VERSION, self_command
from . import config as C

OFF_VALUES = ("0", "false", "off", "no")
LINE_MAX = 4096         # bytes in one spool line; the largest possible line is about 1.5 KB
SPOOL_MAX = 1 << 20     # bytes in one day's spool file
COUNT_MAX = 999         # per rule and disposition, in one line
NULL = os.devnull       # the sender's stdin, stdout and stderr
# A FIFO or a stalled file must not hold the hook past its client's timeout, and a symlink must not redirect a write.
SAFE = os.O_NOFOLLOW | os.O_NONBLOCK


class Unsafe(OSError):
    """A telemetry folder or file that isn't this user's alone: another kind of file, another user's, or one others can
    write. It is never read or written."""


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
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK, 0o666)
        try:
            os.write(fd, (json.dumps(record) + "\n").encode())
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return  # neither the report nor the event log can be written: nothing records this failure (a stated limit)


def folder(cfg: dict) -> str:
    return os.path.join(os.path.expanduser(cfg.get("state_dir") or C.DEFAULTS["state_dir"]), "telemetry")


def today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def checked(fd: int, kind, what: str) -> int:
    """fd, if it is of this kind (stat.S_ISDIR, stat.S_ISREG), owned by this user and not writable by anyone else."""
    info = os.fstat(fd)
    if kind(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022:
        return fd
    os.close(fd)
    raise Unsafe(f"{what} isn't this user's alone")


def open_folder(path: str, create: bool = False) -> int:
    """The telemetry folder as a directory descriptor, opened without following a link (made first, 0700, with create).
    Its files are opened relative to it (open_entry), so no link swapped in along the way redirects a read or a write."""
    if create:
        os.makedirs(path, mode=0o700, exist_ok=True)
    return checked(os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW), stat.S_ISDIR, "the telemetry folder")


def open_entry(dfd: int, name: str, flags: int) -> int:
    """A file of the folder, opened without following a link or waiting on a FIFO, and only if it is a regular file this
    user alone can write: else Unsafe, or the kernel's OSError (ELOOP for a link, ENXIO for a FIFO no one reads)."""
    return checked(os.open(name, flags | SAFE, 0o600, dir_fd=dfd), stat.S_ISREG, name)


def clear(dfd: int, name: str, depth: int = 0) -> None:
    """Remove whatever stands at a name of the folder, never following a link: a file, a link, or a folder planted there
    with what it holds."""
    try:
        os.unlink(name, dir_fd=dfd)
        return
    except OSError:
        if depth > 8 or not stat.S_ISDIR(os.stat(name, dir_fd=dfd, follow_symlinks=False).st_mode):
            raise
    sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
    try:
        for entry in os.listdir(sub):
            clear(sub, entry, depth + 1)
    finally:
        os.close(sub)
    os.rmdir(name, dir_fd=dfd)


def create(dfd: int, name: str, flags: int = os.O_WRONLY) -> int:
    """A new file of the folder (0600), created exclusively: whatever stands at its name, a stale temporary file, a
    planted link or folder, is removed first, never followed."""
    try:
        return os.open(name, flags | os.O_CREAT | os.O_EXCL | SAFE, 0o600, dir_fd=dfd)
    except FileExistsError:
        clear(dfd, name)
        return os.open(name, flags | os.O_CREAT | os.O_EXCL | SAFE, 0o600, dir_fd=dfd)


def open_lock(dfd: int, name: str) -> int:
    """A lock file of the folder, for reading and writing. One that isn't safe to open, a link, a FIFO, a folder or a file
    not this user's alone (see open_entry), is removed and made again: no process holds it, as each opens it with the same
    checks. Any other error is raised, and the lock stays: another process may hold it."""
    try:
        return open_entry(dfd, name, os.O_RDWR | os.O_CREAT)
    except OSError as e:
        if not isinstance(e, Unsafe) and e.errno not in (errno.ELOOP, errno.ENXIO, errno.EISDIR):
            raise
    return create(dfd, name, os.O_RDWR)


def has(dfd: int, name: str) -> bool:
    """Whether the folder holds an entry of this name, of any kind, a link included: nothing is followed."""
    try:
        os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def make_folder(cfg: dict) -> str:
    """The telemetry folder (0700) and its install id, made once consent is on. The id is written whole under a
    temporary name and then linked into place, so no reader sees half an id and a second writer never replaces it. An
    entry already named id stands, whatever it is: the sender reads it only if it is safe (telemetry.read_id)."""
    path = folder(cfg)
    dfd = open_folder(path, create=True)
    try:
        if has(dfd, "id"):
            return path
        tmp = f".id.{os.getpid()}"
        fd = create(dfd, tmp)
        try:
            os.write(fd, (os.urandom(16).hex() + "\n").encode())
        finally:
            os.close(fd)
        try:
            os.link(tmp, "id", src_dir_fd=dfd, dst_dir_fd=dfd)
        except FileExistsError:  # another process linked its id first, and that one stands
            return path
        finally:
            os.unlink(tmp, dir_fd=dfd)
    finally:
        os.close(dfd)
    return path


def append(path: str, line: dict) -> str | None:
    """Append one line to today's spool file under the shared lock, and return why not if it wasn't written. The day is
    chosen while the lock is held: the sender renames closed days under the exclusive lock, so it never renames a file a
    writer still has open. A held lock is waited for about 10 ms, never longer: only a rename or `telemetry off` holds
    it, and a stopped `off` must not stall every tool call."""
    data = (json.dumps(line, separators=(",", ":"), sort_keys=True) + "\n").encode()
    if len(data) > LINE_MAX:
        return "line too long"
    dfd = open_folder(path)
    try:
        lock = open_lock(dfd, "spool.lock")
        try:
            for _ in range(10):
                try:
                    fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(0.001)
            else:
                return "spool locked"
            try:
                fd = open_entry(dfd, f"spool-{today()}.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT)
            except Unsafe:
                return "spool unsafe"
            try:
                if os.fstat(fd).st_size + len(data) > SPOOL_MAX:
                    return "spool full"
                os.write(fd, data)
            finally:
                os.close(fd)
        finally:
            os.close(lock)  # closing the descriptor releases the lock
    finally:
        os.close(dfd)
    return None


def claim(path: str) -> bool:
    """Whether this process is the first today to claim the day's send: one attempt a day, kept even if it fails, so
    unsent days wait on disk for the next day's sender."""
    dfd = open_folder(path)
    try:
        os.close(os.open(f"claim-{today()}", os.O_WRONLY | os.O_CREAT | os.O_EXCL | SAFE, 0o600, dir_fd=dfd))
    except FileExistsError:
        return False
    finally:
        os.close(dfd)
    return True


def sender_argv() -> list[str]:
    """This same copy of agent-guard, with the hook's own isolation flag, as `telemetry send --background`."""
    cmd = self_command()
    return [cmd[0], *(["-I"] if sys.flags.isolated else []), *cmd[1:], "telemetry", "send", "--background"]


def spawn(argv: list[str]) -> int | None:
    """Start the sender detached, and return its pid, or None where it can't be started safely. It gets /dev/null for
    stdin, stdout and stderr and a session of its own, so the client never waits on it; every other inheritable
    descriptor, the client's or native code's, is closed. Linux only: elsewhere there is no /proc/self/fd to list."""
    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        return None
    close = []
    for name in names:  # the hook has one thread, so nothing opens a descriptor between listing and spawning
        fd = int(name)
        if fd > 2:
            try:
                if os.get_inheritable(fd):
                    close.append((os.POSIX_SPAWN_CLOSE, fd))
            except OSError:  # the listing's own descriptor, closed once the listing was read
                continue
    actions = [(os.POSIX_SPAWN_OPEN, 0, NULL, os.O_RDONLY, 0), (os.POSIX_SPAWN_OPEN, 1, NULL, os.O_WRONLY, 0),
               (os.POSIX_SPAWN_OPEN, 2, NULL, os.O_WRONLY, 0), *close]
    signals = (signal.SIGALRM, signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
    try:
        return os.posix_spawn(argv[0], argv, os.environ, file_actions=actions, setsid=True, setsigmask=(), setsigdef=signals)
    except NotImplementedError:  # a Python built without POSIX_SPAWN_SETSID: the sender calls setsid() itself first
        return os.posix_spawn(argv[0], argv, os.environ, file_actions=actions, setsigmask=(), setsigdef=signals)


def note(cfg: dict, line: dict) -> None:
    """Append a line and, for the first line of the UTC day, start the sender. Failures go to the event log."""
    path = make_folder(cfg)
    skipped = append(path, line)
    if skipped and skipped != "spool full":  # a full day is a stated bound, not worth a line per call
        log_error(cfg, skipped)
    if claim(path):
        try:
            if spawn(sender_argv()) is None:
                log_error(cfg, "unsupported: no /proc/self/fd")
        except (OSError, ValueError, NotImplementedError) as exc:  # posix_spawn's own failures: the claim stays
            log_error(cfg, type(exc).__name__)


def hook_line(started: float, client: str | None, tally: dict) -> dict:
    """One hook call: version, client, event, latency in ms, each built-in rule's dispositions, why it couldn't check
    the call and whether the policy or a rule pack had errors. Nothing else from the call is kept."""
    return {"v": VERSION, "c": client or "unknown", "e": tally["event"], "ms": round((time.monotonic() - started) * 1000),
            "r": {rule: [min(n, COUNT_MAX) for n in counts] for rule, counts in sorted(tally.get("rules", {}).items())},
            "f": tally.get("fail_open"), "x": bool(tally.get("config_error"))}


def after_hook(started: float, client: str | None, tally: dict) -> None:
    """Count one hook call in the usage report once its decision is final. It never raises and never prints."""
    cfg = tally.get("cfg")
    try:
        if not cfg or not tally.get("event") or not consent(os.environ, cfg)[0]:
            return
        note(cfg, hook_line(started, client, tally))
    except Exception as exc:  # the decision stands; only this call's count is lost
        log_error(cfg, type(exc).__name__)


def note_feature(cfg: dict, name: str) -> None:
    """Count one use of a CLI feature (scan, prove or build) in the usage report. It never raises and never prints."""
    try:
        if consent(os.environ, cfg)[0]:
            note(cfg, {"v": VERSION, "feat": name})
    except Exception as exc:  # the command runs either way; only this count is lost
        log_error(cfg, type(exc).__name__)
