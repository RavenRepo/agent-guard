"""The opt-in usage report's sender (docs/TELEMETRY.md). It runs only as its own process, started by the hook once a
day or by `agent-guard telemetry send`; the hook never imports it."""
from __future__ import annotations

import fcntl
import os
import re

from . import usage

SPOOL_RE = re.compile(r"spool-(\d{4}-\d{2}-\d{2})\.jsonl")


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
