#!/usr/bin/env python3
"""Time the hook as a client runs it (python3 -I -B, a new process per call): p50 and p95 with telemetry off, on, and on
the day the call starts the sender. Each CHECKOUT given (a folder with bin/agent-guard) is timed with telemetry off.
The rows take turns call by call, so a machine that speeds up or slows down affects them all alike.

  python3 scripts/bench-hook.py [--runs 200] [CHECKOUT ...]

Everything happens in a temporary HOME. The senders it starts find no closed day, so they send nothing."""
import argparse
import datetime as _dt
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def call(launcher: Path, policy: Path, env: dict, event: str) -> float:
    start = time.perf_counter()
    p = subprocess.run([sys.executable, "-I", "-B", str(launcher), "hook", "pre", "--config", str(policy)], input=event,
                       capture_output=True, text=True, env={**env, "AGENT_GUARD_CONFIG": str(policy)})
    if p.returncode != 0:
        sys.exit(f"the hook exited {p.returncode}: {p.stderr.strip()}")
    return (time.perf_counter() - start) * 1000


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--runs", type=int, default=200)
    p.add_argument("checkouts", nargs="*", type=Path)
    args = p.parse_args()
    if os.path.exists("/etc/agent-guard/config.json"):  # it wins over AGENT_GUARD_CONFIG for the senders this starts
        sys.exit("bench-hook: this host has a system policy, which would decide for the senders the benchmark starts. "
                 "Run it under /usr/bin/bwrap --dev-bind / / --tmpfs /etc/agent-guard, as tests/run.sh does.")
    cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), platform.processor())
    print(f"cpu: {cpu}; python: {platform.python_version()} ({sys.executable}); {args.runs} calls per row")
    with tempfile.TemporaryDirectory() as home:
        env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_") and k not in ("DO_NOT_TRACK", "CI")}
        env["HOME"] = home
        event = json.dumps({"tool_name": "Write", "cwd": home, "tool_input": {"file_path": f"{home}/a.ts", "content": "export const a = 1;\n"}})
        off, on = Path(home, "off.json"), Path(home, "on.json")
        off.write_text("{}")
        on.write_text(json.dumps({"telemetry": True}))
        claim = Path(home, ".local/state/agent-guard/telemetry", f"claim-{_dt.datetime.now(_dt.timezone.utc).date()}")
        rows = [(ROOT, "off", off, lambda: None), (ROOT, "on", on, lambda: None), (ROOT, "spawn", on, lambda: claim.unlink(missing_ok=True))]
        rows += [(checkout.resolve(), "off", off, lambda: None) for checkout in args.checkouts]
        times: list[list[float]] = [[] for _ in rows]
        for n in range(args.runs + 3):  # three warm-up rounds
            for (checkout, _, policy, before), kept in zip(rows, times, strict=True):
                before()
                ms = call(checkout / "bin" / "agent-guard", policy, env, event)
                if n >= 3:
                    kept.append(ms)
        for (checkout, mode, _, _), kept in zip(rows, times, strict=True):
            pyc = "with .pyc" if any(checkout.glob("agentguard/__pycache__/*.pyc")) else "no .pyc"
            print(f"{checkout}  {mode:5}  {pyc:9}  p50 {statistics.median(kept):6.1f} ms   "
                  f"p95 {statistics.quantiles(kept, n=20)[18]:6.1f} ms")
        # The on and spawn rows took the telemetry path only if each of their calls wrote its line.
        lines = sum(len(f.read_text().splitlines()) for f in claim.parent.glob("spool-*.jsonl"))
        print(f"spool lines: {lines} for {2 * (args.runs + 3)} calls with telemetry on")


if __name__ == "__main__":
    main()
