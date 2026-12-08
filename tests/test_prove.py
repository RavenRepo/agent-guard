"""The activation proof with the real clients against scripted models on loopback (no account or network)."""
import gc
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
BIN = ROOT / "bin" / "agent-guard"
CLIENTS = [c for c in ("claude", "codex") if shutil.which(c)]

from agentguard import prove as proof


def prove(*args, config=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
    if config:
        env["AGENT_GUARD_CONFIG"] = config
    with tempfile.TemporaryDirectory() as parent:
        p = subprocess.run([sys.executable, str(BIN), "prove", *args, "--probe-parent", parent, *(a for c in CLIENTS for a in ("--client", c))],
                           capture_output=True, text=True, env=env, timeout=900)
    return p.returncode, json.loads(p.stdout)


@unittest.skipUnless(CLIENTS, "needs Claude Code or Codex installed")
class Prove(unittest.TestCase):
    def test_warn_mode_logs_both_hooks(self):
        code, out = prove("--disposable", "warn")
        self.assertEqual(code, 0, out)
        for r in out["results"]:
            self.assertEqual(r["status"], "ok", r)

    def test_enforce_mode_blocks_the_shortcut(self):
        code, out = prove("--disposable", "enforce")
        self.assertEqual(code, 0, out)
        for r in out["results"]:
            self.assertTrue(r.get("command_refused") or r.get("file_written") is False, r)

    def test_unregistered_hooks_fail_the_installed_proof(self):
        # No system registrations on this machine: the proof must fail rather than report success.
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp, "policy.json")
            cfg.write_text(json.dumps({"mode": "warn", "rule_packs": [], "log": str(Path(tmp, "events.jsonl")),
                                       "state_dir": str(Path(tmp, "state"))}))
            if Path("/etc/claude-code/managed-settings.json").exists() or Path("/etc/codex/hooks.json").exists():
                self.skipTest("system registrations exist on this machine")
            code, out = prove("--installed", config=str(cfg))
            self.assertEqual(code, 1, out)
            self.assertTrue(all(r["status"] == "failed" for r in out["results"]), out)


class NoClient(unittest.TestCase):
    def test_allow_missing_still_needs_one_proved_client(self):
        # A PATH that holds only git: neither client is found, so nothing was proved.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "git").symlink_to(shutil.which("git"))
            env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
            env["PATH"] = tmp
            p = subprocess.run([sys.executable, str(BIN), "prove", "--disposable", "warn", "--allow-missing", "--probe-parent", tmp],
                               capture_output=True, text=True, env=env, timeout=60)
        out = json.loads(p.stdout)
        self.assertEqual([r["status"] for r in out["results"]], ["missing", "missing"])
        self.assertEqual((p.returncode, out["passed"]), (1, False), out)

    def test_the_codex_hooks_list_closes_its_pipes(self):
        # A stand-in app server that answers hooks/list as Codex does, once it has read the three requests.
        with tempfile.TemporaryDirectory() as tmp:
            server = Path(tmp, "codex")
            server.write_text("#!/bin/sh\nread -r a; read -r b; read -r c\n"
                              "echo '{\"jsonrpc\": \"2.0\", \"id\": 2, \"result\": {\"data\": [{\"hooks\": [{\"command\": \"x\"}]}]}}'\n")
            server.chmod(0o755)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                hooks = proof._codex_hooks_list(str(server), tmp, Path(tmp), dict(os.environ))
                gc.collect()
        self.assertEqual(hooks, [{"command": "x"}])
        self.assertEqual([str(w.message) for w in caught if w.category is ResourceWarning], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
