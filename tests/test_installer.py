"""The installer as a transaction, under a test prefix: clean install, reinstall, undo and a failure part-way."""
import contextlib
import getpass
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
INSTALLER = ROOT / "install" / "installer.py"
USER = getpass.getuser()
SPEC = importlib.util.spec_from_file_location("installer", INSTALLER)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

from agentguard import VERSION


class Installer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.claude = self.root / "etc/claude-code/managed-settings.json"
        self.codex = self.root / "etc/codex/hooks.json"
        self.config = self.root / "etc/agent-guard/config.json"

    def run_installer(self, *args):
        # An unclosed file is an error here, as in the suite's own process.
        return subprocess.run([sys.executable, str(INSTALLER), *args, "--root", str(self.root), "--agent-user", USER, "--skip-prove"],
                              capture_output=True, text=True, env={**os.environ, "PYTHONWARNINGS": "error::ResourceWarning"})

    def ours(self, path):
        data = json.loads(path.read_text())
        return {event: sum("agent-guard" in json.dumps(g) for g in groups) for event, groups in data.get("hooks", {}).items()}

    def test_clean_install_reinstall_and_undo(self):
        p = self.run_installer("install")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("ResourceWarning", p.stderr)
        self.assertIn("effective mode: warn", p.stdout)
        self.assertEqual(self.ours(self.claude), {"PreToolUse": 1, "Stop": 1, "SubagentStop": 1})
        self.assertEqual(self.ours(self.codex), {"PreToolUse": 1, "Stop": 1})
        hook = json.loads(self.codex.read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertEqual(hook, "/usr/bin/python3 -I -B /usr/local/lib/agent-guard/bin/agent-guard hook --config /etc/agent-guard/config.json pre")
        self.assertTrue((self.root / "usr/local/lib/agent-guard/agentguard/rulepacks/core.json").is_file())
        self.assertTrue(list((self.root / "var/log/agent-guard").glob("install-*.log")))
        state = json.loads((self.root / "var/lib/agent-guard/state.json").read_text())
        self.assertEqual(state["originals"]["codex"], {"existed": False, "content": None})
        self.assertEqual(state["installs"][-1]["version"], VERSION)
        # A reinstall replaces the registrations, never duplicates them, and keeps the first record of the originals.
        self.assertEqual(self.run_installer("install").returncode, 0)
        self.assertEqual(self.ours(self.claude), {"PreToolUse": 1, "Stop": 1, "SubagentStop": 1})
        self.assertEqual(json.loads((self.root / "var/lib/agent-guard/state.json").read_text())["originals"], state["originals"])
        p = self.run_installer("undo")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(self.claude.exists())
        self.assertFalse(self.codex.exists())

    def test_undo_keeps_other_hooks(self):
        other = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "/usr/local/bin/notify-done"}]}]}, "theme": "dark"}
        self.claude.parent.mkdir(parents=True)
        self.claude.write_text(json.dumps(other))
        self.assertEqual(self.run_installer("install").returncode, 0)
        self.assertEqual(self.ours(self.claude), {"PreToolUse": 1, "Stop": 1, "SubagentStop": 1})
        self.assertEqual(self.run_installer("undo").returncode, 0)
        self.assertEqual(json.loads(self.claude.read_text()), other)

    def test_existing_mode_is_kept_and_reported(self):
        self.config.parent.mkdir(parents=True)
        self.config.write_text(json.dumps({"mode": "enforce", "enforce_paths": ["/w"]}))
        p = self.run_installer("install")
        self.assertIn("effective mode: enforce", p.stdout)
        p = self.run_installer("install", "--mode", "warn")
        self.assertIn("effective mode: warn", p.stdout)
        self.assertEqual(json.loads(self.config.read_text())["mode"], "warn")

    def test_a_failure_part_way_leaves_nothing_registered(self):
        (self.root / "etc").mkdir(parents=True)
        (self.root / "etc/codex").write_text("not a directory")  # the second registration cannot be written
        p = self.run_installer("install")
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(self.claude.exists(), "the first registration must be rolled back")

    def test_a_proof_that_raises_rolls_back_the_registrations(self):
        original = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "/usr/local/bin/notify-done"}]}]}}
        self.claude.parent.mkdir(parents=True)
        self.claude.write_text(json.dumps(original))
        paths = installer.Paths(str(self.root))
        args = types.SimpleNamespace(agent_user=USER, enforce_paths="", mode=None, skip_prove=False)
        for error in (subprocess.TimeoutExpired("prove", 900), OSError("sudo: not found")):
            log = installer.Log(paths.logs)
            out = io.StringIO()
            with mock.patch.object(installer, "prove", side_effect=error), contextlib.redirect_stdout(out):
                self.assertEqual(installer.cmd_install(args, paths, log), 1)
            self.assertEqual(json.loads(self.claude.read_text()), original)
            self.assertFalse(self.codex.exists())
            self.assertIn(type(error).__name__, out.getvalue())
            # As documented, the package and the policy stay installed.
            self.assertTrue((self.root / "usr/local/lib/agent-guard/bin/agent-guard").is_file())
            self.assertTrue(self.config.is_file())

    def test_the_proof_runs_in_the_agent_users_login_shell(self):
        # A zsh user whose PATH reaches claude and codex only through zsh's startup files must not be proved under bash.
        # sudo -i starts the account's own shell as a login shell, which csh and tcsh need (they take -l only alone).
        entry = Path("/usr/local/lib/agent-guard/bin/agent-guard")
        proof = ["/usr/bin/python3", "-I", "-B", str(entry), "prove", "--installed"]
        own_shell = ["sudo", "-i", "-u", "agent", "--", *proof]
        bash_login = ["sudo", "-u", "agent", "-H", "--", "bash", "-lc", " ".join(proof)]
        usable = ("/usr/bin/zsh", "/usr/bin/tcsh", "/bin/bash")
        cases = {"/usr/bin/zsh": own_shell, "/usr/bin/tcsh": own_shell, "/bin/bash": own_shell,
                 "/usr/sbin/nologin": bash_login, "/bin/false": bash_login, "": bash_login, "/nonexistent/shell": bash_login}
        for shell, expected in cases.items():
            with self.subTest(shell=shell), \
                    mock.patch.object(installer.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_shell=shell)), \
                    mock.patch.object(installer.os, "access", side_effect=lambda p, m: p in usable):
                self.assertEqual(installer.proof_command("agent", entry), expected)
        paths = installer.Paths(str(self.root))
        log = installer.Log(paths.logs)
        done = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(installer, "proof_command", return_value=own_shell) as command, \
                mock.patch.object(installer.subprocess, "run", return_value=done) as run:
            self.assertTrue(installer.prove(paths, "agent", log))
        command.assert_called_once_with("agent", paths.lib / "bin" / "agent-guard")
        self.assertEqual(run.call_args.args[0], own_shell)


if __name__ == "__main__":
    unittest.main(verbosity=2)
