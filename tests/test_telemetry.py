"""The opt-in usage report: consent and the off switches, the hook's tally and spool, the detached sender, and the
`telemetry` commands. Nothing here reaches the public network: report servers run on 127.0.0.1."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentguard import hook, hookcli, usage

# The off switches a host or CI may set: removed wherever a test needs the report on.
SWITCHES = ("DO_NOT_TRACK", "AGENT_GUARD_TELEMETRY", "CI")
CUSTOM_PACK = {"rules": [{"id": "custom-no-console", "kind": "line", "part": "code", "files": "nontest", "pattern": r"\bconsole\.log\(",
                          "help": "Use the logger.", "examples": {"refuse": ["console.log(x);"], "allow": ["logger.info(x);"]}}]}


class Sandbox:
    """A temporary HOME with a git repository, a custom rule pack and a policy. Nothing outside it is touched."""

    def __init__(self, test: unittest.TestCase, **policy):
        temp = tempfile.TemporaryDirectory(prefix="agent-guard-telemetry-")
        test.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home, self.repo = self.root / "home", self.root / "home" / "repo"
        (self.repo / "src").mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        self.pack = self.root / "custom.json"
        self.pack.write_text(json.dumps(CUSTOM_PACK))
        self.state = self.home / ".local/state/agent-guard"
        self.log = self.state / "events.jsonl"
        self.folder = self.state / "telemetry"
        self.policy = self.root / "policy.json"
        self.write_policy(**policy)

    def write_policy(self, **policy):
        base = {"log": str(self.log), "state_dir": str(self.state), "rule_packs": [str(self.pack)], "telemetry": True}
        self.policy.write_text(json.dumps({**base, **policy}))

    def env(self, **extra):
        """The environment for a hook or command run by this sandbox: the report on unless a test sets a switch."""
        env = {k: v for k, v in os.environ.items() if k not in SWITCHES and not k.startswith("AGENT_GUARD_")}
        return {**env, "HOME": str(self.home), "AGENT_GUARD_CONFIG": str(self.policy), **extra}

    def hook(self, kind, event, client="claude", **env):
        """Run the hook in this process, as the entry point does: (exit code, stdout, stderr)."""
        argv = ["hook", kind, "--config", str(self.policy), *(["--client", client] if client else [])]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env(**env), clear=True), mock.patch.object(sys, "stdin", io.StringIO(json.dumps(event))), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = hookcli.main(argv, time.monotonic())
        return code, out.getvalue(), err.getvalue()

    def write(self, rel, content):
        return {"tool_name": "Write", "cwd": str(self.repo), "tool_input": {"file_path": str(self.repo / rel), "content": content}}

    def claim(self, active=True, subagent=False):
        transcript = self.root / "transcript.jsonl"
        transcript.write_text("".join(json.dumps(e) + "\n" for e in (
            {"message": {"role": "assistant", "content": [{"type": "tool_use", "id": "1", "name": "Edit", "input": {"file_path": str(self.repo / "src/a.ts")}}]}},
            {"message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "1", "is_error": False, "content": "ok"}]}},
            {"message": {"role": "assistant", "content": [{"type": "text", "text": "Done. All tests pass."}]}})))
        event = {"hook_event_name": "SubagentStop" if subagent else "Stop", "cwd": str(self.repo), "stop_hook_active": active,
                 "transcript_path": str(transcript)}
        return event

    def log_lines(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []


ON = {"telemetry": True, "_path": "/policy.json"}
OFF = {"telemetry": False, "_path": "/policy.json"}
ABSENT = {"_path": "/policy.json"}


class Consent(unittest.TestCase):
    """Tests 1-4 of the plan, at unit level: the switches and their order."""

    def consent(self, env, cfg, euid=1000):
        with mock.patch.object(usage.os, "geteuid", return_value=euid):
            return usage.consent(env, cfg)

    def test_01_off_unless_the_policy_says_true(self):
        for cfg in (ABSENT, OFF, {"telemetry": "true", "_path": "/p"}, {"telemetry": 1, "_path": "/p"}):
            with self.subTest(cfg=cfg):
                self.assertFalse(self.consent({}, cfg)[0])
        self.assertEqual(self.consent({}, ON), (True, "the policy says true (/policy.json)"))

    def test_02_do_not_track_wins_over_everything(self):
        for env in ({"DO_NOT_TRACK": "1"}, {"DO_NOT_TRACK": "1", "AGENT_GUARD_TELEMETRY": "1"},
                    {"DO_NOT_TRACK": "true", "AGENT_GUARD_TELEMETRY": "0", "CI": "true"}):
            with self.subTest(env=env):
                self.assertEqual(self.consent(env, ON, euid=0), (False, "DO_NOT_TRACK is set"))
        for value in ("", "0"):  # empty or 0 is not set
            self.assertTrue(self.consent({"DO_NOT_TRACK": value}, ON)[0])

    def test_03_every_off_switch_in_priority_order(self):
        table = [  # (environment, euid, the reason that decides)
            ({"AGENT_GUARD_TELEMETRY": "0", "CI": "1"}, 0, "AGENT_GUARD_TELEMETRY turns it off"),
            ({"AGENT_GUARD_TELEMETRY": "false"}, 1000, "AGENT_GUARD_TELEMETRY turns it off"),
            ({"AGENT_GUARD_TELEMETRY": " Off "}, 1000, "AGENT_GUARD_TELEMETRY turns it off"),
            ({"AGENT_GUARD_TELEMETRY": "NO"}, 1000, "AGENT_GUARD_TELEMETRY turns it off"),
            ({"CI": "true"}, 0, "CI is set"),
            ({"CI": "1", "AGENT_GUARD_TELEMETRY": "1"}, 1000, "CI is set"),
            ({"CI": "0"}, 0, "running as root"),
            ({"CI": "false"}, 0, "running as root"),
            ({"CI": ""}, 0, "running as root"),
            ({}, 0, "running as root"),
        ]
        for env, euid, reason in table:
            with self.subTest(env=env, euid=euid):
                self.assertEqual(self.consent(env, ON, euid), (False, reason))
        self.assertTrue(self.consent({"CI": "0", "AGENT_GUARD_TELEMETRY": "yes"}, ON)[0])

    def test_04_the_environment_cannot_turn_it_on(self):
        for value in ("1", "true", "on", "yes"):
            for cfg in (OFF, ABSENT):
                with self.subTest(value=value, cfg=cfg):
                    self.assertFalse(self.consent({"AGENT_GUARD_TELEMETRY": value}, cfg)[0])


class Tally(unittest.TestCase):
    """Test 5's dispositions, as the hook counts them: built-in rules only, each hit by what became of it."""

    def test_05_each_hit_is_counted_by_its_disposition_and_custom_rules_never(self):
        box = Sandbox(self, mode="enforce", disabled_rules=["suppress-checker"],
                      allow=[{"rule": "type-escape", "path": "*", "until": "2999-01-01", "reason": "r", "approved_by": "a"}])
        code = box.hook("pre", box.write("src/a.ts", "// TODO wire it\nexport const x = y as any;\n// eslint-disable-next-line\n"
                                         "console.log(x);\nexport const s = new FakeStore();\n"))[0]
        self.assertEqual(code, 2)
        self.assertEqual(hook.TALLY["event"], "pre")
        self.assertEqual(hook.TALLY["rules"], {"placeholder": [1, 0, 0, 0, 0], "type-escape": [0, 0, 0, 1, 0],
                                               "suppress-checker": [0, 0, 0, 1, 0], "stand-in-wired": [0, 0, 1, 0, 0]})
        self.assertNotIn("custom-no-console", hook.TALLY["rules"])  # it refused too, but custom ids are never counted
        self.assertEqual((hook.TALLY["fail_open"], hook.TALLY["config_error"]), (None, False))
        box.write_policy(mode="warn")
        self.assertEqual(box.hook("pre", box.write("src/a.ts", "// TODO wire it\n"))[0], 0)
        self.assertEqual(hook.TALLY["rules"], {"placeholder": [0, 1, 0, 0, 0]})
        # A claim refused, then let through as an unresolved verdict once the refusals are used up.
        box.write_policy()
        self.assertEqual(box.hook("stop", box.claim(active=False))[0], 2)
        self.assertEqual((hook.TALLY["event"], hook.TALLY["rules"]), ("stop", {"unbacked-claim": [1, 0, 0, 0, 0]}))
        self.assertEqual(box.hook("stop", box.claim(active=True))[0], 0)
        self.assertEqual(hook.TALLY["rules"], {"unbacked-claim": [0, 0, 0, 0, 1]})
        box.write_policy(allow=[{"rule": "unbacked-claim", "path": "*", "until": "2999-01-01", "reason": "r", "approved_by": "a"}])
        self.assertEqual(box.hook("stop", box.claim(active=False))[0], 0)
        self.assertEqual(hook.TALLY["rules"], {"unbacked-claim": [0, 0, 0, 1, 0]})

    def test_05_events_fail_open_reasons_and_config_errors(self):
        box = Sandbox(self)  # enforce: a tool call the hook can't check is refused, and counted by why
        self.assertEqual(box.hook("pre", "not an object")[0], 2)
        self.assertEqual((hook.TALLY["event"], hook.TALLY["fail_open"]), ("pre", "bad_event"))
        self.assertEqual(box.hook("stop", {**box.claim(), "hook_event_name": "SubagentStop"})[0], 0)
        self.assertEqual((hook.TALLY["event"], hook.TALLY["fail_open"]), ("subagent_stop", "subagent_not_judged"))
        with mock.patch.object(hook.F, "in_time", side_effect=hook.F.DeadlinePassed):  # a stop not judged in time passes
            self.assertEqual(box.hook("stop", box.claim())[0], 0)
        self.assertEqual((hook.TALLY["event"], hook.TALLY["fail_open"]), ("stop", "other"))
        for error, name in ((PermissionError("x"), "OSError"), (KeyError("x"), "KeyError"), (UnicodeError("x"), "ValueError"),
                            (TypeError("x"), "TypeError"), (ZeroDivisionError("x"), "other")):
            with self.subTest(error=name), mock.patch.object(hook, "pre_findings", side_effect=error):
                self.assertEqual(box.hook("pre", box.write("src/a.ts", "x"))[0], 2)
                self.assertEqual(hook.TALLY["fail_open"], name)
        # Nesting too deep to check is refused as too large, not as an internal error; in the Stop hook it is one.
        with mock.patch.object(hook, "pre_findings", side_effect=RecursionError("x")):
            self.assertEqual(box.hook("pre", box.write("src/a.ts", "x"))[0], 2)
        self.assertEqual((hook.TALLY["fail_open"], hook.TALLY["rules"]), (None, {"guard-tamper": [1, 0, 0, 0, 0]}))
        with mock.patch.object(hook, "stop", side_effect=RecursionError("x")):
            self.assertEqual(box.hook("stop", box.claim())[0], 0)
        self.assertEqual(hook.TALLY["fail_open"], "RecursionError")
        box.write_policy(mode="loose")
        box.hook("pre", box.write("src/a.ts", "export const a = 1;\n"))
        self.assertTrue(hook.TALLY["config_error"])


class HookResult(unittest.TestCase):
    """Test 20: the report never changes a hook call's exit code or output, and a failure goes to the event log."""

    def calls(self, box):
        return [("pre", box.write("src/a.ts", "// TODO wire it\n")), ("pre", box.write("src/a.ts", "export const a = 1;\n")),
                ("stop", box.claim(active=False)), ("stop", box.claim(active=True)), ("pre", "not an object")]

    def test_20_the_hook_result_is_byte_identical(self):
        box = Sandbox(self)
        results = {}
        for name, env, patch in (("off", {"DO_NOT_TRACK": "1"}, None), ("on", {}, None),
                                 ("failing", {}, mock.patch.object(usage, "consent", side_effect=OSError("boom")))):
            with patch or contextlib.nullcontext():
                results[name] = [box.hook(kind, event, **env) for kind, event in self.calls(box)]
        self.assertEqual(results["off"], results["on"])
        self.assertEqual(results["off"], results["failing"])
        self.assertIn({"kind": "telemetry-error", "error": "OSError"},
                      [{k: line[k] for k in ("kind", "error")} for line in box.log_lines() if line["kind"] == "telemetry-error"])

    def test_20_an_unwritable_event_log_loses_only_the_error_line(self):
        box = Sandbox(self)
        box.write_policy(log=str(box.root / "no-such-dir-file" / "events.jsonl"))
        (box.root / "no-such-dir-file").write_text("a file, not a folder")
        with mock.patch.object(usage, "consent", side_effect=OSError("boom")):
            failing = box.hook("pre", box.write("src/a.ts", "export const a = 1;\n"))
        self.assertEqual(failing, box.hook("pre", box.write("src/a.ts", "export const a = 1;\n"), DO_NOT_TRACK="1"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
