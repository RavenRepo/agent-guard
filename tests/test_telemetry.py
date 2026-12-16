"""The opt-in usage report: consent and the off switches, the hook's tally and spool, the detached sender, and the
`telemetry` commands. Nothing here reaches the public network: report servers run on 127.0.0.1."""
import concurrent.futures
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentguard import hook, hookcli, telemetry, usage

BIN = ROOT / "bin" / "agent-guard"
DEAD_ENDPOINT = "http://127.0.0.1:1/v1/report"  # nothing listens on port 1: a send there fails at once


def package_copy(dest: Path, endpoint: str) -> Path:
    """A copy of the package for a test that starts a real sender: its report address is the test's loopback server,
    rewritten in the copy, because the product has no way to change it. Returns the copy's launcher."""
    for part in ("agentguard", "bin"):
        shutil.copytree(ROOT / part, dest / part, ignore=shutil.ignore_patterns("__pycache__"))
    return dest / "bin" / "agent-guard"


def reap(pid):
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)
    with contextlib.suppress(ChildProcessError):
        os.waitpid(pid, 0)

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
        self.endpoint = DEAD_ENDPOINT
        self.launcher = None

    def package(self):
        """The launcher of this sandbox's package copy, which sends to self.endpoint."""
        if self.launcher is None:
            self.launcher = package_copy(self.root / f"pkg-{time.monotonic_ns()}", self.endpoint)
        return self.launcher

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
        sender = [sys.executable, "-B", str(self.package()), "telemetry", "send", "--background"]
        with mock.patch.dict(os.environ, self.env(**env), clear=True), mock.patch.object(sys, "stdin", io.StringIO(json.dumps(event))), \
                mock.patch.object(usage, "sender_argv", return_value=sender), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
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

    def errors(self):
        return [line["error"] for line in self.log_lines() if line["kind"] == "telemetry-error"]

    def spool(self, day=None):
        path = self.folder / f"spool-{day or usage.today()}.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def run_hook(self, kind, event, **env):
        """Run the hook as its own process from the package copy, as a client does."""
        return subprocess.run([sys.executable, str(self.package()), "hook", kind, "--config", str(self.policy), "--client", "codex"],
                              input=json.dumps(event), capture_output=True, text=True, env=self.env(**env))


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


class Spool(unittest.TestCase):
    """The hook's append: the folder and id, the shared lock against the sender's rename, and the bounds."""

    def test_01_off_creates_nothing(self):
        box = Sandbox(self)
        for env in ({"DO_NOT_TRACK": "1"}, {"CI": "true"}, {"AGENT_GUARD_TELEMETRY": "off"}):
            box.hook("pre", box.write("src/a.ts", "// TODO wire it\n"), **env)
        box.write_policy(telemetry=False)
        box.hook("pre", box.write("src/a.ts", "// TODO wire it\n"))
        self.assertFalse(box.state.exists() and "telemetry" in os.listdir(box.state))

    def test_04_on_makes_the_folder_the_id_and_one_line_per_call(self):
        box = Sandbox(self)
        box.hook("pre", box.write("src/a.ts", "// TODO wire it\n"), client="codex")
        box.hook("stop", box.claim(active=True), client=None)
        self.assertEqual(os.stat(box.folder).st_mode & 0o777, 0o700)
        install_id = (box.folder / "id").read_text()
        self.assertRegex(install_id, r"^[0-9a-f]{32}\n$")
        self.assertEqual(os.stat(box.folder / "id").st_mode & 0o777, 0o600)
        pre, stop = box.spool()
        self.assertEqual({k: pre[k] for k in ("c", "e", "r", "f", "x")},
                         {"c": "codex", "e": "pre", "r": {"placeholder": [1, 0, 0, 0, 0]}, "f": None, "x": False})
        self.assertEqual((stop["c"], stop["e"], stop["r"]), ("unknown", "stop", {"unbacked-claim": [0, 0, 0, 0, 1]}))
        self.assertIsInstance(pre["ms"], int)
        box.hook("pre", box.write("src/a.ts", "export const a = 1;\n"))
        self.assertEqual((box.folder / "id").read_text(), install_id)
        self.assertEqual(sorted(os.listdir(box.folder)), [f"claim-{usage.today()}", "id", f"spool-{usage.today()}.jsonl", "spool.lock"])

    def test_16_a_writer_holding_the_lock_finishes_before_the_rename(self):
        box = Sandbox(self)
        path = usage.make_folder(json.loads(box.policy.read_text()))
        today, yesterday = usage.today(), time.strftime("%Y-%m-%d", time.gmtime(time.time() - 86400))
        opened, resume, real_write = threading.Event(), threading.Event(), os.write

        def paused_write(fd, data):  # the writer stops after open, before its write, holding the shared lock
            if threading.current_thread().name == "writer":
                opened.set()
                resume.wait(10)
            return real_write(fd, data)

        with mock.patch.object(usage.os, "write", paused_write):
            with mock.patch.object(usage, "today", return_value=yesterday):  # the writer's day closes while it waits
                writer = threading.Thread(target=usage.append, args=(path, {"e": "pre", "mark": 1}), name="writer")
                writer.start()
                self.assertTrue(opened.wait(10))
            sender = threading.Thread(target=telemetry.rotate, args=(path,))
            with mock.patch.object(usage, "today", return_value=today):
                sender.start()
                time.sleep(0.3)
                self.assertTrue(sender.is_alive(), "the rename must wait for the writer's lock")
                self.assertEqual(os.listdir(path).count(f"spool-{yesterday}.jsonl"), 1)
                resume.set()
                writer.join(10)
                sender.join(10)
        taken = [n for n in os.listdir(path) if n.endswith(".taken")]
        self.assertEqual(taken, [f"spool-{yesterday}.jsonl.{os.getpid()}.taken"])
        self.assertEqual(json.loads(Path(path, taken[0]).read_text()), {"e": "pre", "mark": 1})

    def test_17_a_full_day_or_an_oversized_line_is_skipped_and_the_decision_stands(self):
        box = Sandbox(self)
        event = box.write("src/a.ts", "// TODO wire it\n")
        expected = box.hook("pre", event, DO_NOT_TRACK="1")
        path = usage.make_folder(json.loads(box.policy.read_text()))
        day_file = Path(path, f"spool-{usage.today()}.jsonl")
        day_file.write_bytes(b"x" * usage.SPOOL_MAX)
        self.assertEqual(box.hook("pre", event), expected)
        self.assertEqual(day_file.stat().st_size, usage.SPOOL_MAX)
        self.assertEqual(usage.append(path, {"big": "y" * usage.LINE_MAX}), "line too long")
        self.assertEqual(day_file.stat().st_size, usage.SPOOL_MAX)

    def test_21_parallel_hooks_append_every_line_whole(self):
        box = Sandbox(self)
        event = box.write("src/a.ts", "// TODO wire it\n")
        with concurrent.futures.ThreadPoolExecutor(32) as pool:
            codes = list(pool.map(lambda _: box.run_hook("pre", event).returncode, range(200)))
        self.assertEqual(codes, [2] * 200)
        lines = box.spool()
        self.assertEqual(len(lines), 200)
        self.assertEqual({(line["c"], json.dumps(line["r"])) for line in lines}, {("codex", '{"placeholder": [1, 0, 0, 0, 0]}')})
        self.assertEqual(sorted(n for n in os.listdir(box.folder) if not n.startswith("spool-")),
                         [f"claim-{usage.today()}", "id", "spool.lock"])


class Spawn(unittest.TestCase):
    """The daily claim and the detached sender."""

    def test_10_the_sender_holds_no_descriptor_of_the_hook(self):
        out = Path(tempfile.mkdtemp(prefix="agent-guard-spawn-"))
        self.addCleanup(shutil.rmtree, out, True)
        probe = "import os, sys, time; open(sys.argv[1], 'w').write(repr([os.readlink(f'/proc/self/fd/{i}') for i in range(3)])); time.sleep(3)"
        for leak in (False, True):
            with self.subTest(leak=leak):
                r, w = os.pipe()
                os.set_inheritable(w, True)  # as a client's or native code's descriptor may be
                with mock.patch.object(usage.os, "get_inheritable", return_value=False) if leak else contextlib.nullcontext(), \
                        mock.patch.object(usage.os, "posix_spawn", wraps=os.posix_spawn) as posix_spawn:
                    pid = usage.spawn([sys.executable, "-c", probe, str(out / "fds")])
                self.assertIs(posix_spawn.call_args_list[0].kwargs["setsid"], True)
                self.addCleanup(reap, pid)
                os.close(w)
                ready = select.select([r], [], [], 0.5)[0]
                if leak:  # the check can fail: a descriptor left open keeps the pipe open in the child
                    self.assertEqual(ready, [])
                else:
                    self.assertEqual((ready, os.read(r, 1)), ([r], b""), "the child must not hold the write end")
                os.close(r)
                reap(pid)
        self.assertEqual((out / "fds").read_text(), repr(["/dev/null"] * 3))

    def test_10_without_proc_there_is_no_spawn(self):
        box = Sandbox(self)
        real_listdir = os.listdir

        def no_proc(path="."):
            if path == "/proc/self/fd":
                raise FileNotFoundError(path)
            return real_listdir(path)

        with mock.patch.object(usage.os, "listdir", no_proc), mock.patch.object(usage.os, "posix_spawn") as posix_spawn:
            box.hook("pre", box.write("src/a.ts", "export const a = 1;\n"))
        posix_spawn.assert_not_called()
        self.assertEqual(box.errors(), ["unsupported: no /proc/self/fd"])
        self.assertTrue((box.folder / f"claim-{usage.today()}").exists())

    def test_the_first_call_of_the_day_claims_and_spawns_once(self):
        box = Sandbox(self)
        with mock.patch.object(usage, "spawn", return_value=12345) as spawn:
            for _ in range(3):
                box.hook("pre", box.write("src/a.ts", "export const a = 1;\n"))
        spawn.assert_called_once()
        self.assertEqual(spawn.call_args.args[0][-3:], ["telemetry", "send", "--background"])
        self.assertEqual(box.errors(), [])

    def test_the_sender_runs_this_copy_with_the_hook_s_isolation(self):
        self.assertEqual(usage.sender_argv()[-3:], ["telemetry", "send", "--background"])
        with mock.patch.object(usage, "self_command", return_value=["/py", "-B", "/lib/bin/agent-guard"]), \
                mock.patch.object(usage.sys, "flags", mock.Mock(isolated=1)):
            self.assertEqual(usage.sender_argv(), ["/py", "-I", "-B", "/lib/bin/agent-guard", "telemetry", "send", "--background"])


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

    def test_20_a_failed_spawn_changes_nothing_and_keeps_the_claim(self):
        failures = {"NotImplementedError": mock.patch.object(usage.os, "posix_spawn", side_effect=NotImplementedError),
                    "OSError": mock.patch.object(usage.os, "posix_spawn", side_effect=OSError(7, "E2BIG")),
                    "FileNotFoundError": mock.patch.object(usage, "NULL", "/nonexistent/null")}
        for name, failure in failures.items():
            with self.subTest(failure=name):
                box = Sandbox(self)
                event = box.write("src/a.ts", "// TODO wire it\n")
                expected = box.hook("pre", event, DO_NOT_TRACK="1")
                with failure:
                    self.assertEqual(box.hook("pre", event), expected)
                self.assertEqual(box.errors(), [name])
                self.assertTrue((box.folder / f"claim-{usage.today()}").exists(), "one attempt a day: the claim stays")
                with mock.patch.object(usage, "spawn") as spawn:
                    self.assertEqual(box.hook("pre", event), expected)
                spawn.assert_not_called()

    def test_20_an_unwritable_folder_or_a_held_lock_changes_nothing(self):
        box = Sandbox(self)
        event = box.write("src/a.ts", "// TODO wire it\n")
        expected = box.hook("pre", event, DO_NOT_TRACK="1")
        box.state.mkdir(parents=True, exist_ok=True)
        box.folder.write_text("a file where the folder should be")
        self.assertEqual(box.hook("pre", event), expected)
        self.assertEqual(box.errors()[-1], "FileExistsError")
        box.folder.unlink()
        path = usage.make_folder(json.loads(box.policy.read_text()))
        lock = os.open(os.path.join(path, "spool.lock"), os.O_RDWR | os.O_CREAT)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX)  # as `telemetry off` or a rename holds it
        started = time.monotonic()
        self.assertEqual(box.hook("pre", event), expected)
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(box.errors()[-1], "spool locked")
        self.assertEqual(box.spool(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
