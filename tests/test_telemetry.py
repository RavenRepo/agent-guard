"""The opt-in usage report: consent and the off switches, the hook's tally and spool, the detached sender, and the
`telemetry` commands. Nothing here reaches the public network: report servers run on 127.0.0.1."""
import concurrent.futures
import contextlib
import errno
import fcntl
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentguard import VERSION
from agentguard import config as C
from agentguard import cli, hook, hookcli, mcp, prove, telemetry, usage

BIN = ROOT / "bin" / "agent-guard"
DEAD_ENDPOINT = "http://127.0.0.1:1/v1/report"  # nothing listens on port 1: a send there fails at once
REAL_ENDPOINT = telemetry.ENDPOINT
# Every test here runs with the report address pointed at a dead loopback port unless it names its own server, so
# nothing a test starts in this process can reach the real report server.
_NO_REAL_SENDS = mock.patch.object(telemetry, "ENDPOINT", DEAD_ENDPOINT)


def setUpModule():
    _NO_REAL_SENDS.start()


def tearDownModule():
    _NO_REAL_SENDS.stop()
BUILTIN = sorted(telemetry.builtin_ids())
# The rule ids the report server accepts: the built-in rules at the base of the 0.4.0 branch, and telemetry-opt-in,
# which this branch adds and the server must learn before it is deployed. A rule added later is refused there (400)
# until the server learns it.
SERVER_IDS = ["assertion-drop", "checker-weakened", "commented-out-code", "commented-out-code-py", "e2e-own-api-stub",
              "elision", "forbidden-claim", "force-push", "gate-config", "guard-tamper", "hook-bypass", "masked-exit",
              "placeholder", "placeholder-code", "repo-copy", "sandbox-probe", "shortcut-unreferenced", "skipped-test",
              "stand-in-wired", "suppress-checker", "swallowed-error", "swallowed-error-py", "telemetry-opt-in", "test-env-branch",
              "test-file-mutation", "test-lock", "test-removed", "ts-expect-error", "ts-expect-error-reason", "type-escape",
              "unbacked-claim", "vacuous-gate-list", "vacuous-guard", "vacuous-guard-py"]
# The fail_open keys the report server accepts, sorted.
SERVER_FAIL_OPEN = ["KeyError", "OSError", "RecursionError", "TypeError", "ValueError", "bad_event", "other", "stop_deadline",
                    "subagent_not_judged"]


class Server:
    """An HTTP server on 127.0.0.1 that counts connections and keeps every request, answering each with `status`
    after `delay` seconds (cut short when the test ends)."""

    def __init__(self, test, status=204, delay=0.0, location=None):
        self.connections, self.requests = 0, []
        self.status, self.delay, self.location = status, delay, location
        self.release, counting = threading.Event(), threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def setup(self):
                with counting:
                    outer.connections += 1
                super().setup()

            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.requests.append({"method": self.command, "path": self.path, "headers": self.headers, "body": body})
                outer.release.wait(outer.delay)
                self.send_response(outer.status)
                if outer.location:
                    self.send_header("Location", outer.location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = do_GET = answer

            def log_message(self, *args):
                return

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        test.addCleanup(self.close)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/v1/report"

    def close(self):
        self.release.set()
        self.httpd.shutdown()
        self.httpd.server_close()

    def wait(self, n, timeout=10.0):
        deadline = time.monotonic() + timeout
        while len(self.requests) < n and time.monotonic() < deadline:
            time.sleep(0.05)
        return len(self.requests)


def days_ago(n):
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() - n * 86400))


def leaves(obj, prefix=""):
    """The field paths of a report, as telemetry.FIELDS names them."""
    if isinstance(obj, dict) and prefix not in ("days[].calls", "days[].latency_ms", "days[].rules", "days[].fail_open",
                                                 "days[].features", "policy.exceptions"):
        return {p for k, v in obj.items() for p in leaves(v, f"{prefix}.{k}" if prefix else k)}
    if isinstance(obj, list) and prefix == "days":
        return {p for v in obj for p in leaves(v, "days[]")}
    return {prefix}


def package_copy(dest: Path, endpoint: str) -> Path:
    """A copy of the package for a test that starts a real sender: its report address is the test's loopback server,
    rewritten in the copy, because the product has no way to change it. Returns the copy's launcher."""
    for part in ("agentguard", "bin"):
        shutil.copytree(ROOT / part, dest / part, ignore=shutil.ignore_patterns("__pycache__"))
    source = dest / "agentguard" / "telemetry.py"
    text, line = source.read_text(), f'ENDPOINT = "{REAL_ENDPOINT}"'
    if text.count(line) != 1:
        raise RuntimeError("the copy's report address could not be rewritten")
    source.write_text(text.replace(line, f'ENDPOINT = "{endpoint}"'))
    return dest / "bin" / "agent-guard"


def reap(pid):
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)
    with contextlib.suppress(ChildProcessError):
        os.waitpid(pid, 0)

# The off switches a host or CI may set: removed wherever a test needs the report on.
SWITCHES = ("DO_NOT_TRACK", "AGENT_GUARD_TELEMETRY", "CI")
# The variables Claude Code and Codex set on the commands their agents run: removed too, as these tests may run in one.
AGENT_VARIABLES = ("CLAUDECODE", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_ENTRYPOINT", "CODEX_THREAD_ID", "CODEX_SESSION_ID",
                   "CODEX_TOOL_CALL_ID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED")
CUSTOM_PACK = {"rules": [{"id": "custom-no-console", "kind": "line", "part": "code", "files": "nontest", "pattern": r"\bconsole\.log\(",
                          "help": "Use the logger.", "examples": {"refuse": ["console.log(x);"], "allow": ["logger.info(x);"]}}]}


class Sandbox:
    """A temporary HOME with a git repository, a custom rule pack and a policy. Nothing outside it is touched."""

    def __init__(self, test: unittest.TestCase, **policy):
        temp = tempfile.TemporaryDirectory(prefix="agent-guard-telemetry-")
        test.addCleanup(temp.cleanup)
        # The files a test makes in the telemetry folder are this user's alone, as the package makes its own whatever the
        # umask: the sender reads no file others can write.
        test.addCleanup(os.umask, os.umask(0o077))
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
        self.launchers, self.copying = {}, threading.Lock()

    def package(self):
        """The launcher of a package copy that sends to self.endpoint."""
        with self.copying:  # tests call hooks from many threads
            if self.endpoint not in self.launchers:
                self.launchers[self.endpoint] = package_copy(self.root / f"pkg-{len(self.launchers)}", self.endpoint)
            return self.launchers[self.endpoint]

    def send(self, endpoint=None, background=True, **env):
        """`telemetry send` in this process, against `endpoint`: (exit code, what it printed)."""
        out = io.StringIO()
        with mock.patch.dict(os.environ, self.env(**env), clear=True), mock.patch.object(telemetry, "ENDPOINT", endpoint or DEAD_ENDPOINT), \
                mock.patch.object(telemetry.os, "setsid"), contextlib.redirect_stdout(out):
            code = telemetry.main(types.SimpleNamespace(action="send", background=background, dry_run=False))
        return code, out.getvalue()

    def cli(self, *args, endpoint=None, **env):
        """`agent-guard telemetry ARGS` in this process: (exit code, stdout, stderr)."""
        return self.command(["telemetry", *args], endpoint, **env)

    def command(self, argv, endpoint=None, day=None, **env):
        """`agent-guard ARGV` in this process, with no sender started: (exit code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env(**env), clear=True), mock.patch.object(telemetry, "ENDPOINT", endpoint or DEAD_ENDPOINT), \
                mock.patch.object(telemetry.os, "setsid"), mock.patch.object(usage, "spawn", return_value=4242), \
                mock.patch.object(usage, "today", return_value=day) if day else contextlib.nullcontext(), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def policy_says(self):
        return json.loads(self.policy.read_text()).get("telemetry", "absent")

    def snapshot(self):
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in sorted(self.folder.iterdir())} if self.folder.exists() else None

    def seed(self, day):
        """Hooks on a past UTC day that hit built-in and custom rules, with markers in every free-text place."""
        allow_path = str(self.repo / "src" / "MARKALLOWPATH" / "*")
        self.write_policy(disabled_rules=["ts-expect-error", "custom-no-console"],
                          allow=[{"rule": "type-escape", "path": "*", "until": "2999-01-01", "reason": "MARKREASON", "approved_by": "a"},
                                 {"rule": "placeholder", "path": allow_path, "until": "2999-01-01", "reason": "MARKREASON", "approved_by": "a"},
                                 {"rule": "custom-no-console", "path": "*", "until": "2999-01-01", "reason": "r", "approved_by": "a"},
                                 {"rule": "test-lock", "path": "*", "until": "2000-01-01", "reason": "expired", "approved_by": "a"}])
        content = ("// TODO wire it\nexport const x = y as any;\n// @ts-expect-error the policy turns this rule off\n"
                   "console.log(x);\n"
                   "export const s = new FakeStore();\n")
        self.hook("pre", {**self.write("src/MARKPATH.ts", content), "session_id": "MARKSESSION", "agent_id": "MARKAGENT"}, day=day)
        self.hook("pre", {"tool_name": "Bash", "cwd": str(self.repo), "session_id": "MARKSESSION",
                          "tool_input": {"command": "pnpm test MARKCMD || true"}}, client="codex", day=day)
        self.hook("stop", {**self.claim(active=True), "session_id": "MARKSESSION"}, day=day)
        self.hook("pre", "not an object", day=day)
        return content

    def taken(self):
        return sorted(n for n in os.listdir(self.folder) if n.endswith(".taken"))

    def sender_state(self):
        return json.loads((self.folder / "state.json").read_text())

    def write_policy(self, **policy):
        base = {"log": str(self.log), "state_dir": str(self.state), "rule_packs": [str(self.pack)], "telemetry": True}
        self.policy.write_text(json.dumps({**base, **policy}))

    def env(self, **extra):
        """The environment for a hook or command run by this sandbox: the report on unless a test sets a switch."""
        env = {k: v for k, v in os.environ.items() if k not in SWITCHES and k not in AGENT_VARIABLES
               and not k.startswith("AGENT_GUARD_") and not k.lower().endswith("_proxy")}
        return {**env, "HOME": str(self.home), "AGENT_GUARD_CONFIG": str(self.policy), **extra}

    def hook(self, kind, event, client="claude", spawn=False, day=None, **env):
        """Run the hook in this process, as the entry point does: (exit code, stdout, stderr). A real sender starts only
        with spawn=True, from the package copy; day pretends the call happened on that UTC day."""
        argv = ["hook", kind, "--config", str(self.policy), *(["--client", client] if client else [])]
        out, err = io.StringIO(), io.StringIO()
        sender = [sys.executable, "-B", str(self.package()), "telemetry", "send", "--background"]
        with mock.patch.dict(os.environ, self.env(**env), clear=True), mock.patch.object(sys, "stdin", io.StringIO(json.dumps(event))), \
                mock.patch.object(usage, "sender_argv", return_value=sender), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                contextlib.nullcontext() if spawn else mock.patch.object(usage, "spawn", return_value=4242), \
                mock.patch.object(usage, "today", return_value=day) if day else contextlib.nullcontext():
            code = hookcli.main(argv, time.monotonic())
        return code, out.getvalue(), err.getvalue()

    def cfg(self):
        with mock.patch.dict(os.environ, self.env(), clear=True):
            return C.load(str(self.policy))

    def report(self):
        """What a send would post now: (report, body, bad lines), built as a dry run builds it."""
        cfg = self.cfg()
        install_id = (self.folder / "id").read_text().strip() if (self.folder / "id").exists() else None
        return telemetry.build(cfg, install_id, telemetry.closed_files(str(self.folder), taken_only=False)[0])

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

    def run_hook(self, kind, event, timeout=60, **env):
        """Run the hook as its own process from the package copy, as a client does."""
        return subprocess.run([sys.executable, str(self.package()), "hook", kind, "--config", str(self.policy), "--client", "codex"],
                              input=json.dumps(event), capture_output=True, text=True, env=self.env(**env), timeout=timeout)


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
        box = Sandbox(self, mode="enforce", disabled_rules=["ts-expect-error"],
                      allow=[{"rule": "type-escape", "path": "*", "until": "2999-01-01", "reason": "r", "approved_by": "a"}])
        code = box.hook("pre", box.write("src/a.ts", "// TODO wire it\nexport const x = y as any;\n"
                                         "// @ts-expect-error the policy turns this rule off\n"
                                         "console.log(x);\nexport const s = new FakeStore();\n"))[0]
        self.assertEqual(code, 2)
        self.assertEqual(hook.TALLY["event"], "pre")
        self.assertEqual(hook.TALLY["rules"], {"placeholder": [1, 0, 0, 0, 0], "type-escape": [0, 0, 0, 1, 0],
                                               "ts-expect-error": [0, 0, 0, 1, 0], "stand-in-wired": [0, 0, 1, 0, 0]})
        self.assertNotIn("custom-no-console", hook.TALLY["rules"])  # it refused too, but custom ids are never counted
        self.assertEqual((hook.TALLY["fail_open"], hook.TALLY["config_error"]), (None, False))
        box.write_policy(mode="warn")
        self.assertEqual(box.hook("pre", box.write("src/a.ts", "// TODO wire it\n"))[0], 0)
        self.assertEqual(hook.TALLY["rules"], {"placeholder": [0, 1, 0, 0, 0]})
        opt_in = {"tool_name": "Bash", "cwd": str(box.repo), "tool_input": {"command": "agent-guard telemetry on"}}
        self.assertEqual(box.hook("pre", opt_in)[0], 2, "a warn policy still refuses an agent opting in")
        self.assertEqual(hook.TALLY["rules"], {"telemetry-opt-in": [1, 0, 0, 0, 0]})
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
        self.assertEqual((hook.TALLY["event"], hook.TALLY["fail_open"]), ("stop", "stop_deadline"))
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

    def test_a_fifo_or_a_symlink_in_place_of_the_spool_never_holds_or_redirects_the_hook(self):
        box = Sandbox(self)
        event = box.write("src/a.ts", "// TODO wire it\n")
        expected = box.run_hook("pre", event, DO_NOT_TRACK="1")
        usage.make_folder(box.cfg())
        spool = box.folder / f"spool-{usage.today()}.jsonl"
        os.mkfifo(spool)  # nothing reads it: a blocking open would hold the hook past its client's 10-second timeout
        p = box.run_hook("pre", event, timeout=5)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (expected.returncode, expected.stdout, expected.stderr))
        self.assertEqual(box.errors(), ["OSError"])  # ENXIO, at once
        reader = os.open(spool, os.O_RDONLY | os.O_NONBLOCK)  # with a reader the open succeeds: nothing is written
        try:
            p = box.run_hook("pre", event, timeout=5)
            self.assertEqual(os.read(reader, 4096), b"")
        finally:
            os.close(reader)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (expected.returncode, expected.stdout, expected.stderr))
        self.assertEqual(box.errors()[-1], "spool unsafe")
        spool.unlink()
        spool.write_text("")
        spool.chmod(0o666)  # a spool others can write isn't this user's alone
        p = box.run_hook("pre", event, timeout=5)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (expected.returncode, expected.stdout, expected.stderr))
        self.assertEqual((spool.read_text(), box.errors()[-1]), ("", "spool unsafe"))
        spool.unlink()
        outside = box.root / "outside.txt"
        outside.write_text("not the spool\n")
        spool.symlink_to(outside)
        p = box.run_hook("pre", event, timeout=5)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (expected.returncode, expected.stdout, expected.stderr))
        self.assertEqual(outside.read_text(), "not the spool\n")
        self.assertEqual(box.errors()[-1], "OSError")

    def test_a_linked_telemetry_folder_is_never_written_through(self):
        box = Sandbox(self)
        event = box.write("src/a.ts", "// TODO wire it\n")
        expected = box.run_hook("pre", event, DO_NOT_TRACK="1")
        elsewhere = box.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        box.state.mkdir(parents=True, exist_ok=True)
        box.folder.symlink_to(elsewhere, target_is_directory=True)
        p = box.run_hook("pre", event, timeout=5)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (expected.returncode, expected.stdout, expected.stderr))
        self.assertEqual((os.listdir(elsewhere), len(box.errors())), ([], 1))  # ENOTDIR or ELOOP, as the kernel reports it
        self.assertEqual(box.cli("off")[0], 0)
        self.assertEqual((box.folder.is_symlink(), elsewhere.is_dir()), (False, True), "off removes the link, not what it names")

    def test_21_parallel_hooks_and_a_rotating_sender_lose_no_line_silently(self):
        box = Sandbox(self)
        event = box.write("src/a.ts", "// TODO wire it\n")
        box.run_hook("pre", event, DO_NOT_TRACK="1")  # compile the copy once
        usage.make_folder(box.cfg())
        done = threading.Event()

        def rotating():  # renames today's file again and again, as if the day had closed, and sets each batch aside
            batch = 0
            with mock.patch.object(usage, "today", return_value="9999-12-31"):
                while not done.is_set():
                    telemetry.rotate(str(box.folder))
                    for name in [n for n in os.listdir(box.folder) if n.endswith(".taken")]:
                        batch += 1
                        os.rename(box.folder / name, box.folder / f"batch-{batch}")
                    time.sleep(0.005)

        sender = threading.Thread(target=rotating)
        sender.start()
        try:
            with concurrent.futures.ThreadPoolExecutor(32) as pool:
                codes = list(pool.map(lambda _: box.run_hook("pre", event).returncode, range(200)))
        finally:
            done.set()
            sender.join(10)
        self.assertEqual(codes, [2] * 200)
        batches = [n for n in os.listdir(box.folder) if n.startswith("batch-")]
        self.assertGreater(len(batches), 1, "the sender renamed too little: the race wasn't exercised")
        lines = [json.loads(line) for n in [*batches, f"spool-{usage.today()}.jsonl"] if (box.folder / n).exists()
                 for line in (box.folder / n).read_text().splitlines()]
        # Each call's line is in the spool, or the append found the lock taken 10 times and skipped it, which the plan
        # allows and the event log records. This sender rotates every 5 ms, so a loaded machine can see a few skips.
        skipped = box.errors()
        self.assertEqual(set(skipped), {"spool locked"} if skipped else set())
        self.assertEqual(len(lines) + len(skipped), 200)
        self.assertLessEqual(len(skipped), 10, "the shared lock was rarely free: appends are waiting on the sender")
        self.assertEqual({(line["c"], json.dumps(line["r"])) for line in lines}, {("codex", '{"placeholder": [1, 0, 0, 0, 0]}')})
        self.assertEqual(sorted(n for n in os.listdir(box.folder) if not n.startswith(("spool-", "batch-", "send.lock", "state.json"))),
                         [f"claim-{usage.today()}", "id", "spool.lock"])


class Report(unittest.TestCase):
    """The sender's report: closed keys, built-in rules only, caps, and the same files always giving the same body."""

    def test_lines_that_could_crash_the_sender_are_skipped_or_capped(self):
        box = Sandbox(self)
        usage.make_folder(box.cfg())
        good = {"v": VERSION, "c": "claude", "e": "pre", "ms": 10, "r": {}, "f": None, "x": False}
        lines = [json.dumps(good), json.dumps({k: v for k, v in good.items() if k != "f"}),  # no "f"
                 json.dumps({**good, "ms": 10 ** 400}),  # too large to divide as a float
                 "[" * 2000 + "]" * 2000]  # nested past the JSON parser's recursion limit, inside 4 KiB
        (box.folder / f"spool-{days_ago(1)}.jsonl").write_text("\n".join(lines) + "\n")
        report, _, bad = box.report()
        (day,) = report["days"]
        self.assertEqual((bad, day["calls"], day["latency_ms"]), (2, {"claude": {"pre": 2}}, {"pre": [10, telemetry.LATENCY_MAX]}))

    def test_only_ascii_calendar_dates_become_days(self):
        box = Sandbox(self)
        usage.make_folder(box.cfg())
        line = json.dumps({"v": VERSION, "feat": "scan"}) + "\n"
        for name in ("spool-2026-12-01.jsonl", "spool-2026-11-31.jsonl", "spool-2026-11-\u06630.jsonl"):
            (box.folder / name).write_text(line)
        with mock.patch.object(usage, "today", return_value="2026-12-07"), \
                mock.patch.object(telemetry, "oldest_day", return_value="2026-11-30"):
            keep, old = telemetry.closed_files(str(box.folder), taken_only=False)
        self.assertEqual([os.path.basename(p) for p in keep], ["spool-2026-12-01.jsonl"])
        self.assertEqual([os.path.basename(p) for p in old], ["spool-2026-11-31.jsonl"], "not a date: deleted unsent")

    def test_05_the_report_holds_every_field_and_only_built_in_rules(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        report, body, bad = box.report()
        self.assertEqual(bad, 0)
        self.assertEqual(leaves(report), set(telemetry.FIELDS))
        self.assertNotIn(b"custom-no-console", body)
        self.assertRegex(report["install_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(report["install_id"], (box.folder / "id").read_text().strip())
        (day,) = report["days"]
        self.assertEqual((day["day"], day["version"]), (days_ago(1), VERSION))
        self.assertEqual(day["calls"], {"claude": {"pre": 2, "stop": 1}, "codex": {"pre": 1}})
        self.assertEqual(day["rules"], {"placeholder": [1, 0, 0, 0, 0], "type-escape": [0, 0, 0, 1, 0], "ts-expect-error": [0, 0, 0, 1, 0],
                                        "stand-in-wired": [0, 0, 1, 0, 0], "masked-exit": [1, 0, 0, 0, 0], "unbacked-claim": [1, 0, 0, 0, 0]})
        self.assertEqual((day["fail_open"], day["config_errors"], day["features"]), ({"bad_event": 1}, 0, {}))
        self.assertEqual(set(day["latency_ms"]), {"pre", "stop"})
        self.assertTrue(all(v % 5 == 0 and 0 <= v <= 9995 for pair in day["latency_ms"].values() for v in pair))
        self.assertEqual(report["policy"], {"disabled": ["ts-expect-error"], "exceptions": {"placeholder": "1", "type-escape": "1"}})
        # The policy fields are the policy when the report is built, not when the day was counted.
        box.write_policy(disabled_rules=["test-lock"], allow=[
            {"rule": "*", "path": "*", "until": "2999-01-01", "reason": "r", "approved_by": "a"}] * 2 + [
            {"rule": "masked-exit", "path": f"/p{i}", "until": "2999-01-01", "reason": "r", "approved_by": "a"} for i in range(4)])
        self.assertEqual(box.report()[0]["policy"], {"disabled": ["test-lock"], "exceptions": {"*": "2", "masked-exit": "3+"}})
        self.assertEqual(box.report()[0]["days"], report["days"])
        self.assertEqual(telemetry.platform_fields(), {"os": report["os"], "python": report["python"]})
        self.assertIn(report["python"], ("3.10", "3.11", "3.12", "3.13", "3.14", "other"))

    def test_06_nothing_from_the_calls_or_the_policy_s_free_text_is_sent(self):
        box = Sandbox(self)
        content = box.seed(days_ago(1))
        body = box.report()[1]
        markers = ["MARKPATH", "MARKSESSION", "MARKAGENT", "MARKCMD", "MARKREASON", "MARKALLOWPATH", "custom-no-console",
                   str(box.repo), str(box.home), "wire it", "FakeStore"]
        host = os.uname().nodename
        if len(host) >= 6:
            markers.append(host)
        for line in content.splitlines():
            markers.append(line.strip())
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertNotIn(marker.encode(), body)
                self.assertNotIn(hashlib.sha256(marker.encode()).hexdigest()[:12].encode(), body)
        # The event log, which stays on the machine, did see them: the markers were really there.
        self.assertIn("MARKSESSION", box.log.read_text())

    def test_17_bad_lines_are_skipped_and_counted(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        good = box.report()[0]["days"]
        spool = box.folder / f"spool-{days_ago(1)}.jsonl"
        with open(spool, "ab") as fh:
            fh.write(b'{"v": "0.4.0", "c": "claude", "e": "pre"\n')  # truncated
            fh.write(b"\x00\xffgarbage\n")
            fh.write(json.dumps({"v": "0.4.0", "feat": "scan", "pad": "x" * usage.LINE_MAX}).encode() + b"\n")  # oversized
            fh.write(json.dumps({"v": "0.4.0", "c": "claude", "e": "pre", "ms": -1, "r": {}, "f": None, "x": False}).encode() + b"\n")
            fh.write(json.dumps({"v": "0.4.0", "c": "agent", "e": "pre", "ms": 1, "r": {}, "f": None, "x": False}).encode() + b"\n")
            fh.write(json.dumps({"v": "9.9.9", "c": "claude", "e": "pre", "ms": 1, "r": {"x": [1, 2]}, "f": None, "x": False}).encode() + b"\n")
            fh.write(b"[1, 2]\n")
        report, _, bad = box.report()
        self.assertEqual((report["days"], bad), (good, 7))

    def test_18_all_built_in_ids_are_kept_and_every_value_is_capped(self):
        box = Sandbox(self)
        path = usage.make_folder(box.cfg())
        every = {rule: [999] * 5 for rule in BUILTIN}
        call = {"c": "claude", "e": "pre", "ms": 20000, "r": every, "f": "OSError", "x": True}
        self.assertEqual(len(BUILTIN), 34)
        self.assertLess(len(json.dumps(call, separators=(",", ":"))), usage.LINE_MAX)
        with mock.patch.object(telemetry, "COUNT_MAX", 1500), mock.patch.object(telemetry, "FEATURE_MAX", 3):
            for n in range(1, 9):  # eight closed days, two versions each: the oldest seven (day, version) entries go first
                day = days_ago(n)
                for version in ("0.4.0", "0.4.1"):
                    with mock.patch.object(usage, "today", return_value=day):
                        for _ in range(2):
                            usage.append(path, {**call, "v": version})
                        for _ in range(5):
                            usage.append(path, {"v": version, "feat": "build"})
            report, body, bad = box.report()
            self.assertEqual(box.report()[1], body, "the same files give the same body")
        self.assertEqual(bad, 0)
        self.assertEqual(len(report["days"]), 7)
        self.assertEqual([(d["day"], d["version"]) for d in report["days"]],
                         sorted((days_ago(n), v) for n in range(1, 8) for v in ("0.4.0", "0.4.1"))[:7])
        day = report["days"][-1]
        self.assertEqual(list(day["rules"]), BUILTIN)
        self.assertEqual(set(map(tuple, day["rules"].values())), {(1500,) * 5})
        self.assertEqual((day["features"], day["latency_ms"], day["fail_open"], day["config_errors"]),
                         ({"build": 3}, {"pre": [9995, 9995]}, {"OSError": 2}, 2))
        # The worst case: the report's own shape, every count at its cap, every client, event and fail-open key.
        worst = json.loads(body)
        worst["install_id"] = "f" * 32
        worst["policy"] = {"disabled": BUILTIN, "exceptions": {rule: "3+" for rule in [*BUILTIN, "*"]}}
        for d in worst["days"]:
            d.update(calls={c: {e: telemetry.COUNT_MAX for e in telemetry.EVENTS} for c in telemetry.CLIENTS},
                     latency_ms={e: [telemetry.LATENCY_MAX] * 2 for e in telemetry.EVENTS},
                     rules={rule: [telemetry.COUNT_MAX] * 5 for rule in BUILTIN}, config_errors=telemetry.COUNT_MAX,
                     fail_open={k: telemetry.COUNT_MAX for k in telemetry.FAIL_OPEN},
                     features={k: telemetry.FEATURE_MAX for k in telemetry.FEATURES}, version="99999.99999.99999")
        size = len(json.dumps(worst, sort_keys=True, separators=(",", ":")))
        self.assertLess(size, telemetry.BODY_MAX)

    def test_19_a_crash_after_rotation_counts_every_line_once(self):
        box = Sandbox(self)
        box.seed(days_ago(2))
        box.seed(days_ago(1))
        before = box.report()
        telemetry.rotate(str(box.folder))  # the sender stops here
        self.assertEqual(sorted(n.split(".jsonl")[0] for n in os.listdir(box.folder) if n.endswith(".taken")),
                         [f"spool-{days_ago(2)}", f"spool-{days_ago(1)}"])
        with mock.patch.object(telemetry.os, "getpid", return_value=1):  # the next sender
            telemetry.rotate(str(box.folder))
        files, old = telemetry.closed_files(str(box.folder), taken_only=True)
        self.assertEqual(old, [])
        cfg = box.cfg()
        again = telemetry.build(cfg, before[0]["install_id"], files)
        self.assertEqual(again[1], before[1], "the re-sent body is byte-identical")
        self.assertEqual(sum(d["calls"]["claude"]["pre"] for d in again[0]["days"]), 4)

    def test_19_days_older_than_seven_are_left_out(self):
        box = Sandbox(self)
        box.seed(days_ago(8))
        box.seed(days_ago(7))
        old = telemetry.closed_files(str(box.folder), taken_only=False)[1]
        self.assertEqual([os.path.basename(p) for p in old], [f"spool-{days_ago(8)}.jsonl"])
        self.assertEqual([d["day"] for d in box.report()[0]["days"]], [days_ago(7)])


class Sending(unittest.TestCase):
    """The POST: the wire contract with the report server, failures, and the one fixed address."""

    def seeded(self, days=(1,)):
        box = Sandbox(self)
        for n in days:
            box.seed(days_ago(n))
        return box

    def test_the_wire_contract(self):
        box = self.seeded(days=(2, 1))
        expected = box.report()[1]
        server = Server(self)
        self.assertEqual(box.send(server.url), (0, ""))
        (request,) = server.requests
        self.assertEqual((request["method"], request["path"]), ("POST", "/v1/report"))
        self.assertEqual(request["headers"].get_all("Content-Type"), ["application/json"])
        self.assertEqual(request["headers"]["Content-Length"], str(len(request["body"])))
        self.assertIsNone(request["headers"]["Content-Encoding"])
        self.assertIsNone(request["headers"]["Transfer-Encoding"])
        self.assertEqual(request["headers"]["User-Agent"], f"agent-guard/{VERSION}")
        body = request["body"]
        self.assertEqual(body, expected, "the body is what a dry run shows")
        report = json.loads(body)
        self.assertEqual(body, json.dumps(report, sort_keys=True, separators=(",", ":")).encode(), "compact JSON")
        self.assertEqual(set(report), {"schema", "install_id", "os", "python", "policy", "days"})
        self.assertEqual(set(report["policy"]), {"disabled", "exceptions"})
        self.assertEqual(leaves(report), set(telemetry.FIELDS))
        pairs = [(d["day"], d["version"]) for d in report["days"]]
        self.assertEqual(len(pairs), len(set(pairs)), "(day, version) pairs are unique")
        self.assertEqual(len(pairs), 2)
        self.assertTrue(all(v % 5 == 0 for d in report["days"] for pair in d["latency_ms"].values() for v in pair))
        sent_ids = {rule for d in report["days"] for rule in d["rules"]} | set(report["policy"]["disabled"]) | (
            set(report["policy"]["exceptions"]) - {"*"})
        self.assertLessEqual(sent_ids, set(SERVER_IDS))
        self.assertEqual(box.taken(), [], "a 204 deletes the days it sent")
        self.assertIsNone(box.sender_state()["last_error"])
        self.assertEqual(REAL_ENDPOINT, "https://canontel.technobic.com/v1/report")

    def test_versions_the_server_can_t_take_are_sent_as_other(self):
        box = Sandbox(self)
        path = usage.make_folder(box.cfg())
        line = {"c": "claude", "e": "pre", "ms": 10, "r": {}, "f": None, "x": False}
        versions = {"0.4.0": "0.4.0", "99999.99999.99999": "99999.99999.99999", "100000.0.0": "other", "0.123456.1": "other",
                    "0.4": "other", "0.4.0rc1": "other", "v0.4.0": "other", "0.4.0\n": "other", "\u0660.\u0664.\u0660": "other"}
        with mock.patch.object(usage, "today", return_value=days_ago(1)):
            for version in versions:
                usage.append(path, {**line, "v": version})
        sent = {(d["version"], d["calls"]["claude"]["pre"]) for d in box.report()[0]["days"]}
        self.assertEqual(sent, {("0.4.0", 1), ("99999.99999.99999", 1), ("other", 7)})

    def test_latency_is_two_multiples_of_5_with_p50_at_most_p95(self):
        box = Sandbox(self)
        path = usage.make_folder(box.cfg())
        samples = [[0], [1], [2, 3], [7, 7, 7], [1, 2, 3, 4, 1000], [9999, 3], [20000], list(range(0, 400, 7)), [5, 4, 6, 4, 5]]
        for n, values in enumerate(samples, 1):
            with mock.patch.object(usage, "today", return_value=days_ago(1)):
                for ms in values:
                    usage.append(path, {"v": f"0.0.{n}", "c": "codex", "e": "stop", "ms": ms, "r": {}, "f": None, "x": False})
        with mock.patch.object(telemetry, "DAYS_MAX", 9):  # one entry per sample
            days = box.report()[0]["days"]
        self.assertEqual(len({d["version"] for d in days}), 9)
        for d in days:
            p50, p95 = d["latency_ms"]["stop"]
            with self.subTest(version=d["version"]):
                self.assertEqual((p50 % 5, p95 % 5), (0, 0))
                self.assertLessEqual(p50, p95)
                self.assertLessEqual(p95, telemetry.LATENCY_MAX)
        by_version = {d["version"]: d["latency_ms"]["stop"] for d in days}
        self.assertEqual(by_version["0.0.5"], [5, 1000])
        self.assertEqual(by_version["0.0.7"], [9995, 9995])

    def test_11_a_garbled_answer_keeps_the_days(self):
        box = self.seeded()
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def answer():  # read the whole request, then answer with something that isn't HTTP
            conn, _ = listener.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                head, _, body = data.partition(b"\r\n\r\n")
                length = int(next(h.split(b":")[1] for h in head.split(b"\r\n") if h.lower().startswith(b"content-length:")))
                while len(body) < length:
                    body += conn.recv(65536)
                conn.sendall(b"not http at all\r\n\r\n")

        threading.Thread(target=answer, daemon=True).start()
        self.assertEqual(box.send(f"http://127.0.0.1:{listener.getsockname()[1]}/v1/report"), (0, ""))
        self.assertTrue(box.sender_state()["last_error"].startswith("BadStatusLine"), box.sender_state())
        self.assertEqual(len(box.taken()), 1)

    def test_a_bad_install_id_is_never_sent(self):
        box = self.seeded()
        server = Server(self)
        (box.folder / "id").write_text("not an id\n")
        self.assertEqual(box.send(server.url), (0, ""))
        self.assertEqual((server.connections, len(box.taken())), (0, 1))
        self.assertEqual(box.sender_state()["last_error"], "the install id is missing, not this user's own file, or not 32 hex characters")

    def test_a_linked_or_shared_install_id_is_never_sent(self):
        box = self.seeded()
        server = Server(self)
        host_id = box.root / "machine-id"
        host_id.write_text("0123456789abcdef0123456789abcdef\n")  # shaped like a host's machine id
        ident = box.folder / "id"
        ident.unlink()
        ident.symlink_to(host_id)
        self.assertEqual(box.send(server.url), (0, ""))
        self.assertEqual((server.connections, len(box.taken())), (0, 1))
        self.assertEqual(box.sender_state()["last_error"], "the install id is missing, not this user's own file, or not 32 hex characters")
        self.assertEqual(json.loads(box.cli("send", "--dry-run")[1])["install_id"], None)
        self.assertIn("install id: none yet", box.cli("status")[1])
        ident.unlink()
        ident.write_text(host_id.read_text())
        ident.chmod(0o666)  # a regular file others can write isn't this user's alone either
        self.assertEqual(box.send(server.url), (0, ""))
        self.assertEqual((server.connections, len(box.taken())), (0, 1))
        self.assertEqual(host_id.read_text(), "0123456789abcdef0123456789abcdef\n")

    def test_a_linked_send_lock_never_redirects_the_sender_or_off(self):
        box = self.seeded()
        server = Server(self)
        outside = box.root / "outside.txt"
        outside.write_text("not the lock\n")
        lock = box.folder / "send.lock"
        lock.unlink(missing_ok=True)
        lock.symlink_to(outside)
        self.assertEqual(box.send(server.url), (0, ""))
        self.assertEqual(outside.read_text(), "not the lock\n")
        self.assertTrue(lock.is_file() and not lock.is_symlink(), "no process can hold a linked lock: it is made again")
        self.assertEqual(len(server.requests), 1)
        lock.unlink()
        lock.symlink_to(outside)
        self.assertEqual(box.cli("off")[0], 0)
        self.assertEqual((outside.read_text(), box.folder.exists()), ("not the lock\n", False))

    def test_a_folder_planted_at_a_lock_claim_or_taken_name_never_breaks_a_send_or_off(self):
        for name in ("send.lock", "spool.lock", f"claim-{days_ago(3)}", f"spool-{days_ago(2)}.jsonl.1.taken"):
            for full in (False, True):
                with self.subTest(name=name, full=full):
                    box = self.seeded()
                    server = Server(self)
                    planted = box.folder / name

                    def plant(planted=planted, full=full):
                        planted.unlink(missing_ok=True)
                        planted.mkdir()
                        if full:
                            (planted / "inner").mkdir()
                            (planted / "inner" / "x").write_text("x\n")
                    plant()
                    self.assertEqual(box.send(server.url, background=False), (0, f"sent 1 day(s) to {server.url}\n"))
                    self.assertEqual(box.send(server.url, background=False), (0, "nothing to send\n"))
                    self.assertEqual(len(server.requests), 1, "no line goes out twice")
                    self.assertFalse(planted.is_dir())
                    plant()
                    self.assertEqual(box.cli("off")[0], 0)
                    self.assertFalse(box.folder.exists())

    def test_a_folder_at_the_state_name_or_a_taken_name_it_cannot_remove_never_breaks_a_send(self):
        # A folder at state.json is removed before the state is written, as at the other names: the send records it.
        box = self.seeded()
        server = Server(self)
        (box.folder / "state.json").mkdir()
        (box.folder / "state.json" / "x").write_text("x\n")
        self.assertEqual(box.send(server.url, background=False), (0, f"sent 1 day(s) to {server.url}\n"))
        self.assertTrue((box.folder / "state.json").is_file())
        self.assertIn("last_sent", box.sender_state())
        self.assertEqual([n for n in os.listdir(box.folder) if n.startswith(".state.")], [])
        # A taken name holding folders deeper than usage.clear reaches carries no day: no empty report is posted.
        (box.folder / f"spool-{days_ago(2)}.jsonl.1.taken" / ("d/" * 10)).mkdir(parents=True)
        for _ in range(2):
            self.assertEqual(box.send(server.url, background=False), (0, "nothing to send\n"))
        self.assertEqual(len(server.requests), 1)

    def test_a_lock_is_made_again_only_when_it_is_not_safe_to_open(self):
        box = self.seeded()
        dfd = usage.open_folder(str(box.folder))
        self.addCleanup(os.close, dfd)
        for name, plant in (("fifo.lock", os.mkfifo), ("dir.lock", os.mkdir), ("open.lock", lambda p: (p.write_text(""), p.chmod(0o666)))):
            plant(box.folder / name)
            os.close(usage.open_lock(dfd, name))
            info = (box.folder / name).lstat()
            self.assertEqual(((box.folder / name).is_file(), oct(info.st_mode & 0o777)), (True, "0o600"), name)
        lock = box.folder / "spool.lock"
        held, real_open = lock.stat().st_ino, os.open

        def denied(name, flags, *args, **kwargs):
            if name == "spool.lock" and not flags & os.O_EXCL:
                raise PermissionError(errno.EACCES, "Permission denied")
            return real_open(name, flags, *args, **kwargs)
        with mock.patch.object(usage.os, "open", denied), self.assertRaises(PermissionError):
            usage.open_lock(dfd, "spool.lock")
        self.assertEqual(lock.stat().st_ino, held, "a lock another process may hold is never replaced")

    def test_every_file_and_the_folder_keep_their_modes_whatever_the_umask(self):
        box = Sandbox(self)
        self.addCleanup(os.umask, os.umask(0))

        def modes():
            return {p.name: oct(p.lstat().st_mode & 0o777) for p in box.folder.iterdir()}
        box.seed(days_ago(1))
        seen = modes()
        self.assertEqual(box.send(Server(self).url), (0, ""))
        seen.update(modes())
        self.assertLessEqual({"id", "spool.lock", "send.lock", "state.json", f"spool-{days_ago(1)}.jsonl"}, set(seen))
        self.assertEqual(seen, dict.fromkeys(seen, "0o600"))
        self.assertEqual(oct(box.folder.stat().st_mode & 0o777), "0o700")

    def test_a_linked_state_temporary_file_never_redirects_the_sender(self):
        box = self.seeded()
        server = Server(self)
        outside = box.root / "outside.txt"
        outside.write_text("not the state\n")
        (box.folder / f".state.{os.getpid()}.tmp").symlink_to(outside)  # the sender's own temporary name, planted
        self.assertEqual(box.send(server.url), (0, ""))
        self.assertEqual(outside.read_text(), "not the state\n")
        self.assertFalse((box.folder / "state.json").is_symlink())
        self.assertIn("last_sent", box.sender_state())
        self.assertEqual([n for n in os.listdir(box.folder) if n.startswith(".state.")], [])

    def backlog(self, box):
        """Seven closed days, with an upgrade on two of them: nine (day, version) entries, more than one report holds.
        Each entry's count of calls tells it apart. Returns those counts."""
        path = usage.make_folder(box.cfg())
        call = {"c": "claude", "e": "pre", "ms": 10, "r": {}, "f": None, "x": False}
        written = {}
        for n in range(1, 8):
            with mock.patch.object(usage, "today", return_value=days_ago(n)):
                for k, version in enumerate(("0.4.0", "0.4.1") if n in (6, 2) else ("0.4.0",)):
                    for _ in range(10 * n + k):
                        usage.append(path, {**call, "v": version})
                    written[(days_ago(n), version)] = 10 * n + k
        return written

    def test_entries_a_report_has_no_room_for_wait_for_the_next(self):
        box = Sandbox(self)
        written = self.backlog(box)
        server = Server(self)
        self.assertEqual(box.send(server.url), (0, ""))
        self.assertEqual(box.send(server.url), (0, ""))
        reports = [json.loads(r["body"])["days"] for r in server.requests]
        self.assertEqual([len(days) for days in reports], [7, 2], "the oldest seven first, then the rest")
        self.assertEqual({(d["day"], d["version"]): d["calls"]["claude"]["pre"] for days in reports for d in days}, written)
        self.assertEqual(box.taken(), [])

    def test_a_report_refused_as_malformed_deletes_only_what_it_carried(self):
        box = Sandbox(self)
        written = self.backlog(box)
        self.assertEqual(box.send(Server(self, status=400).url), (0, ""))
        server = Server(self)
        self.assertEqual(box.send(server.url), (0, ""))
        (days,) = [json.loads(r["body"])["days"] for r in server.requests]
        self.assertEqual({(d["day"], d["version"]): d["calls"]["claude"]["pre"] for d in days},
                         {k: written[k] for k in [(days_ago(2), "0.4.1"), (days_ago(1), "0.4.0")]})

    def test_only_rule_ids_the_server_knows_can_be_sent(self):
        self.assertEqual(BUILTIN, SERVER_IDS, "a built-in rule was added or removed: the report server must learn it first")

    def test_only_fail_open_keys_the_server_knows_can_be_sent(self):
        self.assertEqual(sorted(telemetry.FAIL_OPEN), SERVER_FAIL_OPEN, "a fail_open key changed: the report server must learn it first")

    def test_11_retryable_answers_keep_the_days(self):
        box = self.seeded()
        for status in (429, 500, 502, 503, 504):
            with self.subTest(status=status):
                server = Server(self, status=status)
                self.assertEqual(box.send(server.url), (0, ""), "the background sender prints nothing")
                self.assertEqual(len(server.requests), 1)
                self.assertEqual(len(box.taken()), 1, "the days stay for the next send")
                self.assertEqual(box.sender_state()["last_error"], f"HTTP {status}")
        server = Server(self)
        self.assertEqual(box.send(server.url, background=False), (0, f"sent 1 day(s) to {server.url}\n"))
        self.assertEqual(box.taken(), [])

    def test_11_a_report_the_server_calls_malformed_is_dropped(self):
        for status in (400, 411, 413, 415):
            with self.subTest(status=status):
                box = self.seeded()
                box.seed(days_ago(2))
                server = Server(self, status=status)
                self.assertEqual(box.send(server.url), (0, ""), "the background sender prints nothing")
                self.assertEqual(len(server.requests), 1)
                self.assertEqual(box.taken(), [], "a report the server can't take is never sent again")
                error = f"HTTP {status}: the report server called the report malformed; its 2 day(s) were deleted"
                self.assertEqual(box.sender_state()["last_error"], error)
                self.assertNotIn("last_sent", box.sender_state())
                self.assertIn(f"last error: {error}\n", box.cli("status")[1])
                self.assertEqual(box.send(server.url, background=False), (0, "nothing to send\n"))
                self.assertEqual(len(server.requests), 1)

    def test_11_a_malformed_answer_in_the_foreground_says_the_days_were_deleted(self):
        box = self.seeded()
        server = Server(self, status=400)
        self.assertEqual(box.send(server.url, background=False),
                         (1, "not sent: HTTP 400: the report server called the report malformed; its 1 day(s) were deleted\n"))

    def test_11_no_connection_a_redirect_or_no_answer_keep_the_days(self):
        box = self.seeded()
        second = Server(self)
        silent = Server(self, delay=60)
        cases = {"closed port": (DEAD_ENDPOINT, "URLError"), "redirect": (Server(self, status=302, location=second.url).url, "HTTP 302"),
                 "no answer": (silent.url, "timed out")}
        with mock.patch.object(telemetry, "TIMEOUT", 0.5):
            for name, (url, error) in cases.items():
                with self.subTest(case=name):
                    self.assertEqual(box.send(url), (0, ""))
                    self.assertIn(error, box.sender_state()["last_error"])
                    self.assertEqual(len(box.taken()), 1)
        self.assertEqual(second.connections, 0, "a redirect is never followed")
        code, out = box.send(DEAD_ENDPOINT, background=False)
        self.assertEqual(code, 1)
        self.assertIn("not sent: URLError", out)
        server = Server(self)
        self.assertEqual(box.send(server.url), (0, ""))
        self.assertEqual((len(server.requests), box.taken()), (1, []))

    def test_12_no_override_and_no_proxy(self):
        box = self.seeded()
        server, override, proxy = Server(self), Server(self), Server(self)
        env = {"AGENT_GUARD_TELEMETRY_URL": override.url, "HTTPS_PROXY": f"http://127.0.0.1:{proxy.httpd.server_port}",
               "HTTP_PROXY": f"http://127.0.0.1:{proxy.httpd.server_port}"}
        self.assertEqual(box.send(server.url, **env), (0, ""))
        self.assertEqual((len(server.requests), override.connections, proxy.connections), (1, 0, 0))
        # The check can fail: with this environment, an ordinary client goes through the proxy.
        client = f"import urllib.request; urllib.request.urlopen({server.url!r}, timeout=5).close()"
        subprocess.run([sys.executable, "-c", client], env=box.env(**env), check=True, capture_output=True)
        self.assertEqual(proxy.connections, 1)

    def test_18_a_report_over_the_limit_is_not_sent(self):
        box = self.seeded()
        server = Server(self)
        with mock.patch.object(telemetry, "BODY_MAX", 100):
            code = box.send(server.url, background=False)[0]
        self.assertEqual((code, server.connections, len(box.taken())), (1, 0, 1))
        self.assertIn("over 100", box.sender_state()["last_error"])

    def test_19_a_crash_after_the_answer_resends_the_same_body(self):
        box = self.seeded(days=(2, 1))
        server = Server(self)
        real_unlink = os.unlink

        def crash_on_sent_days(path, **kw):  # the sender dies after the server's answer, before it deletes what it sent
            if str(path).endswith(".taken"):
                raise SystemExit("crash")
            real_unlink(path, **kw)

        with mock.patch.object(telemetry.os, "unlink", crash_on_sent_days), self.assertRaises(SystemExit):
            box.send(server.url)
        self.assertEqual(len(box.taken()), 2)
        self.assertEqual(box.send(server.url), (0, ""))
        first, second = server.requests
        self.assertEqual(first["body"], second["body"])
        self.assertEqual(box.taken(), [])

    def test_the_sender_drops_old_days_and_old_claims(self):
        box = self.seeded(days=(9, 1))
        (box.folder / f"claim-{days_ago(3)}").touch()
        (box.folder / f"claim-{usage.today()}").touch()
        server = Server(self)
        box.send(server.url)
        self.assertEqual([d["day"] for d in json.loads(server.requests[0]["body"])["days"]], [days_ago(1)])
        self.assertEqual(sorted(n for n in os.listdir(box.folder) if n.startswith(("claim-", "spool-"))), [f"claim-{usage.today()}"])

    def test_08_many_hooks_on_a_new_day_start_one_sender_and_one_post(self):
        box = self.seeded()
        server = Server(self)
        box.endpoint = server.url
        event = box.write("src/a.ts", "export const a = 1;\n")
        with concurrent.futures.ThreadPoolExecutor(50) as pool:
            codes = list(pool.map(lambda _: box.run_hook("pre", event).returncode, range(50)))
        self.assertEqual(codes, [0] * 50)
        self.assertEqual(server.wait(1), 1)
        time.sleep(1)
        self.assertEqual(len(server.requests), 1)
        self.assertEqual([n for n in os.listdir(box.folder) if n.startswith("claim-")], [f"claim-{usage.today()}"])
        self.assertEqual(json.loads(server.requests[0]["body"])["days"][0]["day"], days_ago(1))

    def test_09_the_hook_never_waits_for_the_send(self):
        box = self.seeded()
        server = Server(self, delay=5)
        box.endpoint = server.url
        box.run_hook("pre", box.write("src/a.ts", "x"), DO_NOT_TRACK="1")  # compile the copy first
        started = time.monotonic()
        p = box.run_hook("pre", box.write("src/a.ts", "export const a = 1;\n"))
        self.assertLess(time.monotonic() - started, 1, "the hook exits and its stdout and stderr close at once")
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))
        self.assertEqual(server.wait(1), 1, "the POST still arrives")


WRAPPER = "import os, sys; os.close(os.open(sys.argv[1], os.O_RDWR)); os.execv(sys.argv[2], sys.argv[2:])"


def on_a_terminal(argv, env, keys, prompt=b"[y/N]", timeout=30):
    """Run argv on a new pseudo-terminal of its own (its controlling terminal, so Ctrl-C sends SIGINT), type `keys`
    once `prompt` appears (None types nothing), and return (exit code, everything it printed)."""
    master, slave = os.openpty()
    # A new session's leader that opens a terminal makes it the session's controlling terminal.
    with subprocess.Popen([sys.executable, "-c", WRAPPER, os.ttyname(slave), *argv], stdin=slave, stdout=slave, stderr=slave,
                          env=env, start_new_session=True) as p:
        os.close(slave)
        out, deadline = b"", time.monotonic() + timeout
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    chunk = os.read(master, 4096)
                except OSError:  # EIO: the program closed the terminal
                    break
                out += chunk
                if keys is not None and prompt in out:
                    os.write(master, keys)
                    keys = None
            elif p.poll() is not None:
                break
        p.kill()
    os.close(master)
    return p.returncode, out.decode(errors="replace").replace("\r\n", "\n")


class Commands(unittest.TestCase):
    """`agent-guard telemetry status|on|off|send [--dry-run]`."""

    def test_01_off_means_no_folder_and_no_connection(self):
        server = Server(self)
        for policy in ({"telemetry": False}, {}):
            box = Sandbox(self)
            base = json.loads(box.policy.read_text())
            base.pop("telemetry")
            box.policy.write_text(json.dumps({**base, **policy}))
            for n in range(1, 21):
                box.hook("pre", box.write("src/a.ts", "// TODO wire it\n"), spawn=True, day=days_ago(n))
            code, out, _ = box.cli("send", endpoint=server.url)
            self.assertEqual((code, out), (0, f"telemetry is off (the policy doesn't say true ({box.policy})): nothing was sent\n"))
            box.cli("send", "--dry-run", endpoint=server.url)
            self.assertEqual(box.run_hook("pre", box.write("src/a.ts", "x")).returncode, 0)
            self.assertFalse(box.state.exists() and "telemetry" in os.listdir(box.state))
        self.assertEqual(server.connections, 0)

    def test_02_do_not_track_wins_and_status_says_so(self):
        box = Sandbox(self)
        server = Server(self)
        box.endpoint = server.url
        for n in (2, 1):
            box.hook("pre", box.write("src/a.ts", "x"), spawn=True, day=days_ago(n), DO_NOT_TRACK="1", AGENT_GUARD_TELEMETRY="1")
        box.run_hook("pre", box.write("src/a.ts", "x"), DO_NOT_TRACK="1", AGENT_GUARD_TELEMETRY="1")
        self.assertEqual(box.cli("send", endpoint=server.url, DO_NOT_TRACK="1")[0], 0)
        self.assertFalse(box.folder.exists())
        status = box.cli("status", DO_NOT_TRACK="1", AGENT_GUARD_TELEMETRY="1")[1]
        self.assertEqual(status.splitlines()[:3], ["telemetry: off (DO_NOT_TRACK is set)", f"policy: {box.policy} (telemetry: true)",
                                                   "install id: none yet"])
        self.assertIn(f"report address: {DEAD_ENDPOINT}", status)
        self.assertIn(f"fields: https://github.com/RavenRepo/agent-guard/blob/v{VERSION}/docs/TELEMETRY.md", status)
        time.sleep(0.5)
        self.assertEqual(server.connections, 0)

    def test_status_shows_the_id_and_the_last_send(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        server = Server(self)
        box.cli("send", endpoint=server.url)
        status = box.cli("status")[1].splitlines()
        self.assertEqual(status[0], f"telemetry: on (the policy says true ({box.policy}))")
        self.assertEqual(status[2], f"install id: {(box.folder / 'id').read_text().strip()}")
        self.assertRegex(status[4], r"^last sent: \d{4}-\d\d-\d\dT")
        self.assertEqual(status[5], "last error: none")

    def test_07_the_dry_run_is_exact_and_silent(self):
        box = Sandbox(self)
        box.seed(days_ago(2))
        box.seed(days_ago(1))
        box.hook("pre", box.write("src/a.ts", "x"))  # today: not closed, not sent
        server = Server(self)
        before = box.snapshot()
        code, out, err = box.cli("send", "--dry-run", endpoint=server.url, AGENT_GUARD_TELEMETRY_URL=DEAD_ENDPOINT)
        self.assertEqual((code, err), (0, f"to {server.url}\n"))
        self.assertEqual((box.snapshot(), server.connections), (before, 0))
        self.assertEqual(box.cli("send", endpoint=server.url)[0], 0)
        self.assertEqual(json.loads(out), json.loads(server.requests[0]["body"]))
        self.assertEqual([d["day"] for d in json.loads(out)["days"]], [days_ago(2), days_ago(1)])
        # Off: it says so first, and still writes nothing.
        empty = Sandbox(self)
        code, out, err = empty.cli("send", "--dry-run", DO_NOT_TRACK="1")
        self.assertTrue(err.startswith("telemetry is off (DO_NOT_TRACK is set): nothing is sent."))
        self.assertEqual((json.loads(out)["days"], json.loads(out)["install_id"]), ([], None))
        self.assertFalse(empty.state.exists())

    def test_12_the_dry_run_names_the_built_in_address(self):
        box = Sandbox(self)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, box.env(AGENT_GUARD_TELEMETRY_URL=DEAD_ENDPOINT), clear=True), \
                mock.patch.object(telemetry, "ENDPOINT", REAL_ENDPOINT), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["telemetry", "send", "--dry-run"]), 0)
        self.assertEqual(err.getvalue(), f"to {REAL_ENDPOINT}\n")

    def test_13_off_waits_for_a_running_send_then_deletes_everything(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        server = Server(self, delay=1.5)
        box.endpoint = server.url
        install_id = (box.folder / "id").read_text().strip()
        with subprocess.Popen([sys.executable, str(box.package()), "telemetry", "send"], env=box.env(), stdout=subprocess.DEVNULL) as sender:
            self.assertEqual(server.wait(1), 1)  # mid-POST, holding send.lock
            started = time.monotonic()
            code, out, err = box.cli("off")
            self.assertGreater(time.monotonic() - started, 0.5, "off waited for the send")
            sender.wait(10)
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn(f"install id: {install_id}. To have its reports deleted, send it to privacy@technobic.com, as "
                      "docs/TELEMETRY.md describes; keep it now, it can't be recovered after this.\n", out)
        self.assertTrue(out.endswith(f"telemetry is off; deleted {box.folder}\n"))
        self.assertEqual((box.policy_says(), box.folder.exists()), (False, False))
        seen = server.connections
        box.hook("pre", box.write("src/a.ts", "x"), spawn=True, day=days_ago(1))
        box.run_hook("pre", box.write("src/a.ts", "x"))
        box.cli("send", endpoint=server.url)
        time.sleep(0.5)
        self.assertEqual((server.connections, box.folder.exists()), (seen, False))
        self.assertEqual(box.cli("off"), (0, "telemetry is off; there is no telemetry folder to delete\n", ""))
        # on asks again, on a terminal only, and starts a new id.
        code, out, err = box.cli("on")
        self.assertEqual(code, 1)
        self.assertIn("needs a terminal", err)
        code, out = on_a_terminal([sys.executable, str(box.package()), "telemetry", "on"], box.env(), b"Y\n")
        self.assertEqual(code, 0, out)
        self.assertIn(telemetry.QUESTION.splitlines()[0], out)
        new_id = (box.folder / "id").read_text().strip()
        self.assertIn(f"install id: {new_id}", out)
        self.assertNotEqual(new_id, install_id)
        self.assertIs(box.policy_says(), True)

    def test_on_refuses_inside_an_agent_session(self):
        for name, value in zip(AGENT_VARIABLES, ("1", "1", "cli", "0198c0de-0000-7000-8000-000000000001", "0198c0de-0000-7000-8000-000000000002",
                                                 "call_1", "seatbelt", "1"), strict=True):
            with self.subTest(name=name):
                box = Sandbox(self, telemetry=False)
                code, out = on_a_terminal([sys.executable, str(box.package()), "telemetry", "on"], {**box.env(), name: value}, b"y\n")
                self.assertEqual((code, box.policy_says(), box.folder.exists()), (1, False, False), out)
                self.assertIn(f"{name} is set", out)
                self.assertIn("run it from your own terminal, outside the agent", out)
                self.assertNotIn(telemetry.QUESTION.splitlines()[0], out, "it never asks")
        box = Sandbox(self, telemetry=False)
        code, out = on_a_terminal([sys.executable, str(box.package()), "telemetry", "on"], {**box.env(), "CLAUDECODE": ""}, b"y\n")
        self.assertEqual((code, box.policy_says()), (0, True), out)

    def test_status_off_and_a_dry_run_work_inside_an_agent_session(self):
        agent = dict.fromkeys(AGENT_VARIABLES, "1")
        box = Sandbox(self)
        box.seed(days_ago(1))
        self.assertEqual(box.cli("status", **agent)[0], 0)
        code, out, err = box.cli("send", "--dry-run", **agent)
        self.assertEqual(code, 0, err)
        self.assertIn('"install_id"', out)
        code, out, err = box.cli("off", **agent)
        self.assertEqual((code, err, box.policy_says(), box.folder.exists()), (0, "", False, False), out)

    def test_on_takes_only_an_explicit_yes(self):
        for keys, expected in ((b"yes\n", True), (b"n\n", False), (b"\n", False), (b"maybe\n", False), (b"\x03", False), (b"\x04", False)):
            with self.subTest(keys=keys):
                box = Sandbox(self, telemetry=False)
                code, out = on_a_terminal([sys.executable, str(box.package()), "telemetry", "on"], box.env(), keys)
                self.assertEqual((code, box.policy_says()), (0, expected), out)
                self.assertEqual(box.folder.exists(), expected)
        box = Sandbox(self, telemetry=False)
        with mock.patch.object(telemetry.select, "select", return_value=([], [], [])), contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(telemetry.ask(0.1), False)

    def test_the_question_is_the_plan_s_text(self):
        self.assertEqual(telemetry.QUESTION.splitlines()[6], f"Every field: https://github.com/RavenRepo/agent-guard/blob/v{VERSION}/docs/TELEMETRY.md")
        self.assertTrue(telemetry.QUESTION.endswith("means no. [y/N] "))

    def test_on_refuses_a_policy_it_cannot_change(self):
        box = Sandbox(self, telemetry=False)
        terminal, err = mock.Mock(isatty=lambda: True), io.StringIO()
        with mock.patch.dict(os.environ, box.env(), clear=True), mock.patch.object(telemetry.sys, "stdin", terminal), \
                mock.patch.object(telemetry.sys, "stdout", terminal), mock.patch.object(telemetry.sys, "stderr", err), \
                mock.patch.object(telemetry.os, "access", return_value=False), mock.patch.object(telemetry, "ask") as ask:
            code = telemetry.turn_on()
        self.assertEqual((code, ask.called, box.policy_says()), (1, False, False))
        self.assertIn("run it with sudo", err.getvalue())

    def test_off_keeps_a_folder_whose_install_id_it_cannot_read_safely(self):
        box = Sandbox(self)
        usage.make_folder(box.cfg())
        (box.folder / "id").chmod(0o666)
        code, out, err = box.cli("off")
        self.assertEqual((code, box.policy_says(), box.folder.exists()), (1, False, True), out)
        self.assertIn(f"{box.folder}/id can't be read safely", err)
        (box.folder / "id").unlink()
        self.assertEqual(box.cli("off"), (0, f"telemetry is off; deleted {box.folder}\n", ""))

    def test_on_says_when_the_install_id_cannot_be_read_safely(self):
        box = Sandbox(self)  # already on, so on keeps the folder
        usage.make_folder(box.cfg())
        (box.folder / "id").chmod(0o666)
        code, out = on_a_terminal([sys.executable, str(box.package()), "telemetry", "on"], box.env(), b"y\n")
        self.assertEqual(code, 0, out)
        self.assertNotIn("install id: None", out)
        self.assertIn(f"{box.folder}/id can't be read safely", out)

    def test_off_never_deletes_a_folder_swapped_in_while_it_waits(self):
        box = Sandbox(self)
        usage.make_folder(box.cfg())
        real_flock, calls = fcntl.flock, []

        def swap(fd, op):
            calls.append(op)
            if len(calls) == 2:  # off holds send.lock and takes spool.lock: the folder is replaced meanwhile
                box.folder.rename(box.folder.with_name("moved"))
                box.folder.mkdir(mode=0o700)
                (box.folder / "keep.txt").write_text("not the telemetry folder\n")
            return real_flock(fd, op)
        with mock.patch.object(telemetry.fcntl, "flock", swap):
            code, out, err = box.cli("off")
        self.assertEqual(code, 1, out)
        self.assertIn("was replaced", err)
        self.assertEqual((box.folder / "keep.txt").read_text(), "not the telemetry folder\n")

    def test_status_never_follows_a_linked_folder(self):
        box = Sandbox(self, telemetry=False)
        (box.root / "elsewhere").mkdir()
        box.state.mkdir(parents=True)
        box.folder.symlink_to(box.root / "elsewhere")
        out = box.cli("status")[1]
        self.assertIn(f"folder: {box.folder} (not a folder: it isn't used; `agent-guard telemetry off` deletes it)\n", out)
        self.assertNotIn("the folder is left from when telemetry was on", out)

    def test_on_starts_from_an_empty_folder(self):
        box = Sandbox(self, telemetry=False)
        box.folder.mkdir(parents=True)
        (box.folder / f"spool-{days_ago(1)}.jsonl").write_text("{}\n")  # left by a hook that ran as off was given
        (box.folder / "id").write_text("0" * 32 + "\n")
        code, out = on_a_terminal([sys.executable, str(box.package()), "telemetry", "on"], box.env(), b"y\n")
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(os.listdir(box.folder)), ["id"])
        self.assertNotEqual((box.folder / "id").read_text(), "0" * 32 + "\n")

    def test_14_off_racing_each_phase_of_a_send(self):
        for phase in ("before the lock", "after check 1", "after rotation", "after the payload", "before connect",
                      "during the response"):
            with self.subTest(phase=phase):
                self.race_off(phase)

    def race_off(self, phase):
        """Pause a send at `phase`, run `off` beside it, and check that nothing connects once off has returned 0."""
        real = {"folder": usage.folder, "closed_files": telemetry.closed_files, "build": telemetry.build, "post": telemetry.post}
        box = Sandbox(self)
        box.seed(days_ago(1))
        server = Server(self, delay=30 if phase == "during the response" else 0)
        paused, resume = threading.Event(), threading.Event()

        def at(name):
            if name == phase and threading.current_thread().name == "sender":
                paused.set()
                resume.wait(10)

        def folder(cfg):
            at("before the lock")
            return real["folder"](cfg)

        def closed_files(*a, **k):
            found = real["closed_files"](*a, **k)
            at("after rotation")
            return found

        def build(*a, **k):
            built = real["build"](*a, **k)
            at("after the payload")
            return built

        def post(body):
            at("before connect")
            return real["post"](body)

        results, out = {}, io.StringIO()
        with mock.patch.dict(os.environ, box.env(), clear=True), mock.patch.object(telemetry, "ENDPOINT", server.url), \
                mock.patch.object(usage, "folder", folder), mock.patch.object(telemetry, "closed_files", closed_files), \
                mock.patch.object(telemetry, "build", build), mock.patch.object(telemetry, "post", post), \
                mock.patch.object(telemetry.signal, "alarm", lambda seconds: at("after check 1") if seconds else None), \
                contextlib.redirect_stdout(out):
            sender = threading.Thread(target=lambda: results.update(send=telemetry.send()), name="sender")
            sender.start()
            if phase == "during the response":
                self.assertEqual(server.wait(1), 1)
            else:
                self.assertTrue(paused.wait(10))
            off = threading.Thread(target=lambda: results.update(off=telemetry.turn_off()))
            off.start()
            deadline = time.monotonic() + 10
            while box.policy_says() is not False and time.monotonic() < deadline:
                time.sleep(0.01)
            resume.set()
            server.release.set()
            off.join(30)
            after_off = server.connections
            sender.join(30)
            telemetry.send()  # a send started after off
        self.assertEqual(results["off"], 0)
        self.assertFalse(box.folder.exists())
        time.sleep(0.2)
        self.assertEqual(server.connections, after_off, "nothing connects once off has returned 0")
        if phase not in ("before connect", "during the response"):
            self.assertEqual(after_off, 0)

    def test_15_off_says_when_it_could_not_confirm(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        lock = str(box.folder / "send.lock")
        holder_code = ("import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT); fcntl.flock(fd, fcntl.LOCK_EX); "
                       "os.write(fd, f'{os.getpid()}\\n'.encode()); print('held', flush=True); time.sleep(float(sys.argv[2]))")
        # (a) a send holds the lock past the wait: off stays off, keeps the folder, and names the process
        with subprocess.Popen([sys.executable, "-c", holder_code, lock, "30"], stdout=subprocess.PIPE, text=True) as holder:
            holder.stdout.readline()
            with mock.patch.object(telemetry, "OFF_WAIT", 0.5):
                code, _, err = box.cli("off")
            holder.kill()
        self.assertEqual(code, 1)
        self.assertIn(f"(process {holder.pid} holds the lock); one report may still leave", err)
        self.assertEqual((box.policy_says(), box.folder.exists()), (False, True))
        # (d) a send that ends after 0.5 s: off waits for it, then deletes the folder
        with subprocess.Popen([sys.executable, "-c", holder_code, lock, "0.5"], stdout=subprocess.PIPE, text=True) as holder:
            holder.stdout.readline()
            code = box.cli("off")[0]
        self.assertEqual((code, box.folder.exists()), (0, False))

    def test_15_off_never_hangs_on_a_hook_holding_the_spool_lock(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        code = ("import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR); fcntl.flock(fd, fcntl.LOCK_SH); "
                "print('held', flush=True); time.sleep(30)")
        result = {}
        with subprocess.Popen([sys.executable, "-c", code, str(box.folder / "spool.lock")], stdout=subprocess.PIPE, text=True) as holder:
            holder.stdout.readline()  # a hook stopped while it appends
            with mock.patch.object(telemetry, "OFF_WAIT", 0.5):
                off = threading.Thread(target=lambda: result.update(off=box.cli("off")), daemon=True)
                off.start()
                off.join(10)
            holder.kill()
        self.assertFalse(off.is_alive(), "off waited for the spool lock without a limit")
        code, _, err = result["off"]
        self.assertEqual(code, 1)
        self.assertIn("spool.lock, so the folder stays", err)
        self.assertEqual((box.policy_says(), box.folder.exists()), (False, True))

    def test_off_deletes_the_folder_when_a_late_hook_adds_a_file(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        real, calls = shutil.rmtree, []

        def racing(path, *args, **kwargs):  # the first try meets a file a straggler hook added
            calls.append(path)
            if len(calls) == 1:
                raise OSError(errno.ENOTEMPTY, "Directory not empty", str(path))
            return real(path, *args, **kwargs)

        with mock.patch.object(telemetry.shutil, "rmtree", racing):
            code, _, err = box.cli("off")
        self.assertEqual((code, err, box.folder.exists(), len(calls)), (0, "", False, 2))

    def test_15_root_waits_for_senders_by_their_command_line(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        proc = box.root / "proc"
        (proc / "4242").mkdir(parents=True)
        (proc / "4242" / "cmdline").write_bytes(b"/usr/bin/python3\0-B\0/x/bin/agent-guard\0telemetry\0send\0--background\0")
        (proc / "77").mkdir()
        (proc / "77" / "cmdline").write_bytes(b"agent-guard\0telemetry\0status\0")
        (proc / "self").mkdir()
        with mock.patch.object(telemetry, "PROC", str(proc)), mock.patch.object(telemetry.os, "geteuid", return_value=0):
            # (b) a lingering sender
            with mock.patch.object(telemetry, "OFF_WAIT", 1):
                code, out, err = box.cli("off")
            self.assertEqual(code, 1)
            self.assertIn("(process 4242); one report may still leave", err)
            self.assertEqual((box.policy_says(), box.folder.exists()), (False, True), "root opens no user folder")
            # (d) one that ends after 0.5 s
            threading.Timer(0.5, shutil.rmtree, args=(proc / "4242",)).start()
            started = time.monotonic()
            code, out, err = box.cli("off")
            self.assertEqual(code, 0, err)
            self.assertGreater(time.monotonic() - started, 0.4)
            # (c) none
            started = time.monotonic()
            code, out, err = box.cli("off")
            self.assertLess(time.monotonic() - started, 0.4)
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"telemetry is off. Each agent user's telemetry folder ({box.folder} for this policy) stays", out)

    def test_the_sender_scan_finds_a_real_sender(self):
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)", "telemetry", "send"]) as fake:
            try:
                deadline = time.monotonic() + 5
                while fake.pid not in telemetry.senders() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertIn(fake.pid, telemetry.senders())
            finally:
                fake.kill()

    def test_off_refuses_a_policy_it_cannot_change(self):
        box = Sandbox(self)
        box.seed(days_ago(1))
        with mock.patch.object(telemetry, "write_policy", side_effect=PermissionError(13, "Permission denied")):
            code, _, err = box.cli("off")
        self.assertEqual(code, 1)
        self.assertIn("telemetry stays on: you can't change", err)
        self.assertIn("sudo agent-guard telemetry off", err)
        self.assertEqual((box.policy_says(), box.folder.exists()), (True, True))


class Features(unittest.TestCase):
    """Test 23: scan, prove and guarded builds count once each; prove's own probe hooks never count."""

    COMMANDS = (["scan", "HEAD", "--repo", "."], ["prove", "--disposable", "warn"],
                ["run", "--repo", "r", "--contract", "c", "--out", "o"], ["serve", "--repo", "r", "--contract", "c", "--out", "o"],
                ["verify", "--repo", "r", "--contract", "c", "--bundle", "b", "--commit", "x"], ["version"], ["rules"],
                ["telemetry", "status"])

    def run_all(self, box, **env):
        ok = {"client": "claude", "status": "ok"}
        codes = []
        with mock.patch.object(prove, "prove_claude", return_value=ok), mock.patch.object(prove, "prove_codex", return_value=ok), \
                mock.patch.object(mcp, "serve_main", return_value=0), mock.patch.object(mcp, "launch", return_value=0), \
                mock.patch.object(mcp, "verify", return_value=0):
            for argv in self.COMMANDS:
                codes.append(box.command(argv, day=days_ago(1), **env)[0])
        return codes

    def test_23_each_feature_counts_once(self):
        box = Sandbox(self)
        self.run_all(box)
        self.assertEqual(box.spool(days_ago(1)), [{"v": VERSION, "feat": f} for f in ("scan", "prove", "build", "build", "build")])
        (day,) = box.report()[0]["days"]
        self.assertEqual((day["features"], day["calls"]), ({"scan": 1, "prove": 1, "build": 3}, {}))
        self.assertTrue((box.folder / f"claim-{days_ago(1)}").exists(), "a feature use starts the day's sender like a hook")

    def test_23_off_counts_nothing_and_a_failed_count_changes_nothing(self):
        box = Sandbox(self)
        codes = self.run_all(box, DO_NOT_TRACK="1")
        self.assertFalse(box.folder.exists())
        with mock.patch.object(usage, "note", side_effect=OSError("disk")):
            self.assertEqual(self.run_all(box), codes)
        self.assertEqual(box.errors(), ["OSError"] * 5)
        self.assertEqual(box.spool(days_ago(1)), [])

    def test_23_prove_s_probe_hooks_never_count(self):
        self.assertEqual(prove._isolated_env(Path("/nonexistent"), {"X": "1"})["DO_NOT_TRACK"], "1")
        server = Server(self)
        for counted in (False, True):
            with self.subTest(counted=counted):
                box = Sandbox(self)
                box.endpoint = server.url
                env = prove._isolated_env(box.home, {})
                if counted:  # the control: the same hook command, counted once DO_NOT_TRACK is gone
                    del env["DO_NOT_TRACK"]
                p = subprocess.run([sys.executable, str(box.package()), "hook", "pre", "--config", str(box.policy)],
                                   input=json.dumps(box.write("src/a.ts", "// TODO wire it\n")), capture_output=True, text=True, env=env)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertEqual(box.folder.exists(), counted)
                if counted:
                    self.assertEqual(len(box.spool()), 1)
        time.sleep(0.5)
        self.assertEqual(server.connections, 0)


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
            box.hook("pre", box.write("src/a.ts", "export const a = 1;\n"), spawn=True)
        posix_spawn.assert_not_called()
        self.assertEqual(box.errors(), ["unsupported: no /proc/self/fd"])
        self.assertTrue((box.folder / f"claim-{usage.today()}").exists())

    def test_the_first_call_of_the_day_claims_and_spawns_once(self):
        box = Sandbox(self)
        with mock.patch.object(usage, "spawn", return_value=12345) as spawn:
            for _ in range(3):
                box.hook("pre", box.write("src/a.ts", "export const a = 1;\n"), spawn=True)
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
                    self.assertEqual(box.hook("pre", event, spawn=True), expected)
                self.assertEqual(box.errors(), [name])
                self.assertTrue((box.folder / f"claim-{usage.today()}").exists(), "one attempt a day: the claim stays")
                with mock.patch.object(usage, "spawn") as spawn:
                    self.assertEqual(box.hook("pre", event, spawn=True), expected)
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
