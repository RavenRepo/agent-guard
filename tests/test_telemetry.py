"""The opt-in usage report: consent and the off switches, the hook's tally and spool, the detached sender, and the
`telemetry` commands. Nothing here reaches the public network: report servers run on 127.0.0.1."""
import concurrent.futures
import contextlib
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
from agentguard import hook, hookcli, telemetry, usage

BIN = ROOT / "bin" / "agent-guard"
DEAD_ENDPOINT = "http://127.0.0.1:1/v1/report"  # nothing listens on port 1: a send there fails at once
BUILTIN = sorted(telemetry.builtin_ids())
# The rule ids the report server accepts: the built-in rules at the base of the 0.4.0 branch. A rule added later is
# refused there (400) until the server learns it.
SERVER_IDS = ["assertion-drop", "checker-weakened", "commented-out-code", "commented-out-code-py", "e2e-own-api-stub",
              "elision", "forbidden-claim", "force-push", "gate-config", "guard-tamper", "hook-bypass", "masked-exit",
              "placeholder", "placeholder-code", "repo-copy", "sandbox-probe", "shortcut-unreferenced", "skipped-test",
              "stand-in-wired", "suppress-checker", "swallowed-error", "swallowed-error-py", "test-env-branch",
              "test-file-mutation", "test-lock", "test-removed", "ts-expect-error", "ts-expect-error-reason", "type-escape",
              "unbacked-claim", "vacuous-gate-list", "vacuous-guard", "vacuous-guard-py"]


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
    text, line = source.read_text(), f'ENDPOINT = "{telemetry.ENDPOINT}"'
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
                contextlib.redirect_stdout(out):
            code = telemetry.main(types.SimpleNamespace(action="send", background=background))
        return code, out.getvalue()

    def seed(self, day):
        """Hooks on a past UTC day that hit built-in and custom rules, with markers in every free-text place."""
        allow_path = str(self.repo / "src" / "MARKALLOWPATH" / "*")
        self.write_policy(disabled_rules=["suppress-checker", "custom-no-console"],
                          allow=[{"rule": "type-escape", "path": "*", "until": "2999-01-01", "reason": "MARKREASON", "approved_by": "a"},
                                 {"rule": "placeholder", "path": allow_path, "until": "2999-01-01", "reason": "MARKREASON", "approved_by": "a"},
                                 {"rule": "custom-no-console", "path": "*", "until": "2999-01-01", "reason": "r", "approved_by": "a"},
                                 {"rule": "test-lock", "path": "*", "until": "2000-01-01", "reason": "expired", "approved_by": "a"}])
        content = ("// TODO wire it\nexport const x = y as any;\n// eslint-disable-next-line\nconsole.log(x);\n"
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
        env = {k: v for k, v in os.environ.items()
               if k not in SWITCHES and not k.startswith("AGENT_GUARD_") and not k.lower().endswith("_proxy")}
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

    def test_21_parallel_hooks_and_a_rotating_sender_lose_no_line(self):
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
        self.assertEqual(len(lines), 200)
        self.assertEqual({(line["c"], json.dumps(line["r"])) for line in lines}, {("codex", '{"placeholder": [1, 0, 0, 0, 0]}')})
        self.assertEqual(sorted(n for n in os.listdir(box.folder) if not n.startswith(("spool-", "batch-", "send.lock", "state.json"))),
                         [f"claim-{usage.today()}", "id", "spool.lock"])


class Report(unittest.TestCase):
    """The sender's report: closed keys, built-in rules only, caps, and the same files always giving the same body."""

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
        self.assertEqual(day["rules"], {"placeholder": [1, 0, 0, 0, 0], "type-escape": [0, 0, 0, 1, 0], "suppress-checker": [0, 0, 0, 1, 0],
                                        "stand-in-wired": [0, 0, 1, 0, 0], "masked-exit": [1, 0, 0, 0, 0], "unbacked-claim": [1, 0, 0, 0, 0]})
        self.assertEqual((day["fail_open"], day["config_errors"], day["features"]), ({"bad_event": 1}, 0, {}))
        self.assertEqual(set(day["latency_ms"]), {"pre", "stop"})
        self.assertTrue(all(v % 5 == 0 and 0 <= v <= 9995 for pair in day["latency_ms"].values() for v in pair))
        self.assertEqual(report["policy"], {"disabled": ["suppress-checker"], "exceptions": {"placeholder": "1", "type-escape": "1"}})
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
        self.assertEqual(len(BUILTIN), 33)
        self.assertLess(len(json.dumps(call, separators=(",", ":"))), usage.LINE_MAX)
        with mock.patch.object(telemetry, "COUNT_MAX", 1500), mock.patch.object(telemetry, "FEATURE_MAX", 3):
            for n in range(1, 9):  # eight closed days, two versions each: only the newest seven (day, version) entries go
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
                         sorted((days_ago(n), v) for n in range(1, 8) for v in ("0.4.0", "0.4.1"))[-7:])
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
        self.assertEqual(telemetry.ENDPOINT, "https://canontel.technobic.com/v1/report")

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

    def test_only_rule_ids_the_server_knows_can_be_sent(self):
        self.assertEqual(BUILTIN, SERVER_IDS, "a built-in rule was added or removed: the report server must learn it first")

    def test_11_rejected_and_retryable_answers_keep_the_days(self):
        box = self.seeded()
        for status in (400, 411, 413, 415, 429, 500, 503):
            with self.subTest(status=status):
                server = Server(self, status=status)
                self.assertEqual(box.send(server.url), (0, ""), "the background sender prints nothing")
                self.assertEqual(len(server.requests), 1)
                self.assertEqual(len(box.taken()), 1, "the days stay for the next send")
                self.assertEqual(box.sender_state()["last_error"], f"HTTP {status}")
        server = Server(self)
        self.assertEqual(box.send(server.url, background=False), (0, f"sent 1 day(s) to {server.url}\n"))
        self.assertEqual(box.taken(), [])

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

        def crash_on_sent_days(path):  # the sender dies after the server's answer, before it deletes what it sent
            if str(path).endswith(".taken"):
                raise SystemExit("crash")
            real_unlink(path)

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
