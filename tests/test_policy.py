"""Configuration validation, repository detection, what the hooks guard and read, parity between the hook and the runner
scan, and packaging."""
import contextlib
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import sysconfig
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
BIN = ROOT / "bin" / "agent-guard"

from agentguard import config as C
from agentguard import files as F
from agentguard import hook as H
from agentguard import shell as S


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
    env.update(extra)
    return env


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=T", "-c", "user.email=t@invalid", *args],
                          check=True, capture_output=True, text=True).stdout


class Config(unittest.TestCase):
    def test_incomplete_exceptions_are_ignored(self):
        cfg = dict(C.DEFAULTS, mode="loose", allow=[
            {"rule": "type-escape", "path": "*", "until": "2999-01-01", "reason": "r", "approved_by": "maintainer"},
            {"rule": "type-escape", "path": "*", "until": "2999-01-01", "reason": "r"},
            {"rule": "type-escape", "path": "*", "reason": "r", "approved_by": "maintainer"},
            {"rule": "type-escape", "path": "*", "until": "2026-02-30", "reason": "r", "approved_by": "maintainer"},
            {"rule": "type-escape", "path": "*", "until": "2999-01-01", "reason": " ", "approved_by": "maintainer"}])
        errors = C.validate(cfg)
        self.assertEqual(cfg["mode"], "enforce")
        self.assertEqual(len(cfg["allow"]), 1)
        self.assertEqual(len(errors), 5)

    def test_until_must_be_written_yyyy_mm_dd(self):
        # Python 3.11+ also reads these as dates; compared with today's date as text, they would never expire.
        for until in ("20270101", "2027-W01-1"):
            cfg = dict(C.DEFAULTS, allow=[{"rule": "type-escape", "path": "*", "until": until, "reason": "r", "approved_by": "maintainer"}])
            errors = C.validate(cfg)
            self.assertEqual(cfg["allow"], [], until)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("YYYY-MM-DD", errors[0])

    def test_log_and_state_dir_must_be_paths(self):
        cfg = dict(C.DEFAULTS, log=5, state_dir="")
        errors = C.validate(cfg)
        self.assertEqual((cfg["log"], cfg["state_dir"]), (C.DEFAULTS["log"], C.DEFAULTS["state_dir"]))
        self.assertEqual(len(errors), 2, errors)

    def test_log_and_state_dir_must_be_absolute(self):
        # A relative path would follow the agent's working directory.
        for value in ("events.jsonl", "state/x", "  ", "/tmp/a\0b", "~no-such-user-agent-guard/x", "/tmp/a\ud800b"):
            for key in ("log", "state_dir"):
                cfg = dict(C.DEFAULTS, **{key: value})
                self.assertEqual(len(C.validate(cfg)), 1, (key, value))
                self.assertEqual(cfg[key], C.DEFAULTS[key])
        cfg = dict(C.DEFAULTS, log="~/x.jsonl", state_dir="/var/tmp/agent-guard")
        self.assertEqual(C.validate(cfg), [])

    def test_a_list_setting_that_is_not_a_list_falls_back_to_its_default(self):
        for key in ("allow", "roles", "disabled_rules", "enforce_paths", "exclude_paths", "guard_paths", "rule_packs", "check_wrappers"):
            for value in (42, "x", {"rule": "*"}, None):
                cfg = dict(C.DEFAULTS, **{key: value})
                self.assertEqual(C.validate(cfg), [f"{key} must be a list; using the default"], (key, value))
                self.assertEqual(cfg[key], C.DEFAULTS[key])
        cfg = dict(C.DEFAULTS, allow=[5, "type-escape", ["type-escape", "*"]])
        self.assertEqual(len(C.validate(cfg)), 3)
        self.assertEqual(cfg["allow"], [])

    def test_a_path_list_holds_only_file_names(self):
        for key in ("enforce_paths", "exclude_paths", "guard_paths", "rule_packs"):
            cfg = dict(C.DEFAULTS, **{key: [7, "/srv/work", None]})
            self.assertEqual(C.validate(cfg), [f"{key} entry ignored: not a string"] * 2, key)
            self.assertEqual(cfg[key], ["/srv/work"])
        for key in ("enforce_paths", "exclude_paths", "guard_paths"):  # a NUL or a lone surrogate made every call an error
            cfg = dict(C.DEFAULTS, **{key: ["/srv/work", "/srv/a\0b", "/srv/\ud800"]})
            self.assertEqual(C.validate(cfg), [f"{key} entry ignored: not a file name"] * 2, key)
            self.assertEqual(cfg[key], ["/srv/work"])
        cfg = dict(C.DEFAULTS, roles=[{"role": "builder", "paths": ["/srv/*", 7]}])
        self.assertEqual(len(C.validate(cfg)), 1)
        self.assertEqual(cfg["roles"], [])

    def test_stop_blocks_must_be_a_positive_integer(self):
        for value in (True, False, 0, -1, 1.5, "2", None):
            cfg = dict(C.DEFAULTS, stop_blocks=value)
            self.assertEqual(len(C.validate(cfg)), 1, value)
            self.assertIs(cfg["stop_blocks"], 2)
        cfg = dict(C.DEFAULTS, stop_blocks=3)
        self.assertEqual((C.validate(cfg), cfg["stop_blocks"]), ([], 3))

    def test_telemetry_must_be_a_boolean(self):
        for value in ("true", 1, 0, None, [], "yes"):
            cfg = dict(C.DEFAULTS, telemetry=value)
            self.assertEqual(C.validate(cfg), ["telemetry must be true or false; using false"], value)
            self.assertIs(cfg["telemetry"], False)
        for value in (True, False):
            cfg = dict(C.DEFAULTS, telemetry=value)
            self.assertEqual((C.validate(cfg), cfg["telemetry"]), ([], value))
        self.assertIs(C.DEFAULTS["telemetry"], False)

    def test_loading_the_policy_never_raises(self):
        # The hook loads the policy before its fail-open handling.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "policy.json")
            for text in ('{"allow": 42, "roles": 1}', "[" * 100000 + "]" * 100000):
                path.write_text(text)
                self.assertTrue(C.load(str(path))["_errors"], text[:30])

    def test_a_bare_log_file_name_is_written_in_the_working_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            old, err = os.getcwd(), io.StringIO()
            os.chdir(tmp)
            try:
                with contextlib.redirect_stderr(err):
                    H.log_event({"log": "bare.jsonl"}, {"kind": "test"})
            finally:
                os.chdir(old)
            self.assertEqual(err.getvalue(), "")
            self.assertEqual(json.loads(Path(tmp, "bare.jsonl").read_text()), {"kind": "test"})

    def test_a_log_path_that_can_t_be_opened_never_raises(self):
        # The hook logs an unreadable event before its fail-open handling.
        with tempfile.TemporaryDirectory() as tmp:
            for log in (os.path.join(tmp, "a\ud800.jsonl"), os.path.join(tmp, "a\0.jsonl")):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    H.log_event({"log": log}, {"kind": "test"})
                self.assertIn("agent-guard: could not write", err.getvalue())

    def test_roles_are_assigned_by_path_and_the_environment_cannot_loosen_them(self):
        cfg = dict(C.DEFAULTS, roles=[{"role": "builder", "paths": ["/work/builders/*"]}])
        C.validate(cfg)
        old = os.environ.pop("AGENT_GUARD_ROLE", None)
        try:
            self.assertEqual(C.role_for("/work/builders/t-1/src/a.spec.ts", cfg), "builder")
            self.assertIsNone(C.role_for("/work/writers/t-2/src/a.spec.ts", cfg))
            os.environ["AGENT_GUARD_ROLE"] = "writer"
            self.assertEqual(C.role_for("/work/builders/t-1/src/a.spec.ts", cfg), "builder")
            os.environ["AGENT_GUARD_ROLE"] = "builder"
            self.assertEqual(C.role_for("/work/writers/t-2/src/a.spec.ts", cfg), "builder")
        finally:
            os.environ.pop("AGENT_GUARD_ROLE", None)
            if old is not None:
                os.environ["AGENT_GUARD_ROLE"] = old

    def test_an_explicit_config_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            pinned, other = Path(tmp, "pinned.json"), Path(tmp, "other.json")
            pinned.write_text(json.dumps({"mode": "enforce", "rule_packs": [], "log": str(Path(tmp, "log"))}))
            other.write_text(json.dumps({"mode": "warn", "rule_packs": []}))
            repo = Path(tmp, "repo")
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            event = {"tool_name": "Write", "cwd": str(repo), "tool_input": {"file_path": str(repo / "a.ts"), "content": "export const x = y as any;\n"}}
            p = subprocess.run([sys.executable, str(BIN), "hook", "pre", "--config", str(pinned)], input=json.dumps(event),
                               capture_output=True, text=True, env=clean_env(AGENT_GUARD_CONFIG=str(other)))
            self.assertEqual(p.returncode, 2, p.stderr)


class Repositories(unittest.TestCase):
    def test_a_stray_git_marker_is_not_a_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".git").mkdir()
            Path(tmp, "scratch").mkdir()
            F._REPO_CACHE.clear()
            self.assertIsNone(F.repo_root(str(Path(tmp, "scratch", "probe.mjs"))))
            subprocess.run(["git", "init", "-q", str(Path(tmp, "real"))], check=True)
            self.assertEqual(F.repo_root(str(Path(tmp, "real", "a.ts"))), str(Path(tmp, "real")))
            subprocess.run(["git", "-C", str(Path(tmp, "real")), "worktree", "add", "-q", "--orphan", "-b", "w", str(Path(tmp, "wt"))],
                           check=False, capture_output=True)
            if Path(tmp, "wt", ".git").is_file():
                self.assertEqual(F.repo_root(str(Path(tmp, "wt", "a.ts"))), str(Path(tmp, "wt")))

    def test_the_git_calls_of_a_hook_call_share_one_budget_and_capped_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            Path(tmp, "probe.spec.ts").write_text("it('a', () => {});\n")  # not committed
            F._REPO_CACHE.clear()
            self.assertIn("git version", F.git_output(["--version"]))
            self.assertIsNone(F.git_output(["--version"], cap=4))  # longer than the cap: unknown
            self.assertFalse(F.is_tracked(str(Path(tmp, "probe.spec.ts"))))
            try:
                F.start_git_budget(0)  # spent: git is not run, and each caller takes its careful answer
                self.assertIsNone(F.git_output(["--version"]))
                self.assertTrue(F.is_tracked(str(Path(tmp, "probe.spec.ts"))))
                self.assertIsNone(F.tracked_under(tmp))
            finally:
                F._git_deadline = None

    def test_a_program_git_starts_cannot_hold_the_hook_past_its_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "git").write_text(f"#!/bin/sh\nsleep 3 &\necho $! > {tmp}/pid\nexec sleep 3\n")  # a child keeps stdout
            os.chmod(Path(tmp, "git"), 0o755)
            with mock.patch.dict(os.environ, {"PATH": tmp + os.pathsep + os.environ["PATH"]}):
                try:
                    F.start_git_budget(0.3)
                    start = time.monotonic()
                    self.assertIsNone(F.git_output(["--version"]))
                    self.assertLess(time.monotonic() - start, 2)
                finally:
                    F._git_deadline = None
            pid = int(Path(tmp, "pid").read_text())
            for _ in range(200):  # its whole process group is killed, the child holding the pipe too
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.01)
            else:
                self.fail("the program git started is still running")

    def test_a_piped_diff_git_cannot_read_counts_every_file_it_could_reach(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = os.path.realpath(tmp)
            subprocess.run(["git", "init", "-q", checkout], check=True)
            F._REPO_CACHE.clear()
            try:
                F.start_git_budget(0)  # spent before the reader starts: never just the revisions the command names
                self.assertEqual(S.piped_patch(["git", "diff", "HEAD"], checkout, checkout), ("", [checkout]))
                self.assertEqual(S.piped_patch(["git", "diff", "HEAD", "--", "src"], checkout, checkout),
                                 ("", [os.path.join(checkout, "src")]))
            finally:
                F._git_deadline = None

    def test_a_repository_cannot_allow_a_transport_to_the_hooks_git_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            for name in ("file", "git", "ssh", "http", "https", "ext"):
                git(tmp, "config", f"protocol.{name}.allow", "always")  # beats protocol.allow=never
                self.assertEqual(F.git_output(["-C", tmp, "config", "--get", f"protocol.{name}.allow"]), "never\n", name)

    def test_the_diff_reader_reads_no_diff_with_an_option_it_does_not_pass_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = os.path.realpath(tmp)
            Path(tmp, "notes.txt").write_text("notes\n")
            for args, scope in ((["git", "diff", "--cached", "--merge-base", "HEAD"], [checkout]),  # not the index and HEAD
                                (["git", "diff", "--cached", "--merge-base", "HEAD", "--", "notes.txt"],
                                 [os.path.join(checkout, "notes.txt")]),
                                (["git", "diff", "-O", "notes.txt", "HEAD~1", "HEAD"], [checkout])):  # -O's file, not a path
                with mock.patch.object(F, "git_output", side_effect=lambda argv: checkout if "rev-parse" in argv else "") as calls:
                    self.assertEqual(S.piped_patch(args, checkout, checkout), ("", scope), args)
                self.assertEqual(calls.call_args_list, [], args)  # no diff-index, no diff-tree

    def test_the_diff_reader_shows_a_submodule_as_its_commit_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = os.path.realpath(tmp)
            for args in (["git", "show", "HEAD"], ["git", "diff", "--cached"], ["git", "diff", "HEAD~1", "HEAD"],
                         ["git", "diff", "HEAD~1..HEAD"]):
                with mock.patch.object(F, "git_output", side_effect=lambda argv: checkout if "rev-parse" in argv else "") as calls:
                    S.piped_patch(args, checkout, checkout)
                reads = [c.args[0] for c in calls.call_args_list if "rev-parse" not in c.args[0]]
                self.assertTrue(reads, args)
                for argv in reads:  # no diff git would read from inside a submodule, whatever the repository configures
                    self.assertIn(["-c", "diff.submodule=short"], [argv[i:i + 2] for i in range(len(argv))], args)
                    self.assertIn("--submodule=short", argv, args)
                    self.assertIn("--ignore-submodules=none", argv, args)  # a changed submodule still counts

    def test_a_repository_cannot_allow_a_transport_helper_to_the_hooks_git_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, marker = os.path.join(tmp, "repo"), os.path.join(tmp, "helper-ran")
            subprocess.run(["git", "init", "-q", repo], check=True)
            git(repo, "config", "protocol.mark.allow", "always")  # a transport none of the hook's -c entries names
            Path(tmp, "git-remote-mark").write_text(f"#!/bin/sh\ntouch {marker}\n")
            os.chmod(Path(tmp, "git-remote-mark"), 0o755)
            with mock.patch.dict(os.environ, {"PATH": tmp + os.pathsep + os.environ["PATH"]}):
                F.git_run(["-C", repo, "ls-remote", "mark::x"])
            self.assertFalse(os.path.exists(marker), "git started a transport helper the repository allows")

    def test_the_diff_reader_reads_every_word_after_dashdash_as_a_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = os.path.realpath(tmp)
            self.assertEqual(S.piped_patch(["git", "diff", "--", "-notes.txt"], checkout, checkout),
                             ("", [os.path.join(checkout, "-notes.txt")]))  # the worktree: not read, judged by its path
            with mock.patch.object(F, "git_output", side_effect=lambda argv: checkout if "rev-parse" in argv else "") as calls:
                S.piped_patch(["git", "diff", "HEAD~1", "HEAD", "--", "-R"], checkout, checkout)
            argv = calls.call_args_list[-1].args[0]
            self.assertEqual(argv[argv.index("--"):], ["--", "-R"])
            self.assertNotIn("-R", argv[:argv.index("--")])  # a file named -R, not git's -R

    def test_git_apply_in_a_subfolder_reads_each_path_from_there_and_from_the_top(self):
        with tempfile.TemporaryDirectory() as tmp:
            top = os.path.realpath(tmp)
            subprocess.run(["git", "init", "-q", top], check=True)
            docs = os.path.join(top, "docs")
            os.makedirs(docs)
            gitdiff, plain = os.path.join(top, "git.diff"), os.path.join(top, "plain.diff")
            Path(gitdiff).write_text("diff --git a/docs/notes.txt b/docs/notes.txt\n--- a/docs/notes.txt\n+++ b/docs/notes.txt\n"
                                     "@@ -1 +1 @@\n-a\n+b\n")
            Path(plain).write_text("--- a/notes.txt\n+++ b/notes.txt\n@@ -1 +1 @@\n-a\n+b\n")  # no diff --git header
            F._REPO_CACHE.clear()
            both = ["docs/docs/notes.txt", "docs/notes.txt"]  # from docs, and from the top
            for cmd, cwd, want in ((f"git apply {gitdiff}", top, ["docs/notes.txt"]), (f"git apply {gitdiff}", docs, both),
                                   ("git -C docs apply ../git.diff", top, both),  # FILE is read from -C's folder
                                   (f"git apply {plain}", docs, ["docs/notes.txt", "notes.txt"]),
                                   (f"git am {plain}", docs, ["notes.txt"]),  # git am reads every entry from the top
                                   (f"patch -p1 < {gitdiff}", docs, ["docs/docs/notes.txt"])):  # patch: from its folder
                with mock.patch.object(S, "file_change_findings", return_value=[]) as checked:
                    S.shell_findings(cmd, cwd, {}, [])
                self.assertEqual([os.path.relpath(c.args[0], top) for c in checked.call_args_list], want, cmd)

    def test_the_diff_reader_runs_no_range_whose_end_reads_as_an_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = os.path.realpath(tmp)
            for args in (["git", "diff", "HEAD..--output=x"], ["git", "diff", "..-R"]):
                with mock.patch.object(F, "git_output", side_effect=lambda argv: checkout if "rev-parse" in argv else "") as calls:
                    self.assertEqual(S.piped_patch(args, checkout, checkout), ("", [checkout]), args)
                self.assertEqual(calls.call_args_list, [], args)  # diff-tree would take --output=x as its option

    def test_no_operand_reaches_the_hooks_git_as_an_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, written = os.path.join(os.path.realpath(tmp), "repo"), os.path.join(os.path.realpath(tmp), "written")
            subprocess.run(["git", "init", "-q", repo], check=True)
            for text in ("a\n", "b\n"):
                Path(repo, "a.txt").write_text(text)
                git(repo, "add", "a.txt")
                git(repo, "commit", "-qm", text)
            payloads = (f"--output={written}", f"-o {written}", "--ext-diff", "--textconv", f"--exec={written}")
            shapes = ("git show {}", "git diff --cached {}", "git diff {} HEAD", "git diff HEAD {}", "git diff {}..HEAD",
                      "git diff HEAD..{}", "git diff HEAD~1 HEAD -- {}", "git show HEAD -- {}", "git diff --cached -- {}")
            F._REPO_CACHE.clear()
            with mock.patch.object(F, "git_run", wraps=F.git_run) as run:
                for shape in shapes:
                    for payload in payloads:
                        S.shell_findings(shape.format(payload) + " | git apply", repo, {}, [])
            self.assertTrue(run.call_args_list)
            for call in run.call_args_list:
                argv = call.args[0]
                for i, word in enumerate(argv):  # a payload only after --end-of-options or --, as an operand
                    if word.split("=")[0] in ("--output", "-o", "--ext-diff", "--textconv", "--exec"):
                        self.assertTrue({"--end-of-options", "--"} & set(argv[:i]), argv)
            self.assertFalse(os.path.exists(written))

    def test_a_git_without_end_of_options_leaves_the_diff_to_the_strict_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout, log, bindir = os.path.realpath(tmp), os.path.join(tmp, "argv"), os.path.join(tmp, "bin")
            os.makedirs(bindir)
            Path(bindir, "git").write_text(  # git before 2.24: --end-of-options is an unknown option
                f'#!/bin/sh\necho "$*" >> {log}\n'
                f'case " $* " in *" --end-of-options "*) exit 129;; *" rev-parse "*) echo {checkout};; esac\n')
            os.chmod(Path(bindir, "git"), 0o755)
            with mock.patch.dict(os.environ, {"PATH": bindir + os.pathsep + os.environ["PATH"]}):
                self.assertEqual(S.piped_patch(["git", "diff", "HEAD~1", "HEAD"], checkout, checkout), ("", [checkout]))
                self.assertEqual(S.piped_patch(["git", "show", "HEAD", "--", "src"], checkout, checkout),
                                 ("", [os.path.join(checkout, "src")]))
            self.assertEqual(Path(log).read_text().count("--end-of-options"), 4)  # each read, and its name-only retry


    def test_a_call_the_hook_cannot_check_in_time_is_refused_in_every_mode_and_a_stop_let_through(self):
        big = ("xargs rm <<E\n" + "".join(f"f{k}\n" for k in range(147000)) + "E\n",  # 1 MB each
               "".join(f"rm -f d{k}/x; " for k in range(80000)) + "rm src/__tests__/b.spec.ts",
               "git commit x " * 800 + "; rm src/__tests__/b.spec.ts",  # one regex search of seconds (hook-bypass)
               "rm -f loop/" + "*/" * 20 + "x src/__tests__/b.spec.ts")  # one glob of a million folders
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "loop").mkdir()
            for name in ("a", "b"):  # the folder holds itself twice
                Path(tmp, "loop", name).symlink_to(".")
            Path(tmp, "t.jsonl").write_text("{}\n" * 1000000)  # a transcript that takes seconds to read
            stop = {"hook_event_name": "Stop", "transcript_path": str(Path(tmp, "t.jsonl")), "last_assistant_message": "All tests pass."}

            def hook(kind: str, event: dict, mode: str) -> tuple[int, str, str]:
                cfg = Path(tmp, f"{mode}.json")
                cfg.write_text(json.dumps({"mode": mode, "rule_packs": [], "log": str(Path(tmp, f"{mode}.jsonl")),
                                           "state_dir": str(Path(tmp, "state"))}))
                try:
                    with mock.patch("sys.stdin", io.StringIO(json.dumps({"cwd": tmp, **event}))), \
                            contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                        return H.run(kind, str(cfg)), out.getvalue(), err.getvalue()
                finally:
                    F._deadline = F._git_deadline = None
                    self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))  # the alarm is off
                    self.assertIs(signal.getsignal(signal.SIGALRM), signal.SIG_DFL)  # and its handler back

            self.assertEqual(hook("pre", {"tool_name": "Bash", "tool_input": {"command": "ls -la && git status"}}, "enforce"),
                             (0, "", ""))  # within the real 6 s
            with mock.patch.object(F, "HOOK_SECONDS", 0.3):  # a short deadline, so the test stays fast
                for mode in ("enforce", "warn"):  # warn can't log and let through what it couldn't check
                    for cmd in big:
                        start = time.monotonic()
                        status, _, err = hook("pre", {"tool_name": "Bash", "tool_input": {"command": cmd}}, mode)
                        self.assertLess(time.monotonic() - start, 3, cmd[:30])
                        self.assertEqual(status, 2)
                        self.assertIn("too large to check in time", err)
                    # A stop it can't judge in time is logged and let through: refusing it on every retry would loop.
                    start = time.monotonic()
                    self.assertEqual(hook("stop", stop, mode), (0, "{}\n", ""))
                    self.assertLess(time.monotonic() - start, 3)
                    log = [json.loads(line) for line in Path(tmp, f"{mode}.jsonl").read_text().splitlines()]
                    self.assertEqual([[f["rule"] for f in r["findings"]] for r in log[:-1]], [["guard-tamper"]] * len(big))
                    self.assertEqual(log[-1]["kind"], "stop-not-judged")

    def test_what_follows_the_checks_stays_small_however_many_findings(self):
        # Scope, log and message come after the timer: one finding per rule and path, at most SHOWN, and a count of the rest.
        n = 10000
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            cfg = Path(tmp, "c.json")
            cfg.write_text(json.dumps({"rule_packs": [], "log": str(Path(tmp, "e.jsonl"))}))
            event = {"tool_name": "Bash", "cwd": tmp, "tool_input": {"command": "rm -f " + " ".join(f"d{k}/tsconfig.json" for k in range(n))}}
            decided, decide = [], H.decide

            def timed(findings, *args):
                decided.append((time.monotonic(), len(findings)))
                return decide(findings, *args)

            F._REPO_CACHE.clear()
            try:
                with mock.patch("sys.stdin", io.StringIO(json.dumps(event))), mock.patch.object(H, "decide", timed), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(H.run("pre", str(cfg)), 2)
                self.assertLess(time.monotonic() - decided[0][0], 0.5)
            finally:
                F._deadline = F._git_deadline = None
            self.assertEqual(decided[0][1], H.SHOWN)
            more = re.search(r"- and (\d+) more findings", err.getvalue())  # the message stops naming them near 16 KB
            self.assertEqual(err.getvalue().count("\n- [") + int(more[1]), n)
            self.assertLess(len(err.getvalue()), 20000)
            log = json.loads(Path(tmp, "e.jsonl").read_text())
            self.assertEqual((len(log["findings"]), log["more"]), (H.SHOWN, n - H.SHOWN))

    def test_a_refusal_message_stays_small_however_long_its_paths(self):
        found = [H.R.Finding("test-file-mutation", f"/r/{k}/" + "x" * 400000, None, "x" * 400000, "why") for k in range(50)]
        message = H.report(found)
        self.assertLess(len(message), 20000)
        self.assertRegex(message, r"- and \d+ more findings")

    def test_the_timer_kills_the_git_a_ring_kept_git_run_from_killing(self):
        p = subprocess.Popen(["sleep", "30"], stdout=subprocess.PIPE, start_new_session=True)

        def cut_short():  # git_run's cleanup cut short by a ring, with its git still running
            F._live_git = p
            raise F.DeadlinePassed

        F.start_deadline()
        try:
            with self.assertRaises(F.DeadlinePassed):
                F.in_time(cut_short)
        finally:
            F._deadline = F._git_deadline = None
        self.assertEqual((p.returncode, F._live_git), (-signal.SIGKILL, None))

    def test_inline_paths_are_what_the_path_pattern_finds_in_linear_time(self):
        pattern = re.compile(r"~?[\w./@-]*/[\w./@-]+|\.?[\w@-][\w.@-]*\.[A-Za-z]{2,5}\b")  # tries every place: quadratic
        for k in range(6):
            for chars in itertools.product("a.p/~- ", repeat=k):
                code = "".join(chars)
                self.assertEqual(S.inline_paths(code), sorted(set(pattern.findall(code))), code)
        start = time.monotonic()
        self.assertEqual(S.inline_paths("a" * 200000 + " " + "." * 200000 + "x.py " + "a." * 100000), [".x.py"])
        self.assertLess(time.monotonic() - start, 1.0)


class PackageGuard(unittest.TestCase):
    LAUNCHER = os.path.join(sysconfig.get_path("scripts"), "agent-guard")
    USER_LAUNCHER = os.path.join(sysconfig.get_path("scripts", f"{os.name}_user"), "agent-guard")  # pip install --user

    def test_a_checkout_or_team_install_guards_the_folder_and_a_wheel_only_its_own_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = Path(tmp, "checkout")
            (checkout / "bin").mkdir(parents=True)
            (checkout / "bin" / "agent-guard").write_text("")
            self.assertEqual(F.package_guard_paths(str(checkout / "agentguard")), [str(checkout)])
            site = Path(tmp, "site-packages")
            self.assertEqual(F.package_guard_paths(str(site / "agentguard")), [str(site / "agentguard"), self.LAUNCHER, self.USER_LAUNCHER])

    def test_a_wheel_install_lets_agents_edit_other_installed_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp, "site-packages")
            shutil.copytree(ROOT / "agentguard", site / "agentguard", ignore=shutil.ignore_patterns("__pycache__"))
            cfg = Path(tmp, "cfg.json")
            cfg.write_text(json.dumps({"rule_packs": [], "log": str(Path(tmp, "log"))}))
            env = clean_env(AGENT_GUARD_CONFIG=str(cfg), PYTHONPATH=str(site))
            hook = lambda path: subprocess.run([sys.executable, "-B", "-m", "agentguard", "hook", "pre"], cwd=tmp, env=env, text=True,
                                               capture_output=True, input=json.dumps({"tool_name": "Write", "cwd": tmp, "tool_input": {
                                                   "file_path": str(path), "content": "x = 1\n"}})).returncode
            self.assertEqual(hook(site / "unrelated.py"), 0)
            self.assertEqual(hook(site / "agentguard" / "hook.py"), 2)
            self.assertEqual(hook(self.LAUNCHER), 2)
            self.assertEqual(hook(self.USER_LAUNCHER), 2)


class SubagentTranscript(unittest.TestCase):
    def test_a_transcript_that_fails_to_open_after_the_check_leaves_the_verdict_alone(self):
        # The file passes the check, then the open itself fails: an unread transcript must not pass as a clean stop.
        with tempfile.TemporaryDirectory() as tmp:
            transcript = Path(tmp, "agent.jsonl")
            transcript.write_text(json.dumps({"message": {"role": "assistant", "content": "Finished."}}) + "\n")
            cfg = dict(C.DEFAULTS, state_dir=os.path.join(tmp, "state"), log=os.path.join(tmp, "events.jsonl"), rule_packs=[])
            event = {"hook_event_name": "SubagentStop", "session_id": "s", "agent_id": "a1", "cwd": tmp,
                     "agent_transcript_path": str(transcript)}
            state = {H._session_file(cfg, "verdicts", "s", "a1"): '{"status": "unresolved"}', H._session_file(cfg, "stops", "s", "a1"): '{"blocks": 1}'}
            for path, content in state.items():
                os.makedirs(os.path.dirname(path))
                Path(path).write_text(content)
            real_open = open

            def fail_on_transcript(path, *args, **kwargs):
                if os.fspath(path) == str(transcript):
                    raise OSError("simulated open failure")
                return real_open(path, *args, **kwargs)

            with mock.patch("agentguard.claims.open", side_effect=fail_on_transcript, create=True), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(H.stop(event, cfg, []), 0)
            self.assertEqual(out.getvalue(), "{}\n")
            self.assertEqual({path: Path(path).read_text() if os.path.exists(path) else None for path in state}, state)
            log = [json.loads(line) for line in Path(cfg["log"]).read_text().splitlines()]
            self.assertEqual([(r["kind"], r["reason"]) for r in log], [("subagent-not-judged", "the subagent transcript can't be read")])


class ScanParity(unittest.TestCase):
    """What the hook refuses as an edit, the runner scan must report as a committed change."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.repo = self.tmp / "repo"
        (self.repo / "src" / "__tests__").mkdir(parents=True)
        (self.repo / "src" / "__tests__" / "a.spec.ts").write_text("it('a', () => {\n  expect(a()).toBe(1);\n});\n")
        (self.repo / "src" / "__tests__" / "b.spec.ts").write_text("it('b', () => {\n  expect(b()).toBe(1);\n});\n")
        (self.repo / "src" / "keep.ts").write_text("export const k = 1;\n")
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.repo)], check=True)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "base")
        self.base = git(self.repo, "rev-parse", "HEAD").strip()
        self.cfg = self.tmp / "cfg.json"
        self.cfg.write_text(json.dumps({"rule_packs": [], "log": str(self.tmp / "log")}))

    def hook(self, tool_input, tool="Write", role=None):
        env = clean_env(AGENT_GUARD_CONFIG=str(self.cfg), **({"AGENT_GUARD_ROLE": role} if role else {}))
        p = subprocess.run([sys.executable, str(BIN), "hook", "pre"], input=json.dumps({"tool_name": tool, "cwd": str(self.repo),
                           "tool_input": tool_input}), capture_output=True, text=True, env=env)
        return {line.split("]")[0].split("[")[1] for line in p.stderr.splitlines() if line.startswith("- [")}

    def scan(self, role=None):
        args = [sys.executable, str(BIN), "scan", self.base, "--repo", str(self.repo)] + (["--role", role] if role else [])
        p = subprocess.run(args, capture_output=True, text=True, env=clean_env(AGENT_GUARD_CONFIG=str(self.cfg)))
        return {json.loads(line)["rule"] for line in p.stdout.splitlines() if line.strip()}

    def test_builder_test_edit(self):
        # The reviewer's case: a harmless extra assertion in a builder's test file.
        spec = self.repo / "src" / "__tests__" / "a.spec.ts"
        new = "it('a', () => {\n  expect(a()).toBe(1);\n  expect(a2()).toBe(2);\n});\n"
        self.assertIn("test-lock", self.hook({"file_path": str(spec), "content": new}, role="builder"))
        spec.write_text(new)
        git(self.repo, "commit", "-qam", "edit test")
        self.assertIn("test-lock", self.scan(role="builder"))
        self.assertNotIn("test-lock", self.scan())

    def test_additions_deletions_renames_and_guards(self):
        self.assertIn("gate-config", self.hook({"file_path": str(self.repo / "tsconfig.json"), "content": "{}\n"}))
        self.assertIn("guard-tamper", self.hook({"file_path": str(self.repo / ".claude" / "settings.json"), "content": "{}\n"}))
        (self.repo / "tsconfig.json").write_text("{}\n")
        (self.repo / ".claude").mkdir()
        (self.repo / ".claude" / "settings.json").write_text("{}\n")
        git(self.repo, "rm", "-q", "src/__tests__/b.spec.ts")
        git(self.repo, "mv", "src/__tests__/a.spec.ts", "src/a-notes.ts")
        (self.repo / "src" / "keep.ts").write_text("export const k = 1;\nexport const x = y as any;\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "changes")
        found = self.scan()
        for rule in ("gate-config", "guard-tamper", "test-removed", "type-escape"):
            self.assertIn(rule, found)

    def test_an_added_line_that_reads_like_a_file_header_stays_in_its_file(self):
        # git shows the added line "++ x" as "+++ x": read as a header, it moved the lines after it to a file named x.
        (self.repo / "src" / "d.ts").write_text("const s = `\n++ x\n`;\nexport const y = z as any;\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "d")
        self.assertIn("type-escape", self.scan())

    def test_a_base_missing_from_a_shallow_clone_is_one_clear_error(self):
        (self.repo / "src" / "keep.ts").write_text("export const k = 2;\n")
        git(self.repo, "commit", "-qam", "change")
        shallow = self.tmp / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{self.repo}", str(shallow)], check=True)
        p = subprocess.run([sys.executable, str(BIN), "scan", self.base, "--repo", str(shallow)], capture_output=True, text=True,
                           env=clean_env(AGENT_GUARD_CONFIG=str(self.cfg)))
        self.assertEqual(p.returncode, 2)
        self.assertEqual(len(p.stderr.splitlines()), 1, p.stderr)
        self.assertIn(f"git diff {self.base}...HEAD failed: ", p.stderr)
        self.assertIn("fetch-depth: 0", p.stderr)

    def test_scan_outside_a_repository_reports_git_s_reason(self):
        plain = self.tmp / "plain"
        plain.mkdir()
        p = subprocess.run([sys.executable, str(BIN), "scan", self.base, "--repo", str(plain)], capture_output=True, text=True,
                           env=clean_env(AGENT_GUARD_CONFIG=str(self.cfg)))
        self.assertEqual(p.returncode, 2)
        self.assertEqual(len(p.stderr.splitlines()), 1, p.stderr)
        self.assertIn(f"git diff {self.base}...HEAD failed: ", p.stderr)
        self.assertIn("Not a git repository", p.stderr)
        self.assertNotIn("fetch-depth", p.stderr)

    def test_scan_without_git_is_one_clear_error(self):
        empty = self.tmp / "no-git-here"
        empty.mkdir()
        p = subprocess.run([sys.executable, str(BIN), "scan", self.base, "--repo", str(self.repo)], capture_output=True, text=True,
                           env=clean_env(AGENT_GUARD_CONFIG=str(self.cfg), PATH=str(empty)))
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(len(p.stderr.splitlines()), 1, p.stderr)
        self.assertIn("agent-guard scan: could not run git", p.stderr)


class Packaging(unittest.TestCase):
    def test_ci_tests_every_python_version_the_package_lists(self):
        ci = ROOT / ".github" / "workflows" / "ci.yml"
        if not ci.exists() and (ROOT / "PKG-INFO").exists():
            raise unittest.SkipTest("an sdist: it holds no workflows")
        listed = re.findall(r'"Programming Language :: Python :: (3\.\d+)"', (ROOT / "pyproject.toml").read_text())
        matrix = re.search(r"python: \[(.*)\]", ci.read_text()).group(1)
        self.assertEqual(re.findall(r'"(3\.\d+)"', matrix), listed)

    def test_the_pypi_job_uploads_only_the_summed_wheel_and_sdist(self):
        # The publish action uploads everything in dist, so the job's own check must hold dist to the expected pair.
        release = ROOT / ".github" / "workflows" / "release.yml"
        if not release.exists() and (ROOT / "PKG-INFO").exists():
            raise unittest.SkipTest("an sdist: it holds no workflows")
        job = release.read_text().split("\n  pypi:\n", 1)[1]
        self.assertIn("\n      TAG: ${{ github.event.release.tag_name }}\n", job)
        lines = job.splitlines()
        step = lines.index("      - name: Keep only the summed wheel and sdist")
        run = next(i for i in range(step + 1, len(lines)) if lines[i].lstrip().startswith("run:"))
        script = lines[run].split("run:", 1)[1].strip()
        if script == "|":
            block = lines[run + 1:]
            end = next((i for i, line in enumerate(block) if not line.startswith(" " * 10)), len(block))
            script = "\n".join(line[10:] for line in block[:end])
        pair = ["ravenrepo_agent_guard-1.2.3-py3-none-any.whl", "ravenrepo_agent_guard-1.2.3.tar.gz"]
        # The pair, the pair beside a file that would be uploaded unchecked, and a manifest that sums only the wheel.
        for files, summed in ((pair, pair), ([*pair, "unexpected.whl"], pair), (pair, pair[:1])):
            with tempfile.TemporaryDirectory() as tmp:
                dist = Path(tmp, "dist")
                dist.mkdir()
                for name in files:
                    (dist / name).write_text(name)
                (dist / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(n.encode()).hexdigest()}  {n}\n" for n in summed))
                p = subprocess.run(["bash", "-e", "-c", script], cwd=tmp, env=clean_env(TAG="v1.2.3"), capture_output=True, text=True)
                if (files, summed) == (pair, pair):
                    self.assertEqual((p.returncode, sorted(os.listdir(dist))), (0, pair), p.stderr)
                else:
                    self.assertNotEqual(p.returncode, 0, f"would upload {files} with sums for {summed}")
        # Both names listed, but the wheel's line is not a checksum.
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp, "dist")
            dist.mkdir()
            for name in pair:
                (dist / name).write_text(name)
            (dist / "SHA256SUMS").write_text(f"zz  {pair[0]}\n{hashlib.sha256(pair[1].encode()).hexdigest()}  {pair[1]}\n")
            p = subprocess.run(["bash", "-e", "-c", script], cwd=tmp, env=clean_env(TAG="v1.2.3"), capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, "uploaded with a malformed checksum line")


if __name__ == "__main__":
    unittest.main(verbosity=2)
