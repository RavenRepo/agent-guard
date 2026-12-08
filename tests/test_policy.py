"""Configuration validation, repository detection, what the hooks guard and read, parity between the hook and the runner
scan, and packaging."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
BIN = ROOT / "bin" / "agent-guard"

from agentguard import config as C
from agentguard import files as F
from agentguard import hook as H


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

    def test_a_path_list_holds_only_strings(self):
        for key in ("enforce_paths", "exclude_paths", "guard_paths", "rule_packs"):
            cfg = dict(C.DEFAULTS, **{key: [7, "/srv/work", None]})
            self.assertEqual(C.validate(cfg), [f"{key} entry ignored: not a string"] * 2, key)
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
