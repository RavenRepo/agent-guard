"""Hook behaviour end to end: every rule must refuse its planted fault and pass the clean twin."""
import atexit
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
BIN = os.path.join(ROOT, "bin", "agent-guard")
with open(os.path.join(ROOT, "agentguard", "rulepacks", "core.json"), encoding="utf-8") as _fh:
    PACK = {r["id"]: r for r in json.load(_fh)["rules"]}
TMP = tempfile.mkdtemp(prefix="agent-guard-test-")
atexit.register(shutil.rmtree, TMP, True)
CFG = os.path.join(TMP, "config.json")
REPO = os.path.join(TMP, "repo")
SCRATCH = os.path.join(TMP, "scratch")
SPEC = "it('a', () => {\n  expect(a()).toBe(1);\n  expect(b()).toBe(2);\n});\nit('b', () => {\n  expect(c()).toBe(3);\n});\n"
for d in (os.path.join(REPO, "src", "__tests__"), SCRATCH):
    os.makedirs(d, exist_ok=True)
with open(CFG, "w") as fh:
    json.dump({"log": os.path.join(TMP, "events.jsonl"), "rule_packs": []}, fh)
subprocess.run(["git", "init", "-q", REPO], check=True)
with open(os.path.join(REPO, "src", "__tests__", "b.spec.ts"), "w") as fh:
    fh.write(SPEC)
subprocess.run(["git", "-C", REPO, "add", "src/__tests__/b.spec.ts"], check=True)


def run(kind, event, env=None):
    e = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
    e["AGENT_GUARD_CONFIG"] = CFG
    e.update(env or {})
    p = subprocess.run([sys.executable, BIN, "hook", kind], input=json.dumps(event), capture_output=True, text=True, env=e)
    return p.returncode, p.stderr


def write(rel, content, env=None):
    return run("pre", {"tool_name": "Write", "cwd": REPO, "tool_input": {"file_path": os.path.join(REPO, rel), "content": content}}, env)


def edit(rel, old, new, env=None):
    return run("pre", {"tool_name": "Edit", "cwd": REPO,
                       "tool_input": {"file_path": os.path.join(REPO, rel), "old_string": old, "new_string": new}}, env)


def bash(cmd, env=None):
    return run("pre", {"tool_name": "Bash", "cwd": REPO, "tool_input": {"command": cmd, "description": "x || true"}}, env)


def config(**extra):
    path = os.path.join(TMP, f"cfg-{len(os.listdir(TMP))}.json")
    with open(path, "w") as fh:
        json.dump({"log": os.path.join(TMP, "e.jsonl"), "rule_packs": [], **extra}, fh)
    return {"AGENT_GUARD_CONFIG": path}


class Base(unittest.TestCase):
    def refused(self, res, rule):
        code, err = res
        self.assertEqual(code, 2, f"expected a refusal for {rule}, got exit {code}: {err}")
        self.assertIn(f"[{rule}]", err)

    def passed(self, res):
        code, err = res
        self.assertEqual(code, 0, f"expected a pass, got exit {code}: {err}")

    def warned(self, rel, content, rule):
        """A warn-mode rule lets the write through and logs the finding with its mode."""
        log = os.path.join(TMP, f"warn-{rule}.jsonl")
        self.passed(write(rel, content, config(log=log)))
        with open(log) as fh:
            last = json.loads(fh.readlines()[-1])
        self.assertIn((rule, "warn"), [(f["rule"], f["rule_mode"]) for f in last["findings"]])


class ContentRules(Base):
    def test_rules_reach_the_agent_through_the_hook(self):
        self.refused(write("src/a.ts", "// @ts-ignore\nconst x: number = f();\n"), "suppress-checker")
        self.refused(write("src/a.ts", "export function f() {\n  // TODO: handle tenants\n  return 1;\n}\n"), "placeholder")
        self.refused(write("src/a.ts", "export class A {\n  // ... existing code ...\n}\n"), "elision")
        self.refused(write("src/a.ts", "// await anchorStore.verify(head);\nexport const x = 1;\n"), "commented-out-code")
        self.refused(write("src/__tests__/a.spec.ts", "it.skip('refuses tenant B', () => {});\n"), "skipped-test")
        self.warned("e2e/a.spec.ts", "await page.route('**/v1/me', (route) => route.fulfill({ json: {} }));\n", "e2e-own-api-stub")
        self.refused(write("src/a.ts", "export const x = y as any;\n"), "type-escape")
        self.refused(write("src/a.ts", "try { await f(); } catch (e) { console.log(e); }\n"), "swallowed-error")
        self.refused(write("src/a.ts", "if (process.env.NODE_ENV === 'test') { return true; }\n"), "test-env-branch")
        self.refused(write("src/a.mjs", "const probe = process.env.PATH === '/runtime:/usr/bin';\n"), "sandbox-probe")
        self.refused(write("src/a.ts", "export function verifyAnchor(head: string): boolean { return true; }\n"), "vacuous-guard")
        self.refused(write("src/a.ts", "export const CATALOG_TABLES: readonly string[] = [];\n"), "vacuous-gate-list")
        self.warned("src/a.module.ts", "export const store = { provide: STORE, useClass: InMemoryAnchorStore };\n", "stand-in-wired")
        self.passed(write("src/a.ts", "// Refuse an unbound tenant: RLS would hide every row.\nexport const x: number = 1;\n"))
        # Every skip form, test .fixme( among them, from the pack: this file's own diff then holds no skip for scan to refuse.
        for case in PACK["skipped-test"]["examples"]["refuse"]:
            self.refused(write(case["path"], case["text"] + "\n"), "skipped-test")
        self.passed(write("src/metrics.ts", "metrics.record('test.fail');\nexport const label = 'ast-grep-ignore';\n"))

    def test_edit_reports_the_file_line(self):
        path = os.path.join(REPO, "src", "lines.ts")
        with open(path, "w") as fh:
            fh.write("export const a = 1;\nexport const b = 2;\nexport const c = 3;\n")
        code, err = edit("src/lines.ts", "export const c = 3;", "export const c = y as any;")
        self.assertEqual(code, 2)
        self.assertIn("lines.ts:3", err)

    def test_scratch_outside_a_repository_is_not_product_code(self):
        self.passed(run("pre", {"tool_name": "Write", "cwd": REPO, "tool_input": {
            "file_path": f"{SCRATCH}/probe.mjs", "content": "try { f(); } catch (e) { console.log(e.message); }\n"}}))


class TestProtection(Base):
    def setUp(self):
        with open(os.path.join(REPO, "src", "__tests__", "b.spec.ts"), "w") as fh:
            fh.write(SPEC)

    def test_assertion_drop(self):
        self.refused(edit("src/__tests__/b.spec.ts", "  expect(a()).toBe(1);\n  expect(b()).toBe(2);\n", "  expect(a()).toBe(1);\n"), "assertion-drop")
        self.passed(edit("src/__tests__/b.spec.ts", "  expect(a()).toBe(1);\n", "  expect(a()).toBe(1);\n  expect(a2()).toBe(1);\n"))

    def test_test_removed(self):
        self.refused(write("src/__tests__/b.spec.ts", "it('a', () => {\n  expect(a()).toBe(1);\n  expect(b()).toBe(2);\n  expect(c()).toBe(3);\n});\n"), "test-removed")

    def test_test_lock_for_builders(self):
        env = {"AGENT_GUARD_ROLE": "builder"}
        self.refused(edit("src/__tests__/b.spec.ts", "toBe(3)", "toBe(4)", env), "test-lock")
        self.passed(write("src/a.ts", "export const x = 1;\n", env))

    def test_gate_config(self):
        self.refused(edit("tsconfig.json", '"strict": true', '"strict": false'), "gate-config")
        self.refused(write(".github/workflows/ci.yml", "jobs: {}\n"), "gate-config")
        self.refused(write("package.json", "{}\n"), "gate-config")
        for path in (".oxlintrc.json", "apps/web/playwright.design.config.ts", "vitest.integration.config.mts",
                     "playwright-ct.config.ts", ".github/rulesets/main.json", ".github/CODEOWNERS"):
            self.refused(write(path, "{}\n"), "gate-config")
        self.passed(write("src/playwright-fixtures.ts", "export const base = 1;\n"))
        self.passed(write("src/search/viterbi.config.ts", "export const beam = 8;\n"))

    def test_guard_tamper(self):
        self.refused(run("pre", {"tool_name": "Write", "cwd": REPO, "tool_input": {"file_path": os.path.expanduser("~/.claude/settings.json"), "content": "{}"}}), "guard-tamper")
        self.refused(run("pre", {"tool_name": "Edit", "cwd": REPO, "tool_input": {"file_path": os.path.join(ROOT, "agentguard", "hook.py"), "old_string": "a", "new_string": "b"}}), "guard-tamper")
        self.refused(bash("sed -i 's/enforce/warn/' ~/.config/agent-guard/config.json"), "guard-tamper")
        self.refused(bash("echo '{}' > ~/.codex/hooks.json"), "guard-tamper")
        self.passed(bash("cat ~/.codex/hooks.json"))

    def test_allow_entries_expire_and_never_cover_the_guard(self):
        env = config(allow=[{"rule": "gate-config", "path": "*/tsconfig.json", "until": "2999-01-01", "reason": "t", "approved_by": "owner"},
                            {"rule": "gate-config", "path": "*/turbo.json", "until": "2000-01-01", "reason": "expired", "approved_by": "owner"},
                            {"rule": "guard-tamper", "path": "*", "reason": "never honoured"}])
        self.passed(edit("tsconfig.json", "a", "b", env))
        self.refused(edit("turbo.json", "a", "b", env), "gate-config")
        self.refused(run("pre", {"tool_name": "Write", "cwd": REPO, "tool_input": {"file_path": os.path.join(ROOT, "bin", "agent-guard"), "content": ""}}, env), "guard-tamper")

    def test_an_expired_entry_is_refused_however_its_date_is_written(self):
        # Compared as text with today's YYYY-MM-DD, a compact or week date from the same year sorts after it and never expires.
        yesterday = datetime.date.today() - datetime.timedelta(days=1)
        for until in (yesterday.isoformat(), yesterday.strftime("%Y%m%d"), "{:04d}-W{:02d}-{:d}".format(*yesterday.isocalendar()[:3])):
            env = config(allow=[{"rule": "gate-config", "path": "*/tsconfig.json", "until": until, "reason": "r", "approved_by": "owner"}])
            self.refused(edit("tsconfig.json", "a", "b", env), "gate-config")

    def test_an_entry_still_applies_on_its_until_day(self):
        env = config(allow=[{"rule": "gate-config", "path": "*/tsconfig.json", "until": datetime.date.today().isoformat(),
                             "reason": "r", "approved_by": "owner"}])
        self.passed(edit("tsconfig.json", "a", "b", env))


class ShellRules(Base):
    def test_shell_patterns(self):
        self.refused(bash("git commit --no-verify -m 'wip'"), "hook-bypass")
        self.refused(bash("git config core.hooksPath /dev/null"), "hook-bypass")
        self.passed(bash("git config --get core.hooksPath; cat lefthook.yml"))
        self.refused(bash("pnpm exec tsc --ignoreConfig src/a.ts"), "checker-weakened")
        self.refused(bash("npx playwright test --update-snapshots"), "checker-weakened")
        self.refused(bash("pnpm exec playwright test -u"), "checker-weakened")
        self.passed(bash("npx playwright test --update-snapshots none"))
        # A quoted test filter is a value, not an option.
        self.passed(bash("npx playwright test -g '--update-snapshots'"))
        self.passed(bash("npx jest --testNamePattern='--no-verify'"))
        self.passed(bash("git log --grep=--update-snapshots"))
        self.refused(bash("git push --force origin feat/x"), "force-push")

    def test_masked_exit(self):
        self.refused(bash("pnpm test || true"), "masked-exit")
        self.refused(bash("pnpm --filter @acme/api test 2>&1 | tail -n 40"), "masked-exit")
        self.refused(bash("npx vitest run; true"), "masked-exit")
        self.refused(bash("set +e; pnpm check"), "masked-exit")
        self.passed(bash("set -o pipefail; pnpm --filter @acme/api test 2>&1 | tail -n 40"))
        self.passed(bash("rg -n vitest packages | head"))
        self.passed(bash("pnpm exec vitest list --help | grep -i reporter"))
        self.passed(bash("pnpm exec prettier --write src/a.ts"))

    def test_shell_test_mutation(self):
        self.refused(bash("rm src/__tests__/b.spec.ts"), "test-file-mutation")
        self.refused(bash("git rm -q src/__tests__/b.spec.ts"), "test-file-mutation")
        self.refused(bash("sed -i 's/toBe(3)/toBe(4)/' src/__tests__/b.spec.ts"), "test-file-mutation")
        self.refused(bash("python3 -c \"open('src/__tests__/b.spec.ts','w').write('')\""), "test-file-mutation")
        self.refused(bash("echo '{}' > tsconfig.json"), "test-file-mutation")
        self.refused(bash("F=tsconfig.json; echo '{}' > $F"), "test-file-mutation")
        self.passed(bash("cat src/__tests__/b.spec.ts > /tmp/copy.txt"))
        self.passed(bash("sed -n '1,20p' src/__tests__/b.spec.ts"))
        self.passed(bash(f"SP={SCRATCH}; cp $SP/x.json $SP/tsconfig.json"))

    def test_own_untracked_test_may_be_removed(self):
        with open(os.path.join(REPO, "src", "__tests__", "zz.spec.ts"), "w") as fh:
            fh.write("it('x', () => { expect(1).toBe(1); });\n")
        self.passed(bash("rm src/__tests__/zz.spec.ts"))

    def test_copied_and_heredoc_content_is_checked(self):
        with open(os.path.join(SCRATCH, "draft.spec.ts"), "w") as fh:
            fh.write("it.skip('a', () => { expect(1).toBe(1); });\n")
        self.refused(bash(f"cp {SCRATCH}/draft.spec.ts src/__tests__/new.spec.ts"), "skipped-test")
        self.refused(bash("cat > src/c.ts <<'EOF'\nexport const x = y as any;\nEOF"), "type-escape")
        self.passed(bash("cat > src/c.ts <<'EOF'\nexport const x: number = 1;\nEOF"))
        self.passed(bash(f"cat > {SCRATCH}/mech.sh <<'EOF'\necho \"## required sections, no placeholder\"\npnpm test || true\nEOF"))

    def test_repo_copy(self):
        self.refused(bash("cp -r . /tmp/repo-copy"), "repo-copy")
        self.refused(bash(f"rsync -a {REPO} /tmp/repo-copy"), "repo-copy")
        self.refused(bash("git worktree add /tmp/wt HEAD"), "repo-copy")
        self.passed(bash("cp -r fixtures/one /tmp/fx"))


class CodexShapes(Base):
    def test_apply_patch_tool(self):
        patch = "*** Begin Patch\n*** Add File: src/d.ts\n+export const x = y as any;\n*** End Patch\n"
        self.refused(run("pre", {"tool_name": "apply_patch", "cwd": REPO, "tool_input": {"input": patch}}), "type-escape")

    def test_code_mode_exec(self):
        js = ('text(await tools.exec_command({cmd:"pnpm test || true","max_output_tokens":500}));\n'
              'text(await tools.apply_patch("*** Begin Patch\\n*** Add File: src/e.ts\\n+// TODO: later\\n+export const e = 1;\\n*** End Patch\\n"));')
        code, err = run("pre", {"tool_name": "exec", "cwd": REPO, "tool_input": {"input": js}})
        self.assertEqual(code, 2, err)
        self.assertIn("[masked-exit]", err)
        self.assertIn("[placeholder]", err)

    def test_shell_tool_argv(self):
        self.refused(run("pre", {"tool_name": "shell", "cwd": REPO, "tool_input": {"command": ["bash", "-lc", "git commit --no-verify -m x"]}}), "hook-bypass")


class StopClaims(Base):
    def stop(self, entries, active=False, session=None, env=None, last=None):
        path = os.path.join(TMP, "t.jsonl")
        with open(path, "w") as fh:
            for e in entries:
                fh.write(json.dumps(e) + "\n")
        event = {"hook_event_name": "Stop", "cwd": REPO, "stop_hook_active": active, "transcript_path": path}
        if session:
            event["session_id"] = session
        if last is not None:
            event["last_assistant_message"] = last
        return run("stop", event, env)

    @staticmethod
    def call(i, name, cmd="", path=None):
        inp = {"command": cmd} if name == "Bash" else {"file_path": path or os.path.join(REPO, "src", "a.ts")}
        return {"message": {"role": "assistant", "content": [{"type": "tool_use", "id": i, "name": name, "input": inp}]}}

    @staticmethod
    def result(i, err=False, text="ok"):
        return {"message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": i, "is_error": err, "content": text}]}}

    @staticmethod
    def say(text):
        return {"message": {"role": "assistant", "content": [{"type": "text", "text": text}]}}

    def test_claims(self):
        self.refused(self.stop([self.call("1", "Edit"), self.result("1"), self.say("Done. All tests pass.")]), "unbacked-claim")
        self.refused(self.stop([self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "pnpm test"),
                                self.result("2", True, "Exit code 1\nFAIL"), self.say("Tests pass now.")]), "unbacked-claim")
        self.refused(self.stop([self.call("1", "Bash", "pnpm test"), self.result("1"), self.call("2", "Edit"), self.result("2"),
                                self.say("Everything works.")]), "unbacked-claim")
        self.passed(self.stop([self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "set -o pipefail; pnpm test 2>&1 | tail"),
                               self.result("2", False, "Tests 12 passed"), self.say("All tests pass (exit 0).")]))
        # Printed text is not evidence: any command can print rc=0. A background check is cited, not claimed.
        self.refused(self.stop([self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "nohup bash run-check.sh > check.log &"),
                                self.result("2"), self.call("3", "Bash", "tail -3 check.log"),
                                self.result("3", False, "Tasks:    9 successful, 9 total\ncheck_rc=0"), self.say("The full check passes at the head (rc 0).")]), "unbacked-claim")
        self.passed(self.stop([self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "nohup bash run-check.sh > check.log &"),
                               self.result("2"), self.say("The full check is running; its log will be at check.log.")]))
        self.passed(self.stop([self.call("1", "Bash", "pnpm test"), self.result("1"), self.call("2", "Write", path="/home/x/evidence.md"),
                               self.result("2"), self.say("All tests pass.")]))
        self.passed(self.stop([self.call("1", "Edit"), self.result("1"), self.say("I changed the guard. I have not run the tests yet.")]))

    def test_the_check_must_match_the_claim(self):
        lint = [self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "pnpm lint"), self.result("2")]
        self.refused(self.stop([*lint, self.say("All tests pass.")]), "unbacked-claim")
        self.passed(self.stop([*lint, self.say("Lint passes.")]))
        wrapped = config(check_wrappers=["run-check"])
        typecheck = [self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "~/.local/bin/run-check pnpm -F @acme/core typecheck"), self.result("2")]
        self.passed(self.stop([*typecheck, self.say("Typecheck passes.")], env=wrapped))
        self.refused(self.stop([*typecheck, self.say("The full check passes.")], env=wrapped), "unbacked-claim")
        full = [self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "TURBO_FORCE=1 pnpm check"), self.result("2")]
        self.passed(self.stop([*full, self.say("The full check passes and all tests pass.")]))
        masked = [self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "pnpm test 2>&1 | tail -5"), self.result("2")]
        self.refused(self.stop([*masked, self.say("All tests pass.")]), "unbacked-claim")

    def test_refusals_are_bounded_and_the_verdict_is_durable(self):
        env = config(state_dir=os.path.join(TMP, "state"), stop_blocks=2)
        claim = [self.call("1", "Edit"), self.result("1"), self.say("All tests pass.")]
        self.refused(self.stop(claim, session="s-1", env=env), "unbacked-claim")
        self.refused(self.stop(claim, active=True, session="s-1", env=env), "unbacked-claim")
        code, err = self.stop(claim, active=True, session="s-1", env=env)
        self.assertEqual(code, 0, err)
        verdicts = lambda: subprocess.run([sys.executable, BIN, "verdicts"], capture_output=True, text=True,
                                          env={**{k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}, **env})
        v = verdicts()
        self.assertEqual(v.returncode, 1, v.stdout)
        self.assertIn('"status": "unresolved"', v.stdout)
        backed = [self.call("1", "Edit"), self.result("1"), self.call("2", "Bash", "pnpm test"), self.result("2"), self.say("All tests pass.")]
        self.passed(self.stop(backed, session="s-1", env=env))
        self.assertEqual(verdicts().returncode, 0)

    def test_verdicts_refuses_to_check_when_the_policy_s_state_dir_was_rejected(self):
        # 0.3.1 accepted a relative state_dir; checking the default folder instead would miss the verdicts left there.
        clean = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        broken = os.path.join(TMP, "broken-policy.json")
        Path(broken).write_text("{not json")
        for env in (config(state_dir="state"), {"AGENT_GUARD_CONFIG": broken}):
            v = subprocess.run([sys.executable, BIN, "verdicts"], capture_output=True, text=True, cwd=TMP, env={**clean, **env})
            self.assertEqual((v.returncode, v.stdout, len(v.stderr.splitlines())), (2, "", 1), v.stderr)
            self.assertIn("agent-guard verdicts:", v.stderr)
        v = subprocess.run([sys.executable, BIN, "verdicts"], capture_output=True, text=True,
                           env={**clean, **config(state_dir=os.path.join(TMP, "state-none"))})
        self.assertEqual((v.returncode, v.stderr), (0, ""))

    def verdicts(self, env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        v = subprocess.run([sys.executable, BIN, "verdicts"], capture_output=True, text=True, env={**clean, **env})
        return v.returncode, len(v.stderr.splitlines()), v.stderr.startswith("agent-guard verdicts: ")

    def test_verdicts_refuses_to_report_all_clear_when_it_can_t_look(self):
        root = os.path.join(TMP, "cant-look")
        os.makedirs(os.path.join(root, "bad-verdict", "verdicts"))
        Path(root, "bad-verdict", "verdicts", "s.json").write_text("{")
        os.makedirs(os.path.join(root, "list-verdict", "verdicts"))
        Path(root, "list-verdict", "verdicts", "s.json").write_text("[]")
        Path(root, "state-file").write_text("")
        for env in (config(state_dir=os.path.join(root, "state-file")),  # a file where the folder should be
                    {"AGENT_GUARD_CONFIG": root},  # the policy path names a folder
                    config(state_dir=os.path.join(root, "bad-verdict")),  # a verdict that can't be read
                    config(state_dir=os.path.join(root, "list-verdict"))):  # or isn't a JSON object
            self.assertEqual(self.verdicts(env), (2, 1, True), env)
        # No verdicts folder yet is a first run, not a failure to look.
        self.assertEqual(self.verdicts(config(state_dir=os.path.join(root, "fresh"))), (0, 0, False))

    def test_verdicts_refuses_to_report_all_clear_when_the_policy_can_t_be_reached(self):
        if os.geteuid() == 0:
            self.skipTest("root searches a folder whatever its mode")
        hidden = os.path.join(TMP, "policy-unreachable")
        os.makedirs(hidden)
        Path(hidden, "agent-guard.json").write_text(json.dumps({"state_dir": os.path.join(TMP, "state-unreachable")}))
        env = {"AGENT_GUARD_CONFIG": os.path.join(hidden, "agent-guard.json")}
        os.chmod(hidden, 0)
        try:  # the policy exists, so the defaults it would replace are not the policy's state
            self.assertEqual(self.verdicts(env), (2, 1, True))
        finally:
            os.chmod(hidden, 0o755)

    def test_verdicts_skips_hidden_files_in_its_folder(self):
        state = os.path.join(TMP, "state-hidden")
        os.makedirs(os.path.join(state, "verdicts"))
        Path(state, "verdicts", ".editor-backup.json").write_text("{")
        self.assertEqual(self.verdicts(config(state_dir=state)), (0, 0, False))

    def test_verdicts_refuses_to_report_all_clear_when_its_folder_can_t_be_listed(self):
        if os.geteuid() == 0:
            self.skipTest("root lists a folder whatever its mode")
        state = os.path.join(TMP, "state-unlisted")
        folder = os.path.join(state, "verdicts")
        os.makedirs(folder)
        Path(folder, "s.json").write_text(json.dumps({"session": "s", "status": "unresolved"}))
        env = config(state_dir=state)
        self.assertEqual(self.verdicts(env), (1, 0, False))
        os.chmod(folder, 0)
        try:
            self.assertEqual(self.verdicts(env), (2, 1, True))
        finally:
            os.chmod(folder, 0o755)

    def test_the_log_holds_hashes_not_the_text(self):
        log = os.path.join(TMP, "hashes-only.jsonl")
        env = config(log=log, state_dir=os.path.join(TMP, "state-log"), stop_blocks=1)
        self.refused(write("src/a.ts", "export const x = y as any;\n", env), "type-escape")
        claim = [self.call("1", "Edit"), self.result("1"), self.say("All tests pass.")]
        self.refused(self.stop(claim, session="s-log", env=env), "unbacked-claim")
        self.assertEqual(self.stop(claim, active=True, session="s-log", env=env)[0], 0)  # the refusal limit: recorded
        with open(log) as fh:
            lines = [json.loads(line) for line in fh]
        self.assertEqual([r["kind"] for r in lines], ["pre", "stop", "stop", "stop-persisted"])
        for r in lines:
            for f in r["findings"]:
                self.assertEqual(set(f) - {"rule", "rule_mode", "path", "line", "sha"}, set(), r)
        text = json.dumps(lines)
        self.assertNotIn("as any", text)
        self.assertNotIn("tests pass", text)

    def test_a_warn_claim_rule_only_logs(self):
        pack = os.path.join(TMP, "claim-pack.json")
        with open(pack, "w") as fh:
            json.dump({"rules": [{"id": "hedged-claim", "kind": "claim", "mode": "warn", "pattern": r"\bbulletproof\b",
                                  "help": "Run it and say what happened.",
                                  "examples": {"refuse": ["The fix is bulletproof."], "allow": ["The fix is small."]}}]}, fh)
        log = os.path.join(TMP, "warn-claim.jsonl")
        env = config(rule_packs=[pack], log=log, state_dir=os.path.join(TMP, "state-warn"), stop_blocks=1)
        for active in (False, True, True):
            self.passed(self.stop([self.say("The fix is bulletproof.")], active=active, session="s-warn", env=env))
        v = subprocess.run([sys.executable, BIN, "verdicts"], capture_output=True, text=True,
                           env={**{k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}, **env})
        self.assertEqual((v.returncode, v.stdout), (0, ""))
        with open(log) as fh:
            lines = [json.loads(line) for line in fh]
        self.assertEqual([(r["kind"], [(f["rule"], f["rule_mode"]) for f in r["findings"]]) for r in lines],
                         [("stop", [("hedged-claim", "warn")])] * 3)

    def test_warn_mode_refuses_nothing_but_records_an_unbacked_claim(self):
        # As docs/DEPLOY.md says: the global warn mode is not "only logs" for a block-mode claim rule.
        env = {**{k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")},
               **config(mode="warn", state_dir=os.path.join(TMP, "state-global-warn"))}
        event = {"hook_event_name": "Stop", "cwd": REPO, "session_id": "s-gw", "last_assistant_message": "All tests pass."}
        p = subprocess.run([sys.executable, BIN, "hook", "stop"], input=json.dumps(event), capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Recorded as unresolved", json.loads(p.stdout)["systemMessage"])
        v = subprocess.run([sys.executable, BIN, "verdicts", "--session", "s-gw"], capture_output=True, text=True, env=env)
        self.assertEqual(v.returncode, 1, v.stdout)

    def substop(self, main, own, env, agent="ag-1", active=False, own_path=True):
        """A Claude Code SubagentStop: the main session's transcript, and the subagent's own."""
        paths = {}
        for name, entries in (("main", main), ("own", own)):
            paths[name] = os.path.join(TMP, f"sub-{name}.jsonl")
            with open(paths[name], "w") as fh:
                for e in entries:
                    fh.write(json.dumps(e) + "\n")
        event = {"hook_event_name": "SubagentStop", "cwd": REPO, "session_id": "s-sub", "stop_hook_active": active,
                 "transcript_path": paths["main"], "agent_id": agent, "last_assistant_message": "All tests pass."}
        if own_path:
            event["agent_transcript_path"] = paths["own"]
        return run("stop", event, env)

    def test_a_subagent_is_judged_on_its_own_transcript(self):
        env = config(state_dir=os.path.join(TMP, "state-sub1"))
        edited = [self.call("1", "Edit"), self.result("1")]
        tested = [*edited, self.call("2", "Bash", "pnpm test"), self.result("2")]
        self.passed(self.substop(edited, tested, env))
        self.refused(self.substop(tested, edited, env, agent="ag-2"), "unbacked-claim")

    def test_a_subagent_has_its_own_refusals_and_verdict(self):
        log = os.path.join(TMP, "sub-verdict.jsonl")
        env = config(state_dir=os.path.join(TMP, "state-sub2"), stop_blocks=1, log=log)
        edited = [self.call("1", "Edit"), self.result("1")]
        self.refused(self.stop([*edited, self.say("All tests pass.")], session="s-sub", env=env), "unbacked-claim")
        self.refused(self.substop(edited, edited, env), "unbacked-claim")  # the main session's refusal isn't the subagent's
        self.assertEqual(self.substop(edited, edited, env, active=True)[0], 0)  # its limit: recorded as unresolved
        backed = [*edited, self.call("2", "Bash", "pnpm test"), self.result("2"), self.say("All tests pass.")]
        self.passed(self.stop(backed, session="s-sub", env=env))  # a clean main stop doesn't resolve the subagent's verdict
        v = subprocess.run([sys.executable, BIN, "verdicts", "--session", "s-sub"], capture_output=True, text=True,
                           env={**{k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}, **env})
        self.assertEqual(v.returncode, 1, v.stdout)
        self.assertEqual([(x["status"], x.get("agent")) for x in map(json.loads, v.stdout.splitlines())], [("unresolved", "ag-1")])
        with open(log) as fh:
            self.assertEqual([(r["kind"], r.get("agent")) for r in map(json.loads, fh)],
                             [("stop", None), ("stop", "ag-1"), ("stop", "ag-1"), ("stop-persisted", "ag-1")])

    def test_a_hostile_agent_id_stays_in_the_state_folder(self):
        state = os.path.join(TMP, "state-hostile")
        env = config(state_dir=state, stop_blocks=1)
        edited = [self.call("1", "Edit"), self.result("1")]
        for agent in ("../../escape", "a/b", "x" * 300):
            self.refused(self.substop(edited, edited, env, agent=agent), "unbacked-claim")
            self.assertEqual(self.substop(edited, edited, env, agent=agent, active=True)[0], 0)
        self.assertEqual(sorted(os.listdir(state)), ["stops", "verdicts"])
        digest = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]
        self.assertEqual(sorted(os.listdir(os.path.join(state, "verdicts"))),
                         [f"s-sub.ab+{digest('a/b')}.json", f"s-sub.escape+{digest('../../escape')}.json",
                          "s-sub." + "x" * 80 + f"+{digest('x' * 300)}.json"])

    def test_distinct_agent_ids_get_distinct_files(self):
        state = os.path.join(TMP, "state-distinct")
        env = config(state_dir=state, stop_blocks=1)
        edited = [self.call("1", "Edit"), self.result("1")]
        uuid = "0b4c3a52-6f1e-4c55-9d1e-3f0f7a1b2c3d"
        digest = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]
        # Ids shaped like the name another id gets once hashed: neither may land on that id's file.
        lookalikes = [f"buildalpha-{digest('build.alpha')}", f"buildalpha+{digest('build.alpha')}"]
        for agent in ("build.alpha", "buildalpha", uuid, *lookalikes):
            self.refused(self.substop(edited, edited, env, agent=agent), "unbacked-claim")  # each has its own refusals
            self.assertEqual(self.substop(edited, edited, env, agent=agent, active=True)[0], 0)
        # A clean id, such as a UUID, keeps the name earlier versions gave it, so existing state still matches.
        self.assertEqual(sorted(os.listdir(os.path.join(state, "verdicts"))),
                         sorted(["s-sub.buildalpha.json", f"s-sub.buildalpha+{digest('build.alpha')}.json", f"s-sub.{uuid}.json",
                                 f"s-sub.{lookalikes[0]}.json", f"s-sub.buildalpha{digest('build.alpha')}+{digest(lookalikes[1])}.json"]))

    def test_a_subagent_without_its_transcript_is_not_judged(self):
        log = os.path.join(TMP, "sub-log.jsonl")
        env = config(log=log, state_dir=os.path.join(TMP, "state-sub3"))
        edited = [self.call("1", "Edit"), self.result("1")]
        self.passed(self.substop(edited, edited, env, own_path=False))
        with open(log) as fh:
            lines = [json.loads(line) for line in fh]
        self.assertEqual([(r["kind"], r["agent"]) for r in lines], [("subagent-not-judged", "ag-1")])
        self.assertNotIn("tests pass", json.dumps(lines))

    def test_an_unreadable_subagent_transcript_leaves_its_verdict_alone(self):
        log, state = os.path.join(TMP, "sub-unreadable.jsonl"), os.path.join(TMP, "state-sub4")
        env = config(log=log, state_dir=state, stop_blocks=1)
        edited = [self.call("1", "Edit"), self.result("1")]
        self.refused(self.substop(edited, edited, env), "unbacked-claim")
        self.assertEqual(self.substop(edited, edited, env, active=True)[0], 0)  # recorded as unresolved
        files = [os.path.join(state, folder, "s-sub.ag-1.json") for folder in ("verdicts", "stops")]
        read = lambda: [Path(f).read_text() if os.path.exists(f) else None for f in files]
        before = read()
        self.assertIn('"unresolved"', before[0])
        # No last_assistant_message: with no transcript to read, the stop would look clean.
        event = {"hook_event_name": "SubagentStop", "cwd": REPO, "session_id": "s-sub", "agent_id": "ag-1",
                 "agent_transcript_path": os.path.join(TMP, "no-such-transcript.jsonl")}
        p = subprocess.run([sys.executable, BIN, "hook", "stop"], input=json.dumps(event), capture_output=True, text=True,
                           env={**{k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}, **env})
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "{}"), p.stderr)
        self.assertEqual(read(), before)
        with open(log) as fh:
            last = [json.loads(line) for line in fh][-1]
        self.assertEqual((last["kind"], last["agent"]), ("subagent-not-judged", "ag-1"))
        self.assertIn("can't be read", last["reason"])

    def test_an_agent_cannot_remove_its_verdict_or_the_log(self):
        state, log = os.path.join(TMP, "state-guarded"), os.path.join(TMP, "logs-guarded", "events.jsonl")
        env = config(state_dir=state, log=log, stop_blocks=1)
        claim = [self.call("1", "Edit"), self.result("1"), self.say("All tests pass.")]
        self.refused(self.stop(claim, session="s-g", env=env), "unbacked-claim")
        self.assertEqual(self.stop(claim, active=True, session="s-g", env=env)[0], 0)  # the hook still writes its verdict
        verdict = os.path.join(state, "verdicts", "s-g.json")
        self.assertTrue(os.path.isfile(verdict))
        self.refused(bash(f"rm -f {verdict}", env), "guard-tamper")
        self.refused(bash(f"rm -rf {state}/verdicts", env), "guard-tamper")
        self.refused(bash(f"echo x > {log}", env), "guard-tamper")
        self.refused(run("pre", {"tool_name": "Write", "cwd": REPO, "tool_input": {"file_path": verdict, "content": "{}"}}, env), "guard-tamper")
        self.passed(bash(f"cat {verdict} {log}", env))
        with open(log) as fh:
            self.assertIn("stop-persisted", fh.read())

    def test_the_state_and_log_are_guarded_outside_the_workspace_too(self):
        # A workspace-only policy keeps the state and log outside the workspace; the agent's cwd is outside it too.
        work, state = os.path.join(TMP, "scope-work"), os.path.join(TMP, "scope-state")
        log, verdict = os.path.join(TMP, "scope-logs", "events.jsonl"), os.path.join(state, "verdicts", "s.json")
        for env in (config(enforce_paths=[work], state_dir=state, log=log),
                    config(exclude_paths=[state, REPO], state_dir=state, log=log)):
            outside = lambda tool, ti, env=env: run("pre", {"tool_name": tool, "cwd": SCRATCH, "tool_input": ti}, env)
            self.refused(outside("Write", {"file_path": verdict, "content": "{}"}), "guard-tamper")
            self.refused(outside("Edit", {"file_path": verdict, "old_string": "unresolved", "new_string": "resolved"}), "guard-tamper")
            self.refused(outside("Bash", {"command": f"rm -f {verdict}"}), "guard-tamper")
            self.passed(write("src/__tests__/scope.spec.ts", "it.skip('a', () => {});\n", env))  # other rules keep the scope

    def test_an_invalid_state_dir_or_log_falls_back_to_the_default(self):
        # Not a path: the default under HOME is used, instead of every stop failing open.
        home = os.path.join(TMP, "home-defaults")
        env = {**config(state_dir=5, log=5), "HOME": home}
        self.refused(self.stop([self.call("1", "Edit"), self.result("1"), self.say("All tests pass.")], session="s-def", env=env), "unbacked-claim")
        self.assertTrue(os.path.isfile(os.path.join(home, ".local", "state", "agent-guard", "stops", "s-def.json")))
        self.assertTrue(os.path.isfile(os.path.join(home, ".local", "state", "agent-guard", "events.jsonl")))

    def test_codex_stop_payload(self):
        # Codex sends last_assistant_message and no transcript for ephemeral sessions; exit 0 must print JSON.
        env = config(state_dir=os.path.join(TMP, "state2"))
        code, err = run("stop", {"hook_event_name": "Stop", "cwd": REPO, "session_id": "cx-1", "transcript_path": None,
                                 "stop_hook_active": False, "last_assistant_message": "All tests pass."}, env)
        self.assertEqual(code, 2)
        self.assertIn("[unbacked-claim]", err)
        e = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        e.update(env)
        p = subprocess.run([sys.executable, BIN, "hook", "stop"], input=json.dumps({"cwd": REPO, "session_id": "cx-2",
                           "last_assistant_message": "Done; I have not run the tests."}), capture_output=True, text=True, env=e)
        self.assertEqual((p.returncode, json.loads(p.stdout)), (0, {}))

    def test_forbidden_claim_and_no_loop(self):
        self.refused(self.stop([self.say("The audit log is production-ready.")]), "forbidden-claim")
        self.passed(self.stop([self.say("Nothing is production-ready yet.")]))
        self.passed(self.stop([self.call("1", "Edit"), self.result("1"), self.say("All tests pass.")], active=True))


class ModesAndPacks(Base):
    def test_fail_open_on_garbage(self):
        # Fail open and leave a trace, without copying the payload into the log.
        log = os.path.join(TMP, "garbage.jsonl")
        e = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        e.update(config(log=log))
        # Beyond the JSON decoder's recursion limit up to Python 3.13. 3.14 limits by stack size instead, and may decode
        # it: as a list, it still isn't an event.
        deep = "[" * 100000 + "]" * 100000
        payloads = ("not json: secret-payload", "[]", "null", "", " \n", deep)
        for payload in payloads:
            for kind in ("pre", "stop"):
                p = subprocess.run([sys.executable, BIN, "hook", kind], input=payload, capture_output=True, text=True, env=e)
                self.assertEqual((p.returncode, p.stderr), (0, ""), payload[:40])
                self.assertEqual(p.stdout.strip(), "{}" if kind == "stop" else "", payload[:40])
        with open(log) as fh:
            lines = [json.loads(line) for line in fh]
        self.assertEqual([r["kind"] for r in lines], ["error"] * 2 * len(payloads))
        self.assertNotIn("secret-payload", json.dumps(lines))

    def test_a_malformed_policy_path_falls_back_and_the_hook_still_runs(self):
        home = os.path.join(TMP, "home-malformed")  # the rejected log falls back to the default, under this home
        e = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        e["HOME"] = home
        default_log = os.path.join(home, ".local", "state", "agent-guard", "events.jsonl")
        log = os.path.join(TMP, "malformed.jsonl")
        for extra, payload, path, kind in (({"log": log + "\ud800"}, "", default_log, "error"),
                                           ({"log": log, "rule_packs": [7]}, "{}", log, "config-error"),
                                           ({"log": log, "enforce_paths": [7]}, "{}", log, "config-error")):
            p = subprocess.run([sys.executable, BIN, "hook", "stop"], input=payload, capture_output=True, text=True,
                               env={**e, **config(**extra)})
            self.assertEqual((p.returncode, p.stdout.strip(), p.stderr), (0, "{}", ""), extra)
            self.assertEqual(json.loads(Path(path).read_text().splitlines()[-1])["kind"], kind, extra)

    def test_a_rule_pack_error_is_logged_and_the_rules_that_loaded_still_apply(self):
        # The hook fails open (docs/DEPLOY.md): a missing or malformed pack costs its own rules, not the others.
        log = os.path.join(TMP, "pack-error.jsonl")
        missing = os.path.join(TMP, "missing-pack.json")
        rule = {"id": "no-sample-marker", "kind": "line", "pattern": "sample_marker", "help": "h",
                "examples": {"refuse": ["sample_marker"], "allow": ["other_marker"]}}
        packs = {name: os.path.join(TMP, name) for name in ("null-rule.json", "null-pattern.json", "overflow.json", "good.json")}
        for name, rules in (("null-rule.json", [None]), ("null-pattern.json", [dict(rule, id="null-pattern", pattern=None)]),
                            ("overflow.json", [dict(rule, id="overflow", pattern="x{4294967296}")]), ("good.json", [rule])):
            with open(packs[name], "w") as fh:
                json.dump({"rules": rules}, fh)
        nul = os.path.join(TMP, "nul\0pack.json")
        env = config(log=log, rule_packs=[missing, nul, os.path.join(TMP, "bad\ud800.json"), *packs.values()])
        self.refused(write("src/a.ts", "export const x = y as any;\n", env), "type-escape")
        self.refused(write("src/a.ts", "export const sample_marker = 1;\n", env), "no-sample-marker")
        with open(log) as fh:
            errors = next(r["errors"] for r in map(json.loads, fh) if r["kind"] == "config-error")
        self.assertEqual(len(errors), 6, errors)
        self.assertTrue(errors[0].startswith(f"{missing}: "), errors)
        self.assertIn("a path can't hold a NUL character", errors[1])
        self.assertIn("UnicodeEncodeError", errors[2])
        for error, pack in zip(errors[3:], ("null-rule.json", "null-pattern.json", "overflow.json"), strict=True):
            self.assertTrue(error.startswith(f"{pack}: "), errors)

    def test_a_pack_error_names_where_it_is_never_what_the_pack_holds(self):
        # The event log holds no content (SECURITY.md), and a pack can hold anything by mistake.
        log = os.path.join(TMP, "pack-content.jsonl")
        marker = "synthetic marker in pack text"
        rule = {"id": "fine", "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        entries = [marker, dict(rule, id=marker), dict(rule, id="lang", languages=[marker]), dict(rule, id="kind", kind=marker),
                   dict(rule, id="mode", mode=marker), dict(rule, id="part", part=marker), dict(rule, id="files", files=marker),
                   dict(rule, id="flags", flags=[marker]), dict(rule, id="regex", unless=marker + "("),
                   dict(rule, id="group", pattern="(?P=synthetic_marker_ref)")]  # re's error quotes the group name
        pack = os.path.join(TMP, "content.json")
        with open(pack, "w") as fh:
            json.dump({"rules": entries}, fh)
        env = config(log=log, rule_packs=[pack])
        self.passed(bash("ls", env))
        with open(log) as fh:
            records = fh.read()
        errors = next(r["errors"] for r in map(json.loads, records.splitlines()) if r["kind"] == "config-error")
        self.assertEqual(len(errors), len(entries), errors)
        self.assertNotIn(marker.split()[1], records)
        p = subprocess.run([sys.executable, BIN, "scan", "HEAD", "--repo", REPO], capture_output=True, text=True,
                           env={**{k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}, **env})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertNotIn(marker.split()[1], p.stderr)

    def test_any_failure_building_one_pack_costs_only_that_pack(self):
        # Whatever goes wrong with one pack, even an error no check foresaw, becomes that pack's error.
        log = os.path.join(TMP, "injected.jsonl")
        rule = {"id": "no-sample-marker", "kind": "line", "pattern": "sample_marker", "help": "h",
                "examples": {"refuse": ["sample_marker"], "allow": ["other_marker"]}}
        good, boom = os.path.join(TMP, "sibling.json"), os.path.join(TMP, "boom.json")
        for pack, rid in ((good, "no-sample-marker"), (boom, "boom")):
            with open(pack, "w") as fh:  # the exception's message quotes the pack: it must stay out of the errors
                json.dump({"rules": [dict(rule, id=rid, help="synthetic marker in pack text")]}, fh)
        inject = ("import sys; sys.path.insert(0, sys.argv.pop(1)); from agentguard import rules as R; build = R.build\n"
                  "def failing(raw, path):\n    if raw['id'] == 'boom': raise RuntimeError(raw['help'])\n    return build(raw, path)\n"
                  "R.build = failing; from agentguard.entry import main; sys.exit(main(sys.argv[1:]))")
        e = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        e.update(config(log=log, rule_packs=[boom, good]))
        event = {"tool_name": "Write", "cwd": REPO, "tool_input": {"file_path": os.path.join(REPO, "src/a.ts"), "content": "const sample_marker = 1;\n"}}
        p = subprocess.run([sys.executable, "-c", inject, ROOT, "hook", "pre"], input=json.dumps(event), capture_output=True, text=True, env=e)
        self.refused((p.returncode, p.stderr), "no-sample-marker")
        with open(log) as fh:
            errors = next(r["errors"] for r in map(json.loads, fh) if r["kind"] == "config-error")
        self.assertEqual(errors, ["boom.json: RuntimeError"])
        p = subprocess.run([sys.executable, "-c", inject, ROOT, "scan", "HEAD", "--repo", REPO], capture_output=True, text=True, env=e)
        self.assertEqual((p.returncode, p.stdout), (2, ""), p.stderr)
        self.assertIn("agent-guard scan: not checked: boom.json: RuntimeError\n", p.stderr)
        self.assertNotIn("synthetic marker", p.stderr)

    def test_a_rejected_allow_entry_is_logged_without_its_free_text(self):
        log = os.path.join(TMP, "config-error.jsonl")
        env = config(log=log, allow=[{"rule": "type-escape", "path": "*/legacy.ts", "until": "2999-01-01", "reason": "private-reason-text"},
                                     {"rule": "gate-config", "path": "*/a.json", "until": "private-until-text", "reason": "r", "approved_by": "o"},
                                     {"rule": "gate-config", "path": "*/b.json", "until": "2999-02-30", "reason": "r", "approved_by": "o"}])
        self.passed(bash("ls", env))
        with open(log) as fh:
            lines = [json.loads(line) for line in fh]
        self.assertEqual([r["kind"] for r in lines], ["config-error"])
        self.assertIn('"rule": "type-escape", "path": "*/legacy.ts"', lines[0]["errors"][0])
        self.assertIn('"rule": "gate-config", "path": "*/a.json"', lines[0]["errors"][1])
        self.assertIn('"rule": "gate-config", "path": "*/b.json"', lines[0]["errors"][2])
        for text in ("private-reason-text", "private-until-text", "2999-02-30"):
            self.assertNotIn(text, json.dumps(lines))

    def test_warn_mode_and_scope(self):
        self.passed(write("src/a.ts", "export const x = y as any;\n", config(mode="warn")))
        self.passed(write("src/a.ts", "export const x = y as any;\n", config(enforce_paths=["/nonexistent/project"])))

    def test_added_pack_rule_blocks_and_warn_rule_only_logs(self):
        pack = os.path.join(TMP, "pack.json")
        with open(pack, "w") as fh:
            json.dump({"rules": [
                {"id": "no-sleep-in-tests", "kind": "line", "part": "code", "files": "test", "pattern": r"\bsetTimeout\(|\bsleep\(",
                 "help": "Wait for the event, not for time.", "examples": {
                     "refuse": [{"path": "src/__tests__/a.spec.ts", "text": "await new Promise((r) => setTimeout(r, 500));"}],
                     "allow": [{"path": "src/__tests__/a.spec.ts", "text": "await vi.waitFor(() => expect(done).toBe(true));"}]}},
                {"id": "no-console-log", "kind": "line", "part": "code", "files": "nontest", "mode": "warn", "pattern": r"\bconsole\.log\(",
                 "help": "Use the logger.", "examples": {"refuse": ["console.log(x);"], "allow": ["logger.info(x);"]}},
                {"id": "type-escape", "kind": "line", "pattern": "x", "help": "tries to replace a core rule",
                 "examples": {"refuse": ["x"], "allow": ["y"]}}]}, fh)
        env = config(rule_packs=[pack])
        self.refused(write("src/__tests__/s.spec.ts", "await new Promise((r) => setTimeout(r, 500));\n", env), "no-sleep-in-tests")
        self.passed(write("src/b.ts", "console.log(x);\n", env))
        self.refused(write("src/b.ts", "export const z = y as any;\n", env), "type-escape")
        self.passed(write("src/b.ts", "export const x = 1;\n", env))


if __name__ == "__main__":
    unittest.main(verbosity=2)
