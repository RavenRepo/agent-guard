"""The rule engine and rule packs."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, ROOT)
BIN = os.path.join(ROOT, "bin", "agent-guard")

from agentguard import claims
from agentguard import rules as R


def cli(*args, cfg=None, cwd=None, **extra_env):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
    env["AGENT_GUARD_CONFIG"] = cfg or "/nonexistent/agent-guard.json"
    env.update(extra_env)
    return subprocess.run([sys.executable, BIN, *args], capture_output=True, text=True, env=env, cwd=cwd)


class Engine(unittest.TestCase):
    def test_core_pack_selftest(self):
        p = cli("selftest")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("OK", p.stdout)

    def test_every_core_rule_has_examples_and_provenance(self):
        with open(R.CORE_PACK) as fh:
            data = json.load(fh)
        for raw in data["rules"]:
            self.assertEqual(R.validate(raw), [], raw["id"])
            self.assertTrue(raw.get("source"), f"{raw['id']} needs a source: where it was found")

    def test_a_rule_that_cannot_fail_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pack = os.path.join(tmp, "p.json")
            Path(pack).write_text(json.dumps({"rules": [{"id": "never-fires", "kind": "line", "pattern": "zzz-not-there", "help": "h",
                                  "examples": {"refuse": ["const a = 1;"], "allow": ["const b = 2;"]}}]}))
            p = cli("rules", "check", pack)
            self.assertEqual(p.returncode, 1)
            self.assertIn("expected refuse", p.stdout)

    def test_a_rule_without_examples_is_rejected(self):
        errs = R.validate({"id": "bare", "kind": "line", "pattern": "x", "help": "h"})
        self.assertTrue(any("examples" in e for e in errs))

    def test_a_rule_of_the_wrong_shape_is_reported_not_a_crash(self):
        good = {"id": "shaped", "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        bad = [None, 7, "rule", [good], dict(good, id=["shaped"]), dict(good, kind=["line"]), dict(good, unless=5),
               dict(good, flags=1), dict(good, languages=[5]), dict(good, languages="py"), dict(good, examples=[]),
               dict(good, examples={"refuse": "zzz", "allow": ["yyy"]}), dict(good, examples={"refuse": [5], "allow": ["yyy"]})]
        # Every field with every JSON type it can't have, null included: none may reach the rule builder.
        bad += [dict(good, **{field: value}) for field, kind in R.FIELDS.items() for value in (None, True, 1, "x", [], {})
                if not isinstance(value, kind) and (value is not None or field in R.REQUIRED)]
        self.assertEqual(R.validate(good), [])
        for raw in bad:
            with self.subTest(rule=raw):
                self.assertTrue(R.validate(raw))
        with tempfile.TemporaryDirectory() as tmp:
            pack = os.path.join(tmp, "shapes.json")
            Path(pack).write_text(json.dumps({"rules": [*bad, good]}))
            rules, errors = R.load({"rule_packs": [pack]})
            self.assertEqual(len(errors), len(bad), errors)
            self.assertTrue(all(e.startswith("shapes.json: ") for e in errors), errors)
            self.assertIn("shaped", [r.id for r in rules])
            p = cli("rules", "check", pack)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertEqual(p.stderr, "")
            self.assertEqual(p.stdout.count("ERROR"), len(bad), p.stdout)

    def test_an_optional_field_set_to_null_gets_its_default(self):
        # Packs written by a generator often hold null for a field they leave unset; 0.3.3 loaded them.
        good = {"id": "nulls", "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        nulls = dict(good, **dict.fromkeys(set(R.FIELDS) - R.REQUIRED))
        self.assertEqual(R.validate(dict(nulls)), [])
        with tempfile.TemporaryDirectory() as tmp:
            pack = os.path.join(tmp, "nulls.json")
            Path(pack).write_text(json.dumps({"rules": [nulls]}))
            rules, errors = R.load({"rule_packs": [pack]})
            self.assertEqual(errors, [])
            rule = next(r for r in rules if r.id == "nulls")
            self.assertEqual(R.selftest([rule]), [])
            self.assertEqual((rule.mode, rule.part, rule.files, rule.unless, rule.source), ("block", "all", "any", None, ""))

    def test_a_configured_pack_that_cannot_be_read_is_an_error_but_the_default_folder_may_be_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "missing-pack.json")
            rules, errors = R.load({"rule_packs": [missing]})
            self.assertEqual(len(errors), 1, errors)
            self.assertTrue(errors[0].startswith(f"{missing}: "), errors)
            self.assertTrue(rules, "the rules that load still load")
            cfg = os.path.join(tmp, "policy.json")
            Path(cfg).write_text(json.dumps({"rule_packs": [missing]}))
            for args in (("rules", "check"), ("rules", "list"), ("selftest",)):
                with self.subTest(command=args):
                    p = cli(*args, cfg=cfg)
                    self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                    self.assertIn(f"{missing}: ", p.stdout + p.stderr)
            # The system folder for extra packs is optional: an install without packs has none.
            with patch.dict(R.C.DEFAULTS, rule_packs=[missing]):
                self.assertEqual(R.load({"rule_packs": [missing]})[1], [])

    def test_rules_check_reports_the_errors_of_each_configured_pack_it_does_not_replace(self):
        rule = {"id": "team-rule", "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        with tempfile.TemporaryDirectory() as tmp:
            installed, staged = Path(tmp, "rules.d", "team.json"), Path(tmp, "staged", "team.json")
            for pack, content in ((installed, '{"rules": [null]}'), (staged, json.dumps({"rules": [rule]}))):
                pack.parent.mkdir()
                pack.write_text(content)
            cfg = Path(tmp, "agent-guard.json")
            cfg.write_text(json.dumps({"rule_packs": [str(installed.parent)]}))
            # Checking the core pack, the installed pack's error still counts: scan would refuse this setup.
            p = cli("rules", "check", cfg=str(cfg))
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn("ERROR team.json: rule 1: a rule is an object, not null", p.stdout)
            # A staged repair is judged on its own content, so it can replace the broken pack.
            p = cli("rules", "check", str(staged), cfg=str(cfg))
            self.assertEqual(p.returncode, 0, p.stdout)
            p = cli("rules", "check", str(installed), cfg=str(cfg))
            self.assertEqual(p.returncode, 1, p.stdout)

    def test_rules_check_applies_a_staged_repair_before_it_counts_duplicates(self):
        rule = lambda rid: {"id": rid, "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        with tempfile.TemporaryDirectory() as tmp:
            first, second, staged = Path(tmp, "installed", "first.json"), Path(tmp, "installed", "second.json"), Path(tmp, "staged", "first.json")
            for pack, rid in ((first, "shared-rule"), (second, "shared-rule"), (staged, "other-rule")):
                pack.parent.mkdir(exist_ok=True)
                pack.write_text(json.dumps({"rules": [rule(rid)]}))
            cfg = Path(tmp, "agent-guard.json")
            cfg.write_text(json.dumps({"rule_packs": [str(first), str(second)]}))
            p = cli("rules", "check", cfg=str(cfg))
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn("second.json: shared-rule: duplicate id", p.stdout)
            # Installed over first.json, the copy leaves second.json's rule the only one with that id.
            p = cli("rules", "check", str(staged), cfg=str(cfg))
            self.assertEqual(p.returncode, 0, p.stdout)

    def test_rules_check_refuses_two_packs_that_replace_one_installed_pack(self):
        rule = lambda rid: {"id": rid, "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        with tempfile.TemporaryDirectory() as tmp:
            installed, one, two = (Path(tmp, folder, "team.json") for folder in ("installed", "one", "two"))
            for pack, rid in ((installed, "installed-rule"), (one, "one-rule"), (two, "two-rule")):
                pack.parent.mkdir()
                pack.write_text(json.dumps({"rules": [rule(rid)]}))
            cfg = Path(tmp, "agent-guard.json")
            cfg.write_text(json.dumps({"rule_packs": [str(installed)]}))
            for packs in ([one, two], [installed, one]):
                with self.subTest(packs=packs):
                    p = cli("rules", "check", *map(str, packs), cfg=str(cfg))
                    self.assertEqual(p.returncode, 1, p.stdout)
                    self.assertIn(f"ERROR {packs[1]} and {packs[0]} would both replace {installed}", p.stdout)

    def test_rules_check_matches_a_staged_pack_by_the_configured_name_of_a_symlinked_pack(self):
        rule = {"id": "shared-rule", "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        with tempfile.TemporaryDirectory() as tmp:
            target, link, staged = Path(tmp, "shared", "department-defaults.json"), Path(tmp, "rules.d", "team.json"), Path(tmp, "staged", "team.json")
            for pack in (target, staged):
                pack.parent.mkdir()
                pack.write_text(json.dumps({"rules": [rule]}))
            link.parent.mkdir()
            link.symlink_to(target)
            cfg = Path(tmp, "agent-guard.json")
            cfg.write_text(json.dumps({"rule_packs": [str(link.parent)]}))
            # Installed as rules.d/team.json, the copy replaces the link's pack, so its rule is no duplicate.
            p = cli("rules", "check", str(staged), cfg=str(cfg))
            self.assertEqual(p.returncode, 0, p.stdout)
            # Named as the link's target, the copy replaces nothing, and its rule repeats the installed one.
            renamed = Path(tmp, "staged", "department-defaults.json")
            staged.rename(renamed)
            p = cli("rules", "check", str(renamed), cfg=str(cfg))
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn("shared-rule: duplicate id", p.stdout)

    def test_rules_and_selftest_report_policy_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "policy.json")
            Path(cfg).write_text(json.dumps({"mode": "loose", "rule_packs": []}))
            for args in (("rules", "check"), ("rules", "list"), ("selftest",)):
                with self.subTest(command=args):
                    p = cli(*args, cfg=cfg)
                    self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                    self.assertIn("mode 'loose'", p.stdout + p.stderr)

    def test_packs_cannot_replace_core_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            pack = os.path.join(tmp, "p.json")
            Path(pack).write_text(json.dumps({"rules": [{"id": "type-escape", "kind": "line", "pattern": "x", "help": "h",
                                  "examples": {"refuse": ["x"], "allow": ["y"]}}]}))
            rules, errors = R.load({"rule_packs": [pack]})
            self.assertTrue(any("duplicate id" in e for e in errors))
            self.assertEqual(sum(r.id == "type-escape" for r in rules), 1)

    def test_rule_ids_are_unique_across_packs(self):
        rule = {"id": "dup-rule", "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        with tempfile.TemporaryDirectory() as tmp:
            one, two = os.path.join(tmp, "one.json"), os.path.join(tmp, "two.json")
            Path(one).write_text(json.dumps({"rules": [rule, rule]}))
            Path(two).write_text(json.dumps({"rules": [rule]}))
            p = cli("rules", "check", one)
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn("dup-rule: duplicate id", p.stdout)
            Path(one).write_text(json.dumps({"rules": [rule]}))
            self.assertEqual(cli("rules", "check", one).returncode, 0)
            p = cli("rules", "check", one, two)
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn("dup-rule: duplicate id", p.stdout)
            rules, errors = R.load({"rule_packs": [one, two]})
            self.assertTrue(any("duplicate id" in e for e in errors))
            self.assertEqual(sum(r.id == "dup-rule" for r in rules), 1)

    def test_rules_check_counts_each_pack_once(self):
        rule = {"id": "team-rule", "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        with tempfile.TemporaryDirectory() as tmp:
            installed, staged, other = Path(tmp, "rules.d"), Path(tmp, "staged"), Path(tmp, "other.json")
            installed.mkdir()
            staged.mkdir()
            Path(installed, "team.json").write_text(json.dumps({"rules": [rule]}))
            Path(staged, "team.json").write_text(json.dumps({"rules": [dict(rule, help="new help")]}))
            other.write_text(json.dumps({"rules": [rule]}))
            cfg = Path(tmp, "agent-guard.json")
            cfg.write_text(json.dumps({"rule_packs": [str(installed)]}))
            # A staged copy of an installed pack replaces it, and a pack named twice is read once.
            for packs in ([str(staged / "team.json")], [str(installed / "team.json")] * 2):
                p = cli("rules", "check", *packs, cfg=str(cfg))
                self.assertEqual(p.returncode, 0, p.stdout)
            # The same id in a different pack is still a duplicate, and the error names that pack.
            p = cli("rules", "check", str(other), cfg=str(cfg))
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn(f"team-rule: duplicate id, already in {installed / 'team.json'}", p.stdout)

    def test_rules_check_refuses_to_guess_between_two_installed_packs_of_one_name(self):
        rule = lambda rid: {"id": rid, "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        with tempfile.TemporaryDirectory() as tmp:
            a, b, staged = (Path(tmp, folder, "team.json") for folder in ("a", "b", "staged"))
            for pack, rid in ((a, "from-a"), (b, "from-b"), (staged, "from-b")):
                pack.parent.mkdir()
                pack.write_text(json.dumps({"rules": [rule(rid)]}))
            cfg = Path(tmp, "agent-guard.json")
            cfg.write_text(json.dumps({"rule_packs": [str(a.parent), str(b.parent)]}))
            # Installed over a/team.json, this copy would repeat b's id; the check can't know which pack it replaces.
            p = cli("rules", "check", str(staged), cfg=str(cfg))
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn(f"ERROR {staged}: ", p.stdout)
            for text in (str(a), str(b), "installed path"):
                self.assertIn(text, p.stdout)
            # A loaded pack checked at its own path is that pack.
            p = cli("rules", "check", str(a), cfg=str(cfg))
            self.assertEqual(p.returncode, 0, p.stdout)

    def test_rules_check_counts_a_configured_pack_whose_rules_were_all_skipped(self):
        rule = lambda rid: {"id": rid, "kind": "line", "pattern": "zzz", "help": "h", "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}
        with tempfile.TemporaryDirectory() as tmp:
            a, b, staged = (Path(tmp, folder, "team.json") for folder in ("a", "b", "staged"))
            for pack, ids in ((a, ["shared", "from-a"]), (b, ["shared"]), (staged, ["shared"])):
                pack.parent.mkdir()
                pack.write_text(json.dumps({"rules": [rule(rid) for rid in ids]}))
            cfg = Path(tmp, "agent-guard.json")
            cfg.write_text(json.dumps({"rule_packs": [str(a), str(b)]}))
            # b loads no rule, as its only one repeats a's id, but it is still a team.json the staged copy may replace.
            p = cli("rules", "check", str(staged), cfg=str(cfg))
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn(f"2 loaded packs are named team.json ({a}, {b})", p.stdout)

    def test_a_pack_named_core_json_does_not_stand_in_for_the_core_pack(self):
        with tempfile.TemporaryDirectory() as tmp:
            pack = os.path.join(tmp, "core.json")
            Path(pack).write_text(json.dumps({"rules": [{"id": "type-escape", "kind": "line", "pattern": "x", "help": "h",
                                  "examples": {"refuse": ["x"], "allow": ["y"]}}]}))
            p = cli("rules", "check", pack)
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn("type-escape: duplicate id", p.stdout)

    def test_rules_check_reads_a_relative_core_pack_path_as_the_core_pack(self):
        p = cli("rules", "check", os.path.join("agentguard", "rulepacks", "core.json"), cwd=ROOT)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertNotIn("duplicate", p.stdout)

    def test_replay_rule_filters_built_in_rules_and_refuses_unknown_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "proj").mkdir()
            Path(tmp, "proj", "s.jsonl").write_text(json.dumps({"timestamp": "2026-01-02T00:00:00Z", "cwd": "/", "message": {
                "role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "pnpm test || true"}}]}}) + "\n")
            replay = lambda rule: cli("replay", "--projects", tmp, "--pattern", "proj", "--since", "2026-01-01", "--rule", rule)
            p = replay("masked-exit")
            self.assertEqual(json.loads(p.stdout)["rule_hits_by_rule"], {"masked-exit": 1}, p.stderr)
            out = json.loads(replay("hook-bypass").stdout)
            self.assertEqual((out["rule_hits_by_rule"], out["refused_tool_calls"]), ({}, 0))
            p = replay("no-such-rule")
            self.assertEqual((p.returncode, p.stdout), (2, ""))
            self.assertIn("unknown rule id no-such-rule", p.stderr)

    def test_replay_reads_each_transcript_once_with_the_default_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            for folder in (Path(tmp), Path(tmp, "proj"), Path(tmp, "proj", "s1", "subagents")):
                folder.mkdir(parents=True, exist_ok=True)
                Path(folder, "t.jsonl").write_text(json.dumps({"timestamp": "2026-01-02T00:00:00Z", "cwd": "/", "message": {
                    "role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "pnpm test || true"}}]}}) + "\n")
            out = json.loads(cli("replay", "--projects", tmp, "--since", "2026-01-01").stdout)
            self.assertEqual((out["transcripts"], out["tool_calls_total"], out["rule_hits_by_rule"]), (3, 3, {"masked-exit": 3}))

    def test_replay_reads_a_transcript_once_through_a_symlinked_folder_and_skips_non_object_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "proj").mkdir()
            Path(tmp, "alias").symlink_to(Path(tmp, "proj"), target_is_directory=True)
            Path(tmp, "proj", "t.jsonl").write_text('null\n[1]\n"text"\n' + json.dumps({"timestamp": "2026-01-02T00:00:00Z", "cwd": "/", "message": {
                "role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "pnpm test || true"}}]}}) + "\n")
            p = cli("replay", "--projects", tmp, "--since", "2026-01-01")
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual((out["transcripts"], out["tool_calls_total"], out["rule_hits_by_rule"]), (1, 1, {"masked-exit": 1}))

    def test_replay_closes_each_transcript_it_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "proj").mkdir()
            Path(tmp, "proj", "t.jsonl").write_text(json.dumps({"timestamp": "2026-01-02T00:00:00Z", "cwd": "/", "message": {
                "role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}]}}) + "\n")
            p = cli("replay", "--projects", tmp, "--since", "2026-01-01", PYTHONWARNINGS="error::ResourceWarning")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertNotIn("ResourceWarning", p.stderr)

    def test_replay_reads_a_transcript_a_line_at_a_time(self):
        # A transcript can run to hundreds of megabytes; replay must not hold its lines. A child's peak memory includes
        # its parent's when it starts, so a fresh interpreter starts replay and reports the peak.
        peak = ("import resource, subprocess, sys; subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, check=True); "
                "print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)")
        env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        env["AGENT_GUARD_CONFIG"] = "/nonexistent/agent-guard.json"
        line = json.dumps({"timestamp": "2000-01-01T00:00:00Z", "text": "x" * 65536}) + "\n"
        peaks = []
        with tempfile.TemporaryDirectory() as tmp:
            for count in (1, 640):  # then 40 MB
                Path(tmp, "t.jsonl").write_text(line * count)
                p = subprocess.run([sys.executable, "-c", peak, sys.executable, BIN, "replay", "--projects", tmp,
                                    "--since", "2020-01-01"], capture_output=True, text=True, env=env)
                self.assertEqual(p.returncode, 0, p.stderr)
                peaks.append(int(p.stdout) * (1 if sys.platform == "darwin" else 1024))  # macOS reports bytes, others kB
        self.assertLess(peaks[1] - peaks[0], 10 << 20, f"peak memory in bytes: {peaks}")

    def test_the_stop_hook_s_transcript_reader_skips_non_object_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "t.jsonl")
            path.write_text('null\n[1]\n"text"\n' + json.dumps({"message": {"role": "assistant", "content": "Done."}}) + "\n")
            self.assertEqual(claims.transcript_events(str(path)), [("assistant_text", {"text": "Done.", "ts": ""})])

    def test_replay_skips_a_line_whose_message_or_timestamp_has_the_wrong_type(self):
        call = {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "pnpm test || true"}}]}
        lines = [{"timestamp": 5, "cwd": "/", "message": call},
                 {"timestamp": "2026-01-02T00:00:00Z", "message": "not an object"},
                 {"timestamp": "2026-01-02T00:00:00Z", "cwd": "/", "message": call},
                 {"timestamp": 20260102, "message": {"role": "assistant", "content": "All tests pass."}}]
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "proj").mkdir()
            Path(tmp, "proj", "t.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines))
            p = cli("replay", "--projects", tmp, "--since", "2026-01-01")
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual((out["tool_calls_total"], out["rule_hits_by_rule"], out["turn_ends"]), (1, {"masked-exit": 1}, 0))

    def test_both_replay_passes_skip_a_message_whose_content_is_neither_text_nor_a_list(self):
        ts = "2026-01-02T00:00:00Z"
        call = {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "pnpm test || true"}}]}
        lines = [{"timestamp": ts, "cwd": "/", "message": {"role": "assistant", "content": 5}},
                 {"timestamp": ts, "payload": {"type": "message", "role": "assistant", "content": 7}},
                 {"timestamp": ts, "cwd": "/", "message": call},
                 {"timestamp": ts, "message": {"role": "assistant", "content": "Done."}}]
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "proj").mkdir()
            Path(tmp, "proj", "t.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines))
            p = cli("replay", "--projects", tmp, "--since", "2026-01-01")
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            # The tool-call pass found the call, and the turn-end pass read on to the final reply.
            self.assertEqual((out["tool_calls_total"], out["rule_hits_by_rule"], out["turn_ends"]), (1, {"masked-exit": 1}, 1))

    def test_scan_files_and_replay_stop_on_a_policy_or_rule_pack_error(self):
        # Run without the broken pack's rules, or with a setting replaced by its default, a check would pass a partial
        # result off as a clean one.
        with tempfile.TemporaryDirectory() as tmp:
            pack = os.path.join(tmp, "broken-pack.json")
            Path(pack).write_text("not json")
            missing = os.path.join(tmp, "missing-pack.json")
            no_object = os.path.join(tmp, "null-rule.json")
            Path(no_object).write_text('{"rules": [null]}')
            overflow = os.path.join(tmp, "overflow.json")  # a repeat count re can't hold: OverflowError, not re.error
            Path(overflow).write_text(json.dumps({"rules": [{"id": "overflow", "kind": "line", "pattern": "x{4294967296}", "help": "h",
                                                             "examples": {"refuse": ["x"], "allow": ["y"]}}]}))
            null_pattern = os.path.join(tmp, "null-pattern.json")
            Path(null_pattern).write_text(json.dumps({"rules": [{"id": "null-pattern", "kind": "line", "pattern": None, "help": "h",
                                                                 "examples": {"refuse": ["zzz"], "allow": ["yyy"]}}]}))
            for policy, error in (({"rule_packs": [pack]}, "broken-pack.json: "), ({"rule_packs": [missing]}, "missing-pack.json: "),
                                  ({"rule_packs": [no_object]}, "null-rule.json: "), ({"rule_packs": [null_pattern]}, "null-pattern.json: "),
                                  ({"rule_packs": [tmp + "/nul\0pack.json"]}, "a path can't hold a NUL character"),
                                  ({"rule_packs": [overflow]}, "overflow.json: "), ({"rule_packs": [tmp + "/bad\ud800.json"]}, "UnicodeEncodeError"),
                                  ({"mode": "loose", "rule_packs": []}, "mode 'loose'")):
                cfg = os.path.join(tmp, "policy.json")
                Path(cfg).write_text(json.dumps(policy))
                for args in (("scan", "HEAD", "--repo", ROOT), ("files", os.path.join(ROOT, "agentguard")),
                             ("replay", "--projects", tmp, "--since", "2026-01-01")):
                    with self.subTest(error=error, command=args[0]):
                        p = cli(*args, cfg=cfg)
                        self.assertEqual((p.returncode, p.stdout), (2, ""), p.stderr)
                        self.assertIn(f"agent-guard {args[0]}: not checked: ", p.stderr)
                        self.assertIn(error, p.stderr)

    def test_calibration_on_this_repository_is_clean(self):
        # The product's own code must pass its own rules.
        p = cli("files", os.path.join(ROOT, "agentguard"), os.path.join(ROOT, "examples"), os.path.join(ROOT, "install"))
        self.assertEqual(p.returncode, 0, p.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
