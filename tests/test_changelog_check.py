"""scripts/changelog-check.sh: a pull request that changes code adds a CHANGELOG.md entry, or carries skip-changelog."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "changelog-check.sh"


class ChangelogCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = tmp.name
        self.git("init", "-q")
        self.write({"agentguard/x.py": "x = 1\n", "docs/a.md": "a\n", "CHANGELOG.md": "# Changelog\n"})
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args):
        p = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                            "-C", self.repo, *args], capture_output=True, text=True, check=True)
        return p.stdout.strip()

    def write(self, files):
        for name, text in files.items():
            Path(self.repo, name).parent.mkdir(parents=True, exist_ok=True)
            Path(self.repo, name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")

    def check(self, *revs, **env):
        env = {k: v for k, v in os.environ.items() if k not in ("EVENT_ACTION", "EVENT_LABEL", "SKIP_CHANGELOG")} | env
        return subprocess.run(["bash", str(SCRIPT), *(revs or [self.base])], cwd=self.repo, capture_output=True, text=True,
                              env=env, stdin=subprocess.DEVNULL)

    def test_a_code_change_with_an_entry_passes(self):
        self.write({"agentguard/x.py": "x = 2\n", "CHANGELOG.md": "# Changelog\n- x is 2\n"})
        self.assertEqual(self.check().returncode, 0)

    def test_a_code_change_without_an_entry_fails_and_names_the_files(self):
        self.write({"agentguard/x.py": "x = 2\n", "docs/a.md": "b\n"})
        p = self.check()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("  agentguard/x.py\n", p.stderr)
        self.assertNotIn("docs/a.md", p.stderr)

    def test_docs_tests_and_templates_need_no_entry(self):
        self.write({"docs/a.md": "b\n", "site/index.html": "<p>\n", "tests/test_x.py": "pass\n", "README.md": "r\n",
                    ".github/ISSUE_TEMPLATE/bug.yml": "name: bug\n", ".github/PULL_REQUEST_TEMPLATE.md": "t\n"})
        self.assertEqual(self.check().returncode, 0)

    def test_the_skip_changelog_label_waives_the_entry(self):
        self.write({"agentguard/x.py": "x = 2\n"})
        self.assertEqual(self.check(SKIP_CHANGELOG="true").returncode, 0)
        self.assertEqual(self.check(SKIP_CHANGELOG="false").returncode, 1)

    def test_a_label_event_for_skip_changelog_decides_over_the_label_list(self):
        # An unlabeled event's label list can still hold the label it removes.
        self.write({"agentguard/x.py": "x = 2\n"})
        for action, label, listed, code in (("unlabeled", "skip-changelog", "true", 1), ("labeled", "skip-changelog", "false", 0),
                                            ("labeled", "other", "true", 0), ("unlabeled", "other", "false", 1),
                                            ("unlabeled", "Skip-Changelog", "true", 1), ("labeled", "SKIP-CHANGELOG", "false", 0),
                                            ("synchronize", "", "true", 0)):
            with self.subTest(action=action, label=label, listed=listed):
                p = self.check(EVENT_ACTION=action, EVENT_LABEL=label, SKIP_CHANGELOG=listed)
                self.assertEqual(p.returncode, code, p.stdout + p.stderr)

    def test_a_deleted_changelog_is_no_entry(self):
        Path(self.repo, "CHANGELOG.md").unlink()
        self.write({"agentguard/x.py": "x = 2\n"})
        self.assertEqual(self.check().returncode, 1)

    def test_no_change_needs_no_entry(self):
        self.assertEqual(self.check(self.base, self.base).returncode, 0)

    def test_an_entry_merged_in_from_the_base_is_not_the_branch_s(self):
        self.write({"agentguard/x.py": "x = 2\n"})
        self.git("checkout", "-q", "-b", "upstream", self.base)
        self.write({"CHANGELOG.md": "# Changelog\n- upstream\n"})
        upstream = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-")
        self.git("merge", "-q", "--no-edit", "upstream")
        p = self.check(upstream)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("  agentguard/x.py\n", p.stderr)

    def test_a_diff_git_cannot_compute_is_an_error(self):
        unrelated = self.git("commit-tree", "HEAD^{tree}", "-m", "unrelated")
        for revs in (["0" * 40], ["", "HEAD"], [self.base, ""], ["no-such-ref"], [unrelated, "HEAD"]):
            with self.subTest(revs=revs):
                p = self.check(*revs)
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertIn("changelog-check: ", p.stderr)

    def test_paths_with_spaces_tabs_newlines_and_unicode(self):
        code, docs = "agentguard/-sp ace\ttab\n\u00e9.py", "docs/sp ace\ttab\n\u00e9.txt"
        self.write({docs: "d\n"})
        self.assertEqual(self.check().returncode, 0)
        self.write({code: "x = 2\n"})
        p = self.check()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn(f"  {code}\n", p.stderr)
        self.assertNotIn(docs, p.stderr)

    def test_code_moved_into_docs_still_counts_as_a_code_change(self):
        self.git("mv", "agentguard/x.py", "docs/x.py")
        self.git("commit", "-q", "-m", "move")
        self.assertEqual(self.check().returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
