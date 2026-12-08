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

    def check(self, **env):
        return subprocess.run(["bash", str(SCRIPT), self.base], cwd=self.repo, capture_output=True, text=True,
                              env={**os.environ, **env}, stdin=subprocess.DEVNULL)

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

    def test_code_moved_into_docs_still_counts_as_a_code_change(self):
        self.git("mv", "agentguard/x.py", "docs/x.py")
        self.git("commit", "-q", "-m", "move")
        self.assertEqual(self.check().returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
