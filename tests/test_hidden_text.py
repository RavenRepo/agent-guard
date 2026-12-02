"""No hidden text in the repository.

These characters make a reviewer see something other than what Python, the shell or a language model reads:
bidirectional controls reorder code on screen ("Trojan Source", CVE-2021-42574), invisible fillers can name variables,
a lone carriage return hides the start of a line, terminal escapes hide text in `git diff`, and tag characters or
stacked variation selectors can carry instructions to an AI agent that no human sees. Python identifiers must also be
ASCII, so a look-alike letter from another script can't shadow a real name.
"""
import ast
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
BINARY = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp"}
HIDDEN = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    "\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0d\ufeff\uffa0\ufff0-\ufffb"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
    "|\r(?!\n)|[\ufe0e\ufe0f]{2,}"
)


def tracked_files():
    """Tracked regular files. A check that can't list them must not pass, except in an sdist, which has no git."""
    p = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--stage"], capture_output=True, text=True)
    if p.returncode != 0:
        if (ROOT / "PKG-INFO").exists():
            raise unittest.SkipTest("an sdist: no git metadata to list")
        raise AssertionError("git ls-files failed, so nothing was scanned: " + p.stderr.strip())
    entries = [e for e in p.stdout.split("\0") if e]
    return [e.split("\t", 1)[1] for e in entries if not e.startswith("120000 ")]  # never follow symlinks


def findings(name, text):
    found = [f"{name!r}: file name has U+{ord(m.group()[0]):04X}" for m in HIDDEN.finditer(name)]
    found += [f"{name}:{text.count(chr(10), 0, m.start()) + 1}: U+{ord(m.group()[0]):04X}" for m in HIDDEN.finditer(text)]
    return found


def non_ascii_identifiers(name, text):
    names = set()
    for node in ast.walk(ast.parse(text, name)):
        names.update(getattr(node, a) for a in ("id", "name", "arg", "attr") if isinstance(getattr(node, a, None), str))
    return [f"{name}: identifier {n!r} is not ASCII" for n in sorted(names) if not n.isascii()]


class HiddenText(unittest.TestCase):
    def test_tracked_files_hold_no_hidden_characters(self):
        found = []
        for name in tracked_files():
            if Path(name).suffix.lower() in BINARY:
                found += findings(name, "")
                continue
            try:
                text = (ROOT / name).read_bytes().decode("utf-8")
            except UnicodeDecodeError as e:
                found.append(f"{name}: not UTF-8 ({e.reason} at byte {e.start})")
                continue
            found += findings(name, text)
            if name.endswith(".py") or name.startswith("bin/"):
                found += non_ascii_identifiers(name, text)
        self.assertEqual(found, [], "hidden characters; delete them, or write them as escapes in code:\n" + "\n".join(found))

    def test_detector_catches_each_kind_and_spares_ordinary_text(self):
        for ch in ("\u202e", "\u2066", "\u200b", "\u200d", "\u2028", "\ufeff", "\xad", "\u3164", "\x1b", "\r ", "\ufe01",
                   "\U000e0041", "\U000e0100", "\ufe0f\ufe0f"):
            self.assertTrue(findings("x", "a" + ch + "b"), repr(ch))
        self.assertEqual(findings("x", "ASCII\r\ncaf\xe9, \u4e2d\u6587, \u2014, a heart \u2764\ufe0f\n\ttab"), [])
        self.assertEqual(non_ascii_identifiers("x.py", "def f(a):\n    return a\n"), [])
        self.assertTrue(non_ascii_identifiers("x.py", "\u0430 = 1\n"))  # Cyrillic a


if __name__ == "__main__":
    unittest.main(verbosity=2)
