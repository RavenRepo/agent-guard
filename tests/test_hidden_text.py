"""No hidden text in the repository.

These characters make a reviewer see something other than what Python, the shell or a language model reads:
bidirectional controls reorder code on screen ("Trojan Source", CVE-2021-42574), invisible fillers can name variables,
a lone carriage return hides the start of a line, terminal escapes hide text in `git diff`, and tag characters or
stacked variation selectors can carry instructions to an AI agent that no human sees. Python identifiers must also be
ASCII, so a look-alike letter from another script can't shadow a real name.
"""
import ast
import hashlib
import io
import itertools
import os
from pathlib import Path
import re
import subprocess
import tokenize
import unicodedata
import unittest

ROOT = Path(__file__).resolve().parent.parent
# Reviewed binary files, by content digest: these alone skip the content scan, and any change to one must be reviewed
# here. A file is not trusted for its suffix or header.
BINARY_ASSETS = {"site/og.png": "a63f8b2c540a44d14c8c9abd0ab4bb7aa32d0075648ef38b79471669a7c70ab2"}
MAX_REPORTED = 20  # per file: enough to find the problem, and a file full of them stays fast and short
HIDDEN = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    "\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0d\ufeff\uffa0\ufff0-\ufffb"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
    "|\r(?!\n)|[\ufe0e\ufe0f]{2,}"
)
# File names also may not hold tabs, line breaks or bytes that aren't UTF-8 (decoded as U+DC80-U+DCFF).
NAME_HIDDEN = re.compile(HIDDEN.pattern + "|[\t\n\r" + chr(0xDC80) + "-" + chr(0xDCFF) + "]")


def tracked_files():
    """Tracked paths, each with whether it is a symlink. A check that can't list them must not pass, except in an
    sdist, which has no git."""
    # Bytes, not text mode: universal newlines would turn a carriage return in a file name into a newline unseen.
    p = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--stage"], capture_output=True)
    if p.returncode != 0:
        if (ROOT / "PKG-INFO").exists():
            raise unittest.SkipTest("an sdist: no git metadata to list")
        raise AssertionError("git ls-files failed, so nothing was scanned: " + p.stderr.decode(errors="replace").strip())
    entries = [e.split(b"\t", 1) for e in p.stdout.split(b"\0") if e]
    if not entries:  # an untracked copy inside another checkout lists nothing
        raise AssertionError("git listed no tracked files under " + str(ROOT) + ", so nothing was scanned")
    return [(path.decode("utf-8", "surrogateescape"), meta.startswith(b"120000 ")) for meta, path in entries]


def link_target(path):
    """A symlink's stored target, read without following it. A checkout without symlinks writes it as a file."""
    return os.readlink(path) if path.is_symlink() else path.read_bytes().decode("utf-8", "surrogateescape")


def findings(name, text):
    found = [f"{name!r}: file name has U+{ord(m.group()[0]):04X}" for m in NAME_HIDDEN.finditer(name)]
    line, pos = 1, 0
    for m in itertools.islice(HIDDEN.finditer(text), MAX_REPORTED):
        line, pos = line + text.count("\n", pos, m.start()), m.start()  # counted once, front to back
        found.append(f"{name!r}:{line}: U+{ord(m.group()[0]):04X}")
    return found


def non_ascii_identifiers(name, text):
    # Spellings come from the tokens: the AST holds names NFKC-normalized, so a full-width letter would arrive as ASCII.
    # The AST adds names inside f-strings, which Python tokenizes only from 3.12 on.
    tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    names = {t.string for t in tokens if t.type == tokenize.NAME}
    for node in ast.walk(ast.parse(text, name)):
        names.update(getattr(node, a) for a in ("id", "name", "arg", "attr") if isinstance(getattr(node, a, None), str))
    found = [f"{name}: identifier {n!r} is not ASCII" for n in sorted(names) if not n.isascii()]
    # Before 3.12 an f-string is a single STRING token, so inside one refuse any character Python would fold into an
    # ASCII name. From 3.12 on its names are NAME tokens above, and this finds no f-string tokens.
    fstrings = "".join(t.string for t in tokens
                       if t.type == tokenize.STRING and "f" in re.match("[A-Za-z]*", t.string).group().lower())
    for c in sorted(set(fstrings)):
        folded = unicodedata.normalize("NFKC", c)
        if not c.isascii() and folded.isascii() and (folded.isalnum() or folded == "_"):
            found.append(f"{name}: {c!r} reads as {folded!r} in a Python name")
    return found


class HiddenText(unittest.TestCase):
    def test_tracked_files_hold_no_hidden_characters(self):
        found = []
        for name, symlink in tracked_files():
            if symlink:  # never follow it; its name and stored target are both text a reviewer reads
                found += findings(f"{name} -> {link_target(ROOT / name)}", "")
                continue
            if (ROOT / name).is_symlink():  # Git holds a file here; never follow what replaced it
                found.append(f"{name!r}: a symlink in the working tree but a regular file in Git")
                continue
            data = (ROOT / name).read_bytes()
            if BINARY_ASSETS.get(name) == hashlib.sha256(data).hexdigest():
                found += findings(name, "")
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as e:
                found.append(f"{name}: not UTF-8 ({e.reason} at byte {e.start}); a reviewed binary file needs its "
                             "sha256 in BINARY_ASSETS")
                continue
            found += findings(name, text)
            if name.endswith(".py") or name.startswith("bin/"):
                # Python honours a coding declaration, so a file declaring another encoding would read differently.
                encoding = tokenize.detect_encoding(io.BytesIO(data).readline)[0]
                if encoding not in ("utf-8", "utf-8-sig"):
                    found.append(f"{name}: declares source encoding {encoding}; Python files must be UTF-8")
                found += non_ascii_identifiers(name, text)
        self.assertEqual(found, [], "hidden characters; delete them, or write them as escapes in code:\n" + "\n".join(found))

    def test_detector_catches_each_kind_and_spares_ordinary_text(self):
        for ch in ("\u202e", "\u2066", "\u200b", "\u200d", "\u2028", "\ufeff", "\xad", "\u3164", "\x1b", "\r ", "\ufe01",
                   "\U000e0041", "\U000e0100", "\ufe0f\ufe0f"):
            self.assertTrue(findings("x", "a" + ch + "b"), repr(ch))
        self.assertEqual(findings("x", "ASCII\r\ncaf\xe9, \u4e2d\u6587, \u2014, a heart \u2764\ufe0f\n\ttab"), [])
        self.assertEqual(non_ascii_identifiers("x.py", "def f(a):\n    return a\n"), [])
        self.assertTrue(non_ascii_identifiers("x.py", "\u0430 = 1\n"))  # Cyrillic a
        self.assertTrue(non_ascii_identifiers("x.py", chr(0xFF41) + " = 1\n"))  # full-width a, which NFKC makes ASCII
        self.assertTrue(non_ascii_identifiers("x.py", "import os as " + chr(0x430) + "\n"))  # an import alias
        self.assertTrue(non_ascii_identifiers("x.py", "f'{" + chr(0xFF41) + "}'\n"))  # inside an f-string, on any Python
        self.assertEqual(non_ascii_identifiers("x.py", 'unit = "m' + chr(0xB2) + '"  # ' + chr(0xB2) + "\n"), [])
        for name in ("a\tb", "a\nb", "a\r\nb", "a" + chr(0xDC80)):
            self.assertTrue(findings(name, ""), repr(name))

    def test_reports_stay_bounded_and_count_lines(self):
        self.assertEqual(len(findings("x", "\x1b\n" * 100_000)), MAX_REPORTED)
        self.assertEqual(findings("x", "a\nb\n\x1b"), ["'x':3: U+001B"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
