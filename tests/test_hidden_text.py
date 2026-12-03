"""No hidden text in the repository.

These characters make a reviewer see something other than what Python, the shell or a language model reads:
bidirectional controls reorder code on screen ("Trojan Source", CVE-2021-42574), invisible fillers can name variables,
a lone carriage return hides the start of a line, terminal escapes hide text in `git diff`, and tag characters or
stacked variation selectors can carry instructions to an AI agent that no human sees. Python identifiers must also be
ASCII, so a look-alike letter from another script can't shadow a real name.
"""
import ast
import io
from pathlib import Path
import re
import subprocess
import tokenize
import unittest

ROOT = Path(__file__).resolve().parent.parent
IMAGE_MAGIC = {".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
               ".gif": (b"GIF87a", b"GIF89a"), ".ico": (b"\x00\x00\x01\x00",)}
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
    return [(path.decode("utf-8", "surrogateescape"), meta.startswith(b"120000 ")) for meta, path in entries]


def is_image(name, data):
    """Only real image bytes skip the content scan, so a text file can't hide behind an image suffix."""
    suffix = Path(name).suffix.lower()
    if suffix == ".webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return data.startswith(IMAGE_MAGIC.get(suffix, ()))


def findings(name, text):
    found = [f"{name!r}: file name has U+{ord(m.group()[0]):04X}" for m in NAME_HIDDEN.finditer(name)]
    found += [f"{name!r}:{text.count(chr(10), 0, m.start()) + 1}: U+{ord(m.group()[0]):04X}" for m in HIDDEN.finditer(text)]
    return found


def non_ascii_identifiers(name, text):
    # Spellings come from the tokens: the AST holds names NFKC-normalized, so a full-width letter would arrive as ASCII.
    # The AST adds names inside f-strings, which Python tokenizes only from 3.12 on.
    names = {t.string for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type == tokenize.NAME}
    for node in ast.walk(ast.parse(text, name)):
        names.update(getattr(node, a) for a in ("id", "name", "arg", "attr") if isinstance(getattr(node, a, None), str))
    return [f"{name}: identifier {n!r} is not ASCII" for n in sorted(names) if not n.isascii()]


class HiddenText(unittest.TestCase):
    def test_tracked_files_hold_no_hidden_characters(self):
        found = []
        for name, symlink in tracked_files():
            data = b"" if symlink else (ROOT / name).read_bytes()  # never follow a symlink; its name is still checked
            if symlink or is_image(name, data):
                found += findings(name, "")
                continue
            try:
                text = data.decode("utf-8")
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
        self.assertTrue(non_ascii_identifiers("x.py", chr(0xFF41) + " = 1\n"))  # full-width a, which NFKC makes ASCII
        self.assertTrue(non_ascii_identifiers("x.py", "import os as " + chr(0x430) + "\n"))  # an import alias
        for name in ("a\tb", "a\nb", "a\r\nb", "a" + chr(0xDC80)):
            self.assertTrue(findings(name, ""), repr(name))

    def test_only_real_images_skip_the_content_scan(self):
        self.assertTrue(is_image("logo.PNG", b"\x89PNG\r\n\x1a\nIHDR"))
        self.assertTrue(is_image("a.webp", b"RIFF\0\0\0\0WEBPVP8 "))
        self.assertFalse(is_image("notes.png", b"plain text"))
        self.assertFalse(is_image("a.webp", b"RIFF\0\0\0\0WAVE"))
        self.assertFalse(is_image("notes.txt", b"\x89PNG\r\n\x1a\n"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
