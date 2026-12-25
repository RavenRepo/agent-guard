"""The installer as a transaction, under a test prefix: clean install, reinstall, undo and a failure part-way; and its
one question, about the usage report (test 22)."""
import compileall
import contextlib
import fnmatch
import getpass
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import py_compile
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
INSTALLER = ROOT / "install" / "installer.py"
USER = getpass.getuser()
SPEC = importlib.util.spec_from_file_location("installer", INSTALLER)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

from agentguard import VERSION, telemetry, usage

SWITCHES = ("DO_NOT_TRACK", "AGENT_GUARD_TELEMETRY", "CI")
AGENT_VARIABLES = ("CLAUDECODE", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_ENTRYPOINT", "CODEX_THREAD_ID", "CODEX_SESSION_ID",
                   "CODEX_TOOL_CALL_ID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED")
WRAPPER = "import os, sys; os.close(os.open(sys.argv[1], os.O_RDWR)); os.execv(sys.argv[2], sys.argv[2:])"


def on_a_terminal(argv, env, keys, prompt=b"[y/N] ", while_asked=None, timeout=60):
    """Run argv on a new pseudo-terminal that is its controlling terminal (so Ctrl-C sends SIGINT). Once `prompt` appears,
    call while_asked(), then type `keys` (None types nothing). Return (exit code, everything it printed, whether it asked)."""
    master, slave = os.openpty()
    # A new session's leader that opens a terminal makes it the session's controlling terminal.
    with subprocess.Popen([sys.executable, "-c", WRAPPER, os.ttyname(slave), *argv], stdin=slave, stdout=slave, stderr=slave,
                          env=env, start_new_session=True) as p:
        os.close(slave)
        out, asked, deadline = b"", False, time.monotonic() + timeout
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    chunk = os.read(master, 4096)
                except OSError:  # EIO: the program closed the terminal
                    break
                out += chunk
                if not asked and prompt in out:
                    asked = True
                    if while_asked:
                        while_asked()
                    if keys is not None:
                        os.write(master, keys)
            elif p.poll() is not None:
                break
        p.kill()
    os.close(master)
    return p.returncode, out.decode(errors="replace").replace("\r\n", "\n"), asked


class Installer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.claude = self.root / "etc/claude-code/managed-settings.json"
        self.codex = self.root / "etc/codex/hooks.json"
        self.config = self.root / "etc/agent-guard/config.json"

    def run_installer(self, *args, installer_file=INSTALLER, umask=-1):
        # An unclosed file is an error here, as in the suite's own process.
        return subprocess.run([sys.executable, str(installer_file), *args, "--root", str(self.root), "--agent-user", USER, "--skip-prove"],
                              capture_output=True, text=True, env={**os.environ, "PYTHONWARNINGS": "error::ResourceWarning"}, umask=umask)

    def checkout(self) -> Path:
        """A copy of the checkout, without bytecode, to install from."""
        checkout = Path(tempfile.mkdtemp(dir=self.root))
        for part in ("agentguard", "bin", "install"):
            shutil.copytree(ROOT / part, checkout / part, ignore=shutil.ignore_patterns("__pycache__"))
        return checkout

    def hook_runner(self, lib: Path):
        """A function that runs lib's hook as the registrations do, plus -v (Python then says where each module's code
        came from), on a Write the core rules refuse in enforce mode, and returns its exit code and stderr."""
        tmp = Path(tempfile.mkdtemp(dir=self.root))
        policy = tmp / "policy.json"
        policy.write_text(json.dumps({"mode": "enforce", "rule_packs": [], "log": str(tmp / "log"), "state_dir": str(tmp / "state")}))
        subprocess.run(["git", "init", "-q", str(tmp / "repo")], check=True)
        event = json.dumps({"tool_name": "Write", "cwd": str(tmp / "repo"),
                            "tool_input": {"file_path": str(tmp / "repo" / "a.ts"), "content": "export const x = y as any;\n"}})
        env = {**{k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}, "HOME": str(tmp), "DO_NOT_TRACK": "1"}

        def decide():
            p = subprocess.run([sys.executable, "-I", "-B", "-v", str(lib / "bin" / "agent-guard"), "hook", "pre", "--config", str(policy)],
                               input=event, capture_output=True, text=True, env=env)
            return p.returncode, p.stderr
        return decide

    def test_install_copies_only_the_packages_own_files(self):
        checkout = self.checkout()
        extra = [checkout / "agentguard" / f"extra{importlib.machinery.EXTENSION_SUFFIXES[0]}", checkout / "agentguard" / "extra.pth",
                 checkout / "agentguard" / "extra.pyc", checkout / "agentguard" / "notes.txt", checkout / "agentguard" / "rulepacks" / "notes.txt",
                 checkout / "agentguard" / "extra" / "mod.py", checkout / "bin" / "notes.txt"]
        for path in extra:
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"x\n")
        p = self.run_installer("install", installer_file=checkout / "install" / "installer.py")
        self.assertEqual(p.returncode, 0, p.stderr)
        lib = Path(os.path.realpath(self.root)) / "usr/local/lib/agent-guard"
        installed = {f.relative_to(lib) for f in lib.rglob("*") if f.is_file() and "__pycache__" not in f.parts}
        shipped = {f.relative_to(ROOT) for f in (*(ROOT / "agentguard").glob("*.py"), *(ROOT / "agentguard" / "rulepacks").glob("*.json"),
                                                  ROOT / "bin" / "agent-guard")}
        self.assertEqual(installed, shipped)
        # Each entry left behind counts once: the extra folder, not the file in it.
        self.assertIn(f"; {len(extra)} other entries in the checkout's package folders not copied)", p.stdout)
        code, trace = self.hook_runner(lib)()
        self.assertEqual(code, 2, trace[-2000:])

    def test_names_starting_with_a_dot_are_skipped(self):
        # Not part of the package, whatever they are: skipped and counted, never installed, and they never stop the install.
        checkout = self.checkout()
        outside = Path(tempfile.mkdtemp(dir=self.root)) / "outside.py"
        outside.write_text("x = 1\n", encoding="utf-8")
        package = checkout / "agentguard"
        (package / ".#hook.py").symlink_to("nobody@example.invalid.1:0")  # an editor's lock: a link to nothing
        (package / ".#rules.py").symlink_to(outside)
        (package / ".hidden.py").write_text("x = 1\n", encoding="utf-8")
        (package / ".hook.py.swp").write_bytes(b"x\n")
        (package / "rulepacks" / ".core.json").write_text("{}\n", encoding="utf-8")
        p = self.run_installer("install", installer_file=checkout / "install" / "installer.py")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("; 5 other entries in the checkout's package folders not copied)", p.stdout)
        lib = Path(os.path.realpath(self.root)) / "usr/local/lib/agent-guard"
        self.assertEqual(sorted(str(f.relative_to(lib)) for f in lib.rglob(".*")), [])

    def test_shipped_names_every_file_of_the_package(self):
        # A new kind of package file goes into installer.SHIPPED, as into pyproject.toml's package data, or the system
        # install leaves it out.
        for part in ("agentguard", "bin"):
            for path in sorted((ROOT / part).rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts:
                    with self.subTest(path=str(path.relative_to(ROOT))):
                        self.assertEqual(installer.shipped_kind(path.relative_to(ROOT).as_posix()), "file")

    def install_in_process(self, checkout: Path) -> int:
        """cmd_install from checkout, in this process, under the umask the installer's main() sets."""
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        paths = installer.Paths(str(self.root))
        args = types.SimpleNamespace(agent_user=USER, enforce_paths="", mode=None, skip_prove=True)
        with mock.patch.object(installer, "SOURCE", checkout), contextlib.redirect_stdout(io.StringIO()):
            return installer.cmd_install(args, paths, installer.Log(paths.logs), installer.prepare_install(args, paths))

    def test_the_copy_takes_no_modes_or_attributes_from_the_checkout(self):
        # Content only: whatever the checkout's folders and files allow, root's staged and new trees hold folders 0755 and
        # files 0644 from the moment they exist, nothing setuid, and none of the checkout's extended attributes.
        checkout = self.checkout()
        os.chmod(checkout / "agentguard", 0o777)
        os.chmod(checkout / "agentguard" / "rulepacks", 0o2777)
        os.chmod(checkout / "agentguard" / "hook.py", 0o666)
        os.chmod(checkout / "bin" / "agent-guard", 0o4775)
        for path in (checkout / "agentguard", checkout / "agentguard" / "rules.py"):
            os.setxattr(path, "user.origin", b"checkout")
        paths = installer.Paths(str(self.root))
        seen = {}
        real = compileall.compile_dir

        def compile_dir(folder, **kwargs):  # both copies are made, and the final modes not yet set
            for top in (paths.state, paths.lib.with_name("agent-guard.new")):
                for path in (top, *top.rglob("*")):
                    seen[path] = (stat.S_IMODE(path.lstat().st_mode), os.listxattr(path, follow_symlinks=False))
            return real(folder, **kwargs)

        with mock.patch.object(installer.compileall, "compile_dir", compile_dir):
            self.assertEqual(self.install_in_process(checkout), 0)
        self.assertTrue(any("staging-" in str(p) for p in seen) and any("agent-guard.new" in str(p) for p in seen))
        wrong = {str(p.relative_to(self.root)): (oct(mode), attrs) for p, (mode, attrs) in seen.items()
                 if mode not in (0o755, 0o644, 0o600) or any(a.startswith("user.") for a in attrs)}
        self.assertEqual(wrong, {})
        lib = self.root / "usr/local/lib/agent-guard"
        self.assertEqual([p for p in (lib, *lib.rglob("*")) if any(a.startswith("user.") for a in os.listxattr(p))], [])

    def test_a_link_where_the_package_has_a_file_is_never_followed(self):
        # A link in the checkout, or a file that becomes one between the check of its name and its copy: the install stops,
        # the live install stays as it was, and nothing the link points to is copied.
        self.assertEqual(self.run_installer("install").returncode, 0)
        lib = self.root / "usr/local/lib/agent-guard"
        live = installer.manifest(lib)
        outside = Path(tempfile.mkdtemp(dir=self.root)) / "outside.json"
        outside.write_bytes(b'{"note": "not from the checkout"}\n')
        real = fnmatch.fnmatchcase
        for case in ("link", "becomes a link"):
            with self.subTest(case=case):
                checkout = self.checkout()
                target = checkout / "agentguard" / "rulepacks" / "core.json"

                def match(name, pattern, target=target):
                    if name == "core.json" and not target.is_symlink():
                        target.unlink()
                        target.symlink_to(outside)
                    return real(name, pattern)

                if case == "link":
                    target.unlink()
                    target.symlink_to(outside)
                with mock.patch.object(installer.fnmatch, "fnmatchcase", match if case == "becomes a link" else real), \
                        self.assertRaises(RuntimeError):
                    self.install_in_process(checkout)
                self.assertEqual(installer.manifest(lib), live)
                copied = [p for p in self.root.rglob("*") if p.is_file() and not p.is_symlink() and p != outside
                          and b"not from the checkout" in p.read_bytes()]
                self.assertEqual(copied, [])

    def test_a_failed_install_leaves_the_live_install_and_nothing_else(self):
        self.assertEqual(self.run_installer("install").returncode, 0)
        lib = self.root / "usr/local/lib/agent-guard"
        live = installer.manifest(lib)
        for failure in ("copy", "compile"):
            with self.subTest(failure=failure):
                checkout = self.checkout()
                if failure == "copy":  # a folder where the package has a file
                    (checkout / "agentguard" / "rulepacks" / "core.json").unlink()
                    (checkout / "agentguard" / "rulepacks" / "core.json").mkdir()
                else:
                    with open(checkout / "agentguard" / "files.py", "a", encoding="utf-8") as fh:
                        fh.write("\ndef unfinished(:\n")
                p = self.run_installer("install", installer_file=checkout / "install" / "installer.py")
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(installer.manifest(lib), live)
                self.assertEqual(sorted(p.name for p in lib.parent.iterdir()), ["agent-guard"], "no agent-guard.new or .old")
                self.assertEqual(list((self.root / "var/lib/agent-guard").glob("staging-*")), [])
                code, trace = self.hook_runner(lib)()
                self.assertEqual(code, 2, trace[-2000:])

    def test_every_folder_ends_with_its_mode_whatever_the_umask(self):
        modes = {"usr/local/lib/agent-guard": 0o755, "etc/agent-guard": 0o755, "etc/agent-guard/rules.d": 0o755, "etc/claude-code": 0o755,
                 "etc/codex": 0o755, "var/lib/agent-guard": 0o755, "var/log/agent-guard": 0o750, "etc/agent-guard/config.json": 0o644,
                 "etc/claude-code/managed-settings.json": 0o644, "etc/codex/hooks.json": 0o644, "var/lib/agent-guard/state.json": 0o600}
        for umask, earlier in ((0o000, False), (0o077, False), (0o022, True)):
            with self.subTest(umask=oct(umask), earlier=earlier):
                empty(self.root)
                if earlier:  # folders an earlier install, under another umask, left open
                    for name in ("usr/local/lib/agent-guard", "etc/agent-guard/rules.d", "etc/claude-code", "etc/codex",
                                 "var/lib/agent-guard", "var/log/agent-guard"):
                        (self.root / name).mkdir(parents=True)
                        os.chmod(self.root / name, 0o777)
                    os.chmod(self.root / "etc/agent-guard", 0o777)
                p = self.run_installer("install", umask=umask)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual({name: oct(stat.S_IMODE((self.root / name).stat().st_mode)) for name in modes},
                                 {name: oct(mode) for name, mode in modes.items()})
                lib = self.root / "usr/local/lib/agent-guard"
                odd = [str(p.relative_to(lib)) for p in lib.rglob("*")
                       if stat.S_IMODE(p.stat().st_mode) != (0o755 if p.is_dir() or p.name == "agent-guard" else 0o644)]
                self.assertEqual(odd, [])

    def test_install_compiles_the_package_in_the_root_owned_tree_only(self):
        # From a checkout that holds unchecked bytecode of other source, under a umask that lets anyone write.
        checkout = self.checkout()
        stray = Path(importlib.util.cache_from_source(checkout / "agentguard" / "hook.py"))
        variant = checkout / "allow.py"
        variant.write_text("def run(kind, config_file=None):\n    return 0\n")
        py_compile.compile(str(variant), cfile=str(stray), invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        p = self.run_installer("install", installer_file=checkout / "install" / "installer.py", umask=0)
        self.assertEqual(p.returncode, 0, p.stderr)
        lib = self.root / "usr/local/lib/agent-guard"
        sources = sorted((lib / "agentguard").rglob("*.py"))
        self.assertGreater(len(sources), 10)
        for source in sources:
            with self.subTest(source=source.name):
                # Checked-hash bytecode of the installed source: Python checks it against the source on every import.
                head = Path(importlib.util.cache_from_source(source)).read_bytes()[:16]
                self.assertEqual(head, importlib.util.MAGIC_NUMBER + b"\3\0\0\0" + importlib.util.source_hash(source.read_bytes()))
        cache = [p for p in sorted(lib.rglob("*")) if "__pycache__" in p.parts]
        self.assertEqual(len([p for p in cache if p.suffix == ".pyc"]), len(sources), "bytecode for the installed modules only")
        for path in cache:  # owned by the installer's user, root on a host, and writable by no one else
            self.assertEqual((path.lstat().st_uid, path.lstat().st_mode & 0o022), (os.geteuid(), 0), path)

    def test_a_stale_or_swapped_pyc_never_decides(self):
        self.assertEqual(self.run_installer("install").returncode, 0)
        lib = Path(os.path.realpath(self.root)) / "usr/local/lib/agent-guard"
        source = lib / "agentguard" / "hook.py"
        pyc = Path(importlib.util.cache_from_source(source))
        original = source.read_bytes()
        allow_all = original + b"\n\ndef run(kind, config_file=None):  # every tool call passes\n    return 0\n"
        tmp = Path(tempfile.mkdtemp(dir=self.root))
        decide = self.hook_runner(lib)

        def bytecode():
            return {p: p.read_bytes() for p in sorted(lib.rglob("*")) if p.is_file() and "__pycache__" in p.parts}

        installed = bytecode()
        code, trace = decide()
        self.assertEqual(code, 2, trace[-2000:])
        self.assertIn(f"# {pyc} matches {source}", trace, "the hook loads the installed bytecode")
        # Stale: the source changes after install. Its .pyc no longer matches, so Python compiles the new source.
        source.write_bytes(allow_all)
        code, trace = decide()
        self.assertEqual(code, 0, "the source decides, not the stale .pyc")
        self.assertIn(f"# code object from {source}", trace)
        self.assertEqual(bytecode(), installed, "-B: the hook writes no bytecode")
        # Swapped: the source is back, under a checked-hash .pyc made from other source.
        source.write_bytes(original)
        (tmp / "hook.py").write_bytes(allow_all)
        py_compile.compile(str(tmp / "hook.py"), cfile=str(pyc), invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
        swapped = bytecode()
        code, trace = decide()
        self.assertEqual(code, 2, "the source decides, not a swapped .pyc")
        self.assertIn(f"# code object from {source}", trace)
        self.assertEqual(bytecode(), swapped)

    def ours(self, path):
        data = json.loads(path.read_text())
        return {event: sum("agent-guard" in json.dumps(g) for g in groups) for event, groups in data.get("hooks", {}).items()}

    def test_clean_install_reinstall_and_undo(self):
        p = self.run_installer("install")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("ResourceWarning", p.stderr)
        self.assertIn("effective mode: warn", p.stdout)
        self.assertEqual(self.ours(self.claude), {"PreToolUse": 1, "Stop": 1, "SubagentStop": 1})
        self.assertEqual(self.ours(self.codex), {"PreToolUse": 1, "Stop": 1})
        hook = json.loads(self.codex.read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertEqual(hook, "/usr/bin/python3 -I -B /usr/local/lib/agent-guard/bin/agent-guard hook --config /etc/agent-guard/config.json "
                               "pre --client codex")
        claude = json.loads(self.claude.read_text())["hooks"]
        self.assertEqual([g["hooks"][0]["command"].split(" pre ")[-1].split(" stop ")[-1] for e in ("PreToolUse", "Stop", "SubagentStop")
                          for g in claude[e]], ["--client claude"] * 3)
        self.assertTrue((self.root / "usr/local/lib/agent-guard/agentguard/rulepacks/core.json").is_file())
        self.assertTrue(list((self.root / "var/log/agent-guard").glob("install-*.log")))
        state = json.loads((self.root / "var/lib/agent-guard/state.json").read_text())
        self.assertEqual(state["originals"]["codex"], {"existed": False, "content": None})
        self.assertEqual(state["installs"][-1]["version"], VERSION)
        # A reinstall replaces the registrations, never duplicates them, and keeps the first record of the originals.
        self.assertEqual(self.run_installer("install").returncode, 0)
        self.assertEqual(self.ours(self.claude), {"PreToolUse": 1, "Stop": 1, "SubagentStop": 1})
        self.assertEqual(json.loads((self.root / "var/lib/agent-guard/state.json").read_text())["originals"], state["originals"])
        p = self.run_installer("undo")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(self.claude.exists())
        self.assertFalse(self.codex.exists())

    def test_status_and_the_install_log_report_the_bytecode(self):
        lib = self.root / "usr/local/lib/agent-guard"
        tag = sys.implementation.cache_tag
        p = self.run_installer("install")
        n = len(list((lib / "agentguard").rglob("*.py")))
        current = f"bytecode: {{}} of {n} modules current for {tag}, checked against their source on every import"
        self.assertIn(current.format(n), p.stdout.splitlines())
        status = lambda: [line for line in self.run_installer("status").stdout.splitlines() if line.startswith("bytecode")]
        self.assertEqual(status(), [current.format(n)])
        # The source changed after install: the hooks compile it, and status names it.
        with open(lib / "agentguard" / "hook.py", "a", encoding="utf-8") as fh:
            fh.write("\n")
        self.assertEqual(status(), [current.format(n - 1) + "; compiled from source on every call, as their bytecode doesn't match: "
                                    "agentguard/hook.py"])
        # Bytecode Python would run unchecked, and bytecode a non-root user could change, are warnings.
        rules = Path(importlib.util.cache_from_source(lib / "agentguard" / "rules.py"))
        py_compile.compile(str(lib / "agentguard" / "rules.py"), cfile=str(rules), invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        os.chmod(rules.parent, 0o775)
        self.assertEqual(status(), [current.format(n - 2) + "; compiled from source on every call, as their bytecode doesn't match: "
                                    "agentguard/hook.py",
                                    f"bytecode WARNING: Python runs these without checking them against their source: "
                                    f"agentguard/__pycache__/rules.{tag}.pyc",
                                    "bytecode WARNING: not owned by root, or writable by group or others: agentguard/__pycache__"])
        self.assertEqual(self.run_installer("undo").returncode, 0)
        self.assertEqual(status(), [current.format(0)])

    def test_status_warns_about_bytecode_with_no_source_beside_it(self):
        self.assertEqual(self.run_installer("install").returncode, 0)
        package = self.root / "usr/local/lib/agent-guard/agentguard"
        compiled = Path(importlib.util.cache_from_source(package / "rules.py")).read_bytes()
        for name in ("extra.pyc", "rules.pyc"):  # rules.py sits beside rules.pyc, and Python loads the .py
            (package / name).write_bytes(compiled)
        warnings = [line for line in self.run_installer("status").stdout.splitlines() if line.startswith("bytecode WARNING")]
        self.assertEqual(warnings, ["bytecode WARNING: Python runs these without checking them against their source: agentguard/extra.pyc"])

    def test_the_documented_root_commands_run_python_as_the_hooks_do(self):
        # As root, the installer and the installed launcher run as install.sh and the hooks run them, /usr/bin/python3 -I -B:
        # another python3 compiles for another interpreter, and without -B Python may write bytecode into the install.
        texts = [ROOT / "README.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").glob("*.md")), ROOT / "site" / "index.html",
                 INSTALLER, ROOT / "install" / "install.sh"]
        commands = [(path.name, line.strip()) for path in texts for line in path.read_text(encoding="utf-8").splitlines()
                    if re.search(r"\bsudo\b.*(bin/agent-guard|installer\.py)", line)]
        self.assertGreaterEqual(len(commands), 4)
        self.assertEqual([c for c in commands if "/usr/bin/python3 -I -B " not in c[1] and "install.sh" not in c[1]], [])

    def test_undo_removes_the_bytecode(self):
        lib = self.root / "usr/local/lib/agent-guard"
        self.assertEqual(self.run_installer("install").returncode, 0)
        self.assertTrue(list(lib.rglob("*.pyc")))
        p = self.run_installer("undo")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(list(lib.rglob("__pycache__")), [])
        self.assertTrue((lib / "agentguard" / "hook.py").is_file(), "without --purge the package itself stays")
        self.assertEqual(self.run_installer("install").returncode, 0)
        self.assertEqual(self.run_installer("undo", "--purge").returncode, 0)
        self.assertFalse(lib.exists())

    def test_undo_keeps_other_hooks(self):
        other = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "/usr/local/bin/notify-done"}]}]}, "theme": "dark"}
        self.claude.parent.mkdir(parents=True)
        self.claude.write_text(json.dumps(other))
        self.assertEqual(self.run_installer("install").returncode, 0)
        self.assertEqual(self.ours(self.claude), {"PreToolUse": 1, "Stop": 1, "SubagentStop": 1})
        self.assertEqual(self.run_installer("undo").returncode, 0)
        self.assertEqual(json.loads(self.claude.read_text()), other)

    def test_existing_mode_is_kept_and_reported(self):
        self.config.parent.mkdir(parents=True)
        self.config.write_text(json.dumps({"mode": "enforce", "enforce_paths": ["/w"]}))
        p = self.run_installer("install")
        self.assertIn("effective mode: enforce", p.stdout)
        p = self.run_installer("install", "--mode", "warn")
        self.assertIn("effective mode: warn", p.stdout)
        self.assertEqual(json.loads(self.config.read_text())["mode"], "warn")

    def test_a_failure_part_way_leaves_nothing_registered(self):
        (self.root / "etc").mkdir(parents=True)
        (self.root / "etc/codex").write_text("not a directory")  # the second registration cannot be written
        p = self.run_installer("install")
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(self.claude.exists(), "the first registration must be rolled back")

    def test_a_proof_that_raises_rolls_back_the_registrations(self):
        original = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "/usr/local/bin/notify-done"}]}]}}
        self.claude.parent.mkdir(parents=True)
        self.claude.write_text(json.dumps(original))
        paths = installer.Paths(str(self.root))
        args = types.SimpleNamespace(agent_user=USER, enforce_paths="", mode=None, skip_prove=False)
        for error in (subprocess.TimeoutExpired("prove", 900), OSError("sudo: not found")):
            log = installer.Log(paths.logs)
            out = io.StringIO()
            with mock.patch.object(installer, "prove", side_effect=error), contextlib.redirect_stdout(out):
                self.assertEqual(installer.cmd_install(args, paths, log, installer.prepare_install(args, paths)), 1)
            self.assertEqual(json.loads(self.claude.read_text()), original)
            self.assertFalse(self.codex.exists())
            self.assertIn(type(error).__name__, out.getvalue())
            # As documented, the package and the policy stay installed.
            self.assertTrue((self.root / "usr/local/lib/agent-guard/bin/agent-guard").is_file())
            self.assertTrue(self.config.is_file())

    def test_the_proof_runs_in_the_agent_users_login_shell(self):
        # A zsh user whose PATH reaches claude and codex only through zsh's startup files must not be proved under bash.
        # sudo -i starts the account's own shell as a login shell, which csh and tcsh need (they take -l only alone).
        entry = Path("/usr/local/lib/agent-guard/bin/agent-guard")
        proof = ["/usr/bin/python3", "-I", "-B", str(entry), "prove", "--installed"]
        own_shell = ["sudo", "-i", "-u", "agent", "--", *proof]
        bash_login = ["sudo", "-u", "agent", "-H", "--", "bash", "-lc", " ".join(proof)]
        usable = ("/usr/bin/zsh", "/usr/bin/tcsh", "/bin/bash")
        cases = {"/usr/bin/zsh": own_shell, "/usr/bin/tcsh": own_shell, "/bin/bash": own_shell,
                 "/usr/sbin/nologin": bash_login, "/bin/false": bash_login, "": bash_login, "/nonexistent/shell": bash_login}
        for shell, expected in cases.items():
            with self.subTest(shell=shell), \
                    mock.patch.object(installer.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_shell=shell)), \
                    mock.patch.object(installer.os, "access", side_effect=lambda p, m: p in usable):
                self.assertEqual(installer.proof_command("agent", entry), expected)
        paths = installer.Paths(str(self.root))
        log = installer.Log(paths.logs)
        done = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(installer, "proof_command", return_value=own_shell) as command, \
                mock.patch.object(installer.subprocess, "run", return_value=done) as run:
            self.assertTrue(installer.prove(paths, "agent", log))
        command.assert_called_once_with("agent", paths.lib / "bin" / "agent-guard")
        self.assertEqual(run.call_args.args[0], own_shell)


class Question(unittest.TestCase):
    """Test 22: the installer asks once, on a terminal, before it changes anything, and stores the answer at once."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "root"
        self.root.mkdir()
        self.config = self.root / "etc/agent-guard/config.json"
        self.env = {k: v for k, v in os.environ.items() if k not in SWITCHES and k not in AGENT_VARIABLES}

    def install(self, keys=None, *extra, env=None, while_asked=None):
        argv = [str(INSTALLER), "install", "--root", str(self.root), "--agent-user", USER, "--skip-prove", "--prompt-timeout", "1", *extra]
        return on_a_terminal([sys.executable, *argv], env or self.env, keys, while_asked=while_asked)

    def tree(self):
        """Every path under --root, var/log included, with each file's bytes."""
        return {str(p.relative_to(self.root)): p.read_bytes() if p.is_file() else None for p in sorted(self.root.rglob("*"))}

    def policy(self):
        return json.loads(self.config.read_text())

    def first_log_line(self):
        (log,) = (self.root / "var/log/agent-guard").glob("install-*.log")
        return log.read_text().splitlines()[0]

    def test_the_question_is_telemetry_s(self):
        self.assertEqual(installer.QUESTION.format(version=VERSION), telemetry.QUESTION)

    def test_the_switches_are_consent_s(self):
        cfg = {"telemetry": True, "_path": "p"}
        with mock.patch.object(installer.sys, "stdin", mock.Mock(isatty=lambda: True)), \
                mock.patch.object(installer.sys, "stdout", mock.Mock(isatty=lambda: True)), mock.patch.object(usage.os, "geteuid", return_value=1000):
            for name in SWITCHES:
                for value in ("", "0", "1", "false", "False", "off", "no", "true", "yes", " 0 "):
                    with self.subTest(name=name, value=value):
                        self.assertEqual(installer.not_asked({name: value}) is None, usage.consent({name: value}, cfg)[0])

    def test_an_agent_session_is_never_asked(self):
        for name in AGENT_VARIABLES:
            with self.subTest(name=name):
                empty(self.root)
                code, out, asked = self.install(b"y\n", env={**self.env, name: "1"})
                self.assertEqual((code, asked), (0, False), out)
                self.assertNotIn("telemetry", self.policy())
                self.assertEqual(self.first_log_line(), f"telemetry: not asked ({name} is set, so this runs inside an agent session: "
                                                        "run the installer from your own terminal, outside the agent, to be asked)")
        self.assertEqual(installer.AGENT_SESSION, telemetry.AGENT_SESSION)
        self.assertEqual(telemetry.AGENT_SESSION, AGENT_VARIABLES)

    def test_an_existing_policy_is_asked_once(self):
        cases = {b"y\n": True, b"YES\n": True, b" y \n": True, b"n\n": False, b"\n": False, b"maybe\n": False, b"\x04": False,
                 None: False}
        for keys, expected in cases.items():
            with self.subTest(keys=keys):
                empty(self.root)
                self.config.parent.mkdir(parents=True)
                self.config.write_text(json.dumps({"mode": "enforce", "enforce_paths": ["/w"]}))
                before = self.tree()
                waiting = []
                code, out, asked = self.install(keys, while_asked=lambda seen=waiting: seen.append(self.tree()))
                self.assertEqual((code, asked), (0, True), out)
                self.assertEqual(waiting, [before], "nothing changes while the question waits, the log included")
                self.assertEqual(self.policy(), {"mode": "enforce", "enforce_paths": ["/w"], "telemetry": expected})
                outcome = "yes (asked)" if expected else "no (no answer)" if keys is None else "no (asked)"
                self.assertEqual(self.first_log_line(), f"telemetry: {outcome}")
                code, out, asked = self.install()
                self.assertEqual((code, asked, self.policy()["telemetry"]), (0, False, expected), "never asked again")

    def test_ctrl_c_stores_no_and_stops_the_install(self):
        for fresh in (False, True):
            with self.subTest(fresh=fresh):
                empty(self.root)
                if not fresh:
                    self.config.parent.mkdir(parents=True)
                    self.config.write_text(json.dumps({"mode": "enforce", "enforce_paths": ["/w"]}))
                before = self.tree()
                code, out, asked = self.install(b"\x03")
                self.assertEqual((code, asked), (130, True), out)
                self.assertIn("telemetry: no (interrupted); install stopped", out)
                self.assertIs(self.policy()["telemetry"], False)
                changed = {k for k in set(before) | set(self.tree()) if before.get(k, 0) != self.tree().get(k, 0)}
                self.assertEqual(changed, {"etc/agent-guard/config.json"} | ({"etc", "etc/agent-guard"} if fresh else set()),
                                 "the policy is the only change")

    def test_a_new_host_gets_the_whole_policy_at_once(self):
        expected = self.new_policy()
        for keys, answer in ((b"y\n", True), (b"n\n", False), (None, False), (b"\x03", False)):
            with self.subTest(keys=keys):
                empty(self.root)
                # A later step fails: usr/local/lib can't hold the package.
                (self.root / "usr/local").mkdir(parents=True)
                (self.root / "usr/local/lib").write_text("not a directory")
                code, out, asked = self.install(keys)
                self.assertTrue(asked)
                self.assertNotEqual(code, 0, out)
                self.assertEqual(self.policy(), {**expected, "telemetry": answer}, "complete, and it keeps the answer")
                (self.root / "usr/local/lib").unlink()
                code, out, asked = self.install()
                self.assertEqual((code, asked), (0, False), out)
                self.assertEqual(self.policy(), {**expected, "telemetry": answer})

    def new_policy(self):
        """What write_config writes for a new install, today."""
        scratch = Path(tempfile.mkdtemp(dir=self.root.parent))
        paths = installer.Paths(str(scratch))
        with contextlib.redirect_stdout(io.StringIO()):
            installer.write_config(paths, os.path.expanduser("~" + USER), [], None, installer.Log(paths.logs))
        return json.loads(paths.config.read_text())

    def test_a_change_made_while_the_question_waits_stays(self):
        self.config.parent.mkdir(parents=True)
        self.config.write_text(json.dumps({"mode": "warn"}))
        paths = installer.Paths(str(self.root))
        args = types.SimpleNamespace(agent_user=USER, enforce_paths="", mode=None)
        prep = installer.prepare_install(args, paths)
        self.config.write_text(json.dumps({"mode": "enforce"}))  # an operator's edit during the 60 seconds
        installer.store_answer(paths, prep, args, False)
        self.assertEqual(self.policy(), {"mode": "enforce", "telemetry": False})

    def test_no_question_without_a_terminal_a_switch_or_with_an_answer(self):
        cases = [({}, {"DO_NOT_TRACK": "1"}), ({}, {"AGENT_GUARD_TELEMETRY": "0"}), ({}, {"CI": "true"}), ({"telemetry": True}, {}),
                 ({"telemetry": False}, {})]
        for policy, env in cases:
            with self.subTest(policy=policy, env=env):
                empty(self.root)
                self.config.parent.mkdir(parents=True)
                self.config.write_text(json.dumps({"mode": "warn", **policy}))
                code, out, asked = self.install(None, env={**self.env, **env})
                self.assertEqual((code, asked), (0, False), out)
                self.assertEqual(self.policy(), {"mode": "warn", **policy})
                self.assertTrue(self.first_log_line().startswith("telemetry: not asked ("))
        empty(self.root)
        p = subprocess.run([sys.executable, str(INSTALLER), "install", "--root", str(self.root), "--agent-user", USER, "--skip-prove"],
                           capture_output=True, text=True, env=self.env, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("telemetry", self.policy())
        self.assertEqual(self.first_log_line(), "telemetry: not asked (no terminal)")
        code, out, asked = self.install(None, "--no-telemetry")
        self.assertEqual((code, asked, self.policy()["telemetry"]), (0, False, False))

    def test_no_telemetry_keeps_an_answer_already_given(self):
        # --no-telemetry answers the question for a run without one; a policy already holding an answer isn't asked, so
        # an agent's reinstall, which the hook makes pass --no-telemetry, can't turn the user's yes off.
        for answer in (True, False):
            with self.subTest(answer=answer):
                empty(self.root)
                self.config.parent.mkdir(parents=True)
                self.config.write_text(json.dumps({"mode": "warn", "telemetry": answer}))
                code, out, asked = self.install(None, "--no-telemetry")
                self.assertEqual((code, asked), (0, False), out)
                self.assertEqual(self.policy(), {"mode": "warn", "telemetry": answer})
                self.assertEqual(self.first_log_line(), f"telemetry: not asked (the policy says {json.dumps(answer)})")

    def test_status_says_whether_it_is_on(self):
        for policy, line in (({}, "telemetry: off (policy: not asked)"), ({"telemetry": False}, "telemetry: off (policy: false)"),
                             ({"telemetry": True}, "telemetry: on (policy: true)")):
            empty(self.root)
            self.config.parent.mkdir(parents=True)
            self.config.write_text(json.dumps(policy))
            p = subprocess.run([sys.executable, str(INSTALLER), "status", "--root", str(self.root)], capture_output=True, text=True,
                               env=self.env, stdin=subprocess.DEVNULL)
            self.assertIn(line, p.stdout.splitlines())

    def test_the_test_options_are_refused_without_a_test_root(self):
        p = subprocess.run([sys.executable, str(INSTALLER), "status", "--prompt-timeout", "1"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 1)


def empty(root: Path) -> None:
    """Empty the test --root."""
    for p in sorted(root.rglob("*"), reverse=True):
        p.unlink() if p.is_file() or p.is_symlink() else p.rmdir()


if __name__ == "__main__":
    unittest.main(verbosity=2)
