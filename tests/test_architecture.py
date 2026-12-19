"""The repository's shape, checked: what the code may import, and facts the docs must keep in step with the code.

Everything here reads files with the standard library (ast and re), so it runs wherever the tests run. The import checks
see import statements, not importlib or __import__ calls, and the workflow checks read the .yml files in
.github/workflows."""
import ast
import datetime as _dt
import itertools
import json
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentguard import VERSION
from agentguard import config as C
from agentguard import rules as R
from agentguard import telemetry

# The import cycles in the package today, each named by its modules. rules.selftest imports claims and shell, which
# import rules. Moving selftest out of the rule engine ends this one; then remove it here.
KNOWN_CYCLES = {frozenset({"agentguard.claims", "agentguard.rules", "agentguard.shell"})}
# Where a doc names the release to install or cite: a tag, a pinned package, or a version field.
VERSION_RE = re.compile(r'(?:--branch v|\.git@v|ravenrepo-agent-guard==|^version: |"version": ")(\d+\.\d+\.\d+)', re.M)
COUNTS_RE = re.compile(r"(\d+) data-driven rules,? plus (\d+) built-in rules")


def in_checkout(name):
    """A tracked file or folder. An sdist leaves out most docs, the workflows, the installer and the launcher: skip
    there, fail anywhere else."""
    path = ROOT / name
    if not path.exists() and (ROOT / "PKG-INFO").exists():
        raise unittest.SkipTest(f"an sdist: it holds no {name}")
    return path


def doc(name):
    return in_checkout(name).read_text(encoding="utf-8")


def module_name(path):
    parts = path.relative_to(ROOT).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def imported(path):
    """Every module one file's import statements name, at its top or inside a function, as absolute names."""
    name = module_name(path)
    package = name if path.name == "__init__.py" else name.rpartition(".")[0]
    out = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), str(path))):
        if isinstance(node, ast.Import):
            out.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            parts = package.split(".")[:len(package.split(".")) - node.level + 1] if node.level else []
            base = ".".join(parts + ([node.module] if node.module else []))
            out.add(base)
            # `from . import config` imports a module; `from . import VERSION` takes a name from the package.
            out.update(f"{base}.{alias.name}" for alias in node.names
                       if ROOT.joinpath(*base.split("."), alias.name + ".py").is_file())
    return out


def cycles(graph):
    """Each group of modules that import one another, directly or through others."""
    def reach(start):
        seen, todo = set(), [start]
        while todo:
            for nxt in graph[todo.pop()]:
                if nxt not in seen:
                    seen.add(nxt)
                    todo.append(nxt)
        return seen
    reached = {m: reach(m) for m in graph}
    return {frozenset({m} | {n for n in reached[m] if m in reached[n]}) for m in graph if m in reached[m]}


def workflow_problems(name, text):
    """What breaks the five workflow rules in CONTRIBUTING.md ("Changing workflows and the build"). Read line by line,
    as the workflows here are written: the tests use the standard library, which has no YAML parser."""
    lines = text.splitlines()
    code = [re.sub(r"(?:^|\s)#.*", "", line) for line in lines]  # without comments
    indent = [len(line) - len(line.lstrip(" ")) for line in lines]
    out = []
    for i, line in enumerate(lines):
        m = re.match(r"\s*(?:-\s+)?uses:\s*(\S+)(.*)", line)
        if m and not m.group(1).startswith("./") and not (re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", m.group(1))
                                                         and re.match(r"\s+#\s*v?\d", m.group(2))):
            out.append(f"{name}:{i + 1}: pin {m.group(1)} to a full commit SHA, with its version in a comment")
    top = next((i for i, line in enumerate(code) if line.startswith("permissions:")), None)
    if top is None:
        out.append(f"{name}: set permissions at the top")
    else:
        value = code[top].split(":", 1)[1].strip()
        block = itertools.takewhile(lambda i: not code[i].strip() or indent[i] > 0, range(top + 1, len(lines)))
        grants = [value] if value else [code[i].split(":", 1)[1].strip() for i in block if code[i].strip()]
        if any(g not in ("{}", "read-all", "read", "none") for g in grants):
            out.append(f"{name}:{top + 1}: the top-level permissions may only read")
    for i, line in enumerate(code):
        if "write-all" in line or (re.fullmatch(r"\s+[\w-]+:\s*write\s*", line) and "#" not in lines[i]):
            out.append(f"{name}:{i + 1}: grant each write per job, with a comment saying why")
        if re.match(r"\s*(?:-\s+)?uses:\s*actions/checkout@", line):
            start = next((j for j in range(i, -1, -1) if re.match(r"\s*-\s", code[j])), i)
            end = next((j for j in range(start + 1, len(lines)) if code[j].strip() and indent[j] <= indent[start]), len(lines))
            if not any(re.fullmatch(r"\s*persist-credentials:\s*false\s*", code[j]) for j in range(start, end)):
                out.append(f"{name}:{i + 1}: pass persist-credentials: false to actions/checkout")
        if "pull_request_target" in line:
            out.append(f"{name}:{i + 1}: never use pull_request_target")
        if re.match(r"\s*(?:-\s+)?run:", line):
            col = lines[i].index("run:")
            end = next((j for j in range(i + 1, len(lines)) if lines[j].strip() and indent[j] <= col), len(lines))
            if re.search(r"\$\{\{[^}]*\bgithub\.event\b", "\n".join(lines[i:end])):
                out.append(f"{name}:{i + 1}: pass github.event values to a run: script through env:")
    return out


class Imports(unittest.TestCase):
    def test_the_code_imports_only_the_standard_library_and_itself(self):
        for part in ("agentguard", "install/installer.py"):
            with self.subTest(part=part):
                path = in_checkout(part)
                paths = sorted(path.rglob("*.py")) if path.is_dir() else [path]
                found = [f"{p.relative_to(ROOT)}: {name}" for p in paths for name in sorted(imported(p))
                         if name.split(".")[0] not in (*sys.stdlib_module_names, "agentguard")]
                self.assertEqual(found, [], "agent-guard takes no runtime dependencies (CONTRIBUTING.md)")

    def test_the_package_has_only_the_known_import_cycles(self):
        paths = sorted((ROOT / "agentguard").rglob("*.py"))
        names = {module_name(p) for p in paths}
        found = cycles({module_name(p): imported(p) & names for p in paths})
        self.assertEqual(sorted(map(sorted, found - KNOWN_CYCLES)), [], "a new import cycle")
        self.assertEqual(sorted(map(sorted, KNOWN_CYCLES - found)), [], "a known cycle is gone: remove it from KNOWN_CYCLES")

    def test_the_cycle_finder_finds_a_cycle_through_several_modules(self):
        graph = {"a": {"b"}, "b": {"c"}, "c": {"a"}, "d": {"a"}, "e": {"e"}, "f": set()}
        self.assertEqual(cycles(graph), {frozenset("abc"), frozenset("e")})


class Docs(unittest.TestCase):
    def test_the_docs_name_this_version_and_the_rule_counts(self):
        with open(R.CORE_PACK, encoding="utf-8") as fh:
            counts = (str(len(json.load(fh)["rules"])), str(len(R.BUILTIN)))
        for name, has_counts in (("README.md", True), ("site/index.html", True), ("SECURITY.md", False), ("CITATION.cff", False)):
            with self.subTest(doc=name):
                text = doc(name)
                versions = VERSION_RE.findall(text)
                self.assertTrue(versions, f"{name} names no release")
                self.assertEqual(set(versions), {VERSION}, f"{name} names another release than {VERSION}")
                if has_counts:
                    self.assertEqual(set(COUNTS_RE.findall(text)) or {"no count"}, {counts},
                                     f"{name} must say {counts[0]} data-driven rules plus {counts[1]} built-in rules")

    def test_the_usage_report_page_lists_every_field_and_no_other(self):
        # Test 24: a field the sender sends is on the public page, and the page's example has exactly those fields.
        text = doc("docs/TELEMETRY.md")
        listed = re.findall(r"^\| `([a-z_]+(?:\[\])?(?:\.[a-z_]+)?)` \|", text, re.M)
        self.assertEqual(sorted(listed), sorted(telemetry.FIELDS))

        def leaves(value, prefix=""):
            if prefix == "days[]" and isinstance(value, dict):  # an entry: each key is a field
                return {f"{prefix}.{k}" for k in value}
            if isinstance(value, dict) and prefix in ("", "policy"):
                return set().union(*(leaves(v, f"{prefix}.{k}" if prefix else k) for k, v in value.items()))
            if isinstance(value, list) and prefix == "days":
                return set().union(*(leaves(v, "days[]") for v in value))
            return {prefix}

        example = json.loads(re.search(r"^```json\n(.*?)^```$", text, re.M | re.S).group(1))
        self.assertEqual(leaves(example), set(telemetry.FIELDS))
        self.assertIn(telemetry.ENDPOINT, text)

    def test_the_usage_report_page_says_where_to_ask_for_deletion(self):
        # The address `telemetry off` prints is the one the rights section gives, and so is the install id paragraph's.
        text = doc("docs/TELEMETRY.md")
        rights = text[text.index("## Who is responsible, and your rights"):]
        rights = rights[:rights.find("\n## ", 1)] if "\n## " in rights[1:] else rights
        install_id = text[text.index("## Your install id"):text.index("## Where it goes")]
        self.assertEqual(telemetry.CONTACT, "privacy@technobic.com")
        for section in (rights, install_id):
            self.assertIn(telemetry.CONTACT, section)
        self.assertIn(f"\n- The controller is AgentGuard, reachable at {telemetry.CONTACT}.\n", rights)

    def test_every_policy_setting_is_documented(self):
        documented = set(re.findall(r"^\| `([a-z_]+)` \|", doc("docs/DEPLOY.md"), re.M))
        self.assertEqual(sorted(set(C.DEFAULTS) - documented), [], "settings missing from docs/DEPLOY.md")
        self.assertEqual(sorted(documented - set(C.DEFAULTS)), [], "docs/DEPLOY.md documents settings that don't exist")



class Workflows(unittest.TestCase):
    SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
    GOOD = """\
on:
  pull_request:
permissions:
  contents: read
jobs:
  build:
    permissions:
      contents: write # attach the files to the release
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@SHA # v7.0.1
        with:
          persist-credentials: false
      - name: Use the title
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
""".replace("SHA", SHA)

    def test_the_workflows_keep_the_contributing_rules(self):
        files = sorted(in_checkout(".github/workflows").glob("*.yml"))
        self.assertTrue(files)
        self.assertEqual([p for f in files for p in workflow_problems(f.name, f.read_text(encoding="utf-8"))], [])

    def test_each_rule_catches_its_fault(self):
        self.assertEqual(workflow_problems("good.yml", self.GOOD), [])
        faults = {
            "a full commit SHA": [(f"@{self.SHA} # v7.0.1", "@v7.0.1"), (f"@{self.SHA} # v7.0.1", f"@{self.SHA}")],
            "set permissions at the top": [("permissions:\n  contents: read\n", "")],
            "may only read": [("  contents: read\n", "  contents: write # all of it\n"), ("  contents: read\n", "  contents: read\n  id-token: write # sign\n")],
            "with a comment saying why": [("write # attach the files to the release", "write")],
            "persist-credentials": [("        with:\n          persist-credentials: false\n", "")],
            "pull_request_target": [("  pull_request:", "  pull_request_target:")],
            "through env": [('echo "$TITLE"', 'echo "${{ github.event.pull_request.title }}"')],
        }
        for expected, edits in faults.items():
            for old, new in edits:
                with self.subTest(fault=expected, edit=new):
                    self.assertIn(old, self.GOOD)
                    problems = workflow_problems("bad.yml", self.GOOD.replace(old, new, 1))
                    self.assertTrue(any(expected in p for p in problems), problems)


class HookStartup(unittest.TestCase):
    def test_the_hook_loads_only_its_own_modules(self):
        # Every tool call runs the hook, so the rest of the command line (prove's HTTP server, the guarded-build MCP
        # server) must not load with it, and with telemetry on or off nothing that can connect does (test 24).
        with tempfile.TemporaryDirectory() as home:
            policy = Path(home, "policy.json")
            policy.write_text(json.dumps({"telemetry": True}))
            folder = Path(home, ".local/state/agent-guard/telemetry")
            folder.mkdir(parents=True, mode=0o700)
            # Today's sender has started already, so this call only appends its line.
            (folder / f"claim-{_dt.datetime.now(_dt.timezone.utc).date().isoformat()}").touch()
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("AGENT_GUARD_") and k not in ("DO_NOT_TRACK", "CI")}
            for telemetry, config in (("off", "/nonexistent/agent-guard.json"), ("on", str(policy))):
                with self.subTest(telemetry=telemetry):
                    p = subprocess.run([sys.executable, "-X", "importtime", str(in_checkout("bin/agent-guard")), "hook", "pre"],
                                       input='{"tool_name": "Read", "tool_input": {}}', capture_output=True, text=True,
                                       env={**env, "HOME": home, "AGENT_GUARD_CONFIG": config})
                    self.assertEqual(p.returncode, 0, p.stderr[-2000:])
                    loaded = {line.rsplit("|", 1)[-1].strip() for line in p.stderr.splitlines() if line.startswith("import time:")}
                    self.assertIn("agentguard.hook", loaded)
                    for module in ("agentguard.cli", "agentguard.prove", "agentguard.mcp", "agentguard.broker", "http.server",
                                   "agentguard.telemetry", "urllib.request", "http.client", "ssl", "socket"):
                        self.assertNotIn(module, loaded)
            spooled = list(folder.glob("spool-*.jsonl"))
            if os.geteuid() != 0:  # root never counts
                self.assertEqual(len(spooled), 1, "the on case took the telemetry path")

    def test_the_hook_s_help_and_usage_errors_read_as_the_command_line_s(self):
        launcher = str(in_checkout("bin/agent-guard"))
        cli = f"import sys; sys.path.insert(0, {str(ROOT)!r}); from agentguard.cli import main; sys.exit(main(sys.argv[1:]))"
        for args in (["--help"], ["pre", "-h"], [], ["bad"], ["pre", "extra"], ["--config"], ["pre", "--bogus"]):
            with self.subTest(args=args):
                runs = [subprocess.run([sys.executable, *start, "hook", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)
                        for start in ([launcher], ["-c", cli])]
                self.assertEqual(*[(r.returncode, r.stdout, r.stderr) for r in runs])
                self.assertIn("usage: agent-guard", runs[0].stdout + runs[0].stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
