"""The repository's shape, checked: what the code may import, and facts the docs must keep in step with the code.

Everything here reads files with the standard library (ast and re), so it runs wherever the tests run."""
import ast
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentguard import VERSION
from agentguard import config as C
from agentguard import rules as R

# The import cycles in the package today, each named by its modules. rules.selftest imports claims and shell, which
# import rules. Moving selftest out of the rule engine ends this one; then remove it here.
KNOWN_CYCLES = {frozenset({"agentguard.claims", "agentguard.rules", "agentguard.shell"})}
# Where a doc names the release to install or cite: a tag, a pinned package, or a version field.
VERSION_RE = re.compile(r'(?:--branch v|\.git@v|ravenrepo-agent-guard==|^version: |"version": ")(\d+\.\d+\.\d+)', re.M)
COUNTS_RE = re.compile(r"(\d+) data-driven rules,? plus (\d+) built-in rules")


def doc(name):
    """A tracked file's text. An sdist leaves most docs out: skip there, fail anywhere else."""
    path = ROOT / name
    if not path.exists() and (ROOT / "PKG-INFO").exists():
        raise unittest.SkipTest(f"an sdist: it holds no {name}")
    return path.read_text(encoding="utf-8")


def module_name(path):
    parts = path.relative_to(ROOT).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def imported(path):
    """Every module one file imports, at its top or inside a function, as absolute names."""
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


class Imports(unittest.TestCase):
    def test_the_code_imports_only_the_standard_library_and_itself(self):
        paths = [*sorted((ROOT / "agentguard").rglob("*.py")), ROOT / "install" / "installer.py"]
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

    def test_every_policy_setting_is_documented(self):
        documented = set(re.findall(r"^\| `([a-z_]+)` \|", doc("docs/DEPLOY.md"), re.M))
        self.assertEqual(sorted(set(C.DEFAULTS) - documented), [], "settings missing from docs/DEPLOY.md")
        self.assertEqual(sorted(documented - set(C.DEFAULTS)), [], "docs/DEPLOY.md documents settings that don't exist")


if __name__ == "__main__":
    unittest.main(verbosity=2)
