"""Rules for the project as a whole, checked on every Python release CI tests with."""

import ast
from pathlib import Path
import re
import sys
import unittest


ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
# What runs on a host: the UI, the agent, the command, and the package they share.
RUNTIME = [ROOT / "app.py", ROOT / "agent.py", ROOT / "kvm-edge.py", *sorted((ROOT / "kvmedge").glob("*.py"))]
LOCAL = {"app", "kvmedge"}
IMPORT = re.compile(r"^import\s*\{([^}]*)\}\s*from\s*\"(\./[^\"]+)\";", re.MULTILINE)
EXPORT = re.compile(r"^export\s+(?:async\s+)?(?:function\*?|class|const|let|var)\s+([A-Za-z_$][\w$]*)", re.MULTILINE)


def imported_modules(path):
    tree = ast.parse(path.read_text(), str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            yield node.module.split(".")[0]


class StandardLibraryTests(unittest.TestCase):
    def test_hosts_need_nothing_but_python(self):
        """KVM Edge installs no Python packages: everything it imports comes with Python 3.10."""
        self.assertGreater(len(RUNTIME), 30)
        for path in RUNTIME:
            for module in imported_modules(path):
                with self.subTest(file=path.relative_to(ROOT).as_posix(), module=module):
                    self.assertTrue(module in sys.stdlib_module_names or module in LOCAL,
                                    f"{module} isn't part of Python's standard library")

    def test_the_only_vendored_code_is_novnc(self):
        vendored = sorted(path.name for path in (STATIC / "vendor").iterdir())
        self.assertEqual(vendored, ["novnc"])


class FrontendModuleTests(unittest.TestCase):
    def test_every_import_is_exported(self):
        modules = sorted(STATIC.glob("*.js"))
        exports = {path.name: set(EXPORT.findall(path.read_text())) for path in modules}
        checked = 0
        for path in modules:
            for names, target in IMPORT.findall(path.read_text()):
                target = target.removeprefix("./")
                with self.subTest(module=path.name, target=target):
                    self.assertIn(target, exports, f"{path.name} imports {target}, which isn't there")
                    for name in (part.strip() for part in names.split(",")):
                        if name:
                            self.assertIn(name.split(" as ")[0].strip(), exports[target],
                                          f"{path.name} imports {name} from {target}, which doesn't export it")
                            checked += 1
        self.assertGreater(checked, 100)

    def test_the_page_loads_only_its_own_files(self):
        page = (STATIC / "index.html").read_text()
        sources = re.findall(r'(?:src|href)="(/[^"]*)"', page)
        self.assertEqual(sorted(sources), ["/app.js", "/style.css"])
        self.assertNotRegex(page, r"(?:src|href)=\"(?:https?:)?//")


if __name__ == "__main__":
    unittest.main()
