import tempfile
from pathlib import Path
import unittest

from indraloom.impact import impact


class ImpactTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, path, text=""):
        dest = self.root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")

    def test_transitive_relative_cycle(self):
        self.write("src/pkg/__init__.py")
        self.write("src/pkg/a.py", "import pkg.deep.b")
        self.write("src/pkg/deep/b.py", "from .. import a as x")
        self.write("cli.py", "from pkg.deep.b import f")
        self.write("tests/test_cli.py", "import cli as app")
        self.write("other.py", "raise RuntimeError()")
        result = impact(self.root, ["src/pkg/a.py"])
        self.assertFalse(result["uncertain"])
        self.assertEqual(
            result["affected"],
            [
                "cli.py",
                "src/pkg/a.py",
                "src/pkg/deep/b.py",
                "tests/test_cli.py",
            ],
        )
        self.assertEqual(result["reasons"]["cli.py"], ["imports src/pkg/deep/b.py"])

    def test_package_prefix_and_exclusions(self):
        self.write("pkg/__init__.py")
        self.write("pkg/mod.py")
        self.write("consumer.py", "import pkg.mod")
        for directory in ["vendor", ".hidden", "__pycache__"]:
            self.write(f"{directory}/consumer.py", "import pkg")
        (self.root / "link.py").symlink_to(self.root / "consumer.py")
        (self.root / "loop").symlink_to(self.root, target_is_directory=True)
        result = impact(self.root, ["pkg/__init__.py"])
        self.assertEqual(result["affected"], ["consumer.py", "pkg/__init__.py"])
        self.assertFalse(result["uncertain"])
        for path in ["link.py", "../escape.py", "missing.py", "vendor/consumer.py", "data.json"]:
            result = impact(self.root, [path])
            self.assertTrue(result["uncertain"])
            self.assertIn(path, result["affected"])

    def test_incomplete_graph(self):
        self.write("base.py")
        for source in ["def :", "from .. import y", "__import__(x)", "from pkg import *"]:
            self.write("consumer.py", source)
            self.assertTrue(impact(self.root, ["base.py"])["uncertain"])
        self.write("consumer.py", "import base")
        self.write("src/base.py")
        result = impact(self.root, ["src/base.py"])
        self.assertTrue(result["uncertain"])
        self.assertIn("consumer.py", result["affected"])

    def test_js_ts_relative_imports_and_dynamic_warning(self):
        self.write("src/math.ts", "export const add = (a: number, b: number) => a + b;\n")
        self.write("src/index.ts", "export * from './math';\n")
        self.write("src/app.tsx", "import { add } from './index';\n")
        result = impact(self.root, ["src/math.ts"])
        self.assertFalse(result["uncertain"])
        self.assertEqual(result["affected"], ["src/app.tsx", "src/index.ts", "src/math.ts"])
        self.write("src/lazy.ts", "const m = import('./math');\n")
        warn_res = impact(self.root, ["src/math.ts"])
        self.assertTrue(warn_res["uncertain"])
