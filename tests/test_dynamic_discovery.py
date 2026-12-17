import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from indraloom import discovery
from indraloom.discovery import describe, discover


PROPOSAL = {
    "id": "O-BOUND",
    "invariant_id": "INV-BOUND",
    "claim": "The queue is bounded",
    "check": "bound-proof",
}
RESPONSE = {"schema": discovery.RESPONSE_SCHEMA, "proposals": [PROPOSAL]}


class DynamicDiscoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.root = Path(tmp) / "project"
        self.tool = self.root / "tools"
        self.tool.mkdir(parents=True)
        self.input = self.root / "app.py"
        self.input.write_text("LIMIT = 6\n")
        self.manifest = "tools/manifest.json"
        self.raw = {
            "schema": discovery.MANIFEST_SCHEMA,
            "id": "bounds",
            "argv": ["python", "analyzer.py"],
            "inputs": ["app.py"],
        }
        (self.root / self.manifest).write_text(json.dumps(self.raw))
        self.analyzer = self.tool / "analyzer.py"
        self.analyzer.write_text(f"print({json.dumps(RESPONSE)!r})\n")
        path = str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]
        self.enterContext(patch.dict(os.environ, PATH=path))

    def test_discovery_uses_clean_env_and_snapshot_root(self):
        self.enterContext(
            patch.dict(os.environ, DISCOVERY_HOST_TOKEN="not inherited", PYTHONPATH="/not-inherited")
        )
        self.analyzer.write_text(
            "import os, sys, json\n"
            "from pathlib import Path\n"
            f"assert os.environ['PATH'] == {os.environ['PATH']!r}\n"
            "assert 'DISCOVERY_HOST_TOKEN' not in os.environ\n"
            "assert 'PYTHONPATH' not in os.environ\n"
            "assert Path(os.environ['HOME']).is_dir()\n"
            f"assert Path(os.environ['HOME']) != Path({str(Path.home())!r})\n"
            "assert json.load(sys.stdin) == "
            "{'schema':'indraloom.discovery_request/v1', 'id':'bounds', 'inputs':['app.py']}\n"
            "assert Path('app.py').read_text() == 'LIMIT = 6\\n'\n"
            "assert Path(__file__).parent == Path.cwd() / 'tools'\n"
            "Path('app.py').write_text('changed only the snapshot')\n"
            f"print({json.dumps(RESPONSE)!r})\n"
        )
        record = describe(self.root, self.manifest)
        self.assertEqual(record["script"], "tools/analyzer.py")
        self.assertEqual(self.input.read_text(), "LIMIT = 6\n")
        self.assertEqual(
            discover(
                self.root, self.manifest, record["digest"], expected_input_digest=record["input_digest"]
            ),
            RESPONSE,
        )
        self.assertEqual(self.input.read_text(), "LIMIT = 6\n")

    def test_registration_pin_and_input_pin_are_independent(self):
        before = describe(self.root, self.manifest)
        self.input.write_text("LIMIT = 9\n")
        changed = describe(self.root, self.manifest)
        self.assertEqual(before["digest"], changed["digest"])
        self.assertNotEqual(before["input_digest"], changed["input_digest"])
        with self.assertRaisesRegex(ValueError, "inputs changed"):
            discover(self.root, self.manifest, before["digest"], expected_input_digest=before["input_digest"])
        self.assertEqual(
            discover(
                self.root, self.manifest, before["digest"], expected_input_digest=changed["input_digest"]
            ),
            RESPONSE,
        )
        self.analyzer.write_text(self.analyzer.read_text() + "# changed\n")
        with self.assertRaisesRegex(ValueError, "manifest or analyzer changed"):
            discover(self.root, self.manifest, changed["digest"])
        changed = describe(self.root, self.manifest)
        path = self.root / self.manifest
        path.write_text(path.read_text() + "\n")
        with self.assertRaisesRegex(ValueError, "manifest or analyzer changed"):
            discover(self.root, self.manifest, changed["digest"])

    def test_invalid_manifest(self):
        for change in (
            {"unknown": True},
            {"id": "a/b"},
            {"argv": ["python", "-c", "print(1)"]},
            {"argv": ["python", "../app.py"]},
            {"argv": ["python", "/tmp/app.py"]},
            {"inputs": ["app.py", "app.py"]},
            {"inputs": ["../app.py"]},
            {"inputs": ["tools"]},
        ):
            with self.subTest(change=change):
                (self.root / self.manifest).write_text(json.dumps({**self.raw, **change}))
                with self.assertRaises(ValueError):
                    describe(self.root, self.manifest)

    @unittest.skipIf(os.name != "posix", "requires unprivileged symlink creation")
    def test_symlinked_manifest_directory_is_rejected(self):
        (self.root / "linked").symlink_to(self.tool, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlinks are not allowed"):
            describe(self.root, "linked/manifest.json")

    def test_invalid_response(self):
        for stdout in (
            "not JSON",
            '{"schema": "indraloom.discovery/v1", "proposals": [], "proposals": []}',
            json.dumps({**RESPONSE, "pass": True}),
            json.dumps({**RESPONSE, "proposals": [{**PROPOSAL, "status": "pass"}]}),
            json.dumps({**RESPONSE, "proposals": [PROPOSAL, PROPOSAL]}),
        ):
            with self.subTest(stdout=stdout):
                self.analyzer.write_text(f"print({stdout!r})\n")
                with self.assertRaises(ValueError):
                    discover(self.root, self.manifest, describe(self.root, self.manifest)["digest"])

    def test_invalid_utf8_and_nonzero_exit_even_with_a_valid_proposal(self):
        output = json.dumps(RESPONSE).encode().replace(b"bounded", b"\xff")
        self.analyzer.write_text(f"import sys; sys.stdout.buffer.write({output!r})")
        with self.assertRaisesRegex(ValueError, "valid UTF-8"):
            discover(self.root, self.manifest, describe(self.root, self.manifest)["digest"])
        self.analyzer.write_text(f"print({json.dumps(RESPONSE)!r}); raise SystemExit(2)")
        with self.assertRaisesRegex(ValueError, "nonzero"):
            discover(self.root, self.manifest, describe(self.root, self.manifest)["digest"])

    def test_timeout_and_truncation(self):
        self.analyzer.write_text("import time; time.sleep(10)\n")
        with patch.object(discovery, "_TIMEOUT_SECONDS", 0.1):
            with self.assertRaisesRegex(ValueError, "timed out"):
                discover(self.root, self.manifest, describe(self.root, self.manifest)["digest"])
        self.analyzer.write_text(f"print(' ' * {discovery.LOG_LIMIT}); print({json.dumps(RESPONSE)!r})\n")
        with self.assertRaisesRegex(ValueError, "output exceeded"):
            discover(self.root, self.manifest, describe(self.root, self.manifest)["digest"])

    @unittest.skipIf(os.name != "posix", "requires a POSIX shebang")
    def test_executable_is_pinned_and_resolved_relative_to_manifest(self):
        runner = self.tool / "run-analyzer"
        runner.write_text(f"#!/bin/sh\n[ -f app.py ] || exit 1\nprintf '%s\\n' '{json.dumps(RESPONSE)}'\n")
        runner.chmod(0o755)
        (self.root / self.manifest).write_text(json.dumps({**self.raw, "argv": ["./run-analyzer"]}))
        cap = describe(self.root, self.manifest)
        self.assertEqual(cap["argv"], ["run-analyzer"])
        self.assertEqual(discover(self.root, self.manifest, cap["digest"]), RESPONSE)
