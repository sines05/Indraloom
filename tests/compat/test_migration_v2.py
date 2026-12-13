"""E03 & R01 tests: v1 -> v2 observe -> enforce -> rollback drill, SBOM/licenses, context cost, and consumer slices."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from indraloom.assurance.trace import TraceRecorder
from indraloom.catalog import catalog
from indraloom.core import require_pass, run
from indraloom.handoff import assurance_packet

ROOT = Path(__file__).resolve().parents[2]


class MigrationAndReleaseReadinessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_v1_to_v2_observe_enforce_and_rollback_drill(self):
        proj = self.work / "proj"
        proj.mkdir()
        (proj / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        v1_toml = (
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f'argv = ["{sys.executable}", "-c", "import app"]\n'
        )
        (proj / "indraloom.toml").write_text(v1_toml, encoding="utf-8")
        snapshot_v1 = proj / "indraloom.toml.v1.bak"
        snapshot_v1.write_text(v1_toml, encoding="utf-8")

        # 1. Baseline v1 passes and remains auditable
        r_v1 = run(proj)
        self.assertEqual(r_v1["decision"]["status"], "pass", r_v1)
        require_pass(proj, f".indraloom/runs/{r_v1['run']}/report.json")

        # 2. Opt-in v2 manifest with unmet critical obligation
        (proj / "requirements.json").write_text('{"requirements": [{"id": "REQ-1"}]}\n', encoding="utf-8")
        (proj / "assurance").mkdir()
        manifest = {
            "schema": "indraloom.assurance.manifest/v2",
            "requirements_file": "requirements.json",
            "requirements": ["REQ-1"],
            "invariants": ["INV-1"],
            "obligations": [
                {
                    "id": "OBL-1",
                    "requirement_id": "REQ-1",
                    "invariant_id": "INV-1",
                    "method": "command",
                    "scope": "full",
                    "checks": ["unit"],
                    "witnesses": [],
                    "negative_controls": [],
                    "min_count": 5,
                    "critical": True,
                }
            ],
        }
        (proj / "assurance/manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        # v2 observe mode reports unmet obligation without breaking pass verdict
        v2_observe = v1_toml.replace(
            "version = 1", 'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "observe"'
        )
        (proj / "indraloom.toml").write_text(v2_observe, encoding="utf-8")
        r_obs = run(proj)
        self.assertEqual(r_obs["decision"]["status"], "pass", r_obs)
        self.assertIn("assurance", r_obs["decision"])
        self.assertTrue(r_obs["decision"]["assurance"]["unmet_messages"])

        # v2 enforce mode blocks pass verdict when obligation is unmet!
        v2_enforce = v2_observe.replace('mode = "observe"', 'mode = "enforce"')
        (proj / "indraloom.toml").write_text(v2_enforce, encoding="utf-8")
        r_enf_fail = run(proj)
        self.assertNotEqual(r_enf_fail["decision"]["status"], "pass", r_enf_fail)

        # Satisfy obligation -> v2 enforce passes
        manifest["obligations"][0]["min_count"] = 1
        (proj / "assurance/manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        r_enf_ok = run(proj)
        self.assertEqual(r_enf_ok["decision"]["status"], "pass", r_enf_ok)

        # Rollback to immutable v1 snapshot -> clean pass restored!
        (proj / "indraloom.toml").write_text(snapshot_v1.read_text(encoding="utf-8"), encoding="utf-8")
        r_back = run(proj)
        self.assertEqual(r_back["decision"]["status"], "pass", r_back)
        self.assertNotIn("assurance", r_back["decision"])

    def test_consumer_vertical_slices_recovery_and_ports_replay_cleanly(self):
        bud_copy = self.work / "budget"
        shutil.copytree(ROOT / "examples/assurance/budget", bud_copy)
        bud_res = run(bud_copy)
        self.assertEqual(bud_res["decision"]["status"], "pass", bud_res)
        self.assertEqual(bud_res["decision"]["assurance"]["failed_obligations"], [])

        rec_copy = self.work / "recovery"
        shutil.copytree(ROOT / "examples/assurance/recovery", rec_copy)
        rec_res = run(rec_copy)
        self.assertEqual(rec_res["decision"]["status"], "pass", rec_res)
        self.assertEqual(rec_res["decision"]["assurance"]["failed_obligations"], [])

        ports_copy = self.work / "ports"
        shutil.copytree(ROOT / "examples/assurance/ports", ports_copy)
        ports_res = run(ports_copy)
        self.assertEqual(ports_res["decision"]["status"], "pass", ports_res)

    def test_sbom_zero_core_deps_licenses_and_context_trace_cost_bounds(self):
        pyproj = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproj["project"]["dependencies"], [])

        for rel in (
            "LICENSE",
            "THIRD_PARTY.md",
            "CONTRIBUTING.md",
            "src/indraloom/vendor/gstack/LICENSE",
            "src/indraloom/vendor/vstack/LICENSE",
            "src/indraloom/vendor/vstack/NOTICE",
        ):
            p = ROOT / rel
            self.assertTrue(p.is_file() and p.stat().st_size > 0, f"Missing/empty {rel}")

        # Context efficiency: assurance packet is strictly smaller than full 37-guide catalog dump
        all_guides_bytes = len(json.dumps(catalog(ROOT), sort_keys=True).encode("utf-8"))
        rec_copy = self.work / "rec_cost"
        shutil.copytree(ROOT / "examples/assurance/recovery", rec_copy)
        pkt = assurance_packet(
            rec_copy,
            task="Refactor Simulation Recovery without extra POST",
            budget=16000,
            level="assisted",
        )
        pkt_bytes = len(json.dumps(pkt, sort_keys=True).encode("utf-8"))
        self.assertLess(pkt_bytes, all_guides_bytes)
        self.assertLess(len(pkt["guides_loaded"]), len(catalog(ROOT)))

        # Trace storage overhead: bounded compact JSONL lines (< 600 bytes/event)
        tr = TraceRecorder("cost-probe")
        for i in range(5):
            tr.record(
                "DbWrite", actor="worker", action_id=f"a{i}", attributes={"table": "jobs", "rowcount": 1}
            )
        tr_path = self.work / "trace.jsonl"
        tr.save_jsonl(tr_path)
        bytes_per_event = tr_path.stat().st_size / 5
        self.assertLess(bytes_per_event, 600)


if __name__ == "__main__":
    unittest.main()
