"""Tests for X03 full SDLC Job Tracking Screen pilot (Playwright browser/journey, API, perf, privacy, rollback)."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from indraloom.assurance.trace import redact_text
from indraloom.design import (
    design,
    drill_schema_migration_rollback,
    evaluate_perf_profile,
    validate_api_contract,
)
from indraloom.journey import journey

ROOT = Path(__file__).resolve().parents[1]


class JobTrackerSdlcTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name).resolve()

    def test_live_playwright_browser_tokens_keyboard_journey_and_visual_mutant(self):
        for sub in ("browser_clean", "journey_clean", "browser_mutant"):
            (self.out / sub).mkdir(parents=True, exist_ok=True)
        # 1. Clean Job Tracking Screen passes responsive & token audit at 375 and 1280
        res_clean = design(
            {
                "kind": "browser",
                "path": "examples/assurance/design/job_tracker.html",
                "widths": [375, 1280],
                "tokens": "examples/assurance/design/tokens.json",
            },
            ROOT,
            self.out / "browser_clean",
        )
        self.assertEqual(res_clean["status"], "pass", res_clean)

        # 2. Live Playwright offline + reduced-motion keyboard journey (Tab focus, accessible name, hidden resubmit)
        steps = [
            {"action": "press", "key": "Tab"},
            {"action": "expect_focus", "selector": "#job-search"},
            {"action": "expect_accessible_name", "selector": "#job-search", "value": "Find job"},
            {"action": "fill", "selector": "#job-search", "value": "job-unknown"},
            {"action": "click", "selector": "#lookup-btn"},
            {"action": "expect_text", "selector": "#job-status", "value": "unknown"},
            {"action": "expect_hidden", "selector": "#resubmit-btn"},
            {"action": "expect_text", "selector": "#request-count", "value": "0"},
            {"action": "expect_no_overflow"},
        ]
        res_journey = journey(
            {
                "id": "job-tracker-keyboard",
                "kind": "journey",
                "path": "examples/assurance/design/job_tracker.html",
                "widths": [375, 1280],
                "steps": steps,
                "audit": True,
            },
            ROOT,
            self.out / "journey_clean",
        )
        self.assertEqual(res_journey["status"], "pass", res_journey)

        # 3. Deliberate visual mutant caught by Playwright browser audit
        res_mutant = design(
            {
                "kind": "browser",
                "path": "examples/assurance/design/job_tracker_bad_visual.html",
                "widths": [375],
                "tokens": "examples/assurance/design/tokens.json",
            },
            ROOT,
            self.out / "browser_mutant",
        )
        self.assertEqual(res_mutant["status"], "fail", res_mutant)
        issues = "\n".join(res_mutant["details"]["views"][0]["issues"])
        self.assertIn("Horizontal overflow", issues)
        self.assertIn("Interactive overlap", issues)

    def test_api_contract_privacy_perf_and_migration_rollback_drills(self):
        contract = json.loads(
            (ROOT / "examples/assurance/design/openapi_contract.json").read_text(encoding="utf-8")
        )
        good_payload = {
            "items": [{"id": "j1", "status": "completed", "receipt": "rcpt-1"}],
            "next_cursor": None,
        }
        self.assertEqual(validate_api_contract(contract, 200, good_payload)["status"], "pass")

        # Dropped receipt field -> fail
        self.assertEqual(
            validate_api_contract(contract, 200, {"items": [{"id": "j1", "status": "completed"}]})["reason"],
            "missing_required_field",
        )
        # HTTP 200 with invalid status -> fail
        self.assertEqual(
            validate_api_contract(
                contract, 200, {"items": [{"id": "j1", "status": "bogus", "receipt": None}]}
            )["reason"],
            "invalid_job_status",
        )
        # Duplicate job id -> fail
        self.assertEqual(
            validate_api_contract(
                contract,
                200,
                {
                    "items": [
                        {"id": "j1", "status": "completed", "receipt": "r1"},
                        {"id": "j1", "status": "pending", "receipt": None},
                    ]
                },
            )["reason"],
            "duplicate_item_id",
        )
        # Secret field leaked -> fail
        self.assertEqual(
            validate_api_contract(
                contract,
                200,
                {"items": [{"id": "j1", "status": "completed", "receipt": "r1", "api_key": "SENTINEL_123"}]},
            )["reason"],
            "forbidden_secret_field",
        )

        # Privacy redaction check
        redacted = redact_text("secret SENTINEL_SECRET_XYZ leaked", sentinels=["SENTINEL_SECRET_XYZ"])
        self.assertNotIn("SENTINEL_SECRET_XYZ", redacted)

        # Perf profile: clean passes, regression fails, noisy returns inconclusive
        brief = json.loads((ROOT / "examples/assurance/design/brief.json").read_text(encoding="utf-8"))
        budget = brief["slo"]["p95_budget_ms"]
        self.assertEqual(brief["human_ux_approval"], "required_outside_runtime")

        # Real timed workload for perf_ok plus deterministic slow/noisy controls
        measured_ms = []
        for idx in range(7):
            t0 = time.process_time()
            for j in range(400):
                payload = {"items": [{"id": f"j{idx}_{j}", "status": "completed", "receipt": f"r{j}"}]}
                res = validate_api_contract(contract, 200, payload)
                self.assertEqual(res["status"], "pass")
            measured_ms.append((time.process_time() - t0) * 1000.0)
        perf_ok = evaluate_perf_profile(measured_ms, warmup_discarded=2, p95_budget_ms=budget)
        self.assertEqual(perf_ok["status"], "pass", perf_ok)

        perf_slow = evaluate_perf_profile([80.0, 85.0, 82.0, 90.0], warmup_discarded=2, p95_budget_ms=budget)
        self.assertEqual(perf_slow["status"], "fail", perf_slow)

        perf_noisy = evaluate_perf_profile([5.0, 5.0, 120.0, 6.0], warmup_discarded=2, p95_budget_ms=budget)
        self.assertEqual(perf_noisy["status"], "inconclusive", perf_noisy)

        # Migration & rollback drill on fake SQLite DB
        seed_rows = [
            {"id": "job-1", "status": "completed", "receipt": "rcpt-1"},
            {"id": "job-2", "status": "unknown", "receipt": None},
        ]
        effects = {"count": 0}
        drill_ok = drill_schema_migration_rollback(
            self.out / "mig_ok.db",
            seed_rows=seed_rows,
            upgrade_sql="ALTER TABLE jobs ADD COLUMN note TEXT DEFAULT '';",
            downgrade_sql="ALTER TABLE jobs DROP COLUMN note;",
            effect_counter_fn=lambda: effects["count"],
        )
        self.assertEqual(drill_ok["status"], "pass", drill_ok)
        self.assertFalse(drill_ok["deployed"])

        # Negative control: incomplete downgrade leaves schema drift
        drill_bad = drill_schema_migration_rollback(
            self.out / "mig_bad.db",
            seed_rows=seed_rows,
            upgrade_sql="ALTER TABLE jobs ADD COLUMN note TEXT DEFAULT '';",
            downgrade_sql="SELECT 1;",
        )
        self.assertEqual(drill_bad["status"], "fail", drill_bad)


if __name__ == "__main__":
    unittest.main()
