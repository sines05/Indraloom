"""Strict producer -> serialize -> consumer -> replay contract tests (W0.2)."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from indraloom.contracts import (
    EXECUTION_RECEIPT_SCHEMA,
    REVIEW_POLICY_SCHEMA,
    RULE_PROVENANCE_SCHEMA,
    WORK_ITEM_SCHEMA,
    build_execution_receipt,
    build_rule_provenance_table,
    build_work_item,
    canon_digest,
    load_packaged_schema,
    normalize_review_policy,
    validate_contract,
    validate_execution_receipt,
)


class SharedContractsTests(unittest.TestCase):
    def test_packaged_schemas_match_repo_schemas_byte_for_byte(self) -> None:
        repo_dir = Path(__file__).resolve().parents[1] / "schemas" / "sdlc"
        pkg_dir = Path(__file__).resolve().parents[1] / "src" / "indraloom" / "assets" / "schemas" / "sdlc"
        repo_files = sorted(p.name for p in repo_dir.glob("*.schema.json"))
        self.assertGreaterEqual(len(repo_files), 12)
        for name in repo_files:
            self.assertEqual((repo_dir / name).read_bytes(), (pkg_dir / name).read_bytes(), name)

    def test_review_policy_single_definition_and_conflict_rejection(self) -> None:
        # Legacy 'independent' maps cleanly when 'independent_required' absent
        norm = normalize_review_policy({"independent": True, "reasons": ["high risk"]})
        self.assertEqual(norm["schema"], REVIEW_POLICY_SCHEMA)
        self.assertTrue(norm["independent_required"])
        self.assertEqual(norm["min_reviewers"], 1)
        validate_contract(REVIEW_POLICY_SCHEMA, norm)

        # Round-trip replay through JSON preserves validity
        replayed = normalize_review_policy(json.loads(json.dumps(norm)))
        self.assertEqual(replayed, norm)

        # Conflicting legacy & current aliases MUST raise fail-closed
        with self.assertRaises(ValueError):
            normalize_review_policy({"independent": True, "independent_required": False})

        # Unknown key, wrong type, unknown schema version fail-closed
        with self.assertRaises(ValueError):
            normalize_review_policy({"unexpected": 1})
        with self.assertRaises(ValueError):
            normalize_review_policy({"min_reviewers": "1"})  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            normalize_review_policy({"schema": "indraloom.review_policy/v99"})

    def test_execution_receipt_work_item_and_rule_provenance_roundtrip(self) -> None:
        er = build_execution_receipt(
            execution_id="exec-1",
            task_id="task-1",
            check_id="unit",
            kind="command",
            plan_digest="a" * 64,
            effective_interpreter="/usr/bin/python3",
            runtime_versions={"python": "3.12.3", "sqlite": "3.45.1"},
            lockfile_digest="b" * 64,
            checker="unittest",
            observed_scope="full",
            observed_budget=None,
            sanitized_command=["python", "-m", "unittest"],
            result="pass",
            witness={"exit_code": 0},
            executed_at="2026-12-14T12:00:00Z",
            log_digests={"stdout_sha256": "c" * 64},
        )
        replayed_er = json.loads(json.dumps(er))
        validate_execution_receipt(replayed_er)

        # Mutate payload -> digest verification must reject
        bad_er = {**replayed_er, "result": "fail"}
        with self.assertRaises(ValueError):
            validate_execution_receipt(bad_er)

        # Missing mandatory field -> rejected
        missing_er = dict(replayed_er)
        del missing_er["effective_interpreter"]
        with self.assertRaises(ValueError):
            validate_contract(EXECUTION_RECEIPT_SCHEMA, missing_er)

        wi = build_work_item(
            work_item_id="wi-1",
            task_id="task-1",
            attempt=1,
            reason_code="environment_setup_error",
            failure_fingerprint=canon_digest("fp", {"c": "unit"}),
            source="unit",
            blocker="pytest missing from interpreter",
            stage="lifecycle:verify",
            required_authority="agent",
            next_action="Run uv run --extra dev python -m pytest",
            command="uv run --extra dev python -m pytest",
            exit_criteria=["pytest exit 0"],
            budget={"fingerprint_attempts": 1, "fingerprint_max": 3},
            unlocks_count=3,
            priority=1,
        )
        validate_contract(WORK_ITEM_SCHEMA, json.loads(json.dumps(wi)))

        rp = build_rule_provenance_table(
            task_id="task-1",
            recorded_at="2026-12-14T12:00:00Z",
            rules=[
                {
                    "rule": "daily reset timezone",
                    "source": "docs/spec.md",
                    "authority": "user",
                    "status": "unknown",
                    "high_impact": True,
                }
            ],
        )
        validate_contract(RULE_PROVENANCE_SCHEMA, json.loads(json.dumps(rp)))
        # Duplicate rule fails
        with self.assertRaises(ValueError):
            build_rule_provenance_table(
                task_id="task-1",
                recorded_at="2026-12-14T12:00:00Z",
                rules=[
                    {
                        "rule": "dup",
                        "source": "a",
                        "authority": "user",
                        "status": "confirmed",
                        "high_impact": True,
                    },
                    {
                        "rule": "dup",
                        "source": "b",
                        "authority": "user",
                        "status": "confirmed",
                        "high_impact": True,
                    },
                ],
            )
        # Packaged schema lookup for unknown version fails
        with self.assertRaises(ValueError):
            load_packaged_schema("indraloom.unknown/v99")


if __name__ == "__main__":
    unittest.main()
