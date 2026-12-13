"""Intent source loading and candidate invariant discovery with provenance and contradiction handling."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import subprocess

from .analyze import AnalysisLimits, analyze_project
from .records import SCHEMA_VERSION, loads_strict, normalize_rel_path, record_digest


def _sha256_file(root: Path, rel_path: str) -> tuple[Path, str]:
    rel = normalize_rel_path(rel_path)
    root_res = root.resolve(strict=True)
    target = (root_res / rel).resolve(strict=True)
    if (root_res / rel).is_symlink() or not target.is_relative_to(root_res) or not target.is_file():
        raise ValueError(f"Unsafe or missing intent file: {rel}")
    return target, hashlib.sha256(target.read_bytes()).hexdigest()


def load_intent_sources(
    root: Path,
    *,
    requirements_path: Path | None = None,
    api_snapshot: Path | None = None,
    incidents: list[Path] | None = None,
    examples_path: Path | None = None,
    git_commits: list[str] | None = None,
) -> dict:
    """Load requirements, API snapshots, incidents, examples, and local git diffs with provenance."""
    root_res = root.resolve(strict=True)
    requirements: list[dict] = []
    api_items: list[dict] = []
    incident_items: list[dict] = []
    example_items: list[dict] = []
    git_diffs: list[dict] = []

    if requirements_path is not None:
        rel = (
            requirements_path.relative_to(root_res).as_posix()
            if requirements_path.is_absolute()
            else requirements_path.as_posix()
        )
        fpath, fsha = _sha256_file(root_res, rel)
        raw = loads_strict(fpath.read_bytes())
        rows = raw.get("requirements", []) if isinstance(raw, dict) else raw
        if not isinstance(rows, list):
            raise ValueError("Expected list of requirement objects")
        for r in rows:
            if not isinstance(r, dict) or not r.get("id") or not r.get("text"):
                raise ValueError(f"Invalid requirement entry: {r!r}")
            requirements.append(
                {
                    **r,
                    "origin": r.get("origin", rel),
                    "origin_sha256": fsha,
                    "source_ref": {
                        "path": rel,
                        "blob_sha256": fsha,
                        "symbol": str(r["id"]),
                        "start_line": 1,
                        "end_line": 1,
                    },
                }
            )

    if api_snapshot is not None:
        rel = (
            api_snapshot.relative_to(root_res).as_posix()
            if api_snapshot.is_absolute()
            else api_snapshot.as_posix()
        )
        fpath, fsha = _sha256_file(root_res, rel)
        snap = loads_strict(fpath.read_bytes())
        api_items.append({"path": rel, "sha256": fsha, "snapshot": snap})

    for inc_path in incidents or []:
        rel = inc_path.relative_to(root_res).as_posix() if inc_path.is_absolute() else inc_path.as_posix()
        fpath, fsha = _sha256_file(root_res, rel)
        inc = loads_strict(fpath.read_bytes())
        incident_items.append({"path": rel, "sha256": fsha, "incident": inc})

    if examples_path is not None:
        rel = (
            examples_path.relative_to(root_res).as_posix()
            if examples_path.is_absolute()
            else examples_path.as_posix()
        )
        fpath, fsha = _sha256_file(root_res, rel)
        exs = loads_strict(fpath.read_bytes())
        example_items.append({"path": rel, "sha256": fsha, "examples": exs})

    for sha in git_commits or []:
        if not sha or sha.startswith("-"):
            raise ValueError(f"Invalid git commit ref: {sha!r}")
        proc = subprocess.run(
            ["git", "show", "--stat", "--unified=2", sha],
            cwd=root_res,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise ValueError(f"git show failed for {sha!r}: {proc.stderr.strip()}")
        git_diffs.append({"commit": sha, "diff": proc.stdout[:12_000]})

    return {
        "requirements": requirements,
        "api_snapshots": api_items,
        "incidents": incident_items,
        "examples": example_items,
        "git_diffs": git_diffs,
    }


def _norm_constraint(text: str) -> str:
    """Normalize whitespace while preserving case inside string literals."""
    parts = re.split(r"""('[^']*'|"[^"]*")""", text.strip())
    out: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(part)
        else:
            out.append(re.sub(r"\s+", " ", part).lower())
    return "".join(out).strip()


def _parse_numeric_bound(op: str, rhs: str) -> tuple[float | None, bool, float | None, bool] | None:
    try:
        val = float(rhs)
    except ValueError:
        return None
    if op == "==":
        return (val, True, val, True)
    if op == ">=":
        return (val, True, None, False)
    if op == ">":
        return (val, False, None, False)
    if op == "<=":
        return (None, False, val, True)
    if op == "<":
        return (None, False, val, False)
    return None


def _bounds_disjoint(
    b1: tuple[float | None, bool, float | None, bool],
    b2: tuple[float | None, bool, float | None, bool],
) -> bool:
    lo1, lo1_inc, hi1, hi1_inc = b1
    lo2, lo2_inc, hi2, hi2_inc = b2
    if lo1 is None:
        lo, lo_inc = lo2, lo2_inc
    elif lo2 is None or lo1 > lo2:
        lo, lo_inc = lo1, lo1_inc
    elif lo2 > lo1:
        lo, lo_inc = lo2, lo2_inc
    else:
        lo, lo_inc = lo1, (lo1_inc and lo2_inc)

    if hi1 is None:
        hi, hi_inc = hi2, hi2_inc
    elif hi2 is None or hi1 < hi2:
        hi, hi_inc = hi1, hi1_inc
    elif hi2 < hi1:
        hi, hi_inc = hi2, hi2_inc
    else:
        hi, hi_inc = hi1, (hi1_inc and hi2_inc)

    if lo is not None and hi is not None:
        return lo > hi or (lo == hi and not (lo_inc and hi_inc))
    return False


def _are_conflicting(c1: str, c2: str) -> bool:
    n1, n2 = _norm_constraint(c1), _norm_constraint(c2)
    if n1 == n2:
        return False
    m1 = re.match(r"^([a-zA-Z0-9_.\s+*-]+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$", n1)
    m2 = re.match(r"^([a-zA-Z0-9_.\s+*-]+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$", n2)
    if m1 and m2 and m1.group(1).strip() == m2.group(1).strip():
        op1, r1 = m1.group(2), m1.group(3).strip()
        op2, r2 = m2.group(2), m2.group(3).strip()
        if (op1, op2) == ("==", "!=") or (op1, op2) == ("!=", "=="):
            if r1 == r2:
                return True
        if op1 == "==" and op2 == "==" and r1 != r2:
            return True
        b1 = _parse_numeric_bound(op1, r1)
        b2 = _parse_numeric_bound(op2, r2)
        if b1 is not None and b2 is not None:
            return _bounds_disjoint(b1, b2)
        if r1 == r2 and {op1, op2} in (
            {"<=", "<"},
            {">=", ">"},
            {"<=", ">"},
            {"<", ">="},
            {"<", ">"},
            {"==", "<"},
            {"==", ">"},
            {"==", "!="},
        ):
            return True
        return False
    if ("never " in n1 and "always " in n2) or ("always " in n1 and "never " in n2):
        return True
    return False


def discover_invariants(
    root: Path,
    intent: dict,
    *,
    analysis: dict | None = None,
    files: list[str] | None = None,
    traces: list[dict] | None = None,
) -> dict:
    """Propose candidate invariants with provenance, deduplication, and contradiction preservation."""
    root_res = root.resolve()
    if analysis is None:
        analysis = analyze_project(root_res, files=files, limits=AnalysisLimits())

    facts = analysis.get("facts", [])
    req_records: list[dict] = []
    hypotheses: list[dict] = []
    invariants: list[dict] = []
    conflicts: list[dict] = []
    seen_by_key: dict[tuple[str, str], dict] = {}
    by_scope: dict[str, list[dict]] = {}

    def _add_candidate(
        *,
        inv_id: str,
        req_id: str | None,
        category: str,
        severity: str,
        scope: str,
        constraint: str,
        variables: list[str],
        transitions: list[str],
        harm: str,
        witness_ids: list[str],
        strategy: str,
        source_refs: list[dict],
        oracle_missing: bool,
        assumptions: list[str],
        unknowns: list[str],
        supporting_fact_exprs: list[str],
    ) -> None:
        norm = _norm_constraint(constraint)
        dedup_key = (scope, norm)
        if dedup_key in seen_by_key:
            existing = seen_by_key[dedup_key]
            existing["body"]["supporting_facts"] = sorted(
                set(existing["body"].get("supporting_facts", [])) | set(supporting_fact_exprs)
            )
            return

        links = []
        if req_id is not None:
            links.append(
                {"edge": "derived_from", "target_id": req_id, "target_revision": 1, "target_digest": None}
            )
        hyp_id = f"HYP-{inv_id}"
        hyp_rec = {
            "schema": SCHEMA_VERSION,
            "type": "hypothesis",
            "id": hyp_id,
            "revision": 1,
            "subject": f"{scope}:{inv_id}",
            "producer": {"name": "indraloom-discover", "version": "2.0.0"},
            "source_refs": source_refs,
            "body": {
                "claim": constraint,
                "supporting_facts": sorted(set(supporting_fact_exprs)),
                "contradicting_facts": [],
                "alternative": "Missing guard, fake/mocked transport, or ambiguous dynamic target",
                "unknowns": unknowns,
                "strategy_to_disprove": strategy,
                "oracle_missing": oracle_missing,
            },
            "links": list(links),
        }
        inv_rec = {
            "schema": SCHEMA_VERSION,
            "type": "invariant",
            "id": inv_id,
            "revision": 1,
            "subject": f"{scope}:{inv_id}",
            "producer": {"name": "indraloom-discover", "version": "2.0.0"},
            "source_refs": source_refs,
            "body": {
                "category": category,
                "severity": severity,
                "variables": variables,
                "transitions": transitions,
                "predicate_ref": constraint,
                "assumptions": assumptions,
                "scope": scope,
                "excludes": [],
                "harm": harm,
                "owner": "unassigned" if oracle_missing else "spec-owner",
                "state": "proposed",
                "witness_ids": witness_ids,
                "verification_strategy": strategy,
                "unknowns": unknowns,
                "supporting_facts": sorted(set(supporting_fact_exprs)),
                "oracle_missing": oracle_missing,
                "needs_review": bool(oracle_missing or unknowns),
            },
            "links": [
                {
                    "edge": "derived_from",
                    "target_id": hyp_id,
                    "target_revision": 1,
                    "target_digest": record_digest(hyp_rec),
                }
            ],
        }

        # Check contradictions against existing candidates in the same scope (preserve both!)
        for other in by_scope.get(scope, []):
            if _are_conflicting(constraint, other["body"]["predicate_ref"]):
                inv_rec["body"]["needs_review"] = True
                other["body"]["needs_review"] = True
                inv_rec["links"].append(
                    {
                        "edge": "contradicts",
                        "target_id": other["id"],
                        "target_revision": other["revision"],
                        "target_digest": None,
                    }
                )
                conflicts.append(
                    {
                        "scope": scope,
                        "left_id": other["id"],
                        "left_constraint": other["body"]["predicate_ref"],
                        "right_id": inv_rec["id"],
                        "right_constraint": constraint,
                    }
                )

        seen_by_key[dedup_key] = inv_rec
        by_scope.setdefault(scope, []).append(inv_rec)
        hypotheses.append(hyp_rec)
        invariants.append(inv_rec)

    # 1. Requirements -> Requirements records + traceable Invariant candidates
    for req in intent.get("requirements", []):
        rid = str(req["id"])
        srefs = [req["source_ref"]] if "source_ref" in req else []
        req_rec = {
            "schema": SCHEMA_VERSION,
            "type": "requirement",
            "id": rid,
            "revision": 1,
            "subject": str(req.get("scope", rid)),
            "producer": {"name": "indraloom-discover", "version": "2.0.0"},
            "source_refs": srefs,
            "body": {
                "text": str(req["text"]),
                "origin": str(req.get("origin", "requirements.json")),
                "owner": str(req.get("owner", "maintainers")),
                "acceptance_examples": req.get("acceptance_examples", []),
                "constraint": str(req.get("constraint", req["text"])),
                "authority": str(req.get("authority", "spec")),
            },
            "links": [],
        }
        req_records.append(req_rec)

        inv_id = str(req.get("invariant_id") or f"INV-{rid.removeprefix('REQ-')}")
        matching_facts = [
            f["expression"]
            for f in facts
            if str(req.get("scope", "")) in f.get("scope", "")
            or f.get("effect_hint") in ("network_write", "db_write", "retry_loop")
        ]
        unknowns = [
            u["expression"]
            for u in analysis.get("unresolved", [])
            if str(req.get("scope", "")) in u.get("location", {}).get("symbol", "")
        ]
        _add_candidate(
            inv_id=inv_id,
            req_id=rid,
            category=str(req.get("category", "safety")),
            severity=str(req.get("severity", "critical")),
            scope=str(req.get("scope", "default")),
            constraint=str(req.get("constraint", req["text"])),
            variables=list(req.get("variables", [])),
            transitions=list(req.get("transitions", [])),
            harm=str(req.get("harm", "Violates domain safety or correctness requirement")),
            witness_ids=list(req.get("witness_ids", ["positive-witness", "negative-control"])),
            strategy=str(
                req.get(
                    "method",
                    "fault+stateful" if "reconcile" in rid.lower() or "R" in rid else "property+alignment",
                )
            ),
            source_refs=srefs,
            oracle_missing=not bool(req.get("acceptance_examples") or req.get("constraint")),
            assumptions=list(req.get("assumptions", ["All relevant transition paths observed"])),
            unknowns=unknowns,
            supporting_fact_exprs=matching_facts[:10],
        )

    # 2. Incidents & git diffs -> candidate hypotheses/invariants
    for idx, inc in enumerate(intent.get("incidents", []), 1):
        body = inc["incident"]
        if isinstance(body, dict):
            scope = str(body.get("scope", "incident"))
            constraint = str(body.get("invariant", body.get("summary", f"Prevent incident {idx}")))
            _add_candidate(
                inv_id=str(body.get("id", f"INV-INC-{idx}")),
                req_id=None,
                category="reliability",
                severity="high",
                scope=scope,
                constraint=constraint,
                variables=list(body.get("variables", [])),
                transitions=list(body.get("transitions", [])),
                harm=str(body.get("impact", "Incident recurrence")),
                witness_ids=list(body.get("witness_ids", ["repro-trace"])),
                strategy="fault+regression",
                source_refs=[
                    {
                        "path": inc["path"],
                        "blob_sha256": inc["sha256"],
                        "symbol": "incident",
                        "start_line": 1,
                        "end_line": 1,
                    }
                ],
                oracle_missing=False,
                assumptions=["Incident reproduction conditions hold"],
                unknowns=[],
                supporting_fact_exprs=[str(body.get("summary", ""))],
            )

    # 3. Unbacked code-only static findings (flagged oracle_missing=True, needs_review=True)
    req_scopes = {r["body"].get("scope", "") for r in invariants}
    for idx, fact in enumerate(facts):
        hint = fact.get("effect_hint", "")
        if (
            hint in ("network_write", "db_write", "retry_loop", "dynamic_import")
            and fact["scope"] not in req_scopes
        ):
            loc = fact["location"]
            _add_candidate(
                inv_id=f"INV-CODE-{idx + 1}",
                req_id=None,
                category="safety",
                severity="medium",
                scope=fact["scope"],
                constraint=f"Unverified effect {hint} at {fact['expression'][:60]}",
                variables=[],
                transitions=[fact["scope"]],
                harm="Unreviewed side effect or unbounded retry discovered in code without requirement oracle",
                witness_ids=[hint],
                strategy="review+fault",
                source_refs=[
                    {
                        "path": loc["path"],
                        "blob_sha256": loc["blob_sha256"],
                        "symbol": loc["symbol"],
                        "start_line": loc["start_line"],
                        "end_line": loc["end_line"],
                    }
                ],
                oracle_missing=True,
                assumptions=["Inferred from source code alone; independent oracle required"],
                unknowns=[f"No independent requirement backing {fact['expression'][:60]}"],
                supporting_fact_exprs=[fact["expression"]],
            )

    # 4. Trace observations -> trace-backed candidates needing review
    for tidx, tr in enumerate(traces or [], 1):
        if isinstance(tr, dict) and tr.get("constraint"):
            _add_candidate(
                inv_id=str(tr.get("id", f"INV-TRACE-{tidx}")),
                req_id=None,
                category="behavior",
                severity="medium",
                scope=str(tr.get("scope", "trace")),
                constraint=str(tr["constraint"]),
                variables=list(tr.get("variables", [])),
                transitions=[],
                harm="Trace-observed behavior requires independent confirmation",
                witness_ids=["trace-witness"],
                strategy="property",
                source_refs=[],
                oracle_missing=True,
                assumptions=["Observed on trace sample only"],
                unknowns=["Learned from trace; may encode existing bug or narrow input slice"],
                supporting_fact_exprs=[str(tr.get("summary", tr["constraint"]))],
            )

    return {
        "requirements": req_records,
        "hypotheses": hypotheses,
        "invariants": invariants,
        "conflicts": conflicts,
        "review_required_ids": [inv["id"] for inv in invariants if inv["body"]["needs_review"]],
        "oracle_missing_ids": [inv["id"] for inv in invariants if inv["body"]["oracle_missing"]],
        "analysis_summary": {
            "files_analyzed": analysis.get("coverage", {}).get("files_analyzed", 0),
            "facts_count": len(facts),
            "unresolved_count": len(analysis.get("unresolved", [])),
        },
    }
