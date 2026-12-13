"""Assurance manifest loading, digest pinning, and obligation evaluation for version = 2."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ..config import identifier, strings
from .records import loads_strict, normalize_rel_path

MANIFEST_SCHEMA = "indraloom.assurance.manifest/v2"


def _core_digest(obj: object) -> str:
    import json

    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _safe_file_bytes(root: Path, rel_path: str) -> bytes:
    rel = normalize_rel_path(rel_path)
    root_res = root.resolve(strict=True)
    target = root_res / rel
    if target.is_symlink():
        raise ValueError(f"Symlink prohibited in assurance path: {rel}")
    resolved = target.resolve(strict=True)
    if not resolved.is_relative_to(root_res) or not resolved.is_file():
        raise ValueError(f"Missing or escaping assurance file: {rel}")
    return resolved.read_bytes()


def load_assurance_manifest(root: Path, rel_path: str) -> dict:
    """Strictly load and digest-pin an assurance manifest and its referenced files."""
    rel = normalize_rel_path(rel_path)
    raw_bytes = _safe_file_bytes(root, rel)
    data = loads_strict(raw_bytes)
    if not isinstance(data, dict) or data.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"Expected assurance manifest schema={MANIFEST_SCHEMA!r}")

    req_ids = strings(data.get("requirements", []), "manifest.requirements", allow_empty=True)
    inv_ids = strings(data.get("invariants", []), "manifest.invariants", allow_empty=True)
    raw_obs = data.get("obligations")
    if not isinstance(raw_obs, list) or not raw_obs:
        raise ValueError("Expected nonempty manifest.obligations list")

    seen_obs: set[str] = set()
    obligations: list[dict] = []
    for ob in raw_obs:
        if not isinstance(ob, dict):
            raise ValueError("Each manifest obligation must be an object")
        oid = identifier(ob.get("id"))
        if oid in seen_obs:
            raise ValueError(f"Duplicate obligation ID: {oid}")
        seen_obs.add(oid)
        inv_id = identifier(ob.get("invariant_id"))
        checks = strings(ob.get("checks"), f"{oid}.checks")
        witnesses = strings(ob.get("witnesses", []), f"{oid}.witnesses", allow_empty=True)
        neg_controls = strings(ob.get("negative_controls", []), f"{oid}.negative_controls", allow_empty=True)
        min_count = ob.get("min_count", 1)
        if type(min_count) is not int or min_count < 1:
            raise ValueError(f"{oid}.min_count must be positive integer")
        critical = ob.get("critical", True)
        if type(critical) is not bool:
            raise ValueError(f"{oid}.critical must be boolean")
        obligations.append(
            {
                "id": oid,
                "invariant_id": inv_id,
                "requirement_id": ob.get("requirement_id"),
                "method": str(ob.get("method", "verify")),
                "scope": str(ob.get("scope", "full")),
                "checks": checks,
                "witnesses": witnesses,
                "negative_controls": neg_controls,
                "min_count": min_count,
                "critical": critical,
            }
        )

    referenced_files: dict[str, str] = {rel: hashlib.sha256(raw_bytes).hexdigest()}
    req_file = data.get("requirements_file")
    if req_file is not None:
        rbytes = _safe_file_bytes(root, str(req_file))
        referenced_files[normalize_rel_path(str(req_file))] = hashlib.sha256(rbytes).hexdigest()

    manifest_digest = _core_digest({"manifest": data, "referenced_files": referenced_files})
    return {
        "schema": MANIFEST_SCHEMA,
        "manifest_path": rel,
        "manifest_digest": manifest_digest,
        "requirements": req_ids,
        "invariants": inv_ids,
        "obligations": obligations,
        "referenced_files": referenced_files,
    }


def _observed_witnesses(evidence: dict) -> set[str]:
    details = evidence.get("details")
    if not isinstance(details, dict):
        return set()
    found: set[str] = set()
    raw_list = details.get("witnesses")
    if isinstance(raw_list, list):
        found.update(str(item) for item in raw_list if isinstance(item, str))
    return found


def evaluate_obligations(
    assurance_cfg: dict,
    evidence_by_id: dict[str, dict],
    *,
    plan_digest: str,
    scope: str = "full",
) -> dict:
    """Evaluate obligations against executed check evidence, witnesses, and negative controls."""
    obligations = assurance_cfg.get("obligations", [])
    unmet: list[str] = []
    failed: list[str] = []
    reason_codes: list[str] = []
    unmet_messages: list[str] = []
    rows: list[dict] = []

    for ob in obligations:
        oid = ob["id"]
        min_count = ob.get("min_count", 1)
        ob_failed = False
        ob_unmet = False
        ob_reasons: list[str] = []
        observed_w: set[str] = set()

        if ob.get("critical", True) and scope != "full":
            ob_unmet = True
            ob_reasons.append("partial_scope_critical_obligation")

        for cid in ob["checks"]:
            ev = evidence_by_id.get(cid)
            if ev is None:
                ob_unmet = True
                ob_reasons.append(f"missing_check:{cid}")
                continue
            if ev.get("plan") != plan_digest:
                ob_unmet = True
                ob_reasons.append(f"stale_check:{cid}")
                continue
            if ev.get("status") == "fail":
                ob_failed = True
                ob_reasons.append(f"failed_check:{cid}")
            elif ev.get("status") != "pass" or ev.get("count", 0) < min_count:
                ob_unmet = True
                ob_reasons.append(f"inconclusive_check:{cid}")
            else:
                observed_w.update(_observed_witnesses(ev))

        for ncid in ob.get("negative_controls", []):
            ev = evidence_by_id.get(ncid)
            if ev is None:
                ob_unmet = True
                ob_reasons.append(f"missing_negative_control:{ncid}")
            elif ev.get("plan") != plan_digest:
                ob_unmet = True
                ob_reasons.append(f"stale_negative_control:{ncid}")
            elif ev.get("status") == "fail":
                ob_failed = True
                ob_reasons.append(f"surviving_negative_control:{ncid}")
            elif ev.get("status") != "pass":
                ob_unmet = True
                ob_reasons.append(f"inconclusive_negative_control:{ncid}")

        missing_w = [w for w in ob.get("witnesses", []) if w not in observed_w]
        if missing_w:
            ob_unmet = True
            ob_reasons.append(f"missing_witness:{','.join(missing_w)}")

        if ob_failed:
            status = "fail"
            failed.append(oid)
        elif ob_unmet:
            status = "inconclusive"
            unmet.append(oid)
            unmet_messages.append(f"{oid}: {'; '.join(ob_reasons)}")
        else:
            status = "pass"

        reason_codes.extend(ob_reasons)
        rows.append(
            {
                "id": oid,
                "invariant_id": ob["invariant_id"],
                "status": status,
                "observed_witnesses": sorted(observed_w),
                "missing_witnesses": missing_w,
                "reasons": ob_reasons,
            }
        )

    overall = "fail" if failed else "inconclusive" if unmet else "pass"
    return {
        "mode": assurance_cfg.get("mode", "observe"),
        "manifest": assurance_cfg.get("manifest"),
        "manifest_digest": assurance_cfg.get("manifest_digest"),
        "status": overall,
        "failed_obligations": failed,
        "unmet_obligations": unmet,
        "unmet_messages": unmet_messages,
        "reason_codes": sorted(set(reason_codes)),
        "obligations": rows,
    }
