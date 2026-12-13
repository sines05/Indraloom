"""Assurance manifest loading, digest pinning, and obligation evaluation for version = 2."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re

from ..config import identifier, strings
from .lifecycle import verify_approval
from .records import loads_strict, normalize_rel_path, validate_record

_STRICT_METHOD_RULES: dict[str, tuple[set[str], str | None]] = {
    "lean": ({"lean"}, "lean_proof_receipt"),
    "theorem_proving": ({"lean"}, "lean_proof_receipt"),
    "tlc": ({"tlc"}, "tlc_model_check"),
    "model_checking": ({"tlc"}, "tlc_model_check"),
    "z3": ({"z3"}, "z3_smt"),
    "smt": ({"z3"}, "z3_smt"),
    "alignment": ({"alignment"}, None),
    "property": ({"property", "hypothesis", "plugin"}, None),
    "mutation": ({"mutation", "python_mutation", "calibration", "plugin"}, None),
    "fault": ({"fault", "plugin"}, None),
    "stateful": ({"stateful", "plugin"}, None),
    "metamorphic": ({"metamorphic", "plugin"}, None),
    "differential": ({"differential", "plugin"}, None),
}


def _check_satisfies_method_token(token: str, ev: dict) -> bool:
    rule = _STRICT_METHOD_RULES.get(token)
    if rule is None:
        return True
    allowed_kinds, plugin_ev_type = rule
    ev_kind = ev.get("kind")
    if ev_kind in allowed_kinds:
        return True
    if plugin_ev_type and ev_kind == "plugin":
        details = ev.get("details")
        if isinstance(details, dict):
            ev_type = details.get("evidence_type")
            if ev_type == plugin_ev_type or (token in ("z3", "smt") and ev_type == "spec_quality"):
                return details.get("certified_execution", True) is True
    return False


def _load_valid_approvals(assurance_cfg: dict) -> tuple[bool, set[str], list[str]]:
    approvals_dir = assurance_cfg.get("approvals_dir")
    if approvals_dir is None:
        return True, set(), []
    root_raw = assurance_cfg.get("root")
    if not root_raw:
        return bool(assurance_cfg.get("approvals_dir_exists", False)), set(), []
    root = Path(root_raw).resolve()
    app_path = root / normalize_rel_path(str(approvals_dir))
    if not assurance_cfg.get("approvals_dir_exists", False) or not app_path.is_dir():
        return False, set(), ["missing_approvals_dir"]
    approved_invs: set[str] = set()
    errs: list[str] = []
    invs_by_id: dict[str, dict] = {}
    reviews: list[tuple[Path, dict]] = []
    for jf in sorted(app_path.glob("*.json")):
        if jf.is_symlink():
            errs.append(f"symlink_approval:{jf.name}")
            continue
        try:
            rec = validate_record(loads_strict(jf.read_bytes()))
        except Exception:
            errs.append(f"malformed_approval:{jf.name}")
            continue
        if rec.get("type") == "invariant":
            invs_by_id[rec["id"]] = rec
        elif rec.get("type") == "review":
            reviews.append((jf, rec))

    now_dt = datetime.now(timezone.utc)
    for jf, rec in reviews:
        body = rec.get("body", {})
        if body.get("decision") != "approved":
            continue
        subj = rec.get("subject")
        target_id = body.get("target_id") or (subj.get("invariant_id") if isinstance(subj, dict) else None)
        if not target_id and isinstance(rec.get("links"), list):
            for lnk in rec["links"]:
                if (
                    isinstance(lnk, dict)
                    and lnk.get("edge") == "governed_by"
                    and isinstance(lnk.get("target_id"), str)
                ):
                    target_id = lnk["target_id"]
                    break
        if not target_id:
            issue = body.get("issue", "")
            if isinstance(issue, str) and issue.startswith("approve:"):
                target_id = issue[len("approve:") :].split("@", 1)[0]
        if not isinstance(target_id, str) or not target_id.strip():
            errs.append(f"invalid_approval:{jf.name}:missing_target")
            continue
        tid = target_id.strip()
        inv_rec = invs_by_id.get(tid)
        if inv_rec is not None:
            try:
                chk = verify_approval(inv_rec, rec)
                if chk.get("status") == "valid":
                    approved_invs.add(tid)
            except Exception as exc:
                errs.append(f"invalid_approval:{jf.name}:{exc}")
            continue
        # Validate standalone review record (expiry, decision, approver)
        try:
            approver = body.get("approver", "")
            if not isinstance(approver, str) or not approver.strip():
                raise ValueError("missing approver")
            expiry_raw = body.get("expiry")
            if not isinstance(expiry_raw, str) or not expiry_raw.strip():
                raise ValueError("missing expiry")
            if now_dt >= datetime.fromisoformat(expiry_raw.replace("Z", "+00:00")):
                raise ValueError("expired")
            author = body.get("author") or (subj.get("author", "") if isinstance(subj, dict) else "")
            if isinstance(author, str) and author.strip() == approver.strip():
                raise ValueError("self-approval")
            approved_invs.add(tid)
        except Exception as exc:
            errs.append(f"invalid_approval:{jf.name}:{exc}")
    return True, approved_invs, errs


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
    """Evaluate obligations against executed check evidence, witnesses, approvals, and negative controls."""
    obligations = assurance_cfg.get("obligations", [])
    declared_reqs = set(assurance_cfg.get("requirements", [])) if "requirements" in assurance_cfg else None
    declared_invs = set(assurance_cfg.get("invariants", [])) if "invariants" in assurance_cfg else None
    approvals_ok, approved_invs, approval_errs = _load_valid_approvals(assurance_cfg)
    has_approvals_dir = assurance_cfg.get("approvals_dir") is not None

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
        passing_checks: list[dict] = []

        if ob.get("critical", True) and scope != "full":
            ob_unmet = True
            ob_reasons.append("partial_scope_critical_obligation")

        inv_id = ob.get("invariant_id")
        if declared_invs is not None and inv_id not in declared_invs:
            ob_unmet = True
            ob_reasons.append(f"dangling_invariant:{inv_id}")

        req_id = ob.get("requirement_id")
        if req_id is not None and declared_reqs is not None:
            if not isinstance(req_id, str) or req_id not in declared_reqs:
                ob_unmet = True
                ob_reasons.append(f"dangling_requirement:{req_id}")

        if has_approvals_dir:
            if not approvals_ok:
                ob_unmet = True
                ob_reasons.extend(approval_errs or ["missing_approvals_dir"])
            elif inv_id not in approved_invs:
                ob_unmet = True
                ob_reasons.extend(approval_errs)
                ob_reasons.append(f"missing_or_invalid_approval:{inv_id}")

        overlap = sorted(set(ob["checks"]) & set(ob.get("negative_controls", [])))
        for ncid in overlap:
            ob_unmet = True
            ob_reasons.append(f"negative_control_same_as_check:{ncid}")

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
                passing_checks.append(ev)
                observed_w.update(_observed_witnesses(ev))

        tokens = [t for t in re.split(r"[+,/|\s]+", str(ob.get("method", "verify")).strip().lower()) if t]
        for tok in tokens:
            if tok in _STRICT_METHOD_RULES and passing_checks:
                if not any(_check_satisfies_method_token(tok, ev) for ev in passing_checks):
                    ob_unmet = True
                    got_kinds = ",".join(str(ev.get("kind", "unknown")) for ev in passing_checks)
                    ob_reasons.append(f"method_evidence_mismatch:{tok}:{got_kinds}")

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
