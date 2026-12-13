"""Assurance manifest loading, digest pinning, and obligation evaluation for version = 2."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re

from ..config import identifier, strings
from .lifecycle import verify_approval
from .records import loads_strict, normalize_rel_path, validate_record

_STRICT_FORMAL_RULES: dict[str, tuple[set[str], str]] = {
    "lean": ({"lean"}, "lean_proof_receipt"),
    "theorem_proving": ({"lean"}, "lean_proof_receipt"),
    "tlc": ({"tlc"}, "tlc_model_check"),
    "model_checking": ({"tlc"}, "tlc_model_check"),
    "z3": ({"z3"}, "z3_smt"),
    "smt": ({"z3"}, "z3_smt"),
}

_BEHAVIORAL_KINDS: set[str] = {
    "command",
    "plugin",
    "junit",
    "property",
    "hypothesis",
    "stateful",
    "fault",
    "alignment",
    "golden",
    "regression",
    "calibration",
    "mutation",
    "python_mutation",
    "metamorphic",
    "differential",
    "visual",
    "browser",
    "journey",
}

_METHOD_RULES: dict[str, set[str]] = {
    "alignment": {"alignment"},
    "property": {"property", "hypothesis", "plugin"},
    "mutation": {"mutation", "python_mutation", "calibration", "plugin"},
    "fault": {"fault", "plugin"},
    "stateful": {"stateful", "plugin"},
    "metamorphic": {"metamorphic", "plugin"},
    "differential": {"differential", "plugin"},
    "browser": {"browser", "plugin"},
    "journey": {"journey", "plugin"},
    "visual": {"visual", "plugin"},
    "calibration": {"calibration", "plugin"},
    "schedule": {"fault", "stateful", "plugin"},
    "boundary": _BEHAVIORAL_KINDS,
    "conservation": _BEHAVIORAL_KINDS,
    "idempotency": _BEHAVIORAL_KINDS,
    "sqlite": _BEHAVIORAL_KINDS,
    "observer": _BEHAVIORAL_KINDS,
    "command": _BEHAVIORAL_KINDS,
    "verify": _BEHAVIORAL_KINDS,
    "plugin": _BEHAVIORAL_KINDS,
    "unit": _BEHAVIORAL_KINDS,
    "schema": _BEHAVIORAL_KINDS,
    "review": _BEHAVIORAL_KINDS,
    "links_schema": _BEHAVIORAL_KINDS,
    "full_verify": _BEHAVIORAL_KINDS,
    "mutation_matrix": _BEHAVIORAL_KINDS,
}

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _check_satisfies_method_token(token: str, ev: dict) -> tuple[bool, str | None]:
    ev_kind = str(ev.get("kind", "unknown"))
    formal_rule = _STRICT_FORMAL_RULES.get(token)
    if formal_rule is not None:
        allowed_kinds, plugin_ev_type = formal_rule
        if ev_kind in allowed_kinds:
            return True, None
        if ev_kind == "plugin":
            details = ev.get("details")
            if isinstance(details, dict):
                ev_type = details.get("evidence_type")
                valid_type = ev_type == plugin_ev_type or (
                    token in ("z3", "smt") and ev_type == "spec_quality"
                )
                if valid_type and details.get("certified_execution") is True:
                    if token in ("lean", "theorem_proving"):
                        src_sha = details.get("source_closure_sha256")
                        tr_sha = details.get("transcript_closure_sha256")
                        thms = details.get("theorems_verified")
                        if (
                            isinstance(src_sha, str)
                            and isinstance(tr_sha, str)
                            and _HEX64_RE.fullmatch(src_sha)
                            and src_sha == tr_sha
                            and isinstance(thms, dict)
                            and bool(thms)
                        ):
                            return True, None
                        return False, "mismatch"
                    if token in ("tlc", "model_checking"):
                        if details.get("mode") == "exhaustive_bfs":
                            return True, None
                        return False, "mismatch"
                    return True, None
        return False, "mismatch"
    allowed = _METHOD_RULES.get(token)
    if allowed is None:
        return False, "unknown"
    return (True, None) if ev_kind in allowed else (False, "mismatch")


def _load_valid_approvals(
    assurance_cfg: dict, *, root: Path | None = None
) -> tuple[bool, set[str], list[str]]:
    approvals_dir = assurance_cfg.get("approvals_dir")
    if approvals_dir is None:
        return True, set(), []
    root_raw = root if root is not None else assurance_cfg.get("root")
    if not root_raw:
        return False, set(), ["missing_approvals_root"]
    root_res = Path(root_raw).resolve()
    app_path = root_res / normalize_rel_path(str(approvals_dir))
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
        if inv_rec is None:
            errs.append(f"invalid_approval:{jf.name}:missing_invariant_record")
            continue
        try:
            chk = verify_approval(inv_rec, rec)
            if chk.get("status") == "valid":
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
        covers = strings(ob.get("covers", []), f"{oid}.covers", allow_empty=True)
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
                "covers": covers,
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
    root: Path | None = None,
) -> dict:
    """Evaluate obligations against executed check evidence, witnesses, approvals, and negative controls."""
    obligations = assurance_cfg.get("obligations", [])
    declared_reqs = set(assurance_cfg.get("requirements", [])) if "requirements" in assurance_cfg else None
    declared_invs = set(assurance_cfg.get("invariants", [])) if "invariants" in assurance_cfg else None
    approvals_ok, approved_invs, approval_errs = _load_valid_approvals(assurance_cfg, root=root)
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

        if not ob.get("checks"):
            ob_unmet = True
            ob_reasons.append("empty_obligation_checks")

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
        if not tokens:
            ob_unmet = True
            ob_reasons.append("empty_method")
        for tok in tokens:
            if tok not in _STRICT_FORMAL_RULES and tok not in _METHOD_RULES:
                ob_unmet = True
                ob_reasons.append(f"unknown_method_token:{tok}")
                continue
            if passing_checks:
                statuses = [_check_satisfies_method_token(tok, ev) for ev in passing_checks]
                if not any(ok for ok, _ in statuses):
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

    covered_ids = {str(ob["id"]) for ob in obligations}
    for uoid in assurance_cfg.get("unbound_required_obligations") or []:
        uoid_s = str(uoid)
        if uoid_s in covered_ids:
            continue
        covered_ids.add(uoid_s)
        unmet.append(uoid_s)
        unmet_messages.append(f"{uoid_s}: unbound_required_obligation")
        reason_codes.append(f"unbound_required_obligation:{uoid_s}")
        rows.append(
            {
                "id": uoid_s,
                "invariant_id": None,
                "status": "inconclusive",
                "observed_witnesses": [],
                "missing_witnesses": [],
                "reasons": ["unbound_required_obligation"],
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
