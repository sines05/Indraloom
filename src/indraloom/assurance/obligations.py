"""Assurance manifest loading, digest pinning, and M1 obligation evaluation for version = 2."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shutil

from ..config import identifier, strings
from ..verification_plan import format_evidence_mismatch_guidance, validate_runner_provenance
from .coverage import _INFRA_ERROR_TYPES, classify_mutant_challenge, evaluate_coverage
from .evidence_types import (
    EXTENDED_OBLIGATION_FAMILIES,
    METHOD_REGISTRY,
    OBLIGATION_FAMILIES,
    canonical_obligation_id,
    check_satisfies_method_token,
    compile_requirements,
    formal_tool_for_token,
    satisfies,
    split_method_tokens,
)
from .lifecycle import verify_approval
from .records import loads_strict, normalize_rel_path, validate_record

MANIFEST_SCHEMA = "indraloom.assurance.manifest/v2"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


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


def _check_satisfies_method_token(
    token: str,
    ev: dict,
    *,
    trust_policy: dict | None = None,
) -> tuple[bool, str | None]:
    return check_satisfies_method_token(token, ev, trust_policy=trust_policy)


def _formal_tool_available(tool: str) -> bool:
    if tool == "lean":
        return bool(shutil.which("lean"))
    if tool == "tlc":
        from ..formal import resolve_tlc_command

        return resolve_tlc_command() is not None
    if tool == "z3":
        from ..formal import resolve_z3_executable

        return resolve_z3_executable() is not None
    return False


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

    trust_policy = assurance_cfg.get("trust_policy")
    declared_reqs = set(assurance_cfg.get("requirements", [])) if "requirements" in assurance_cfg else None

    approved_invs: set[str] = set()
    errs: list[str] = []
    invs_by_key: dict[tuple[str, int], dict] = {}
    duplicate_inv_keys: set[tuple[str, int]] = set()
    superseded_keys: set[tuple[str, int]] = set()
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
            key = (rec["id"], rec["revision"])
            if key in invs_by_key:
                duplicate_inv_keys.add(key)
                errs.append(f"duplicate_invariant_revision:{rec['id']}@r{rec['revision']}")
            else:
                invs_by_key[key] = rec
            for lnk in rec.get("links", []):
                if lnk.get("edge") == "supersedes" and isinstance(lnk.get("target_id"), str):
                    trev = lnk.get("target_revision")
                    if type(trev) is int:
                        superseded_keys.add((lnk["target_id"], trev))
        elif rec.get("type") == "review":
            reviews.append((jf, rec))

    # Exclude any invariant key with duplicate competing definitions
    for dkey in duplicate_inv_keys:
        invs_by_key.pop(dkey, None)

    for jf, rec in reviews:
        body = rec.get("body", {})
        if body.get("decision") != "approved":
            continue
        subj = rec.get("subject")
        target_id = body.get("target_id") or (subj.get("invariant_id") if isinstance(subj, dict) else None)
        target_rev: int | None = None
        if isinstance(rec.get("links"), list):
            for lnk in rec["links"]:
                if (
                    isinstance(lnk, dict)
                    and lnk.get("edge") == "governed_by"
                    and isinstance(lnk.get("target_id"), str)
                ):
                    if not target_id:
                        target_id = lnk["target_id"]
                    if type(lnk.get("target_revision")) is int:
                        target_rev = lnk["target_revision"]
                    break
        if not target_id:
            issue = body.get("issue", "")
            if isinstance(issue, str) and issue.startswith("approve:"):
                head_id, _, rev_part = issue[len("approve:") :].partition("@")
                target_id = head_id
                if rev_part.isdigit():
                    target_rev = int(rev_part)
        if not isinstance(target_id, str) or not target_id.strip():
            errs.append(f"invalid_approval:{jf.name}:missing_target")
            continue
        tid = target_id.strip()

        if target_rev is not None:
            inv_key = (tid, target_rev)
            if inv_key in duplicate_inv_keys:
                errs.append(f"invalid_approval:{jf.name}:duplicate_invariant_revision")
                continue
            if inv_key in superseded_keys:
                errs.append(f"invalid_approval:{jf.name}:superseded_invariant_revision")
                continue
            inv_rec = invs_by_key.get(inv_key)
        else:
            candidates = [
                v
                for (iid, irev), v in invs_by_key.items()
                if iid == tid and (iid, irev) not in superseded_keys
            ]
            if len(candidates) > 1:
                errs.append(f"invalid_approval:{jf.name}:ambiguous_revision")
                continue
            inv_rec = candidates[0] if candidates else None

        if inv_rec is None:
            errs.append(f"invalid_approval:{jf.name}:missing_invariant_record")
            continue

        # Check derived_from requirement link if manifest declares requirements
        if declared_reqs is not None:
            req_links = [
                lnk.get("target_id") for lnk in inv_rec.get("links", []) if lnk.get("edge") == "derived_from"
            ]
            if req_links and not any(rid in declared_reqs for rid in req_links):
                errs.append(f"invalid_approval:{jf.name}:dangling_requirement_link")
                continue

        try:
            chk = verify_approval(inv_rec, rec, trust_policy=trust_policy)
            if chk.get("status") == "valid":
                approved_invs.add(tid)
        except Exception as exc:
            errs.append(f"invalid_approval:{jf.name}:{exc}")
    return True, approved_invs, errs


def load_assurance_manifest(root: Path, rel_path: str) -> dict:
    """Strictly load and digest-pin an assurance manifest and its referenced files."""
    from ..storage import external_manifest_file, is_external_runtime

    rel = normalize_rel_path(rel_path)
    if rel == ".indraloom/external/manifest.json" and is_external_runtime(root):
        ext_m = external_manifest_file(root)
        if ext_m.is_symlink() or not ext_m.is_file():
            raise ValueError(f"Missing or invalid external manifest: {rel}")
        raw_bytes = ext_m.read_bytes()
    else:
        try:
            raw_bytes = _safe_file_bytes(root, rel)
        except (OSError, ValueError):
            ext_m = external_manifest_file(root)
            if is_external_runtime(root) and ext_m.is_file() and not ext_m.is_symlink():
                raw_bytes = ext_m.read_bytes()
            else:
                raise
    data = loads_strict(raw_bytes)
    if not isinstance(data, dict) or data.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"Expected assurance manifest schema={MANIFEST_SCHEMA!r}")

    raw_reqs = data.get("requirements", [])
    if not isinstance(raw_reqs, list):
        raise ValueError("manifest.requirements: expected a list of nonblank strings or objects")
    req_ids: list[str] = []
    requirement_specs: list[dict] = []
    for idx, r in enumerate(raw_reqs):
        if isinstance(r, str) and r.strip():
            req_ids.append(r)
            requirement_specs.append({"id": r})
        elif isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"].strip():
            req_ids.append(r["id"])
            requirement_specs.append(dict(r))
        else:
            raise ValueError(f"manifest.requirements[{idx}]: expected nonblank string or object with 'id'")

    raw_invs = data.get("invariants", [])
    if not isinstance(raw_invs, list):
        raise ValueError("manifest.invariants: expected a list of nonblank strings or objects")
    inv_ids: list[str] = []
    for idx, inv in enumerate(raw_invs):
        if isinstance(inv, str) and inv.strip():
            inv_ids.append(inv)
        elif isinstance(inv, dict) and isinstance(inv.get("id"), str) and inv["id"].strip():
            inv_ids.append(inv["id"])
        else:
            raise ValueError(f"manifest.invariants[{idx}]: expected nonblank string or object with 'id'")

    raw_obs = data.get("obligations")
    if not isinstance(raw_obs, list):
        raise ValueError(
            "manifest.obligations: expected a list (each item requires 'id', 'invariant_id', 'checks')"
        )

    seen_obs: set[str] = set()
    seen_canon: set[str] = set()
    obligations: list[dict] = []
    for idx, ob in enumerate(raw_obs):
        if not isinstance(ob, dict):
            raise ValueError(f"manifest.obligations[{idx}] must be an object")
        raw_id = ob.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise ValueError(
                f"manifest.obligations[{idx}].id missing or invalid (got {raw_id!r}; note key is 'id', not 'obligation_id')"
            )
        oid = identifier(raw_id)
        canon_oid = canonical_obligation_id(oid)
        if oid in seen_obs or canon_oid in seen_canon:
            raise ValueError(f"Duplicate or conflicting canonical obligation ID: {oid}")
        seen_obs.add(oid)
        seen_canon.add(canon_oid)

        raw_inv = ob.get("invariant_id")
        if not isinstance(raw_inv, str) or not raw_inv.strip():
            raise ValueError(
                f"manifest.obligations[{idx}] ({oid}).invariant_id missing or invalid (got {raw_inv!r}); reference an ID from manifest.invariants"
            )
        inv_id = identifier(raw_inv)
        checks = strings(ob.get("checks"), f"manifest.obligations[{idx}] ({oid}).checks")
        witnesses = strings(
            ob.get("witnesses", []), f"manifest.obligations[{idx}] ({oid}).witnesses", allow_empty=True
        )
        neg_controls = strings(
            ob.get("negative_controls", []),
            f"manifest.obligations[{idx}] ({oid}).negative_controls",
            allow_empty=True,
        )
        min_count = ob.get("min_count", 1)
        if type(min_count) is not int or min_count < 1:
            raise ValueError(f"{oid}.min_count must be positive integer")
        if "critical" in ob:
            critical = ob["critical"]
            if type(critical) is not bool:
                raise ValueError(f"{oid}.critical must be boolean")
        elif "severity" in ob:
            critical = str(ob["severity"]).strip().lower() in ("critical", "high")
        else:
            critical = True
        covers = strings(ob.get("covers", []), f"{oid}.covers", allow_empty=True)
        family_spec = OBLIGATION_FAMILIES.get(canon_oid)
        default_method = family_spec["default_method"] if family_spec else "verify"
        ob_entry = {
            "id": oid,
            "invariant_id": inv_id,
            "requirement_id": ob.get("requirement_id"),
            "method": str(ob.get("method", default_method)),
            "scope": str(ob.get("scope", "full")),
            "checks": checks,
            "witnesses": witnesses,
            "negative_controls": neg_controls,
            "covers": covers,
            "min_count": min_count,
            "critical": critical,
        }
        if "requirements_tree" in ob:
            ob_entry["requirements_tree"] = ob["requirements_tree"]
        if "waiver" in ob:
            ob_entry["waiver"] = ob["waiver"]
        compile_requirements(ob_entry)
        obligations.append(ob_entry)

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
        "requirement_specs": requirement_specs,
        "interaction_inputs": {
            k: data[k]
            for k in (
                "action_model",
                "interactions",
                "exclusions",
                "current_assumptions",
                "current_model_digest",
            )
            if k in data
        },
        "invariants": inv_ids,
        "obligations": obligations,
        "referenced_files": referenced_files,
    }


def get_obligation_contract(oid: str) -> dict | None:
    """Return domain-neutral guidance and evidence contract for an obligation family ID."""
    canon = canonical_obligation_id(oid)
    spec = OBLIGATION_FAMILIES.get(canon) or EXTENDED_OBLIGATION_FAMILIES.get(canon)
    if spec is None:
        return None
    return {"id": canon, **spec}


def _negative_control_valid(ev: dict, *, require_mutant_evidence: bool) -> tuple[bool, str | None]:
    det = ev.get("details") if isinstance(ev.get("details"), dict) else {}
    kind = str(ev.get("kind", "unknown"))

    # Reject SyntaxError / ImportError / ModuleNotFoundError / setup crash as a "killed" mutant!
    crash_tokens = set(_INFRA_ERROR_TYPES) | {"SetupError", "SetupCrash", "setup_crash"}
    infra_fields = (
        ev.get("summary"),
        det.get("error_type"),
        det.get("exception"),
        det.get("observed_fingerprint"),
        det.get("fingerprint"),
        det.get("reason"),
        det.get("stderr"),
        det.get("traceback"),
        det.get("error_message"),
    )
    if (
        det.get("compile_error")
        or det.get("import_error")
        or det.get("infra_error")
        or det.get("setup_crash")
        or det.get("setup_error")
        or str(det.get("outcome") or "").lower()
        in ("infra_error", "compile_error", "import_error", "setup_crash")
        or str(det.get("bucket") or "").lower() == "infra_error"
    ):
        err_lbl = str(det.get("error_type") or det.get("outcome") or "infra_error")
        return False, f"negative_control_infra_crash:{err_lbl}"

    for fld in infra_fields:
        if isinstance(fld, str) and fld:
            for tok in crash_tokens:
                if tok in fld:
                    return False, f"negative_control_infra_crash:{tok}"

    if det.get("bucket") in ("wrong_failure", "not_reached", "timeout", "survived"):
        return False, f"negative_control_{det['bucket']}"

    if det.get("matched") is False:
        return False, "negative_control_wrong_defect_class"

    exp_dc = det.get("expected_defect_class") or det.get("defect_class")
    obs_dc = det.get("observed_defect_class")
    if exp_dc is not None and (obs_dc is None or obs_dc != exp_dc):
        return False, f"negative_control_wrong_defect_class:{obs_dc!r}!={exp_dc!r}"

    exp_fp = det.get("expected_fingerprint")
    obs_fp = det.get("observed_fingerprint") or det.get("fingerprint")
    if exp_fp is not None and (obs_fp is None or str(exp_fp) not in str(obs_fp)):
        return False, f"negative_control_wrong_defect_class:{obs_fp!r}!={exp_fp!r}"

    raw_challenges = det.get("challenges") if isinstance(det.get("challenges"), list) else None
    raw_mutants = det.get("mutants") if isinstance(det.get("mutants"), list) else None
    if raw_challenges:
        evaluated = [classify_mutant_challenge(ch) for ch in raw_challenges if isinstance(ch, dict)]
        bad = [
            c
            for c in evaluated
            if c["bucket"] != "killed_correct_reason" and c["bucket"] != "equivalent_reviewed"
        ]
        if bad:
            return False, f"negative_control_{bad[0]['bucket']}:{bad[0]['id']}"
        if not any(c["bucket"] == "killed_correct_reason" for c in evaluated):
            return False, "negative_control_no_killed_mutants"
    if raw_mutants:
        for idx, m in enumerate(raw_mutants):
            if not isinstance(m, dict):
                continue
            m_blob = " ".join(
                str(m.get(k) or "")
                for k in ("stdout", "stderr", "traceback", "error", "reason", "error_type")
            )
            for tok in crash_tokens:
                if tok in m_blob:
                    return False, f"negative_control_infra_crash:{tok}"
            if m.get("outcome") in (
                "error",
                "infra_error",
                "compile_error",
                "import_error",
                "survived",
                "timeout",
            ):
                return False, f"negative_control_mutant_{m.get('outcome')}:{idx}"
        if det.get("errors", 0) and int(det.get("errors", 0)) > 0:
            return False, "negative_control_infra_crash:mutant_errors"

    if det.get("oracle_insufficient") is True or ev.get("oracle_insufficient") is True:
        return False, "oracle_insufficient"
    if not require_mutant_evidence:
        return True, None
    if kind in ("calibration", "python_mutation", "semantic_mutation", "mutation"):
        if kind in ("python_mutation", "semantic_mutation", "mutation") and det.get("killed") == 0:
            return False, "negative_control_no_killed_mutants"
        return True, None
    if kind == "plugin":
        if det and (
            det.get("evidence_type") in ("calibration", "mutation", "mutation_matrix")
            or det.get("mutant")
            or det.get("fingerprint")
            or det.get("killed") is not None
        ):
            if det.get("killed") == 0 or det.get("killed") is False:
                return False, "negative_control_no_killed_mutants"
            return True, None
    return False, f"negative_control_missing_mutant_evidence:{kind}"


def evaluate_obligations(
    assurance_cfg: dict,
    evidence_by_id: dict[str, dict],
    *,
    plan_digest: str,
    scope: str = "full",
    root: Path | None = None,
    profile: str = "project",
    context: dict | None = None,
) -> dict:
    """Unified obligation evaluator running all obligations through compile_requirements + satisfies (+ M2 coverage)."""
    obligations = assurance_cfg.get("obligations", [])
    declared_reqs = set(assurance_cfg.get("requirements", [])) if "requirements" in assurance_cfg else None
    declared_invs = set(assurance_cfg.get("invariants", [])) if "invariants" in assurance_cfg else None
    approvals_ok, approved_invs, approval_errs = _load_valid_approvals(assurance_cfg, root=root)
    has_approvals_dir = assurance_cfg.get("approvals_dir") is not None
    trust_policy = assurance_cfg.get("trust_policy")
    checks_config = assurance_cfg.get("checks_config")
    if not isinstance(checks_config, dict) and isinstance(context, dict):
        checks_config = context.get("checks_config")
    unbound_raw = assurance_cfg.get("unbound_required_obligations") or []
    unbound_set = {str(u) for u in unbound_raw}
    eff_context = dict(context or {"plan_digest": plan_digest, "profile": profile})
    eff_context.setdefault("plan_digest", plan_digest)
    eff_context.setdefault("profile", profile)
    for key in ("subject_digest", "policy_digest"):
        if not eff_context.get(key) and assurance_cfg.get(key):
            eff_context[key] = assurance_cfg[key]
    if assurance_cfg.get("require_strict_provenance"):
        eff_context["require_strict_provenance"] = True

    unmet: list[str] = []
    failed: list[str] = []
    waived: list[str] = []
    reason_codes: list[str] = []
    unmet_messages: list[str] = []
    unverified_tools: set[str] = set()
    rows: list[dict] = []
    all_provenance_levels: dict[str, str] = {}

    for conflict in assurance_cfg.get("merge_conflicts") or []:
        cid = str(conflict.get("id", "UNKNOWN"))
        creason = str(conflict.get("reason", "obligation_merge_conflict"))
        if cid not in unmet:
            unmet.append(cid)
        unmet_messages.append(f"{cid}: {creason}")
        reason_codes.append(creason)

    for ob in obligations:
        if not isinstance(ob, dict) or not isinstance(ob.get("id"), str) or not ob["id"].strip():
            unmet.append("MALFORMED_OBLIGATION")
            reason_codes.append("malformed_obligation")
            unmet_messages.append("MALFORMED_OBLIGATION: malformed_obligation")
            continue
        oid = ob["id"]
        canon_oid = canonical_obligation_id(oid)
        raw_mc = ob.get("min_count", 1)
        ob_failed = False
        ob_unmet = False
        ob_reasons: list[str] = []
        discovery = assurance_cfg.get("discovery", {}).get(oid)
        if discovery:
            details = evidence_by_id.get(discovery["check"], {}).get("details") or {}
            if discovery["issue"]:
                ob_unmet = True
                ob_reasons.append(discovery["issue"])
            elif details.get("verifier_digest") == discovery["script_sha256"]:
                ob_unmet = True
                ob_reasons.append("discovery_requires_independent_checker")
        if canon_oid == "OBL-CROSS-ACTION-INTERACTION" or "OBL-CROSS-ACTION-INTERACTION" in ob.get(
            "covers", []
        ):
            campaign = assurance_cfg.get("interaction_summary", {}).get("campaign", {})
            if campaign:
                seen_traces = {
                    tuple(seq)
                    for c in ob.get("checks", [])
                    for e in [evidence_by_id.get(c) or {}]
                    if e.get("status") == "pass"
                    and e.get("plan") == plan_digest
                    and e.get("kind") == "stateful"
                    for seq in (e.get("details") or {}).get("executed_sequences", [])
                    if isinstance(seq, list) and all(isinstance(a, str) for a in seq)
                }
                # Never treat a fault or actor variant as executed merely from its action names.
                missing_traces = [
                    s for s in campaign["action_traces"] if tuple(s["steps"]) not in seen_traces
                ]
                if missing_traces:
                    ob_unmet = True
                    ob_reasons.append("unobserved_interaction:" + missing_traces[0]["sequence_id"])
                if campaign["status"] == "inconclusive":
                    ob_unmet = True
                    ob_reasons.append("interaction_budget_exhausted")
        if type(raw_mc) is not int or raw_mc < 1:
            min_count = 1
            ob_unmet = True
            ob_reasons.append("invalid_min_count")
        else:
            min_count = raw_mc
        observed_w: set[str] = set()

        if ob.get("waiver") is not None:
            waived.append(oid)
            ob_unmet = True
            ob_reasons.append("waiver_not_technical_pass")

        if oid in unbound_set:
            ob_unmet = True
            ob_reasons.append("contradictory_unbound_obligation")

        family_contract = get_obligation_contract(canon_oid)
        if (
            ob.get("critical", True) or (family_contract and family_contract["scope"] == "full")
        ) and scope != "full":
            ob_unmet = True
            ob_reasons.append("partial_scope_critical_obligation")

        inv_id = ob.get("invariant_id")
        if declared_invs is not None and inv_id not in declared_invs:
            ob_unmet = True
            ob_reasons.append(f"dangling_invariant:{inv_id}")

        req_id = ob.get("requirement_id")
        if req_id is not None:
            if not isinstance(req_id, str) or (declared_reqs is not None and req_id not in declared_reqs):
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

        raw_checks = ob.get("checks", [])
        raw_negs = ob.get("negative_controls", [])
        raw_wits = ob.get("witnesses", [])
        if (
            not isinstance(raw_checks, list)
            or not all(isinstance(x, str) for x in raw_checks)
            or not isinstance(raw_negs, list)
            or not all(isinstance(x, str) for x in raw_negs)
            or not isinstance(raw_wits, list)
            or not all(isinstance(x, str) for x in raw_wits)
        ):
            ob_unmet = True
            ob_reasons.append("malformed_obligation_lists")
            raw_checks = [x for x in raw_checks if isinstance(x, str)] if isinstance(raw_checks, list) else []
            raw_negs = [x for x in raw_negs if isinstance(x, str)] if isinstance(raw_negs, list) else []
            raw_wits = [x for x in raw_wits if isinstance(x, str)] if isinstance(raw_wits, list) else []

        if not raw_checks:
            ob_unmet = True
            ob_reasons.append("empty_obligation_checks")

        overlap = sorted(set(raw_checks) & set(raw_negs))
        for ncid in overlap:
            ob_unmet = True
            ob_reasons.append(f"negative_control_same_as_check:{ncid}")

        # Unified evaluation via compile_requirements + satisfies
        requires_neg_control = bool(family_contract and family_contract["requires_negative_control"])
        sat: dict | None = None
        try:
            tree = compile_requirements(ob)
            sat = satisfies(
                tree,
                evidence_by_id,
                eff_context,
                trust_policy=trust_policy,
                plan_digest=plan_digest,
                min_count=min_count,
                required_checks=raw_checks,
                profile=profile,
                formal_tool_available_fn=_formal_tool_available,
                checks_config=checks_config if isinstance(checks_config, dict) else None,
            )
            requires_neg_control = requires_neg_control or bool(sat.get("requires_negative_control"))
            unverified_tools.update(sat.get("unverified_tools", []))
            observed_w.update(sat.get("observed_witnesses", []))

            for diag in sat.get("check_diagnostics", []):
                if diag not in ob_reasons:
                    ob_reasons.append(diag)

            for rcode in sat.get("reason_codes", []):
                if rcode == "oracle_insufficient" or rcode.startswith(
                    ("unknown_method_token:", "portable_missing_formal_tool:")
                ):
                    if rcode not in ob_reasons:
                        ob_reasons.append(rcode)
                elif "requirements_tree" in ob and rcode not in ob_reasons:
                    ob_reasons.append(rcode)
            for cid in raw_checks:
                ev_c = evidence_by_id.get(cid)
                if isinstance(ev_c, dict):
                    det_c = ev_c.get("details") if isinstance(ev_c.get("details"), dict) else {}
                    if (
                        ev_c.get("oracle_insufficient") is True or det_c.get("oracle_insufficient") is True
                    ) and "oracle_insufficient" not in ob_reasons:
                        ob_reasons.append("oracle_insufficient")
                    is_legacy_v23 = (
                        str(ev_c.get("schema_version") or det_c.get("schema_version") or "")
                        in ("2.3", "2.3.0", "2.3.4")
                        or det_c.get("legacy_v23") is True
                    )
                    if is_legacy_v23 and sat["verdict"] != "pass":
                        if "insufficient_for_new_claim" not in ob_reasons:
                            ob_reasons.append("insufficient_for_new_claim")

            if sat["verdict"] == "fail":
                ob_failed = True
            elif sat["verdict"] != "pass":
                # Do not fail portable profile solely for unavailable formal tool
                only_portable = (
                    bool(sat.get("unverified_tools"))
                    and not any(
                        d.startswith(
                            (
                                "missing_check:",
                                "stale_check:",
                                "failed_check:",
                                "inconclusive_check:",
                                "method_evidence_mismatch:",
                            )
                        )
                        for d in sat.get("check_diagnostics", [])
                    )
                    and not any(r.startswith("unknown_method_token:") for r in sat.get("reason_codes", []))
                )
                if not only_portable:
                    ob_unmet = True

        except ValueError as exc:
            ob_unmet = True
            msg = str(exc)
            if "empty method" in msg:
                ob_reasons.append("empty_method")
            else:
                ob_reasons.append(f"invalid_requirement_tree:{exc}")

        # M2 coverage evaluation when applicable (obligation/config/evidence supplies coverage_plan)
        cov_plan = ob.get("coverage_plan") or assurance_cfg.get("coverage_plan")
        cov_summary: dict | None = None
        if isinstance(cov_plan, dict):
            cov_obs = ob.get("coverage_observations") or assurance_cfg.get("coverage_observations") or []
            cov_chal = ob.get("coverage_challenges") or assurance_cfg.get("coverage_challenges") or []
            cov_rep = evaluate_coverage(cov_plan, cov_obs, cov_chal)
            cov_summary = {
                "plan_digest": cov_rep.get("plan_digest"),
                "gate_status": cov_rep.get("gate_status"),
                "rates": cov_rep.get("rates"),
            }
            if cov_rep["gate_status"] == "fail":
                ob_failed = True
                ob_reasons.extend(cov_rep.get("fail_reasons", []))
            elif cov_rep["gate_status"] != "pass":
                ob_unmet = True
                ob_reasons.extend(cov_rep.get("inconclusive_reasons", []))

        for ncid in raw_negs:
            ev = evidence_by_id.get(ncid)
            if ev is None:
                ob_unmet = True
                ob_reasons.append(f"missing_negative_control:{ncid}")
            elif ev.get("plan") != plan_digest:
                ob_unmet = True
                ob_reasons.append(f"stale_negative_control:{ncid}")
            elif ev.get("status") == "fail":
                ob_failed = True
                ev_det = ev.get("details") if isinstance(ev.get("details"), dict) else {}
                if ev.get("oracle_insufficient") is True or ev_det.get("oracle_insufficient") is True:
                    ob_reasons.append("oracle_insufficient")
                else:
                    ob_reasons.append(f"surviving_negative_control:{ncid}")
            elif ev.get("status") != "pass":
                ob_unmet = True
                ob_reasons.append(f"inconclusive_negative_control:{ncid}")
            else:
                control = validate_runner_provenance(
                    str(ev.get("kind", "unknown")),
                    ev,
                    expected_subject=eff_context.get("subject_digest"),
                    expected_policy=eff_context.get("policy_digest"),
                    check_config=checks_config.get(ncid) if isinstance(checks_config, dict) else None,
                    require_full_provenance=bool(eff_context.get("require_strict_provenance")),
                    trust_policy=trust_policy,
                )
                if not control["valid"]:
                    ob_unmet = True
                    ob_reasons.extend(control["reasons"])
                ok_neg, neg_reason = _negative_control_valid(ev, require_mutant_evidence=requires_neg_control)
                if not ok_neg and neg_reason:
                    ob_unmet = True
                    ob_reasons.append(neg_reason)

        missing_w = [w for w in raw_wits if w not in observed_w]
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
        row_prov_levels = dict(sat.get("provenance_levels", {})) if isinstance(sat, dict) else {}
        all_provenance_levels.update(row_prov_levels)
        row = {
            "id": oid,
            "invariant_id": ob["invariant_id"],
            "method": ob.get("method", "verify"),
            "status": status,
            "observed_witnesses": sorted(observed_w),
            "missing_witnesses": missing_w,
            "reasons": ob_reasons,
            "provenance_levels": row_prov_levels,
            "provenance_summary": sorted(set(row_prov_levels.values())),
        }
        if family_contract is not None:
            row["guidance"] = family_contract["guidance"]
        if cov_summary is not None:
            row["coverage_summary"] = cov_summary
        mismatch_reasons = [
            r for r in ob_reasons if r.startswith(("method_evidence_mismatch", "missing_check:"))
        ]
        if mismatch_reasons:
            eff_stack = str(eff_context.get("stack") or assurance_cfg.get("stack") or "python")
            primary_method = (
                split_method_tokens(str(ob.get("method", "verify")))[0]
                if split_method_tokens(str(ob.get("method", "verify")))
                else "verify"
            )
            row["mismatch_guidance"] = []
            for reason in mismatch_reasons:
                # Typed mismatch headers identify the failed leaf, including in a nested tree.
                prefix, _, leaf = reason.partition(":")
                token, _, _ = leaf.partition(":")
                if prefix == "method_evidence_mismatch" and token in METHOD_REGISTRY:
                    primary_method = token
                row["mismatch_guidance"].append(
                    format_evidence_mismatch_guidance(oid, primary_method, reason, stack=eff_stack)
                )
        rows.append(row)

    covered_ids = {str(ob["id"]) for ob in obligations}
    for uoid_s in sorted(unbound_set):
        if uoid_s in covered_ids:
            # Already flagged contradictory_unbound_obligation on the obligation row above
            reason_codes.append(f"contradictory_unbound_obligation:{uoid_s}")
            continue
        covered_ids.add(uoid_s)
        # In portable profile only, if the unbound obligation is purely a formal tool check and tool is absent,
        # record explicit unverified_tools without falsely claiming release eligibility.
        uob_meta = next(
            (o for o in assurance_cfg.get("assessed_obligations", []) if o.get("id") == uoid_s),
            None,
        )
        utokens = split_method_tokens(str(uob_meta.get("method", ""))) if uob_meta else []
        utools = [formal_tool_for_token(t) for t in utokens]
        if (
            profile == "portable"
            and utools
            and all(t is not None and not _formal_tool_available(t) for t in utools)
        ):
            for t in utools:
                if t is not None:
                    unverified_tools.add(t)
            reason_codes.append(f"portable_unverified_formal_obligation:{uoid_s}")
            rows.append(
                {
                    "id": uoid_s,
                    "invariant_id": None,
                    "status": "not_verified_missing_tool",
                    "observed_witnesses": [],
                    "missing_witnesses": [],
                    "reasons": [f"portable_missing_formal_tool:{','.join(sorted(set(utools)))}"],
                }
            )
            continue

        unmet.append(uoid_s)
        unmet_messages.append(f"{uoid_s}: unbound_required_obligation")
        reason_codes.append(f"unbound_required_obligation:{uoid_s}")
        u_contract = get_obligation_contract(uoid_s)
        u_row = {
            "id": uoid_s,
            "invariant_id": None,
            "status": "inconclusive",
            "observed_witnesses": [],
            "missing_witnesses": [],
            "reasons": ["unbound_required_obligation"],
        }
        if u_contract is not None:
            u_row["guidance"] = u_contract["guidance"]
        eff_stack = str(eff_context.get("stack") or assurance_cfg.get("stack") or "python")
        u_method = (
            utokens[0]
            if utokens
            else (u_contract["default_method"].split("+")[0] if u_contract else "verify")
        )
        u_row["mismatch_guidance"] = [
            format_evidence_mismatch_guidance(
                uoid_s, u_method, "unbound_required_obligation", stack=eff_stack
            )
        ]
        rows.append(u_row)

    overall = "fail" if failed else "inconclusive" if unmet else "pass"
    return {
        "mode": assurance_cfg.get("mode", "observe"),
        "profile": profile,
        "release_eligible": (
            overall == "pass" and not unverified_tools and not waived and profile != "portable"
        ),
        "unverified_tools": sorted(unverified_tools),
        "waived_obligations": sorted(set(waived)),
        "manifest": assurance_cfg.get("manifest"),
        "manifest_digest": assurance_cfg.get("manifest_digest"),
        "status": overall,
        "failed_obligations": failed,
        "unmet_obligations": unmet,
        "unmet_messages": unmet_messages,
        "reason_codes": sorted(set(reason_codes)),
        "provenance_levels": all_provenance_levels,
        "provenance_summary": sorted(set(all_provenance_levels.values())),
        "obligations": rows,
    }
