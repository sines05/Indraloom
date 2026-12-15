"""W4-B State Migration & Digest-Verified Rollback Engine (v2.2/v2.3 -> v2.3.1)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import tomllib
from typing import Any

from .contracts import (
    COMPLETION_RECEIPT_SCHEMA,
    RULE_PROVENANCE_SCHEMA,
    build_task_binding,
    canon_digest,
    normalize_review_policy,
    validate_contract,
)
from .core import _inputs, digest as core_digest, plan
from .governance import verify_record_signature
from .storage import (
    _ensure_private_dir,
    active_enforcement_mode,
    atomic_write_bytes,
    atomic_write_json,
    external_config_file,
    external_roots,
    is_external_runtime,
    locked_dir,
    merge_configs_monotone,
    resolve_repo_identity,
    worktree_storage_root,
)
from .tasks import _policy_digest, _project_from_events, _read_events_unlocked

MIGRATION_SCHEMA = "indraloom.migration/v1"
MIGRATION_MANIFEST_SCHEMA = "indraloom.migration_manifest/v1"
MIGRATION_SNAPSHOT_SCHEMA = "indraloom.migration_snapshot/v1"

_ENF_RANK = {"advisory": 0, "local-enforce": 1, "team-enforce": 2}
_V2_RANK = {"observe": 0, "enforce": 1}
_EVIDENCE_PROTECTED_DIRS = frozenset({"store", "tasks", "attestations"})
_VALID_SCOPES = frozenset({"answer_only", "patch_ready", "release_ready", "docs_only", "analysis_only"})


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_toml_safe(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.exists():
        return None, None
    if path.is_symlink():
        return None, f"symlink_prohibited:{path}"
    if not path.is_file():
        return None, f"not_a_file:{path}"
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        return (data if isinstance(data, dict) else None), None
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return None, f"invalid_toml:{exc}"


def _read_json_safe(path: Path) -> tuple[Any, str | None]:
    if path.is_symlink():
        return None, f"symlink_prohibited:{path}"
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return None, f"invalid_json:{exc}"


def _extract_v2_assurance_mode(toml_data: dict[str, Any] | None) -> str | None:
    if not isinstance(toml_data, dict):
        return None
    ass = toml_data.get("assurance")
    if isinstance(ass, dict) and ass.get("mode") in _V2_RANK:
        return str(ass["mode"])
    return None


def _extract_toml_enforcement(toml_data: dict[str, Any] | None) -> str | None:
    if not isinstance(toml_data, dict):
        return None
    ass = toml_data.get("assurance")
    if isinstance(ass, dict) and ass.get("enforcement") in _ENF_RANK:
        return str(ass["enforcement"])
    return None


def _detect_enforcement_state(root_res: Path, ext_root: Path) -> dict[str, Any]:
    repo_toml_data, repo_toml_err = _read_toml_safe(root_res / "indraloom.toml")
    ext_toml_data, ext_toml_err = _read_toml_safe(ext_root / "config" / "indraloom.toml")
    pol_path = ext_root / "config" / "policy.json"
    pol_data: dict[str, Any] | None = None
    pol_err: str | None = None
    if pol_path.exists():
        raw_pol, pol_err = _read_json_safe(pol_path)
        if isinstance(raw_pol, dict):
            pol_data = raw_pol

    active_mode = active_enforcement_mode(root_res)
    v2_modes = [
        m
        for m in (
            _extract_v2_assurance_mode(repo_toml_data),
            _extract_v2_assurance_mode(ext_toml_data),
        )
        if m in _V2_RANK
    ]
    v2_mode = max(v2_modes, key=lambda m: _V2_RANK[m]) if v2_modes else None

    overlay_conflict: str | None = None
    if repo_toml_data is not None and ext_toml_data is not None:
        try:
            merge_configs_monotone(repo_toml_data, ext_toml_data)
        except ValueError as exc:
            overlay_conflict = str(exc)

    pol_enf = pol_data.get("enforcement") if isinstance(pol_data, dict) else None
    repo_enf = _extract_toml_enforcement(repo_toml_data)
    if pol_enf in _ENF_RANK and repo_enf in _ENF_RANK and _ENF_RANK[pol_enf] < _ENF_RANK[repo_enf]:
        overlay_conflict = (
            overlay_conflict
            or f"External policy.json enforcement {pol_enf!r} cannot downgrade repo {repo_enf!r}"
        )

    return {
        "mode": active_mode,
        "v2_assurance_mode": v2_mode,
        "policy_file_enforcement": pol_enf if pol_enf in _ENF_RANK else None,
        "repo_enforcement": repo_enf,
        "overlay_conflict": overlay_conflict,
        "config_errors": [e for e in (repo_toml_err, ext_toml_err, pol_err) if e],
    }


def _collect_tree_inventory(
    base_dir: Path,
    *,
    location: str,
    exclude_top: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    inventory: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []
    if not base_dir.exists():
        return inventory, anomalies
    if base_dir.is_symlink():
        anomalies.append(
            {
                "status": "revalidate_required",
                "promoted_to_approval": False,
                "kind": "symlink_hazard",
                "id": base_dir.name,
                "path": str(base_dir),
                "sha256": None,
                "reasons": ["symlink_storage_root_prohibited"],
            }
        )
        return inventory, anomalies
    if not base_dir.is_dir():
        return inventory, anomalies

    for cur_root, dirnames, filenames in os.walk(base_dir, followlinks=False):
        cur_path = Path(cur_root)
        rel_dir = cur_path.relative_to(base_dir)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if rel_dir == Path(".") and exclude_top and dname in exclude_top:
                continue
            dpath = cur_path / dname
            if dpath.is_symlink():
                anomalies.append(
                    {
                        "status": "revalidate_required",
                        "promoted_to_approval": False,
                        "kind": "symlink_hazard",
                        "id": dname,
                        "path": str(dpath),
                        "sha256": None,
                        "reasons": ["symlink_directory_prohibited"],
                    }
                )
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname == ".lock" or fname.startswith(".tmp-"):
                continue
            fpath = cur_path / fname
            rel_posix = fpath.relative_to(base_dir).as_posix()
            if fpath.is_symlink():
                anomalies.append(
                    {
                        "status": "revalidate_required",
                        "promoted_to_approval": False,
                        "kind": "symlink_hazard",
                        "id": fname,
                        "path": str(fpath),
                        "sha256": None,
                        "reasons": ["symlink_file_prohibited"],
                    }
                )
                continue
            raw = fpath.read_bytes()
            inventory.append(
                {
                    "location": location,
                    "rel_path": rel_posix,
                    "abs_path": str(fpath),
                    "sha256": _sha256_bytes(raw),
                    "bytes": len(raw),
                    "mode": stat.S_IMODE(fpath.stat().st_mode),
                }
            )
    return inventory, anomalies


def _collect_inventory(
    root_res: Path,
    ext_root: Path,
    legacy_root: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    inv_ext, anom_ext = _collect_tree_inventory(ext_root, location="external", exclude_top={"migration"})
    inv_leg, anom_leg = _collect_tree_inventory(legacy_root, location="legacy_indraloom")
    inventory = inv_ext + inv_leg
    anomalies = anom_ext + anom_leg

    repo_toml = root_res / "indraloom.toml"
    if repo_toml.exists():
        if repo_toml.is_symlink():
            anomalies.append(
                {
                    "status": "revalidate_required",
                    "promoted_to_approval": False,
                    "kind": "symlink_hazard",
                    "id": "indraloom.toml",
                    "path": str(repo_toml),
                    "sha256": None,
                    "reasons": ["symlink_repo_config_prohibited"],
                }
            )
        elif repo_toml.is_file():
            raw = repo_toml.read_bytes()
            inventory.append(
                {
                    "location": "repo_config",
                    "rel_path": "indraloom.toml",
                    "abs_path": str(repo_toml),
                    "sha256": _sha256_bytes(raw),
                    "bytes": len(raw),
                    "mode": stat.S_IMODE(repo_toml.stat().st_mode),
                }
            )
    inventory.sort(key=lambda item: (item["location"], item["rel_path"]))
    return inventory, anomalies


def _current_policy_digest(root_res: Path) -> str:
    if (root_res / "indraloom.toml").is_file() or external_config_file(root_res).is_file():
        try:
            return str(plan(root_res)["policy"])
        except ValueError:
            pass
    return _policy_digest(root_res, None)


def _inspect_receipt_record(
    rec: Any,
    *,
    path: Path,
    raw_sha256: str | None,
    ident: dict[str, Any],
    cur_subject: str,
    cur_policy: str,
    tasks_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    reasons: list[str] = []
    if not isinstance(rec, dict):
        return {
            "status": "revalidate_required",
            "promoted_to_approval": False,
            "kind": "receipt",
            "id": path.stem,
            "path": str(path),
            "sha256": raw_sha256,
            "reasons": ["malformed_receipt_not_dict"],
        }

    rid = str(rec.get("receipt_id") or path.stem)
    tid = rec.get("task_id")
    if rec.get("schema") != COMPLETION_RECEIPT_SCHEMA:
        reasons.append(f"schema_conflict:unexpected_receipt_schema:{rec.get('schema')!r}")

    issuer = rec.get("issuer")
    if not isinstance(issuer, str) or not issuer.strip():
        reasons.append("missing_provenance:issuer")

    if rec.get("repo_id") != ident["repo_id"] or rec.get("worktree_id") != ident["worktree_id"]:
        reasons.append("context_mismatch:repo_or_worktree")

    if "receipt_digest" not in rec:
        reasons.append("missing_provenance:receipt_digest")
    elif rec.get("schema") == COMPLETION_RECEIPT_SCHEMA:
        body = {k: v for k, v in rec.items() if k != "receipt_digest"}
        if rec.get("receipt_digest") != canon_digest(COMPLETION_RECEIPT_SCHEMA, body):
            reasons.append("receipt_digest_mismatch")

    if rec.get("subject_digest") != cur_subject:
        reasons.append("subject_digest_mismatch")

    task_obj = tasks_by_id.get(str(tid)) if isinstance(tid, str) else None
    expected_policy = cur_policy
    if task_obj is not None and not (
        (Path(ident["canonical_root"]) / "indraloom.toml").is_file()
        or external_config_file(Path(ident["canonical_root"])).is_file()
    ):
        expected_policy = str(task_obj.get("policy_digest") or cur_policy)

    if rec.get("policy_digest") != expected_policy:
        reasons.append("policy_digest_mismatch")

    rec_scope = rec.get("scope")
    req_scope = rec.get("requested_scope")
    if not isinstance(rec_scope, str) or rec_scope not in _VALID_SCOPES:
        reasons.append(f"scope_mismatch:invalid_scope:{rec_scope!r}")
    elif isinstance(req_scope, str) and req_scope != rec_scope:
        reasons.append(f"scope_mismatch:requested_vs_granted:{req_scope!r}!={rec_scope!r}")

    if task_obj is not None:
        task_deliv = task_obj.get("route", {}).get("deliverable")
        if isinstance(task_deliv, str) and rec_scope != task_deliv:
            reasons.append(f"scope_mismatch:receipt_{rec_scope}_vs_task_{task_deliv}")
        if rec_scope == "release_ready" and rec.get("release_authorization") != "granted":
            reasons.append("scope_mismatch:release_authorization_not_granted")
        if "binding_digest" not in rec or not rec.get("binding_digest"):
            reasons.append("missing_provenance:binding_digest")
        else:
            try:
                expected_binding = build_task_binding(
                    task_obj, requested_scope=str(req_scope or rec_scope or "patch_ready")
                )
                if rec.get("binding_digest") != expected_binding["binding_digest"]:
                    reasons.append("binding_digest_mismatch")
            except (KeyError, TypeError, ValueError):
                reasons.append("binding_digest_unverifiable")
    else:
        if "binding_digest" not in rec or not rec.get("binding_digest"):
            reasons.append("missing_provenance:binding_digest")
        if not isinstance(tid, str) or not tid.strip():
            reasons.append("missing_provenance:task_id")

    if not reasons:
        return None
    return {
        "status": "revalidate_required",
        "promoted_to_approval": False,
        "kind": "receipt",
        "id": rid,
        "task_id": tid,
        "path": str(path),
        "sha256": raw_sha256,
        "reasons": reasons,
    }


def _inspect_task_directory(
    tdir: Path,
    *,
    location: str,
    tasks_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    tid = tdir.name
    events_path = tdir / "events.jsonl"
    snap_path = tdir / "snapshot.json"
    snap_obj: dict[str, Any] | None = None
    task_reasons: list[str] = []

    if events_path.is_file() and not events_path.is_symlink():
        try:
            events = _read_events_unlocked(tdir)
            if not events:
                task_reasons.append("missing_provenance:empty_event_log")
            else:
                proj = _project_from_events(events)
                snap_obj = proj["snapshot"]
        except ValueError as exc:
            task_reasons.append(f"corrupted_event_log:{exc}")
    elif snap_path.is_file():
        task_reasons.append("missing_provenance:missing_event_log")

    if snap_path.is_file() and not snap_path.is_symlink():
        raw_snap, snap_err = _read_json_safe(snap_path)
        if snap_err:
            task_reasons.append(snap_err)
        elif isinstance(raw_snap, dict):
            if snap_obj is None:
                snap_obj = raw_snap
            # Check snapshot-level review_policy conflicts even if events exist
            raw_rp = (
                (raw_snap.get("route") or {}).get("review_policy")
                if isinstance(raw_snap.get("route"), dict)
                else None
            )
            if raw_rp is not None:
                try:
                    normalize_review_policy(raw_rp)
                except ValueError as exc:
                    task_reasons.append(f"schema_conflict:review_policy:{exc}")
            if raw_snap.get("provenance") is None and "provenance" in raw_snap:
                task_reasons.append("missing_provenance:explicit_null_provenance")

    if snap_obj is not None:
        tasks_by_id[tid] = snap_obj
        if snap_obj.get("schema") != "indraloom.task/v1":
            task_reasons.append(f"schema_conflict:task_schema:{snap_obj.get('schema')!r}")
        for req_prov in ("policy_digest", "context_digest", "intent_digest", "workflow_digest"):
            if not snap_obj.get(req_prov):
                task_reasons.append(f"missing_provenance:{req_prov}")

        route = snap_obj.get("route")
        if isinstance(route, dict):
            rp = route.get("review_policy")
            if rp is not None:
                try:
                    normalize_review_policy(rp)
                except ValueError as exc:
                    msg = f"schema_conflict:review_policy:{exc}"
                    if msg not in task_reasons:
                        task_reasons.append(msg)
            req_stages = route.get("required_stages") or []
            needs_rule_prov = any(
                st == "lifecycle:scope" or str(st).startswith("assurance:") for st in req_stages
            )
            rp_path = tdir / "rule_provenance.json"
            if rp_path.is_file() and not rp_path.is_symlink():
                rp_data, rp_err = _read_json_safe(rp_path)
                if rp_err:
                    task_reasons.append(f"missing_provenance:rule_provenance:{rp_err}")
                elif not isinstance(rp_data, dict):
                    task_reasons.append("missing_provenance:rule_provenance_not_dict")
                else:
                    try:
                        validate_contract(RULE_PROVENANCE_SCHEMA, rp_data)
                        body = {k: v for k, v in rp_data.items() if k != "table_digest"}
                        if rp_data.get("table_digest") != canon_digest(RULE_PROVENANCE_SCHEMA, body):
                            task_reasons.append("missing_provenance:rule_provenance_digest_mismatch")
                    except ValueError as exc:
                        task_reasons.append(f"schema_conflict:rule_provenance:{exc}")
            elif needs_rule_prov and (
                snap_obj.get("status") == "completed"
                or (snap_obj.get("stage_states") or {}).get("lifecycle:scope", {}).get("status")
                == "completed"
            ):
                task_reasons.append("missing_provenance:missing_rule_provenance")

        if snap_obj.get("status") == "completed" and not (
            snap_obj.get("completion_receipt_id") or snap_obj.get("completion_receipt_ref")
        ):
            task_reasons.append("missing_provenance:completed_without_receipt")

    # Inspect checkpoints
    cp_dir = tdir / "checkpoints"
    if cp_dir.is_dir() and not cp_dir.is_symlink():
        for cp_file in sorted(cp_dir.glob("*.json")):
            if cp_file.is_symlink():
                continue
            cp_raw = cp_file.read_bytes()
            cp_sha = _sha256_bytes(cp_raw)
            cp_obj, cp_err = _read_json_safe(cp_file)
            cp_reasons: list[str] = []
            if cp_err:
                cp_reasons.append(cp_err)
            elif not isinstance(cp_obj, dict):
                cp_reasons.append("malformed_checkpoint")
            else:
                if not cp_obj.get("checkpoint_digest") or not cp_obj.get("sha256"):
                    cp_reasons.append("missing_provenance:checkpoint_digest")
                if not cp_obj.get("actor"):
                    cp_reasons.append("missing_provenance:checkpoint_actor")
                rev_id = cp_obj.get("review_identity")
                if isinstance(rev_id, dict):
                    if rev_id.get("author") and rev_id.get("author") == rev_id.get("reviewer"):
                        cp_reasons.append("invalid_self_approval_review")
                if "review_policy" in cp_obj and cp_obj["review_policy"] is not None:
                    try:
                        normalize_review_policy(cp_obj["review_policy"])
                    except ValueError as exc:
                        cp_reasons.append(f"schema_conflict:review_policy:{exc}")
            if cp_reasons:
                items.append(
                    {
                        "status": "revalidate_required",
                        "promoted_to_approval": False,
                        "kind": "checkpoint",
                        "id": f"{tid}:{cp_file.stem}",
                        "task_id": tid,
                        "location": location,
                        "path": str(cp_file),
                        "sha256": cp_sha,
                        "reasons": cp_reasons,
                    }
                )

    # Inspect decisions for untrusted/proposal states on completed tasks
    dec_path = tdir / "decisions.json"
    if dec_path.is_file() and not dec_path.is_symlink():
        decs, dec_err = _read_json_safe(dec_path)
        if dec_err:
            task_reasons.append(dec_err)
        elif isinstance(decs, list):
            for dec in decs:
                if not isinstance(dec, dict):
                    continue
                if not dec.get("authority") or not dec.get("source"):
                    task_reasons.append(f"missing_provenance:decision_{dec.get('decision_id', '?')}")
                if (
                    snap_obj
                    and snap_obj.get("status") == "completed"
                    and dec.get("validity") in ("untrusted", "needs_confirmation")
                ):
                    task_reasons.append(f"untrusted_decision_in_completed_task:{dec.get('decision_id', '?')}")

    if task_reasons:
        sha = None
        if snap_path.is_file() and not snap_path.is_symlink():
            sha = _sha256_bytes(snap_path.read_bytes())
        elif events_path.is_file() and not events_path.is_symlink():
            sha = _sha256_bytes(events_path.read_bytes())
        items.append(
            {
                "status": "revalidate_required",
                "promoted_to_approval": False,
                "kind": "task",
                "id": tid,
                "task_id": tid,
                "location": location,
                "path": str(tdir),
                "sha256": sha,
                "reasons": list(dict.fromkeys(task_reasons)),
            }
        )
    return items


def _inspect_attestation_file(
    att_file: Path,
    *,
    location: str,
    cur_subject: str,
    cur_policy: str,
) -> dict[str, Any] | None:
    raw = att_file.read_bytes()
    sha = _sha256_bytes(raw)
    obj, err = _read_json_safe(att_file)
    reasons: list[str] = []
    if err:
        reasons.append(err)
    elif not isinstance(obj, dict):
        reasons.append("malformed_attestation_not_dict")
    else:
        stmt = obj.get("statement") if isinstance(obj.get("statement"), dict) else obj
        has_provenance = bool(
            stmt.get("provenance")
            or obj.get("provenance")
            or (stmt.get("issuer") and (obj.get("signature") or obj.get("sig") or stmt.get("signature")))
        )
        if not has_provenance:
            reasons.append("missing_provenance:attestation")
        if not stmt.get("issuer"):
            reasons.append("missing_provenance:issuer")
        subj = stmt.get("subject_digest") or stmt.get("subject")
        if isinstance(subj, str) and len(subj) == 64 and subj != cur_subject:
            reasons.append("subject_digest_mismatch")
        pol = stmt.get("policy_digest") or stmt.get("policy")
        if isinstance(pol, str) and len(pol) == 64 and pol != cur_policy:
            reasons.append("policy_digest_mismatch")
        if "review_policy" in stmt and stmt["review_policy"] is not None:
            try:
                normalize_review_policy(stmt["review_policy"])
            except ValueError as exc:
                reasons.append(f"schema_conflict:review_policy:{exc}")
    if not reasons:
        return None
    return {
        "status": "revalidate_required",
        "promoted_to_approval": False,
        "kind": "attestation",
        "id": att_file.stem,
        "location": location,
        "path": str(att_file),
        "sha256": sha,
        "reasons": reasons,
    }


def _inspect_all_state(
    root_res: Path,
    ext_root: Path,
    legacy_root: Path,
    *,
    ident: dict[str, Any],
    enforcement_info: dict[str, Any],
    anomalies: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    revalidate_items: list[dict[str, Any]] = list(anomalies)
    cur_subject = core_digest(dict(_inputs(root_res)))
    cur_policy = _current_policy_digest(root_res)
    tasks_by_id: dict[str, dict[str, Any]] = {}

    if enforcement_info.get("overlay_conflict"):
        revalidate_items.append(
            {
                "status": "revalidate_required",
                "promoted_to_approval": False,
                "kind": "config_policy",
                "id": "enforcement_overlay",
                "path": str(ext_root / "config"),
                "sha256": None,
                "reasons": [str(enforcement_info["overlay_conflict"])],
            }
        )
    for cfg_err in enforcement_info.get("config_errors") or []:
        revalidate_items.append(
            {
                "status": "revalidate_required",
                "promoted_to_approval": False,
                "kind": "config",
                "id": "config_parse",
                "path": str(root_res / "indraloom.toml"),
                "sha256": None,
                "reasons": [str(cfg_err)],
            }
        )

    # 1. Inspect tasks in external & legacy locations
    task_roots = [
        ("external", ext_root / "state" / "tasks"),
        ("external_legacy_layout", ext_root / "tasks"),
        ("legacy_indraloom", legacy_root / "state" / "tasks"),
        ("legacy_indraloom_tasks", legacy_root / "tasks"),
    ]
    receipt_candidates: list[tuple[Path, Any, str | None]] = []
    for loc, troot in task_roots:
        if not troot.is_dir() or troot.is_symlink():
            continue
        for tdir in sorted(troot.iterdir(), key=lambda p: p.name):
            if tdir.is_symlink() or not tdir.is_dir():
                continue
            revalidate_items.extend(_inspect_task_directory(tdir, location=loc, tasks_by_id=tasks_by_id))
            rdir = tdir / "receipts"
            if rdir.is_dir() and not rdir.is_symlink():
                for rf in sorted(rdir.glob("*.json")):
                    if not rf.is_symlink() and rf.is_file():
                        raw = rf.read_bytes()
                        parsed, _ = _read_json_safe(rf)
                        receipt_candidates.append((rf, parsed, _sha256_bytes(raw)))

    # 2. Inspect standalone receipts & store receipts
    for rdir in (ext_root / "receipts", legacy_root / "receipts"):
        if rdir.is_dir() and not rdir.is_symlink():
            for rf in sorted(rdir.glob("*.json")):
                if not rf.is_symlink() and rf.is_file():
                    raw = rf.read_bytes()
                    parsed, _ = _read_json_safe(rf)
                    receipt_candidates.append((rf, parsed, _sha256_bytes(raw)))

    for loc, sroot in (("external", ext_root / "store"), ("legacy_indraloom", legacy_root / "store")):
        meta_dir = sroot / "meta"
        blobs_dir = sroot / "blobs"
        if meta_dir.is_dir() and not meta_dir.is_symlink():
            for mf in sorted(meta_dir.glob("*.json")):
                if mf.is_symlink() or not mf.is_file():
                    continue
                meta_obj, meta_err = _read_json_safe(mf)
                if meta_err or not isinstance(meta_obj, dict):
                    revalidate_items.append(
                        {
                            "status": "revalidate_required",
                            "promoted_to_approval": False,
                            "kind": "store_meta",
                            "id": mf.stem,
                            "location": loc,
                            "path": str(mf),
                            "sha256": _sha256_bytes(mf.read_bytes()),
                            "reasons": [meta_err or "malformed_store_meta"],
                        }
                    )
                    continue
                if meta_obj.get("kind") == "receipt":
                    sha = str(meta_obj.get("sha256") or "")
                    bpath = blobs_dir / sha if sha else None
                    if bpath is None or not bpath.is_file() or bpath.is_symlink():
                        revalidate_items.append(
                            {
                                "status": "revalidate_required",
                                "promoted_to_approval": False,
                                "kind": "receipt",
                                "id": str(meta_obj.get("id") or mf.stem),
                                "location": loc,
                                "path": str(mf),
                                "sha256": sha or None,
                                "reasons": ["missing_receipt_blob"],
                            }
                        )
                    else:
                        braw = bpath.read_bytes()
                        parsed, _ = _read_json_safe(bpath)
                        receipt_candidates.append((bpath, parsed, _sha256_bytes(braw)))

    for rpath, rparsed, rsha in receipt_candidates:
        flagged = _inspect_receipt_record(
            rparsed,
            path=rpath,
            raw_sha256=rsha,
            ident=ident,
            cur_subject=cur_subject,
            cur_policy=cur_policy,
            tasks_by_id=tasks_by_id,
        )
        if flagged is not None:
            revalidate_items.append(flagged)

    # 3. Inspect legacy/external attestations without modifying or deleting them
    for loc, adir in (
        ("external", ext_root / "attestations"),
        ("legacy_indraloom", legacy_root / "attestations"),
    ):
        if not adir.is_dir() or adir.is_symlink():
            continue
        for af in sorted(adir.rglob("*.json")):
            if af.is_symlink() or not af.is_file():
                continue
            flagged_att = _inspect_attestation_file(
                af, location=loc, cur_subject=cur_subject, cur_policy=cur_policy
            )
            if flagged_att is not None:
                revalidate_items.append(flagged_att)

    # 4. Inspect standalone legacy review_policy.json files if present
    for cfg_dir in (ext_root / "config", legacy_root / "config", legacy_root):
        rp_file = cfg_dir / "review_policy.json"
        if rp_file.is_file() and not rp_file.is_symlink():
            raw_rp = rp_file.read_bytes()
            rp_obj, rp_err = _read_json_safe(rp_file)
            if rp_err:
                revalidate_items.append(
                    {
                        "status": "revalidate_required",
                        "promoted_to_approval": False,
                        "kind": "review_policy",
                        "id": "review_policy",
                        "path": str(rp_file),
                        "sha256": _sha256_bytes(raw_rp),
                        "reasons": [rp_err],
                    }
                )
            else:
                try:
                    normalize_review_policy(rp_obj)
                except ValueError as exc:
                    revalidate_items.append(
                        {
                            "status": "revalidate_required",
                            "promoted_to_approval": False,
                            "kind": "review_policy",
                            "id": "review_policy",
                            "path": str(rp_file),
                            "sha256": _sha256_bytes(raw_rp),
                            "reasons": [f"schema_conflict:review_policy:{exc}"],
                        }
                    )

    return revalidate_items


def _plan_migration_writes(
    root_res: Path,
    ext_root: Path,
    *,
    enforcement_info: dict[str, Any],
    inventory: list[dict[str, Any]],
    revalidate_items: list[dict[str, Any]],
    ident: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Compute exact v2.3.1 snapshot payload and planned file writes (never mutating evidence/attestations)."""
    mig_dir = ext_root / "migration" / "v2.3.1"
    snap_path = mig_dir / "state_snapshot.json"
    snap_pre_bytes = snap_path.read_bytes() if snap_path.is_file() and not snap_path.is_symlink() else None

    snapshot_obj = {
        "schema": MIGRATION_SNAPSHOT_SCHEMA,
        "from_version": "2.3",
        "to_version": "2.3.1",
        "repo_id": ident["repo_id"],
        "worktree_id": ident["worktree_id"],
        "canonical_root": ident["canonical_root"],
        "recorded_at": _now_utc_iso(),
        "enforcement": enforcement_info,
        "before_inventory": inventory,
        "revalidate_required_items": revalidate_items,
        "trust_elevation_performed": False,
    }
    snap_post_bytes = (json.dumps(snapshot_obj, indent=2, sort_keys=False, allow_nan=False) + "\n").encode(
        "utf-8"
    )
    planned_writes: list[dict[str, Any]] = [
        {
            "target_kind": "migration_snapshot",
            "rel_path": "migration/v2.3.1/state_snapshot.json",
            "abs_path": str(snap_path),
            "action": "update" if snap_pre_bytes is not None else "create",
            "preimage_sha256": _sha256_bytes(snap_pre_bytes) if snap_pre_bytes is not None else None,
            "postimage_sha256": _sha256_bytes(snap_post_bytes),
            "preimage_b64": (
                base64.b64encode(snap_pre_bytes).decode("ascii") if snap_pre_bytes is not None else None
            ),
            "post_bytes": snap_post_bytes,
            "mode": 0o600,
        }
    ]

    # Preserve/upgrade external policy.json cleanly when external state/runtime exists (never weakening!)
    pol_path = ext_root / "config" / "policy.json"
    pol_exists = pol_path.is_file() and not pol_path.is_symlink()
    if pol_exists or is_external_runtime(root_res):
        pol_pre_bytes = pol_path.read_bytes() if pol_exists else None
        existing_pol: dict[str, Any] = {}
        if pol_pre_bytes is not None:
            try:
                loaded = json.loads(pol_pre_bytes.decode("utf-8"))
                if isinstance(loaded, dict):
                    existing_pol = dict(loaded)
            except (UnicodeDecodeError, ValueError):
                existing_pol = {}
        preserved_enf = enforcement_info["mode"]
        cur_pol_enf = existing_pol.get("enforcement")
        if cur_pol_enf in _ENF_RANK and _ENF_RANK[cur_pol_enf] > _ENF_RANK[preserved_enf]:
            preserved_enf = str(cur_pol_enf)
        new_pol = {
            **existing_pol,
            "schema": "indraloom.external_policy/v1",
            "enforcement": preserved_enf,
            "migrated_to": "2.3.1",
        }
        pol_post_bytes = (json.dumps(new_pol, indent=2, sort_keys=False, allow_nan=False) + "\n").encode(
            "utf-8"
        )
        planned_writes.append(
            {
                "target_kind": "external_policy",
                "rel_path": "config/policy.json",
                "abs_path": str(pol_path),
                "action": "update" if pol_pre_bytes is not None else "create",
                "preimage_sha256": _sha256_bytes(pol_pre_bytes) if pol_pre_bytes is not None else None,
                "postimage_sha256": _sha256_bytes(pol_post_bytes),
                "preimage_b64": (
                    base64.b64encode(pol_pre_bytes).decode("ascii") if pol_pre_bytes is not None else None
                ),
                "post_bytes": pol_post_bytes,
                "mode": stat.S_IMODE(pol_path.stat().st_mode) if pol_exists else 0o600,
            }
        )

    return snapshot_obj, planned_writes


def _is_protected_evidence_path(path: Path, ext_root: Path, legacy_root: Path) -> bool:
    for base in (ext_root.resolve(), legacy_root.resolve()):
        try:
            rel = path.resolve(strict=False).relative_to(base)
        except ValueError:
            continue
        if rel.parts and rel.parts[0] in _EVIDENCE_PROTECTED_DIRS:
            return True
        if "tasks" in rel.parts or "store" in rel.parts or "attestations" in rel.parts:
            return True
    return False


def _verify_signed_downgrade_override(manifest: dict[str, Any], root_res: Path) -> bool:
    override = manifest.get("signed_downgrade_override")
    if not isinstance(override, dict):
        return False
    key_env = override.get("key_env")
    if not isinstance(key_env, str) or not key_env.strip():
        return False
    sig = override.get("signature")
    if not isinstance(sig, dict):
        return False
    payload = {
        "action": "migration_rollback_enforcement_downgrade",
        "manifest_digest": manifest.get("manifest_digest"),
        "target_enforcement": (manifest.get("enforcement_before") or {}).get("mode"),
        "canonical_root": str(root_res),
    }
    try:
        return bool(verify_record_signature(payload, sig, key_env=key_env))
    except ValueError:
        return False


def _run_rollback(
    root_res: Path,
    ext_root: Path,
    legacy_root: Path,
    ident: dict[str, Any],
    manifest_arg: Path | str,
) -> dict[str, Any]:
    mpath = Path(manifest_arg)
    if not mpath.is_absolute():
        mpath = root_res / mpath
    if mpath.is_symlink():
        raise ValueError(f"Refusing symlink rollback manifest: {mpath}")
    if not mpath.is_file():
        raise ValueError(f"Rollback manifest not found: {mpath}")

    manifest, merr = _read_json_safe(mpath)
    if merr or not isinstance(manifest, dict):
        raise ValueError(f"Invalid rollback manifest JSON: {merr or 'expected object'}")
    if manifest.get("schema") != MIGRATION_MANIFEST_SCHEMA:
        raise ValueError(f"Unsupported migration manifest schema: {manifest.get('schema')!r}")

    recorded_dig = manifest.get("manifest_digest")
    body = {k: v for k, v in manifest.items() if k not in ("manifest_digest", "signed_downgrade_override")}
    if not isinstance(recorded_dig, str) or canon_digest(MIGRATION_MANIFEST_SCHEMA, body) != recorded_dig:
        raise ValueError("Rollback manifest digest mismatch (tampered or corrupt manifest)")

    if manifest.get("repo_id") != ident["repo_id"] or manifest.get("worktree_id") != ident["worktree_id"]:
        raise ValueError("Rollback manifest repo_id/worktree_id mismatch")

    mig_lock_root = ext_root / "migration"
    with locked_dir(mig_lock_root):
        cur_enf = _detect_enforcement_state(root_res, ext_root)
        enf_before = (
            manifest.get("enforcement_before") if isinstance(manifest.get("enforcement_before"), dict) else {}
        )
        before_mode = enf_before.get("mode")
        before_v2 = enf_before.get("v2_assurance_mode")

        would_downgrade = False
        if before_mode in _ENF_RANK and _ENF_RANK[before_mode] < _ENF_RANK[cur_enf["mode"]]:
            would_downgrade = True
        if (
            cur_enf["v2_assurance_mode"] in _V2_RANK
            and before_v2 in _V2_RANK
            and _V2_RANK[before_v2] < _V2_RANK[cur_enf["v2_assurance_mode"]]
        ):
            would_downgrade = True

        changes = manifest.get("changes")
        if not isinstance(changes, list):
            raise ValueError("Rollback manifest missing changes list")

        for ch in changes:
            if not isinstance(ch, dict):
                raise ValueError("Invalid change entry in rollback manifest")
            rel_p = str(ch.get("rel_path") or "")
            if rel_p == "config/policy.json" or ch.get("target_kind") == "external_policy":
                pre_b64 = ch.get("preimage_b64")
                if isinstance(pre_b64, str):
                    try:
                        pre_pol = json.loads(base64.b64decode(pre_b64).decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        pre_pol = {}
                    pre_enf = pre_pol.get("enforcement") if isinstance(pre_pol, dict) else None
                    if pre_enf in _ENF_RANK and _ENF_RANK[pre_enf] < _ENF_RANK[cur_enf["mode"]]:
                        would_downgrade = True
                elif (
                    cur_enf["mode"] in ("local-enforce", "team-enforce")
                    and cur_enf.get("policy_file_enforcement") == cur_enf["mode"]
                ):
                    # Deleting policy.json would drop enforcement unless repo_toml enforces it
                    if cur_enf.get("repo_enforcement") not in ("local-enforce", "team-enforce"):
                        would_downgrade = True

        if would_downgrade and not _verify_signed_downgrade_override(manifest, root_res):
            raise ValueError(
                f"Refusing silent enforcement downgrade during rollback ({cur_enf['mode']} -> {before_mode}) "
                "without explicit signed override"
            )

        # Verify ALL postimage digests before mutating any file
        allowed_roots = (ext_root.resolve(), legacy_root.resolve(), root_res.resolve())
        validated_targets: list[tuple[dict[str, Any], Path]] = []
        for ch in changes:
            abs_raw = ch.get("abs_path")
            if not isinstance(abs_raw, str) or not abs_raw.strip():
                raise ValueError("Change entry missing abs_path")
            tpath = Path(abs_raw)
            if tpath.is_symlink():
                raise ValueError(f"Refusing symlink target during rollback: {tpath}")
            res_target = tpath.resolve(strict=False)
            if not any(res_target.is_relative_to(ar) for ar in allowed_roots):
                raise ValueError(f"Rollback target escapes allowed roots: {tpath}")
            if _is_protected_evidence_path(res_target, ext_root, legacy_root):
                raise ValueError(f"Rollback refuses to modify/delete protected evidence state: {tpath}")

            exp_post = ch.get("postimage_sha256")
            if not res_target.is_file():
                raise ValueError(f"Postimage missing for rollback verification: {ch.get('rel_path')}")
            cur_sha = _sha256_bytes(res_target.read_bytes())
            if cur_sha != exp_post:
                raise ValueError(
                    f"Postimage SHA-256 mismatch for {ch.get('rel_path')}: expected {exp_post}, got {cur_sha}"
                )
            validated_targets.append((ch, res_target))

        # Apply exact preimage restorations
        restored_files: list[dict[str, Any]] = []
        for ch, res_target in validated_targets:
            pre_sha = ch.get("preimage_sha256")
            if pre_sha is None:
                res_target.unlink()
                restored_files.append(
                    {"rel_path": ch.get("rel_path"), "action": "removed_created_file", "sha256": None}
                )
            else:
                pre_b64 = ch.get("preimage_b64")
                if not isinstance(pre_b64, str):
                    raise ValueError(f"Missing preimage bytes for {ch.get('rel_path')}")
                pre_bytes = base64.b64decode(pre_b64)
                if _sha256_bytes(pre_bytes) != pre_sha:
                    raise ValueError(f"Preimage SHA-256 mismatch for {ch.get('rel_path')}")
                mode = int(ch.get("mode", 0o600))
                atomic_write_bytes(res_target, pre_bytes, mode=mode)
                restored_files.append(
                    {"rel_path": ch.get("rel_path"), "action": "restored_preimage", "sha256": pre_sha}
                )

    return {
        "schema": MIGRATION_SCHEMA,
        "status": "rolled_back",
        "repo_id": ident["repo_id"],
        "worktree_id": ident["worktree_id"],
        "manifest_path": str(mpath),
        "manifest": manifest,
        "revalidate_required_items": list(manifest.get("revalidate_required_items") or []),
        "enforcement_preserved": True,
        "enforcement_before": enf_before,
        "enforcement_after": _detect_enforcement_state(root_res, ext_root),
        "restored_files": restored_files,
    }


def run_migration(
    root: Path,
    *,
    dry_run: bool = False,
    rollback: Path | str | None = None,
    out: Path | str | None = None,
) -> dict[str, Any]:
    """Inspect, apply, or roll back Indraloom state migration from v2.2/v2.3 to v2.3.1."""
    if dry_run and rollback is not None:
        raise ValueError("Cannot combine dry_run=True with rollback")

    root_res = Path(root).resolve(strict=True)
    if not root_res.is_dir():
        raise ValueError(f"Project root is not a directory: {root}")

    ident = resolve_repo_identity(root_res)
    ext_root = worktree_storage_root(root_res, create=False)
    legacy_root = root_res / ".indraloom"

    if rollback is not None:
        return _run_rollback(root_res, ext_root, legacy_root, ident, rollback)

    def _build_plan() -> tuple[
        dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]
    ]:
        enf = _detect_enforcement_state(root_res, ext_root)
        inv, anoms = _collect_inventory(root_res, ext_root, legacy_root)
        reval = _inspect_all_state(
            root_res,
            ext_root,
            legacy_root,
            ident=ident,
            enforcement_info=enf,
            anomalies=anoms,
        )
        _, planned_writes = _plan_migration_writes(
            root_res,
            ext_root,
            enforcement_info=enf,
            inventory=inv,
            revalidate_items=reval,
            ident=ident,
        )
        return (
            enf,
            inv,
            reval,
            planned_writes,
            {
                "mode": enf["mode"],
                "v2_assurance_mode": enf["v2_assurance_mode"],
            },
        )

    def _make_manifest(
        *,
        status: str,
        enf_before: dict[str, Any],
        enf_after: dict[str, Any],
        enforcement_preserved: bool,
        inventory: list[dict[str, Any]],
        reval: list[dict[str, Any]],
        planned_writes: list[dict[str, Any]],
    ) -> dict[str, Any]:
        changes_pub = [{k: v for k, v in item.items() if k != "post_bytes"} for item in planned_writes]
        manifest_body = {
            "schema": MIGRATION_MANIFEST_SCHEMA,
            "from_version": "2.3",
            "to_version": "2.3.1",
            "repo_id": ident["repo_id"],
            "worktree_id": ident["worktree_id"],
            "canonical_root": ident["canonical_root"],
            "created_at": _now_utc_iso(),
            "dry_run": bool(dry_run),
            "status": status,
            "enforcement_before": {
                "mode": enf_before["mode"],
                "v2_assurance_mode": enf_before["v2_assurance_mode"],
            },
            "enforcement_after": {
                "mode": enf_after["mode"],
                "v2_assurance_mode": enf_after["v2_assurance_mode"],
            },
            "enforcement_preserved": enforcement_preserved,
            "before_inventory": inventory,
            "before_inventory_digest": canon_digest("indraloom.migration.inventory.v1", inventory),
            "changes": changes_pub,
            "revalidate_required_items": reval,
            "snapshot_path": str(ext_root / "migration" / "v2.3.1" / "state_snapshot.json"),
            "preserved_evidence_dirs": sorted(_EVIDENCE_PROTECTED_DIRS),
            "rollback_instructions": {
                "command": f"indraloom migrate --root {ident['canonical_root']} --rollback <manifest_path>",
                "requires_manifest_digest": True,
                "requires_postimage_match": True,
                "refuses_enforcement_downgrade": True,
                "preserves_personal_evidence": ["store/", "tasks/", "attestations/"],
            },
        }
        return {
            **manifest_body,
            "manifest_digest": canon_digest(MIGRATION_MANIFEST_SCHEMA, manifest_body),
        }

    if dry_run:
        enf, inv, reval, planned_writes, enf_summary = _build_plan()
        enforcement_preserved = enf.get("overlay_conflict") is None
        status = "dry_run" if enforcement_preserved else "blocked"
        manifest = _make_manifest(
            status=status,
            enf_before=enf,
            enf_after=enf_summary,
            enforcement_preserved=enforcement_preserved,
            inventory=inv,
            reval=reval,
            planned_writes=planned_writes,
        )
        out_path_str: str | None = None
        if out is not None:
            out_p = Path(out)
            if not out_p.is_absolute():
                out_p = root_res / out_p
            if out_p.is_symlink():
                raise ValueError(f"Refusing symlink manifest output path: {out_p}")
            out_p.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(
                out_p,
                (json.dumps(manifest, indent=2, sort_keys=False, allow_nan=False) + "\n").encode("utf-8"),
            )
            out_path_str = str(out_p)
        return {
            "schema": MIGRATION_SCHEMA,
            "status": status,
            "repo_id": ident["repo_id"],
            "worktree_id": ident["worktree_id"],
            "manifest_path": out_path_str,
            "manifest": manifest,
            "revalidate_required_items": reval,
            "enforcement_preserved": enforcement_preserved,
            "enforcement_before": enf_summary,
            "enforcement_after": enf_summary,
        }

    # Apply mode: acquire locked_dir over migration root to exclude concurrent writers
    mig_lock_root = ext_root / "migration"
    with locked_dir(mig_lock_root):
        _ensure_private_dir(mig_lock_root / "v2.3.1", stop_at=external_roots()["state"])
        enf, inv, reval, planned_writes, enf_before_summary = _build_plan()
        if enf.get("overlay_conflict"):
            manifest = _make_manifest(
                status="blocked",
                enf_before=enf,
                enf_after=enf_before_summary,
                enforcement_preserved=False,
                inventory=inv,
                reval=reval,
                planned_writes=[],
            )
            return {
                "schema": MIGRATION_SCHEMA,
                "status": "blocked",
                "repo_id": ident["repo_id"],
                "worktree_id": ident["worktree_id"],
                "manifest_path": None,
                "manifest": manifest,
                "revalidate_required_items": reval,
                "enforcement_preserved": False,
                "enforcement_before": enf_before_summary,
                "enforcement_after": enf_before_summary,
            }

        for item in planned_writes:
            target = Path(item["abs_path"])
            if _is_protected_evidence_path(target, ext_root, legacy_root):
                raise ValueError(f"Refusing to mutate protected evidence path: {target}")
            atomic_write_bytes(target, item["post_bytes"], mode=int(item["mode"]))

        enf_after = _detect_enforcement_state(root_res, ext_root)
        enf_after_summary = {
            "mode": enf_after["mode"],
            "v2_assurance_mode": enf_after["v2_assurance_mode"],
        }
        preserved = _ENF_RANK[enf_after["mode"]] >= _ENF_RANK[enf["mode"]] and (
            enf.get("v2_assurance_mode") is None
            or (
                enf_after.get("v2_assurance_mode") in _V2_RANK
                and _V2_RANK[enf_after["v2_assurance_mode"]] >= _V2_RANK[enf["v2_assurance_mode"]]
            )
        )
        manifest = _make_manifest(
            status="migrated" if preserved else "blocked",
            enf_before=enf,
            enf_after=enf_after_summary,
            enforcement_preserved=preserved,
            inventory=inv,
            reval=reval,
            planned_writes=planned_writes,
        )

        target_manifest_path = (
            (Path(out) if Path(out).is_absolute() else (root_res / out))
            if out is not None
            else (mig_lock_root / "v2.3.1" / "manifest.json")
        )
        if target_manifest_path.is_symlink():
            raise ValueError(f"Refusing symlink manifest output path: {target_manifest_path}")
        atomic_write_json(target_manifest_path, manifest)

        return {
            "schema": MIGRATION_SCHEMA,
            "status": "migrated" if preserved else "blocked",
            "repo_id": ident["repo_id"],
            "worktree_id": ident["worktree_id"],
            "manifest_path": str(target_manifest_path),
            "manifest": manifest,
            "revalidate_required_items": reval,
            "enforcement_preserved": preserved,
            "enforcement_before": enf_before_summary,
            "enforcement_after": enf_after_summary,
        }
