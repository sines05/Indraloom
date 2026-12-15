"""Verification attestations and fail-closed audit checks."""

from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading

from .core import digest, require_pass

_NONCE_LOCK = threading.Lock()


class _ExpiredOrInvalidTimestampError(ValueError):
    """Raised when an attestation or report timestamp is missing, invalid, or outside the freshness window."""

    def __init__(
        self,
        message: str,
        *,
        age_seconds: float | None = None,
        max_age_seconds: int | None = None,
    ) -> None:
        super().__init__(message)
        self.age_seconds = age_seconds
        self.max_age_seconds = max_age_seconds


def _parse_iso8601_utc(raw: object, field: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise _ExpiredOrInvalidTimestampError(f"Missing {field}")
    s = raw.strip()
    if "T" not in s and "t" not in s and " " not in s:
        raise _ExpiredOrInvalidTimestampError(f"Invalid ISO-8601 timestamp for {field}: {raw!r}")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        raise _ExpiredOrInvalidTimestampError(f"Invalid ISO-8601 timestamp for {field}: {raw!r}") from exc
    if dt.tzinfo is None:
        raise _ExpiredOrInvalidTimestampError(
            f"Timezone-aware ISO-8601 timestamp required for {field}: {raw!r}"
        )
    return dt.astimezone(timezone.utc)


def _normalize_now_utc(now_utc: datetime | None) -> datetime:
    if now_utc is None:
        return datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        return now_utc.replace(tzinfo=timezone.utc)
    return now_utc.astimezone(timezone.utc)


def _validate_payload_timestamps(
    payload: dict,
    report_obj: dict,
    *,
    check_age: bool,
    max_age_seconds: int,
    now_utc: datetime | None,
    skew_tolerance: int,
) -> None:
    report_exec_raw = report_obj.get("executed_at_utc")
    payload_exec_raw = payload.get("executed_at_utc")
    report_exec_dt = _parse_iso8601_utc(report_exec_raw, "report executed_at_utc")
    payload_exec_dt = _parse_iso8601_utc(payload_exec_raw, "executed_at_utc")
    if payload_exec_raw != report_exec_raw or payload_exec_dt != report_exec_dt:
        raise ValueError("Attestation executed_at_utc does not match report")
    att_dt = _parse_iso8601_utc(payload.get("timestamp_utc"), "timestamp_utc")

    if not check_age:
        return
    if max_age_seconds < 0:
        raise ValueError("max_age_seconds must be non-negative")
    if skew_tolerance < 0:
        raise ValueError("skew_tolerance must be non-negative")

    now = _normalize_now_utc(now_utc)
    exec_age_s = (now - payload_exec_dt).total_seconds()
    if exec_age_s > max_age_seconds or (payload_exec_dt - now).total_seconds() > skew_tolerance:
        raise _ExpiredOrInvalidTimestampError(
            f"Execution timestamp age {exec_age_s:.1f}s outside allowed window",
            age_seconds=exec_age_s,
            max_age_seconds=max_age_seconds,
        )

    att_age_s = (now - att_dt).total_seconds()
    if att_age_s > max_age_seconds or (att_dt - now).total_seconds() > skew_tolerance:
        raise _ExpiredOrInvalidTimestampError(
            f"Attestation age {att_age_s:.1f}s outside allowed window",
            age_seconds=att_age_s,
            max_age_seconds=max_age_seconds,
        )

    run_id = str(payload.get("run") or "")
    m_run = re.match(r"^(\d{8}T\d{6})", run_id)
    if m_run:
        try:
            run_dt = datetime.strptime(m_run.group(1), "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise _ExpiredOrInvalidTimestampError(
                f"Invalid run timestamp prefix in run ID {run_id!r}"
            ) from exc
        run_age_s = (now - run_dt).total_seconds()
        if run_age_s > max_age_seconds or (run_dt - now).total_seconds() > skew_tolerance:
            raise _ExpiredOrInvalidTimestampError(
                f"Execution run age {run_age_s:.1f}s outside allowed window",
                age_seconds=run_age_s,
                max_age_seconds=max_age_seconds,
            )


def _read_nonce_store_unlocked(store_path: Path) -> set[str]:
    if not store_path.exists():
        return set()
    if store_path.is_symlink():
        raise ValueError("Refusing symlink in nonce_store_path")
    raw = store_path.read_text(encoding="utf-8")
    if not raw.strip():
        return set()
    data = json.loads(raw)
    if isinstance(data, dict) and isinstance(data.get("nonces"), list):
        items = data["nonces"]
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("Malformed persistent nonce store")
    if not all(isinstance(x, str) for x in items):
        raise ValueError("Malformed persistent nonce store entries")
    return set(items)


def _write_nonce_store_unlocked(store_path: Path, nonces: set[str]) -> None:
    store_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema": 1, "nonces": sorted(nonces)}
    with tempfile.NamedTemporaryFile(dir=store_path.parent, delete=False, mode="w", encoding="utf-8") as tmp:
        tmp.write(json.dumps(payload, indent=2, allow_nan=False) + "\n")
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp_path = Path(tmp.name)
    tmp_path.replace(store_path)


def _hmac_sha256_hex(secret: str, payload: dict) -> str:
    return hmac.new(secret.encode("utf-8"), _canonical(payload), hashlib.sha256).hexdigest()


def _git_head(root: Path) -> str | None:
    if not (root / ".git").exists():
        return None
    try:
        res = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, timeout=10)
        if res.returncode == 0:
            return res.stdout.decode().strip() or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("utf-8")


def default_nonce_store_path(root: Path) -> Path:
    """Return the default persistent nonce store path outside checkout in external mode."""
    from .storage import resolve_write_target

    return resolve_write_target(root, category="state", rel_path="nonces.json", write_class="internal")


def _infer_out_write_class(root: Path, out: Path) -> str:
    if not out.is_absolute():
        return "internal" if (out.parts and out.parts[0] == ".indraloom") else "explicit_deliverable"
    abs_out = Path(os.path.abspath(out))
    root_res = Path(root).resolve()
    if abs_out.is_relative_to(root_res):
        rel = abs_out.relative_to(root_res)
        return "internal" if (rel.parts and rel.parts[0] == ".indraloom") else "explicit_deliverable"
    return "internal"


def _resolve_read_attestation(root: Path, attestation_path: Path) -> Path:
    from .storage import is_external_runtime

    root_res = Path(root).resolve()
    if is_external_runtime(root_res):
        if not attestation_path.is_absolute() and attestation_path.parts[:1] == (".indraloom",):
            return _safe_out(root_res, attestation_path, write_class="internal")
        abs_att = Path(os.path.abspath(attestation_path))
        if abs_att.is_relative_to(root_res) and abs_att.relative_to(root_res).parts[:1] == (".indraloom",):
            return _safe_out(root_res, attestation_path, write_class="internal")
    target = attestation_path if attestation_path.is_absolute() else (root_res / attestation_path)
    if target.is_symlink():
        raise ValueError("Refusing symlink in attestation input path")
    resolved = target.resolve()
    if resolved != target.parent.resolve() / target.name:
        raise ValueError("Refusing symlink in attestation input path")
    return resolved


def _safe_out(
    root: Path,
    out: Path,
    *,
    write_class: str = "internal",
    export_consent: bool = False,
) -> Path:
    from .storage import is_external_runtime, resolve_write_target

    root_res = Path(root).resolve()
    if is_external_runtime(root_res):
        if not out.is_absolute():
            if out.parts and out.parts[0] == ".indraloom":
                cat = out.parts[1] if len(out.parts) >= 2 else "state"
                target = resolve_write_target(root_res, category=cat, rel_path=out, write_class="internal")
            elif write_class == "explicit_deliverable":
                target = resolve_write_target(
                    root_res,
                    category="deliverable",
                    rel_path=out,
                    write_class="explicit_deliverable",
                    export_consent=export_consent,
                )
            else:
                target = resolve_write_target(
                    root_res, category="state", rel_path=out, write_class=write_class
                )
        else:
            abs_out = Path(os.path.abspath(out))
            if abs_out.is_relative_to(root_res):
                rel = abs_out.relative_to(root_res)
                if rel.parts and rel.parts[0] == ".indraloom":
                    cat = rel.parts[1] if len(rel.parts) >= 2 else "state"
                    target = resolve_write_target(
                        root_res, category=cat, rel_path=rel, write_class="internal"
                    )
                elif write_class == "explicit_deliverable":
                    target = resolve_write_target(
                        root_res,
                        category="deliverable",
                        rel_path=rel,
                        write_class="explicit_deliverable",
                        export_consent=export_consent,
                    )
                else:
                    target = resolve_write_target(
                        root_res, category="state", rel_path=rel, write_class=write_class
                    )
            else:
                target = out
        if target.exists() and target.is_symlink():
            raise ValueError("Refusing symlink in attestation output path")
        resolved = target.resolve()
        if resolved != target.parent.resolve() / target.name:
            raise ValueError("Refusing symlink in attestation output path")
        return resolved

    target = out if out.is_absolute() else (root_res / out)
    if target.exists() and target.is_symlink():
        raise ValueError("Refusing symlink in attestation output path")
    resolved = target.resolve()
    if resolved != target.parent.resolve() / target.name:
        raise ValueError("Refusing symlink in attestation output path")
    return resolved


def attest(
    root: Path,
    report_path: str,
    key_env: str | None = None,
    out: Path | None = None,
    *,
    export_consent: bool = False,
) -> dict:
    """Create a tamper-evident attestation for a fresh full passing report."""
    from .core import resolve_report_path

    root = root.resolve()
    require_pass(root, report_path)
    report_file, run_ref = resolve_report_path(root, report_path)
    report = json.loads(report_file.read_text(encoding="utf-8"))
    executed_at_raw = report.get("executed_at_utc")
    _parse_iso8601_utc(executed_at_raw, "executed_at_utc")
    with report_file.open("rb") as stream:
        report_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()

    rep_disp = (
        report_file.relative_to(root).as_posix()
        if report_file.is_relative_to(root)
        else (run_ref if run_ref.startswith("store:") else f".indraloom/runs/{report['run']}/report.json")
    )
    payload = {
        "schema": 1,
        "run": report["run"],
        "report_path": rep_disp,
        "report_sha256": report_sha256,
        "policy_sha256": report["plan"]["policy"],
        "subject_sha256": report["plan"]["subject"],
        "plan_digest": report["plan"]["digest"],
        "scope": report["plan"]["scope"],
        "decision_status": report["decision"]["status"],
        "git_head": _git_head(root),
        "executed_at_utc": executed_at_raw,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    record = {"payload": payload, "payload_sha256": digest(payload)}

    if key_env is not None:
        if not key_env.strip():
            raise ValueError("Expected nonblank key environment variable name")
        secret = os.environ.get(key_env, "")
        if not secret:
            raise ValueError(f"Signing secret missing in environment variable {key_env!r}")
        record["signature"] = {
            "alg": "hmac-sha256",
            "key_env": key_env,
            "value": _hmac_sha256_hex(secret, payload),
        }

    if out is not None:
        dest = _safe_out(
            root,
            out,
            write_class=_infer_out_write_class(root, out),
            export_consent=export_consent,
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False, mode="w", encoding="utf-8") as tmp:
            tmp.write(json.dumps(record, indent=2, allow_nan=False) + "\n")
            tmp_path = Path(tmp.name)
        tmp_path.replace(dest)
        record["written_to"] = str(dest)
    return record


def sign_record_payload(payload: dict, key_env: str) -> dict:
    """Compute an HMAC-SHA256 signature envelope for an assurance payload."""
    if not isinstance(key_env, str) or not key_env.strip():
        raise ValueError("Expected nonblank key environment variable name")
    secret = os.environ.get(key_env, "")
    if not secret:
        raise ValueError(f"Signing secret missing in environment variable {key_env!r}")
    return {"alg": "hmac-sha256", "key_env": key_env, "value": _hmac_sha256_hex(secret, payload)}


def verify_record_signature(payload: dict, signature: object, *, key_env: str | None = None) -> bool:
    """Verify an HMAC-SHA256 signature envelope over a canonical assurance payload."""
    if not isinstance(signature, dict) or signature.get("alg") != "hmac-sha256":
        raise ValueError("Missing or unsupported HMAC signature")
    env_name = key_env or signature.get("key_env", "")
    if not isinstance(env_name, str) or not env_name.strip():
        raise ValueError("Verification key_env missing")
    secret = os.environ.get(env_name, "")
    if not secret:
        raise ValueError(f"Verification secret missing in environment variable {env_name!r}")
    expected = _hmac_sha256_hex(secret, payload)
    if not hmac.compare_digest(expected, str(signature.get("value", ""))):
        raise ValueError("Assurance HMAC signature mismatch")
    return True


def verify_attestation(
    root: Path,
    attestation_path: Path,
    *,
    expected_report: str | Path | None = None,
    key_env: str | None = None,
    policy_pin: str | None = None,
    require_fresh: bool = True,
    max_age_seconds: int = 3600,
    now_utc: datetime | None = None,
    skew_tolerance: int = 60,
) -> dict:
    """Verify an attestation payload, report binding, optional HMAC signature, policy pin, and run freshness."""
    root = root.resolve()
    att_file = _resolve_read_attestation(root, attestation_path)
    att_resolved = att_file.resolve(strict=True)
    record = json.loads(att_resolved.read_text(encoding="utf-8"))
    if not isinstance(record, dict) or not isinstance(record.get("payload"), dict):
        raise ValueError("Malformed attestation record")
    payload = record["payload"]
    if digest(payload) != record.get("payload_sha256"):
        raise ValueError("Attestation payload digest mismatch")
    if policy_pin is not None and payload.get("policy_sha256") != policy_pin:
        raise ValueError("Attestation policy_sha256 does not match --policy-pin")

    sig = record.get("signature")
    if key_env is not None or sig is not None:
        if not isinstance(sig, dict) or sig.get("alg") != "hmac-sha256":
            raise ValueError("Missing or unsupported HMAC signature")
        env_name = key_env or sig.get("key_env", "")
        secret = os.environ.get(env_name, "")
        if not secret:
            raise ValueError(f"Verification secret missing in environment variable {env_name!r}")
        expected = hmac.new(secret.encode("utf-8"), _canonical(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, str(sig.get("value", ""))):
            raise ValueError("Attestation HMAC signature mismatch")

    from .core import resolve_report_path

    report_rel = payload.get("report_path")
    if not isinstance(report_rel, str):
        raise ValueError("Missing report_path in attestation")
    report_file, _ = resolve_report_path(root, report_rel)
    actual_sha = hashlib.sha256(report_file.read_bytes()).hexdigest()
    if actual_sha != payload.get("report_sha256"):
        raise ValueError("Referenced report digest mismatch")
    report_obj = json.loads(report_file.read_text(encoding="utf-8"))
    if not isinstance(report_obj, dict):
        raise ValueError("Malformed referenced report")

    if expected_report is not None:
        expected_file, _ = resolve_report_path(root, str(expected_report))
        expected_sha = hashlib.sha256(expected_file.read_bytes()).hexdigest()
        expected_obj = json.loads(expected_file.read_text(encoding="utf-8"))
        expected_plan = expected_obj.get("plan", {}) if isinstance(expected_obj, dict) else {}
        if (
            report_file != expected_file
            or payload.get("report_sha256") != expected_sha
            or actual_sha != expected_sha
            or payload.get("run") != expected_obj.get("run")
            or payload.get("policy_sha256") != expected_plan.get("policy")
            or payload.get("plan_digest") != expected_plan.get("digest")
        ):
            raise ValueError("Attestation does not match the audited report")

    _validate_payload_timestamps(
        payload,
        report_obj,
        check_age=require_fresh,
        max_age_seconds=max_age_seconds,
        now_utc=now_utc,
        skew_tolerance=skew_tolerance,
    )

    if require_fresh:
        require_pass(root, report_rel)

    return {
        "status": "pass",
        "run": payload.get("run"),
        "report_sha256": actual_sha,
        "policy_sha256": payload.get("policy_sha256"),
        "executed_at_utc": payload.get("executed_at_utc"),
        "signed": sig is not None,
    }


def attest_bundle(
    root: Path,
    report_path: str,
    *,
    key_env: str | None = None,
    pins: dict | None = None,
    out: Path | None = None,
    export_intoto: bool = False,
    export_consent: bool = False,
) -> dict:
    """Create a pinned verification attestation with optional explicit-key HMAC and in-toto v1 export."""
    root = root.resolve()
    base = attest(root, report_path, key_env=None, out=None)
    payload = dict(base["payload"])
    if pins:
        payload["pins"] = dict(pins)
    payload_sha256 = digest(payload)
    record: dict = {"payload": payload, "payload_sha256": payload_sha256}

    if key_env is not None:
        if not key_env.strip():
            raise ValueError("Expected nonblank key environment variable name")
        secret = os.environ.get(key_env, "")
        if not secret:
            raise ValueError(f"Signing secret missing in environment variable {key_env!r}")
        record["signature"] = {
            "alg": "hmac-sha256",
            "key_env": key_env,
            "key_source": {"type": "env", "name": key_env},
            "value": _hmac_sha256_hex(secret, payload),
        }

    if export_intoto:
        record["in_toto_statement"] = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": payload["report_path"],
                    "digest": {"sha256": payload["report_sha256"]},
                }
            ],
            "predicateType": "https://indraloom.dev/assurance/v2",
            "predicate": payload,
        }

    if out is not None:
        dest = _safe_out(
            root,
            out,
            write_class=_infer_out_write_class(root, out),
            export_consent=export_consent,
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False, mode="w", encoding="utf-8") as tmp:
            tmp.write(json.dumps(record, indent=2, allow_nan=False) + "\n")
            tmp_path = Path(tmp.name)
        tmp_path.replace(dest)
        record["written_to"] = str(dest)
    return record


def verify_bound_job_receipts(
    expected_policy: dict | None,
    job_receipts: dict[str, dict] | list[dict] | None,
    *,
    target_digest: str | None = None,
    target_subject_digest: str | None = None,
) -> dict:
    """Read-only aggregator/verifier validating bound per-job release receipts on the same target."""
    from .assurance.drt import RELEASE_BUDGET, verify_drt_receipt

    policy = dict(expected_policy or {})
    mandatory_jobs = [str(j) for j in (policy.get("mandatory_jobs") or ())]
    drt_budget = policy.get("drt_budget")
    require_browser = bool(policy.get("require_browser", False))
    required_tlc_configs = [str(c) for c in (policy.get("required_tlc_configs") or ())]
    required_slices = [str(s) for s in (policy.get("required_slices") or ())]
    require_z3_live = bool(policy.get("require_z3_live", False))
    require_proof_binding = bool(policy.get("require_proof_receipt_binding", False))

    if job_receipts is None:
        return {
            "valid": False,
            "status": "fail",
            "reason": "missing_job_receipts",
            "reasons": ["missing_job_receipts"],
            "missing_jobs": mandatory_jobs,
            "summary": "Release verification requires bound job_receipts",
        }

    receipt_map: dict[str, dict] = {}
    if isinstance(job_receipts, dict):
        for k, v in job_receipts.items():
            if not isinstance(k, str) or not isinstance(v, dict):
                return {
                    "valid": False,
                    "status": "fail",
                    "reason": "malformed_job_receipt",
                    "reasons": ["malformed_job_receipt"],
                    "summary": "Each job receipt entry must map string job_id to dict",
                }
            if v.get("job_id") is not None and v.get("job_id") != k:
                return {
                    "valid": False,
                    "status": "fail",
                    "reason": "malformed_job_receipt",
                    "reasons": [f"job_id_mismatch:{k}!={v.get('job_id')}"],
                    "summary": f"Job receipt key {k!r} mismatches receipt.job_id {v.get('job_id')!r}",
                }
            receipt_map[k] = v
    elif isinstance(job_receipts, list):
        for item in job_receipts:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("job_id"), str)
                or not item["job_id"].strip()
            ):
                return {
                    "valid": False,
                    "status": "fail",
                    "reason": "malformed_job_receipt",
                    "reasons": ["malformed_job_receipt"],
                    "summary": "Each job receipt list item must be a dict with non-empty job_id",
                }
            jid = item["job_id"]
            if jid in receipt_map:
                return {
                    "valid": False,
                    "status": "fail",
                    "reason": "duplicate_job_receipt",
                    "reasons": [f"duplicate_job_receipt:{jid}"],
                    "summary": f"Duplicate job receipt for {jid!r}",
                }
            receipt_map[jid] = item
    else:
        return {
            "valid": False,
            "status": "fail",
            "reason": "missing_job_receipts",
            "reasons": ["job_receipts must be dict or list"],
            "missing_jobs": mandatory_jobs,
            "summary": "job_receipts must be a mapping or list of receipt dicts",
        }

    if not receipt_map:
        return {
            "valid": False,
            "status": "fail",
            "reason": "missing_job_receipts",
            "reasons": ["empty_job_receipts"],
            "missing_jobs": mandatory_jobs,
            "summary": "No job receipts provided",
        }

    reasons: list[str] = []
    seen_target_digest = target_digest
    seen_subject_digest = target_subject_digest

    for jid, rcpt in receipt_map.items():
        if (
            jid == "doctor"
            or rcpt.get("kind") == "doctor"
            or rcpt.get("evidence_type") == "doctor"
            or rcpt.get("source") == "doctor"
        ):
            return {
                "valid": False,
                "status": "fail",
                "reason": "doctor_not_a_release_receipt",
                "reasons": ["doctor_not_a_release_receipt"],
                "summary": "doctor tool discovery output is never accepted as a release verification receipt",
            }

        if "receipt_digest" in rcpt:
            body = {k: v for k, v in rcpt.items() if k not in ("receipt_digest", "signature")}
            if rcpt.get("receipt_digest") != digest(body):
                return {
                    "valid": False,
                    "status": "fail",
                    "reason": "job_receipt_digest_mismatch",
                    "reasons": [f"job_receipt_digest_mismatch:{jid}"],
                    "summary": f"Tampered receipt_digest on job {jid!r}",
                }

        if rcpt.get("external_attestation") is True:
            sig = rcpt.get("signature")
            if rcpt.get("attestation_mode") != "configured_hmac" or not isinstance(sig, dict):
                return {
                    "valid": False,
                    "status": "fail",
                    "reason": "unsigned_external_attestation_claim",
                    "reasons": [f"unsigned_external_attestation_claim:{jid}"],
                    "summary": f"Job {jid!r} claimed external_attestation without configured HMAC signature",
                }

        r_td = rcpt.get("target_digest")
        if not isinstance(r_td, str) or not r_td.strip():
            return {
                "valid": False,
                "status": "fail",
                "reason": "target_digest_mismatch",
                "reasons": [f"missing_target_digest:{jid}"],
                "summary": f"Job {jid!r} missing target_digest binding",
            }
        if seen_target_digest is None:
            seen_target_digest = r_td
        elif r_td != seen_target_digest:
            return {
                "valid": False,
                "status": "fail",
                "reason": "target_digest_mismatch",
                "reasons": [f"target_digest_mismatch:{jid}"],
                "expected": seen_target_digest,
                "actual": r_td,
                "summary": f"Job {jid!r} bound to mismatched target_digest",
            }

        r_sd = rcpt.get("target_subject_digest")
        if seen_subject_digest is not None:
            if r_sd != seen_subject_digest:
                return {
                    "valid": False,
                    "status": "fail",
                    "reason": "target_digest_mismatch",
                    "reasons": [f"target_subject_digest_mismatch:{jid}"],
                    "expected": seen_subject_digest,
                    "actual": r_sd,
                    "summary": f"Job {jid!r} bound to mismatched target_subject_digest",
                }
        elif isinstance(r_sd, str) and r_sd.strip():
            seen_subject_digest = r_sd

    missing_jobs = [job for job in mandatory_jobs if job not in receipt_map]
    if missing_jobs:
        return {
            "valid": False,
            "status": "fail",
            "reason": "skipped_mandatory_job",
            "missing_jobs": missing_jobs,
            "reasons": [f"missing_mandatory_job:{j}" for j in missing_jobs],
            "summary": f"Mandatory jobs did not produce receipts: {', '.join(missing_jobs)}",
        }

    for jid in mandatory_jobs or sorted(receipt_map):
        rcpt = receipt_map[jid]
        st = rcpt.get("status")
        if st == "skipped":
            return {
                "valid": False,
                "status": "fail",
                "reason": "skipped_mandatory_job",
                "missing_jobs": [jid],
                "reasons": [f"skipped_mandatory_job:{jid}"],
                "summary": f"Mandatory job {jid!r} was skipped",
            }
        if st != "pass":
            rcpt_reason = rcpt.get("reason")
            if isinstance(rcpt_reason, str) and rcpt_reason.strip():
                reasons.append(rcpt_reason)
            reasons.append(f"job_failed:{jid}:{st}")
            if jid == "lean_proof_and_m3_drt":
                ev_fail = rcpt.get("evidence") if isinstance(rcpt.get("evidence"), dict) else {}
                drt_obs = ev_fail.get("drt_receipt") or ev_fail.get("observed_receipt")
                if isinstance(drt_obs, dict):
                    exp_budget = drt_budget if isinstance(drt_budget, dict) else RELEASE_BUDGET
                    drt_chk = verify_drt_receipt(exp_budget, drt_obs, expected_scope="release")
                    for r in drt_chk.get("reasons", []):
                        if r not in reasons:
                            reasons.append(r)
            continue

        ev = rcpt.get("evidence") if isinstance(rcpt.get("evidence"), dict) else {}

        if jid == "lean_proof_and_m3_drt":
            if require_proof_binding:
                prd = ev.get("proof_receipt_digest")
                if not isinstance(prd, str) or len(prd) != 64:
                    reasons.append("missing_proof_receipt_digest")
                if ev.get("m3_verified") is not True:
                    reasons.append("m3_provenance_not_verified")
            drt_obs = ev.get("drt_receipt") or ev.get("observed_receipt")
            exp_budget = drt_budget if isinstance(drt_budget, dict) else RELEASE_BUDGET
            drt_chk = verify_drt_receipt(exp_budget, drt_obs, expected_scope="release")
            if not drt_chk["valid"]:
                reasons.extend(drt_chk["reasons"])

        elif jid == "tlc_recovery" and required_tlc_configs:
            cfgs = ev.get("configs") if isinstance(ev.get("configs"), dict) else {}
            for cfg_name in required_tlc_configs:
                c_info = cfgs.get(cfg_name)
                if (
                    not isinstance(c_info, dict)
                    or c_info.get("status") != "pass"
                    or not isinstance(c_info.get("distinct"), int)
                    or c_info.get("distinct", 0) <= 0
                ):
                    reasons.append(f"tlc_config_unverified:{cfg_name}")

        elif jid == "z3_smt_live" and require_z3_live:
            if ev.get("doctor_only") or ev.get("mode") == "version_probe_only":
                reasons.append("z3_doctor_only_forbidden")
            elif type(ev.get("queries_executed")) is not int or ev.get("queries_executed", 0) < 1:
                reasons.append("z3_no_live_query_executed")

        elif jid == "vertical_slices" and required_slices:
            slices = ev.get("slices") if isinstance(ev.get("slices"), dict) else {}
            for sl_name in required_slices:
                s_info = slices.get(sl_name)
                if (
                    not isinstance(s_info, dict)
                    or s_info.get("status") != "pass"
                    or s_info.get("profile") != "release"
                    or s_info.get("release_eligible") is not True
                ):
                    reasons.append(f"vertical_slice_unverified:{sl_name}")

        elif jid == "browser_and_mutation":
            if require_browser and (
                ev.get("browser_verified") is not True or ev.get("journey_verified") is not True
            ):
                reasons.append("browser_not_verified")
            if type(ev.get("mutation_killed")) is not int or ev.get("mutation_killed", 0) < 1:
                reasons.append("mutation_suite_not_verified")

        elif jid == "root_release_verify":
            if ev.get("profile") != "release" or ev.get("release_eligible") is not True:
                reasons.append("root_release_verify_not_eligible")

        elif jid == "packaging":
            if ev.get("wheel_built") is not True or ev.get("sdist_built") is not True:
                reasons.append("packaging_artifacts_missing")

        elif jid == "policy_approvals":
            if ev.get("policy_mode") != "enforce" or ev.get("unbound_required_obligations"):
                reasons.append("policy_approvals_unmet")

    if reasons:
        first = reasons[0].split(":", 1)[0] if ":" in reasons[0] else reasons[0]
        return {
            "valid": False,
            "status": "fail",
            "reason": first,
            "reasons": reasons,
            "target_digest": seen_target_digest,
            "target_subject_digest": seen_subject_digest,
            "summary": "; ".join(reasons),
        }

    return {
        "valid": True,
        "status": "pass",
        "reason": "all_job_receipts_verified",
        "reasons": [],
        "verified_jobs": list(mandatory_jobs or sorted(receipt_map)),
        "target_digest": seen_target_digest,
        "target_subject_digest": seen_subject_digest,
        "summary": f"Verified {len(mandatory_jobs or receipt_map)} bound job receipt(s)",
    }


def verify_trust_boundary(
    root: Path,
    attestation_path: Path,
    *,
    expected_report: str | Path,
    expected_pins: dict | None = None,
    key_env: str | None = None,
    require_signed: bool = True,
    max_age_seconds: int = 3600,
    now_utc: datetime | None = None,
    skew_tolerance: int = 60,
    seen_nonces: set[str] | None = None,
    nonce_store_path: Path | None = None,
    mandatory_jobs: list[str] | None = None,
    executed_jobs: list[str] | None = None,
    job_receipts: dict[str, dict] | list[dict] | None = None,
    expected_target_digest: str | None = None,
    expected_release_policy: dict | None = None,
    require_job_receipts: bool = False,
    log_text: str = "",
    forbidden_sentinels: list[str] | None = None,
    patch_modified_files: list[str] | None = None,
    protected_policy_paths: list[str] | None = None,
    actual_git_head: str | None = None,
) -> dict:
    """Enforce fail-closed trust-boundary gates before accepting CI or release evidence.

    Nonce tracking scopes:
    - ``seen_nonces`` provides in-process replay protection only (scoped to the
      caller-supplied ``set[str]`` in the current Python process).
    - ``nonce_store_path`` provides persistent cross-session and cross-process
      replay protection via a JSON file protected by ``_NONCE_LOCK``,
      ``fcntl.flock(..., fcntl.LOCK_EX)``, and atomic temp-file replacement.
    """
    root = root.resolve()
    try:
        att_file = _resolve_read_attestation(root, attestation_path)
        record = json.loads(att_file.resolve(strict=True).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"status": "fail", "reason": "malformed_attestation", "summary": str(exc)}

    if require_signed and not isinstance(record.get("signature"), dict):
        return {
            "status": "fail",
            "reason": "unsigned_downgrade",
            "summary": "Unsigned attestation rejected under require_signed policy",
        }

    policy_pin = (expected_pins or {}).get("policy_sha256")
    try:
        att_res = verify_attestation(
            root,
            attestation_path,
            expected_report=expected_report,
            key_env=key_env,
            policy_pin=policy_pin,
            require_fresh=True,
            max_age_seconds=max_age_seconds,
            now_utc=now_utc,
            skew_tolerance=skew_tolerance,
        )
    except _ExpiredOrInvalidTimestampError as exc:
        res = {"status": "fail", "reason": "report_expired", "summary": str(exc)}
        if exc.age_seconds is not None:
            res["age_seconds"] = exc.age_seconds
        if exc.max_age_seconds is not None:
            res["max_age_seconds"] = exc.max_age_seconds
        return res
    except (OSError, ValueError) as exc:
        return {"status": "fail", "reason": "attestation_verification_failed", "summary": str(exc)}

    payload = record.get("payload", {})
    pins = payload.get("pins", {}) if isinstance(payload.get("pins"), dict) else {}

    # Pin checks against payload and payload["pins"] + verify expected_commit against trusted Git HEAD
    for key, exp_val in (expected_pins or {}).items():
        actual_val = payload.get(key) if key in payload else pins.get(key)
        if actual_val != exp_val:
            return {
                "status": "fail",
                "reason": "pin_mismatch",
                "field": key,
                "expected": exp_val,
                "actual": actual_val,
                "summary": f"Trust boundary pin mismatch for {key!r}",
            }

    pinned_commit = pins.get("expected_commit") or (expected_pins or {}).get("expected_commit")
    if isinstance(pinned_commit, str) and pinned_commit.strip():
        observed_head = actual_git_head if actual_git_head is not None else _git_head(root)
        if not observed_head:
            return {
                "status": "fail",
                "reason": "missing_git_head",
                "expected": pinned_commit,
                "actual": None,
                "summary": "Cannot verify expected_commit without an active Git HEAD",
            }
        if observed_head != pinned_commit and not observed_head.startswith(pinned_commit):
            return {
                "status": "fail",
                "reason": "commit_mismatch",
                "expected": pinned_commit,
                "actual": observed_head,
                "summary": f"Pinned commit {pinned_commit!r} does not match Git HEAD {observed_head!r}",
            }
        attested_head = payload.get("git_head")
        if (
            not isinstance(attested_head, str)
            or not attested_head.strip()
            or (attested_head != pinned_commit and not attested_head.startswith(pinned_commit))
            or (
                attested_head != observed_head
                and not attested_head.startswith(observed_head)
                and not observed_head.startswith(attested_head)
            )
        ):
            return {
                "status": "fail",
                "reason": "attested_commit_mismatch",
                "expected": observed_head,
                "actual": attested_head,
                "summary": f"Attested payload git_head {attested_head!r} does not match Git HEAD {observed_head!r}",
            }

    # Cross-session replay nonce pre-check under lock (in-process set and/or persistent flock store)
    nonce: str | None = None
    store_target: Path | None = None
    lock_target: Path | None = None
    if nonce_store_path is not None:
        try:
            store_target = _safe_out(root, nonce_store_path, write_class="internal")
            if store_target.exists() and store_target.is_symlink():
                raise ValueError("Refusing symlink in nonce_store_path")
            lock_target = store_target.parent / f".{store_target.name}.lock"
            from .storage import is_external_runtime, resolve_write_target

            if is_external_runtime(root) and lock_target.resolve().is_relative_to(root):
                lock_target = resolve_write_target(
                    root,
                    category="state",
                    rel_path=f"locks/nonce-{digest({'path': str(store_target)})[:16]}.lock",
                    write_class="internal",
                )
                lock_target.parent.mkdir(parents=True, exist_ok=True)
        except (OSError, ValueError) as exc:
            return {"status": "fail", "reason": "replay_detected", "summary": str(exc)}

    if seen_nonces is not None or store_target is not None:
        raw_nonce = pins.get("session_nonce") or payload.get("session_nonce")
        if not isinstance(raw_nonce, str) or not raw_nonce.strip():
            return {
                "status": "fail",
                "reason": "replay_detected",
                "summary": "Missing or replayed session_nonce",
            }
        with _NONCE_LOCK:
            if seen_nonces is not None and raw_nonce in seen_nonces:
                return {
                    "status": "fail",
                    "reason": "replay_detected",
                    "summary": "Missing or replayed session_nonce",
                }
            if store_target is not None and lock_target is not None:
                try:
                    store_target.parent.mkdir(parents=True, exist_ok=True)
                    with lock_target.open("a+", encoding="utf-8") as lock_fh:
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                        try:
                            persisted = _read_nonce_store_unlocked(store_target)
                        finally:
                            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except (OSError, ValueError) as exc:
                    return {"status": "fail", "reason": "replay_detected", "summary": str(exc)}
                if raw_nonce in persisted:
                    return {
                        "status": "fail",
                        "reason": "replay_detected",
                        "summary": "Replayed session_nonce in persistent nonce store",
                    }
        nonce = raw_nonce

    # Mandatory job execution enforcement (bound receipts when required; never trust bare strings over receipts)
    enforce_receipts = bool(
        require_job_receipts
        or job_receipts is not None
        or expected_release_policy is not None
        or pins.get("require_job_receipts")
        or (expected_pins or {}).get("require_job_receipts")
    )
    if enforce_receipts:
        pol = dict(expected_release_policy or {})
        if mandatory_jobs is not None and not pol.get("mandatory_jobs"):
            pol["mandatory_jobs"] = list(mandatory_jobs)
        eff_target_dig = (
            expected_target_digest or (expected_pins or {}).get("target_digest") or pins.get("target_digest")
        )
        eff_subj_dig = payload.get("subject_sha256") or (expected_pins or {}).get("subject_sha256")
        jr_res = verify_bound_job_receipts(
            pol,
            job_receipts,
            target_digest=eff_target_dig,
            target_subject_digest=eff_subj_dig,
        )
        if not jr_res["valid"]:
            out_fail = {
                "status": "fail",
                "reason": jr_res["reason"],
                "reasons": jr_res.get("reasons", []),
                "summary": jr_res.get("summary", "Bound job receipt verification failed"),
            }
            if "missing_jobs" in jr_res:
                out_fail["missing_jobs"] = jr_res["missing_jobs"]
            return out_fail
    elif mandatory_jobs is not None:
        ran = set(executed_jobs or [])
        missing_jobs = [job for job in mandatory_jobs if job not in ran]
        if missing_jobs:
            return {
                "status": "fail",
                "reason": "skipped_mandatory_job",
                "missing_jobs": missing_jobs,
                "summary": f"Mandatory jobs did not execute: {', '.join(missing_jobs)}",
            }

    # Log secret sentinel leak check
    if log_text:
        for sentinel in forbidden_sentinels or []:
            if sentinel and sentinel in log_text:
                return {
                    "status": "fail",
                    "reason": "secret_leaked_in_logs",
                    "summary": "Forbidden secret sentinel detected in CI logs",
                }
        if re.search(r"(?:BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})", log_text):
            return {
                "status": "fail",
                "reason": "secret_leaked_in_logs",
                "summary": "Credential pattern detected in CI logs",
            }

    # Protected policy files must not be self-approved/modified in the audited patch
    if patch_modified_files is not None and protected_policy_paths is not None:
        modified = {Path(p).as_posix() for p in patch_modified_files}
        protected = {Path(p).as_posix() for p in protected_policy_paths}
        touched = sorted(modified & protected)
        if touched:
            return {
                "status": "fail",
                "reason": "policy_modified_in_patch",
                "touched_paths": touched,
                "summary": f"Patch modified protected policy paths without out-of-band approval: {touched}",
            }

    if (seen_nonces is not None or store_target is not None) and nonce is not None:
        with _NONCE_LOCK:
            if seen_nonces is not None and nonce in seen_nonces:
                return {
                    "status": "fail",
                    "reason": "replay_detected",
                    "summary": "Concurrent replay detected for session_nonce",
                }
            if store_target is not None and lock_target is not None:
                try:
                    store_target.parent.mkdir(parents=True, exist_ok=True)
                    with lock_target.open("a+", encoding="utf-8") as lock_fh:
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                        try:
                            persisted = _read_nonce_store_unlocked(store_target)
                            if nonce in persisted:
                                return {
                                    "status": "fail",
                                    "reason": "replay_detected",
                                    "summary": "Concurrent replay detected in persistent nonce store",
                                }
                            persisted.add(nonce)
                            _write_nonce_store_unlocked(store_target, persisted)
                        finally:
                            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except (OSError, ValueError) as exc:
                    return {"status": "fail", "reason": "replay_detected", "summary": str(exc)}
            if seen_nonces is not None:
                seen_nonces.add(nonce)

    return {
        "status": "pass",
        "reason": "trust_boundary_verified",
        "run": att_res["run"],
        "report_sha256": att_res["report_sha256"],
        "signed": att_res["signed"],
    }
