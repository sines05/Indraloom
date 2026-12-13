"""Verification attestations and fail-closed audit checks."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import tempfile

from .core import _runs, digest, require_pass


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


def _safe_out(root: Path, out: Path) -> Path:
    target = out if out.is_absolute() else (root / out)
    resolved = target.resolve()
    if resolved != target.parent.resolve() / target.name:
        raise ValueError("Refusing symlink in attestation output path")
    return resolved


def attest(root: Path, report_path: str, key_env: str | None = None, out: Path | None = None) -> dict:
    """Create a tamper-evident attestation for a fresh full passing report."""
    root = root.resolve()
    require_pass(root, report_path)
    report_file = (root / report_path).resolve(strict=True)
    report = json.loads(report_file.read_text(encoding="utf-8"))
    with report_file.open("rb") as stream:
        report_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()

    payload = {
        "schema": 1,
        "run": report["run"],
        "report_path": report_file.relative_to(root).as_posix(),
        "report_sha256": report_sha256,
        "policy_sha256": report["plan"]["policy"],
        "subject_sha256": report["plan"]["subject"],
        "plan_digest": report["plan"]["digest"],
        "scope": report["plan"]["scope"],
        "decision_status": report["decision"]["status"],
        "git_head": _git_head(root),
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    record = {"payload": payload, "payload_sha256": digest(payload)}

    if key_env is not None:
        if not key_env.strip():
            raise ValueError("Expected nonblank key environment variable name")
        secret = os.environ.get(key_env, "")
        if not secret:
            raise ValueError(f"Signing secret missing in environment variable {key_env!r}")
        sig = hmac.new(secret.encode("utf-8"), _canonical(payload), hashlib.sha256).hexdigest()
        record["signature"] = {"alg": "hmac-sha256", "key_env": key_env, "value": sig}

    if out is not None:
        dest = _safe_out(root, out)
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
    sig = hmac.new(secret.encode("utf-8"), _canonical(payload), hashlib.sha256).hexdigest()
    return {"alg": "hmac-sha256", "key_env": key_env, "value": sig}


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
    expected = hmac.new(secret.encode("utf-8"), _canonical(payload), hashlib.sha256).hexdigest()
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
) -> dict:
    """Verify an attestation payload, report binding, optional HMAC signature, policy pin, and run freshness."""
    root = root.resolve()
    runs_dir = _runs(root)
    att_file = attestation_path if attestation_path.is_absolute() else (root / attestation_path)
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

    report_rel = payload.get("report_path")
    if not isinstance(report_rel, str):
        raise ValueError("Missing report_path in attestation")
    report_file = (root / report_rel).resolve(strict=True)
    if report_file.parent.parent != runs_dir or report_file.name != "report.json":
        raise ValueError("Attestation report_path must be .indraloom/runs/<run>/report.json")
    actual_sha = hashlib.sha256(report_file.read_bytes()).hexdigest()
    if actual_sha != payload.get("report_sha256"):
        raise ValueError("Referenced report digest mismatch")

    if expected_report is not None:
        expected_file = (root / expected_report).resolve(strict=True)
        if expected_file.parent.parent != runs_dir or expected_file.name != "report.json":
            raise ValueError("Expected .indraloom/runs/<run>/report.json")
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

    if require_fresh:
        require_pass(root, report_rel)

    return {
        "status": "pass",
        "run": payload.get("run"),
        "report_sha256": actual_sha,
        "policy_sha256": payload.get("policy_sha256"),
        "signed": sig is not None,
    }
