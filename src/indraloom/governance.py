"""Verification attestations and fail-closed audit checks."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading

from .core import _runs, digest, require_pass

_NONCE_LOCK = threading.Lock()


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
        record["signature"] = {
            "alg": "hmac-sha256",
            "key_env": key_env,
            "value": _hmac_sha256_hex(secret, payload),
        }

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


def attest_bundle(
    root: Path,
    report_path: str,
    *,
    key_env: str | None = None,
    pins: dict | None = None,
    out: Path | None = None,
    export_intoto: bool = False,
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
        dest = _safe_out(root, out)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False, mode="w", encoding="utf-8") as tmp:
            tmp.write(json.dumps(record, indent=2, allow_nan=False) + "\n")
            tmp_path = Path(tmp.name)
        tmp_path.replace(dest)
        record["written_to"] = str(dest)
    return record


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
    seen_nonces: set[str] | None = None,
    mandatory_jobs: list[str] | None = None,
    executed_jobs: list[str] | None = None,
    log_text: str = "",
    forbidden_sentinels: list[str] | None = None,
    patch_modified_files: list[str] | None = None,
    protected_policy_paths: list[str] | None = None,
    actual_git_head: str | None = None,
) -> dict:
    """Enforce fail-closed trust-boundary gates before accepting CI or release evidence."""
    root = root.resolve()
    att_file = attestation_path if attestation_path.is_absolute() else (root / attestation_path)
    try:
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
        )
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

    # Report freshness / expiry age check (both attestation and check execution timestamp)
    ts_raw = payload.get("timestamp_utc")
    if not isinstance(ts_raw, str):
        return {"status": "fail", "reason": "report_expired", "summary": "Missing attestation timestamp_utc"}
    try:
        ts = datetime.strptime(ts_raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return {"status": "fail", "reason": "report_expired", "summary": f"Invalid timestamp_utc: {ts_raw!r}"}
    now = now_utc or datetime.now(timezone.utc)
    age_s = (now - ts).total_seconds()
    if age_s > max_age_seconds or age_s < -60:
        return {
            "status": "fail",
            "reason": "report_expired",
            "age_seconds": age_s,
            "max_age_seconds": max_age_seconds,
            "summary": f"Attestation age {age_s:.1f}s outside allowed window",
        }
    exec_ts_raw = payload.get("executed_at_utc")
    exec_dt: datetime | None = None
    if isinstance(exec_ts_raw, str):
        try:
            exec_dt = datetime.strptime(exec_ts_raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return {
                "status": "fail",
                "reason": "report_expired",
                "summary": f"Invalid executed_at_utc: {exec_ts_raw!r}",
            }
    else:
        run_id = str(payload.get("run") or "")
        m_run = re.match(r"^(\d{8}T\d{6})", run_id)
        if m_run:
            try:
                exec_dt = datetime.strptime(m_run.group(1), "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
            except ValueError:
                exec_dt = None
    if exec_dt is not None:
        exec_age_s = (now - exec_dt).total_seconds()
        if exec_age_s > max_age_seconds or exec_age_s < -60:
            return {
                "status": "fail",
                "reason": "report_expired",
                "age_seconds": exec_age_s,
                "max_age_seconds": max_age_seconds,
                "summary": f"Execution run age {exec_age_s:.1f}s outside allowed window",
            }

    # Cross-session replay nonce pre-check under lock
    nonce: str | None = None
    if seen_nonces is not None:
        raw_nonce = pins.get("session_nonce") or payload.get("session_nonce")
        with _NONCE_LOCK:
            if not isinstance(raw_nonce, str) or not raw_nonce.strip() or raw_nonce in seen_nonces:
                return {
                    "status": "fail",
                    "reason": "replay_detected",
                    "summary": "Missing or replayed session_nonce",
                }
        nonce = raw_nonce

    # Mandatory job execution enforcement (discovery != execution)
    if mandatory_jobs is not None:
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

    if seen_nonces is not None and nonce is not None:
        with _NONCE_LOCK:
            if nonce in seen_nonces:
                return {
                    "status": "fail",
                    "reason": "replay_detected",
                    "summary": "Concurrent replay detected for session_nonce",
                }
            seen_nonces.add(nonce)

    return {
        "status": "pass",
        "reason": "trust_boundary_verified",
        "run": att_res["run"],
        "report_sha256": att_res["report_sha256"],
        "signed": att_res["signed"],
    }
