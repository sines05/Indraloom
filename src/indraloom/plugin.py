"""External adapters take one JSON request on stdin and return one result, plus native report import."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

from .process import _redact_string, execute

_OUTPUT_PATH_KEYS = frozenset(
    {"output_path", "output_paths", "report_path", "artifact_path", "log_path", "trace_path", "screenshots"}
)
_SUPPORTED_IMPORT_FORMATS = frozenset(
    {"junit_xml", "vitest_json", "stryker_json", "playwright_json", "generic_runner_json"}
)


def _redact_obj(val: Any) -> Any:
    if isinstance(val, str):
        return _redact_string(val)
    if isinstance(val, list):
        return [_redact_obj(x) for x in val]
    if isinstance(val, dict):
        return {k: _redact_obj(v) for k, v in val.items()}
    return val


def _validate_out_path(raw_path: str, out_root: Path) -> None:
    if not raw_path.strip():
        return
    cand = Path(raw_path)
    if ".." in cand.parts:
        raise ValueError(f"Plugin output path escapes out directory: {raw_path!r}")
    target = cand if cand.is_absolute() else (out_root / cand)
    if target.is_symlink():
        raise ValueError(f"Plugin output path cannot be a symlink: {raw_path!r}")
    resolved = target.resolve(strict=False)
    if not resolved.is_relative_to(out_root):
        raise ValueError(f"Plugin output path escapes out directory: {raw_path!r}")


def _validate_output_paths(details: dict, out: Path) -> None:
    out_root = out.resolve()
    for key in _OUTPUT_PATH_KEYS:
        if key not in details:
            continue
        val = details[key]
        if isinstance(val, str):
            _validate_out_path(val, out_root)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    _validate_out_path(item, out_root)


def plugin(check: dict, root: Path, out: Path) -> dict:
    cid = str(check["id"])
    camp_payload = json.dumps(
        {"id": cid, "kind": check.get("kind", "plugin"), "options": check.get("options", {})},
        sort_keys=True,
        separators=(",", ":"),
    )
    campaign_id = "camp-" + hashlib.sha256(camp_payload.encode("utf-8")).hexdigest()[:12]
    observation_contract = {
        "version": 1,
        "campaign_id": campaign_id,
        "check_id": cid,
        "provenance_level": "reported",
        "requires_raw_observations": True,
    }
    request = {
        "version": 1,
        "campaign_id": campaign_id,
        "observation_contract": observation_contract,
        "check": check,
        "out": str(out),
    }
    run = execute(check["argv"], root, out, timeout=check.get("timeout", 60), stdin=json.dumps(request))
    if run["code"] != 0 or run["error"] or run["truncated"] or run["timed_out"]:
        raise ValueError("Plugin transport error, timeout or truncated response; inspect captured logs")
    result = json.loads(run["stdout"])
    if not isinstance(result, dict) or result.get("id") != cid:
        raise ValueError("Plugin did not report the requested check ID")

    if isinstance(result.get("summary"), str):
        result["summary"] = _redact_string(result["summary"])

    details = result.get("details")
    if details is None:
        details = {}
    elif not isinstance(details, dict):
        raise ValueError("Plugin details must be a JSON object")
    details = _redact_obj(details)
    _validate_output_paths(details, out)

    # Never allow plugins to self-declare elevated provenance levels
    details["provenance_level"] = "reported"
    details.setdefault("campaign_id", campaign_id)
    result["details"] = details
    result.setdefault("source_mode", "plugin")
    return result


def import_native_report(
    path: str | Path,
    *,
    format: str,
    check_id: str,
    subject_digest: str | None = None,
    policy_digest: str | None = None,
) -> dict:
    """Import an external runner report (JUnit/Vitest/Stryker/Playwright/Generic JSON) as reported evidence."""
    if not isinstance(check_id, str) or not check_id.strip():
        raise ValueError("check_id must be a nonblank string")
    fmt = str(format or "").strip().lower()
    if fmt not in _SUPPORTED_IMPORT_FORMATS:
        raise ValueError(
            f"Unsupported report format {format!r}; supported: {sorted(_SUPPORTED_IMPORT_FORMATS)}"
        )

    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ValueError(f"Expected regular report file: {path}")
    raw_bytes = p.read_bytes()
    report_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    details: dict[str, Any] = {
        "format": fmt,
        "source_mode": "native_import",
        "provenance_level": "reported",
        "report_sha256": report_sha256,
    }
    if subject_digest is not None:
        details["expected_subject_digest"] = subject_digest
    if policy_digest is not None:
        details["expected_policy_digest"] = policy_digest

    status = "inconclusive"
    count = 0
    summary = ""

    if fmt == "junit_xml":
        try:
            tree = ET.fromstring(raw_bytes.decode("utf-8"))
        except (ET.ParseError, UnicodeDecodeError) as exc:
            raise ValueError(f"Invalid JUnit XML report: {exc}") from exc
        for elem in tree.iter():
            elem.tag = elem.tag.rsplit("}", 1)[-1]
        if tree.tag not in ("testsuite", "testsuites"):
            raise ValueError(f"Expected testsuite or testsuites root, got {tree.tag!r}")
        suites = [e for e in tree.iter() if e.tag in ("testsuite", "testsuites")]
        total = 0
        failed = 0
        skipped = 0
        for suite in suites:
            for tc in suite.findall("testcase"):
                total += 1
                if tc.find("failure") is not None or tc.find("error") is not None:
                    failed += 1
                elif tc.find("skipped") is not None or tc.get("status") in ("notrun", "disabled"):
                    skipped += 1
        passed = max(0, total - failed - skipped)
        executed = passed + failed
        all_skipped = total > 0 and skipped >= total
        suite_fail = any(int(s.get(k, "0")) > 0 for s in suites for k in ("errors", "failures"))
        details.update(
            {
                "executed_cases": executed,
                "total_cases": total,
                "passed": passed,
                "failed": failed,
                "skipped_cases": skipped,
                "all_skipped": all_skipped,
            }
        )
        count = executed
        if failed > 0 or suite_fail:
            status = "fail"
            summary = f"Imported JUnit report: {failed} failed out of {total}"
        elif executed <= 0 or all_skipped:
            status = "inconclusive"
            summary = "Imported JUnit report had 0 executed or all skipped tests"
        else:
            status = "pass"
            summary = f"Imported JUnit report: {passed} passed"

    else:
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"Invalid JSON report for {fmt}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object for {fmt}")

        rep_subj = data.get("subject_digest") or (
            data.get("details", {}).get("subject_digest") if isinstance(data.get("details"), dict) else None
        )
        rep_pol = data.get("policy_digest") or (
            data.get("details", {}).get("policy_digest") if isinstance(data.get("details"), dict) else None
        )
        stale_digest = False
        if subject_digest is not None and isinstance(rep_subj, str) and rep_subj != subject_digest:
            stale_digest = True
            details["stale_subject_digest"] = True
        if policy_digest is not None and isinstance(rep_pol, str) and rep_pol != policy_digest:
            stale_digest = True
            details["stale_policy_digest"] = True

        if fmt == "vitest_json":
            if "testResults" not in data and "numTotalTests" not in data:
                raise ValueError("Invalid vitest_json schema: missing testResults/numTotalTests")
            if isinstance(data.get("testResults"), list) and "numTotalTests" not in data:
                passed = failed = skipped = 0
                for suite in data["testResults"]:
                    if not isinstance(suite, dict):
                        continue
                    for ar in suite.get("assertionResults") or []:
                        if not isinstance(ar, dict):
                            continue
                        st = str(ar.get("status", "")).lower()
                        if st == "passed":
                            passed += 1
                        elif st == "failed":
                            failed += 1
                        elif st in ("pending", "skipped", "todo"):
                            skipped += 1
                total = passed + failed + skipped
            else:
                total = int(data.get("numTotalTests", 0))
                passed = int(data.get("numPassedTests", 0))
                failed = int(data.get("numFailedTests", 0))
                skipped = int(data.get("numPendingTests", 0)) + int(data.get("numTodoTests", 0))
            executed = passed + failed
            all_skipped = total > 0 and skipped >= total
            details.update(
                {
                    "executed_cases": executed,
                    "total_cases": total,
                    "passed": passed,
                    "failed": failed,
                    "skipped_cases": skipped,
                    "all_skipped": all_skipped,
                }
            )
            count = executed
            if stale_digest:
                status = "inconclusive"
                summary = "Imported Vitest report subject/policy digest mismatch"
            elif failed > 0 or (data.get("success") is False and executed > 0 and passed == 0):
                status = "fail"
                summary = f"Imported Vitest report: {failed} failed"
            elif executed <= 0 or all_skipped:
                status = "inconclusive"
                summary = "Imported Vitest report had 0 executed or all skipped tests"
            else:
                status = "pass"
                summary = f"Imported Vitest report: {passed} passed"

        elif fmt == "stryker_json":
            mutants_list: list[dict] = []
            if isinstance(data.get("files"), dict):
                for fobj in data["files"].values():
                    if isinstance(fobj, dict) and isinstance(fobj.get("mutants"), list):
                        mutants_list.extend(m for m in fobj["mutants"] if isinstance(m, dict))
            elif isinstance(data.get("mutants"), list):
                mutants_list.extend(m for m in data["mutants"] if isinstance(m, dict))
            else:
                raise ValueError("Invalid stryker_json schema: expected 'files' or 'mutants'")

            killed = survived = compile_errors = runtime_errors = timeouts = 0
            for m in mutants_list:
                mst = str(m.get("status", "")).strip()
                if mst == "Killed":
                    killed += 1
                elif mst in ("Survived", "NoCoverage"):
                    survived += 1
                elif mst == "CompileError":
                    compile_errors += 1
                elif mst == "RuntimeError":
                    runtime_errors += 1
                elif mst == "Timeout":
                    timeouts += 1
            infra_errors = compile_errors + runtime_errors
            mutants_tested = killed + survived
            details.update(
                {
                    "evidence_type": "mutation",
                    "baseline_passed": (infra_errors == 0 and mutants_tested > 0),
                    "killed": killed,
                    "surviving": survived,
                    "survived": survived,
                    "mutants_tested": mutants_tested,
                    "executed_cases": mutants_tested,
                    "infra_errors": infra_errors,
                    "timeouts": timeouts,
                }
            )
            count = mutants_tested
            if stale_digest:
                status = "inconclusive"
                summary = "Imported Stryker report subject/policy digest mismatch"
            elif infra_errors > 0 or mutants_tested == 0:
                status = "inconclusive"
                summary = f"Imported Stryker report inconclusive: infra_errors={infra_errors}, tested={mutants_tested}"
            elif survived > 0 or killed == 0:
                status = "fail"
                summary = f"Imported Stryker report: {killed} killed, {survived} survived"
            else:
                status = "pass"
                summary = f"Imported Stryker report: {killed} killed, 0 survived"

        elif fmt == "playwright_json":
            if "suites" not in data and "stats" not in data:
                raise ValueError("Invalid playwright_json schema: missing suites/stats")
            passed = failed = skipped = 0
            if isinstance(data.get("stats"), dict):
                st = data["stats"]
                passed = int(st.get("expected", 0))
                failed = int(st.get("unexpected", 0))
                skipped = int(st.get("skipped", 0))
            elif isinstance(data.get("suites"), list):

                def _walk_pw(suites_list: list) -> None:
                    nonlocal passed, failed, skipped
                    for su in suites_list:
                        if not isinstance(su, dict):
                            continue
                        for sp in su.get("specs") or []:
                            if not isinstance(sp, dict):
                                continue
                            for t in sp.get("tests") or []:
                                if not isinstance(t, dict):
                                    continue
                                for res in t.get("results") or []:
                                    if not isinstance(res, dict):
                                        continue
                                    rst = str(res.get("status", "")).lower()
                                    if rst == "passed":
                                        passed += 1
                                    elif rst in ("failed", "timedout", "interrupted"):
                                        failed += 1
                                    elif rst == "skipped":
                                        skipped += 1
                        if isinstance(su.get("suites"), list):
                            _walk_pw(su["suites"])

                _walk_pw(data["suites"])
            total = passed + failed + skipped
            executed = passed + failed
            all_skipped = total > 0 and skipped >= total
            details.update(
                {
                    "evidence_type": "journey",
                    "executed_cases": executed,
                    "total_cases": total,
                    "passed": passed,
                    "failed": failed,
                    "skipped_cases": skipped,
                    "all_skipped": all_skipped,
                }
            )
            for opt_k in ("interactions", "effect_assertions", "actions", "assertions"):
                if opt_k in data:
                    details[opt_k] = data[opt_k]
            count = executed
            if stale_digest:
                status = "inconclusive"
                summary = "Imported Playwright report subject/policy digest mismatch"
            elif failed > 0:
                status = "fail"
                summary = f"Imported Playwright report: {failed} failed"
            elif executed <= 0 or all_skipped:
                status = "inconclusive"
                summary = "Imported Playwright report had 0 executed or all skipped tests"
            else:
                status = "pass"
                summary = f"Imported Playwright report: {passed} passed"

        elif fmt == "generic_runner_json":
            raw_status = data.get("status")
            if raw_status not in ("pass", "fail", "inconclusive"):
                raise ValueError("Invalid generic_runner_json schema: status must be pass/fail/inconclusive")
            raw_det = data.get("details")
            if raw_det is None:
                raw_det = {}
            elif not isinstance(raw_det, dict):
                raise ValueError("Invalid generic_runner_json schema: details must be an object")
            red_det = _redact_obj(raw_det)
            # Clamp any self-declared provenance elevation in imported report
            red_det.pop("provenance_level", None)
            details.update(red_det)
            details["provenance_level"] = "reported"
            details["source_mode"] = "native_import"
            exec_cases = details.get("executed_cases", data.get("count", 1))
            count = exec_cases if type(exec_cases) is int and exec_cases >= 0 else 0
            if stale_digest:
                status = "inconclusive"
                summary = "Imported generic report subject/policy digest mismatch"
            elif raw_status == "pass" and (count <= 0 or details.get("all_skipped") is True):
                status = "inconclusive"
                summary = "Imported generic report had 0 executed or all skipped cases"
            else:
                status = raw_status
                summary = _redact_string(str(data.get("summary") or f"Imported {fmt} report ({status})"))

    out_ev: dict[str, Any] = {
        "id": check_id,
        "kind": "plugin",
        "source_mode": "native_import",
        "status": status,
        "count": count,
        "summary": summary,
        "details": details,
        "imported_from": str(p),
        "report_sha256": report_sha256,
    }
    if subject_digest is not None:
        out_ev["subject"] = subject_digest
    return out_ev


def custom_check(check: dict, root: Path, out: Path) -> dict:
    """Validate an imported artifact with a host-pinned checker and two blind controls."""
    import os
    import sys
    from .verification_plan import evaluate_custom_method_recognition

    declaration = check["declaration"]
    policy = check["trust_policy"]
    checker = declaration["independent_checker"]
    if not isinstance(checker, str) or checker not in policy.get("trusted_verifiers", []):
        raise ValueError("unsupported_evidence: checker not in project trust policy")
    path = (root / checker).resolve(strict=True)
    if not path.is_relative_to(root.resolve()) or path.suffix != ".py":
        raise ValueError("custom checker must be a project-relative Python file")
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    if checker in policy.get("revoked_ids", []) or pin in policy.get("revoked_digests", []):
        raise ValueError("unsupported_evidence: checker revoked by policy")
    if pin not in os.environ.get("INDRALOOM_TRUSTED_CHECKER_SHA256", "").split(","):
        raise ValueError("unsupported_evidence: checker digest not pinned by host")
    inputs = []
    for field in ("positive", "negative", "artifact"):
        src = (root / check[field]).resolve(strict=True)
        if not src.is_relative_to(root.resolve()) or not src.is_file() or src == path:
            raise ValueError("invalid custom artifact")
        inputs.append(src.read_text(encoding="utf-8"))
    if len(set(inputs)) != 3:
        raise ValueError("controls and artifact must differ")
    answers = []
    for payload in inputs:
        run = execute([sys.executable, "-I", str(path)], root, out, check.get("timeout", 60), stdin=payload)
        if run["code"] != 0 or run["truncated"] or run["error"] or run["timed_out"]:
            raise ValueError("custom checker failed to execute")
        answers.append(json.loads(run["stdout"]))
    good, bad, actual = answers
    if good.get("ok") is not True or bad.get("ok") is not False or type(actual.get("ok")) is not bool:
        raise ValueError("custom checker failed calibration")
    details = {
        "observables": actual.get("observables", []),
        "controls": {"positive": "pass", "negative": "pass"},
        "checker": checker,
        "verifier_digest": pin,
        "method": check["method"],
        "independent_observer": True,
        "input_digests": [hashlib.sha256(x.encode()).hexdigest() for x in inputs],
    }
    status = "pass" if actual["ok"] else "fail"
    recognition = evaluate_custom_method_recognition(
        check["method"],
        declaration,
        trust_policy=policy,
        evidence={"status": status, "details": details, "checker": checker, "kind": "custom"},
    )
    if not recognition["recognized"] and status == "pass":
        status = "inconclusive"
    return {
        "status": status,
        "summary": recognition["status"] if status != "fail" else "custom checker rejected artifact",
        "count": 1,
        "details": {**details, "recognized": recognition["recognized"], "reasons": recognition["reasons"]},
    }
