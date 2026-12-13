"""Adapters for exit-code checks and JUnit XML producers."""

from pathlib import Path
import re
import xml.etree.ElementTree as ET

from .process import execute


def _result(status, summary, details, count=0):
    return dict(status=status, summary=summary, count=count, details=details)


def _junit(report, expected, details):
    try:
        if report.is_symlink() or not report.is_file():
            raise ValueError("Expected a regular junit.xml file")
        tree = ET.parse(report)
        for elem in tree.iter():
            elem.tag = elem.tag.rsplit("}", 1)[-1]
        if tree.getroot().tag not in ("testsuites", "testsuite"):
            raise ValueError("Expected testsuite or testsuites root")
        suites = [e for e in tree.iter() if e.tag in ("testsuite", "testsuites")]
        failures = any(int(s.get(k, "0")) > 0 for s in suites for k in ("errors", "failures"))
        skips = any(int(s.get("skipped", "0")) > 0 for s in suites)
    except (OSError, ET.ParseError, ValueError, LookupError) as exc:
        status = "fail" if details["code"] else "inconclusive"
        return _result(status, f"Cannot read JUnit report: {exc}", details)

    ran, skipped, failed = [], [], []
    for suite in suites:
        for case in suite.findall("testcase"):
            name = case.get("name", "").strip()
            if not name:
                continue
            cls = case.get("classname", "").strip()
            ident = f"{cls}.{name}" if cls else name
            if case.find("failure") is not None or case.find("error") is not None:
                failed.append(ident)
            elif case.find("skipped") is not None or case.get("status") in ("notrun", "disabled"):
                skipped.append(ident)
                continue
            ran.append(ident)
    missing = sorted(set(expected) - set(ran))
    details.update(executed=ran, failed=failed, skipped=skipped, missing=missing)
    count = len(ran)
    if failed or failures or details["code"] or any(e.tag in ("failure", "error") for e in tree.iter()):
        return _result("fail", "JUnit failures or nonzero exit", details, count)
    if not count or skipped or skips or missing:
        return _result("inconclusive", "Empty, skipped or missing tests", details, count)
    return _result("pass", f"{count} tests passed", details, count)


def tool(check: dict, root: Path, out: Path) -> dict:
    argv = check["argv"]
    junit = check["kind"] == "junit"
    env, stdin = check.get("env", {}), check.get("stdin", "")
    if (
        not isinstance(env, dict)
        or not all(isinstance(v, str) for v in env.values())
        or not isinstance(stdin, str)
    ):
        return _result("inconclusive", "Expected string environment values and stdin", {})
    if junit:
        report = out.resolve() / "junit.xml"
        expected = check.get("expected_ids", [])
        if not isinstance(expected, list) or not all(isinstance(i, str) and i.strip() for i in expected):
            return _result("inconclusive", "Invalid expected_ids list", {})
        if not any("{junit}" in arg for arg in argv) or report.exists() or report.is_symlink():
            return _result("inconclusive", "Expected {junit} argument and fresh report path", {})
        argv = [arg.replace("{junit}", str(report)) for arg in argv]
    elif "require" in check:
        try:
            pattern = re.compile(check["require"])
        except (re.error, TypeError, OverflowError) as exc:
            return _result("inconclusive", f"Invalid require expression: {exc}", {})

    run = execute(argv, root, out, check.get("timeout", 60), env, stdin, sandbox=check.get("sandbox"))
    details = {k: v for k, v in run.items() if k not in ("stdout", "stderr")}
    if run["error"] or run["timed_out"]:
        return _result("inconclusive", run["error"] or "Command timed out", details)
    if junit:
        return _junit(report, expected, details)
    if run["code"]:
        return _result("fail", f"Command exited with {run['code']}", details, 1)
    if "require" in check:
        if run["truncated"]:
            return _result("inconclusive", "Truncated output for require", details)
        match = pattern.search(run["stdout"])
        if not match:
            return _result("fail", "Required output not found", details, 1)
        if not match.group():
            return _result("inconclusive", "Empty require match", details)
    return _result("pass", "Command passed", details, 1)
