"""Fixed-input checks for command-line programs."""

from pathlib import Path

from .process import execute

_COMMANDS = {
    "golden": ("argv",),
    "differential": ("reference", "candidate"),
    "mutation": ("baseline", "mutated"),
}


def _cases(check):
    kind = check["kind"]
    for key in _COMMANDS[kind]:
        argv = check.get(key)
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(x, str) and "\0" not in x for x in argv)
            or not argv[0].strip()
        ):
            raise ValueError(f"{key}: expected a command argument array")
    if kind == "mutation":
        text = check.get("fingerprint")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("fingerprint: expected a nonblank literal")
        cases = [{"stdin": check.get("stdin", "")}]
    else:
        cases = check.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("cases: expected a nonempty array of tables")
    for index, case in enumerate(cases, 1):
        if not isinstance(case, dict) or not isinstance(case.get("stdin"), str):
            raise ValueError(f"case {index}: expected stdin string")
        if kind == "golden":
            if not isinstance(case.get("stdout"), str) or not isinstance(case.get("stderr", ""), str):
                raise ValueError(f"case {index}: expected stdout and optional stderr strings")
            code = case.get("code", 0)
            if type(code) is not int or not 0 <= code <= 255:
                raise ValueError(f"case {index}: expected integer code from 0 to 255")
    return cases


def _problem(run):
    if run["timed_out"]:
        return "timeout"
    if run["error"] or run["code"] is None:
        return run["error"] or "missing exit code"
    if run["truncated"]:
        return "output truncated"
    return None


def _judge(check, case, runs):
    for key, run in runs.items():
        problem = _problem(run)
        if problem:
            return "inconclusive", f"{key}: {problem}"

    if check["kind"] == "mutation":
        base, mutant = runs["baseline"], runs["mutated"]
        needle = check["fingerprint"]
        if base["code"] != 0 or any(needle in base[k] for k in ("stdout", "stderr")):
            return "fail", "baseline failed or already contained fingerprint"
        if not 1 <= mutant["code"] <= 255:
            return "fail", "mutant did not exit with an ordinary failure code"
        if not any(needle in mutant[k] for k in ("stdout", "stderr")):
            return "fail", "mutant failed without expected fingerprint"
        return "pass", "mutation detected"

    if check["kind"] == "differential":
        expected, actual = runs["reference"], runs["candidate"]
        if expected["code"] != 0:
            return "fail", "reference must exit successfully"
    else:
        expected = {"code": 0, "stderr": "", **case}
        actual = runs["argv"]
    differences = [k for k in ("code", "stdout", "stderr") if actual[k] != expected[k]]
    if differences:
        return "fail", "mismatch: " + ", ".join(differences)
    return "pass", "matched"


def behavior(check: dict, root: Path, out: Path) -> dict:
    """Validate all inputs before executing any command. Count cases, not processes."""
    try:
        cases = _cases(check)
    except ValueError as exc:
        return {"status": "inconclusive", "summary": str(exc), "count": 0, "details": {}}

    rows = []
    for index, case in enumerate(cases, 1):
        runs = {}
        for key in _COMMANDS[check["kind"]]:
            folder = out / f"{index}-{key}"
            folder.mkdir()
            runs[key] = execute(check[key], root, folder, check.get("timeout", 60), stdin=case["stdin"])
        status, reason = _judge(check, case, runs)
        rows.append(
            {
                "case": index,
                "status": status,
                "reason": reason,
                "codes": {key: run["code"] for key, run in runs.items()},
            }
        )
    failed = sum(row["status"] == "fail" for row in rows)
    unknown = sum(row["status"] == "inconclusive" for row in rows)
    status = "fail" if failed else "inconclusive" if unknown else "pass"
    return {
        "status": status,
        "summary": f"{len(rows)} cases: {failed} failed, {unknown} inconclusive",
        "count": len(rows),
        "details": {"cases": rows},
    }
