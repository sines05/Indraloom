"""Fixed-input and metamorphic checks for command-line programs."""

from collections import Counter
import json
from pathlib import Path

from .process import execute

_COMMANDS = {
    "golden": ("argv",),
    "differential": ("reference", "candidate"),
    "metamorphic": ("argv",),
    "mutation": ("baseline", "mutated"),
}
_METAMORPHIC_RELATIONS = frozenset(
    {"equal", "same_json", "same_sorted_lines", "append_len_plus_one", "durable_no_extra_post"}
)


def _strip_ignored(value, ignore_fields):
    if not ignore_fields:
        return value
    if isinstance(value, dict):
        return {k: _strip_ignored(v, ignore_fields) for k, v in value.items() if k not in ignore_fields}
    if isinstance(value, list):
        return [_strip_ignored(v, ignore_fields) for v in value]
    return value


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
        if kind == "metamorphic":
            if (
                not isinstance(case, dict)
                or not isinstance(case.get("source_stdin"), str)
                or not isinstance(case.get("followup_stdin"), str)
            ):
                raise ValueError(f"case {index}: expected source_stdin and followup_stdin strings")
            rel = case.get("relation")
            if rel not in _METAMORPHIC_RELATIONS:
                raise ValueError(f"case {index}: unsupported metamorphic relation {rel!r}")
            for bfield in ("precondition_met", "approved"):
                if bfield in case and type(case[bfield]) is not bool:
                    raise ValueError(f"case {index}: {bfield} must be boolean")
            ignore = case.get("ignore_fields", [])
            if not isinstance(ignore, list) or not all(isinstance(x, str) for x in ignore):
                raise ValueError(f"case {index}: ignore_fields must be string list")
            continue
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


def _judge_metamorphic(case, runs):
    for key in ("source", "followup"):
        problem = _problem(runs[key])
        if problem:
            return "inconclusive", f"{key}: {problem}"
    src, fol = runs["source"], runs["followup"]
    if src["code"] != 0 or fol["code"] != 0:
        return "fail", "metamorphic subject exited non-zero"
    rel = case["relation"]
    ignore = set(case.get("ignore_fields", []))
    if rel == "equal":
        return (
            ("pass", "equal output")
            if src["stdout"] == fol["stdout"]
            else ("fail", "metamorphic equality violated")
        )
    if rel == "same_sorted_lines":
        left = sorted(src["stdout"].splitlines())
        right = sorted(fol["stdout"].splitlines())
        return ("pass", "same lines") if left == right else ("fail", "sorted line sets differ")
    try:
        left_json = _strip_ignored(json.loads(src["stdout"]), ignore)
        right_json = _strip_ignored(json.loads(fol["stdout"]), ignore)
    except json.JSONDecodeError as exc:
        return "fail", f"invalid JSON output: {exc}"
    if rel == "same_json":
        return ("pass", "same JSON") if left_json == right_json else ("fail", "metamorphic JSON differs")
    if rel == "append_len_plus_one":
        if not isinstance(left_json, list) or not isinstance(right_json, list):
            return "fail", "expected JSON lists for append_len_plus_one"
        if len(right_json) != len(left_json) + 1:
            return "fail", f"expected followup length {len(left_json) + 1}, got {len(right_json)}"
        if not (Counter(map(repr, left_json)) <= Counter(map(repr, right_json))):
            return "fail", "followup output missing source elements"
        return "pass", "append_len_plus_one satisfied"
    if rel == "durable_no_extra_post":
        if not isinstance(left_json, dict) or not isinstance(right_json, dict):
            return "fail", "expected JSON dicts for durable_no_extra_post"
        for side_name, payload in (("left", left_json), ("right", right_json)):
            if "durable" not in payload or "submit_delta" not in payload:
                return (
                    "inconclusive",
                    f"missing_observation_fields: {side_name} missing 'durable' or 'submit_delta'",
                )
            if type(payload["submit_delta"]) is not int:
                return (
                    "inconclusive",
                    f"invalid submit_delta type on {side_name}: {type(payload['submit_delta']).__name__}",
                )
        if left_json["durable"] != right_json["durable"]:
            return "fail", "durable observation changed on repeated recovery"
        if left_json["submit_delta"] != 0 or right_json["submit_delta"] != 0:
            return "fail", "extra POST submit recorded during reconcile"
        return "pass", "durable observation preserved with zero extra submits"
    return "inconclusive", f"unsupported relation: {rel}"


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
    if check.get("kind") == "differential" and check.get("protocol") == "json":
        from .assurance.drt import run_differential_campaign
        from .config import strings

        report = run_differential_campaign(
            reference=strings(check["reference"], "reference"),
            candidate=strings(check["candidate"], "candidate"),
            cases=check["cases"],
            root=root,
            out=out,
            timeout=check.get("timeout", 60),
            distinguishing_mutant=check.get("distinguishing_mutant"),
            name=check["id"],
        )
        compared = report.get("stats", {}).get("compared", 0)
        return {
            "status": report["status"],
            "summary": report["reason"],
            "count": compared,
            "details": {
                **report,
                "compared": compared,
                "independent_oracle": report.get("independence", {}).get("independent", False),
            },
        }
    if check.get("kind") == "alignment":
        from .assurance.alignment import alignment_check

        return alignment_check(check, root, out)
    try:
        cases = _cases(check)
    except ValueError as exc:
        return {"status": "inconclusive", "summary": str(exc), "count": 0, "details": {}}

    if check["kind"] == "metamorphic":
        if any(case.get("approved") is False for case in cases):
            return {
                "status": "inconclusive",
                "summary": "Unapproved metamorphic transform rejected",
                "count": 0,
                "details": {"reason": "unapproved_transform"},
            }
        rows = []
        evaluated = 0
        non_identity = 0
        for index, case in enumerate(cases, 1):
            if not case.get("precondition_met", True):
                rows.append({"case": index, "status": "skipped", "reason": "precondition_not_met"})
                continue
            evaluated += 1
            if case["source_stdin"] != case["followup_stdin"]:
                non_identity += 1
            runs = {}
            for key, stdin_key in (("source", "source_stdin"), ("followup", "followup_stdin")):
                folder = out / f"{index}-{key}"
                folder.mkdir(parents=True, exist_ok=True)
                runs[key] = execute(
                    check["argv"], root, folder, check.get("timeout", 60), stdin=case[stdin_key]
                )
            status, reason = _judge_metamorphic(case, runs)
            rows.append(
                {
                    "case": index,
                    "relation": case["relation"],
                    "status": status,
                    "reason": reason,
                    "codes": {key: run["code"] for key, run in runs.items()},
                }
            )
        if evaluated == 0:
            return {
                "status": "inconclusive",
                "summary": "No metamorphic cases satisfied precondition",
                "count": 0,
                "details": {"reason": "no_precondition_satisfied", "cases": rows},
            }
        if non_identity == 0:
            return {
                "status": "inconclusive",
                "summary": "All metamorphic source/followup inputs were identical",
                "count": evaluated,
                "details": {"reason": "all_transforms_identity", "cases": rows},
            }
        failed = sum(row["status"] == "fail" for row in rows)
        unknown = sum(row["status"] == "inconclusive" for row in rows)
        status = "fail" if failed else "inconclusive" if unknown else "pass"
        return {
            "status": status,
            "summary": f"{evaluated} cases: {failed} failed, {unknown} inconclusive",
            "count": evaluated,
            "details": {"cases": rows},
        }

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
