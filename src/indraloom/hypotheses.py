"""Seeded property search in a separate Python interpreter."""

from copy import deepcopy
import json
from pathlib import Path
import re
import runpy
import sys
from tempfile import TemporaryDirectory


def _search(driver, domains, cases, seed):
    from random import Random

    from hypothesis import find, settings, strategies as st
    from hypothesis.errors import NoSuchExample

    sys.path[:0] = [str(driver.parent), str(Path.cwd())]
    test = runpy.run_path(str(driver))["property"]
    fields = {
        key: st.sampled_from(spec) if isinstance(spec, list) else st.integers(spec["min"], spec["max"])
        for key, spec in domains.items()
    }
    count = 0
    error = None

    def violates(data):
        nonlocal count, error
        if error is not None:
            raise error
        try:
            answer = test(deepcopy(data))
            if type(answer) is not bool:
                raise TypeError("property(data) must return a bool")
        except Exception as exc:
            error = RuntimeError(f"Driver error: {exc!r}")
            raise error from exc
        count += 1
        return not answer

    details = dict(seed=seed, cases=cases)
    try:
        example = find(
            st.fixed_dictionaries(fields),
            violates,
            settings=settings(max_examples=cases, database=None, deadline=None),
            random=Random(seed),
        )
    except NoSuchExample:
        if not count or error is not None:
            raise RuntimeError("No valid search result") from error
        return dict(status="pass", count=count, summary="No counterexample found", details=details)
    if not violates(example):
        raise RuntimeError("Counterexample did not reproduce")
    details["counterexample"] = example
    return dict(status="fail", count=count, summary="Property returned False", details=details)


def hypothesis(check: dict, root: Path, out: Path) -> dict:
    from .process import execute

    def unknown(message):
        return dict(status="inconclusive", count=0, summary=message, details={})

    try:
        path = Path(check["driver"])
        driver = (root / path).resolve()
        if (
            path.is_absolute()
            or not driver.is_relative_to(root.resolve())
            or driver.suffix != ".py"
            or not driver.is_file()
        ):
            return unknown("Expected a project-relative Python driver")
        cases, seed = check.get("cases", 100), check.get("seed", 0)
        if type(cases) is not int or cases < 1 or type(seed) is not int:
            return unknown("Expected positive integer cases and integer seed")
        domains = check["domains"]
        if not isinstance(domains, dict) or not domains:
            return unknown("Expected nonempty domains")
        for key, spec in domains.items():
            if not isinstance(key, str) or not key:
                return unknown("Expected nonempty field names")
            if isinstance(spec, list) and spec:
                continue
            if not (
                isinstance(spec, dict)
                and spec.keys() == {"min", "max"}
                and all(type(x) is int for x in spec.values())
                and spec["min"] <= spec["max"]
            ):
                return unknown(f"Invalid domain for {key}")
        payload = json.dumps([str(driver), domains, cases, seed], allow_nan=False)
        with TemporaryDirectory(dir=out) as temp:
            result = Path(temp) / "result.json"
            run = execute(
                [sys.executable, "-I", str(Path(__file__).resolve()), str(result)],
                root,
                out,
                check.get("timeout", 60),
                env={"HYPOTHESIS_STORAGE_DIRECTORY": temp},
                stdin=payload,
            )
            if run["timed_out"]:
                return unknown("Hypothesis timed out")
            if run["error"] or run["code"] != 0 or not result.is_file():
                return unknown(run["error"] or run["stderr"].strip()[-500:] or "No Hypothesis result")
            return json.loads(result.read_text(encoding="utf-8"))
    except (KeyError, TypeError, OSError, ValueError, RuntimeError) as exc:
        return unknown(str(exc))


if __name__ == "__main__":
    target = Path(sys.argv[1])
    source, *options = json.load(sys.stdin)
    try:
        answer = _search(Path(source), *options)
    except ModuleNotFoundError as exc:
        if exc.name == "hypothesis":
            sys.exit("Install indraloom[property] to run Hypothesis checks")
        raise
    target.write_text(json.dumps(answer), encoding="utf-8")


def _divergence_class(res: dict) -> tuple[str | None, str]:
    div = res.get("first_divergence") or {}
    path = re.sub(r"\[\d+\]", "[*]", str(div.get("path", "")))
    return res.get("reason"), path


def shrink_sequence_case(
    case: dict,
    evaluator,
    *,
    precondition_fn=None,
    max_steps: int = 200,
) -> dict:
    """Delta-debug a failing action sequence while preserving failure class and preconditions."""
    initial = evaluator(case)
    if initial.get("status") != "fail":
        return {
            "status": "inconclusive",
            "reproducible": False,
            "reason": "initial_case_did_not_fail",
            "original": case,
            "minimized": case,
            "shrink_steps": 0,
            "details": initial,
        }

    target_class = _divergence_class(initial)
    best_case = deepcopy(case)
    best_res = initial
    steps = 0

    def try_candidate(cand_case: dict) -> dict | None:
        nonlocal steps
        if steps >= max_steps:
            return None
        if precondition_fn is not None and not precondition_fn(cand_case):
            return None
        steps += 1
        res = evaluator(cand_case)
        if res.get("status") == "fail" and _divergence_class(res) == target_class:
            return res
        return None

    actions = list(best_case.get("actions", []))
    # First ddmin chunk removal while keeping >= 1 action when actions non-empty
    n = 2
    while len(actions) > 1 and steps < max_steps:
        chunk_size = max(1, len(actions) // n)
        reduced = False
        for start in range(0, len(actions), chunk_size):
            cand_actions = actions[:start] + actions[start + chunk_size :]
            if not cand_actions:
                continue
            cand_case = {**best_case, "actions": cand_actions}
            res = try_candidate(cand_case)
            if res is not None:
                actions = cand_actions
                best_case = cand_case
                best_res = res
                reduced = True
                n = max(2, n - 1)
                break
        if not reduced:
            if n >= len(actions):
                break
            n = min(len(actions), n * 2)

    # Second pass: try individual action removals
    idx = 0
    while idx < len(actions) and len(actions) > 1 and steps < max_steps:
        cand_actions = actions[:idx] + actions[idx + 1 :]
        cand_case = {**best_case, "actions": cand_actions}
        res = try_candidate(cand_case)
        if res is not None:
            actions = cand_actions
            best_case = cand_case
            best_res = res
        else:
            idx += 1

    # Third pass: shrink numeric amount fields if present
    for pos, act in enumerate(best_case.get("actions", [])):
        amt = act.get("amount")
        if type(amt) is not int or amt <= 1:
            continue
        low, high = 1, amt
        while low < high and steps < max_steps:
            mid = (low + high) // 2
            cand_case = deepcopy(best_case)
            cand_case["actions"][pos]["amount"] = mid
            res = try_candidate(cand_case)
            if res is not None:
                best_case = cand_case
                best_res = res
                high = mid
            else:
                low = mid + 1

    # Reproducibility check on final shrunk counterexample (must match failure AND divergence class)
    replay_res = evaluator(best_case)
    if replay_res.get("status") != "fail" or _divergence_class(replay_res) != target_class:
        return {
            "status": "inconclusive",
            "reproducible": False,
            "reason": "non_reproducible_counterexample"
            if replay_res.get("status") != "fail"
            else "divergence_class_mismatch",
            "original": case,
            "minimized": best_case,
            "divergence_class": list(target_class),
            "first_divergence": best_res.get("first_divergence"),
            "shrink_steps": steps,
        }

    return {
        "status": "minimized",
        "reproducible": True,
        "original": case,
        "minimized": best_case,
        "divergence_class": list(target_class),
        "first_divergence": replay_res.get("first_divergence"),
        "shrink_steps": steps,
    }
