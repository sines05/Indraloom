"""Run each exploration case in a fresh project driver process."""

import itertools
import json
import random
import sys
import time
from pathlib import Path

from .process import execute


def _integer(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer from {low} to {high}")
    return value


def _labels(check, key):
    labels = check.get(key)
    if (
        not isinstance(labels, list)
        or not labels
        or not all(isinstance(x, str) and x.strip() for x in labels)
        or len(set(labels)) != len(labels)
    ):
        raise ValueError(f"{key} must be a nonempty list of distinct nonblank strings")
    return labels


def _plan(check):
    limit = _integer(check.get("max_cases", 256), "max_cases", 1, 10000)
    kind = check["kind"]
    if kind == "property":
        domains = check.get("domains")
        if (
            not isinstance(domains, dict)
            or not domains
            or not all(
                isinstance(k, str) and k.strip() and isinstance(v, list) and v for k, v in domains.items()
            )
        ):
            raise ValueError("domains must map nonblank field names to nonempty lists")
        json.dumps(domains, allow_nan=False)
        seed = _integer(check.get("seed", 0), "seed", 0, 2**63 - 1)
        rng = random.Random(seed)
        count = _integer(check.get("cases", 32), "cases", 1, limit)
        return count, (
            {"seed": seed, "inputs": {k: rng.choice(domains[k]) for k in sorted(domains)}}
            for _ in range(count)
        )
    if kind == "stateful":
        actions = _labels(check, "actions")
        depth = _integer(check.get("depth", 3), "depth", 1, 64)
        count = sum(len(actions) ** n for n in range(depth + 1))
        if count <= limit:
            return count, (
                {"actions": list(seq)}
                for n in range(depth + 1)
                for seq in itertools.product(actions, repeat=n)
            )
    elif kind == "fault":
        faults = _labels(check, "faults")
        count = len(faults)
        if count <= limit:
            return count, ({"fault": f} for f in faults)
    else:
        raise ValueError("unsupported exploration kind")
    raise ValueError(f"{count} cases exceed max_cases={limit}")


def _response(result, request):
    if result["timed_out"]:
        raise ValueError("driver timed out")
    if result["error"] or result["code"] != 0 or result["truncated"]:
        raise ValueError("driver error, nonzero exit, or truncated output")
    reply = json.loads(result["stdout"])
    json.dumps(reply, allow_nan=False)
    if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
        raise ValueError("driver must return a boolean ok")
    witness = reply.get("witness")
    if not isinstance(witness, dict) or not witness:
        raise ValueError("driver must return a nonempty witness object")
    if "fault" in request and witness.get("injected") != request["fault"]:
        raise ValueError("witness does not confirm the requested fault was injected")
    return reply["ok"], witness


def replay(check: dict, root: Path, out: Path, request: dict) -> dict:
    """Repeat exactly one saved request, never substitute for a full run."""
    path = (root / check["driver"]).resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_file() or path.suffix != ".py":
        raise ValueError("Expected a Python driver in the project")
    if not isinstance(request, dict) or request.get("kind") != check["kind"]:
        raise ValueError("Request kind does not match the current check")
    proc = execute(
        [sys.executable, str(path)],
        root,
        out,
        check.get("timeout", 60),
        stdin=json.dumps(request, allow_nan=False) + "\n",
    )
    ok, witness = _response(proc, request)
    return {
        "id": check["id"],
        "status": "pass" if ok else "fail",
        "scope": "single replay",
        "request": request,
        "witness": witness,
    }


def explore(check: dict, root: Path, out: Path) -> dict:
    details = {}
    count = 0

    def report(status, summary):
        return dict(status=status, summary=summary, count=count, details=details)

    try:
        driver = check.get("driver")
        if not isinstance(driver, str) or Path(driver).is_absolute():
            raise ValueError("driver must be a project-relative Python file")
        path = (root / driver).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file() or path.suffix != ".py":
            raise ValueError("expected an existing .py driver under the project root")
        planned, cases = _plan(check)
        details.update(planned=planned, driver=driver)
        deadline = time.monotonic() + check.get("timeout", 60)
        for index, case in enumerate(cases):
            request = dict(kind=check["kind"], index=index, **case)
            payload = json.dumps(request, allow_nan=False) + "\n"
            folder = out / f"case-{index:04d}"
            details["case_dir"] = folder.name
            folder.mkdir()
            (folder / "request.json").write_text(payload, encoding="utf-8")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("check timed out")
            result = execute([sys.executable, str(path)], root, folder, remaining, stdin=payload)
            ok, witness = _response(result, request)
            count += 1
            if not ok:
                details.update(counterexample=request, witness=witness)
                return report("fail", f"Counterexample at case {index}")
    except (TypeError, ValueError, OSError, RuntimeError) as exc:
        return report("inconclusive", str(exc))
    return report("pass", f"All {count} cases witnessed")


def generate_drt_cases(
    *,
    seed: int = 0,
    random_cases: int = 20,
    max_actions: int = 6,
    boundary_cases: list[dict] | None = None,
    initial_factory=None,
    action_factory=None,
    schedules: list[list[str]] | None = None,
    faults: list[list[str]] | None = None,
) -> list[dict]:
    """Generate deterministic boundary sequences plus seeded randomized DRT sequences."""
    rng = random.Random(seed)
    cases: list[dict] = [dict(c) for c in (boundary_cases or [])]
    if initial_factory is None or action_factory is None:
        return cases
    sched_pool = schedules or [[]]
    fault_pool = faults or [[]]
    for idx in range(random_cases):
        length = rng.randint(1, max(1, max_actions))
        init = initial_factory(rng)
        actions = [action_factory(rng, step_idx) for step_idx in range(length)]
        cases.append(
            {
                "case_id": f"drt-{seed}-{idx:04d}",
                "seed": seed,
                "initial": init,
                "actions": actions,
                "schedule": list(rng.choice(sched_pool)),
                "faults": list(rng.choice(fault_pool)),
            }
        )
    return cases


def budget_drt_cases(seed: int = 0, random_cases: int = 20) -> list[dict]:
    """Build deterministic Budget boundary cases plus seeded reserve/commit/release sequences."""
    boundary = [
        {
            "case_id": "budget-boundary-exact",
            "seed": seed,
            "initial": {"limit": 10, "used": 0, "reserved": 0},
            "actions": [
                {"id": "b1", "op": "reserve", "amount": 10},
                {"id": "b2", "op": "commit", "amount": 10},
                {"id": "b3", "op": "release", "amount": 1},
            ],
        },
        {
            "case_id": "budget-multi-step-double-reserve",
            "seed": seed,
            "initial": {"limit": 100, "used": 10, "reserved": 0},
            "actions": [
                {"id": "m1", "op": "reserve", "amount": 30},
                {"id": "m2", "op": "reserve", "amount": 40},
                {"id": "m3", "op": "reserve", "amount": 40},
                {"id": "m4", "op": "release", "amount": 10},
            ],
        },
        {
            "case_id": "budget-zero-amount-guard",
            "seed": seed,
            "initial": {"limit": 10, "used": 0, "reserved": 0},
            "actions": [
                {"id": "z1", "op": "reserve", "amount": 0},
                {"id": "z2", "op": "commit", "amount": 0},
                {"id": "z3", "op": "release", "amount": 0},
            ],
        },
    ]

    def init_fn(rng: random.Random) -> dict:
        limit = rng.choice([10, 25, 50, 100])
        used = rng.randint(0, limit // 2)
        reserved = rng.randint(0, (limit - used) // 2)
        return {"limit": limit, "used": used, "reserved": reserved}

    def act_fn(rng: random.Random, step_idx: int) -> dict:
        return {
            "id": f"a{step_idx}",
            "op": rng.choice(["reserve", "commit", "release"]),
            "amount": rng.choice([0, 1, 5, 10, 25, 40, 60]),
        }

    return generate_drt_cases(
        seed=seed,
        random_cases=random_cases,
        max_actions=6,
        boundary_cases=boundary,
        initial_factory=init_fn,
        action_factory=act_fn,
    )


def run_drt(
    root: Path,
    out: Path,
    *,
    reference: list[str],
    candidate: list[str],
    cases: list[dict],
    projection: dict | None = None,
    normalizer: str = "identity",
    error_taxonomy: dict[str, str] | None = None,
    effect_mode: str = "ordered",
    seed: int = 0,
    precondition_fn=None,
    shrink: bool = True,
    timeout: float = 30.0,
) -> dict:
    """Execute differential random testing over alignment cases and shrink the first failing case."""
    from .assurance.alignment import run_alignment, run_alignment_case
    from .hypotheses import shrink_sequence_case

    align_res = run_alignment(
        root,
        out,
        reference=reference,
        candidate=candidate,
        cases=cases,
        projection=projection,
        normalizer=normalizer,
        error_taxonomy=error_taxonomy,
        effect_mode=effect_mode,
        seed=seed,
        precondition_fn=precondition_fn,
        timeout=timeout,
    )
    if align_res["status"] != "fail" or align_res.get("first_failure") is None:
        return {**align_res, "shrunk": None}

    first = align_res["first_failure"]
    orig_case = first["case"]
    if not shrink:
        return {
            **align_res,
            "original_case": orig_case,
            "minimized_case": orig_case,
            "reproducible": True,
            "shrunk": None,
        }

    counter = [0]

    def eval_case(cand_case: dict) -> dict:
        counter[0] += 1
        return run_alignment_case(
            reference,
            candidate,
            cand_case,
            root,
            out / "shrink" / f"step-{counter[0]:04d}",
            projection=projection,
            normalizer=normalizer,
            error_taxonomy=error_taxonomy,
            effect_mode=effect_mode,
            seed=seed,
            timeout=timeout,
        )

    shrunk = shrink_sequence_case(orig_case, eval_case, precondition_fn=precondition_fn)
    if not shrunk.get("reproducible", False):
        return {
            **align_res,
            "status": "inconclusive",
            "reason": "non_reproducible_counterexample",
            "reproducible": False,
            "original_case": orig_case,
            "minimized_case": shrunk.get("minimized", orig_case),
            "shrunk": shrunk,
        }
    return {
        **align_res,
        "reproducible": True,
        "original_case": orig_case,
        "minimized_case": shrunk["minimized"],
        "divergence_class": shrunk["divergence_class"],
        "first_divergence": shrunk["first_divergence"],
        "shrunk": shrunk,
    }
