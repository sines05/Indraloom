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
