"""Metamorphic testing relations, normalization helpers, and built-in Q01 suites."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
import json
from pathlib import Path
import tempfile
from typing import Any


class MissingObservationFieldsError(ValueError):
    """Raised when an observation lacks required fields for invariant or relation evaluation."""


def type_preserving_key(value: Any) -> Any:
    """Return a hashable canonical representation preserving exact Python/JSON value types."""
    if isinstance(value, dict):
        return (
            "dict",
            tuple(
                sorted(
                    ((type_preserving_key(k), type_preserving_key(v)) for k, v in value.items()),
                    key=repr,
                )
            ),
        )
    if isinstance(value, list):
        return ("list", tuple(type_preserving_key(v) for v in value))
    if isinstance(value, tuple):
        return ("tuple", tuple(type_preserving_key(v) for v in value))
    if isinstance(value, set):
        return ("set", tuple(sorted((type_preserving_key(v) for v in value), key=repr)))
    if isinstance(value, frozenset):
        return ("frozenset", tuple(sorted((type_preserving_key(v) for v in value), key=repr)))
    return (type(value).__name__, value)


def type_preserving_equal(left: Any, right: Any) -> bool:
    """Strict structural equality preserving types (True != 1, False != 0, 1 != 1.0)."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if len(left) != len(right):
            return False
        for k, lv in left.items():
            if type(k) is str:
                if k not in right or not type_preserving_equal(lv, right[k]):
                    return False
            else:
                if not any(
                    type(rk) is type(k) and rk == k and type_preserving_equal(lv, rv)
                    for rk, rv in right.items()
                ):
                    return False
        return True
    if isinstance(left, (list, tuple)):
        return len(left) == len(right) and all(type_preserving_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, (set, frozenset)):
        return Counter(type_preserving_key(x) for x in left) == Counter(type_preserving_key(x) for x in right)
    return left == right


def assert_type_preserving(left: Any, right: Any) -> None:
    """Assert strict type-preserving equality between two values."""
    if not type_preserving_equal(left, right):
        raise AssertionError(
            f"Type-preserving equality failed: {left!r} ({type(left).__name__}) != "
            f"{right!r} ({type(right).__name__})"
        )


def _canonical_key(value: Any) -> str:
    tagged = type_preserving_key(value)
    try:
        return json.dumps(tagged, sort_keys=True, default=repr)
    except TypeError:
        return repr(tagged)


@dataclass(frozen=True)
class MetamorphicRelation:
    """Specification of an approved metamorphic relation over SUT outputs."""

    name: str
    transform: Callable[[Any], Any]
    relation: Callable[[Any, Any, Any, Any], bool]
    precondition: Callable[[Any], bool] | None = None
    normalize: Callable[[Any], Any] | None = None
    approved: bool = True
    description: str = ""
    mode: str = "input_transform"
    required_fields: tuple[str, ...] | list[str] | None = None


def run_metamorphic(
    sut: Callable[[Any], Any],
    inputs: list[Any],
    mr: MetamorphicRelation,
    *,
    require_non_constant: bool = False,
) -> dict:
    """Execute one metamorphic relation over source inputs without expected-value oracles."""
    if mr.mode not in ("input_transform", "self_compose"):
        raise ValueError(f"Unsupported metamorphic mode: {mr.mode!r}")
    if not mr.approved:
        return {
            "status": "inconclusive",
            "relation": mr.name,
            "reason": "unapproved_transform",
            "count": 0,
            "details": {"precondition_skipped": 0, "non_identity_count": 0, "failures": []},
        }
    if not inputs:
        return {
            "status": "inconclusive",
            "relation": mr.name,
            "reason": "empty_inputs",
            "count": 0,
            "details": {"precondition_skipped": 0, "non_identity_count": 0, "failures": []},
        }

    evaluated = 0
    precondition_skipped = 0
    identity_count = 0
    non_identity_count = 0
    distinct_inputs: set[str] = set()
    distinct_outputs: set[str] = set()
    failures: list[dict] = []
    missing_fields: list[dict] = []

    for index, x in enumerate(inputs):
        if mr.precondition is not None and not mr.precondition(x):
            precondition_skipped += 1
            continue
        distinct_inputs.add(_canonical_key(x))
        try:
            y = sut(x)
            if mr.mode == "self_compose":
                x_prime = y
                y_prime = sut(y)
            else:
                x_prime = mr.transform(x)
                y_prime = sut(x_prime)
        except MissingObservationFieldsError as exc:
            missing_fields.append({"index": index, "reason": str(exc)})
            continue
        except Exception as exc:
            evaluated += 1
            failures.append(
                {
                    "index": index,
                    "input": repr(x),
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
            non_identity_count += 1
            continue

        if mr.required_fields is not None:
            missing_here = []
            for side, obs in (("source", y), ("followup", y_prime)):
                if not isinstance(obs, dict):
                    missing_here.append(f"{side}:not_dict")
                else:
                    absent = [f for f in mr.required_fields if f not in obs]
                    if absent:
                        missing_here.append(f"{side}:{','.join(absent)}")
            if missing_here:
                missing_fields.append({"index": index, "missing": missing_here})
                continue

        try:
            ny = mr.normalize(y) if mr.normalize is not None else y
            ny_prime = mr.normalize(y_prime) if mr.normalize is not None else y_prime
            ok = bool(mr.relation(x, x_prime, ny, ny_prime))
        except MissingObservationFieldsError as exc:
            missing_fields.append({"index": index, "reason": str(exc)})
            continue

        evaluated += 1
        if type_preserving_equal(x_prime, x):
            identity_count += 1
        else:
            non_identity_count += 1

        distinct_outputs.add(_canonical_key(ny))
        distinct_outputs.add(_canonical_key(ny_prime))

        if not ok:
            failures.append(
                {
                    "index": index,
                    "source": x,
                    "followup": x_prime,
                    "source_output": ny,
                    "followup_output": ny_prime,
                }
            )

    details = {
        "evaluated": evaluated,
        "precondition_skipped": precondition_skipped,
        "missing_observation_fields": missing_fields,
        "identity_count": identity_count,
        "non_identity_count": non_identity_count,
        "distinct_outputs": len(distinct_outputs),
        "failures": failures,
    }
    if failures:
        return {
            "status": "fail",
            "relation": mr.name,
            "reason": "relation_violated",
            "count": evaluated,
            "details": details,
        }
    if missing_fields:
        return {
            "status": "inconclusive",
            "relation": mr.name,
            "reason": "missing_observation_fields",
            "count": 0,
            "details": details,
        }
    if evaluated == 0:
        return {
            "status": "inconclusive",
            "relation": mr.name,
            "reason": "no_precondition_satisfied",
            "count": 0,
            "details": details,
        }
    if non_identity_count == 0:
        return {
            "status": "inconclusive",
            "relation": mr.name,
            "reason": "all_transforms_identity",
            "count": evaluated,
            "details": details,
        }
    if require_non_constant and len(distinct_inputs) >= 2 and len(distinct_outputs) <= 1:
        return {
            "status": "fail",
            "relation": mr.name,
            "reason": "degenerate_constant_output",
            "count": evaluated,
            "details": details,
        }
    return {
        "status": "pass",
        "relation": mr.name,
        "reason": "relation_satisfied",
        "count": evaluated,
        "details": details,
    }


def run_metamorphic_suite(
    sut: Callable[[Any], Any],
    inputs: list[Any],
    relations: list[MetamorphicRelation],
    *,
    require_non_constant: bool = False,
) -> dict:
    """Run all metamorphic relations and require every relation to pass without degenerate constancy."""
    if not relations:
        return {
            "status": "inconclusive",
            "summary": "No metamorphic relations supplied",
            "count": 0,
            "details": {"relations": []},
        }
    rows = [run_metamorphic(sut, inputs, mr, require_non_constant=require_non_constant) for mr in relations]
    failed = [row for row in rows if row["status"] == "fail"]
    inconclusive = [row for row in rows if row["status"] == "inconclusive"]
    status = "fail" if failed else "inconclusive" if inconclusive else "pass"
    total_cases = sum(row["count"] for row in rows)
    return {
        "status": status,
        "summary": f"{len(rows)} relations: {len(failed)} failed, {len(inconclusive)} inconclusive",
        "count": total_cases,
        "details": {"relations": rows},
    }


def _rotate_list(xs: list[Any]) -> list[Any]:
    return xs[1:] + xs[:1] if len(xs) > 1 else list(xs)


def _append_fresh_item(xs: list[int]) -> list[int]:
    next_val = (max(xs) + 1) if xs else 1
    return list(xs) + [next_val]


def sort_metamorphic_relations() -> list[MetamorphicRelation]:
    """Return permutation, idempotence, and append-membership relations for sorting."""
    return [
        MetamorphicRelation(
            name="permutation_invariance",
            precondition=lambda x: (
                isinstance(x, list) and len(x) >= 2 and len({type_preserving_key(v) for v in x}) >= 2
            ),
            transform=_rotate_list,
            relation=lambda x, xp, ny, nyp: type_preserving_equal(ny, nyp),
            normalize=lambda out: list(out) if isinstance(out, list) else out,
            description="Sorting rotated inputs produces identical ordered outputs.",
        ),
        MetamorphicRelation(
            name="idempotence",
            precondition=lambda x: (
                isinstance(x, list) and len(x) >= 2 and not type_preserving_equal(x, sorted(x))
            ),
            transform=lambda x: x,
            relation=lambda x, xp, ny, nyp: type_preserving_equal(ny, nyp),
            normalize=lambda out: list(out) if isinstance(out, list) else out,
            mode="self_compose",
            description="Applying sort to its own output yields the same output.",
        ),
        MetamorphicRelation(
            name="append_membership_preservation",
            precondition=lambda x: isinstance(x, list) and all(type(v) is int for v in x),
            transform=_append_fresh_item,
            relation=lambda x, xp, ny, nyp: (
                isinstance(ny, list)
                and isinstance(nyp, list)
                and len(nyp) == len(ny) + 1
                and len(ny) == len(x)
                and Counter(type_preserving_key(v) for v in nyp)
                == Counter(type_preserving_key(v) for v in ny) + Counter([type_preserving_key(xp[-1])])
            ),
            normalize=lambda out: list(out) if isinstance(out, list) else out,
            description="Appending a fresh element preserves existing multiset membership plus the new item.",
        ),
    ]


def normalize_recovery_observation(obs: dict) -> dict:
    """Strip volatile fields and return durable recovery state plus submit delta."""
    if not isinstance(obs, dict):
        raise MissingObservationFieldsError("Observation must be a dictionary")
    job = obs.get("job")
    if not isinstance(job, dict):
        raise MissingObservationFieldsError("Missing required observation field: 'job'")
    required_job_fields = ("status", "receipt", "result", "owner")
    missing_job = [f for f in required_job_fields if f not in job]
    if missing_job:
        raise MissingObservationFieldsError(
            f"Missing required durable job observation fields: {', '.join(missing_job)}"
        )
    if "submit_delta" not in obs or type(obs["submit_delta"]) is not int:
        raise MissingObservationFieldsError("Missing or non-int required observation field: 'submit_delta'")
    return {
        "durable": {
            "status": job["status"],
            "receipt": job["receipt"],
            "result": job["result"],
            "owner": job["owner"],
        },
        "submit_delta": obs["submit_delta"],
    }


def make_recovery_sut(recovery_mod: Any) -> Callable[[dict], dict]:
    """Build a stateful SUT wrapper running recovery_mod.reconcile N rounds in a fresh SQLite DB."""

    def sut(case: dict) -> dict:
        job_id = str(case["job_id"])
        status = str(case.get("initial_status", "pending"))
        receipt = case.get("receipt")
        rounds = int(case["rounds"])
        fail_poll_once = bool(case.get("fail_poll_once", False))
        with tempfile.TemporaryDirectory(prefix="indraloom-mr-") as tmp:
            db_path = Path(tmp) / "recovery.db"
            store = recovery_mod.RecoveryStore(db_path)
            remote = recovery_mod.FakeRemote()
            if receipt is not None:
                remote.remote_accepted[job_id] = {
                    "receipt": receipt,
                    "payload": "seed",
                    "result": f"done:{job_id}",
                }
            remote.fail_next_poll_timeout = fail_poll_once
            store.create_job(job_id, status=status, receipt=receipt)
            before_submits = remote.submit_attempts
            outcomes = [
                recovery_mod.reconcile(store, remote, job_id, f"worker-{idx + 1}") for idx in range(rounds)
            ]
            submit_delta = remote.submit_attempts - before_submits
            job = store.get_job(job_id)
            return {
                "job": job,
                "outcomes": outcomes,
                "submit_delta": submit_delta,
                "poll_calls": remote.poll_calls,
            }

    return sut


def recovery_idempotence_relation() -> MetamorphicRelation:
    """Metamorphic relation verifying repeat reconcile preserves durable state and adds zero submits."""
    return MetamorphicRelation(
        name="recovery_repeat_idempotence",
        precondition=lambda c: isinstance(c, dict) and "job_id" in c and int(c.get("rounds", 1)) >= 1,
        transform=lambda c: {**c, "rounds": int(c.get("rounds", 1)) + 1},
        normalize=normalize_recovery_observation,
        relation=lambda x, xp, ny, nyp: (
            type_preserving_equal(ny["durable"], nyp["durable"])
            and type(ny["submit_delta"]) is int
            and type(nyp["submit_delta"]) is int
            and ny["submit_delta"] == 0
            and nyp["submit_delta"] == 0
        ),
        description="Running reconcile twice preserves durable job observation and performs zero submits.",
    )


def run_metamorphic_plugin(root: Path, options: dict | None = None) -> dict:
    """Plugin entrypoint executing built-in metamorphic suites on request."""
    opts = dict(options or {})
    suite = opts.get("suite", "sort")
    if suite == "sort":
        inputs = opts.get("inputs", [[3, 1, 2], [5, 2, 4, 1], [9, 7, 8]])
        return run_metamorphic_suite(sorted, inputs, sort_metamorphic_relations())
    return {
        "status": "inconclusive",
        "summary": f"Unknown metamorphic plugin suite: {suite!r}",
        "count": 0,
        "details": {},
    }
