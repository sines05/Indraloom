"""Run each exploration case in a fresh project driver process."""

import hashlib
import itertools
import json
import random
import sys
import time
from pathlib import Path

from . import __version__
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
        sequences = check.get("sequences", [])
        if not isinstance(sequences, list) or any(
            not isinstance(row, list) or not row or not all(a in actions for a in row) for row in sequences
        ):
            raise ValueError("sequences must contain nonempty traces over configured actions")
        depth = _integer(check.get("depth", 3), "depth", 1, 64)
        count = sum(len(actions) ** n for n in range(depth + 1))
        extra = [row for row in sequences if len(row) > depth]
        count += len(extra)
        if count <= limit:
            return count, itertools.chain(
                (
                    {"actions": list(seq)}
                    for n in range(depth + 1)
                    for seq in itertools.product(actions, repeat=n)
                ),
                ({"actions": row} for row in extra),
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


def _commit_retry(check, root, folder, path, request, timeout):
    """Drop the first response and redeliver the same operation on a fresh process.

    Observe committed state independently, not through the driver's witness.
    Only supports duplicate delivery / response loss, not arbitrary fault sites.
    """
    import sqlite3
    import tempfile
    from contextlib import closing

    if request["fault"] not in ("duplicate_delivery", "response_lost_after_commit"):
        raise ValueError("sqlite_retry requires duplicate_delivery or response_lost_after_commit")
    query = check.get("observe_sql")
    if not isinstance(query, str) or not query.strip().lower().startswith("select "):
        raise ValueError("observe_sql must select the durable effect, including its multiplicity")
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        db = Path(temp).resolve() / "case.db"

        def observe():
            if db.is_symlink() or not db.is_file():
                raise ValueError("missing SQLite fixture")
            try:
                with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=1)) as conn:
                    conn.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
                    rows = conn.execute(query).fetchmany(1001)
            except sqlite3.Error as err:
                raise ValueError(f"durable observation failed: {err}") from err
            if not rows or len(rows) > 1000:
                raise ValueError("expected 1..1000 observation rows")
            return hashlib.sha256(_canonical_json(rows).encode()).hexdigest()

        def call(op):
            # Deliberately withhold fault, retry number and expected state from the SUT.
            payload = {"op": op, "database": str(db), "case_id": request["case_id"]}
            res = execute(
                [sys.executable, str(path)],
                root,
                folder,
                deadline - time.monotonic(),
                stdin=json.dumps(payload),
            )
            if res["code"] != 0 or res["error"] or res["timed_out"] or res["truncated"]:
                raise ValueError(f"{op} driver did not complete")
            return res["stdout"]

        call("setup")
        ident = db.stat().st_ino
        before = observe()
        call("apply")
        committed = observe()
        if before == committed or db.stat().st_ino != ident:
            raise ValueError("fault_not_observed: no durable commit on original fixture")
        reply = json.loads(call("apply"))
        after = observe()
        if db.stat().st_ino != ident or not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
            raise ValueError("invalid retry response or replaced fixture")
        witness = {
            "injected": request["fault"],
            "case_id": request["case_id"],
            "before": before,
            "committed": committed,
            "after_retry": after,
        }
        return after == committed and reply["ok"], witness


def replay(check: dict, root: Path, out: Path, request: dict) -> dict:
    """Repeat exactly one saved request, never substitute for a full run."""
    path = (root / check["driver"]).resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_file() or path.suffix != ".py":
        raise ValueError("Expected a Python driver in the project")
    if not isinstance(request, dict) or request.get("kind") != check["kind"]:
        raise ValueError("Request kind does not match the current check")
    if check["kind"] == "fault" and check.get("protocol") == "sqlite_retry":
        ok, witness = _commit_retry(check, root, out, path, request, check.get("timeout", 60))
    else:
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


def _canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":"))


def _campaign_id(check: dict, seed: int) -> str:
    payload = {
        "id": check.get("id") or "",
        "kind": check.get("kind") or "",
        "driver": check.get("driver") or "",
        "seed": seed,
    }
    return "camp-" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()[:12]


def _observation_plan(kind: str, campaign_id: str, seed: int) -> dict:
    expected_fields = (
        ["seed", "inputs"]
        if kind == "property"
        else ["actions_executed", "steps"]
        if kind == "stateful"
        else ["injected", "fault_site", "fault_reached_sut", "state_before", "state_after"]
    )
    return {
        "kind": kind,
        "campaign_id": campaign_id,
        "seed": seed,
        "requires_independent_witness": True,
        "expected_fields": expected_fields,
    }


def _parse_trace_process_response(result: dict, request: dict, expected_fixture_id: str) -> tuple[bool, dict]:
    if result["timed_out"]:
        raise ValueError("driver timed out")
    if result["error"] or result["code"] != 0 or result["truncated"]:
        raise ValueError("driver error, nonzero exit, or truncated output")
    lines = [ln.strip() for ln in result["stdout"].splitlines() if ln.strip()]
    if not lines:
        raise ValueError("driver produced empty output")
    if len(lines) == 1:
        single = json.loads(lines[0])
        if isinstance(single, dict) and single.get("op") == "observe" and "witness" not in single:
            parsed = [single]
        else:
            ok, witness = _response(result, request)
            if "fixture_id" in witness and witness["fixture_id"] != expected_fixture_id:
                raise ValueError("fixture_id mismatch in trace response")
            return ok, witness
    else:
        parsed = [json.loads(ln) for ln in lines]
    json.dumps(parsed, allow_nan=False)
    step_rows = [p for p in parsed if isinstance(p, dict) and p.get("op") == "step"]
    obs_rows = [p for p in parsed if isinstance(p, dict) and (p.get("op") == "observe" or "ok" in p)]
    if not obs_rows:
        raise ValueError("trace driver must return an observe/ok JSON line")
    final = obs_rows[-1]
    if type(final.get("ok")) is not bool:
        raise ValueError("driver must return a boolean ok")
    fixture_seen = final.get("fixture_id")
    if fixture_seen is not None and fixture_seen != expected_fixture_id:
        raise ValueError("fixture_id mismatch in trace response")
    witness = final.get("witness")
    if witness is None:
        witness = {
            "fixture_id": expected_fixture_id,
            "actions_executed": [s.get("action") for s in step_rows],
            "steps": step_rows,
            "observed": final.get("state") or final.get("observed") or {},
        }
    if not isinstance(witness, dict) or not witness:
        raise ValueError("driver must return a nonempty witness object")
    if step_rows and "steps" not in witness:
        witness = {**witness, "steps": step_rows}
    if step_rows and "actions_executed" not in witness:
        witness = {**witness, "actions_executed": [s.get("action") for s in step_rows]}
    return final["ok"], witness


def explore(check: dict, root: Path, out: Path) -> dict:
    details: dict = {}
    count = 0
    discarded_count = 0

    def report(status, summary):
        return dict(status=status, summary=summary, count=count, details=details)

    try:
        driver = check.get("driver")
        if not isinstance(driver, str) or Path(driver).is_absolute():
            raise ValueError("driver must be a project-relative Python file")
        path = (root / driver).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file() or path.suffix != ".py":
            raise ValueError("expected an existing .py driver under the project root")
        kind = check["kind"]
        seed = _integer(check.get("seed", 0), "seed", 0, 2**63 - 1)
        campaign_id = _campaign_id(check, seed)
        obs_plan = _observation_plan(kind, campaign_id, seed)
        planned, cases = _plan(check)
        reuse_proc_trace = bool(check.get("reuse_process_per_trace", False)) and kind == "stateful"
        strict_obs = bool(check.get("strict_observations", False))
        obs_integrity: dict = {
            "constant_witness": False,
            "sequence_mismatch": False,
            "barrier_only": False,
            "label_only_fault": False,
            "unique_fixtures": 0,
        }
        details.update(
            planned=planned,
            driver=driver,
            campaign_id=campaign_id,
            seed=seed,
            observation_plan=obs_plan,
            observation_integrity=obs_integrity,
            provenance_level="runner_observed",
        )
        deadline = time.monotonic() + check.get("timeout", 60)

        prop_pairs: list[tuple[str, str]] = []
        state_pairs: list[tuple[tuple[str, ...], str, dict]] = []
        witness_digests: list[str] = []
        seen_fixtures: set[str] = set()

        for index, case in enumerate(cases):
            case_id = f"{campaign_id}-case-{index:04d}"
            fixture_id = f"fix-{campaign_id}-{index:04d}"
            request = {
                "kind": kind,
                "index": index,
                "campaign_id": campaign_id,
                "case_id": case_id,
                "seed": seed,
                "observation_plan": obs_plan,
                **case,
            }
            folder = out / f"case-{index:04d}"
            details["case_dir"] = folder.name
            folder.mkdir()
            (folder / "request.json").write_text(
                json.dumps(request, allow_nan=False) + "\n", encoding="utf-8"
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("check timed out")

            if kind == "fault" and check.get("protocol") == "sqlite_retry":
                ok, witness = _commit_retry(check, root, folder, path, request, remaining)
                details.setdefault("commit_observations", []).append(witness)
                seen_fixtures.add(fixture_id)
            elif reuse_proc_trace:
                if fixture_id in seen_fixtures:
                    raise ValueError("duplicate fixture_id across traces")
                seen_fixtures.add(fixture_id)
                lines_in = [
                    json.dumps(
                        {
                            "op": "reset",
                            "campaign_id": campaign_id,
                            "case_id": case_id,
                            "fixture_id": fixture_id,
                            "seed": seed,
                        },
                        allow_nan=False,
                    )
                ]
                for step_idx, act in enumerate(case["actions"]):
                    lines_in.append(
                        json.dumps(
                            {
                                "op": "step",
                                "step_index": step_idx,
                                "action": act,
                                "case_id": case_id,
                                "fixture_id": fixture_id,
                            },
                            allow_nan=False,
                        )
                    )
                lines_in.append(
                    json.dumps(
                        {"op": "observe", "case_id": case_id, "fixture_id": fixture_id},
                        allow_nan=False,
                    )
                )
                lines_in.append(
                    json.dumps(
                        {"op": "teardown", "case_id": case_id, "fixture_id": fixture_id},
                        allow_nan=False,
                    )
                )
                payload = "\n".join(lines_in) + "\n"
                result = execute([sys.executable, str(path)], root, folder, remaining, stdin=payload)
                ok, witness = _parse_trace_process_response(result, request, fixture_id)
            else:
                payload = json.dumps(request, allow_nan=False) + "\n"
                result = execute([sys.executable, str(path)], root, folder, remaining, stdin=payload)
                ok, witness = _response(result, request)
                seen_fixtures.add(str(witness.get("fixture_id") or fixture_id))

            count += 1
            w_canon = _canonical_json(witness)
            witness_digests.append(hashlib.sha256(w_canon.encode("utf-8")).hexdigest())

            if kind == "stateful":
                req_actions = list(request.get("actions", []))
                if "actions_executed" in witness and witness["actions_executed"] != req_actions:
                    obs_integrity["sequence_mismatch"] = True
                    details["sequence_mismatch"] = True
                    return report(
                        "inconclusive",
                        f"sequence_mismatch at case {index}: expected {req_actions}, got {witness['actions_executed']}",
                    )
                steps = witness.get("steps", witness.get("trace"))
                if req_actions and (
                    not isinstance(steps, list)
                    or len(steps) != len(req_actions)
                    or any(
                        not isinstance(s, dict)
                        or "action" not in s
                        or not (s.keys() - {"action", "index", "case_id", "fixture_id"})
                        for s in steps
                    )
                ):
                    obs_integrity["missing_step_observations"] = True
                if isinstance(steps, list) and all(isinstance(s, dict) and "action" in s for s in steps):
                    if [s["action"] for s in steps] != req_actions:
                        obs_integrity["sequence_mismatch"] = True
                        details["sequence_mismatch"] = True
                        return report(
                            "inconclusive",
                            f"sequence_mismatch at case {index}: steps do not match requested actions",
                        )
                tr = witness.get("trace")
                if isinstance(tr, list) and all(isinstance(s, dict) and "action" in s for s in tr):
                    if [s["action"] for s in tr] != req_actions:
                        obs_integrity["sequence_mismatch"] = True
                        details["sequence_mismatch"] = True
                        return report(
                            "inconclusive",
                            f"sequence_mismatch at case {index}: trace does not match requested actions",
                        )
                state_pairs.append((tuple(req_actions), w_canon, witness))

            elif kind == "property":
                prop_pairs.append((_canonical_json(request["inputs"]), w_canon))

            elif kind == "fault":
                if set(witness.keys()) <= {"injected", "fault"}:
                    obs_integrity["label_only_fault"] = True
                    details["label_only_fault"] = True
                    if strict_obs:
                        return report(
                            "inconclusive",
                            "label_only_fault: driver returned only injected label without SUT observation",
                        )
                if witness.get("fault_reached_sut") is False:
                    obs_integrity["fault_reached_sut"] = False
                    details["fault_reached_sut"] = False
                    if strict_obs:
                        return report("inconclusive", "fault_did_not_reach_sut")
                if witness.get("blank_db_restart") is True:
                    obs_integrity["blank_db_restart"] = True
                    details["blank_db_restart"] = True
                    if strict_obs:
                        return report("inconclusive", "fault_blank_db_restart_rejected")

            if not ok:
                details.update(counterexample=request, witness=witness)
                break
        else:
            ok = True

        obs_integrity["unique_fixtures"] = len(seen_fixtures)
        artifact_digest = hashlib.sha256(
            _canonical_json(
                {
                    "campaign_id": campaign_id,
                    "driver": driver,
                    "executed_cases": count,
                    "witness_digests": witness_digests,
                }
            ).encode("utf-8")
        ).hexdigest()
        details["provenance"] = {
            "tool": "indraloom.exploration",
            "tool_version": __version__,
            "campaign_id": campaign_id,
            "seed": seed,
            "executed_cases": count,
            "discarded_cases": discarded_count,
            "total_cases": planned,
            "checker": str(check.get("id") or driver),
            "scope": "bounded",
            "artifact_digest": artifact_digest,
            "provenance_level": "runner_observed",
        }

        if not ok:
            return report("fail", f"Counterexample at case {count - 1}")

        # Post-run cross-case observation integrity checks
        if kind == "property":
            distinct_inputs = {inp for inp, _ in prop_pairs}
            distinct_witnesses = {w for _, w in prop_pairs}
            if len(distinct_inputs) >= 2 and len(distinct_witnesses) == 1:
                obs_integrity["constant_witness"] = True
                details["constant_witness"] = True
                if strict_obs:
                    return report(
                        "inconclusive",
                        "constant_witness: identical witness across distinct property inputs",
                    )

        if kind == "stateful" and state_pairs:
            details["executed_sequences"] = [
                list(seq) for seq, _, obs in state_pairs if seq and obs.get("steps", obs.get("trace"))
            ]
            nonempty = [(seq, wc, wobj) for seq, wc, wobj in state_pairs if len(seq) > 0]
            if len({seq for seq, _, _ in nonempty}) >= 2 and len({wc for _, wc, _ in nonempty}) == 1:
                obs_integrity["constant_witness"] = True
                obs_integrity["sequence_mismatch"] = True
                details["constant_witness"] = True
                details["sequence_mismatch"] = True
            by_len: dict[int, list[tuple[tuple[str, ...], str, dict]]] = {}
            for seq, wc, wobj in nonempty:
                by_len.setdefault(len(seq), []).append((seq, wc, wobj))
            for length, group in by_len.items():
                distinct_seqs = {s for s, _, _ in group}
                distinct_ws = {wc for _, wc, _ in group}
                if len(distinct_seqs) >= 2 and len(distinct_ws) == 1:
                    has_seq_evidence = any(
                        any(k in wobj for k in ("actions_executed", "steps", "trace")) for _, _, wobj in group
                    )
                    if not has_seq_evidence:
                        obs_integrity["constant_witness"] = True
                        obs_integrity["sequence_mismatch"] = True
                        details["constant_witness"] = True
                        details["sequence_mismatch"] = True
                        if any(
                            "barrier" in wobj
                            and not any(
                                k in wobj for k in ("steps", "trace", "actions_executed", "actual", "history")
                            )
                            for _, _, wobj in group
                        ):
                            obs_integrity["barrier_only"] = True
                            details["barrier_only"] = True
                        break
            if any(
                "barrier" in wobj
                and not any(k in wobj for k in ("steps", "trace", "actions_executed", "actual", "history"))
                for _, _, wobj in state_pairs
            ):
                obs_integrity["barrier_only"] = True
                details["barrier_only"] = True
            if strict_obs and (obs_integrity["sequence_mismatch"] or obs_integrity["barrier_only"]):
                return report("inconclusive", "stateful observation integrity check failed")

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
