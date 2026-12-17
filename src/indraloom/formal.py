"""Strict evidence readers for trusted formal tools and project inputs."""

from collections import deque
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from .process import execute


_STATS = re.compile(
    r"^([0-9]{1,20}) states? generated, ([0-9]{1,20}) distinct states? found, 0 states? left on queue\.$",
    re.M,
)
_STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def _result(status, summary, count=0, **details):
    return dict(status=status, summary=summary, count=count, details=details)


def _tlc(text):
    if re.search(r"(?im)^\s*(?:error:|fatal:|.*\bis violated\b)", text):
        return _result("fail", "TLC reported an error or violation")
    stats = list(_STATS.finditer(text))
    start = re.search(r"(?im)^Running breadth-first search model-checking\b", text)
    done = re.search(r"(?m)^Model checking completed\. No error has been found\.$", text)
    finished = re.search(r"(?m)^Finished in .+", text)
    if not (
        start
        and done
        and finished
        and len(stats) == 1
        and start.start() < done.start() < stats[0].start() < finished.start()
        and not re.search(r"(?i)\b(?:simulation|cancelled|interrupted|aborted)\b", text)
    ):
        return _result("inconclusive", "No complete exhaustive TLC report")
    generated, distinct = map(int, stats[0].groups())
    if not 0 < distinct <= generated:
        return _result("inconclusive", "Empty or inconsistent TLC state counts")
    return _result(
        "pass", f"TLC completed: {distinct} distinct states", distinct, generated=generated, distinct=distinct
    )


def _lean(text, theorem, forbid_trivial=False, required_terms=None, source_text=None):
    name = re.escape(theorem)
    if source_text is not None and re.search(
        r"Deterministic Lean 4 scaffold[^\n]*requires human/agent proof", source_text
    ):
        return _result(
            "inconclusive",
            f"Unapproved Lean scaffold cannot satisfy theorem {theorem}",
            theorem=theorem,
        )
    audit = re.findall(
        rf"^'{name}' (?:does not depend on any axioms|depends on axioms:\s*\[([^\]]+)\])$", text, re.M
    )
    if re.search(r"(?im)\b(?:error:|sorryAx\b|uses 'sorry')", text):
        return _result("fail", "Lean reported an error or unfinished proof")
    thm_match = re.search(rf"(?ms)^theorem {name}\b([^\n]*(?:\n(?![^\s]).*)*)", text)
    if len(audit) != 1 or not thm_match:
        return _result("inconclusive", "Missing unique theorem and axiom evidence")
    stmt_line = thm_match.group(0).split(":=", 1)[0]
    if forbid_trivial and re.search(rf"(?m)^theorem {name}\s*:\s*True\b", stmt_line):
        return _result("fail", f"Trivial Lean theorem {theorem} (: True) forbidden")
    if required_terms:
        missing_terms = [
            term for term in required_terms if not re.search(rf"\b{re.escape(term)}\b", stmt_line)
        ]
        if missing_terms:
            return _result(
                "fail",
                f"Lean theorem {theorem} does not bind required declarations: {', '.join(missing_terms)}",
                theorem=theorem,
                missing_terms=missing_terms,
            )
    axioms = [a.strip() for a in audit[0].split(",")] if audit[0] else []
    extra = set(axioms) - _STANDARD_AXIOMS
    if extra:
        return _result("fail", "Unapproved axioms: " + ", ".join(sorted(extra)), axioms=axioms)
    return _result("pass", f"Lean checked {theorem}", 1, theorem=theorem, axioms=axioms)


def _z3(text, expected):
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return _result("inconclusive", "Expected one definitive Z3 answer")
    answer = lines[0].lower()
    if answer == "unknown" or answer not in ("sat", "unsat"):
        return _result(
            "inconclusive",
            f"Z3 returned non-definitive answer: {lines[0][:120]}",
            0,
            expected=expected,
            actual=answer,
        )
    # Multiple check-sat answers (e.g. "sat\nunsat") are ambiguous -> inconclusive
    if any(ln.lower() in ("sat", "unsat", "unknown") for ln in lines[1:]):
        return _result("inconclusive", "Expected one definitive Z3 answer")
    extra: dict[str, object] = {"expected": expected, "actual": answer}
    if len(lines) > 1:
        extra["counterexample"] = "\n".join(lines[1:])[:4000]
    return _result(
        "pass" if answer == expected else "fail",
        f"Z3: {answer}, expected {expected}",
        1,
        **extra,
    )


def _file(check, field, root, suffix):
    value = check.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing {field}")
    path = (root / value).resolve()
    if not path.is_relative_to(root.resolve()) or path.suffix != suffix or not path.is_file():
        raise ValueError(f"Expected a project {suffix} file for {field}")
    return path


def _command(check, root, out):
    kind = check["kind"]
    executable = check.get("executable", "java" if kind == "tlc" and "jar" in check else kind)
    if not isinstance(executable, str) or not executable.strip():
        raise ValueError("Expected a nonempty executable")
    if kind == "tlc":
        model = _file(check, "file", root, ".tla")
        cfg = _file(check, "cfg", root, ".cfg")
        config = re.sub(r"\(\*.*?\*\)|\\\*[^\n]*", "", cfg.read_text(encoding="utf-8"), flags=re.S)
        directives = set(re.findall(r"(?m)^\s*([A-Z]+)\b", config))
        if not ("SPECIFICATION" in directives or {"INIT", "NEXT"} <= directives):
            raise ValueError("TLC cfg requires SPECIFICATION or INIT and NEXT")
        if not directives.intersection({"INVARIANT", "INVARIANTS", "PROPERTY", "PROPERTIES"}):
            raise ValueError("TLC cfg requires an invariant or property")
        if "jar" in check:
            argv = [executable, "-cp", str(_file(check, "jar", root, ".jar")), "tlc2.TLC"]
        elif "executable" in check:
            argv = [executable]
        else:
            argv = resolve_tlc_command() or [executable]
        argv = [*argv, "-metadir", str(out.resolve() / "states"), "-config", str(cfg), str(model)]
        return argv, None, _tlc
    if kind == "lean":
        if "executable" not in check:
            executable = resolve_lean_tool() or executable
        theorem = check.get("theorem")
        forbid_trivial = check.get("forbid_trivial", False)
        if type(forbid_trivial) is not bool:
            raise ValueError("forbid_trivial must be boolean")
        required_terms = check.get("required_terms")
        if required_terms is not None:
            if not isinstance(required_terms, list) or not all(
                isinstance(t, str) and t.strip() for t in required_terms
            ):
                raise ValueError("required_terms must be a list of nonblank strings")
        if not isinstance(theorem, str) or not re.fullmatch(
            r"[A-Za-z_][\w']*(?:\.[A-Za-z_][\w']*)*", theorem
        ):
            raise ValueError("Expected a simple qualified Lean theorem name")
        source = _file(check, "file", root, ".lean").read_text(encoding="utf-8")
        cleaned_lines = [
            ln
            for ln in source.splitlines()
            if ln.strip() not in (f"#print {theorem}", f"#print axioms {theorem}")
        ]
        stdin = "\n".join(cleaned_lines) + f"\n#print {theorem}\n#print axioms {theorem}\n"
        return (
            [executable, "--stdin"],
            stdin,
            lambda text: _lean(
                text,
                theorem,
                forbid_trivial,
                required_terms=required_terms,
                source_text=source,
            ),
        )
    if kind == "z3":
        if "executable" not in check:
            executable = resolve_z3_executable() or executable
        expected = check.get("expected")
        if expected not in ("sat", "unsat"):
            raise ValueError("Expected sat or unsat")
        source = _file(check, "file", root, ".smt2").read_text(encoding="utf-8")
        commands = re.sub(r";[^\n]*", "", source)
        if len(re.findall(r"\(\s*check-sat\s*\)", commands)) != 1 or re.search(
            r'\(\s*(?:echo|exit|include|check-sat-\w+)\b|["|]', commands
        ):
            raise ValueError("Expected simple SMT-LIB with one check-sat")
        return [executable, "-smt2", "-in"], source, lambda text: _z3(text, expected)
    raise ValueError("Unsupported formal tool")


def _parse_dot_value(raw_val: str) -> object:
    val = raw_val.strip()
    if val == "TRUE":
        return True
    if val == "FALSE":
        return False
    try:
        return json.loads(val)
    except ValueError:
        return val


def _synthesize_dot_traces(
    states: dict[str, dict],
    edges: dict[tuple[str, str], list[str]],
    initial: list[str],
    actions: dict[str, Any],
) -> tuple[list[list[str]], int]:
    """Deterministically synthesize transition-covering traces + >=1 disabled-action boundary probe."""
    init0 = sorted(initial)[0]
    # BFS from initial states to compute reachable (src, action) pairs and shortest paths from init0.
    adj: dict[str, list[tuple[str, str]]] = {}
    for (src, act), dsts in sorted(edges.items()):
        for dst in dsts:
            adj.setdefault(src, []).append((act, dst))

    parent: dict[str, tuple[str, str] | None] = {i: None for i in sorted(initial)}
    q: deque[str] = deque(sorted(initial))
    while q:
        cur = q.popleft()
        for act, dst in sorted(adj.get(cur, [])):
            if dst not in parent:
                parent[dst] = (cur, act)
                q.append(dst)

    def _path_from_init(node: str) -> list[str]:
        rev: list[str] = []
        cur = node
        while parent.get(cur) is not None:
            prev, act = parent[cur]  # type: ignore[misc]
            rev.append(act)
            cur = prev
        rev.reverse()
        return rev

    # Collect all reachable (src, action) pairs sorted deterministically.
    uncovered: list[tuple[str, str]] = sorted((src, act) for (src, act) in edges if src in parent)
    uncovered_set = set(uncovered)
    synthesized: list[list[str]] = []
    max_walk_len = 24

    while uncovered_set:
        # Pick the first uncovered edge with shortest path from init0.
        start_src, start_act = min(
            uncovered_set, key=lambda pair: (len(_path_from_init(pair[0])), pair[0], pair[1])
        )
        walk = _path_from_init(start_src)
        walk.append(start_act)
        uncovered_set.remove((start_src, start_act))
        cur_node = edges[(start_src, start_act)][0]

        while len(walk) < max_walk_len and uncovered_set:
            # Prefer an uncovered edge directly outgoing from cur_node.
            direct = sorted((a for (s, a) in uncovered_set if s == cur_node))
            if direct:
                nxt_act = direct[0]
                walk.append(nxt_act)
                uncovered_set.remove((cur_node, nxt_act))
                cur_node = edges[(cur_node, nxt_act)][0]
                continue
            # Otherwise BFS from cur_node for nearest uncovered edge.
            sub_parent: dict[str, tuple[str, str] | None] = {cur_node: None}
            sq: deque[str] = deque([cur_node])
            found_target: tuple[str, str] | None = None
            while sq and found_target is None:
                u = sq.popleft()
                for act, dst in sorted(adj.get(u, [])):
                    if (u, act) in uncovered_set:
                        found_target = (u, act)
                        break
                    if dst not in sub_parent:
                        sub_parent[dst] = (u, act)
                        sq.append(dst)
            if found_target is None:
                break
            u, act = found_target
            ext: list[str] = []
            c = u
            while sub_parent.get(c) is not None:
                p_node, p_act = sub_parent[c]  # type: ignore[misc]
                ext.append(p_act)
                c = p_node
            ext.reverse()
            if len(walk) + len(ext) + 1 > max_walk_len:
                break
            walk.extend(ext)
            walk.append(act)
            uncovered_set.remove((u, act))
            cur_node = edges[(u, act)][0]

        synthesized.append(walk)

    # Ensure at least one disabled-action boundary probe for every action that can be disabled.
    disabled_count = 0
    probed_disabled_acts: set[str] = set()
    for tr in synthesized:
        cur_set = {init0}
        for act in tr:
            nxt_set: set[str] = set()
            any_enabled = False
            for s in cur_set:
                if (s, act) in edges:
                    any_enabled = True
                    nxt_set.update(edges[(s, act)])
            if not any_enabled:
                disabled_count += 1
                probed_disabled_acts.add(act)
            else:
                cur_set = nxt_set

    ordered_nodes = sorted(parent, key=lambda n: (len(_path_from_init(n)), n))
    for act in sorted(actions):
        if act in probed_disabled_acts:
            continue
        for state_node in ordered_nodes:
            if (state_node, act) not in edges:
                probe_walk = _path_from_init(state_node) + [act]
                synthesized.append(probe_walk)
                disabled_count += 1
                probed_disabled_acts.add(act)
                break

    # Ensure >= 2 distinct traces for nontrivial models (constant-replay protection).
    if len(actions) >= 2 and len(synthesized) < 2 and synthesized:
        alt_added = False
        for act in sorted(actions):
            if (init0, act) in edges:
                cand_tr = [act]
                if cand_tr != synthesized[0]:
                    synthesized.append(cand_tr)
                    alt_added = True
                    break
        if not alt_added:
            for act in sorted(actions):
                cand_tr = [act]
                if cand_tr != synthesized[0]:
                    synthesized.append(cand_tr)
                    break

    return synthesized, disabled_count


def _tlc_traces(dot: str, mapping: dict, distinct: int) -> tuple[list, dict]:
    """Read states and action edges (including nondeterminism) from TLC's DOT dump and build replay traces."""
    columns, actions = mapping["state"], mapping["actions"]
    if not columns or not actions or not all(isinstance(v, str) and v for v in columns.values()):
        raise ValueError("Missing replay mapping")
    if len(set(columns.values()) | {"enabled"}) != len(columns) + 1:
        raise ValueError("State columns must be unique and exclude enabled")
    states: dict[str, dict] = {}
    edges: dict[tuple[str, str], list[str]] = {}
    initial: list[str] = []
    for line in dot.splitlines():
        node = re.match(r'^(-?\d+) \[label=("(?:\\.|[^"\\])*")', line)
        if node:
            key, raw = node.groups()
            state = {}
            for item in json.loads(raw).splitlines():
                name, value = item.removeprefix("/\\ ").split(" = ", 1)
                if name in columns:
                    state[columns[name]] = _parse_dot_value(value)
            if len(state) != len(columns):
                raise ValueError("Incomplete replay state mapping")
            states[key] = state
            if "style = filled" in line:
                initial.append(key)
        elif "->" in line:
            edge = re.match(r'^(-?\d+) -> (-?\d+) \[label="([^"\\]+)"', line)
            if not edge:
                raise ValueError("Unsupported TLC edge")
            start, end, action = edge.groups()
            if start == end and action == "Next":
                continue  # Explicit stutter
            targets = edges.setdefault((start, action), [])
            if end not in targets:
                targets.append(end)
    if not initial or len(states) != distinct or {a for _, a in edges} != set(actions):
        raise ValueError("Incomplete TLC state or action coverage")

    raw_traces = mapping.get("traces")
    auto_synthesized = raw_traces is None or raw_traces == "auto"
    if auto_synthesized:
        trace_paths, _ = _synthesize_dot_traces(states, edges, initial, actions)
        trace_source = "auto_synthesized_from_dot"
    else:
        trace_paths = raw_traces
        trace_source = "explicit_mapping"

    if not isinstance(trace_paths, list) or not trace_paths:
        raise ValueError("Empty replay traces")

    traces: list[list[dict]] = []
    enabled_actions: set[str] = set()
    for raw_entry in trace_paths:
        if isinstance(raw_entry, dict):
            path = raw_entry.get("steps") or raw_entry.get("actions")
            trace_kind = str(raw_entry.get("trace_kind") or "successful_walk")
        else:
            path = raw_entry
            trace_kind = "successful_walk"
        if not isinstance(path, list) or not path:
            raise ValueError("Empty replay path")

        frontier = sorted(initial)
        steps: list[dict] = []
        for s_idx, action in enumerate(path):
            if action not in actions:
                raise ValueError(f"Unmapped replay action: {action!r}")
            cand_transitions: list[dict] = []
            next_frontier: list[str] = []
            seen_next: set[str] = set()
            any_enabled = False
            for src in frontier:
                if (src, action) in edges:
                    any_enabled = True
                    enabled_actions.add(action)
                    for dst in edges[(src, action)]:
                        cand_transitions.append(
                            {
                                "from_id": src,
                                "to_id": dst,
                                "enabled": True,
                                "expected_state": {**states[dst], "enabled": True},
                            }
                        )
                        if dst not in seen_next:
                            seen_next.add(dst)
                            next_frontier.append(dst)
                else:
                    cand_transitions.append(
                        {
                            "from_id": src,
                            "to_id": src,
                            "enabled": False,
                            "expected_state": {**states[src], "enabled": False},
                        }
                    )
                    if src not in seen_next:
                        seen_next.add(src)
                        next_frontier.append(src)
            if any_enabled:
                # Prefer enabled targets for static fallback display while keeping full candidate_transitions
                enabled_next = [t["to_id"] for t in cand_transitions if t["enabled"]]
                frontier = list(dict.fromkeys(enabled_next))
            else:
                frontier = next_frontier

            primary_exp = cand_transitions[0]["expected_state"]
            step_rec: dict[str, Any] = {
                "action": action,
                "expected_state": primary_exp,
                "candidate_transitions": cand_transitions,
                "trace_kind": trace_kind,
                "trace_source": trace_source,
            }
            if s_idx == 0:
                step_rec["initial_state"] = dict(states[sorted(initial)[0]])
                step_rec["initial_node_ids"] = sorted(initial)
            steps.append(step_rec)
        traces.append(steps)

    if enabled_actions != set(actions):
        raise ValueError("Not every mapped action exercised while enabled")
    return traces, {key: value["api"] for key, value in actions.items()}


def _replay_tlc(check, root, out, env, graph, details):
    mapping = json.loads(_file(check, "replay", root, ".json").read_text(encoding="utf-8"))
    dot_text = graph.read_text(encoding="utf-8")
    traces, action_map = _tlc_traces(dot_text, mapping, details["distinct"])
    total_model_edges = sum(
        1 for ln in dot_text.splitlines() if "->" in ln and not re.match(r'^(-?\d+) -> \1 \[label="Next"', ln)
    )

    def run_steps(steps):
        # Never send the oracle's expected state, candidate transitions, or enabledness to the implementation.
        inputs = []
        for s in steps:
            act_spec = mapping["actions"][s["action"]]
            clean_spec = {
                k: v
                for k, v in act_spec.items()
                if k not in ("expected_state", "candidate_transitions", "enabled", "initial_state")
            }
            inputs.append(clean_spec)
        result = execute(
            check["replay_argv"],
            root,
            out,
            timeout=check.get("timeout", 60),
            env=env,
            stdin=json.dumps(inputs),
        )
        if result["code"] != 0 or result["timed_out"] or result["error"] or result["truncated"]:
            raise ValueError("Replay runner did not complete")
        return json.loads(result["stdout"])["trace"]

    return verify_model_to_code_replay(
        model_digest=details["model_digest"],
        traces=traces,
        bounds=details["bounds"],
        action_map=action_map,
        code_runner=run_steps,
        required_actions=list(action_map),
        assumptions=list(mapping.get("assumptions") or []),
        mapping=mapping,
        policy=check.get("policy") if check.get("policy") is not None else mapping.get("policy"),
        total_model_edges=total_model_edges,
    )


def formal(check: dict, root: Path, out: Path) -> dict:
    from .storage import current_isolated_env, isolated_env_context, isolated_subprocess_env

    try:
        argv, stdin, classify = _command(check, root, out)
    except (OSError, ValueError) as exc:
        return _result("inconclusive", str(exc))
    active_env = current_isolated_env()
    if active_env is not None:
        return _run_formal(check, root, out, active_env, argv, stdin, classify)
    with tempfile.TemporaryDirectory(prefix="indraloom-formal-env-") as tmp_env:
        iso_env = isolated_subprocess_env(Path(tmp_env))
        with isolated_env_context(iso_env):
            return _run_formal(check, root, out, iso_env, argv, stdin, classify)


def _prepare_tlc_work_argv(check, root: Path, out: Path, argv: list[str]) -> tuple[list[str], Path]:
    """Copy TLA/CFG files into `out/tlc_work` and rewrite argv so TLC never pollutes `root`."""
    tlc_work = out.resolve() / "tlc_work"
    tlc_work.mkdir(parents=True, exist_ok=True)
    model_src = _file(check, "file", root, ".tla")
    cfg_src = _file(check, "cfg", root, ".cfg")
    # Copy all sibling .tla modules in model_src.parent (for EXTENDS) plus cfg_src
    for sibling in model_src.parent.glob("*.tla"):
        if sibling.is_file() and not sibling.is_symlink():
            shutil.copy2(sibling, tlc_work / sibling.name)
    shutil.copy2(cfg_src, tlc_work / cfg_src.name)
    model_dst = tlc_work / model_src.name
    cfg_dst = tlc_work / cfg_src.name
    states_dir = tlc_work / "states"
    states_dir.mkdir(parents=True, exist_ok=True)

    new_argv = list(argv)
    for idx, arg in enumerate(new_argv):
        if arg == "-config" and idx + 1 < len(new_argv):
            new_argv[idx + 1] = str(cfg_dst)
        elif arg == "-metadir" and idx + 1 < len(new_argv):
            new_argv[idx + 1] = str(states_dir)
        elif arg == str(model_src):
            new_argv[idx] = str(model_dst)
    return new_argv, tlc_work


def _cleanup_ttrace_files(directory: Path) -> None:
    if not directory.is_dir():
        return
    for item in directory.iterdir():
        if "_TTrace_" in item.name and item.suffix in (".tla", ".bin"):
            item.unlink(missing_ok=True)


def _run_formal(check, root, out, env, argv, stdin, classify):
    exec_cwd = root
    if check["kind"] == "tlc":
        try:
            inputs = [
                str(_file(check, k, root, suffix).relative_to(root.resolve()))
                for k, suffix in (("file", ".tla"), ("cfg", ".cfg"), ("replay", ".json"))
                if k in check
            ]
            closure = hash_file_closure(root, inputs)
            argv, exec_cwd = _prepare_tlc_work_argv(check, root, out, argv)
            if "replay" in check:
                graph = out.resolve() / "replay.dot"
                graph.unlink(missing_ok=True)
                argv[-1:-1] = ["-dump", "dot,actionlabels", str(graph)]
        except (ValueError, OSError) as exc:
            return _result("inconclusive", f"Invalid TLC inputs: {exc}")
    try:
        run = execute(argv, exec_cwd, out, timeout=check.get("timeout", 60), env=env, stdin=stdin)
    finally:
        if check["kind"] == "tlc":
            _cleanup_ttrace_files(exec_cwd)
    if run["timed_out"] or run["error"] or run["truncated"] or run["code"] is None:
        return _result("inconclusive", run["error"] or "Incomplete formal tool execution")
    if run["code"] != 0:
        if check["kind"] == "tlc" and run.get("stdout"):
            parsed_fail = evaluate_tlc_report(run["stdout"].replace("\r\n", "\n"))
            if parsed_fail.get("status") == "fail":
                return _result(
                    "fail",
                    parsed_fail["summary"],
                    **{k: v for k, v in parsed_fail.items() if k not in ("status", "summary")},
                )
        return _result("fail", f"{check['kind']} exited with code {run['code']}")
    if run["stderr"].strip():
        return _result("inconclusive", "Unexpected formal tool diagnostics on stderr")
    result = classify(run["stdout"].replace("\r\n", "\n"))
    if check["kind"] != "tlc" or result["status"] != "pass":
        return result
    details = result["details"]
    details.update(
        coverage_scope="model_only",
        closes_implementation_obligation=False,
        tool_version=run["stdout"].splitlines()[0],
    )
    try:
        if closure != hash_file_closure(root, inputs):
            raise ValueError("TLC inputs changed during checking")
        if check.get("policy") is not None:
            combined = hashlib.sha256(
                json.dumps(
                    {"closure": closure["closure_sha256"], "policy": check["policy"]},
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            details.update(model_digest="sha256:" + combined, inputs=closure["files"])
        else:
            details.update(model_digest="sha256:" + closure["closure_sha256"], inputs=closure["files"])
        config = _file(check, "cfg", root, ".cfg").read_text(encoding="utf-8")
        details["bounds"] = dict(re.findall(r"(?m)^\s*(\w+)\s*=\s*([^\n]+)$", config))
        if "replay" not in check:
            return result
        replay = _replay_tlc(check, root, out, env, out / "replay.dot", details)
        if closure != hash_file_closure(root, inputs):
            raise ValueError("Replay inputs changed")
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
        return _result("inconclusive", f"Incomplete TLC replay: {exc}", **details)
    details.update(replay)
    result.update(status=replay["status"], summary=replay["reason"])
    return result


_SPEC_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VALID_SORTS = frozenset({"Int", "Nat", "Bool"})
_BOOL_NARY_OPS = frozenset({"and", "or"})
_BOOL_BIN_OPS = frozenset({"implies", "iff"})
_CMP_INT_OPS = frozenset({"<", "<=", ">", ">="})
_ARITH_OPS = frozenset({"+", "-", "*"})


TLA2TOOLS_SHA256 = "b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7"
LEAN_VERSION = "4.16.0"


def resolve_lean_tool(name: str = "lean") -> str | None:
    """Find the pinned toolchain directly, without triggering elan downloads."""
    override = os.environ.get(f"INDRALOOM_{name.upper()}", "").strip()
    if override:
        return shutil.which(override)
    home = Path(os.environ.get("ELAN_HOME") or Path.home() / ".elan")
    tool = home / "toolchains" / f"leanprover--lean4---v{LEAN_VERSION}" / "bin" / name
    if sys.platform == "win32":
        tool = tool.with_suffix(".exe")
    if tool.is_file() and shutil.which(str(tool)):
        return str(tool)
    found = shutil.which(name)
    if found and Path(found).parent == home / "bin":
        return None  # elan proxy may download a project-selected toolchain
    return found


def resolve_java() -> str | None:
    java = Path.home() / ".local" / "share" / "indraloom" / "tools" / "java" / "bin" / "java"
    return shutil.which("java") or (str(java) if java.is_file() else None)


def resolve_tlc_command() -> list[str] | None:
    """Resolve TLC command prefix from PATH (`tlc`), INDRALOOM_TLC_JAR, or user data dir + java."""
    tlc_bin = shutil.which("tlc")
    if tlc_bin:
        return [tlc_bin]
    java_bin = resolve_java()
    if not java_bin:
        return None
    env_jar = os.environ.get("INDRALOOM_TLC_JAR", "").strip()
    candidates = (
        [Path(env_jar)]
        if env_jar
        else [Path.home() / ".local" / "share" / "indraloom" / "tools" / "tla2tools.jar"]
    )
    for jar in candidates:
        if jar.is_file():
            with jar.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() == TLA2TOOLS_SHA256:
                    return [java_bin, "-cp", str(jar.resolve()), "tlc2.TLC"]
    return None


def resolve_z3_executable(executable: str | None = None) -> str | None:
    """Resolve Z3 binary from explicit path, INDRALOOM_Z3 env var, or PATH."""
    if executable:
        cand = Path(executable)
        if cand.is_file() or shutil.which(executable):
            return executable
        return None
    env_z3 = os.environ.get("INDRALOOM_Z3", "").strip()
    if env_z3:
        cand = Path(env_z3)
        if cand.is_file():
            return str(cand)
        found = shutil.which(env_z3)
        if found:
            return found
        return None
    bundled = Path(sys.executable).with_name("z3.exe" if os.name == "nt" else "z3")
    return shutil.which("z3") or (str(bundled) if bundled.is_file() else None)


def _validate_variables(variables: object) -> dict[str, str]:
    if not isinstance(variables, dict) or not variables:
        raise ValueError("variables must be a nonempty mapping of identifier to sort")
    cleaned: dict[str, str] = {}
    for name, sort in variables.items():
        if not isinstance(name, str) or not _SPEC_IDENT.fullmatch(name):
            raise ValueError(f"Invalid variable identifier: {name!r}")
        if sort not in _VALID_SORTS:
            raise ValueError(f"Unsupported sort {sort!r} for variable {name!r}")
        cleaned[name] = sort
    return cleaned


def _base_sort(sort: str) -> str:
    return "Int" if sort == "Nat" else sort


def validate_spec_ast(
    node: object,
    variables: dict[str, str],
    expected_sort: str | None = None,
) -> str:
    """Validate structured formula AST and forbid free-form string expressions."""
    if isinstance(node, str):
        raise ValueError("Free-form formula strings are forbidden; use structured AST")
    if not isinstance(node, dict):
        raise ValueError(f"Expected AST node dict, got {type(node).__name__}")

    cleaned_vars = _validate_variables(variables)
    inferred: str
    if "const" in node and len(node) == 1:
        val = node["const"]
        if isinstance(val, bool):
            inferred = "Bool"
        elif isinstance(val, int):
            inferred = "Int"
        else:
            raise ValueError(f"Unsupported constant literal: {val!r}")
    elif "var" in node and len(node) == 1:
        vname = node["var"]
        if not isinstance(vname, str) or vname not in cleaned_vars:
            raise ValueError(f"Undeclared variable reference: {vname!r}")
        inferred = _base_sort(cleaned_vars[vname])
    elif "op" in node and "args" in node and set(node) <= {"op", "args"}:
        op = node["op"]
        args = node["args"]
        if not isinstance(op, str) or not isinstance(args, list):
            raise ValueError("AST op must be str and args must be list")
        if op == "not":
            if len(args) != 1:
                raise ValueError("'not' requires exactly 1 argument")
            validate_spec_ast(args[0], cleaned_vars, "Bool")
            inferred = "Bool"
        elif op in _BOOL_NARY_OPS:
            if not args:
                raise ValueError(f"{op!r} requires at least 1 argument")
            for arg in args:
                validate_spec_ast(arg, cleaned_vars, "Bool")
            inferred = "Bool"
        elif op in _BOOL_BIN_OPS:
            if len(args) != 2:
                raise ValueError(f"{op!r} requires exactly 2 arguments")
            validate_spec_ast(args[0], cleaned_vars, "Bool")
            validate_spec_ast(args[1], cleaned_vars, "Bool")
            inferred = "Bool"
        elif op in ("=", "!="):
            if len(args) != 2:
                raise ValueError(f"{op!r} requires exactly 2 arguments")
            s0 = validate_spec_ast(args[0], cleaned_vars)
            s1 = validate_spec_ast(args[1], cleaned_vars)
            if s0 != s1:
                raise ValueError(f"Sort mismatch in {op!r}: {s0} vs {s1}")
            inferred = "Bool"
        elif op in _CMP_INT_OPS:
            if len(args) != 2:
                raise ValueError(f"{op!r} requires exactly 2 integer arguments")
            validate_spec_ast(args[0], cleaned_vars, "Int")
            validate_spec_ast(args[1], cleaned_vars, "Int")
            inferred = "Bool"
        elif op in _ARITH_OPS:
            if op == "-" and len(args) not in (1, 2):
                raise ValueError("'-' requires 1 or 2 integer arguments")
            if op in ("+", "*") and len(args) < 2:
                raise ValueError(f"{op!r} requires at least 2 integer arguments")
            for arg in args:
                validate_spec_ast(arg, cleaned_vars, "Int")
            inferred = "Int"
        else:
            raise ValueError(f"Unsupported AST operator: {op!r}")
    else:
        raise ValueError(f"Malformed AST node keys: {sorted(node)}")

    if expected_sort is not None and inferred != expected_sort:
        raise ValueError(f"Expected {expected_sort} expression, got {inferred}")
    return inferred


def _canonical_ast(node: dict) -> str:
    return json.dumps(node, sort_keys=True, separators=(",", ":"))


def expr_to_smt2(node: dict, variables: dict[str, str]) -> str:
    """Validate AST node and serialize it into a safe SMT-LIB2 s-expression."""
    validate_spec_ast(node, variables)

    def emit(cur: dict) -> str:
        if "const" in cur:
            val = cur["const"]
            if isinstance(val, bool):
                return "true" if val else "false"
            return f"(- {-val})" if val < 0 else str(val)
        if "var" in cur:
            return cur["var"]
        op = cur["op"]
        rendered = [emit(arg) for arg in cur["args"]]
        if op == "implies":
            return f"(=> {rendered[0]} {rendered[1]})"
        if op == "iff":
            return f"(= {rendered[0]} {rendered[1]})"
        if op == "!=":
            return f"(distinct {rendered[0]} {rendered[1]})"
        return f"({op} {' '.join(rendered)})"

    return emit(node)


def _eval_ast(node: dict, env: dict[str, int | bool]) -> int | bool:
    if "const" in node:
        return node["const"]
    if "var" in node:
        return env[node["var"]]
    op = node["op"]
    args = [_eval_ast(a, env) for a in node["args"]]
    if op == "not":
        return not bool(args[0])
    if op == "and":
        return all(bool(a) for a in args)
    if op == "or":
        return any(bool(a) for a in args)
    if op == "implies":
        return (not bool(args[0])) or bool(args[1])
    if op == "iff":
        return bool(args[0]) == bool(args[1])
    if op == "=":
        return args[0] == args[1]
    if op == "!=":
        return args[0] != args[1]
    if op == "<":
        return int(args[0]) < int(args[1])
    if op == "<=":
        return int(args[0]) <= int(args[1])
    if op == ">":
        return int(args[0]) > int(args[1])
    if op == ">=":
        return int(args[0]) >= int(args[1])
    if op == "+":
        return sum(int(a) for a in args)
    if op == "-":
        return -int(args[0]) if len(args) == 1 else int(args[0]) - int(args[1])
    if op == "*":
        prod = 1
        for a in args:
            prod *= int(a)
        return prod
    raise ValueError(f"Unsupported AST operator: {op!r}")


def _check_witness(
    witness: dict,
    variables: dict[str, str],
    preconditions: list[dict],
    assumptions: list[dict],
    invariant: dict,
    postcondition: dict | None,
    reference_requirement: dict | None,
) -> tuple[bool, str]:
    if not isinstance(witness, dict) or set(witness) != set(variables):
        return False, "Witness keys must match declared spec variables exactly"
    for name, sort in variables.items():
        val = witness[name]
        if sort == "Bool" and type(val) is not bool:
            return False, f"Witness {name!r} must be Bool"
        if sort == "Int" and type(val) is not int:
            return False, f"Witness {name!r} must be Int"
        if sort == "Nat" and (type(val) is not int or val < 0):
            return False, f"Witness {name!r} must be Nat (>= 0)"
    for idx, pre in enumerate(preconditions):
        if not _eval_ast(pre, witness):
            return False, f"Witness violates precondition[{idx}]"
    for idx, assump in enumerate(assumptions):
        if not _eval_ast(assump, witness):
            return False, f"Witness violates assumption[{idx}]"
    if not _eval_ast(invariant, witness):
        return False, "Witness violates invariant"
    if postcondition is not None and not _eval_ast(postcondition, witness):
        return False, "Witness violates postcondition"
    if reference_requirement is not None and not _eval_ast(reference_requirement, witness):
        return False, "Witness violates reference_requirement"
    return True, "Witness satisfies domain, assumptions, and obligations"


def evaluate_spec_quality(
    spec: dict,
    root: Path,
    out: Path,
    *,
    executable: str | None = None,
    timeout: float = 30.0,
) -> dict:
    """Challenge spec preconditions, assumptions, invariants, and independent requirements with Z3."""
    if not isinstance(spec, dict):
        return {
            "status": "fail",
            "finding": "invalid_spec_ast",
            "summary": "Specification must be a dictionary",
            "proved": False,
            "fragment": None,
            "count": 0,
            "details": {},
        }
    name = spec.get("name")
    fragment = spec.get("fragment", "QF_LIA")
    if not isinstance(name, str) or not name.strip():
        return {
            "status": "fail",
            "finding": "invalid_spec_ast",
            "summary": "Specification name must be a nonblank string",
            "proved": False,
            "fragment": fragment,
            "count": 0,
            "details": {},
        }
    if not isinstance(fragment, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", fragment):
        return {
            "status": "fail",
            "finding": "invalid_spec_ast",
            "summary": f"Unsupported SMT logic fragment: {fragment!r}",
            "proved": False,
            "fragment": str(fragment),
            "count": 0,
            "details": {},
        }

    try:
        variables = _validate_variables(spec.get("variables"))
        preconditions = spec.get("preconditions", [])
        assumptions = spec.get("assumptions", [])
        invariant = spec.get("invariant")
        postcondition = spec.get("postcondition")
        ref_req = spec.get("reference_requirement")
        ref_domain = spec.get("reference_domain")
        if not isinstance(preconditions, list) or not isinstance(assumptions, list):
            raise ValueError("preconditions and assumptions must be lists of AST predicates")
        for clause in [*preconditions, *assumptions, invariant]:
            validate_spec_ast(clause, variables, "Bool")
        if postcondition is not None:
            validate_spec_ast(postcondition, variables, "Bool")
        if ref_domain is not None:
            ref_vars = _validate_variables(ref_domain)
        else:
            ref_vars = variables
        if ref_req is not None:
            validate_spec_ast(ref_req, ref_vars, "Bool")
    except ValueError as exc:
        return {
            "status": "fail",
            "finding": "invalid_spec_ast",
            "summary": str(exc),
            "proved": False,
            "fragment": fragment,
            "count": 0,
            "details": {"error": str(exc)},
        }

    if ref_req is not None and ref_domain is not None and ref_vars != variables:
        return {
            "status": "fail",
            "finding": "domain_mismatch",
            "summary": "reference_requirement domain does not match specification variables",
            "proved": False,
            "fragment": fragment,
            "count": 0,
            "details": {"variables": variables, "reference_domain": ref_vars},
        }

    if invariant == {"const": True} or postcondition == {"const": True}:
        return {
            "status": "fail",
            "finding": "trivial_true_constant",
            "summary": "Direct constant True invariant or postcondition rejected",
            "proved": False,
            "fragment": fragment,
            "count": 0,
            "details": {},
        }

    assumption_keys = {_canonical_ast(c) for c in [*preconditions, *assumptions]}
    if _canonical_ast(invariant) in assumption_keys or (
        postcondition is not None and _canonical_ast(postcondition) in assumption_keys
    ):
        return {
            "status": "fail",
            "finding": "conclusion_duplicates_assumption",
            "summary": "Conclusion syntactically duplicates a precondition or assumption",
            "proved": False,
            "fragment": fragment,
            "count": 0,
            "details": {},
        }

    if "witness" in spec and spec["witness"] is not None:
        ok_w, reason_w = _check_witness(
            spec["witness"],
            variables,
            preconditions,
            assumptions,
            invariant,
            postcondition,
            ref_req,
        )
        if not ok_w:
            return {
                "status": "fail",
                "finding": "invalid_witness",
                "summary": reason_w,
                "proved": False,
                "fragment": fragment,
                "count": 0,
                "details": {"witness": spec["witness"]},
            }

    z3_bin = resolve_z3_executable(executable)
    if z3_bin is None:
        return {
            "status": "inconclusive",
            "finding": "solver_unavailable",
            "summary": "No Z3 executable found via executable, INDRALOOM_Z3, or PATH",
            "proved": False,
            "fragment": fragment,
            "count": 0,
            "details": {},
        }

    base_lines = [f"(set-logic {fragment})"]
    for vname, sort in variables.items():
        base_lines.append(f"(declare-const {vname} {_base_sort(sort)})")
        if sort == "Nat":
            base_lines.append(f"(assert (>= {vname} 0))")
    pre_lines = [f"(assert {expr_to_smt2(p, variables)})" for p in preconditions]
    assump_lines = [f"(assert {expr_to_smt2(a, variables)})" for a in assumptions]
    target_ast = {"op": "and", "args": [invariant, postcondition]} if postcondition is not None else invariant
    target_smt = expr_to_smt2(target_ast, variables)

    out.mkdir(parents=True, exist_ok=True)
    queries: list[dict] = []
    from .storage import current_isolated_env, isolated_env_context, isolated_subprocess_env

    def run_query(label: str, lines: list[str]) -> str:
        script = "\n".join([*lines, "(check-sat)", ""])
        qdir = out / label
        qdir.mkdir(parents=True, exist_ok=True)
        active_env = current_isolated_env()
        if active_env is not None:
            run = execute([z3_bin, "-smt2", "-in"], root, qdir, timeout=timeout, env=active_env, stdin=script)
        else:
            with tempfile.TemporaryDirectory(prefix="indraloom-z3-env-") as tmp_env:
                iso_env = isolated_subprocess_env(Path(tmp_env))
                with isolated_env_context(iso_env):
                    run = execute(
                        [z3_bin, "-smt2", "-in"], root, qdir, timeout=timeout, env=iso_env, stdin=script
                    )
        answer = "inconclusive"
        if not (
            run["timed_out"] or run["error"] or run["truncated"] or run["code"] != 0 or run["stderr"].strip()
        ):
            text = run["stdout"].strip()
            if text in ("sat", "unsat"):
                answer = text
        queries.append(
            {
                "query": label,
                "answer": answer,
                "timed_out": run["timed_out"],
                "code": run["code"],
            }
        )
        return answer

    # Query 1: SAT(Domain & Preconditions & Assumptions) -> non-vacuous domain
    q1 = run_query("pre_sat", [*base_lines, *pre_lines, *assump_lines])
    if q1 == "inconclusive":
        return {
            "status": "inconclusive",
            "finding": "solver_inconclusive",
            "summary": f"Precondition satisfiability query inconclusive in {fragment}",
            "proved": False,
            "fragment": fragment,
            "count": len(queries),
            "details": {"queries": queries},
        }
    if q1 == "unsat":
        return {
            "status": "fail",
            "finding": "vacuous_precondition",
            "summary": "Preconditions and assumptions are unsatisfiable (vacuous domain)",
            "proved": False,
            "fragment": fragment,
            "count": len(queries),
            "details": {"queries": queries},
        }

    # Query 1b: SAT(Domain & Preconditions & Assumptions & Target) -> invariant itself must be satisfiable!
    q_sat = run_query(
        "target_sat",
        [*base_lines, *pre_lines, *assump_lines, f"(assert {target_smt})"],
    )
    if q_sat == "inconclusive":
        return {
            "status": "inconclusive",
            "finding": "solver_inconclusive",
            "summary": f"Invariant satisfiability query inconclusive in {fragment}",
            "proved": False,
            "fragment": fragment,
            "count": len(queries),
            "details": {"queries": queries},
        }
    if q_sat == "unsat":
        return {
            "status": "fail",
            "finding": "unsatisfiable_invariant",
            "summary": "Target invariant is unsatisfiable under preconditions and assumptions",
            "proved": False,
            "fragment": fragment,
            "count": len(queries),
            "details": {"queries": queries},
        }

    # Query 2: SAT(Domain & Preconditions & Assumptions & ~Target) -> not implied by assumptions alone
    q2 = run_query(
        "target_non_tautology",
        [*base_lines, *pre_lines, *assump_lines, f"(assert (not {target_smt}))"],
    )
    if q2 == "inconclusive":
        return {
            "status": "inconclusive",
            "finding": "solver_inconclusive",
            "summary": f"Non-tautology query inconclusive in {fragment}",
            "proved": False,
            "fragment": fragment,
            "count": len(queries),
            "details": {"queries": queries},
        }
    if q2 == "unsat":
        return {
            "status": "fail",
            "finding": "conclusion_entailed_by_assumptions",
            "summary": "Conclusion is trivially entailed by preconditions and assumptions alone",
            "proved": False,
            "fragment": fragment,
            "count": len(queries),
            "details": {"queries": queries},
        }

    # Query 3: Independent requirement R check: SAT(Domain & Preconditions & Target & ~R)
    if ref_req is not None:
        req_smt = expr_to_smt2(ref_req, variables)
        q3 = run_query(
            "independent_requirement_challenge",
            [*base_lines, *pre_lines, f"(assert {target_smt})", f"(assert (not {req_smt}))"],
        )
        if q3 == "inconclusive":
            return {
                "status": "inconclusive",
                "finding": "solver_inconclusive",
                "summary": f"Independent requirement challenge inconclusive in {fragment}",
                "proved": False,
                "fragment": fragment,
                "count": len(queries),
                "details": {"queries": queries},
            }
        if q3 == "sat":
            return {
                "status": "fail",
                "finding": "invariant_weaker_than_requirement",
                "summary": "Specification invariant does not entail independent requirement R",
                "proved": False,
                "fragment": fragment,
                "count": len(queries),
                "details": {"queries": queries},
            }

    return {
        "status": "pass",
        "finding": "spec_quality_passed",
        "summary": f"Specification {name} passed quality checks within {fragment}",
        "proved": False,
        "fragment": fragment,
        "precondition_sat": True,
        "reachability_warning": "SAT confirms domain satisfiability only, not operational reachability.",
        "scope_limitation": (
            f"Checks hold only within declared {fragment} fragment under stated assumptions; "
            "does not prove implementation conformance or full runtime reachability."
        ),
        "count": len(queries),
        "details": {"queries": queries, "name": name},
    }


def hash_file_closure(root: Path, rel_paths: list[str]) -> dict:
    """Compute SHA-256 digests and aggregate closure digest over project-relative files."""
    root = root.resolve()
    if not rel_paths:
        raise ValueError("rel_paths must be nonempty")
    files: dict[str, str] = {}
    for rel in rel_paths:
        p = Path(rel)
        if not isinstance(rel, str) or not rel.strip() or p.is_absolute() or ".." in p.parts:
            raise ValueError(f"Expected project-relative path: {rel!r}")
        for parent in p.parents:
            if parent.parts and (root / parent).is_symlink():
                raise ValueError(f"Symlink in path not allowed: {rel!r}")
        resolved = (root / p).resolve(strict=True)
        if resolved.is_symlink() or not resolved.is_relative_to(root) or not resolved.is_file():
            raise ValueError(f"Missing or unsafe file in closure: {rel!r}")
        files[p.as_posix()] = hashlib.sha256(resolved.read_bytes()).hexdigest()
    pairs = [[k, files[k]] for k in sorted(files)]
    closure_sha256 = hashlib.sha256(
        json.dumps(pairs, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {"files": files, "closure_sha256": closure_sha256}


def _strip_lean_comments(text: str) -> str:
    text = re.sub(r"/-.*?-/", " ", text, flags=re.S)
    return re.sub(r"--[^\n]*", "", text)


def _normalize_lean_sig(sig: str, short_name: str) -> str:
    collapsed = " ".join(sig.split())
    return re.sub(
        rf"^theorem\s+(?:[A-Za-z_][\w]*\.)*{re.escape(short_name)}\b",
        f"theorem {short_name}",
        collapsed,
    )


def _canonicalize_lean_printed(
    sig: str,
    short_name: str,
    namespace: str | None,
    *,
    action_prefixes: tuple[str, ...] | list[str] | None = None,
    action_constructors: tuple[str, ...] | list[str] | None = None,
) -> str:
    """Normalize source vs `#print` type notation while preserving all binders, premises, and conclusions."""
    text = _normalize_lean_sig(sig, short_name)
    if namespace:
        text = re.sub(rf"\b{re.escape(namespace)}\.", "", text)
    prefixes = ("Action.",) if action_prefixes is None else tuple(action_prefixes)
    for pref in prefixes:
        if not isinstance(pref, str) or not pref.strip():
            continue
        norm_p = pref if pref.endswith(".") else f"{pref}."
        text = re.sub(rf"\b{re.escape(norm_p)}", "", text)
    ctors = ("reserve", "commit", "release") if action_constructors is None else tuple(action_constructors)
    for ctor in ctors:
        if isinstance(ctor, str) and ctor.strip():
            text = text.replace(f"(.{ctor} ", f"({ctor} ")
    text = text.replace("Option.none", "none")
    text = text.replace("Option.some", "some")
    text = text.replace(".fst", ".1")
    text = re.sub(r"\bseen\.find\?\s*\(([^()]+(?:\([^()]*\)[^()]*)*)\)", r"List.find? (\1) seen", text)
    # Strip hypothesis proof binders like `(h : ...)` or `(hseen : ...)` or `(hne : ...)` uniformly
    m = re.match(rf"^theorem {re.escape(short_name)}\s*(.*)$", text)
    if not m:
        return text
    rest = m.group(1).strip()
    if rest.startswith(": ∀ "):
        rest = rest[4:].strip()
    elif rest.startswith(":"):
        rest = rest[1:].strip()
    depth = 0
    out_chars: list[str] = []
    i = 0
    while i < len(rest):
        ch = rest[i]
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        if depth == 0 and ch in (":", ",", "→"):
            out_chars.append(" ")
        else:
            out_chars.append(ch)
        i += 1
    normalized = " ".join("".join(out_chars).split())
    normalized = re.sub(r"\((h[a-zA-Z0-9_]*) : ([^()]+(?:\([^()]*\)[^()]*)*)\)", r"\2", normalized)
    return f"theorem {short_name} {' '.join(normalized.split())}"


def _verify_lean_transcript_core(
    root: Path,
    *,
    toolchain_file: str,
    expected_toolchain: str,
    module_files: list[str],
    primary_module: str,
    expected_theorems: dict[str, str],
    transcript: str,
    allowed_axioms: set[str] | None = None,
    diagnostics: str = "",
    transcript_closure_sha256: str | None = None,
    certified_live: bool = False,
    actual_lean_version: str | None = None,
    action_prefixes: tuple[str, ...] | list[str] | None = None,
    action_constructors: tuple[str, ...] | list[str] | None = None,
) -> dict:
    """Core transcript & closure verification shared by live issuer and offline parser."""
    root = root.resolve()
    allowed = set(_STANDARD_AXIOMS if allowed_axioms is None else allowed_axioms)
    if not isinstance(expected_theorems, dict) or not expected_theorems:
        return {"status": "fail", "reason": "empty_expected_theorems", "model_only": True}

    try:
        closure = hash_file_closure(root, [toolchain_file, *module_files])
    except (OSError, ValueError) as exc:
        return {"status": "inconclusive", "reason": str(exc), "model_only": True}

    if transcript_closure_sha256 is not None and transcript_closure_sha256 != closure["closure_sha256"]:
        return {
            "status": "fail",
            "reason": "stale_transcript_for_source",
            "expected_closure_sha256": closure["closure_sha256"],
            "transcript_closure_sha256": transcript_closure_sha256,
            "model_only": True,
        }

    actual_tc = (root / toolchain_file).read_text(encoding="utf-8").strip()
    if actual_tc != expected_toolchain.strip():
        return {
            "status": "fail",
            "reason": "lean_toolchain_mismatch",
            "expected_toolchain": expected_toolchain.strip(),
            "actual_toolchain": actual_tc,
            "model_only": True,
        }

    stripped_sources: dict[str, str] = {}
    for mod_rel in module_files:
        raw_text = (root / mod_rel).read_text(encoding="utf-8")
        if re.search(r"Deterministic Lean 4 scaffold[^\n]*requires human/agent proof", raw_text):
            return {
                "status": "inconclusive",
                "reason": "unapproved_lean_scaffold",
                "file": mod_rel,
                "model_only": True,
            }
        cleaned = _strip_lean_comments(raw_text)
        stripped_sources[mod_rel] = cleaned
        if re.search(r"\b(?:sorry|admit)\b", cleaned) or re.search(r"(?m)^\s*axiom\b", cleaned):
            return {
                "status": "fail",
                "reason": "forbidden_sorry_or_axiom_in_source",
                "file": mod_rel,
                "model_only": True,
            }

    if primary_module not in stripped_sources:
        return {
            "status": "inconclusive",
            "reason": f"primary_module {primary_module!r} not in module_files",
            "model_only": True,
        }

    norm_transcript = transcript.replace("\r\n", "\n")
    if re.search(r"(?im)\b(?:error:|sorryAx\b|uses 'sorry')", norm_transcript):
        return {
            "status": "fail",
            "reason": "lean_transcript_error_or_sorry",
            "diagnostics": diagnostics,
            "model_only": True,
        }

    primary_cleaned = stripped_sources[primary_module]
    verified: dict[str, dict] = {}
    for thm_name, expected_sig in expected_theorems.items():
        short_name = thm_name.rsplit(".", 1)[-1]
        src_match = re.search(
            rf"(?ms)^\s*theorem\s+{re.escape(short_name)}\b(.*?):=",
            primary_cleaned,
        )
        if not src_match:
            return {
                "status": "fail",
                "reason": "missing_theorem_in_source",
                "theorem": thm_name,
                "model_only": True,
            }
        src_decl = _normalize_lean_sig(f"theorem {short_name}{src_match.group(1)}", short_name)
        tr_match = re.search(
            rf"(?ms)^theorem\s+{re.escape(thm_name)}\b(.*?):=",
            norm_transcript,
        )
        if not tr_match:
            return {
                "status": "fail",
                "reason": "missing_theorem_in_transcript",
                "theorem": thm_name,
                "model_only": True,
            }
        tr_decl = _normalize_lean_sig(f"theorem {thm_name}{tr_match.group(1)}", short_name)
        exp_norm = _normalize_lean_sig(expected_sig, short_name)
        ns = thm_name.rsplit(".", 1)[0] if "." in thm_name else None
        tr_canon = _canonicalize_lean_printed(
            tr_decl,
            short_name,
            ns,
            action_prefixes=action_prefixes,
            action_constructors=action_constructors,
        )
        exp_canon = _canonicalize_lean_printed(
            exp_norm,
            short_name,
            ns,
            action_prefixes=action_prefixes,
            action_constructors=action_constructors,
        )
        if src_decl != exp_norm or (tr_decl != exp_norm and tr_canon != exp_canon):
            return {
                "status": "fail",
                "reason": "theorem_declaration_mismatch",
                "theorem": thm_name,
                "expected": exp_norm,
                "transcript_decl": tr_decl,
                "source_decl": src_decl,
                "model_only": True,
            }

        audit_matches = re.findall(
            rf"^'{re.escape(thm_name)}' (?:does not depend on any axioms|depends on axioms:\s*\[([^\]]+)\])$",
            norm_transcript,
            re.M,
        )
        if len(audit_matches) != 1:
            return {
                "status": "fail",
                "reason": "missing_or_ambiguous_axiom_audit",
                "theorem": thm_name,
                "model_only": True,
            }
        dep_axioms = [a.strip() for a in audit_matches[0].split(",")] if audit_matches[0] else []
        extra = set(dep_axioms) - allowed
        if extra:
            return {
                "status": "fail",
                "reason": "unapproved_axioms",
                "theorem": thm_name,
                "unapproved_axioms": sorted(extra),
                "model_only": True,
            }
        verified[thm_name] = {"declaration": exp_norm, "axioms": dep_axioms}

    out = {
        "status": "pass",
        "reason": "lean_proof_receipt_verified",
        "toolchain": actual_tc,
        "primary_module": primary_module,
        "source_closure_sha256": closure["closure_sha256"],
        "files": closure["files"],
        "theorems_verified": verified,
        "diagnostics": diagnostics,
        "certified_execution": bool(certified_live),
        "receipt_kind": "live_lean_execution" if certified_live else "offline_parsed_transcript",
        "transcript_closure_sha256": closure["closure_sha256"] if certified_live else None,
        "model_only": True,
        "implementation_proved": False,
    }
    if actual_lean_version is not None:
        out["actual_lean_version"] = actual_lean_version
    return out


def parse_lean_transcript_offline(
    root: Path,
    *,
    toolchain_file: str,
    expected_toolchain: str,
    module_files: list[str],
    primary_module: str,
    expected_theorems: dict[str, str],
    transcript: str,
    allowed_axioms: set[str] | None = None,
    diagnostics: str = "",
    transcript_closure_sha256: str | None = None,
    action_prefixes: tuple[str, ...] | list[str] | None = None,
    action_constructors: tuple[str, ...] | list[str] | None = None,
) -> dict:
    """Parse an offline Lean transcript; never grants certified_execution=True."""
    return _verify_lean_transcript_core(
        root,
        toolchain_file=toolchain_file,
        expected_toolchain=expected_toolchain,
        module_files=module_files,
        primary_module=primary_module,
        expected_theorems=expected_theorems,
        transcript=transcript,
        allowed_axioms=allowed_axioms,
        diagnostics=diagnostics,
        transcript_closure_sha256=transcript_closure_sha256,
        certified_live=False,
        action_prefixes=action_prefixes,
        action_constructors=action_constructors,
    )


def verify_lean_proof_receipt(
    root: Path,
    *,
    toolchain_file: str,
    expected_toolchain: str,
    module_files: list[str],
    primary_module: str,
    expected_theorems: dict[str, str],
    transcript: str,
    allowed_axioms: set[str] | None = None,
    diagnostics: str = "",
    transcript_closure_sha256: str | None = None,
    action_prefixes: tuple[str, ...] | list[str] | None = None,
    action_constructors: tuple[str, ...] | list[str] | None = None,
) -> dict:
    """Verify an offline transcript against source closure & axioms (never grants live certification)."""
    return parse_lean_transcript_offline(
        root,
        toolchain_file=toolchain_file,
        expected_toolchain=expected_toolchain,
        module_files=module_files,
        primary_module=primary_module,
        expected_theorems=expected_theorems,
        transcript=transcript,
        allowed_axioms=allowed_axioms,
        diagnostics=diagnostics,
        transcript_closure_sha256=transcript_closure_sha256,
        action_prefixes=action_prefixes,
        action_constructors=action_constructors,
    )


def build_lean_proof_receipt(
    root: Path,
    *,
    toolchain_file: str,
    expected_toolchain: str,
    module_files: list[str],
    primary_module: str,
    expected_theorems: dict[str, str],
    allowed_axioms: set[str] | None = None,
    executable: str | None = None,
    timeout: float = 60.0,
    action_prefixes: tuple[str, ...] | list[str] | None = None,
    action_constructors: tuple[str, ...] | list[str] | None = None,
) -> dict:
    """Run live Lean toolchain if installed and build a verified proof receipt; fail closed otherwise."""
    lean_bin = None
    if executable:
        cand = Path(executable)
        if cand.is_file() or shutil.which(executable):
            lean_bin = executable
    else:
        lean_bin = resolve_lean_tool()
    if not lean_bin:
        return {
            "status": "inconclusive",
            "reason": "lean_toolchain_unavailable",
            "summary": "Live lean executable not installed; refusing to mock proof receipt.",
            "model_only": True,
        }
    root = root.resolve()
    pre_closure = hash_file_closure(root, [toolchain_file, *module_files])
    source = (root / primary_module).read_text(encoding="utf-8")
    existing_prints = {f"#print {thm}" for thm in expected_theorems} | {
        f"#print axioms {thm}" for thm in expected_theorems
    }
    cleaned_source = "\n".join(ln for ln in source.splitlines() if ln.strip() not in existing_prints)
    queries = "\n".join(f"#print {thm}\n#print axioms {thm}" for thm in expected_theorems)
    stdin_payload = cleaned_source + "\n" + queries + "\n"
    from .storage import current_isolated_env, isolated_env_context, isolated_subprocess_env

    with tempfile.TemporaryDirectory(prefix="indraloom-lean-build-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        out_dir = tmp_path / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        iso_env = current_isolated_env() or isolated_subprocess_env(tmp_path / "env")
        with isolated_env_context(iso_env):
            ver_run = execute([lean_bin, "--version"], root, out_dir, timeout=min(timeout, 15.0), env=iso_env)
            if ver_run["timed_out"] or ver_run["error"] or ver_run["code"] != 0:
                return {
                    "status": "inconclusive",
                    "reason": ver_run["error"] or "lean_version_check_failed",
                    "diagnostics": ver_run.get("stderr", ""),
                    "model_only": True,
                }
            m_exp = re.search(r"v?(\d+\.\d+\.\d+)", expected_toolchain)
            m_act = re.search(r"version\s+(\d+\.\d+\.\d+)", ver_run.get("stdout", ""))
            if not m_exp or not m_act or m_exp.group(1) != m_act.group(1):
                return {
                    "status": "fail",
                    "reason": "lean_binary_version_mismatch",
                    "expected_toolchain": expected_toolchain,
                    "actual_lean_version": m_act.group(1) if m_act else ver_run.get("stdout", "").strip(),
                    "model_only": True,
                }
            run = execute(
                [lean_bin, "--stdin"], root, out_dir, timeout=timeout, env=iso_env, stdin=stdin_payload
            )
    if run["timed_out"] or run["error"] or run["truncated"] or run["code"] != 0:
        return {
            "status": "fail" if run["code"] not in (None, 0) else "inconclusive",
            "reason": run["error"] or "lean_execution_failed",
            "diagnostics": run.get("stderr", ""),
            "model_only": True,
        }
    actual_ver = m_act.group(1) if m_act else None
    return _verify_lean_transcript_core(
        root,
        toolchain_file=toolchain_file,
        expected_toolchain=expected_toolchain,
        module_files=module_files,
        primary_module=primary_module,
        expected_theorems=expected_theorems,
        transcript=run["stdout"],
        allowed_axioms=allowed_axioms,
        diagnostics=run.get("stderr", ""),
        transcript_closure_sha256=pre_closure["closure_sha256"],
        certified_live=True,
        actual_lean_version=actual_ver,
        action_prefixes=action_prefixes,
        action_constructors=action_constructors,
    )


_TLC_COVERAGE_LINE = re.compile(
    r"^\s*<([A-Za-z_]\w*)(?:\([^)]*\))?\s+line\s+\d+[^>]*>:\s*([0-9]+)(?::([0-9]+))?",
    re.M,
)
_TLC_SIMPLE_COVERAGE = re.compile(r"^\s*([A-Za-z_]\w*)\s*:\s*([0-9]+)\s+states?\b", re.M)
_TLC_INV_VIOLATION = re.compile(r"(?im)^Error:\s*Invariant\s+([A-Za-z_]\w*)\s+is violated\.?")
_TLC_STATE_HDR = re.compile(r"^State\s+(\d+):\s*(?:<([^>]+)>)?", re.M)


def evaluate_tlc_report(
    stdout: str,
    *,
    required_actions: list[str] | None = None,
    require_exhaustive: bool = True,
) -> dict:
    """Evaluate TLC output with coverage, deadlock-checking, and counterexample extraction."""
    text = stdout.replace("\r\n", "\n")
    if re.search(r"(?i)deadlock checking disabled|CHECK_DEADLOCK\s+FALSE", text):
        return {
            "status": "inconclusive",
            "reason": "deadlock_checking_disabled",
            "summary": "TLC run disabled deadlock checking; cannot certify protocol.",
            "mode": "unknown",
        }

    inv_match = _TLC_INV_VIOLATION.search(text)
    if inv_match or re.search(r"(?im)^\s*(?:error:|fatal:|.*\bis violated\b)", text):
        violated = inv_match.group(1) if inv_match else "unknown"
        states: list[dict] = []
        headers = list(_TLC_STATE_HDR.finditer(text))
        for i, match in enumerate(headers):
            start = match.end()
            end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
            body = text[start:end].strip()
            states.append(
                {
                    "state_num": int(match.group(1)),
                    "action": (match.group(2) or "Initial predicate").strip(),
                    "body": body,
                }
            )
        return {
            "status": "fail",
            "reason": "invariant_violated",
            "violated_invariant": violated,
            "counterexample_states": states,
            "summary": f"TLC invariant {violated} violated ({len(states)} counterexample states)",
        }

    if require_exhaustive and re.search(r"(?i)\b(?:simulation|cancelled|interrupted|aborted)\b", text):
        return {
            "status": "inconclusive",
            "reason": "non_exhaustive_tlc_mode",
            "summary": "TLC simulation or interrupted run is not exhaustive.",
            "mode": "simulation",
        }

    stats = list(_STATS.finditer(text))
    start = re.search(r"(?im)^Running breadth-first search model-checking\b", text)
    done = re.search(r"(?m)^Model checking completed\. No error has been found\.$", text)
    finished = re.search(r"(?m)^Finished in .+", text)
    if not (
        start
        and done
        and finished
        and len(stats) == 1
        and start.start() < done.start() < stats[0].start() < finished.start()
    ):
        return {
            "status": "inconclusive",
            "reason": "incomplete_tlc_summary",
            "summary": "Missing complete exhaustive BFS TLC summary.",
            "mode": "incomplete",
        }

    generated, distinct = map(int, stats[0].groups())
    if not 0 < distinct <= generated:
        return {
            "status": "inconclusive",
            "reason": "empty_or_inconsistent_state_counts",
            "summary": "Empty or inconsistent TLC state counts.",
            "mode": "incomplete",
        }

    coverage: dict[str, int] = {}
    for m in _TLC_COVERAGE_LINE.finditer(text):
        act = m.group(1)
        count_val = int(m.group(3) if m.group(3) is not None else m.group(2))
        coverage[act] = coverage.get(act, 0) + count_val
    for m in _TLC_SIMPLE_COVERAGE.finditer(text):
        act = m.group(1)
        if act not in coverage:
            coverage[act] = int(m.group(2))

    missing_or_zero: list[str] = []
    for req_act in required_actions or []:
        if coverage.get(req_act, 0) <= 0:
            missing_or_zero.append(req_act)
    if missing_or_zero:
        return {
            "status": "inconclusive",
            "reason": "unreachable_action_or_missing_coverage",
            "summary": f"Required actions unreached or unmeasured: {missing_or_zero}",
            "mode": "exhaustive_bfs",
            "generated": generated,
            "distinct": distinct,
            "action_coverage": coverage,
            "missing_actions": missing_or_zero,
        }

    return {
        "status": "pass",
        "reason": "exhaustive_bfs_passed",
        "summary": f"TLC exhaustive BFS completed: {distinct} distinct states ({generated} generated)",
        "mode": "exhaustive_bfs",
        "generated": generated,
        "distinct": distinct,
        "action_coverage": coverage,
    }


_SPURIOUS_CAUSES = frozenset(
    {"abstraction_too_coarse", "driver_bug", "missing_nondeterministic_choice", "wrong_assumption"}
)


def classify_spurious_trace(
    counterexample: list[dict],
    replay_result: dict,
    *,
    cause: str | None = None,
    real_defect_preserved: bool = False,
    expected_invariant: str | None = None,
    expected_job_id: str | None = None,
    expected_entity_id: str | None = None,
    entity_key: str = "job_id",
    domain_projection: object | None = None,
    expected_action: str | None = None,
    expected_prefix: list | None = None,
    expected_divergence_class: str | None = None,
    strict: bool = False,
) -> dict:
    """Classify counterexample replay outcome, requiring exact invariant/entity/action/prefix/divergence match."""
    if not isinstance(counterexample, list) or not counterexample:
        return {
            "status": "inconclusive",
            "spurious": True,
            "reason": "empty_counterexample",
            "cause": cause or "unclassified",
            "refinement_allowed": False,
            "counterexample": counterexample if isinstance(counterexample, list) else [],
            "replay": replay_result,
            "summary": "Empty model counterexample cannot reproduce a failure.",
        }
    if not isinstance(replay_result, dict):
        return {
            "status": "inconclusive",
            "spurious": False,
            "reason": "malformed_replay_result",
            "cause": cause or "unclassified",
            "refinement_allowed": False,
            "counterexample": counterexample,
            "replay": replay_result,
            "summary": "Malformed replay result.",
        }

    # Infer structured expectations from counterexample steps when explicitly tagged
    projected_steps = [
        domain_projection(s) if (callable(domain_projection) and isinstance(s, dict)) else s
        for s in counterexample
    ]
    inferred_entity = expected_entity_id if expected_entity_id is not None else expected_job_id
    inferred_action = expected_action
    inferred_prefix = expected_prefix
    inferred_div = expected_divergence_class
    inferred_inv = expected_invariant
    for step in projected_steps:
        if not isinstance(step, dict):
            continue
        if inferred_entity is None and step.get(entity_key) is not None:
            inferred_entity = str(step[entity_key])
        if inferred_action is None and step.get("action") is not None:
            act_s = str(step["action"]).strip()
            if act_s and act_s != "Initial predicate":
                inferred_action = act_s
        if inferred_div is None and step.get("divergence_class") is not None:
            inferred_div = str(step["divergence_class"])
        if inferred_inv is None and step.get("invariant") is not None:
            inferred_inv = str(step["invariant"])
    if inferred_prefix is None:
        tagged_actions = [
            s.get("action")
            for s in projected_steps
            if isinstance(s, dict)
            and isinstance(s.get("action"), str)
            and s.get("action") != "Initial predicate"
        ]
        if any("prefix" in s for s in projected_steps if isinstance(s, dict)):
            last_p = next(
                (s["prefix"] for s in reversed(projected_steps) if isinstance(s, dict) and "prefix" in s),
                None,
            )
            inferred_prefix = last_p
        elif strict and tagged_actions:
            inferred_prefix = tagged_actions

    enforce_strict = bool(
        strict
        or expected_invariant is not None
        or expected_job_id is not None
        or expected_entity_id is not None
        or expected_action is not None
        or expected_prefix is not None
        or expected_divergence_class is not None
    )

    eff_replay = domain_projection(replay_result) if callable(domain_projection) else replay_result
    replayed_inv = eff_replay.get("invariant") or eff_replay.get("violated_invariant")
    replayed_entity = eff_replay.get(entity_key)
    replayed_action = eff_replay.get("action")
    replayed_prefix = eff_replay.get("prefix")
    replayed_div = eff_replay.get("divergence_class")

    def _mismatch(reason: str, summary: str, *, spurious_flag: bool = False) -> dict:
        return {
            "status": "inconclusive",
            "spurious": spurious_flag,
            "reason": reason,
            "cause": cause or "unclassified",
            "refinement_allowed": False,
            "counterexample": counterexample,
            "replay": replay_result,
            "summary": summary,
        }

    # Check any supplied or expected dimensions strictly
    if inferred_inv is not None:
        if replayed_inv is None and enforce_strict:
            return _mismatch(
                "missing_replay_invariant",
                f"Replay output omitted invariant (expected {inferred_inv!r}).",
            )
        if replayed_inv is not None and replayed_inv != inferred_inv:
            return _mismatch(
                "mismatched_invariant_replay",
                f"Replay invariant {replayed_inv!r} does not match expected {inferred_inv!r}.",
                spurious_flag=True,
            )

    if inferred_entity is not None:
        if replayed_entity is None and enforce_strict:
            return _mismatch(
                f"missing_replay_{entity_key}",
                f"Replay output omitted {entity_key} (expected {inferred_entity!r}).",
            )
        if replayed_entity is not None and str(replayed_entity) != str(inferred_entity):
            return _mismatch(
                f"mismatched_{entity_key}_replay",
                f"Replay {entity_key} {replayed_entity!r} does not match expected {inferred_entity!r}.",
            )

    if inferred_action is not None and enforce_strict:
        if replayed_action is None:
            return _mismatch(
                "missing_replay_action",
                f"Replay output omitted action (expected {inferred_action!r}).",
            )
        if str(replayed_action) != str(inferred_action):
            return _mismatch(
                "mismatched_action_replay",
                f"Replay action {replayed_action!r} does not match expected {inferred_action!r}.",
            )

    if inferred_prefix is not None:
        if replayed_prefix is None and enforce_strict:
            return _mismatch(
                "missing_replay_prefix",
                "Replay output omitted prefix.",
            )
        if replayed_prefix is not None and list(replayed_prefix) != list(inferred_prefix):
            return _mismatch(
                "mismatched_prefix_replay",
                f"Replay prefix {replayed_prefix!r} does not match expected {inferred_prefix!r}.",
            )

    if inferred_div is not None:
        if replayed_div is None and enforce_strict:
            return _mismatch(
                "missing_replay_divergence_class",
                f"Replay output omitted divergence_class (expected {inferred_div!r}).",
            )
        if replayed_div is not None and str(replayed_div) != str(inferred_div):
            return _mismatch(
                "mismatched_divergence_class",
                f"Replay divergence_class {replayed_div!r} does not match {inferred_div!r}.",
            )

    status = replay_result.get("status")
    if status == "fail":
        if replayed_div is not None and expected_divergence_class is not None:
            preserved_div = str(replayed_div)
        else:
            preserved_div = replayed_div or inferred_div
        out_repro = {
            "status": "reproduced",
            "spurious": False,
            "cause": None,
            "refinement_allowed": False,
            "counterexample": counterexample,
            "replay": replay_result,
        }
        if preserved_div is not None:
            out_repro["divergence_class"] = preserved_div
        return out_repro

    if cause is not None and cause not in _SPURIOUS_CAUSES:
        raise ValueError(f"Unsupported spurious trace cause: {cause!r}")

    # Do not mark inconclusive/errored replay attempts as confirmed spurious model traces
    if status != "pass":
        return {
            "status": "inconclusive",
            "spurious": False,
            "reason": replay_result.get("reason") or "incomplete_or_inconclusive_replay",
            "cause": cause or "unclassified",
            "refinement_allowed": False,
            "counterexample": counterexample,
            "replay": replay_result,
            "summary": "Replay did not produce a clean execution result; cannot classify as spurious.",
        }

    return {
        "status": "inconclusive",
        "spurious": True,
        "cause": cause or "unclassified",
        "refinement_allowed": bool(cause == "abstraction_too_coarse" and real_defect_preserved),
        "counterexample": counterexample,
        "replay": replay_result,
        "summary": "Model counterexample did not reproduce on target; classify before refining.",
    }


def select_formal_methods(
    *,
    risk: str = "low",
    has_state_machine: bool = False,
    has_money_or_assets: bool = False,
    has_multi_actor: bool = False,
    has_concurrency: bool = False,
    has_arithmetic_constraints: bool = False,
    has_assets: bool = False,
    has_algorithmic_proof_need: bool = False,
) -> dict:
    """Targeted formal method selector (Section 6).

    Never blindly forces all three of TLC/Z3/Lean solely because `risk == "high"`.
    Selects methods based on concrete failure modes and returns inspectable reasons.
    """
    selected: list[str] = []
    reasons: dict[str, str] = {}
    not_applicable: dict[str, str] = {}

    if has_state_machine and (has_money_or_assets or has_assets or has_multi_actor or has_concurrency):
        selected.append("tlc")
        reasons["tlc"] = "Finite-state transition system with assets/money, multiple actors, or concurrency."
    else:
        not_applicable["tlc"] = "No multi-actor/concurrent/asset state machine identified."

    if has_arithmetic_constraints or has_money_or_assets:
        selected.append("z3")
        reasons["z3"] = "Arithmetic conservation, bounds, or constraint satisfiability rules present."
    else:
        not_applicable["z3"] = "No arithmetic/constraint bounds requiring SMT checking."

    if has_algorithmic_proof_need:
        selected.append("lean")
        reasons["lean"] = "General mathematical/algorithmic invariant requiring unbounded proof."
    else:
        not_applicable["lean"] = "No general unbounded mathematical/algorithmic proof target specified."

    return {
        "risk": risk,
        "selected": selected,
        "reasons": reasons,
        "not_applicable": not_applicable,
        "forced_all_by_risk_alone": False,
    }


def _state_matches(obs_state: dict, expected_state: dict) -> dict[str, dict]:
    mismatches: dict[str, dict] = {}
    for k, exp_v in expected_state.items():
        if k not in obs_state or type(obs_state[k]) is not type(exp_v) or obs_state[k] != exp_v:
            mismatches[k] = {"expected": exp_v, "observed": obs_state.get(k)}
    return mismatches


def _replay_trace_input_sig(trace: list[dict]) -> str:
    items = []
    for st in trace:
        items.append(
            {
                "action": st.get("action"),
                "args": st.get("args"),
                "extra": {
                    k: v
                    for k, v in st.items()
                    if k
                    not in (
                        "action",
                        "args",
                        "expected_state",
                        "candidate_transitions",
                        "initial_state",
                        "initial_node_ids",
                        "trace_kind",
                        "trace_source",
                    )
                },
            }
        )
    return json.dumps(items, sort_keys=True, separators=(",", ":"), default=str)


def verify_model_to_code_replay(
    *,
    model_digest: str,
    traces: list[list[dict]],
    action_map: dict[str, str] | None,
    code_runner: object | None,
    required_actions: list[str] | None = None,
    bounds: dict | None = None,
    assumptions: list[str] | None = None,
    mapping: dict | None = None,
    policy: dict | str | None = None,
    total_model_edges: int | None = None,
    require_distinct_traces: bool | None = None,
) -> dict:
    """Replay model traces against real implementation and compare observed state after EVERY step.

    Supports nondeterministic transition frontiers, disabled-action state-preservation checks,
    constant-replay driver detection, and full coverage/assumption/bounds reporting.
    """
    if not action_map or not callable(code_runner):
        return {
            "status": "inconclusive",
            "coverage_scope": "model_only",
            "closes_implementation_obligation": False,
            "reason": "missing_model_to_code_link",
            "model_digest": model_digest,
            "bounds": bounds or {},
            "assumptions": list(assumptions or []),
            "steps_checked": 0,
        }
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(model_digest)):
        return {
            "status": "inconclusive",
            "coverage_scope": "model_only",
            "closes_implementation_obligation": False,
            "reason": "invalid_model_digest",
            "steps_checked": 0,
        }
    if not traces or any(not tr for tr in traces):
        return {
            "status": "inconclusive",
            "coverage_scope": "model_and_code",
            "closes_implementation_obligation": False,
            "reason": "empty_or_vacuous_trace",
            "model_digest": model_digest,
            "bounds": bounds or {},
            "assumptions": list(assumptions or []),
            "steps_checked": 0,
        }

    replay_config_digest = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                {
                    "model_digest": model_digest,
                    "action_map": action_map,
                    "mapping": mapping,
                    "policy": policy,
                    "trace_inputs": [_replay_trace_input_sig(tr) for tr in traces],
                },
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
        ).hexdigest()
    )

    # Validate trace actions and expected_state upfront.
    for tr_idx, trace in enumerate(traces):
        for st in trace:
            act = str(st.get("action") or "")
            if (
                not action_map.get(act)
                or not isinstance(st.get("expected_state"), dict)
                or not st["expected_state"]
            ):
                return {
                    "status": "inconclusive",
                    "coverage_scope": "model_only",
                    "closes_implementation_obligation": False,
                    "reason": f"unmapped_model_action:{act}",
                    "model_digest": model_digest,
                    "replay_config_digest": replay_config_digest,
                    "steps_checked": 0,
                }

    # Constant-replay protection: nontrivial models require >= 2 distinct trace inputs.
    input_sigs = [_replay_trace_input_sig(tr) for tr in traces]
    distinct_input_count = len(set(input_sigs))
    nontrivial = (
        len(set(required_actions or action_map)) >= 2
        if require_distinct_traces is None
        else bool(require_distinct_traces)
    )
    if nontrivial and distinct_input_count < 2:
        return {
            "status": "inconclusive",
            "coverage_scope": "model_and_code",
            "closes_implementation_obligation": False,
            "reason": "insufficient_trace_diversity",
            "model_digest": model_digest,
            "replay_config_digest": replay_config_digest,
            "bounds": bounds or {},
            "assumptions": list(assumptions or []),
            "steps_checked": 0,
            "distinct_traces_executed": distinct_input_count,
        }

    # Execute each trace against a fresh fixture invocation (never sending expected_state).
    _ORACLE_KEYS = frozenset(
        {
            "expected_state",
            "candidate_transitions",
            "initial_state",
            "initial_node_ids",
            "trace_kind",
            "trace_source",
        }
    )
    raw_executions: list[tuple[list[dict], list[Any] | Any]] = []
    for trace in traces:
        mapped_steps = []
        for st in trace:
            act = str(st.get("action") or "")
            inputs = {k: v for k, v in st.items() if k not in _ORACLE_KEYS}
            mapped_steps.append({**inputs, "mapped_api": action_map[act]})
        obs_out = code_runner(mapped_steps)
        raw_executions.append((mapped_steps, obs_out))

    # Constant/hardcoded replay driver detection across distinct input traces.
    if distinct_input_count >= 2:
        for i in range(len(traces)):
            for j in range(i + 1, len(traces)):
                if input_sigs[i] != input_sigs[j]:
                    obs_i = raw_executions[i][1]
                    obs_j = raw_executions[j][1]
                    if obs_i == obs_j:
                        exp_i = [st.get("expected_state") for st in traces[i]]
                        exp_j = [st.get("expected_state") for st in traces[j]]
                        if (
                            exp_i != exp_j
                            or len({json.dumps(r[1], sort_keys=True, default=str) for r in raw_executions})
                            == 1
                        ):
                            return {
                                "status": "fail",
                                "coverage_scope": "model_and_code",
                                "closes_implementation_obligation": False,
                                "reason": "constant_replay_detected",
                                "constant_replay": True,
                                "trace_index": j,
                                "model_digest": model_digest,
                                "replay_config_digest": replay_config_digest,
                                "bounds": bounds or {},
                                "assumptions": list(assumptions or []),
                                "steps_checked": 0,
                            }

    seen_actions: set[str] = set()
    enabled_actions_checked: set[str] = set()
    disabled_actions_checked: set[str] = set()
    transitions_covered: set[str] = set()
    trace_kinds_seen: set[str] = set()
    trace_sources_seen: set[str] = set()
    disabled_probes_checked = 0
    steps_checked = 0
    total_assertions = 0

    for tr_idx, (trace, (mapped_steps, observed_states)) in enumerate(zip(traces, raw_executions)):
        if not isinstance(observed_states, list) or len(observed_states) != len(trace):
            return {
                "status": "inconclusive",
                "coverage_scope": "model_and_code",
                "closes_implementation_obligation": False,
                "reason": "observed_trace_length_mismatch",
                "trace_index": tr_idx,
                "model_digest": model_digest,
                "replay_config_digest": replay_config_digest,
                "steps_checked": steps_checked,
            }

        surviving_node_ids: set[str] | None = (
            set(trace[0]["initial_node_ids"]) if isinstance(trace[0].get("initial_node_ids"), list) else None
        )
        prev_obs_state: dict | None = (
            dict(trace[0]["initial_state"]) if isinstance(trace[0].get("initial_state"), dict) else None
        )

        for step_idx, (model_step, mapped_step, obs_state) in enumerate(
            zip(trace, mapped_steps, observed_states)
        ):
            steps_checked += 1
            act = str(model_step.get("action") or "")
            seen_actions.add(act)
            if model_step.get("trace_kind"):
                trace_kinds_seen.add(str(model_step["trace_kind"]))
            if model_step.get("trace_source"):
                trace_sources_seen.add(str(model_step["trace_source"]))

            if not isinstance(obs_state, dict):
                return {
                    "status": "fail",
                    "coverage_scope": "model_and_code",
                    "closes_implementation_obligation": False,
                    "reason": "invalid_observed_state",
                    "trace_index": tr_idx,
                    "diverged_step": step_idx,
                    "action": act,
                    "model_digest": model_digest,
                    "replay_config_digest": replay_config_digest,
                    "steps_checked": steps_checked,
                }

            # Verify echoed action (when emitted by SUT) matches sent step action.
            obs_act = obs_state.get("action", obs_state.get("op"))
            if isinstance(obs_act, str) and obs_act.strip():
                base_act = act.split("(", 1)[0]
                allowed_names = {
                    act,
                    base_act,
                    str(mapped_step.get("action") or ""),
                    str(mapped_step.get("mapped_api") or ""),
                }
                if obs_act not in allowed_names:
                    return {
                        "status": "fail",
                        "coverage_scope": "model_and_code",
                        "closes_implementation_obligation": False,
                        "reason": "constant_replay_detected",
                        "constant_replay": True,
                        "trace_index": tr_idx,
                        "diverged_step": step_idx,
                        "action": act,
                        "observed_action": obs_act,
                        "minimal_counterexample": trace[: step_idx + 1],
                        "model_digest": model_digest,
                        "replay_config_digest": replay_config_digest,
                        "steps_checked": steps_checked,
                    }

            cand_transitions = model_step.get("candidate_transitions")
            if isinstance(cand_transitions, list) and surviving_node_ids is not None:
                active_cands = [t for t in cand_transitions if t.get("from_id") in surviving_node_ids]
                if not active_cands:
                    return {
                        "status": "fail",
                        "coverage_scope": "model_and_code",
                        "closes_implementation_obligation": False,
                        "reason": "nondeterministic_frontier_empty",
                        "trace_index": tr_idx,
                        "diverged_step": step_idx,
                        "action": act,
                        "minimal_counterexample": trace[: step_idx + 1],
                        "model_digest": model_digest,
                        "replay_config_digest": replay_config_digest,
                        "steps_checked": steps_checked,
                    }
                total_assertions += len(active_cands[0]["expected_state"])
                matching = [t for t in active_cands if not _state_matches(obs_state, t["expected_state"])]
                if not matching:
                    best_cand = min(
                        active_cands,
                        key=lambda t: len(_state_matches(obs_state, t["expected_state"])),
                    )
                    mismatches = _state_matches(obs_state, best_cand["expected_state"])
                    mutated_reject = bool(
                        obs_state.get("enabled") is False
                        and any(not t.get("enabled", True) for t in active_cands)
                        and any(k != "enabled" for k in mismatches)
                    )
                    return {
                        "status": "fail",
                        "coverage_scope": "model_and_code",
                        "closes_implementation_obligation": False,
                        "reason": "rejected_action_mutated_state"
                        if mutated_reject
                        else "model_code_state_divergence",
                        "mutated_after_reject": mutated_reject,
                        "trace_index": tr_idx,
                        "diverged_step": step_idx,
                        "action": act,
                        "mismatches": mismatches,
                        "minimal_counterexample": trace[: step_idx + 1],
                        "first_divergence": {
                            "trace_index": tr_idx,
                            "step": step_idx,
                            "action": act,
                            "mismatches": mismatches,
                        },
                        "model_digest": model_digest,
                        "replay_config_digest": replay_config_digest,
                        "steps_checked": steps_checked,
                    }
                surviving_node_ids = {t["to_id"] for t in matching}
                for t in matching:
                    transitions_covered.add(f"{t['from_id']}-[{act}]->{t['to_id']}")
                    if t.get("enabled", True):
                        enabled_actions_checked.add(act)
                    else:
                        disabled_actions_checked.add(act)
                        disabled_probes_checked += 1
                prev_obs_state = obs_state
                continue

            expected_state = model_step.get("expected_state") or {}
            total_assertions += len(expected_state)
            mismatches = _state_matches(obs_state, expected_state)
            if not mismatches and (
                expected_state.get("enabled") is False or obs_state.get("enabled") is False
            ):
                if prev_obs_state is not None:
                    for k in prev_obs_state:
                        if k == "enabled":
                            continue
                        if (
                            k not in obs_state
                            or type(obs_state.get(k)) is not type(prev_obs_state[k])
                            or obs_state.get(k) != prev_obs_state[k]
                        ):
                            mismatches[k] = {"expected": prev_obs_state[k], "observed": obs_state.get(k)}
            if mismatches:
                mutated_reject = bool(
                    obs_state.get("enabled") is False
                    and expected_state.get("enabled") is False
                    and any(k != "enabled" for k in mismatches)
                )
                return {
                    "status": "fail",
                    "coverage_scope": "model_and_code",
                    "closes_implementation_obligation": False,
                    "reason": "rejected_action_mutated_state"
                    if mutated_reject
                    else "model_code_state_divergence",
                    "mutated_after_reject": mutated_reject,
                    "trace_index": tr_idx,
                    "diverged_step": step_idx,
                    "action": act,
                    "mismatches": mismatches,
                    "minimal_counterexample": trace[: step_idx + 1],
                    "first_divergence": {
                        "trace_index": tr_idx,
                        "step": step_idx,
                        "action": act,
                        "mismatches": mismatches,
                    },
                    "model_digest": model_digest,
                    "replay_config_digest": replay_config_digest,
                    "steps_checked": steps_checked,
                }
            if expected_state.get("enabled", True):
                enabled_actions_checked.add(act)
            else:
                disabled_actions_checked.add(act)
                disabled_probes_checked += 1
            prev_obs_state = obs_state

    if total_assertions == 0:
        return {
            "status": "inconclusive",
            "coverage_scope": "model_and_code",
            "closes_implementation_obligation": False,
            "reason": "empty_expected_state_assertions",
            "model_digest": model_digest,
            "replay_config_digest": replay_config_digest,
            "steps_checked": steps_checked,
        }

    missing_req = sorted(set(required_actions or []) - seen_actions)
    if missing_req:
        return {
            "status": "inconclusive",
            "coverage_scope": "model_and_code",
            "closes_implementation_obligation": False,
            "reason": "insufficient_action_coverage",
            "missing_actions": missing_req,
            "model_digest": model_digest,
            "replay_config_digest": replay_config_digest,
            "steps_checked": steps_checked,
        }

    actions_total = len(set(required_actions or action_map))
    return {
        "status": "pass",
        "coverage_scope": "model_and_code",
        "closes_implementation_obligation": True,
        "reason": "model_to_code_replay_verified",
        "model_digest": model_digest,
        "replay_config_digest": replay_config_digest,
        "bounds": bounds or {},
        "assumptions": list(assumptions or []),
        "steps_checked": steps_checked,
        "distinct_traces_executed": distinct_input_count,
        "actions_covered": sorted(seen_actions),
        "first_divergence": None,
        "trace_kinds": sorted(trace_kinds_seen) or ["successful_walk"],
        "trace_sources": sorted(trace_sources_seen) or ["explicit_mapping"],
        "coverage": {
            "actions_covered": sorted(seen_actions),
            "actions_total": actions_total,
            "action_coverage_ratio": round(len(seen_actions) / actions_total, 4) if actions_total else 1.0,
            "enabled_actions_checked": sorted(enabled_actions_checked),
            "disabled_actions_checked": sorted(disabled_actions_checked),
            "disabled_probes_checked": disabled_probes_checked,
            "transitions_covered": sorted(transitions_covered),
            "transitions_count": len(transitions_covered),
            "graph_edges_total": total_model_edges,
        },
    }
