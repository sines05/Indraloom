"""Strict evidence readers for trusted formal tools and project inputs."""

import json
import os
import re
import shutil
from pathlib import Path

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


def _lean(text, theorem, forbid_trivial=False):
    name = re.escape(theorem)
    audit = re.findall(
        rf"^'{name}' (?:does not depend on any axioms|depends on axioms:\s*\[([^\]]+)\])$", text, re.M
    )
    if re.search(r"(?im)\b(?:error:|sorryAx\b|uses 'sorry')", text):
        return _result("fail", "Lean reported an error or unfinished proof")
    if len(audit) != 1 or not re.search(rf"(?m)^theorem {name}(?:\s|:)", text):
        return _result("inconclusive", "Missing unique theorem and axiom evidence")
    if forbid_trivial and re.search(rf"(?m)^theorem {name}\s*:\s*True\b", text):
        return _result("fail", f"Trivial Lean theorem {theorem} (: True) forbidden")
    axioms = [a.strip() for a in audit[0].split(",")] if audit[0] else []
    extra = set(axioms) - _STANDARD_AXIOMS
    if extra:
        return _result("fail", "Unapproved axioms: " + ", ".join(sorted(extra)), axioms=axioms)
    return _result("pass", f"Lean checked {theorem}", 1, theorem=theorem, axioms=axioms)


def _z3(text, expected):
    answer = text.strip()
    if answer not in ("sat", "unsat"):
        return _result("inconclusive", "Expected one definitive Z3 answer")
    return _result(
        "pass" if answer == expected else "fail",
        f"Z3: {answer}, expected {expected}",
        1,
        expected=expected,
        actual=answer,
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
        argv = [executable]
        if "jar" in check:
            argv.extend(["-cp", str(_file(check, "jar", root, ".jar")), "tlc2.TLC"])
        argv.extend(["-metadir", str(out.resolve() / "states"), "-config", str(cfg), str(model)])
        return argv, None, _tlc
    if kind == "lean":
        theorem = check.get("theorem")
        forbid_trivial = check.get("forbid_trivial", False)
        if type(forbid_trivial) is not bool:
            raise ValueError("forbid_trivial must be boolean")
        if not isinstance(theorem, str) or not re.fullmatch(
            r"[A-Za-z_][\w']*(?:\.[A-Za-z_][\w']*)*", theorem
        ):
            raise ValueError("Expected a simple qualified Lean theorem name")
        source = _file(check, "file", root, ".lean").read_text(encoding="utf-8")
        stdin = source + f"\n#print {theorem}\n#print axioms {theorem}\n"
        return [executable, "--stdin"], stdin, lambda text: _lean(text, theorem, forbid_trivial)
    if kind == "z3":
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


def formal(check: dict, root: Path, out: Path) -> dict:
    try:
        argv, stdin, classify = _command(check, root, out)
    except (OSError, ValueError) as exc:
        return _result("inconclusive", str(exc))
    run = execute(argv, root, out, timeout=check.get("timeout", 60), stdin=stdin)
    if run["timed_out"] or run["error"] or run["truncated"] or run["code"] is None:
        return _result("inconclusive", run["error"] or "Incomplete formal tool execution")
    if run["code"] != 0:
        return _result("fail", f"{check['kind']} exited with code {run['code']}")
    if run["stderr"].strip():
        return _result("inconclusive", "Unexpected formal tool diagnostics on stderr")
    return classify(run["stdout"].replace("\r\n", "\n"))


_SPEC_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VALID_SORTS = frozenset({"Int", "Nat", "Bool"})
_BOOL_NARY_OPS = frozenset({"and", "or"})
_BOOL_BIN_OPS = frozenset({"implies", "iff"})
_CMP_INT_OPS = frozenset({"<", "<=", ">", ">="})
_ARITH_OPS = frozenset({"+", "-", "*"})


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
    return shutil.which("z3")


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

    def run_query(label: str, lines: list[str]) -> str:
        script = "\n".join([*lines, "(check-sat)", ""])
        qdir = out / label
        qdir.mkdir(parents=True, exist_ok=True)
        run = execute([z3_bin, "-smt2", "-in"], root, qdir, timeout=timeout, stdin=script)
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
