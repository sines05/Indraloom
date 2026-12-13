"""Strict evidence readers for trusted formal tools and project inputs."""

import re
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
