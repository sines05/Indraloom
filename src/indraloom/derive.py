"""Read-only AST discovery and opt-in generation from independent example oracles."""

import ast
import hashlib
import sys
import json
from pathlib import Path

from .config import identifier


def _file(root, path, suffix):
    target = (root / path).resolve(strict=True)
    if not target.is_relative_to(root) or target.suffix != suffix or not target.is_file():
        raise ValueError(f"Expected a project {suffix} file")
    return target


def _describe(fn):
    nodes = list(ast.walk(fn))
    edges = set()
    for node in nodes:
        if isinstance(node, ast.Compare):
            for n in (node.left, *node.comparators):
                if isinstance(n, ast.Constant) and type(n.value) is int:
                    edges.update((n.value - 1, n.value, n.value + 1))
    recipes = ["examples"]
    if edges:
        recipes += ["boundary", "python_mutation", "hypothesis"]
    if any(isinstance(n, (ast.Try, ast.With, ast.Raise, ast.AsyncWith)) for n in nodes):
        recipes.append("fault")
    if any(isinstance(n, (ast.Await, ast.Yield, ast.YieldFrom)) for n in nodes):
        recipes += ["stateful", "tlc"]
    return dict(
        name=fn.name,
        line=fn.lineno,
        signature=ast.unparse(fn.args),
        integer_probes=sorted(edges),
        review=recipes,
        raises=sorted({ast.unparse(n.exc)[:120] for n in nodes if isinstance(n, ast.Raise) and n.exc}),
    )


def _unique(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("Duplicate JSON key")
    return result


def _examples(file, functions):
    rows = json.loads(file.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    json.dumps(rows, allow_nan=False)
    if not isinstance(rows, list) or not rows:
        raise ValueError("Expected a nonempty JSON list of requirements")
    seen = set()
    for r in rows:
        if not isinstance(r, dict) or set(r) != {"id", "function", "expect", "examples"}:
            raise ValueError("Require id, function, expect and examples")
        rid = identifier(r["id"])
        identifier("example-" + rid)
        if rid in seen:
            raise ValueError("Duplicate requirement ID")
        seen.add(rid)
        if not isinstance(r["function"], str) or r["function"] not in functions:
            raise ValueError(f"{rid}: expected public synchronous function")
        if (
            not isinstance(r["expect"], str)
            or not r["expect"].strip()
            or not isinstance(r["examples"], list)
            or not r["examples"]
        ):
            raise ValueError(f"{rid}: missing intent or examples")
        inputs = set()
        for ex in r["examples"]:
            if (
                not isinstance(ex, dict)
                or set(ex) not in ({"args", "returns"}, {"args", "raises"})
                or not isinstance(ex["args"], list)
            ):
                raise ValueError(f"{rid}: provide positional args and exactly one of returns or raises")
            if "raises" in ex and (not isinstance(ex["raises"], str) or not ex["raises"].isidentifier()):
                raise ValueError(f"{rid}: invalid exception name")
            key = json.dumps(ex["args"], sort_keys=True)
            if key in inputs:
                raise ValueError(f"{rid}: repeated or conflicting input")
            inputs.add(key)
    return rows


_DRIVER = """# Generated regression examples. Review the oracle before accepting this draft.
import importlib.util
import json
import sys
import unittest
from pathlib import Path

SOURCE = Path(__file__).parent / {filename!r}
sys.path.insert(0, str(SOURCE.parent))
spec = importlib.util.spec_from_file_location('subject', SOURCE)
subject = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = subject
spec.loader.exec_module(subject)


class Contracts(unittest.TestCase):
"""


def _generate(source, rows):
    text = _DRIVER.format(filename=source.name)
    policy = ["version = 1", ""]
    for i, r in enumerate(rows):
        fn = r["function"]
        name = "test_rule_" + str(i)
        text += f"    def {name}(self):\n"
        for ex in r["examples"]:
            call = f"subject.{fn}(*{ex['args']!r})"
            if "raises" in ex:
                text += f"        with self.assertRaises(Exception) as caught:\n            {call}\n        self.assertEqual(type(caught.exception).__name__, {ex['raises']!r})\n"
            else:
                expected = json.dumps(ex["returns"], sort_keys=True, allow_nan=False)
                text += f"        self.assertEqual(json.dumps({call}, sort_keys=True, allow_nan=False), {expected!r})\n"
        text += "\n"
        rid = r["id"]
        argv = ["python", "-B", "-m", "unittest", "-v", f"test_contracts.Contracts.{name}"]
        policy += [
            "[[checks]]",
            f'id = "example-{rid}"',
            'kind = "command"',
            "argv = " + json.dumps(argv),
            "",
            "[[contracts]]",
            f'id = "{rid}"',
            "expect = " + json.dumps(r["expect"], ensure_ascii=False).replace(chr(127), r"\u007f"),
            'source = "requirements.json"',
            f'require = ["example-{rid}"]',
            "",
        ]
    return text, "\n".join(policy)


def derive(
    root: Path,
    source: Path,
    requirements: Path | None = None,
    out: Path | None = None,
    *,
    export_consent: bool = False,
):
    from .storage import resolve_write_target

    root = root.resolve()
    src = _file(root, source, ".py")
    raw = src.read_bytes()
    tree = ast.parse(raw, filename=src.name)
    fns = [
        n
        for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("_")
    ]
    report = {
        "source": src.relative_to(root).as_posix(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "functions": [_describe(fn) for fn in fns],
        "status": "draft",
    }
    if not requirements:
        if out:
            raise ValueError("Generating tests requires independent --requirements")
        return report
    req = _file(root, requirements, ".json")
    rows = _examples(req, {f.name for f in fns if isinstance(f, ast.FunctionDef)})
    report["requirements"] = [r["id"] for r in rows]
    report["uncovered"] = sorted({f.name for f in fns} - {r["function"] for r in rows})
    if out:
        if out.is_absolute() or ".." in out.parts or any(p.startswith(".") for p in out.parts):
            raise ValueError("Choose a new project-relative output directory outside metadata")
        dest = resolve_write_target(
            root,
            category="deliverable",
            rel_path=out,
            write_class="explicit_deliverable",
            export_consent=export_consent,
        )
        if dest.resolve() != dest:
            raise ValueError("Choose a new project-relative output directory outside metadata")
        if src.stem in sys.stdlib_module_names or src.name == "test_contracts.py":
            raise ValueError("Conflicting source filename")
        tests, policy = _generate(src, rows)
        compile(tests, "test_contracts.py", "exec")
        dest.mkdir(parents=True, exist_ok=False)
        for name, data in [
            (src.name, raw),
            ("requirements.json", json.dumps(rows, indent=2).encode()),
            ("test_contracts.py", tests.encode()),
            ("indraloom.toml", policy.encode()),
        ]:
            with (dest / name).open("xb") as stream:
                stream.write(data)
        report["snapshot"] = str(out)
    return report
