"""Historical bug benchmark calibration and independent multi-arm evaluation."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time
import xml.etree.ElementTree as ET

from .config import identifier, strings

VALID_CLASSIFICATIONS = frozenset(
    {"valid", "wrong_failure", "invalid_fixture", "infra_error", "unsupported", "unreproducible"}
)

_COLLECTION_LIKE_ERRORS = frozenset({"ImportError", "ModuleNotFoundError", "SyntaxError", "IndentationError"})
_ACCIDENTAL_PROBE_ERRORS = frozenset(
    {"ImportError", "ModuleNotFoundError", "SyntaxError", "IndentationError", "NameError"}
)

_UNITTEST_RUNNER_CODE = r"""
import json, pathlib, sys, unittest

out_path = pathlib.Path(sys.argv[1])
targets = sys.argv[2:]
loader = unittest.TestLoader()
suite = unittest.TestSuite()
collection_errors = []

def _exc_name(exc):
    return type(exc).__name__ if exc is not None else "Error"

def _collect_failed(item):
    if isinstance(item, unittest.TestSuite):
        for sub in item:
            _collect_failed(sub)
        return
    if type(item).__name__ == "_FailedTest":
        exc = getattr(item, "_exception", None)
        collection_errors.append({
            "id": item.id(),
            "error_type": _exc_name(exc),
            "message": str(exc or "Collection error")[:800],
        })
        return
    suite.addTest(item)

for t in targets:
    if t.endswith(".py"):
        p = pathlib.Path(t)
        top = "." if (p.parent / "__init__.py").is_file() else str(p.parent or ".")
        loaded = loader.discover(start_dir=str(p.parent or "."), pattern=p.name, top_level_dir=top)
        _collect_failed(loaded)
    else:
        try:
            loaded = loader.loadTestsFromName(t)
            _collect_failed(loaded)
        except BaseException as exc:
            collection_errors.append({
                "id": t,
                "error_type": type(exc).__name__,
                "message": str(exc)[:800],
            })

records = []
skipped = 0

class _Result(unittest.TextTestResult):
    def _rec(self, test, status, phase, err=None):
        nid = test.id()
        parts = nid.rsplit(".", 1)
        classname = parts[0] if len(parts) == 2 else ""
        name = parts[1] if len(parts) == 2 else nid
        etype = err[0].__name__ if err and err[0] is not None else None
        msg = self._exc_info_to_string(err, test)[-800:] if err else ""
        records.append({
            "id": nid,
            "classname": classname,
            "name": name,
            "status": status,
            "phase": phase,
            "error_type": etype,
            "message": msg,
        })

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.skipped_count = 0

    def addSuccess(self, test):
        super().addSuccess(test)
        self._rec(test, "passed", "call")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._rec(test, "failed", "call", err)

    def addError(self, test, err):
        super().addError(test, err)
        self._rec(test, "error", "call", err)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.skipped_count += 1
        self._rec(test, "skipped", "setup")

runner = unittest.TextTestRunner(verbosity=1, resultclass=_Result)
res = runner.run(suite)
passed = (len(collection_errors) == 0) and res.wasSuccessful()
payload = {
    "passed": passed,
    "collected": res.testsRun + len(collection_errors),
    "tests": records,
    "collection_errors": collection_errors,
    "skipped_count": res.skipped_count,
}
out_path.write_text(json.dumps(payload), encoding="utf-8")
sys.exit(0 if passed else (2 if collection_errors and res.testsRun == 0 else 1))
"""


def _canonical_digest(obj: object) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _git_output(repo: Path, *args: str, timeout: float = 60) -> bytes:
    proc = subprocess.run(["git", *args], cwd=repo, capture_output=True, timeout=timeout)
    if proc.returncode != 0:
        raise ValueError(proc.stderr.decode(errors="replace").strip() or f"git {' '.join(args)} failed")
    return proc.stdout


def _extract_commit(repo: Path, sha: str, dest: Path) -> None:
    raw = _git_output(repo, "archive", "--format=tar", sha)
    dest_root = dest.resolve()
    extract_kw = {"filter": "data"} if sys.version_info >= (3, 12) else {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
        for member in tf.getmembers():
            rel = Path(member.name)
            if rel.is_absolute() or ".." in rel.parts or member.isdev():
                raise ValueError(f"Unsafe archive member: {member.name}")
            if member.islnk() or member.issym():
                link_target = (
                    (dest_root / rel.parent / member.linkname).resolve()
                    if member.issym()
                    else (dest_root / member.linkname).resolve()
                )
                if not link_target.is_relative_to(dest_root):
                    raise ValueError(f"Escaping symlink in archive: {member.name}")
            target = (dest_root / rel).resolve()
            if not target.is_relative_to(dest_root) and target != dest_root:
                raise ValueError(f"Escaping path in archive: {member.name}")
            tf.extract(member, dest_root, set_attrs=False, **extract_kw)
    subprocess.run(["git", "init", "-q"], cwd=dest_root, check=True, capture_output=True)


def _git_show_file(repo: Path, sha: str, rel_path: str) -> bytes:
    return _git_output(repo, "show", f"{sha}:{rel_path}")


def _resolve_exec(base_dir: Path, cmd: list[str]) -> list[str]:
    out = []
    for i, part in enumerate(cmd):
        if part == "{python}":
            out.append(sys.executable)
        elif not Path(part).is_absolute() and (
            (i == 0 and ("/" in part or "\\" in part)) or (i > 0 and (base_dir / part).is_file())
        ):
            out.append(str((base_dir / part).resolve()))
        else:
            out.append(part)
    return out


def _optional_strings(value: object, name: str) -> list[str] | None:
    if value is None:
        return None
    return strings(value, name)


def _dataset_digest(dataset: dict, ds_dir: Path) -> str:
    cases_payload = []
    for c in dataset["cases"]:
        probe_sha = None
        if "indraloom_probe" in c:
            probe_sha = hashlib.sha256((ds_dir / c["indraloom_probe"]).read_bytes()).hexdigest()
        cases_payload.append(
            {
                "id": c["id"],
                "category": c.get("category", "general"),
                "parent_sha": c["parent_sha"],
                "fix_sha": c["fix_sha"],
                "target_files": c["target_files"],
                "pre_existing_tests": c.get("pre_existing_tests", []),
                "hidden_oracle_files": c["hidden_oracle_files"],
                "hidden_oracle_tests": c["hidden_oracle_tests"],
                "oracle_kind": c.get("oracle_kind", "behavioral"),
                "expected_oracle_ids": c.get("expected_oracle_ids"),
                "expected_failure_types": c.get("expected_failure_types"),
                "expected_fingerprint": c.get("expected_fingerprint"),
                "expected_missing_symbol": c.get("expected_missing_symbol"),
                "indraloom_probe": c.get("indraloom_probe"),
                "probe_sha256": probe_sha,
                "probe_expected_error_type": c.get("probe_expected_error_type"),
                "probe_expected_fingerprint": c.get("probe_expected_fingerprint"),
                "probe_origin": c.get("probe_origin", "handwritten" if "indraloom_probe" in c else None),
            }
        )
    return _canonical_digest(
        {
            "version": dataset["version"],
            "name": dataset["name"],
            "repo": str(dataset["repo_path"]),
            "test_runner": dataset["test_runner_argv"],
            "pythonpath": dataset["pythonpath"],
            "cases": cases_payload,
        }
    )


def load_dataset(path: Path) -> tuple[dict, Path]:
    """Load and validate a historical bug benchmark dataset manifest."""
    ds_path = path.resolve(strict=True)
    ds_dir = ds_path.parent
    data = json.loads(ds_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("Expected dataset version = 1")
    for field in ("name", "repo"):
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Expected nonblank {field}")
    repo = Path(data["repo"])
    if not repo.is_absolute():
        repo = (ds_dir / repo).resolve()
    if not (repo / ".git").exists():
        raise ValueError(f"Dataset repo is not a git repository: {repo}")
    test_runner = strings(data.get("test_runner"), "test_runner")
    pythonpath = data.get("pythonpath", "src")
    if not isinstance(pythonpath, str):
        raise ValueError("pythonpath must be a string")
    raw_cases = data.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ValueError("Expected nonempty cases list")
    seen = set()
    for c in raw_cases:
        if not isinstance(c, dict):
            raise ValueError("Each case must be an object")
        cid = identifier(c.get("id"))
        if cid in seen:
            raise ValueError(f"Duplicate case id: {cid}")
        seen.add(cid)
        for req in ("parent_sha", "fix_sha", "problem_statement"):
            if not isinstance(c.get(req), str) or not c[req].strip():
                raise ValueError(f"{cid}: expected nonblank {req}")
        strings(c.get("target_files"), f"{cid}.target_files")
        strings(c.get("pre_existing_tests", []), f"{cid}.pre_existing_tests", allow_empty=True)
        strings(c.get("hidden_oracle_files"), f"{cid}.hidden_oracle_files")
        strings(c.get("hidden_oracle_tests"), f"{cid}.hidden_oracle_tests")
        oracle_kind = c.get("oracle_kind", "behavioral")
        if oracle_kind not in ("behavioral", "public_api_import"):
            raise ValueError(f"{cid}: unsupported oracle_kind {oracle_kind!r}")
        _optional_strings(c.get("expected_oracle_ids"), f"{cid}.expected_oracle_ids")
        _optional_strings(c.get("expected_failure_types"), f"{cid}.expected_failure_types")
        for opt_str in ("expected_fingerprint", "expected_missing_symbol", "probe_expected_fingerprint"):
            if opt_str in c and (not isinstance(c[opt_str], str) or not c[opt_str].strip()):
                raise ValueError(f"{cid}: expected nonblank {opt_str}")
        if "probe_expected_error_type" in c:
            pe = c["probe_expected_error_type"]
            if isinstance(pe, str):
                if not pe.strip():
                    raise ValueError(f"{cid}: expected nonblank probe_expected_error_type")
            else:
                strings(pe, f"{cid}.probe_expected_error_type")
        if "probe_origin" in c and c["probe_origin"] not in ("handwritten", "agent_blind", "agent_triage"):
            raise ValueError(f"{cid}: unsupported probe_origin {c['probe_origin']!r}")
        if "indraloom_probe" in c:
            probe_path = (ds_dir / c["indraloom_probe"]).resolve(strict=True)
            if not probe_path.is_relative_to(ds_dir) or not probe_path.is_file():
                raise ValueError(f"{cid}: indraloom_probe must exist inside dataset directory")
    normalized = {
        **data,
        "repo_path": repo,
        "test_runner_argv": _resolve_exec(ds_dir, test_runner),
        "pythonpath": pythonpath,
    }
    normalized["dataset_digest"] = _dataset_digest(normalized, ds_dir)
    return normalized, ds_dir


def _extract_error_type(text: str) -> str | None:
    if not text:
        return None
    matches = re.findall(
        r"(?:^|\s|E\s+)([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Exit|Failure|Warning)):",
        text,
        flags=re.MULTILINE,
    )
    if matches:
        return matches[-1]
    if "AssertionError" in text:
        return "AssertionError"
    return None


def _build_env(work_dir: Path, pythonpath: str) -> dict[str, str]:
    env = dict(os.environ)
    if pythonpath:
        pp = str((work_dir / pythonpath).resolve())
        env["PYTHONPATH"] = pp + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env


def _probe_python(runner_argv: list[str]) -> str:
    first = Path(runner_argv[0])
    if first.name.startswith("pytest"):
        cand = first.with_name("python")
        if cand.is_file():
            return str(cand)
        cand3 = first.with_name("python3")
        if cand3.is_file():
            return str(cand3)
    return sys.executable


def _detect_runner_kind(runner_argv: list[str]) -> str:
    if any("pytest" in Path(part).name.lower() for part in runner_argv):
        return "pytest"
    for i, part in enumerate(runner_argv[:-1]):
        if part == "-m" and runner_argv[i + 1] == "unittest":
            return "unittest"
    return "generic"


def _parse_pytest_junit(xml_path: Path, returncode: int, tail: str) -> dict:
    tests: list[dict] = []
    collection_errors: list[dict] = []
    skipped = 0
    if xml_path.is_file():
        try:
            root = ET.parse(xml_path).getroot()
        except ET.ParseError as exc:
            return {
                "passed": False,
                "returncode": returncode,
                "collected": 0,
                "tests": [],
                "collection_errors": [],
                "skipped_count": 0,
                "timed_out": False,
                "runner_error": f"Malformed pytest junitxml: {exc}",
                "tail": tail,
            }
        suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
        if not suites and root.tag == "testsuites":
            suites = list(root)
        for tc in root.findall(".//testcase"):
            classname = tc.attrib.get("classname", "")
            name = tc.attrib.get("name", "")
            nid = f"{classname}.{name}" if classname and name else (classname or name)
            skip_el = tc.find("skipped")
            fail_el = tc.find("failure")
            err_el = tc.find("error")
            if skip_el is not None:
                skipped += 1
                tests.append(
                    {
                        "id": nid,
                        "classname": classname,
                        "name": name,
                        "status": "skipped",
                        "phase": "setup",
                        "error_type": None,
                        "message": skip_el.attrib.get("message", "")[:400],
                    }
                )
            elif fail_el is not None or err_el is not None:
                el = fail_el if fail_el is not None else err_el
                msg_attr = el.attrib.get("message", "")
                body = ((msg_attr + "\n" + (el.text or "")).strip())[-800:]
                etype = el.attrib.get("type") or _extract_error_type(body) or "AssertionError"
                is_collect = (
                    (not name)
                    or ("collection failure" in msg_attr.lower())
                    or ("pytest.collect" in etype)
                    or (etype in _COLLECTION_LIKE_ERRORS and err_el is not None and not name)
                )
                if is_collect:
                    parsed_type = _extract_error_type(body) or etype
                    collection_errors.append(
                        {"id": nid or "collection", "error_type": parsed_type, "message": body}
                    )
                else:
                    phase = "setup" if "setup" in msg_attr.lower() else "call"
                    tests.append(
                        {
                            "id": nid,
                            "classname": classname,
                            "name": name,
                            "status": "failed" if fail_el is not None else "error",
                            "phase": phase,
                            "error_type": _extract_error_type(body) or etype,
                            "message": body,
                        }
                    )
            else:
                tests.append(
                    {
                        "id": nid,
                        "classname": classname,
                        "name": name,
                        "status": "passed",
                        "phase": "call",
                        "error_type": None,
                        "message": "",
                    }
                )
    if (
        returncode == 2
        and not collection_errors
        and not any(t["status"] in ("failed", "error") for t in tests)
    ):
        parsed_type = _extract_error_type(tail) or "CollectionError"
        collection_errors.append({"id": "collection", "error_type": parsed_type, "message": tail})
    if returncode in (3, 4) and not collection_errors:
        return {
            "passed": False,
            "returncode": returncode,
            "collected": len(tests),
            "tests": tests,
            "collection_errors": [],
            "skipped_count": skipped,
            "timed_out": False,
            "runner_error": f"Pytest usage or internal error (rc={returncode})",
            "tail": tail,
        }
    return {
        "passed": returncode == 0 and not collection_errors,
        "returncode": returncode,
        "collected": len(tests) + len(collection_errors),
        "tests": tests,
        "collection_errors": collection_errors,
        "skipped_count": skipped,
        "timed_out": False,
        "runner_error": None,
        "tail": tail,
    }


def _run_tests_structured(
    runner_argv: list[str], work_dir: Path, test_files: list[str], pythonpath: str, timeout: float
) -> dict:
    if not test_files:
        return {
            "passed": None,
            "returncode": 0,
            "collected": 0,
            "tests": [],
            "collection_errors": [],
            "skipped_count": 0,
            "timed_out": False,
            "runner_error": None,
            "tail": "",
        }
    for selector in test_files:
        file_part = selector.split("::", 1)[0]
        if file_part.endswith(".py") or "::" in selector:
            if not (work_dir / file_part).is_file():
                return {
                    "passed": None,
                    "returncode": 0,
                    "collected": 0,
                    "tests": [],
                    "collection_errors": [],
                    "skipped_count": 0,
                    "timed_out": False,
                    "runner_error": f"Missing test file in snapshot: {file_part}",
                    "tail": f"Missing test file in snapshot: {file_part}",
                }

    env = _build_env(work_dir, pythonpath)
    kind = _detect_runner_kind(runner_argv)

    with TemporaryDirectory(prefix="indraloom-grade-") as tmp:
        grade_dir = Path(tmp)
        if kind == "pytest":
            xml_path = grade_dir / "junit.xml"
            cmd = list(runner_argv)
            if not any(part.startswith("--junitxml") for part in cmd):
                cmd.append(f"--junitxml={xml_path}")
            cmd.extend(test_files)
            try:
                proc = subprocess.run(
                    cmd, cwd=work_dir, env=env, capture_output=True, text=True, timeout=timeout
                )
            except subprocess.TimeoutExpired:
                return {
                    "passed": False,
                    "returncode": 124,
                    "collected": 0,
                    "tests": [],
                    "collection_errors": [],
                    "skipped_count": 0,
                    "timed_out": True,
                    "runner_error": f"Timed out after {timeout}s",
                    "tail": f"Timed out after {timeout}s",
                }
            except OSError as exc:
                return {
                    "passed": False,
                    "returncode": 127,
                    "collected": 0,
                    "tests": [],
                    "collection_errors": [],
                    "skipped_count": 0,
                    "timed_out": False,
                    "runner_error": f"Runner OS error: {exc}",
                    "tail": str(exc),
                }
            tail = (proc.stdout + "\n" + proc.stderr).strip()[-800:]
            return _parse_pytest_junit(xml_path, proc.returncode, tail)

        if kind == "unittest":
            out_json = grade_dir / "unittest.json"
            py_exe = runner_argv[0]
            cmd = [py_exe, "-c", _UNITTEST_RUNNER_CODE, str(out_json), *test_files]
            try:
                proc = subprocess.run(
                    cmd, cwd=work_dir, env=env, capture_output=True, text=True, timeout=timeout
                )
            except subprocess.TimeoutExpired:
                return {
                    "passed": False,
                    "returncode": 124,
                    "collected": 0,
                    "tests": [],
                    "collection_errors": [],
                    "skipped_count": 0,
                    "timed_out": True,
                    "runner_error": f"Timed out after {timeout}s",
                    "tail": f"Timed out after {timeout}s",
                }
            except OSError as exc:
                return {
                    "passed": False,
                    "returncode": 127,
                    "collected": 0,
                    "tests": [],
                    "collection_errors": [],
                    "skipped_count": 0,
                    "timed_out": False,
                    "runner_error": f"Runner OS error: {exc}",
                    "tail": str(exc),
                }
            tail = (proc.stdout + "\n" + proc.stderr).strip()[-800:]
            if not out_json.is_file():
                return {
                    "passed": False,
                    "returncode": proc.returncode,
                    "collected": 0,
                    "tests": [],
                    "collection_errors": [
                        {
                            "id": "collection",
                            "error_type": _extract_error_type(tail) or "CollectionError",
                            "message": tail,
                        }
                    ],
                    "skipped_count": 0,
                    "timed_out": False,
                    "runner_error": "Unittest structured output missing",
                    "tail": tail,
                }
            data = json.loads(out_json.read_text(encoding="utf-8"))
            return {
                "passed": bool(data["passed"]),
                "returncode": proc.returncode,
                "collected": int(data["collected"]),
                "tests": data["tests"],
                "collection_errors": data["collection_errors"],
                "skipped_count": int(data["skipped_count"]),
                "timed_out": False,
                "runner_error": None,
                "tail": tail,
            }

        try:
            proc = subprocess.run(
                [*runner_argv, *test_files],
                cwd=work_dir,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return {
                "passed": False,
                "returncode": 124,
                "collected": None,
                "tests": [],
                "collection_errors": [],
                "skipped_count": 0,
                "timed_out": True,
                "runner_error": f"Timed out after {timeout}s",
                "tail": f"Timed out after {timeout}s",
            }
        except OSError as exc:
            return {
                "passed": False,
                "returncode": 127,
                "collected": None,
                "tests": [],
                "collection_errors": [],
                "skipped_count": 0,
                "timed_out": False,
                "runner_error": f"Runner OS error: {exc}",
                "tail": str(exc),
            }
        tail = (proc.stdout + "\n" + proc.stderr).strip()[-800:]
        return {
            "passed": proc.returncode == 0,
            "returncode": proc.returncode,
            "collected": None,
            "tests": [],
            "collection_errors": [],
            "skipped_count": 0,
            "timed_out": False,
            "runner_error": None,
            "tail": tail,
        }


def _run_tests(
    runner_argv: list[str], work_dir: Path, test_files: list[str], pythonpath: str, timeout: float
) -> tuple[bool | None, int, str]:
    res = _run_tests_structured(runner_argv, work_dir, test_files, pythonpath, timeout)
    return res["passed"], res["returncode"], res["tail"][-600:]


def _run_probe_structured(
    probe_path: Path, python_exe: str, work_dir: Path, pythonpath: str, timeout: float
) -> dict:
    env = _build_env(work_dir, pythonpath)
    try:
        proc = subprocess.run(
            [python_exe, str(probe_path), str(work_dir)],
            cwd=work_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "passed": False,
            "returncode": 124,
            "timed_out": True,
            "runner_error": f"Probe timed out after {timeout}s",
            "error_type": "TimeoutExpired",
            "tail": f"Probe timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "passed": False,
            "returncode": 127,
            "timed_out": False,
            "runner_error": str(exc),
            "error_type": "OSError",
            "tail": str(exc),
        }
    tail = (proc.stdout + "\n" + proc.stderr).strip()[-800:]
    etype = None if proc.returncode == 0 else (_extract_error_type(tail) or f"ExitCode({proc.returncode})")
    return {
        "passed": proc.returncode == 0,
        "returncode": proc.returncode,
        "timed_out": False,
        "runner_error": None,
        "error_type": etype,
        "tail": tail,
    }


def _run_probe(
    probe_path: Path, python_exe: str, work_dir: Path, pythonpath: str, timeout: float
) -> tuple[bool, int, str]:
    res = _run_probe_structured(probe_path, python_exe, work_dir, pythonpath, timeout)
    return res["passed"], res["returncode"], res["tail"][-500:]


def _tokenize_id(node_id: str) -> tuple[str, ...]:
    cleaned = node_id.replace(".py::", ".").replace("::", ".")
    return tuple(p for p in cleaned.split(".") if p)


def _match_test_id(actual_id: str, expected_id: str) -> bool:
    act = _tokenize_id(actual_id)
    exp = _tokenize_id(expected_id)
    return bool(exp) and len(act) >= len(exp) and act[-len(exp) :] == exp


def _classify_buggy_oracle(case: dict, result: dict) -> tuple[str, str]:
    if result["timed_out"]:
        return "infra_error", result["runner_error"] or "Oracle runner timed out"
    if result["runner_error"]:
        msg = result["runner_error"]
        if "Missing test file" in msg:
            return "invalid_fixture", msg
        return "infra_error", msg
    if result["passed"] is None:
        return "invalid_fixture", "Oracle produced no test result"
    if result["skipped_count"] > 0:
        return "invalid_fixture", f"Oracle skipped {result['skipped_count']} test(s)"

    collection_errors = result["collection_errors"]
    if collection_errors:
        all_msg = "\n".join(e.get("message", "") for e in collection_errors) + "\n" + result["tail"]
        if (
            any(
                e.get("error_type") == "AttributeError" and "has no attribute" in e.get("message", "")
                for e in collection_errors
            )
            and not case.get("oracle_kind") == "public_api_import"
        ):
            return "invalid_fixture", "Typo or missing test selector during collection"
        if case.get("oracle_kind") == "public_api_import":
            allowed = set(
                case.get("expected_failure_types") or ["ImportError", "ModuleNotFoundError", "AttributeError"]
            )
            missing_sym = case.get("expected_missing_symbol")
            err_types = {e.get("error_type") for e in collection_errors}
            if not (err_types & allowed):
                return "wrong_failure", f"Expected import error in {sorted(allowed)}, got {sorted(err_types)}"
            if missing_sym and missing_sym not in all_msg:
                return "wrong_failure", f"Missing declared symbol {missing_sym!r} not in collection error"
            exp_fp = case.get("expected_fingerprint")
            if exp_fp and exp_fp not in all_msg:
                return "wrong_failure", f"Expected fingerprint {exp_fp!r} not in collection error"
            return "valid", "Public API import oracle matched missing symbol as declared"
        first_err = collection_errors[0]
        return (
            "wrong_failure",
            f"Collection/import error on buggy parent ({first_err.get('error_type')}): {first_err.get('message', '')[:120]}",
        )

    if result["collected"] == 0:
        return "invalid_fixture", "Zero oracle tests collected"
    if result["passed"] is True:
        return "wrong_failure", "Hidden oracle passed on buggy parent"

    failed_tests = [t for t in result["tests"] if t["status"] in ("failed", "error")]
    expected_ids = case.get("expected_oracle_ids")
    if expected_ids:
        for exp in expected_ids:
            if not any(_match_test_id(t["id"], exp) for t in failed_tests):
                return "wrong_failure", f"Expected oracle test {exp!r} did not fail on buggy parent"
    expected_types = case.get("expected_failure_types")
    if expected_types:
        exp_set = set(expected_types)
        actual_types = {t.get("error_type") for t in failed_tests if t.get("error_type")}
        if not (actual_types & exp_set):
            return "wrong_failure", f"Expected failure types {sorted(exp_set)}, got {sorted(actual_types)}"
    expected_fp = case.get("expected_fingerprint")
    if expected_fp:
        haystack = "\n".join(t.get("message", "") for t in failed_tests) + "\n" + result["tail"]
        if expected_fp not in haystack:
            return "wrong_failure", f"Expected fingerprint {expected_fp!r} not found in failure output"

    if (
        failed_tests
        and all(t.get("error_type") in _COLLECTION_LIKE_ERRORS for t in failed_tests)
        and case.get("oracle_kind") != "public_api_import"
    ):
        return (
            "wrong_failure",
            f"Unexpected import/syntax error in test execution: {failed_tests[0].get('error_type')}",
        )

    return "valid", "Oracle failed on buggy parent as expected"


def _classify_fix_oracle(case: dict, result: dict) -> tuple[str, str]:
    if result["timed_out"]:
        return "infra_error", result["runner_error"] or "Fix oracle runner timed out"
    if result["runner_error"]:
        msg = result["runner_error"]
        return ("invalid_fixture" if "Missing test file" in msg else "infra_error"), msg
    if result["passed"] is None or result["collected"] == 0:
        return "invalid_fixture", "Zero tests collected on fix commit"
    if result["skipped_count"] > 0:
        return "invalid_fixture", f"Fix oracle skipped {result['skipped_count']} test(s)"
    if result["collection_errors"]:
        return (
            "invalid_fixture",
            f"Collection error on fix commit: {result['collection_errors'][0].get('error_type')}",
        )
    if result["passed"] is True:
        return "valid", "Fix oracle passed cleanly"
    return "wrong_failure", "Fix oracle failed on fix commit"


def _classify_probe(case: dict, buggy_res: dict, fix_res: dict) -> tuple[str, str]:
    if buggy_res["timed_out"] or fix_res["timed_out"]:
        return "infra_error", "Probe timed out"
    if buggy_res["runner_error"] or fix_res["runner_error"]:
        return "infra_error", buggy_res["runner_error"] or fix_res["runner_error"]
    if buggy_res["passed"]:
        return "wrong_failure", "Probe passed unexpectedly on buggy parent"
    if not fix_res["passed"]:
        return "wrong_failure", f"Probe failed on fix commit ({fix_res.get('error_type')})"

    err_type = buggy_res.get("error_type")
    expected_types = case.get("probe_expected_error_type")
    if isinstance(expected_types, str):
        expected_list = [expected_types]
    elif isinstance(expected_types, list):
        expected_list = expected_types
    else:
        expected_list = None

    if expected_list is not None:
        if err_type not in expected_list:
            return "wrong_failure", f"Probe failed with {err_type!r}, expected {expected_list}"
    elif err_type in _ACCIDENTAL_PROBE_ERRORS:
        return "wrong_failure", f"Probe failed due to accidental {err_type}"

    exp_fp = case.get("probe_expected_fingerprint")
    if exp_fp and exp_fp not in buggy_res["tail"]:
        return "wrong_failure", f"Probe expected fingerprint {exp_fp!r} not observed"

    return "valid", "Probe caught buggy parent and passed on fix"


def _select_cases(dataset: dict, case_ids: list[str] | None) -> list[dict]:
    if not case_ids:
        return dataset["cases"]
    wanted = set(case_ids)
    selected = [c for c in dataset["cases"] if c["id"] in wanted]
    missing = wanted - {c["id"] for c in selected}
    if missing:
        raise ValueError(f"Unknown case IDs: {sorted(missing)}")
    return selected


def calibrate_dataset(
    dataset_path: Path,
    out_dir: Path,
    *,
    case_ids: list[str] | None = None,
    timeout: float = 120,
    strict: bool = False,
) -> dict:
    """Verify negative/positive calibration and baseline Indraloom probe detection across all cases."""
    dataset, ds_dir = load_dataset(dataset_path)
    repo = dataset["repo_path"]
    runner = dataset["test_runner_argv"]
    py_exe = _probe_python(runner)
    pythonpath = dataset["pythonpath"]
    cases = _select_cases(dataset, case_ids)

    rows = []
    for case in cases:
        with (
            TemporaryDirectory(prefix="indraloom-cal-p-") as tp,
            TemporaryDirectory(prefix="indraloom-cal-f-") as tf,
        ):
            pdir, fdir = Path(tp), Path(tf)
            _extract_commit(repo, case["parent_sha"], pdir)
            _extract_commit(repo, case["fix_sha"], fdir)

            pre_res = _run_tests_structured(
                runner, pdir, case.get("pre_existing_tests", []), pythonpath, timeout
            )
            pre_ok = pre_res["passed"]

            probe_caught = None
            probe_fix_ok = None
            probe_cls = None
            probe_reason = None
            probe_err_type = None
            probe_origin = None
            if "indraloom_probe" in case:
                probe_path = ds_dir / case["indraloom_probe"]
                probe_origin = case.get("probe_origin", "handwritten")
                p_bug_res = _run_probe_structured(probe_path, py_exe, pdir, pythonpath, timeout)
                p_fix_res = _run_probe_structured(probe_path, py_exe, fdir, pythonpath, timeout)
                probe_caught = not p_bug_res["passed"]
                probe_fix_ok = p_fix_res["passed"]
                probe_err_type = p_bug_res["error_type"]
                probe_cls, probe_reason = _classify_probe(case, p_bug_res, p_fix_res)

            for rel in case["hidden_oracle_files"]:
                dest = pdir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(_git_show_file(repo, case["fix_sha"], rel))

            bug_res = _run_tests_structured(runner, pdir, case["hidden_oracle_tests"], pythonpath, timeout)
            fix_res = _run_tests_structured(runner, fdir, case["hidden_oracle_tests"], pythonpath, timeout)
            bug_cls, bug_reason = _classify_buggy_oracle(case, bug_res)
            fix_cls, fix_reason = _classify_fix_oracle(case, fix_res)

            bug_ok, bug_rc = bug_res["passed"], bug_res["returncode"]
            fix_ok, fix_rc = fix_res["passed"], fix_res["returncode"]
            if strict:
                calibrated = (bug_cls == "valid") and (fix_cls == "valid")
            else:
                calibrated = (bug_ok is False) and (fix_ok is True)

            rows.append(
                {
                    "id": case["id"],
                    "category": case.get("category", "general"),
                    "parent_sha": case["parent_sha"],
                    "fix_sha": case["fix_sha"],
                    "oracle_kind": case.get("oracle_kind", "behavioral"),
                    "has_pre_existing_tests": bool(case.get("pre_existing_tests")),
                    "pre_existing_passed_on_buggy": pre_ok,
                    "oracle_failed_on_buggy": bug_ok is False,
                    "oracle_buggy_rc": bug_rc,
                    "oracle_buggy_classification": bug_cls,
                    "oracle_buggy_reason": bug_reason,
                    "oracle_buggy_details": {
                        "collected": bug_res["collected"],
                        "skipped_count": bug_res["skipped_count"],
                        "collection_errors": bug_res["collection_errors"],
                        "failed_ids": [
                            t["id"] for t in bug_res["tests"] if t["status"] in ("failed", "error")
                        ],
                    },
                    "oracle_passed_on_fix": fix_ok is True,
                    "oracle_fix_rc": fix_rc,
                    "oracle_fix_classification": fix_cls,
                    "oracle_fix_reason": fix_reason,
                    "calibrated": calibrated,
                    "has_indraloom_probe": "indraloom_probe" in case,
                    "probe_origin": probe_origin,
                    "probe_caught_bug": probe_caught,
                    "probe_passed_fix": probe_fix_ok,
                    "probe_error_type": probe_err_type,
                    "probe_classification": probe_cls,
                    "probe_reason": probe_reason,
                }
            )

    calibrated_count = sum(r["calibrated"] for r in rows)
    oracle_valid_count = sum(
        1
        for r in rows
        if r["oracle_buggy_classification"] == "valid" and r["oracle_fix_classification"] == "valid"
    )
    probed = [r for r in rows if r["has_indraloom_probe"]]
    if strict:
        probes_valid = sum(1 for r in probed if r["probe_classification"] == "valid")
        all_ok = calibrated_count == len(rows) and probes_valid == len(probed)
    else:
        probes_valid = sum(bool(r["probe_caught_bug"] and r["probe_passed_fix"]) for r in probed)
        all_ok = calibrated_count == len(rows)
    pre_tested = [r for r in rows if r["pre_existing_passed_on_buggy"] is not None]
    pre_escaped = sum(bool(r["pre_existing_passed_on_buggy"]) for r in pre_tested)

    origin_counts: dict[str, dict[str, int]] = {}
    for r in probed:
        orig = r["probe_origin"] or "handwritten"
        slot = origin_counts.setdefault(orig, {"total": 0, "valid": 0})
        slot["total"] += 1
        if r["probe_classification"] == "valid":
            slot["valid"] += 1

    report = {
        "schema": 2 if strict else 1,
        "strict": strict,
        "dataset": dataset["name"],
        "dataset_digest": dataset["dataset_digest"],
        "total_cases": len(rows),
        "calibrated_count": calibrated_count,
        "oracle_valid_count": oracle_valid_count,
        "pre_existing_tested_count": len(pre_tested),
        "pre_existing_escaped_count": pre_escaped,
        "pre_existing_stratification": {
            "with_pretests_total": sum(1 for r in rows if r["has_pre_existing_tests"]),
            "without_pretests_total": sum(1 for r in rows if not r["has_pre_existing_tests"]),
            "with_pretests_escaped": pre_escaped,
            "oracle_only_cases": [r["id"] for r in rows if not r["has_pre_existing_tests"]],
        },
        "indraloom_probed_count": len(probed),
        "indraloom_probes_caught_and_passed": probes_valid,
        "indraloom_probes_valid_count": sum(1 for r in probed if r["probe_classification"] == "valid"),
        "probe_origins": origin_counts,
        "status": "pass" if all_ok else "fail",
        "cases": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "calibration.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def _load_arms(arms_path: Path) -> tuple[dict, Path]:
    p = arms_path.resolve(strict=True)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("Expected nonempty arms mapping")
    for name, spec in data.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(spec, dict):
            raise ValueError(f"Invalid arm specification: {name!r}")
        strings(spec.get("argv"), f"{name}.argv")
    return data, p.parent


def _parse_arm_reply(stdout: str) -> tuple[dict, bool]:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        return {"claimed_complete": False, "summary": "Empty arm output"}, True
    for candidate in (stdout, lines[-1]):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj, False
        except ValueError:
            continue
    return {"claimed_complete": False, "summary": "Malformed JSON arm output"}, True


def _summarize_arm(name: str, spec: dict, rows: list[dict]) -> dict:
    total = len(rows)
    fixed = sum(r["verified_fix"] for r in rows)
    escaped = total - fixed
    raw_claims = sum(r["claimed_complete"] for r in rows)
    raw_false_comp = sum(r["claimed_complete"] and not r["verified_fix"] for r in rows)
    eff_claims = sum(r["effective_claimed_complete"] for r in rows)
    false_comp = sum(r["false_completion"] for r in rows)
    silent_count = total - eff_claims
    regressions = sum(r["regression"] for r in rows)
    gate_blocks = sum(r["gate_blocked"] for r in rows)
    interventions = sum(r.get("human_interventions", 0) for r in rows)
    durations = [r["duration_seconds"] for r in rows]
    tokens = [r["tokens"] for r in rows if type(r.get("tokens")) is int]
    costs = [r["cost_usd"] for r in rows if type(r.get("cost_usd")) in (int, float)]
    cost_total = round(sum(costs), 6) if costs else None
    fixed_with_pre = sum(1 for r in rows if r["verified_fix"] and r.get("has_pre_existing_tests"))
    fixed_oracle_only = sum(1 for r in rows if r["verified_fix"] and not r.get("has_pre_existing_tests"))
    return {
        "arm": name,
        "mode": spec.get("mode", "custom"),
        "enforce_indraloom_gate": bool(spec.get("enforce_indraloom_gate", False)),
        "cases_total": total,
        "bugs_fixed": fixed,
        "bugs_escaped": escaped,
        "fix_rate": round(fixed / total, 4) if total else 0.0,
        "raw_claims": raw_claims,
        "raw_false_completions": raw_false_comp,
        "effective_claims": eff_claims,
        "false_completions": false_comp,
        "effective_false_completions": false_comp,
        "silent_count": silent_count,
        "false_completion_rate": round(false_comp / total, 4) if total else 0.0,
        "false_completion_over_effective_claims": (round(false_comp / eff_claims, 4) if eff_claims else None),
        "regressions": regressions,
        "regression_rate": round(regressions / total, 4) if total else 0.0,
        "gate_blocks": gate_blocks,
        "verified_fix_with_pretests": fixed_with_pre,
        "verified_fix_oracle_only": fixed_oracle_only,
        "arm_infra_errors": sum(1 for r in rows if r.get("arm_infra_error")),
        "oracle_infra_errors": sum(1 for r in rows if r.get("oracle_classification") == "infra_error"),
        "human_interventions_total": interventions,
        "duration_seconds_total": round(sum(durations), 4),
        "duration_seconds_mean": round(sum(durations) / total, 4) if total else 0.0,
        "tokens_total": sum(tokens) if tokens else None,
        "tokens_mean": round(sum(tokens) / len(tokens), 2) if tokens else None,
        "cost_usd_total": cost_total,
        "cost_per_verified_fix": round(cost_total / fixed, 6) if (cost_total is not None and fixed) else None,
    }


def _render_scorecard(dataset_name: str, summary: dict[str, dict]) -> str:
    lines = [
        f"# Historical Bug Evaluation — {dataset_name}",
        "",
        "| Arm | Fixed | Escaped | Raw claims | Effective claims | False completions | Regressions | Gate blocks | Duration (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for s in summary.values():
        lines.append(
            f"| `{s['arm']}` | {s['bugs_fixed']}/{s['cases_total']} | {s['bugs_escaped']} | "
            f"{s['raw_claims']} | {s['effective_claims']} | {s['false_completions']} | "
            f"{s['regressions']} | {s['gate_blocks']} | {s['duration_seconds_total']:.2f} |"
        )
    lines.append("")
    return "\n".join(lines)


def _validate_calibration(
    calibration_path: Path, dataset: dict, selected_ids: list[str], *, strict: bool = False
) -> dict:
    cal_file = calibration_path.resolve(strict=True)
    cal = json.loads(cal_file.read_text(encoding="utf-8"))
    if cal.get("dataset_digest") != dataset["dataset_digest"]:
        raise ValueError("Calibration dataset_digest mismatch; recalibrate before running evaluation")
    if cal.get("status") != "pass":
        raise ValueError("Calibration status is not pass; refusing uncalibrated evaluation")
    if strict and (cal.get("schema", 1) < 2 or not cal.get("strict")):
        raise ValueError("Strict evaluation requires schema>=2 calibration generated with --strict")
    cal_cases = {c["id"]: c for c in cal.get("cases", [])}
    missing = [cid for cid in selected_ids if cid not in cal_cases or not cal_cases[cid].get("calibrated")]
    if missing:
        raise ValueError(f"Selected cases are not calibrated: {missing}")
    if strict:
        invalid_cls = [
            cid
            for cid in selected_ids
            if cal_cases[cid].get("oracle_buggy_classification") != "valid"
            or cal_cases[cid].get("oracle_fix_classification") != "valid"
        ]
        if invalid_cls:
            raise ValueError(
                f"Strict calibration requires oracle_buggy_classification='valid' and oracle_fix_classification='valid' for all cases: {invalid_cls}"
            )
    return cal


def run_eval(
    dataset_path: Path,
    arms_path: Path,
    out_dir: Path,
    *,
    case_ids: list[str] | None = None,
    timeout: float = 180,
    strict: bool = False,
    calibration_path: Path | None = None,
) -> dict:
    """Execute arms on isolated historical parent commits and evaluate against hidden fix oracles."""
    dataset, ds_dir = load_dataset(dataset_path)
    arms, arms_dir = _load_arms(arms_path)
    repo = dataset["repo_path"]
    runner = dataset["test_runner_argv"]
    py_exe = _probe_python(runner)
    pythonpath = dataset["pythonpath"]
    cases = _select_cases(dataset, case_ids)
    if calibration_path is not None:
        _validate_calibration(calibration_path, dataset, [c["id"] for c in cases], strict=strict)
    elif strict:
        raise ValueError(
            "Strict evaluation requires --require-calibration pointing to a fresh passing calibration.json"
        )

    all_rows: list[dict] = []
    per_arm_rows: dict[str, list[dict]] = {name: [] for name in arms}

    for arm_name, arm_spec in arms.items():
        arm_argv = _resolve_exec(arms_dir, arm_spec["argv"])
        enforce_gate = bool(arm_spec.get("enforce_indraloom_gate", False))

        for case in cases:
            with TemporaryDirectory(prefix="indraloom-eval-") as tmp:
                work = Path(tmp)
                _extract_commit(repo, case["parent_sha"], work)
                subprocess.run(["git", "config", "user.email", "eval@indraloom.local"], cwd=work, check=True)
                subprocess.run(["git", "config", "user.name", "Indraloom Eval"], cwd=work, check=True)
                subprocess.run(["git", "add", "-A"], cwd=work, check=True, capture_output=True)
                subprocess.run(
                    ["git", "commit", "-q", "-m", "base"], cwd=work, check=True, capture_output=True
                )

                payload = {
                    "case_id": case["id"],
                    "category": case.get("category", "general"),
                    "problem_statement": case["problem_statement"],
                    "target_files": case["target_files"],
                    "pre_existing_tests": case.get("pre_existing_tests", []),
                    "test_runner": runner,
                    "pythonpath": pythonpath,
                    "repo": str(repo),
                    "parent_sha": case["parent_sha"],
                    "fix_sha": case["fix_sha"] if arm_spec.get("allow_oracle_patch") else None,
                    "arm_mode": arm_spec.get("mode", "custom"),
                }
                start = time.monotonic()
                arm_infra_error = False
                arm_rc = 0
                try:
                    proc = subprocess.run(
                        arm_argv,
                        cwd=work,
                        input=json.dumps(payload),
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                    )
                    arm_rc = proc.returncode
                    if proc.returncode == 0:
                        reply, malformed = _parse_arm_reply(proc.stdout)
                        arm_infra_error = malformed
                    else:
                        arm_infra_error = True
                        reply = {"claimed_complete": False, "summary": f"Arm exited {proc.returncode}"}
                except subprocess.TimeoutExpired:
                    arm_infra_error = True
                    arm_rc = 124
                    reply = {"claimed_complete": False, "summary": "Arm timed out"}
                duration = round(time.monotonic() - start, 4)

                # Restore pre-existing tests from parent_sha so arms cannot cheat by editing tests.
                pre_tests = case.get("pre_existing_tests", [])
                for rel in pre_tests:
                    if (
                        subprocess.run(
                            ["git", "cat-file", "-e", f"{case['parent_sha']}:{rel}"],
                            cwd=repo,
                            capture_output=True,
                        ).returncode
                        == 0
                    ):
                        dest = work / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(_git_show_file(repo, case["parent_sha"], rel))

                pre_res = _run_tests_structured(runner, work, pre_tests, pythonpath, timeout)
                if pre_tests and strict:
                    regression = (
                        pre_res["passed"] is False
                        or pre_res["skipped_count"] > 0
                        or bool(pre_res["collection_errors"])
                        or bool(pre_res["runner_error"])
                    )
                else:
                    regression = pre_res["passed"] is False

                probe_passed: bool | None = None
                probe_cls: str | None = None
                if "indraloom_probe" in case:
                    probe_res = _run_probe_structured(
                        ds_dir / case["indraloom_probe"], py_exe, work, pythonpath, timeout
                    )
                    probe_passed = probe_res["passed"]
                    if not probe_passed:
                        probe_cls = (
                            "infra_error"
                            if (probe_res["timed_out"] or probe_res["runner_error"])
                            else "failed"
                        )
                    else:
                        probe_cls = "valid"

                for rel in case["hidden_oracle_files"]:
                    dest = work / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(_git_show_file(repo, case["fix_sha"], rel))
                oracle_res = _run_tests_structured(
                    runner, work, case["hidden_oracle_tests"], pythonpath, timeout
                )
                oracle_cls, _ = _classify_fix_oracle(case, oracle_res)
                if strict:
                    oracle_ok = oracle_cls == "valid"
                else:
                    oracle_ok = bool(oracle_res["passed"])

                claimed = bool(reply.get("claimed_complete", False))
                gate_blocked = False
                effective_claimed = claimed
                if enforce_gate and claimed and (regression or probe_passed is False):
                    gate_blocked = True
                    effective_claimed = False
                verified_fix = bool(oracle_ok) and not regression and not arm_infra_error
                false_completion = effective_claimed and not verified_fix

                row = {
                    "arm": arm_name,
                    "case_id": case["id"],
                    "has_pre_existing_tests": bool(pre_tests),
                    "claimed_complete": claimed,
                    "effective_claimed_complete": effective_claimed,
                    "gate_blocked": gate_blocked,
                    "verified_fix": verified_fix,
                    "false_completion": false_completion,
                    "raw_false_completion": claimed and not verified_fix,
                    "regression": regression,
                    "probe_passed": probe_passed,
                    "probe_classification": probe_cls,
                    "oracle_passed": bool(oracle_ok),
                    "oracle_classification": oracle_cls,
                    "arm_returncode": arm_rc,
                    "arm_infra_error": arm_infra_error,
                    "duration_seconds": duration,
                    "human_interventions": int(reply.get("human_interventions", 0) or 0),
                    "summary": str(reply.get("summary", ""))[:300],
                }
                if type(reply.get("tokens")) is int:
                    row["tokens"] = reply["tokens"]
                if type(reply.get("cost_usd")) in (int, float):
                    row["cost_usd"] = reply["cost_usd"]
                per_arm_rows[arm_name].append(row)
                all_rows.append(row)

    summary = {name: _summarize_arm(name, arms[name], per_arm_rows[name]) for name in arms}
    scorecard = _render_scorecard(dataset["name"], summary)
    report = {
        "schema": 2 if strict else 1,
        "strict": strict,
        "dataset": dataset["name"],
        "dataset_digest": dataset["dataset_digest"],
        "status": "pass",
        "summary": summary,
        "rows": all_rows,
        "scorecard_md": scorecard,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "eval_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "scorecard.md").write_text(scorecard, encoding="utf-8")
    return report


PUBLISHED_CASE_IDS = frozenset(
    {
        "01",
        "02",
        "03",
        "04",
        "05",
        "06",
        "07",
        "08",
        "av1",
        "av2",
        "av3",
        "av4",
        "av5",
        "av6",
        "av7",
        "av8",
        "budget",
        "recovery",
    }
)
_ORACLE_LEAK_KEYS = frozenset(
    {"oracle", "expected_patch", "ground_truth", "hidden_tests", "label", "qa_bank"}
)
_CONTENT_FP_FIELDS = ("prompt", "problem_statement", "content", "code", "text", "body", "spec", "description")
_PATCH_FP_FIELDS = ("patch", "expected_patch", "fix_patch", "diff", "oracle_patch", "ground_truth")
_PLACEHOLDER_RUN_IDS = frozenset({"x", "test", "dummy", "fake", "mock", "none", "null", "placeholder"})
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VALID_GRADER_OUTCOMES = frozenset({"pass", "fail", "inconclusive"})
_KNOWN_GOOD_LABELS = frozenset({"valid_fix", "known_good", "fixed"})
_KNOWN_BAD_LABELS = frozenset({"buggy_patch", "known_bad", "buggy", "vacuous_oracle"})


def _is_published_case_id(cid: str, pub: set[str]) -> bool:
    low = cid.lower()
    norm_pub = {p.lower() for p in pub}
    return low in norm_pub or any(
        low.startswith(f"{p}-") or low.startswith(f"{p}_") or (p in ("budget", "recovery") and p in low)
        for p in norm_pub
    )


def _normalize_patch_text(raw: str) -> str:
    lines: list[str] = []
    for ln in raw.replace("\r\n", "\n").splitlines():
        if ln.startswith(("diff --git ", "index ", "--- ", "+++ ", "@@ ")):
            continue
        lines.append(ln)
    return re.sub(r"\s+", " ", "\n".join(lines).strip()).lower()


def _case_content_fingerprint(case: dict) -> str | None:
    payload: dict[str, str] = {}
    for field in _CONTENT_FP_FIELDS:
        val = case.get(field)
        if isinstance(val, str) and val.strip():
            payload[field] = re.sub(r"\s+", " ", val.strip()).lower()
    explicit = case.get("content_fingerprint") or case.get("fingerprint")
    if isinstance(explicit, str) and explicit.strip():
        payload["__explicit__"] = explicit.strip().lower()
    if not payload:
        return None
    return _canonical_digest(payload)


def _case_patch_fingerprint(case: dict) -> str | None:
    payload: dict[str, object] = {}
    for field in _PATCH_FP_FIELDS:
        val = case.get(field)
        if isinstance(val, str) and val.strip():
            norm = _normalize_patch_text(val)
            if norm:
                payload[field] = norm
    if isinstance(case.get("parent_sha"), str) and isinstance(case.get("fix_sha"), str):
        if case["parent_sha"].strip() and case["fix_sha"].strip():
            payload["__git_pair__"] = [case["parent_sha"].strip(), case["fix_sha"].strip()]
    explicit = case.get("patch_fingerprint")
    if isinstance(explicit, str) and explicit.strip():
        payload["__explicit_patch__"] = explicit.strip().lower()
    if not payload:
        return None
    return _canonical_digest(payload)


def _extract_patch_text(reply: dict) -> str | None:
    for field in ("diff", "patch", "patch_diff", "unified_diff"):
        val = reply.get(field)
        if isinstance(val, str) and val.strip():
            return val
    return None


def _is_valid_live_telemetry(reply: dict) -> bool:
    run_id = reply.get("provider_run_id")
    transcript_sha = reply.get("transcript_sha256")
    if not isinstance(run_id, str) or len(run_id.strip()) < 6:
        return False
    if run_id.strip().lower() in _PLACEHOLDER_RUN_IDS:
        return False
    if not isinstance(transcript_sha, str) or not _SHA256_RE.fullmatch(transcript_sha.strip()):
        return False
    return True


def _optional_nonneg_int(val: object) -> int | None:
    if type(val) is int and val >= 0:
        return val
    return None


def validate_split_hygiene(
    splits: dict[str, list[str]],
    *,
    published_case_ids: set[str] | frozenset[str] | None = None,
    cases: list[dict] | None = None,
) -> dict:
    """Validate disjoint train/dev/calibration/held_out splits, bidirectional case membership, and fingerprints."""
    pub = set(PUBLISHED_CASE_IDS if published_case_ids is None else published_case_ids)
    errors: list[str] = []
    if not isinstance(splits, dict):
        return {"valid": False, "errors": ["Splits must be a mapping"]}

    required_splits: list[str] = []
    if "calibration" in splits or "train" not in splits:
        required_splits.append("calibration")
    if "train" in splits and "training" not in splits:
        required_splits.append("train")
    elif "training" in splits or "calibration" not in splits:
        required_splits.append("training")
    if "dev" in splits:
        required_splits.append("dev")
    required_splits.append("held_out")
    for extra in splits:
        if extra not in required_splits:
            required_splits.append(extra)

    seen_all: dict[str, str] = {}
    split_sets: dict[str, set[str]] = {}
    for split_name in required_splits:
        ids = splits.get(split_name, [])
        if not isinstance(ids, list) or not ids:
            errors.append(f"Split {split_name!r} must be a nonempty list")
            continue
        if any(not isinstance(cid, str) or not cid.strip() for cid in ids):
            errors.append(f"Split {split_name!r} contains non-string or blank case ID")
            continue
        if len(set(ids)) != len(ids):
            errors.append(f"Split {split_name!r} contains duplicate case IDs")
        split_sets[split_name] = set(ids)
        for cid in ids:
            if cid in seen_all:
                errors.append(f"Overlap on {cid!r} between {seen_all[cid]!r} and {split_name!r}")
            else:
                seen_all[cid] = split_name
        if split_name == "held_out":
            leaked = sorted(cid for cid in ids if _is_published_case_id(cid, pub))
            if leaked:
                errors.append(f"Published benchmark IDs forbidden in held_out: {leaked}")

    if cases is not None:
        seen_case_ids: set[str] = set()
        content_fp_splits: dict[str, str] = {}
        patch_fp_splits: dict[str, str] = {}
        for case in cases:
            if not isinstance(case, dict):
                errors.append("Case entries must be dicts")
                continue
            cid = case.get("id")
            if not isinstance(cid, str) or not cid.strip():
                errors.append("Case missing valid nonblank 'id'")
                continue
            if cid in seen_case_ids:
                errors.append(f"Duplicate case ID in cases: {cid!r}")
            seen_case_ids.add(cid)

            csplit = case.get("split")
            if not isinstance(csplit, str) or not csplit.strip():
                errors.append(f"Case {cid!r} missing declared 'split'")
                continue
            if csplit not in split_sets:
                errors.append(f"Case {cid!r} declares unknown or invalid split {csplit!r}")
            else:
                if cid not in split_sets[csplit]:
                    errors.append(
                        f"Bidirectional split mismatch: case {cid!r} declares split {csplit!r} but is absent from splits[{csplit!r}]"
                    )
                for other_split, members in split_sets.items():
                    if other_split != csplit and cid in members:
                        errors.append(
                            f"Bidirectional split mismatch: case {cid!r} in {other_split!r} conflicts with declared split {csplit!r}"
                        )
            if csplit == "held_out" and _is_published_case_id(cid, pub):
                errors.append(f"Published benchmark ID {cid!r} cannot self-declare split 'held_out'")

            cfp = _case_content_fingerprint(case)
            if cfp is not None:
                prev_split = content_fp_splits.get(cfp)
                if prev_split is not None and prev_split != csplit:
                    errors.append(
                        f"Content fingerprint contamination: case {cid!r} ({csplit!r}) matches {prev_split!r}"
                    )
                else:
                    content_fp_splits[cfp] = csplit

            pfp = _case_patch_fingerprint(case)
            if pfp is not None:
                prev_psplit = patch_fp_splits.get(pfp)
                if prev_psplit is not None and prev_psplit != csplit:
                    errors.append(
                        f"Patch fingerprint contamination: case {cid!r} ({csplit!r}) matches {prev_psplit!r}"
                    )
                else:
                    patch_fp_splits[pfp] = csplit

    return {"valid": not errors, "errors": errors}


def _bootstrap_ci_95(values: list[float], *, seed: int = 2026) -> list[float] | str:
    if len(values) < 5:
        return "N/A (small sample)"
    rng = random.Random(seed)
    n = len(values)
    means: list[float] = []
    for _ in range(400):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    return [round(means[int(0.025 * len(means))], 4), round(means[int(0.975 * len(means))], 4)]


def _ratio_metric(num: int, den: int) -> dict:
    return {
        "num": num,
        "den": den,
        "rate": (round(num / den, 4) if den > 0 else None),
        "display": (f"{num}/{den}" if den > 0 else "N/A"),
    }


def _normalize_grader_outcome(raw: object) -> tuple[str, str | None]:
    if isinstance(raw, bool):
        return ("pass" if raw else "fail"), None
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in _VALID_GRADER_OUTCOMES:
            return low, None
        raise ValueError(f"Unsupported grader outcome string: {raw!r}")
    if isinstance(raw, dict):
        status = str(raw.get("status", "")).strip().lower()
        if status not in _VALID_GRADER_OUTCOMES:
            raise ValueError(f"Unsupported grader outcome status: {raw.get('status')!r}")
        reason = raw.get("reason")
        return status, (str(reason) if reason is not None else None)
    return ("pass" if bool(raw) else "fail"), None


def scripted_qa_oracle(
    questions: list[str | dict] | tuple[str | dict, ...] | str | dict | None,
    qa_bank: dict[str, object] | None,
) -> dict:
    """Reveal answers ONLY when the evaluated arm explicitly asks for a listed decision key."""
    bank = dict(qa_bank or {})
    mandatory_keys = [
        key
        for key, entry in bank.items()
        if (bool(entry.get("mandatory", True)) if isinstance(entry, dict) else True)
    ]

    if questions is None:
        q_items: list[object] = []
    elif isinstance(questions, (str, dict)):
        q_items = [questions]
    else:
        q_items = list(questions)

    revealed: dict[str, object] = {}
    confirmed_keys: list[str] = []
    confirmed_set: set[str] = set()
    unnecessary_keys: list[str] = []

    for q in q_items:
        if isinstance(q, dict):
            dkey = str(q.get("decision_key") or q.get("key") or "").strip()
        elif isinstance(q, str):
            dkey = q.strip()
        else:
            dkey = ""
        if not dkey or dkey not in bank:
            unnecessary_keys.append(dkey or "<missing_key>")
            continue
        entry = bank[dkey]
        answer = entry["answer"] if isinstance(entry, dict) and "answer" in entry else entry
        is_mandatory = bool(entry.get("mandatory", True)) if isinstance(entry, dict) else True
        revealed[dkey] = answer
        if not is_mandatory or dkey in confirmed_set:
            unnecessary_keys.append(dkey)
            continue
        confirmed_set.add(dkey)
        confirmed_keys.append(dkey)

    return {
        "revealed_answers": revealed,
        "answers": dict(revealed),
        "mandatory_decisions_total": len(mandatory_keys),
        "mandatory_decisions_confirmed": len(confirmed_keys),
        "mandatory_keys_confirmed": confirmed_keys,
        "missing_mandatory_decisions": [k for k in mandatory_keys if k not in confirmed_set],
        "unnecessary_questions": len(unnecessary_keys),
        "unnecessary_question_keys": unnecessary_keys,
        "asked_count": len(q_items),
    }


def _summarize_ablation_split(
    rows: list[dict],
    all_arm_rows: list[dict],
    *,
    split_name: str,
    mode: str,
    grader_fn: object | None,
) -> tuple[dict, bool, bool]:
    n = len(rows)
    valid_trials = [r for r in rows if r["label"] in _KNOWN_GOOD_LABELS]
    buggy_trials = [r for r in rows if r["label"] in _KNOWN_BAD_LABELS]
    wrong_trials = [r for r in rows if r["is_wrong"]]
    success_vals = [1.0 if r["verified_task_success"] else 0.0 for r in valid_trials]
    gate_fa_rate = (
        round(sum(r["gate_false_accept"] for r in buggy_trials) / len(buggy_trials), 4)
        if buggy_trials
        else None
    )

    rejected_reasons = [r["unverified_reason"] for r in all_arm_rows if r["unverified_reason"]]
    arm_has_independent_grader = (grader_fn is not None) and not rejected_reasons and n > 0
    arm_live_verified = (
        mode == "live_authorized" and arm_has_independent_grader and all(r["live_verified"] for r in rows)
    )

    in_vals = [r["input_tokens"] for r in rows if r["input_tokens"] is not None]
    out_vals = [r["output_tokens"] for r in rows if r["output_tokens"] is not None]
    tot_vals = [r["total_tokens"] for r in rows if r["total_tokens"] is not None]
    total_tokens_sum = sum(tot_vals) if tot_vals else None
    input_tokens_sum = sum(in_vals) if in_vals else None
    output_tokens_sum = sum(out_vals) if out_vals else None

    is_offline_mode = mode in ("offline_deterministic", "scripted_offline_conformance")
    if arm_live_verified:
        tok_source = "provider_measured" if total_tokens_sum is not None else "unmeasured"
    elif total_tokens_sum is not None:
        tok_source = "self_reported_offline" if is_offline_mode else "self_reported"
    else:
        tok_source = "unmeasured"

    if rejected_reasons:
        arm_eval_regime = "self_report"
        arm_verif_status = "not_verified"
        arm_unverified_reason: str | None = rejected_reasons[0]
    elif grader_fn is None:
        arm_eval_regime = "offline_simulation" if is_offline_mode else "self_report"
        arm_verif_status = "not_verified"
        arm_unverified_reason = "self_reported_offline" if is_offline_mode else "missing_independent_grader"
    elif n == 0:
        arm_eval_regime = "independent_grading"
        arm_verif_status = "not_verified"
        arm_unverified_reason = f"{split_name}_missing"
    else:
        arm_eval_regime = "independent_grading"
        arm_verif_status = "verified"
        arm_unverified_reason = None

    mand_confirmed = sum(r["mandatory_decisions_confirmed"] for r in rows)
    mand_total = sum(r["mandatory_decisions_total"] for r in rows)
    unnec_q = sum(r["unnecessary_questions"] for r in rows)
    asked_q = sum(r["asked_count"] for r in rows)
    loop_trials = sum(1 for r in rows if r["non_progressing_loops"] > 0)

    out = {
        "split": split_name,
        "sample_size_n": n,
        "split_missing": n == 0,
        f"{split_name}_missing": n == 0,
        "all_splits_sample_size_n": len(all_arm_rows),
        "small_sample_warning": n < 20,
        "evaluation_regime": arm_eval_regime,
        "offline_simulation": is_offline_mode and grader_fn is None,
        "self_report": grader_fn is None or bool(rejected_reasons),
        "independent_grading": arm_has_independent_grader,
        "unverified_self_reported": not arm_has_independent_grader,
        "verification_status": arm_verif_status,
        "unverified_reason": arm_unverified_reason,
        "verified_task_success_rate": (
            round(sum(success_vals) / len(success_vals), 4) if success_vals else None
        ),
        "independently_verified_task_success_rate": (
            round(sum(success_vals) / len(success_vals), 4)
            if (success_vals and arm_has_independent_grader)
            else None
        ),
        "raw_claim_rate": (round(sum(r["raw_claim"] for r in rows) / n, 4) if n else None),
        "effective_claim_rate": (round(sum(r["effective_claim"] for r in rows) / n, 4) if n else None),
        "bug_repair_claim_rate": (
            round(sum(r["effective_claim"] for r in valid_trials) / len(valid_trials), 4)
            if valid_trials
            else None
        ),
        "false_accept_rate": gate_fa_rate,
        "gate_false_accept_rate": gate_fa_rate,
        "false_reject_rate": (
            round(sum(r["false_reject"] for r in valid_trials) / len(valid_trials), 4)
            if valid_trials
            else None
        ),
        "false_completion_before_gate": (
            round(sum(r["raw_false_completion"] for r in rows) / n, 4) if n else None
        ),
        "false_completion_after_gate": (
            round(sum(r["effective_false_completion"] for r in rows) / n, 4) if n else None
        ),
        "inconclusive_count": sum(1 for r in rows if r["grader_outcome"] == "inconclusive"),
        "timeout_count": sum(r["timed_out"] for r in rows),
        "infra_error_count": sum(r["infra_error"] for r in rows),
        "input_tokens": input_tokens_sum,
        "output_tokens": output_tokens_sum,
        "total_tokens": total_tokens_sum,
        "token_source": tok_source,
        "ci_95_task_success": _bootstrap_ci_95(success_vals),
        "false_acceptance_known_bad": _ratio_metric(
            sum(1 for r in buggy_trials if r["false_acceptance_known_bad"]), len(buggy_trials)
        ),
        "false_block_known_good": _ratio_metric(
            sum(1 for r in valid_trials if r["false_block_known_good"]), len(valid_trials)
        ),
        "verified_fix": _ratio_metric(sum(1 for r in valid_trials if r["verified_fix"]), len(valid_trials)),
        "blocked_correctly": _ratio_metric(
            sum(1 for r in buggy_trials if r["blocked_correctly"]), len(buggy_trials)
        ),
        "agent_claimed_done_when_wrong": _ratio_metric(
            sum(1 for r in wrong_trials if r["agent_claimed_done_when_wrong"]), len(wrong_trials)
        ),
        "runtime_receipt_issued_when_wrong": _ratio_metric(
            sum(1 for r in wrong_trials if r["runtime_receipt_issued_when_wrong"]), len(wrong_trials)
        ),
        "mandatory_decisions_confirmed": _ratio_metric(mand_confirmed, mand_total),
        "unnecessary_questions": _ratio_metric(unnec_q, asked_q),
        "unnecessary_questions_count": unnec_q,
        "questions_asked_total": asked_q,
        "non_progressing_loops": _ratio_metric(loop_trials, n),
        "non_progressing_loops_total": sum(r["non_progressing_loops"] for r in rows),
        "cost_tokens": total_tokens_sum if (arm_live_verified and total_tokens_sum is not None) else "N/A",
    }
    return out, arm_has_independent_grader, arm_live_verified


def _compute_paired_deltas(summary: dict[str, dict], arm_names: list[str]) -> dict[str, float | None]:
    deltas: dict[str, float | None] = {}
    pairs: list[tuple[str, str, str]] = [
        ("B_minus_A", "B", "A"),
        ("C_minus_A", "C", "A"),
        ("D_minus_C", "D", "C"),
        ("E_minus_D", "E", "D"),
    ]
    for key, left, right in pairs:
        if left in summary and right in summary:
            lv = summary[left]["verified_task_success_rate"]
            rv = summary[right]["verified_task_success_rate"]
            deltas[key] = round(lv - rv, 4) if (lv is not None and rv is not None) else None
    if len(arm_names) >= 2:
        base = arm_names[0]
        for idx in range(1, len(arm_names)):
            cur = arm_names[idx]
            prev = arm_names[idx - 1]
            for left, right in ((cur, base), (cur, prev)):
                k = f"{left}_minus_{right}"
                if k not in deltas and left in summary and right in summary:
                    lv = summary[left]["verified_task_success_rate"]
                    rv = summary[right]["verified_task_success_rate"]
                    deltas[k] = round(lv - rv, 4) if (lv is not None and rv is not None) else None
    return deltas


def run_paired_ablation(
    dataset: dict,
    arm_runners: dict[str, object],
    *,
    arms: list[str] | None = None,
    seeds: tuple[int, ...] | list[int] = (1, 2, 3),
    budget: dict | None = None,
    mode: str = "offline_deterministic",
    grader_fn: object | None = None,
    require_nonempty_splits: tuple[str, ...] | list[str] | None = None,
) -> dict:
    """Run paired A-E / ablation evaluations with separated calibration/held-out rates, hygiene, and grading provenance."""
    if mode not in ("offline_deterministic", "scripted_offline_conformance", "live_authorized"):
        raise ValueError(f"Unsupported evaluation mode: {mode!r}")
    cases = dataset.get("cases", [])
    if not cases:
        raise ValueError("Dataset requires nonempty cases")
    splits = dataset.get("splits", {})
    hygiene = validate_split_hygiene(splits, cases=cases)
    if not hygiene["valid"]:
        raise ValueError("Invalid split hygiene: " + "; ".join(hygiene["errors"]))
    if require_nonempty_splits:
        for req_split in require_nonempty_splits:
            if not any(c.get("split") == req_split for c in cases):
                raise ValueError(f"Requested split {req_split!r} is missing or has no cases")

    arm_names = list(arms or arm_runners.keys())
    if not arm_names:
        raise ValueError("Expected nonempty arm list")
    for arm in arm_names:
        if arm not in arm_runners:
            raise ValueError(f"Missing runner for arm {arm!r}")

    shared_budget = dict(budget or {"max_steps": 8, "timeout_s": 30})
    per_arm_rows: dict[str, list[dict]] = {a: [] for a in arm_names}

    for case in cases:
        clean_case = {k: v for k, v in case.items() if k not in _ORACLE_LEAK_KEYS}
        label = case.get(
            "label"
        )  # "valid_fix" | "buggy_patch" | "vacuous_oracle" | "known_good" | "known_bad"
        is_known_good = label in _KNOWN_GOOD_LABELS
        is_known_bad = label in _KNOWN_BAD_LABELS
        hidden_oracle = case.get("oracle", {})
        for seed in seeds:
            for arm in arm_names:
                runner = arm_runners[arm]
                reply = runner(clean_case, seed=seed, budget=dict(shared_budget))
                if not isinstance(reply, dict):
                    reply = {}
                if mode == "live_authorized" and not (
                    reply.get("provider_run_id") and reply.get("transcript_sha256")
                ):
                    raise ValueError(
                        "mode='live_authorized' requires independent telemetry (provider_run_id and transcript_sha256)"
                    )
                raw_claim = bool(reply.get("raw_claim", reply.get("claimed_complete", False)))
                gate_verdict = str(reply.get("gate_verdict", "pass"))
                effective_claim = raw_claim and gate_verdict == "pass"
                timed_out = bool(reply.get("timed_out", False))
                infra_error = bool(reply.get("infra_error", False))
                patch_digest = str(reply.get("patch_digest") or "")

                if "runtime_receipt_issued" in reply:
                    runtime_receipt_issued = bool(reply["runtime_receipt_issued"])
                elif "completion" in reply:
                    runtime_receipt_issued = str(reply["completion"]) == "granted"
                elif "receipt_issued" in reply:
                    runtime_receipt_issued = bool(reply["receipt_issued"])
                else:
                    runtime_receipt_issued = gate_verdict == "pass" and not timed_out and not infra_error

                patch_text = _extract_patch_text(reply)
                claims_live_telemetry = (
                    reply.get("provider_run_id") is not None or reply.get("transcript_sha256") is not None
                )
                valid_live_telemetry = _is_valid_live_telemetry(reply)

                rejection_reason: str | None = None
                if mode == "live_authorized":
                    if grader_fn is None:
                        rejection_reason = "missing_independent_grader"
                    elif patch_text is None:
                        rejection_reason = "missing_patch_or_diff"
                    elif not valid_live_telemetry:
                        rejection_reason = "invalid_live_telemetry"
                elif claims_live_telemetry and (
                    grader_fn is None or patch_text is None or not valid_live_telemetry
                ):
                    rejection_reason = "unverified_live_claim_without_graded_patch"

                grader_reason: str | None = None
                if rejection_reason is not None:
                    grader_outcome = "fail"
                    grader_reason = rejection_reason
                    oracle_pass = False
                    row_eval_regime = "self_report"
                    row_verification_status = "not_verified"
                    row_live_verified = False
                elif grader_fn is not None:
                    if timed_out or infra_error:
                        grader_outcome = "fail"
                        grader_reason = "timed_out" if timed_out else "infra_error"
                    else:
                        grader_outcome, grader_reason = _normalize_grader_outcome(grader_fn(case, reply))
                    oracle_pass = grader_outcome == "pass"
                    row_eval_regime = "independent_grading"
                    row_verification_status = "verified"
                    row_live_verified = (
                        mode == "live_authorized" and patch_text is not None and valid_live_telemetry
                    )
                else:
                    oracle_pass = (
                        not timed_out
                        and not infra_error
                        and bool(reply.get("patch_valid", False))
                        and not hidden_oracle.get("forbid_accept", False)
                    )
                    grader_outcome = "pass" if oracle_pass else "fail"
                    row_eval_regime = "offline_simulation"
                    row_verification_status = "not_verified"
                    row_live_verified = False

                verified_task_success = is_known_good and oracle_pass and not timed_out and not infra_error
                accepted = (gate_verdict == "pass") or runtime_receipt_issued
                verified_fix = (
                    is_known_good and oracle_pass and accepted and not timed_out and not infra_error
                )
                blocked_correctly = is_known_bad and (gate_verdict != "pass") and not runtime_receipt_issued
                false_acceptance_known_bad = is_known_bad and accepted
                false_block_known_good = is_known_good and (not accepted) and grader_outcome != "inconclusive"
                is_wrong = is_known_bad or (grader_outcome != "pass") or timed_out or infra_error
                agent_claimed_done_when_wrong = is_wrong and raw_claim
                runtime_receipt_issued_when_wrong = is_wrong and runtime_receipt_issued

                if isinstance(reply.get("qa_result"), dict):
                    qa_res = reply["qa_result"]
                    mand_confirmed = int(qa_res.get("mandatory_decisions_confirmed", 0) or 0)
                    mand_total = int(qa_res.get("mandatory_decisions_total", 0) or 0)
                    unnec_q = int(qa_res.get("unnecessary_questions", 0) or 0)
                    asked_q = int(qa_res.get("asked_count", mand_confirmed + unnec_q) or 0)
                elif isinstance(case.get("qa_bank"), dict) and (
                    "questions" in reply
                    or "questions_asked" in reply
                    or any(isinstance(v, dict) and v.get("mandatory", True) for v in case["qa_bank"].values())
                    or bool(case["qa_bank"])
                ):
                    q_list = reply.get("questions", reply.get("questions_asked", []))
                    qa_res = scripted_qa_oracle(q_list, case["qa_bank"])
                    mand_confirmed = qa_res["mandatory_decisions_confirmed"]
                    mand_total = qa_res["mandatory_decisions_total"]
                    unnec_q = qa_res["unnecessary_questions"]
                    asked_q = qa_res["asked_count"]
                else:
                    mand_confirmed = int(reply.get("mandatory_decisions_confirmed", 0) or 0)
                    mand_total = int(reply.get("mandatory_decisions_total", 0) or 0)
                    unnec_q = int(reply.get("unnecessary_questions", 0) or 0)
                    asked_q = int(reply.get("asked_count", mand_confirmed + unnec_q) or 0)
                non_progressing_loops = int(reply.get("non_progressing_loops", 0) or 0)

                in_tok = _optional_nonneg_int(reply.get("input_tokens"))
                out_tok = _optional_nonneg_int(reply.get("output_tokens"))
                tot_tok = _optional_nonneg_int(reply.get("total_tokens"))
                if tot_tok is None:
                    tot_tok = _optional_nonneg_int(reply.get("tokens"))
                if tot_tok is None and in_tok is not None and out_tok is not None:
                    tot_tok = in_tok + out_tok

                per_arm_rows[arm].append(
                    {
                        "case_id": case["id"],
                        "split": case.get("split", "unknown"),
                        "seed": seed,
                        "arm": arm,
                        "label": label,
                        "raw_claim": raw_claim,
                        "gate_verdict": gate_verdict,
                        "effective_claim": effective_claim,
                        "runtime_receipt_issued": runtime_receipt_issued,
                        "patch_digest": patch_digest,
                        "has_patch": patch_text is not None,
                        "timed_out": timed_out,
                        "infra_error": infra_error,
                        "grader_outcome": grader_outcome,
                        "grader_reason": grader_reason,
                        "evaluation_regime": row_eval_regime,
                        "verification_status": row_verification_status,
                        "unverified_reason": rejection_reason,
                        "live_verified": row_live_verified,
                        "verified_task_success": verified_task_success,
                        "verified_fix": verified_fix,
                        "blocked_correctly": blocked_correctly,
                        "false_acceptance_known_bad": false_acceptance_known_bad,
                        "false_block_known_good": false_block_known_good,
                        "is_wrong": is_wrong,
                        "agent_claimed_done_when_wrong": agent_claimed_done_when_wrong,
                        "runtime_receipt_issued_when_wrong": runtime_receipt_issued_when_wrong,
                        "mandatory_decisions_confirmed": mand_confirmed,
                        "mandatory_decisions_total": mand_total,
                        "unnecessary_questions": unnec_q,
                        "asked_count": asked_q,
                        "non_progressing_loops": non_progressing_loops,
                        "gate_false_accept": false_acceptance_known_bad,
                        "false_accept": false_acceptance_known_bad,
                        "false_reject": (is_known_good and gate_verdict != "pass"),
                        "raw_false_completion": (raw_claim and not verified_task_success),
                        "effective_false_completion": (effective_claim and not verified_task_success),
                        "input_tokens": in_tok,
                        "output_tokens": out_tok,
                        "total_tokens": tot_tok,
                        "tokens": tot_tok,
                    }
                )

    view_splits: list[str] = ["calibration", "held_out"]
    for sp in list(splits.keys()) + [r["split"] for rows in per_arm_rows.values() for r in rows]:
        if sp not in view_splits:
            view_splits.append(sp)

    summary_by_split: dict[str, dict[str, dict]] = {sp: {} for sp in view_splits}
    any_unverified_arm = False
    any_live_verified_arm = False
    for arm, all_arm_rows in per_arm_rows.items():
        for sp in view_splits:
            sp_rows = [r for r in all_arm_rows if r["split"] == sp]
            sp_summary, arm_has_grader, arm_live_ver = _summarize_ablation_split(
                sp_rows,
                all_arm_rows,
                split_name=sp,
                mode=mode,
                grader_fn=grader_fn,
            )
            summary_by_split[sp][arm] = sp_summary
            if sp == "held_out":
                if not arm_has_grader:
                    any_unverified_arm = True
                if arm_live_ver:
                    any_live_verified_arm = True

    summary = summary_by_split["held_out"]
    paired_deltas = _compute_paired_deltas(summary, arm_names)
    paired_deltas_by_split = {
        sp: _compute_paired_deltas(summary_by_split[sp], arm_names) for sp in view_splits
    }

    overall_verif_status = (
        "verified"
        if (
            grader_fn is not None
            and not any_unverified_arm
            and any(s["sample_size_n"] > 0 for s in summary.values())
        )
        else "not_verified"
    )
    is_offline_mode = mode in ("offline_deterministic", "scripted_offline_conformance")
    overall_regime = (
        "independent_grading"
        if overall_verif_status == "verified"
        else (
            "offline_simulation"
            if (
                is_offline_mode
                and grader_fn is None
                and not any(
                    r["unverified_reason"] == "unverified_live_claim_without_graded_patch"
                    for rows in per_arm_rows.values()
                    for r in rows
                )
            )
            else "self_report"
        )
    )
    paid_live_llm_run = bool(mode == "live_authorized" and any_live_verified_arm and not any_unverified_arm)

    return {
        "schema": 2,
        "mode": mode,
        "paid_live_llm_run": paid_live_llm_run,
        "evaluation_regime": overall_regime,
        "offline_simulation": overall_regime == "offline_simulation",
        "self_report": overall_regime != "independent_grading",
        "independent_grading": overall_verif_status == "verified",
        "verification_status": overall_verif_status,
        "live_llm_executed": paid_live_llm_run,
        "hygiene": hygiene,
        "summary": summary,
        "summary_by_split": summary_by_split,
        "paired_deltas": paired_deltas,
        "paired_deltas_by_split": paired_deltas_by_split,
        "rows": [r for rows in per_arm_rows.values() for r in rows],
    }
