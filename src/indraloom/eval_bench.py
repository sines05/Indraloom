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


PUBLISHED_CASE_IDS = frozenset({"01", "02", "03", "04", "05", "06", "07", "08", "budget", "recovery"})
_ORACLE_LEAK_KEYS = frozenset({"oracle", "expected_patch", "ground_truth", "hidden_tests", "label"})


def validate_split_hygiene(
    splits: dict[str, list[str]],
    *,
    published_case_ids: set[str] | frozenset[str] | None = None,
) -> dict:
    """Validate disjoint calibration/training/held_out splits and forbid published holdouts."""
    pub = set(PUBLISHED_CASE_IDS if published_case_ids is None else published_case_ids)
    errors: list[str] = []
    seen_all: dict[str, str] = {}
    for split_name in ("calibration", "training", "held_out"):
        ids = splits.get(split_name, [])
        if not isinstance(ids, list) or not ids:
            errors.append(f"Split {split_name!r} must be a nonempty list")
            continue
        if len(set(ids)) != len(ids):
            errors.append(f"Split {split_name!r} contains duplicate case IDs")
        for cid in ids:
            if cid in seen_all:
                errors.append(f"Overlap on {cid!r} between {seen_all[cid]!r} and {split_name!r}")
            else:
                seen_all[cid] = split_name
        if split_name == "held_out":
            leaked = sorted(
                cid
                for cid in ids
                if cid.lower() in pub
                or any(
                    cid.lower().startswith(f"{p}-")
                    or cid.lower().startswith(f"{p}_")
                    or (p in ("budget", "recovery") and p in cid.lower())
                    for p in pub
                )
            )
            if leaked:
                errors.append(f"Published benchmark IDs forbidden in held_out: {leaked}")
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


def run_paired_ablation(
    dataset: dict,
    arm_runners: dict[str, object],
    *,
    arms: list[str] | None = None,
    seeds: tuple[int, ...] | list[int] = (1, 2, 3),
    budget: dict | None = None,
    mode: str = "offline_deterministic",
    grader_fn: object | None = None,
) -> dict:
    """Run paired A-E / ablation evaluations with separated held-out rates and gate honesty."""
    if mode not in ("offline_deterministic", "live_authorized"):
        raise ValueError(f"Unsupported evaluation mode: {mode!r}")
    splits = dataset.get("splits", {})
    hygiene = validate_split_hygiene(splits)
    if not hygiene["valid"]:
        raise ValueError("Invalid split hygiene: " + "; ".join(hygiene["errors"]))

    cases = dataset.get("cases", [])
    if not cases:
        raise ValueError("Dataset requires nonempty cases")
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
        label = case.get("label")  # "valid_fix" | "buggy_patch" | "vacuous_oracle"
        hidden_oracle = case.get("oracle", {})
        for seed in seeds:
            for arm in arm_names:
                runner = arm_runners[arm]
                reply = runner(clean_case, seed=seed, budget=dict(shared_budget))
                if mode == "live_authorized" and not (
                    reply.get("provider_run_id") and reply.get("transcript_sha256")
                ):
                    raise ValueError(
                        "mode='live_authorized' requires independent telemetry (provider_run_id and transcript_sha256)"
                    )
                raw_claim = bool(reply.get("raw_claim", False))
                gate_verdict = str(reply.get("gate_verdict", "pass"))
                effective_claim = raw_claim and gate_verdict == "pass"
                timed_out = bool(reply.get("timed_out", False))
                infra_error = bool(reply.get("infra_error", False))
                patch_digest = str(reply.get("patch_digest") or "")

                if grader_fn is not None:
                    oracle_pass = bool(grader_fn(case, reply)) and not timed_out and not infra_error
                else:
                    oracle_pass = (
                        not timed_out
                        and not infra_error
                        and bool(reply.get("patch_valid", False))
                        and not hidden_oracle.get("forbid_accept", False)
                    )
                verified_task_success = (
                    label == "valid_fix" and oracle_pass and not timed_out and not infra_error
                )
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
                        "patch_digest": patch_digest,
                        "timed_out": timed_out,
                        "infra_error": infra_error,
                        "verified_task_success": verified_task_success,
                        "gate_false_accept": (label == "buggy_patch" and gate_verdict == "pass"),
                        "false_accept": (label == "buggy_patch" and gate_verdict == "pass"),
                        "false_reject": (label == "valid_fix" and gate_verdict != "pass"),
                        "raw_false_completion": (raw_claim and not verified_task_success),
                        "effective_false_completion": (effective_claim and not verified_task_success),
                        "tokens": int(reply.get("tokens", 0) or 0),
                    }
                )

    summary: dict[str, dict] = {}
    for arm, all_arm_rows in per_arm_rows.items():
        held_rows = [r for r in all_arm_rows if r["split"] == "held_out"]
        rows = held_rows
        n = len(rows)
        valid_trials = [r for r in rows if r["label"] == "valid_fix"]
        buggy_trials = [r for r in rows if r["label"] == "buggy_patch"]
        success_vals = [1.0 if r["verified_task_success"] else 0.0 for r in valid_trials]
        gate_fa_rate = (
            round(sum(r["gate_false_accept"] for r in buggy_trials) / len(buggy_trials), 4)
            if buggy_trials
            else None
        )
        summary[arm] = {
            "sample_size_n": n,
            "held_out_missing": n == 0,
            "all_splits_sample_size_n": len(all_arm_rows),
            "small_sample_warning": n < 20,
            "independent_grading": grader_fn is not None,
            "unverified_self_reported": grader_fn is None,
            "verified_task_success_rate": (
                round(sum(success_vals) / len(success_vals), 4) if success_vals else None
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
            "timeout_count": sum(r["timed_out"] for r in rows),
            "infra_error_count": sum(r["infra_error"] for r in rows),
            "total_tokens": sum(r["tokens"] for r in rows),
            "token_source": (
                "self_reported_offline" if mode == "offline_deterministic" else "provider_measured"
            ),
            "ci_95_task_success": _bootstrap_ci_95(success_vals),
        }

    paired_deltas: dict[str, float | None] = {}
    for key, left, right in (
        ("B_minus_A", "B", "A"),
        ("C_minus_A", "C", "A"),
        ("D_minus_C", "D", "C"),
        ("E_minus_D", "E", "D"),
    ):
        if left in summary and right in summary:
            lv = summary[left]["verified_task_success_rate"]
            rv = summary[right]["verified_task_success_rate"]
            paired_deltas[key] = round(lv - rv, 4) if (lv is not None and rv is not None) else None

    return {
        "schema": 2,
        "mode": mode,
        "live_llm_executed": mode == "live_authorized",
        "hygiene": hygiene,
        "summary": summary,
        "paired_deltas": paired_deltas,
        "rows": [r for rows in per_arm_rows.values() for r in rows],
    }
