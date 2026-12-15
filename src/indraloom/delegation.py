"""Collect proposals from trusted workers and independently judge each one."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory, mkdtemp

from .config import identifier, strings
from .process import execute


def _snapshot(root, include, dest, out):
    def validate(rel):
        src = root / rel
        name = src.name.lower()
        if (
            src.is_symlink()
            or src.resolve().is_relative_to(out.resolve())
            or name.startswith(".env")
            or name in {".git", ".ssh", ".aws", ".indraloom", ".netrc", ".npmrc", "id_rsa", "id_ed25519"}
            or any(token in name for token in ("secret", "credential", "password"))
            or name.endswith((".pem", ".key", ".p12", ".pfx"))
        ):
            raise ValueError(f"Unsafe delegation input: {rel}")

    def copy(rel):
        validate(rel)
        src = root / rel
        target = dest / rel
        if src.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            for child in src.iterdir():
                copy(rel / child.name)
        elif src.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(src, target)
        else:
            raise ValueError(f"Missing or special input: {rel}")

    for item in include:
        rel = Path(item)
        if rel.anchor or not rel.parts or ".." in rel.parts:
            raise ValueError(f"Expected project-relative input: {item}")
        for parent in reversed(rel.parents):
            if parent.parts:
                validate(parent)
        copy(rel)


def _unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON key")
    return result


def _invoke_in(argv, cwd, evidence, timeout, request):
    run = execute(argv, Path(cwd), evidence, timeout=timeout, stdin=json.dumps(request))
    if run["code"] != 0 or run["error"] or run["timed_out"] or run["truncated"]:
        raise ValueError("Command failed, timed out or truncated; inspect logs")
    value = json.loads(run["stdout"], object_pairs_hook=_unique_object)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def _invoke_snapshot(argv, snapshot, evidence, timeout, request):
    with TemporaryDirectory() as cwd:
        shutil.copytree(snapshot, cwd, dirs_exist_ok=True)
        return _invoke_in(argv, cwd, evidence, timeout, request)


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _git(root: Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        raise ValueError(res.stderr.strip() or f"git {' '.join(args)} failed")
    return res.stdout


def _capture_worktree_diff(worktree: Path, base_sha: str = "HEAD") -> str:
    tracked = _git(worktree, "diff", "--no-color", base_sha)
    untracked_raw = _git(worktree, "ls-files", "--others", "--exclude-standard")
    parts = [tracked] if tracked.strip() else []
    for rel in sorted(untracked_raw.splitlines()):
        if not rel.strip():
            continue
        p = worktree / rel
        if p.is_file():
            raw = p.read_text(encoding="utf-8", errors="replace")
            if not raw:
                parts.append(f"diff --git a/{rel} b/{rel}\nnew file mode 100644\nindex 0000000..e69de29\n")
            else:
                content = raw.splitlines()
                body = "\n".join("+" + line for line in content)
                no_nl = "" if raw.endswith("\n") else "\n\\ No newline at end of file"
                parts.append(
                    f"diff --git a/{rel} b/{rel}\nnew file mode 100644\n"
                    f"--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(content)} @@\n{body}{no_nl}\n"
                )
    return "\n".join(parts)


def _is_valid_diff_text(diff: str) -> bool:
    if not _text(diff):
        return False
    padded = "\n" + diff
    if all(s in padded for s in ("\n--- ", "\n+++ ", "\n@@ ")):
        return True
    return "\ndiff --git " in padded and any(
        k in padded for k in ("\nnew file mode ", "\ndeleted file mode ", "\nrename from ")
    )


def _pin_diff_digest(diff: str, evidence: Path) -> str:
    diff_bytes = diff.encode("utf-8")
    digest = hashlib.sha256(diff_bytes).hexdigest()
    (evidence / "proposal.diff").write_bytes(diff_bytes)
    written_digest = hashlib.sha256((evidence / "proposal.diff").read_bytes()).hexdigest()
    if written_digest != digest:
        raise ValueError("Proposal diff digest mismatch when pinning evidence")
    return digest


def _validate_diff_paths(diff_text: str) -> list[str]:
    p_flag: list[str] = []
    has_prefix = False
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            tokens = line[len("diff --git ") :].split()
            for tok in tokens:
                if tok.startswith(("a/", "b/")):
                    has_prefix = True
                    tok = tok[2:]
                if not tok or "\x00" in tok or tok.startswith("/") or ".." in Path(tok).parts:
                    raise ValueError(f"Unsafe diff path: {tok!r}")
        elif line.startswith(("--- ", "+++ ")):
            raw_path = line[4:].split("\t", 1)[0].strip()
            if raw_path == "/dev/null":
                continue
            if raw_path.startswith(("a/", "b/")):
                has_prefix = True
                raw_path = raw_path[2:]
            if not raw_path or "\x00" in raw_path or raw_path.startswith("/") or ".." in Path(raw_path).parts:
                raise ValueError(f"Unsafe diff path: {raw_path!r}")
    if not has_prefix:
        p_flag = ["-p0"]
    return p_flag


def _apply_unified_diff(cwd: Path, diff_text: str) -> None:
    p_flag = _validate_diff_paths(diff_text)
    proc = subprocess.run(
        ["git", "apply", *p_flag, "--whitespace=nowarn", "-"],
        cwd=cwd,
        input=diff_text,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise ValueError(proc.stderr.strip() or "git apply failed")


def _run_verifier(verify_argv: list[str], cwd: Path, evidence: Path, timeout: float) -> dict:
    run = execute(verify_argv, cwd, evidence, timeout=timeout)
    passed = run["code"] == 0 and not run["error"] and not run["timed_out"] and not run["truncated"]
    summary = (run["stdout"] or run["stderr"] or run["error"] or f"exit {run['code']}").strip()[:300]
    info = {"passed": passed, "code": run["code"], "timed_out": run["timed_out"], "summary": summary}
    (evidence / "verify.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    return info


def _enforce_verdict(verdict: dict, vinfo: dict | None) -> tuple[bool, str, bool]:
    if vinfo is not None and not vinfo["passed"]:
        return (
            False,
            f"Blocked by mandatory verify_argv failure ({vinfo['summary']}); judge={verdict['accept']}",
            True,
        )
    return verdict["accept"], verdict["reason"], False


def _review_snapshot(task, judge, snapshot, out, timeout, verify_argv):
    request = {"id": task["id"], "prompt": task["prompt"]}
    row = {"id": task["id"], "accepted": False}
    stage = "worker"
    try:
        evidence = Path(mkdtemp(prefix="task-", dir=out))
        row["evidence"] = evidence.name
        proposal = _invoke_snapshot(task["argv"], snapshot, evidence, timeout, request)
        if set(proposal) - {"summary", "diff"} or not _text(proposal.get("summary")):
            raise ValueError("Expected a nonblank proposal summary and optional diff")
        diff_sha256: str | None = None
        if "diff" in proposal:
            diff = proposal["diff"]
            if not _is_valid_diff_text(diff):
                raise ValueError("Expected unified diff headers and hunk")
            diff_sha256 = _pin_diff_digest(diff, evidence)
            row["diff_sha256"] = diff_sha256
        row["summary"] = proposal["summary"]
        (evidence / "proposal.json").write_text(json.dumps(proposal), encoding="utf-8")

        judge_payload = {**request, "proposal": proposal, "diff_sha256": diff_sha256}
        vinfo = None
        if verify_argv:
            stage = "verifier"
            with TemporaryDirectory() as vcwd:
                vpath = Path(vcwd)
                shutil.copytree(snapshot, vpath, dirs_exist_ok=True)
                if "diff" in proposal:
                    if hashlib.sha256(proposal["diff"].encode("utf-8")).hexdigest() != diff_sha256:
                        raise ValueError("Proposal diff digest mismatch before verification")
                    try:
                        _apply_unified_diff(vpath, proposal["diff"])
                    except (OSError, ValueError, subprocess.SubprocessError) as exc:
                        vinfo = {
                            "passed": False,
                            "code": 1,
                            "timed_out": False,
                            "summary": f"Proposed diff failed to apply: {exc}"[:300],
                            "diff_applied": False,
                            "diff_sha256": diff_sha256,
                        }
                        (evidence / "verify.json").write_text(json.dumps(vinfo, indent=2), encoding="utf-8")
                if vinfo is None:
                    vinfo = _run_verifier(verify_argv, vpath, evidence, timeout)
                    vinfo["diff_applied"] = "diff" in proposal
                    vinfo["diff_sha256"] = diff_sha256
                    (evidence / "verify.json").write_text(json.dumps(vinfo, indent=2), encoding="utf-8")
            row["verification"] = vinfo
            judge_payload["verification"] = vinfo

        stage = "judge"
        verdict = _invoke_snapshot(judge, snapshot, evidence, timeout, judge_payload)
        if (
            set(verdict) != {"id", "accept", "reason"}
            or verdict["id"] != task["id"]
            or type(verdict["accept"]) is not bool
            or not _text(verdict["reason"])
        ):
            raise ValueError("Expected matching id, boolean accept and nonblank reason")
        accepted, reason, blocked = _enforce_verdict(verdict, vinfo)
        row.update(accepted=accepted, reason=reason, blocked_by_verifier=blocked)
    except (OSError, ValueError, RecursionError) as exc:
        row["error"] = f"{stage}: {exc}"
    return row


def _review_worktree(task, judge, root, out, timeout, verify_argv, base_sha=None):
    request = {"id": task["id"], "prompt": task["prompt"]}
    row = {"id": task["id"], "accepted": False}
    stage = "worktree"
    evidence = Path(mkdtemp(prefix="task-", dir=out))
    row["evidence"] = evidence.name
    with TemporaryDirectory(prefix="indraloom-wt-") as wt_parent:
        wt_path = Path(wt_parent) / "wt"
        created = False
        try:
            pinned_sha = base_sha or _git(root, "rev-parse", "--verify", "HEAD").strip()
            row["base_sha"] = pinned_sha
            _git(root, "worktree", "add", "--detach", str(wt_path), pinned_sha)
            created = True
            stage = "worker"
            proposal = _invoke_in(task["argv"], wt_path, evidence, timeout, request)
            if set(proposal) - {"summary", "diff"} or not _text(proposal.get("summary")):
                raise ValueError("Expected a nonblank proposal summary and optional diff")
            captured = _capture_worktree_diff(wt_path, pinned_sha)
            if "diff" not in proposal and captured.strip():
                proposal["diff"] = captured
            diff_sha256: str | None = None
            if "diff" in proposal:
                diff = proposal["diff"]
                if not _is_valid_diff_text(diff):
                    raise ValueError("Expected unified diff headers and hunk")
                diff_sha256 = _pin_diff_digest(diff, evidence)
                row["diff_sha256"] = diff_sha256
            elif captured.strip():
                raise ValueError("Worktree changes detected but proposal diff could not be retained")
            row["summary"] = proposal["summary"]
            (evidence / "proposal.json").write_text(json.dumps(proposal), encoding="utf-8")

            judge_payload = {
                **request,
                "proposal": proposal,
                "base_sha": pinned_sha,
                "diff_sha256": diff_sha256,
            }
            vinfo = None
            if verify_argv or "diff" in proposal:
                stage = "verifier"
                with TemporaryDirectory(prefix="indraloom-verify-") as v_parent:
                    v_path = Path(v_parent) / "clean"
                    _git(root, "worktree", "add", "--detach", str(v_path), pinned_sha)
                    try:
                        if _git(v_path, "rev-parse", "HEAD").strip() != pinned_sha:
                            raise ValueError("Clean verification snapshot HEAD mismatch")
                        if "diff" in proposal:
                            pinned_bytes = (evidence / "proposal.diff").read_bytes()
                            if (
                                hashlib.sha256(pinned_bytes).hexdigest() != diff_sha256
                                or hashlib.sha256(proposal["diff"].encode("utf-8")).hexdigest() != diff_sha256
                            ):
                                raise ValueError("Proposal diff digest mismatch before verification")
                            try:
                                _apply_unified_diff(v_path, proposal["diff"])
                            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                                vinfo = {
                                    "passed": False,
                                    "code": 1,
                                    "timed_out": False,
                                    "summary": f"Proposed diff failed to apply: {exc}"[:300],
                                    "diff_applied": False,
                                    "base_sha": pinned_sha,
                                    "diff_sha256": diff_sha256,
                                }
                                (evidence / "verify.json").write_text(
                                    json.dumps(vinfo, indent=2), encoding="utf-8"
                                )
                        if verify_argv and vinfo is None:
                            vinfo = _run_verifier(verify_argv, v_path, evidence, timeout)
                            vinfo["diff_applied"] = "diff" in proposal
                            vinfo["base_sha"] = pinned_sha
                            vinfo["diff_sha256"] = diff_sha256
                            (evidence / "verify.json").write_text(
                                json.dumps(vinfo, indent=2), encoding="utf-8"
                            )
                    finally:
                        subprocess.run(
                            ["git", "worktree", "remove", "--force", str(v_path)],
                            cwd=root,
                            capture_output=True,
                        )
            if vinfo is not None:
                row["verification"] = vinfo
                judge_payload["verification"] = vinfo

            stage = "judge"
            with TemporaryDirectory(prefix="indraloom-judge-") as j_parent:
                j_path = Path(j_parent) / "clean"
                _git(root, "worktree", "add", "--detach", str(j_path), pinned_sha)
                try:
                    verdict = _invoke_in(judge, j_path, evidence, timeout, judge_payload)
                finally:
                    subprocess.run(
                        ["git", "worktree", "remove", "--force", str(j_path)],
                        cwd=root,
                        capture_output=True,
                    )
            if (
                set(verdict) != {"id", "accept", "reason"}
                or verdict["id"] != task["id"]
                or type(verdict["accept"]) is not bool
                or not _text(verdict["reason"])
            ):
                raise ValueError("Expected matching id, boolean accept and nonblank reason")
            accepted, reason, blocked = _enforce_verdict(verdict, vinfo)
            if accepted and diff_sha256 is not None:
                diff_file = evidence / "proposal.diff"
                if (
                    "diff" not in proposal
                    or not diff_file.is_file()
                    or hashlib.sha256(diff_file.read_bytes()).hexdigest() != diff_sha256
                ):
                    raise ValueError("Refused to accept proposal with dropped or modified patch")
            row.update(accepted=accepted, reason=reason, blocked_by_verifier=blocked)
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
            row["error"] = f"{stage}: {exc}"
        finally:
            if created:
                subprocess.run(
                    ["git", "worktree", "remove", "--force", str(wt_path)],
                    cwd=root,
                    capture_output=True,
                    timeout=30,
                )
    return row


def delegate(check, root, out):
    root = root.resolve()
    tasks = check.get("tasks")
    jobs = check.get("jobs", 1)
    mode = check.get("mode", "snapshot")
    verify_argv = check.get("verify_argv")
    try:
        if mode not in ("snapshot", "worktree"):
            raise ValueError("mode must be 'snapshot' or 'worktree'")
        judge = strings(check.get("judge"), "judge")
        include = strings(check.get("include", []), "include", allow_empty=(mode == "worktree"))
        if mode == "snapshot" and not include:
            raise ValueError("include: expected a list of nonblank strings")
        if verify_argv is not None:
            verify_argv = strings(verify_argv, "verify_argv")
        if type(jobs) is not int or not 1 <= jobs <= 32:
            raise ValueError("jobs must be an integer from 1 to 32")
        if not isinstance(tasks, list) or not tasks:
            raise ValueError("Expected nonempty tasks list")
        seen = set()
        for task in tasks:
            if not isinstance(task, dict) or set(task) != {"id", "argv", "prompt"}:
                raise ValueError("Each task needs id, argv and prompt")
            name = identifier(task["id"]).casefold()
            if name in seen or not _text(task["prompt"]):
                raise ValueError("Expected unique task IDs and nonblank prompts")
            seen.add(name)
            if strings(task["argv"], "argv") == judge:
                raise ValueError("Judge command must differ from worker command")
        base_sha: str | None = None
        if mode == "worktree":
            base_sha = _git(root, "rev-parse", "--verify", "HEAD").strip()
            with ThreadPoolExecutor(max_workers=jobs) as pool:
                rows = list(
                    pool.map(
                        lambda t: _review_worktree(
                            t, judge, root, out, check.get("timeout", 60), verify_argv, base_sha=base_sha
                        ),
                        tasks,
                    )
                )
        else:
            with TemporaryDirectory() as snapshot:
                _snapshot(root, include, Path(snapshot), out)
                with ThreadPoolExecutor(max_workers=jobs) as pool:
                    rows = list(
                        pool.map(
                            lambda t: _review_snapshot(
                                t, judge, snapshot, out, check.get("timeout", 60), verify_argv
                            ),
                            tasks,
                        )
                    )
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        return dict(status="fail", count=0, summary=str(exc), details={})
    count = sum(row["accepted"] for row in rows)
    details: dict[str, object] = {"mode": mode, "tasks": rows}
    if base_sha is not None:
        details["base_sha"] = base_sha
    return dict(
        status="pass" if count == len(rows) else "fail",
        count=count,
        summary=f"Judge accepted {count}/{len(rows)} proposals",
        details=details,
    )
