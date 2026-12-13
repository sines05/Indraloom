"""Collect proposals from trusted workers and independently judge each one."""

from concurrent.futures import ThreadPoolExecutor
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


def _capture_worktree_diff(worktree: Path) -> str:
    tracked = _git(worktree, "diff", "--no-color", "HEAD")
    untracked_raw = _git(worktree, "ls-files", "--others", "--exclude-standard")
    parts = [tracked] if tracked.strip() else []
    for rel in sorted(untracked_raw.splitlines()):
        if not rel.strip():
            continue
        p = worktree / rel
        if p.is_file():
            content = p.read_text(encoding="utf-8", errors="replace").splitlines()
            body = "\n".join("+" + line for line in content)
            parts.append(f"--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(content)} @@\n{body}\n")
    return "\n".join(parts)


def _run_verifier(verify_argv: list[str], cwd: Path, evidence: Path, timeout: float) -> dict:
    run = execute(verify_argv, cwd, evidence, timeout=timeout)
    passed = run["code"] == 0 and not run["error"] and not run["timed_out"] and not run["truncated"]
    summary = (run["stdout"] or run["stderr"] or run["error"] or f"exit {run['code']}").strip()[:300]
    info = {"passed": passed, "code": run["code"], "timed_out": run["timed_out"], "summary": summary}
    (evidence / "verify.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    return info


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
        if "diff" in proposal:
            diff = proposal["diff"]
            if not _text(diff) or not all(s in "\n" + diff for s in ("\n--- ", "\n+++ ", "\n@@ ")):
                raise ValueError("Expected unified diff headers and hunk")
            (evidence / "proposal.diff").write_bytes(diff.encode())
        row["summary"] = proposal["summary"]
        (evidence / "proposal.json").write_text(json.dumps(proposal), encoding="utf-8")

        judge_payload = {**request, "proposal": proposal}
        if verify_argv:
            stage = "verifier"
            with TemporaryDirectory() as vcwd:
                shutil.copytree(snapshot, vcwd, dirs_exist_ok=True)
                vinfo = _run_verifier(verify_argv, Path(vcwd), evidence, timeout)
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
        row.update(accepted=verdict["accept"], reason=verdict["reason"])
    except (OSError, ValueError, RecursionError) as exc:
        row["error"] = f"{stage}: {exc}"
    return row


def _review_worktree(task, judge, root, out, timeout, verify_argv):
    request = {"id": task["id"], "prompt": task["prompt"]}
    row = {"id": task["id"], "accepted": False}
    stage = "worktree"
    evidence = Path(mkdtemp(prefix="task-", dir=out))
    row["evidence"] = evidence.name
    with TemporaryDirectory(prefix="indraloom-wt-") as wt_parent:
        wt_path = Path(wt_parent) / "wt"
        created = False
        try:
            _git(root, "worktree", "add", "--detach", str(wt_path), "HEAD")
            created = True
            stage = "worker"
            proposal = _invoke_in(task["argv"], wt_path, evidence, timeout, request)
            if set(proposal) - {"summary", "diff"} or not _text(proposal.get("summary")):
                raise ValueError("Expected a nonblank proposal summary and optional diff")
            if "diff" not in proposal:
                captured = _capture_worktree_diff(wt_path)
                if captured.strip():
                    proposal["diff"] = captured
            if "diff" in proposal:
                diff = proposal["diff"]
                if not _text(diff) or not all(s in "\n" + diff for s in ("\n--- ", "\n+++ ", "\n@@ ")):
                    raise ValueError("Expected unified diff headers and hunk")
                (evidence / "proposal.diff").write_bytes(diff.encode())
            row["summary"] = proposal["summary"]
            (evidence / "proposal.json").write_text(json.dumps(proposal), encoding="utf-8")

            judge_payload = {**request, "proposal": proposal}
            if verify_argv:
                stage = "verifier"
                vinfo = _run_verifier(verify_argv, wt_path, evidence, timeout)
                row["verification"] = vinfo
                judge_payload["verification"] = vinfo

            stage = "judge"
            verdict = _invoke_in(judge, wt_path, evidence, timeout, judge_payload)
            if (
                set(verdict) != {"id", "accept", "reason"}
                or verdict["id"] != task["id"]
                or type(verdict["accept"]) is not bool
                or not _text(verdict["reason"])
            ):
                raise ValueError("Expected matching id, boolean accept and nonblank reason")
            row.update(accepted=verdict["accept"], reason=verdict["reason"])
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
        if mode == "worktree":
            _git(root, "rev-parse", "--verify", "HEAD")
            with ThreadPoolExecutor(max_workers=jobs) as pool:
                rows = list(
                    pool.map(
                        lambda t: _review_worktree(
                            t, judge, root, out, check.get("timeout", 60), verify_argv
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
    return dict(
        status="pass" if count == len(rows) else "fail",
        count=count,
        summary=f"Judge accepted {count}/{len(rows)} proposals",
        details={"mode": mode, "tasks": rows},
    )
