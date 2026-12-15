"""Dynamic on-the-fly execution of Indraloom verification primitives without a policy file."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile

from .config import KINDS, identifier, validate_check
from .core import _execute


def _lab_dir(root: Path) -> Path:
    from .storage import resolve_write_target

    return resolve_write_target(root, category="lab", rel_path="lab.json", write_class="internal").parent


def run_lab(
    root: Path,
    check: dict,
    *,
    task_id: str | None = None,
    require_strong_isolation: bool = False,
) -> dict:
    """Validate and execute one ad-hoc check under .indraloom/lab/ or external storage."""
    from .storage import (
        ExternalArtifactStore,
        active_storage_mode,
        is_external_runtime,
        isolated_env_context,
        isolated_subprocess_env,
        run_in_isolated_workspace,
    )

    root = root.resolve()
    if not isinstance(check, dict):
        raise ValueError("Expected check specification object")
    spec = dict(check)
    kind = spec.get("kind")
    if not isinstance(kind, str) or kind not in KINDS:
        raise ValueError(f"Unsupported lab check kind: {kind!r}")
    spec.setdefault("id", f"lab-{kind}")
    identifier(spec["id"])
    deps = validate_check(spec["id"], spec)
    if deps:
        raise ValueError("Ad-hoc lab checks cannot declare needs dependencies")

    lab_root = _lab_dir(root)
    lab_root.mkdir(parents=True, exist_ok=True)
    folder = Path(
        tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ-"), dir=lab_root)
    )
    eff_strong = bool(require_strong_isolation or os.environ.get("INDRALOOM_REQUIRE_STRONG_ISOLATION") == "1")
    if is_external_runtime(root) or eff_strong:
        result = run_in_isolated_workspace(
            root,
            lambda ws, iso_env: _execute(spec, ws, folder / spec["id"], {"digest": "lab"}, iso_env=iso_env),
            require_strong_isolation=eff_strong,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="indraloom-lab-env-") as tmp_env:
            iso_env = isolated_subprocess_env(Path(tmp_env))
            with isolated_env_context(iso_env):
                result = _execute(spec, root, folder / spec["id"], {"digest": "lab"}, iso_env=iso_env)
    dir_ref = folder.relative_to(root).as_posix() if folder.is_relative_to(root) else str(folder)
    payload = {
        "schema": 1,
        "scope": "lab",
        "run": folder.name,
        "directory": dir_ref,
        "check": spec,
        "result": result,
        "note": "Ad-hoc lab run; not a substitute for indraloom verify.",
    }
    payload_text = json.dumps(payload, indent=2, allow_nan=False) + "\n"
    tmp = folder / "lab.tmp"
    tmp.write_text(payload_text, encoding="utf-8")
    tmp.replace(folder / "lab.json")
    if active_storage_mode(root) == "external" or is_external_runtime(root):
        stored = ExternalArtifactStore(root).put(
            task_id=task_id or f"lab-{folder.name}",
            kind="lab",
            name="lab.json",
            data=payload_text,
        )
        payload["report_ref"] = stored["ref"]
    return payload
