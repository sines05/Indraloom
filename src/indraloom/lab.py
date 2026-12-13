"""Dynamic on-the-fly execution of Indraloom verification primitives without a policy file."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile

from .config import KINDS, identifier, validate_check
from .core import _execute


def _lab_dir(root: Path) -> Path:
    path = root / ".indraloom" / "lab"
    if path.resolve() != path:
        raise ValueError("Refusing symlink in lab directory")
    return path


def run_lab(root: Path, check: dict) -> dict:
    """Validate and execute one ad-hoc check under .indraloom/lab/."""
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
    result = _execute(spec, root, folder / spec["id"], {"digest": "lab"})
    payload = {
        "schema": 1,
        "scope": "lab",
        "run": folder.name,
        "directory": folder.relative_to(root).as_posix(),
        "check": spec,
        "result": result,
        "note": "Ad-hoc lab run; not a substitute for indraloom verify.",
    }
    tmp = folder / "lab.tmp"
    tmp.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    tmp.replace(folder / "lab.json")
    return payload
