"""Validate a local interaction script and verify the worker's evidence."""

import json
from pathlib import Path
import sys

from .process import execute


_FIELDS = {
    "press": {"key"},
    "fill": {"selector", "value"},
    "click": {"selector"},
    "expect_visible": {"selector"},
    "expect_hidden": {"selector"},
    "expect_focus": {"selector"},
    "expect_text": {"selector", "value"},
    "expect_value": {"selector", "value"},
    "expect_no_overflow": set(),
    "expect_accessible_name": {"selector", "value"},
}


def validate(check):
    widths = check.get("widths", [375, 1280])
    if (
        not isinstance(widths, list)
        or not widths
        or not all(type(w) is int and 1 <= w <= 4096 for w in widths)
        or len(set(widths)) != len(widths)
    ):
        raise ValueError("Expected distinct widths in 1..4096")
    audit = check.get("audit", False)
    if type(audit) is not bool:
        raise ValueError("Expected boolean audit")
    steps = check.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("Expected nonempty steps")
    for index, step in enumerate(steps, 1):
        action = step.get("action") if isinstance(step, dict) else None
        if not isinstance(action, str) or action not in _FIELDS:
            raise ValueError(f"Unknown action at step {index}")
        fields = _FIELDS[action] | {"action"}
        if action == "press" and "selector" in step:
            fields.add("selector")
        if set(step) != fields or not all(
            isinstance(v, str) and (k == "value" or v.strip()) for k, v in step.items()
        ):
            raise ValueError(f"Invalid fields for {action} at step {index}: expected {sorted(fields)}")
    if not steps[-1]["action"].startswith("expect_"):
        raise ValueError("End the journey with an assertion")
    return widths, steps


def _report(views, widths, steps, out):
    if not isinstance(views, list) or len(views) != len(widths):
        raise ValueError("Incomplete journey report")
    count = failures = interactions = effect_assertions = 0
    for width, view in zip(widths, views):
        shot = f"journey-{width}.png"
        if not isinstance(view, dict) or view.get("width") != width or view.get("screenshot") != shot:
            raise ValueError(f"Invalid view for width {width}")
        with (out / shot).open("rb") as image:
            if image.read(8) != b"\x89PNG\r\n\x1a\n":
                raise ValueError(f"Invalid screenshot: {shot}")
        n = view.get("step")
        if type(n) is not int or not 1 <= n <= len(steps):
            raise ValueError("Invalid step index")
        if isinstance(view.get("error"), str) and view["error"].strip():
            failures += 1
        elif "error" in view or n != len(steps):
            raise ValueError("Incomplete step results")
        interacted = False
        completed = n - 1 if "error" in view else n
        for step in steps[:completed]:
            if step["action"] in {"fill", "press", "click"}:
                interactions += 1
                interacted = True
            elif interacted and step["action"] not in {"expect_no_overflow", "expect_accessible_name"}:
                effect_assertions += 1
        count += sum(step["action"].startswith("expect_") for step in steps[:n])
    if not failures and not effect_assertions:
        raise ValueError("Journey needs a UI interaction followed by an assertion of its effect")
    return dict(
        status="fail" if failures else "pass",
        count=count,
        summary=f"{failures} of {len(widths)} viewports failed; {count} assertions attempted",
        details={"views": views, "interactions": interactions, "effect_assertions": effect_assertions},
    )


def journey(check: dict, root: Path, out: Path) -> dict:
    try:
        widths, steps = validate(check)
        audit = check.get("audit", False)
        path = (root / check["path"]).resolve(strict=True)
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            raise ValueError("Expected a file inside the project")
        worker = Path(__file__).resolve().with_name("_journey.py")
        payload = [widths, steps, audit] if audit else [widths, steps]
        result = execute(
            [sys.executable, "-I", str(worker), path.as_uri(), str(out)],
            root,
            out,
            timeout=check.get("timeout", 60),
            stdin=json.dumps(payload),
        )
        if result["timed_out"]:
            raise ValueError("Journey timed out")
        if result["error"] or result["code"] != 0 or result["truncated"]:
            raise ValueError(result["error"] or result["stderr"].strip()[:500] or "Worker failed")
        return _report(json.loads(result["stdout"]), widths, steps, out)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError) as exc:
        return dict(status="inconclusive", count=0, summary=f"Journey unavailable: {exc}", details={})
