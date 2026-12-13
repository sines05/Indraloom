"""Project configuration and non-executing validation."""

import math
import re
import tomllib
from pathlib import Path

KINDS = {
    "vstack-anchors": ("upstream", "upstream"),
    "json_parity": ("parity", "parity"),
    "python_mutation": ("mutants", "mutate"),
    "hypothesis": ("hypotheses", "hypothesis"),
    "journey": ("journey", "journey"),
    "delegates": ("delegation", "delegate"),
    "regression": ("regressions", "regression"),
    "calibration": ("calibration", "calibration"),
    "command": ("tools", "tool"),
    "junit": ("tools", "tool"),
    **dict.fromkeys(
        ("alignment", "differential", "golden", "metamorphic", "mutation"), ("behavior", "behavior")
    ),
    **dict.fromkeys(("property", "stateful", "fault"), ("exploration", "explore")),
    **dict.fromkeys(("tlc", "lean", "z3"), ("formal", "formal")),
    "visual": ("design", "design"),
    "browser": ("design", "design"),
    "plugin": ("plugin", "plugin"),
}


FIELDS = {
    "vstack-anchors": "anchors paths fields",
    "json_parity": "cases tolerances",
    "python_mutation": "source include argv fingerprint limit",
    "hypothesis": "driver domains cases seed",
    "journey": "path steps widths audit",
    "delegates": "tasks judge include jobs mode verify_argv",
    "regression": "corpus fail_on_empty",
    "calibration": "argv positive negative fingerprint include",
    "command": "argv env stdin require sandbox",
    "junit": "argv env stdin expected_ids sandbox",
    "alignment": "reference candidate cases projection normalizer error_taxonomy effect_mode seed",
    "differential": "reference candidate cases",
    "golden": "argv cases",
    "metamorphic": "argv cases",
    "mutation": "baseline mutated fingerprint stdin",
    "plugin": "argv options",
    "tlc": "file cfg jar executable",
    "lean": "file theorem executable forbid_trivial",
    "z3": "file expected executable",
    "visual": "candidate expected threshold",
    "browser": "path widths height tokens baseline_dir threshold",
    "property": "driver seed cases domains max_cases",
    "fault": "driver faults max_cases",
    "stateful": "driver actions depth max_cases",
}


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}", value):
        raise ValueError(f"Invalid ID: {value!r}")
    return value


def strings(items, field, allow_empty=False):
    if (
        not isinstance(items, list)
        or not all(isinstance(x, str) and x.strip() for x in items)
        or (not allow_empty and not items)
    ):
        raise ValueError(f"{field}: expected a list of nonblank strings")
    return items


def validate_check(name: str, c: dict) -> list[str]:
    """Validate a single check table without running any external process."""
    if not isinstance(c, dict):
        raise ValueError(f"{name}: expected check table")
    kind = c.get("kind")
    if not isinstance(kind, str) or kind not in KINDS:
        raise ValueError(f"{name}: unsupported check kind")
    extra = set(c) - {"id", "kind", "needs", "min_count", "timeout", "requires"} - set(FIELDS[kind].split())
    if extra:
        raise ValueError(f"{name}: unknown check fields {sorted(extra)}")
    if "requires" in c:
        from .doctor import resolve_requirement

        for req in strings(c.get("requires"), name + ".requires", allow_empty=True):
            resolve_requirement(req)
    timeout = c.get("timeout", 60)
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"{name}: timeout must be finite and positive")
    if type(c.get("min_count", 1)) is not int or c.get("min_count", 1) < 1:
        raise ValueError(f"{name}: min_count must be a positive integer")
    if kind in ("command", "junit", "plugin"):
        strings(c.get("argv"), name + ".argv")
        if kind in ("command", "junit") and "sandbox" in c:
            if c["sandbox"] not in ("bwrap", "env"):
                raise ValueError(f"{name}: sandbox must be 'bwrap' or 'env'")
    elif kind == "calibration":
        strings(c.get("argv"), name + ".argv")
        for field in ("positive", "negative"):
            val = c.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{name}: {field} must be a nonblank project-relative path")
        if "include" in c:
            strings(c.get("include"), name + ".include", allow_empty=True)
    elif kind == "vstack-anchors":
        for field in ("fields", "paths"):
            strings(c.get(field), name + "." + field)
        if not isinstance(c.get("anchors"), str) or not c["anchors"].strip():
            raise ValueError(f"{name}: anchors must be a relative TSV path")
    elif kind == "journey":
        from .journey import validate as validate_journey

        if not isinstance(c.get("path"), str) or not c["path"].strip():
            raise ValueError(f"{name}: path must be a nonblank relative file path")
        validate_journey(c)
    elif kind == "python_mutation":
        from .mutants import validate as validate_mutation

        validate_mutation(c)
    elif kind == "hypothesis":
        cases = c.get("cases", 100)
        seed = c.get("seed", 0)
        if type(cases) is not int or cases < 1 or type(seed) is not int:
            raise ValueError(f"{name}: expected positive integer cases and integer seed")
        if not isinstance(c.get("driver"), str) or not c["driver"].strip():
            raise ValueError(f"{name}: expected driver path")
        domains = c.get("domains")
        if not isinstance(domains, dict) or not domains:
            raise ValueError(f"{name}: expected nonempty domains")
    elif kind == "json_parity":
        cases = c.get("cases")
        if not isinstance(cases, list) or not cases:
            raise ValueError(f"{name}: expected nonempty cases")
    elif kind == "browser":
        if "tokens" in c and (not isinstance(c["tokens"], str) or not c["tokens"].strip()):
            raise ValueError(f"{name}: tokens must be a relative JSON path")
        if "baseline_dir" in c and (not isinstance(c["baseline_dir"], str) or not c["baseline_dir"].strip()):
            raise ValueError(f"{name}: baseline_dir must be a relative directory path")
        threshold = c.get("threshold", 0)
        if type(threshold) not in (int, float) or not 0 <= threshold <= 1:
            raise ValueError(f"{name}: threshold must be a fraction between 0 and 1")
    elif kind == "regression":
        corpus = c.get("corpus", ".indraloom/regressions")
        if not isinstance(corpus, str) or not corpus.strip():
            raise ValueError(f"{name}: corpus must be a nonblank project-relative path")
        if type(c.get("fail_on_empty", True)) is not bool:
            raise ValueError(f"{name}: fail_on_empty must be boolean")
    return strings(c.get("needs", []), name + ".needs", True)


def load(root: Path) -> dict:
    path = root / "indraloom.toml"
    if not path.is_file():
        raise ValueError("Missing indraloom.toml. Run indraloom init or select a project with --root.")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    ver = data.get("version")
    if type(ver) is not int or ver not in (1, 2):
        raise ValueError(f"Expected version = 1 or 2, got {ver!r}")
    allowed_top = {"version", "checks", "contracts", "workflows"} | ({"assurance"} if ver == 2 else set())
    unexpected = set(data) - allowed_top
    if unexpected:
        raise ValueError(f"Unknown top-level keys for version = {ver}: {sorted(unexpected)}")
    groups = {}
    for key in ("checks", "contracts"):
        rows = data.get(key, [])
        if not isinstance(rows, list) or not all(isinstance(x, dict) for x in rows):
            raise ValueError(f"Expected [[{key}]] tables")
        groups[key] = {identifier(x.get("id")): x for x in rows}
        if len(groups[key]) != len(rows):
            raise ValueError(f"Duplicate ID in {key}")
    checks = groups["checks"]
    for name, c in checks.items():
        deps = validate_check(name, c)
        if set(deps) - checks.keys():
            raise ValueError(f"{name}: unknown dependency")
    pending = set(checks)
    while pending:
        ready = {n for n in pending if not pending.intersection(checks[n].get("needs", []))}
        if not ready:
            raise ValueError(f"Cyclic check dependencies: {sorted(pending)}")
        pending -= ready
    for name, c in groups["contracts"].items():
        extra = set(c) - {"id", "expect", "source", "paths", "require", "assumptions", "excludes"}
        if extra:
            raise ValueError(f"{name}: unknown contract fields {sorted(extra)}")
        if not isinstance(c.get("expect"), str) or not c["expect"].strip():
            raise ValueError(f"{name}: missing expect")
        strings(c.get("paths", ["*"]), name + ".paths")
        missing = set(strings(c.get("require"), name + ".require")) - checks.keys()
        if missing:
            raise ValueError(f"{name}: missing checks {sorted(missing)}")

    if ver == 2 and "assurance" in data:
        ass_raw = data["assurance"]
        if not isinstance(ass_raw, dict):
            raise ValueError("[assurance] must be a TOML table")
        extra_ass = set(ass_raw) - {"manifest", "mode", "approvals_dir"}
        if extra_ass:
            raise ValueError(f"Unknown [assurance] fields: {sorted(extra_ass)}")
        manifest_rel = ass_raw.get("manifest")
        if not isinstance(manifest_rel, str) or not manifest_rel.strip():
            raise ValueError("[assurance] requires manifest path")
        mode = ass_raw.get("mode", "observe")
        if mode not in ("observe", "enforce"):
            raise ValueError(f"[assurance].mode must be 'observe' or 'enforce', got {mode!r}")

        from .assurance.obligations import load_assurance_manifest
        from .assurance.records import normalize_rel_path

        manifest_data = load_assurance_manifest(root, manifest_rel)
        for ob in manifest_data["obligations"]:
            missing_only = (set(ob["checks"]) | set(ob["negative_controls"])) - checks.keys()
            if missing_only:
                raise ValueError(f"{ob['id']}: missing configured checks {sorted(missing_only)}")
        approvals_rel = ass_raw.get("approvals_dir")
        approvals_dir_norm = None
        approvals_dir_exists = False
        if approvals_rel is not None:
            if not isinstance(approvals_rel, str) or not approvals_rel.strip():
                raise ValueError("[assurance].approvals_dir must be a nonblank relative path")
            approvals_dir_norm = normalize_rel_path(approvals_rel)
            cand_dir = root.resolve() / approvals_dir_norm
            if cand_dir.is_symlink():
                raise ValueError(f"Symlink prohibited in [assurance].approvals_dir: {approvals_dir_norm}")
            if cand_dir.exists():
                resolved_app = cand_dir.resolve()
                if not resolved_app.is_relative_to(root.resolve()):
                    raise ValueError(f"Escaping [assurance].approvals_dir: {approvals_dir_norm}")
                approvals_dir_exists = resolved_app.is_dir()
        groups["assurance"] = {
            "mode": mode,
            "root": str(root.resolve()),
            "manifest": manifest_data["manifest_path"],
            "manifest_digest": manifest_data["manifest_digest"],
            "requirements": manifest_data["requirements"],
            "invariants": manifest_data["invariants"],
            "obligations": manifest_data["obligations"],
            "approvals_dir": approvals_dir_norm,
            "approvals_dir_exists": approvals_dir_exists,
        }
    return groups
