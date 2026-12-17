"""Project configuration and non-executing validation."""

import math
import re
import tomllib
from pathlib import Path

KINDS = {
    "vstack-anchors": ("upstream", "upstream"),
    "json_parity": ("parity", "parity"),
    "python_mutation": ("mutants", "mutate"),
    "semantic_mutation": ("mutants", "semantic_check"),
    "history": ("assurance.schedule", "history_check"),
    "custom": ("plugin", "custom_check"),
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
    "differential": "reference candidate cases protocol distinguishing_mutant",
    "semantic_mutation": "source argv operators claim_id mutants",
    "history": "argv contract initial_state transitions max_ops max_states",
    "custom": "method declaration artifact positive negative",
    "golden": "argv cases",
    "metamorphic": "argv cases",
    "mutation": "baseline mutated fingerprint stdin",
    "plugin": "argv options",
    "tlc": "file cfg jar executable replay replay_argv",
    "lean": "file theorem executable forbid_trivial required_terms",
    "z3": "file expected executable",
    "visual": "candidate expected threshold",
    "browser": "path widths height tokens baseline_dir threshold",
    "property": "driver seed cases domains max_cases",
    "fault": "driver faults max_cases protocol observe_sql strict_observations",
    "stateful": "driver actions depth max_cases strict_observations reuse_process_per_trace sequences include_interactions",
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
    if kind == "tlc" and ("replay" in c or "replay_argv" in c):
        if not isinstance(c.get("replay"), str) or not c["replay"].strip():
            raise ValueError(f"{name}: replay needs a JSON mapping")
        strings(c.get("replay_argv"), name + ".replay_argv")
    if kind in ("command", "junit", "plugin"):
        strings(c.get("argv"), name + ".argv")
        if kind in ("command", "junit") and "sandbox" in c:
            if c["sandbox"] not in ("bwrap", "env"):
                raise ValueError(f"{name}: sandbox must be 'bwrap' or 'env'")
    elif kind in ("semantic_mutation", "history"):
        strings(c.get("argv"), name + ".argv")
        if kind == "history" and not isinstance(c.get("transitions"), list):
            raise ValueError(f"{name}: history requires a finite transition table")
    elif kind == "custom":
        if not isinstance(c.get("declaration"), dict) or not str(c.get("method", "")).startswith("custom:"):
            raise ValueError(f"{name}: expected custom: method and declaration")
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


REVIEW_MODES = ("auto", "required", "human", "off")


def _validate_review(raw) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("[review] must be a TOML table")
    extra = set(raw) - {"mode", "reason"}
    if extra:
        raise ValueError(f"Unknown [review] fields: {sorted(extra)}")
    mode = raw.get("mode", "auto")
    if mode not in REVIEW_MODES:
        raise ValueError(f"[review].mode must be one of {REVIEW_MODES}, got {mode!r}")
    reason = raw.get("reason")
    if reason is not None and (not isinstance(reason, str) or not reason.strip()):
        raise ValueError("[review].reason must be a nonblank string")
    if mode == "off" and reason is None:
        reason = "Code review disabled by [review] mode = 'off' in indraloom.toml"
    return {"mode": mode, "reason": reason}


def review_settings(root: Path) -> dict:
    """Return the validated [review] settings; default mode is 'auto' when unset or unconfigured."""
    from .workflow import _read_workflow_config

    raw = _read_workflow_config(Path(root).resolve()).get("review")
    return _validate_review(raw) if raw is not None else {"mode": "auto", "reason": None}


def verification_config_missing(root: Path) -> bool:
    """Recommend initialization only when neither policy exists."""
    from .storage import external_config_file

    return not (root / "indraloom.toml").exists() and not external_config_file(root).exists()


def load(root: Path) -> dict:
    from .capabilities import apply_registered_discovery

    groups = _load_policy(root)
    apply_registered_discovery(root, groups)
    return groups


def _load_policy(root: Path) -> dict:
    from .storage import external_config_file, is_external_runtime, merge_configs_monotone

    root = Path(root).resolve()
    path = root / "indraloom.toml"
    repo_data = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    ext_path = external_config_file(root)
    ext_data = None
    if ext_path.is_file() and (is_external_runtime(root) or repo_data is None):
        if ext_path.is_symlink():
            raise ValueError(f"Refusing symlink external config: {ext_path}")
        ext_data = tomllib.loads(ext_path.read_text(encoding="utf-8"))
    data = merge_configs_monotone(repo_data, ext_data)
    ver = data.get("version")
    if type(ver) is not int or ver not in (1, 2):
        raise ValueError(f"Expected version = 1 or 2, got {ver!r}")
    allowed_top = {"version", "checks", "contracts", "workflows", "review"} | (
        {"assurance"} if ver == 2 else set()
    )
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

    if "review" in data:
        groups["review"] = _validate_review(data["review"])

    if ver == 2 and "assurance" in data:
        ass_raw = data["assurance"]
        if not isinstance(ass_raw, dict):
            raise ValueError("[assurance] must be a TOML table")
        extra_ass = set(ass_raw) - {"manifest", "mode", "approvals_dir", "trust_policy", "trust_policy_file"}
        if extra_ass:
            raise ValueError(f"Unknown [assurance] fields: {sorted(extra_ass)}")
        manifest_rel = ass_raw.get("manifest")
        if not isinstance(manifest_rel, str) or not manifest_rel.strip():
            raise ValueError("[assurance] requires manifest path")
        mode = ass_raw.get("mode", "observe")
        if mode not in ("observe", "enforce"):
            raise ValueError(f"[assurance].mode must be 'observe' or 'enforce', got {mode!r}")

        from .assurance.obligations import load_assurance_manifest
        from .assurance.records import dumps_strict, loads_strict, normalize_rel_path
        import hashlib

        manifest_data = load_assurance_manifest(root, manifest_rel)
        for ob in manifest_data["obligations"]:
            missing_only = (set(ob["checks"]) | set(ob["negative_controls"])) - checks.keys()
            if missing_only:
                raise ValueError(f"{ob['id']}: missing configured checks {sorted(missing_only)}")

        trust_policy: dict | None = None
        tp_raw = ass_raw.get("trust_policy")
        tp_file = ass_raw.get("trust_policy_file")
        if tp_raw is not None and tp_file is not None:
            raise ValueError("[assurance] cannot specify both trust_policy and trust_policy_file")
        if tp_file is not None:
            if not isinstance(tp_file, str) or not tp_file.strip():
                raise ValueError("[assurance].trust_policy_file must be a nonblank relative path")
            tp_rel = normalize_rel_path(tp_file)
            tp_path = root.resolve() / tp_rel
            if tp_path.is_symlink() or not tp_path.is_file():
                raise ValueError(f"Invalid or missing trust_policy_file: {tp_rel}")
            if not tp_path.resolve().is_relative_to(root.resolve()):
                raise ValueError(f"Escaping trust_policy_file: {tp_rel}")
            tp_raw = loads_strict(tp_path.read_bytes())
        if tp_raw is not None:
            if not isinstance(tp_raw, dict):
                raise ValueError("[assurance].trust_policy must be an object/table")
            allowed_tp = {
                "require_signature",
                "trusted_key_envs",
                "allowed_authorities",
                "allowed_approvers",
                "trusted_producers",
                "trusted_verifiers",
                "trusted_formal_producers",
                "allow_local_formal_plugins",
                "revoked_digests",
                "revoked_ids",
            }
            extra_tp = set(tp_raw) - allowed_tp
            if extra_tp:
                raise ValueError(f"Unknown trust_policy fields: {sorted(extra_tp)}")
            trust_policy = {
                "require_signature": bool(tp_raw.get("require_signature", False)),
                "trusted_key_envs": strings(
                    tp_raw.get("trusted_key_envs", []), "trust_policy.trusted_key_envs", allow_empty=True
                ),
                "allowed_authorities": strings(
                    tp_raw.get("allowed_authorities", []),
                    "trust_policy.allowed_authorities",
                    allow_empty=True,
                ),
                "allowed_approvers": strings(
                    tp_raw.get("allowed_approvers", []), "trust_policy.allowed_approvers", allow_empty=True
                ),
                "trusted_verifiers": strings(
                    tp_raw.get("trusted_verifiers", []), "trust_policy.trusted_verifiers", allow_empty=True
                ),
                "trusted_producers": strings(
                    tp_raw.get("trusted_producers", []), "trust_policy.trusted_producers", allow_empty=True
                ),
                "trusted_formal_producers": strings(
                    tp_raw.get("trusted_formal_producers", []),
                    "trust_policy.trusted_formal_producers",
                    allow_empty=True,
                ),
                "allow_local_formal_plugins": bool(tp_raw.get("allow_local_formal_plugins", False)),
                "revoked_digests": strings(
                    tp_raw.get("revoked_digests", []), "trust_policy.revoked_digests", allow_empty=True
                ),
                "revoked_ids": strings(
                    tp_raw.get("revoked_ids", []), "trust_policy.revoked_ids", allow_empty=True
                ),
            }

        approvals_rel = ass_raw.get("approvals_dir")
        approvals_dir_norm = None
        approvals_dir_exists = False
        approvals_digest = None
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
                if approvals_dir_exists:
                    app_entries: list[tuple[str, str]] = []
                    for jf in sorted(resolved_app.glob("*.json")):
                        if jf.is_symlink():
                            app_entries.append((jf.name, "symlink"))
                        elif jf.is_file():
                            app_entries.append((jf.name, hashlib.sha256(jf.read_bytes()).hexdigest()))
                    approvals_digest = hashlib.sha256(
                        dumps_strict({"dir": approvals_dir_norm, "files": app_entries}, indent=None).encode(
                            "utf-8"
                        )
                    ).hexdigest()

        ass_out = {
            "mode": mode,
            "manifest": manifest_data["manifest_path"],
            "manifest_digest": manifest_data["manifest_digest"],
            "requirements": manifest_data["requirements"],
            "requirement_specs": manifest_data["requirement_specs"],
            "interaction_inputs": manifest_data["interaction_inputs"],
            "invariants": manifest_data["invariants"],
            "obligations": manifest_data["obligations"],
            "approvals_dir": approvals_dir_norm,
            "approvals_dir_exists": approvals_dir_exists,
            "approvals_digest": approvals_digest,
        }
        if trust_policy is not None:
            ass_out["trust_policy"] = trust_policy
        groups["assurance"] = ass_out
    return groups
