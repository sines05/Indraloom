"""Pre-code Verification Plan schema/validator, multi-stack provenance checks, and mismatch guidance."""

from __future__ import annotations

from graphlib import CycleError, TopologicalSorter
import hashlib
import json
import re
from typing import Any

VERIFICATION_PLAN_SCHEMA = "indraloom.verification_plan/v1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_RISKS = frozenset({"low", "medium", "high", "critical"})
_VALID_DISPOSITIONS = frozenset({"required", "recommended", "alternative", "not_applicable", "unresolved"})

# Full Section 5 method catalog (28 core methods + extensible custom methods)
METHOD_CATALOG: dict[str, dict[str, Any]] = {
    # Core testing
    "unit": {
        "category": "core",
        "evidence_type": "execution",
        "compatible_adapters": ("command", "junit", "plugin", "regression"),
        "strong_proof": False,
        "default_exit_criteria": "All unit tests pass with executed_cases > 0 and 0 runner errors.",
    },
    "integration": {
        "category": "core",
        "evidence_type": "execution",
        "compatible_adapters": ("command", "junit", "plugin", "regression"),
        "strong_proof": False,
        "default_exit_criteria": "Integration tests exercise real boundaries and pass with executed_cases > 0.",
    },
    "regression": {
        "category": "core",
        "evidence_type": "example",
        "compatible_adapters": ("regression", "command", "junit", "plugin"),
        "strong_proof": False,
        "default_exit_criteria": "Red-to-green regression cases pass for all recorded counterexamples.",
    },
    "boundary": {
        "category": "core",
        "evidence_type": "example",
        "compatible_adapters": ("command", "junit", "property", "hypothesis", "plugin"),
        "strong_proof": False,
        "default_exit_criteria": "Boundary values (min/max/zero/overflow/empty) pass with independent oracle.",
    },
    "negative": {
        "category": "core",
        "evidence_type": "example",
        "compatible_adapters": ("command", "junit", "calibration", "plugin"),
        "strong_proof": False,
        "default_exit_criteria": "Invalid inputs and disallowed transitions are rejected cleanly without state corruption.",
    },
    # Generative & relational
    "property": {
        "category": "generative",
        "evidence_type": "property",
        "compatible_adapters": ("property", "hypothesis", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Property runner executes >0 generated cases with recorded seed and 0 falsifying counterexamples.",
    },
    "stateful": {
        "category": "generative",
        "evidence_type": "stateful",
        "compatible_adapters": ("stateful", "hypothesis", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Stateful/model-based runner executes multi-step action sequences with invariant checks after every step.",
    },
    "metamorphic": {
        "category": "generative",
        "evidence_type": "metamorphic",
        "compatible_adapters": ("metamorphic", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Metamorphic relations hold across all generated input transformations with >0 cases.",
    },
    "differential": {
        "category": "generative",
        "evidence_type": "alignment",
        "compatible_adapters": ("differential", "alignment", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Implementation outputs match independent reference oracle across all differential cases.",
    },
    # Concurrency, resilience & security
    "concurrency": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "stateful", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": ">=2 concurrent workers/connections contend on shared state with invariants preserved.",
    },
    "bounded_stress": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "stateful", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Bounded concurrency/load stress passes within resource bounds with zero invariant violations.",
    },
    "fault_injection": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Injected faults (timeout/disconnect/disk/partial write) preserve invariants and fail closed.",
    },
    "retry": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "stateful", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Duplicate/missing/mismatched idempotency keys and post-commit retries never double-apply effects.",
    },
    "crash_recovery": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "stateful", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Crash/kill and restart reconciliation restores consistent durable state without lost/duplicate commits.",
    },
    "access_matrix": {
        "category": "security",
        "evidence_type": "example",
        "compatible_adapters": ("stateful", "fault", "plugin", "command"),
        "strong_proof": False,
        "default_exit_criteria": "Role x ownership x state matrix verifies every denied transition leaves durable state unchanged.",
    },
    # Verifier strength & controls
    "mutation": {
        "category": "verifier_strength",
        "evidence_type": "mutation",
        "compatible_adapters": ("mutation", "python_mutation", "calibration", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Green baseline + intentional mutants killed (>=1) + surviving mutants reported (infra crash != kill).",
    },
    "calibration": {
        "category": "verifier_strength",
        "evidence_type": "calibration",
        "compatible_adapters": ("calibration", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Positive control passes and negative control fails for the expected defect class.",
    },
    "negative_control": {
        "category": "verifier_strength",
        "evidence_type": "calibration",
        "compatible_adapters": ("calibration", "mutation", "python_mutation", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Intentional defect is caught by the verifier for the expected reason (not setup/infra crash).",
    },
    # UI & Browser
    "browser_e2e": {
        "category": "ui",
        "evidence_type": "stateful",
        "compatible_adapters": ("browser", "journey", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Real headless browser executes UI interactions and asserts resulting state/DOM effects.",
    },
    "journey": {
        "category": "ui",
        "evidence_type": "stateful",
        "compatible_adapters": ("journey", "browser", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Multi-step user journey executes real UI actions and effect assertions across roles/viewports.",
    },
    "visual": {
        "category": "ui",
        "evidence_type": "example",
        "compatible_adapters": ("visual", "browser", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Rendered screenshot comparison passes pixel/layout diff thresholds.",
    },
    "accessibility": {
        "category": "ui",
        "evidence_type": "example",
        "compatible_adapters": ("browser", "journey", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Headless browser accessibility audit reports zero critical/serious violations.",
    },
    # Formal methods
    "model_replay": {
        "category": "formal",
        "evidence_type": "model_and_code",
        "compatible_adapters": ("tlc",),
        "strong_proof": True,
        "default_exit_criteria": "Check every mapped action and match enabledness and state after every step.",
    },
    "tlc": {
        "category": "formal",
        "evidence_type": "bounded_exploration",
        "compatible_adapters": ("tlc", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "TLC explores non-empty reachable state space within declared bounds with 0 invariant violations.",
    },
    "z3": {
        "category": "formal",
        "evidence_type": "smt",
        "compatible_adapters": ("z3", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Z3 solver returns exact UNSAT for negated safety property (and SAT for positive control).",
    },
    "lean": {
        "category": "formal",
        "evidence_type": "model_proof",
        "compatible_adapters": ("lean", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Lean compiles proof with 0 sorry/admit/axiom shortcuts and rejects negative control proof.",
    },
    # Independent reviews
    "spec_review": {
        "category": "review",
        "evidence_type": "review",
        "compatible_adapters": ("review", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Independent spec review completes with zero unresolved blocking gaps or ambiguities.",
    },
    "code_review": {
        "category": "review",
        "evidence_type": "review",
        "compatible_adapters": ("review", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Independent read-only code review completes with all blocking findings fixed and re-verified.",
    },
    "adversarial_review": {
        "category": "review",
        "evidence_type": "review",
        "compatible_adapters": ("review", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Adversarial reviewer attempts to break invariants/PASS conditions and all findings are resolved.",
    },
}

# Aliases mapping obligations/evidence_types method tokens to catalog keys
_METHOD_TOKEN_ALIASES: dict[str, str] = {
    "browser": "browser_e2e",
    "fault": "fault_injection",
    "mutation_matrix": "mutation",
    "review": "code_review",
    "model_checking": "tlc",
    "smt": "z3",
    "theorem_proving": "lean",
    "examples": "unit",
    "example": "unit",
}

_STRONG_METHODS = frozenset(
    {k for k, v in METHOD_CATALOG.items() if v["strong_proof"]}
    | {"browser", "fault", "mutation_matrix", "review", "model_checking", "smt", "theorem_proving"}
)

_INFRA_CRASH_TOKENS = frozenset(
    {
        "SyntaxError",
        "IndentationError",
        "TabError",
        "ImportError",
        "ModuleNotFoundError",
        "NameError",
        "SetupError",
        "SetupCrash",
        "setup_crash",
        "infra_error",
        "compile_error",
        "import_error",
    }
)

# Forbidden N/A excuses (English + Vietnamese)
_FORBIDDEN_NA_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "missing_tool_not_valid_na",
        re.compile(
            r"\b(missing\s+tool|tool\s+(is\s+)?(missing|not\s+installed|unavailable)|no\s+tool|not\s+installed|cannot\s+install|thi[eế]u\s+tool|kh[oô]ng\s+c[oó]\s+tool|ch[uư]a\s+c[aà]i)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "out_of_time_not_valid_na",
        re.compile(
            r"\b(out\s+of\s+time|no\s+time|time\s+(limit|constraint|budget)|too\s+slow|deadline|h[eế]t\s+th[oờ]i\s+gian|kh[oô]ng\s+[dđ][uủ]\s+th[oờ]i\s+gian)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "agent_unfamiliar_not_valid_na",
        re.compile(
            r"\b((agent\s+)?(doesn'?t|does\s+not|don'?t|do\s+not)\s+know\s+how|unfamiliar|don'?t\s+know\s+this\s+tool|too\s+hard|kh[oô]ng\s+bi[eế]t\s+d[uù]ng)\b",
            re.IGNORECASE,
        ),
    ),
)

_WEAK_ORACLE_RE = re.compile(
    r"^\s*(same\s+(function|code|implementation|helper|driver|sut)|implementation\s+itself|sut(_self)?|self(_judg(e|ing))?|none|n/?a|tbd|todo|auto)\s*$",
    re.IGNORECASE,
)
_SELF_JUDGING_RE = re.compile(
    r"\b(self[-_ ]?judg(?:e|ing)|same[-_ ]?(?:function|code|implementation|helper|driver|sut)|sut[-_ ]?self|implementation\s+itself)\b",
    re.IGNORECASE,
)

_CUSTOM_DECLARATION_FIELDS = (
    "claim",
    "assumptions",
    "observables",
    "independent_checker",
    "positive_controls",
    "negative_controls",
    "scope",
    "uncovered_limits",
    "artifact_kind",
    "exit_criteria",
)

_NARROW_SCOPES = frozenset({"changed", "diff", "partial", "docs_only", "unit_only", "subset"})

# Multi-stack integration matrix with explicit verification levels
STACK_ADAPTER_MATRIX: dict[str, dict[str, Any]] = {
    "python": {
        "stack": "python",
        "verification_level": "end_to_end",
        "tools": {
            "unit": {
                "tool": "pytest",
                "adapter": "junit",
                "install": "indraloom setup --full --apply",
                "run": "pytest -q",
            },
            "property": {
                "tool": "hypothesis",
                "adapter": "property",
                "install": "indraloom setup --full --apply",
                "run": "pytest -q --hypothesis-show-statistics",
            },
            "stateful": {
                "tool": "hypothesis",
                "adapter": "stateful",
                "install": "indraloom setup --full --apply",
                "run": "pytest -q --hypothesis-show-statistics",
            },
            "mutation": {
                "tool": "python_mutation",
                "adapter": "python_mutation",
                "install": "indraloom setup --full --apply",
                "run": "indraloom verify",
            },
            "browser_e2e": {
                "tool": "playwright",
                "adapter": "browser",
                "install": "indraloom setup --full --apply",
                "run": "indraloom verify",
            },
            "journey": {
                "tool": "playwright",
                "adapter": "journey",
                "install": "indraloom setup --full --apply",
                "run": "indraloom verify",
            },
        },
    },
    "typescript": {
        "stack": "typescript",
        "verification_level": "end_to_end",
        "tools": {
            "unit": {"tool": "vitest", "adapter": "junit", "install": "npm ci", "run": "npx vitest run"},
            "property": {
                "tool": "fast-check",
                "adapter": "plugin",
                "install": "npm install -D vitest fast-check",
                "run": "npx vitest run",
            },
            "stateful": {
                "tool": "fast-check",
                "adapter": "plugin",
                "install": "npm install -D vitest fast-check",
                "run": "npx vitest run",
            },
            "mutation": {
                "tool": "stryker",
                "adapter": "plugin",
                "install": "npm install -D @stryker-mutator/core @stryker-mutator/vitest-runner",
                "run": "npx stryker run",
            },
            "browser_e2e": {
                "tool": "playwright",
                "adapter": "journey",
                "install": "npm install -D @playwright/test && npx playwright install chromium",
                "run": "npx playwright test",
            },
            "journey": {
                "tool": "playwright",
                "adapter": "journey",
                "install": "npm install -D @playwright/test && npx playwright install chromium",
                "run": "npx playwright test",
            },
        },
    },
    "java": {
        "stack": "java",
        "verification_level": "verified_integration",
        "tools": {
            "unit": {"tool": "junit5", "adapter": "junit", "install": "mvn test-compile", "run": "mvn test"},
            "property": {
                "tool": "jqwik",
                "adapter": "plugin",
                "install": "Add net.jqwik:jqwik test dependency",
                "run": "mvn test",
            },
            "stateful": {
                "tool": "jqwik",
                "adapter": "plugin",
                "install": "Add net.jqwik:jqwik test dependency",
                "run": "mvn test",
            },
            "mutation": {
                "tool": "pit",
                "adapter": "plugin",
                "install": "Configure org.pitest:pitest-maven",
                "run": "mvn org.pitest:pitest-maven:mutationCoverage",
            },
        },
    },
    "rust": {
        "stack": "rust",
        "verification_level": "verified_integration",
        "tools": {
            "unit": {
                "tool": "cargo-test",
                "adapter": "plugin",
                "install": "rustup component add cargo",
                "run": "cargo test",
            },
            "property": {
                "tool": "proptest",
                "adapter": "plugin",
                "install": "cargo add --dev proptest",
                "run": "cargo test",
            },
            "stateful": {
                "tool": "proptest",
                "adapter": "plugin",
                "install": "cargo add --dev proptest",
                "run": "cargo test",
            },
            "mutation": {
                "tool": "cargo-mutants",
                "adapter": "plugin",
                "install": "cargo install cargo-mutants",
                "run": "cargo mutants --json",
            },
        },
    },
    "go": {
        "stack": "go",
        "verification_level": "verified_integration",
        "tools": {
            "unit": {
                "tool": "go-test",
                "adapter": "plugin",
                "install": "go mod download",
                "run": "go test ./...",
            },
            "property": {
                "tool": "go-fuzz",
                "adapter": "plugin",
                "install": "go mod download",
                "run": "go test -fuzz=Fuzz -fuzztime=10s ./...",
            },
            "concurrency": {
                "tool": "go-test-race",
                "adapter": "plugin",
                "install": "go mod download",
                "run": "go test -race -count=5 ./...",
            },
        },
    },
}


def _canonical_method(token: str) -> str:
    low = token.strip().lower()
    return _METHOD_TOKEN_ALIASES.get(low, low)


def _digest_json(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _diag(reason_code: str, field_path: str, expected: Any, observed: Any) -> dict[str, Any]:
    return {
        "reason_code": reason_code,
        "field_path": field_path,
        "expected": expected,
        "observed": observed,
    }


def _normalize_str_list(val: Any) -> list[str]:
    if isinstance(val, str):
        s = val.strip()
        return [s] if s else []
    if isinstance(val, (list, tuple, set)):
        out: list[str] = []
        for item in val:
            if isinstance(item, str) and item.strip():
                out.append(item.strip())
        return out
    return []


def _norm_prop(token: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(token).strip().lower()).strip("_")


def is_known_or_custom_method(
    method_name: str, *, custom_methods: dict[str, dict[str, Any]] | None = None
) -> bool:
    """Return True if method_name is in METHOD_CATALOG, an alias, or a declared custom method."""
    if not isinstance(method_name, str) or not method_name.strip():
        return False
    raw = method_name.strip()
    canon = _canonical_method(raw)
    if canon in METHOD_CATALOG:
        return True
    if custom_methods:
        if raw in custom_methods or canon in custom_methods:
            return True
        low_keys = {str(k).strip().lower() for k in custom_methods if isinstance(k, str)}
        if raw.lower() in low_keys or canon in low_keys:
            return True
    return False


def evaluate_custom_method_recognition(
    method_name: str,
    custom_meta: dict[str, Any] | None,
    *,
    required_properties: list[str] | set[str] | tuple[str, ...] | None = None,
    evidence: dict[str, Any] | None = None,
    trust_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a custom method declaration, property recognition, and trust policy compliance.

    Distinguishes:
    - ``declared``: valid declaration schema (claim, assumptions, observables, independent_checker/oracle,
      positive_controls, negative_controls, scope, uncovered_limits, artifact_kind, exit_criteria)
    - ``recognized``: satisfies required observables/properties, independence from SUT self-judging,
      positive/negative controls, scope, uncovered_limits, and trust_policy (if applicable)
    - ``unsupported_evidence``: preserves artifact and reports exact missing observations, missing
      trusted verifier, and trust_policy registration steps without ever auto-executing untrusted plugins.
    """
    mname = str(method_name or "").strip()
    diagnostics: list[dict[str, Any]] = []
    reasons: list[str] = []
    missing_decl: list[str] = []
    missing_obs: list[str] = []
    missing_trusted_verifier: str | None = None
    preserved_artifact: Any = None
    artifact_preserved = False

    if isinstance(evidence, dict):
        artifact_preserved = True
        preserved_artifact = {
            k: evidence[k]
            for k in ("id", "kind", "status", "artifact_ref", "artifact_digest", "summary", "checker")
            if k in evidence
        } or dict(evidence)

    if not mname:
        diagnostics.append(_diag("invalid_custom_method_name", "method_name", "nonblank string", method_name))
        return {
            "method": method_name,
            "status": "unsupported_evidence",
            "declared": False,
            "recognized": False,
            "unsupported_evidence": True,
            "auto_executed": False,
            "missing_declaration_fields": list(_CUSTOM_DECLARATION_FIELDS),
            "missing_observations": [],
            "missing_trusted_verifier": "valid method declaration",
            "how_to_register": "Provide a complete custom_methods declaration with independent_checker and observables.",
            "registration_guidance": "Provide a complete custom_methods declaration with independent_checker and observables.",
            "preserved_artifact": preserved_artifact,
            "artifact_preserved": artifact_preserved,
            "reasons": ["invalid_custom_method_name"],
            "diagnostics": diagnostics,
        }

    if not isinstance(custom_meta, dict):
        reasons.append("undeclared_custom_method")
        diagnostics.append(
            _diag(
                "undeclared_custom_method",
                f"custom_methods.{mname}",
                "custom method declaration object",
                type(custom_meta).__name__,
            )
        )
        how_reg = (
            f"Declare {mname!r} in verification_plan.custom_methods with claim, assumptions, observables, "
            "independent_checker, positive_controls, negative_controls, scope, uncovered_limits, "
            "artifact_kind, and exit_criteria, and register its verifier in trust_policy.trusted_verifiers."
        )
        return {
            "method": mname,
            "status": "unsupported_evidence",
            "declared": False,
            "recognized": False,
            "unsupported_evidence": True,
            "auto_executed": False,
            "missing_declaration_fields": list(_CUSTOM_DECLARATION_FIELDS),
            "missing_observations": [_norm_prop(p) for p in (required_properties or [])],
            "missing_trusted_verifier": mname,
            "how_to_register": how_reg,
            "registration_guidance": how_reg,
            "preserved_artifact": preserved_artifact,
            "artifact_preserved": artifact_preserved,
            "reasons": reasons,
            "diagnostics": diagnostics,
        }

    # Check declaration schema (supporting legacy `oracle` alias for `independent_checker`)
    claim = custom_meta.get("claim")
    if not isinstance(claim, str) or not claim.strip():
        missing_decl.append("claim")
        diagnostics.append(
            _diag("missing_declaration_field", f"custom_methods.{mname}.claim", "nonblank string", claim)
        )

    assumptions = _normalize_str_list(custom_meta.get("assumptions"))
    if not assumptions:
        missing_decl.append("assumptions")
        diagnostics.append(
            _diag(
                "missing_declaration_field",
                f"custom_methods.{mname}.assumptions",
                "non-empty list",
                custom_meta.get("assumptions"),
            )
        )

    raw_obs = custom_meta.get("observables", custom_meta.get("observable"))
    observables = _normalize_str_list(raw_obs)
    if not observables:
        missing_decl.append("observables")
        diagnostics.append(
            _diag(
                "missing_declaration_field", f"custom_methods.{mname}.observables", "non-empty list", raw_obs
            )
        )

    checker_val = custom_meta.get("independent_checker")
    if not (isinstance(checker_val, str) and checker_val.strip()):
        checker_val = custom_meta.get("oracle")
    checker_clean = checker_val.strip() if isinstance(checker_val, str) else ""
    self_judging_declared = (
        custom_meta.get("self_judging") is True
        or custom_meta.get("independent") is False
        or not checker_clean
        or bool(_WEAK_ORACLE_RE.match(checker_clean))
        or bool(_SELF_JUDGING_RE.match(checker_clean))
    )
    if not checker_clean:
        missing_decl.append("independent_checker")
        diagnostics.append(
            _diag(
                "missing_declaration_field",
                f"custom_methods.{mname}.independent_checker",
                "nonblank independent checker/oracle",
                checker_val,
            )
        )
    elif self_judging_declared:
        reasons.append("self_judging_checker_forbidden")
        diagnostics.append(
            _diag(
                "self_judging_checker_forbidden",
                f"custom_methods.{mname}.independent_checker",
                "checker independent of SUT implementation",
                checker_clean,
            )
        )

    pos_ctrls = _normalize_str_list(custom_meta.get("positive_controls"))
    if not pos_ctrls:
        missing_decl.append("positive_controls")
        diagnostics.append(
            _diag(
                "missing_declaration_field",
                f"custom_methods.{mname}.positive_controls",
                "non-empty list",
                custom_meta.get("positive_controls"),
            )
        )

    neg_ctrls = _normalize_str_list(custom_meta.get("negative_controls"))
    if not neg_ctrls:
        missing_decl.append("negative_controls")
        diagnostics.append(
            _diag(
                "missing_declaration_field",
                f"custom_methods.{mname}.negative_controls",
                "non-empty list",
                custom_meta.get("negative_controls"),
            )
        )

    scope_val = custom_meta.get("scope")
    scope_ok = (isinstance(scope_val, str) and bool(scope_val.strip())) or (
        isinstance(scope_val, dict) and bool(scope_val)
    )
    if not scope_ok:
        missing_decl.append("scope")
        diagnostics.append(
            _diag(
                "missing_declaration_field",
                f"custom_methods.{mname}.scope",
                "nonblank string or object",
                scope_val,
            )
        )

    uncovered_limits = _normalize_str_list(custom_meta.get("uncovered_limits"))
    if not uncovered_limits:
        missing_decl.append("uncovered_limits")
        diagnostics.append(
            _diag(
                "missing_declaration_field",
                f"custom_methods.{mname}.uncovered_limits",
                "non-empty list or string",
                custom_meta.get("uncovered_limits"),
            )
        )

    for sfield in ("artifact_kind", "exit_criteria"):
        sval = custom_meta.get(sfield)
        if not isinstance(sval, str) or not sval.strip():
            missing_decl.append(sfield)
            diagnostics.append(
                _diag(
                    "missing_declaration_field", f"custom_methods.{mname}.{sfield}", "nonblank string", sval
                )
            )

    declared = (not missing_decl) and (not self_judging_declared)
    if missing_decl:
        reasons.append(f"incomplete_custom_declaration:{','.join(missing_decl)}")

    # Property / observable matching (NEVER match solely on "custom:*", popularity, or "stronger" labels)
    declared_obs_norm = {
        _norm_prop(x)
        for x in (
            observables
            + _normalize_str_list(custom_meta.get("properties"))
            + _normalize_str_list(custom_meta.get("required_properties"))
        )
        if _norm_prop(x)
    }
    req_props_norm = [_norm_prop(p) for p in (required_properties or []) if _norm_prop(p)]
    for rp in req_props_norm:
        if rp not in declared_obs_norm:
            missing_obs.append(rp)
            diagnostics.append(
                _diag(
                    "missing_required_observable",
                    f"custom_methods.{mname}.observables",
                    rp,
                    sorted(declared_obs_norm),
                )
            )
    if missing_obs:
        reasons.append(f"missing_required_observables:{','.join(missing_obs)}")

    # Evidence observation & independence validation (when evidence is supplied)
    evidence_failed = False
    if isinstance(evidence, dict):
        if evidence.get("status") != "pass":
            evidence_failed = True
            reasons.append("custom_checker_not_passing")
        det = evidence.get("details") if isinstance(evidence.get("details"), dict) else {}
        prov = det.get("provenance") if isinstance(det.get("provenance"), dict) else {}
        if (
            evidence.get("self_judging") is True
            or det.get("self_judging") is True
            or det.get("same_implementation") is True
            or prov.get("same_implementation") is True
            or det.get("independent_observer") is False
        ):
            evidence_failed = True
            reasons.append("evidence_self_judging_rejected")
            diagnostics.append(
                _diag(
                    "evidence_self_judging_rejected",
                    "evidence.details.independent_observer",
                    True,
                    False,
                )
            )

        ev_obs_tokens: set[str] = set()
        for src in (evidence, det, prov):
            if not isinstance(src, dict):
                continue
            for key in ("observed", "observables", "observations", "properties"):
                val = src.get(key)
                if isinstance(val, dict):
                    ev_obs_tokens.update(
                        _norm_prop(k) for k, v in val.items() if v is not None and v is not False
                    )
                else:
                    ev_obs_tokens.update(_norm_prop(x) for x in _normalize_str_list(val))
            for k, v in src.items():
                if v is not None and k not in (
                    "kind",
                    "status",
                    "summary",
                    "details",
                    "provenance",
                    "controls",
                ):
                    ev_obs_tokens.add(_norm_prop(k))

        target_props = req_props_norm or [_norm_prop(o) for o in observables if _norm_prop(o)]
        for tp in target_props:
            if tp not in ev_obs_tokens:
                if tp not in missing_obs:
                    missing_obs.append(tp)
                evidence_failed = True
                diagnostics.append(
                    _diag(
                        "missing_evidence_observation",
                        f"evidence.details.observed.{tp}",
                        tp,
                        sorted(ev_obs_tokens),
                    )
                )

        controls = prov.get("controls") if isinstance(prov.get("controls"), dict) else det.get("controls")
        if not isinstance(controls, dict):
            controls = evidence.get("controls") if isinstance(evidence.get("controls"), dict) else None
        if (
            not isinstance(controls, dict)
            or controls.get("positive") not in (True, "pass")
            or controls.get("negative") not in (True, "pass")
        ):
            evidence_failed = True
            reasons.append("missing_or_failed_controls_in_evidence")
            diagnostics.append(
                _diag(
                    "missing_or_failed_controls_in_evidence",
                    "evidence.details.controls",
                    {"positive": "pass", "negative": "pass"},
                    controls,
                )
            )

    # Trust policy / untrusted repo plugin checks (NEVER auto-execute untrusted repo plugins)
    tp_dict = trust_policy if isinstance(trust_policy, dict) else {}
    trusted_verifiers = {
        str(v).strip().lower()
        for v in _normalize_str_list(
            tp_dict.get("trusted_verifiers")
            or tp_dict.get("trusted_checkers")
            or tp_dict.get("trusted_plugins")
        )
    }
    trusted_digests = {str(v).strip().lower() for v in _normalize_str_list(tp_dict.get("trusted_digests"))}
    allow_repo_plugins = tp_dict.get("allow_repo_plugins") is True

    has_repo_plugin = bool(
        custom_meta.get("repo_plugin")
        or custom_meta.get("plugin_path")
        or custom_meta.get("auto_execute_plugin")
        or (isinstance(evidence, dict) and str(evidence.get("kind", "")).lower() == "plugin")
    )
    ev_checker = ""
    ev_digest = ""
    if isinstance(evidence, dict):
        det = evidence.get("details") if isinstance(evidence.get("details"), dict) else {}
        prov = det.get("provenance") if isinstance(det.get("provenance"), dict) else {}
        ev_checker = str(evidence.get("checker") or prov.get("checker") or checker_clean or "").strip()
        ev_digest = (
            str(
                evidence.get("verifier_digest")
                or prov.get("verifier_digest")
                or custom_meta.get("verifier_digest")
                or ""
            )
            .strip()
            .lower()
        )
    else:
        ev_checker = checker_clean
        ev_digest = str(custom_meta.get("verifier_digest") or "").strip().lower()

    ev_reported_only = bool(
        isinstance(evidence, dict)
        and str(
            evidence.get("source_mode") or (evidence.get("details") or {}).get("source_mode") or ""
        ).lower()
        == "reported"
    )
    checker_mismatch = bool(ev_checker and checker_clean and ev_checker.lower() != checker_clean.lower())
    if checker_mismatch:
        reasons.append("checker_mismatch")
        diagnostics.append(
            _diag(
                "checker_mismatch",
                "evidence.checker",
                checker_clean,
                ev_checker,
            )
        )

    verifier_trusted = False
    if checker_mismatch:
        verifier_trusted = False
    elif trusted_verifiers or trusted_digests:
        decl_trusted = (checker_clean.lower() in trusted_verifiers) if trusted_verifiers else False
        ev_trusted = (
            ((not ev_checker) or (ev_checker.lower() in trusted_verifiers)) if trusted_verifiers else False
        )
        digest_trusted = bool(ev_digest) and (ev_digest in trusted_digests)
        verifier_trusted = (decl_trusted and ev_trusted) or digest_trusted
    elif not has_repo_plugin and not ev_reported_only and not tp_dict.get("require_trusted_verifier"):
        verifier_trusted = True
    elif has_repo_plugin and allow_repo_plugins:
        verifier_trusted = True

    if has_repo_plugin and not verifier_trusted:
        missing_trusted_verifier = checker_clean or ev_checker or mname
        reasons.append("untrusted_repo_plugin_not_auto_executed")
        diagnostics.append(
            _diag(
                "untrusted_repo_plugin_not_auto_executed",
                "trust_policy.trusted_verifiers",
                "explicitly trusted verifier or digest in trust_policy",
                missing_trusted_verifier,
            )
        )
    elif (tp_dict or ev_reported_only or checker_mismatch) and not verifier_trusted:
        missing_trusted_verifier = checker_clean or ev_checker or mname
        reasons.append("missing_trusted_verifier")
        diagnostics.append(
            _diag(
                "missing_trusted_verifier",
                "trust_policy.trusted_verifiers",
                "registered trusted verifier",
                missing_trusted_verifier,
            )
        )

    recognized = bool(
        declared and not missing_obs and not evidence_failed and missing_trusted_verifier is None
    )
    unsupported = not recognized and (
        not declared or evidence is not None or missing_trusted_verifier is not None
    )
    status = "recognized" if recognized else ("unsupported_evidence" if unsupported else "declared")

    how_reg = None
    if not recognized:
        verifier_label = missing_trusted_verifier or checker_clean or "<verifier-id>"
        obs_part = f" Capture missing observables: {', '.join(missing_obs)}." if missing_obs else ""
        how_reg = (
            f"Register verifier {verifier_label!r} (with pinned SHA-256 digest) under "
            f"trust_policy.trusted_verifiers in indraloom.toml / assurance policy; "
            f"untrusted repo plugins are never auto-executed.{obs_part}"
        )

    return {
        "method": mname,
        "status": status,
        "declared": declared,
        "recognized": recognized,
        "unsupported_evidence": unsupported,
        "auto_executed": False,
        "claim": claim.strip() if isinstance(claim, str) else None,
        "independent_checker": checker_clean or None,
        "observables": observables,
        "scope": scope_val if scope_ok else None,
        "uncovered_limits": uncovered_limits,
        "missing_declaration_fields": missing_decl,
        "missing_observations": list(dict.fromkeys(missing_obs)),
        "missing_trusted_verifier": missing_trusted_verifier,
        "how_to_register": how_reg,
        "registration_guidance": how_reg,
        "preserved_artifact": preserved_artifact,
        "artifact_preserved": artifact_preserved,
        "reasons": list(dict.fromkeys(reasons)),
        "diagnostics": diagnostics,
    }


def get_stack_integration_schema(stack: str) -> dict[str, Any]:
    """Return the verified integration schema for a supported stack."""
    key = stack.strip().lower()
    aliases = {
        "py": "python",
        "ts": "typescript",
        "js": "typescript",
        "node": "typescript",
        "rs": "rust",
        "golang": "go",
    }
    key = aliases.get(key, key)
    if key not in STACK_ADAPTER_MATRIX:
        raise ValueError(f"Unsupported stack {stack!r}; supported: {sorted(STACK_ADAPTER_MATRIX)}")
    return dict(STACK_ADAPTER_MATRIX[key])


def validate_verification_plan(
    plan: dict[str, Any],
    *,
    mandatory_obligations: list[str] | set[str] | None = None,
    custom_methods: dict[str, dict[str, Any]] | None = None,
    trust_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a pre-code Verification Plan against Section 5 & v2.4 adaptive requirements.

    Checks:
    - Schema version, pre-code stage, and entry dispositions
      (required, recommended, alternative, not_applicable, unresolved)
    - Requirement -> invariant_id -> risk -> required/supplemental methods -> independent oracle
      -> tool/fixture/data/seed/bounds -> positive & negative controls -> artifact kind -> exit criteria
    - Custom method declaration and recognition (closes undeclared custom:* bypass)
    - Structural integrity: orphan requirements/dependencies, cyclic dependency bindings,
      duplicate/contradictory bindings, scope mismatches
    - Partial-missing guidance instead of forcing a full template rewrite
    - N/A entries have verifiable rationale and never use forbidden excuses
    - Mandatory obligations are never dropped, recommended-downgraded, or marked N/A
    """
    errors: list[str] = []
    warnings: list[str] = []
    diagnostics: list[dict[str, Any]] = []
    partial_guidance: list[dict[str, Any]] = []
    covered_methods: set[str] = set()
    covered_obligations: set[str] = set()
    recommended_obligations: set[str] = set()
    unresolved_obligations: set[str] = set()
    hard_blockers: list[str] = []
    recommended_items: list[dict[str, Any]] = []
    unresolved_items: list[dict[str, Any]] = []
    na_methods: set[str] = set()
    dispositions_summary: dict[str, list[str]] = {d: [] for d in sorted(_VALID_DISPOSITIONS)}

    def _add_err(
        reason_code: str, field_path: str, expected: Any, observed: Any, msg: str, hint: str | None = None
    ) -> None:
        errors.append(msg)
        diagnostics.append(_diag(reason_code, field_path, expected, observed))
        partial_guidance.append(
            {
                "field_path": field_path,
                "reason_code": reason_code,
                "expected": expected,
                "patch_hint": hint or f"Set {field_path} to {expected!r} without rewriting valid entries.",
            }
        )

    if not isinstance(plan, dict):
        diag = _diag("malformed_verification_plan", "verification_plan", "JSON object", type(plan).__name__)
        return {
            "valid": False,
            "errors": ["verification_plan must be a JSON object"],
            "warnings": [],
            "diagnostics": [diag],
            "partial_guidance": [
                {
                    "field_path": "verification_plan",
                    "reason_code": "malformed_verification_plan",
                    "expected": "JSON object",
                    "patch_hint": "Provide a verification_plan JSON object.",
                }
            ],
            "covered_methods": [],
            "covered_obligations": [],
            "na_methods": [],
            "dispositions": dispositions_summary,
            "hard_blockers": [],
            "recommended_items": [],
            "unresolved_items": [],
            "custom_method_recognition": {},
            "plan_digest": None,
        }

    if plan.get("schema") != VERIFICATION_PLAN_SCHEMA:
        _add_err(
            "invalid_schema",
            "schema",
            VERIFICATION_PLAN_SCHEMA,
            plan.get("schema"),
            f"schema must be {VERIFICATION_PLAN_SCHEMA!r} (got {plan.get('schema')!r})",
        )

    stage = plan.get("stage")
    if stage is not None and str(stage).strip().lower() not in (
        "pre_code",
        "design",
        "plan",
        "scope_approved",
    ):
        _add_err(
            "invalid_stage",
            "stage",
            "pre_code",
            stage,
            f"stage must be a pre-code stage (e.g. 'pre_code'), got {stage!r}",
        )

    plan_scope = str(plan.get("scope") or "").strip().lower()
    target_scope = str(plan.get("target_scope") or "").strip().lower()
    if plan_scope and target_scope and plan_scope != target_scope:
        if plan_scope in _NARROW_SCOPES and target_scope == "full":
            _add_err(
                "scope_mismatch",
                "scope",
                target_scope,
                plan_scope,
                f"scope_mismatch: plan scope {plan_scope!r} is narrower than target_scope {target_scope!r}",
            )

    declared_custom: dict[str, dict[str, Any]] = {}
    custom_recognition: dict[str, dict[str, Any]] = {}
    if isinstance(custom_methods, dict):
        for k, v in custom_methods.items():
            if isinstance(k, str) and k.strip() and isinstance(v, dict):
                declared_custom[k.strip().lower()] = v
    raw_custom = plan.get("custom_methods")
    if isinstance(raw_custom, dict):
        for cm_name, cm_meta in raw_custom.items():
            if not isinstance(cm_name, str) or not cm_name.strip() or not isinstance(cm_meta, dict):
                _add_err(
                    "invalid_custom_method",
                    f"custom_methods.{cm_name}",
                    "nonblank name mapped to object",
                    cm_meta,
                    f"custom_methods[{cm_name!r}] must map a nonblank name to an object",
                )
                continue
            oracle_val = cm_meta.get("independent_checker")
            if not (isinstance(oracle_val, str) and oracle_val.strip()):
                oracle_val = cm_meta.get("oracle")
            if not isinstance(oracle_val, str) or not oracle_val.strip():
                _add_err(
                    "missing_custom_method_field",
                    f"custom_methods.{cm_name}.oracle",
                    "nonblank independent checker / oracle",
                    oracle_val,
                    f"custom_methods[{cm_name!r}].oracle must be a nonblank string",
                )
            elif _WEAK_ORACLE_RE.match(oracle_val) or cm_meta.get("self_judging") is True:
                _add_err(
                    "self_judging_custom_method",
                    f"custom_methods.{cm_name}.oracle",
                    "independent checker",
                    oracle_val,
                    f"custom_methods[{cm_name!r}].oracle must be independent of SUT",
                )
            for req_field in ("artifact_kind", "exit_criteria"):
                val = cm_meta.get(req_field)
                if not isinstance(val, str) or not val.strip():
                    _add_err(
                        "missing_custom_method_field",
                        f"custom_methods.{cm_name}.{req_field}",
                        "nonblank string",
                        val,
                        f"custom_methods[{cm_name!r}].{req_field} must be a nonblank string",
                    )
            declared_custom[cm_name.strip().lower()] = cm_meta
            custom_recognition[cm_name.strip().lower()] = evaluate_custom_method_recognition(
                cm_name, cm_meta, trust_policy=trust_policy
            )

    entries = plan.get("entries")
    if not isinstance(entries, list) or not entries:
        _add_err(
            "empty_entries",
            "entries",
            "non-empty list of verification mappings",
            entries,
            "entries must be a non-empty list of requirement verification mappings",
        )
        entries = []

    mandatory_set = {str(x).strip() for x in (mandatory_obligations or []) if str(x).strip()}
    mandatory_methods_lower = {_canonical_method(x) for x in mandatory_set}

    seen_pair_keys: dict[tuple[str, str], int] = {}
    seen_entry_ids: dict[str, int] = {}
    entry_req_ids: set[str] = set()
    entry_inv_ids: set[str] = set()
    entry_key_to_idx: dict[str, int] = {}
    required_method_entries: set[str] = set()
    na_entry_methods: set[str] = set()
    obligation_dispositions: dict[str, set[str]] = {}

    for idx, entry in enumerate(entries):
        prefix = f"entries[{idx}]"
        if not isinstance(entry, dict):
            _add_err("malformed_entry", prefix, "object", type(entry).__name__, f"{prefix} must be an object")
            continue

        raw_disp = entry.get("disposition", "required")
        if not isinstance(raw_disp, str) or raw_disp.strip().lower() not in _VALID_DISPOSITIONS:
            _add_err(
                "invalid_disposition",
                f"{prefix}.disposition",
                sorted(_VALID_DISPOSITIONS),
                raw_disp,
                f"{prefix}.disposition must be one of {sorted(_VALID_DISPOSITIONS)} (got {raw_disp!r})",
            )
            disp = "required"
        else:
            disp = raw_disp.strip().lower()

        req_id_val = str(entry.get("requirement_id") or "").strip()
        inv_id_val = str(entry.get("invariant_id") or "").strip()
        explicit_id = str(entry.get("id") or entry.get("entry_id") or "").strip()
        entry_label = explicit_id or f"{req_id_val}:{inv_id_val}" or prefix
        dispositions_summary[disp].append(entry_label)

        if explicit_id:
            if explicit_id in seen_entry_ids:
                _add_err(
                    "duplicate_binding",
                    f"{prefix}.id",
                    "unique entry id",
                    explicit_id,
                    f"duplicate_binding: duplicate entry id {explicit_id!r} (also at entries[{seen_entry_ids[explicit_id]}])",
                )
            else:
                seen_entry_ids[explicit_id] = idx
            entry_key_to_idx.setdefault(explicit_id, idx)

        if req_id_val and inv_id_val:
            pair = (req_id_val, inv_id_val)
            if pair in seen_pair_keys:
                _add_err(
                    "duplicate_binding",
                    prefix,
                    "unique (requirement_id, invariant_id) binding",
                    list(pair),
                    f"duplicate_binding: duplicate ({req_id_val!r}, {inv_id_val!r}) also at entries[{seen_pair_keys[pair]}]",
                )
            else:
                seen_pair_keys[pair] = idx
        if req_id_val:
            entry_req_ids.add(req_id_val)
            entry_key_to_idx.setdefault(req_id_val, idx)
        if inv_id_val:
            entry_inv_ids.add(inv_id_val)
            entry_key_to_idx.setdefault(inv_id_val, idx)

        ob_ids = entry.get("obligation_ids", [])
        valid_entry_obs: list[str] = []
        if isinstance(ob_ids, list):
            for oid in ob_ids:
                if isinstance(oid, str) and oid.strip():
                    clean_oid = oid.strip()
                    valid_entry_obs.append(clean_oid)
                    entry_key_to_idx.setdefault(clean_oid, idx)
                    obligation_dispositions.setdefault(clean_oid, set()).add(disp)

        if disp == "not_applicable":
            na_rat = entry.get("rationale")
            for oid in valid_entry_obs:
                if oid in mandatory_set or _canonical_method(oid) in mandatory_methods_lower:
                    _add_err(
                        "mandatory_obligation_na_forbidden",
                        f"{prefix}.disposition",
                        "required or alternative",
                        "not_applicable",
                        f"{prefix}: cannot mark mandatory obligation {oid!r} as not_applicable",
                    )
            if not isinstance(na_rat, str) or len(na_rat.strip()) < 10:
                _add_err(
                    "missing_na_rationale",
                    f"{prefix}.rationale",
                    "verifiable explanation (>=10 chars)",
                    na_rat,
                    f"{prefix}.rationale must be a verifiable explanation (>=10 chars) when disposition='not_applicable'",
                )
            else:
                for code, pat in _FORBIDDEN_NA_PATTERNS:
                    if pat.search(na_rat):
                        _add_err(
                            code,
                            f"{prefix}.rationale",
                            "verifiable technical exclusion rationale",
                            na_rat,
                            f"{prefix}.rationale rejected ({code}): {na_rat!r}",
                        )
            for m in entry.get("required_methods") or []:
                if isinstance(m, str) and m.strip():
                    cm = _canonical_method(m)
                    na_methods.add(cm)
                    na_entry_methods.add(cm)
            continue

        for req_str in ("requirement_id", "invariant_id", "artifact_kind", "exit_criteria"):
            val = entry.get(req_str)
            if not isinstance(val, str) or not val.strip():
                _add_err(
                    "missing_required_field",
                    f"{prefix}.{req_str}",
                    "nonblank string",
                    val,
                    f"{prefix}.{req_str} is required and must be a nonblank string",
                )

        risk = entry.get("risk")
        if not isinstance(risk, str) or risk.strip().lower() not in _VALID_RISKS:
            _add_err(
                "invalid_risk",
                f"{prefix}.risk",
                sorted(_VALID_RISKS),
                risk,
                f"{prefix}.risk must be one of {sorted(_VALID_RISKS)} (got {risk!r})",
            )
            risk_low = ""
        else:
            risk_low = risk.strip().lower()

        oracle = entry.get("independent_oracle")
        if not isinstance(oracle, str) or not oracle.strip():
            _add_err(
                "missing_independent_oracle",
                f"{prefix}.independent_oracle",
                "nonblank independent oracle description",
                oracle,
                f"{prefix}.independent_oracle is required and must be a nonblank string",
            )
        elif _WEAK_ORACLE_RE.match(oracle):
            _add_err(
                "weak_or_self_judging_oracle",
                f"{prefix}.independent_oracle",
                "oracle independent of SUT implementation",
                oracle,
                f"{prefix}.independent_oracle must be independent of the implementation (got {oracle!r})",
            )

        req_methods = entry.get("required_methods")
        if not isinstance(req_methods, list) or not req_methods:
            _add_err(
                "missing_required_methods",
                f"{prefix}.required_methods",
                "non-empty list of known or declared custom methods",
                req_methods,
                f"{prefix}.required_methods must be a non-empty list of verification methods",
            )
        else:
            for m_idx, m in enumerate(req_methods):
                if not isinstance(m, str) or not is_known_or_custom_method(m, custom_methods=declared_custom):
                    _add_err(
                        "unknown_or_undeclared_method",
                        f"{prefix}.required_methods[{m_idx}]",
                        "method in METHOD_CATALOG or declared in custom_methods",
                        m,
                        f"{prefix}.required_methods contains unknown method {m!r}",
                        hint=f"Replace {m!r} with a catalog method or declare it under custom_methods with independent_checker and observables.",
                    )
                else:
                    cm = _canonical_method(m)
                    if disp in ("required", "alternative"):
                        covered_methods.add(cm)
                        required_method_entries.add(cm)

        supp_methods = entry.get("supplemental_methods", [])
        if not isinstance(supp_methods, list):
            _add_err(
                "invalid_supplemental_methods",
                f"{prefix}.supplemental_methods",
                "list of verification methods",
                supp_methods,
                f"{prefix}.supplemental_methods must be a list when provided",
            )
        else:
            for m_idx, m in enumerate(supp_methods):
                if not isinstance(m, str) or not is_known_or_custom_method(m, custom_methods=declared_custom):
                    if (
                        isinstance(m, str)
                        and m.strip().lower().startswith("custom:")
                        and len(m.strip()) > len("custom:")
                        and declared_custom
                    ):
                        warnings.append(
                            f"{prefix}.supplemental_methods uses undeclared custom method {m!r}; declare in custom_methods for recognition"
                        )
                        custom_recognition.setdefault(
                            m.strip().lower(),
                            evaluate_custom_method_recognition(m, None, trust_policy=trust_policy),
                        )
                        if disp in ("required", "alternative"):
                            covered_methods.add(_canonical_method(m))
                    else:
                        _add_err(
                            "unknown_or_undeclared_method",
                            f"{prefix}.supplemental_methods[{m_idx}]",
                            "method in METHOD_CATALOG or declared in custom_methods",
                            m,
                            f"{prefix}.supplemental_methods contains unknown method {m!r}",
                        )
                else:
                    if disp in ("required", "alternative"):
                        covered_methods.add(_canonical_method(m))

        tool_spec = entry.get("tool_spec")
        if not isinstance(tool_spec, dict):
            _add_err(
                "missing_tool_spec",
                f"{prefix}.tool_spec",
                "object with tool, fixture, data, and seed/bounds",
                tool_spec,
                f"{prefix}.tool_spec must be an object with tool, fixture, data, and seed/bounds",
            )
        else:
            for tk in ("tool", "fixture", "data"):
                tv = tool_spec.get(tk)
                if not isinstance(tv, str) or not tv.strip():
                    _add_err(
                        "missing_tool_spec_field",
                        f"{prefix}.tool_spec.{tk}",
                        "nonblank string",
                        tv,
                        f"{prefix}.tool_spec.{tk} must be a nonblank string",
                    )
            if tool_spec.get("seed") is None and tool_spec.get("bounds") is None:
                _add_err(
                    "missing_tool_spec_bounds",
                    f"{prefix}.tool_spec",
                    "seed and/or bounds",
                    tool_spec,
                    f"{prefix}.tool_spec must specify 'seed' and/or 'bounds'",
                )

        for ctrl_key in ("positive_controls", "negative_controls"):
            ctrls = entry.get(ctrl_key)
            if (
                not isinstance(ctrls, list)
                or not ctrls
                or not all(isinstance(c, str) and c.strip() for c in ctrls)
            ):
                _add_err(
                    f"missing_{ctrl_key}",
                    f"{prefix}.{ctrl_key}",
                    "non-empty list of nonblank control descriptions",
                    ctrls,
                    f"{prefix}.{ctrl_key} must be a non-empty list of nonblank control descriptions",
                )

        # Scope mismatch checks per entry
        entry_scope = str(entry.get("scope") or "").strip().lower()
        if plan_scope in _NARROW_SCOPES and (
            entry_scope == "full" or entry.get("requires_full_scope") is True
        ):
            _add_err(
                "scope_mismatch",
                f"{prefix}.scope",
                "full",
                plan_scope,
                f"scope_mismatch: {prefix} requires 'full' scope but plan scope is {plan_scope!r}",
            )
        eff_scope = entry_scope or plan_scope
        if eff_scope == "docs_only":
            req_canon = {
                _canonical_method(m)
                for m in (req_methods if isinstance(req_methods, list) else [])
                if isinstance(m, str)
            }
            non_doc_methods = req_canon & {
                "stateful",
                "fault_injection",
                "concurrency",
                "tlc",
                "z3",
                "lean",
                "mutation",
                "property",
            }
            if risk_low in ("high", "critical") or non_doc_methods:
                _add_err(
                    "scope_mismatch",
                    f"{prefix}.scope",
                    "full or project scope matching risk/methods",
                    eff_scope,
                    f"scope_mismatch: {prefix} has scope 'docs_only' incompatible with risk={risk_low!r} or methods={sorted(non_doc_methods)}",
                )

        # Disposition accounting: recommended NEVER becomes a hard blocker without policy/risk basis
        explicit_basis = bool(entry.get("policy_basis") or entry.get("risk_basis"))
        has_policy_or_risk_basis = explicit_basis or any(oid in mandatory_set for oid in valid_entry_obs)
        if disp == "recommended":
            for oid in valid_entry_obs:
                recommended_obligations.add(oid)
                if oid in mandatory_set:
                    _add_err(
                        "mandatory_obligation_downgraded_to_recommended",
                        f"{prefix}.disposition",
                        "required",
                        "recommended",
                        f"{prefix}: cannot downgrade mandatory obligation {oid!r} to 'recommended'",
                    )
            recommended_items.append(
                {
                    "entry": entry_label,
                    "obligation_ids": valid_entry_obs,
                    "hard_blocker": explicit_basis,
                }
            )
        elif disp == "unresolved":
            for oid in valid_entry_obs:
                unresolved_obligations.add(oid)
            unresolved_items.append({"entry": entry_label, "obligation_ids": valid_entry_obs})
        else:
            for oid in valid_entry_obs:
                covered_obligations.add(oid)
                if oid in mandatory_set or has_policy_or_risk_basis:
                    hard_blockers.append(oid)

    # Structural check 1: Orphan requirements / invariants / dependencies
    declared_reqs_raw = plan.get("requirements")
    declared_req_ids: set[str] = set()
    if isinstance(declared_reqs_raw, list):
        for r in declared_reqs_raw:
            rid = (
                r.strip()
                if isinstance(r, str)
                else (str(r.get("id") or "").strip() if isinstance(r, dict) else "")
            )
            if rid:
                declared_req_ids.add(rid)
        for rid in sorted(declared_req_ids - entry_req_ids):
            _add_err(
                "orphan_requirement",
                "requirements",
                f"verification entry referencing {rid!r}",
                sorted(entry_req_ids),
                f"orphan_requirement:{rid}: declared requirement has no verification plan entry",
            )
        for rid in sorted(entry_req_ids - declared_req_ids):
            _add_err(
                "unknown_requirement_ref",
                "entries[].requirement_id",
                sorted(declared_req_ids),
                rid,
                f"unknown_requirement_ref:{rid}: entry references undeclared requirement",
            )

    declared_invs_raw = plan.get("invariants")
    if isinstance(declared_invs_raw, list):
        declared_inv_ids = {
            (
                i.strip()
                if isinstance(i, str)
                else (str(i.get("id") or "").strip() if isinstance(i, dict) else "")
            )
            for i in declared_invs_raw
        } - {""}
        for iid in sorted(declared_inv_ids - entry_inv_ids):
            _add_err(
                "orphan_invariant",
                "invariants",
                f"verification entry referencing {iid!r}",
                sorted(entry_inv_ids),
                f"orphan_invariant:{iid}: declared invariant has no verification plan entry",
            )

    # Structural check 2: Cyclic dependency bindings & orphan dependencies
    dep_graph: dict[int, list[int]] = {
        idx: [] for idx in range(len(entries)) if isinstance(entries[idx], dict)
    }
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        raw_deps = entry.get("depends_on") if "depends_on" in entry else entry.get("needs", [])
        if raw_deps is None:
            raw_deps = []
        if not isinstance(raw_deps, list):
            _add_err(
                "invalid_dependency_binding",
                f"entries[{idx}].depends_on",
                "list of entry/invariant/requirement IDs",
                raw_deps,
                f"entries[{idx}].depends_on must be a list",
            )
            continue
        for dep in raw_deps:
            if not isinstance(dep, str) or not dep.strip():
                continue
            dep_clean = dep.strip()
            if dep_clean in entry_key_to_idx:
                target_idx = entry_key_to_idx[dep_clean]
                if target_idx == idx:
                    _add_err(
                        "cyclic_dependency_binding",
                        f"entries[{idx}].depends_on",
                        "acyclic dependency graph",
                        [dep_clean, dep_clean],
                        f"cyclic_dependency_binding: self-dependency on {dep_clean!r}",
                    )
                else:
                    dep_graph[idx].append(target_idx)
            elif dep_clean not in declared_req_ids:
                _add_err(
                    "orphan_dependency",
                    f"entries[{idx}].depends_on",
                    "existing entry, invariant, requirement, or obligation ID",
                    dep_clean,
                    f"orphan_dependency:{dep_clean}: dependency target does not exist in verification plan",
                )

    if dep_graph:
        try:
            list(TopologicalSorter(dep_graph).static_order())
        except CycleError as exc:
            cycle_nodes = exc.args[1] if len(exc.args) > 1 else []
            _add_err(
                "cyclic_dependency_binding",
                "entries[].depends_on",
                "acyclic dependency graph",
                cycle_nodes,
                f"cyclic_dependency_binding: cycle detected across plan entries {cycle_nodes!r}",
            )

    # Structural check 3: Contradictory dispositions across obligations
    for oid, disps in sorted(obligation_dispositions.items()):
        if "not_applicable" in disps and ("required" in disps or "alternative" in disps):
            _add_err(
                "contradictory_binding",
                "entries[].obligation_ids",
                "consistent disposition per obligation",
                {oid: sorted(disps)},
                f"contradictory_binding:{oid}: marked both required/alternative and not_applicable",
            )

    # Validate top-level N/A entries
    na_list = plan.get("not_applicable", [])
    if not isinstance(na_list, list):
        _add_err(
            "invalid_not_applicable",
            "not_applicable",
            "list of {method, rationale}",
            na_list,
            "not_applicable must be a list when provided",
        )
        na_list = []

    seen_na: dict[str, str] = {}
    for idx, item in enumerate(na_list):
        prefix = f"not_applicable[{idx}]"
        if not isinstance(item, dict):
            _add_err(
                "malformed_not_applicable",
                prefix,
                "object with 'method' and 'rationale'",
                item,
                f"{prefix} must be an object with 'method' and 'rationale'",
            )
            continue
        method = item.get("method")
        rationale = item.get("rationale")
        if not isinstance(method, str) or not method.strip():
            _add_err(
                "missing_na_method",
                f"{prefix}.method",
                "nonblank string",
                method,
                f"{prefix}.method must be a nonblank string",
            )
            continue
        canon_m = _canonical_method(method)
        na_methods.add(canon_m)

        if canon_m in required_method_entries:
            _add_err(
                "contradictory_binding",
                f"{prefix}.method",
                "method not already in entries[].required_methods",
                method,
                f"contradictory_binding:{method}: cannot be both in required_methods and not_applicable",
            )
        if canon_m in seen_na and isinstance(rationale, str) and seen_na[canon_m] != rationale.strip():
            _add_err(
                "contradictory_binding",
                f"{prefix}.method",
                "single consistent N/A rationale per method",
                method,
                f"contradictory_binding:not_applicable:{method}",
            )
        elif isinstance(rationale, str):
            seen_na[canon_m] = rationale.strip()

        if method.strip() in mandatory_set or canon_m in mandatory_methods_lower:
            _add_err(
                "mandatory_obligation_na_forbidden",
                f"{prefix}.method",
                "non-mandatory method",
                method,
                f"{prefix}: cannot mark mandatory obligation/method {method!r} as not_applicable",
            )

        if not isinstance(rationale, str) or len(rationale.strip()) < 10:
            _add_err(
                "missing_na_rationale",
                f"{prefix}.rationale",
                "verifiable explanation (>=10 chars)",
                rationale,
                f"{prefix}.rationale must be a verifiable explanation (>=10 chars)",
            )
            continue
        for code, pat in _FORBIDDEN_NA_PATTERNS:
            if pat.search(rationale):
                _add_err(
                    code,
                    f"{prefix}.rationale",
                    "verifiable technical exclusion rationale",
                    rationale,
                    f"{prefix}.rationale rejected ({code}): {rationale!r}",
                )

    for cm in sorted(required_method_entries & na_entry_methods):
        _add_err(
            "contradictory_binding",
            "entries[].disposition",
            "consistent method disposition",
            cm,
            f"contradictory_binding:{cm}: method appears in both required and not_applicable entries",
        )

    # Ensure no mandatory obligations were silently dropped or left unresolved
    for mob in sorted(mandatory_set):
        canon_mob = _canonical_method(mob)
        if mob not in covered_obligations and canon_mob not in covered_methods:
            if mob in unresolved_obligations:
                _add_err(
                    "mandatory_obligation_unresolved",
                    "entries[].disposition",
                    "required or alternative",
                    "unresolved",
                    f"mandatory_obligation_unresolved:{mob}",
                )
            elif mob not in recommended_obligations:
                _add_err(
                    "mandatory_obligation_dropped",
                    "entries[].obligation_ids",
                    f"include {mob!r} in a verification plan entry",
                    sorted(covered_obligations),
                    f"mandatory_obligation_dropped:{mob}",
                )

    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "diagnostics": diagnostics,
        "partial_guidance": partial_guidance,
        "covered_methods": sorted(covered_methods),
        "covered_obligations": sorted(covered_obligations),
        "na_methods": sorted(na_methods),
        "dispositions": dispositions_summary,
        "hard_blockers": sorted(set(hard_blockers)),
        "recommended_items": recommended_items,
        "unresolved_items": unresolved_items,
        "custom_method_recognition": custom_recognition,
        "plan_digest": _digest_json(plan) if not errors else None,
    }


def _entry_key(entry: dict[str, Any], idx: int) -> str:
    if isinstance(entry.get("id"), str) and entry["id"].strip():
        return entry["id"].strip()
    if isinstance(entry.get("entry_id"), str) and entry["entry_id"].strip():
        return entry["entry_id"].strip()
    req = str(entry.get("requirement_id") or "").strip()
    inv = str(entry.get("invariant_id") or "").strip()
    if req and inv:
        return f"{req}::{inv}"
    return inv or req or f"entry:{idx}"


def _entry_claim_tokens(entry: dict[str, Any], key: str) -> set[str]:
    tokens: set[str] = {key}
    for f in ("id", "entry_id", "requirement_id", "invariant_id"):
        v = entry.get(f)
        if isinstance(v, str) and v.strip():
            tokens.add(v.strip())
    for oid in entry.get("obligation_ids") or []:
        if isinstance(oid, str) and oid.strip():
            tokens.add(oid.strip())
    return tokens


def _normalize_entry_semantics(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "requirement_id": str(entry.get("requirement_id") or "").strip(),
        "invariant_id": str(entry.get("invariant_id") or "").strip(),
        "risk": str(entry.get("risk") or "").strip().lower(),
        "disposition": str(entry.get("disposition") or "required").strip().lower(),
        "scope": str(entry.get("scope") or "").strip().lower(),
        "required_methods": sorted(
            _canonical_method(str(m)) for m in (entry.get("required_methods") or []) if isinstance(m, str)
        ),
        "supplemental_methods": sorted(
            _canonical_method(str(m)) for m in (entry.get("supplemental_methods") or []) if isinstance(m, str)
        ),
        "independent_oracle": str(entry.get("independent_oracle") or "").strip(),
        "tool_spec": entry.get("tool_spec"),
        "positive_controls": list(entry.get("positive_controls") or []),
        "negative_controls": list(entry.get("negative_controls") or []),
        "artifact_kind": str(entry.get("artifact_kind") or "").strip(),
        "exit_criteria": str(entry.get("exit_criteria") or "").strip(),
        "obligation_ids": sorted(
            str(o).strip() for o in (entry.get("obligation_ids") or []) if isinstance(o, str) and o.strip()
        ),
        "depends_on": sorted(
            str(d).strip()
            for d in (entry.get("depends_on") if "depends_on" in entry else entry.get("needs", []))
            if isinstance(d, str) and d.strip()
        ),
    }


def diff_verification_plans(
    old_plan: dict[str, Any] | None,
    new_plan: dict[str, Any] | None,
    *,
    failed_claims: list[Any] | set[Any] | tuple[Any, ...] | None = None,
) -> dict[str, Any]:
    """Diff two verification plans, enforce anti-claim-erasure for failed_claims, and compute affected closure."""
    old_obj = old_plan if isinstance(old_plan, dict) else {}
    new_obj = new_plan if isinstance(new_plan, dict) else {}

    old_entries_list = [e for e in (old_obj.get("entries") or []) if isinstance(e, dict)]
    new_entries_list = [e for e in (new_obj.get("entries") or []) if isinstance(e, dict)]

    old_by_key = {_entry_key(e, i): e for i, e in enumerate(old_entries_list)}
    new_by_key = {_entry_key(e, i): e for i, e in enumerate(new_entries_list)}

    added_entries = sorted(set(new_by_key) - set(old_by_key))
    removed_entries = sorted(set(old_by_key) - set(new_by_key))
    modified_entries: list[dict[str, Any]] = []
    unchanged_entries: list[str] = []

    for key in sorted(set(old_by_key) & set(new_by_key)):
        sem_old = _normalize_entry_semantics(old_by_key[key])
        sem_new = _normalize_entry_semantics(new_by_key[key])
        if sem_old == sem_new:
            unchanged_entries.append(key)
        else:
            changed_fields = [k for k in sem_old if sem_old[k] != sem_new[k]]
            modified_entries.append(
                {
                    "entry": key,
                    "changed_fields": changed_fields,
                    "old": sem_old,
                    "new": sem_new,
                }
            )

    old_obs = {
        str(o).strip()
        for e in old_entries_list
        for o in (e.get("obligation_ids") or [])
        if isinstance(o, str) and o.strip()
    }
    new_obs = {
        str(o).strip()
        for e in new_entries_list
        for o in (e.get("obligation_ids") or [])
        if isinstance(o, str) and o.strip()
    }

    old_custom = old_obj.get("custom_methods") if isinstance(old_obj.get("custom_methods"), dict) else {}
    new_custom = new_obj.get("custom_methods") if isinstance(new_obj.get("custom_methods"), dict) else {}
    custom_methods_changed = sorted(
        k for k in (set(old_custom) | set(new_custom)) if old_custom.get(k) != new_custom.get(k)
    )

    # Anti-claim-erasure: forbid deleting, dropping, or weakening any previously failed claim
    norm_failed: list[str] = []
    for fc in failed_claims or []:
        if isinstance(fc, str) and fc.strip():
            norm_failed.append(fc.strip())
        elif isinstance(fc, dict):
            for k in ("claim_id", "invariant_id", "obligation_id", "requirement_id", "id"):
                val = fc.get(k)
                if isinstance(val, str) and val.strip():
                    norm_failed.append(val.strip())
                    break

    erased_failed_claims: list[str] = []
    diagnostics: list[dict[str, Any]] = []
    errors: list[str] = []
    for fc in dict.fromkeys(norm_failed):
        matching_new = [(k, e) for k, e in new_by_key.items() if fc in _entry_claim_tokens(e, k)]
        if not matching_new:
            erased_failed_claims.append(fc)
            diagnostics.append(
                _diag(
                    "failed_claim_erasure_forbidden",
                    "entries",
                    f"preserve active failed claim {fc!r}",
                    "deleted/dropped from replacement plan",
                )
            )
            errors.append(f"failed_claim_erasure_forbidden: cannot delete or drop failed claim {fc!r}")
        else:
            for k, e in matching_new:
                disp = str(e.get("disposition") or "required").strip().lower()
                if disp in ("not_applicable", "recommended"):
                    erased_failed_claims.append(fc)
                    diagnostics.append(
                        _diag(
                            "failed_claim_erasure_forbidden",
                            f"entries[{k}].disposition",
                            "required or alternative",
                            disp,
                        )
                    )
                    errors.append(
                        f"failed_claim_erasure_forbidden: cannot downgrade failed claim {fc!r} to {disp!r}"
                    )

    # Compute transitive closure of affected entries/obligations for incremental re-review
    seed_keys = set(added_entries) | set(removed_entries) | {m["entry"] for m in modified_entries}
    rev_deps: dict[str, set[str]] = {}
    token_to_keys: dict[str, set[str]] = {}
    for k, e in {**old_by_key, **new_by_key}.items():
        for tok in _entry_claim_tokens(e, k):
            token_to_keys.setdefault(tok, set()).add(k)
    for k, e in new_by_key.items():
        deps = e.get("depends_on") if "depends_on" in e else e.get("needs", [])
        for d in deps or []:
            if isinstance(d, str) and d.strip():
                for dep_k in token_to_keys.get(d.strip(), {d.strip()}):
                    rev_deps.setdefault(dep_k, set()).add(k)

    affected_keys = set(seed_keys)
    queue = list(seed_keys)
    while queue:
        cur = queue.pop(0)
        for nxt in rev_deps.get(cur, ()):
            if nxt not in affected_keys:
                affected_keys.add(nxt)
                queue.append(nxt)

    affected_obligations: set[str] = set()
    affected_invariants: set[str] = set()
    for k in affected_keys:
        e = new_by_key.get(k) or old_by_key.get(k)
        if not isinstance(e, dict):
            continue
        inv_id = str(e.get("invariant_id") or "").strip()
        if inv_id:
            affected_invariants.add(inv_id)
        for oid in e.get("obligation_ids") or []:
            if isinstance(oid, str) and oid.strip():
                affected_obligations.add(oid.strip())

    all_obligations = old_obs | new_obs
    unaffected_obligations = sorted(all_obligations - affected_obligations)
    plan_changed = bool(seed_keys or custom_methods_changed)
    affected_stage_roles = (
        ["scope_plan", "spec_challenge", "spec_review", "verify", "code_review"] if plan_changed else []
    )
    preserved_stage_roles = ["discovery"]

    return {
        "schema": "indraloom.verification_plan_diff/v1",
        "allowed": not erased_failed_claims,
        "valid": not erased_failed_claims,
        "plan_changed": plan_changed,
        "requires_rereview": plan_changed,
        "old_plan_digest": _digest_json(old_obj) if old_obj else None,
        "new_plan_digest": _digest_json(new_obj) if new_obj else None,
        "added_entries": added_entries,
        "removed_entries": removed_entries,
        "modified_entries": modified_entries,
        "unchanged_entries": unchanged_entries,
        "added_obligations": sorted(new_obs - old_obs),
        "removed_obligations": sorted(old_obs - new_obs),
        "custom_methods_changed": custom_methods_changed,
        "affected_entries": sorted(affected_keys),
        "affected_invariants": sorted(affected_invariants),
        "affected_obligations": sorted(affected_obligations),
        "unaffected_obligations": unaffected_obligations,
        "affected_stage_roles": affected_stage_roles,
        "preserved_stage_roles": preserved_stage_roles,
        "erased_failed_claims": erased_failed_claims,
        "reason_codes": ["failed_claim_erasure_forbidden"] if erased_failed_claims else [],
        "errors": errors,
        "diagnostics": diagnostics,
    }


def _has_infra_crash_signal(ev: dict[str, Any], det: dict[str, Any]) -> str | None:
    if (
        det.get("compile_error")
        or det.get("import_error")
        or det.get("infra_error")
        or det.get("setup_crash")
        or det.get("setup_error")
        or (isinstance(det.get("infra_errors"), int) and det["infra_errors"] > 0)
        or str(det.get("outcome") or "").lower()
        in ("infra_error", "compile_error", "import_error", "setup_crash")
    ):
        return str(det.get("error_type") or det.get("outcome") or "infra_error")
    for field in (
        ev.get("summary"),
        det.get("error_type"),
        det.get("exception"),
        det.get("stderr"),
        det.get("traceback"),
    ):
        if isinstance(field, str) and field:
            for tok in _INFRA_CRASH_TOKENS:
                if tok in field:
                    return tok
    return None


def _has_overlapping_intervals(intervals: Any) -> bool:
    """Return True if at least two distinct worker/invocation intervals overlap in time."""
    if not isinstance(intervals, list) or len(intervals) < 2:
        return False
    parsed: list[tuple[float, float, Any]] = []
    for idx, item in enumerate(intervals):
        if isinstance(item, dict):
            start = item.get("start", item.get("invoke", item.get("begin")))
            end = item.get("end", item.get("return", item.get("finish")))
            worker = item.get("worker", item.get("actor", item.get("thread", idx)))
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            start, end = item[0], item[1]
            worker = item[2] if len(item) >= 3 else idx
        else:
            continue
        if (
            isinstance(start, (int, float))
            and not isinstance(start, bool)
            and isinstance(end, (int, float))
            and not isinstance(end, bool)
        ):
            if end >= start:
                parsed.append((float(start), float(end), worker))
    for i in range(len(parsed)):
        s1, e1, w1 = parsed[i]
        for j in range(i + 1, len(parsed)):
            s2, e2, w2 = parsed[j]
            if w1 == w2 and w1 != i:
                continue
            if s1 < e2 and s2 < e1:
                return True
    return False


def validate_claim_observations(
    token: str,
    evidence: dict[str, Any],
    *,
    check_config: dict[str, Any] | None = None,
    trust_policy: dict[str, Any] | None = None,
) -> list[str]:
    """Validate claim-specific minimum observations and reject spoofed/vacuous evidence."""
    del trust_policy
    if not isinstance(evidence, dict):
        return ["method_evidence_mismatch:malformed_evidence"]

    raw_tok = str(token or "").strip().lower()
    canon_method = _canonical_method(raw_tok)
    ev_kind = str(evidence.get("kind", "unknown")).strip().lower()
    det = evidence.get("details") if isinstance(evidence.get("details"), dict) else {}
    prov = det.get("provenance") if isinstance(det.get("provenance"), dict) else {}
    obs_int = det.get("observation_integrity") if isinstance(det.get("observation_integrity"), dict) else {}
    witness = det.get("witness") if isinstance(det.get("witness"), dict) else None
    has_prov = "provenance" in det
    reasons: list[str] = []

    # Property / Hypothesis claim observations
    if canon_method in ("property", "hypothesis") or raw_tok in ("property", "hypothesis"):
        if det.get("all_discarded") is True or prov.get("all_discarded") is True:
            reasons.append("method_evidence_mismatch:property_all_discarded")
        disc = prov.get(
            "discarded_cases", det.get("discarded_cases", prov.get("discarded", det.get("discarded")))
        )
        tot = prov.get("total_cases", det.get("total_cases", prov.get("planned", det.get("planned"))))
        if type(disc) is int and type(tot) is int and tot > 0 and disc >= tot:
            reasons.append("method_evidence_mismatch:property_all_discarded")
        if (
            det.get("input_ignored") is True
            or prov.get("input_ignored") is True
            or obs_int.get("input_ignored") is True
        ):
            reasons.append("method_evidence_mismatch:property_input_ignored")
        if (
            det.get("constant_witness") is True
            or prov.get("constant_witness") is True
            or obs_int.get("constant_witness") is True
        ):
            reasons.append("method_evidence_mismatch:property_constant_witness")
        exec_cases = prov.get("executed_cases", det.get("executed_cases"))
        if ("executed_cases" in prov or "executed_cases" in det) and (
            type(exec_cases) is not int or exec_cases <= 0
        ):
            reasons.append("method_evidence_mismatch:zero_executed_cases")
        if prov.get("tool") == "indraloom.exploration" or "observation_integrity" in det:
            if prov.get("seed") is None and det.get("seed") is None:
                reasons.append("method_evidence_mismatch:missing_property_seed")
            if type(exec_cases) is not int or exec_cases <= 0:
                reasons.append("method_evidence_mismatch:zero_executed_cases")

    # Stateful claim observations
    if canon_method == "stateful" or raw_tok == "stateful":
        if (
            det.get("sequence_mismatch") is True
            or prov.get("sequence_mismatch") is True
            or obs_int.get("sequence_mismatch") is True
        ):
            reasons.append("method_evidence_mismatch:stateful_sequence_mismatch")
        if (
            det.get("barrier_only") is True
            or prov.get("barrier_only") is True
            or obs_int.get("barrier_only") is True
        ):
            reasons.append("method_evidence_mismatch:stateful_barrier_only_rejected")
        if (
            det.get("constant_witness") is True
            or prov.get("constant_witness") is True
            or obs_int.get("constant_witness") is True
        ):
            reasons.append("method_evidence_mismatch:stateful_constant_witness")
        if witness is not None:
            if "barrier" in witness and not any(
                k in witness for k in ("steps", "trace", "actions_executed", "actual", "history")
            ):
                reasons.append("method_evidence_mismatch:stateful_barrier_only_rejected")
            if (
                "actions_executed" in witness
                and "expected_actions" in det
                and witness["actions_executed"] != det["expected_actions"]
            ):
                reasons.append("method_evidence_mismatch:stateful_sequence_mismatch")
            steps = witness.get("steps")
            if (
                isinstance(steps, list)
                and "expected_actions" in det
                and all(isinstance(s, dict) and "action" in s for s in steps)
            ):
                if [s["action"] for s in steps] != det["expected_actions"]:
                    reasons.append("method_evidence_mismatch:stateful_sequence_mismatch")
        if (
            "actions_executed" in det
            and "expected_actions" in det
            and det["actions_executed"] != det["expected_actions"]
        ):
            reasons.append("method_evidence_mismatch:stateful_sequence_mismatch")

        if obs_int.get("missing_step_observations"):
            reasons.append("method_evidence_mismatch:missing_step_observations")

    # Fault / Recovery claim observations (keep concurrency credit orthogonal)
    if canon_method in ("fault_injection", "retry", "crash_recovery") or raw_tok in (
        "fault",
        "fault_injection",
        "retry",
        "crash_recovery",
    ):
        if (
            det.get("label_only_fault") is True
            or prov.get("label_only_fault") is True
            or obs_int.get("label_only_fault") is True
        ):
            reasons.append("method_evidence_mismatch:fault_label_only_rejected")
        if (
            det.get("fault_reached_sut") is False
            or prov.get("fault_reached_sut") is False
            or obs_int.get("fault_reached_sut") is False
        ):
            reasons.append("method_evidence_mismatch:fault_did_not_reach_sut")
        if (
            det.get("blank_db_restart") is True
            or prov.get("blank_db_restart") is True
            or obs_int.get("blank_db_restart") is True
        ):
            reasons.append("method_evidence_mismatch:fault_blank_db_restart_rejected")
        if witness is not None:
            if set(witness.keys()) <= {"injected", "fault"}:
                reasons.append("method_evidence_mismatch:fault_label_only_rejected")
            if witness.get("fault_reached_sut") is False:
                reasons.append("method_evidence_mismatch:fault_did_not_reach_sut")
            if witness.get("blank_db_restart") is True:
                reasons.append("method_evidence_mismatch:fault_blank_db_restart_rejected")
        if ev_kind == "fault" and prov.get("tool") == "indraloom.exploration":
            records = det.get("commit_observations") or []
            if (
                not records
                or len(records) != evidence.get("count")
                or any(
                    not isinstance(r, dict)
                    or not r.get("committed")
                    or r.get("committed") == r.get("before")
                    or r.get("committed") != r.get("after_retry")
                    for r in records
                )
            ):
                reasons.append("method_evidence_mismatch:fault_not_observed")
        strict_fault = bool(
            det.get("strict_observations") is True
            or (check_config or {}).get("strict_observations") is True
            or (has_prov and prov.get("tool") != "indraloom.exploration")
        )
        if strict_fault:
            sut_fields = (
                "fault_site",
                "trigger_condition",
                "fault_reached_sut",
                "state_before",
                "state_after",
                "durable_effect",
                "retry_or_restart",
                "branch_witnesses",
                "trace",
                "seams",
                "calls",
            )
            has_sut = any(
                (k in det and det[k] is not None)
                or (k in prov and prov[k] is not None)
                or (witness is not None and k in witness and witness[k] is not None)
                for k in sut_fields
            )
            if not has_sut:
                reasons.append("method_evidence_mismatch:fault_missing_sut_observation")

    # Concurrency / Bounded Stress claim observations
    if canon_method in ("concurrency", "bounded_stress"):
        exec_mode = str(prov.get("execution_mode") or det.get("execution_mode") or "").strip().lower()
        if (
            det.get("sync_promise_all_wrapper") is True
            or prov.get("sync_promise_all_wrapper") is True
            or det.get("sequential_barrier_mock") is True
            or prov.get("sequential_barrier_mock") is True
            or det.get("barrier_only") is True
            or exec_mode
            in (
                "sync_promise_all",
                "synchronous",
                "single_thread_mock",
                "sequential_barrier",
                "sequential_mock",
            )
        ):
            reasons.append("method_evidence_mismatch:concurrency_sync_promise_all_rejected")

        workers = prov.get("workers", prov.get("connections", det.get("workers", det.get("connections"))))
        if workers is None:
            reasons.append("method_evidence_mismatch:concurrency_missing_worker_count")
        elif type(workers) is not int or workers < 2:
            reasons.append("method_evidence_mismatch:concurrency_requires_multiple_workers")

        real_contention = prov.get("real_contention", det.get("real_contention"))
        race_detector = prov.get("race_detector", det.get("race_detector"))
        interleavings = prov.get("interleavings", det.get("interleavings"))
        intervals = prov.get("intervals", det.get("intervals", prov.get("history", det.get("history"))))
        has_overlap = _has_overlapping_intervals(intervals)
        if real_contention is False:
            reasons.append("method_evidence_mismatch:concurrency_no_real_contention")
        elif (
            intervals is not None
            and not has_overlap
            and real_contention is not True
            and race_detector is not True
        ):
            reasons.append("method_evidence_mismatch:concurrency_no_overlapping_intervals")
        elif not (
            real_contention is True
            or race_detector is True
            or has_overlap
            or (isinstance(interleavings, int) and interleavings > 0)
        ):
            reasons.append("method_evidence_mismatch:concurrency_missing_contention_proof")

    # Differential / Alignment claim observations
    if canon_method in ("differential", "alignment") or raw_tok in ("differential", "alignment"):
        if (
            det.get("same_implementation") is True
            or prov.get("same_implementation") is True
            or det.get("self_calling") is True
            or det.get("conservation_only") is True
            or det.get("evidence_type") == "conservation"
        ):
            reasons.append("method_evidence_mismatch:differential_same_or_conservation_only")

        ref_id = prov.get(
            "reference_id", det.get("reference_id", prov.get("reference", det.get("reference")))
        )
        cand_id = prov.get(
            "candidate_id", det.get("candidate_id", prov.get("candidate", det.get("candidate")))
        )
        cfg_ref = (check_config or {}).get("reference")
        cfg_cand = (check_config or {}).get("candidate")
        ref_hashes = det.get("reference_hashes")
        cand_hashes = det.get("candidate_hashes")
        if ref_id is not None and cand_id is not None and ref_id == cand_id:
            reasons.append("method_evidence_mismatch:differential_same_implementation")
        if cfg_ref is not None and cfg_cand is not None and cfg_ref == cfg_cand:
            reasons.append("method_evidence_mismatch:differential_same_implementation")
        if (
            isinstance(ref_hashes, dict)
            and isinstance(cand_hashes, dict)
            and ref_hashes
            and cand_hashes
            and ref_hashes == cand_hashes
        ):
            reasons.append("method_evidence_mismatch:differential_same_implementation")
        if ev_kind == "plugin":
            has_distinct_ids = ref_id is not None and cand_id is not None and ref_id != cand_id
            has_distinct_hashes = (
                isinstance(ref_hashes, dict)
                and isinstance(cand_hashes, dict)
                and bool(ref_hashes)
                and bool(cand_hashes)
                and ref_hashes != cand_hashes
            )
            if not (has_distinct_ids or has_distinct_hashes):
                reasons.append("method_evidence_mismatch:differential_missing_distinct_paths")

        compared = prov.get("compared", det.get("compared"))
        matched = prov.get("matched", det.get("matched"))
        mismatched = prov.get("mismatched", det.get("mismatched"))
        if compared is None and type(matched) is int and type(mismatched) is int:
            compared = matched + mismatched
        if compared is None and isinstance(det.get("cases"), list):
            compared = sum(
                1 for c in det["cases"] if isinstance(c, dict) and c.get("status") in ("pass", "fail")
            )
        if compared is not None and (type(compared) is not int or compared <= 0):
            reasons.append("method_evidence_mismatch:differential_zero_compared")
        elif ev_kind == "plugin" and compared is None:
            reasons.append("method_evidence_mismatch:differential_zero_compared")

    # TLC / Model Replay claim observations
    if canon_method in ("tlc", "model_replay") or raw_tok == "model_checking":
        distinct = prov.get("distinct", det.get("distinct"))
        generated = prov.get("generated", det.get("generated"))
        if distinct is not None and (type(distinct) is not int or distinct <= 0):
            reasons.append("method_evidence_mismatch:tlc_zero_distinct_states")
        if type(generated) is int and type(distinct) is int and generated < distinct:
            reasons.append("method_evidence_mismatch:tlc_inconsistent_state_counts")
        if canon_method == "model_replay":
            if det.get("final_state_only") is True or prov.get("final_state_only") is True:
                reasons.append("method_evidence_mismatch:model_replay_final_state_only")
            if det.get("constant_replay") is True or prov.get("constant_replay") is True:
                reasons.append("method_evidence_mismatch:model_replay_constant_replay")
            if det.get("mutated_after_reject") is True or prov.get("mutated_after_reject") is True:
                reasons.append("method_evidence_mismatch:model_replay_mutated_after_reject")
            if "traces" in det and (not isinstance(det["traces"], list) or not det["traces"]):
                reasons.append("method_evidence_mismatch:model_replay_empty_traces")

    # Z3 / Lean claim observations
    if canon_method == "z3" or raw_tok in ("z3", "smt"):
        actual = str(prov.get("actual", det.get("actual", det.get("result", "")))).strip().lower()
        if actual == "unknown":
            reasons.append("method_evidence_mismatch:z3_unknown_rejected")
        if det.get("vacuous") is True or prov.get("vacuous") is True:
            reasons.append("method_evidence_mismatch:z3_vacuous_rejected")
        if det.get("unsat_empty_domain") is True or prov.get("unsat_empty_domain") is True:
            reasons.append("method_evidence_mismatch:z3_empty_domain_rejected")
        if det.get("positive_reachability") is False or prov.get("positive_reachability") is False:
            reasons.append("method_evidence_mismatch:z3_positive_reachability_failed")

    if canon_method == "lean" or raw_tok in ("lean", "theorem_proving"):
        if det.get("sorry") is True or det.get("uses_sorry") is True or prov.get("uses_sorry") is True:
            reasons.append("method_evidence_mismatch:lean_sorry_rejected")
        if det.get("vacuous") is True or det.get("theorem_mismatch") is True:
            reasons.append("method_evidence_mismatch:lean_vacuous_or_mismatch")
        axioms = prov.get("axioms", det.get("axioms"))
        if isinstance(axioms, list):
            forbidden = [
                a
                for a in axioms
                if str(a).strip() and str(a).strip() not in ("propext", "Classical.choice", "Quot.sound")
            ]
            if forbidden:
                reasons.append("method_evidence_mismatch:lean_forbidden_axiom")

    # Mutation claim observations
    if canon_method == "mutation" or ev_kind in ("mutation", "python_mutation"):
        crash = _has_infra_crash_signal(evidence, det)
        if crash is not None:
            reasons.append(f"method_evidence_mismatch:mutation_infra_crash_not_kill:{crash}")
        if det.get("same_digest_as_baseline") is True or det.get("identical_mutant_digest") is True:
            reasons.append("method_evidence_mismatch:mutation_identical_mutant_digest")
        base_dig = prov.get("baseline_digest", det.get("baseline_digest"))
        mut_dig = prov.get("mutant_digest", det.get("mutant_digest"))
        if isinstance(base_dig, str) and isinstance(mut_dig, str) and base_dig and base_dig == mut_dig:
            reasons.append("method_evidence_mismatch:mutation_identical_mutant_digest")
        if (
            det.get("no_tests_executed") is True
            or det.get("executed_tests") == 0
            or det.get("tests_executed") == 0
        ):
            reasons.append("method_evidence_mismatch:mutation_no_tests_executed")
        if isinstance(det.get("baseline"), dict) and det["baseline"].get("code") not in (0, None):
            reasons.append("method_evidence_mismatch:mutation_baseline_not_green")
        if isinstance(det.get("mutants"), list):
            if any(
                isinstance(m, dict)
                and m.get("outcome") in ("infra_error", "compile_error", "import_error", "timeout")
                for m in det["mutants"]
            ):
                reasons.append("method_evidence_mismatch:mutation_infra_crash_not_kill:mutant_outcome")
        if canon_method == "mutation":
            baseline_ok = prov.get("baseline_passed", det.get("baseline_passed"))
            if baseline_ok is False:
                reasons.append("method_evidence_mismatch:mutation_baseline_not_green")
            elif has_prov and baseline_ok is not True:
                reasons.append("method_evidence_mismatch:mutation_missing_green_baseline")
            killed = prov.get("killed", det.get("killed"))
            if killed is not None and (type(killed) is not int or killed < 1):
                reasons.append("method_evidence_mismatch:mutation_no_killed_mutants")
            elif has_prov and killed is None:
                reasons.append("method_evidence_mismatch:mutation_missing_killed_count")
            surviving = prov.get("surviving", prov.get("survived", det.get("surviving", det.get("survived"))))
            if has_prov and (surviving is None or type(surviving) is not int or surviving < 0):
                reasons.append("method_evidence_mismatch:mutation_missing_surviving_report")

    # Browser / Journey claim observations
    if canon_method in ("browser_e2e", "journey"):
        if det.get("toast_only") is True or prov.get("toast_only") is True:
            reasons.append("method_evidence_mismatch:browser_toast_only_rejected")
        if det.get("persistence_asserted") is False or det.get("state_changed") is False:
            reasons.append("method_evidence_mismatch:browser_missing_effect_assertions")

    return list(dict.fromkeys(reasons))


def validate_runner_provenance(
    method_token: str,
    evidence: dict[str, Any],
    *,
    expected_subject: str | None = None,
    expected_policy: str | None = None,
    check_config: dict[str, Any] | None = None,
    require_full_provenance: bool = False,
    trust_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate real runner provenance and reject weak/spoofed evidence for a method token.

    Enforces Section 5 rules:
    - Rejects command exit 0, filename heuristics (e.g. property.test.ts), JUnit XML labels,
      and build artifacts as proof for strong methods (property/stateful/mutation/concurrency/browser/review/formal).
    - Validates runner provenance fields when present or when require_full_provenance=True.
    - Rejects 0 tests, all-skipped runs, runner errors, stale/replayed digests.
    - Enforces mutation (green baseline + killed >= 1 + surviving reported + infra crash != kill),
      concurrency (>=2 workers/connections + real contention; rejects sync Promise.all wrapper),
      and browser journey (UI interactions + effect assertions; rejects GET-only/HTTP 200/static DOM).
    """
    reasons: list[str] = []
    if not isinstance(evidence, dict):
        return {
            "valid": False,
            "reason_code": "method_evidence_mismatch:malformed_evidence",
            "reasons": ["evidence must be an object"],
            "provenance_level": "invalid",
        }

    canon_method = _canonical_method(method_token)
    ev_kind = str(evidence.get("kind", "unknown")).strip().lower()
    det = evidence.get("details") if isinstance(evidence.get("details"), dict) else {}
    prov = det.get("provenance") if isinstance(det.get("provenance"), dict) else {}
    has_prov = "provenance" in det or require_full_provenance

    # 1. Weak adapter / spoofing rejection for strong methods
    if canon_method in _STRONG_METHODS or method_token.strip().lower() in _STRONG_METHODS:
        if ev_kind == "command":
            reasons.append(f"method_evidence_mismatch:command_exit_zero_insufficient_for_{canon_method}")
        elif ev_kind in ("build", "build_provenance"):
            reasons.append(f"method_evidence_mismatch:build_not_proof_for_{canon_method}")
        elif ev_kind == "junit":
            reasons.append(f"method_evidence_mismatch:junit_label_not_proof_for_{canon_method}")

        if det.get("filename_only_match") is True or prov.get("filename_only_match") is True:
            reasons.append(f"method_evidence_mismatch:filename_heuristic_rejected_for_{canon_method}")

        # Detect filename-only spoofing in argv/file when no real runner provenance exists
        raw_argv = evidence.get("argv") or det.get("argv") or (check_config or {}).get("argv")
        if ev_kind in ("command", "junit") and isinstance(raw_argv, list):
            joined = " ".join(str(a) for a in raw_argv)
            if re.search(
                r"(property|mutation|browser|journey|review)\.(test|spec)\.(ts|js|py)", joined, re.I
            ):
                reasons.append(f"method_evidence_mismatch:filename_heuristic_rejected_for_{canon_method}")

    # 2. Execution count / all-skipped / runner error checks
    if det.get("runner_error") or prov.get("runner_error"):
        reasons.append("method_evidence_mismatch:runner_error")

    executed_cases = prov.get("executed_cases", det.get("executed_cases"))
    # A nested claim must not hide a zero/error reported by the adapter itself.
    for source in (det, prov):
        if source.get("executed") == []:
            reasons.append("method_evidence_mismatch:zero_executed_cases")
        if source.get("all_skipped") is True:
            reasons.append("method_evidence_mismatch:all_tests_skipped")
        for field in ("executed_cases", "total_cases"):
            if field in source and (type(source[field]) is not int or source[field] <= 0):
                reasons.append("method_evidence_mismatch:zero_executed_cases")
        total = source.get("total_cases", prov.get("total_cases", det.get("total_cases")))
        skipped = source.get("skipped_cases", source.get("skipped"))
        if type(total) is int and type(skipped) is int and skipped >= total:
            reasons.append("method_evidence_mismatch:all_tests_skipped")

    ev_count = evidence.get("count")
    if "count" in evidence and (type(ev_count) is not int or ev_count <= 0):
        reasons.append("method_evidence_mismatch:zero_executed_cases")

    # 3. Full runner provenance validation (when provenance block is supplied or explicitly required)
    if has_prov:
        is_exploration_prov = prov.get("tool") == "indraloom.exploration" and not require_full_provenance
        req_fields = (
            ("tool", "tool_version", "checker", "scope")
            if is_exploration_prov
            else ("tool", "tool_version", "subject_digest", "policy_digest", "checker", "scope")
        )
        for req_field in req_fields:
            val = prov.get(req_field)
            if not isinstance(val, str) or not val.strip():
                reasons.append(f"method_evidence_mismatch:missing_provenance_{req_field}")

        if expected_subject is not None:
            subj = prov.get("subject_digest")
            if isinstance(subj, str) and subj.strip() and subj.strip() != expected_subject:
                reasons.append("method_evidence_mismatch:stale_subject_digest")

        if expected_policy is not None:
            pol = prov.get("policy_digest")
            if isinstance(pol, str) and pol.strip() and pol.strip() != expected_policy:
                reasons.append("method_evidence_mismatch:stale_policy_digest")

        if not isinstance(executed_cases, int) or executed_cases <= 0:
            if "method_evidence_mismatch:zero_executed_cases" not in reasons:
                reasons.append("method_evidence_mismatch:missing_or_zero_executed_cases")

        art_digest = prov.get("artifact_digest")
        if not isinstance(art_digest, str) or not _HEX64_RE.match(art_digest.strip()):
            reasons.append("method_evidence_mismatch:invalid_or_missing_artifact_digest")

        if canon_method in ("property", "stateful"):
            if prov.get("seed") is None and det.get("seed") is None:
                reasons.append("method_evidence_mismatch:missing_property_seed")
            if (
                evidence.get("status") == "fail"
                and prov.get("counterexample") is None
                and det.get("counterexample") is None
            ):
                reasons.append("method_evidence_mismatch:missing_counterexample_on_failure")

        controls = prov.get("controls") if isinstance(prov.get("controls"), dict) else det.get("controls")
        if isinstance(controls, dict):
            if controls.get("positive") is False or controls.get("positive") == "fail":
                reasons.append("method_evidence_mismatch:positive_control_failed")
            if controls.get("negative") is False or controls.get("negative") == "fail":
                reasons.append("method_evidence_mismatch:negative_control_failed")

    # 4. Mutation-specific proof checks
    if canon_method == "mutation":
        crash = _has_infra_crash_signal(evidence, det)
        if crash is not None:
            reasons.append(f"method_evidence_mismatch:mutation_infra_crash_not_kill:{crash}")
        baseline_ok = prov.get("baseline_passed", det.get("baseline_passed"))
        if baseline_ok is False:
            reasons.append("method_evidence_mismatch:mutation_baseline_not_green")
        elif has_prov and baseline_ok is not True:
            reasons.append("method_evidence_mismatch:mutation_missing_green_baseline")

        killed = prov.get("killed", det.get("killed"))
        if killed is not None and (type(killed) is not int or killed < 1):
            reasons.append("method_evidence_mismatch:mutation_no_killed_mutants")
        elif has_prov and killed is None:
            reasons.append("method_evidence_mismatch:mutation_missing_killed_count")

        surviving = prov.get("surviving", prov.get("survived", det.get("surviving", det.get("survived"))))
        if has_prov and (surviving is None or type(surviving) is not int or surviving < 0):
            reasons.append("method_evidence_mismatch:mutation_missing_surviving_report")

    # 5. Concurrency-specific proof checks
    if canon_method in ("concurrency", "bounded_stress"):
        exec_mode = str(prov.get("execution_mode") or det.get("execution_mode") or "").strip().lower()
        if (
            det.get("sync_promise_all_wrapper") is True
            or prov.get("sync_promise_all_wrapper") is True
            or exec_mode in ("sync_promise_all", "synchronous", "single_thread_mock")
        ):
            reasons.append("method_evidence_mismatch:concurrency_sync_promise_all_rejected")

        workers = prov.get("workers", prov.get("connections", det.get("workers", det.get("connections"))))
        if workers is not None and (type(workers) is not int or workers < 2):
            reasons.append("method_evidence_mismatch:concurrency_requires_multiple_workers")
        elif has_prov and workers is None:
            reasons.append("method_evidence_mismatch:concurrency_missing_worker_count")

        real_contention = prov.get("real_contention", det.get("real_contention"))
        race_detector = prov.get("race_detector", det.get("race_detector"))
        interleavings = prov.get("interleavings", det.get("interleavings"))
        if real_contention is False:
            reasons.append("method_evidence_mismatch:concurrency_no_real_contention")
        elif has_prov and not (
            real_contention is True
            or race_detector is True
            or (isinstance(interleavings, int) and interleavings > 0)
        ):
            reasons.append("method_evidence_mismatch:concurrency_missing_contention_proof")

    # 6. Browser / journey-specific proof checks
    if canon_method in ("browser_e2e", "journey"):
        if (
            det.get("http_get_only") is True
            or prov.get("http_get_only") is True
            or det.get("get_only") is True
            or prov.get("get_only") is True
            or det.get("http_status_only") is True
            or prov.get("http_status_only") is True
            or det.get("static_dom_only") is True
            or prov.get("static_dom_only") is True
        ):
            reasons.append("method_evidence_mismatch:browser_get_or_static_dom_rejected")

        # A native browser layout audit can cover `browser`, never `journey` by itself.
        needs_actions = has_prov or method_token.strip().lower() != "browser" or ev_kind == "journey"
        interactions = prov.get("interactions", det.get("interactions"))
        actions = prov.get("actions", det.get("actions"))
        if interactions is not None and (type(interactions) is not int or interactions < 1):
            reasons.append("method_evidence_mismatch:browser_missing_ui_interactions")
        elif isinstance(actions, list) and not any(
            re.match(
                r"^(click|dblclick|fill|press|type|select|selectoption|check|uncheck|tap|drag|hover|scroll|submit)\b",
                str(action.get("action", "") if isinstance(action, dict) else action).strip(),
                re.I,
            )
            for action in actions
        ):
            reasons.append("method_evidence_mismatch:browser_missing_ui_interactions")
        elif needs_actions and interactions is None and not (isinstance(actions, list) and actions):
            reasons.append("method_evidence_mismatch:browser_missing_ui_interactions")

        effect_assertions = prov.get("effect_assertions", det.get("effect_assertions"))
        assertions = prov.get("assertions", det.get("assertions"))
        if effect_assertions is not None and (type(effect_assertions) is not int or effect_assertions < 1):
            reasons.append("method_evidence_mismatch:browser_missing_effect_assertions")
        elif isinstance(assertions, list) and not assertions:
            reasons.append("method_evidence_mismatch:browser_missing_effect_assertions")
        elif needs_actions and effect_assertions is None:
            # Only an executed effect count is evidence, not free-form assertion labels.
            reasons.append("method_evidence_mismatch:browser_missing_effect_assertions")

    # 7. Claim-specific observation integrity
    reasons.extend(
        validate_claim_observations(
            method_token,
            evidence,
            check_config=check_config,
            trust_policy=trust_policy,
        )
    )

    deduped = list(dict.fromkeys(reasons))
    return {
        "valid": not deduped,
        "reason_code": deduped[0] if deduped else None,
        "reasons": deduped,
        "provenance_level": "verified_runner"
        if (not deduped and has_prov)
        else ("basic" if not deduped else "rejected"),
    }


def format_evidence_mismatch_guidance(
    obligation_id: str,
    method: str,
    reason: str,
    *,
    stack: str = "python",
    evidence_path: str | None = None,
) -> dict[str, Any]:
    """Build actionable per-obligation guidance when method_evidence_mismatch or missing evidence occurs."""
    canon = _canonical_method(method)
    meta = METHOD_CATALOG.get(canon)
    compatible = list(meta["compatible_adapters"]) if meta else ["plugin"]
    exit_criteria = (
        meta["default_exit_criteria"]
        if meta
        else f"Produce valid typed runner evidence satisfying method {method!r} with executed_cases > 0."
    )

    try:
        stack_info = get_stack_integration_schema(stack)
    except ValueError:
        stack_info = STACK_ADAPTER_MATRIX["python"]

    tool_entry = stack_info["tools"].get(canon)
    if tool_entry:
        install_cmd = tool_entry["install"]
        run_cmd = tool_entry["run"]
        adapter_kind = tool_entry["adapter"]
        tool_name = tool_entry["tool"]
    elif canon in ("tlc", "z3", "lean", "model_replay"):
        install_cmd = "indraloom setup --full --apply"
        run_cmd = f"indraloom verify  # runs {canon} adapter"
        adapter_kind = "tlc" if canon == "model_replay" else canon
        tool_name = adapter_kind
    elif canon in ("spec_review", "code_review", "adversarial_review"):
        install_cmd = "No external install required (built-in review workflow)"
        run_cmd = "indraloom review record --task-id <task> --stage <stage> --level agent_independent --reviewer <id> --findings <json>"
        adapter_kind = "review"
        tool_name = "agent_independent_review"
    else:
        install_cmd = "indraloom setup --full --apply"
        run_cmd = "indraloom verify"
        adapter_kind = compatible[0]
        tool_name = adapter_kind

    check_id = re.sub(r"[^a-z0-9_-]+", "-", f"{obligation_id.lower()}-{canon}").strip("-")
    # Snippets describe project-owned inputs, never a recursive invocation of verify.
    templates = {
        "python_mutation": 'source = "src/app.py"\ninclude = ["tests/test_app.py"]\n'
        'argv = ["python", "-m", "unittest", "tests/test_app.py"]\nfingerprint = "AssertionError"',
        "tlc": 'file = "specs/model.tla"\ncfg = "specs/model.cfg"',
        "z3": 'file = "specs/model.smt2"\nexpected = "unsat"',
        "lean": 'file = "specs/model.lean"\ntheorem = "Model.invariant"',
        "journey": 'path = "dist/index.html"\nsteps = [{action="click", selector="#submit"}, '
        '{action="expect_text", selector=".status", value="ok"}]',
        "browser": 'path = "dist/index.html"\nwidths = [375, 1280]',
        "visual": 'expected = "baseline.png"\ncandidate = "actual.png"',
        "property": 'driver = "checks/property.py"\nseed = 17\ndomains = {value = [-1, 0, 1]}',
        "stateful": 'driver = "checks/stateful.py"\nactions = ["add", "remove"]\ndepth = 3',
        "fault": 'driver = "checks/fault.py"\nprotocol = "sqlite_retry"\nfaults = ["response_lost_after_commit"]\nobserve_sql = "SELECT count(*) FROM effects"',
        "calibration": 'argv = ["python", "checks/oracle.py", "{target}"]\npositive = "good.json"\n'
        'negative = "bad.json"\nfingerprint = "DEFECT_FOUND"',
        "regression": 'corpus = "checks/regressions"',
        "junit": 'argv = ["python", "-m", "pytest", "--junitxml={junit}"]',
        "command": 'argv = ["python", "-m", "unittest"]',
    }
    if canon == "fault_injection" and "fault_not_observed" in reason:
        adapter_kind = "fault"
        exit_criteria = "For commit/retry, implement setup and apply using request.database and case_id. Observe a durable change then no duplicate after replay. For other faults use a trusted observer at the relevant seam."
    if adapter_kind == "junit" and stack_info["stack"] == "typescript":
        templates["junit"] = 'argv = ["npx", "vitest", "run", "--reporter=junit", "--outputFile={junit}"]'
    if adapter_kind not in templates:
        # A raw test command does not implement the plugin stdin/stdout contract.
        adapter_kind = "plugin"
        launcher = (
            ["node", "verify.mjs"] if stack_info["stack"] == "typescript" else ["python", "checks/verify.py"]
        )
        templates["plugin"] = f"argv = {json.dumps(launcher)}\noptions = {{method = {json.dumps(canon)}}}"
    config_snippet = f'[[checks]]\nid = "{check_id}"\nkind = "{adapter_kind}"\n{templates[adapter_kind]}'
    if canon == "model_replay":
        config_snippet += '\nreplay = "specs/replay.json"\nreplay_argv = ["node", "cli.ts", "model-replay"]'

    resolved_ev_path = evidence_path or f".indraloom/runs/<run-id>/evidence/{check_id}.json"

    return {
        "obligation_id": obligation_id,
        "method": canon,
        "stack": stack_info["stack"],
        "tool": tool_name,
        "reason": reason,
        "compatible_adapters": compatible,
        "install_command": install_cmd,
        "run_command": run_cmd,
        "config_snippet": config_snippet,
        "evidence_path": resolved_ev_path,
        "exit_criteria": exit_criteria,
    }
