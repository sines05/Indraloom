"""Monotone, versioned, read-only risk assessment and verification method routing."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any
import unicodedata

from ..core import changes
from ..impact import JS_EXTENSIONS, impact
from .analyze import AnalysisLimits, analyze_project
from .discover import decompose_intent_rules
from .evidence_types import canonical_obligation_id, merge_method_strings, split_method_tokens
from .interactions import (
    detect_interactions,
    evaluate_exclusions,
    extract_action_specs,
    synthesize_interaction_sequences,
)
from .trace import redact_text

POLICY_RULES_VERSION = "2.3.3"

RISK_FLOOR_ORDER: dict[str, int] = {
    "read_only": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_PROMPT_SECRET_PATTERNS = (
    re.compile(r"\b(?:sk|pk|rk|ghp|gho|ghu|ghs|glpat|xoxb|xoxp|AIza)[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]{10,}"),
    re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
)

_DOC_POLICY_MARKERS = re.compile(
    r"(?:\[\[checks\]\]|indraloom\.assurance/v2|version\s*=\s*2\b|\bREQ-[A-Z0-9_-]+|\bINV-[A-Z0-9_-]+|policy_pin)"
)
_UI_EXTS = (".html", ".htm", ".css", ".scss", ".tsx", ".jsx", ".vue")
_PLAIN_DOC_EXTS = (".md", ".rst", ".txt", ".adoc")
_VERIFIER_PATHS = (
    "indraloom.toml",
    "assurance/manifest.json",
    "schemas/",
    "mutants.py",
    "calibration.py",
    "eval_bench.py",
    "governance.py",
    "core.py",
    "config.py",
)

# Multilingual (English + Vietnamese + paraphrases) semantic concept patterns for local-first risk assessment.
_CONCEPT_PATTERNS: dict[str, tuple[str, re.Pattern[str]]] = {
    "financial_value_flow": (
        "high",
        re.compile(
            r"(?iu)(?:"
            # English financial / custody / ledger / payout concepts
            r"\b(?:wallet|wallets|escrow|payout|payouts|disbursement|disburse|settlement|settlements|"
            r"ledger|payment|payments|billing|invoice|invoices|refund|refunds|chargeback|overdraft|"
            r"budget|budgets|balance|balances|deposit|deposits|commission|commissions|"
            r"currency|currencies|fx|exchange\s+rate|voucher|vouchers|loyalty\s+points?|"
            r"withdraw|withdrawal|transfer\s+funds|credit\s+account|debit\s+account|fee\s+cap)\b"
            r"|"
            # Vietnamese financial / custody / ledger / payout concepts
            r"(?:(?<!\w)(?:ví\s+điện\s+tử|ví\s+tiền|ví|ký\s+quỹ|chi\s+trả|giải\s+ngân|quyết\s+toán|"
            r"đối\s+soát|sổ\s+cái|thanh\s+toán|hóa\s+đơn|hoàn\s+tiền|truy\s+thu|thấu\s+chi|"
            r"số\s+dư|đặt\s+cọc|tiền\s+cọc|hoa\s+hồng|ngân\s+sách|tiền\s+tệ|tỷ\s+giá|"
            r"mã\s+giảm\s+giá|điểm\s+thưởng|chuyển\s+tiền|rút\s+tiền|nạp\s+tiền)(?!\w))"
            r")"
        ),
    ),
    "multi_actor_state_machine": (
        "high",
        re.compile(
            r"(?iu)(?:"
            # English multi-actor contestation / auction / dispute / allocation / ownership
            r"\b(?:dispute|disputes|arbitration|auction|auctions|bidding|bidder|place\s+bid|"
            r"buy[\s-]now|escrow\s+hold|freeze\s+account|frozen\s+account|force[\s-]close|"
            r"return\s+flow|returns?\s+and\s+disputes?|ownership\s+transfer|inventory\s+allocation|"
            r"seat\s+reservation|resource\s+booking|booking\s+hold|double\s+booking|early\s+close)\b"
            r"|"
            # Vietnamese multi-actor contestation / auction / dispute / allocation / ownership
            r"(?:(?<!\w)(?:tranh\s+chấp|phân\s+xử|đấu\s+giá|đặt\s+giá|trả\s+giá|mua\s+ngay|"
            r"tạm\s+giữ|đóng\s+băng|khóa\s+tài\s+khoản|khiếu\s+nại|trả\s+hàng|hoàn\s+hàng|"
            r"chuyển\s+quyền\s+sở\s+hữu|quyền\s+sở\s+hữu|đặt\s+chỗ|giữ\s+chỗ|tồn\s+kho|"
            r"hàng\s+độc\s+bản|chốt\s+sớm|hạn\s+mức)(?!\w))"
            r")"
        ),
    ),
    "authorization_security": (
        "high",
        re.compile(
            r"(?iu)(?:"
            r"\b(?:auth|authn|authz|oauth|jwt|rbac|abac|permission|permissions|privilege|privileges|"
            r"role\s+matrix|access\s+control|access\s+matrix|multi[\s-]tenant|security|crypto|"
            r"encryption|secret|secrets|hmac|signature\s+verification|demo\s+login)\b"
            r"|"
            r"(?:(?<!\w)(?:xác\s+thực|phân\s+quyền|ma\s+trận\s+quyền|quyền\s+hạn|đặc\s+quyền|"
            r"khóa\s+admin|mở\s+khóa|đa\s+khách\s+thuê|mã\s+hóa|chữ\s+ký\s+số)(?!\w))"
            r")"
        ),
    ),
    "concurrency_reliability": (
        "high",
        re.compile(
            r"(?iu)(?:"
            r"\b(?:concurrency|concurrent|race|race\s+condition|deadlock|lock|locking|lease|leases|"
            r"idempotency|idempotent|retry|retries|rollback|recovery|reconcile|reconciliation|"
            r"failover|double[\s-]spend|double[\s-]charge|duplicate\s+payout|atomic|transaction|transactions|"
            r"out[\s-]of[\s-]order|mid[\s-]step\s+failure)\b"
            r"|"
            r"(?:(?<!\w)(?:đồng\s+thời|đua\s+lệnh|tranh\s+chấp\s+luồng|lũy\s+đẳng|trùng\s+lặp|"
            r"thử\s+lại|hoàn\s+tác|khôi\s+phục|chi\s+hai\s+lần|trừ\s+hai\s+lần|nguyên\s+tử|"
            r"giao\s+dịch|thứ\s+tự\s+đảo|lỗi\s+giữa\s+bước)(?!\w))"
            r")"
        ),
    ),
    "schema_migration": (
        "high",
        re.compile(
            r"(?iu)(?:"
            r"\b(?:migration|migrations|schema|sql|sqlite|postgres|mysql|alembic|ddl|alter\s+table|backfill)\b"
            r"|"
            r"(?:(?<!\w)(?:lược\s+đồ|di\s+chuyển\s+dữ\s+liệu|di\s+trú\s+cơ\s+sở\s+dữ\s+liệu)(?!\w))"
            r")"
        ),
    ),
}

_DOC_TYPO_ACTION_RE = re.compile(
    r"(?iu)(?:\b(?:typo|typos|spelling|misspelling|grammar|whitespace|formatting|punctuation|"
    r"docstring|docstrings|comment|comments|readme|changelog)\b|"
    r"(?:(?<!\w)(?:lỗi\s+chính\s+tả|chính\s+tả|sửa\s+typo|sửa\s+lỗi\s+gõ|định\s+dạng\s+tài\s+liệu)(?!\w)))"
)
_DOC_TARGET_RE = re.compile(
    r"(?iu)(?:\b(?:readme|docs?/|docs\b|documentation|markdown|\.md\b|docstring|comment|comments|changelog|example)\b|"
    r"(?:(?<!\w)(?:tài\s+liệu|chú\s+thích|ví\s+dụ)(?!\w)))"
)
_CODE_IMPL_VERB_RE = re.compile(
    r"(?iu)(?:\b(?:implement|build|create|architect|design|migrate|deploy|enforce|reconcile|refactor|"
    r"endpoint|api|service|handler|database|table|query|middleware)\b|"
    r"(?:(?<!\w)(?:xây\s+dựng|triển\s+khai|thiết\s+kế|tạo\s+hệ\s+thống|hệ\s+thống|dịch\s+vụ)(?!\w)))"
)
_HIGH_RISK_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:wallet|escrow|payout|payment|payments|billing|invoice|ledger|refund|"
    r"dispute|auction|bid|auth|authn|authz|rbac|permission|security|crypto|reconcil|settlement|transfer|migration)"
)
_HIGH_RISK_CHAR_TOKENS = frozenset(
    {
        "financial",
        "money",
        "escrow",
        "custody",
        "multi_actor",
        "state_machine",
        "concurrent",
        "concurrency",
        "external_side_effects",
        "irreversible",
        "auth",
        "authorization",
        "security",
        "pii",
        "compliance",
        "distributed",
        "idempotent",
        "idempotency",
    }
)


def redact_prompt_text(text: str) -> str:
    """Deterministically redact secrets and sensitive tokens from a raw user prompt."""
    out = redact_text(str(text))
    for pat in _PROMPT_SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def _max_risk_floor(a: str, b: str) -> str:
    return a if RISK_FLOOR_ORDER.get(a, 0) >= RISK_FLOOR_ORDER.get(b, 0) else b


def _normalize_text(text: str) -> str:
    return unicodedata.normalize("NFC", text or "")


def _is_doc_example_or_typo_context(
    text: str,
    *,
    changed_files: list[str],
    doc_rule_hits: list[str],
    risk_declaration: dict[str, Any] | None,
) -> bool:
    """True when text is a plain doc/typo/example edit without policy rules, code changes, or declared risk."""
    if doc_rule_hits:
        return False
    if changed_files and not all(p.lower().endswith(_PLAIN_DOC_EXTS) for p in changed_files):
        return False
    if isinstance(risk_declaration, dict):
        decl = str(risk_declaration.get("declared_risk") or "").lower()
        if decl in ("high", "critical"):
            return False
        if any(
            risk_declaration.get(k)
            for k in ("assets", "invariants", "authorization_surface", "side_effects", "concurrency")
        ):
            return False
    norm = _normalize_text(text)
    if not norm.strip():
        return False
    has_typo_or_doc = bool(_DOC_TYPO_ACTION_RE.search(norm))
    has_doc_target = bool(_DOC_TARGET_RE.search(norm)) or (
        bool(changed_files) and all(p.lower().endswith(_PLAIN_DOC_EXTS) for p in changed_files)
    )
    if has_typo_or_doc and has_doc_target and not _CODE_IMPL_VERB_RE.search(norm):
        return True
    return False


def evaluate_semantic_risk(
    root: Path,
    *,
    intent: str = "",
    raw_user_prompt: str | None = None,
    agent_summary: str | None = None,
    changed: list[str] | None = None,
    affected: list[str] | None = None,
    stack: dict[str, Any] | None = None,
    analysis: dict[str, Any] | None = None,
    doc_rule_hits: list[str] | None = None,
    risk_declaration: dict[str, Any] | None = None,
    uncertain_graph: bool = False,
) -> dict[str, Any]:
    """Local-first semantic + structural risk evaluator (no LLM dependency).

    Combines secret-redacted raw user prompt (kept separate from agent summary),
    multilingual concept detection, reasoned risk declarations, assets/invariants,
    system characteristics, stack, file/schema/diff signals, authorization surface,
    side effects, concurrency, and uncertainty.
    """
    _ = Path(root).resolve()
    raw_redacted = (
        redact_prompt_text(raw_user_prompt)
        if isinstance(raw_user_prompt, str) and raw_user_prompt.strip()
        else None
    )
    summary_redacted = (
        redact_prompt_text(agent_summary)
        if isinstance(agent_summary, str) and agent_summary.strip()
        else None
    )
    raw_digest = (
        hashlib.sha256(raw_redacted.encode("utf-8")).hexdigest() if raw_redacted is not None else None
    )

    changed_list = list(changed or [])
    affected_list = list(affected or changed_list)
    doc_hits = list(doc_rule_hits or [])

    signals: list[dict[str, Any]] = []
    reasons: list[str] = []
    downgrade_rejected: list[str] = []
    computed_floor = "low"
    high_risk_domain = False
    doc_example_suppressed = False

    def add_signal(category: str, signal: str, floor: str, source: str, detail: str) -> None:
        nonlocal computed_floor, high_risk_domain
        signals.append(
            {
                "category": category,
                "signal": signal,
                "floor": floor,
                "source": source,
                "detail": detail,
            }
        )
        if detail not in reasons:
            reasons.append(detail)
        computed_floor = _max_risk_floor(computed_floor, floor)
        if RISK_FLOOR_ORDER.get(floor, 0) >= RISK_FLOOR_ORDER["high"]:
            high_risk_domain = True

    # 1. Evaluate text sources separately (raw user prompt takes precedence and cannot be laundered by summary)
    text_sources: list[tuple[str, str]] = []
    if raw_redacted:
        text_sources.append(("raw_user_prompt", _normalize_text(raw_redacted)))
    if intent and intent.strip():
        text_sources.append(("intent", _normalize_text(redact_prompt_text(intent))))
    if summary_redacted:
        text_sources.append(("agent_summary", _normalize_text(summary_redacted)))

    combined_for_doc_check = " ".join(t for _, t in text_sources)
    is_doc_example_only = _is_doc_example_or_typo_context(
        combined_for_doc_check,
        changed_files=changed_list,
        doc_rule_hits=doc_hits,
        risk_declaration=risk_declaration,
    )

    for src_label, txt in text_sources:
        for concept_name, (floor, pat) in _CONCEPT_PATTERNS.items():
            matches = sorted({m.group(0).strip().lower() for m in pat.finditer(txt) if m.group(0).strip()})
            if not matches:
                continue
            if is_doc_example_only:
                doc_example_suppressed = True
                signals.append(
                    {
                        "category": "doc_example_context",
                        "signal": f"suppressed_{concept_name}",
                        "floor": "low",
                        "source": src_label,
                        "detail": (
                            f"Plain documentation/typo edit mentions example terms ({', '.join(matches[:4])}) "
                            "without code, schema, or policy-rule changes; not auto-escalated to high"
                        ),
                    }
                )
                continue
            add_signal(
                category=concept_name,
                signal=f"semantic:{concept_name}",
                floor=floor,
                source=src_label,
                detail=(
                    f"Semantic {concept_name.replace('_', ' ')} signal in {src_label}: "
                    f"{', '.join(matches[:5])}"
                ),
            )

    # 2. File / schema / diff / verifier / formal structural signals
    for rel in affected_list:
        low = rel.lower()
        if any(rel.endswith(vp) or rel.startswith(vp) for vp in _VERIFIER_PATHS):
            add_signal(
                "verifier_policy",
                "file:verifier_or_policy",
                "critical",
                "diff",
                f"Verifier or policy file modified: {rel}",
            )
        elif (
            low.endswith(".sql")
            or "/migrations/" in f"/{low}"
            or low.startswith(("migrations/", "alembic/"))
            or "schema" in Path(low).stem
        ):
            add_signal(
                "schema_migration",
                "file:sql_or_schema",
                "high",
                "diff",
                f"SQL/schema migration path modified: {rel}",
            )
        elif low.endswith((".lean", ".tla", ".smt2")):
            add_signal(
                "formal_spec",
                "file:formal_artifact",
                "high",
                "diff",
                f"Formal specification file modified: {rel}",
            )
        elif _HIGH_RISK_PATH_RE.search(low) and not low.endswith(_PLAIN_DOC_EXTS):
            add_signal(
                "domain_path",
                "file:high_risk_domain_path",
                "high",
                "diff",
                f"High-risk domain code path touched: {rel}",
            )
        elif low.endswith((".py", ".go", ".rs", ".java")) or low.endswith(JS_EXTENSIONS):
            if RISK_FLOOR_ORDER[computed_floor] < RISK_FLOOR_ORDER["medium"]:
                computed_floor = "medium"

    for dh in doc_hits:
        add_signal("policy_doc", "doc:policy_or_financial_rules", "high", "diff", dh)

    # 3. AST / static analysis facts (side effects, retry/cleanup, unresolved/uncertainty)
    if isinstance(analysis, dict):
        facts = analysis.get("facts") or []
        unresolved = analysis.get("unresolved") or []
        effect_facts = [f for f in facts if f.get("effect_hint") in ("network_write", "db_write")]
        retry_facts = [
            f for f in facts if f.get("kind") in ("retry_loop", "exception_handler", "finally_cleanup")
        ]
        if effect_facts:
            add_signal(
                "side_effects",
                "ast:external_or_db_write",
                "high",
                "analysis",
                f"Static analysis detected {len(effect_facts)} network/DB write side-effect site(s)",
            )
        if effect_facts and retry_facts:
            add_signal(
                "concurrency_reliability",
                "ast:retry_with_write",
                "high",
                "analysis",
                "External/DB write combined with retry or exception/cleanup seam",
            )
        if len(unresolved) >= 3 or analysis.get("coverage", {}).get("truncated"):
            add_signal(
                "uncertainty",
                "ast:heavy_unresolved_or_truncated",
                "high",
                "analysis",
                f"High analysis uncertainty (unresolved={len(unresolved)}, truncated={bool(analysis.get('coverage', {}).get('truncated'))})",
            )

    if uncertain_graph:
        add_signal(
            "uncertainty",
            "impact:uncertain_call_graph",
            "medium",
            "impact",
            "Unresolved call graph increases uncertainty; verify affected callers",
        )

    # 4. Stack context (informational + structural)
    if isinstance(stack, dict):
        langs = stack.get("languages") or []
        if langs:
            signals.append(
                {
                    "category": "stack",
                    "signal": "stack:detected",
                    "floor": "low",
                    "source": "stack",
                    "detail": f"Detected stack languages: {', '.join(str(x) for x in langs)}",
                }
            )

    # 5. Structured & reasoned risk_declaration (assets, invariants, system characteristics, authz, side effects, concurrency, uncertainty)
    if isinstance(risk_declaration, dict):
        assets = [str(x).strip() for x in (risk_declaration.get("assets") or []) if str(x).strip()]
        if assets:
            add_signal(
                "assets",
                "declared:assets",
                "high",
                "risk_declaration",
                f"Protected assets declared: {', '.join(assets[:6])}",
            )
        invariants = [str(x).strip() for x in (risk_declaration.get("invariants") or []) if str(x).strip()]
        if invariants:
            add_signal(
                "invariants",
                "declared:invariants",
                "high",
                "risk_declaration",
                f"Critical invariants declared: {', '.join(invariants[:6])}",
            )
        chars_raw = risk_declaration.get("system_characteristics") or []
        if isinstance(chars_raw, dict):
            chars = [k for k, v in chars_raw.items() if v]
        elif isinstance(chars_raw, list):
            chars = [str(x).strip().lower() for x in chars_raw if str(x).strip()]
        else:
            chars = []
        high_chars = [c for c in chars if c in _HIGH_RISK_CHAR_TOKENS]
        if high_chars:
            add_signal(
                "system_characteristics",
                "declared:system_characteristics",
                "high",
                "risk_declaration",
                f"High-risk system characteristics declared: {', '.join(high_chars[:6])}",
            )
        authz_surface = risk_declaration.get("authorization_surface")
        if authz_surface:
            detail_items = (
                ", ".join(str(x) for x in authz_surface[:5])
                if isinstance(authz_surface, list)
                else str(authz_surface)
            )
            add_signal(
                "authorization_security",
                "declared:authorization_surface",
                "high",
                "risk_declaration",
                f"Authorization surface declared: {detail_items}",
            )
        side_eff = risk_declaration.get("side_effects")
        if side_eff:
            detail_items = (
                ", ".join(str(x) for x in side_eff[:5]) if isinstance(side_eff, list) else str(side_eff)
            )
            add_signal(
                "side_effects",
                "declared:side_effects",
                "high",
                "risk_declaration",
                f"Side effects declared: {detail_items}",
            )
        conc = risk_declaration.get("concurrency")
        if conc:
            detail_items = ", ".join(str(x) for x in conc[:5]) if isinstance(conc, list) else str(conc)
            add_signal(
                "concurrency_reliability",
                "declared:concurrency",
                "high",
                "risk_declaration",
                f"Concurrency/contention declared: {detail_items}",
            )
        unc = risk_declaration.get("uncertainty")
        if isinstance(unc, str) and unc.strip().lower() in ("high", "critical"):
            add_signal(
                "uncertainty",
                f"declared:uncertainty:{unc.strip().lower()}",
                "high",
                "risk_declaration",
                f"High uncertainty declared: {unc.strip()}",
            )
        elif isinstance(unc, list) and len(unc) >= 2:
            add_signal(
                "uncertainty",
                "declared:uncertainty_items",
                "high",
                "risk_declaration",
                f"Multiple open uncertainties declared ({len(unc)} items)",
            )

        # Agent-declared risk floor: can RAISE floor, NEVER lower below computed_floor
        decl_risk = risk_declaration.get("declared_risk")
        decl_reason = str(risk_declaration.get("reason") or "").strip()
        if isinstance(decl_risk, str) and decl_risk in RISK_FLOOR_ORDER:
            if RISK_FLOOR_ORDER[decl_risk] > RISK_FLOOR_ORDER[computed_floor]:
                add_signal(
                    "declared_risk",
                    f"agent_raised_floor:{decl_risk}",
                    decl_risk,
                    "risk_declaration",
                    f"Agent raised risk floor to {decl_risk}" + (f": {decl_reason}" if decl_reason else ""),
                )
            elif RISK_FLOOR_ORDER[decl_risk] < RISK_FLOOR_ORDER[computed_floor]:
                downgrade_rejected.append(f"blocked_risk_declaration_downgrade:{decl_risk}<{computed_floor}")

    return {
        "risk_floor": computed_floor,
        "high_risk_domain": high_risk_domain,
        "doc_example_suppressed": doc_example_suppressed,
        "risk_reasons": reasons,
        "risk_signals": signals,
        "raw_user_prompt_redacted": raw_redacted,
        "raw_user_prompt_digest": raw_digest,
        "agent_summary_redacted": summary_redacted,
        "downgrade_rejected": downgrade_rejected,
    }


def _file_sha256(root: Path, rel: str) -> str | None:
    try:
        p = root / rel
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root.resolve()):
            return None
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return None


def _make_source_ref(
    root: Path,
    rel: str | None = None,
    *,
    loc: dict | None = None,
    symbol: str = "<module>",
    expression: str | None = None,
    kind: str | None = None,
) -> dict | None:
    loc_d = loc if isinstance(loc, dict) else {}
    path = loc_d.get("path") or rel
    if not isinstance(path, str) or not path.strip():
        return None
    start_line = int(loc_d.get("start_line") or 1)
    end_line = max(start_line, int(loc_d.get("end_line") or start_line))
    sym = str(loc_d.get("symbol") or symbol or "<module>")
    blob_sha = loc_d.get("blob_sha256") or _file_sha256(root, path)
    ref_obj: dict = {
        "path": path,
        "blob_sha256": blob_sha,
        "symbol": sym,
        "start_line": start_line,
        "end_line": end_line,
        "ref": f"{path}:{start_line}:{sym}",
    }
    if expression:
        ref_obj["expression"] = str(expression)[:160]
    if kind:
        ref_obj["kind"] = str(kind)
    return ref_obj


def _merge_source_refs(existing: list[dict], new_refs: list[dict] | None) -> list[dict]:
    out = list(existing)
    seen = {
        (
            r.get("path"),
            int(r.get("start_line") or 1),
            int(r.get("end_line") or 1),
            str(r.get("symbol") or "<module>"),
        )
        for r in out
        if isinstance(r, dict)
    }
    for r in new_refs or []:
        if not isinstance(r, dict) or not isinstance(r.get("path"), str):
            continue
        sl = int(r.get("start_line") or 1)
        el = max(sl, int(r.get("end_line") or sl))
        sym = str(r.get("symbol") or "<module>")
        key = (r["path"], sl, el, sym)
        if key in seen:
            continue
        seen.add(key)
        item = dict(r)
        if "ref" not in item:
            item["ref"] = f"{r['path']}:{sl}:{sym}"
        out.append(item)
    return out


def _add_obligation(
    bucket: dict[str, dict],
    *,
    oid: str,
    domain: str,
    method: str,
    rule_id: str,
    reason: str,
    required: bool = True,
    source_refs: list[dict] | None = None,
) -> None:
    canon_oid = canonical_obligation_id(oid)
    if canon_oid in bucket:
        entry = bucket[canon_oid]
        entry["method"] = merge_method_strings(entry.get("method", ""), method)
        entry["required"] = bool(entry["required"] or required)
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)
        if rule_id not in entry["rules"]:
            entry["rules"].append(rule_id)
        entry["source_refs"] = _merge_source_refs(entry.get("source_refs", []), source_refs)
        return
    bucket[canon_oid] = {
        "id": canon_oid,
        "domain": domain,
        "method": merge_method_strings(method),
        "required": bool(required),
        "rule_version": POLICY_RULES_VERSION,
        "rules": [rule_id],
        "reasons": [reason],
        "source_refs": _merge_source_refs([], source_refs),
    }


def _md_contains_policy(root: Path, rel: str) -> bool:
    if rel.startswith(("assurance/", "schemas/", "policies/")):
        return True
    p = root / rel
    if p.is_symlink() or not p.is_file():
        return False
    text = p.read_text(encoding="utf-8", errors="ignore")[:32_768]
    return bool(_DOC_POLICY_MARKERS.search(text))


def assess_risk(
    root: Path,
    *,
    changed: list[str] | None = None,
    base: str | None = None,
    task: str = "",
    raw_user_prompt: str | None = None,
    agent_summary: str | None = None,
    risk_declaration: dict[str, Any] | None = None,
    stack: dict[str, Any] | None = None,
    analysis: dict | None = None,
    baseline_obligations: list[dict] | None = None,
    agent_requests: list[dict] | None = None,
    history_obligations: list[dict] | None = None,
    unresolved_escalation_threshold: int = 3,
    intent_rules: list[dict[str, Any]] | dict[str, Any] | None = None,
    action_model: list[Any] | dict[str, Any] | None = None,
    interactions: list[dict[str, Any]] | dict[str, Any] | None = None,
    exclusions: list[dict[str, Any]] | None = None,
    current_assumptions: list[str] | dict[str, Any] | None = None,
    current_model_digest: str | None = None,
) -> dict:
    """Compute monotone union of verification obligations from baseline, diff/impact, AST facts, history, and agent."""
    root_res = root.resolve()
    if changed is not None:
        changed_files = sorted(set(changed))
    elif base is not None and (root_res / ".git").exists():
        changed_files = changes(root_res, base)
    elif (root_res / ".git").exists():
        try:
            changed_files = changes(root_res, "HEAD")
        except ValueError:
            changed_files = []
    else:
        changed_files = []

    affected_files = list(changed_files)
    impact_warnings: list[str] = []
    uncertain_graph = False
    code_changes = [p for p in changed_files if p.endswith(".py") or p.endswith(JS_EXTENSIONS)]
    if code_changes:
        imp = impact(root_res, code_changes)
        affected_files = sorted(set(changed_files) | set(imp["affected"]))
        uncertain_graph = imp["uncertain"]
        impact_warnings = imp["warnings"]

    py_targets = [p for p in affected_files if p.endswith(".py")]
    if analysis is None and py_targets:
        analysis = analyze_project(root_res, files=py_targets, limits=AnalysisLimits())
    elif analysis is None:
        analysis = {
            "facts": [],
            "unresolved": [],
            "coverage": {"files_analyzed": 0, "truncated": False},
            "diagnostics": {"warnings": []},
        }

    bucket: dict[str, dict] = {}
    scope = "selected" if changed_files else "full"

    # 1. Monotone union starts with baseline + history
    for src_name, items in (("baseline", baseline_obligations or []), ("history", history_obligations or [])):
        for ob in items:
            _add_obligation(
                bucket,
                oid=str(ob["id"]),
                domain=str(ob.get("domain", src_name)),
                method=str(ob.get("method", "command")),
                rule_id=f"UNION-{src_name.upper()}",
                reason=str(ob.get("reason", f"Required by {src_name} policy")),
                required=bool(ob.get("required", True)),
                source_refs=ob.get("source_refs"),
            )

    # 2. Classify changed & affected paths
    for rel in affected_files:
        file_ref = _make_source_ref(root_res, rel)
        file_refs = [file_ref] if file_ref else None
        if rel.endswith((".md", ".rst", ".txt")):
            if _md_contains_policy(root_res, rel):
                _add_obligation(
                    bucket,
                    oid="OBL-POLICY-DOC",
                    domain="policy_assurance",
                    method="calibration+schema",
                    rule_id="RULE-DOC-POLICY",
                    reason=f"Policy/spec markers found in documentation file {rel}",
                    source_refs=file_refs,
                )
            else:
                _add_obligation(
                    bucket,
                    oid="OBL-DOCS-ONLY",
                    domain="documentation",
                    method="links_schema",
                    rule_id="RULE-DOC-PLAIN",
                    reason=f"Plain documentation edit {rel} (does not trigger formal solvers)",
                    required=False,
                    source_refs=file_refs,
                )
        if any(rel.endswith(vp) or rel.startswith(vp) for vp in _VERIFIER_PATHS):
            _add_obligation(
                bucket,
                oid="OBL-VERIFIER-CHALLENGE",
                domain="verifier_policy",
                method="calibration+mutation_matrix",
                rule_id="RULE-VERIFIER-INTEGRITY",
                reason=f"Verifier/policy change in {rel}",
                source_refs=file_refs,
            )
            scope = "full"
        if rel.endswith(_UI_EXTS) or rel.endswith("tokens.json"):
            _add_obligation(
                bucket,
                oid="OBL-UI-JOURNEY",
                domain="ui_ux",
                method="browser+journey",
                rule_id="RULE-UI-AUDIT",
                reason=f"UI/design file affected: {rel}",
                source_refs=file_refs,
            )
        if rel.endswith(".lean"):
            _add_obligation(
                bucket,
                oid="OBL-LEAN-PROOF",
                domain="formal",
                method="lean",
                rule_id="RULE-FORMAL-LEAN",
                reason=f"Lean specification modified: {rel}",
                source_refs=file_refs,
            )
        if rel.endswith(".tla"):
            _add_obligation(
                bucket,
                oid="OBL-TLC-MODEL",
                domain="formal",
                method="tlc",
                rule_id="RULE-FORMAL-TLC",
                reason=f"TLA+ specification modified: {rel}",
                source_refs=file_refs,
            )
        if rel.endswith(".smt2"):
            _add_obligation(
                bucket,
                oid="OBL-Z3-SMT",
                domain="formal",
                method="z3",
                rule_id="RULE-FORMAL-Z3",
                reason=f"SMT specification modified: {rel}",
                source_refs=file_refs,
            )
        if rel.endswith(".py") or rel.endswith(JS_EXTENSIONS):
            _add_obligation(
                bucket,
                oid="OBL-LOGIC-CORE",
                domain="logic",
                method="examples+property+mutation",
                rule_id="RULE-CODE-LOGIC",
                reason=f"Code logic affected: {rel}",
                source_refs=file_refs,
            )

    # 3. Classify AST facts, effects, retry/persistence, concurrency, unresolved
    facts = analysis.get("facts", [])
    unresolved = analysis.get("unresolved", [])
    effect_facts = [f for f in facts if f.get("effect_hint") in ("network_write", "db_write")]
    retry_facts = [
        f for f in facts if f.get("kind") in ("retry_loop", "exception_handler", "finally_cleanup")
    ]
    effect_refs = [
        r
        for r in (
            _make_source_ref(
                root_res,
                loc=f.get("location"),
                expression=f.get("expression"),
                kind=f.get("effect_hint") or f.get("kind"),
            )
            for f in effect_facts
        )
        if r is not None
    ]
    retry_refs = [
        r
        for r in (
            _make_source_ref(
                root_res,
                loc=f.get("location"),
                expression=f.get("expression"),
                kind=f.get("kind"),
            )
            for f in [*effect_facts, *retry_facts]
        )
        if r is not None
    ]
    if effect_facts:
        _add_obligation(
            bucket,
            oid="OBL-EFFECT-SAFETY",
            domain="external_effects",
            method="fault+stateful+calibration",
            rule_id="RULE-EXTERNAL-EFFECT",
            reason="Observed network_write or db_write side-effect call site",
            source_refs=effect_refs,
        )
    if effect_facts and retry_facts:
        _add_obligation(
            bucket,
            oid="OBL-IDEMPOTENCY-FAULT",
            domain="reliability",
            method="fault+idempotency+trace",
            rule_id="RULE-RETRY-PERSIST",
            reason="External write combined with retry loop or exception/cleanup seam",
            source_refs=retry_refs,
        )

    unresolved_refs: list[dict] = []
    for u in unresolved:
        expr = u.get("expression", "")
        u_ref = _make_source_ref(
            root_res,
            loc=u.get("location"),
            expression=expr,
            kind=u.get("resolution") or u.get("kind") or "unresolved",
        )
        if u_ref is not None:
            unresolved_refs.append(u_ref)
        loc_tag = f" at {u_ref['ref']}" if u_ref else ""
        _add_obligation(
            bucket,
            oid="OBL-RESOLVE-UNRESOLVED",
            domain="resolution",
            method="review",
            rule_id="RULE-UNRESOLVED-CALL",
            reason=f"Unresolved call/dispatch `{expr}`{loc_tag} cannot confirm absence or presence of external HTTP/DB effects",
            source_refs=[u_ref] if u_ref else None,
        )

    if (
        len(unresolved) >= unresolved_escalation_threshold
        or analysis.get("coverage", {}).get("truncated")
        or uncertain_graph
    ):
        scope = "full"
        _add_obligation(
            bucket,
            oid="OBL-ESCALATE-FULL-REVIEW",
            domain="uncertainty",
            method="full_verify+review",
            rule_id="RULE-HEAVY-UNRESOLVED",
            reason=(
                f"Escalated to full verification due to uncertainty/truncation "
                f"(unresolved={len(unresolved)}, truncated={analysis.get('coverage', {}).get('truncated')})"
            ),
            source_refs=unresolved_refs,
        )

    doc_rule_hits = [
        f"Policy/spec markers found in documentation file {rel}"
        for rel in affected_files
        if rel.endswith(_PLAIN_DOC_EXTS) and _md_contains_policy(root_res, rel)
    ]
    semantic = evaluate_semantic_risk(
        root_res,
        intent=task,
        raw_user_prompt=raw_user_prompt,
        agent_summary=agent_summary,
        changed=changed_files,
        affected=affected_files,
        stack=stack,
        analysis=analysis,
        doc_rule_hits=doc_rule_hits,
        risk_declaration=risk_declaration,
        uncertain_graph=uncertain_graph,
    )

    task_lower = (task + " " + (semantic["raw_user_prompt_redacted"] or "")).lower()
    has_conc_signal = any(
        s.get("category") == "concurrency_reliability"
        and s.get("source") in ("raw_user_prompt", "intent", "agent_summary", "risk_declaration")
        for s in semantic["risk_signals"]
    )
    if (
        task_lower.strip()
        and not semantic["doc_example_suppressed"]
        and (
            has_conc_signal
            or any(
                k in task_lower
                for k in ("worker", "concurrent", "race", "lock", "lease", "reconcile", "recovery")
            )
        )
    ):
        _add_obligation(
            bucket,
            oid="OBL-CONCURRENCY",
            domain="concurrency",
            method="schedule+stateful+fault",
            rule_id="RULE-TASK-CONCURRENCY",
            reason=f"Task description indicates concurrency/recovery risk: {(raw_user_prompt or task)[:80]}",
        )

    # Detect transition and proof targets independently of the declared risk level.
    from ..formal import select_formal_methods

    categories = {s.get("category") for s in semantic["risk_signals"]}
    text = "" if semantic["doc_example_suppressed"] else task_lower
    for rel in code_changes:
        path = root_res / rel
        if path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root_res):
            with path.open(encoding="utf-8", errors="ignore") as source:
                text += "\n" + source.read(131072).lower().replace("_", " ")
    money = "financial_value_flow" in categories or bool(
        re.search(
            r"\b(?:money|escrow|refunds?|payments?|ledger|payout|currency|commission|paid minor)\b", text
        )
    )
    transitions = bool(
        re.search(
            r"\b(?:state machine|state transitions?|lifecycle|workflow|booking|reservation|reserve|"
            r"transition|trạng thái|đặt chỗ)\b|\b(?:state|status)\s*=",
            text,
        )
    )
    formal = select_formal_methods(
        risk=semantic["risk_floor"],
        has_state_machine=transitions,
        has_money_or_assets=money,
        has_multi_actor=bool(re.search(r"multi[- ]actor|multiple users|buyer|seller|nhiều tác nhân", text)),
        has_assets=bool((risk_declaration or {}).get("assets")) or bool(re.search(r"\bassets?\b", text)),
        has_concurrency="concurrency_reliability" in categories
        or bool(re.search(r"\b(?:concurrency|concurrent|race|locking|double booking|đồng thời)\b", text)),
        has_arithmetic_constraints=bool(
            re.search(r"\b(?:arithmetic|rounding|integer bounds|numeric constraints|làm tròn)\b", text)
        ),
        has_algorithmic_proof_need=bool(
            re.search(
                r"unbounded proof|algorithmic invariant|mathematical invariant|prove for all|"
                r"tranche.{0,60}(?:round|remainder|sum)|chứng minh tổng quát",
                text,
            )
        ),
    )
    for tool in formal["selected"]:
        oid = {"tlc": "OBL-TLC-MODEL", "lean": "OBL-LEAN-PROOF", "z3": "OBL-Z3-SMT"}[tool]
        _add_obligation(
            bucket,
            oid=oid,
            domain="formal",
            method=tool,
            rule_id=f"RULE-TARGET-{tool.upper()}",
            reason=formal["reasons"][tool],
        )
        if tool == "tlc":
            _add_obligation(
                bucket,
                oid="OBL-MODEL-REPLAY",
                domain="implementation",
                method="model_replay",
                rule_id="RULE-TARGET-REPLAY",
                reason="Check enabledness and state against the implementation after each action.",
            )

    # 4. Intent rule decomposition & cross-action interaction risk (skipped for plain docs/typo tasks)
    discovered_rules: list[dict[str, Any]] = []
    interaction_summary: dict[str, Any] = {
        "actions_count": 0,
        "interactions_count": 0,
        "active_count": 0,
        "excluded_count": 0,
        "reopened_exclusions": [],
        "hazards": [],
    }
    if not semantic["doc_example_suppressed"]:
        if isinstance(intent_rules, dict):
            discovered_rules = list(intent_rules.get("rules") or [])
        elif isinstance(intent_rules, list):
            discovered_rules = list(intent_rules)
        elif (raw_user_prompt or task).strip():
            discovered_rules = decompose_intent_rules(raw_user_prompt or task)["rules"]

        evaluated_exclusions: list[dict[str, Any]] = []
        reopened_ids: list[str] = []
        if exclusions:
            ex_eval = evaluate_exclusions(
                exclusions,
                current_assumptions=current_assumptions or [],
                current_model_digest=current_model_digest or "",
            )
            evaluated_exclusions = ex_eval["exclusions"]
            reopened_ids = ex_eval["reopened_ids"]

        declared_actions = (
            action_model.get("actions")
            if isinstance(action_model, dict)
            else (list(action_model) if isinstance(action_model, list) else None)
        )
        extracted_actions: list[Any] = []
        prod_py_targets = [
            p
            for p in py_targets
            if not p.startswith(("checks/", "tests/", "mutants/", "scripts/"))
            and Path(p).name not in ("harness.py",)
        ]
        if declared_actions is not None or (prod_py_targets and facts):
            extracted_actions = extract_action_specs(
                root_res,
                analysis=analysis if prod_py_targets else {"facts": [], "unresolved": []},
                declared_actions=declared_actions,
                files=prod_py_targets or None,
                changed=changed_files,
            )

        active_interactions: list[dict[str, Any]] = []
        excluded_count = 0
        if len(extracted_actions) >= 2:
            det = detect_interactions(
                extracted_actions, rules=discovered_rules, exclusions=evaluated_exclusions
            )
            active_interactions = det["interactions"]
            excluded_count = len(det["excluded_interactions"])
        if interactions is not None:
            # Declarations supplement discovery. An empty list or disposition cannot erase a hazard.
            known = {it["interaction_id"] for it in active_interactions}
            excluded = {ex["interaction_id"] for ex in evaluated_exclusions if ex["status"] == "active"}
            for it in (
                interactions.get("interactions", []) if isinstance(interactions, dict) else interactions
            ):
                iid = it.get("interaction_id")
                if not iid or len(it.get("actions", [])) < 2:
                    raise ValueError("interaction needs an ID and at least two actions")
                if iid in excluded:
                    excluded_count += 1
                elif iid not in known:
                    known.add(iid)
                    active_interactions.append({**it, "disposition": "active"})

        hazards = sorted({h for it in active_interactions for h in (it.get("hazard_types") or [])})
        interaction_summary = {
            "actions_count": len(extracted_actions),
            "interactions_count": len(active_interactions) + excluded_count,
            "active_count": len(active_interactions),
            "excluded_count": excluded_count,
            "reopened_exclusions": reopened_ids,
            "hazards": hazards,
            "interactions": [
                {
                    "interaction_id": it.get("interaction_id"),
                    "actions": it.get("actions"),
                    "hazard_types": it.get("hazard_types"),
                    "alias_status": it.get("alias_status"),
                    "priority_score": it.get("priority_score"),
                }
                for it in active_interactions[:20]
            ],
        }
        explicit_int_input = action_model is not None or interactions is not None or bool(reopened_ids)
        concrete_hazards = {h for h in hazards if h != "unknown_alias_interference"}
        baseline_covers_stateful = any(
            isinstance(ob, dict)
            and any(
                tok in ("stateful", "schedule", "alignment", "tlc", "model_replay", "idempotency")
                for tok in split_method_tokens(str(ob.get("method", "")))
            )
            for ob in (baseline_obligations or [])
        )
        if active_interactions and not concrete_hazards and not explicit_int_input:
            _add_obligation(
                bucket,
                oid="OBL-RESOLVE-UNRESOLVED",
                domain="resolution",
                method="review",
                rule_id="RULE-UNKNOWN-RESOURCE-ALIAS",
                reason="Resolve uncertain resource aliasing with a shared-key test or a disjointness witness.",
            )
        if active_interactions and extracted_actions:
            # Plan only a bounded priority window; never mark deferred work covered.
            window = int(action_model.get("planning_window", 32)) if isinstance(action_model, dict) else 32
            if window < 1:
                raise ValueError("planning_window must be positive")
            selected = [
                dict(i, hazard_types=i.get("hazard_types") or [])
                for i in active_interactions[:window]
                if len(i.get("actions") or []) >= 2
            ]
            bounds = action_model if isinstance(action_model, dict) else {}
            campaign = synthesize_interaction_sequences(
                selected,
                extracted_actions,
                max_sequences=bounds.get("max_sequences", 64),
                max_depth=bounds.get("max_depth", 4),
            )
            campaign["deferred_interactions"] = len(active_interactions) - len(selected)
            if campaign["deferred_interactions"]:
                campaign["status"] = "inconclusive"
            interaction_summary["campaign"] = campaign
        if active_interactions and (
            explicit_int_input or (concrete_hazards and not baseline_covers_stateful)
        ):
            _add_obligation(
                bucket,
                oid="OBL-CROSS-ACTION-INTERACTION",
                domain="interactions",
                method="stateful+trace",
                rule_id="RULE-CROSS-ACTION-INTERACTION",
                reason=(
                    f"Detected {len(active_interactions)} cross-action interaction(s)"
                    + (f" ({', '.join(hazards[:4])})" if hazards else "")
                    + (f"; {len(reopened_ids)} reopened exclusion(s)" if reopened_ids else "")
                ),
            )
            high_hazards = {
                "stale_reference_or_version",
                "guard_invalidation",
                "shared_entitlement_cross_table",
                "write_write",
                "shared_external_effect",
            }
            if set(hazards) & high_hazards:
                semantic["risk_floor"] = _max_risk_floor(semantic["risk_floor"], "high")
                semantic["high_risk_domain"] = True
                detail = f"Cross-action interaction hazards detected: {', '.join(sorted(set(hazards) & high_hazards))}"
                if detail not in semantic["risk_reasons"]:
                    semantic["risk_reasons"].append(detail)
                semantic["risk_signals"].append(
                    {
                        "category": "cross_action_interaction",
                        "signal": "interactions:high_consequence_hazard",
                        "floor": "high",
                        "source": "interactions",
                        "detail": detail,
                    }
                )

    # 5. Monotone addition of agent-requested extra obligations (agents can only add, never drop)
    for req in agent_requests or []:
        _add_obligation(
            bucket,
            oid=str(req["id"]),
            domain=str(req.get("domain", "agent_requested")),
            method=str(req.get("method", "command")),
            rule_id="RULE-AGENT-ADD",
            reason=str(req.get("reason", "Additional obligation requested by agent")),
            required=True,
            source_refs=req.get("source_refs"),
        )

    obligations = sorted(bucket.values(), key=lambda o: o["id"])
    return {
        "policy_rules_version": POLICY_RULES_VERSION,
        "read_only": True,
        "scope": scope,
        "task": task,
        "changed": changed_files,
        "affected": affected_files,
        "uncertain_graph": uncertain_graph,
        "impact_warnings": impact_warnings,
        "risk_floor": semantic["risk_floor"],
        "high_risk_domain": semantic["high_risk_domain"],
        "doc_example_suppressed": semantic["doc_example_suppressed"],
        "risk_reasons": semantic["risk_reasons"],
        "risk_signals": semantic["risk_signals"],
        "raw_user_prompt_redacted": semantic["raw_user_prompt_redacted"],
        "raw_user_prompt_digest": semantic["raw_user_prompt_digest"],
        "downgrade_rejected": semantic["downgrade_rejected"],
        "formal_selection": formal,
        "discovered_rules": discovered_rules,
        "interaction_summary": interaction_summary,
        "analysis_summary": {
            "files_analyzed": analysis.get("coverage", {}).get("files_analyzed", 0),
            "facts_count": len(facts),
            "unresolved_count": len(unresolved),
            "truncated": bool(analysis.get("coverage", {}).get("truncated")),
        },
        "obligations": obligations,
    }
