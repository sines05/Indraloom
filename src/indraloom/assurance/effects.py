"""Static-dynamic effect reconciliation and external operation state classification."""

from __future__ import annotations


def classify_external_operations(trace_report: dict) -> list[dict]:
    """Classify each external operation by ID into request_sent, acked, persisted, ambiguous, or retry."""
    events = trace_report.get("events", [])
    by_op: dict[str, list[dict]] = {}
    for ev in events:
        op_id = ev.get("operation_id")
        if not op_id:
            continue
        if ev.get("kind") in (
            "HttpRequest",
            "HttpResponse",
            "Timeout",
            "Exception",
            "DbWrite",
            "TransactionCommit",
        ):
            by_op.setdefault(str(op_id), []).append(ev)

    classified: list[dict] = []
    for op_id in sorted(by_op):
        evs = by_op[op_id]
        reqs = [e for e in evs if e["kind"] == "HttpRequest"]
        resps = [e for e in evs if e["kind"] == "HttpResponse"]
        timeouts_or_errs = [e for e in evs if e["kind"] in ("Timeout", "Exception")]
        has_db_write = any(e["kind"] == "DbWrite" for e in evs)
        has_commit = any(e["kind"] == "TransactionCommit" for e in evs)
        persisted = has_db_write and has_commit
        methods = sorted(
            {
                str(e.get("sanitized_attributes", {}).get("method", ""))
                for e in reqs
                if e.get("sanitized_attributes", {}).get("method")
            }
        )
        seams = sorted(
            {
                str(e.get("sanitized_attributes", {}).get("seam", ""))
                for e in evs
                if e.get("sanitized_attributes", {}).get("seam")
            }
        )

        if len(reqs) > 1:
            state = "retry"
        elif reqs and timeouts_or_errs:
            # Timeout or lost ACK after request NEVER becomes 'rejected'
            state = "ambiguous"
        elif persisted:
            state = "persisted"
        elif reqs and resps:
            state = "acked"
        elif reqs:
            state = "ambiguous"
        elif has_db_write:
            state = "uncommitted_write"
        else:
            state = "request_sent"

        classified.append(
            {
                "operation_id": op_id,
                "state": state,
                "request_count": len(reqs),
                "response_count": len(resps),
                "timeout_or_error_count": len(timeouts_or_errs),
                "methods": methods,
                "seams": seams,
            }
        )
    return classified


def reconcile_effects(
    static_analysis: dict,
    trace_report: dict,
    *,
    required_seams: list[str] | None = None,
    forbid_effects_in_seams: dict[str, list[str]] | None = None,
) -> dict:
    """Reconcile static analyzer effect sites against observed dynamic traces and seam coverage."""
    if trace_report.get("status") != "pass":
        return {
            "status": "inconclusive",
            "reasons": ["incomplete_or_inconclusive_trace", *trace_report.get("inconclusive_reasons", [])],
            "operations": classify_external_operations(trace_report),
            "violations": [],
            "triage_items": [],
        }

    events = trace_report.get("events", [])
    observed_seams: set[str] = set()
    for ev in events:
        attrs = ev.get("sanitized_attributes", {})
        if attrs.get("seam"):
            observed_seams.add(str(attrs["seam"]))
        if attrs.get("function"):
            observed_seams.add(str(attrs["function"]))

    missing_seams = [s for s in (required_seams or []) if s not in observed_seams]
    if missing_seams:
        return {
            "status": "inconclusive",
            "reasons": [f"missing_seam_coverage:{','.join(missing_seams)}"],
            "observed_seams": sorted(observed_seams),
            "operations": classify_external_operations(trace_report),
            "violations": [],
            "triage_items": [],
        }

    operations = classify_external_operations(trace_report)
    if forbid_effects_in_seams and not operations:
        return {
            "status": "inconclusive",
            "reasons": ["no_observed_operations"],
            "observed_seams": sorted(observed_seams),
            "operations": operations,
            "violations": [],
            "triage_items": [],
        }

    # Track per-actor active seam stack from FunctionEnter / FunctionExit markers as well as explicit seam tags.
    active_stack: dict[str, list[str]] = {}
    violations: list[dict] = []
    seen_viol: set[tuple[str, str]] = set()
    for ev in events:
        attrs = ev.get("sanitized_attributes", {})
        actor = str(ev.get("actor", "main"))
        ev_seam = attrs.get("seam") or attrs.get("function")
        if ev["kind"] == "FunctionEnter" and ev_seam:
            active_stack.setdefault(actor, []).append(str(ev_seam))
        elif ev["kind"] == "FunctionExit":
            stk = active_stack.get(actor, [])
            if stk:
                if ev_seam and ev_seam in stk:
                    while stk:
                        popped = stk.pop()
                        if popped == ev_seam:
                            break
                else:
                    stk.pop()

        candidate_seams = set(active_stack.get(actor, []))
        if ev_seam:
            candidate_seams.add(str(ev_seam))

        method = attrs.get("method")
        for seam, forbidden in (forbid_effects_in_seams or {}).items():
            if seam not in candidate_seams:
                continue
            forb_set = set(forbidden)
            if ev["kind"] in forb_set or (method and method in forb_set):
                key = (seam, str(ev["event_id"]))
                if key not in seen_viol:
                    seen_viol.add(key)
                    violations.append(
                        {
                            "seam": seam,
                            "event_id": ev["event_id"],
                            "kind": ev["kind"],
                            "method": method,
                            "operation_id": ev.get("operation_id"),
                        }
                    )
    observed_methods = {m for op in operations for m in op["methods"]}
    triage_items: list[dict] = []

    for fact in static_analysis.get("facts", []):
        hint = fact.get("effect_hint")
        if hint == "network_write" and "POST" not in observed_methods and "PUT" not in observed_methods:
            triage_items.append(
                {
                    "kind": "static_unobserved_effect",
                    "expression": fact.get("expression"),
                    "location": fact.get("location"),
                    "note": "Static analyzer detected network_write site not executed in observed trace",
                }
            )
    for u in static_analysis.get("unresolved", []):
        triage_items.append(
            {
                "kind": "unresolved_static_call",
                "expression": u.get("expression"),
                "location": u.get("location"),
                "note": "Static dispatch could not be resolved; verify trace covered intended implementation",
            }
        )

    status = "fail" if violations else "pass"
    return {
        "status": status,
        "reasons": [f"forbidden_effect_in_seam:{v['seam']}:{v['kind']}" for v in violations],
        "observed_seams": sorted(observed_seams),
        "operations": operations,
        "violations": violations,
        "triage_items": triage_items,
    }
