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
        persisted = any(
            (
                e["kind"] == "HttpResponse"
                and e.get("sanitized_attributes", {}).get("receipt_present") is True
                and not timeouts_or_errs
            )
            or e["kind"] in ("DbWrite", "TransactionCommit")
            for e in evs
        )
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
        elif reqs and resps and persisted:
            state = "persisted"
        elif reqs and resps:
            state = "acked"
        elif reqs:
            state = "ambiguous"
        else:
            state = "persisted" if persisted else "request_sent"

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

    violations: list[dict] = []
    for seam, forbidden in (forbid_effects_in_seams or {}).items():
        forb_set = set(forbidden)
        for ev in events:
            attrs = ev.get("sanitized_attributes", {})
            ev_seam = attrs.get("seam") or attrs.get("function")
            if ev_seam != seam:
                continue
            method = attrs.get("method")
            if ev["kind"] in forb_set or (method and method in forb_set):
                violations.append(
                    {
                        "seam": seam,
                        "event_id": ev["event_id"],
                        "kind": ev["kind"],
                        "method": method,
                        "operation_id": ev.get("operation_id"),
                    }
                )

    operations = classify_external_operations(trace_report)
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
