"""Static-dynamic effect reconciliation and external operation state classification."""

from __future__ import annotations

from .trace import validate_trace

_OPERATION_EVENT_KINDS = frozenset({"HttpRequest", "HttpResponse", "Timeout", "Exception", "DbWrite"})
_EFFECT_EVENT_KINDS = frozenset({"HttpRequest", "DbWrite", "FileWrite"})


def classify_external_operations(trace_report: dict) -> list[dict]:
    """Classify each external operation by ID into request_sent, acked, persisted, rolled_back, ambiguous, or retry."""
    events = trace_report.get("events", [])
    by_op: dict[str, list[dict]] = {}
    pending_writes_by_tx: dict[tuple[str, str], set[str]] = {}
    persisted_ops: set[str] = set()
    rolled_back_ops: set[str] = set()

    for ev in events:
        kind = ev.get("kind")
        op_id = str(ev.get("operation_id") or "")
        attrs = ev.get("sanitized_attributes") or {}
        conn_id = str(attrs.get("conn_id") or ev.get("actor") or "default_conn")
        tx_id = str(attrs.get("tx_id") or "__default_tx__")
        tx_key = (conn_id, tx_id)

        if kind == "TransactionBegin":
            pending_writes_by_tx[tx_key] = set()
            if op_id and tx_id == "__default_tx__":
                pending_writes_by_tx.get((conn_id, "__default_tx__"), set()).discard(op_id)
        elif kind == "DbWrite":
            if op_id:
                pending_writes_by_tx.setdefault(tx_key, set()).add(op_id)
                by_op.setdefault(op_id, []).append(ev)
        elif kind == "TransactionRollback":
            rolled = pending_writes_by_tx.pop(tx_key, set())
            if op_id:
                rolled.add(op_id)
                if tx_id == "__default_tx__":
                    pending_writes_by_tx.get((conn_id, "__default_tx__"), set()).discard(op_id)
            rolled_back_ops.update(rolled)
        elif kind == "TransactionCommit":
            committed = pending_writes_by_tx.pop(tx_key, set())
            if (
                op_id
                and tx_id == "__default_tx__"
                and op_id in pending_writes_by_tx.get((conn_id, "__default_tx__"), set())
            ):
                committed.add(op_id)
                pending_writes_by_tx[(conn_id, "__default_tx__")].discard(op_id)
            persisted_ops.update(committed)
        elif op_id and kind in _OPERATION_EVENT_KINDS:
            by_op.setdefault(op_id, []).append(ev)

    classified: list[dict] = []
    for op_id in sorted(by_op):
        evs = by_op[op_id]
        reqs = [e for e in evs if e["kind"] == "HttpRequest"]
        resps = [e for e in evs if e["kind"] == "HttpResponse"]
        timeouts_or_errs = [e for e in evs if e["kind"] in ("Timeout", "Exception")]
        has_db_write = any(e["kind"] == "DbWrite" for e in evs)
        persisted = has_db_write and (op_id in persisted_ops)
        rolled_back = has_db_write and (op_id in rolled_back_ops) and not persisted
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
        elif rolled_back:
            state = "rolled_back"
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


def _pop_matching_frame(stack: list[dict], seam: str | None) -> dict | None:
    if not stack:
        return None
    if seam is not None:
        for idx in range(len(stack) - 1, -1, -1):
            if stack[idx]["seam"] == str(seam):
                return stack.pop(idx)
    return stack.pop()


def reconcile_effects(
    static_analysis: dict,
    trace_report: dict,
    *,
    required_seams: list[str] | None = None,
    forbid_effects_in_seams: dict[str, list[str]] | None = None,
) -> dict:
    """Reconcile static analyzer effect sites against observed dynamic traces and causal seam coverage."""
    if trace_report.get("status") != "pass":
        return {
            "status": "inconclusive",
            "reasons": ["incomplete_or_inconclusive_trace", *trace_report.get("inconclusive_reasons", [])],
            "operations": classify_external_operations(trace_report),
            "violations": [],
            "triage_items": [],
        }

    trace_check = validate_trace(trace_report)
    if trace_check["status"] != "pass":
        return {
            "status": "inconclusive",
            "reasons": ["incomplete_or_inconclusive_trace", *trace_check["inconclusive_reasons"]],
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

    # Resolve active seam scope causally via parent_event_id / correlation_id / matching actor frames
    events_by_id: dict[str, dict] = {}
    frame_by_enter_id: dict[str, dict] = {}
    active_frames: dict[str, dict] = {}
    actor_stacks: dict[str, list[dict]] = {}
    corr_stacks: dict[str, list[dict]] = {}
    violations: list[dict] = []
    seen_viol: set[tuple[str, str]] = set()
    ambiguous_events: list[str] = []

    for ev in events:
        eid = ev.get("event_id")
        if isinstance(eid, str):
            events_by_id[eid] = ev
        attrs = ev.get("sanitized_attributes", {})
        actor = str(ev.get("actor", "main"))
        corr_id = ev.get("correlation_id")
        parent_id = (
            ev.get("parent_event_id") if ev.get("parent_event_id") is not None else ev.get("causal_parent")
        )
        ev_seam = attrs.get("seam") or attrs.get("function")

        if ev["kind"] == "FunctionEnter" and ev_seam:
            frame = {
                "event_id": eid,
                "seam": str(ev_seam),
                "actor": actor,
                "correlation_id": str(corr_id) if corr_id is not None else None,
            }
            if isinstance(eid, str):
                frame_by_enter_id[eid] = frame
                active_frames[eid] = frame
            actor_stacks.setdefault(actor, []).append(frame)
            if corr_id is not None:
                corr_stacks.setdefault(str(corr_id), []).append(frame)
        elif ev["kind"] == "FunctionExit":
            popped = None
            if isinstance(parent_id, str) and parent_id in active_frames:
                popped = active_frames.pop(parent_id)
                if popped["actor"] in actor_stacks and popped in actor_stacks[popped["actor"]]:
                    actor_stacks[popped["actor"]].remove(popped)
                if popped["correlation_id"] and popped in corr_stacks.get(popped["correlation_id"], []):
                    corr_stacks[popped["correlation_id"]].remove(popped)
            else:
                if corr_id is not None and corr_stacks.get(str(corr_id)):
                    popped = _pop_matching_frame(corr_stacks[str(corr_id)], ev_seam)
                    if popped and popped in actor_stacks.get(popped["actor"], []):
                        actor_stacks[popped["actor"]].remove(popped)
                else:
                    popped = _pop_matching_frame(actor_stacks.get(actor, []), ev_seam)
                    if (
                        popped
                        and popped["correlation_id"]
                        and popped in corr_stacks.get(popped["correlation_id"], [])
                    ):
                        corr_stacks[popped["correlation_id"]].remove(popped)
                if popped and isinstance(popped.get("event_id"), str):
                    active_frames.pop(popped["event_id"], None)

        candidate_seams: set[str] = set()
        linked_causally = False

        # 1. Walk causal parent chain
        cur_pid = parent_id
        visited_anc: set[str] = set()
        while isinstance(cur_pid, str) and cur_pid not in visited_anc:
            visited_anc.add(cur_pid)
            if cur_pid in frame_by_enter_id:
                candidate_seams.add(frame_by_enter_id[cur_pid]["seam"])
                linked_causally = True
            anc_ev = events_by_id.get(cur_pid)
            if not anc_ev:
                break
            anc_seam = (anc_ev.get("sanitized_attributes") or {}).get("seam") or (
                anc_ev.get("sanitized_attributes") or {}
            ).get("function")
            if anc_seam and anc_ev.get("kind") == "FunctionEnter":
                candidate_seams.add(str(anc_seam))
                linked_causally = True
            cur_pid = (
                anc_ev.get("parent_event_id")
                if anc_ev.get("parent_event_id") is not None
                else anc_ev.get("causal_parent")
            )

        # 2. Match active frames in same correlation_id chain
        if corr_id is not None and corr_stacks.get(str(corr_id)):
            for frame in corr_stacks[str(corr_id)]:
                candidate_seams.add(frame["seam"])
            linked_causally = True

        # 3. Fallback to same-actor stack only when event has no conflicting correlation_id
        if not linked_causally and corr_id is None and actor_stacks.get(actor):
            for frame in actor_stacks[actor]:
                candidate_seams.add(frame["seam"])
            linked_causally = True

        if ev_seam:
            candidate_seams.add(str(ev_seam))

        method = attrs.get("method")
        if (
            not linked_causally
            and ev["kind"] in _EFFECT_EVENT_KINDS
            and (not ev_seam or str(ev_seam) == "default")
            and corr_id is None
            and active_frames
        ):
            for frame in active_frames.values():
                forb_list = (forbid_effects_in_seams or {}).get(frame["seam"])
                if forb_list and (ev["kind"] in forb_list or (method and method in forb_list)):
                    if isinstance(eid, str):
                        ambiguous_events.append(eid)
                    break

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

    if violations:
        status = "fail"
        reasons = [f"forbidden_effect_in_seam:{v['seam']}:{v['kind']}" for v in violations]
    elif ambiguous_events:
        status = "inconclusive"
        reasons = [f"ambiguous_causal_scope:{','.join(sorted(set(ambiguous_events)))}"]
    else:
        status = "pass"
        reasons = []
    return {
        "status": status,
        "reasons": reasons,
        "observed_seams": sorted(observed_seams),
        "operations": operations,
        "violations": violations,
        "triage_items": triage_items,
    }
