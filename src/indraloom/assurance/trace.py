"""Trace event vocabulary, adapters (driver/SQLite/fake remote/clock/sys.monitoring/OTel), and strict redaction."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from .records import loads_strict

EVENT_KINDS = frozenset(
    {
        "FunctionEnter",
        "FunctionExit",
        "StateRead",
        "StateWrite",
        "HttpRequest",
        "HttpResponse",
        "DbRead",
        "DbWrite",
        "TransactionBegin",
        "TransactionCommit",
        "TransactionRollback",
        "FileWrite",
        "LockAcquire",
        "LockRelease",
        "TaskSpawn",
        "Exception",
        "Timeout",
        "Restart",
    }
)

ALLOWED_ATTRIBUTE_KEYS = frozenset(
    {
        "status_code",
        "method",
        "table",
        "op",
        "rowcount",
        "accepted",
        "lease_version",
        "worker_id",
        "job_id",
        "receipt_present",
        "error_type",
        "duration_ms",
        "url_path",
        "delta_submit_attempts",
        "phase",
        "state",
        "kind",
        "seam",
        "exitcode",
        "outcome",
        "function",
        "status",
        "conn_id",
        "tx_id",
        "resource_key",
        "commit_status",
        "retry_id",
        "invoke_ns",
        "return_ns",
        "kill_point",
        "durable_snapshot_ref",
        "replica_id",
        "fault_site",
        "actor_id",
    }
)

_SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9._\-+=]+", re.IGNORECASE),
    re.compile(r"\b(?:sk|ghp|gho|glpat|AKIA)[_-]?[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)(password|passwd|secret|api_key|token)\s*=\s*['\"]?[^\s'\";]+"),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
)
_SQL_OP_TABLE_RE = re.compile(
    r"^\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|BEGIN|COMMIT|ROLLBACK)\b"
    r"(?:\s+(?:INTO|FROM|TABLE|OR\s+REPLACE\s+INTO))?"
    r"(?:\s+(?!IMMEDIATE\b|DEFERRED\b|EXCLUSIVE\b|TRANSACTION\b)([A-Za-z_][A-Za-z0-9_]*))?",
    re.IGNORECASE,
)


def _redact_ident(raw_val: object, sentinels: list[str] | None = None) -> str:
    text = str(raw_val)
    for pat in _SECRET_PATTERNS:
        text = pat.sub(
            lambda m: f"h-{hashlib.sha256(m.group(0).encode('utf-8')).hexdigest()[:10]}",
            text,
        )
    for s in sentinels or []:
        if s and s in text:
            tag = f"h-{hashlib.sha256(s.encode('utf-8')).hexdigest()[:10]}"
            text = text.replace(s, tag)
    return text[:120]


def _sanitize_any(obj: object, sentinels: list[str] | None = None) -> object:
    if isinstance(obj, str):
        return redact_text(obj, sentinels=sentinels)[:240]
    if isinstance(obj, (bool, int, float, type(None))):
        return obj
    if isinstance(obj, list):
        return [_sanitize_any(item, sentinels=sentinels) for item in obj]
    if isinstance(obj, dict):
        return {
            redact_text(str(k), sentinels=sentinels)[:120]: _sanitize_any(v, sentinels=sentinels)
            for k, v in obj.items()
        }
    return redact_text(str(obj), sentinels=sentinels)[:240]


def redact_text(text: str, *, sentinels: list[str] | None = None) -> str:
    """Redact credentials, PII patterns, and explicit sentinels from log or trace strings."""
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    for item in sentinels or []:
        if item:
            out = out.replace(item, "[REDACTED]")
    return out


def sanitize_attributes(
    attrs: dict | None,
    *,
    allowed_keys: frozenset[str] = ALLOWED_ATTRIBUTE_KEYS,
    sentinels: list[str] | None = None,
) -> tuple[dict, list[str]]:
    """Keep allowlisted metadata keys only and redact any sensitive text fragments."""
    if not attrs:
        return {}, []
    clean: dict = {}
    dropped_keys: list[str] = []
    for k, v in attrs.items():
        if k not in allowed_keys:
            dropped_keys.append(str(k))
            continue
        if isinstance(v, str):
            clean[k] = redact_text(v, sentinels=sentinels)[:240]
        elif isinstance(v, (bool, int, float, type(None))):
            clean[k] = v
        else:
            clean[k] = redact_text(str(v), sentinels=sentinels)[:240]
    return clean, sorted(dropped_keys)


class VirtualClock:
    """Deterministic virtual monotonic clock (nanoseconds)."""

    def __init__(self, initial_ns: int = 0):
        self._now_ns = initial_ns

    def now_ns(self) -> int:
        return self._now_ns

    def advance_ns(self, delta_ns: int) -> int:
        if delta_ns < 0:
            raise ValueError("VirtualClock cannot move backward")
        self._now_ns += delta_ns
        return self._now_ns

    def advance_to_ns(self, target_ns: int) -> int:
        if target_ns < self._now_ns:
            raise ValueError("VirtualClock cannot move backward")
        self._now_ns = target_ns
        return self._now_ns


class TraceRecorder:
    """Bounded, sentinel-checked runtime trace recorder emitting redacted JSONL events."""

    def __init__(
        self,
        case_id: str,
        *,
        max_events: int = 10_000,
        allowed_keys: frozenset[str] | None = None,
        forbid_sentinels: list[str] | None = None,
        clock: VirtualClock | None = None,
        hooks_attached: bool = True,
        fixture_valid: bool = True,
        instance_id: str = "inst-1",
        metadata: dict | None = None,
        stderr: str | None = None,
    ):
        self.forbid_sentinels = [s for s in (forbid_sentinels or []) if s]
        self.case_id = _redact_ident(case_id, self.forbid_sentinels)
        self.max_events = max_events
        self.allowed_keys = allowed_keys or ALLOWED_ATTRIBUTE_KEYS
        self.clock = clock or VirtualClock()
        self.hooks_attached = hooks_attached
        self.fixture_valid = fixture_valid
        self.instance_id = _redact_ident(instance_id, self.forbid_sentinels)
        self.metadata = _sanitize_any(metadata, self.forbid_sentinels) if metadata is not None else None
        self.stderr = (
            redact_text(str(stderr), sentinels=self.forbid_sentinels) if stderr is not None else None
        )
        self.monitoring_backend = "explicit"
        self.dropped_events = 0
        self.truncated = False
        self.events: list[dict] = []
        self._actor_seq: dict[str, int] = {}
        self._next_event_num = 1
        self._next_conn_num = 1
        self._actor_frames: dict[str, list[dict]] = {}
        self._ctx_frames: contextvars.ContextVar[tuple[dict, ...]] = contextvars.ContextVar(
            f"indraloom_trace_frames_{id(self)}", default=()
        )

    def _alloc_conn_id(self) -> str:
        cid = f"conn-{self._next_conn_num}"
        self._next_conn_num += 1
        return cid

    def current_causal_frame(self, actor: str | None = None) -> dict | None:
        if actor is not None:
            red_actor = _redact_ident(actor, self.forbid_sentinels)
            stk = self._actor_frames.get(red_actor)
            if stk:
                return stk[-1]
        if actor in (None, "http_client", "sqlite", "db", "transport"):
            ctx_stk = self._ctx_frames.get()
            if ctx_stk:
                return ctx_stk[-1]
        return None

    def record(
        self,
        kind: str,
        *,
        actor: str = "main",
        action_id: str = "init",
        operation_id: str = "",
        phase: str = "exec",
        causal_parent: str | None = None,
        parent_event_id: str | None = None,
        correlation_id: str | None = None,
        instance_id: str | None = None,
        attributes: dict | None = None,
        metadata: dict | None = None,
        stderr: str | None = None,
    ) -> str | None:
        if kind not in EVENT_KINDS:
            raise ValueError(f"Unsupported trace event kind: {kind!r}")
        if len(self.events) >= self.max_events:
            self.truncated = True
            self.dropped_events += 1
            return None

        eff_actor = _redact_ident(actor, self.forbid_sentinels)
        seq = self._actor_seq.get(eff_actor, 0) + 1
        self._actor_seq[eff_actor] = seq
        event_id = f"ev-{self._next_event_num:06d}"
        self._next_event_num += 1

        sanitized, _ = sanitize_attributes(
            attributes,
            allowed_keys=self.allowed_keys,
            sentinels=self.forbid_sentinels,
        )

        eff_parent = parent_event_id if parent_event_id is not None else causal_parent
        eff_corr = (
            _redact_ident(correlation_id, self.forbid_sentinels) if correlation_id is not None else None
        )
        seam_val = sanitized.get("seam") or sanitized.get("function")

        if kind == "FunctionEnter":
            stk = self._actor_frames.setdefault(eff_actor, [])
            if eff_parent is None and stk:
                eff_parent = stk[-1]["event_id"]
            if eff_corr is None:
                eff_corr = stk[-1]["correlation_id"] if stk else f"corr-{event_id}"
            frame = {
                "event_id": event_id,
                "actor": eff_actor,
                "correlation_id": eff_corr,
                "seam": str(seam_val) if seam_val is not None else None,
            }
            stk.append(frame)
            self._ctx_frames.set((*self._ctx_frames.get(), frame))
        elif kind == "FunctionExit":
            stk = self._actor_frames.get(eff_actor, [])
            popped = None
            if stk:
                if seam_val is not None:
                    for idx in range(len(stk) - 1, -1, -1):
                        if stk[idx]["seam"] == str(seam_val):
                            popped = stk.pop(idx)
                            break
                if popped is None:
                    popped = stk.pop()
            if popped is not None:
                ctx_tup = self._ctx_frames.get()
                for idx in range(len(ctx_tup) - 1, -1, -1):
                    if ctx_tup[idx]["event_id"] == popped["event_id"]:
                        self._ctx_frames.set(ctx_tup[:idx] + ctx_tup[idx + 1 :])
                        break
                if eff_parent is None:
                    eff_parent = popped["event_id"]
                if eff_corr is None:
                    eff_corr = popped["correlation_id"]
        else:
            stk = self._actor_frames.get(eff_actor, [])
            if stk:
                if eff_parent is None:
                    eff_parent = stk[-1]["event_id"]
                if eff_corr is None:
                    eff_corr = stk[-1]["correlation_id"]

        eff_inst = (
            _redact_ident(instance_id, self.forbid_sentinels) if instance_id is not None else self.instance_id
        )

        ev: dict = {
            "event_id": event_id,
            "case_id": self.case_id,
            "action_id": _redact_ident(action_id, self.forbid_sentinels),
            "actor": eff_actor,
            "seq": seq,
            "causal_parent": eff_parent,
            "parent_event_id": eff_parent,
            "correlation_id": eff_corr,
            "instance_id": eff_inst,
            "kind": kind,
            "operation_id": _redact_ident(operation_id, self.forbid_sentinels),
            "phase": _redact_ident(phase, self.forbid_sentinels),
            "monotonic_ns": self.clock.advance_ns(1_000),
            "sanitized_attributes": sanitized,
        }
        if metadata is not None:
            ev["metadata"] = _sanitize_any(metadata, self.forbid_sentinels)
        if stderr is not None:
            ev["stderr"] = redact_text(str(stderr), sentinels=self.forbid_sentinels)
        self.events.append(ev)
        return event_id

    def report(self, *, metadata: dict | None = None, stderr: str | None = None) -> dict:
        rep: dict = {
            "schema": 1,
            "case_id": self.case_id,
            "instance_id": self.instance_id,
            "monitoring_backend": self.monitoring_backend,
            "hooks_attached": self.hooks_attached,
            "fixture_valid": self.fixture_valid,
            "truncated": self.truncated,
            "dropped_events": self.dropped_events,
            "event_count": len(self.events),
            "events": list(self.events),
        }
        eff_meta = metadata if metadata is not None else self.metadata
        eff_err = stderr if stderr is not None else self.stderr
        if eff_meta is not None:
            rep["metadata"] = _sanitize_any(eff_meta, self.forbid_sentinels)
        if eff_err is not None:
            rep["stderr"] = redact_text(str(eff_err), sentinels=self.forbid_sentinels)
        verdict = validate_trace(rep)
        return {**rep, **verdict}

    def save_jsonl(self, path: Path) -> Path:
        target = path.resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(ev, sort_keys=True, allow_nan=False) for ev in self.events]
        blob = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
        text = blob.decode("utf-8")
        for sentinel in self.forbid_sentinels:
            if sentinel in text:
                raise ValueError("Redaction failure: forbidden sentinel leaked into trace serialization")
        fd, tmp_name = tempfile.mkstemp(prefix=".trace-", suffix=".tmp", dir=target.parent)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(blob)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return target


def load_jsonl(path: Path) -> list[dict]:
    """Read a JSONL trace file safely without allowing symlink escapes or corrupt lines."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink trace file: {path}")
    raw = path.resolve(strict=True).read_text(encoding="utf-8")
    events: list[dict] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        obj = loads_strict(line)
        if not isinstance(obj, dict) or obj.get("kind") not in EVENT_KINDS:
            raise ValueError(f"Invalid trace event line: {line[:120]}")
        events.append(obj)
    return events


def validate_trace(report: dict) -> dict:
    """Evaluate trace completeness and ordering invariants (3-valued pass/fail/inconclusive)."""
    reasons: list[str] = []
    if not report.get("hooks_attached", False):
        reasons.append("hooks_not_attached")
    if (
        report.get("observer_attached") is False
        or report.get("observer_active") is False
        or report.get("monitoring_backend") in (None, "", "detached")
    ):
        reasons.append("observer_detached")
    if not report.get("fixture_valid", True):
        reasons.append("invalid_fixture")
    if report.get("truncated", False):
        reasons.append("trace_truncated")
    if int(report.get("dropped_events", 0) or 0) > 0:
        reasons.append(f"dropped_events:{report['dropped_events']}")
    events = report.get("events", [])
    if not isinstance(events, list) or not events:
        reasons.append("empty_trace")
        events = []

    if "event_count" in report:
        declared_count = report.get("event_count")
        if type(declared_count) is not int or declared_count < 0:
            reasons.append("invalid_event_count")
        elif len(events) < declared_count:
            reasons.append(f"truncated_event_tail:{len(events)}/{declared_count}")
        elif len(events) != declared_count:
            reasons.append(f"event_count_mismatch:{len(events)}/{declared_count}")

    # Verify per-actor contiguous seq starting at 1, unique event_id, monotonic timestamps & valid causal parents
    actor_last: dict[str, int] = {}
    seen_ids: set[str] = set()
    prev_ns: int | None = None
    for ev in events:
        if not isinstance(ev, dict):
            reasons.append("malformed_event")
            continue
        eid = ev.get("event_id")
        if not isinstance(eid, str) or not eid:
            reasons.append("missing_event_id")
        elif eid in seen_ids:
            reasons.append(f"duplicate_event_id:{eid}")

        actor = ev.get("actor", "main")
        seq = ev.get("seq")
        expected_seq = actor_last.get(actor, 0) + 1
        if type(seq) is not int or seq != expected_seq:
            reasons.append(f"non_contiguous_seq:{actor}")
            reasons.append(f"out_of_order_seq:{actor}")
            if type(seq) is int and seq > actor_last.get(actor, 0):
                actor_last[actor] = seq
        else:
            actor_last[actor] = seq

        m_ns = ev.get("monotonic_ns")
        if type(m_ns) is int:
            if prev_ns is not None and m_ns < prev_ns:
                reasons.append("out_of_order_monotonic_ns")
            prev_ns = m_ns

        cp_legacy = ev.get("causal_parent")
        cp_new = ev.get("parent_event_id")
        if cp_legacy is not None and cp_new is not None and cp_legacy != cp_new:
            reasons.append(f"inconsistent_causal_parent:{eid}")
        cp = cp_new if cp_new is not None else cp_legacy
        if cp is not None and cp not in seen_ids:
            reasons.append(f"missing_causal_parent:{cp}")
        if isinstance(eid, str) and eid:
            seen_ids.add(eid)

    status = "inconclusive" if reasons else "pass"
    return {"status": status, "inconclusive_reasons": sorted(set(reasons))}


def _parse_sql_meta(sql: str) -> tuple[str, str, str]:
    match = _SQL_OP_TABLE_RE.match(sql)
    if not match:
        return "DbRead", "UNKNOWN", ""
    op = match.group(1).upper()
    table = match.group(2) or ""
    kind = (
        "DbRead"
        if op == "SELECT"
        else (
            "TransactionCommit"
            if op == "COMMIT"
            else (
                "TransactionRollback"
                if op == "ROLLBACK"
                else ("TransactionBegin" if op == "BEGIN" else "DbWrite")
            )
        )
    )
    return kind, op, table


class TracedSQLiteConnection:
    """Thin SQLite connection wrapper recording only SQL operation & table metadata (never values)."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        recorder: TraceRecorder,
        *,
        actor: str = "sqlite",
        action_id: str = "db",
        conn_id: str | None = None,
    ):
        self.conn = conn
        self.recorder = recorder
        self.actor = actor
        self.action_id = action_id
        self.conn_id = conn_id or recorder._alloc_conn_id()
        self._tx_counter = 0
        self._active_tx_id: str | None = None

    def _new_tx(self) -> str:
        self._tx_counter += 1
        self._active_tx_id = f"{self.conn_id}-tx-{self._tx_counter}"
        return self._active_tx_id

    def _ensure_tx(self) -> str:
        return self._active_tx_id or self._new_tx()

    def _causal_kwargs(self) -> dict[str, str | None]:
        frame = self.recorder.current_causal_frame(actor=self.actor)
        if not frame:
            return {}
        return {"parent_event_id": frame["event_id"], "correlation_id": frame["correlation_id"]}

    def execute(
        self, sql: str, params: tuple | list | dict = (), *, operation_id: str | None = None
    ) -> sqlite3.Cursor:
        kind, op, table = _parse_sql_meta(sql)
        if kind == "TransactionBegin":
            tx_id = self._new_tx()
        elif kind in ("TransactionCommit", "TransactionRollback", "DbWrite"):
            tx_id = self._ensure_tx()
        else:
            tx_id = self._active_tx_id

        cur = self.conn.execute(sql, params)
        attrs: dict[str, object] = {
            "op": op,
            "table": table,
            "rowcount": cur.rowcount,
            "conn_id": self.conn_id,
        }
        if tx_id is not None:
            attrs["tx_id"] = tx_id
        default_op_id = (
            ""
            if kind in ("TransactionBegin", "TransactionCommit", "TransactionRollback")
            else (f"{op}:{table}" if table else op)
        )
        self.recorder.record(
            kind,
            actor=self.actor,
            action_id=self.action_id,
            operation_id=operation_id if operation_id is not None else default_op_id,
            attributes=attrs,
            **self._causal_kwargs(),
        )
        if kind in ("TransactionCommit", "TransactionRollback"):
            self._active_tx_id = None
        return cur

    def commit(self, *, operation_id: str = "") -> None:
        tx_id = self._ensure_tx()
        self.conn.commit()
        self.recorder.record(
            "TransactionCommit",
            actor=self.actor,
            action_id=self.action_id,
            operation_id=operation_id,
            attributes={"op": "COMMIT", "conn_id": self.conn_id, "tx_id": tx_id},
            **self._causal_kwargs(),
        )
        self._active_tx_id = None

    def rollback(self, *, operation_id: str = "") -> None:
        tx_id = self._ensure_tx()
        self.conn.rollback()
        self.recorder.record(
            "TransactionRollback",
            actor=self.actor,
            action_id=self.action_id,
            operation_id=operation_id,
            attributes={"op": "ROLLBACK", "conn_id": self.conn_id, "tx_id": tx_id},
            **self._causal_kwargs(),
        )
        self._active_tx_id = None

    def close(self) -> None:
        self.conn.close()


class TracedFakeTransport:
    """Wrapper around FakeRemote emitting HttpRequest, HttpResponse, Timeout, and Exception events."""

    def __init__(
        self,
        inner: object,
        recorder: TraceRecorder,
        *,
        actor: str = "http_client",
        seam: str = "default",
        correlation_id: str | None = None,
        instance_id: str | None = None,
    ):
        self.inner = inner
        self.recorder = recorder
        self.actor = actor
        self.seam = seam
        self.correlation_id = correlation_id
        self.instance_id = instance_id

    def _causal_scope(self) -> tuple[str | None, str | None]:
        frame = self.recorder.current_causal_frame(actor=self.actor)
        parent_id = frame["event_id"] if frame else None
        corr_id = self.correlation_id or (frame["correlation_id"] if frame else None)
        return parent_id, corr_id

    def submit(self, job_id: str, payload: str) -> str:
        parent_id, corr_id = self._causal_scope()
        req_id = self.recorder.record(
            "HttpRequest",
            actor=self.actor,
            action_id=f"submit:{job_id}",
            operation_id=job_id,
            parent_event_id=parent_id,
            correlation_id=corr_id,
            instance_id=self.instance_id,
            attributes={"method": "POST", "url_path": "/submit", "job_id": job_id, "seam": self.seam},
        )
        try:
            receipt = self.inner.submit(job_id, payload)  # type: ignore[attr-defined]
        except TimeoutError as exc:
            self.recorder.record(
                "Timeout",
                actor=self.actor,
                action_id=f"submit:{job_id}",
                operation_id=job_id,
                causal_parent=req_id,
                correlation_id=corr_id,
                instance_id=self.instance_id,
                attributes={"method": "POST", "error_type": type(exc).__name__, "seam": self.seam},
            )
            raise
        except Exception as exc:
            self.recorder.record(
                "Exception",
                actor=self.actor,
                action_id=f"submit:{job_id}",
                operation_id=job_id,
                causal_parent=req_id,
                correlation_id=corr_id,
                instance_id=self.instance_id,
                attributes={"method": "POST", "error_type": type(exc).__name__, "seam": self.seam},
            )
            raise
        self.recorder.record(
            "HttpResponse",
            actor=self.actor,
            action_id=f"submit:{job_id}",
            operation_id=job_id,
            causal_parent=req_id,
            correlation_id=corr_id,
            instance_id=self.instance_id,
            attributes={
                "method": "POST",
                "status_code": 200,
                "receipt_present": bool(receipt),
                "seam": self.seam,
            },
        )
        return receipt

    def poll(self, receipt: str) -> dict | None:
        parent_id, corr_id = self._causal_scope()
        req_id = self.recorder.record(
            "HttpRequest",
            actor=self.actor,
            action_id=f"poll:{receipt}",
            operation_id=receipt,
            parent_event_id=parent_id,
            correlation_id=corr_id,
            instance_id=self.instance_id,
            attributes={"method": "GET", "url_path": "/poll", "receipt_present": True, "seam": self.seam},
        )
        try:
            res = self.inner.poll(receipt)  # type: ignore[attr-defined]
        except TimeoutError as exc:
            self.recorder.record(
                "Timeout",
                actor=self.actor,
                action_id=f"poll:{receipt}",
                operation_id=receipt,
                causal_parent=req_id,
                correlation_id=corr_id,
                instance_id=self.instance_id,
                attributes={"method": "GET", "error_type": type(exc).__name__, "seam": self.seam},
            )
            raise
        except Exception as exc:
            self.recorder.record(
                "Exception",
                actor=self.actor,
                action_id=f"poll:{receipt}",
                operation_id=receipt,
                causal_parent=req_id,
                correlation_id=corr_id,
                instance_id=self.instance_id,
                attributes={"method": "GET", "error_type": type(exc).__name__, "seam": self.seam},
            )
            raise
        self.recorder.record(
            "HttpResponse",
            actor=self.actor,
            action_id=f"poll:{receipt}",
            operation_id=receipt,
            causal_parent=req_id,
            correlation_id=corr_id,
            instance_id=self.instance_id,
            attributes={"method": "GET", "status_code": 200, "seam": self.seam},
        )
        return res


@contextmanager
def sys_monitoring_tracer(recorder: TraceRecorder, target_funcs: set[str], *, actor: str = "monitor"):
    """Opt-in Python 3.12+ sys.monitoring instrumentation; safely degrades to explicit mode on 3.11."""
    mon = getattr(sys, "monitoring", None)
    if mon is None:
        recorder.monitoring_backend = "explicit"
        yield recorder
        return

    tool_id = 4  # Profiler/custom tool slot if free
    acquired = False
    for cand_id in (4, 3, 2, 5):
        try:
            mon.use_tool_id(cand_id, "indraloom-trace")
            tool_id = cand_id
            acquired = True
            break
        except ValueError:
            continue
    if not acquired:
        recorder.monitoring_backend = "explicit"
        yield recorder
        return

    recorder.monitoring_backend = "sys.monitoring"
    events = mon.events

    def on_start(code, offset):
        if code.co_name in target_funcs:
            recorder.record(
                "FunctionEnter", actor=actor, action_id=code.co_name, attributes={"function": code.co_name}
            )

    def on_return(code, offset, retval):
        if code.co_name in target_funcs:
            recorder.record(
                "FunctionExit", actor=actor, action_id=code.co_name, attributes={"function": code.co_name}
            )

    try:
        mon.register_callback(tool_id, events.PY_START, on_start)
        mon.register_callback(tool_id, events.PY_RETURN, on_return)
        mon.set_events(tool_id, events.PY_START | events.PY_RETURN)
        yield recorder
    finally:
        try:
            mon.set_events(tool_id, 0)
            mon.free_tool_id(tool_id)
        except Exception:
            pass


def import_otel_spans(
    spans: list[dict],
    case_id: str,
    *,
    dropped_spans: int = 0,
    forbid_sentinels: list[str] | None = None,
) -> dict:
    """Import sanitized OpenTelemetry-style spans; dropped spans force inconclusive status."""
    rec = TraceRecorder(case_id, forbid_sentinels=forbid_sentinels)
    rec.monitoring_backend = "otel_import"
    rec.dropped_events = dropped_spans
    for sp in spans:
        kind = sp.get("kind", "FunctionEnter")
        if kind not in EVENT_KINDS:
            kind = "FunctionEnter"
        rec.record(
            kind,
            actor=str(sp.get("actor", "otel")),
            action_id=str(sp.get("name", "span")),
            operation_id=str(sp.get("trace_id", "")),
            attributes=sp.get("attributes") if isinstance(sp.get("attributes"), dict) else {},
        )
    return rec.report()
