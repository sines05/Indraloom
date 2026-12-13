"""Trace event vocabulary, adapters (driver/SQLite/fake remote/clock/sys.monitoring/OTel), and strict redaction."""

from __future__ import annotations

from contextlib import contextmanager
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
    }
)

_SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9._\-+=]+", re.IGNORECASE),
    re.compile(r"\b(?:sk|ghp|gho|glpat|AKIA)[_-]?[A-Za-z0-9]{8,}\b"),
    re.compile(r"(?i)(password|passwd|secret|api_key|token)\s*=\s*['\"]?[^\s'\";]+"),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
)
_SQL_OP_TABLE_RE = re.compile(
    r"^\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|BEGIN|COMMIT|ROLLBACK)\b(?:\s+(?:INTO|FROM|TABLE|OR\s+REPLACE\s+INTO))?\s*([A-Za-z_][A-Za-z0-9_]*)?",
    re.IGNORECASE,
)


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
    ):
        self.case_id = case_id
        self.max_events = max_events
        self.allowed_keys = allowed_keys or ALLOWED_ATTRIBUTE_KEYS
        self.forbid_sentinels = [s for s in (forbid_sentinels or []) if s]
        self.clock = clock or VirtualClock()
        self.hooks_attached = hooks_attached
        self.fixture_valid = fixture_valid
        self.monitoring_backend = "explicit"
        self.dropped_events = 0
        self.truncated = False
        self.events: list[dict] = []
        self._actor_seq: dict[str, int] = {}
        self._next_event_num = 1

    def record(
        self,
        kind: str,
        *,
        actor: str = "main",
        action_id: str = "init",
        operation_id: str = "",
        phase: str = "exec",
        causal_parent: str | None = None,
        attributes: dict | None = None,
    ) -> str | None:
        if kind not in EVENT_KINDS:
            raise ValueError(f"Unsupported trace event kind: {kind!r}")
        if len(self.events) >= self.max_events:
            self.truncated = True
            self.dropped_events += 1
            return None

        seq = self._actor_seq.get(actor, 0) + 1
        self._actor_seq[actor] = seq
        event_id = f"ev-{self._next_event_num:06d}"
        self._next_event_num += 1

        sanitized, _ = sanitize_attributes(
            attributes,
            allowed_keys=self.allowed_keys,
            sentinels=self.forbid_sentinels,
        )

        def _redact_ident(raw_val: str) -> str:
            text = str(raw_val)
            for pat in _SECRET_PATTERNS:
                text = pat.sub(
                    lambda m: f"h-{hashlib.sha256(m.group(0).encode('utf-8')).hexdigest()[:10]}",
                    text,
                )
            for s in self.forbid_sentinels:
                if s and s in text:
                    tag = f"h-{hashlib.sha256(s.encode('utf-8')).hexdigest()[:10]}"
                    text = text.replace(s, tag)
            return text[:120]

        ev = {
            "event_id": event_id,
            "case_id": _redact_ident(self.case_id),
            "action_id": _redact_ident(action_id),
            "actor": _redact_ident(actor),
            "seq": seq,
            "causal_parent": causal_parent,
            "kind": kind,
            "operation_id": _redact_ident(operation_id),
            "phase": phase,
            "monotonic_ns": self.clock.advance_ns(1_000),
            "sanitized_attributes": sanitized,
        }
        self.events.append(ev)
        return event_id

    def report(self) -> dict:
        rep = {
            "schema": 1,
            "case_id": self.case_id,
            "monitoring_backend": self.monitoring_backend,
            "hooks_attached": self.hooks_attached,
            "fixture_valid": self.fixture_valid,
            "truncated": self.truncated,
            "dropped_events": self.dropped_events,
            "event_count": len(self.events),
            "events": list(self.events),
        }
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
    if not report.get("fixture_valid", True):
        reasons.append("invalid_fixture")
    if report.get("truncated", False):
        reasons.append("trace_truncated")
    if int(report.get("dropped_events", 0) or 0) > 0:
        reasons.append(f"dropped_events:{report['dropped_events']}")
    events = report.get("events", [])
    if not events:
        reasons.append("empty_trace")

    # Verify per-actor contiguous seq starting at 1 & valid causal parents
    actor_last: dict[str, int] = {}
    seen_ids: set[str] = set()
    for ev in events:
        eid = ev.get("event_id")
        actor = ev.get("actor", "main")
        seq = ev.get("seq")
        expected_seq = actor_last.get(actor, 0) + 1
        if type(seq) is not int or seq != expected_seq:
            reasons.append(f"non_contiguous_seq:{actor}")
            break
        actor_last[actor] = seq
        cp = ev.get("causal_parent")
        if cp is not None and cp not in seen_ids:
            reasons.append(f"missing_causal_parent:{cp}")
            break
        if isinstance(eid, str):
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
    ):
        self.conn = conn
        self.recorder = recorder
        self.actor = actor
        self.action_id = action_id

    def execute(self, sql: str, params: tuple | list | dict = ()) -> sqlite3.Cursor:
        kind, op, table = _parse_sql_meta(sql)
        cur = self.conn.execute(sql, params)
        self.recorder.record(
            kind,
            actor=self.actor,
            action_id=self.action_id,
            operation_id=f"{op}:{table}" if table else op,
            attributes={"op": op, "table": table, "rowcount": cur.rowcount},
        )
        return cur

    def commit(self) -> None:
        self.conn.commit()
        self.recorder.record("TransactionCommit", actor=self.actor, action_id=self.action_id)

    def rollback(self) -> None:
        self.conn.rollback()
        self.recorder.record("TransactionRollback", actor=self.actor, action_id=self.action_id)

    def close(self) -> None:
        self.conn.close()


class TracedFakeTransport:
    """Wrapper around FakeRemote emitting HttpRequest, HttpResponse, Timeout, and Exception events."""

    def __init__(
        self, inner: object, recorder: TraceRecorder, *, actor: str = "http_client", seam: str = "default"
    ):
        self.inner = inner
        self.recorder = recorder
        self.actor = actor
        self.seam = seam

    def submit(self, job_id: str, payload: str) -> str:
        req_id = self.recorder.record(
            "HttpRequest",
            actor=self.actor,
            action_id=f"submit:{job_id}",
            operation_id=job_id,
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
                attributes={"method": "POST", "error_type": type(exc).__name__, "seam": self.seam},
            )
            raise
        self.recorder.record(
            "HttpResponse",
            actor=self.actor,
            action_id=f"submit:{job_id}",
            operation_id=job_id,
            causal_parent=req_id,
            attributes={
                "method": "POST",
                "status_code": 200,
                "receipt_present": bool(receipt),
                "seam": self.seam,
            },
        )
        return receipt

    def poll(self, receipt: str) -> dict | None:
        req_id = self.recorder.record(
            "HttpRequest",
            actor=self.actor,
            action_id=f"poll:{receipt}",
            operation_id=receipt,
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
                attributes={"method": "GET", "error_type": type(exc).__name__, "seam": self.seam},
            )
            raise
        self.recorder.record(
            "HttpResponse",
            actor=self.actor,
            action_id=f"poll:{receipt}",
            operation_id=receipt,
            causal_parent=req_id,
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
