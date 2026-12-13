"""Tests for T01 trace protocol, redaction, causality, sys.monitoring, OTel, and inconclusive controls."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

from indraloom.assurance.trace import (
    TraceRecorder,
    TracedFakeTransport,
    TracedSQLiteConnection,
    VirtualClock,
    import_otel_spans,
    load_jsonl,
    sys_monitoring_tracer,
)
from indraloom.process import execute


class _FakeRemote:
    def submit(self, jid, payload):
        return "rcpt-" + jid

    def poll(self, receipt):
        raise TimeoutError("poll timed out")


class TraceTests(unittest.TestCase):
    def test_normal_and_timeout_trace_causal_links_and_strict_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            secret = "sk-LIVE-SECRET-TOKEN-998877"
            pii = "alice.private@example.com"
            sql_secret = "super-sensitive-sql-value"
            rec = TraceRecorder(
                "case-trace-1",
                forbid_sentinels=[secret, pii, sql_secret],
                clock=VirtualClock(),
            )
            raw_conn = sqlite3.connect(":memory:")
            db = TracedSQLiteConnection(raw_conn, rec, actor="worker-1", action_id="step-1")
            db.execute("CREATE TABLE jobs (id TEXT, payload TEXT)")
            db.execute("INSERT INTO jobs VALUES (?, ?)", ("j1", sql_secret))
            db.commit()

            remote = TracedFakeTransport(_FakeRemote(), rec, actor="worker-1", seam="reconcile")
            rcpt = remote.submit("j1", "payload-val")
            self.assertEqual(rcpt, "rcpt-j1")
            with self.assertRaises(TimeoutError):
                remote.poll(rcpt)

            # Attempt recording sensitive raw attributes -> stripped & redacted!
            rec.record(
                "StateWrite",
                actor="worker-1",
                action_id="leak-test",
                operation_id=f"op-{secret}",
                attributes={
                    "worker_id": f"Bearer {secret} {pii}",
                    "password": secret,
                    "sql": sql_secret,
                    "payload": secret,
                    "status": "ok",
                },
            )

            out_jsonl = root / "trace.jsonl"
            rec.save_jsonl(out_jsonl)
            serialized = out_jsonl.read_text(encoding="utf-8")
            self.assertNotIn(secret, serialized)
            self.assertNotIn(pii, serialized)
            self.assertNotIn(sql_secret, serialized)

            events = load_jsonl(out_jsonl)
            self.assertEqual([e["seq"] for e in events], list(range(1, len(events) + 1)))
            self.assertTrue(any(e["kind"] == "Timeout" and e["causal_parent"] is not None for e in events))

            rep = rec.report()
            self.assertEqual(rep["status"], "pass")

    def test_inconclusive_controls_and_sys_monitoring_and_process_redaction(self):
        # 1. Truncated trace -> inconclusive
        tr_trunc = TraceRecorder("c-trunc", max_events=1)
        tr_trunc.record("FunctionEnter")
        tr_trunc.record("FunctionExit")
        rep_trunc = tr_trunc.report()
        self.assertEqual(rep_trunc["status"], "inconclusive")
        self.assertIn("trace_truncated", rep_trunc["inconclusive_reasons"])

        # 2. Unattached hook & invalid fixture -> inconclusive
        tr_nohook = TraceRecorder("c-nohook", hooks_attached=False, fixture_valid=False)
        tr_nohook.record("FunctionEnter")
        rep_nh = tr_nohook.report()
        self.assertEqual(rep_nh["status"], "inconclusive")
        self.assertIn("hooks_not_attached", rep_nh["inconclusive_reasons"])
        self.assertIn("invalid_fixture", rep_nh["inconclusive_reasons"])

        # 3. Dropped OTel spans -> inconclusive
        otel_rep = import_otel_spans([{"kind": "HttpRequest", "name": "poll"}], "c-otel", dropped_spans=2)
        self.assertEqual(otel_rep["status"], "inconclusive")

        # 4. sys.monitoring tracer on Python 3.12+ (or graceful explicit on 3.11)
        def sample_target(x):
            return x + 1

        mon_rec = TraceRecorder("c-mon")
        with sys_monitoring_tracer(mon_rec, {"sample_target"}):
            sample_target(1)
        if hasattr(sys, "monitoring"):
            self.assertEqual(mon_rec.monitoring_backend, "sys.monitoring")
            self.assertTrue(any(e["kind"] == "FunctionEnter" for e in mon_rec.events))

        # 5. Process execute redact_sentinels
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp).resolve()
            proc = execute(
                [sys.executable, "-c", "print('TOKEN_VAL=secret-999')"],
                out,
                out,
                redact_sentinels=["secret-999"],
            )
            self.assertNotIn("secret-999", proc["stdout"])


if __name__ == "__main__":
    unittest.main()
