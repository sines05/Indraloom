"""Domain invariant probe for historical self-correlation PnL cache reuse."""

from datetime import date
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from alpha_factory.correlation.pnl_cache import CachedPnlFetcher
from alpha_factory.recordsets.models import Recordset
from alpha_factory.recordsets.repository import RecordsetRepository

with TemporaryDirectory() as tmp:
    db_path = Path(tmp) / "recordsets.sqlite"
    repo = RecordsetRepository(db_path)
    records = [["2023-12-28", 0.1], ["2023-12-29", 0.2]]
    repo.save(Recordset(alpha_id="alpha-peer", name="pnl", records=records, raw={"records": records}))
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE alpha_recordsets SET fetched_at = '2025-01-01 00:00:00'")

    calls = []

    def fail_if_network(aid):
        calls.append(aid)
        raise AssertionError("Should reuse historical cached PnL covering window_end")

    fetcher = CachedPnlFetcher(
        fail_if_network,
        max_age_seconds=60,
        repository=repo,
        window_end=date(2023, 12, 31),
    )
    got = fetcher("alpha-peer")
    assert got == records and not calls, f"Unexpected network fetch or mismatch: {got}"
print("OK: historical PnL cache reuse invariant held")
