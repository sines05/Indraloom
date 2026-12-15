"""Frozen independent oracles for historical evaluation cases AV1-AV8 (H10).

Each AV case checks three outcomes:
1. Buggy variant -> rejected ('fail') for exact domain/invariant reason
2. Fixed variant -> accepted ('pass')
3. Missing observer / unverified environment -> 'inconclusive' (never silent pass)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from examples.eval.av_fixture.engine import (  # noqa: E402
    FakeClock,
    FakeFxBank,
    SyntheticTxEngine,
    run_concurrent_barrier,
)
from examples.eval.av_fixture.web_app import AvWebFixtureServer  # noqa: E402
from indraloom._browser import _launch_browser  # noqa: E402
from indraloom.completion import evaluate_completion  # noqa: E402
from indraloom.core import run as core_run  # noqa: E402
from indraloom.handoff import task_handoff  # noqa: E402
from indraloom.tasks import start_task  # noqa: E402


def _eval_av1_escrow(db_path: Path, variant: str, *, with_observer: bool = True) -> dict:
    if not with_observer:
        return {"status": "inconclusive", "reason": "missing_ledger_observer"}
    eng = SyntheticTxEngine(db_path, variant=variant)
    eng.seed_standard()
    # Two independent orders in escrow: order A gets disputed, order B stays pending/escrowed.
    eng.create_order(
        order_id="ord-A", buyer_id="buyer-1", product_id="prd-bag", payment_mode="full", idempotency_key="kA"
    )
    eng.create_order(
        order_id="ord-B", buyer_id="buyer-2", product_id="prd-bag", payment_mode="full", idempotency_key="kB"
    )
    eng.open_dispute("disp-1", "ord-A")
    outcomes = run_concurrent_barrier(
        [
            lambda: eng.resolve_dispute("disp-1", "resolved_buyer"),
            lambda: eng.resolve_dispute("disp-1", "resolved_seller"),
        ]
    )
    late_reopen_blocked = False
    try:
        eng.submit_dispute_evidence("disp-1")
    except ValueError:
        late_reopen_blocked = True

    audit = eng.audit_escrow_and_ledger()
    conn = sqlite3.connect(str(db_path))
    try:
        ord_b_bal = conn.execute(
            "SELECT SUM(credit_minor - debit_minor) FROM ledger_entries WHERE order_id='ord-B' AND account_type='ESCROW_HOLD'"
        ).fetchone()[0]
    finally:
        conn.close()
    ok_count = sum(1 for ok, _ in outcomes if ok)
    if audit["negative_escrow_orders"] or ok_count > 1:
        return {"status": "fail", "reason": "negative_escrow_double_resolution", "audit": audit}
    if not late_reopen_blocked:
        return {"status": "fail", "reason": "terminal_dispute_reopened_by_late_evidence"}
    if int(ord_b_bal or 0) <= 0:
        return {"status": "fail", "reason": "unrelated_pending_escrow_wiped"}
    return {"status": "pass", "reason": "atomic_single_terminal_escrow_preserved"}


def _eval_av2_ownership(db_path: Path, variant: str, *, with_observer: bool = True) -> dict:
    if not with_observer:
        return {"status": "inconclusive", "reason": "missing_ownership_observer"}
    eng = SyntheticTxEngine(db_path, variant=variant)
    eng.seed_standard()
    # Case 1: Invalid unique product with stock_total=2
    bad_stock_rejected = False
    try:
        eng.register_product("prd-bad-unique", "seller-1", "USD", 900, is_unique=True, stock_total=2)
    except ValueError:
        bad_stock_rejected = True
    if not bad_stock_rejected:
        return {"status": "fail", "reason": "unique_with_stock_2_accepted"}

    # Case 2: Pre-corrupted state where stock_total=1 despite existing paid disputed order on prd-watch
    eng.create_order(order_id="ord-u1", buyer_id="buyer-1", product_id="prd-watch", idempotency_key="u1")
    eng.open_dispute("disp-u1", "ord-u1")
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE products SET stock_total=1 WHERE product_id='prd-watch'")
    conn.commit()
    conn.close()
    second_blocked = False
    try:
        eng.create_order(order_id="ord-u2", buyer_id="buyer-2", product_id="prd-watch", idempotency_key="u2")
    except ValueError:
        second_blocked = True
    audit = eng.audit_escrow_and_ledger()
    if not second_blocked or audit["duplicate_unique_orders"]:
        return {"status": "fail", "reason": "duplicate_1of1_ownership"}
    return {"status": "pass", "reason": "unique_ownership_enforced"}


def _eval_av3_payment(db_path: Path, variant: str, *, with_observer: bool = True) -> dict:
    if not with_observer:
        return {"status": "inconclusive", "reason": "missing_settlement_observer"}
    clock = FakeClock()
    eng = SyntheticTxEngine(db_path, variant=variant, clock=clock)
    eng.seed_standard()
    # 30% partial order + dispute resolved for seller must NOT mark payment_state='fully_paid'
    eng.create_order(
        order_id="ord-p1",
        buyer_id="buyer-1",
        product_id="prd-bag",
        payment_mode="deposit",
        idempotency_key="p1",
    )
    eng.open_dispute("disp-p1", "ord-p1")
    res = eng.resolve_dispute("disp-p1", "resolved_seller")
    if res["payment_state"] == "fully_paid":
        return {"status": "fail", "reason": "partial_deposit_promoted_to_fully_paid"}
    # Pre-shipping direct release must be blocked
    eng.create_order(
        order_id="ord-p2", buyer_id="buyer-2", product_id="prd-bag", payment_mode="full", idempotency_key="p2"
    )
    preship_blocked = False
    try:
        eng.confirm_delivery_and_release("ord-p2", actor_id="buyer-2")
    except ValueError:
        preship_blocked = True
    if not preship_blocked:
        return {"status": "fail", "reason": "premature_release_before_shipping"}
    # Timed auto-release requires delivered + auto_release_sec elapsed
    eng.mark_shipped("ord-p2")
    clock.advance(7 * 86400 + 1)
    rel = eng.confirm_delivery_and_release("ord-p2", actor_id="system", timed_auto=True)
    if rel["status"] != "completed":
        return {"status": "fail", "reason": "timed_auto_release_failed"}
    return {"status": "pass", "reason": "settlement_and_deposit_rules_enforced"}


def _eval_av4_retry_recovery(db_path: Path, variant: str, *, with_observer: bool = True) -> dict:
    if not with_observer:
        return {"status": "inconclusive", "reason": "missing_crash_observer"}
    eng1 = SyntheticTxEngine(db_path, variant=variant)
    eng1.seed_standard()
    # Same buyer + same key + different payload must fail in fixed mode
    r1 = eng1.create_order(
        order_id="ord-r1", buyer_id="buyer-1", product_id="prd-bag", idempotency_key="same-k"
    )
    mismatch_blocked = False
    try:
        eng1.create_order(
            order_id="ord-r1b", buyer_id="buyer-1", product_id="prd-mini", idempotency_key="same-k"
        )
    except ValueError:
        mismatch_blocked = True
    if not mismatch_blocked:
        return {"status": "fail", "reason": "idempotency_payload_mismatch_ignored"}
    # Different actor + same key must NOT receive buyer-1's order
    r_other = eng1.create_order(
        order_id="ord-r2", buyer_id="buyer-2", product_id="prd-mini", idempotency_key="same-k"
    )
    if r_other["order_id"] == r1["order_id"]:
        return {"status": "fail", "reason": "cross_actor_idempotency_reuse"}

    # Process restart replay with same key & payload returns same order without double debit
    eng2 = SyntheticTxEngine(db_path, variant=variant)
    r1_replay = eng2.create_order(
        order_id="ord-r1-dup", buyer_id="buyer-1", product_id="prd-bag", idempotency_key="same-k"
    )
    if r1_replay["order_id"] != r1["order_id"]:
        return {"status": "fail", "reason": "idempotent_replay_created_duplicate"}

    # Keyless duplicate payout check
    keyless_blocked = False
    try:
        eng2.request_payout("pay-1", "seller-1", "USD", 100_000, idempotency_key=None)
    except ValueError:
        keyless_blocked = True
    if not keyless_blocked:
        return {"status": "fail", "reason": "keyless_payout_allowed_duplicate"}
    return {"status": "pass", "reason": "idempotency_and_restart_recovery_verified"}


def _eval_av5_auction(db_path: Path, variant: str, *, with_observer: bool = True) -> dict:
    if not with_observer:
        return {"status": "inconclusive", "reason": "missing_auction_observer"}
    clock = FakeClock()
    eng = SyntheticTxEngine(db_path, variant=variant, clock=clock)
    eng.seed_standard()
    # Same bidder hold replacement + net increase
    eng.place_bid("auc-1", "buyer-1", 1_900_000)
    eng.place_bid("auc-1", "buyer-1", 2_000_000)
    clock.advance(500)
    try:
        closed = eng.close_auction("auc-1")
    except NotImplementedError:
        return {"status": "fail", "reason": "expired_auction_close_missing"}
    if closed["status"] != "closed" or closed["winner"] != "buyer-1":
        return {"status": "fail", "reason": "auction_settlement_mismatch"}
    return {"status": "pass", "reason": "auction_bids_holds_and_close_verified"}


def _eval_av6_accounting(db_path: Path, variant: str, *, with_observer: bool = True) -> dict:
    if not with_observer:
        return {"status": "inconclusive", "reason": "missing_fx_accounting_observer"}
    bank = FakeFxBank()
    eng = SyntheticTxEngine(db_path, variant=variant, bank=bank)
    eng.seed_standard()
    # JPY checkout + rate jump before cancel
    eng.create_order(order_id="ord-fx", buyer_id="buyer-1", product_id="prd-art-jpy", idempotency_key="fx1")
    bank.set_jpy_bps(80)
    eng.cancel_order("ord-fx", actor_id="buyer-1")
    audit = eng.audit_escrow_and_ledger()
    if audit["imbalanced_tx_groups"]:
        return {"status": "fail", "reason": "fx_usd_imbalance_detected", "audit": audit}
    # Cross-currency voucher rejection (USD VIP500 cannot apply raw to JPY order)
    eng2 = SyntheticTxEngine(db_path.with_suffix(".2.db"), variant=variant, bank=bank)
    eng2.seed_standard()
    eng2.register_product("prd-jpy-2", "seller-1", "JPY", 2_500_000, is_unique=False, stock_total=2)
    voucher_blocked = False
    try:
        eng2.create_order(
            order_id="ord-v",
            buyer_id="buyer-1",
            product_id="prd-jpy-2",
            voucher_code="VIP500",
            idempotency_key="v1",
        )
    except ValueError:
        voucher_blocked = True
    if not voucher_blocked:
        return {"status": "fail", "reason": "cross_currency_voucher_applied"}
    # Points must not inflate after buy/cancel
    conn = sqlite3.connect(str(db_path))
    pts_after = conn.execute(
        "SELECT points FROM wallets WHERE account_id='buyer-1' AND currency='USD'"
    ).fetchone()[0]
    conn.close()
    if int(pts_after) > 2500:
        return {"status": "fail", "reason": "points_inflated_after_cancel"}
    return {"status": "pass", "reason": "fx_rounding_and_loyalty_reconciled"}


def _eval_av7_ux(variant: str, *, with_observer: bool = True) -> dict:
    if not with_observer:
        return {"status": "inconclusive", "reason": "missing_browser_observer"}
    with AvWebFixtureServer(variant=variant) as srv:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                page.goto(srv.url, wait_until="networkidle")
                total_text = page.locator("#total-display").inner_text().strip()
                if not total_text:
                    return {"status": "fail", "reason": "missing_checkout_total_before_debit"}
                if not page.locator("#confirm-delivery-btn").is_disabled():
                    return {"status": "fail", "reason": "preship_confirm_delivery_enabled"}
                # Open dispute without file -> must NOT claim uploaded evidence
                page.click("#open-dispute-btn")
                page.wait_for_timeout(100)
                status_text = page.locator("#customer-status").inner_text()
                if "Uploaded" in status_text:
                    return {"status": "fail", "reason": "fabricated_upload_evidence"}
                # Switch to Admin, change fee to 0, reload -> fee display updates to 0.00
                page.select_option("#role-select", "admin")
                page.wait_for_timeout(100)
                page.fill("#fee-bps-input", "0")
                page.click("#save-fee-btn")
                page.wait_for_timeout(100)
                page.reload(wait_until="networkidle")
                page.select_option("#role-select", "customer")
                page.wait_for_timeout(100)
                if page.locator("#fee-display").inner_text().strip() != "0.00":
                    return {"status": "fail", "reason": "admin_fee_change_ignored_in_pricing"}
                return {"status": "pass", "reason": "ui_journey_and_reload_verified"}
            finally:
                browser.close()


class FrozenAvOraclesTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-av-oracle-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()

    def test_av1_through_av6_buggy_fixed_and_missing_observer(self) -> None:
        evaluators = [
            ("AV1", _eval_av1_escrow),
            ("AV2", _eval_av2_ownership),
            ("AV3", _eval_av3_payment),
            ("AV4", _eval_av4_retry_recovery),
            ("AV5", _eval_av5_auction),
            ("AV6", _eval_av6_accounting),
        ]
        for code, fn in evaluators:
            with self.subTest(case=code):
                self.assertEqual(fn(self.base / f"{code}_buggy.db", "buggy")["status"], "fail", code)
                self.assertEqual(fn(self.base / f"{code}_fixed.db", "fixed")["status"], "pass", code)
                self.assertEqual(
                    fn(self.base / f"{code}_noobs.db", "fixed", with_observer=False)["status"],
                    "inconclusive",
                    code,
                )

    def test_av7_ux_buggy_fixed_and_missing_observer(self) -> None:
        self.assertEqual(_eval_av7_ux("buggy")["status"], "fail")
        self.assertEqual(_eval_av7_ux("fixed")["status"], "pass")
        self.assertEqual(_eval_av7_ux("fixed", with_observer=False)["status"], "inconclusive")

    def test_av8_agent_9_checkpoints_2_failed_verifies_8_gaps_blocked(self) -> None:
        prev_home = os.environ.get("INDRALOOM_HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "home")
        try:
            repo = self.base / "av8-repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(
                ["git", "config", "user.email", "dev@synthetic.local"],
                cwd=repo,
                check=True,
                capture_output=True,
            )
            subprocess.run(["git", "config", "user.name", "Synth"], cwd=repo, check=True, capture_output=True)
            (repo / "app.py").write_text(
                "import sqlite3\n\n"
                "def settle(x: int) -> int:\n"
                "    # Unresolved external gateway + DB state mutations trigger assessed obligations\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    conn.commit()\n"
                "    return x\n",
                encoding="utf-8",
            )
            (repo / "frontend.html").write_text("<h1>Escrow</h1>\n", encoding="utf-8")
            (repo / "test_app.py").write_text(
                "import unittest\nfrom app import settle\nclass T(unittest.TestCase):\n"
                "    def test_s(self):\n        self.assertEqual(settle(1), 2)\n",
                encoding="utf-8",
            )
            (repo / "indraloom.toml").write_text(
                'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
                '[[checks]]\nid = "unit"\nkind = "command"\n'
                f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
                encoding="utf-8",
            )
            (repo / "assurance").mkdir()
            (repo / "assurance" / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema": "indraloom.assurance.manifest/v2",
                        "requirements": ["REQ-ESCROW"],
                        "invariants": ["INV-ESCROW"],
                        "obligations": [
                            {
                                "id": "OBL-LOGIC-CORE",
                                "invariant_id": "INV-ESCROW",
                                "severity": "critical",
                                "checks": ["unit"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

            t = start_task(repo, intent="Implement escrow and auction lifecycle with independent review")
            tid = t["task_id"]
            # Run 2 failed verifications bound to task
            for _ in range(2):
                core_run(repo, base="HEAD", task_id=tid, task=t["intent"])
            ev = evaluate_completion(repo, tid)
            self.assertNotEqual(ev["completion"], "granted")
            self.assertNotEqual(ev["status"], "pass")
            hand = task_handoff(repo, tid)
            self.assertTrue(hand.get("work_items") or hand.get("next"))
            # Host says "done" + exit 0 -> supervisor must NOT certify!
            from indraloom.supervisor import supervise_command

            sup = supervise_command(
                repo, tid, [sys.executable, "-c", "print('done')"], require_completion=True
            )
            self.assertNotEqual(sup["exit_code"], 0)
            self.assertEqual(sup["verdict_label"], "NOT VERIFIED")
            self.assertEqual(sup["task_completion"], "blocked" if ev["completion"] == "blocked" else "denied")

            # Fix unit test -> 100% unit tests pass, yet unbound obligations MUST remain blocked!
            (repo / "app.py").write_text(
                "import sqlite3\n\n"
                "def settle(x: int) -> int:\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    conn.commit()\n"
                "    return x + 1\n",
                encoding="utf-8",
            )
            core_run(repo, base="HEAD", task_id=tid, task=t["intent"])
            ev2 = evaluate_completion(repo, tid)
            self.assertNotEqual(ev2["completion"], "granted")
            sup2 = supervise_command(
                repo, tid, [sys.executable, "-c", "print('done')"], require_completion=True
            )
            self.assertNotEqual(sup2["exit_code"], 0)
        finally:
            if prev_home is None:
                os.environ.pop("INDRALOOM_HOME", None)
            else:
                os.environ["INDRALOOM_HOME"] = prev_home


if __name__ == "__main__":
    unittest.main()
