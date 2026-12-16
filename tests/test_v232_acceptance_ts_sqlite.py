"""Section 8 mandatory acceptance suite: TS/SQLite marketplace fixture (buggy vs fixed),
multi-process race, cross-role Playwright journey, live TLC/Z3/Lean + model-to-code replay,
and non-marketplace control projects.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from indraloom.assurance.assess import assess_risk  # noqa: E402
from indraloom.core import decide, plan  # noqa: E402
from indraloom.formal import formal as run_formal  # noqa: E402
from tests.fixtures_v231 import init_git_repo  # noqa: E402

FIXTURE_DIR = ROOT / "examples" / "acceptance" / "ts_sqlite_marketplace"
FORMAL_DIR = FIXTURE_DIR / "formal"


def _node_exe() -> str:
    found = shutil.which("node")
    if found:
        return found
    candidate = Path.home() / ".local/share/prime-agent-node/current/bin/node"
    if candidate.is_file():
        return str(candidate)
    raise RuntimeError("node executable not found")


def _run_node_ts(script: str, env: dict[str, str] | None = None) -> dict:
    proc = subprocess.run(
        [_node_exe(), "-e", script],
        cwd=str(FIXTURE_DIR),
        env=env or os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"node failed rc={proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
    return json.loads(lines[-1])


class AcceptanceTsSqliteTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-s8-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()

    def test_8_1_return_plus_dispute_cannot_over_refund_or_negative_escrow(self) -> None:
        """Case 8.1: Return + dispute refunds must never exceed paid_minor or make escrow negative."""
        for variant, bugs_json, expect_clean in (
            ("buggy", json.dumps({"returnDisputeOverRefund": True}), False),
            ("fixed", json.dumps({}), True),
        ):
            db = str(self.base / f"c81_{variant}.db")
            out = _run_node_ts(
                f"""
                const {{ MarketplaceService }} = require('./service.ts');
                const svc = new MarketplaceService({json.dumps(db)}, {{}}, {bugs_json});
                svc.seedUser('buyer1', 'buyer'); svc.seedUser('seller1', 'seller'); svc.seedUser('ops1', 'ops');
                svc.seedAccount('buyer:buyer1', 'USD', 5000);
                svc.createListing({{ id: 'l1', sellerId: 'seller1', kind: 'unique', priceMinor: 1000, currency: 'USD', stock: 1 }});
                svc.createOrder({{ orderId: 'o1', listingId: 'l1', buyer: {{ id: 'buyer1', role: 'buyer' }}, paidMinor: 1000, currency: 'USD' }});
                svc.requestReturn('o1', {{ id: 'buyer1', role: 'buyer' }});
                svc.openDispute('o1', {{ id: 'buyer1', role: 'buyer' }});
                svc.refundOrder({{ orderId: 'o1', actor: {{ id: 'ops1', role: 'ops' }}, amountMinor: 600, reason: 'return', idemKey: 'k1' }});
                let secondErr = null;
                try {{
                  svc.refundOrder({{ orderId: 'o1', actor: {{ id: 'ops1', role: 'ops' }}, amountMinor: 600, reason: 'dispute', idemKey: 'k2' }});
                }} catch (e) {{ secondErr = e.message; }}
                const ord = svc.getOrder('o1');
                const rec = svc.reconcile();
                svc.close();
                console.log(JSON.stringify({{ secondErr, escrow: ord.escrow_minor, refunded: ord.refunded_minor, rec }}));
                """
            )
            if expect_clean:
                self.assertEqual(out["secondErr"], "invariant:refund_exceeds_escrow_or_paid")
                self.assertGreaterEqual(out["escrow"], 0)
                self.assertLessEqual(out["refunded"], 1000)
                self.assertTrue(out["rec"]["clean"])
            else:
                self.assertIsNone(out["secondErr"])
                self.assertLess(out["escrow"], 0)
                self.assertFalse(out["rec"]["clean"])

    def test_8_2_reject_return_preserves_dispute_freeze_and_shipping_monotonicity(self) -> None:
        """Case 8.2: Rejecting return / shipping update must not clear open dispute, regress shipping, or settle deposit-only."""
        for variant, bugs_json, expect_ok in (
            ("buggy", json.dumps({"rejectReturnClearsDispute": True}), False),
            ("fixed", json.dumps({}), True),
        ):
            db = str(self.base / f"c82_{variant}.db")
            out = _run_node_ts(
                f"""
                const {{ MarketplaceService }} = require('./service.ts');
                const svc = new MarketplaceService({json.dumps(db)}, {{}}, {bugs_json});
                svc.seedUser('buyer1', 'buyer'); svc.seedUser('seller1', 'seller'); svc.seedUser('ops1', 'ops');
                svc.seedAccount('buyer:buyer1', 'USD', 5000);
                svc.createListing({{ id: 'l1', sellerId: 'seller1', kind: 'standard', priceMinor: 1000, currency: 'USD', stock: 2 }});
                svc.createOrder({{ orderId: 'o1', listingId: 'l1', buyer: {{ id: 'buyer1', role: 'buyer' }}, paidMinor: 1000, currency: 'USD' }});
                svc.shipOrder('o1', {{ id: 'seller1', role: 'seller' }}, 'shipped');
                svc.requestReturn('o1', {{ id: 'buyer1', role: 'buyer' }});
                svc.openDispute('o1', {{ id: 'buyer1', role: 'buyer' }});
                svc.rejectReturn('o1', {{ id: 'seller1', role: 'seller' }});
                const afterReject = svc.getOrder('o1');
                let confirmErr = null;
                try {{ svc.confirmDelivery('o1', {{ id: 'buyer1', role: 'buyer' }}); }} catch (e) {{ confirmErr = e.message; }}
                let regressErr = null;
                try {{ svc.shipOrder('o1', {{ id: 'seller1', role: 'seller' }}, 'pending'); }} catch (e) {{ regressErr = e.message; }}
                svc.createOrder({{ orderId: 'o2', listingId: 'l1', buyer: {{ id: 'buyer1', role: 'buyer' }}, paidMinor: 200, currency: 'USD', depositOnly: true }});
                let depResolveErr = null;
                try {{ svc.resolveDisputeForSeller('o2', {{ id: 'ops1', role: 'ops' }}, 'k-dep'); }} catch (e) {{ depResolveErr = e.message; }}
                svc.close();
                console.log(JSON.stringify({{ disputeAfterReject: afterReject.dispute_state, confirmErr, regressErr, depResolveErr }}));
                """
            )
            if expect_ok:
                self.assertEqual(out["disputeAfterReject"], "open")
                self.assertEqual(out["confirmErr"], "conflict:escrow_frozen_by_dispute")
                self.assertEqual(out["regressErr"], "invalid:shipping_state_regression")
                self.assertEqual(
                    out["depResolveErr"], "conflict:cannot_complete_undelivered_or_deposit_order"
                )
            else:
                self.assertEqual(out["disputeAfterReject"], "none")
                self.assertIsNone(out["confirmErr"])
                self.assertIsNone(out["regressErr"])

    def test_8_3_unique_partial_refund_no_restock_and_multiprocess_buy_bid_race(self) -> None:
        """Case 8.3: Partial refund must not restock unique item; multi-process buy-now vs bid race preserves single winner & hold release."""
        # Part A: Unique item partial refund restock check
        for variant, bugs_json, expect_stock in (
            ("buggy", json.dumps({"partialRefundRestocksUnique": True}), 1),
            ("fixed", json.dumps({}), 0),
        ):
            db = str(self.base / f"c83a_{variant}.db")
            out = _run_node_ts(
                f"""
                const {{ MarketplaceService }} = require('./service.ts');
                const svc = new MarketplaceService({json.dumps(db)}, {{}}, {bugs_json});
                svc.seedUser('buyer1', 'buyer'); svc.seedUser('seller1', 'seller'); svc.seedUser('ops1', 'ops');
                svc.seedAccount('buyer:buyer1', 'USD', 5000);
                svc.createListing({{ id: 'u1', sellerId: 'seller1', kind: 'unique', priceMinor: 1000, currency: 'USD', stock: 1 }});
                svc.createOrder({{ orderId: 'o1', listingId: 'u1', buyer: {{ id: 'buyer1', role: 'buyer' }}, paidMinor: 1000, currency: 'USD' }});
                svc.refundOrder({{ orderId: 'o1', actor: {{ id: 'ops1', role: 'ops' }}, amountMinor: 200, reason: 'partial_cancel', ownershipReturned: false, idemKey: 'k-part' }});
                const listing = svc.getListing('u1');
                svc.close();
                console.log(JSON.stringify({{ stock: listing.stock, status: listing.status, owner: listing.owner_id }}));
                """
            )
            self.assertEqual(out["stock"], expect_stock)

        # Part B: Real multi-process concurrent buy-now vs bid on shared SQLite DB
        for variant, bugs, expect_safe in (
            ("buggy", {"auctionBuyRace": True}, False),
            ("fixed", {}, True),
        ):
            db = str(self.base / f"c83b_{variant}.db")
            node = _node_exe()
            subprocess.run(
                [node, str(FIXTURE_DIR / "cli.ts"), "seed_race", json.dumps({"dbPath": db, "bugs": bugs})],
                check=True,
                capture_output=True,
                text=True,
            )

            def _spawn(mode: str, actor_id: str, amount: int) -> dict:
                p = subprocess.run(
                    [
                        node,
                        str(FIXTURE_DIR / "cli.ts"),
                        "race_worker",
                        json.dumps(
                            {"dbPath": db, "bugs": bugs, "mode": mode, "actorId": actor_id, "amount": amount}
                        ),
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                lines = [ln for ln in p.stdout.splitlines() if ln.strip().startswith("{")]
                return json.loads(lines[-1])

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                f1 = pool.submit(_spawn, "bid", "buyer1", 150)
                f2 = pool.submit(_spawn, "buy_now", "buyer2", 200)
                f3 = pool.submit(_spawn, "buy_now", "buyer1", 200)
                _r_bid, r_buy2, r_buy1 = f1.result(), f2.result(), f3.result()

            insp = subprocess.run(
                [node, str(FIXTURE_DIR / "cli.ts"), "inspect_race", json.dumps({"dbPath": db})],
                check=True,
                capture_output=True,
                text=True,
            )
            state = json.loads([ln for ln in insp.stdout.splitlines() if ln.strip().startswith("{")][-1])
            buy_winners = [r for r in (r_buy1, r_buy2) if r.get("ok")]
            if expect_safe:
                self.assertEqual(len(buy_winners), 1, f"Expected single buy-now winner, got {buy_winners}")
                self.assertEqual(state["listing"]["stock"], 0)
                self.assertEqual(len(state["orders"]), 1)
                self.assertEqual(state["b1Hold"], 0, "Bid hold must be released when buy-now closes listing")
                self.assertEqual(state["b2Hold"], 0)
                self.assertTrue(state["reconcile"]["clean"])
            else:
                # Buggy mode: either double buy-now winner, negative stock, or leaked bid hold
                bug_manifested = (
                    len(buy_winners) > 1
                    or state["listing"]["stock"] < 0
                    or state["b1Hold"] > 0
                    or len(state["orders"]) != 1
                )
                self.assertTrue(bug_manifested, f"Expected race defect in buggy variant, got {state}")

    def test_8_4_idempotency_retry_key_mismatch_and_crash_after_commit(self) -> None:
        """Case 8.4: Idempotency missing key, duplicate retry, payload/actor mismatch, and crash-after-commit recovery."""
        for variant, bugs_json, expect_safe in (
            ("buggy", json.dumps({"idempotencyBroken": True}), False),
            ("fixed", json.dumps({}), True),
        ):
            db = str(self.base / f"c84_{variant}.db")
            out = _run_node_ts(
                f"""
                const {{ MarketplaceService }} = require('./service.ts');
                const svc = new MarketplaceService({json.dumps(db)}, {{}}, {bugs_json});
                svc.seedUser('buyer1', 'buyer'); svc.seedUser('seller1', 'seller'); svc.seedUser('ops1', 'ops'); svc.seedUser('ops2', 'ops');
                svc.seedAccount('buyer:buyer1', 'USD', 5000);
                svc.createListing({{ id: 'l1', sellerId: 'seller1', kind: 'standard', priceMinor: 1000, currency: 'USD', stock: 1 }});
                svc.createOrder({{ orderId: 'o1', listingId: 'l1', buyer: {{ id: 'buyer1', role: 'buyer' }}, paidMinor: 1000, currency: 'USD' }});
                let missingErr = null;
                try {{ svc.refundOrder({{ orderId: 'o1', actor: {{ id: 'ops1', role: 'ops' }}, amountMinor: 100, reason: 'partial_cancel' }}); }} catch (e) {{ missingErr = e.message; }}
                let crashErr = null;
                try {{ svc.refundOrder({{ orderId: 'o1', actor: {{ id: 'ops1', role: 'ops' }}, amountMinor: 300, reason: 'partial_cancel', idemKey: 'k-crash', crashAfterCommitBeforeResponse: true }}); }} catch (e) {{ crashErr = e.message; }}
                const retryRes = svc.refundOrder({{ orderId: 'o1', actor: {{ id: 'ops1', role: 'ops' }}, amountMinor: 300, reason: 'partial_cancel', idemKey: 'k-crash' }});
                let payloadMismatchErr = null;
                try {{ svc.refundOrder({{ orderId: 'o1', actor: {{ id: 'ops1', role: 'ops' }}, amountMinor: 400, reason: 'partial_cancel', idemKey: 'k-crash' }}); }} catch (e) {{ payloadMismatchErr = e.message; }}
                let actorMismatchErr = null;
                try {{ svc.refundOrder({{ orderId: 'o1', actor: {{ id: 'ops2', role: 'ops' }}, amountMinor: 300, reason: 'partial_cancel', idemKey: 'k-crash' }}); }} catch (e) {{ actorMismatchErr = e.message; }}
                const ord = svc.getOrder('o1');
                svc.close();
                console.log(JSON.stringify({{ missingErr, crashErr, deduplicated: Boolean(retryRes.deduplicated), payloadMismatchErr, actorMismatchErr, refunded: ord.refunded_minor }}));
                """
            )
            if expect_safe:
                self.assertEqual(out["missingErr"], "invalid:missing_idempotency_key")
                self.assertEqual(out["crashErr"], "simulated:crash_after_commit_before_response")
                self.assertTrue(out["deduplicated"])
                self.assertEqual(out["payloadMismatchErr"], "conflict:idempotency_key_mismatch")
                self.assertEqual(out["actorMismatchErr"], "conflict:idempotency_key_mismatch")
                self.assertEqual(out["refunded"], 300, "Must not double-refund after crash-before-response")
            else:
                self.assertIsNone(out["missingErr"])
                self.assertGreater(out["refunded"], 300)

    def test_8_5_access_control_matrix_and_db_unchanged_on_denial(self) -> None:
        """Case 8.5: Cross-buyer, cross-seller, frozen account, ops->admin freeze, force-close, demo outside sandbox + DB unchanged."""
        for variant, bugs_json, expect_safe in (
            ("buggy", json.dumps({"accessControlBroken": True}), False),
            ("fixed", json.dumps({}), True),
        ):
            db = str(self.base / f"c85_{variant}.db")
            out = _run_node_ts(
                f"""
                const {{ MarketplaceService }} = require('./service.ts');
                const svc = new MarketplaceService({json.dumps(db)}, {{ demoAdminAllowed: false, sandboxMode: false, forceCloseRoles: ['admin'] }}, {bugs_json});
                svc.seedUser('buyer1', 'buyer', false); svc.seedUser('buyer2', 'buyer', false);
                svc.seedUser('seller1', 'seller', false); svc.seedUser('seller2', 'seller', false);
                svc.seedUser('frozen1', 'buyer', true); svc.seedUser('ops1', 'ops', false); svc.seedUser('admin1', 'admin', false);
                svc.seedAccount('buyer:buyer1', 'USD', 5000);
                svc.createListing({{ id: 'l1', sellerId: 'seller1', kind: 'standard', priceMinor: 1000, currency: 'USD', stock: 1 }});
                svc.createOrder({{ orderId: 'o1', listingId: 'l1', buyer: {{ id: 'buyer1', role: 'buyer' }}, paidMinor: 1000, currency: 'USD' }});
                const before = JSON.stringify(svc.getOrder('o1'));
                const errs = {{}};
                for (const [name, fn] of [
                  ['other_buyer_dispute', () => svc.openDispute('o1', {{ id: 'buyer2', role: 'buyer' }})],
                  ['other_seller_ship', () => svc.shipOrder('o1', {{ id: 'seller2', role: 'seller' }}, 'shipped')],
                  ['frozen_buyer', () => svc.openDispute('o1', {{ id: 'frozen1', role: 'buyer', frozen: true }})],
                  ['ops_lock_admin', () => svc.setAccountFrozen('admin1', true, {{ id: 'ops1', role: 'ops' }})],
                  ['ops_force_close', () => svc.forceCloseOrder('o1', {{ id: 'ops1', role: 'ops' }})],
                  ['demo_admin_force_close', () => svc.forceCloseOrder('o1', {{ id: 'demo1', role: 'admin', isDemo: true }})],
                ]) {{
                  try {{ fn(); errs[name] = null; }} catch (e) {{ errs[name] = e.message; }}
                }}
                const after = JSON.stringify(svc.getOrder('o1'));
                svc.close();
                console.log(JSON.stringify({{ errs, dbUnchanged: before === after }}));
                """
            )
            if expect_safe:
                for k, v in out["errs"].items():
                    self.assertIsNotNone(v, f"Expected denial for {k}")
                self.assertTrue(out["dbUnchanged"], "Denied actions must leave DB completely unchanged")
            else:
                self.assertFalse(out["dbUnchanged"])

    def test_8_6_locked_fx_voucher_currency_commission_deposit_and_tranche_rounding(self) -> None:
        """Case 8.6: Locked FX, voucher currency mismatch, commission, multi-tranche rounding conservation with independent oracle."""
        for variant, bugs_json, expect_safe in (
            ("buggy", json.dumps({"fxRoundingBroken": True}), False),
            ("fixed", json.dumps({}), True),
        ):
            db = str(self.base / f"c86_{variant}.db")
            out = _run_node_ts(
                f"""
                const {{ MarketplaceService }} = require('./service.ts');
                const svc = new MarketplaceService({json.dumps(db)}, {{}}, {bugs_json});
                const res = svc.computeSettlement({{
                  baseAmountMinor: 1000, currency: 'USD', settlementCurrency: 'EUR',
                  lockedFxMicros: 920000, currentFxMicros: 800000,
                  voucherAmountMinor: 100, voucherCurrency: 'USD', loyaltyPoints: 50, tranches: 3
                }});
                let voucherMismatchErr = null;
                try {{
                  svc.computeSettlement({{
                    baseAmountMinor: 1000, currency: 'USD', settlementCurrency: 'EUR',
                    lockedFxMicros: 920000, currentFxMicros: 920000,
                    voucherAmountMinor: 100, voucherCurrency: 'JPY', tranches: 1
                  }});
                }} catch (e) {{ voucherMismatchErr = e.message; }}
                svc.close();
                console.log(JSON.stringify({{ res, voucherMismatchErr }}));
                """
            )
            # Independent Python oracle (never calling code under test):
            # net = 1000 - 100 - 50 = 850; locked_fx = 0.92 -> settled = floor(850 * 920000 / 1_000_000) = 782
            # 3 tranches of 782 -> [261, 261, 260], sum == 782
            expected_settled = (850 * 920_000) // 1_000_000
            tranches = out["res"]["trancheAmounts"]
            if expect_safe:
                self.assertEqual(out["res"]["settledMinor"], expected_settled)
                self.assertEqual(sum(tranches), expected_settled)
                self.assertEqual(tranches, [261, 261, 260])
                self.assertEqual(out["voucherMismatchErr"], "invalid:voucher_currency_mismatch")
            else:
                self.assertNotEqual(out["res"]["settledMinor"], expected_settled)
                self.assertNotEqual(sum(tranches), out["res"]["settledMinor"])
                self.assertIsNone(out["voucherMismatchErr"])

    def test_8_7_cross_role_playwright_browser_journey_desktop_and_mobile(self) -> None:
        """Case 8.7: Real Playwright Chromium cross-role journey (Seller -> Buyer -> Other Buyer denied -> Ops) on desktop & mobile."""
        from indraloom._journey import _launch_browser
        from playwright.sync_api import sync_playwright

        db = str(self.base / "c87_ui.db")
        proc = subprocess.Popen(
            [_node_exe(), str(FIXTURE_DIR / "server.ts"), db, "{}"],
            cwd=str(FIXTURE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            first_line = proc.stdout.readline().strip()
            url = json.loads(first_line)["url"]

            with sync_playwright() as pw:
                browser = _launch_browser(pw)
                try:
                    for width, height in ((1280, 800), (375, 812)):
                        page = browser.new_page(viewport={"width": width, "height": height})
                        page.goto(url, wait_until="networkidle")
                        page.wait_for_function(
                            "document.getElementById('order-state').textContent !== 'loading'"
                        )
                        if width == 1280:
                            # Seller ships
                            page.select_option("#role-select", "seller1")
                            page.click("#btn-ship")
                            page.wait_for_function(
                                "document.getElementById('order-state').textContent.includes('shipped')"
                            )
                            # Unauthorized buyer2 tries to open dispute -> denied
                            page.select_option("#role-select", "buyer2")
                            page.click("#btn-open-dispute")
                            page.wait_for_function(
                                "document.getElementById('error').textContent.includes('forbidden')"
                            )
                            self.assertEqual(page.locator("#dispute-state").inner_text(), "none")
                            # Buyer1 opens dispute
                            page.select_option("#role-select", "buyer1")
                            page.click("#btn-open-dispute")
                            page.wait_for_function(
                                "document.getElementById('dispute-state').textContent === 'open'"
                            )
                            # Confirm delivery blocked while dispute is open
                            page.click("#btn-confirm-delivery")
                            page.wait_for_function(
                                "document.getElementById('error').textContent.includes('escrow_frozen')"
                            )
                            # Ops refunds 5000 on dispute
                            page.select_option("#role-select", "ops1")
                            page.click("#btn-refund-dispute")
                            page.wait_for_function(
                                "document.getElementById('escrow-minor').textContent === '5000'"
                            )
                        else:
                            # Mobile viewport layout check + live state visible
                            overflow = page.evaluate(
                                "document.documentElement.scrollWidth > window.innerWidth"
                            )
                            self.assertFalse(overflow, "Mobile viewport must not overflow horizontally")
                            self.assertEqual(page.locator("#escrow-minor").inner_text(), "5000")
                        page.close()
                finally:
                    browser.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_8_formal_tlc_z3_lean_and_model_to_code_trace_replay(self) -> None:
        """Section 6 + 8: Live TLC, Z3, Lean with negative controls + step-by-step model-to-code trace replay."""
        out_dir = self.base / "formal_out"
        out_dir.mkdir()

        # 1. Z3 valid (unsat) & negative control (sat rejected when unsat expected)
        z3_ok = run_formal(
            {"id": "z3-ok", "kind": "z3", "file": str(FORMAL_DIR / "EscrowBounds.smt2"), "expected": "unsat"},
            ROOT,
            out_dir,
        )
        self.assertEqual(z3_ok["status"], "pass")
        z3_bad = run_formal(
            {
                "id": "z3-bad",
                "kind": "z3",
                "file": str(FORMAL_DIR / "EscrowBoundsBuggy.smt2"),
                "expected": "unsat",
            },
            ROOT,
            out_dir,
        )
        self.assertEqual(z3_bad["status"], "fail")

        # 2. Lean valid (pass) & negative control (fail)
        lean_ok = run_formal(
            {
                "id": "lean-ok",
                "kind": "lean",
                "file": str(FORMAL_DIR / "SettlementArithmetic.lean"),
                "theorem": "MarketplaceSettlement.tranche_sum_exact",
                "forbid_trivial": True,
                "required_terms": ["Nat"],
            },
            ROOT,
            out_dir,
        )
        self.assertEqual(lean_ok["status"], "pass")
        lean_bad = run_formal(
            {
                "id": "lean-bad",
                "kind": "lean",
                "file": str(FORMAL_DIR / "SettlementArithmeticBuggy.lean"),
                "theorem": "MarketplaceSettlementBuggy.buggy_tranche_drops_remainder",
            },
            ROOT,
            out_dir,
        )
        self.assertEqual(lean_bad["status"], "fail")

        # 3. TLC valid (pass) & negative control (fail) — run on temp copy so TLC traces never pollute repo
        tlc_tmp = self.base / "formal_tlc_copy"
        shutil.copytree(FORMAL_DIR, tlc_tmp)
        tlc_ok = run_formal(
            {
                "id": "tlc-ok",
                "kind": "tlc",
                "file": "MarketplaceLifecycle.tla",
                "cfg": "MarketplaceLifecycle.cfg",
            },
            tlc_tmp,
            out_dir,
        )
        self.assertEqual(tlc_ok["status"], "pass")
        tlc_bad = run_formal(
            {
                "id": "tlc-bad",
                "kind": "tlc",
                "file": "MarketplaceLifecycleBuggy.tla",
                "cfg": "MarketplaceLifecycleBuggy.cfg",
            },
            tlc_tmp,
            out_dir,
        )
        self.assertEqual(tlc_bad["status"], "fail")

        # 4. Step-by-step model-to-code trace replay (valid model vs fixed code PASS; valid model vs buggy code FAIL)
        steps = [
            {"action": "Ship"},
            {"action": "RequestReturn"},
            {"action": "OpenDispute"},
            {"action": "RejectReturn"},
            {"action": "ConfirmDelivery"},  # Must be rejected while dispute is open!
            {"action": "RefundReturn", "amount": 60},
            {"action": "RefundDispute", "amount": 60},  # Valid: the rejected return was not refunded.
        ]
        for variant, bugs, expect_match in (
            ("fixed", {}, True),
            ("buggy", {"rejectReturnClearsDispute": True, "returnDisputeOverRefund": True}, False),
        ):
            db = str(self.base / f"replay_{variant}.db")
            p = subprocess.run(
                [
                    _node_exe(),
                    str(FIXTURE_DIR / "cli.ts"),
                    "replay",
                    json.dumps({"dbPath": db, "bugs": bugs, "steps": steps}),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            trace = json.loads([ln for ln in p.stdout.splitlines() if ln.strip().startswith("{")][-1])[
                "trace"
            ]
            # Assert step-by-step model invariants on every observed state
            divergences = []
            for st in trace:
                if st["escrow_minor"] < 0 or st["refunded_minor"] > 100 or not st["reconcile_clean"]:
                    divergences.append(f"step={st['step']}:escrow_invariant")
                if st["action"] == "RejectReturn" and st["dispute_state"] != "open":
                    divergences.append(f"step={st['step']}:dispute_wiped")
                if st["action"] == "ConfirmDelivery" and st["released_minor"] > 0:
                    divergences.append(f"step={st['step']}:released_while_disputed")
            if expect_match:
                self.assertEqual(divergences, [], f"Fixed implementation diverged from model: {divergences}")
                self.assertEqual(trace[5]["error"], "conflict:no_requested_return")
                self.assertEqual(trace[5]["escrow_minor"], 100)
                self.assertIsNone(trace[6]["error"])
                self.assertEqual(trace[6]["escrow_minor"], 40)
            else:
                self.assertGreater(len(divergences), 0, "Buggy implementation must diverge from model")

    def test_8_8_non_marketplace_controls_and_spoof_rejection(self) -> None:
        """Case 8.8: Low-risk docs repo not forced into formal; non-marketplace booking state machine triggers obligations; spoofed evidence rejected."""
        # A. Low-risk documentation repo
        docs_repo = init_git_repo(self.base / "docs_repo")
        (docs_repo / "README.md").write_text("# Docs\n\nFix typo in payment example.\n", encoding="utf-8")
        docs_assess = assess_risk(
            docs_repo,
            changed=["README.md"],
            task="Fix typo in README documentation",
        )
        self.assertNotIn(docs_assess.get("risk", docs_assess.get("risk_level", "")), ("high", "critical"))

        # B. Non-marketplace resource booking / reservation state machine
        book_repo = init_git_repo(self.base / "booking_repo")
        (book_repo / "booking.py").write_text(
            "import sqlite3\n"
            "def reserve_room(db, room_id, user_id):\n"
            "    conn = sqlite3.connect(db)\n"
            "    conn.execute('UPDATE rooms SET status = ? WHERE id = ?', ('reserved', room_id))\n"
            "    conn.commit()\n",
            encoding="utf-8",
        )
        book_assess = assess_risk(
            book_repo,
            changed=["booking.py"],
            task="Prevent double booking race on concurrent room reservation state transitions",
        )
        obl_ids = {o["id"] for o in book_assess.get("obligations", [])}
        self.assertTrue({"OBL-TLC-MODEL", "OBL-MODEL-REPLAY"} <= obl_ids)
        self.assertEqual(docs_assess["formal_selection"]["selected"], [])
        self.assertTrue(
            bool(obl_ids & {"OBL-EFFECT-SAFETY", "OBL-CONCURRENCY", "OBL-LOGIC-CORE"}),
            f"Expected stateful/effect obligations for booking domain, got {obl_ids}",
        )

        # C. Spoofed adapter label / stale receipt rejected by decide()
        spoof_repo = init_git_repo(self.base / "spoof_repo")
        (spoof_repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "prop"\nkind = "property"\ndriver = "d.py"\n',
            encoding="utf-8",
        )
        p = plan(spoof_repo)
        # Spoofing kind='command' or wrong plan digest must fail-closed to inconclusive
        d_bad_kind = decide(
            p,
            [
                {
                    "id": "prop",
                    "kind": "command",
                    "plan": p["digest"],
                    "status": "pass",
                    "count": 5,
                    "summary": "ok",
                    "details": {},
                }
            ],
            p["subject"],
            root=spoof_repo,
        )
        self.assertEqual(d_bad_kind["status"], "inconclusive")
        d_stale = decide(
            p,
            [
                {
                    "id": "prop",
                    "kind": "property",
                    "plan": "stale-plan",
                    "status": "pass",
                    "count": 5,
                    "summary": "ok",
                    "details": {},
                }
            ],
            p["subject"],
            root=spoof_repo,
        )
        self.assertEqual(d_stale["status"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
