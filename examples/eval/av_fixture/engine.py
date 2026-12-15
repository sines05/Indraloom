"""Synthetic transactional fixture covering AV1-AV6 (buggy vs fixed, isolated SQLite, minor units)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any


class FakeClock:
    def __init__(self, now: int = 1_700_000_000) -> None:
        self._now = int(now)

    def now(self) -> int:
        return self._now

    def advance(self, seconds: int) -> int:
        self._now += int(seconds)
        return self._now


class FakeFxBank:
    """In-memory fake FX provider recording minor-unit USD rates per 100 units of native currency."""

    def __init__(self) -> None:
        self._rates_num: dict[str, int] = {"USD": 10000, "JPY": 67}
        self._rates_den: dict[str, int] = {"USD": 10000, "JPY": 10000}

    def set_jpy_bps(self, usd_cents_per_10k_jpy: int) -> None:
        self._rates_num["JPY"] = int(usd_cents_per_10k_jpy)
        self._rates_den["JPY"] = 10000

    def rate(self, currency: str) -> tuple[int, int]:
        if currency not in self._rates_num:
            raise ValueError(f"unsupported_currency:{currency}")
        return self._rates_num[currency], self._rates_den[currency]

    def to_usd_minor(self, amount_minor: int, currency: str) -> int:
        if currency == "USD":
            return int(amount_minor)
        num, den = self.rate(currency)
        return (int(amount_minor) * num) // den


class SyntheticTxEngine:
    """Isolated SQLite transactional ledger supporting explicit 'buggy' and 'fixed' behavioral variants."""

    def __init__(
        self,
        db_path: Path,
        *,
        variant: str = "fixed",
        clock: FakeClock | None = None,
        bank: FakeFxBank | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        if variant not in ("buggy", "fixed"):
            raise ValueError(f"Invalid variant: {variant}")
        self.db_path = Path(db_path)
        self.variant = variant
        self.clock = clock or FakeClock()
        self.bank = bank or FakeFxBank()
        self.config = dict(
            config
            or {
                "service_fee_bps": 250,
                "deposit_bps": 3000,
                "anti_sniping_window_sec": 120,
                "auto_release_sec": 7 * 86400,
            }
        )
        self._tx_seq = 0
        self._seq_lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _next_tx(self, prefix: str) -> str:
        with self._seq_lock:
            self._tx_seq += 1
            return f"{prefix}-{self._tx_seq:06d}"

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS wallets (
                    account_id TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    available_minor INTEGER NOT NULL,
                    points INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (account_id, currency)
                );
                CREATE TABLE IF NOT EXISTS products (
                    product_id TEXT PRIMARY KEY,
                    seller_id TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    price_minor INTEGER NOT NULL,
                    is_unique INTEGER NOT NULL,
                    stock_total INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS orders (
                    order_id TEXT PRIMARY KEY,
                    buyer_id TEXT NOT NULL,
                    seller_id TEXT NOT NULL,
                    product_id TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    total_minor INTEGER NOT NULL,
                    fee_minor INTEGER NOT NULL,
                    paid_minor INTEGER NOT NULL,
                    discount_minor INTEGER NOT NULL DEFAULT 0,
                    points_used INTEGER NOT NULL DEFAULT 0,
                    points_awarded INTEGER NOT NULL DEFAULT 0,
                    voucher_code TEXT,
                    fx_num INTEGER NOT NULL,
                    fx_den INTEGER NOT NULL,
                    usd_locked_total INTEGER NOT NULL,
                    usd_locked_paid INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    payment_state TEXT NOT NULL,
                    shipped INTEGER NOT NULL DEFAULT 0,
                    delivered_at INTEGER,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS disputes (
                    dispute_id TEXT PRIMARY KEY,
                    order_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    resolution TEXT,
                    resolved_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS auctions (
                    auction_id TEXT PRIMARY KEY,
                    product_id TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    min_bid_minor INTEGER NOT NULL,
                    min_increment INTEGER NOT NULL,
                    deposit_bps INTEGER NOT NULL,
                    ends_at INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    leader_id TEXT,
                    high_bid_minor INTEGER NOT NULL DEFAULT 0,
                    extensions INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS auction_holds (
                    auction_id TEXT NOT NULL,
                    bidder_id TEXT NOT NULL,
                    hold_minor INTEGER NOT NULL,
                    active INTEGER NOT NULL,
                    PRIMARY KEY (auction_id, bidder_id)
                );
                CREATE TABLE IF NOT EXISTS payouts (
                    payout_id TEXT PRIMARY KEY,
                    seller_id TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    amount_minor INTEGER NOT NULL,
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS idempotency (
                    scope_key TEXT PRIMARY KEY,
                    payload_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ledger_entries (
                    entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tx_group_id TEXT NOT NULL,
                    order_id TEXT,
                    account_id TEXT NOT NULL,
                    account_type TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    debit_minor INTEGER NOT NULL,
                    credit_minor INTEGER NOT NULL,
                    usd_equiv_minor INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vouchers (
                    code TEXT PRIMARY KEY,
                    currency TEXT NOT NULL,
                    discount_minor INTEGER NOT NULL,
                    min_order_minor INTEGER NOT NULL
                );
                """
            )
        finally:
            conn.close()

    def seed_standard(self) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany(
                "INSERT INTO wallets(account_id, currency, available_minor, points) VALUES (?, ?, ?, ?)",
                [
                    ("buyer-1", "USD", 20_000_000, 2500),
                    ("buyer-1", "JPY", 10_000_000, 0),
                    ("buyer-2", "USD", 20_000_000, 2500),
                    ("buyer-2", "JPY", 10_000_000, 0),
                    ("seller-1", "USD", 1_500_000, 0),
                    ("seller-1", "JPY", 0, 0),
                    ("platform-fee", "USD", 0, 0),
                    ("platform-fee", "JPY", 0, 0),
                    ("escrow-vault", "USD", 0, 0),
                    ("escrow-vault", "JPY", 0, 0),
                ],
            )
            conn.executemany(
                "INSERT INTO products(product_id, seller_id, currency, price_minor, is_unique, stock_total) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    ("prd-bag", "seller-1", "USD", 6_563_415, 0, 2),
                    ("prd-watch", "seller-1", "USD", 4_850_000, 1, 1),
                    ("prd-art-jpy", "seller-1", "JPY", 2_500_000, 1, 1),
                    ("prd-mini", "seller-1", "USD", 100, 0, 5),
                ],
            )
            conn.execute(
                "INSERT INTO vouchers(code, currency, discount_minor, min_order_minor) VALUES (?, ?, ?, ?)",
                ("VIP500", "USD", 50_000, 200_000),
            )
            conn.execute(
                "INSERT INTO auctions(auction_id, product_id, currency, min_bid_minor, min_increment, deposit_bps, ends_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("auc-1", "prd-watch", "USD", 1_800_000, 50_000, 1000, self.clock.now() + 35, "live"),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def register_product(
        self,
        product_id: str,
        seller_id: str,
        currency: str,
        price_minor: int,
        *,
        is_unique: bool,
        stock_total: int,
    ) -> dict[str, Any]:
        if price_minor <= 0 or stock_total < 1:
            raise ValueError("invalid_product_bounds")
        if self.variant == "fixed" and is_unique and stock_total != 1:
            raise ValueError("unique_product_requires_stock_1")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO products(product_id, seller_id, currency, price_minor, is_unique, stock_total) VALUES (?, ?, ?, ?, ?, ?)",
                (product_id, seller_id, currency, int(price_minor), int(is_unique), int(stock_total)),
            )
            conn.execute("COMMIT")
            return {"product_id": product_id, "is_unique": is_unique, "stock_total": stock_total}
        finally:
            conn.close()

    def create_order(
        self,
        *,
        order_id: str,
        buyer_id: str,
        product_id: str,
        payment_mode: str = "full",
        idempotency_key: str | None = None,
        voucher_code: str | None = None,
        points_to_use: int = 0,
        commit_hook: Any = None,
    ) -> dict[str, Any]:
        req_payload = {
            "buyer_id": buyer_id,
            "product_id": product_id,
            "payment_mode": payment_mode,
            "voucher_code": voucher_code,
            "points_to_use": points_to_use,
        }
        req_hash = hashlib.sha256(json.dumps(req_payload, sort_keys=True).encode("utf-8")).hexdigest()
        if self.variant == "fixed" and not idempotency_key:
            raise ValueError("missing_idempotency_key")

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if idempotency_key:
                if self.variant == "fixed":
                    scope_key = f"order:{buyer_id}:{idempotency_key}"
                    row = conn.execute(
                        "SELECT payload_hash, response_json FROM idempotency WHERE scope_key=?", (scope_key,)
                    ).fetchone()
                    if row is not None:
                        if row["payload_hash"] != req_hash:
                            conn.execute("ROLLBACK")
                            raise ValueError("idempotency_payload_mismatch")
                        conn.execute("COMMIT")
                        return json.loads(row["response_json"])
                else:
                    row = conn.execute(
                        "SELECT response_json FROM idempotency WHERE scope_key=?",
                        (f"order:{idempotency_key}",),
                    ).fetchone()
                    if row is not None:
                        conn.execute("COMMIT")
                        return json.loads(row["response_json"])

            prd = conn.execute("SELECT * FROM products WHERE product_id=?", (product_id,)).fetchone()
            if prd is None:
                conn.execute("ROLLBACK")
                raise KeyError("unknown_product")

            # Ownership check (AV2)
            active_orders = conn.execute(
                "SELECT COUNT(*) AS n FROM orders WHERE product_id=? AND paid_minor > 0 AND status NOT IN ('cancelled')",
                (product_id,),
            ).fetchone()["n"]
            if self.variant == "fixed":
                if prd["is_unique"] and prd["stock_total"] > 1:
                    conn.execute("ROLLBACK")
                    raise ValueError("unique_product_stock_inconsistency")
                if prd["is_unique"] and active_orders >= 1:
                    conn.execute("ROLLBACK")
                    raise ValueError("insufficient_stock_or_already_claimed")
                if prd["stock_total"] <= 0:
                    conn.execute("ROLLBACK")
                    raise ValueError("out_of_stock")
            else:
                if prd["stock_total"] <= 0:
                    conn.execute("ROLLBACK")
                    raise ValueError("out_of_stock")

            currency = prd["currency"]
            price = int(prd["price_minor"])
            fee = (price * int(self.config["service_fee_bps"])) // 10000
            discount = 0
            if voucher_code:
                vrow = conn.execute("SELECT * FROM vouchers WHERE code=?", (voucher_code,)).fetchone()
                if vrow is None:
                    conn.execute("ROLLBACK")
                    raise ValueError("unknown_voucher")
                if self.variant == "fixed" and vrow["currency"] != currency:
                    conn.execute("ROLLBACK")
                    raise ValueError("voucher_currency_mismatch")
                if price < vrow["min_order_minor"] and self.variant == "fixed":
                    conn.execute("ROLLBACK")
                    raise ValueError("voucher_minimum_not_met")
                discount += int(vrow["discount_minor"])

            pts_used = 0
            if points_to_use > 0:
                w = conn.execute(
                    "SELECT points FROM wallets WHERE account_id=? AND currency=?", (buyer_id, currency)
                ).fetchone()
                avail_pts = int(w["points"]) if w else 0
                if points_to_use > avail_pts:
                    conn.execute("ROLLBACK")
                    raise ValueError("insufficient_points")
                pts_used = int(points_to_use)
                if self.variant == "fixed":
                    pts_used = min(pts_used, max(0, (price + fee) - discount))
                discount += pts_used

            total = max(0, price + fee - discount)
            paid = total if payment_mode == "full" else (total * int(self.config["deposit_bps"])) // 10000
            pay_state = "fully_paid" if paid == total else "deposit_paid"
            order_status = "escrow_held" if paid == total else "pending_balance"

            wb = conn.execute(
                "SELECT available_minor FROM wallets WHERE account_id=? AND currency=?", (buyer_id, currency)
            ).fetchone()
            if wb is None or int(wb["available_minor"]) < paid:
                conn.execute("ROLLBACK")
                raise ValueError("insufficient_wallet_funds")

            fx_num, fx_den = self.bank.rate(currency)
            usd_total = (total * fx_num) // fx_den
            usd_paid = (paid * fx_num) // fx_den

            conn.execute(
                "UPDATE wallets SET available_minor = available_minor - ?, points = points - ? WHERE account_id=? AND currency=?",
                (paid, pts_used, buyer_id, currency),
            )
            if self.variant == "fixed":
                if prd["stock_total"] <= 0:
                    conn.execute("ROLLBACK")
                    raise ValueError("out_of_stock")
            else:
                # Buggy mode checks stock only on products table (misses existing paid/disputed order when seed mismatched)
                pass
            conn.execute(
                "UPDATE products SET stock_total = stock_total - 1 WHERE product_id=?", (product_id,)
            )

            pts_awarded = (paid // 10_000) if self.variant == "buggy" else 0
            if pts_awarded:
                conn.execute(
                    "UPDATE wallets SET points = points + ? WHERE account_id=? AND currency=?",
                    (pts_awarded, buyer_id, currency),
                )

            conn.execute(
                """
                INSERT INTO orders(
                    order_id, buyer_id, seller_id, product_id, currency, total_minor, fee_minor, paid_minor,
                    discount_minor, points_used, points_awarded, voucher_code, fx_num, fx_den,
                    usd_locked_total, usd_locked_paid, status, payment_state, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    order_id,
                    buyer_id,
                    prd["seller_id"],
                    product_id,
                    currency,
                    total,
                    fee,
                    paid,
                    discount,
                    pts_used,
                    pts_awarded,
                    voucher_code,
                    fx_num,
                    fx_den,
                    usd_total,
                    usd_paid,
                    order_status,
                    pay_state,
                    self.clock.now(),
                ),
            )
            txg = self._next_tx("order")
            conn.execute(
                "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, ?, 'WALLET', ?, ?, 0, ?)",
                (txg, order_id, buyer_id, currency, paid, usd_paid),
            )
            conn.execute(
                "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, 'escrow-vault', 'ESCROW_HOLD', ?, 0, ?, ?)",
                (txg, order_id, currency, paid, usd_paid),
            )
            resp = {
                "order_id": order_id,
                "status": order_status,
                "payment_state": pay_state,
                "currency": currency,
                "total_minor": total,
                "fee_minor": fee,
                "paid_minor": paid,
                "usd_locked_paid": usd_paid,
            }
            if idempotency_key:
                skey = (
                    f"order:{buyer_id}:{idempotency_key}"
                    if self.variant == "fixed"
                    else f"order:{idempotency_key}"
                )
                conn.execute(
                    "INSERT INTO idempotency(scope_key, payload_hash, response_json) VALUES (?, ?, ?)",
                    (skey, req_hash, json.dumps(resp)),
                )
            if commit_hook is not None:
                commit_hook("before_commit", order_id)
            conn.execute("COMMIT")
            if commit_hook is not None:
                commit_hook("after_commit", order_id)
            return resp
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_shipped(self, order_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM orders WHERE order_id=?", (order_id,)).fetchone()
            if row is None or row["payment_state"] != "fully_paid":
                conn.execute("ROLLBACK")
                raise ValueError("cannot_ship_unpaid_order")
            conn.execute(
                "UPDATE orders SET shipped=1, delivered_at=? WHERE order_id=?", (self.clock.now(), order_id)
            )
            conn.execute("COMMIT")
            return {"order_id": order_id, "shipped": True}
        finally:
            conn.close()

    def confirm_delivery_and_release(
        self, order_id: str, *, actor_id: str, timed_auto: bool = False
    ) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM orders WHERE order_id=?", (order_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise KeyError("unknown_order")
            if self.variant == "fixed":
                if row["buyer_id"] != actor_id and not timed_auto:
                    conn.execute("ROLLBACK")
                    raise PermissionError("wrong_buyer_for_release")
                if not row["shipped"]:
                    conn.execute("ROLLBACK")
                    raise ValueError("cannot_release_before_shipping")
                if row["payment_state"] != "fully_paid" or row["status"] != "escrow_held":
                    conn.execute("ROLLBACK")
                    raise ValueError("order_not_releasable")
                if timed_auto and (self.clock.now() - int(row["delivered_at"] or self.clock.now())) < int(
                    self.config["auto_release_sec"]
                ):
                    conn.execute("ROLLBACK")
                    raise ValueError("auto_release_window_not_elapsed")

            paid = int(row["paid_minor"])
            fee = int(row["fee_minor"])
            seller_net = max(0, paid - fee)
            currency = row["currency"]
            if self.variant == "buggy":
                # Independent per-leg floor creates USD rounding drift when fee + seller_net converted separately
                usd_escrow = (paid * row["fx_num"]) // row["fx_den"]
                usd_seller = (seller_net * row["fx_num"]) // row["fx_den"]
                usd_fee = (fee * row["fx_num"]) // row["fx_den"]
            else:
                usd_escrow = int(row["usd_locked_paid"])
                usd_seller = (seller_net * row["fx_num"]) // row["fx_den"]
                usd_fee = usd_escrow - usd_seller  # Exact residual conservation

            txg = self._next_tx("rel")
            conn.execute(
                "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, 'escrow-vault', 'ESCROW_HOLD', ?, ?, 0, ?)",
                (txg, order_id, currency, paid, usd_escrow),
            )
            conn.execute(
                "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, ?, 'SELLER_AVAILABLE', ?, 0, ?, ?)",
                (txg, order_id, row["seller_id"], currency, seller_net, usd_seller),
            )
            conn.execute(
                "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, 'platform-fee', 'PLATFORM_FEE', ?, 0, ?, ?)",
                (txg, order_id, currency, fee, usd_fee),
            )
            conn.execute(
                "UPDATE wallets SET available_minor = available_minor + ? WHERE account_id=? AND currency=?",
                (seller_net, row["seller_id"], currency),
            )
            pts_vested = paid // 10_000 if self.variant == "fixed" else 0
            conn.execute(
                "UPDATE orders SET status='completed', points_awarded = points_awarded + ? WHERE order_id=?",
                (pts_vested, order_id),
            )
            if pts_vested:
                conn.execute(
                    "UPDATE wallets SET points = points + ? WHERE account_id=? AND currency=?",
                    (pts_vested, row["buyer_id"], currency),
                )
            conn.execute("COMMIT")
            return {"order_id": order_id, "status": "completed", "seller_net": seller_net, "fee_minor": fee}
        finally:
            conn.close()

    def cancel_order(self, order_id: str, *, actor_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM orders WHERE order_id=?", (order_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise KeyError("unknown_order")
            if row["status"] in ("cancelled", "completed"):
                conn.execute("ROLLBACK")
                raise ValueError("cannot_cancel_terminal_order")
            if self.variant == "fixed" and row["buyer_id"] != actor_id:
                conn.execute("ROLLBACK")
                raise PermissionError("wrong_actor")
            currency = row["currency"]
            paid = int(row["paid_minor"])
            if self.variant == "buggy":
                usd_refund = self.bank.to_usd_minor(paid, currency)
                usd_escrow = int(row["usd_locked_paid"])
            else:
                usd_escrow = int(row["usd_locked_paid"])
                usd_refund = usd_escrow

            txg = self._next_tx("cancel")
            conn.execute(
                "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, 'escrow-vault', 'ESCROW_HOLD', ?, ?, 0, ?)",
                (txg, order_id, currency, paid, usd_escrow),
            )
            conn.execute(
                "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, ?, 'WALLET', ?, 0, ?, ?)",
                (txg, order_id, row["buyer_id"], currency, paid, usd_refund),
            )
            conn.execute(
                "UPDATE wallets SET available_minor = available_minor + ?, points = points + ? WHERE account_id=? AND currency=?",
                (paid, int(row["points_used"]), row["buyer_id"], currency),
            )
            if self.variant == "fixed" and int(row["points_awarded"]) > 0:
                conn.execute(
                    "UPDATE wallets SET points = MAX(0, points - ?) WHERE account_id=? AND currency=?",
                    (int(row["points_awarded"]), row["buyer_id"], currency),
                )
            conn.execute("UPDATE orders SET status='cancelled' WHERE order_id=?", (order_id,))
            conn.execute(
                "UPDATE products SET stock_total = stock_total + 1 WHERE product_id=?", (row["product_id"],)
            )
            conn.execute("COMMIT")
            return {"order_id": order_id, "status": "cancelled", "refunded_minor": paid}
        finally:
            conn.close()

    def open_dispute(self, dispute_id: str, order_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM orders WHERE order_id=?", (order_id,)).fetchone()
            if row is None or row["status"] in ("cancelled", "completed"):
                conn.execute("ROLLBACK")
                raise ValueError("invalid_order_for_dispute")
            conn.execute(
                "INSERT INTO disputes(dispute_id, order_id, status) VALUES (?, ?, 'open')",
                (dispute_id, order_id),
            )
            conn.execute("UPDATE orders SET status='disputed' WHERE order_id=?", (order_id,))
            conn.execute("COMMIT")
            return {"dispute_id": dispute_id, "status": "open"}
        finally:
            conn.close()

    def submit_dispute_evidence(self, dispute_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            drow = conn.execute("SELECT * FROM disputes WHERE dispute_id=?", (dispute_id,)).fetchone()
            if drow is None:
                conn.execute("ROLLBACK")
                raise KeyError("unknown_dispute")
            if self.variant == "fixed":
                if drow["status"] in ("resolved_buyer", "resolved_seller", "resolved_partial"):
                    conn.execute("ROLLBACK")
                    raise ValueError("terminal_dispute_immutable")
            else:
                conn.execute("UPDATE disputes SET status='under_review' WHERE dispute_id=?", (dispute_id,))
            conn.execute("COMMIT")
            return {"dispute_id": dispute_id, "status": drow["status"]}
        finally:
            conn.close()

    def resolve_dispute(
        self,
        dispute_id: str,
        resolution: str,
        *,
        partial_buyer_minor: int = 0,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if resolution not in ("resolved_buyer", "resolved_seller", "resolved_partial"):
            raise ValueError("invalid_resolution")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if self.variant == "fixed" and idempotency_key:
                skey = f"disp:{dispute_id}:{idempotency_key}"
                rhash = hashlib.sha256(f"{resolution}:{partial_buyer_minor}".encode()).hexdigest()
                prev = conn.execute(
                    "SELECT payload_hash, response_json FROM idempotency WHERE scope_key=?", (skey,)
                ).fetchone()
                if prev is not None:
                    if prev["payload_hash"] != rhash:
                        conn.execute("ROLLBACK")
                        raise ValueError("idempotency_payload_mismatch")
                    conn.execute("COMMIT")
                    return json.loads(prev["response_json"])

            drow = conn.execute("SELECT * FROM disputes WHERE dispute_id=?", (dispute_id,)).fetchone()
            if drow is None:
                conn.execute("ROLLBACK")
                raise KeyError("unknown_dispute")
            if self.variant == "fixed" and drow["status"] not in ("open", "under_review"):
                conn.execute("ROLLBACK")
                raise ValueError("dispute_already_terminal")
            orow = conn.execute("SELECT * FROM orders WHERE order_id=?", (drow["order_id"],)).fetchone()
            if orow is None or (self.variant == "fixed" and orow["status"] != "disputed"):
                conn.execute("ROLLBACK")
                raise ValueError("order_not_disputed")

            paid = int(orow["paid_minor"])
            currency = orow["currency"]
            usd_paid = int(orow["usd_locked_paid"])
            if resolution == "resolved_buyer":
                buyer_amt, seller_amt, new_pay = paid, 0, orow["payment_state"]
            elif resolution == "resolved_seller":
                if self.variant == "fixed" and orow["payment_state"] != "fully_paid":
                    # Partial deposit disposition: credit deposit to seller with fee deduction, NOT fully_paid!
                    fee = min(paid, int(orow["fee_minor"]))
                    buyer_amt, seller_amt, new_pay = 0, paid - fee, "deposit_forfeited"
                elif self.variant == "buggy":
                    buyer_amt, seller_amt, new_pay = 0, paid, "fully_paid"
                else:
                    fee = min(paid, int(orow["fee_minor"]))
                    buyer_amt, seller_amt, new_pay = 0, paid - fee, "fully_paid"
            else:
                if self.variant == "fixed" and (partial_buyer_minor < 0 or partial_buyer_minor > paid):
                    conn.execute("ROLLBACK")
                    raise ValueError("partial_refund_out_of_range")
                buyer_amt = min(paid, max(0, int(partial_buyer_minor)))
                seller_amt = paid - buyer_amt
                new_pay = orow["payment_state"]

            txg = self._next_tx("disp")
            fee_amt = paid - buyer_amt - seller_amt
            conn.execute(
                "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, 'escrow-vault', 'ESCROW_HOLD', ?, ?, 0, ?)",
                (txg, orow["order_id"], currency, paid, usd_paid),
            )
            usd_buyer = (buyer_amt * orow["fx_num"]) // orow["fx_den"]
            usd_seller = (seller_amt * orow["fx_num"]) // orow["fx_den"]
            usd_fee = (
                usd_paid - usd_buyer - usd_seller
                if self.variant == "fixed"
                else ((fee_amt * orow["fx_num"]) // orow["fx_den"])
            )
            if buyer_amt:
                conn.execute(
                    "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, ?, 'WALLET', ?, 0, ?, ?)",
                    (txg, orow["order_id"], orow["buyer_id"], currency, buyer_amt, usd_buyer),
                )
                conn.execute(
                    "UPDATE wallets SET available_minor = available_minor + ? WHERE account_id=? AND currency=?",
                    (buyer_amt, orow["buyer_id"], currency),
                )
            if seller_amt:
                conn.execute(
                    "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, ?, 'SELLER_AVAILABLE', ?, 0, ?, ?)",
                    (txg, orow["order_id"], orow["seller_id"], currency, seller_amt, usd_seller),
                )
                conn.execute(
                    "UPDATE wallets SET available_minor = available_minor + ? WHERE account_id=? AND currency=?",
                    (seller_amt, orow["seller_id"], currency),
                )
            if fee_amt:
                conn.execute(
                    "INSERT INTO ledger_entries(tx_group_id, order_id, account_id, account_type, currency, debit_minor, credit_minor, usd_equiv_minor) VALUES (?, ?, 'platform-fee', 'PLATFORM_FEE', ?, 0, ?, ?)",
                    (txg, orow["order_id"], currency, fee_amt, usd_fee),
                )

            conn.execute(
                "UPDATE disputes SET status=?, resolution=?, resolved_at=? WHERE dispute_id=?",
                (resolution, resolution, self.clock.now(), dispute_id),
            )
            final_order_status = "cancelled" if resolution == "resolved_buyer" else "completed"
            conn.execute(
                "UPDATE orders SET status=?, payment_state=? WHERE order_id=?",
                (final_order_status, new_pay, orow["order_id"]),
            )
            resp = {
                "dispute_id": dispute_id,
                "status": resolution,
                "buyer_amt": buyer_amt,
                "seller_amt": seller_amt,
                "payment_state": new_pay,
            }
            if self.variant == "fixed" and idempotency_key:
                conn.execute(
                    "INSERT INTO idempotency(scope_key, payload_hash, response_json) VALUES (?, ?, ?)",
                    (
                        f"disp:{dispute_id}:{idempotency_key}",
                        hashlib.sha256(f"{resolution}:{partial_buyer_minor}".encode()).hexdigest(),
                        json.dumps(resp),
                    ),
                )
            conn.execute("COMMIT")
            return resp
        finally:
            conn.close()

    def place_bid(self, auction_id: str, bidder_id: str, bid_minor: int) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            arow = conn.execute("SELECT * FROM auctions WHERE auction_id=?", (auction_id,)).fetchone()
            if arow is None:
                conn.execute("ROLLBACK")
                raise KeyError("unknown_auction")
            if arow["status"] != "live":
                conn.execute("ROLLBACK")
                raise ValueError("auction_not_live")
            if self.clock.now() >= int(arow["ends_at"]):
                conn.execute("ROLLBACK")
                raise ValueError("auction_expired")

            required = max(
                int(arow["min_bid_minor"]), int(arow["high_bid_minor"]) + int(arow["min_increment"])
            )
            if self.variant == "fixed":
                if int(arow["high_bid_minor"]) > 0 and bid_minor < required:
                    conn.execute("ROLLBACK")
                    raise ValueError("bid_below_required_increment")
                if (
                    int(arow["high_bid_minor"]) == 0
                    and bid_minor <= int(arow["min_bid_minor"])
                    and bid_minor < required
                ):
                    conn.execute("ROLLBACK")
                    raise ValueError("bid_below_opening")
            else:
                if bid_minor < required and not (
                    int(arow["high_bid_minor"]) == 0 and bid_minor >= int(arow["min_bid_minor"])
                ):
                    conn.execute("ROLLBACK")
                    raise ValueError("bid_too_low")

            dep = (int(bid_minor) * int(arow["deposit_bps"])) // 10000
            if self.variant == "fixed" and dep <= 0:
                conn.execute("ROLLBACK")
                raise ValueError("deposit_below_minimum")

            prev_hold = conn.execute(
                "SELECT hold_minor FROM auction_holds WHERE auction_id=? AND bidder_id=? AND active=1",
                (auction_id, bidder_id),
            ).fetchone()
            existing_hold = int(prev_hold["hold_minor"]) if prev_hold else 0
            needed = (dep - existing_hold) if self.variant == "fixed" else dep
            wb = conn.execute(
                "SELECT available_minor FROM wallets WHERE account_id=? AND currency=?",
                (bidder_id, arow["currency"]),
            ).fetchone()
            if wb is None or int(wb["available_minor"]) < needed:
                conn.execute("ROLLBACK")
                raise ValueError("insufficient_funds_for_hold")

            # Release previous leader hold if different bidder
            if arow["leader_id"] and arow["leader_id"] != bidder_id:
                old_h = conn.execute(
                    "SELECT hold_minor FROM auction_holds WHERE auction_id=? AND bidder_id=? AND active=1",
                    (auction_id, arow["leader_id"]),
                ).fetchone()
                if old_h:
                    conn.execute(
                        "UPDATE wallets SET available_minor = available_minor + ? WHERE account_id=? AND currency=?",
                        (int(old_h["hold_minor"]), arow["leader_id"], arow["currency"]),
                    )
                    conn.execute(
                        "UPDATE auction_holds SET active=0 WHERE auction_id=? AND bidder_id=?",
                        (auction_id, arow["leader_id"]),
                    )

            conn.execute(
                "UPDATE wallets SET available_minor = available_minor - ? WHERE account_id=? AND currency=?",
                (dep - existing_hold, bidder_id, arow["currency"]),
            )
            conn.execute(
                "INSERT OR REPLACE INTO auction_holds(auction_id, bidder_id, hold_minor, active) VALUES (?, ?, ?, 1)",
                (auction_id, bidder_id, dep),
            )
            new_end = int(arow["ends_at"])
            exts = int(arow["extensions"])
            if int(arow["ends_at"]) - self.clock.now() <= 60:
                new_end += int(self.config["anti_sniping_window_sec"])
                exts += 1
            conn.execute(
                "UPDATE auctions SET leader_id=?, high_bid_minor=?, ends_at=?, extensions=? WHERE auction_id=?",
                (bidder_id, int(bid_minor), new_end, exts, auction_id),
            )
            conn.execute("COMMIT")
            return {
                "auction_id": auction_id,
                "leader_id": bidder_id,
                "high_bid_minor": bid_minor,
                "ends_at": new_end,
            }
        finally:
            conn.close()

    def close_auction(self, auction_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            arow = conn.execute("SELECT * FROM auctions WHERE auction_id=?", (auction_id,)).fetchone()
            if arow is None:
                conn.execute("ROLLBACK")
                raise KeyError("unknown_auction")
            if self.variant == "buggy":
                conn.execute("ROLLBACK")
                raise NotImplementedError("auction_close_missing")
            if arow["status"] == "closed":
                conn.execute("COMMIT")
                return {"auction_id": auction_id, "status": "closed", "winner": arow["leader_id"]}
            if self.clock.now() < int(arow["ends_at"]):
                conn.execute("ROLLBACK")
                raise ValueError("auction_still_open")
            conn.execute("UPDATE auctions SET status='closed' WHERE auction_id=?", (auction_id,))
            conn.execute("COMMIT")
            return {
                "auction_id": auction_id,
                "status": "closed",
                "winner": arow["leader_id"],
                "winning_bid": arow["high_bid_minor"],
            }
        finally:
            conn.close()

    def request_payout(
        self,
        payout_id: str,
        seller_id: str,
        currency: str,
        amount_minor: int,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if self.variant == "fixed" and not idempotency_key:
            raise ValueError("missing_idempotency_key")
        rhash = hashlib.sha256(f"{seller_id}:{currency}:{amount_minor}".encode()).hexdigest()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if idempotency_key:
                skey = f"payout:{seller_id}:{idempotency_key}"
                prev = conn.execute(
                    "SELECT payload_hash, response_json FROM idempotency WHERE scope_key=?", (skey,)
                ).fetchone()
                if prev is not None:
                    if prev["payload_hash"] != rhash:
                        conn.execute("ROLLBACK")
                        raise ValueError("idempotency_payload_mismatch")
                    conn.execute("COMMIT")
                    return json.loads(prev["response_json"])
            wb = conn.execute(
                "SELECT available_minor FROM wallets WHERE account_id=? AND currency=?", (seller_id, currency)
            ).fetchone()
            reserved = conn.execute(
                "SELECT COALESCE(SUM(amount_minor), 0) AS s FROM payouts WHERE seller_id=? AND currency=? AND status='requested'",
                (seller_id, currency),
            ).fetchone()["s"]
            avail = int(wb["available_minor"]) if wb else 0
            if avail - int(reserved) < amount_minor:
                conn.execute("ROLLBACK")
                raise ValueError("insufficient_available_for_payout")
            conn.execute(
                "INSERT INTO payouts(payout_id, seller_id, currency, amount_minor, status) VALUES (?, ?, ?, ?, 'requested')",
                (payout_id, seller_id, currency, int(amount_minor)),
            )
            resp = {"payout_id": payout_id, "status": "requested", "amount_minor": int(amount_minor)}
            if idempotency_key:
                conn.execute(
                    "INSERT INTO idempotency(scope_key, payload_hash, response_json) VALUES (?, ?, ?)",
                    (f"payout:{seller_id}:{idempotency_key}", rhash, json.dumps(resp)),
                )
            conn.execute("COMMIT")
            return resp
        finally:
            conn.close()

    def audit_escrow_and_ledger(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            escrow_rows = conn.execute(
                "SELECT order_id, currency, SUM(credit_minor - debit_minor) AS bal FROM ledger_entries WHERE account_type='ESCROW_HOLD' GROUP BY order_id, currency"
            ).fetchall()
            negatives = [dict(r) for r in escrow_rows if int(r["bal"]) < 0]
            imbalanced = conn.execute(
                "SELECT tx_group_id, currency, SUM(debit_minor - credit_minor) AS native, "
                "SUM(CASE WHEN debit_minor > 0 THEN usd_equiv_minor ELSE -usd_equiv_minor END) AS usd "
                "FROM ledger_entries GROUP BY tx_group_id, currency HAVING native != 0 OR usd != 0"
            ).fetchall()
            active_unique = conn.execute(
                "SELECT p.product_id, p.is_unique, p.stock_total, COUNT(o.order_id) AS active_orders "
                "FROM products p LEFT JOIN orders o ON p.product_id = o.product_id AND o.paid_minor > 0 AND o.status != 'cancelled' "
                "GROUP BY p.product_id"
            ).fetchall()
            dup_unique = [dict(r) for r in active_unique if r["is_unique"] and int(r["active_orders"]) > 1]
            return {
                "negative_escrow_orders": negatives,
                "imbalanced_tx_groups": [dict(r) for r in imbalanced],
                "duplicate_unique_orders": dup_unique,
            }
        finally:
            conn.close()


def run_concurrent_barrier(worker_fns: list[Any]) -> list[tuple[bool, Any]]:
    barrier = threading.Barrier(len(worker_fns))
    results: list[tuple[bool, Any]] = [None] * len(worker_fns)  # type: ignore[list-item]

    def _wrap(idx: int, fn: Any) -> None:
        barrier.wait(timeout=10.0)
        try:
            results[idx] = (True, fn())
        except Exception as exc:  # noqa: BLE001
            results[idx] = (False, exc)

    threads = [threading.Thread(target=_wrap, args=(i, fn)) for i, fn in enumerate(worker_fns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)
    return results
