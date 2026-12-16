import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";

export interface PolicyConfig {
  demoAdminAllowed: boolean;
  sandboxMode: boolean;
  forceCloseRoles: string[];
  restockUniqueOnPartialRefund: boolean;
  minDepositBps: number;
  maxDepositBps: number;
  commissionBps: number;
}

export interface BugFlags {
  returnDisputeOverRefund?: boolean;
  rejectReturnClearsDispute?: boolean;
  partialRefundRestocksUnique?: boolean;
  auctionBuyRace?: boolean;
  idempotencyBroken?: boolean;
  accessControlBroken?: boolean;
  fxRoundingBroken?: boolean;
}

export const DEFAULT_POLICY: PolicyConfig = {
  demoAdminAllowed: false,
  sandboxMode: false,
  forceCloseRoles: ["admin"],
  restockUniqueOnPartialRefund: false,
  minDepositBps: 1000,
  maxDepositBps: 5000,
  commissionBps: 500,
};

export interface Actor {
  id: string;
  role: "buyer" | "seller" | "ops" | "admin";
  frozen?: boolean;
  isDemo?: boolean;
}

export class MarketplaceService {
  readonly db: DatabaseSync;
  readonly policy: PolicyConfig;
  readonly bugs: BugFlags;

  constructor(dbPath: string, policy: Partial<PolicyConfig> = {}, bugs: BugFlags = {}) {
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA busy_timeout = 10000;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.policy = { ...DEFAULT_POLICY, ...policy };
    this.bugs = { ...bugs };
    const existing = this.db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='orders'")
      .get() as { name: string } | undefined;
    if (!existing) {
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.initSchema();
    }
  }

  close(): void {
    this.db.close();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        role TEXT NOT NULL,
        frozen INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS accounts (
        account_id TEXT NOT NULL,
        currency TEXT NOT NULL,
        balance_minor INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (account_id, currency)
      );
      CREATE TABLE IF NOT EXISTS listings (
        id TEXT PRIMARY KEY,
        seller_id TEXT NOT NULL,
        kind TEXT NOT NULL, -- 'unique' | 'standard'
        price_minor INTEGER NOT NULL,
        currency TEXT NOT NULL,
        stock INTEGER NOT NULL,
        owner_id TEXT NOT NULL,
        auction_end_ms INTEGER,
        highest_bid_minor INTEGER NOT NULL DEFAULT 0,
        highest_bidder_id TEXT,
        status TEXT NOT NULL DEFAULT 'active' -- 'active' | 'sold' | 'ended'
      );
      CREATE TABLE IF NOT EXISTS orders (
        id TEXT PRIMARY KEY,
        listing_id TEXT NOT NULL,
        buyer_id TEXT NOT NULL,
        seller_id TEXT NOT NULL,
        currency TEXT NOT NULL,
        settlement_currency TEXT NOT NULL,
        fx_rate_micros INTEGER NOT NULL, -- 1_000_000 = 1.0
        paid_minor INTEGER NOT NULL,
        deposit_only INTEGER NOT NULL DEFAULT 0,
        escrow_minor INTEGER NOT NULL,
        refunded_minor INTEGER NOT NULL DEFAULT 0,
        released_minor INTEGER NOT NULL DEFAULT 0,
        shipping_state TEXT NOT NULL DEFAULT 'pending', -- pending | shipped | delivered
        return_state TEXT NOT NULL DEFAULT 'none', -- none | requested | rejected | approved
        dispute_state TEXT NOT NULL DEFAULT 'none', -- none | open | resolved_buyer | resolved_seller
        status TEXT NOT NULL DEFAULT 'paid' -- paid | completed | cancelled | refunded
      );
      CREATE TABLE IF NOT EXISTS ledger_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        order_id TEXT NOT NULL,
        debit_account TEXT NOT NULL,
        credit_account TEXT NOT NULL,
        currency TEXT NOT NULL,
        amount_minor INTEGER NOT NULL,
        memo TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS idempotency_keys (
        idem_key TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        response_json TEXT NOT NULL,
        PRIMARY KEY (idem_key)
      );
    `);
  }

  seedUser(id: string, role: Actor["role"], frozen = false): void {
    this.db
      .prepare("INSERT OR REPLACE INTO users (id, role, frozen) VALUES (?, ?, ?)")
      .run(id, role, frozen ? 1 : 0);
  }

  seedAccount(accountId: string, currency: string, balanceMinor: number): void {
    this.db
      .prepare("INSERT OR REPLACE INTO accounts (account_id, currency, balance_minor) VALUES (?, ?, ?)")
      .run(accountId, currency, balanceMinor);
  }

  getBalance(accountId: string, currency: string): number {
    const row = this.db
      .prepare("SELECT balance_minor FROM accounts WHERE account_id = ? AND currency = ?")
      .get(accountId, currency) as { balance_minor: number } | undefined;
    return row ? Number(row.balance_minor) : 0;
  }

  private addBalance(accountId: string, currency: string, delta: number): void {
    const cur = this.getBalance(accountId, currency);
    this.seedAccount(accountId, currency, cur + delta);
  }

  private recordLedger(
    orderId: string,
    debitAccount: string,
    creditAccount: string,
    currency: string,
    amountMinor: number,
    memo: string,
  ): void {
    this.addBalance(debitAccount, currency, -amountMinor);
    this.addBalance(creditAccount, currency, amountMinor);
    this.db
      .prepare(
        "INSERT INTO ledger_entries (order_id, debit_account, credit_account, currency, amount_minor, memo) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(orderId, debitAccount, creditAccount, currency, amountMinor, memo);
  }

  private assertActiveActor(actor: Actor): void {
    if (actor.isDemo && !this.policy.sandboxMode && !this.policy.demoAdminAllowed) {
      if (!this.bugs.accessControlBroken) {
        throw new Error("forbidden:demo_outside_sandbox");
      }
    }
    const row = this.db.prepare("SELECT role, frozen FROM users WHERE id = ?").get(actor.id) as
      | { role: string; frozen: number }
      | undefined;
    if (row && Number(row.frozen) === 1 && !this.bugs.accessControlBroken) {
      throw new Error("forbidden:account_frozen");
    }
    if (actor.frozen && !this.bugs.accessControlBroken) {
      throw new Error("forbidden:account_frozen");
    }
  }

  createListing(params: {
    id: string;
    sellerId: string;
    kind: "unique" | "standard";
    priceMinor: number;
    currency: string;
    stock: number;
    auctionEndMs?: number | null;
  }): void {
    this.db
      .prepare(
        "INSERT INTO listings (id, seller_id, kind, price_minor, currency, stock, owner_id, auction_end_ms, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active')",
      )
      .run(
        params.id,
        params.sellerId,
        params.kind,
        params.priceMinor,
        params.currency,
        params.stock,
        params.sellerId,
        params.auctionEndMs ?? null,
      );
  }

  createOrder(params: {
    orderId: string;
    listingId: string;
    buyer: Actor;
    paidMinor: number;
    currency: string;
    settlementCurrency?: string;
    fxRateMicros?: number;
    depositOnly?: boolean;
  }): Record<string, unknown> {
    this.assertActiveActor(params.buyer);
    const listing = this.db.prepare("SELECT * FROM listings WHERE id = ?").get(params.listingId) as
      | Record<string, unknown>
      | undefined;
    if (!listing) throw new Error("not_found:listing");
    const stock = Number(listing.stock);
    if (stock <= 0 || listing.status !== "active") {
      throw new Error("conflict:listing_unavailable");
    }
    if (params.depositOnly) {
      const price = Number(listing.price_minor);
      const minDep = Math.floor((price * this.policy.minDepositBps) / 10000);
      const maxDep = Math.floor((price * this.policy.maxDepositBps) / 10000);
      if (!this.bugs.fxRoundingBroken && (params.paidMinor < minDep || params.paidMinor > maxDep)) {
        throw new Error("invalid:deposit_out_of_bounds");
      }
    }
    const settleCur = params.settlementCurrency ?? params.currency;
    const fxMicros = params.fxRateMicros ?? 1_000_000;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const fresh = this.db.prepare("SELECT * FROM listings WHERE id = ?").get(params.listingId) as Record<
        string,
        unknown
      >;
      if (Number(fresh.stock) <= 0 || fresh.status !== "active") {
        throw new Error("conflict:listing_unavailable");
      }
      const nextStock = Number(fresh.stock) - 1;
      const nextStatus = nextStock === 0 ? "sold" : "active";
      this.db
        .prepare("UPDATE listings SET stock = ?, status = ?, owner_id = ? WHERE id = ?")
        .run(nextStock, nextStatus, params.buyer.id, params.listingId);
      this.db
        .prepare(
          `INSERT INTO orders
           (id, listing_id, buyer_id, seller_id, currency, settlement_currency, fx_rate_micros,
            paid_minor, deposit_only, escrow_minor, refunded_minor, released_minor,
            shipping_state, return_state, dispute_state, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 'pending', 'none', 'none', 'paid')`,
        )
        .run(
          params.orderId,
          params.listingId,
          params.buyer.id,
          String(fresh.seller_id),
          params.currency,
          settleCur,
          fxMicros,
          params.paidMinor,
          params.depositOnly ? 1 : 0,
          params.paidMinor,
        );
      this.recordLedger(
        params.orderId,
        `buyer:${params.buyer.id}`,
        `escrow:${params.orderId}`,
        params.currency,
        params.paidMinor,
        "order_escrow_fund",
      );
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    return this.getOrder(params.orderId);
  }

  getOrder(orderId: string): Record<string, unknown> {
    const row = this.db.prepare("SELECT * FROM orders WHERE id = ?").get(orderId) as
      | Record<string, unknown>
      | undefined;
    if (!row) throw new Error("not_found:order");
    return row;
  }

  getListing(listingId: string): Record<string, unknown> {
    const row = this.db.prepare("SELECT * FROM listings WHERE id = ?").get(listingId) as
      | Record<string, unknown>
      | undefined;
    if (!row) throw new Error("not_found:listing");
    return row;
  }

  shipOrder(orderId: string, seller: Actor, nextState: "pending" | "shipped" | "delivered" = "shipped"): Record<string, unknown> {
    this.assertActiveActor(seller);
    const ord = this.getOrder(orderId);
    if (!this.bugs.accessControlBroken && (seller.role !== "seller" || ord.seller_id !== seller.id)) {
      throw new Error("forbidden:not_order_seller");
    }
    if (nextState === "shipped" && (ord.shipping_state !== "pending" || ord.status !== "paid")) {
      throw new Error("conflict:not_pending");
    }
    const rank: Record<string, number> = { pending: 0, shipped: 1, delivered: 2 };
    const curRank = rank[String(ord.shipping_state)] ?? 0;
    const nxtRank = rank[nextState] ?? 0;
    if (!this.bugs.rejectReturnClearsDispute && nxtRank < curRank) {
      throw new Error("invalid:shipping_state_regression");
    }
    if (this.bugs.rejectReturnClearsDispute) {
      this.db
        .prepare("UPDATE orders SET shipping_state = ?, dispute_state = 'none' WHERE id = ?")
        .run(nextState, orderId);
    } else {
      this.db.prepare("UPDATE orders SET shipping_state = ? WHERE id = ?").run(nextState, orderId);
    }
    return this.getOrder(orderId);
  }

  requestReturn(orderId: string, buyer: Actor): Record<string, unknown> {
    this.assertActiveActor(buyer);
    const ord = this.getOrder(orderId);
    if (!this.bugs.accessControlBroken && ord.buyer_id !== buyer.id) {
      throw new Error("forbidden:not_order_buyer");
    }
    if (ord.return_state !== "none" || ord.status !== "paid") throw new Error("conflict:return_not_available");
    this.db.prepare("UPDATE orders SET return_state = 'requested' WHERE id = ?").run(orderId);
    return this.getOrder(orderId);
  }

  rejectReturn(orderId: string, seller: Actor): Record<string, unknown> {
    this.assertActiveActor(seller);
    const ord = this.getOrder(orderId);
    if (!this.bugs.accessControlBroken && ord.seller_id !== seller.id) {
      throw new Error("forbidden:not_order_seller");
    }
    if (ord.return_state !== "requested") throw new Error("conflict:no_requested_return");
    if (this.bugs.rejectReturnClearsDispute) {
      // Buggy: rejecting return wipes open dispute
      this.db
        .prepare("UPDATE orders SET return_state = 'rejected', dispute_state = 'none' WHERE id = ?")
        .run(orderId);
    } else {
      this.db.prepare("UPDATE orders SET return_state = 'rejected' WHERE id = ?").run(orderId);
    }
    return this.getOrder(orderId);
  }

  openDispute(orderId: string, buyer: Actor): Record<string, unknown> {
    this.assertActiveActor(buyer);
    const ord = this.getOrder(orderId);
    if (!this.bugs.accessControlBroken && ord.buyer_id !== buyer.id) {
      throw new Error("forbidden:not_order_buyer");
    }
    if (ord.dispute_state !== "none" || ord.status !== "paid") throw new Error("conflict:dispute_not_available");
    this.db.prepare("UPDATE orders SET dispute_state = 'open' WHERE id = ?").run(orderId);
    return this.getOrder(orderId);
  }

  confirmDelivery(orderId: string, buyer: Actor): Record<string, unknown> {
    this.assertActiveActor(buyer);
    const ord = this.getOrder(orderId);
    if (!this.bugs.accessControlBroken && ord.buyer_id !== buyer.id) {
      throw new Error("forbidden:not_order_buyer");
    }
    if (!this.bugs.rejectReturnClearsDispute && ord.dispute_state === "open") {
      throw new Error("conflict:escrow_frozen_by_dispute");
    }
    if (!this.bugs.rejectReturnClearsDispute && Number(ord.deposit_only) === 1) {
      throw new Error("conflict:deposit_only_cannot_complete");
    }
    if (!this.bugs.rejectReturnClearsDispute && (ord.shipping_state !== "shipped" || ord.status !== "paid")) {
      throw new Error("conflict:not_shipped_yet");
    }
    const releaseAmt = Number(ord.escrow_minor);
    this.db
      .prepare(
        "UPDATE orders SET shipping_state = 'delivered', escrow_minor = 0, released_minor = released_minor + ?, status = 'completed' WHERE id = ?",
      )
      .run(releaseAmt, orderId);
    if (releaseAmt > 0) {
      this.recordLedger(
        orderId,
        `escrow:${orderId}`,
        `seller:${ord.seller_id}`,
        String(ord.currency),
        releaseAmt,
        "delivery_release",
      );
    }
    return this.getOrder(orderId);
  }

  private withIdempotency(
    idemKey: string | undefined,
    endpoint: string,
    actorId: string,
    payload: Record<string, unknown>,
    fn: () => Record<string, unknown>,
    opts: { crashAfterCommitBeforeResponse?: boolean } = {},
  ): Record<string, unknown> {
    if (!this.bugs.idempotencyBroken) {
      if (!idemKey || !idemKey.trim()) {
        throw new Error("invalid:missing_idempotency_key");
      }
    }
    const payloadHash = crypto
      .createHash("sha256")
      .update(JSON.stringify(payload, Object.keys(payload).sort()))
      .digest("hex");

    if (!this.bugs.idempotencyBroken && idemKey) {
      const existing = this.db
        .prepare("SELECT * FROM idempotency_keys WHERE idem_key = ?")
        .get(idemKey) as Record<string, unknown> | undefined;
      if (existing) {
        if (
          existing.endpoint !== endpoint ||
          existing.actor_id !== actorId ||
          existing.payload_hash !== payloadHash
        ) {
          throw new Error("conflict:idempotency_key_mismatch");
        }
        return { ...(JSON.parse(String(existing.response_json)) as Record<string, unknown>), deduplicated: true };
      }
    }

    const result = fn();
    if (idemKey) {
      this.db
        .prepare(
          "INSERT OR REPLACE INTO idempotency_keys (idem_key, endpoint, actor_id, payload_hash, response_json) VALUES (?, ?, ?, ?, ?)",
        )
        .run(idemKey, endpoint, actorId, payloadHash, JSON.stringify(result));
    }
    if (opts.crashAfterCommitBeforeResponse) {
      throw new Error("simulated:crash_after_commit_before_response");
    }
    return result;
  }

  refundOrder(params: {
    orderId: string;
    actor: Actor;
    amountMinor: number;
    reason: "return" | "dispute" | "partial_cancel";
    ownershipReturned?: boolean;
    idemKey?: string;
    crashAfterCommitBeforeResponse?: boolean;
  }): Record<string, unknown> {
    this.assertActiveActor(params.actor);
    if (
      !this.bugs.accessControlBroken &&
      params.actor.role !== "ops" &&
      params.actor.role !== "admin" &&
      params.actor.role !== "seller"
    ) {
      throw new Error("forbidden:refund_role_required");
    }
    const ord0 = this.getOrder(params.orderId);
    if (!this.bugs.accessControlBroken && params.actor.role === "seller" && ord0.seller_id !== params.actor.id) {
      throw new Error("forbidden:not_order_seller");
    }

    return this.withIdempotency(
      params.idemKey,
      `refund:${params.reason}`,
      params.actor.id,
      { orderId: params.orderId, amountMinor: params.amountMinor, reason: params.reason },
      () => {
        const ord = this.getOrder(params.orderId);
        const escrow = Number(ord.escrow_minor);
        const refunded = Number(ord.refunded_minor);
        const paid = Number(ord.paid_minor);

        if (params.reason === "return" && ord.return_state !== "requested") {
          throw new Error("conflict:no_requested_return");
        }
        if (params.reason === "dispute" && ord.dispute_state !== "open") {
          throw new Error("conflict:no_open_dispute");
        }
        if (!this.bugs.returnDisputeOverRefund) {
          if (params.amountMinor <= 0) throw new Error("invalid:non_positive_refund");
          if (refunded + params.amountMinor > paid || params.amountMinor > escrow) {
            throw new Error("invariant:refund_exceeds_escrow_or_paid");
          }
        }

        const nextEscrow = escrow - params.amountMinor;
        const nextRefunded = refunded + params.amountMinor;
        const nextDispute = params.reason === "dispute" ? "resolved_buyer" : String(ord.dispute_state);
        const nextReturn = params.reason === "return" ? "approved" : String(ord.return_state);

        this.db
          .prepare(
            "UPDATE orders SET escrow_minor = ?, refunded_minor = ?, dispute_state = ?, return_state = ? WHERE id = ?",
          )
          .run(nextEscrow, nextRefunded, nextDispute, nextReturn, params.orderId);

        this.recordLedger(
          params.orderId,
          `escrow:${params.orderId}`,
          `buyer:${ord.buyer_id}`,
          String(ord.currency),
          params.amountMinor,
          `refund_${params.reason}`,
        );

        // Unique item restock policy check
        const listing = this.getListing(String(ord.listing_id));
        if (listing.kind === "unique") {
          const isPartial = nextRefunded < paid;
          if (this.bugs.partialRefundRestocksUnique && isPartial) {
            this.db
              .prepare("UPDATE listings SET stock = 1, status = 'active' WHERE id = ?")
              .run(String(ord.listing_id));
          } else if (!isPartial && params.ownershipReturned) {
            this.db
              .prepare("UPDATE listings SET stock = 1, status = 'active', owner_id = ? WHERE id = ?")
              .run(String(ord.seller_id), String(ord.listing_id));
          }
        }
        return { order: this.getOrder(params.orderId), refunded_amount: params.amountMinor };
      },
      { crashAfterCommitBeforeResponse: params.crashAfterCommitBeforeResponse },
    );
  }

  resolveDisputeForSeller(orderId: string, actor: Actor, idemKey?: string): Record<string, unknown> {
    this.assertActiveActor(actor);
    if (!this.bugs.accessControlBroken && actor.role !== "ops" && actor.role !== "admin") {
      throw new Error("forbidden:arbiter_required");
    }
    return this.withIdempotency(idemKey, "resolve_dispute_seller", actor.id, { orderId }, () => {
      const ord = this.getOrder(orderId);
      if (!this.bugs.rejectReturnClearsDispute && (Number(ord.deposit_only) === 1 || ord.shipping_state !== "delivered")) {
        throw new Error("conflict:cannot_complete_undelivered_or_deposit_order");
      }
      const releaseAmt = Number(ord.escrow_minor);
      this.db
        .prepare(
          "UPDATE orders SET dispute_state = 'resolved_seller', escrow_minor = 0, released_minor = released_minor + ?, status = 'completed' WHERE id = ?",
        )
        .run(releaseAmt, orderId);
      if (releaseAmt > 0) {
        this.recordLedger(
          orderId,
          `escrow:${orderId}`,
          `seller:${ord.seller_id}`,
          String(ord.currency),
          releaseAmt,
          "dispute_seller_release",
        );
      }
      return { order: this.getOrder(orderId), released_amount: releaseAmt };
    });
  }

  forceCloseOrder(orderId: string, actor: Actor): Record<string, unknown> {
    this.assertActiveActor(actor);
    if (!this.bugs.accessControlBroken && !this.policy.forceCloseRoles.includes(actor.role)) {
      throw new Error("forbidden:force_close_not_allowed");
    }
    this.db.prepare("UPDATE orders SET status = 'cancelled' WHERE id = ?").run(orderId);
    return this.getOrder(orderId);
  }

  setAccountFrozen(targetUserId: string, frozen: boolean, actor: Actor): void {
    this.assertActiveActor(actor);
    const target = this.db.prepare("SELECT role FROM users WHERE id = ?").get(targetUserId) as
      | { role: string }
      | undefined;
    if (!target) throw new Error("not_found:user");
    if (!this.bugs.accessControlBroken) {
      if (actor.id === targetUserId) throw new Error("forbidden:cannot_self_modify_freeze");
      if (target.role === "admin" && actor.role !== "admin") {
        throw new Error("forbidden:ops_cannot_modify_admin");
      }
      if (actor.role !== "ops" && actor.role !== "admin") {
        throw new Error("forbidden:freeze_role_required");
      }
    }
    this.db.prepare("UPDATE users SET frozen = ? WHERE id = ?").run(frozen ? 1 : 0, targetUserId);
  }

  placeBid(listingId: string, bidder: Actor, amountMinor: number, nowMs: number): Record<string, unknown> {
    this.assertActiveActor(bidder);
    if (this.bugs.auctionBuyRace) {
      const listing = this.getListing(listingId);
      if (listing.status !== "active") throw new Error("conflict:auction_not_active");
      this.db
        .prepare("UPDATE listings SET highest_bid_minor = ?, highest_bidder_id = ? WHERE id = ?")
        .run(amountMinor, bidder.id, listingId);
      this.addBalance(`hold:${bidder.id}`, String(listing.currency), amountMinor);
      return this.getListing(listingId);
    }
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const listing = this.getListing(listingId);
      if (listing.status !== "active" || Number(listing.stock) <= 0) {
        throw new Error("conflict:auction_not_active");
      }
      if (listing.auction_end_ms !== null && nowMs > Number(listing.auction_end_ms)) {
        throw new Error("conflict:auction_expired");
      }
      const prevBid = Number(listing.highest_bid_minor);
      const prevBidder = listing.highest_bidder_id ? String(listing.highest_bidder_id) : null;
      if (amountMinor <= prevBid) {
        throw new Error("invalid:bid_too_low");
      }
      const cur = String(listing.currency);
      if (prevBidder && prevBid > 0) {
        this.addBalance(`hold:${prevBidder}`, cur, -prevBid);
        this.addBalance(`buyer:${prevBidder}`, cur, prevBid);
      }
      this.addBalance(`buyer:${bidder.id}`, cur, -amountMinor);
      this.addBalance(`hold:${bidder.id}`, cur, amountMinor);
      this.db
        .prepare("UPDATE listings SET highest_bid_minor = ?, highest_bidder_id = ? WHERE id = ?")
        .run(amountMinor, bidder.id, listingId);
      this.db.exec("COMMIT");
      return this.getListing(listingId);
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  buyNowAtomic(listingId: string, buyer: Actor, orderId: string): Record<string, unknown> {
    this.assertActiveActor(buyer);
    if (this.bugs.auctionBuyRace) {
      const listing = this.getListing(listingId);
      if (Number(listing.stock) <= 0) throw new Error("conflict:sold_out");
      this.db
        .prepare("UPDATE listings SET stock = stock - 1, status = 'sold', owner_id = ? WHERE id = ?")
        .run(buyer.id, listingId);
      return { order_id: orderId, buyer_id: buyer.id, listing: this.getListing(listingId) };
    }
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const listing = this.getListing(listingId);
      if (listing.status !== "active" || Number(listing.stock) <= 0) {
        throw new Error("conflict:listing_unavailable");
      }
      const cur = String(listing.currency);
      const prevBid = Number(listing.highest_bid_minor);
      const prevBidder = listing.highest_bidder_id ? String(listing.highest_bidder_id) : null;
      if (prevBidder && prevBid > 0) {
        // Release prior auction hold when buy-now closes the listing
        this.addBalance(`hold:${prevBidder}`, cur, -prevBid);
        this.addBalance(`buyer:${prevBidder}`, cur, prevBid);
      }
      const price = Number(listing.price_minor);
      this.db
        .prepare(
          "UPDATE listings SET stock = stock - 1, status = 'sold', owner_id = ?, highest_bid_minor = 0, highest_bidder_id = NULL WHERE id = ?",
        )
        .run(buyer.id, listingId);
      this.db
        .prepare(
          `INSERT INTO orders
           (id, listing_id, buyer_id, seller_id, currency, settlement_currency, fx_rate_micros,
            paid_minor, deposit_only, escrow_minor, refunded_minor, released_minor,
            shipping_state, return_state, dispute_state, status)
           VALUES (?, ?, ?, ?, ?, ?, 1000000, ?, 0, ?, 0, 0, 'pending', 'none', 'none', 'paid')`,
        )
        .run(orderId, listingId, buyer.id, String(listing.seller_id), cur, cur, price, price);
      this.recordLedger(orderId, `buyer:${buyer.id}`, `escrow:${orderId}`, cur, price, "buy_now_escrow");
      this.db.exec("COMMIT");
      return { order: this.getOrder(orderId), listing: this.getListing(listingId) };
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  reconcile(): { clean: boolean; violations: string[] } {
    const violations: string[] = [];
    const orders = this.db.prepare("SELECT * FROM orders").all() as Record<string, unknown>[];
    for (const o of orders) {
      const paid = Number(o.paid_minor);
      const esc = Number(o.escrow_minor);
      const ref = Number(o.refunded_minor);
      const rel = Number(o.released_minor);
      if (esc < 0) violations.push(`order:${o.id}:negative_escrow:${esc}`);
      if (ref > paid) violations.push(`order:${o.id}:over_refund:${ref}>${paid}`);
      if (esc + ref + rel !== paid) {
        violations.push(`order:${o.id}:conservation_broken:${esc}+${ref}+${rel}!=${paid}`);
      }
      const escAcct = this.getBalance(`escrow:${o.id}`, String(o.currency));
      if (escAcct < 0) violations.push(`account:escrow:${o.id}:negative:${escAcct}`);
      if (escAcct !== esc) violations.push(`account:escrow:${o.id}:mismatch:${escAcct}!=${esc}`);
    }
    return { clean: violations.length === 0, violations };
  }

  /** Locked-FX settlement, voucher currency check, commission, loyalty & multi-tranche rounding. */
  computeSettlement(params: {
    baseAmountMinor: number;
    currency: string;
    settlementCurrency: string;
    lockedFxMicros: number;
    currentFxMicros: number;
    voucherAmountMinor?: number;
    voucherCurrency?: string;
    loyaltyPoints?: number;
    tranches?: number;
  }): {
    netMinor: number;
    commissionMinor: number;
    settledMinor: number;
    trancheAmounts: number[];
  } {
    const vAmt = params.voucherAmountMinor ?? 0;
    const vCur = params.voucherCurrency ?? params.currency;
    if (vAmt > 0 && vCur !== params.currency) {
      if (!this.bugs.fxRoundingBroken) {
        throw new Error("invalid:voucher_currency_mismatch");
      }
    }
    const loyaltyMinor = Math.max(0, params.loyaltyPoints ?? 0);
    const netMinor = Math.max(0, params.baseAmountMinor - vAmt - loyaltyMinor);
    const commissionMinor = Math.floor((netMinor * this.policy.commissionBps) / 10000);
    const fx = this.bugs.fxRoundingBroken ? params.currentFxMicros : params.lockedFxMicros;
    const settledMinor = Math.floor((netMinor * fx) / 1_000_000);
    const n = Math.max(1, params.tranches ?? 1);
    const basePart = Math.floor(settledMinor / n);
    const rem = settledMinor - basePart * n;
    const trancheAmounts: number[] = [];
    for (let i = 0; i < n; i++) {
      if (this.bugs.fxRoundingBroken) {
        trancheAmounts.push(basePart); // Buggy: drops rounding remainder!
      } else {
        trancheAmounts.push(basePart + (i < rem ? 1 : 0));
      }
    }
    return { netMinor, commissionMinor, settledMinor, trancheAmounts };
  }
}
