import { MarketplaceService, type Actor, type BugFlags } from "./service.ts";

const ACTORS: Record<string, Actor> = {
  buyer1: { id: "buyer1", role: "buyer" },
  buyer2: { id: "buyer2", role: "buyer" },
  seller1: { id: "seller1", role: "seller" },
  seller2: { id: "seller2", role: "seller" },
  ops1: { id: "ops1", role: "ops" },
  admin1: { id: "admin1", role: "admin" },
  frozen_buyer: { id: "frozen_buyer", role: "buyer", frozen: true },
  demo_admin: { id: "demo_admin", role: "admin", isDemo: true },
};

function runTraceReplay(dbPath: string, bugs: BugFlags, steps: Array<{ action: string; amount?: number }>): void {
  const svc = new MarketplaceService(dbPath, {}, bugs);
  for (const a of Object.values(ACTORS)) svc.seedUser(a.id, a.role, Boolean(a.frozen));
  svc.seedAccount("buyer:buyer1", "USD", 10_000);
  svc.createListing({
    id: "item-r1",
    sellerId: "seller1",
    kind: "unique",
    priceMinor: 100,
    currency: "USD",
    stock: 1,
  });
  svc.createOrder({
    orderId: "ord-r1",
    listingId: "item-r1",
    buyer: ACTORS.buyer1,
    paidMinor: 100,
    currency: "USD",
  });

  const traceOut: Array<Record<string, unknown>> = [];
  for (let i = 0; i < steps.length; i++) {
    const st = steps[i];
    let error: string | null = null;
    try {
      if (st.action === "Ship") svc.shipOrder("ord-r1", ACTORS.seller1, "shipped");
      else if (st.action === "RequestReturn") svc.requestReturn("ord-r1", ACTORS.buyer1);
      else if (st.action === "OpenDispute") svc.openDispute("ord-r1", ACTORS.buyer1);
      else if (st.action === "RejectReturn") svc.rejectReturn("ord-r1", ACTORS.seller1);
      else if (st.action === "ConfirmDelivery") svc.confirmDelivery("ord-r1", ACTORS.buyer1);
      else if (st.action === "RefundReturn") {
        svc.refundOrder({
          orderId: "ord-r1",
          actor: ACTORS.ops1,
          amountMinor: st.amount ?? 60,
          reason: "return",
          idemKey: `idem-ret-${i}`,
        });
      } else if (st.action === "RefundDispute") {
        svc.refundOrder({
          orderId: "ord-r1",
          actor: ACTORS.ops1,
          amountMinor: st.amount ?? 60,
          reason: "dispute",
          idemKey: `idem-disp-${i}`,
        });
      } else {
        throw new Error(`unknown_action:${st.action}`);
      }
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
    const ord = svc.getOrder("ord-r1");
    const rec = svc.reconcile();
    traceOut.push({
      step: i,
      action: st.action,
      error,
      enabled: error === null,
      escrow_minor: ord.escrow_minor,
      refunded_minor: ord.refunded_minor,
      released_minor: ord.released_minor,
      shipping_state: ord.shipping_state,
      return_state: ord.return_state,
      dispute_state: ord.dispute_state,
      status: ord.status,
      reconcile_clean: rec.clean,
      reconcile_violations: rec.violations,
    });
  }
  svc.close();
  console.log(JSON.stringify({ trace: traceOut }));
}

function runRaceWorker(dbPath: string, bugs: BugFlags, mode: string, actorId: string, amount: number): void {
  const svc = new MarketplaceService(dbPath, {}, bugs);
  const actor = ACTORS[actorId] ?? { id: actorId, role: "buyer" as const };
  try {
    if (mode === "buy_now") {
      const out = svc.buyNowAtomic("item-race-1", actor, `ord-${actorId}`);
      console.log(JSON.stringify({ ok: true, mode, actorId, out }));
    } else if (mode === "bid") {
      const out = svc.placeBid("item-race-1", actor, amount, 1000);
      console.log(JSON.stringify({ ok: true, mode, actorId, out }));
    }
  } catch (err) {
    console.log(JSON.stringify({ ok: false, mode, actorId, error: err instanceof Error ? err.message : String(err) }));
  } finally {
    svc.close();
  }
}

const cmd = process.argv[2];
const payload = JSON.parse(process.argv[3] ?? "{}");
if (cmd === "model-replay") {
  let input = "";
  for await (const chunk of process.stdin) input += chunk;
  runTraceReplay(":memory:", {}, JSON.parse(input));
} else if (cmd === "replay") {
  runTraceReplay(payload.dbPath, payload.bugs ?? {}, payload.steps ?? []);
} else if (cmd === "race_worker") {
  runRaceWorker(payload.dbPath, payload.bugs ?? {}, payload.mode, payload.actorId, Number(payload.amount ?? 120));
} else if (cmd === "seed_race") {
  const svc = new MarketplaceService(payload.dbPath, {}, payload.bugs ?? {});
  for (const a of Object.values(ACTORS)) svc.seedUser(a.id, a.role, false);
  svc.seedAccount("buyer:buyer1", "USD", 5000);
  svc.seedAccount("buyer:buyer2", "USD", 5000);
  svc.createListing({
    id: "item-race-1",
    sellerId: "seller1",
    kind: "unique",
    priceMinor: 200,
    currency: "USD",
    stock: 1,
    auctionEndMs: 5000,
  });
  svc.close();
  console.log(JSON.stringify({ seeded: true }));
} else if (cmd === "inspect_race") {
  const svc = new MarketplaceService(payload.dbPath, {}, {});
  const listing = svc.getListing("item-race-1");
  const orders = svc.db.prepare("SELECT * FROM orders").all();
  const b1Hold = svc.getBalance("hold:buyer1", "USD");
  const b2Hold = svc.getBalance("hold:buyer2", "USD");
  const rec = svc.reconcile();
  svc.close();
  console.log(JSON.stringify({ listing, orders, b1Hold, b2Hold, reconcile: rec }));
} else {
  throw new Error(`Unknown command: ${cmd}`);
}
