import http from "node:http";
import { MarketplaceService, type Actor, type BugFlags } from "./service.ts";

const ACTORS: Record<string, Actor> = {
  buyer1: { id: "buyer1", role: "buyer" },
  buyer2: { id: "buyer2", role: "buyer" },
  seller1: { id: "seller1", role: "seller" },
  ops1: { id: "ops1", role: "ops" },
  admin1: { id: "admin1", role: "admin" },
};

function renderPage(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Marketplace Acceptance Console</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 16px; max-width: 960px; }
    .bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
    button, select { padding: 8px 12px; font-size: 14px; }
    .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
    #status { font-weight: 600; color: #0f172a; }
    #error { color: #b91c1c; font-weight: 600; }
  </style>
</head>
<body>
  <h1>Marketplace Console</h1>
  <div class="bar">
    <label for="role-select">Actor:</label>
    <select id="role-select" aria-label="Active Actor">
      <option value="buyer1">buyer1 (Buyer)</option>
      <option value="buyer2">buyer2 (Other Buyer)</option>
      <option value="seller1">seller1 (Seller)</option>
      <option value="ops1">ops1 (Ops)</option>
    </select>
    <button id="btn-ship" type="button">Ship Order</button>
    <button id="btn-open-dispute" type="button">Open Dispute</button>
    <button id="btn-confirm-delivery" type="button">Confirm Delivery</button>
    <button id="btn-refund-dispute" type="button">Refund Dispute (Ops)</button>
  </div>
  <div class="card">
    <div>Order State: <span id="order-state">loading</span></div>
    <div>Escrow Minor: <span id="escrow-minor">-</span></div>
    <div>Dispute State: <span id="dispute-state">-</span></div>
    <div>Status: <span id="status">ready</span></div>
    <div id="error"></div>
  </div>
  <script>
    async function refresh() {
      const res = await fetch('/api/order/ord-ui-1');
      const data = await res.json();
      document.getElementById('order-state').textContent = data.status + '/' + data.shipping_state;
      document.getElementById('escrow-minor').textContent = String(data.escrow_minor);
      document.getElementById('dispute-state').textContent = data.dispute_state;
    }
    async function act(endpoint, body) {
      const actor = document.getElementById('role-select').value;
      document.getElementById('error').textContent = '';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-actor': actor },
        body: JSON.stringify(body || {})
      });
      const data = await res.json();
      if (!res.ok) {
        document.getElementById('error').textContent = data.error || 'denied';
        document.getElementById('status').textContent = 'rejected';
      } else {
        document.getElementById('status').textContent = 'ok:' + endpoint;
      }
      await refresh();
    }
    document.getElementById('btn-ship').onclick = () => act('/api/order/ord-ui-1/ship');
    document.getElementById('btn-open-dispute').onclick = () => act('/api/order/ord-ui-1/dispute');
    document.getElementById('btn-confirm-delivery').onclick = () => act('/api/order/ord-ui-1/confirm');
    document.getElementById('btn-refund-dispute').onclick = () => act('/api/order/ord-ui-1/refund', { amountMinor: 5000, idemKey: 'ui-ref-1' });
    refresh();
  </script>
</body>
</html>`;
}

export function startServer(dbPath: string, bugs: BugFlags = {}): Promise<{ url: string; close: () => Promise<void> }> {
  const svc = new MarketplaceService(dbPath, {}, bugs);
  for (const a of Object.values(ACTORS)) svc.seedUser(a.id, a.role, false);
  svc.seedAccount("buyer:buyer1", "USD", 50_000);
  svc.createListing({
    id: "item-ui-1",
    sellerId: "seller1",
    kind: "unique",
    priceMinor: 10_000,
    currency: "USD",
    stock: 1,
  });
  svc.createOrder({
    orderId: "ord-ui-1",
    listingId: "item-ui-1",
    buyer: ACTORS.buyer1,
    paidMinor: 10_000,
    currency: "USD",
  });

  const server = http.createServer((req, res) => {
    const url = req.url ?? "/";
    if (req.method === "GET" && url === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(renderPage());
      return;
    }
    if (req.method === "GET" && url === "/api/order/ord-ui-1") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(svc.getOrder("ord-ui-1")));
      return;
    }
    if (req.method === "POST") {
      let bodyStr = "";
      req.on("data", (chunk) => {
        bodyStr += String(chunk);
      });
      req.on("end", () => {
        const actorKey = String(req.headers["x-actor"] ?? "");
        const actor = ACTORS[actorKey];
        if (!actor) {
          res.writeHead(401, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized:unknown_actor" }));
          return;
        }
        try {
          const body = bodyStr ? (JSON.parse(bodyStr) as Record<string, unknown>) : {};
          let out: Record<string, unknown>;
          if (url === "/api/order/ord-ui-1/ship") {
            out = svc.shipOrder("ord-ui-1", actor, "shipped");
          } else if (url === "/api/order/ord-ui-1/dispute") {
            out = svc.openDispute("ord-ui-1", actor);
          } else if (url === "/api/order/ord-ui-1/confirm") {
            out = svc.confirmDelivery("ord-ui-1", actor);
          } else if (url === "/api/order/ord-ui-1/refund") {
            out = svc.refundOrder({
              orderId: "ord-ui-1",
              actor,
              amountMinor: Number(body.amountMinor ?? 5000),
              reason: "dispute",
              idemKey: String(body.idemKey ?? "ui-ref-1"),
            });
          } else {
            res.writeHead(404, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "not_found" }));
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(out));
        } catch (err) {
          res.writeHead(403, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
        }
      });
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () =>
          new Promise<void>((resClose) => {
            server.close(() => {
              svc.close();
              resClose();
            });
          }),
      });
    });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const dbPath = process.argv[2] ?? ":memory:";
  const bugs = process.argv[3] ? (JSON.parse(process.argv[3]) as BugFlags) : {};
  startServer(dbPath, bugs).then(({ url }) => {
    console.log(JSON.stringify({ url }));
  });
}
