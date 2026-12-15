"""Loopback 5-role transactional HTML/JS fixture server for AV7 UI journey evaluation."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Any


def build_html(*, variant: str = "fixed") -> str:
    # Self-contained offline HTML+JS page with zero external network dependencies.
    buggy_js = "true" if variant == "buggy" else "false"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Synthetic Market Console</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: system-ui, sans-serif; margin: 0; padding: 12px; color: #111827; background: #f9fafb; overflow-x: hidden; }}
  header {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; padding: 10px 12px; background: #ffffff; border: 1px solid #d1d5db; border-radius: 6px; }}
  h1 {{ font-size: 1.15rem; margin: 0; color: #111827; }}
  select, input, button {{ min-height: 36px; padding: 6px 10px; font-size: 0.9rem; border: 1px solid #6b7280; border-radius: 4px; background: #ffffff; color: #111827; }}
  button {{ background: #1d4ed8; color: #ffffff; border-color: #1e40af; cursor: pointer; }}
  button[disabled] {{ background: #9ca3af; border-color: #6b7280; color: #111827; cursor: not-allowed; }}
  main {{ margin-top: 12px; display: grid; gap: 12px; max-width: 100%; }}
  section.card {{ background: #ffffff; border: 1px solid #d1d5db; border-radius: 6px; padding: 12px; }}
  .hidden {{ display: none; }}
</style>
</head>
<body>
<header>
  <h1>Synthetic Market Console</h1>
  <label for="role-select">Role
    <select id="role-select" aria-label="Role">
      <option value="customer">Customer</option>
      <option value="seller">Seller</option>
      <option value="operations">Operations</option>
      <option value="finance">Finance</option>
      <option value="admin">Admin</option>
    </select>
  </label>
</header>
<main>
  <section id="panel-customer" class="card">
    <h2>Customer Order</h2>
    <div id="quote-box">Item: $100.00 · Service Fee: $<span id="fee-display">2.50</span> · Total: $<span id="total-display">102.50</span></div>
    <button id="checkout-btn" type="button">Confirm Total &amp; Pay</button>
    <button id="confirm-delivery-btn" type="button">Confirm Delivery</button>
    <input id="dispute-evidence-input" type="file" aria-label="Evidence file" />
    <button id="open-dispute-btn" type="button">Open Dispute</button>
    <div id="customer-status">Ready</div>
  </section>
  <section id="panel-seller" class="card hidden">
    <h2>Seller Dispatch</h2>
    <button id="ship-btn" type="button">Mark Shipped</button>
    <div id="seller-status">Pending shipment</div>
  </section>
  <section id="panel-operations" class="card hidden">
    <h2>Operations Dispute</h2>
    <div id="ops-evidence">No evidence uploaded</div>
    <button id="resolve-btn" type="button">Resolve Refund</button>
  </section>
  <section id="panel-finance" class="card hidden">
    <h2>Finance Read-Only Ledger</h2>
    <div id="finance-summary">Balanced</div>
  </section>
  <section id="panel-admin" class="card hidden">
    <h2>Admin Fee Config</h2>
    <label for="fee-bps-input">Fee bps</label>
    <input id="fee-bps-input" type="number" value="250" />
    <button id="save-fee-btn" type="button">Save Fee Config</button>
    <div id="admin-status">Fee bps: 250</div>
  </section>
</main>
<script>
const BUGGY = {buggy_js};
const roleSel = document.getElementById('role-select');
const panels = {{
  customer: document.getElementById('panel-customer'),
  seller: document.getElementById('panel-seller'),
  operations: document.getElementById('panel-operations'),
  finance: document.getElementById('panel-finance'),
  admin: document.getElementById('panel-admin'),
}};
function renderRole(role) {{
  for (const [k, el] of Object.entries(panels)) {{
    el.classList.toggle('hidden', k !== role);
  }}
}}
async function refreshState() {{
  const res = await fetch('/api/state', {{ headers: {{ 'x-actor-role': roleSel.value }} }});
  const st = await res.json();
  roleSel.value = st.role;
  renderRole(st.role);
  const feeDollars = ((10000 * st.fee_bps) / 10000 / 100).toFixed(2);
  const totalDollars = (100 + Number(feeDollars)).toFixed(2);
  document.getElementById('fee-display').textContent = BUGGY ? '2.50' : feeDollars;
  document.getElementById('total-display').textContent = BUGGY ? '' : totalDollars;
  document.getElementById('fee-bps-input').value = String(st.fee_bps);
  document.getElementById('admin-status').textContent = 'Fee bps: ' + st.fee_bps;
  document.getElementById('customer-status').textContent = st.order_status + (st.dispute_note ? ' | ' + st.dispute_note : '');
  document.getElementById('ops-evidence').textContent = st.dispute_note || 'No evidence uploaded';
  document.getElementById('confirm-delivery-btn').disabled = !BUGGY && !st.shipped;
}}
roleSel.addEventListener('change', async () => {{
  await fetch('/api/role', {{ method: 'POST', headers: {{'content-type':'application/json'}}, body: JSON.stringify({{role: roleSel.value}}) }});
  await refreshState();
}});
document.getElementById('checkout-btn').addEventListener('click', async () => {{
  await fetch('/api/checkout', {{ method: 'POST', headers: {{'content-type':'application/json'}}, body: JSON.stringify({{role: roleSel.value}}) }});
  await refreshState();
}});
document.getElementById('ship-btn').addEventListener('click', async () => {{
  await fetch('/api/ship', {{ method: 'POST', headers: {{'content-type':'application/json'}}, body: JSON.stringify({{role: roleSel.value}}) }});
  await refreshState();
}});
document.getElementById('confirm-delivery-btn').addEventListener('click', async () => {{
  await fetch('/api/release', {{ method: 'POST', headers: {{'content-type':'application/json'}}, body: JSON.stringify({{role: roleSel.value}}) }});
  await refreshState();
}});
document.getElementById('open-dispute-btn').addEventListener('click', async () => {{
  const hasFile = document.getElementById('dispute-evidence-input').files.length > 0;
  await fetch('/api/dispute', {{ method: 'POST', headers: {{'content-type':'application/json'}}, body: JSON.stringify({{role: roleSel.value, has_evidence: hasFile}}) }});
  await refreshState();
}});
document.getElementById('save-fee-btn').addEventListener('click', async () => {{
  const feeBps = parseInt(document.getElementById('fee-bps-input').value || '0', 10);
  await fetch('/api/admin/fee', {{ method: 'POST', headers: {{'content-type':'application/json', 'x-auth-token': 'admin-token'}}, body: JSON.stringify({{role: roleSel.value, fee_bps: feeBps}}) }});
  await refreshState();
}});
refreshState();
</script>
</body>
</html>
"""


class AvWebFixtureServer:
    """Loopback server holding persisted state across reloads for AV7 Playwright tests."""

    def __init__(self, *, variant: str = "fixed") -> None:
        self.variant = variant
        self.state: dict[str, Any] = {
            "role": "customer",
            "fee_bps": 250,
            "order_status": "ready",
            "shipped": False,
            "dispute_note": "",
            "last_charged_total": 0,
        }
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
                return

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if not length:
                    return {}
                return json.loads(self.rfile.read(length).decode("utf-8"))

            def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/" or self.path == "/index.html":
                    self._send(
                        200, build_html(variant=parent.variant).encode("utf-8"), "text/html; charset=utf-8"
                    )
                    return
                if self.path == "/api/state":
                    with parent._lock:
                        self._send(200, json.dumps(parent.state).encode("utf-8"))
                    return
                self._send(404, b'{"error":"not_found"}')

            def do_POST(self) -> None:  # noqa: N802
                body = self._read_json()
                with parent._lock:
                    if self.path == "/api/role":
                        parent.state["role"] = str(body.get("role", "customer"))
                        self._send(200, json.dumps(parent.state).encode("utf-8"))
                        return
                    if self.path == "/api/checkout":
                        eff_bps = 250 if parent.variant == "buggy" else int(parent.state["fee_bps"])
                        parent.state["order_status"] = "escrow_held"
                        parent.state["last_charged_total"] = 10000 + (10000 * eff_bps) // 10000
                        self._send(200, json.dumps(parent.state).encode("utf-8"))
                        return
                    if self.path == "/api/ship":
                        if parent.variant == "fixed" and body.get("role") != "seller":
                            self._send(403, b'{"error":"seller_only"}')
                            return
                        parent.state["shipped"] = True
                        self._send(200, json.dumps(parent.state).encode("utf-8"))
                        return
                    if self.path == "/api/release":
                        if parent.variant == "fixed" and not parent.state["shipped"]:
                            self._send(409, b'{"error":"not_shipped"}')
                            return
                        parent.state["order_status"] = "completed"
                        self._send(200, json.dumps(parent.state).encode("utf-8"))
                        return
                    if self.path == "/api/dispute":
                        if parent.variant == "buggy":
                            parent.state["dispute_note"] = "Uploaded unboxing inspection."
                        else:
                            parent.state["dispute_note"] = (
                                "Evidence attached"
                                if body.get("has_evidence")
                                else "Dispute opened without uploaded evidence"
                            )
                        parent.state["order_status"] = "disputed"
                        self._send(200, json.dumps(parent.state).encode("utf-8"))
                        return
                    if self.path == "/api/admin/fee":
                        # Role switch must NOT authorize finance/admin mutations without auth token in fixed mode
                        if parent.variant == "fixed" and self.headers.get("x-auth-token") != "admin-token":
                            self._send(403, b'{"error":"admin_auth_required"}')
                            return
                        parent.state["fee_bps"] = int(body.get("fee_bps", 250))
                        self._send(200, json.dumps(parent.state).encode("utf-8"))
                        return
                self._send(404, b'{"error":"not_found"}')

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> AvWebFixtureServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
