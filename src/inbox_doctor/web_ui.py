"""Zero-dependency Dark Web Studio for inbox-doctor (bound to 127.0.0.1:8794)."""

from __future__ import annotations

import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .dmarc_report import analyze_dmarc_report
from .dns_client import DNSClient
from .domain_audit import audit_domain
from .eml_audit import audit_eml, fix_eml
from .planner import build_gmail_plan

_HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>inbox-doctor — Gmail &amp; Email Deliverability Studio</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #131a26;
    --border: #253047;
    --text: #e6ecf5;
    --muted: #8ea0bd;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.45;
  }
  header {
    padding: 18px 24px; border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between;
  }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 0.2px; }
  header span { color: var(--muted); font-size: 13px; }
  .wrap { max-width: 1020px; margin: 24px auto; padding: 0 20px 60px; }
  .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 18px; }
  .tab {
    background: var(--panel); color: var(--muted); border: 1px solid var(--border);
    padding: 9px 14px; border-radius: 8px; cursor: pointer; font-weight: 600;
  }
  .tab.active { color: #04121f; background: var(--accent); border-color: var(--accent); }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 18px; margin-bottom: 16px;
  }
  .hidden { display: none; }
  label { display: block; color: var(--muted); font-size: 12px; margin: 10px 0 4px; }
  input, select, textarea {
    width: 100%; background: #0d131e; color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 9px 11px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;
  }
  textarea { min-height: 160px; resize: vertical; }
  .row { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  button.primary {
    margin-top: 12px; background: var(--accent); color: #04121f; border: 0;
    border-radius: 8px; padding: 10px 16px; font-weight: 700; cursor: pointer;
  }
  button.secondary {
    margin-top: 12px; margin-left: 8px; background: transparent; color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 10px 16px; cursor: pointer;
  }
  pre {
    background: #080c12; border: 1px solid var(--border); border-radius: 8px;
    padding: 14px; overflow: auto; font-size: 12px; white-space: pre-wrap;
  }
  .badge {
    display: inline-block; padding: 3px 9px; border-radius: 999px;
    font-size: 12px; font-weight: 700; margin-right: 6px;
  }
  .pass { background: rgba(34,197,94,.18); color: var(--ok); }
  .warning { background: rgba(245,158,11,.18); color: var(--warn); }
  .critical { background: rgba(239,68,68,.18); color: var(--bad); }
  .info { background: rgba(56,189,248,.18); color: var(--accent); }
</style>
</head>
<body>
<header>
  <h1>inbox-doctor Studio</h1>
  <span>Zero-dependency · Local-only · Gmail &amp; Enterprise Deliverability</span>
</header>
<div class="wrap">
  <div class="tabs">
    <button class="tab active" data-tab="domain">Domain Audit</button>
    <button class="tab" data-tab="eml">Email .eml Optimizer</button>
    <button class="tab" data-tab="dmarc">DMARC XML Analyzer</button>
    <button class="tab" data-tab="plan">Gmail Bulk &amp; Warmup Planner</button>
  </div>

  <section id="tab-domain" class="card">
    <div class="row">
      <div><label>Domain</label><input id="dom-name" placeholder="example.com"></div>
      <div><label>Custom DKIM Selectors (comma-separated)</label><input id="dom-sel" placeholder="google,selector1,20230601"></div>
    </div>
    <button class="primary" onclick="runDomain()">Run DNS Audit</button>
    <div id="dom-out"></div>
  </section>

  <section id="tab-eml" class="card hidden">
    <div class="row">
      <div><label>Mode</label><select id="eml-mode"><option value="marketing">marketing</option><option value="transactional">transactional</option></select></div>
      <div><label>Unsubscribe URL (for Auto-Fix)</label><input id="eml-unsub" placeholder="https://example.com/unsubscribe"></div>
    </div>
    <label>Raw .eml content</label>
    <textarea id="eml-raw" placeholder="From: newsletter@example.com&#10;Subject: Hello&#10;Content-Type: text/html&#10;&#10;&lt;p&gt;Hello world&lt;/p&gt;"></textarea>
    <button class="primary" onclick="runEmlCheck()">Audit .eml</button>
    <button class="secondary" onclick="runEmlFix()">Auto-Fix .eml</button>
    <div id="eml-out"></div>
  </section>

  <section id="tab-dmarc" class="card hidden">
    <label>DMARC Aggregate XML (paste raw XML)</label>
    <textarea id="dmarc-xml" placeholder="&lt;feedback&gt;...&lt;/feedback&gt;"></textarea>
    <button class="primary" onclick="runDmarc()">Analyze Report</button>
    <div id="dmarc-out"></div>
  </section>

  <section id="tab-plan" class="card hidden">
    <div class="row">
      <div><label>Domain</label><input id="plan-dom" value="acme.com"></div>
      <div><label>Postmaster Spam Rate (%)</label><input id="plan-spam" type="number" step="0.01" value="0.08"></div>
      <div><label>Warmup Days</label><input id="plan-days" type="number" value="14"></div>
    </div>
    <label>Volumes (one per line: stream:daily_count)</label>
    <textarea id="plan-vols">tx:2000
marketing:3500</textarea>
    <button class="primary" onclick="runPlan()">Build Plan</button>
    <div id="plan-out"></div>
  </section>
</div>
<script>
document.querySelectorAll('.tab').forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    ['domain','eml','dmarc','plan'].forEach(t => {
      document.getElementById('tab-' + t).classList.toggle('hidden', t !== btn.dataset.tab);
    });
  };
});
function show(id, data) {
  const el = document.getElementById(id);
  let head = '';
  if (typeof data.score === 'number') {
    const cls = data.score >= 80 ? 'pass' : (data.score >= 60 ? 'warning' : 'critical');
    head = `<p><span class="badge ${cls}">Score ${data.score}/100 (Grade ${data.grade})</span>` +
           (data.estimated_tab ? `<span class="badge info">Tab: ${data.estimated_tab}</span>` : '') + `</p>`;
  }
  el.innerHTML = head + `<pre>${JSON.stringify(data, null, 2).replace(/[<>&]/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;'}[c]))}</pre>`;
}
async function post(url, body) {
  const r = await fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body) });
  return await r.json();
}
async function runDomain() {
  const domain = document.getElementById('dom-name').value.trim();
  const selectors = document.getElementById('dom-sel').value.split(',').map(s => s.trim()).filter(Boolean);
  show('dom-out', await post('/api/audit-domain', { domain, selectors }));
}
async function runEmlCheck() {
  show('eml-out', await post('/api/check-eml', { raw: document.getElementById('eml-raw').value, mode: document.getElementById('eml-mode').value }));
}
async function runEmlFix() {
  show('eml-out', await post('/api/fix-eml', {
    raw: document.getElementById('eml-raw').value,
    mode: document.getElementById('eml-mode').value,
    unsubscribe_url: document.getElementById('eml-unsub').value.trim()
  }));
}
async function runDmarc() {
  show('dmarc-out', await post('/api/dmarc-report', { xml: document.getElementById('dmarc-xml').value }));
}
async function runPlan() {
  const volumes = {};
  document.getElementById('plan-vols').value.split('\\n').forEach(line => {
    const parts = line.split(':');
    if (parts.length === 2 && parts[0].trim()) volumes[parts[0].trim()] = parseInt(parts[1].trim(), 10) || 0;
  });
  show('plan-out', await post('/api/plan', {
    domain: document.getElementById('plan-dom').value.trim(),
    volumes,
    spam_rate_pct: parseFloat(document.getElementById('plan-spam').value) || 0,
    warmup_days: parseInt(document.getElementById('plan-days').value, 10) || 14
  }));
}
</script>
</body>
</html>
"""


def _make_handler(dns_client: DNSClient | None = None) -> type[BaseHTTPRequestHandler]:
    class StudioHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # pragma: no cover - quiet server
            return

        def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(length, 5_000_000)) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8", errors="replace")) if raw else {}

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json({"ok": True, "service": "inbox-doctor", "version": "0.1.0"})
                return
            if path == "/":
                body = _HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json({"ok": False, "error": "not_found"}, status=404)

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            try:
                data = self._read_json()
                if path == "/api/audit-domain":
                    res = audit_domain(
                        str(data.get("domain") or ""),
                        dns_client=dns_client,
                        selectors=data.get("selectors") or None,
                    )
                    self._send_json(res)
                    return
                if path == "/api/check-eml":
                    res = audit_eml(str(data.get("raw") or ""), mode=str(data.get("mode") or "marketing"))
                    self._send_json(res)
                    return
                if path == "/api/fix-eml":
                    fixed, fixes = fix_eml(
                        str(data.get("raw") or ""),
                        unsubscribe_url=str(data.get("unsubscribe_url") or ""),
                        mode=str(data.get("mode") or "marketing"),
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "fixes_applied": fixes,
                            "fixed_eml": fixed.decode("utf-8", errors="replace"),
                        }
                    )
                    return
                if path == "/api/dmarc-report":
                    if data.get("content_b64"):
                        payload: bytes | str = base64.b64decode(str(data["content_b64"]))
                    else:
                        payload = str(data.get("xml") or "").encode("utf-8")
                    res = analyze_dmarc_report(payload, filename=str(data.get("filename") or "report.xml"))
                    self._send_json(res)
                    return
                if path == "/api/plan":
                    res = build_gmail_plan(
                        domain=str(data.get("domain") or ""),
                        volumes=dict(data.get("volumes") or {}),
                        spam_rate_pct=float(data.get("spam_rate_pct") or 0.0),
                        warmup_days=int(data.get("warmup_days") or 14),
                    )
                    self._send_json(res)
                    return
                self._send_json({"ok": False, "error": "not_found"}, status=404)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)

    return StudioHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8794,
    dns_client: DNSClient | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer for inbox-doctor Studio."""
    return ThreadingHTTPServer((host, port), _make_handler(dns_client=dns_client))


def serve(host: str = "127.0.0.1", port: int = 8794) -> None:  # pragma: no cover - blocking loop
    server = create_server(host=host, port=port)
    print(f"inbox-doctor Studio running at http://{host}:{port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
