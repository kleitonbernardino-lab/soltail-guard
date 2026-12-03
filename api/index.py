"""Serverless WSGI API and interactive inspector UI for SolTail Guard (Data by CoinGecko API)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent  # noqa: E402
from soltail_guard.analytics import COINGECKO_ATTRIBUTION  # noqa: E402
from soltail_guard.clients import DataSourceError, KNOWN_SOLANA_MINTS  # noqa: E402

MAX_BODY_BYTES = 32 * 1024

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SolTail Guard — Solana Long-Tail Forensics Agent</title>
<style>
  :root { --bg:#090d16; --card:#111827; --border:#1f2937; --fg:#f3f4f6; --muted:#9ca3af; --accent:#14f195; --warn:#f59e0b; --danger:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }
  header { position:sticky; top:0; z-index:10; background:rgba(9,13,22,0.97); border-bottom:1px solid var(--border); padding:14px 24px; display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; }
  .brand { font-weight:700; font-size:1.1rem; letter-spacing:-0.01em; }
  .badge { display:inline-block; padding:4px 10px; border-radius:999px; font-size:0.78rem; font-weight:600; background:rgba(20,241,149,0.12); color:var(--accent); border:1px solid rgba(20,241,149,0.35); }
  main { max-width:1080px; margin:0 auto; padding:24px; display:grid; gap:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; }
  h1,h2,h3 { margin:0 0 10px 0; }
  p { margin:0 0 12px 0; color:var(--muted); }
  .row { display:flex; flex-wrap:wrap; gap:10px; align-items:center; }
  input, select, button { font:inherit; padding:10px 14px; border-radius:8px; border:1px solid var(--border); background:#0b1220; color:var(--fg); }
  input { flex:1; min-width:260px; }
  button { cursor:pointer; font-weight:600; background:var(--accent); color:#04130b; border:none; }
  button.secondary { background:#1f2937; color:var(--fg); border:1px solid #374151; }
  button:disabled { opacity:0.6; cursor:wait; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-top:14px; }
  .kpi { background:#0b1220; border:1px solid var(--border); border-radius:8px; padding:12px; }
  .kpi .lbl { font-size:0.76rem; color:var(--muted); text-transform:uppercase; }
  .kpi .val { font-size:1.15rem; font-weight:700; margin-top:4px; }
  .flag { padding:10px 12px; border-radius:8px; margin-top:8px; border:1px solid var(--border); background:#0b1220; }
  .flag.HIGH { border-color:rgba(239,68,68,0.5); color:#fecaca; }
  .flag.MEDIUM { border-color:rgba(245,158,11,0.5); color:#fde68a; }
  .flag.INFO { border-color:rgba(20,241,149,0.4); color:#a7f3d0; }
  pre { background:#060911; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:0.82rem; color:#d1d5db; }
  footer { text-align:center; padding:20px; color:var(--muted); font-size:0.85rem; border-top:1px solid var(--border); margin-top:20px; }
  table { width:100%; border-collapse:collapse; margin-top:12px; font-size:0.88rem; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); }
</style>
</head>
<body>
<header>
  <div class="brand">SolTail Guard — Solana Long-Tail Forensics Agent</div>
  <div><span class="badge">Data by CoinGecko API</span> <span class="badge">Solana Mainnet RPC</span></div>
</header>
<main>
  <section class="card">
    <h2>Deterministic Solana Token Due-Diligence</h2>
    <p>Zero hallucinated numbers: combines live CoinGecko market &amp; Solana DEX pool telemetry with Solana Mainnet RPC holder concentration (Top-1 / Top-5 / Top-20 &amp; HHI) and emits a SHA-256 provenance receipt.</p>
    <div class="row">
      <select id="preset" onchange="if(this.value) document.getElementById('mint').value=this.value;">
        <option value="">Quick Solana tokens...</option>
        <option value="JUP">JUP (Jupiter)</option>
        <option value="BONK">BONK</option>
        <option value="WIF">WIF (dogwifhat)</option>
        <option value="RAY">RAY (Raydium)</option>
        <option value="PYTH">PYTH</option>
        <option value="ORCA">ORCA</option>
      </select>
      <input id="mint" value="JUP" placeholder="Solana SPL mint address (Base58) or symbol (e.g. JUP)" />
      <button id="btnInspect" onclick="runInspect()">Run Forensics</button>
      <button class="secondary" id="btnTrending" onclick="runTrending()">Scan Trending Long-Tail</button>
    </div>
    <div id="status" style="margin-top:10px;color:#9ca3af;font-size:0.88rem;">Ready. Attribution: Data by CoinGecko API.</div>
    <div id="output"></div>
  </section>
  <section class="card">
    <h3>Trending Solana Long-Tail Pools (Data by CoinGecko API)</h3>
    <div id="trendingOut"><p>Click "Scan Trending Long-Tail" to query live Solana pools and click any mint to run full due diligence.</p></div>
  </section>
</main>
<footer>
  <strong>Data by CoinGecko API</strong> &bull; Holder Concentration via Solana Mainnet JSON-RPC &bull; Open-Source MIT &bull; <a href="/api/tools" style="color:#14f195;">Agent Tool Schemas (/api/tools)</a>
</footer>
<script>
async function runInspect() {
  const mint = document.getElementById('mint').value.trim();
  const st = document.getElementById('status');
  const out = document.getElementById('output');
  st.textContent = 'Querying live CoinGecko API + Solana Mainnet RPC...';
  try {
    const r = await fetch('/api/inspect', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({mint_or_symbol: mint, include_solana_rpc: true})
    });
    const d = await r.json();
    if (!r.ok) { st.textContent = 'Error: ' + (d.error || r.status); return; }
    st.textContent = 'Verified live (' + d.generated_at_utc + ') | Receipt SHA-256: ' + d.provenance.receipt_sha256.slice(0, 16) + '... | ' + d.attribution;
    const h = d.forensics.holders_onchain;
    const flagsHtml = d.assessment.flags.map(f => '<div class="flag ' + f.severity + '"><strong>[' + f.severity + '] ' + f.code + ':</strong> ' + f.message + '</div>').join('');
    out.innerHTML =
      '<div class="grid">' +
      '<div class="kpi"><div class="lbl">Token</div><div class="val">' + d.token.symbol + ' ($' + Number(d.token.price_usd || 0).toFixed(6) + ')</div></div>' +
      '<div class="kpi"><div class="lbl">Risk Verdict</div><div class="val">' + d.assessment.risk_band + ' (' + d.assessment.risk_score_0_100 + '/100)</div></div>' +
      '<div class="kpi"><div class="lbl">DEX Liquidity / FDV</div><div class="val">' + (d.forensics.liquidity_to_fdv_pct ?? 'N/A') + '%</div></div>' +
      '<div class="kpi"><div class="lbl">24h Vol / Liquidity</div><div class="val">' + (d.forensics.volume_to_liquidity_ratio ?? 'N/A') + 'x</div></div>' +
      '<div class="kpi"><div class="lbl">Solana Top-20 Holders</div><div class="val">' + (h.available ? h.top20_pct + '% (HHI ' + h.hhi_top20 + ')' : 'Unavailable') + '</div></div>' +
      '</div>' +
      '<p style="margin-top:12px;"><strong>Why Did It Move?:</strong> ' + d.assessment.why_did_it_move + '</p>' +
      flagsHtml +
      '<pre>' + d.memo_markdown + '</pre>';
  } catch (e) { st.textContent = 'Request failed: ' + e; }
}
async function runTrending() {
  const el = document.getElementById('trendingOut');
  el.innerHTML = '<p>Scanning live Solana trending pools (Data by CoinGecko API)...</p>';
  try {
    const r = await fetch('/api/trending?limit=8');
    const d = await r.json();
    if (!r.ok) { el.innerHTML = '<p>Error: ' + (d.error || r.status) + '</p>'; return; }
    const rows = d.trending_pools.map(p =>
      '<tr><td>' + p.pool_name + '</td><td>' + p.dex + '</td><td>$' + Number(p.reserve_usd || 0).toLocaleString(undefined,{maximumFractionDigits:0}) + '</td><td>' + (p.volume_to_liquidity_ratio ?? 'N/A') + 'x</td><td><button class="secondary" onclick="document.getElementById(\\'mint\\').value=\\'' + p.base_mint + '\\';runInspect();">Inspect</button></td></tr>'
    ).join('');
    el.innerHTML = '<table><thead><tr><th>Pool</th><th>DEX</th><th>Liquidity USD</th><th>24h Vol/Liq</th><th>Action</th></tr></thead><tbody>' + rows + '</tbody></table>';
  } catch (e) { el.innerHTML = '<p>Request failed: ' + e + '</p>'; }
}
</script>
</body>
</html>
"""


def _json_response(
    start_response: Callable[..., Any],
    status: str,
    payload: dict[str, Any],
) -> list[bytes]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    start_response(
        status,
        [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Content-Length", str(len(body))),
            ("X-Content-Type-Options", "nosniff"),
            ("Cache-Control", "no-store"),
        ],
    )
    return [body]


def create_app(agent: SolTailAgent | None = None):
    """Build WSGI application with injectable SolTailAgent for deterministic testing."""
    svc = agent or SolTailAgent()

    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        method = (environ.get("REQUEST_METHOD") or "GET").upper()
        path = environ.get("PATH_INFO") or "/"

        if method == "GET" and path == "/":
            body = HTML_PAGE.encode("utf-8")
            start_response(
                "200 OK",
                [
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Content-Length", str(len(body))),
                    ("X-Content-Type-Options", "nosniff"),
                ],
            )
            return [body]

        if method == "GET" and path == "/api/health":
            return _json_response(
                start_response,
                "200 OK",
                {
                    "status": "ok",
                    "service": "soltail-guard",
                    "version": "0.1.0",
                    "attribution": COINGECKO_ATTRIBUTION,
                    "known_symbols": sorted(KNOWN_SOLANA_MINTS),
                },
            )

        if method == "GET" and path == "/api/tools":
            return _json_response(
                start_response,
                "200 OK",
                {
                    "attribution": COINGECKO_ATTRIBUTION,
                    "tools": TOOL_SCHEMAS,
                },
            )

        if method == "GET" and path == "/api/trending":
            qs = parse_qs(environ.get("QUERY_STRING") or "")
            raw_limit = (qs.get("limit") or ["8"])[0]
            try:
                limit = int(raw_limit)
                if limit < 1 or limit > 20:
                    raise ValueError("limit out of range")
            except ValueError:
                return _json_response(
                    start_response,
                    "400 Bad Request",
                    {"error": "Query parameter 'limit' must be an integer between 1 and 20."},
                )
            try:
                res = svc.scan_solana_trending_long_tail(limit=limit)
                return _json_response(start_response, "200 OK", res)
            except DataSourceError as exc:
                return _json_response(start_response, "502 Bad Gateway", {"error": str(exc)})

        if method == "POST" and path == "/api/inspect":
            try:
                content_len = int(environ.get("CONTENT_LENGTH") or "0")
            except ValueError:
                return _json_response(start_response, "400 Bad Request", {"error": "Invalid Content-Length."})
            if content_len < 0 or content_len > MAX_BODY_BYTES:
                return _json_response(start_response, "413 Payload Too Large", {"error": "Request body exceeds 32 KB limit."})
            raw = environ["wsgi.input"].read(content_len) if content_len > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return _json_response(start_response, "400 Bad Request", {"error": "Malformed UTF-8 JSON payload."})
            if not isinstance(data, dict):
                return _json_response(start_response, "400 Bad Request", {"error": "JSON body must be an object."})
            mint = data.get("mint_or_symbol")
            include_rpc = data.get("include_solana_rpc", True)
            if not isinstance(include_rpc, bool):
                return _json_response(start_response, "400 Bad Request", {"error": "'include_solana_rpc' must be a boolean."})
            try:
                report = svc.inspect_solana_token(mint, include_solana_rpc=include_rpc)
                return _json_response(start_response, "200 OK", report)
            except ValueError as exc:
                return _json_response(start_response, "400 Bad Request", {"error": str(exc)})
            except DataSourceError as exc:
                return _json_response(start_response, "502 Bad Gateway", {"error": str(exc)})

        return _json_response(start_response, "404 Not Found", {"error": f"Route {method} {path} not found."})

    return app


app = create_app()
