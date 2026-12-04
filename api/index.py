"""Serverless WSGI API, MCP JSON-RPC 2.0 server, and institutional UI for SolTail Guard v1.0.0."""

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

MAX_BODY_BYTES = 64 * 1024

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SolTail Guard v1.0 — Solana Long-Tail Forensics, Treasury & MCP AI Agent</title>
<style>
  :root {
    --bg:#060911; --panel:#0d1322; --panel2:#111a2e; --border:#1e293b;
    --fg:#f8fafc; --muted:#94a3b8; --accent:#14f195; --sol:#9945ff;
    --cyan:#38bdf8; --warn:#f59e0b; --danger:#ef4444;
  }
  * { box-sizing:border-box; }
  body { margin:0; font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }
  header {
    position:sticky; top:0; z-index:20; background:rgba(6,9,17,0.97);
    border-bottom:1px solid var(--border); padding:12px 24px;
    display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px;
  }
  .brand-wrap { display:flex; align-items:center; gap:12px; }
  .logo-dot { width:12px; height:12px; border-radius:50%; background:linear-gradient(135deg,var(--sol),var(--accent)); box-shadow:0 0 12px var(--accent); }
  .brand { font-weight:800; font-size:1.08rem; letter-spacing:-0.02em; }
  .ver { font-size:0.72rem; padding:2px 7px; border-radius:6px; background:#1e293b; color:var(--cyan); font-weight:700; }
  .badges { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .badge { display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; font-size:0.76rem; font-weight:700; background:rgba(20,241,149,0.1); color:var(--accent); border:1px solid rgba(20,241,149,0.35); }
  .badge.sol { background:rgba(153,69,255,0.14); color:#d8b4fe; border-color:rgba(153,69,255,0.4); }
  .badge.mcp { background:rgba(56,189,248,0.12); color:var(--cyan); border-color:rgba(56,189,248,0.35); text-decoration:none; }
  .ticker {
    background:#0a0f1d; border-bottom:1px solid var(--border); padding:8px 24px;
    display:flex; flex-wrap:wrap; justify-content:space-between; gap:12px; font-size:0.82rem; color:var(--muted);
  }
  .ticker strong { color:var(--fg); }
  main { max-width:1240px; margin:0 auto; padding:20px 24px 40px; display:grid; gap:18px; }
  .tabs { display:flex; flex-wrap:wrap; gap:8px; border-bottom:1px solid var(--border); padding-bottom:12px; }
  .tab-btn {
    padding:9px 16px; border-radius:8px; border:1px solid var(--border); background:var(--panel);
    color:var(--muted); font:inherit; font-size:0.88rem; font-weight:700; cursor:pointer;
  }
  .tab-btn.active { background:linear-gradient(135deg,rgba(153,69,255,0.22),rgba(20,241,149,0.18)); color:var(--fg); border-color:var(--accent); }
  .tab-panel { display:none; gap:18px; }
  .tab-panel.active { display:grid; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:18px; }
  h2,h3 { margin:0 0 8px 0; font-size:1.05rem; letter-spacing:-0.01em; }
  .sub { margin:0 0 14px 0; color:var(--muted); font-size:0.88rem; }
  .row { display:flex; flex-wrap:wrap; gap:10px; align-items:center; }
  input, select { font:inherit; font-size:0.9rem; padding:10px 13px; border-radius:8px; border:1px solid #334155; background:#070b14; color:var(--fg); }
  input { flex:1; min-width:240px; }
  button.primary { font:inherit; font-size:0.9rem; font-weight:700; padding:10px 16px; border-radius:8px; border:none; cursor:pointer; background:var(--accent); color:#04150d; }
  button.secondary { font:inherit; font-size:0.84rem; font-weight:600; padding:8px 13px; border-radius:8px; border:1px solid #334155; background:var(--panel2); color:var(--fg); cursor:pointer; }
  button:disabled { opacity:0.55; cursor:wait; }
  .chips { display:flex; flex-wrap:wrap; gap:6px; margin-top:10px; }
  .chip { font-size:0.78rem; padding:5px 10px; border-radius:999px; background:#0b1222; border:1px solid #334155; color:var(--cyan); cursor:pointer; }
  .chip:hover { border-color:var(--accent); color:var(--accent); }
  .grid-top { display:grid; grid-template-columns:260px 1fr; gap:16px; }
  @media (max-width:860px) { .grid-top { grid-template-columns:1fr; } }
  .grid-kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:10px; }
  .kpi { background:#080d18; border:1px solid var(--border); border-radius:10px; padding:12px; }
  .kpi .lbl { font-size:0.72rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.04em; }
  .kpi .val { font-size:1.12rem; font-weight:800; margin-top:4px; }
  .kpi .meta { font-size:0.76rem; color:var(--muted); margin-top:2px; }
  .grid-2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:16px; }
  .pill-ok { color:var(--accent); font-weight:700; }
  .pill-warn { color:var(--warn); font-weight:700; }
  .pill-bad { color:var(--danger); font-weight:700; }
  .flag { padding:10px 12px; border-radius:8px; margin-top:8px; border:1px solid var(--border); background:#080d18; font-size:0.86rem; }
  .flag.HIGH { border-color:rgba(239,68,68,0.55); color:#fecaca; }
  .flag.MEDIUM { border-color:rgba(245,158,11,0.55); color:#fde68a; }
  .flag.INFO { border-color:rgba(20,241,149,0.45); color:#a7f3d0; }
  .trace-step { display:flex; justify-content:space-between; gap:10px; padding:7px 10px; border-bottom:1px solid #162033; font-size:0.82rem; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }
  .trace-step:last-child { border-bottom:none; }
  table { width:100%; border-collapse:collapse; font-size:0.84rem; }
  th, td { text-align:left; padding:9px 8px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-size:0.74rem; text-transform:uppercase; }
  pre { background:#050810; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:0.8rem; color:#cbd5e1; max-height:280px; }
  .bar-bg { height:10px; border-radius:999px; background:#1e293b; overflow:hidden; margin-top:6px; }
  .bar-fill { height:100%; background:linear-gradient(90deg,var(--accent),var(--cyan)); }
  footer { text-align:center; padding:18px 24px; color:var(--muted); font-size:0.82rem; border-top:1px solid var(--border); }
  footer a { color:var(--accent); text-decoration:none; }
</style>
</head>
<body>
<header>
  <div class="brand-wrap">
    <div class="logo-dot"></div>
    <div class="brand">SolTail Guard</div>
    <span class="ver">v1.0.0</span>
  </div>
  <div class="badges">
    <span class="badge">Data by CoinGecko API</span>
    <span class="badge sol">Solana Mainnet RPC</span>
    <a class="badge mcp" href="/api/tools" target="_blank">MCP JSON-RPC 2.0 (/api/mcp)</a>
  </div>
</header>
<div class="ticker">
  <div id="macroTicker">Connecting live to CoinGecko API + Solana Mainnet RPC...</div>
  <div><strong>Provenance:</strong> Every metric carries SHA-256 receipt &bull; Zero hallucinated numbers &bull; <strong>Data by CoinGecko API</strong></div>
</div>

<main>
  <nav class="tabs">
    <button class="tab-btn active" onclick="switchTab('forensics', this)">1. Token Forensics &amp; OHLCV</button>
    <button class="tab-btn" onclick="switchTab('compare', this)">2. Head-to-Head Compare</button>
    <button class="tab-btn" onclick="switchTab('treasury', this)">3. Solana Wallet / DAO Treasury</button>
    <button class="tab-btn" onclick="switchTab('agent', this)">4. Autonomous Agent &amp; MCP</button>
  </nav>

  <!-- TAB 1: TOKEN FORENSICS -->
  <section id="tab-forensics" class="tab-panel active">
    <div class="card">
      <div class="row">
        <select id="preset" onchange="if(this.value){document.getElementById('mint').value=this.value;runInspect();}">
          <option value="JUP">JUP (Jupiter)</option>
          <option value="BONK">BONK</option>
          <option value="WIF">WIF (dogwifhat)</option>
          <option value="RAY">RAY (Raydium)</option>
          <option value="PYTH">PYTH</option>
          <option value="ORCA">ORCA</option>
        </select>
        <input id="mint" value="JUP" placeholder="Paste any Solana SPL Mint (Base58) or symbol (JUP, BONK, WIF...)" />
        <button class="primary" id="btnInspect" onclick="runInspect()">Run Live Forensics</button>
        <button class="secondary" onclick="copyMemo()">Copy Markdown Memo</button>
      </div>
      <div id="inspectStatus" class="sub" style="margin-top:10px;margin-bottom:0;">Loading live Jupiter (JUP) telemetry via CoinGecko API + Solana Mainnet RPC...</div>
    </div>

    <div id="forensicsContent"></div>

    <div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:8px;">
        <div>
          <h3>Live Trending Solana Long-Tail Pools (Data by CoinGecko API)</h3>
          <p class="sub" style="margin:0;">Real-time long-tail DEX pools ranked with 24h Volume/Liquidity turnover anomaly signals. Click Inspect to audit any token.</p>
        </div>
        <button class="secondary" onclick="runTrending()">Refresh Pools</button>
      </div>
      <div id="trendingTable"><p class="sub">Scanning live Solana trending pools...</p></div>
    </div>
  </section>

  <!-- TAB 2: COMPARE -->
  <section id="tab-compare" class="tab-panel">
    <div class="card">
      <h2>Head-to-Head Solana Token Risk Comparison</h2>
      <p class="sub">Deterministic side-by-side audit on Mint/Freeze security, DEX liquidity depth, FDV ratio, 24h OHLCV volatility, and SOL beta.</p>
      <div class="row">
        <input id="cmpA" value="JUP" placeholder="Token A (symbol or SPL mint)" />
        <input id="cmpB" value="BONK" placeholder="Token B (symbol or SPL mint)" />
        <button class="primary" onclick="runCompare()">Compare Tokens</button>
      </div>
    </div>
    <div id="compareOut"></div>
  </section>

  <!-- TAB 3: TREASURY -->
  <section id="tab-treasury" class="tab-panel">
    <div class="card">
      <h2>Solana Wallet / Squads DAO Treasury Risk Agent</h2>
      <p class="sub">Reads live SOL + SPL balances directly from Solana Mainnet RPC, prices holdings via CoinGecko Onchain API, and flags single-asset or thin long-tail exit risk.</p>
      <div class="row">
        <input id="walletAddr" value="vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg" placeholder="Paste any Solana wallet or Squads multisig public key (Base58)" />
        <button class="primary" onclick="runTreasury()">Audit Treasury</button>
      </div>
      <div class="chips">
        <span class="chip" onclick="document.getElementById('walletAddr').value='vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg';runTreasury();">Example: Public Solana Wallet</span>
        <span class="chip" onclick="document.getElementById('walletAddr').value='JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN';runTreasury();">Example: Mint Account Check</span>
      </div>
    </div>
    <div id="treasuryOut"></div>
  </section>

  <!-- TAB 4: AUTONOMOUS AGENT & MCP -->
  <section id="tab-agent" class="tab-panel">
    <div class="card">
      <h2>Autonomous Natural-Language Agent Console</h2>
      <p class="sub">Ask any question about Solana tokens, comparisons, trending pools, or wallets. The deterministic planner dispatches grounded tools and returns a full execution trace + SHA-256 receipt.</p>
      <div class="row">
        <input id="agentPrompt" value="Compare JUP vs BONK on liquidity depth and risk score" placeholder="Ask the Solana agent..." />
        <button class="primary" onclick="runAgent()">Execute Agent Plan</button>
      </div>
      <div class="chips">
        <span class="chip" onclick="setAgentPrompt('Why did WIF move today?')">Why did WIF move today?</span>
        <span class="chip" onclick="setAgentPrompt('Compare JUP vs BONK on liquidity and volatility')">Compare JUP vs BONK</span>
        <span class="chip" onclick="setAgentPrompt('Scan trending Solana long-tail pools for wash-trade anomalies')">Scan trending Solana long-tail</span>
        <span class="chip" onclick="setAgentPrompt('Audit Solana treasury wallet vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg')">Audit Solana treasury wallet</span>
      </div>
      <div id="agentOut" style="margin-top:14px;"></div>
    </div>
    <div class="card">
      <div class="row" style="justify-content:space-between;">
        <div>
          <h3>Native Model Context Protocol (MCP JSON-RPC 2.0)</h3>
          <p class="sub" style="margin:0;">Connect Claude Desktop, Cursor, Antigravity, or LangGraph directly to <code>POST /api/mcp</code> (`initialize`, `tools/list`, `tools/call`).</p>
        </div>
        <button class="secondary" onclick="testMcp()">Test MCP tools/list Live</button>
      </div>
      <pre id="mcpOut">Click "Test MCP tools/list Live" to send a live JSON-RPC 2.0 request to POST /api/mcp.</pre>
    </div>
  </section>
</main>

<footer>
  <strong>Data by CoinGecko API</strong> &bull; Onchain Mint/Freeze &amp; Treasury via Solana Mainnet RPC &bull; Open-Source MIT &bull;
  <a href="https://github.com/kleitonbernardino-lab/soltail-guard" target="_blank">GitHub Repository</a> &bull;
  <a href="/api/tools" target="_blank">Agent Schemas (/api/tools)</a>
</footer>

<script>
let lastMemo = '';

function switchTab(id, btn) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  btn.classList.add('active');
}

function fmtUsd(v) {
  if (v === null || v === undefined || isNaN(v)) return 'N/A';
  if (Math.abs(v) >= 1e9) return '$' + (v / 1e9).toFixed(2) + 'B';
  if (Math.abs(v) >= 1e6) return '$' + (v / 1e6).toFixed(2) + 'M';
  if (Math.abs(v) >= 1e3) return '$' + Number(v).toLocaleString(undefined, {maximumFractionDigits:0});
  return '$' + Number(v).toFixed(4);
}

function renderGaugeSvg(score, band) {
  const color = score >= 60 ? '#ef4444' : score >= 30 ? '#f59e0b' : '#14f195';
  const r = 68, cx = 95, cy = 88;
  const circ = Math.PI * r;
  const dash = circ * (score / 100);
  return `
  <svg viewBox="0 0 190 120" width="100%" style="max-width:220px;display:block;margin:0 auto;">
    <path d="M 27 88 A 68 68 0 0 1 163 88" fill="none" stroke="#1e293b" stroke-width="14" stroke-linecap="round"/>
    <path d="M 27 88 A 68 68 0 0 1 163 88" fill="none" stroke="${color}" stroke-width="14" stroke-linecap="round"
          stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}"/>
    <text x="95" y="76" text-anchor="middle" fill="#f8fafc" font-size="28" font-weight="800">${score}</text>
    <text x="95" y="96" text-anchor="middle" fill="${color}" font-size="11" font-weight="700">${band}</text>
    <text x="95" y="113" text-anchor="middle" fill="#64748b" font-size="9">DETERMINISTIC RISK SCORE (0-100)</text>
  </svg>`;
}

function renderOhlcvSvg(candles, vwap) {
  if (!candles || candles.length < 2) {
    return '<p class="sub">24h OHLCV candle stream unavailable for this pool.</p>';
  }
  const W = 540, H = 175, padL = 56, padR = 12, padT = 14, padB = 26;
  const highs = candles.map(c => c.high), lows = candles.map(c => c.low);
  const maxP = Math.max(...highs), minP = Math.min(...lows);
  const span = Math.max(maxP - minP, maxP * 0.0001, 1e-12);
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const y = p => padT + (1 - (p - minP) / span) * plotH;
  const step = plotW / candles.length;
  const bodyW = Math.max(4, step * 0.56);

  let bars = '';
  candles.forEach((c, i) => {
    const x = padL + i * step + step / 2;
    const up = c.close >= c.open;
    const col = up ? '#14f195' : '#ef4444';
    const yH = y(c.high), yL = y(c.low), yO = y(c.open), yC = y(c.close);
    const top = Math.min(yO, yC), h = Math.max(1.5, Math.abs(yC - yO));
    bars += `<line x1="${x.toFixed(1)}" y1="${yH.toFixed(1)}" x2="${x.toFixed(1)}" y2="${yL.toFixed(1)}" stroke="${col}" stroke-width="1.3"/>`;
    bars += `<rect x="${(x - bodyW/2).toFixed(1)}" y="${top.toFixed(1)}" width="${bodyW.toFixed(1)}" height="${h.toFixed(1)}" fill="${col}" rx="1"/>`;
  });

  const vwapLine = vwap && vwap >= minP && vwap <= maxP
    ? `<line x1="${padL}" y1="${y(vwap).toFixed(1)}" x2="${W-padR}" y2="${y(vwap).toFixed(1)}" stroke="#38bdf8" stroke-dasharray="4 3" stroke-width="1.2"/>
       <text x="${W-padR-2}" y="${(y(vwap)-4).toFixed(1)}" text-anchor="end" fill="#38bdf8" font-size="9">VWAP $${vwap.toFixed(5)}</text>`
    : '';

  return `
  <svg viewBox="0 0 ${W} ${H}" width="100%" style="display:block;background:#070b14;border:1px solid #1e293b;border-radius:8px;">
    <line x1="${padL}" y1="${padT}" x2="${W-padR}" y2="${padT}" stroke="#162033" stroke-width="1"/>
    <line x1="${padL}" y1="${padT+plotH/2}" x2="${W-padR}" y2="${padT+plotH/2}" stroke="#162033" stroke-width="1"/>
    <line x1="${padL}" y1="${padT+plotH}" x2="${W-padR}" y2="${padT+plotH}" stroke="#162033" stroke-width="1"/>
    <text x="${padL-6}" y="${padT+4}" text-anchor="end" fill="#94a3b8" font-size="9">$${maxP.toFixed(5)}</text>
    <text x="${padL-6}" y="${padT+plotH/2+3}" text-anchor="end" fill="#94a3b8" font-size="9">$${((maxP+minP)/2).toFixed(5)}</text>
    <text x="${padL-6}" y="${padT+plotH}" text-anchor="end" fill="#94a3b8" font-size="9">$${minP.toFixed(5)}</text>
    ${vwapLine}
    ${bars}
    <text x="${padL}" y="${H-8}" fill="#64748b" font-size="9">-24h</text>
    <text x="${W-padR}" y="${H-8}" text-anchor="end" fill="#64748b" font-size="9">Now (Hourly Candles · Data by CoinGecko API)</text>
  </svg>`;
}

async function runInspect(overrideMint) {
  const mintInput = document.getElementById('mint');
  if (overrideMint) mintInput.value = overrideMint;
  const mint = mintInput.value.trim();
  const st = document.getElementById('inspectStatus');
  st.textContent = 'Running 5-step agent forensics on ' + mint + ' (CoinGecko API + OHLCV + Solana Mainnet RPC)...';
  try {
    const r = await fetch('/api/inspect', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({mint_or_symbol: mint, include_solana_rpc: true})
    });
    const d = await r.json();
    if (!r.ok) { st.textContent = 'Error: ' + (d.error || r.status); return; }
    lastMemo = d.memo_markdown || '';
    const sol = d.solana_benchmark || {};
    document.getElementById('macroTicker').innerHTML =
      `<strong>SOL Macro:</strong> $${Number(sol.sol_price_usd||0).toFixed(2)} (${Number(sol.sol_24h_change_pct||0).toFixed(2)}% 24h) &bull; ` +
      `<strong>Active Target:</strong> ${d.token.symbol} ($${Number(d.token.price_usd||0).toFixed(6)}) &bull; ` +
      `<strong>Receipt:</strong> <code>${d.provenance.receipt_sha256.slice(0,14)}...</code>`;
    st.textContent = 'Verified live at ' + d.generated_at_utc + ' | ' + d.attribution + ' | Receipt SHA-256: ' + d.provenance.receipt_sha256;

    const fx = d.forensics, asm = d.assessment, ms = fx.mint_security || {}, hd = fx.holders_onchain || {}, oh = fx.ohlcv_24h || {};
    const mintBadge = ms.available ? (ms.mint_authority_revoked ? '<span class="pill-ok">REVOKED (Safe)</span>' : '<span class="pill-bad">ACTIVE (Inflation Risk)</span>') : 'RPC Unavailable';
    const freezeBadge = ms.available ? (ms.freeze_authority_revoked ? '<span class="pill-ok">REVOKED (Safe)</span>' : '<span class="pill-bad">ACTIVE (Freeze Risk)</span>') : 'RPC Unavailable';
    const buyPct = fx.buy_ratio_24h_pct ?? 50;

    const flagsHtml = asm.flags.map(f => `<div class="flag ${f.severity}"><strong>[${f.severity}] ${f.code}:</strong> ${f.message}</div>`).join('');
    const traceHtml = (d.execution_trace || []).map(t =>
      `<div class="trace-step"><span><strong>#${t.step} ${t.tool}</strong> — ${t.summary}</span><span class="${t.status==='ok'?'pill-ok':'pill-warn'}">${t.status.toUpperCase()} (${t.elapsed_ms}ms)</span></div>`
    ).join('');

    document.getElementById('forensicsContent').innerHTML = `
      <div class="grid-top">
        <div class="card" style="display:flex;flex-direction:column;justify-content:center;">
          ${renderGaugeSvg(asm.risk_score_0_100, asm.risk_band)}
          <div style="text-align:center;font-size:0.8rem;color:#94a3b8;margin-top:6px;">
            <strong>${d.token.name} (${d.token.symbol})</strong><br/>
            <code>${d.token.mint.slice(0,8)}...${d.token.mint.slice(-6)}</code>
          </div>
        </div>
        <div class="card">
          <h3>Live KPI Matrix &amp; Why Did It Move?</h3>
          <p class="sub" style="color:#e2e8f0;margin-bottom:12px;"><strong>Attribution:</strong> ${asm.why_did_it_move}</p>
          <div class="grid-kpis">
            <div class="kpi"><div class="lbl">Spot Price</div><div class="val">$${Number(d.token.price_usd||0).toFixed(6)}</div><div class="meta">24h: ${d.token.price_change_24h_pct ?? 'N/A'}%</div></div>
            <div class="kpi"><div class="lbl">FDV / DEX Reserve</div><div class="val">${fmtUsd(d.token.fdv_usd)}</div><div class="meta">Reserve: ${fmtUsd(d.token.total_reserve_usd)} (${fx.liquidity_to_fdv_pct ?? 'N/A'}%)</div></div>
            <div class="kpi"><div class="lbl">24h Vol / Liquidity</div><div class="val">${fx.volume_to_liquidity_ratio ?? 'N/A'}x</div><div class="meta">Vol: ${fmtUsd(d.token.volume_24h_usd)}</div></div>
            <div class="kpi"><div class="lbl">24h OHLCV Volatility</div><div class="val">${oh.available ? oh.realized_vol_24h_pct + '%' : 'N/A'}</div><div class="meta">Max DD: ${oh.available ? oh.max_drawdown_24h_pct + '%' : 'N/A'}</div></div>
            <div class="kpi"><div class="lbl">SPL Mint Authority</div><div class="val" style="font-size:0.9rem;">${mintBadge}</div><div class="meta">Solana Mainnet RPC</div></div>
            <div class="kpi"><div class="lbl">SPL Freeze Authority</div><div class="val" style="font-size:0.9rem;">${freezeBadge}</div><div class="meta">HHI Top-20: ${hd.available ? hd.hhi_top20 : 'Throttled'}</div></div>
          </div>
        </div>
      </div>
      <div class="grid-2" style="margin-top:16px;">
        <div class="card">
          <h3>24h Pool OHLCV Candlesticks &amp; VWAP (${fx.primary_pool_dex || 'Solana DEX'})</h3>
          ${renderOhlcvSvg(d.ohlcv_candles, oh.vwap_24h)}
          <div style="margin-top:12px;">
            <div class="row" style="justify-content:space-between;font-size:0.8rem;color:#94a3b8;">
              <span>24h Buy Pressure: <strong style="color:#14f195;">${buyPct}% (${fx.buys_24h} buys)</strong></span>
              <span>Sells: <strong style="color:#ef4444;">${fx.sells_24h}</strong></span>
            </div>
            <div class="bar-bg"><div class="bar-fill" style="width:${Math.min(100,Math.max(0,buyPct))}%"></div></div>
          </div>
        </div>
        <div class="card">
          <h3>Forensic Flags &amp; Autonomous Tool Trace</h3>
          ${flagsHtml}
          <div style="margin-top:12px;border:1px solid #1e293b;border-radius:8px;background:#070b14;">${traceHtml}</div>
        </div>
      </div>`;
  } catch (e) { st.textContent = 'Request failed: ' + e; }
}

async function runTrending() {
  const el = document.getElementById('trendingTable');
  try {
    const r = await fetch('/api/trending?limit=8');
    const d = await r.json();
    if (!r.ok) { el.innerHTML = '<p class="sub">Error: ' + (d.error || r.status) + '</p>'; return; }
    const rows = d.trending_pools.map(p => {
      const cls = p.signal === 'HIGH_TURNOVER_ALERT' ? 'pill-bad' : p.signal === 'THIN_LIQUIDITY' ? 'pill-warn' : 'pill-ok';
      return `<tr>
        <td><strong>${p.pool_name}</strong></td>
        <td>${p.dex}</td>
        <td>${fmtUsd(p.reserve_usd)}</td>
        <td>${fmtUsd(p.volume_24h_usd)}</td>
        <td>${p.volume_to_liquidity_ratio ?? 'N/A'}x</td>
        <td class="${cls}">${p.signal}</td>
        <td><button class="secondary" onclick="runInspect('${p.base_mint}');window.scrollTo({top:0,behavior:'smooth'});">Inspect</button></td>
      </tr>`;
    }).join('');
    el.innerHTML = `<table><thead><tr><th>Pool</th><th>DEX</th><th>Liquidity</th><th>24h Vol</th><th>Vol/Liq</th><th>Signal</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (e) { el.innerHTML = '<p class="sub">Failed: ' + e + '</p>'; }
}

async function runCompare() {
  const a = document.getElementById('cmpA').value.trim(), b = document.getElementById('cmpB').value.trim();
  const out = document.getElementById('compareOut');
  out.innerHTML = '<div class="card"><p class="sub">Running head-to-head live audit...</p></div>';
  const r = await fetch('/api/compare', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({mint_a: a, mint_b: b})
  });
  const d = await r.json();
  if (!r.ok) { out.innerHTML = '<div class="card"><p class="sub">Error: ' + d.error + '</p></div>'; return; }
  const A = d.token_a, B = d.token_b;
  out.innerHTML = `<div class="card">
    <h3>Lower-Risk Winner: <span class="pill-ok">${d.lower_risk_token}</span> (${d.attribution})</h3>
    <table>
      <thead><tr><th>Metric</th><th>${A.token.symbol}</th><th>${B.token.symbol}</th></tr></thead>
      <tbody>
        <tr><td>Risk Score (0-100)</td><td><strong>${A.assessment.risk_score_0_100}</strong> (${A.assessment.risk_band})</td><td><strong>${B.assessment.risk_score_0_100}</strong> (${B.assessment.risk_band})</td></tr>
        <tr><td>Spot Price</td><td>$${Number(A.token.price_usd||0).toFixed(6)}</td><td>$${Number(B.token.price_usd||0).toFixed(6)}</td></tr>
        <tr><td>DEX Reserve USD</td><td>${fmtUsd(A.token.total_reserve_usd)}</td><td>${fmtUsd(B.token.total_reserve_usd)}</td></tr>
        <tr><td>Liquidity / FDV</td><td>${A.forensics.liquidity_to_fdv_pct ?? 'N/A'}%</td><td>${B.forensics.liquidity_to_fdv_pct ?? 'N/A'}%</td></tr>
        <tr><td>24h Vol / Liq</td><td>${A.forensics.volume_to_liquidity_ratio ?? 'N/A'}x</td><td>${B.forensics.volume_to_liquidity_ratio ?? 'N/A'}x</td></tr>
        <tr><td>24h OHLCV Volatility</td><td>${A.forensics.ohlcv_24h.realized_vol_24h_pct ?? 'N/A'}%</td><td>${B.forensics.ohlcv_24h.realized_vol_24h_pct ?? 'N/A'}%</td></tr>
        <tr><td>Mint / Freeze Revoked</td><td>${A.forensics.mint_security.mint_authority_revoked} / ${A.forensics.mint_security.freeze_authority_revoked}</td><td>${B.forensics.mint_security.mint_authority_revoked} / ${B.forensics.mint_security.freeze_authority_revoked}</td></tr>
      </tbody>
    </table>
  </div>`;
}

async function runTreasury() {
  const w = document.getElementById('walletAddr').value.trim();
  const out = document.getElementById('treasuryOut');
  out.innerHTML = '<div class="card"><p class="sub">Querying Solana Mainnet RPC + CoinGecko multi-token pricing...</p></div>';
  const r = await fetch('/api/treasury', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({wallet_address: w})
  });
  const d = await r.json();
  if (!r.ok) { out.innerHTML = '<div class="card"><p class="sub">Error: ' + d.error + '</p></div>'; return; }
  const rows = (d.positions || []).map(p =>
    `<tr><td><strong>${p.symbol}</strong></td><td>${p.balance}</td><td>${fmtUsd(p.value_usd)}</td><td>${p.weight_pct}%</td><td>${p.risk_tier}</td></tr>`
  ).join('') || '<tr><td colspan="5">No non-zero SOL/SPL balances found.</td></tr>';
  const recs = (d.recommendations || []).map(x => `<div class="flag INFO">${x}</div>`).join('');
  out.innerHTML = `<div class="card">
    <h3>Treasury Valuation: ${fmtUsd(d.total_value_usd)} &bull; Top-1 Weight: ${d.top1_weight_pct}% &bull; Thin Long-Tail: ${d.thin_long_tail_exposure_pct}%</h3>
    <p class="sub">Wallet: <code>${d.wallet}</code> | Receipt: <code>${d.provenance.receipt_sha256.slice(0,16)}...</code> | ${d.attribution}</p>
    ${recs}
    <table style="margin-top:12px;"><thead><tr><th>Asset</th><th>Balance</th><th>Value USD</th><th>Weight</th><th>Liquidity Tier</th></tr></thead><tbody>${rows}</tbody></table>
  </div>`;
}

function setAgentPrompt(p) { document.getElementById('agentPrompt').value = p; runAgent(); }

async function runAgent() {
  const p = document.getElementById('agentPrompt').value.trim();
  const out = document.getElementById('agentOut');
  out.innerHTML = '<p class="sub">Planning and executing grounded Solana + CoinGecko tools...</p>';
  const r = await fetch('/api/agent', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({prompt: p})
  });
  const d = await r.json();
  if (!r.ok) { out.innerHTML = '<div class="flag HIGH">Error: ' + d.error + '</div>'; return; }
  const trace = (d.execution_trace || []).map(t =>
    `<div class="trace-step"><span><strong>#${t.step} ${t.tool}</strong> — ${t.summary}</span><span class="pill-ok">${(t.status||'ok').toUpperCase()}</span></div>`
  ).join('');
  out.innerHTML = `<div class="flag INFO"><strong>Agent Verdict (${d.intent} · ${d.attribution}):</strong> ${d.answer}</div>
    <div style="margin-top:10px;border:1px solid #1e293b;border-radius:8px;background:#070b14;">${trace}</div>`;
}

async function testMcp() {
  const el = document.getElementById('mcpOut');
  el.textContent = 'Sending JSON-RPC 2.0 tools/list to POST /api/mcp...';
  const r = await fetch('/api/mcp', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({jsonrpc:'2.0', id:1, method:'tools/list', params:{}})
  });
  const d = await r.json();
  el.textContent = JSON.stringify(d, null, 2);
}

function copyMemo() {
  if (!lastMemo) return;
  navigator.clipboard.writeText(lastMemo);
  document.getElementById('inspectStatus').textContent = 'Copied grounded Markdown due-diligence memo to clipboard!';
}

window.addEventListener('DOMContentLoaded', () => {
  runInspect('JUP');
  runTrending();
});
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


def _read_json_body(environ: dict[str, Any]) -> tuple[dict[str, Any] | None, tuple[str, str] | None]:
    try:
        content_len = int(environ.get("CONTENT_LENGTH") or "0")
    except ValueError:
        return None, ("400 Bad Request", "Invalid Content-Length.")
    if content_len < 0 or content_len > MAX_BODY_BYTES:
        return None, ("413 Payload Too Large", "Request body exceeds 64 KB limit.")
    raw = environ["wsgi.input"].read(content_len) if content_len > 0 else b"{}"
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, ("400 Bad Request", "Malformed UTF-8 JSON payload.")
    if not isinstance(data, dict):
        return None, ("400 Bad Request", "JSON body must be an object.")
    return data, None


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
                    "version": "1.0.0",
                    "attribution": COINGECKO_ATTRIBUTION,
                    "mcp_endpoint": "/api/mcp",
                    "known_symbols": sorted(KNOWN_SOLANA_MINTS),
                },
            )

        if method == "GET" and path == "/api/tools":
            return _json_response(
                start_response,
                "200 OK",
                {"attribution": COINGECKO_ATTRIBUTION, "mcp_endpoint": "/api/mcp", "tools": TOOL_SCHEMAS},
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
                return _json_response(start_response, "200 OK", svc.scan_solana_trending_long_tail(limit=limit))
            except DataSourceError as exc:
                return _json_response(start_response, "502 Bad Gateway", {"error": str(exc)})

        if method == "POST" and path in ("/api/inspect", "/api/compare", "/api/treasury", "/api/agent", "/api/mcp"):
            data, err = _read_json_body(environ)
            if err is not None or data is None:
                return _json_response(start_response, err[0], {"error": err[1]})

            if path == "/api/mcp":
                return _json_response(start_response, "200 OK", svc.handle_mcp_request(data))

            try:
                if path == "/api/inspect":
                    include_rpc = data.get("include_solana_rpc", True)
                    if not isinstance(include_rpc, bool):
                        raise ValueError("'include_solana_rpc' must be a boolean.")
                    return _json_response(
                        start_response,
                        "200 OK",
                        svc.inspect_solana_token(data.get("mint_or_symbol"), include_solana_rpc=include_rpc),
                    )
                if path == "/api/compare":
                    return _json_response(
                        start_response,
                        "200 OK",
                        svc.compare_solana_tokens(data.get("mint_a"), data.get("mint_b")),
                    )
                if path == "/api/treasury":
                    return _json_response(
                        start_response,
                        "200 OK",
                        svc.audit_solana_treasury(data.get("wallet_address")),
                    )
                if path == "/api/agent":
                    return _json_response(
                        start_response,
                        "200 OK",
                        svc.run_agent_query(data.get("prompt")),
                    )
            except ValueError as exc:
                return _json_response(start_response, "400 Bad Request", {"error": str(exc)})
            except DataSourceError as exc:
                return _json_response(start_response, "502 Bad Gateway", {"error": str(exc)})

        return _json_response(start_response, "404 Not Found", {"error": f"Route {method} {path} not found."})

    return app


app = create_app()
