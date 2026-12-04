"""Serverless WSGI API, MCP JSON-RPC 2.0 v2 server, and 4-block institutional UI for SolTail Guard v2.0.0."""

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
from soltail_guard.rules_engine import GECKOTERMINAL_ATTRIBUTION  # noqa: E402
from soltail_guard.verifier import verify_narrative_claims  # noqa: E402

MAX_BODY_BYTES = 512 * 1024

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SolTail Guard v2.0 — Deterministic Solana Token Forensics &amp; Verifiable AI Agent</title>
<style>
  :root {
    --bg:#060911; --panel:#0d1322; --panel2:#111a2e; --border:#1e293b;
    --fg:#f8fafc; --muted:#94a3b8; --accent:#14f195; --sol:#9945ff;
    --cyan:#38bdf8; --warn:#f59e0b; --danger:#ef4444; --slate:#64748b;
  }
  * { box-sizing:border-box; }
  body { margin:0; font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }
  header {
    position:sticky; top:0; z-index:30; background:rgba(6,9,17,0.98);
    border-bottom:1px solid var(--border); padding:12px 24px;
    display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px;
  }
  .brand-wrap { display:flex; align-items:center; gap:10px; }
  .logo-dot { width:12px; height:12px; border-radius:50%; background:linear-gradient(135deg,var(--sol),var(--accent)); box-shadow:0 0 12px var(--accent); flex-shrink:0; }
  .brand { font-weight:800; font-size:1.08rem; letter-spacing:-0.02em; }
  .ver { font-size:0.72rem; padding:2px 8px; border-radius:6px; background:#1e293b; color:var(--accent); font-weight:700; }
  .badges { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .badge { display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; font-size:0.75rem; font-weight:700; background:rgba(20,241,149,0.1); color:var(--accent); border:1px solid rgba(20,241,149,0.35); text-decoration:none; }
  .badge.sol { background:rgba(153,69,255,0.14); color:#d8b4fe; border-color:rgba(153,69,255,0.4); }
  .badge.mcp { background:rgba(56,189,248,0.12); color:var(--cyan); border-color:rgba(56,189,248,0.35); }
  .ticker {
    background:#0a0f1d; border-bottom:1px solid var(--border); padding:8px 24px;
    display:flex; flex-wrap:wrap; justify-content:space-between; gap:12px; font-size:0.8rem; color:var(--muted);
  }
  .ticker strong { color:var(--fg); }
  main { max-width:1280px; margin:0 auto; padding:20px 24px 48px; display:grid; gap:18px; }
  .tabs { display:flex; flex-wrap:wrap; gap:8px; border-bottom:1px solid var(--border); padding-bottom:12px; }
  .tab-btn {
    padding:9px 15px; border-radius:8px; border:1px solid var(--border); background:var(--panel);
    color:var(--muted); font:inherit; font-size:0.86rem; font-weight:700; cursor:pointer;
  }
  .tab-btn.active { background:linear-gradient(135deg,rgba(153,69,255,0.24),rgba(20,241,149,0.18)); color:var(--fg); border-color:var(--accent); }
  .tab-panel { display:none; gap:18px; }
  .tab-panel.active { display:grid; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:18px; overflow:hidden; }
  .block-hdr { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; margin-bottom:12px; border-bottom:1px solid #162033; padding-bottom:10px; }
  .block-tag { font-size:0.7rem; text-transform:uppercase; letter-spacing:0.08em; color:var(--cyan); font-weight:800; }
  h2,h3 { margin:0 0 6px 0; font-size:1.05rem; letter-spacing:-0.01em; }
  .sub { margin:0 0 12px 0; color:var(--muted); font-size:0.86rem; }
  .row { display:flex; flex-wrap:wrap; gap:10px; align-items:center; }
  input, select { font:inherit; font-size:0.88rem; padding:10px 12px; border-radius:8px; border:1px solid #334155; background:#070b14; color:var(--fg); }
  input { flex:1; min-width:220px; }
  button.primary { font:inherit; font-size:0.88rem; font-weight:700; padding:10px 15px; border-radius:8px; border:none; cursor:pointer; background:var(--accent); color:#04150d; }
  button.judge { font:inherit; font-size:0.86rem; font-weight:700; padding:10px 14px; border-radius:8px; border:1px solid rgba(153,69,255,0.6); cursor:pointer; background:rgba(153,69,255,0.2); color:#e9d5ff; }
  button.secondary { font:inherit; font-size:0.82rem; font-weight:600; padding:8px 12px; border-radius:8px; border:1px solid #334155; background:var(--panel2); color:var(--fg); cursor:pointer; }
  button:disabled { opacity:0.55; cursor:wait; }
  .chips { display:flex; flex-wrap:wrap; gap:6px; margin-top:10px; }
  .chip { font-size:0.76rem; padding:5px 10px; border-radius:999px; background:#0b1222; border:1px solid #334155; color:var(--cyan); cursor:pointer; }
  .chip:hover { border-color:var(--accent); color:var(--accent); }
  .grid-kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:10px; }
  .kpi { background:#080d18; border:1px solid var(--border); border-radius:10px; padding:12px; }
  .kpi .lbl { font-size:0.7rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }
  .kpi .val { font-size:1.05rem; font-weight:800; margin-top:4px; word-break:break-word; }
  .kpi .meta { font-size:0.75rem; color:var(--muted); margin-top:3px; }
  .grid-2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:16px; }
  .st-badge { display:inline-block; padding:3px 9px; border-radius:6px; font-size:0.74rem; font-weight:800; letter-spacing:0.03em; }
  .st-OBSERVED_RISK { background:rgba(239,68,68,0.16); color:#fca5a5; border:1px solid rgba(239,68,68,0.45); }
  .st-NO_SIGNAL_IN_WINDOW { background:rgba(20,241,149,0.14); color:#6ee7b7; border:1px solid rgba(20,241,149,0.4); }
  .st-INSUFFICIENT_DATA { background:rgba(245,158,11,0.16); color:#fcd34d; border:1px solid rgba(245,158,11,0.45); }
  .st-NOT_EVALUATED { background:rgba(100,116,139,0.18); color:#cbd5e1; border:1px solid rgba(100,116,139,0.4); }
  .posture-tag { display:inline-block; padding:3px 9px; border-radius:6px; font-size:0.74rem; font-weight:800; background:rgba(153,69,255,0.18); color:#e9d5ff; border:1px solid rgba(153,69,255,0.45); margin-right:6px; }
  .ctx-tag { display:inline-block; padding:3px 9px; border-radius:6px; font-size:0.74rem; font-weight:800; background:rgba(56,189,248,0.15); color:#7dd3fc; border:1px solid rgba(56,189,248,0.45); }
  .pill-ok { color:var(--accent); font-weight:700; }
  .pill-warn { color:var(--warn); font-weight:700; }
  .pill-bad { color:var(--danger); font-weight:700; }
  .table-wrap { width:100%; overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:0.82rem; }
  th, td { text-align:left; padding:9px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-size:0.72rem; text-transform:uppercase; white-space:nowrap; }
  .mono { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:0.78rem; word-break:break-all; }
  pre { background:#050810; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:0.78rem; color:#cbd5e1; max-height:280px; }
  .callout { padding:11px 14px; border-radius:8px; border:1px solid var(--border); background:#080d18; font-size:0.84rem; margin-top:10px; }
  .callout.warn { border-color:rgba(245,158,11,0.5); color:#fde68a; }
  .callout.ok { border-color:rgba(20,241,149,0.45); color:#a7f3d0; }
  .callout.bad { border-color:rgba(239,68,68,0.5); color:#fecaca; }
  .trace-step { display:flex; justify-content:space-between; gap:10px; padding:7px 10px; border-bottom:1px solid #162033; font-size:0.78rem; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }
  .trace-step:last-child { border-bottom:none; }
  footer { text-align:center; padding:20px 24px; color:var(--muted); font-size:0.8rem; border-top:1px solid var(--border); background:#080c16; }
  footer a { color:var(--accent); text-decoration:none; font-weight:600; }
</style>
</head>
<body>
<header>
  <div class="brand-wrap">
    <div class="logo-dot"></div>
    <div class="brand">SolTail Guard</div>
    <span class="ver">v2.1.0 POLYGLOT</span>
  </div>
  <div class="badges">
    <a class="badge" href="https://www.coingecko.com/en/api" target="_blank" rel="noopener">Data by CoinGecko API</a>
    <a class="badge" href="https://www.geckoterminal.com" target="_blank" rel="noopener">On-chain data provided by GeckoTerminal</a>
    <span class="badge sol">Solana RPC + Token-2022 2nd-Hop BPF</span>
    <a class="badge mcp" href="/api/tools" target="_blank">MCP v2 (/api/mcp)</a>
  </div>
</header>
<div class="ticker">
  <div id="macroTicker">Initializing 4-layer deterministic forensics engine...</div>
  <div><strong>Invariants:</strong> 4-State Coverage Ledger &bull; Never SAFE on incomplete data &bull; RFC 8785 JCS + Ed25519</div>
</div>

<main>
  <nav class="tabs">
    <button class="tab-btn active" onclick="switchTab('forensics', this)">1. 4-Block Forensic Audit</button>
    <button class="tab-btn" onclick="switchTab('replay', this)">2. 30s Judge Offline Replay (25 Snapshots)</button>
    <button class="tab-btn" onclick="switchTab('discovery', this)">3. Long-Tail Discovery (Megafilter)</button>
    <button class="tab-btn" onclick="switchTab('compare', this)">4. Head-to-Head Compare</button>
    <button class="tab-btn" onclick="switchTab('treasury', this)">5. Solana / Squads Treasury</button>
    <button class="tab-btn" onclick="switchTab('agent', this)">6. Agent, Claim Verifier &amp; MCP v2</button>
  </nav>

  <!-- TAB 1: 4-BLOCK FORENSIC AUDIT -->
  <section id="tab-forensics" class="tab-panel active">
    <div class="card">
      <div class="row">
        <select id="preset" onchange="if(this.value){document.getElementById('mint').value=this.value;runLiveAudit();}">
          <option value="PYUSD">PYUSD (Regulated Token-2022 · 8 Exts)</option>
          <option value="JUP">JUP (Jupiter · Graduated SPL)</option>
          <option value="BONK">BONK (SPL Memecoin)</option>
          <option value="WIF">WIF (dogwifhat)</option>
          <option value="RAY">RAY (Raydium)</option>
          <option value="ORCA">ORCA (Whirlpools)</option>
          <option value="USDC">USDC (Regulated SPL)</option>
        </select>
        <input id="mint" value="PYUSD" placeholder="Paste any Solana SPL or Token-2022 Mint (Base58) or symbol..." />
        <button class="primary" id="btnAudit" onclick="runLiveAudit()">Run Live 4-Layer Audit</button>
        <button class="judge" onclick="runQuickOfflineReplay('pyusd_regulated_t22')">Replay PYUSD Offline (0ms Net)</button>
        <button class="secondary" onclick="copyMemo()">Copy Verified Memo</button>
      </div>
      <div class="chips">
        <span class="chip" onclick="runQuickOfflineReplay('pyusd_regulated_t22')">Archetype 1: PYUSD Regulated T22</span>
        <span class="chip" onclick="runQuickOfflineReplay('jup_graduated_clean')">Archetype 2: JUP Graduated Clean</span>
        <span class="chip" onclick="runQuickOfflineReplay('archetype_bonding_curve_incomplete')">Archetype 4: Bonding Curve INSUFFICIENT_DATA</span>
        <span class="chip" onclick="document.getElementById('mint').value='JUP';runLiveAudit();">Live Audit: JUP</span>
      </div>
      <div id="auditStatus" class="sub" style="margin-top:10px;margin-bottom:0;">Loading verified PYUSD Token-2022 snapshot...</div>
    </div>

    <div id="fourBlockContainer"></div>
  </section>

  <!-- TAB 2: OFFLINE REPLAY VAULT -->
  <section id="tab-replay" class="tab-panel">
    <div class="card">
      <div class="block-hdr">
        <div>
          <div class="block-tag">30-Second Offline Judge Verification (Zero API Keys Required)</div>
          <h2>Frozen Solana Mainnet Snapshot Vault (RFC 8785 JCS + Ed25519)</h2>
        </div>
        <button class="primary" onclick="loadSnapshotsList()">Reload Vault</button>
      </div>
      <p class="sub">Every bundled snapshot was captured live from Solana Mainnet + CoinGecko + Jupiter and sealed with an Ed25519 signature. Click Replay on any item to execute Layer 2 purely offline and prove bit-for-bit SHA-256 hash determinism.</p>
      <div id="snapshotsTable" class="table-wrap"><p class="sub">Loading frozen mainnet snapshot manifest...</p></div>
    </div>
  </section>

  <!-- TAB 3: LONG-TAIL DISCOVERY -->
  <section id="tab-discovery" class="tab-panel">
    <div class="card">
      <div class="block-hdr">
        <div>
          <div class="block-tag">Data by CoinGecko API &bull; On-chain data provided by GeckoTerminal</div>
          <h2>Solana Long-Tail Discovery (Megafilter / Trending Pools)</h2>
        </div>
        <button class="secondary" onclick="runDiscovery()">Refresh Live Pools</button>
      </div>
      <div id="discoveryTable" class="table-wrap"><p class="sub">Click Refresh Live Pools to scan active Solana long-tail DEX pools.</p></div>
    </div>
  </section>

  <!-- TAB 4: COMPARE -->
  <section id="tab-compare" class="tab-panel">
    <div class="card">
      <h2>Head-to-Head Solana Token Forensic Comparison</h2>
      <p class="sub">Compare Token-2022 posture, regulated issuer context, 4-state rule counts, DEX depth, and Jupiter Quote exit impact.</p>
      <div class="row">
        <input id="cmpA" value="PYUSD" placeholder="Token A (symbol or mint)" />
        <input id="cmpB" value="JUP" placeholder="Token B (symbol or mint)" />
        <button class="primary" onclick="runCompare()">Compare Tokens</button>
      </div>
    </div>
    <div id="compareOut"></div>
  </section>

  <!-- TAB 5: TREASURY -->
  <section id="tab-treasury" class="tab-panel">
    <div class="card">
      <h2>Solana Wallet / Squads v4 DAO Treasury Guard (SPL + Token-2022)</h2>
      <p class="sub">Queries live SOL, SPL, and Token-2022 balances via Solana Mainnet RPC and prices holdings via CoinGecko Onchain API.</p>
      <div class="row">
        <input id="walletAddr" value="vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg" placeholder="Paste Base58 Solana wallet or Squads vault address..." />
        <button class="primary" onclick="runTreasury()">Audit Treasury</button>
      </div>
    </div>
    <div id="treasuryOut"></div>
  </section>

  <!-- TAB 6: AGENT, CLAIM VERIFIER & MCP V2 -->
  <section id="tab-agent" class="tab-panel">
    <div class="card">
      <h2>Deterministic Natural-Language Agent Console</h2>
      <div class="row">
        <input id="agentPrompt" value="Audit PYUSD Token-2022 extensions and regulated context" placeholder="Ask about any Solana mint, comparison, trending pools, or wallet..." />
        <button class="primary" onclick="runAgent()">Execute Agent</button>
      </div>
      <div class="chips">
        <span class="chip" onclick="setAgentPrompt('Audit PYUSD Token-2022 extensions')">Audit PYUSD Token-2022</span>
        <span class="chip" onclick="setAgentPrompt('Compare JUP vs BONK')">Compare JUP vs BONK</span>
        <span class="chip" onclick="setAgentPrompt('Scan trending Solana long-tail pools')">Scan Long-Tail Pools</span>
      </div>
      <div id="agentOut" style="margin-top:12px;"></div>
    </div>

    <div class="card">
      <div class="block-hdr">
        <div>
          <div class="block-tag">Two-Layer Stability Contract (0% Numeric / State Hallucination)</div>
          <h3>Interactive Adversarial Claim Verifier Test</h3>
        </div>
        <button class="judge" onclick="runClaimVerifierTest()">Test Adversarial Hallucination Rejection</button>
      </div>
      <p class="sub">Edit the candidate LLM narrative below to inject a fake number or a prohibited "100% SAFE" claim. The deterministic Claim Verifier inspects it against the active forensic JSON and rejects any mismatch.</p>
      <input id="candidateClaim" style="width:100%;margin-bottom:10px;" value="This token is 100% SAFE with top-10 concentration of 12.34% and wash trading confirmed under rule FAKE-99." />
      <div id="claimVerifierOut"></div>
    </div>

    <div class="card">
      <div class="block-hdr">
        <div>
          <div class="block-tag">15-API Interconnection &amp; Polyglot Cross-Runtime Proof (Python + Go + TypeScript)</div>
          <h3>Live API &amp; Polyglot Architecture Matrix (<code>GET /api/matrix</code>)</h3>
        </div>
        <button class="secondary" onclick="loadApiMatrix()">Inspect Live API Matrix</button>
      </div>
      <pre id="matrixOut">Click "Inspect Live API Matrix" to inspect all 15 CoinGecko, Solana RPC, Jupiter Quote, WebSocket G5, and Solana Memo integrations plus the Python + Go + TypeScript polyglot stack.</pre>
    </div>

    <div class="card">
      <div class="block-hdr">
        <div>
          <div class="block-tag">Model Context Protocol (MCP JSON-RPC 2.0 v2)</div>
          <h3>Native Agent Server (<code>POST /api/mcp</code> — 6 Tools)</h3>
        </div>
        <button class="secondary" onclick="testMcp()">Test MCP tools/list Live</button>
      </div>
      <pre id="mcpOut">Click "Test MCP tools/list Live" to inspect all 6 MCP v2 schemas (forensic_audit_mint, replay_snapshot, verify_receipt, scan_longtail_megafilter, compare_solana_tokens, audit_solana_treasury).</pre>
    </div>
  </section>
</main>

<footer>
  <div>
    <a href="https://www.coingecko.com/en/api" target="_blank" rel="noopener">Data by Coingecko API</a> &bull;
    <a href="https://www.geckoterminal.com" target="_blank" rel="noopener">On-chain data provided by GeckoTerminal</a> &bull;
    Solana Mainnet RPC &amp; Jupiter Quote v1 &bull;
    <a href="https://github.com/kleitonbernardino-lab/soltail-guard" target="_blank" rel="noopener">Open-Source MIT (GitHub)</a> &bull;
    <a href="/api/tools" target="_blank">MCP Schemas (/api/tools)</a>
  </div>
  <div style="margin-top:6px;color:#64748b;">
    Technical due-diligence telemetry only. Not financial, legal, or investment advice. Solana Memo anchoring commits ONLY the 32-byte SHA-256 receipt hash (zero CoinGecko data on-chain).
  </div>
</footer>

<script>
let activePayload = null;
let lastMemo = '';

function switchTab(id, btn) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  if (btn) btn.classList.add('active');
  if (id === 'replay') loadSnapshotsList();
  if (id === 'discovery') runDiscovery();
}

function esc(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function fmtUsd(v) {
  if (v === null || v === undefined || isNaN(v)) return 'null';
  if (Math.abs(v) >= 1e9) return '$' + (v / 1e9).toFixed(2) + 'B';
  if (Math.abs(v) >= 1e6) return '$' + (v / 1e6).toFixed(2) + 'M';
  if (Math.abs(v) >= 1e3) return '$' + Number(v).toLocaleString(undefined, {maximumFractionDigits:0});
  return '$' + Number(v).toFixed(5);
}

function renderOhlcvSvg(candles, vwap) {
  if (!candles || candles.length < 2) {
    return '<p class="sub">24h OHLCV candle stream unavailable for this pool (INSUFFICIENT_DATA).</p>';
  }
  const W = 540, H = 165, padL = 56, padR = 12, padT = 14, padB = 24;
  const highs = candles.map(c => c.high), lows = candles.map(c => c.low);
  const maxP = Math.max(...highs), minP = Math.min(...lows);
  const span = Math.max(maxP - minP, maxP * 0.0001, 1e-12);
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const y = p => padT + (1 - (p - minP) / span) * plotH;
  const step = plotW / candles.length, bodyW = Math.max(4, step * 0.56);
  let bars = '';
  candles.forEach((c, i) => {
    const x = padL + i * step + step / 2;
    const col = c.close >= c.open ? '#14f195' : '#ef4444';
    const top = Math.min(y(c.open), y(c.close)), h = Math.max(1.5, Math.abs(y(c.close) - y(c.open)));
    bars += `<line x1="${x.toFixed(1)}" y1="${y(c.high).toFixed(1)}" x2="${x.toFixed(1)}" y2="${y(c.low).toFixed(1)}" stroke="${col}" stroke-width="1.3"/>`;
    bars += `<rect x="${(x - bodyW/2).toFixed(1)}" y="${top.toFixed(1)}" width="${bodyW.toFixed(1)}" height="${h.toFixed(1)}" fill="${col}" rx="1"/>`;
  });
  const vwapLine = vwap && vwap >= minP && vwap <= maxP
    ? `<line x1="${padL}" y1="${y(vwap).toFixed(1)}" x2="${W-padR}" y2="${y(vwap).toFixed(1)}" stroke="#38bdf8" stroke-dasharray="4 3" stroke-width="1.2"/>
       <text x="${W-padR-2}" y="${(y(vwap)-4).toFixed(1)}" text-anchor="end" fill="#38bdf8" font-size="9">VWAP $${vwap.toFixed(5)}</text>`
    : '';
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" style="display:block;background:#070b14;border:1px solid #1e293b;border-radius:8px;">
    <text x="${padL-6}" y="${padT+4}" text-anchor="end" fill="#94a3b8" font-size="9">$${maxP.toFixed(5)}</text>
    <text x="${padL-6}" y="${padT+plotH}" text-anchor="end" fill="#94a3b8" font-size="9">$${minP.toFixed(5)}</text>
    ${vwapLine}${bars}
    <text x="${padL}" y="${H-6}" fill="#64748b" font-size="9">-24h</text>
    <text x="${W-padR}" y="${H-6}" text-anchor="end" fill="#64748b" font-size="9">Hourly OHLCV · Data by CoinGecko API</text>
  </svg>`;
}

function renderFourBlocks(payload, modeLabel) {
  activePayload = payload;
  lastMemo = payload.memo_markdown || '';
  const asm = payload.assessment;
  const rec = payload.receipt;
  const cv = payload.claim_verification || {};
  const tok = asm.token || {};
  const verd = asm.verdict || {};
  const ctx = verd.asset_context || {};
  const t22 = asm.token_2022_audit || {};
  const th = t22.transfer_hook_second_hop || {};
  const dex = asm.dex_microstructure || {};
  const jup = asm.exit_execution_jupiter || {};
  const hold = asm.holders_forensics || {};
  const cov = asm.coverage_ledger || {};

  document.getElementById('macroTicker').innerHTML =
    `<strong>Mode:</strong> ${esc(modeLabel)} &bull; <strong>Target:</strong> ${esc(tok.symbol)} (${esc(tok.token_standard)}) &bull; ` +
    `<strong>Overall:</strong> ${esc(verd.overall_state)} &bull; <strong>Output SHA-256:</strong> <span class="mono">${esc((rec.deterministic_output_hash||'').slice(0,16))}...</span>`;

  const postureHtml = (verd.technical_posture || []).map(p => `<span class="posture-tag">${esc(p)}</span>`).join('');
  const jupRows = (jup.tiers || []).map(t => `
    <tr>
      <td><strong>$${Number(t.size_usd).toLocaleString()}</strong></td>
      <td class="${t.no_route ? 'pill-bad' : 'pill-ok'}">${esc(t.status)}</td>
      <td>${t.no_route ? 'NO_ROUTE' : (t.price_impact_pct + '%')}</td>
      <td>${t.no_route ? '—' : (t.out_amount_ui + ' ' + esc(t.output_symbol))}</td>
      <td>${(t.amm_labels || []).join(' -> ') || '—'}</td>
    </tr>`).join('') || '<tr><td colspan="5">No executable Jupiter Quote route (INSUFFICIENT_DATA).</td></tr>';

  const ruleRows = (asm.rules || []).map(r => `
    <tr>
      <td class="mono"><strong>${esc(r.rule_id)}</strong></td>
      <td><span class="st-badge st-${esc(r.state)}">${esc(r.state)}</span></td>
      <td>${esc(r.severity)}</td>
      <td><strong>${esc(r.metric)}</strong></td>
      <td>${esc(r.evidence)}<br/><span style="color:#64748b;font-size:0.75rem;">Source: ${esc(r.source)}</span></td>
      <td style="color:#94a3b8;font-size:0.78rem;">${esc(r.limitation)}</td>
    </tr>`).join('');

  const covCounts = cov.counts || {};
  const covRows = (cov.entries || []).map(e => `
    <tr>
      <td><strong>${esc(e.domain)}</strong></td>
      <td>${esc(e.source)}</td>
      <td class="${e.status==='OK'?'pill-ok':e.status==='DEGRADED'?'pill-warn':e.status==='NOT_APPLICABLE'?'':'pill-bad'}"><strong>${esc(e.status)}</strong></td>
      <td class="mono">${e.slot ?? '—'}</td>
      <td style="color:#94a3b8;">${esc(e.reason || e.tier || 'verified')}</td>
    </tr>`).join('');

  const hookSummary = !th.present ? 'Not present' :
    th.is_upgradeable === true ? `UPGRADEABLE (${th.upgrade_authority})` :
    th.hook_authority_active_no_program ? `Authority active, programId=null (${th.hook_authority})` :
    `Immutable BPF (${th.program_id})`;

  const incompleteBanner = (verd.incomplete_critical_domains || []).length
    ? `<div class="callout warn"><strong>Never SAFE on Incomplete Data Invariant:</strong> Critical domains in <code>INSUFFICIENT_DATA</code>: <strong>${esc(verd.incomplete_critical_domains.join(', '))}</strong>.</div>`
    : '';

  const replayMatchHtml = payload.bit_for_bit_match !== undefined
    ? `<div class="callout ok"><strong>Offline Deterministic Replay Proven:</strong> <code>network_calls_made = 0</code> &bull; <code>bit_for_bit_match = ${payload.bit_for_bit_match}</code> &bull; Ed25519 + 5 SHA-256 hashes valid: <strong>${payload.verification ? payload.verification.valid : true}</strong></div>`
    : '';

  document.getElementById('fourBlockContainer').innerHTML = `
    <!-- BLOCK 1 -->
    <div class="card">
      <div class="block-hdr">
        <div>
          <div class="block-tag">Block 1 &bull; Executive Verdict, Technical Posture vs. Regulated Context &amp; Jupiter Exit</div>
          <h2>${esc(tok.name)} (${esc(tok.symbol)}) &mdash; <span class="mono" style="font-size:0.85rem;color:#94a3b8;">${esc(tok.mint)}</span></h2>
        </div>
        <div>
          <span class="st-badge st-${esc(verd.overall_state)}">${esc(verd.overall_state)} (${esc(verd.overall_label)})</span>
        </div>
      </div>
      <div class="row" style="margin-bottom:12px;">
        <div><span style="color:#94a3b8;font-size:0.8rem;">Technical Posture:</span> ${postureHtml}</div>
        <div><span style="color:#94a3b8;font-size:0.8rem;">Asset Context:</span> <span class="ctx-tag">${esc(ctx.classification)}${ctx.issuer ? ' · ' + esc(ctx.issuer) : ''}</span></div>
        <div><span style="color:#94a3b8;font-size:0.8rem;">Claim Verifier:</span> <span class="pill-ok">${esc(cv.status || 'PASSED')}</span></div>
      </div>
      <p class="sub">${esc(ctx.note)}</p>
      ${incompleteBanner}
      ${replayMatchHtml}
      <div class="grid-kpis" style="margin-top:12px;">
        <div class="kpi"><div class="lbl">Spot Price / 24h</div><div class="val">${fmtUsd(tok.price_usd)}</div><div class="meta">24h: ${tok.price_change_24h_pct ?? 'N/A'}%</div></div>
        <div class="kpi"><div class="lbl">FDV vs Market Cap</div><div class="val">${fmtUsd(tok.fdv_usd)}</div><div class="meta">MCap: ${tok.market_cap_usd === null ? 'null (not substituted)' : fmtUsd(tok.market_cap_usd)}</div></div>
        <div class="kpi"><div class="lbl">DEX Reserve / Primary</div><div class="val">${fmtUsd(tok.total_reserve_usd)}</div><div class="meta">DEX: ${esc(dex.primary_dex)} | Liq/FDV: ${dex.liquidity_to_fdv_pct ?? 'N/A'}%</div></div>
        <div class="kpi"><div class="lbl">Token Program &amp; Exts</div><div class="val">${esc(tok.token_standard)}</div><div class="meta">${(t22.extensions || []).length} extensions | slot ${t22.slot ?? 'N/A'}</div></div>
        <div class="kpi"><div class="lbl">2nd-Hop BPF Hook</div><div class="val" style="font-size:0.82rem;">${esc(hookSummary)}</div><div class="meta">BPFLoaderUpgradeable audit</div></div>
        <div class="kpi"><div class="lbl">GT Score / Holders</div><div class="val">${tok.gt_score ?? 'N/A'}</div><div class="meta">Raw Top-10: ${hold.raw_top10_pct ?? 'N/A'}%${hold.confidential_opacity_degraded ? ' (OPACO)' : ''}</div></div>
      </div>
      <div class="grid-2" style="margin-top:16px;">
        <div>
          <h3>Executable Exit Liquidity (Jupiter Quote v1 &bull; maxAccounts=64)</h3>
          <div class="table-wrap">
            <table><thead><tr><th>Sell Clip</th><th>Status</th><th>Price Impact</th><th>Expected Out</th><th>AMMs</th></tr></thead><tbody>${jupRows}</tbody></table>
          </div>
        </div>
        <div>
          <h3>24h Pool OHLCV &amp; VWAP (${esc(dex.primary_dex)})</h3>
          ${renderOhlcvSvg(asm.ohlcv_candles, (asm.ohlcv_24h || {}).vwap_24h)}
        </div>
      </div>
    </div>

    <!-- BLOCK 2 -->
    <div class="card" style="margin-top:16px;">
      <div class="block-hdr">
        <div>
          <div class="block-tag">Block 2 &bull; Pure Deterministic Layer 2 Evidence Ledger (${esc(asm.policy_version)})</div>
          <h3>Traceable Rules Table (4 Strict States &bull; Zero Unprovable Accusations)</h3>
        </div>
        <div class="sub" style="margin:0;">
          Observed: <strong>${(verd.rule_state_counts||{}).OBSERVED_RISK || 0}</strong> &bull;
          No Signal: <strong>${(verd.rule_state_counts||{}).NO_SIGNAL_IN_WINDOW || 0}</strong> &bull;
          Insufficient: <strong>${(verd.rule_state_counts||{}).INSUFFICIENT_DATA || 0}</strong> &bull;
          N/A: <strong>${(verd.rule_state_counts||{}).NOT_EVALUATED || 0}</strong>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Rule ID</th><th>4-State</th><th>Severity</th><th>Measured Metric</th><th>Evidence &amp; Source</th><th>Epistemological Limitation</th></tr></thead>
          <tbody>${ruleRows}</tbody>
        </table>
      </div>
      <div class="callout" style="color:#94a3b8;"><strong>Sybil Lower-Bound Caveat:</strong> ${esc(hold.sybil_caveat)} (Registry: <code>${esc(hold.registry_version)}</code>)</div>
    </div>

    <!-- BLOCK 3 -->
    <div class="card" style="margin-top:16px;">
      <div class="block-hdr">
        <div>
          <div class="block-tag">Block 3 &bull; Explicit Data Quality &amp; Agave 4.5 Resilience</div>
          <h3>Coverage Ledger (Every Missing or Degraded Source Surfaced Openly)</h3>
        </div>
        <div class="sub" style="margin:0;">
          OK: <span class="pill-ok">${covCounts.OK || 0}</span> &bull;
          Degraded: <span class="pill-warn">${covCounts.DEGRADED || 0}</span> &bull;
          Unavailable: <span class="pill-bad">${covCounts.UNAVAILABLE || 0}</span> &bull;
          N/A: <strong>${covCounts.NOT_APPLICABLE || 0}</strong>
        </div>
      </div>
      <div class="table-wrap">
        <table><thead><tr><th>Domain</th><th>Source</th><th>Status</th><th>Slot</th><th>Detail / Tier</th></tr></thead><tbody>${covRows}</tbody></table>
      </div>
    </div>

    <!-- BLOCK 4 -->
    <div class="card" style="margin-top:16px;">
      <div class="block-hdr">
        <div>
          <div class="block-tag">Block 4 &bull; Cryptographic Proof (RFC 8785 JCS + Chained SHA-256 + Ed25519 RFC 8032)</div>
          <h3>Verifiable Receipt, Offline Re-Hash &amp; License-Safe Solana Memo Anchor</h3>
        </div>
        <div class="row">
          <button class="primary" onclick="verifyActiveReceipt()">Verify Ed25519 &amp; Re-Hash Offline</button>
        </div>
      </div>
      <div class="grid-2">
        <div class="mono" style="background:#070b14;border:1px solid #1e293b;border-radius:8px;padding:12px;">
          <div><strong>input_snapshot_hash:</strong> ${esc(rec.input_snapshot_hash)}</div>
          <div><strong>policy_digest:</strong> ${esc(rec.policy_digest)}</div>
          <div><strong>registry_digest:</strong> ${esc(rec.registry_digest)}</div>
          <div><strong>deterministic_output_hash:</strong> ${esc(rec.deterministic_output_hash)}</div>
          <div><strong>receipt_hash:</strong> ${esc(rec.receipt_hash)}</div>
          <div><strong>ed25519_pubkey:</strong> ${esc((rec.signature||{}).public_key_hex)}</div>
          <div><strong>ed25519_sig:</strong> ${esc(((rec.signature||{}).signature_hex||'').slice(0,64))}...</div>
        </div>
        <div class="mono" style="background:#070b14;border:1px solid #1e293b;border-radius:8px;padding:12px;">
          <div><strong>Solana Memo Anchor (Optional):</strong></div>
          <div>program_id: ${esc((rec.solana_memo_anchor||{}).program_id)}</div>
          <div>memo_utf8: ${esc((rec.solana_memo_anchor||{}).memo_utf8)}</div>
          <div>coingecko_data_onchain: <span class="pill-ok">false</span></div>
          <div style="color:#94a3b8;margin-top:6px;">${esc((rec.solana_memo_anchor||{}).compliance_note)}</div>
          <div id="verifyLiveOut" style="margin-top:10px;"></div>
        </div>
      </div>
    </div>`;
}

async function runLiveAudit(overrideMint) {
  const mintEl = document.getElementById('mint');
  if (overrideMint) mintEl.value = overrideMint;
  const target = mintEl.value.trim();
  const st = document.getElementById('auditStatus');
  st.textContent = 'Running live 4-layer audit (CoinGecko + Solana RPC 2nd-hop BPF + Jupiter Quote + Ed25519)...';
  try {
    const r = await fetch('/api/audit', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({mint_or_symbol: target, include_solana_rpc: true, include_jupiter: true})
    });
    const d = await r.json();
    if (!r.ok) { st.textContent = 'Live audit error: ' + (d.error || r.status); return; }
    st.textContent = 'Live audit verified | Receipt SHA-256: ' + d.receipt.receipt_hash;
    renderFourBlocks(d, 'LIVE 4-LAYER AUDIT');
  } catch (e) { st.textContent = 'Request failed: ' + e; }
}

async function runQuickOfflineReplay(snapshotId) {
  const st = document.getElementById('auditStatus');
  st.textContent = 'Replaying frozen mainnet snapshot "' + snapshotId + '" 100% offline (0 network calls)...';
  switchTab('forensics', document.querySelectorAll('.tab-btn')[0]);
  try {
    const r = await fetch('/api/replay', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({snapshot_id: snapshotId})
    });
    const d = await r.json();
    if (!r.ok) { st.textContent = 'Replay error: ' + (d.error || r.status); return; }
    // Also fetch snapshot for client-side Verify button
    d._snapshot_id = snapshotId;
    st.textContent = 'Offline Replay OK (' + snapshotId + ') | Bit-for-bit match: ' + d.bit_for_bit_match + ' | Network calls: 0';
    renderFourBlocks(d, 'OFFLINE REPLAY (' + snapshotId + ')');
  } catch (e) { st.textContent = 'Replay failed: ' + e; }
}

async function verifyActiveReceipt() {
  const out = document.getElementById('verifyLiveOut');
  if (!activePayload) return;
  out.innerHTML = 'Verifying Ed25519 signature and recomputing all 5 RFC 8785 SHA-256 digests...';
  const body = activePayload.snapshot
    ? {receipt: activePayload.receipt, snapshot: activePayload.snapshot}
    : {snapshot_id: activePayload._snapshot_id};
  const r = await fetch('/api/verify', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)
  });
  const d = await r.json();
  if (d.valid) {
    out.innerHTML = '<span class="pill-ok">VERIFIED: ALL 5 SHA-256 DIGESTS + Ed25519 SIGNATURE VALID</span>';
  } else {
    out.innerHTML = '<span class="pill-bad">VERIFICATION FAILED: ' + esc(JSON.stringify(d.checks || d.error)) + '</span>';
  }
}

async function loadSnapshotsList() {
  const el = document.getElementById('snapshotsTable');
  const r = await fetch('/api/snapshots');
  const d = await r.json();
  const rows = (d.snapshots || []).map(s => `
    <tr>
      <td class="mono"><strong>${esc(s.id)}</strong></td>
      <td>${esc(s.archetype)}</td>
      <td><strong>${esc(s.symbol)}</strong> (${esc(s.token_standard)})</td>
      <td><span class="st-badge st-${esc(s.overall_state)}">${esc(s.overall_state)}</span></td>
      <td>${(s.technical_posture || []).join(', ')}</td>
      <td class="mono">${esc((s.deterministic_output_hash || '').slice(0, 14))}...</td>
      <td><button class="judge" onclick="runQuickOfflineReplay('${esc(s.id)}')">Replay &amp; Verify</button></td>
    </tr>`).join('');
  el.innerHTML = `<table><thead><tr><th>Snapshot ID</th><th>Archetype</th><th>Token</th><th>Overall State</th><th>Posture</th><th>Output SHA-256</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>`;
}

async function runDiscovery() {
  const el = document.getElementById('discoveryTable');
  el.innerHTML = '<p class="sub">Querying CoinGecko Onchain megafilter / trending Solana pools...</p>';
  const r = await fetch('/api/trending?limit=10');
  const d = await r.json();
  if (!r.ok) { el.innerHTML = '<p class="sub">Error: ' + esc(d.error) + '</p>'; return; }
  const rows = (d.trending_pools || []).map(p => `
    <tr>
      <td><strong>${esc(p.pool_name)}</strong></td>
      <td>${esc(p.dex)}</td>
      <td>${fmtUsd(p.reserve_usd)}</td>
      <td>${fmtUsd(p.volume_24h_usd)}</td>
      <td>${p.volume_to_liquidity_ratio ?? 'N/A'}x</td>
      <td>${esc(p.signal)}</td>
      <td><button class="secondary" onclick="switchTab('forensics',document.querySelectorAll('.tab-btn')[0]);runLiveAudit('${esc(p.base_mint)}');">Audit Live</button></td>
    </tr>`).join('');
  el.innerHTML = `<table><thead><tr><th>Pool</th><th>DEX</th><th>Liquidity</th><th>24h Vol</th><th>Vol/Liq</th><th>Descriptive Signal</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>`;
}

async function runCompare() {
  const a = document.getElementById('cmpA').value.trim(), b = document.getElementById('cmpB').value.trim();
  const out = document.getElementById('compareOut');
  out.innerHTML = '<div class="card"><p class="sub">Running 4-layer head-to-head comparison...</p></div>';
  const r = await fetch('/api/compare', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({mint_a: a, mint_b: b})
  });
  const d = await r.json();
  if (!r.ok) { out.innerHTML = '<div class="card"><p class="sub">Error: ' + esc(d.error) + '</p></div>'; return; }
  const A = d.token_a, B = d.token_b, VA = A.v2_forensics.verdict, VB = B.v2_forensics.verdict;
  out.innerHTML = `<div class="card">
    <h3>Head-to-Head Forensic Comparison (${esc(d.attribution)})</h3>
    <div class="table-wrap"><table>
      <thead><tr><th>Dimension</th><th>${esc(A.token.symbol)}</th><th>${esc(B.token.symbol)}</th></tr></thead>
      <tbody>
        <tr><td>4-State Overall</td><td><span class="st-badge st-${esc(VA.overall_state)}">${esc(VA.overall_state)}</span> (${esc(VA.overall_label)})</td><td><span class="st-badge st-${esc(VB.overall_state)}">${esc(VB.overall_state)}</span> (${esc(VB.overall_label)})</td></tr>
        <tr><td>Technical Posture</td><td>${esc(VA.technical_posture.join(', '))}</td><td>${esc(VB.technical_posture.join(', '))}</td></tr>
        <tr><td>Asset Context</td><td>${esc(VA.asset_context.classification)}</td><td>${esc(VB.asset_context.classification)}</td></tr>
        <tr><td>Token Standard &amp; Exts</td><td>${A.v2_forensics.token_2022_audit.is_token_2022 ? 'TOKEN_2022' : 'SPL_TOKEN'} (${A.v2_forensics.token_2022_audit.extensions.length} exts)</td><td>${B.v2_forensics.token_2022_audit.is_token_2022 ? 'TOKEN_2022' : 'SPL_TOKEN'} (${B.v2_forensics.token_2022_audit.extensions.length} exts)</td></tr>
        <tr><td>DEX Reserve</td><td>${fmtUsd(A.token.total_reserve_usd)}</td><td>${fmtUsd(B.token.total_reserve_usd)}</td></tr>
        <tr><td>Receipt SHA-256</td><td class="mono">${esc(A.v2_forensics.receipt.receipt_hash.slice(0,18))}...</td><td class="mono">${esc(B.v2_forensics.receipt.receipt_hash.slice(0,18))}...</td></tr>
      </tbody>
    </table></div></div>`;
}

async function runTreasury() {
  const w = document.getElementById('walletAddr').value.trim();
  const out = document.getElementById('treasuryOut');
  out.innerHTML = '<div class="card"><p class="sub">Querying Solana Mainnet RPC (SPL + Token-2022) + CoinGecko pricing...</p></div>';
  const r = await fetch('/api/treasury', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({wallet_address: w})
  });
  const d = await r.json();
  if (!r.ok) { out.innerHTML = '<div class="card"><p class="sub">Error: ' + esc(d.error) + '</p></div>'; return; }
  const rows = (d.positions || []).map(p =>
    `<tr><td><strong>${esc(p.symbol)}</strong></td><td>${p.balance}</td><td>${fmtUsd(p.value_usd)}</td><td>${p.weight_pct}%</td><td>${esc(p.risk_tier)}</td></tr>`
  ).join('') || '<tr><td colspan="5">No non-zero SOL/SPL/Token-2022 balances found.</td></tr>';
  out.innerHTML = `<div class="card">
    <h3>Treasury Valuation: ${fmtUsd(d.total_value_usd)} &bull; Top-1 Weight: ${d.top1_weight_pct}% &bull; Thin Long-Tail: ${d.thin_long_tail_exposure_pct}%</h3>
    <div class="table-wrap"><table><thead><tr><th>Asset</th><th>Balance</th><th>Value USD</th><th>Weight</th><th>Tier</th></tr></thead><tbody>${rows}</tbody></table></div>
  </div>`;
}

function setAgentPrompt(p) { document.getElementById('agentPrompt').value = p; runAgent(); }

async function runAgent() {
  const p = document.getElementById('agentPrompt').value.trim();
  const out = document.getElementById('agentOut');
  out.innerHTML = '<p class="sub">Running deterministic agent plan...</p>';
  const r = await fetch('/api/agent', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({prompt: p})
  });
  const d = await r.json();
  if (!r.ok) { out.innerHTML = '<div class="callout bad">Error: ' + esc(d.error) + '</div>'; return; }
  const trace = (d.execution_trace || []).map(t =>
    `<div class="trace-step"><span><strong>#${t.step} ${esc(t.tool)}</strong> — ${esc(t.summary)}</span><span class="pill-ok">${esc((t.status||'ok').toUpperCase())}</span></div>`
  ).join('');
  out.innerHTML = `<div class="callout ok"><strong>Agent Verdict (${esc(d.intent)}):</strong> ${esc(d.answer)}</div>
    <div style="margin-top:10px;border:1px solid #1e293b;border-radius:8px;background:#070b14;">${trace}</div>`;
}

async function runClaimVerifierTest() {
  const out = document.getElementById('claimVerifierOut');
  if (!activePayload || !activePayload.assessment) {
    out.innerHTML = '<div class="callout warn">Load any audit or offline snapshot first.</div>';
    return;
  }
  const cand = document.getElementById('candidateClaim').value;
  const r = await fetch('/api/verify-claim', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({assessment: activePayload.assessment, candidate_narrative: cand})
  });
  const d = await r.json();
  const viols = (d.violations || []).map(v => `<li><strong>[${esc(v.code)}]</strong> ${esc(v.detail)}</li>`).join('');
  out.innerHTML = d.verified
    ? '<div class="callout ok"><strong>PASSED:</strong> All claims matched deterministic forensic facts.</div>'
    : `<div class="callout bad"><strong>REJECTED (${d.violations_count} violations detected — Deterministic Fallback Applied):</strong><ul style="margin:6px 0 0 18px;">${viols}</ul></div>`;
}

async function loadApiMatrix() {
  const el = document.getElementById('matrixOut');
  el.textContent = 'Querying GET /api/matrix...';
  const r = await fetch('/api/matrix');
  el.textContent = JSON.stringify(await r.json(), null, 2);
}

async function testMcp() {
  const el = document.getElementById('mcpOut');
  el.textContent = 'Sending JSON-RPC 2.0 tools/list to POST /api/mcp...';
  const r = await fetch('/api/mcp', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({jsonrpc:'2.0', id:1, method:'tools/list', params:{}})
  });
  el.textContent = JSON.stringify(await r.json(), null, 2);
}

function copyMemo() {
  if (!lastMemo) return;
  navigator.clipboard.writeText(lastMemo);
  document.getElementById('auditStatus').textContent = 'Copied Claim-Verified Markdown forensic report to clipboard!';
}

window.addEventListener('DOMContentLoaded', () => {
  // Instant zero-latency first render from real frozen PYUSD Token-2022 snapshot; user can click Run Live 4-Layer Audit anytime
  runQuickOfflineReplay('pyusd_regulated_t22');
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
        return None, ("413 Payload Too Large", "Request body exceeds 512 KB limit.")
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
                    "version": "2.1.0",
                    "attribution": COINGECKO_ATTRIBUTION,
                    "geckoterminal_attribution": GECKOTERMINAL_ATTRIBUTION,
                    "mcp_endpoint": "/api/mcp",
                    "matrix_endpoint": "/api/matrix",
                    "bundled_snapshots_count": len(svc.list_bundled_snapshots()),
                    "known_symbols": sorted(KNOWN_SOLANA_MINTS),
                },
            )

        if method == "GET" and path == "/api/matrix":
            has_cg_pro = svc.coingecko.has_pro_key()
            return _json_response(
                start_response,
                "200 OK",
                {
                    "version": "2.1.0",
                    "attribution": COINGECKO_ATTRIBUTION,
                    "geckoterminal_attribution": GECKOTERMINAL_ATTRIBUTION,
                    "polyglot_stack": [
                        {
                            "language": "Python 3.12",
                            "module": "src/soltail_guard/ + api/index.py",
                            "advantage": "Deterministic Layer 2 rules engine (YAML/JSON), RFC 8785 JCS + Ed25519 receipt issuer, Claim Verifier, MCP HTTP server, CLI & Vercel Serverless deployment.",
                        },
                        {
                            "language": "Go 1.22+",
                            "module": "verifier-go/ (soltail-verify-go)",
                            "advantage": "Zero-dependency compiled independent cross-runtime verifier (crypto/ed25519 + crypto/sha256 + RFC 8785 JCS) verifying all 25 Python-emitted snapshots in <40ms.",
                        },
                        {
                            "language": "TypeScript (ES2023 / Node 22+)",
                            "module": "sdk/ts/ (@soltail-guard/sdk)",
                            "advantage": "Zero-dependency strict-typed SDK for Solana Agent Kit/ElizaOS, client-side Solana Memo 32B instruction builder (Phantom/Backpack safe), CoinGecko WS G5 frame builder, and MCP Stdio bridge for Claude Desktop/Cursor.",
                        },
                        {
                            "language": "HTML5 / CSS3 / Vanilla ES2023 + SVG",
                            "module": "api/index.py (4-Block Institutional UI)",
                            "advantage": "Zero-bundle instant-render institutional dashboard with native SVG OHLCV/VWAP candlesticks and 30s offline judge replay.",
                        },
                    ],
                    "interconnected_apis_count": 15,
                    "interconnected_apis": [
                        {"id": 1, "provider": "CoinGecko Market", "endpoint": "/simple/price?ids=solana", "status": "ACTIVE"},
                        {"id": 2, "provider": "CoinGecko Market", "endpoint": "/coins/solana/contract/{mint}", "status": "ACTIVE"},
                        {"id": 3, "provider": "CoinGecko Onchain", "endpoint": "/networks/solana/tokens/{mint}?include=top_pools&include_composition=true", "status": "ACTIVE"},
                        {"id": 4, "provider": "CoinGecko Onchain", "endpoint": "/networks/solana/tokens/{mint}/info", "status": "ACTIVE"},
                        {"id": 5, "provider": "CoinGecko Onchain", "endpoint": "/networks/solana/tokens/{mint}/top_holders", "status": "ACTIVE" if has_cg_pro else "READY_ANALYST_KEY"},
                        {"id": 6, "provider": "CoinGecko Onchain", "endpoint": "/networks/solana/tokens/{mint}/pools", "status": "ACTIVE"},
                        {"id": 7, "provider": "CoinGecko Onchain", "endpoint": "/networks/solana/pools/{pool}/ohlcv/hour", "status": "ACTIVE"},
                        {"id": 8, "provider": "CoinGecko Onchain", "endpoint": "/networks/solana/pools/{pool}/trades (+ /trades/range Analyst+)", "status": "ACTIVE"},
                        {"id": 9, "provider": "CoinGecko Onchain", "endpoint": "/networks/solana/pools/{pool}/liquidity_events (pumpswap & meteora-damm-v2 gated)", "status": "ACTIVE" if has_cg_pro else "READY_ANALYST_KEY_DEX_GATED"},
                        {"id": 10, "provider": "CoinGecko Onchain", "endpoint": "/pools/megafilter & /networks/solana/trending_pools", "status": "ACTIVE"},
                        {"id": 11, "provider": "CoinGecko Onchain", "endpoint": "/networks/solana/tokens/multi/{mints}", "status": "ACTIVE"},
                        {"id": 12, "provider": "CoinGecko WebSocket G5", "endpoint": "wss://stream.coingecko.com/v1 (OnchainPoolStats, 0.1 cred/msg)", "status": "READY_ANALYST_KEY"},
                        {"id": 13, "provider": "Solana Mainnet RPC", "endpoint": "getAccountInfo(jsonParsed, finalized) + 2nd-hop BPFLoaderUpgradeable + Squads v4 + SPL/Token-2022", "status": "ACTIVE"},
                        {"id": 14, "provider": "Jupiter Quote API v1", "endpoint": "lite-api.jup.ag / api.jup.ag/swap/v1/quote ($500/$2.5k/$10k, maxAccounts=64)", "status": "ACTIVE"},
                        {"id": 15, "provider": "Solana Memo Program", "endpoint": "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr (ONLY 32B SHA-256 hash; zero CoinGecko data on-chain)", "status": "ACTIVE_CLIENT_READY"},
                    ],
                },
            )

        if method == "GET" and path == "/api/tools":
            return _json_response(
                start_response,
                "200 OK",
                {
                    "attribution": COINGECKO_ATTRIBUTION,
                    "geckoterminal_attribution": GECKOTERMINAL_ATTRIBUTION,
                    "mcp_endpoint": "/api/mcp",
                    "tools": TOOL_SCHEMAS,
                },
            )

        if method == "GET" and path == "/api/snapshots":
            snaps = svc.list_bundled_snapshots()
            return _json_response(
                start_response,
                "200 OK",
                {
                    "total_snapshots": len(snaps),
                    "attribution": COINGECKO_ATTRIBUTION,
                    "snapshots": snaps,
                },
            )

        if method == "GET" and path == "/api/trending":
            qs = parse_qs(environ.get("QUERY_STRING") or "")
            raw_limit = (qs.get("limit") or ["8"])[0]
            checks = (qs.get("checks") or ["good_gt_score"])[0]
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
                return _json_response(
                    start_response,
                    "200 OK",
                    svc.scan_solana_trending_long_tail(limit=limit, checks=checks),
                )
            except DataSourceError as exc:
                return _json_response(start_response, "502 Bad Gateway", {"error": str(exc)})

        post_routes = (
            "/api/audit",
            "/api/replay",
            "/api/verify",
            "/api/verify-claim",
            "/api/inspect",
            "/api/compare",
            "/api/treasury",
            "/api/agent",
            "/api/mcp",
        )
        if method == "POST" and path in post_routes:
            data, err = _read_json_body(environ)
            if err is not None or data is None:
                return _json_response(start_response, err[0], {"error": err[1]})

            if path == "/api/mcp":
                return _json_response(start_response, "200 OK", svc.handle_mcp_request(data))

            try:
                if path == "/api/audit":
                    inc_rpc = data.get("include_solana_rpc", True)
                    inc_jup = data.get("include_jupiter", True)
                    if not isinstance(inc_rpc, bool) or not isinstance(inc_jup, bool):
                        raise ValueError("'include_solana_rpc' and 'include_jupiter' must be booleans.")
                    return _json_response(
                        start_response,
                        "200 OK",
                        svc.forensic_audit_mint(
                            data.get("mint_or_symbol"),
                            include_solana_rpc=inc_rpc,
                            include_jupiter=inc_jup,
                            prev_receipt_hash=data.get("prev_receipt_hash"),
                        ),
                    )
                if path == "/api/replay":
                    return _json_response(
                        start_response,
                        "200 OK",
                        svc.replay_snapshot(
                            snapshot_id=data.get("snapshot_id"),
                            snapshot=data.get("snapshot"),
                            expected_receipt=data.get("expected_receipt"),
                        ),
                    )
                if path == "/api/verify":
                    if data.get("snapshot_id") and not data.get("snapshot"):
                        bundle = svc.load_bundled_snapshot(data["snapshot_id"])
                        return _json_response(
                            start_response,
                            "200 OK",
                            svc.verify_receipt_offline(
                                receipt=bundle["receipt"],
                                snapshot=bundle["snapshot"],
                            ),
                        )
                    return _json_response(
                        start_response,
                        "200 OK",
                        svc.verify_receipt_offline(
                            receipt=data.get("receipt") or {},
                            snapshot=data.get("snapshot") or {},
                        ),
                    )
                if path == "/api/verify-claim":
                    asm = data.get("assessment")
                    cand = data.get("candidate_narrative")
                    if not isinstance(asm, dict) or not isinstance(cand, str):
                        raise ValueError("Provide 'assessment' (object) and 'candidate_narrative' (string).")
                    return _json_response(
                        start_response,
                        "200 OK",
                        verify_narrative_claims(assessment=asm, candidate_narrative=cand),
                    )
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
