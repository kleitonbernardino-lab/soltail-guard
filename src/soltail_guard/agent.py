"""Autonomous multi-step agent, MCP JSON-RPC 2.0 handler, and grounded memo rendering."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from soltail_guard.analytics import (
    COINGECKO_ATTRIBUTION,
    compute_due_diligence_report,
    compute_treasury_risk_report,
)
from soltail_guard.clients import (
    BASE58_ADDR_RE,
    KNOWN_SOLANA_MINTS,
    CoinGeckoClient,
    DataSourceError,
    SolanaRpcClient,
    resolve_solana_mint,
    validate_solana_wallet,
)

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "inspect_solana_token",
        "description": (
            "Run deterministic due-diligence, 24h OHLCV volatility, SPL Mint/Freeze authority audit, "
            "and Solana Mainnet RPC holder concentration on a Solana SPL token (Data by CoinGecko API)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mint_or_symbol": {
                    "type": "string",
                    "description": "Solana SPL mint address (Base58) or symbol (JUP, BONK, WIF, RAY, PYTH, ORCA).",
                },
                "include_solana_rpc": {"type": "boolean", "default": True},
            },
            "required": ["mint_or_symbol"],
        },
    },
    {
        "name": "compare_solana_tokens",
        "description": (
            "Compare two Solana SPL tokens side-by-side on Mint/Freeze security, DEX liquidity depth, "
            "Liquidity/FDV, 24h volatility, and relative move vs SOL."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mint_a": {"type": "string"},
                "mint_b": {"type": "string"},
            },
            "required": ["mint_a", "mint_b"],
        },
    },
    {
        "name": "audit_solana_treasury",
        "description": (
            "Audit any Solana wallet or Squads multisig treasury using Solana Mainnet RPC balances "
            "priced via CoinGecko API, flagging concentration and thin long-tail exit risk."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "wallet_address": {
                    "type": "string",
                    "description": "Base58 Solana wallet or Squads multisig public key.",
                }
            },
            "required": ["wallet_address"],
        },
    },
    {
        "name": "scan_solana_trending_long_tail",
        "description": (
            "Scan currently trending long-tail Solana DEX pools via CoinGecko Onchain API "
            "and compute liquidity depth and 24h volume/liquidity turnover anomalies."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 8}
            },
        },
    },
]


@dataclass
class SolTailAgent:
    """Grounded Solana long-tail due-diligence and treasury agent with execution traces & MCP."""

    coingecko: CoinGeckoClient = field(default_factory=CoinGeckoClient)
    solana_rpc: SolanaRpcClient = field(default_factory=SolanaRpcClient)

    def inspect_solana_token(
        self,
        mint_or_symbol: str,
        *,
        include_solana_rpc: bool = True,
    ) -> dict[str, Any]:
        trace: list[dict[str, Any]] = []
        mint = resolve_solana_mint(mint_or_symbol)

        t0 = time.perf_counter()
        sol_benchmark = self.coingecko.fetch_sol_benchmark()
        trace.append({
            "step": 1,
            "tool": "coingecko.fetch_sol_benchmark",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "summary": f"SOL=${sol_benchmark.get('sol_price_usd')} ({sol_benchmark.get('sol_24h_change_pct')}% 24h)",
        })

        t1 = time.perf_counter()
        token_data = self.coingecko.fetch_solana_token(mint)
        pools = self.coingecko.fetch_solana_token_pools(mint, limit=5)
        trace.append({
            "step": 2,
            "tool": "coingecko_onchain.fetch_token_and_pools",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t1) * 1000.0, 1),
            "summary": f"{token_data.get('symbol')} | {len(pools)} DEX pools | reserve=${(token_data.get('total_reserve_usd') or 0):,.0f}",
        })

        t2 = time.perf_counter()
        ohlcv_candles: list[dict[str, float]] = []
        if pools and pools[0].get("pool_address"):
            try:
                ohlcv_candles = self.coingecko.fetch_pool_ohlcv_24h(pools[0]["pool_address"], limit=24)
            except DataSourceError:
                ohlcv_candles = []
        trace.append({
            "step": 3,
            "tool": "coingecko_onchain.fetch_pool_ohlcv_24h",
            "status": "ok" if ohlcv_candles else "skipped",
            "elapsed_ms": round((time.perf_counter() - t2) * 1000.0, 1),
            "summary": f"{len(ohlcv_candles)} hourly candles fetched from primary pool",
        })

        mint_security: dict[str, Any] | None = None
        solana_holders: dict[str, Any] | None = None
        if include_solana_rpc:
            t3 = time.perf_counter()
            try:
                mint_security = self.solana_rpc.fetch_mint_security(mint)
                sec_msg = (
                    f"mint_revoked={mint_security['mint_authority_revoked']}, "
                    f"freeze_revoked={mint_security['freeze_authority_revoked']}"
                )
                sec_st = "ok"
            except DataSourceError as exc:
                mint_security = {"error": str(exc)}
                sec_msg = f"RPC unavailable ({exc})"
                sec_st = "degraded"
            trace.append({
                "step": 4,
                "tool": "solana_rpc.getAccountInfo(jsonParsed)",
                "status": sec_st,
                "elapsed_ms": round((time.perf_counter() - t3) * 1000.0, 1),
                "summary": sec_msg,
            })

            t4 = time.perf_counter()
            try:
                solana_holders = self.solana_rpc.fetch_holder_concentration(mint)
                h_st = "ok"
                h_msg = f"{solana_holders.get('largest_accounts_count', 0)} largest SPL accounts analyzed"
            except DataSourceError as exc:
                solana_holders = {"rpc_endpoint": "unavailable", "error": str(exc), "top_balances_ui": []}
                h_st = "degraded"
                h_msg = f"RPC largest-accounts throttled ({str(exc)[:60]})"
            trace.append({
                "step": 5,
                "tool": "solana_rpc.getTokenLargestAccounts",
                "status": h_st,
                "elapsed_ms": round((time.perf_counter() - t4) * 1000.0, 1),
                "summary": h_msg,
            })

        report = compute_due_diligence_report(
            token_data=token_data,
            pools=pools,
            sol_benchmark=sol_benchmark,
            solana_holders=solana_holders,
            mint_security=mint_security,
            ohlcv_candles=ohlcv_candles,
        )
        report["execution_trace"] = trace
        report["memo_markdown"] = render_due_diligence_memo(report)
        return report

    def compare_solana_tokens(self, mint_a: str, mint_b: str) -> dict[str, Any]:
        rep_a = self.inspect_solana_token(mint_a)
        rep_b = self.inspect_solana_token(mint_b)
        sa = rep_a["assessment"]["risk_score_0_100"]
        sb = rep_b["assessment"]["risk_score_0_100"]
        lower_risk = (
            rep_a["token"]["symbol"]
            if sa < sb
            else rep_b["token"]["symbol"]
            if sb < sa
            else "TIE"
        )
        return {
            "attribution": COINGECKO_ATTRIBUTION,
            "lower_risk_token": lower_risk,
            "delta_risk_score": sa - sb,
            "token_a": rep_a,
            "token_b": rep_b,
        }

    def audit_solana_treasury(self, wallet_address: str) -> dict[str, Any]:
        trace: list[dict[str, Any]] = []
        wallet = validate_solana_wallet(wallet_address)

        t0 = time.perf_counter()
        sol_benchmark = self.coingecko.fetch_sol_benchmark()
        trace.append({
            "step": 1,
            "tool": "coingecko.fetch_sol_benchmark",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "summary": f"SOL=${sol_benchmark.get('sol_price_usd')}",
        })

        t1 = time.perf_counter()
        holdings = self.solana_rpc.fetch_wallet_holdings(wallet)
        trace.append({
            "step": 2,
            "tool": "solana_rpc.getBalance+getTokenAccountsByOwner",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t1) * 1000.0, 1),
            "summary": f"SOL={holdings['sol_balance']} | {len(holdings['spl_holdings'])} SPL token accounts",
        })

        t2 = time.perf_counter()
        mints = [h["mint"] for h in holdings["spl_holdings"]]
        token_prices: dict[str, dict[str, Any]] = {}
        if mints:
            try:
                token_prices = self.coingecko.fetch_solana_tokens_multi(mints)
            except DataSourceError:
                token_prices = {}
        trace.append({
            "step": 3,
            "tool": "coingecko_onchain.fetch_solana_tokens_multi",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t2) * 1000.0, 1),
            "summary": f"Priced {len(token_prices)}/{len(mints)} SPL mints via CoinGecko Onchain API",
        })

        report = compute_treasury_risk_report(
            wallet_data=holdings,
            sol_benchmark=sol_benchmark,
            token_prices=token_prices,
        )
        report["execution_trace"] = trace
        return report

    def scan_solana_trending_long_tail(self, limit: int = 8) -> dict[str, Any]:
        pools = self.coingecko.fetch_trending_solana_pools(limit=limit)
        enriched = []
        for p in pools:
            res = p.get("reserve_usd")
            vol = p.get("volume_24h_usd")
            turnover = round(vol / res, 2) if (vol is not None and res and res > 0) else None
            signal = (
                "HIGH_TURNOVER_ALERT"
                if (turnover is not None and turnover > 25.0)
                else "THIN_LIQUIDITY"
                if (res is not None and res < 50_000)
                else "ACTIVE"
            )
            enriched.append({**p, "volume_to_liquidity_ratio": turnover, "signal": signal})
        return {
            "attribution": COINGECKO_ATTRIBUTION,
            "network": "solana",
            "pools_count": len(enriched),
            "trending_pools": enriched,
        }

    def run_agent_query(self, prompt: str) -> dict[str, Any]:
        """Deterministic natural-language planner routing user intents to grounded live tools."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Agent prompt cannot be empty.")
        text = prompt.strip()
        low = text.lower()

        # Extract Base58 addresses and known symbols mentioned in prompt
        b58_tokens = [w.strip(".,;:!?()[]\"'") for w in text.split() if BASE58_ADDR_RE.match(w.strip(".,;:!?()[]\"'"))]
        sym_tokens: list[str] = []
        for sym in KNOWN_SOLANA_MINTS:
            if re.search(rf"\b{sym}\b", text, re.IGNORECASE):
                sym_tokens.append(sym)

        if any(k in low for k in ("wallet", "treasury", "multisig", "squads", "portfolio")) and b58_tokens:
            data = self.audit_solana_treasury(b58_tokens[0])
            return {
                "intent": "audit_solana_treasury",
                "attribution": COINGECKO_ATTRIBUTION,
                "answer": (
                    f"Audited Solana wallet {data['wallet']}: total priced value ${data['total_value_usd']:,.2f} "
                    f"across {data['positions_count']} assets (top-1 weight {data['top1_weight_pct']}%, "
                    f"thin long-tail exposure {data['thin_long_tail_exposure_pct']}%). "
                    + " ".join(data["recommendations"])
                ),
                "execution_trace": data["execution_trace"],
                "data": data,
            }

        if any(k in low for k in ("compare", " vs ", "versus")) and len(b58_tokens + sym_tokens) >= 2:
            targets = (b58_tokens + sym_tokens)[:2]
            data = self.compare_solana_tokens(targets[0], targets[1])
            ta, tb = data["token_a"], data["token_b"]
            return {
                "intent": "compare_solana_tokens",
                "attribution": COINGECKO_ATTRIBUTION,
                "answer": (
                    f"Head-to-head verdict: {data['lower_risk_token']} carries lower deterministic risk "
                    f"({ta['token']['symbol']}={ta['assessment']['risk_score_0_100']}/100 vs "
                    f"{tb['token']['symbol']}={tb['assessment']['risk_score_0_100']}/100). "
                    f"Liquidity: {ta['token']['symbol']} ${(ta['token']['total_reserve_usd'] or 0):,.0f} vs "
                    f"{tb['token']['symbol']} ${(tb['token']['total_reserve_usd'] or 0):,.0f}."
                ),
                "execution_trace": ta["execution_trace"] + tb["execution_trace"],
                "data": data,
            }

        if any(k in low for k in ("trending", "scan", "long-tail", "long tail", "hot pools", "rugs")) and not (b58_tokens or sym_tokens):
            data = self.scan_solana_trending_long_tail(limit=8)
            top = data["trending_pools"][0] if data["trending_pools"] else {}
            return {
                "intent": "scan_solana_trending_long_tail",
                "attribution": COINGECKO_ATTRIBUTION,
                "answer": (
                    f"Scanned {data['pools_count']} live trending Solana DEX pools via CoinGecko Onchain API. "
                    f"Top pool: {top.get('pool_name')} on {top.get('dex')} "
                    f"(reserve ${(top.get('reserve_usd') or 0):,.0f}, turnover {top.get('volume_to_liquidity_ratio')}x)."
                ),
                "execution_trace": [{"step": 1, "tool": "coingecko_onchain.fetch_trending_solana_pools", "status": "ok", "summary": f"{data['pools_count']} pools"}],
                "data": data,
            }

        target = (b58_tokens + sym_tokens)[0] if (b58_tokens + sym_tokens) else "JUP"
        data = self.inspect_solana_token(target, include_solana_rpc=True)
        return {
            "intent": "inspect_solana_token",
            "attribution": COINGECKO_ATTRIBUTION,
            "answer": (
                f"{data['token']['symbol']} ({data['assessment']['risk_band']}, "
                f"{data['assessment']['risk_score_0_100']}/100): {data['assessment']['why_did_it_move']} "
                f"Receipt SHA-256: {data['provenance']['receipt_sha256'][:16]}..."
            ),
            "execution_trace": data["execution_trace"],
            "data": data,
        }

    def handle_mcp_request(self, rpc_body: dict[str, Any]) -> dict[str, Any]:
        """Handle Model Context Protocol (MCP) JSON-RPC 2.0 requests (`initialize`, `tools/list`, `tools/call`)."""
        req_id = rpc_body.get("id")
        method = rpc_body.get("method")
        params = rpc_body.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "soltail-guard-mcp", "version": "1.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOL_SCHEMAS},
            }
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            try:
                if name == "inspect_solana_token":
                    out = self.inspect_solana_token(
                        args.get("mint_or_symbol", ""),
                        include_solana_rpc=bool(args.get("include_solana_rpc", True)),
                    )
                elif name == "compare_solana_tokens":
                    out = self.compare_solana_tokens(args.get("mint_a", ""), args.get("mint_b", ""))
                elif name == "audit_solana_treasury":
                    out = self.audit_solana_treasury(args.get("wallet_address", ""))
                elif name == "scan_solana_trending_long_tail":
                    out = self.scan_solana_trending_long_tail(limit=int(args.get("limit", 8)))
                else:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "json", "json": out}]},
                }
            except (ValueError, DataSourceError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": str(exc)},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unsupported MCP method: {method}"},
        }


def render_due_diligence_memo(report: dict[str, Any]) -> str:
    """Render a concise, strictly data-backed Markdown due-diligence memo."""
    tok = report["token"]
    fx = report["forensics"]
    asm = report["assessment"]
    sol = report["solana_benchmark"]
    prov = report["provenance"]
    holders = fx["holders_onchain"]
    msec = fx["mint_security"]
    ohlcv = fx["ohlcv_24h"]

    def _fmt_usd(v: float | None) -> str:
        return f"${v:,.2f}" if v is not None else "N/A"

    def _fmt_pct(v: float | None) -> str:
        return f"{v:.2f}%" if v is not None else "N/A"

    lines = [
        f"# SolTail Guard Due-Diligence Memo — {tok['name']} ({tok['symbol']})",
        f"> **{COINGECKO_ATTRIBUTION}** | Mint: `{tok['mint']}` | Receipt SHA-256: `{prov['receipt_sha256'][:16]}...`",
        "",
        f"- **Risk Verdict:** `{asm['risk_band']}` (**{asm['risk_score_0_100']} / 100**)",
        f"- **Why Did It Move?:** {asm['why_did_it_move']}",
        f"- **Spot / FDV / DEX Liquidity:** `${tok['price_usd']:.6f}` | FDV `{_fmt_usd(tok['fdv_usd'])}` | Total Reserve `{_fmt_usd(tok['total_reserve_usd'])}`",
        f"- **Liquidity / FDV:** `{_fmt_pct(fx['liquidity_to_fdv_pct'])}` | **24h Vol / Liq:** `{fx['volume_to_liquidity_ratio']}x`",
        f"- **SOL Benchmark:** `${sol['sol_price_usd']}` ({sol['sol_24h_change_pct']}% 24h)",
    ]
    if msec.get("available"):
        lines.append(
            f"- **Solana Mint Security (RPC):** Mint Authority Revoked=`{msec['mint_authority_revoked']}` | "
            f"Freeze Authority Revoked=`{msec['freeze_authority_revoked']}`"
        )
    if ohlcv.get("available"):
        lines.append(
            f"- **24h OHLCV Forensics:** Realized Vol `{ohlcv['realized_vol_24h_pct']}%` | "
            f"Max Drawdown `{ohlcv['max_drawdown_24h_pct']}%` | VWAP `${ohlcv['vwap_24h']:.6f}`"
        )
    if holders.get("available"):
        lines.append(
            f"- **Solana Onchain Holders (RPC):** Top-1 `{holders['top1_pct']}%` | "
            f"Top-5 `{holders['top5_pct']}%` | Top-20 `{holders['top20_pct']}%` | HHI `{holders['hhi_top20']}`"
        )
    lines.append("")
    lines.append("## Triggered Forensic Flags")
    for fl in asm["flags"]:
        lines.append(f"- **[{fl['severity']}] `{fl['code']}`:** {fl['message']}")
    return "\n".join(lines)
