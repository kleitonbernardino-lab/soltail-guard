"""Agent tool orchestration, function-calling schemas, and grounded memo rendering."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from soltail_guard.analytics import COINGECKO_ATTRIBUTION, compute_due_diligence_report
from soltail_guard.clients import (
    CoinGeckoClient,
    DataSourceError,
    SolanaRpcClient,
    resolve_solana_mint,
)

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "inspect_solana_token",
        "description": (
            "Run deterministic due-diligence and risk forensics on a Solana SPL token using "
            "live CoinGecko API market/DEX telemetry and Solana Mainnet RPC holder concentration."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "mint_or_symbol": {
                    "type": "string",
                    "description": "Solana SPL mint address (Base58) or known symbol (JUP, BONK, WIF, RAY, PYTH, ORCA).",
                },
                "include_solana_rpc": {
                    "type": "boolean",
                    "description": "Whether to query Solana Mainnet RPC for Top-20 holder concentration & HHI.",
                    "default": True,
                },
            },
            "required": ["mint_or_symbol"],
        },
    },
    {
        "name": "compare_solana_tokens",
        "description": (
            "Compare two Solana SPL tokens side-by-side on liquidity depth, FDV ratio, turnover, "
            "holder concentration, and relative performance vs SOL."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "mint_a": {"type": "string"},
                "mint_b": {"type": "string"},
            },
            "required": ["mint_a", "mint_b"],
        },
    },
    {
        "name": "scan_solana_trending_long_tail",
        "description": (
            "Scan currently trending long-tail Solana DEX pools via CoinGecko Onchain API "
            "and rank them by liquidity depth and volume/liquidity turnover."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "default": 8,
                }
            },
        },
    },
]


@dataclass
class SolTailAgent:
    """Grounded Solana long-tail due-diligence agent with deterministic provenance."""

    coingecko: CoinGeckoClient = field(default_factory=CoinGeckoClient)
    solana_rpc: SolanaRpcClient = field(default_factory=SolanaRpcClient)

    def inspect_solana_token(
        self,
        mint_or_symbol: str,
        *,
        include_solana_rpc: bool = True,
    ) -> dict[str, Any]:
        mint = resolve_solana_mint(mint_or_symbol)
        sol_benchmark = self.coingecko.fetch_sol_benchmark()
        token_data = self.coingecko.fetch_solana_token(mint)
        pools = self.coingecko.fetch_solana_token_pools(mint, limit=5)

        solana_holders: dict[str, Any] | None = None
        if include_solana_rpc:
            try:
                solana_holders = self.solana_rpc.fetch_holder_concentration(mint)
            except DataSourceError as exc:
                solana_holders = {
                    "rpc_endpoint": "unavailable",
                    "error": str(exc),
                    "top_balances_ui": [],
                }

        report = compute_due_diligence_report(
            token_data=token_data,
            pools=pools,
            sol_benchmark=sol_benchmark,
            solana_holders=solana_holders,
        )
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

    def scan_solana_trending_long_tail(self, limit: int = 8) -> dict[str, Any]:
        pools = self.coingecko.fetch_trending_solana_pools(limit=limit)
        enriched = []
        for p in pools:
            res = p.get("reserve_usd")
            vol = p.get("volume_24h_usd")
            turnover = round(vol / res, 2) if (vol is not None and res and res > 0) else None
            enriched.append({**p, "volume_to_liquidity_ratio": turnover})
        return {
            "attribution": COINGECKO_ATTRIBUTION,
            "network": "solana",
            "pools_count": len(enriched),
            "trending_pools": enriched,
        }


def render_due_diligence_memo(report: dict[str, Any]) -> str:
    """Render a concise, strictly data-backed Markdown due-diligence memo."""
    tok = report["token"]
    fx = report["forensics"]
    asm = report["assessment"]
    sol = report["solana_benchmark"]
    prov = report["provenance"]
    holders = fx["holders_onchain"]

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
