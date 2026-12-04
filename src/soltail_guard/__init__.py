"""SolTail Guard v1.0.0: Institutional Solana long-tail forensics, treasury & MCP AI agent."""

from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent, render_due_diligence_memo
from soltail_guard.analytics import (
    COINGECKO_ATTRIBUTION,
    compute_due_diligence_report,
    compute_holder_metrics,
    compute_ohlcv_metrics,
    compute_treasury_risk_report,
)
from soltail_guard.clients import (
    KNOWN_SOLANA_MINTS,
    CoinGeckoClient,
    DataSourceError,
    SolanaRpcClient,
    resolve_solana_mint,
    validate_solana_wallet,
)

__version__ = "1.0.0"

__all__ = [
    "COINGECKO_ATTRIBUTION",
    "KNOWN_SOLANA_MINTS",
    "TOOL_SCHEMAS",
    "CoinGeckoClient",
    "DataSourceError",
    "SolTailAgent",
    "SolanaRpcClient",
    "compute_due_diligence_report",
    "compute_holder_metrics",
    "compute_ohlcv_metrics",
    "compute_treasury_risk_report",
    "render_due_diligence_memo",
    "resolve_solana_mint",
    "validate_solana_wallet",
]
