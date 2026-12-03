"""SolTail Guard: Deterministic Solana long-tail due-diligence agent powered by CoinGecko API."""

from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent, render_due_diligence_memo
from soltail_guard.analytics import (
    COINGECKO_ATTRIBUTION,
    compute_due_diligence_report,
    compute_holder_metrics,
)
from soltail_guard.clients import (
    KNOWN_SOLANA_MINTS,
    CoinGeckoClient,
    DataSourceError,
    SolanaRpcClient,
    resolve_solana_mint,
)

__version__ = "0.1.0"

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
    "render_due_diligence_memo",
    "resolve_solana_mint",
]
