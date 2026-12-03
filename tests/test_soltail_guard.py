"""Comprehensive unit and WSGI tests for SolTail Guard."""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
for p in (str(_ROOT), str(_SRC)):
    if p not in sys.path:
        sys.path.insert(0, p)

from api.index import create_app  # noqa: E402
from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent  # noqa: E402
from soltail_guard.analytics import (  # noqa: E402
    COINGECKO_ATTRIBUTION,
    compute_due_diligence_report,
    compute_holder_metrics,
)
from soltail_guard.clients import (  # noqa: E402
    KNOWN_SOLANA_MINTS,
    CoinGeckoClient,
    resolve_solana_mint,
)


class _StubCoinGecko:
    def fetch_sol_benchmark(self) -> dict[str, Any]:
        return {
            "source_tier": "coingecko_public",
            "endpoint": "/simple/price?ids=solana",
            "sol_price_usd": 70.0,
            "sol_24h_vol_usd": 5_000_000_000.0,
            "sol_24h_change_pct": -2.0,
        }

    def fetch_solana_token(self, mint: str) -> dict[str, Any]:
        return {
            "source_tier": "coingecko_onchain_public",
            "endpoint": f"/networks/solana/tokens/{mint}",
            "mint": mint,
            "name": "Jupiter",
            "symbol": "JUP",
            "decimals": 6,
            "coingecko_coin_id": "jupiter-exchange-solana",
            "price_usd": 0.25,
            "fdv_usd": 1_500_000_000.0,
            "market_cap_usd": 350_000_000.0,
            "total_reserve_usd": 3_000_000.0,
            "volume_24h_usd": 12_000_000.0,
            "gt_score": 85.0,
        }

    def fetch_solana_token_pools(self, mint: str, limit: int = 5) -> list[dict[str, Any]]:
        return [
            {
                "pool_address": "Pool111111111111111111111111111111111111111",
                "name": "JUP / SOL",
                "dex": "raydium",
                "base_token_price_usd": 0.25,
                "reserve_usd": 2_000_000.0,
                "volume_24h_usd": 8_000_000.0,
                "price_change_24h_pct": -1.5,
                "price_change_1h_pct": 0.2,
                "buys_24h": 420,
                "sells_24h": 380,
                "buyers_24h": 210,
                "sellers_24h": 190,
            },
            {
                "pool_address": "Pool222222222222222222222222222222222222222",
                "name": "JUP / USDC",
                "dex": "orca",
                "base_token_price_usd": 0.251,
                "reserve_usd": 1_000_000.0,
                "volume_24h_usd": 4_000_000.0,
                "price_change_24h_pct": -1.4,
                "price_change_1h_pct": 0.1,
                "buys_24h": 180,
                "sells_24h": 120,
                "buyers_24h": 100,
                "sellers_24h": 80,
            },
        ]

    def fetch_trending_solana_pools(self, limit: int = 8) -> list[dict[str, Any]]:
        return [
            {
                "pool_name": "TAIL / SOL",
                "pool_address": "Pool333333333333333333333333333333333333333",
                "base_mint": KNOWN_SOLANA_MINTS["JUP"],
                "dex": "meteora",
                "price_usd": 0.01,
                "fdv_usd": 10_000_000.0,
                "reserve_usd": 40_000.0,
                "volume_24h_usd": 1_200_000.0,
                "price_change_24h_pct": 42.5,
                "buys_24h": 900,
                "sells_24h": 300,
            }
        ][:limit]


class _StubSolanaRpc:
    def fetch_holder_concentration(self, mint: str) -> dict[str, Any]:
        return {
            "rpc_endpoint": "https://api.mainnet-beta.solana.com",
            "mint": mint,
            "total_supply_ui": 1000.0,
            "decimals": 6,
            "largest_accounts_count": 5,
            "top_balances_ui": [100.0, 50.0, 40.0, 30.0, 20.0],
        }


def _call_wsgi(app, method: str, path: str, body: bytes = b"", query: str = "") -> tuple[str, dict[str, str], bytes]:
    captured: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]]) -> None:
        captured["status"] = status
        captured["headers"] = dict(headers)

    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
    }
    chunks = app(environ, start_response)
    return captured["status"], captured["headers"], b"".join(chunks)


def test_resolve_solana_mint_symbols_and_validation() -> None:
    assert resolve_solana_mint("jup") == KNOWN_SOLANA_MINTS["JUP"]
    assert resolve_solana_mint(KNOWN_SOLANA_MINTS["BONK"]) == KNOWN_SOLANA_MINTS["BONK"]
    for bad in ("", "   ", "0x1234", "invalid!mint", "short"):
        try:
            resolve_solana_mint(bad)
            raise AssertionError(f"Expected ValueError for {bad!r}")
        except ValueError:
            pass


def test_compute_holder_metrics_hhi_and_shares() -> None:
    m = compute_holder_metrics(1000.0, [100.0, 50.0, 40.0, 30.0, 20.0])
    assert m["available"] is True
    assert m["top1_pct"] == 10.0
    assert m["top5_pct"] == 24.0
    assert m["top20_pct"] == 24.0
    # 10^2 + 5^2 + 4^2 + 3^2 + 2^2 = 100 + 25 + 16 + 9 + 4 = 154.0
    assert m["hhi_top20"] == 154.0


def test_high_risk_long_tail_token_triggers_all_expected_flags() -> None:
    rep = compute_due_diligence_report(
        token_data={
            "mint": KNOWN_SOLANA_MINTS["BONK"],
            "name": "ThinTail",
            "symbol": "THIN",
            "price_usd": 0.001,
            "fdv_usd": 100_000_000.0,
            "total_reserve_usd": 20_000.0,
            "volume_24h_usd": 800_000.0,
            "source_tier": "coingecko_onchain_public",
            "endpoint": "/networks/solana/tokens/x",
        },
        pools=[
            {
                "dex": "raydium",
                "base_token_price_usd": 0.001,
                "reserve_usd": 15_000.0,
                "price_change_24h_pct": 85.0,
                "buys_24h": 500,
                "sells_24h": 100,
            },
            {
                "dex": "orca",
                "base_token_price_usd": 0.0011,
                "reserve_usd": 5_000.0,
                "price_change_24h_pct": 80.0,
                "buys_24h": 50,
                "sells_24h": 20,
            },
        ],
        sol_benchmark={"sol_price_usd": 70.0, "sol_24h_change_pct": -1.0, "source_tier": "coingecko_public"},
        solana_holders={"rpc_endpoint": "https://api.mainnet-beta.solana.com", "total_supply_ui": 100.0, "top_balances_ui": [50.0, 20.0]},
    )
    codes = {f["code"] for f in rep["assessment"]["flags"]}
    assert "LOW_POOL_LIQUIDITY" in codes
    assert "LOW_LIQUIDITY_TO_FDV" in codes
    assert "EXTREME_TURNOVER_ANOMALY" in codes
    assert "SINGLE_HOLDER_DOMINANCE" in codes
    assert "CROSS_DEX_PRICE_DISPERSION" in codes
    assert rep["assessment"]["risk_band"] == "HIGH_RISK_ALERT"
    assert rep["attribution"] == COINGECKO_ATTRIBUTION
    assert len(rep["provenance"]["receipt_sha256"]) == 64


def test_api_key_never_leaks_in_outputs() -> None:
    prev = os.environ.get("COINGECKO_DEMO_API_KEY")
    os.environ["COINGECKO_DEMO_API_KEY"] = "CG-SECRET-DO-NOT-LEAK-999"
    try:
        client = CoinGeckoClient()
        _, headers, tier = client._market_base_and_headers()
        assert tier == "coingecko_demo"
        assert headers["x-cg-demo-api-key"] == "CG-SECRET-DO-NOT-LEAK-999"
        agent = SolTailAgent(coingecko=_StubCoinGecko(), solana_rpc=_StubSolanaRpc())  # type: ignore[arg-type]
        rep = agent.inspect_solana_token("JUP")
        serialized = json.dumps(rep)
        assert "CG-SECRET-DO-NOT-LEAK-999" not in serialized
    finally:
        if prev is None:
            os.environ.pop("COINGECKO_DEMO_API_KEY", None)
        else:
            os.environ["COINGECKO_DEMO_API_KEY"] = prev


def test_wsgi_endpoints_and_coingecko_attribution() -> None:
    agent = SolTailAgent(coingecko=_StubCoinGecko(), solana_rpc=_StubSolanaRpc())  # type: ignore[arg-type]
    app = create_app(agent)

    st, _, html = _call_wsgi(app, "GET", "/")
    assert st == "200 OK"
    assert b"Data by CoinGecko API" in html

    st_h, _, body_h = _call_wsgi(app, "GET", "/api/health")
    assert st_h == "200 OK"
    assert json.loads(body_h)["attribution"] == COINGECKO_ATTRIBUTION

    st_t, _, body_t = _call_wsgi(app, "GET", "/api/tools")
    assert st_t == "200 OK"
    assert len(json.loads(body_t)["tools"]) == len(TOOL_SCHEMAS) == 3

    st_tr, _, body_tr = _call_wsgi(app, "GET", "/api/trending", query="limit=1")
    assert st_tr == "200 OK"
    tr = json.loads(body_tr)
    assert tr["pools_count"] == 1
    assert tr["trending_pools"][0]["volume_to_liquidity_ratio"] == 30.0

    st_i, _, body_i = _call_wsgi(
        app,
        "POST",
        "/api/inspect",
        body=json.dumps({"mint_or_symbol": "JUP", "include_solana_rpc": True}).encode("utf-8"),
    )
    assert st_i == "200 OK"
    ins = json.loads(body_i)
    assert ins["token"]["symbol"] == "JUP"
    assert ins["forensics"]["holders_onchain"]["hhi_top20"] == 154.0
    assert COINGECKO_ATTRIBUTION in ins["memo_markdown"]

    st_bad, _, _ = _call_wsgi(
        app,
        "POST",
        "/api/inspect",
        body=json.dumps({"mint_or_symbol": "INVALID!"}).encode("utf-8"),
    )
    assert st_bad == "400 Bad Request"

    st_404, _, _ = _call_wsgi(app, "GET", "/does-not-exist")
    assert st_404 == "404 Not Found"
