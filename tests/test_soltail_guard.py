"""Comprehensive unit, analytics, MCP JSON-RPC 2.0, and WSGI tests for SolTail Guard v1.0.0."""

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
    compute_ohlcv_metrics,
)
from soltail_guard.clients import (  # noqa: E402
    KNOWN_SOLANA_MINTS,
    CoinGeckoClient,
    resolve_solana_mint,
    validate_solana_wallet,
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
        sym = "BONK" if mint == KNOWN_SOLANA_MINTS["BONK"] else "JUP"
        return {
            "source_tier": "coingecko_onchain_public",
            "endpoint": f"/networks/solana/tokens/{mint}",
            "mint": mint,
            "name": "Bonk" if sym == "BONK" else "Jupiter",
            "symbol": sym,
            "decimals": 6,
            "coingecko_coin_id": "bonk" if sym == "BONK" else "jupiter-exchange-solana",
            "price_usd": 0.00002 if sym == "BONK" else 0.25,
            "fdv_usd": 1_500_000_000.0,
            "market_cap_usd": 350_000_000.0,
            "total_reserve_usd": 3_000_000.0,
            "volume_24h_usd": 12_000_000.0,
            "gt_score": 85.0,
        }

    def fetch_solana_tokens_multi(self, mints: list[str]) -> dict[str, dict[str, Any]]:
        return {
            m: {
                "mint": m,
                "symbol": "JUP",
                "price_usd": 0.25,
                "total_reserve_usd": 3_000_000.0,
            }
            for m in mints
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
            }
        ]

    def fetch_pool_ohlcv_24h(self, pool_address: str, limit: int = 24) -> list[dict[str, float]]:
        return [
            {"ts": 1796000000 + i * 3600, "open": 0.24, "high": 0.26, "low": 0.23, "close": 0.24 + (i % 3) * 0.005, "volume": 50000.0}
            for i in range(12)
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
    def fetch_mint_security(self, mint: str) -> dict[str, Any]:
        return {
            "rpc_endpoint": "https://api.mainnet-beta.solana.com",
            "mint": mint,
            "mint_authority": None,
            "freeze_authority": None,
            "is_initialized": True,
            "decimals": 6,
            "total_supply_ui": 1000.0,
            "mint_authority_revoked": True,
            "freeze_authority_revoked": True,
        }

    def fetch_holder_concentration(self, mint: str) -> dict[str, Any]:
        return {
            "rpc_endpoint": "https://api.mainnet-beta.solana.com",
            "mint": mint,
            "total_supply_ui": 1000.0,
            "decimals": 6,
            "largest_accounts_count": 5,
            "top_balances_ui": [100.0, 50.0, 40.0, 30.0, 20.0],
        }

    def fetch_wallet_holdings(self, wallet_address: str) -> dict[str, Any]:
        return {
            "rpc_endpoint": "https://api.mainnet-beta.solana.com",
            "wallet": wallet_address,
            "sol_balance": 10.0,
            "spl_holdings": [{"mint": KNOWN_SOLANA_MINTS["JUP"], "ui_amount": 4000.0}],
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


def test_resolve_mint_and_wallet_validation() -> None:
    assert resolve_solana_mint("jup") == KNOWN_SOLANA_MINTS["JUP"]
    assert validate_solana_wallet("vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg").startswith("vines1")
    for bad in ("", "0x1234", "invalid!mint", "short"):
        try:
            resolve_solana_mint(bad)
            raise AssertionError(f"Expected ValueError for {bad!r}")
        except ValueError:
            pass


def test_holder_hhi_and_ohlcv_metrics() -> None:
    m = compute_holder_metrics(1000.0, [100.0, 50.0, 40.0, 30.0, 20.0])
    assert m["top1_pct"] == 10.0 and m["hhi_top20"] == 154.0
    oh = compute_ohlcv_metrics([
        {"open": 1.0, "high": 1.1, "low": 0.95, "close": 1.0, "volume": 100.0},
        {"open": 1.0, "high": 1.05, "low": 0.75, "close": 0.8, "volume": 200.0},
        {"open": 0.8, "high": 0.9, "low": 0.78, "close": 0.85, "volume": 150.0},
    ])
    assert oh["available"] is True
    assert oh["max_drawdown_24h_pct"] == 20.0


def test_active_mint_and_freeze_authorities_trigger_high_risk() -> None:
    rep = compute_due_diligence_report(
        token_data={
            "mint": KNOWN_SOLANA_MINTS["BONK"],
            "name": "RugTail",
            "symbol": "RUG",
            "price_usd": 0.001,
            "fdv_usd": 100_000_000.0,
            "total_reserve_usd": 20_000.0,
            "volume_24h_usd": 800_000.0,
            "source_tier": "coingecko_onchain_public",
            "endpoint": "/networks/solana/tokens/x",
        },
        pools=[{"dex": "raydium", "base_token_price_usd": 0.001, "reserve_usd": 20_000.0, "price_change_24h_pct": 85.0, "buys_24h": 500, "sells_24h": 100}],
        sol_benchmark={"sol_price_usd": 70.0, "sol_24h_change_pct": -1.0, "source_tier": "coingecko_public"},
        solana_holders={"rpc_endpoint": "https://api.mainnet-beta.solana.com", "total_supply_ui": 100.0, "top_balances_ui": [50.0, 20.0]},
        mint_security={"rpc_endpoint": "https://api.mainnet-beta.solana.com", "mint_authority": "Auth111", "freeze_authority": "Freeze111", "mint_authority_revoked": False, "freeze_authority_revoked": False},
    )
    codes = {f["code"] for f in rep["assessment"]["flags"]}
    assert "ACTIVE_MINT_AUTHORITY" in codes
    assert "ACTIVE_FREEZE_AUTHORITY" in codes
    assert rep["assessment"]["risk_band"] == "HIGH_RISK_ALERT"
    assert len(rep["provenance"]["receipt_sha256"]) == 64


def test_api_key_never_leaks_in_outputs() -> None:
    prev = os.environ.get("COINGECKO_DEMO_API_KEY")
    os.environ["COINGECKO_DEMO_API_KEY"] = "CG-SECRET-DO-NOT-LEAK-999"
    try:
        client = CoinGeckoClient()
        _, headers, tier = client._market_base_and_headers()
        assert tier == "coingecko_demo" and headers["x-cg-demo-api-key"] == "CG-SECRET-DO-NOT-LEAK-999"
        agent = SolTailAgent(coingecko=_StubCoinGecko(), solana_rpc=_StubSolanaRpc())  # type: ignore[arg-type]
        assert "CG-SECRET-DO-NOT-LEAK-999" not in json.dumps(agent.inspect_solana_token("JUP"))
    finally:
        if prev is None:
            os.environ.pop("COINGECKO_DEMO_API_KEY", None)
        else:
            os.environ["COINGECKO_DEMO_API_KEY"] = prev


def test_wsgi_all_routes_agent_treasury_and_mcp_jsonrpc() -> None:
    agent = SolTailAgent(coingecko=_StubCoinGecko(), solana_rpc=_StubSolanaRpc())  # type: ignore[arg-type]
    app = create_app(agent)

    st, _, html = _call_wsgi(app, "GET", "/")
    assert st == "200 OK" and b"Data by CoinGecko API" in html and b"POST /api/mcp" in html

    st_t, _, body_t = _call_wsgi(app, "GET", "/api/tools")
    assert st_t == "200 OK" and len(json.loads(body_t)["tools"]) == len(TOOL_SCHEMAS) == 4

    st_i, _, body_i = _call_wsgi(app, "POST", "/api/inspect", json.dumps({"mint_or_symbol": "JUP"}).encode())
    ins = json.loads(body_i)
    assert st_i == "200 OK" and ins["forensics"]["mint_security"]["mint_authority_revoked"] is True
    assert len(ins["execution_trace"]) == 5

    st_c, _, body_c = _call_wsgi(app, "POST", "/api/compare", json.dumps({"mint_a": "JUP", "mint_b": "BONK"}).encode())
    assert st_c == "200 OK" and json.loads(body_c)["attribution"] == COINGECKO_ATTRIBUTION

    st_tr, _, body_tr = _call_wsgi(
        app, "POST", "/api/treasury",
        json.dumps({"wallet_address": "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg"}).encode(),
    )
    tr = json.loads(body_tr)
    assert st_tr == "200 OK" and tr["total_value_usd"] == 1700.0 and tr["positions_count"] == 2

    st_a, _, body_a = _call_wsgi(app, "POST", "/api/agent", json.dumps({"prompt": "Compare JUP vs BONK"}).encode())
    assert st_a == "200 OK" and json.loads(body_a)["intent"] == "compare_solana_tokens"

    st_m1, _, body_m1 = _call_wsgi(app, "POST", "/api/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode())
    assert st_m1 == "200 OK" and len(json.loads(body_m1)["result"]["tools"]) == 4

    st_m2, _, body_m2 = _call_wsgi(
        app, "POST", "/api/mcp",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "inspect_solana_token", "arguments": {"mint_or_symbol": "JUP"}}}).encode(),
    )
    assert st_m2 == "200 OK" and json.loads(body_m2)["result"]["content"][0]["json"]["token"]["symbol"] == "JUP"
