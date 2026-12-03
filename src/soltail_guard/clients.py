"""Read-only HTTP clients for CoinGecko API (market + Solana onchain) and Solana RPC."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

BASE58_MINT_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

KNOWN_SOLANA_MINTS: dict[str, str] = {
    "JUP": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
    "BONK": "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
    "WIF": "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm",
    "RAY": "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R",
    "PYTH": "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3",
    "ORCA": "orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE",
    "WSOL": "So11111111111111111111111111111111111111112",
}


class DataSourceError(RuntimeError):
    """Raised when an upstream market or RPC request fails."""


def resolve_solana_mint(mint_or_symbol: str) -> str:
    """Resolve a known Solana symbol or validate a raw Base58 SPL token mint address."""
    if not isinstance(mint_or_symbol, str):
        raise ValueError("Solana mint or symbol must be a string.")
    cleaned = mint_or_symbol.strip()
    if not cleaned:
        raise ValueError("Solana mint or symbol cannot be empty.")
    upper = cleaned.upper()
    if upper in KNOWN_SOLANA_MINTS:
        return KNOWN_SOLANA_MINTS[upper]
    if not BASE58_MINT_RE.match(cleaned):
        raise ValueError(
            f"Invalid Solana SPL mint address '{cleaned}'. Provide a 32-44 char Base58 address "
            f"or one of: {', '.join(sorted(KNOWN_SOLANA_MINTS))}."
        )
    return cleaned


def _http_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    req_headers = {
        "Accept": "application/json",
        "User-Agent": "soltail-guard/0.1.0",
    }
    if headers:
        req_headers.update(headers)
    body = None
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        raise DataSourceError(f"HTTP {exc.code} fetching {url.split('?')[0]}") from exc
    except urllib.error.URLError as exc:
        raise DataSourceError(f"Network error fetching {url.split('?')[0]}: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise DataSourceError(f"Malformed JSON from {url.split('?')[0]}") from exc


@dataclass(frozen=True)
class CoinGeckoClient:
    """Client for CoinGecko market and Solana onchain DEX endpoints.

    Reads optional API keys exclusively from environment variables (`COINGECKO_PRO_API_KEY`
    or `COINGECKO_DEMO_API_KEY` / `COINGECKO_API_KEY`) and never exposes them in outputs.
    """

    timeout: float = 15.0

    def _market_base_and_headers(self) -> tuple[str, dict[str, str], str]:
        pro_key = os.environ.get("COINGECKO_PRO_API_KEY", "").strip()
        if pro_key:
            return (
                "https://pro-api.coingecko.com/api/v3",
                {"x-cg-pro-api-key": pro_key},
                "coingecko_pro",
            )
        demo_key = (
            os.environ.get("COINGECKO_DEMO_API_KEY", "").strip()
            or os.environ.get("COINGECKO_API_KEY", "").strip()
        )
        if demo_key:
            return (
                "https://api.coingecko.com/api/v3",
                {"x-cg-demo-api-key": demo_key},
                "coingecko_demo",
            )
        return ("https://api.coingecko.com/api/v3", {}, "coingecko_public")

    def _onchain_base_and_headers(self) -> tuple[str, dict[str, str], str]:
        pro_key = os.environ.get("COINGECKO_PRO_API_KEY", "").strip()
        if pro_key:
            return (
                "https://pro-api.coingecko.com/api/v3/onchain",
                {"x-cg-pro-api-key": pro_key},
                "coingecko_onchain_pro",
            )
        return (
            "https://api.geckoterminal.com/api/v2",
            {},
            "coingecko_onchain_public",
        )

    def fetch_sol_benchmark(self) -> dict[str, Any]:
        """Fetch live SOL/USD spot price, 24h volume, and 24h change from CoinGecko."""
        base, headers, tier = self._market_base_and_headers()
        url = (
            f"{base}/simple/price?ids=solana&vs_currencies=usd"
            "&include_24hr_vol=true&include_24hr_change=true"
        )
        data = _http_json(url, headers=headers, timeout=self.timeout)
        sol = data.get("solana") or {}
        return {
            "source_tier": tier,
            "endpoint": "/simple/price?ids=solana",
            "sol_price_usd": _safe_float(sol.get("usd")),
            "sol_24h_vol_usd": _safe_float(sol.get("usd_24h_vol")),
            "sol_24h_change_pct": _safe_float(sol.get("usd_24h_change")),
        }

    def fetch_solana_token(self, mint: str) -> dict[str, Any]:
        """Fetch Solana SPL token market & liquidity attributes via CoinGecko Onchain API."""
        mint_clean = resolve_solana_mint(mint)
        base, headers, tier = self._onchain_base_and_headers()
        url = f"{base}/networks/solana/tokens/{urllib.parse.quote(mint_clean)}"
        data = _http_json(url, headers=headers, timeout=self.timeout)
        attrs = (data.get("data") or {}).get("attributes") or {}
        if not attrs:
            raise DataSourceError(f"Token {mint_clean} not found on CoinGecko Solana onchain API.")
        return {
            "source_tier": tier,
            "endpoint": f"/networks/solana/tokens/{mint_clean}",
            "mint": mint_clean,
            "name": attrs.get("name") or "Unknown",
            "symbol": attrs.get("symbol") or "UNKNOWN",
            "decimals": attrs.get("decimals"),
            "coingecko_coin_id": attrs.get("coingecko_coin_id"),
            "price_usd": _safe_float(attrs.get("price_usd")),
            "fdv_usd": _safe_float(attrs.get("fdv_usd")),
            "market_cap_usd": _safe_float(attrs.get("market_cap_usd")),
            "total_reserve_usd": _safe_float(attrs.get("total_reserve_in_usd")),
            "volume_24h_usd": _safe_float((attrs.get("volume_usd") or {}).get("h24")),
            "gt_score": _safe_float(attrs.get("gt_score")),
        }

    def fetch_solana_token_pools(self, mint: str, limit: int = 5) -> list[dict[str, Any]]:
        """Fetch top Solana DEX pools for a token via CoinGecko Onchain API."""
        mint_clean = resolve_solana_mint(mint)
        base, headers, _ = self._onchain_base_and_headers()
        url = f"{base}/networks/solana/tokens/{urllib.parse.quote(mint_clean)}/pools?page=1"
        data = _http_json(url, headers=headers, timeout=self.timeout)
        pools_out: list[dict[str, Any]] = []
        for item in (data.get("data") or [])[: max(1, min(limit, 20))]:
            attrs = item.get("attributes") or {}
            rel_dex = ((item.get("relationships") or {}).get("dex") or {}).get("data") or {}
            txns_h24 = (attrs.get("transactions") or {}).get("h24") or {}
            price_chg = attrs.get("price_change_percentage") or {}
            vol_usd = attrs.get("volume_usd") or {}
            pools_out.append(
                {
                    "pool_address": attrs.get("address") or "",
                    "name": attrs.get("name") or "",
                    "dex": rel_dex.get("id") or "unknown",
                    "base_token_price_usd": _safe_float(attrs.get("base_token_price_usd")),
                    "reserve_usd": _safe_float(attrs.get("reserve_in_usd")),
                    "volume_24h_usd": _safe_float(vol_usd.get("h24")),
                    "price_change_24h_pct": _safe_float(price_chg.get("h24")),
                    "price_change_1h_pct": _safe_float(price_chg.get("h1")),
                    "buys_24h": int(txns_h24.get("buys") or 0),
                    "sells_24h": int(txns_h24.get("sells") or 0),
                    "buyers_24h": int(txns_h24.get("buyers") or 0),
                    "sellers_24h": int(txns_h24.get("sellers") or 0),
                }
            )
        return pools_out

    def fetch_trending_solana_pools(self, limit: int = 8) -> list[dict[str, Any]]:
        """Fetch currently trending long-tail Solana DEX pools via CoinGecko Onchain API."""
        base, headers, _ = self._onchain_base_and_headers()
        url = f"{base}/networks/solana/trending_pools?page=1"
        data = _http_json(url, headers=headers, timeout=self.timeout)
        out: list[dict[str, Any]] = []
        for item in (data.get("data") or [])[: max(1, min(limit, 20))]:
            attrs = item.get("attributes") or {}
            rels = item.get("relationships") or {}
            base_tok = ((rels.get("base_token") or {}).get("data") or {}).get("id") or ""
            base_mint = base_tok.replace("solana_", "") if base_tok.startswith("solana_") else base_tok
            dex_id = ((rels.get("dex") or {}).get("data") or {}).get("id") or "unknown"
            txns_h24 = (attrs.get("transactions") or {}).get("h24") or {}
            out.append(
                {
                    "pool_name": attrs.get("name") or "",
                    "pool_address": attrs.get("address") or "",
                    "base_mint": base_mint,
                    "dex": dex_id,
                    "price_usd": _safe_float(attrs.get("base_token_price_usd")),
                    "fdv_usd": _safe_float(attrs.get("fdv_usd")),
                    "reserve_usd": _safe_float(attrs.get("reserve_in_usd")),
                    "volume_24h_usd": _safe_float((attrs.get("volume_usd") or {}).get("h24")),
                    "price_change_24h_pct": _safe_float(
                        (attrs.get("price_change_percentage") or {}).get("h24")
                    ),
                    "buys_24h": int(txns_h24.get("buys") or 0),
                    "sells_24h": int(txns_h24.get("sells") or 0),
                }
            )
        return out


@dataclass(frozen=True)
class SolanaRpcClient:
    """Read-only Solana Mainnet JSON-RPC client for onchain supply and holder concentration."""

    rpc_url: str = ""
    timeout: float = 15.0

    def _candidate_endpoints(self) -> list[str]:
        custom = self.rpc_url.strip() or os.environ.get("SOLANA_RPC_URL", "").strip()
        if custom:
            return [custom]
        return [
            "https://api.mainnet-beta.solana.com",
            "https://solana-rpc.publicnode.com",
        ]

    def fetch_holder_concentration(self, mint: str) -> dict[str, Any]:
        """Query `getTokenSupply` and `getTokenLargestAccounts` directly on Solana Mainnet."""
        mint_clean = resolve_solana_mint(mint)
        last_err: Exception | None = None
        for endpoint in self._candidate_endpoints():
            try:
                supply_resp = _http_json(
                    endpoint,
                    payload={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "getTokenSupply",
                        "params": [mint_clean],
                    },
                    timeout=self.timeout,
                )
                if "error" in supply_resp:
                    raise DataSourceError(str(supply_resp["error"]))
                supply_val = (supply_resp.get("result") or {}).get("value") or {}
                total_ui = _safe_float(supply_val.get("uiAmountString") or supply_val.get("uiAmount"))

                largest_resp = _http_json(
                    endpoint,
                    payload={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "getTokenLargestAccounts",
                        "params": [mint_clean],
                    },
                    timeout=self.timeout,
                )
                if "error" in largest_resp:
                    raise DataSourceError(str(largest_resp["error"]))
                accounts = (largest_resp.get("result") or {}).get("value") or []
                top_balances = [
                    _safe_float(acc.get("uiAmountString") or acc.get("uiAmount"))
                    for acc in accounts[:20]
                ]
                top_balances = [b for b in top_balances if b is not None and b >= 0.0]

                return {
                    "rpc_endpoint": endpoint.split("?")[0],
                    "mint": mint_clean,
                    "total_supply_ui": total_ui,
                    "decimals": supply_val.get("decimals"),
                    "largest_accounts_count": len(top_balances),
                    "top_balances_ui": top_balances,
                }
            except DataSourceError as exc:
                last_err = exc
                continue
        raise DataSourceError(f"Solana RPC holder lookup failed across endpoints: {last_err}")


def _safe_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        out = float(val)
    except (TypeError, ValueError):
        return None
    if out != out or out in (float("inf"), float("-inf")):
        return None
    return out
