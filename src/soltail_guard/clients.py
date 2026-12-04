"""Read-only HTTP clients for CoinGecko API (market + Solana onchain + OHLCV) and Solana RPC."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

_SOL_BENCHMARK_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_SOL_CACHE_TTL_SEC = 60.0
_GET_RESPONSE_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_GET_CACHE_TTL_SEC = 45.0

BASE58_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
LAMPORTS_PER_SOL = 1_000_000_000.0

KNOWN_SOLANA_MINTS: dict[str, str] = {
    "JUP": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
    "BONK": "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
    "WIF": "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm",
    "RAY": "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R",
    "PYTH": "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3",
    "ORCA": "orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE",
    "USDC": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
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
    if not BASE58_ADDR_RE.match(cleaned):
        raise ValueError(
            f"Invalid Solana SPL mint address '{cleaned}'. Provide a 32-44 char Base58 address "
            f"or one of: {', '.join(sorted(KNOWN_SOLANA_MINTS))}."
        )
    return cleaned


def validate_solana_wallet(address: str) -> str:
    """Validate a Base58 Solana wallet or Squads multisig public key."""
    if not isinstance(address, str) or not BASE58_ADDR_RE.match(address.strip()):
        raise ValueError("Invalid Solana wallet address. Provide a 32-44 char Base58 public key.")
    return address.strip()


def _http_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    now = time.monotonic()
    if payload is None:
        cached = _GET_RESPONSE_CACHE.get(url)
        if cached is not None and (now - cached[0]) < _GET_CACHE_TTL_SEC:
            return cached[1]
    req_headers = {
        "Accept": "application/json",
        "User-Agent": "soltail-guard/1.0.0",
    }
    if headers:
        req_headers.update(headers)
    body = None
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")

    last_exc: Exception | None = None
    for attempt in range(2):
        req = urllib.request.Request(url, data=body, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                parsed = json.loads(raw)
                if payload is None:
                    if len(_GET_RESPONSE_CACHE) > 128:
                        _GET_RESPONSE_CACHE.clear()
                    _GET_RESPONSE_CACHE[url] = (time.monotonic(), parsed)
                return parsed
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code == 429 and attempt == 0:
                time.sleep(1.5)
                continue
            raise DataSourceError(f"HTTP {exc.code} fetching {url.split('?')[0]}") from exc
        except urllib.error.URLError as exc:
            raise DataSourceError(f"Network error fetching {url.split('?')[0]}: {exc.reason}") from exc
        except json.JSONDecodeError as exc:
            raise DataSourceError(f"Malformed JSON from {url.split('?')[0]}") from exc
    raise DataSourceError(f"Upstream request failed for {url.split('?')[0]}: {last_exc}")


@dataclass(frozen=True)
class CoinGeckoClient:
    """Client for CoinGecko market, Solana onchain DEX pools, and OHLCV endpoints.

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
        """Fetch live SOL/USD spot price, 24h volume, and 24h change with 60s cache & onchain fallback."""
        now = time.monotonic()
        cached = _SOL_BENCHMARK_CACHE.get("data")
        if cached is not None and (now - float(_SOL_BENCHMARK_CACHE.get("ts", 0.0))) < _SOL_CACHE_TTL_SEC:
            return dict(cached)

        base, headers, tier = self._market_base_and_headers()
        url = (
            f"{base}/simple/price?ids=solana&vs_currencies=usd"
            "&include_24hr_vol=true&include_24hr_change=true"
        )
        try:
            data = _http_json(url, headers=headers, timeout=self.timeout)
            sol = data.get("solana") or {}
            result = {
                "source_tier": tier,
                "endpoint": "/simple/price?ids=solana",
                "sol_price_usd": _safe_float(sol.get("usd")),
                "sol_24h_vol_usd": _safe_float(sol.get("usd_24h_vol")),
                "sol_24h_change_pct": _safe_float(sol.get("usd_24h_change")),
            }
            if result["sol_price_usd"] is not None:
                _SOL_BENCHMARK_CACHE["ts"] = now
                _SOL_BENCHMARK_CACHE["data"] = result
                return dict(result)
        except DataSourceError:
            pass

        # Resilient fallback: query WSOL on CoinGecko Onchain API (higher burst limit on shared serverless IPs)
        on_base, on_headers, on_tier = self._onchain_base_and_headers()
        wsol = KNOWN_SOLANA_MINTS["WSOL"]
        tok_data = _http_json(f"{on_base}/networks/solana/tokens/{wsol}", headers=on_headers, timeout=self.timeout)
        attrs = (tok_data.get("data") or {}).get("attributes") or {}
        pools_data = _http_json(f"{on_base}/networks/solana/tokens/{wsol}/pools?page=1", headers=on_headers, timeout=self.timeout)
        first_pool = ((pools_data.get("data") or [{}])[0]).get("attributes") or {}
        chg_24h = _safe_float((first_pool.get("price_change_percentage") or {}).get("h24"))
        result = {
            "source_tier": f"{on_tier}_wsol_fallback",
            "endpoint": f"/networks/solana/tokens/{wsol}",
            "sol_price_usd": _safe_float(attrs.get("price_usd")),
            "sol_24h_vol_usd": _safe_float((attrs.get("volume_usd") or {}).get("h24")),
            "sol_24h_change_pct": chg_24h,
        }
        _SOL_BENCHMARK_CACHE["ts"] = now
        _SOL_BENCHMARK_CACHE["data"] = result
        return dict(result)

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

    def fetch_solana_tokens_multi(self, mints: list[str]) -> dict[str, dict[str, Any]]:
        """Batch-fetch up to 30 Solana SPL tokens from CoinGecko Onchain API in one call."""
        clean = [resolve_solana_mint(m) for m in mints[:30]]
        if not clean:
            return {}
        base, headers, tier = self._onchain_base_and_headers()
        joined = ",".join(urllib.parse.quote(m) for m in clean)
        url = f"{base}/networks/solana/tokens/multi/{joined}"
        data = _http_json(url, headers=headers, timeout=self.timeout)
        out: dict[str, dict[str, Any]] = {}
        for item in data.get("data") or []:
            attrs = item.get("attributes") or {}
            addr = attrs.get("address") or ""
            if addr:
                out[addr] = {
                    "source_tier": tier,
                    "mint": addr,
                    "name": attrs.get("name") or "Unknown",
                    "symbol": attrs.get("symbol") or addr[:6],
                    "price_usd": _safe_float(attrs.get("price_usd")),
                    "fdv_usd": _safe_float(attrs.get("fdv_usd")),
                    "total_reserve_usd": _safe_float(attrs.get("total_reserve_in_usd")),
                    "volume_24h_usd": _safe_float((attrs.get("volume_usd") or {}).get("h24")),
                }
        return out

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
                    "price_change_6h_pct": _safe_float(price_chg.get("h6")),
                    "price_change_1h_pct": _safe_float(price_chg.get("h1")),
                    "buys_24h": int(txns_h24.get("buys") or 0),
                    "sells_24h": int(txns_h24.get("sells") or 0),
                    "buyers_24h": int(txns_h24.get("buyers") or 0),
                    "sellers_24h": int(txns_h24.get("sellers") or 0),
                }
            )
        return pools_out

    def fetch_pool_ohlcv_24h(self, pool_address: str, limit: int = 24) -> list[dict[str, float]]:
        """Fetch hourly OHLCV candles for a Solana pool via CoinGecko Onchain API."""
        if not pool_address or not BASE58_ADDR_RE.match(pool_address):
            return []
        base, headers, _ = self._onchain_base_and_headers()
        url = (
            f"{base}/networks/solana/pools/{urllib.parse.quote(pool_address)}"
            f"/ohlcv/hour?aggregate=1&limit={max(2, min(limit, 48))}"
        )
        data = _http_json(url, headers=headers, timeout=self.timeout)
        raw_list = ((data.get("data") or {}).get("attributes") or {}).get("ohlcv_list") or []
        candles: list[dict[str, float]] = []
        for row in reversed(raw_list):
            if isinstance(row, list) and len(row) >= 6:
                candles.append(
                    {
                        "ts": int(row[0]),
                        "open": float(row[1]),
                        "high": float(row[2]),
                        "low": float(row[3]),
                        "close": float(row[4]),
                        "volume": float(row[5]),
                    }
                )
        return candles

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
    """Read-only Solana Mainnet JSON-RPC client for mint security, holders, and wallet balances."""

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

    def _rpc_call(self, method: str, params: list[Any]) -> tuple[str, dict[str, Any]]:
        last_err: Exception | None = None
        for endpoint in self._candidate_endpoints():
            try:
                resp = _http_json(
                    endpoint,
                    payload={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                    timeout=self.timeout,
                )
                if "error" in resp:
                    raise DataSourceError(str(resp["error"]))
                return endpoint.split("?")[0], resp
            except DataSourceError as exc:
                last_err = exc
                continue
        raise DataSourceError(f"Solana RPC {method} failed across endpoints: {last_err}")

    def fetch_mint_security(self, mint: str) -> dict[str, Any]:
        """Inspect SPL mint account on Solana Mainnet for mintAuthority and freezeAuthority."""
        mint_clean = resolve_solana_mint(mint)
        endpoint, resp = self._rpc_call("getAccountInfo", [mint_clean, {"encoding": "jsonParsed"}])
        value = (resp.get("result") or {}).get("value") or {}
        info = ((value.get("data") or {}).get("parsed") or {}).get("info") or {}
        supply_raw = info.get("supply")
        decimals = info.get("decimals")
        total_ui = None
        if supply_raw is not None and isinstance(decimals, int):
            try:
                total_ui = int(supply_raw) / (10 ** decimals)
            except (TypeError, ValueError):
                total_ui = None
        return {
            "rpc_endpoint": endpoint,
            "mint": mint_clean,
            "mint_authority": info.get("mintAuthority"),
            "freeze_authority": info.get("freezeAuthority"),
            "is_initialized": bool(info.get("isInitialized", False)),
            "decimals": decimals,
            "total_supply_ui": total_ui,
            "mint_authority_revoked": info.get("mintAuthority") is None,
            "freeze_authority_revoked": info.get("freezeAuthority") is None,
        }

    def fetch_holder_concentration(self, mint: str) -> dict[str, Any]:
        """Query `getTokenSupply` and `getTokenLargestAccounts` directly on Solana Mainnet."""
        mint_clean = resolve_solana_mint(mint)
        endpoint, supply_resp = self._rpc_call("getTokenSupply", [mint_clean])
        supply_val = (supply_resp.get("result") or {}).get("value") or {}
        total_ui = _safe_float(supply_val.get("uiAmountString") or supply_val.get("uiAmount"))

        _, largest_resp = self._rpc_call("getTokenLargestAccounts", [mint_clean])
        accounts = (largest_resp.get("result") or {}).get("value") or []
        top_balances = [
            _safe_float(acc.get("uiAmountString") or acc.get("uiAmount"))
            for acc in accounts[:20]
        ]
        top_balances = [b for b in top_balances if b is not None and b >= 0.0]

        return {
            "rpc_endpoint": endpoint,
            "mint": mint_clean,
            "total_supply_ui": total_ui,
            "decimals": supply_val.get("decimals"),
            "largest_accounts_count": len(top_balances),
            "top_balances_ui": top_balances,
        }

    def fetch_wallet_holdings(self, wallet_address: str) -> dict[str, Any]:
        """Query SOL balance and all non-zero SPL token balances for a Solana wallet/treasury."""
        wallet = validate_solana_wallet(wallet_address)
        endpoint, bal_resp = self._rpc_call("getBalance", [wallet])
        lamports = int(((bal_resp.get("result") or {}).get("value")) or 0)
        sol_balance = lamports / LAMPORTS_PER_SOL

        _, tok_resp = self._rpc_call(
            "getTokenAccountsByOwner",
            [wallet, {"programId": TOKEN_PROGRAM_ID}, {"encoding": "jsonParsed"}],
        )
        spl_holdings: list[dict[str, Any]] = []
        for item in (tok_resp.get("result") or {}).get("value") or []:
            info = (((item.get("account") or {}).get("data") or {}).get("parsed") or {}).get("info") or {}
            tok_amt = info.get("tokenAmount") or {}
            ui_amt = _safe_float(tok_amt.get("uiAmountString") or tok_amt.get("uiAmount"))
            mint = info.get("mint") or ""
            if mint and ui_amt and ui_amt > 0.0:
                spl_holdings.append({"mint": mint, "ui_amount": ui_amt})

        return {
            "rpc_endpoint": endpoint,
            "wallet": wallet,
            "sol_balance": round(sol_balance, 6),
            "spl_holdings": spl_holdings[:30],
        }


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
