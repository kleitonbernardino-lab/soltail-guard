"""Read-only HTTP clients for CoinGecko API (Pro/Demo/Onchain), Solana RPC (Token-2022 + 2nd-hop BPF), and Jupiter Quote v1."""

from __future__ import annotations

import hashlib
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

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {ch: i for i, ch in enumerate(BASE58_ALPHABET)}
BASE58_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
BPF_LOADER_UPGRADEABLE_ID = "BPFLoaderUpgradeab1e11111111111111111111111"
SQUADS_V4_PROGRAM_ID = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"
SYSTEM_PROGRAM_ID = "11111111111111111111111111111111"
MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
LAMPORTS_PER_SOL = 1_000_000_000.0

LIQUIDITY_EVENTS_SUPPORTED_DEXES = frozenset({"pumpswap", "meteora-damm-v2"})

KNOWN_SOLANA_MINTS: dict[str, str] = {
    "JUP": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
    "BONK": "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
    "WIF": "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm",
    "RAY": "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R",
    "PYTH": "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3",
    "ORCA": "orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE",
    "USDC": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "USDT": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
    "PYUSD": "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo",
    "WSOL": "So11111111111111111111111111111111111111112",
}

# Ed25519 curve constants for exact Solana PDA off-curve derivation
_ED25519_P = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


class DataSourceError(RuntimeError):
    """Raised when an upstream market, quote, or RPC request fails."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def base58_decode(text: str) -> bytes:
    """Decode a Base58 string to raw bytes."""
    num = 0
    for ch in text:
        idx = BASE58_INDEX.get(ch)
        if idx is None:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    pad = len(text) - len(text.lstrip("1"))
    return (b"\x00" * pad) + raw


def base58_encode(data: bytes) -> str:
    """Encode raw bytes to a Base58 string."""
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    pad = len(data) - len(data.lstrip(b"\x00"))
    return ("1" * pad) + "".join(reversed(chars))


def _is_on_ed25519_curve(point32: bytes) -> bool:
    """Exact RFC 8032 compressed Edwards point decompression check."""
    if len(point32) != 32:
        return False
    y = int.from_bytes(point32, "little") & ((1 << 255) - 1)
    if y >= _ED25519_P:
        return False
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    if v == 0:
        return False
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    return (x * x - x2) % _ED25519_P == 0


def find_program_address(seeds: list[bytes], program_id: str) -> tuple[str, int]:
    """Derive a canonical Solana Program Derived Address (off-curve Ed25519)."""
    prog_bytes = base58_decode(program_id)
    if len(prog_bytes) != 32:
        raise ValueError(f"Program ID must decode to 32 bytes: {program_id}")
    for bump in range(255, -1, -1):
        h = hashlib.sha256()
        for seed in seeds:
            h.update(seed)
        h.update(bytes([bump]))
        h.update(prog_bytes)
        h.update(b"ProgramDerivedAddress")
        candidate = h.digest()
        if not _is_on_ed25519_curve(candidate):
            return base58_encode(candidate), bump
    raise RuntimeError("Unable to find off-curve Solana PDA")


def resolve_solana_mint(mint_or_symbol: str) -> str:
    """Resolve a known Solana symbol or validate a raw Base58 SPL/Token-2022 mint address."""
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
            f"Invalid Solana mint address '{cleaned}'. Provide a 32-44 char Base58 address "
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
        "User-Agent": "soltail-guard/2.0.0",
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
                    if len(_GET_RESPONSE_CACHE) > 256:
                        _GET_RESPONSE_CACHE.clear()
                    _GET_RESPONSE_CACHE[url] = (time.monotonic(), parsed)
                return parsed
        except urllib.error.HTTPError as exc:
            last_exc = exc
            # Never retry 400/401/403/404: 4xx errors consume RPM quota on CoinGecko
            if exc.code in (400, 401, 403, 404):
                raise DataSourceError(
                    f"HTTP {exc.code} fetching {url.split('?')[0]}", status_code=exc.code
                ) from exc
            if exc.code in (429, 502, 503, 504) and attempt == 0:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                wait_sec = 1.5
                if retry_after:
                    try:
                        wait_sec = min(4.0, max(0.5, float(retry_after)))
                    except ValueError:
                        wait_sec = 1.5
                time.sleep(wait_sec)
                continue
            raise DataSourceError(
                f"HTTP {exc.code} fetching {url.split('?')[0]}", status_code=exc.code
            ) from exc
        except urllib.error.URLError as exc:
            raise DataSourceError(f"Network error fetching {url.split('?')[0]}: {exc.reason}") from exc
        except json.JSONDecodeError as exc:
            raise DataSourceError(f"Malformed JSON from {url.split('?')[0]}") from exc
    raise DataSourceError(f"Upstream request failed for {url.split('?')[0]}: {last_exc}")


@dataclass(frozen=True)
class CoinGeckoClient:
    """Client for CoinGecko market & Solana onchain API with Pro/Analyst, Demo, and public routing."""

    timeout: float = 15.0

    def has_pro_key(self) -> bool:
        return bool(os.environ.get("COINGECKO_PRO_API_KEY", "").strip())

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
        """Fetch live SOL/USD spot price, 24h volume, and 24h change with 60s cache & WSOL fallback."""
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

        on_base, on_headers, on_tier = self._onchain_base_and_headers()
        wsol = KNOWN_SOLANA_MINTS["WSOL"]
        tok_data = _http_json(f"{on_base}/networks/solana/tokens/{wsol}", headers=on_headers, timeout=self.timeout)
        attrs = (tok_data.get("data") or {}).get("attributes") or {}
        pools_data = _http_json(
            f"{on_base}/networks/solana/tokens/{wsol}/pools?page=1", headers=on_headers, timeout=self.timeout
        )
        first_pool = ((pools_data.get("data") or [{}])[0]).get("attributes") or {}
        result = {
            "source_tier": f"{on_tier}_wsol_fallback",
            "endpoint": f"/networks/solana/tokens/{wsol}",
            "sol_price_usd": _safe_float(attrs.get("price_usd")),
            "sol_24h_vol_usd": _safe_float((attrs.get("volume_usd") or {}).get("h24")),
            "sol_24h_change_pct": _safe_float((first_pool.get("price_change_percentage") or {}).get("h24")),
        }
        _SOL_BENCHMARK_CACHE["ts"] = now
        _SOL_BENCHMARK_CACHE["data"] = result
        return dict(result)

    def fetch_solana_token(self, mint: str) -> dict[str, Any]:
        """Fetch Solana token attributes via CoinGecko Onchain API (preserving market_cap_usd=None)."""
        mint_clean = resolve_solana_mint(mint)
        base, headers, tier = self._onchain_base_and_headers()
        url = (
            f"{base}/networks/solana/tokens/{urllib.parse.quote(mint_clean)}"
            "?include=top_pools&include_composition=true"
        )
        data = _http_json(url, headers=headers, timeout=self.timeout)
        attrs = (data.get("data") or {}).get("attributes") or {}
        if not attrs:
            raise DataSourceError(f"Token {mint_clean} not found on CoinGecko Solana onchain API.")

        # Extract quote_token_liquidity_usd and launchpad_details from included top_pools if present
        included_pools = [x for x in (data.get("included") or []) if x.get("type") == "pool"]
        top_quote_liq = None
        launchpad_details = None
        if included_pools:
            p0_attrs = included_pools[0].get("attributes") or {}
            top_quote_liq = _safe_float(p0_attrs.get("quote_token_liquidity_usd"))
            launchpad_details = p0_attrs.get("launchpad_details")

        return {
            "source_tier": tier,
            "endpoint": f"/networks/solana/tokens/{mint_clean}?include=top_pools&include_composition=true",
            "mint": mint_clean,
            "name": attrs.get("name") or "Unknown",
            "symbol": attrs.get("symbol") or "UNKNOWN",
            "decimals": attrs.get("decimals"),
            "coingecko_coin_id": attrs.get("coingecko_coin_id"),
            "price_usd": _safe_float(attrs.get("price_usd")),
            "fdv_usd": _safe_float(attrs.get("fdv_usd")),
            # CRITICAL: NEVER silently replace market_cap_usd=None with fdv_usd
            "market_cap_usd": _safe_float(attrs.get("market_cap_usd")),
            "total_reserve_usd": _safe_float(attrs.get("total_reserve_in_usd")),
            "top_pool_quote_liquidity_usd": top_quote_liq,
            "launchpad_details": launchpad_details,
            "volume_24h_usd": _safe_float((attrs.get("volume_usd") or {}).get("h24")),
            "gt_score": _safe_float(attrs.get("gt_score")),
        }

    def fetch_solana_token_info(self, mint: str) -> dict[str, Any]:
        """Fetch /tokens/{mint}/info for gt_score_details, gt_verified, and holder distribution."""
        mint_clean = resolve_solana_mint(mint)
        base, headers, tier = self._onchain_base_and_headers()
        url = f"{base}/networks/solana/tokens/{urllib.parse.quote(mint_clean)}/info"
        data = _http_json(url, headers=headers, timeout=self.timeout)
        attrs = (data.get("data") or {}).get("attributes") or {}
        holders = attrs.get("holders") or {}
        dist = holders.get("distribution_percentage") or {}
        return {
            "source_tier": tier,
            "endpoint": f"/networks/solana/tokens/{mint_clean}/info",
            "gt_score": _safe_float(attrs.get("gt_score")),
            "gt_score_details": attrs.get("gt_score_details") or {},
            "gt_verified": bool(attrs.get("gt_verified", False)),
            "is_honeypot": attrs.get("is_honeypot"),
            "mint_authority_cg": attrs.get("mint_authority"),
            "freeze_authority_cg": attrs.get("freeze_authority"),
            "holders_count": holders.get("count"),
            "holders_distribution_pct": {
                "top_10": _safe_float(dist.get("top_10")),
                "11_20": _safe_float(dist.get("11_20")),
                "21_40": _safe_float(dist.get("21_40")),
                "rest": _safe_float(dist.get("rest")),
            },
            "websites": attrs.get("websites") or [],
            "categories": attrs.get("categories") or [],
        }

    def fetch_solana_top_holders(self, mint: str, limit: int = 40) -> dict[str, Any]:
        """Fetch Analyst+ /tokens/{mint}/top_holders with wallet_tag metadata."""
        mint_clean = resolve_solana_mint(mint)
        if not self.has_pro_key():
            return {
                "available": False,
                "reason": "requires_analyst_tier",
                "endpoint": f"/networks/solana/tokens/{mint_clean}/top_holders",
                "holders": [],
            }
        base, headers, tier = self._onchain_base_and_headers()
        url = f"{base}/networks/solana/tokens/{urllib.parse.quote(mint_clean)}/top_holders?holders={min(40, max(10, limit))}"
        data = _http_json(url, headers=headers, timeout=self.timeout)
        raw_holders = ((data.get("data") or {}).get("attributes") or {}).get("holders") or []
        parsed: list[dict[str, Any]] = []
        for h in raw_holders[:40]:
            parsed.append(
                {
                    "address": h.get("address") or "",
                    "label": h.get("label") or "",
                    "wallet_tag": h.get("wallet_tag") or h.get("tag") or "",
                    "percentage": _safe_float(h.get("percentage")),
                    "amount": _safe_float(h.get("amount")),
                    "value_usd": _safe_float(h.get("value")),
                }
            )
        return {
            "available": True,
            "source_tier": tier,
            "endpoint": f"/networks/solana/tokens/{mint_clean}/top_holders",
            "holders_count": len(parsed),
            "holders": parsed,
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
                    "market_cap_usd": _safe_float(attrs.get("market_cap_usd")),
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
                    "pool_created_at": attrs.get("pool_created_at"),
                    "base_token_price_usd": _safe_float(attrs.get("base_token_price_usd")),
                    "reserve_usd": _safe_float(attrs.get("reserve_in_usd")),
                    "quote_token_liquidity_usd": _safe_float(attrs.get("quote_token_liquidity_usd")),
                    "launchpad_details": attrs.get("launchpad_details"),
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

    def fetch_pool_trades(self, pool_address: str) -> dict[str, Any]:
        """Fetch pool trades (/trades/range on Analyst+ with fallback to /trades) for descriptive behavioral telemetry."""
        if not pool_address or not BASE58_ADDR_RE.match(pool_address):
            return {"available": False, "trades_count": 0}
        base, headers, tier = self._onchain_base_and_headers()
        endpoint_used = f"/networks/solana/pools/{pool_address}/trades"
        data: dict[str, Any] | None = None
        if self.has_pro_key():
            now_ts = int(time.time())
            range_ep = f"/networks/solana/pools/{urllib.parse.quote(pool_address)}/trades/range?from={now_ts - 86400}&to={now_ts}"
            try:
                data = _http_json(f"{base}{range_ep}", headers=headers, timeout=self.timeout)
                endpoint_used = f"/networks/solana/pools/{pool_address}/trades/range"
            except DataSourceError:
                data = None
        if data is None:
            url = f"{base}/networks/solana/pools/{urllib.parse.quote(pool_address)}/trades"
            data = _http_json(url, headers=headers, timeout=self.timeout)
        items = data.get("data") or []
        traders: set[str] = set()
        anomalous_count = 0
        buys = 0
        sells = 0
        for item in items:
            attrs = item.get("attributes") or {}
            wallet = attrs.get("tx_from_address") or ""
            if wallet:
                traders.add(wallet)
            kind = str(attrs.get("kind") or "").lower()
            if kind == "buy":
                buys += 1
            elif kind == "sell":
                sells += 1
            if bool(attrs.get("anomalous")) or bool(attrs.get("is_anomalous")):
                anomalous_count += 1
        n = len(items)
        return {
            "available": n > 0,
            "source_tier": tier,
            "endpoint": endpoint_used,
            "trades_count": n,
            "unique_traders": len(traders),
            "buys_sample": buys,
            "sells_sample": sells,
            "anomalous_count": anomalous_count,
            "anomalous_ratio_pct": round((anomalous_count / n) * 100.0, 2) if n > 0 else None,
        }

    def fetch_coin_contract_metadata(self, mint: str) -> dict[str, Any]:
        """Fetch CoinGecko main /coins/solana/contract/{mint} metadata (categories, official links, ATH/ATL)."""
        mint_clean = resolve_solana_mint(mint)
        base, headers, tier = self._market_base_and_headers()
        url = f"{base}/coins/solana/contract/{urllib.parse.quote(mint_clean)}"
        data = _http_json(url, headers=headers, timeout=self.timeout)
        mkt = data.get("market_data") or {}
        return {
            "available": bool(data.get("id")),
            "source_tier": tier,
            "endpoint": f"/coins/solana/contract/{mint_clean}",
            "coin_id": data.get("id"),
            "categories": (data.get("categories") or [])[:8],
            "ath_usd": _safe_float((mkt.get("ath") or {}).get("usd")),
            "atl_usd": _safe_float((mkt.get("atl") or {}).get("usd")),
            "price_change_30d_pct": _safe_float(mkt.get("price_change_percentage_30d")),
            "homepage": ((data.get("links") or {}).get("homepage") or [""])[0],
        }

    @staticmethod
    def build_ws_g5_pool_stats_spec(pool_address: str) -> dict[str, Any]:
        """Build CoinGecko WebSocket G5 (OnchainPoolStats) subscription payload (0.1 credits/msg, Analyst+)."""
        return {
            "ws_url": "wss://stream.coingecko.com/v1",
            "channel": "OnchainPoolStats",
            "credit_cost_per_msg": 0.1,
            "subscribe_frame": {
                "command": "subscribe",
                "identifier": json.dumps(
                    {"channel": "OnchainPoolStats", "network": "solana", "pool_address": pool_address},
                    separators=(",", ":"),
                ),
            },
        }

    def fetch_pool_liquidity_events(self, pool_address: str, dex_id: str) -> dict[str, Any]:
        """Fetch CoinGecko pool liquidity_events ONLY for supported DEXs (pumpswap, meteora-damm-v2)."""
        dex_norm = (dex_id or "").strip().lower()
        if dex_norm not in LIQUIDITY_EVENTS_SUPPORTED_DEXES:
            return {
                "available": False,
                "supported": False,
                "dex": dex_norm,
                "reason": "dex_not_supported_by_liquidity_events",
                "events_count": 0,
                "adds_count": 0,
                "removes_count": 0,
            }
        if not pool_address or not BASE58_ADDR_RE.match(pool_address):
            return {"available": False, "supported": True, "dex": dex_norm, "reason": "invalid_pool"}
        if not self.has_pro_key():
            return {
                "available": False,
                "supported": True,
                "dex": dex_norm,
                "reason": "requires_analyst_tier",
                "events_count": 0,
                "adds_count": 0,
                "removes_count": 0,
            }
        base, headers, tier = self._onchain_base_and_headers()
        url = f"{base}/networks/solana/pools/{urllib.parse.quote(pool_address)}/liquidity_events"
        data = _http_json(url, headers=headers, timeout=self.timeout)
        items = data.get("data") or []
        adds = 0
        removes = 0
        for item in items:
            kind = str((item.get("attributes") or {}).get("kind") or "").lower()
            if "add" in kind or "deposit" in kind:
                adds += 1
            elif "remove" in kind or "withdraw" in kind:
                removes += 1
        return {
            "available": True,
            "supported": True,
            "source_tier": tier,
            "endpoint": f"/networks/solana/pools/{pool_address}/liquidity_events",
            "dex": dex_norm,
            "events_count": len(items),
            "adds_count": adds,
            "removes_count": removes,
        }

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
        return self._parse_pool_list(data.get("data") or [], limit=limit)

    def fetch_megafilter_pools(self, *, checks: str = "good_gt_score", limit: int = 8) -> list[dict[str, Any]]:
        """Query CoinGecko Onchain /pools/megafilter (Analyst+) with graceful fallback to trending_pools."""
        if self.has_pro_key():
            base, headers, _ = self._onchain_base_and_headers()
            url = f"{base}/pools/megafilter?networks=solana&checks={urllib.parse.quote(checks)}&page=1"
            try:
                data = _http_json(url, headers=headers, timeout=self.timeout)
                parsed = self._parse_pool_list(data.get("data") or [], limit=limit)
                if parsed:
                    return parsed
            except DataSourceError:
                pass
        return self.fetch_trending_solana_pools(limit=limit)

    @staticmethod
    def _parse_pool_list(items: list[dict[str, Any]], *, limit: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in items[: max(1, min(limit, 20))]:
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
    """Read-only Solana Mainnet JSON-RPC client for Token-2022, 2nd-hop BPF, Squads v4, holders, and wallets."""

    rpc_url: str = ""
    timeout: float = 15.0

    def _candidate_endpoints(self) -> list[str]:
        custom = self.rpc_url.strip() or os.environ.get("SOLANA_RPC_URL", "").strip()
        if custom:
            return [custom, "https://api.mainnet-beta.solana.com"]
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

    def _classify_authority_governance(self, authority: str | None) -> dict[str, Any] | None:
        """Inspect an active authority account to distinguish Squads v4 multisig/vault PDA vs EOA vs Program."""
        if not authority or not BASE58_ADDR_RE.match(authority):
            return None
        try:
            _, resp = self._rpc_call("getAccountInfo", [authority, {"encoding": "jsonParsed", "commitment": "finalized"}])
            val = (resp.get("result") or {}).get("value")
            if val is None:
                return {"address": authority, "kind": "EOA_OR_UNFUNDED", "owner": SYSTEM_PROGRAM_ID, "executable": False}
            owner = val.get("owner") or ""
            executable = bool(val.get("executable", False))
            if owner == SQUADS_V4_PROGRAM_ID:
                kind = "SQUADS_V4_MULTISIG_OR_VAULT"
            elif owner == SYSTEM_PROGRAM_ID:
                kind = "EOA"
            elif executable or owner == BPF_LOADER_UPGRADEABLE_ID:
                kind = "PROGRAM_EXECUTABLE"
            else:
                kind = "PDA_OR_CUSTOM_PROGRAM"
            return {"address": authority, "kind": kind, "owner": owner, "executable": executable}
        except DataSourceError:
            return {"address": authority, "kind": "UNKNOWN_RPC_ERROR", "owner": None, "executable": None}

    def _inspect_transfer_hook_second_hop(self, mint: str, hook_state: dict[str, Any]) -> dict[str, Any]:
        """2nd-hop BPFLoaderUpgradeable audit: hook programId -> ProgramData -> upgradeAuthority + ExtraAccountMetaList PDA."""
        hook_authority = hook_state.get("authority")
        program_id = hook_state.get("programId")
        result: dict[str, Any] = {
            "hook_authority": hook_authority,
            "program_id": program_id,
            "hook_authority_active_no_program": bool(hook_authority and not program_id),
            "second_hop_performed": False,
            "loader_owner": None,
            "program_data_address": None,
            "upgrade_authority": None,
            "is_upgradeable": None,
            "extra_account_metas_pda": None,
            "extra_account_metas_initialized": None,
        }
        if not program_id or not BASE58_ADDR_RE.match(str(program_id)):
            return result

        # Derive standard TransferHook ExtraAccountMetaList PDA: seeds = [b"extra-account-metas", mint_pubkey]
        try:
            pda, _ = find_program_address([b"extra-account-metas", base58_decode(mint)], str(program_id))
            result["extra_account_metas_pda"] = pda
            try:
                _, pda_resp = self._rpc_call("getAccountInfo", [pda, {"encoding": "base64", "commitment": "finalized"}])
                result["extra_account_metas_initialized"] = ((pda_resp.get("result") or {}).get("value")) is not None
            except DataSourceError:
                result["extra_account_metas_initialized"] = None
        except Exception:
            pass

        # Hop 1: Fetch hook program account
        try:
            _, prog_resp = self._rpc_call("getAccountInfo", [program_id, {"encoding": "jsonParsed", "commitment": "finalized"}])
            prog_val = (prog_resp.get("result") or {}).get("value") or {}
            owner = prog_val.get("owner")
            result["loader_owner"] = owner
            parsed = (prog_val.get("data") or {}).get("parsed") or {}
            prog_data_addr = (parsed.get("info") or {}).get("programData")
            result["program_data_address"] = prog_data_addr

            # Hop 2: If owned by BPFLoaderUpgradeable, fetch ProgramData account to read upgradeAuthority
            if owner == BPF_LOADER_UPGRADEABLE_ID and prog_data_addr:
                _, pd_resp = self._rpc_call(
                    "getAccountInfo", [prog_data_addr, {"encoding": "jsonParsed", "commitment": "finalized"}]
                )
                pd_val = (pd_resp.get("result") or {}).get("value") or {}
                pd_info = ((pd_val.get("data") or {}).get("parsed") or {}).get("info") or {}
                upgrade_auth = pd_info.get("authority")
                result["second_hop_performed"] = True
                result["upgrade_authority"] = upgrade_auth
                result["is_upgradeable"] = upgrade_auth is not None
            else:
                result["second_hop_performed"] = True
                result["is_upgradeable"] = False
        except DataSourceError as exc:
            result["second_hop_error"] = str(exc)
        return result

    def fetch_mint_security(self, mint: str, *, inspect_governance: bool = True) -> dict[str, Any]:
        """Inspect SPL / Token-2022 mint account on Solana Mainnet (finalized) with full extensions & 2nd-hop BPF."""
        mint_clean = resolve_solana_mint(mint)
        endpoint, resp = self._rpc_call(
            "getAccountInfo", [mint_clean, {"encoding": "jsonParsed", "commitment": "finalized"}]
        )
        ctx_slot = (resp.get("result") or {}).get("context", {}).get("slot")
        value = (resp.get("result") or {}).get("value") or {}
        owner = value.get("owner") or ""
        info = ((value.get("data") or {}).get("parsed") or {}).get("info") or {}

        is_token_2022 = owner == TOKEN_2022_PROGRAM_ID
        token_standard = (
            "TOKEN_2022" if is_token_2022 else "SPL_TOKEN" if owner == TOKEN_PROGRAM_ID else f"UNKNOWN({owner})"
        )

        supply_raw = info.get("supply")
        decimals = info.get("decimals")
        total_ui = None
        if supply_raw is not None and isinstance(decimals, int):
            try:
                total_ui = int(supply_raw) / (10 ** decimals)
            except (TypeError, ValueError):
                total_ui = None

        raw_extensions = info.get("extensions") or []
        ext_map: dict[str, Any] = {}
        ext_names: list[str] = []
        for ext in raw_extensions:
            if isinstance(ext, dict) and ext.get("extension"):
                ename = str(ext["extension"])
                ext_names.append(ename)
                ext_map[ename] = ext.get("state") or {}

        # Extract key Token-2022 states accurately
        perm_delegate = (ext_map.get("permanentDelegate") or {}).get("delegate")
        close_auth = (ext_map.get("mintCloseAuthority") or {}).get("closeAuthority")
        default_acct_state = (ext_map.get("defaultAccountState") or {}).get("accountState")
        pausable_state = ext_map.get("pausable") or ext_map.get("pausableConfig")
        has_confidential = "confidentialTransferMint" in ext_map or "confidentialTransferFeeConfig" in ext_map
        non_transferable = "nonTransferable" in ext_map

        fee_cfg = ext_map.get("transferFeeConfig") or {}
        older_fee = fee_cfg.get("olderTransferFee") or {}
        newer_fee = fee_cfg.get("newerTransferFee") or {}
        transfer_fee_summary = (
            {
                "present": True,
                "transfer_fee_config_authority": fee_cfg.get("transferFeeConfigAuthority"),
                "withdraw_withheld_authority": fee_cfg.get("withdrawWithheldAuthority"),
                "older_fee_bps": older_fee.get("transferFeeBasisPoints"),
                "newer_fee_bps": newer_fee.get("transferFeeBasisPoints"),
                "newer_fee_epoch": newer_fee.get("epoch"),
                "max_fee_older": older_fee.get("maximumFee"),
                "max_fee_newer": newer_fee.get("maximumFee"),
                "has_pending_epoch_fee_change": (
                    older_fee.get("transferFeeBasisPoints") != newer_fee.get("transferFeeBasisPoints")
                ),
            }
            if "transferFeeConfig" in ext_map
            else {"present": False}
        )

        transfer_hook_second_hop: dict[str, Any] = {"present": False}
        if "transferHook" in ext_map:
            transfer_hook_second_hop = {
                "present": True,
                **self._inspect_transfer_hook_second_hop(mint_clean, ext_map.get("transferHook") or {}),
            }

        # Inspect governance (Squads v4 vs EOA) for distinct active authorities
        authorities_to_check: dict[str, str | None] = {
            "mint_authority": info.get("mintAuthority"),
            "freeze_authority": info.get("freezeAuthority"),
            "permanent_delegate": perm_delegate,
            "mint_close_authority": close_auth,
            "transfer_hook_authority": transfer_hook_second_hop.get("hook_authority"),
            "transfer_hook_upgrade_authority": transfer_hook_second_hop.get("upgrade_authority"),
        }
        governance_map: dict[str, Any] = {}
        if inspect_governance:
            seen_cache: dict[str, dict[str, Any] | None] = {}
            for role, addr in authorities_to_check.items():
                if not addr:
                    continue
                if addr not in seen_cache:
                    seen_cache[addr] = self._classify_authority_governance(addr)
                governance_map[role] = seen_cache[addr]

        return {
            "rpc_endpoint": endpoint,
            "slot": ctx_slot,
            "mint": mint_clean,
            "owner_program": owner,
            "token_standard": token_standard,
            "is_token_2022": is_token_2022,
            "mint_authority": info.get("mintAuthority"),
            "freeze_authority": info.get("freezeAuthority"),
            "is_initialized": bool(info.get("isInitialized", False)),
            "decimals": decimals,
            "total_supply_ui": total_ui,
            "mint_authority_revoked": info.get("mintAuthority") is None,
            "freeze_authority_revoked": info.get("freezeAuthority") is None,
            "extensions_list": ext_names,
            "token_2022": {
                "extensions_count": len(ext_names),
                "extensions": ext_names,
                "permanent_delegate": perm_delegate,
                "mint_close_authority": close_auth,
                "default_account_state": default_acct_state,
                "pausable_present": pausable_state is not None,
                "pausable_paused": bool((pausable_state or {}).get("paused", False)) if pausable_state else False,
                "confidential_transfer_present": has_confidential,
                "non_transferable": non_transferable,
                "transfer_fee": transfer_fee_summary,
                "transfer_hook": transfer_hook_second_hop,
                "metadata_pointer_present": "metadataPointer" in ext_map,
                "token_metadata_present": "tokenMetadata" in ext_map,
            },
            "authority_governance": governance_map,
        }

    def fetch_holder_concentration(self, mint: str) -> dict[str, Any]:
        """Query `getTokenSupply` and `getTokenLargestAccounts` (Agave 4.5 aware fallback)."""
        mint_clean = resolve_solana_mint(mint)
        endpoint, supply_resp = self._rpc_call("getTokenSupply", [mint_clean])
        slot = (supply_resp.get("result") or {}).get("context", {}).get("slot")
        supply_val = (supply_resp.get("result") or {}).get("value") or {}
        total_ui = _safe_float(supply_val.get("uiAmountString") or supply_val.get("uiAmount"))

        _, largest_resp = self._rpc_call("getTokenLargestAccounts", [mint_clean])
        accounts = (largest_resp.get("result") or {}).get("value") or []
        top_accounts: list[dict[str, Any]] = []
        top_balances: list[float] = []
        for acc in accounts[:20]:
            bal = _safe_float(acc.get("uiAmountString") or acc.get("uiAmount"))
            if bal is not None and bal >= 0.0:
                top_balances.append(bal)
                top_accounts.append({"address": acc.get("address") or "", "ui_amount": bal})

        return {
            "rpc_endpoint": endpoint,
            "slot": slot,
            "mint": mint_clean,
            "total_supply_ui": total_ui,
            "decimals": supply_val.get("decimals"),
            "largest_accounts_count": len(top_balances),
            "top_balances_ui": top_balances,
            "top_accounts": top_accounts,
        }

    def fetch_wallet_holdings(self, wallet_address: str) -> dict[str, Any]:
        """Query SOL balance and all non-zero SPL + Token-2022 balances for a Solana wallet/treasury."""
        wallet = validate_solana_wallet(wallet_address)
        endpoint, bal_resp = self._rpc_call("getBalance", [wallet])
        lamports = int(((bal_resp.get("result") or {}).get("value")) or 0)
        sol_balance = lamports / LAMPORTS_PER_SOL

        spl_holdings: list[dict[str, Any]] = []
        for prog_id in (TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID):
            try:
                _, tok_resp = self._rpc_call(
                    "getTokenAccountsByOwner",
                    [wallet, {"programId": prog_id}, {"encoding": "jsonParsed"}],
                )
                for item in (tok_resp.get("result") or {}).get("value") or []:
                    info = (((item.get("account") or {}).get("data") or {}).get("parsed") or {}).get("info") or {}
                    tok_amt = info.get("tokenAmount") or {}
                    ui_amt = _safe_float(tok_amt.get("uiAmountString") or tok_amt.get("uiAmount"))
                    mint = info.get("mint") or ""
                    if mint and ui_amt and ui_amt > 0.0:
                        spl_holdings.append(
                            {
                                "mint": mint,
                                "ui_amount": ui_amt,
                                "token_standard": "TOKEN_2022" if prog_id == TOKEN_2022_PROGRAM_ID else "SPL_TOKEN",
                            }
                        )
            except DataSourceError:
                continue

        return {
            "rpc_endpoint": endpoint,
            "wallet": wallet,
            "sol_balance": round(sol_balance, 6),
            "spl_holdings": spl_holdings[:30],
        }


@dataclass(frozen=True)
class JupiterQuoteClient:
    """Read-only Jupiter Quote v1 client simulating executable sell exit impact ($500, $2,500, $10,000)."""

    timeout: float = 12.0
    tiers_usd: tuple[int, ...] = (500, 2500, 10000)

    def _quote_bases(self) -> list[str]:
        return [
            "https://lite-api.jup.ag/swap/v1/quote",
            "https://api.jup.ag/swap/v1/quote",
        ]

    def simulate_exit_tiers(
        self,
        *,
        mint: str,
        price_usd: float | None,
        decimals: int | None,
    ) -> dict[str, Any]:
        """Simulate executable sell routes into USDC (or WSOL if input is USDC) with maxAccounts=64."""
        if not price_usd or price_usd <= 0.0 or decimals is None or decimals < 0 or decimals > 18:
            return {
                "available": False,
                "reason": "missing_spot_price_or_decimals",
                "output_mint": KNOWN_SOLANA_MINTS["USDC"],
                "tiers": [],
            }

        out_mint = (
            KNOWN_SOLANA_MINTS["WSOL"]
            if mint == KNOWN_SOLANA_MINTS["USDC"]
            else KNOWN_SOLANA_MINTS["USDC"]
        )
        out_symbol = "WSOL" if out_mint == KNOWN_SOLANA_MINTS["WSOL"] else "USDC"
        out_decimals = 9 if out_symbol == "WSOL" else 6

        tiers_out: list[dict[str, Any]] = []
        any_ok = False
        used_base = ""
        for usd_size in self.tiers_usd:
            raw_amount = int((usd_size / price_usd) * (10 ** decimals))
            if raw_amount <= 0:
                tiers_out.append({"size_usd": usd_size, "status": "AMOUNT_UNDERFLOW", "no_route": True})
                continue
            qs = urllib.parse.urlencode(
                {
                    "inputMint": mint,
                    "outputMint": out_mint,
                    "amount": str(raw_amount),
                    "slippageBps": "100",
                    "maxAccounts": "64",
                }
            )
            quoted = None
            last_err = ""
            for base in self._quote_bases():
                try:
                    quoted = _http_json(f"{base}?{qs}", timeout=self.timeout)
                    used_base = base
                    break
                except DataSourceError as exc:
                    last_err = str(exc)
                    if exc.status_code == 400:
                        # 400 from Jupiter typically indicates no executable route for this size
                        break
                    continue
            if quoted and quoted.get("outAmount"):
                any_ok = True
                impact_dec = _safe_float(quoted.get("priceImpactPct"))
                impact_pct = round(impact_dec * 100.0, 4) if impact_dec is not None else None
                out_ui = int(quoted["outAmount"]) / (10 ** out_decimals)
                route_plan = quoted.get("routePlan") or []
                amm_labels = [
                    str((step.get("swapInfo") or {}).get("label") or "unknown")
                    for step in route_plan
                ]
                tiers_out.append(
                    {
                        "size_usd": usd_size,
                        "status": "OK",
                        "no_route": False,
                        "input_amount_raw": str(raw_amount),
                        "output_symbol": out_symbol,
                        "out_amount_ui": round(out_ui, 4),
                        "price_impact_decimal": impact_dec,
                        "price_impact_pct": impact_pct,
                        "route_steps": len(route_plan),
                        "amm_labels": amm_labels,
                    }
                )
            else:
                tiers_out.append(
                    {
                        "size_usd": usd_size,
                        "status": "NO_ROUTE",
                        "no_route": True,
                        "price_impact_decimal": None,
                        "price_impact_pct": None,
                        "error": last_err[:120],
                    }
                )

        return {
            "available": any_ok,
            "endpoint": used_base or self._quote_bases()[0],
            "output_mint": out_mint,
            "output_symbol": out_symbol,
            "max_accounts": 64,
            "tiers": tiers_out,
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
