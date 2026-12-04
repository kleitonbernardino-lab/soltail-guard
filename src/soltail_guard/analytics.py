"""Deterministic Solana long-tail token forensics, OHLCV volatility, and treasury analytics."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
from typing import Any

COINGECKO_ATTRIBUTION = "Data by CoinGecko API"


def compute_holder_metrics(
    total_supply_ui: float | None,
    top_balances_ui: list[float],
) -> dict[str, Any]:
    """Compute Top-1 / Top-5 / Top-20 holder concentration (%) and normalized HHI."""
    if not total_supply_ui or total_supply_ui <= 0.0 or not top_balances_ui:
        return {
            "available": False,
            "top1_pct": None,
            "top5_pct": None,
            "top20_pct": None,
            "hhi_top20": None,
        }
    shares = [min(1.0, max(0.0, b / total_supply_ui)) for b in top_balances_ui[:20]]
    shares.sort(reverse=True)
    top1 = shares[0] * 100.0 if shares else 0.0
    top5 = sum(shares[:5]) * 100.0
    top20 = sum(shares[:20]) * 100.0
    hhi = sum((s * 100.0) ** 2 for s in shares)
    return {
        "available": True,
        "top1_pct": round(top1, 2),
        "top5_pct": round(min(100.0, top5), 2),
        "top20_pct": round(min(100.0, top20), 2),
        "hhi_top20": round(hhi, 2),
    }


def compute_ohlcv_metrics(candles: list[dict[str, float]]) -> dict[str, Any]:
    """Compute 24h realized volatility, max intraday drawdown, VWAP, and price range from OHLCV."""
    if not candles or len(candles) < 2:
        return {
            "available": False,
            "candles_count": len(candles or []),
            "high_24h": None,
            "low_24h": None,
            "vwap_24h": None,
            "realized_vol_24h_pct": None,
            "max_drawdown_24h_pct": None,
        }
    highs = [c["high"] for c in candles if c.get("high", 0) > 0]
    lows = [c["low"] for c in candles if c.get("low", 0) > 0]
    closes = [c["close"] for c in candles if c.get("close", 0) > 0]
    if len(closes) < 2:
        return {"available": False, "candles_count": len(candles)}

    log_rets = [math.log(closes[i] / closes[i - 1]) for i in range(1, len(closes)) if closes[i - 1] > 0]
    if len(log_rets) >= 2:
        mean_r = sum(log_rets) / len(log_rets)
        var_r = sum((r - mean_r) ** 2 for r in log_rets) / (len(log_rets) - 1)
        vol_24h_pct = math.sqrt(var_r * len(log_rets)) * 100.0
    else:
        vol_24h_pct = 0.0

    peak = closes[0]
    max_dd = 0.0
    for c in closes:
        if c > peak:
            peak = c
        if peak > 0:
            dd = (peak - c) / peak
            if dd > max_dd:
                max_dd = dd

    total_vol = math.fsum(max(0.0, c.get("volume", 0.0)) for c in candles)
    vwap = (
        math.fsum(((c["high"] + c["low"] + c["close"]) / 3.0) * max(0.0, c.get("volume", 0.0)) for c in candles) / total_vol
        if total_vol > 0
        else closes[-1]
    )
    return {
        "available": True,
        "candles_count": len(candles),
        "high_24h": round(max(highs) if highs else closes[-1], 10),
        "low_24h": round(min(lows) if lows else closes[-1], 10),
        "vwap_24h": round(vwap, 10),
        "realized_vol_24h_pct": round(vol_24h_pct, 2),
        "max_drawdown_24h_pct": round(max_dd * 100.0, 2),
    }


def compute_due_diligence_report(
    *,
    token_data: dict[str, Any],
    pools: list[dict[str, Any]],
    sol_benchmark: dict[str, Any],
    solana_holders: dict[str, Any] | None = None,
    mint_security: dict[str, Any] | None = None,
    ohlcv_candles: list[dict[str, float]] | None = None,
) -> dict[str, Any]:
    """Produce a 100% data-grounded, deterministic due-diligence report with SHA-256 receipt."""
    price_usd = token_data.get("price_usd")
    fdv_usd = token_data.get("fdv_usd")
    reserve_usd = token_data.get("total_reserve_usd")
    volume_24h_usd = token_data.get("volume_24h_usd")

    pool_reserves = [p["reserve_usd"] for p in pools if p.get("reserve_usd") is not None and p["reserve_usd"] > 0]
    pool_prices = [p["base_token_price_usd"] for p in pools if p.get("base_token_price_usd") is not None and p["base_token_price_usd"] > 0]
    total_top_pool_reserve = sum(pool_reserves)
    primary_pool = pools[0] if pools else {}
    primary_pool_share_pct = (
        round((pool_reserves[0] / total_top_pool_reserve) * 100.0, 2)
        if pool_reserves and total_top_pool_reserve > 0
        else None
    )
    pool_price_dispersion_pct = (
        round(((max(pool_prices) - min(pool_prices)) / min(pool_prices)) * 100.0, 3)
        if len(pool_prices) >= 2 and min(pool_prices) > 0
        else 0.0 if len(pool_prices) == 1 else None
    )

    buys_24h = sum(int(p.get("buys_24h") or 0) for p in pools)
    sells_24h = sum(int(p.get("sells_24h") or 0) for p in pools)
    total_txns_24h = buys_24h + sells_24h
    buy_ratio_24h_pct = round((buys_24h / total_txns_24h) * 100.0, 2) if total_txns_24h > 0 else None

    liq_to_fdv_pct = (
        round((reserve_usd / fdv_usd) * 100.0, 4)
        if reserve_usd is not None and fdv_usd and fdv_usd > 0
        else None
    )
    vol_to_liq_ratio = (
        round(volume_24h_usd / reserve_usd, 4)
        if volume_24h_usd is not None and reserve_usd and reserve_usd > 0
        else None
    )

    token_chg_24h = primary_pool.get("price_change_24h_pct")
    sol_chg_24h = sol_benchmark.get("sol_24h_change_pct")
    relative_move_vs_sol_pct = (
        round(token_chg_24h - sol_chg_24h, 2)
        if token_chg_24h is not None and sol_chg_24h is not None
        else None
    )

    holder_metrics = compute_holder_metrics(
        (solana_holders or {}).get("total_supply_ui"),
        (solana_holders or {}).get("top_balances_ui") or [],
    )
    ohlcv_metrics = compute_ohlcv_metrics(ohlcv_candles or [])

    mint_sec_clean = {
        "available": bool(mint_security and not mint_security.get("error")),
        "mint_authority_revoked": (mint_security or {}).get("mint_authority_revoked"),
        "freeze_authority_revoked": (mint_security or {}).get("freeze_authority_revoked"),
        "mint_authority": (mint_security or {}).get("mint_authority"),
        "freeze_authority": (mint_security or {}).get("freeze_authority"),
    }

    risk_score = 10
    flags: list[dict[str, Any]] = []

    if mint_sec_clean["available"]:
        if mint_sec_clean["mint_authority_revoked"] is False:
            risk_score += 22
            flags.append(
                {
                    "code": "ACTIVE_MINT_AUTHORITY",
                    "severity": "HIGH",
                    "message": f"SPL Mint Authority is ACTIVE ({mint_sec_clean['mint_authority']}); issuer can dilute supply onchain.",
                }
            )
        if mint_sec_clean["freeze_authority_revoked"] is False:
            risk_score += 20
            flags.append(
                {
                    "code": "ACTIVE_FREEZE_AUTHORITY",
                    "severity": "HIGH",
                    "message": f"SPL Freeze Authority is ACTIVE ({mint_sec_clean['freeze_authority']}); token accounts can be frozen (honeypot risk).",
                }
            )

    if reserve_usd is None or reserve_usd < 50_000:
        risk_score += 25
        flags.append(
            {
                "code": "LOW_POOL_LIQUIDITY",
                "severity": "HIGH",
                "message": f"Total onchain reserve (${reserve_usd or 0:,.2f}) is below $50,000; severe slippage risk.",
            }
        )
    elif reserve_usd < 250_000:
        risk_score += 10
        flags.append(
            {
                "code": "THIN_POOL_LIQUIDITY",
                "severity": "MEDIUM",
                "message": f"Total onchain reserve (${reserve_usd:,.2f}) is moderate/thin for large orders.",
            }
        )

    if liq_to_fdv_pct is not None and liq_to_fdv_pct < 0.25:
        risk_score += 15
        flags.append(
            {
                "code": "LOW_LIQUIDITY_TO_FDV",
                "severity": "HIGH",
                "message": f"Liquidity-to-FDV ratio is {liq_to_fdv_pct:.4f}% (< 0.25%); valuation greatly exceeds DEX depth.",
            }
        )
    elif liq_to_fdv_pct is not None and liq_to_fdv_pct < 1.0:
        risk_score += 7
        flags.append(
            {
                "code": "MODERATE_LIQUIDITY_TO_FDV",
                "severity": "MEDIUM",
                "message": f"Liquidity-to-FDV ratio is {liq_to_fdv_pct:.4f}% (< 1.0%).",
            }
        )

    if vol_to_liq_ratio is not None and vol_to_liq_ratio > 25.0:
        risk_score += 16
        flags.append(
            {
                "code": "EXTREME_TURNOVER_ANOMALY",
                "severity": "HIGH",
                "message": f"24h Volume/Liquidity turnover is {vol_to_liq_ratio:.2f}x (> 25x); inspect for wash trading or acute event volatility.",
            }
        )
    elif vol_to_liq_ratio is not None and vol_to_liq_ratio < 0.02:
        risk_score += 8
        flags.append(
            {
                "code": "STAGNANT_VOLUME",
                "severity": "MEDIUM",
                "message": f"24h Volume/Liquidity turnover is {vol_to_liq_ratio:.4f}x (< 0.02x); low market activity.",
            }
        )

    if holder_metrics["available"]:
        if (holder_metrics["top1_pct"] or 0.0) >= 35.0:
            risk_score += 18
            flags.append(
                {
                    "code": "SINGLE_HOLDER_DOMINANCE",
                    "severity": "HIGH",
                    "message": f"Top-1 Solana token account holds {holder_metrics['top1_pct']:.2f}% of total supply (verify whether vault/LP/vesting).",
                }
            )
        elif (holder_metrics["top20_pct"] or 0.0) >= 75.0:
            risk_score += 10
            flags.append(
                {
                    "code": "CONCENTRATED_TOP20_HOLDERS",
                    "severity": "MEDIUM",
                    "message": f"Top-20 Solana token accounts hold {holder_metrics['top20_pct']:.2f}% of total supply (HHI={holder_metrics['hhi_top20']:.1f}).",
                }
            )

    if pool_price_dispersion_pct is not None and pool_price_dispersion_pct > 2.5:
        risk_score += 10
        flags.append(
            {
                "code": "CROSS_DEX_PRICE_DISPERSION",
                "severity": "MEDIUM",
                "message": f"Price dispersion across top Solana DEX pools is {pool_price_dispersion_pct:.2f}% (> 2.5%).",
            }
        )

    if ohlcv_metrics.get("available") and (ohlcv_metrics.get("max_drawdown_24h_pct") or 0.0) >= 18.0:
        risk_score += 10
        flags.append(
            {
                "code": "SEVERE_24H_DRAWDOWN",
                "severity": "MEDIUM",
                "message": f"24h OHLCV max intraday drawdown reached {ohlcv_metrics['max_drawdown_24h_pct']:.2f}% (realized vol {ohlcv_metrics['realized_vol_24h_pct']:.2f}%).",
            }
        )

    if not flags:
        flags.append(
            {
                "code": "HEALTHY_BASELINE_CHECKS",
                "severity": "INFO",
                "message": "No critical mint/freeze, liquidity, turnover, dispersion, or holder-concentration anomalies triggered.",
            }
        )

    risk_score = max(0, min(100, int(risk_score)))
    if risk_score >= 60:
        risk_band = "HIGH_RISK_ALERT"
    elif risk_score >= 30:
        risk_band = "ELEVATED_WATCH"
    else:
        risk_band = "LOW_RISK"

    if token_chg_24h is None:
        move_driver = "Insufficient 24h pool price-change telemetry to attribute intraday move."
    elif relative_move_vs_sol_pct is not None and abs(relative_move_vs_sol_pct) <= 3.5:
        move_driver = (
            f"Tracking Solana beta: token moved {token_chg_24h:+.2f}% vs SOL {sol_chg_24h:+.2f}% "
            f"(alpha spread {relative_move_vs_sol_pct:+.2f}%)."
        )
    else:
        flow_note = (
            f" with {buy_ratio_24h_pct:.1f}% buy-side tx share ({buys_24h} buys / {sells_24h} sells)"
            if buy_ratio_24h_pct is not None
            else ""
        )
        move_driver = (
            f"Idiosyncratic token move: {token_chg_24h:+.2f}% (spread vs SOL: "
            f"{relative_move_vs_sol_pct:+.2f}%){flow_note}."
            if relative_move_vs_sol_pct is not None
            else f"Observed 24h move: {token_chg_24h:+.2f}%{flow_note}."
        )

    payload_for_hash = {
        "mint": token_data.get("mint"),
        "symbol": token_data.get("symbol"),
        "price_usd": price_usd,
        "fdv_usd": fdv_usd,
        "total_reserve_usd": reserve_usd,
        "volume_24h_usd": volume_24h_usd,
        "holder_metrics": holder_metrics,
        "mint_security": mint_sec_clean,
        "risk_score": risk_score,
        "risk_band": risk_band,
    }
    receipt_sha256 = hashlib.sha256(
        json.dumps(payload_for_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "schema_version": "soltail-guard-v1.0.0",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "attribution": COINGECKO_ATTRIBUTION,
        "token": {
            "mint": token_data.get("mint"),
            "name": token_data.get("name"),
            "symbol": token_data.get("symbol"),
            "coingecko_coin_id": token_data.get("coingecko_coin_id"),
            "price_usd": price_usd,
            "fdv_usd": fdv_usd,
            "market_cap_usd": token_data.get("market_cap_usd"),
            "total_reserve_usd": reserve_usd,
            "volume_24h_usd": volume_24h_usd,
            "price_change_24h_pct": token_chg_24h,
            "price_change_1h_pct": primary_pool.get("price_change_1h_pct"),
        },
        "solana_benchmark": {
            "sol_price_usd": sol_benchmark.get("sol_price_usd"),
            "sol_24h_vol_usd": sol_benchmark.get("sol_24h_vol_usd"),
            "sol_24h_change_pct": sol_chg_24h,
            "relative_move_vs_sol_pct": relative_move_vs_sol_pct,
        },
        "forensics": {
            "liquidity_to_fdv_pct": liq_to_fdv_pct,
            "volume_to_liquidity_ratio": vol_to_liq_ratio,
            "primary_pool_dex": primary_pool.get("dex"),
            "primary_pool_address": primary_pool.get("pool_address"),
            "primary_pool_share_pct": primary_pool_share_pct,
            "pool_price_dispersion_pct": pool_price_dispersion_pct,
            "pools_inspected": len(pools),
            "buys_24h": buys_24h,
            "sells_24h": sells_24h,
            "buy_ratio_24h_pct": buy_ratio_24h_pct,
            "mint_security": mint_sec_clean,
            "holders_onchain": holder_metrics,
            "ohlcv_24h": ohlcv_metrics,
        },
        "ohlcv_candles": (ohlcv_candles or [])[-24:],
        "assessment": {
            "risk_score_0_100": risk_score,
            "risk_band": risk_band,
            "why_did_it_move": move_driver,
            "flags": flags,
        },
        "top_pools": pools[:5],
        "provenance": {
            "receipt_sha256": receipt_sha256,
            "coingecko_market_tier": sol_benchmark.get("source_tier"),
            "coingecko_onchain_tier": token_data.get("source_tier"),
            "coingecko_token_endpoint": token_data.get("endpoint"),
            "solana_rpc_endpoint": (mint_security or solana_holders or {}).get("rpc_endpoint"),
            "attribution": COINGECKO_ATTRIBUTION,
        },
    }


def compute_treasury_risk_report(
    *,
    wallet_data: dict[str, Any],
    sol_benchmark: dict[str, Any],
    token_prices: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compute grounded Solana Wallet / DAO Treasury valuation, liquidity exit risk, and rebalance plan."""
    sol_price = sol_benchmark.get("sol_price_usd") or 0.0
    sol_bal = wallet_data.get("sol_balance") or 0.0
    sol_usd = sol_bal * sol_price

    positions: list[dict[str, Any]] = []
    if sol_bal > 0.0:
        positions.append(
            {
                "symbol": "SOL",
                "mint": "native",
                "balance": round(sol_bal, 6),
                "price_usd": sol_price,
                "value_usd": round(sol_usd, 2),
                "pool_reserve_usd": sol_benchmark.get("sol_24h_vol_usd"),
                "risk_tier": "CORE_L1",
            }
        )

    for h in wallet_data.get("spl_holdings") or []:
        mint = h["mint"]
        amt = h["ui_amount"]
        meta = token_prices.get(mint) or {}
        px = meta.get("price_usd") or 0.0
        val = amt * px
        reserve = meta.get("total_reserve_usd")
        tier = "STABLE_OR_DEEP" if (reserve or 0.0) >= 1_000_000 else "THIN_LONG_TAIL" if val > 0 else "UNPRICED_LONG_TAIL"
        positions.append(
            {
                "symbol": meta.get("symbol") or mint[:6],
                "mint": mint,
                "balance": round(amt, 6),
                "price_usd": px if px > 0 else None,
                "value_usd": round(val, 2),
                "pool_reserve_usd": reserve,
                "risk_tier": tier,
            }
        )

    positions.sort(key=lambda x: x["value_usd"], reverse=True)
    total_usd = sum(p["value_usd"] for p in positions)
    for p in positions:
        p["weight_pct"] = round((p["value_usd"] / total_usd) * 100.0, 2) if total_usd > 0 else 0.0

    thin_exposure_pct = round(
        sum(p["weight_pct"] for p in positions if p["risk_tier"] == "THIN_LONG_TAIL"), 2
    )
    top1_weight_pct = positions[0]["weight_pct"] if positions else 0.0

    recommendations: list[str] = []
    if total_usd == 0:
        recommendations.append("Wallet currently holds $0 in priced SOL/SPL assets; ready to receive rewards or treasury deposits.")
    else:
        if top1_weight_pct > 70.0:
            recommendations.append(
                f"Single-asset concentration alert: {positions[0]['symbol']} represents {top1_weight_pct:.1f}% of priced holdings; consider diversifying >=25% into USDC/SOL reserves."
            )
        if thin_exposure_pct > 20.0:
            recommendations.append(
                f"Long-tail liquidity risk: {thin_exposure_pct:.1f}% is held in tokens with <$1M DEX depth; stage exits via TWAP/Jupiter limit orders to avoid slippage."
            )
        if not recommendations:
            recommendations.append("Treasury allocation is balanced across liquid Solana assets with no acute single-asset or thin-pool exit concentration.")

    receipt_sha256 = hashlib.sha256(
        json.dumps(
            {"wallet": wallet_data.get("wallet"), "total_usd": round(total_usd, 2), "positions": len(positions)},
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    return {
        "schema_version": "soltail-treasury-v1.0.0",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "attribution": COINGECKO_ATTRIBUTION,
        "wallet": wallet_data.get("wallet"),
        "total_value_usd": round(total_usd, 2),
        "positions_count": len(positions),
        "top1_weight_pct": top1_weight_pct,
        "thin_long_tail_exposure_pct": thin_exposure_pct,
        "positions": positions[:20],
        "recommendations": recommendations,
        "provenance": {
            "receipt_sha256": receipt_sha256,
            "solana_rpc_endpoint": wallet_data.get("rpc_endpoint"),
            "attribution": COINGECKO_ATTRIBUTION,
        },
    }
