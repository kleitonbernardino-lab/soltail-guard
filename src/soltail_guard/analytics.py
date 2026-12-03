"""Deterministic Solana long-tail token due-diligence and risk-forensics analytics."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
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
    # Herfindahl-Hirschman Index on [0, 10000] scale across top-20 observable accounts
    hhi = sum((s * 100.0) ** 2 for s in shares)
    return {
        "available": True,
        "top1_pct": round(top1, 2),
        "top5_pct": round(min(100.0, top5), 2),
        "top20_pct": round(min(100.0, top20), 2),
        "hhi_top20": round(hhi, 2),
    }


def compute_due_diligence_report(
    *,
    token_data: dict[str, Any],
    pools: list[dict[str, Any]],
    sol_benchmark: dict[str, Any],
    solana_holders: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Produce a 100% data-grounded, deterministic due-diligence report with SHA-256 receipt."""
    price_usd = token_data.get("price_usd")
    fdv_usd = token_data.get("fdv_usd")
    reserve_usd = token_data.get("total_reserve_usd")
    volume_24h_usd = token_data.get("volume_24h_usd")

    # Pool-level aggregates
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

    # Ratio metrics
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

    # Relative move vs SOL ("Why Did It Move?")
    token_chg_24h = primary_pool.get("price_change_24h_pct")
    sol_chg_24h = sol_benchmark.get("sol_24h_change_pct")
    relative_move_vs_sol_pct = (
        round(token_chg_24h - sol_chg_24h, 2)
        if token_chg_24h is not None and sol_chg_24h is not None
        else None
    )

    # Solana onchain holder concentration
    holder_metrics = compute_holder_metrics(
        (solana_holders or {}).get("total_supply_ui"),
        (solana_holders or {}).get("top_balances_ui") or [],
    )

    # Deterministic additive risk scoring (0 = lowest risk, 100 = highest risk)
    risk_score = 10
    flags: list[dict[str, Any]] = []

    if reserve_usd is None or reserve_usd < 50_000:
        risk_score += 28
        flags.append(
            {
                "code": "LOW_POOL_LIQUIDITY",
                "severity": "HIGH",
                "message": f"Total onchain reserve (${reserve_usd or 0:,.2f}) is below $50,000; severe slippage risk.",
            }
        )
    elif reserve_usd < 250_000:
        risk_score += 12
        flags.append(
            {
                "code": "THIN_POOL_LIQUIDITY",
                "severity": "MEDIUM",
                "message": f"Total onchain reserve (${reserve_usd:,.2f}) is moderate/thin for large orders.",
            }
        )

    if liq_to_fdv_pct is not None and liq_to_fdv_pct < 0.25:
        risk_score += 18
        flags.append(
            {
                "code": "LOW_LIQUIDITY_TO_FDV",
                "severity": "HIGH",
                "message": f"Liquidity-to-FDV ratio is {liq_to_fdv_pct:.4f}% (< 0.25%); valuation greatly exceeds DEX depth.",
            }
        )
    elif liq_to_fdv_pct is not None and liq_to_fdv_pct < 1.0:
        risk_score += 8
        flags.append(
            {
                "code": "MODERATE_LIQUIDITY_TO_FDV",
                "severity": "MEDIUM",
                "message": f"Liquidity-to-FDV ratio is {liq_to_fdv_pct:.4f}% (< 1.0%).",
            }
        )

    if vol_to_liq_ratio is not None and vol_to_liq_ratio > 25.0:
        risk_score += 18
        flags.append(
            {
                "code": "EXTREME_TURNOVER_ANOMALY",
                "severity": "HIGH",
                "message": f"24h Volume/Liquidity turnover is {vol_to_liq_ratio:.2f}x (> 25x); inspect for wash trading or acute event volatility.",
            }
        )
    elif vol_to_liq_ratio is not None and vol_to_liq_ratio < 0.02:
        risk_score += 10
        flags.append(
            {
                "code": "STAGNANT_VOLUME",
                "severity": "MEDIUM",
                "message": f"24h Volume/Liquidity turnover is {vol_to_liq_ratio:.4f}x (< 0.02x); low market activity.",
            }
        )

    if holder_metrics["available"]:
        if (holder_metrics["top1_pct"] or 0.0) >= 35.0:
            risk_score += 20
            flags.append(
                {
                    "code": "SINGLE_HOLDER_DOMINANCE",
                    "severity": "HIGH",
                    "message": f"Top-1 Solana token account holds {holder_metrics['top1_pct']:.2f}% of total supply (verify whether vault/LP/vesting).",
                }
            )
        elif (holder_metrics["top20_pct"] or 0.0) >= 75.0:
            risk_score += 12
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

    if not flags:
        flags.append(
            {
                "code": "HEALTHY_BASELINE_CHECKS",
                "severity": "INFO",
                "message": "No critical liquidity, turnover, dispersion, or holder-concentration anomalies triggered.",
            }
        )

    risk_score = max(0, min(100, int(risk_score)))
    if risk_score >= 60:
        risk_band = "HIGH_RISK_ALERT"
    elif risk_score >= 30:
        risk_band = "ELEVATED_WATCH"
    else:
        risk_band = "LOW_RISK"

    # Grounded "Why Did It Move?" attribution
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
        "risk_score": risk_score,
        "risk_band": risk_band,
    }
    receipt_sha256 = hashlib.sha256(
        json.dumps(payload_for_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "schema_version": "soltail-guard-v0.1.0",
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
        },
        "solana_benchmark": {
            "sol_price_usd": sol_benchmark.get("sol_price_usd"),
            "sol_24h_change_pct": sol_chg_24h,
            "relative_move_vs_sol_pct": relative_move_vs_sol_pct,
        },
        "forensics": {
            "liquidity_to_fdv_pct": liq_to_fdv_pct,
            "volume_to_liquidity_ratio": vol_to_liq_ratio,
            "primary_pool_dex": primary_pool.get("dex"),
            "primary_pool_share_pct": primary_pool_share_pct,
            "pool_price_dispersion_pct": pool_price_dispersion_pct,
            "pools_inspected": len(pools),
            "buys_24h": buys_24h,
            "sells_24h": sells_24h,
            "buy_ratio_24h_pct": buy_ratio_24h_pct,
            "holders_onchain": holder_metrics,
        },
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
            "solana_rpc_endpoint": (solana_holders or {}).get("rpc_endpoint"),
            "attribution": COINGECKO_ATTRIBUTION,
        },
    }
