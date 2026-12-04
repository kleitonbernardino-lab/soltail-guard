"""Immutable InputSnapshot and CoverageLedger schemas for SolTail Guard v2.0.0."""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, field
from typing import Any

SNAPSHOT_SCHEMA_VERSION = "soltail.snapshot.v1"

COVERAGE_OK = "OK"
COVERAGE_DEGRADED = "DEGRADED"
COVERAGE_UNAVAILABLE = "UNAVAILABLE"
COVERAGE_NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass
class CoverageEntry:
    """Explicit data-quality record for one upstream source or check."""

    domain: str
    source: str
    status: str  # OK | DEGRADED | UNAVAILABLE | NOT_APPLICABLE
    endpoint: str = ""
    tier: str = ""
    slot: int | None = None
    observed_at_utc: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CoverageLedger:
    """Complete ledger of all upstream probes, slots, tiers, and degradations."""

    entries: list[CoverageEntry] = field(default_factory=list)

    def add(
        self,
        *,
        domain: str,
        source: str,
        status: str,
        endpoint: str = "",
        tier: str = "",
        slot: int | None = None,
        reason: str = "",
    ) -> None:
        self.entries.append(
            CoverageEntry(
                domain=domain,
                source=source,
                status=status,
                endpoint=endpoint,
                tier=tier,
                slot=slot,
                observed_at_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                reason=reason,
            )
        )

    def status_for(self, domain: str) -> str:
        matching = [e.status for e in self.entries if e.domain == domain]
        if not matching:
            return COVERAGE_UNAVAILABLE
        if COVERAGE_OK in matching:
            return COVERAGE_OK
        if COVERAGE_DEGRADED in matching:
            return COVERAGE_DEGRADED
        if COVERAGE_NOT_APPLICABLE in matching:
            return COVERAGE_NOT_APPLICABLE
        return COVERAGE_UNAVAILABLE

    def summary(self) -> dict[str, Any]:
        counts = {
            COVERAGE_OK: 0,
            COVERAGE_DEGRADED: 0,
            COVERAGE_UNAVAILABLE: 0,
            COVERAGE_NOT_APPLICABLE: 0,
        }
        for e in self.entries:
            counts[e.status] = counts.get(e.status, 0) + 1
        return {
            "total_probes": len(self.entries),
            "counts": counts,
            "entries": [e.to_dict() for e in self.entries],
        }


def build_input_snapshot(
    *,
    mint: str,
    captured_at_utc: str | None = None,
    sol_benchmark: dict[str, Any],
    token_data: dict[str, Any],
    token_info: dict[str, Any] | None,
    pools: list[dict[str, Any]],
    ohlcv_candles: list[dict[str, float]],
    pool_trades: dict[str, Any] | None,
    liquidity_events: dict[str, Any] | None,
    top_holders_cg: dict[str, Any] | None,
    mint_inspection: dict[str, Any] | None,
    solana_holders_rpc: dict[str, Any] | None,
    jupiter_exit_quotes: dict[str, Any] | None,
    coverage: CoverageLedger,
) -> dict[str, Any]:
    """Assemble the canonical, JSON-serializable InputSnapshot frozen for Layer 2 & Replay."""
    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "mint": mint,
        "captured_at_utc": captured_at_utc
        or dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "sol_benchmark": sol_benchmark,
        "token_data": token_data,
        "token_info": token_info or {},
        "pools": pools,
        "ohlcv_candles": ohlcv_candles,
        "pool_trades": pool_trades or {},
        "liquidity_events": liquidity_events or {},
        "top_holders_cg": top_holders_cg or {},
        "mint_inspection": mint_inspection or {},
        "solana_holders_rpc": solana_holders_rpc or {},
        "jupiter_exit_quotes": jupiter_exit_quotes or {},
        "coverage_ledger": coverage.summary(),
    }
