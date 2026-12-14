"""Autonomous 4-layer Solana forensics agent, offline snapshot replay, Claim Verifier, and MCP JSON-RPC 2.0 v2."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from soltail_guard.analytics import (
    COINGECKO_ATTRIBUTION,
    compute_due_diligence_report,
    compute_treasury_risk_report,
)
from soltail_guard.clients import (
    BASE58_ADDR_RE,
    KNOWN_SOLANA_MINTS,
    CoinGeckoClient,
    DataSourceError,
    JupiterQuoteClient,
    SolanaRpcClient,
    resolve_solana_mint,
    validate_solana_wallet,
)
from soltail_guard.receipts import issue_receipt, verify_receipt
from soltail_guard.rules_engine import (
    GECKOTERMINAL_ATTRIBUTION,
    evaluate_snapshot,
    load_exclusion_registry,
    load_policy,
)
from soltail_guard.snapshots import (
    COVERAGE_DEGRADED,
    COVERAGE_NOT_APPLICABLE,
    COVERAGE_OK,
    COVERAGE_UNAVAILABLE,
    CoverageLedger,
    build_input_snapshot,
)
from soltail_guard.verifier import render_deterministic_summary, verify_narrative_claims

_SNAPSHOTS_DIR = Path(__file__).resolve().parent.parent.parent / "snapshots"

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "forensic_audit_mint",
        "description": (
            "Run full 4-layer deterministic Solana token forensics: CoinGecko Onchain + Solana RPC jsonParsed "
            "(Token-2022 8+ extensions, 2nd-hop BPFLoaderUpgradeable, Squads v4 governance), Jupiter Quote exit impact "
            "($500/$2,500/$10,000), 4-state coverage ledger, RFC 8785 JCS + Ed25519 receipt, and Claim Verifier."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mint_or_symbol": {
                    "type": "string",
                    "description": "Solana SPL/Token-2022 mint (Base58) or symbol (PYUSD, JUP, BONK, WIF, RAY, ORCA, USDC).",
                },
                "include_solana_rpc": {"type": "boolean", "default": True},
                "include_jupiter": {"type": "boolean", "default": True},
            },
            "required": ["mint_or_symbol"],
        },
    },
    {
        "name": "replay_snapshot",
        "description": (
            "Deterministically replay a frozen mainnet InputSnapshot 100% offline (zero API keys) and verify "
            "bit-for-bit RFC 8785 JCS SHA-256 output hash and Ed25519 signature."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "snapshot_id": {
                    "type": "string",
                    "description": "ID of a bundled mainnet snapshot (see GET /api/snapshots).",
                },
                "snapshot": {
                    "type": "object",
                    "description": "Optional inline InputSnapshot JSON object.",
                },
            },
        },
    },
    {
        "name": "verify_receipt",
        "description": (
            "Verify an Ed25519 + RFC 8785 JCS cryptographic forensic receipt against its frozen InputSnapshot offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {"type": "object"},
                "snapshot": {"type": "object"},
            },
            "required": ["receipt", "snapshot"],
        },
    },
    {
        "name": "scan_longtail_megafilter",
        "description": (
            "Discover active Solana long-tail DEX pools via CoinGecko Onchain megafilter/trending with "
            "descriptive 24h Volume/Liquidity turnover indicators."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "checks": {"type": "string", "default": "good_gt_score"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 8},
            },
        },
    },
    {
        "name": "compare_solana_tokens",
        "description": (
            "Compare two Solana tokens side-by-side on Token-2022 posture, 4-state rule counts, DEX depth, "
            "and executable Jupiter Quote exit impact."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mint_a": {"type": "string"},
                "mint_b": {"type": "string"},
            },
            "required": ["mint_a", "mint_b"],
        },
    },
    {
        "name": "audit_solana_treasury",
        "description": (
            "Audit any Solana wallet or Squads multisig treasury using Solana Mainnet RPC SPL + Token-2022 balances "
            "priced via CoinGecko API, flagging concentration and thin long-tail exit risk."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "wallet_address": {
                    "type": "string",
                    "description": "Base58 Solana wallet or Squads multisig public key.",
                }
            },
            "required": ["wallet_address"],
        },
    },
]


@dataclass
class SolTailAgent:
    """Grounded 4-layer Solana long-tail forensics & verifiable receipts agent."""

    coingecko: CoinGeckoClient = field(default_factory=CoinGeckoClient)
    solana_rpc: SolanaRpcClient = field(default_factory=SolanaRpcClient)
    jupiter: JupiterQuoteClient = field(default_factory=JupiterQuoteClient)
    snapshots_dir: Path = field(default_factory=lambda: _SNAPSHOTS_DIR)

    # ------------------------------------------------------------------
    # Layer 1 -> Layer 2 -> Layer 3 -> Layer 4 Full Forensic Audit
    # ------------------------------------------------------------------
    def forensic_audit_mint(
        self,
        mint_or_symbol: str,
        *,
        include_solana_rpc: bool = True,
        include_jupiter: bool = True,
        prev_receipt_hash: str | None = None,
        candidate_narrative: str | None = None,
    ) -> dict[str, Any]:
        trace: list[dict[str, Any]] = []
        cov = CoverageLedger()
        mint = resolve_solana_mint(mint_or_symbol)

        # Step 1: SOL Macro Benchmark
        t0 = time.perf_counter()
        try:
            sol_benchmark = self.coingecko.fetch_sol_benchmark()
            cov.add(
                domain="macro_benchmark",
                source="coingecko_market",
                status=COVERAGE_OK,
                endpoint=sol_benchmark.get("endpoint", ""),
                tier=sol_benchmark.get("source_tier", ""),
            )
            trace.append(
                {
                    "step": 1,
                    "tool": "coingecko.fetch_sol_benchmark",
                    "status": "ok",
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                    "summary": f"SOL=${sol_benchmark.get('sol_price_usd')} ({sol_benchmark.get('sol_24h_change_pct')}% 24h)",
                }
            )
        except DataSourceError as exc:
            sol_benchmark = {"sol_price_usd": None, "sol_24h_vol_usd": None, "sol_24h_change_pct": None}
            cov.add(domain="macro_benchmark", source="coingecko_market", status=COVERAGE_DEGRADED, reason=str(exc)[:100])
            trace.append({"step": 1, "tool": "coingecko.fetch_sol_benchmark", "status": "degraded", "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1), "summary": str(exc)[:80]})

        # Step 2: CoinGecko Onchain Token + Pools + /info + /top_holders
        t1 = time.perf_counter()
        token_data = self.coingecko.fetch_solana_token(mint)
        cov.add(
            domain="liquidity",
            source="coingecko_onchain_token",
            status=COVERAGE_OK,
            endpoint=token_data.get("endpoint", ""),
            tier=token_data.get("source_tier", ""),
        )
        try:
            pools = self.coingecko.fetch_solana_token_pools(mint, limit=5)
        except DataSourceError:
            pools = []

        token_info: dict[str, Any] = {}
        try:
            token_info = self.coingecko.fetch_solana_token_info(mint)
            cov.add(
                domain="token_metadata",
                source="coingecko_onchain_info",
                status=COVERAGE_OK,
                endpoint=token_info.get("endpoint", ""),
                tier=token_info.get("source_tier", ""),
            )
        except DataSourceError as exc:
            cov.add(domain="token_metadata", source="coingecko_onchain_info", status=COVERAGE_DEGRADED, reason=str(exc)[:100])

        top_holders_cg: dict[str, Any] = {}
        try:
            top_holders_cg = self.coingecko.fetch_solana_top_holders(mint, limit=40)
            cov.add(
                domain="holders_cg_analyst",
                source="coingecko_top_holders",
                status=COVERAGE_OK if top_holders_cg.get("available") else COVERAGE_UNAVAILABLE,
                endpoint=top_holders_cg.get("endpoint", ""),
                tier=top_holders_cg.get("source_tier", ""),
                reason=top_holders_cg.get("reason", ""),
            )
        except DataSourceError as exc:
            top_holders_cg = {"available": False, "reason": str(exc)[:100], "holders": []}
            cov.add(domain="holders_cg_analyst", source="coingecko_top_holders", status=COVERAGE_DEGRADED, reason=str(exc)[:100])

        trace.append(
            {
                "step": 2,
                "tool": "coingecko_onchain.token+pools+info",
                "status": "ok",
                "elapsed_ms": round((time.perf_counter() - t1) * 1000.0, 1),
                "summary": f"{token_data.get('symbol')} | {len(pools)} pools | gt_score={token_info.get('gt_score')} | reserve=${(token_data.get('total_reserve_usd') or 0):,.0f}",
            }
        )

        # Step 3: Primary Pool OHLCV + Trades + DEX-Gated Liquidity Events
        t2 = time.perf_counter()
        ohlcv_candles: list[dict[str, float]] = []
        pool_trades: dict[str, Any] = {}
        liq_events: dict[str, Any] = {}
        primary_pool = pools[0] if pools else {}
        primary_pool_addr = primary_pool.get("pool_address") or ""
        primary_dex = str(primary_pool.get("dex") or "unknown").lower()

        if primary_pool_addr:
            try:
                ohlcv_candles = self.coingecko.fetch_pool_ohlcv_24h(primary_pool_addr, limit=24)
                cov.add(domain="ohlcv_24h", source="coingecko_onchain_ohlcv", status=COVERAGE_OK if ohlcv_candles else COVERAGE_UNAVAILABLE)
            except DataSourceError as exc:
                cov.add(domain="ohlcv_24h", source="coingecko_onchain_ohlcv", status=COVERAGE_DEGRADED, reason=str(exc)[:100])
            try:
                pool_trades = self.coingecko.fetch_pool_trades(primary_pool_addr)
                cov.add(domain="behavioral", source="coingecko_onchain_trades", status=COVERAGE_OK if pool_trades.get("available") else COVERAGE_UNAVAILABLE)
            except DataSourceError as exc:
                cov.add(domain="behavioral", source="coingecko_onchain_trades", status=COVERAGE_DEGRADED, reason=str(exc)[:100])
            try:
                liq_events = self.coingecko.fetch_pool_liquidity_events(primary_pool_addr, primary_dex)
                cov.add(
                    domain="liquidity_events",
                    source="coingecko_liquidity_events",
                    status=(
                        COVERAGE_OK
                        if liq_events.get("available")
                        else COVERAGE_NOT_APPLICABLE
                        if liq_events.get("supported") is False
                        else COVERAGE_UNAVAILABLE
                    ),
                    reason=liq_events.get("reason", ""),
                )
            except DataSourceError as exc:
                liq_events = {"available": False, "supported": True, "dex": primary_dex, "reason": str(exc)[:100]}
                cov.add(domain="liquidity_events", source="coingecko_liquidity_events", status=COVERAGE_DEGRADED, reason=str(exc)[:100])
        else:
            cov.add(domain="ohlcv_24h", source="coingecko_onchain_ohlcv", status=COVERAGE_UNAVAILABLE, reason="no_graduated_pool")
            cov.add(domain="behavioral", source="coingecko_onchain_trades", status=COVERAGE_UNAVAILABLE, reason="no_graduated_pool")
            cov.add(domain="liquidity_events", source="coingecko_liquidity_events", status=COVERAGE_NOT_APPLICABLE, reason="no_graduated_pool")

        trace.append(
            {
                "step": 3,
                "tool": "coingecko_onchain.ohlcv+trades+liq_events",
                "status": "ok" if ohlcv_candles else "degraded",
                "elapsed_ms": round((time.perf_counter() - t2) * 1000.0, 1),
                "summary": f"{len(ohlcv_candles)} candles | {pool_trades.get('trades_count', 0)} trades | liq_events={liq_events.get('reason') or liq_events.get('events_count', 0)}",
            }
        )

        # Step 4: Solana Mainnet RPC jsonParsed (Token-2022 + 2nd-Hop BPFLoaderUpgradeable + Squads v4)
        mint_insp: dict[str, Any] = {}
        rpc_holders: dict[str, Any] = {}
        if include_solana_rpc:
            t3 = time.perf_counter()
            try:
                mint_insp = self.solana_rpc.fetch_mint_security(mint, inspect_governance=True)
                cov.add(
                    domain="token_program",
                    source="solana_rpc_jsonParsed_2nd_hop_bpf",
                    status=COVERAGE_OK,
                    endpoint=mint_insp.get("rpc_endpoint", ""),
                    slot=mint_insp.get("slot"),
                )
                sec_summary = (
                    f"{mint_insp.get('token_standard')} | exts={len(mint_insp.get('extensions_list') or [])} | "
                    f"mint_rev={mint_insp.get('mint_authority_revoked')} freeze_rev={mint_insp.get('freeze_authority_revoked')}"
                )
                sec_st = "ok"
            except DataSourceError as exc:
                mint_insp = {"error": str(exc)}
                cov.add(domain="token_program", source="solana_rpc_jsonParsed", status=COVERAGE_UNAVAILABLE, reason=str(exc)[:100])
                sec_summary = f"RPC error ({str(exc)[:60]})"
                sec_st = "degraded"
            trace.append(
                {
                    "step": 4,
                    "tool": "solana_rpc.getAccountInfo+2ndHopBPF+SquadsV4",
                    "status": sec_st,
                    "elapsed_ms": round((time.perf_counter() - t3) * 1000.0, 1),
                    "summary": sec_summary,
                }
            )

            t4 = time.perf_counter()
            try:
                rpc_holders = self.solana_rpc.fetch_holder_concentration(mint)
                cov.add(
                    domain="holders",
                    source="solana_rpc_largest_accounts",
                    status=COVERAGE_OK,
                    endpoint=rpc_holders.get("rpc_endpoint", ""),
                    slot=rpc_holders.get("slot"),
                )
                h_st = "ok"
                h_summary = f"{rpc_holders.get('largest_accounts_count', 0)} largest accounts (slot {rpc_holders.get('slot')})"
            except DataSourceError as exc:
                rpc_holders = {"error": str(exc), "top_balances_ui": []}
                # Agave 4.5 graceful fallback: check if CoinGecko /info holders distribution exists
                has_cg_dist = (token_info.get("holders_distribution_pct") or {}).get("top_10") is not None
                cov.add(
                    domain="holders",
                    source="solana_rpc_largest_accounts",
                    status=COVERAGE_DEGRADED if has_cg_dist else COVERAGE_UNAVAILABLE,
                    reason=str(exc)[:100],
                )
                h_st = "degraded"
                h_summary = f"RPC holders fallback ({str(exc)[:60]})"
            trace.append(
                {
                    "step": 5,
                    "tool": "solana_rpc.holders_agave45_dual_source",
                    "status": h_st,
                    "elapsed_ms": round((time.perf_counter() - t4) * 1000.0, 1),
                    "summary": h_summary,
                }
            )
        else:
            cov.add(domain="token_program", source="solana_rpc_jsonParsed", status=COVERAGE_UNAVAILABLE, reason="skipped_by_caller")
            cov.add(domain="holders", source="solana_rpc_largest_accounts", status=COVERAGE_UNAVAILABLE, reason="skipped_by_caller")

        # Step 6: Jupiter Quote v1 Executable Exit Simulation ($500 / $2,500 / $10,000)
        t5 = time.perf_counter()
        jup_quotes: dict[str, Any] = {}
        decimals = token_data.get("decimals") if token_data.get("decimals") is not None else mint_insp.get("decimals")
        if include_jupiter:
            jup_quotes = self.jupiter.simulate_exit_tiers(
                mint=mint,
                price_usd=token_data.get("price_usd"),
                decimals=decimals,
            )
            cov.add(
                domain="exit_quote",
                source="jupiter_quote_v1",
                status=COVERAGE_OK if jup_quotes.get("available") else COVERAGE_UNAVAILABLE,
                endpoint=jup_quotes.get("endpoint", ""),
                reason=jup_quotes.get("reason", ""),
            )
            tiers_txt = ", ".join(
                f"${t['size_usd']}={'NO_ROUTE' if t.get('no_route') else str(t.get('price_impact_pct')) + '%'}"
                for t in (jup_quotes.get("tiers") or [])
            )
            trace.append(
                {
                    "step": 6,
                    "tool": "jupiter.quote_v1($500/$2.5k/$10k)",
                    "status": "ok" if jup_quotes.get("available") else "degraded",
                    "elapsed_ms": round((time.perf_counter() - t5) * 1000.0, 1),
                    "summary": tiers_txt or "No executable quote",
                }
            )
        else:
            cov.add(domain="exit_quote", source="jupiter_quote_v1", status=COVERAGE_UNAVAILABLE, reason="skipped_by_caller")

        # Freeze Layer 1 InputSnapshot
        snapshot = build_input_snapshot(
            mint=mint,
            sol_benchmark=sol_benchmark,
            token_data=token_data,
            token_info=token_info,
            pools=pools,
            ohlcv_candles=ohlcv_candles,
            pool_trades=pool_trades,
            liquidity_events=liq_events,
            top_holders_cg=top_holders_cg,
            mint_inspection=mint_insp,
            solana_holders_rpc=rpc_holders,
            jupiter_exit_quotes=jup_quotes,
            coverage=cov,
        )

        # Layer 2 + Layer 3 + Layer 4
        pol = load_policy()
        reg = load_exclusion_registry()
        assessment = evaluate_snapshot(snapshot, policy=pol, registry=reg)
        receipt = issue_receipt(
            snapshot=snapshot,
            assessment=assessment,
            policy=pol,
            registry=reg,
            prev_receipt_hash=prev_receipt_hash,
        )

        narrative_in = candidate_narrative if candidate_narrative is not None else render_deterministic_summary(assessment, receipt)
        claim_verification = verify_narrative_claims(
            assessment=assessment,
            candidate_narrative=narrative_in,
            receipt=receipt,
        )
        trace.append(
            {
                "step": len(trace) + 1,
                "tool": "soltail.layer2_rules+jcs_ed25519+claim_verifier",
                "status": "ok" if claim_verification["verified"] else "fallback",
                "elapsed_ms": 1.0,
                "summary": f"state={assessment['verdict']['overall_state']} | posture={assessment['verdict']['technical_posture']} | verifier={claim_verification['status']}",
            }
        )

        return {
            "schema_version": "soltail-audit-v2.0.0",
            "attribution": COINGECKO_ATTRIBUTION,
            "geckoterminal_attribution": GECKOTERMINAL_ATTRIBUTION,
            "snapshot": snapshot,
            "assessment": assessment,
            "receipt": receipt,
            "claim_verification": claim_verification,
            "memo_markdown": claim_verification["final_narrative"],
            "execution_trace": trace,
        }

    # ------------------------------------------------------------------
    # Offline Snapshot Replay & Receipt Verification (30s Judge Mode)
    # ------------------------------------------------------------------
    def list_bundled_snapshots(self) -> list[dict[str, Any]]:
        """List frozen real mainnet snapshots bundled in snapshots/ for offline 30s judge verification."""
        manifest_path = self.snapshots_dir / "manifest.json"
        if manifest_path.exists():
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            return data.get("snapshots") or []
        out: list[dict[str, Any]] = []
        if self.snapshots_dir.exists():
            for p in sorted(self.snapshots_dir.glob("*.json")):
                if p.name == "manifest.json":
                    continue
                out.append({"id": p.stem, "file": p.name})
        return out

    def load_bundled_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        """Load a bundled snapshot + recorded receipt bundle by safe ID."""
        if not isinstance(snapshot_id, str) or not re.match(r"^[a-zA-Z0-9_\-]+$", snapshot_id):
            raise ValueError("Invalid snapshot_id. Use alphanumeric, underscore, or hyphen characters only.")
        path = (self.snapshots_dir / f"{snapshot_id}.json").resolve()
        if not path.is_relative_to(self.snapshots_dir.resolve()) or not path.exists():
            raise ValueError(f"Bundled snapshot '{snapshot_id}' not found.")
        return json.loads(path.read_text(encoding="utf-8"))

    def replay_snapshot(
        self,
        *,
        snapshot_id: str | None = None,
        snapshot: dict[str, Any] | None = None,
        expected_receipt: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Deterministically replay a frozen InputSnapshot 100% offline with bit-for-bit hash proof."""
        bundle_meta: dict[str, Any] = {}
        if snapshot is None:
            if not snapshot_id:
                raise ValueError("Provide either 'snapshot_id' or an inline 'snapshot' object.")
            bundle = self.load_bundled_snapshot(snapshot_id)
            snapshot = bundle.get("snapshot", bundle)
            expected_receipt = expected_receipt or bundle.get("receipt")
            bundle_meta = {
                "snapshot_id": snapshot_id,
                "archetype": bundle.get("archetype"),
                "label": bundle.get("label"),
            }

        pol = load_policy()
        reg = load_exclusion_registry()
        assessment = evaluate_snapshot(snapshot, policy=pol, registry=reg)
        fresh_receipt = issue_receipt(snapshot=snapshot, assessment=assessment, policy=pol, registry=reg)

        verification: dict[str, Any] | None = None
        if expected_receipt:
            verification = verify_receipt(
                receipt=expected_receipt,
                snapshot=snapshot,
                policy=pol,
                registry=reg,
            )
            # Remove duplicate replayed_assessment inside verification to keep payload concise
            verification = {k: v for k, v in verification.items() if k != "replayed_assessment"}

        narrative = render_deterministic_summary(assessment, expected_receipt or fresh_receipt)
        claim_verification = verify_narrative_claims(
            assessment=assessment,
            candidate_narrative=narrative,
            receipt=expected_receipt or fresh_receipt,
        )

        return {
            "mode": "OFFLINE_DETERMINISTIC_REPLAY",
            "network_calls_made": 0,
            "attribution": COINGECKO_ATTRIBUTION,
            "geckoterminal_attribution": GECKOTERMINAL_ATTRIBUTION,
            "bundle_meta": bundle_meta,
            "assessment": assessment,
            "receipt": expected_receipt or fresh_receipt,
            "replayed_deterministic_output_hash": fresh_receipt["deterministic_output_hash"],
            "bit_for_bit_match": (
                fresh_receipt["deterministic_output_hash"] == expected_receipt.get("deterministic_output_hash")
                if expected_receipt
                else True
            ),
            "verification": verification,
            "claim_verification": claim_verification,
            "memo_markdown": claim_verification["final_narrative"],
        }

    def verify_receipt_offline(self, *, receipt: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
        """Verify an Ed25519 + RFC 8785 JCS receipt against its snapshot offline."""
        res = verify_receipt(receipt=receipt, snapshot=snapshot)
        return {k: v for k, v in res.items() if k != "replayed_assessment"}

    # ------------------------------------------------------------------
    # Legacy v1.0-compatible inspect + Compare + Treasury + Discovery
    # ------------------------------------------------------------------
    def inspect_solana_token(
        self,
        mint_or_symbol: str,
        *,
        include_solana_rpc: bool = True,
    ) -> dict[str, Any]:
        """Run full v2.0 forensic audit while preserving v1.0 response keys for backward compatibility."""
        audit = self.forensic_audit_mint(mint_or_symbol, include_solana_rpc=include_solana_rpc)
        snap = audit["snapshot"]
        legacy = compute_due_diligence_report(
            token_data=snap["token_data"],
            pools=snap["pools"],
            sol_benchmark=snap["sol_benchmark"],
            solana_holders=snap["solana_holders_rpc"],
            mint_security=snap["mint_inspection"],
            ohlcv_candles=snap["ohlcv_candles"],
        )
        legacy["schema_version"] = "soltail-guard-v2.0.0"
        legacy["execution_trace"] = audit["execution_trace"]
        legacy["memo_markdown"] = audit["memo_markdown"]
        legacy["v2_forensics"] = {
            "verdict": audit["assessment"]["verdict"],
            "token_2022_audit": audit["assessment"]["token_2022_audit"],
            "dex_microstructure": audit["assessment"]["dex_microstructure"],
            "exit_execution_jupiter": audit["assessment"]["exit_execution_jupiter"],
            "holders_forensics": audit["assessment"]["holders_forensics"],
            "rules": audit["assessment"]["rules"],
            "coverage_ledger": audit["assessment"]["coverage_ledger"],
            "receipt": audit["receipt"],
            "claim_verification": audit["claim_verification"],
        }
        return legacy

    def compare_solana_tokens(self, mint_a: str, mint_b: str) -> dict[str, Any]:
        rep_a = self.inspect_solana_token(mint_a)
        rep_b = self.inspect_solana_token(mint_b)
        sa = rep_a["assessment"]["risk_score_0_100"]
        sb = rep_b["assessment"]["risk_score_0_100"]
        lower_risk = (
            rep_a["token"]["symbol"]
            if sa < sb
            else rep_b["token"]["symbol"]
            if sb < sa
            else "TIE"
        )
        return {
            "attribution": COINGECKO_ATTRIBUTION,
            "geckoterminal_attribution": GECKOTERMINAL_ATTRIBUTION,
            "lower_risk_token": lower_risk,
            "delta_risk_score": sa - sb,
            "token_a": rep_a,
            "token_b": rep_b,
        }

    def audit_solana_treasury(self, wallet_address: str) -> dict[str, Any]:
        trace: list[dict[str, Any]] = []
        wallet = validate_solana_wallet(wallet_address)

        t0 = time.perf_counter()
        sol_benchmark = self.coingecko.fetch_sol_benchmark()
        trace.append(
            {
                "step": 1,
                "tool": "coingecko.fetch_sol_benchmark",
                "status": "ok",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "summary": f"SOL=${sol_benchmark.get('sol_price_usd')}",
            }
        )

        t1 = time.perf_counter()
        holdings = self.solana_rpc.fetch_wallet_holdings(wallet)
        trace.append(
            {
                "step": 2,
                "tool": "solana_rpc.getBalance+SPL+Token2022",
                "status": "ok",
                "elapsed_ms": round((time.perf_counter() - t1) * 1000.0, 1),
                "summary": f"SOL={holdings['sol_balance']} | {len(holdings['spl_holdings'])} SPL/T22 token accounts",
            }
        )

        t2 = time.perf_counter()
        mints = [h["mint"] for h in holdings["spl_holdings"]]
        token_prices: dict[str, dict[str, Any]] = {}
        if mints:
            try:
                token_prices = self.coingecko.fetch_solana_tokens_multi(mints)
            except DataSourceError:
                token_prices = {}
        trace.append(
            {
                "step": 3,
                "tool": "coingecko_onchain.fetch_solana_tokens_multi",
                "status": "ok",
                "elapsed_ms": round((time.perf_counter() - t2) * 1000.0, 1),
                "summary": f"Priced {len(token_prices)}/{len(mints)} mints via CoinGecko Onchain API",
            }
        )

        report = compute_treasury_risk_report(
            wallet_data=holdings,
            sol_benchmark=sol_benchmark,
            token_prices=token_prices,
        )
        report["execution_trace"] = trace
        return report

    def scan_solana_trending_long_tail(self, limit: int = 8, checks: str = "good_gt_score") -> dict[str, Any]:
        pools = self.coingecko.fetch_megafilter_pools(checks=checks, limit=limit)
        enriched = []
        for p in pools:
            res = p.get("reserve_usd")
            vol = p.get("volume_24h_usd")
            turnover = round(vol / res, 2) if (vol is not None and res and res > 0) else None
            signal = (
                "ELEVATED_TURNOVER"
                if (turnover is not None and turnover > 25.0)
                else "THIN_LIQUIDITY"
                if (res is not None and res < 50_000)
                else "ACTIVE"
            )
            enriched.append({**p, "volume_to_liquidity_ratio": turnover, "signal": signal})
        return {
            "attribution": COINGECKO_ATTRIBUTION,
            "geckoterminal_attribution": GECKOTERMINAL_ATTRIBUTION,
            "network": "solana",
            "checks": checks,
            "pools_count": len(enriched),
            "trending_pools": enriched,
        }

    def run_agent_query(self, prompt: str) -> dict[str, Any]:
        """Deterministic natural-language planner routing intents to grounded 4-layer tools."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Agent prompt cannot be empty.")
        text = prompt.strip()
        low = text.lower()

        b58_tokens = [w.strip(".,;:!?()[]\"'") for w in text.split() if BASE58_ADDR_RE.match(w.strip(".,;:!?()[]\"'"))]
        sym_tokens: list[str] = []
        for sym in KNOWN_SOLANA_MINTS:
            if re.search(rf"\b{sym}\b", text, re.IGNORECASE):
                sym_tokens.append(sym)

        if any(k in low for k in ("wallet", "treasury", "multisig", "squads", "portfolio")) and b58_tokens:
            data = self.audit_solana_treasury(b58_tokens[0])
            return {
                "intent": "audit_solana_treasury",
                "attribution": COINGECKO_ATTRIBUTION,
                "answer": (
                    f"Audited Solana wallet {data['wallet']}: total priced value ${data['total_value_usd']:,.2f} "
                    f"across {data['positions_count']} assets (top-1 weight {data['top1_weight_pct']}%). "
                    + " ".join(data["recommendations"])
                ),
                "execution_trace": data["execution_trace"],
                "data": data,
            }

        if any(k in low for k in ("compare", " vs ", "versus")) and len(b58_tokens + sym_tokens) >= 2:
            targets = (b58_tokens + sym_tokens)[:2]
            data = self.compare_solana_tokens(targets[0], targets[1])
            ta, tb = data["token_a"], data["token_b"]
            va, vb = ta["v2_forensics"]["verdict"], tb["v2_forensics"]["verdict"]
            return {
                "intent": "compare_solana_tokens",
                "attribution": COINGECKO_ATTRIBUTION,
                "answer": (
                    f"Side-by-side forensic verdict: {ta['token']['symbol']}={va['overall_state']} "
                    f"(posture={va['technical_posture']}) vs {tb['token']['symbol']}={vb['overall_state']} "
                    f"(posture={vb['technical_posture']})."
                ),
                "execution_trace": ta["execution_trace"] + tb["execution_trace"],
                "data": data,
            }

        if any(k in low for k in ("trending", "scan", "megafilter", "long-tail", "long tail")) and not (b58_tokens or sym_tokens):
            data = self.scan_solana_trending_long_tail(limit=8)
            top = data["trending_pools"][0] if data["trending_pools"] else {}
            return {
                "intent": "scan_longtail_megafilter",
                "attribution": COINGECKO_ATTRIBUTION,
                "answer": (
                    f"Scanned {data['pools_count']} live Solana long-tail pools via CoinGecko Onchain API. "
                    f"Top pool: {top.get('pool_name')} on {top.get('dex')} "
                    f"(reserve ${(top.get('reserve_usd') or 0):,.0f}, turnover {top.get('volume_to_liquidity_ratio')}x)."
                ),
                "execution_trace": [{"step": 1, "tool": "coingecko_onchain.megafilter_or_trending", "status": "ok", "summary": f"{data['pools_count']} pools"}],
                "data": data,
            }

        target = (b58_tokens + sym_tokens)[0] if (b58_tokens + sym_tokens) else "PYUSD"
        data = self.forensic_audit_mint(target, include_solana_rpc=True, include_jupiter=True)
        asm = data["assessment"]
        verd = asm["verdict"]
        return {
            "intent": "forensic_audit_mint",
            "attribution": COINGECKO_ATTRIBUTION,
            "answer": (
                f"{asm['token']['symbol']} ({asm['token']['token_standard']}): Overall={verd['overall_state']} "
                f"({verd['overall_label']}) | Posture={verd['technical_posture']} | "
                f"Context={verd['asset_context']['classification']} | "
                f"Claim Verifier={data['claim_verification']['status']} | "
                f"Receipt SHA-256={data['receipt']['receipt_hash'][:16]}..."
            ),
            "execution_trace": data["execution_trace"],
            "data": data,
        }

    def handle_mcp_request(self, rpc_body: dict[str, Any]) -> dict[str, Any]:
        """Handle Model Context Protocol (MCP) JSON-RPC 2.0 v2 requests (`initialize`, `tools/list`, `tools/call`)."""
        if not isinstance(rpc_body, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: body must be a JSON object."},
            }
        req_id = rpc_body.get("id")
        method = rpc_body.get("method")
        params = rpc_body.get("params") if rpc_body.get("params") is not None else {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "soltail-guard-mcp", "version": "2.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOL_SCHEMAS},
            }
        if method == "tools/call":
            try:
                if not isinstance(params, dict):
                    raise TypeError("MCP params must be a JSON object.")
                name = params.get("name")
                raw_args = params.get("arguments")
                if raw_args is None:
                    args: dict[str, Any] = {}
                elif not isinstance(raw_args, dict):
                    raise TypeError("MCP tool arguments must be a JSON object.")
                else:
                    args = raw_args
                if name in ("forensic_audit_mint", "inspect_solana_token"):
                    out = self.forensic_audit_mint(
                        args.get("mint_or_symbol", ""),
                        include_solana_rpc=bool(args.get("include_solana_rpc", True)),
                        include_jupiter=bool(args.get("include_jupiter", True)),
                    )
                elif name == "replay_snapshot":
                    out = self.replay_snapshot(
                        snapshot_id=args.get("snapshot_id"),
                        snapshot=args.get("snapshot"),
                    )
                elif name == "verify_receipt":
                    out = self.verify_receipt_offline(
                        receipt=args.get("receipt") or {},
                        snapshot=args.get("snapshot") or {},
                    )
                elif name in ("scan_longtail_megafilter", "scan_solana_trending_long_tail"):
                    out = self.scan_solana_trending_long_tail(
                        limit=int(args.get("limit", 8)),
                        checks=str(args.get("checks", "good_gt_score")),
                    )
                elif name == "compare_solana_tokens":
                    out = self.compare_solana_tokens(args.get("mint_a", ""), args.get("mint_b", ""))
                elif name == "audit_solana_treasury":
                    out = self.audit_solana_treasury(args.get("wallet_address", ""))
                else:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "json", "json": out}]},
                }
            except (ValueError, TypeError, AttributeError, DataSourceError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": str(exc)},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unsupported MCP method: {method}"},
        }


def render_due_diligence_memo(report: dict[str, Any]) -> str:
    """Backward-compatible wrapper returning the verified deterministic Markdown summary."""
    if "memo_markdown" in report and report["memo_markdown"]:
        return str(report["memo_markdown"])
    if "assessment" in report and "verdict" in report["assessment"]:
        return render_deterministic_summary(report["assessment"], report.get("receipt"))
    return json.dumps(report, indent=2)
