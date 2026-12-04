"""Pure deterministic Layer 2 forensic rules engine (Zero I/O, Zero wall-clock, Zero LLM).

Operates strictly on an immutable InputSnapshot + versioned policy YAML + exclusion registry JSON.
Enforces 4 strict states (OBSERVED_RISK, NO_SIGNAL_IN_WINDOW, INSUFFICIENT_DATA, NOT_EVALUATED)
and the invariant: NEVER emit SAFE/LOW_RISK on incomplete coverage.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from soltail_guard.analytics import (
    COINGECKO_ATTRIBUTION,
    compute_holder_metrics,
    compute_ohlcv_metrics,
)

GECKOTERMINAL_ATTRIBUTION = "On-chain data provided by GeckoTerminal"
STATE_OBSERVED_RISK = "OBSERVED_RISK"
STATE_NO_SIGNAL = "NO_SIGNAL_IN_WINDOW"
STATE_INSUFFICIENT_DATA = "INSUFFICIENT_DATA"
STATE_NOT_EVALUATED = "NOT_EVALUATED"

_POLICIES_DIR = Path(__file__).resolve().parent / "policies"
DEFAULT_POLICY_PATH = _POLICIES_DIR / "policy.v1.yaml"
DEFAULT_REGISTRY_PATH = _POLICIES_DIR / "exclusion_registry.v1.json"


def load_policy(path: Path | None = None) -> dict[str, Any]:
    target = path or DEFAULT_POLICY_PATH
    with target.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Policy file {target} must deserialize to a mapping.")
    return data


def load_exclusion_registry(path: Path | None = None) -> dict[str, Any]:
    target = path or DEFAULT_REGISTRY_PATH
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Exclusion registry {target} must deserialize to a JSON object.")
    return data


def _rule(
    *,
    rule_id: str,
    domain: str,
    state: str,
    severity: str,
    metric: str,
    evidence: str,
    source: str,
    limitation: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "domain": domain,
        "state": state,
        "severity": severity,
        "metric": metric,
        "evidence": evidence,
        "source": source,
        "limitation": limitation,
    }


def _classify_holder_entry(
    address: str,
    label: str,
    wallet_tag: str,
    registry: dict[str, Any],
) -> tuple[str, bool, str]:
    """Return (bucket, exclude_from_adjusted, reason)."""
    low = f"{label} {wallet_tag}".lower()
    if address in (registry.get("burn_addresses") or {}):
        return "BURN", True, registry["burn_addresses"][address]
    amm_map = registry.get("amm_programs_and_authorities") or {}
    if address in amm_map:
        ent = amm_map[address]
        return ent["category"], bool(ent.get("exclude_from_whale_concentration", True)), ent["label"]
    lockers = registry.get("lockers") or {}
    if address in lockers:
        ent = lockers[address]
        return ent["lock_type"], bool(ent.get("exclude_from_whale_concentration", False)), ent["label"]
    for kw in registry.get("cex_label_keywords") or []:
        if kw in low:
            return "CEX_WALLET", True, f"CEX-tagged wallet ({wallet_tag or label})"
    for kw in registry.get("amm_label_keywords") or []:
        if kw in low:
            return "AMM_VAULT", True, f"AMM/Pool vault ({wallet_tag or label})"
    if "streamflow" in low:
        return "REVOCABLE_LOCK", False, "Streamflow (Revocable Lock)"
    if "jupiter lock" in low:
        return "NON_CANCELABLE_LOCK", True, "Jupiter Lock (Non-cancelable)"
    if "burn" in low or "dead" in low:
        return "BURN", True, "Burn label"
    return "UNCLASSIFIED_HOLDER", False, "Unclassified on-chain account (Sybil lower bound)"


def evaluate_snapshot(
    snapshot: dict[str, Any],
    *,
    policy: dict[str, Any] | None = None,
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure deterministic evaluation of a frozen InputSnapshot. Zero network/clock I/O."""
    pol = policy or load_policy()
    reg = registry or load_exclusion_registry()
    thr = pol.get("thresholds") or {}
    thr_liq = thr.get("liquidity") or {}
    thr_hold = thr.get("holders") or {}
    thr_exit = thr.get("exit_quotes") or {}
    thr_beh = thr.get("behavioral") or {}
    thr_t22 = thr.get("token_2022") or {}

    mint = str(snapshot.get("mint") or "")
    captured_at = str(snapshot.get("captured_at_utc") or "")
    token_data = snapshot.get("token_data") or {}
    token_info = snapshot.get("token_info") or {}
    pools = snapshot.get("pools") or []
    sol_benchmark = snapshot.get("sol_benchmark") or {}
    ohlcv_candles = snapshot.get("ohlcv_candles") or []
    pool_trades = snapshot.get("pool_trades") or {}
    liq_events = snapshot.get("liquidity_events") or {}
    top_holders_cg = snapshot.get("top_holders_cg") or {}
    mint_insp = snapshot.get("mint_inspection") or {}
    rpc_holders = snapshot.get("solana_holders_rpc") or {}
    jup_quotes = snapshot.get("jupiter_exit_quotes") or {}
    cov_ledger = snapshot.get("coverage_ledger") or {}

    rules: list[dict[str, Any]] = []
    slot_str = f"slot {mint_insp.get('slot')}" if mint_insp.get("slot") is not None else "slot unavailable"

    # ------------------------------------------------------------------
    # 1. Context vs Technical Posture (Regulated Issuer Separation)
    # ------------------------------------------------------------------
    reg_issuers = reg.get("regulated_issuers") or {}
    issuer_ctx = reg_issuers.get(mint)
    gt_verified = bool(token_info.get("gt_verified", False))
    if issuer_ctx:
        asset_context = {
            "classification": "REGULATED_ISSUER",
            "issuer": issuer_ctx["issuer"],
            "regulator": issuer_ctx["regulator"],
            "gt_verified": gt_verified,
            "note": issuer_ctx["note"],
        }
    elif gt_verified or token_data.get("coingecko_coin_id"):
        asset_context = {
            "classification": "VERIFIED_ESTABLISHED_ASSET",
            "issuer": token_data.get("name") or "Known Project",
            "regulator": None,
            "gt_verified": gt_verified,
            "note": "Listed on CoinGecko / GeckoTerminal verified metadata; technical controls still audited independently.",
        }
    else:
        asset_context = {
            "classification": "UNVERIFIED_LONG_TAIL",
            "issuer": None,
            "regulator": None,
            "gt_verified": False,
            "note": "Unverified long-tail Solana token; active authorities or opaque extensions carry elevated technical counterparty risk.",
        }

    # ------------------------------------------------------------------
    # 2. Mint / Freeze / Token-2022 / 2nd-Hop BPF / Squads v4 Governance
    # ------------------------------------------------------------------
    posture_tags: list[str] = []
    mint_available = bool(mint_insp and not mint_insp.get("error") and mint_insp.get("owner_program"))
    t22 = mint_insp.get("token_2022") or {}
    gov = mint_insp.get("authority_governance") or {}
    is_token_2022 = bool(mint_insp.get("is_token_2022", False))
    has_confidential = bool(t22.get("confidential_transfer_present", False))

    if not mint_available:
        rules.append(
            _rule(
                rule_id="AUTH-01",
                domain="token_program",
                state=STATE_INSUFFICIENT_DATA,
                severity="HIGH",
                metric="Mint/Freeze/Token-2022 RPC unavailable",
                evidence=f"Solana RPC getAccountInfo(jsonParsed) failed or skipped ({mint_insp.get('error', 'missing')}).",
                source="Solana Mainnet RPC",
                limitation="Cannot confirm whether supply is capped, freezable, or uses Token-2022 extensions.",
            )
        )
    else:
        # AUTH-01: Mint Authority
        m_auth = mint_insp.get("mint_authority")
        m_gov = (gov.get("mint_authority") or {}).get("kind", "UNCHECKED")
        if m_auth is not None:
            posture_tags.append("MUTABLE")
            rules.append(
                _rule(
                    rule_id="AUTH-01",
                    domain="token_program",
                    state=STATE_OBSERVED_RISK,
                    severity="INFO" if issuer_ctx else "HIGH",
                    metric=f"MintAuthority=ACTIVE ({m_gov})",
                    evidence=f"Active mintAuthority {m_auth} (governance: {m_gov}); supply can be minted.",
                    source=f"Solana RPC getAccountInfo(finalized, {slot_str})",
                    limitation="Does not inspect off-chain multisig signer identities behind Squads v4 or custodial keys.",
                )
            )
        else:
            rules.append(
                _rule(
                    rule_id="AUTH-01",
                    domain="token_program",
                    state=STATE_NO_SIGNAL,
                    severity="INFO",
                    metric="MintAuthority=REVOKED",
                    evidence="mintAuthority is null on finalized chain state; additional supply cannot be minted.",
                    source=f"Solana RPC getAccountInfo(finalized, {slot_str})",
                    limitation="Point-in-time finalized state.",
                )
            )

        # AUTH-02: Freeze Authority
        f_auth = mint_insp.get("freeze_authority")
        f_gov = (gov.get("freeze_authority") or {}).get("kind", "UNCHECKED")
        if f_auth is not None:
            posture_tags.append("CUSTODIAL")
            rules.append(
                _rule(
                    rule_id="AUTH-02",
                    domain="token_program",
                    state=STATE_OBSERVED_RISK,
                    severity="INFO" if issuer_ctx else "HIGH",
                    metric=f"FreezeAuthority=ACTIVE ({f_gov})",
                    evidence=f"Active freezeAuthority {f_auth} (governance: {f_gov}); individual token accounts can be frozen.",
                    source=f"Solana RPC getAccountInfo(finalized, {slot_str})",
                    limitation="For regulated fiat-backed stablecoins this is standard compliance posture; for anonymous tokens it enables transfer freezing.",
                )
            )
        else:
            rules.append(
                _rule(
                    rule_id="AUTH-02",
                    domain="token_program",
                    state=STATE_NO_SIGNAL,
                    severity="INFO",
                    metric="FreezeAuthority=REVOKED",
                    evidence="freezeAuthority is null on finalized chain state.",
                    source=f"Solana RPC getAccountInfo(finalized, {slot_str})",
                    limitation="Does not cover Token-2022 PermanentDelegate or Pausable extensions (checked in T22 rules).",
                )
            )

        # AUTH-03: CoinGecko vs Solana RPC Discrepancy Audit
        cg_m = token_info.get("mint_authority_cg")
        cg_f = token_info.get("freeze_authority_cg")
        if (m_auth is not None and cg_m is None) or (f_auth is not None and cg_f is None):
            rules.append(
                _rule(
                    rule_id="AUTH-03",
                    domain="token_program",
                    state=STATE_OBSERVED_RISK,
                    severity="MEDIUM",
                    metric="Aggregator-vs-RPC Discrepancy Detected",
                    evidence=(
                        f"CoinGecko /info reported mint_authority={cg_m}, freeze_authority={cg_f}, "
                        f"whereas Solana RPC jsonParsed confirmed mintAuthority={m_auth is not None}, "
                        f"freezeAuthority={f_auth is not None} ({mint_insp.get('token_standard')})."
                    ),
                    source="Cross-check: CoinGecko /info vs Solana RPC jsonParsed",
                    limitation="Demonstrates why direct Solana RPC jsonParsed verification is mandatory alongside market aggregators.",
                )
            )

        # Token-2022 Extensions Rules (T22-01..T22-07)
        if not is_token_2022:
            rules.append(
                _rule(
                    rule_id="T22-01",
                    domain="token_program",
                    state=STATE_NOT_EVALUATED,
                    severity="INFO",
                    metric="Standard=SPL_TOKEN (Classic)",
                    evidence="Mint owned by classic SPL Token Program; Token-2022 extension rules do not apply.",
                    source=f"Solana RPC getAccountInfo(finalized, {slot_str})",
                    limitation="Not applicable to classic SPL tokens.",
                )
            )
        else:
            exts = t22.get("extensions") or []
            # T22-01: PermanentDelegate
            pdel = t22.get("permanent_delegate")
            if pdel:
                posture_tags.append("CUSTODIAL")
                pdel_gov = (gov.get("permanent_delegate") or {}).get("kind", "UNCHECKED")
                rules.append(
                    _rule(
                        rule_id="T22-01",
                        domain="token_program",
                        state=STATE_OBSERVED_RISK,
                        severity="INFO" if issuer_ctx else "HIGH",
                        metric=f"PermanentDelegate=ACTIVE ({pdel_gov})",
                        evidence=(
                            f"Token-2022 PermanentDelegate is active ({pdel}, {pdel_gov}): delegate can transfer or burn "
                            "tokens from any account. Note: PermanentDelegate is revocable only by the delegate itself via "
                            "SetAuthority(AuthorityType::PermanentDelegate), never by token holders."
                        ),
                        source=f"Solana RPC Token-2022 jsonParsed ({slot_str})",
                        limitation="Posture is expected for NYDFS-regulated stablecoins (e.g., PYUSD), critical for unverified tokens.",
                    )
                )
            # T22-02: TransferHook + 2nd-Hop BPFLoaderUpgradeable
            th = t22.get("transfer_hook") or {}
            if th.get("present"):
                if th.get("is_upgradeable") is True:
                    posture_tags.append("MUTABLE")
                    rules.append(
                        _rule(
                            rule_id="T22-02",
                            domain="token_program",
                            state=STATE_OBSERVED_RISK,
                            severity="HIGH",
                            metric="TransferHook=UPGRADEABLE_BPF_PROGRAM",
                            evidence=(
                                f"2nd-hop BPFLoaderUpgradeable audit found hook program {th.get('program_id')} "
                                f"-> ProgramData {th.get('program_data_address')} has ACTIVE upgradeAuthority "
                                f"{th.get('upgrade_authority')} (extraAccountMetas initialized={th.get('extra_account_metas_initialized')}). "
                                "Hook logic can be silently rewritten on-chain."
                            ),
                            source=f"Solana RPC 2nd-hop BPFLoaderUpgradeable ({slot_str})",
                            limitation="Does not statically decompile SBF bytecode; audits mutability and PDA initialization.",
                        )
                    )
                elif th.get("hook_authority_active_no_program"):
                    posture_tags.append("MUTABLE")
                    rules.append(
                        _rule(
                            rule_id="T22-02",
                            domain="token_program",
                            state=STATE_OBSERVED_RISK,
                            severity="INFO" if issuer_ctx else "MEDIUM",
                            metric="TransferHook=AUTHORITY_ACTIVE_NO_PROGRAM",
                            evidence=(
                                f"TransferHook extension is initialized with active authority {th.get('hook_authority')} "
                                "and programId=null; authority may attach a hook program in the future."
                            ),
                            source=f"Solana RPC Token-2022 jsonParsed ({slot_str})",
                            limitation="No hook bytecode executes today while programId is null.",
                        )
                    )
                elif th.get("program_id"):
                    rules.append(
                        _rule(
                            rule_id="T22-02",
                            domain="token_program",
                            state=STATE_NO_SIGNAL,
                            severity="INFO",
                            metric="TransferHook=IMMUTABLE_PROGRAM",
                            evidence=(
                                f"2nd-hop BPFLoaderUpgradeable audit confirmed hook program {th.get('program_id')} "
                                "has upgradeAuthority=null (immutable)."
                            ),
                            source=f"Solana RPC 2nd-hop BPFLoaderUpgradeable ({slot_str})",
                            limitation="Immutability confirms code cannot change, not that hook logic is fee-free. Check Orca #1372 DEX compatibility.",
                        )
                    )
            # T22-03: TransferFeeConfig (2-epoch delay check)
            tf = t22.get("transfer_fee") or {}
            if tf.get("present"):
                older_bps = int(tf.get("older_fee_bps") or 0)
                newer_bps = int(tf.get("newer_fee_bps") or 0)
                max_bps = max(older_bps, newer_bps)
                has_cfg_auth = tf.get("transfer_fee_config_authority") is not None
                if has_cfg_auth:
                    posture_tags.append("MUTABLE")
                pending_chg = bool(tf.get("has_pending_epoch_fee_change"))
                if max_bps >= int(thr_t22.get("warn_transfer_fee_bps", 100)) or pending_chg or has_cfg_auth:
                    rules.append(
                        _rule(
                            rule_id="T22-03",
                            domain="token_program",
                            state=STATE_OBSERVED_RISK if (max_bps > 0 or pending_chg or (has_cfg_auth and not issuer_ctx)) else STATE_NO_SIGNAL,
                            severity="HIGH" if max_bps >= int(thr_t22.get("high_transfer_fee_bps", 500)) else ("INFO" if (issuer_ctx and max_bps == 0) else "MEDIUM"),
                            metric=f"TransferFee older={older_bps}bps / newer={newer_bps}bps (epoch {tf.get('newer_fee_epoch')})",
                            evidence=(
                                f"TransferFeeConfig active (older={older_bps} bps, newer={newer_bps} bps, "
                                f"configAuthority={tf.get('transfer_fee_config_authority')}). "
                                "Token-2022 fee updates take effect after a 2-epoch delay."
                            ),
                            source=f"Solana RPC Token-2022 jsonParsed ({slot_str})",
                            limitation="Zero current bps with an active configAuthority can still schedule a future fee with 2-epoch lead time.",
                        )
                    )
            # T22-04: MintCloseAuthority
            if t22.get("mint_close_authority"):
                posture_tags.append("MUTABLE")
                rules.append(
                    _rule(
                        rule_id="T22-04",
                        domain="token_program",
                        state=STATE_OBSERVED_RISK,
                        severity="INFO" if issuer_ctx else "MEDIUM",
                        metric="MintCloseAuthority=ACTIVE",
                        evidence=(
                            f"MintCloseAuthority is active ({t22.get('mint_close_authority')}); if supply reaches zero, "
                            "the mint account can be closed and re-initialized (resurrection risk)."
                        ),
                        source=f"Solana RPC Token-2022 jsonParsed ({slot_str})",
                        limitation="Only executable when total token supply equals 0.",
                    )
                )
            # T22-05: ConfidentialTransferMint (Opacity)
            if has_confidential:
                posture_tags.append("OPACO")
                rules.append(
                    _rule(
                        rule_id="T22-05",
                        domain="token_program",
                        state=STATE_OBSERVED_RISK,
                        severity="INFO" if issuer_ctx else "MEDIUM",
                        metric="ConfidentialTransferMint=PRESENT (Balances Opaque)",
                        evidence=(
                            "ConfidentialTransfer extension is enabled on this mint. Encrypted balances cannot be "
                            "reliably aggregated from public holder tables; holder concentration rules are degraded to INSUFFICIENT_DATA."
                        ),
                        source=f"Solana RPC Token-2022 jsonParsed ({slot_str})",
                        limitation="Public balances reflect only non-confidential portion of supply.",
                    )
                )
            # T22-06: Pausable / DefaultAccountState=frozen
            if t22.get("pausable_present") or str(t22.get("default_account_state") or "").lower() == "frozen":
                posture_tags.append("HALTABLE")
                rules.append(
                    _rule(
                        rule_id="T22-06",
                        domain="token_program",
                        state=STATE_OBSERVED_RISK,
                        severity="HIGH" if not issuer_ctx else "MEDIUM",
                        metric=f"Pausable={t22.get('pausable_present')} | DefaultState={t22.get('default_account_state')}",
                        evidence="Token-2022 haltable control detected (Pausable extension or DefaultAccountState=frozen).",
                        source=f"Solana RPC Token-2022 jsonParsed ({slot_str})",
                        limitation="New recipient accounts may require issuer thaw or transfers may be globally paused.",
                    )
                )
            # T22-07: DEX Compatibility Warning
            if exts:
                non_benign = [e for e in exts if e not in ("metadataPointer", "tokenMetadata")]
                if not non_benign:
                    posture_tags.append("BENIGN")
                else:
                    rules.append(
                        _rule(
                            rule_id="T22-07",
                            domain="token_program",
                            state=STATE_OBSERVED_RISK if not issuer_ctx else STATE_NO_SIGNAL,
                            severity="INFO",
                            metric=f"Token-2022 Extensions ({len(exts)}): {', '.join(exts[:6])}",
                            evidence=(
                                f"DEX Compatibility Advisory: {pol.get('dex_compatibility_notes', {}).get('raydium_amm_v4', '')} "
                                f"{pol.get('dex_compatibility_notes', {}).get('orca_whirlpools', '')}"
                            ).strip(),
                            source="Deterministic DEX Allowlist Policy",
                            limitation="Verify target AMM routing via Jupiter Quote exit simulation (EXIT-01..03).",
                        )
                    )

    if not posture_tags and mint_available:
        posture_tags.append("BENIGN")
    posture_tags = sorted(set(posture_tags))

    # ------------------------------------------------------------------
    # 3. DEX Microstructure & Liquidity Rules (LIQ-01..LIQ-05)
    # ------------------------------------------------------------------
    price_usd = token_data.get("price_usd")
    fdv_usd = token_data.get("fdv_usd")
    market_cap_usd = token_data.get("market_cap_usd")  # Never silently replaced by FDV!
    reserve_usd = token_data.get("total_reserve_usd")
    volume_24h_usd = token_data.get("volume_24h_usd")

    pool_reserves = [p["reserve_usd"] for p in pools if p.get("reserve_usd") is not None and p["reserve_usd"] > 0]
    pool_prices = [p["base_token_price_usd"] for p in pools if p.get("base_token_price_usd") is not None and p["base_token_price_usd"] > 0]
    total_top_pool_reserve = sum(pool_reserves)
    primary_pool = pools[0] if pools else {}
    primary_dex = str(primary_pool.get("dex") or "unknown").lower()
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
    liq_to_fdv_pct = (
        round((reserve_usd / fdv_usd) * 100.0, 4)
        if reserve_usd is not None and fdv_usd and fdv_usd > 0
        else None
    )
    quote_liq = primary_pool.get("quote_token_liquidity_usd") or token_data.get("top_pool_quote_liquidity_usd")
    launchpad_details = primary_pool.get("launchpad_details") or token_data.get("launchpad_details")
    is_bonding_curve = bool(launchpad_details and not launchpad_details.get("completed", True))

    if reserve_usd is None or not pools:
        rules.append(
            _rule(
                rule_id="LIQ-01",
                domain="liquidity",
                state=STATE_INSUFFICIENT_DATA,
                severity="HIGH",
                metric="Reserve=N/A (No graduated DEX pools)",
                evidence="No graduated Solana DEX pool reserve telemetry available from CoinGecko Onchain API.",
                source="CoinGecko Onchain /tokens + /pools",
                limitation="Pre-graduation bonding-curve or unindexed tokens cannot be graded as low risk.",
            )
        )
    elif reserve_usd < float(thr_liq.get("low_reserve_usd", 50_000.0)):
        rules.append(
            _rule(
                rule_id="LIQ-01",
                domain="liquidity",
                state=STATE_OBSERVED_RISK,
                severity="HIGH",
                metric=f"Reserve=${reserve_usd:,.2f} (< $50,000)",
                evidence=f"Total DEX reserve (${reserve_usd:,.2f}) across {len(pools)} pools is critically thin; high slippage risk.",
                source="CoinGecko Onchain /tokens",
                limitation="Total TVL includes base + quote sides; verify real exit impact via Jupiter Quote (EXIT-01..03).",
            )
        )
    elif reserve_usd < float(thr_liq.get("min_healthy_reserve_usd", 250_000.0)):
        rules.append(
            _rule(
                rule_id="LIQ-01",
                domain="liquidity",
                state=STATE_OBSERVED_RISK,
                severity="MEDIUM",
                metric=f"Reserve=${reserve_usd:,.2f} (< $250,000)",
                evidence=f"Total DEX reserve (${reserve_usd:,.2f}) is thin for institutional clip sizes ($2.5k-$10k).",
                source="CoinGecko Onchain /tokens",
                limitation="Verify real exit impact via Jupiter Quote tiers.",
            )
        )
    else:
        rules.append(
            _rule(
                rule_id="LIQ-01",
                domain="liquidity",
                state=STATE_NO_SIGNAL,
                severity="INFO",
                metric=f"Reserve=${reserve_usd:,.2f}",
                evidence=f"Total DEX reserve (${reserve_usd:,.2f}) across {len(pools)} inspected pools exceeds $250,000 baseline.",
                source="CoinGecko Onchain /tokens",
                limitation="Headline reserve can mask narrow CLMM ticks; verify Jupiter Quote executable exit.",
            )
        )

    # LIQ-02: Liquidity-to-FDV & Market Cap Transparency (never substitute null market_cap with FDV)
    if liq_to_fdv_pct is None:
        rules.append(
            _rule(
                rule_id="LIQ-02",
                domain="liquidity",
                state=STATE_INSUFFICIENT_DATA,
                severity="MEDIUM",
                metric="Liq/FDV=N/A",
                evidence="FDV or reserve is missing; Liquidity/FDV ratio cannot be computed.",
                source="CoinGecko Onchain /tokens",
                limitation="Market cap is preserved strictly as null when unavailable (never silently replaced with FDV).",
            )
        )
    elif liq_to_fdv_pct < float(thr_liq.get("min_liq_to_fdv_pct", 0.25)):
        rules.append(
            _rule(
                rule_id="LIQ-02",
                domain="liquidity",
                state=STATE_OBSERVED_RISK,
                severity="HIGH",
                metric=f"Liq/FDV={liq_to_fdv_pct:.4f}% (< 0.25%)",
                evidence=(
                    f"Liquidity-to-FDV is {liq_to_fdv_pct:.4f}% (FDV=${fdv_usd:,.0f}, "
                    f"market_cap={'null' if market_cap_usd is None else f'${market_cap_usd:,.0f}'})."
                ),
                source="CoinGecko Onchain /tokens",
                limitation="Low Liq/FDV can reflect large locked/uncirculated supply or inflated valuation.",
            )
        )
    else:
        rules.append(
            _rule(
                rule_id="LIQ-02",
                domain="liquidity",
                state=STATE_NO_SIGNAL,
                severity="INFO",
                metric=f"Liq/FDV={liq_to_fdv_pct:.4f}%",
                evidence=(
                    f"Liquidity-to-FDV is {liq_to_fdv_pct:.4f}% (market_cap="
                    f"{'null (preserved, not substituted)' if market_cap_usd is None else f'${market_cap_usd:,.0f}'})."
                ),
                source="CoinGecko Onchain /tokens",
                limitation="FDV includes uncirculated tokens.",
            )
        )

    # LIQ-03: DEX Architecture Microstructure (CLMM / DLMM / Bonding Curve / Quote-Side Depth)
    dex_notes: list[str] = []
    if is_bonding_curve:
        dex_notes.append("Pre-graduation bonding curve detected (incomplete DEX liquidity).")
    if "clmm" in primary_dex or "whirlpool" in primary_dex or "orca" in primary_dex:
        dex_notes.append(f"Primary DEX '{primary_dex}' uses concentrated liquidity (CLMM); narrow-range positions can evaporate outside tick bounds.")
    if "dlmm" in primary_dex:
        dex_notes.append("Primary DEX 'meteora-dlmm' uses discrete bins; verify unilateral bin risk via Jupiter Quote tiers.")
    if quote_liq is not None and primary_pool.get("reserve_usd") and primary_pool["reserve_usd"] > 0:
        q_ratio = quote_liq / primary_pool["reserve_usd"]
        if q_ratio < float(thr_liq.get("min_quote_share_ratio", 0.20)):
            dex_notes.append(f"Quote-token liquidity share is only {q_ratio*100:.1f}% (${quote_liq:,.0f} of ${primary_pool['reserve_usd']:,.0f}); base-heavy pool.")

    rules.append(
        _rule(
            rule_id="LIQ-03",
            domain="liquidity",
            state=STATE_INSUFFICIENT_DATA if is_bonding_curve else (STATE_OBSERVED_RISK if dex_notes else STATE_NO_SIGNAL),
            severity="HIGH" if is_bonding_curve else ("MEDIUM" if dex_notes else "INFO"),
            metric=f"PrimaryDEX={primary_dex} | Dispersion={pool_price_dispersion_pct}%",
            evidence=" ".join(dex_notes) if dex_notes else f"Standard AMM depth across {len(pools)} pools on {primary_dex}.",
            source="CoinGecko Onchain /pools + DEX Microstructure Rules",
            limitation="Tick-level LP distribution is approximated using DEX type + Jupiter multi-clip quote impact.",
        )
    )

    # LIQ-04: Liquidity Events (strictly gated to pumpswap & meteora-damm-v2)
    if not liq_events or liq_events.get("supported") is False:
        rules.append(
            _rule(
                rule_id="LIQ-04",
                domain="liquidity",
                state=STATE_NOT_EVALUATED,
                severity="INFO",
                metric=f"LiquidityEvents=NOT_SUPPORTED ({primary_dex})",
                evidence=(
                    f"CoinGecko /liquidity_events supports only pumpswap and meteora-damm-v2; skipped for '{primary_dex}' "
                    "to prevent HTTP 400 quota waste."
                ),
                source="CoinGecko Onchain /liquidity_events (DEX-gated)",
                limitation="LP add/remove stream not exposed by CoinGecko for Raydium, Orca, or Meteora DLMM.",
            )
        )
    elif not liq_events.get("available"):
        rules.append(
            _rule(
                rule_id="LIQ-04",
                domain="liquidity",
                state=STATE_INSUFFICIENT_DATA,
                severity="INFO",
                metric=f"LiquidityEvents=UNAVAILABLE ({liq_events.get('reason', 'tier')})",
                evidence=f"Pool is on supported DEX '{primary_dex}', but liquidity_events requires Analyst/Pro tier ({liq_events.get('reason')}).",
                source="CoinGecko Onchain /liquidity_events",
                limitation="Configure COINGECKO_PRO_API_KEY (free hackathon Analyst key) to activate LP removal telemetry.",
            )
        )
    else:
        removes = int(liq_events.get("removes_count") or 0)
        adds = int(liq_events.get("adds_count") or 0)
        rules.append(
            _rule(
                rule_id="LIQ-04",
                domain="liquidity",
                state=STATE_OBSERVED_RISK if (removes > adds and removes >= 3) else STATE_NO_SIGNAL,
                severity="MEDIUM" if (removes > adds and removes >= 3) else "INFO",
                metric=f"LP Events: {adds} adds / {removes} removes",
                evidence=f"Observed {adds} LP deposits and {removes} LP withdrawals on {primary_dex}.",
                source="CoinGecko Onchain /liquidity_events",
                limitation="Window reflects recent CoinGecko event page only.",
            )
        )

    # ------------------------------------------------------------------
    # 4. Executable Exit Liquidity (Jupiter Quote API: $500 / $2,500 / $10,000)
    # ------------------------------------------------------------------
    jup_tiers = jup_quotes.get("tiers") or []
    exit_summary: dict[str, Any] = {
        "available": bool(jup_quotes.get("available")),
        "output_symbol": jup_quotes.get("output_symbol", "USDC"),
        "tiers": jup_tiers,
    }
    if not jup_quotes or not jup_quotes.get("available"):
        rules.append(
            _rule(
                rule_id="EXIT-01",
                domain="exit_quote",
                state=STATE_INSUFFICIENT_DATA,
                severity="HIGH",
                metric="JupiterQuote=NO_EXECUTABLE_ROUTE",
                evidence=f"Jupiter Quote v1 (maxAccounts=64) returned no executable exit route ({jup_quotes.get('reason', 'no_route')}).",
                source="Jupiter Quote API v1",
                limitation="Token may be illiquid, non-transferable, on an unrouted bonding curve, or temporarily unquotable.",
            )
        )
    else:
        tier_map = {int(t["size_usd"]): t for t in jup_tiers if "size_usd" in t}
        t500 = tier_map.get(500, {})
        t2500 = tier_map.get(2500, {})
        t10000 = tier_map.get(10000, {})
        imp500 = t500.get("price_impact_pct")
        imp2500 = t2500.get("price_impact_pct")
        imp10000 = t10000.get("price_impact_pct")
        no_route_large = bool(t10000.get("no_route")) or bool(t2500.get("no_route"))

        high_impact = (
            no_route_large
            or (imp500 is not None and imp500 >= float(thr_exit.get("warn_impact_500_pct", 2.0)))
            or (imp2500 is not None and imp2500 >= float(thr_exit.get("high_impact_2500_pct", 5.0)))
            or (imp10000 is not None and imp10000 >= float(thr_exit.get("high_impact_10000_pct", 12.0)))
        )
        rules.append(
            _rule(
                rule_id="EXIT-01",
                domain="exit_quote",
                state=STATE_OBSERVED_RISK if high_impact else STATE_NO_SIGNAL,
                severity="HIGH" if (no_route_large or (imp2500 or 0) >= 5.0) else ("MEDIUM" if high_impact else "INFO"),
                metric=(
                    f"Impact $500={imp500}% | $2.5k={imp2500}% | $10k="
                    f"{'NO_ROUTE' if t10000.get('no_route') else f'{imp10000}%'}"
                ),
                evidence=(
                    f"Executable sell simulation to {exit_summary['output_symbol']} (maxAccounts=64): "
                    f"$500={imp500}%, $2,500={imp2500}%, $10,000={'NO_ROUTE' if t10000.get('no_route') else f'{imp10000}%'}."
                ),
                source="Jupiter Quote API v1 (lite-api.jup.ag)",
                limitation="Quote simulates immediate spot swap without MEV/priority-fee slippage or dynamic TransferHook execution failures.",
            )
        )

    # ------------------------------------------------------------------
    # 5. Holders Concentration with Versioned Exclusion Registry + Opacity Gate
    # ------------------------------------------------------------------
    cg_dist = (token_info.get("holders_distribution_pct") or {})
    rpc_holder_metrics = compute_holder_metrics(
        rpc_holders.get("total_supply_ui"),
        rpc_holders.get("top_balances_ui") or [],
    )
    holders_breakdown: dict[str, Any] = {
        "sybil_caveat": pol.get("invariants", {}).get("sybil_lower_bound_caveat", ""),
        "confidential_opacity_degraded": has_confidential,
        "registry_version": reg.get("registry_version"),
        "holders_count_cg": token_info.get("holders_count"),
        "raw_top10_pct": cg_dist.get("top_10"),
        "adjusted_top10_pct": None,
        "cex_combined_pct": 0.0,
        "excluded_amm_burn_lock_pct": 0.0,
        "revocable_lock_pct": 0.0,
        "classified_accounts": [],
        "rpc_metrics": rpc_holder_metrics,
    }

    if has_confidential:
        rules.append(
            _rule(
                rule_id="HOLD-01",
                domain="holders",
                state=STATE_INSUFFICIENT_DATA,
                severity="INFO" if issuer_ctx else "MEDIUM",
                metric=f"RawTop10={cg_dist.get('top_10')}% (DEGRADED: ConfidentialTransfer)",
                evidence=(
                    "Token-2022 ConfidentialTransferMint is active; encrypted balances invalidate public holder "
                    "concentration totals. Graded strictly as INSUFFICIENT_DATA."
                ),
                source="CoinGecko /info + Solana RPC Token-2022",
                limitation=holders_breakdown["sybil_caveat"],
            )
        )
    elif top_holders_cg.get("available") and top_holders_cg.get("holders"):
        raw_top10 = 0.0
        adj_top10 = 0.0
        cex_pct = 0.0
        excl_pct = 0.0
        rev_lock_pct = 0.0
        classified: list[dict[str, Any]] = []
        for idx, h in enumerate(top_holders_cg["holders"][:20]):
            pct = float(h.get("percentage") or 0.0)
            bucket, excl, reason = _classify_holder_entry(
                h.get("address") or "",
                h.get("label") or "",
                h.get("wallet_tag") or "",
                reg,
            )
            if idx < 10:
                raw_top10 += pct
            if bucket == "CEX_WALLET":
                cex_pct += pct
            elif bucket == "REVOCABLE_LOCK":
                rev_lock_pct += pct
                if idx < 10:
                    adj_top10 += pct
            elif excl:
                excl_pct += pct
            else:
                if idx < 10:
                    adj_top10 += pct
            classified.append(
                {
                    "address": h.get("address"),
                    "percentage": round(pct, 3),
                    "bucket": bucket,
                    "excluded": excl,
                    "reason": reason,
                }
            )
        holders_breakdown["raw_top10_pct"] = round(raw_top10, 2)
        holders_breakdown["adjusted_top10_pct"] = round(adj_top10, 2)
        holders_breakdown["cex_combined_pct"] = round(cex_pct, 2)
        holders_breakdown["excluded_amm_burn_lock_pct"] = round(excl_pct, 2)
        holders_breakdown["revocable_lock_pct"] = round(rev_lock_pct, 2)
        holders_breakdown["classified_accounts"] = classified[:15]

        high_adj = adj_top10 >= float(thr_hold.get("high_top10_adjusted_pct", 55.0))
        rules.append(
            _rule(
                rule_id="HOLD-01",
                domain="holders",
                state=STATE_OBSERVED_RISK if high_adj else STATE_NO_SIGNAL,
                severity="HIGH" if high_adj else "INFO",
                metric=f"RawTop10={raw_top10:.2f}% -> AdjustedTop10={adj_top10:.2f}% (CEX={cex_pct:.2f}%, Excl={excl_pct:.2f}%)",
                evidence=(
                    f"After excluding Burn/AMM/Non-cancelable locks ({excl_pct:.2f}%) and separating CEX wallets ({cex_pct:.2f}%), "
                    f"adjusted Top-10 concentration is {adj_top10:.2f}% (Revocable Lock={rev_lock_pct:.2f}%)."
                ),
                source=f"CoinGecko /top_holders + Exclusion Registry {reg.get('registry_version')}",
                limitation=holders_breakdown["sybil_caveat"],
            )
        )
    elif rpc_holder_metrics.get("available"):
        # Classify RPC top_accounts against registry addresses if present
        top1 = float(rpc_holder_metrics.get("top1_pct") or 0.0)
        top20 = float(rpc_holder_metrics.get("top20_pct") or 0.0)
        high_conc = top1 >= float(thr_hold.get("high_top1_pct", 35.0)) or top20 >= float(thr_hold.get("high_top20_pct", 75.0))
        rules.append(
            _rule(
                rule_id="HOLD-01",
                domain="holders",
                state=STATE_OBSERVED_RISK if high_conc else STATE_NO_SIGNAL,
                severity="HIGH" if top1 >= 35.0 else ("MEDIUM" if high_conc else "INFO"),
                metric=f"RPC Top1={top1:.2f}% | Top20={top20:.2f}% | HHI={rpc_holder_metrics.get('hhi_top20')}",
                evidence=(
                    f"Solana RPC largest token accounts: Top-1={top1:.2f}%, Top-5={rpc_holder_metrics.get('top5_pct')}%, "
                    f"Top-20={top20:.2f}%. Note: raw token accounts may include AMM vaults/CEX unless Analyst /top_holders is enabled."
                ),
                source="Solana RPC getTokenLargestAccounts + CoinGecko /info",
                limitation=holders_breakdown["sybil_caveat"],
            )
        )
    elif cg_dist.get("top_10") is not None:
        raw10 = float(cg_dist["top_10"])
        rules.append(
            _rule(
                rule_id="HOLD-01",
                domain="holders",
                state=STATE_OBSERVED_RISK if raw10 >= 65.0 else STATE_NO_SIGNAL,
                severity="MEDIUM" if raw10 >= 65.0 else "INFO",
                metric=f"CG Distribution Top10={raw10:.2f}% (Unadjusted)",
                evidence=(
                    f"CoinGecko /info holder distribution reports Top-10={raw10:.2f}% across {token_info.get('holders_count')} holders "
                    "(wallet-level AMM/CEX exclusion requires Analyst /top_holders)."
                ),
                source="CoinGecko Onchain /info (holders distribution)",
                limitation=holders_breakdown["sybil_caveat"],
            )
        )
    else:
        rules.append(
            _rule(
                rule_id="HOLD-01",
                domain="holders",
                state=STATE_INSUFFICIENT_DATA,
                severity="MEDIUM",
                metric="Holders=UNAVAILABLE",
                evidence="Neither CoinGecko holder distribution nor Solana RPC largest accounts returned data.",
                source="Holders Dual-Source Pipeline",
                limitation=holders_breakdown["sybil_caveat"],
            )
        )

    # ------------------------------------------------------------------
    # 6. Descriptive Behavioral Telemetry & OHLCV (BEH-01..BEH-02)
    # ------------------------------------------------------------------
    vol_to_liq_ratio = (
        round(volume_24h_usd / reserve_usd, 4)
        if volume_24h_usd is not None and reserve_usd and reserve_usd > 0
        else None
    )
    ohlcv_metrics = compute_ohlcv_metrics(ohlcv_candles)
    anom_pct = pool_trades.get("anomalous_ratio_pct")
    unique_traders = pool_trades.get("unique_traders")

    beh_risk = (
        (vol_to_liq_ratio is not None and vol_to_liq_ratio > float(thr_beh.get("elevated_vol_to_liq_ratio", 25.0)))
        or (anom_pct is not None and anom_pct >= float(thr_beh.get("elevated_anomalous_trades_pct", 15.0)))
    )
    rules.append(
        _rule(
            rule_id="BEH-01",
            domain="behavioral",
            state=STATE_OBSERVED_RISK if beh_risk else (STATE_NO_SIGNAL if vol_to_liq_ratio is not None else STATE_INSUFFICIENT_DATA),
            severity="MEDIUM" if beh_risk else "INFO",
            metric=f"Vol/Liq={vol_to_liq_ratio}x | AnomalousTrades={anom_pct}% | UniqueTradersSample={unique_traders}",
            evidence=(
                f"Descriptive market-flow telemetry: 24h Volume/Liquidity turnover is {vol_to_liq_ratio}x; "
                f"recent pool trade sample ({pool_trades.get('trades_count', 0)} trades, {unique_traders or 0} unique wallets) "
                f"had {anom_pct if anom_pct is not None else 'N/A'}% anomalous-flagged swaps."
            ),
            source="CoinGecko Onchain /tokens + /pools/trades",
            limitation="Strictly descriptive statistical telemetry; does NOT constitute proof of wash trading or insider activity.",
        )
    )

    if ohlcv_metrics.get("available"):
        dd = float(ohlcv_metrics.get("max_drawdown_24h_pct") or 0.0)
        sev_dd = dd >= float(thr_beh.get("severe_drawdown_24h_pct", 18.0))
        rules.append(
            _rule(
                rule_id="BEH-02",
                domain="behavioral",
                state=STATE_OBSERVED_RISK if sev_dd else STATE_NO_SIGNAL,
                severity="MEDIUM" if sev_dd else "INFO",
                metric=f"24h RealizedVol={ohlcv_metrics['realized_vol_24h_pct']}% | MaxDD={dd}%",
                evidence=(
                    f"24h hourly OHLCV ({ohlcv_metrics['candles_count']} candles): realized volatility "
                    f"{ohlcv_metrics['realized_vol_24h_pct']}%, max intraday drawdown {dd}%, VWAP ${ohlcv_metrics['vwap_24h']:.6f}."
                ),
                source="CoinGecko Onchain /pools/ohlcv/hour",
                limitation="24h window reflects short-horizon spot volatility only.",
            )
        )
    else:
        rules.append(
            _rule(
                rule_id="BEH-02",
                domain="behavioral",
                state=STATE_INSUFFICIENT_DATA,
                severity="INFO",
                metric="24h OHLCV=UNAVAILABLE",
                evidence="Insufficient hourly OHLCV candles returned for primary pool.",
                source="CoinGecko Onchain /pools/ohlcv/hour",
                limitation="Newly launched or low-activity pools lack 24h candle history.",
            )
        )

    # ------------------------------------------------------------------
    # 7. Global 4-State Synthesis (INVARIANT: Never SAFE on incomplete data)
    # ------------------------------------------------------------------
    state_counts = {
        STATE_OBSERVED_RISK: 0,
        STATE_NO_SIGNAL: 0,
        STATE_INSUFFICIENT_DATA: 0,
        STATE_NOT_EVALUATED: 0,
    }
    high_risk_count = 0
    medium_risk_count = 0
    for r in rules:
        st = r["state"]
        state_counts[st] = state_counts.get(st, 0) + 1
        if st == STATE_OBSERVED_RISK:
            if r["severity"] == "HIGH":
                high_risk_count += 1
            elif r["severity"] == "MEDIUM":
                medium_risk_count += 1

    critical_domains = {"token_program", "liquidity", "exit_quote", "holders"}
    incomplete_critical_domains = sorted(
        {
            r["domain"]
            for r in rules
            if r["domain"] in critical_domains and r["state"] == STATE_INSUFFICIENT_DATA
        }
    )

    if high_risk_count > 0:
        overall_state = STATE_OBSERVED_RISK
        overall_label = "OBSERVED_HIGH_RISK"
    elif incomplete_critical_domains and not issuer_ctx:
        # Invariant: NEVER emit SAFE/NO_SIGNAL when critical data is missing
        overall_state = STATE_INSUFFICIENT_DATA
        overall_label = "INCOMPLETE_COVERAGE"
    elif medium_risk_count > 0:
        overall_state = STATE_OBSERVED_RISK
        overall_label = "OBSERVED_ELEVATED_SIGNALS"
    elif incomplete_critical_domains and issuer_ctx:
        # Regulated issuer with ConfidentialTransferMint (e.g. PYUSD): explicitly surface regulated posture + opacity
        overall_state = STATE_INSUFFICIENT_DATA
        overall_label = "REGULATED_WITH_OPAQUE_COVERAGE"
    else:
        overall_state = STATE_NO_SIGNAL
        overall_label = "NO_SIGNAL_IN_WINDOW"

    # Relative move vs SOL
    buys_24h = sum(int(p.get("buys_24h") or 0) for p in pools)
    sells_24h = sum(int(p.get("sells_24h") or 0) for p in pools)
    total_txns_24h = buys_24h + sells_24h
    buy_ratio_24h_pct = round((buys_24h / total_txns_24h) * 100.0, 2) if total_txns_24h > 0 else None
    token_chg_24h = primary_pool.get("price_change_24h_pct")
    sol_chg_24h = sol_benchmark.get("sol_24h_change_pct")
    rel_move = (
        round(token_chg_24h - sol_chg_24h, 2)
        if token_chg_24h is not None and sol_chg_24h is not None
        else None
    )

    return {
        "schema_version": "soltail-forensic-v2.0.0",
        "evaluated_snapshot_at_utc": captured_at,
        "policy_version": pol.get("policy_version"),
        "exclusion_registry_version": reg.get("registry_version"),
        "attributions": {
            "coingecko": COINGECKO_ATTRIBUTION,
            "geckoterminal": GECKOTERMINAL_ATTRIBUTION,
            "coingecko_url": "https://www.coingecko.com/en/api",
            "geckoterminal_url": "https://www.geckoterminal.com",
        },
        "disclaimer": "Technical due-diligence telemetry only. Not financial, legal, or investment advice.",
        "token": {
            "mint": mint,
            "name": token_data.get("name") or "Unknown",
            "symbol": token_data.get("symbol") or "UNKNOWN",
            "decimals": token_data.get("decimals") if token_data.get("decimals") is not None else mint_insp.get("decimals"),
            "token_standard": mint_insp.get("token_standard", "UNKNOWN"),
            "coingecko_coin_id": token_data.get("coingecko_coin_id"),
            "price_usd": price_usd,
            "fdv_usd": fdv_usd,
            "market_cap_usd": market_cap_usd,
            "total_reserve_usd": reserve_usd,
            "volume_24h_usd": volume_24h_usd,
            "price_change_24h_pct": token_chg_24h,
            "gt_score": token_info.get("gt_score") if token_info.get("gt_score") is not None else token_data.get("gt_score"),
            "gt_score_details": token_info.get("gt_score_details") or {},
            "gt_verified": gt_verified,
        },
        "solana_benchmark": {
            "sol_price_usd": sol_benchmark.get("sol_price_usd"),
            "sol_24h_change_pct": sol_chg_24h,
            "relative_move_vs_sol_pct": rel_move,
        },
        "verdict": {
            "overall_state": overall_state,
            "overall_label": overall_label,
            "technical_posture": posture_tags,
            "asset_context": asset_context,
            "incomplete_critical_domains": incomplete_critical_domains,
            "rule_state_counts": state_counts,
            "high_severity_observed": high_risk_count,
            "medium_severity_observed": medium_risk_count,
        },
        "token_2022_audit": {
            "is_token_2022": is_token_2022,
            "slot": mint_insp.get("slot"),
            "mint_authority": mint_insp.get("mint_authority"),
            "freeze_authority": mint_insp.get("freeze_authority"),
            "mint_authority_revoked": mint_insp.get("mint_authority_revoked"),
            "freeze_authority_revoked": mint_insp.get("freeze_authority_revoked"),
            "extensions": t22.get("extensions") or [],
            "permanent_delegate": t22.get("permanent_delegate"),
            "mint_close_authority": t22.get("mint_close_authority"),
            "confidential_transfer_present": has_confidential,
            "transfer_fee": t22.get("transfer_fee") or {"present": False},
            "transfer_hook_second_hop": t22.get("transfer_hook") or {"present": False},
            "authority_governance": gov,
        },
        "dex_microstructure": {
            "primary_dex": primary_dex,
            "primary_pool_address": primary_pool.get("pool_address"),
            "primary_pool_share_pct": primary_pool_share_pct,
            "pool_price_dispersion_pct": pool_price_dispersion_pct,
            "liquidity_to_fdv_pct": liq_to_fdv_pct,
            "volume_to_liquidity_ratio": vol_to_liq_ratio,
            "quote_token_liquidity_usd": quote_liq,
            "is_bonding_curve": is_bonding_curve,
            "buys_24h": buys_24h,
            "sells_24h": sells_24h,
            "buy_ratio_24h_pct": buy_ratio_24h_pct,
            "liquidity_events": liq_events,
            "top_pools": pools[:5],
        },
        "exit_execution_jupiter": exit_summary,
        "holders_forensics": holders_breakdown,
        "ohlcv_24h": ohlcv_metrics,
        "ohlcv_candles": ohlcv_candles[-24:],
        "rules": rules,
        "coverage_ledger": cov_ledger,
    }
